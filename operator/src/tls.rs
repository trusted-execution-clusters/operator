// SPDX-FileCopyrightText: Jakob Naucke <jnaucke@redhat.com>
//
// SPDX-License-Identifier: MIT

use anyhow::{Context, Result, ensure};
use k8s_openapi::api::apps::v1::{Deployment, DeploymentSpec};
use k8s_openapi::api::core::v1::{Container, Secret, SecretVolumeSource, Volume, VolumeMount};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
use kube::api::{Patch, PatchParams};
use kube::{Api, Client, ResourceExt};
use operator::{TLS_DIR, generate_owner_reference};
use serde_json::json;
use trusted_cluster_operator_lib::{
    TLS_REVISION, TrustedExecutionCluster, endpoints::TRUSTEE_DEPLOYMENT,
};

const TLS_SOURCE: &str = "trusted-execution-clusters.io/tls-source-secret";

/// Returns a volume referencing `secret_name` and a matching read-only mount
/// at `TLS_DIR` for a serving container.
pub fn tls_volume(secret_name: &str) -> (Volume, VolumeMount) {
    let name = "serving-tls".to_string();
    let volume = Volume {
        name: name.clone(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(secret_name.to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mount = VolumeMount {
        name,
        mount_path: TLS_DIR.to_string(),
        read_only: Some(true),
        ..Default::default()
    };
    (volume, mount)
}

/// Finds any container's TLS mount in a Deployment. Returns the backing
/// volume and mount, `None` when the container has no TLS mount, or an error
/// when the pod spec, container, or backing volume is missing.
pub fn tls_mount(deployment: &Deployment) -> Result<Option<(&Volume, &VolumeMount)>> {
    let depl = deployment.spec.as_ref();
    let pod_result = depl.and_then(|spec| spec.template.spec.as_ref());
    let pod = pod_result.context("Deployment has no pod spec")?;
    let vms = pod.containers.iter().flat_map(|c| c.volume_mounts.as_ref());
    let is_tls = |vm: &&VolumeMount| vm.mount_path == TLS_DIR;
    let Some(mount) = vms.flatten().find(is_tls) else {
        return Ok(None);
    };
    let is_vol = |volume: &&Volume| volume.name == mount.name;
    let ctx = "TLS volume mount has no matching volume";
    let volume = pod.volumes.iter().flatten().find(is_vol).context(ctx)?;
    Ok(Some((volume, mount)))
}

/// Returns the Secret name referenced by a TLS volume so callers can identify
/// its credential source. Returns an error if the reference is missing.
pub fn mounted_secret(volume: &Volume) -> Result<&str> {
    let secret = volume.secret.as_ref();
    let ctx = "TLS volume has no Secret name";
    secret.and_then(|s| s.secret_name.as_deref()).context(ctx)
}

/// Returns the non-empty bytes stored under `key` in a TLS Secret for callers
/// that need certificate data. Reports a missing or empty entry.
fn secret_entry<'a>(secret: &'a Secret, key: &str) -> Result<&'a [u8]> {
    let data = secret.data.as_ref().and_then(|data| data.get(key));
    data.map(|bytes| bytes.0.as_slice())
        .filter(|bytes| !bytes.is_empty())
        .with_context(|| format!("TLS Secret {} has no {key}", secret.name_any()))
}

/// Returns the Trustee Secret's `ca.crt` as UTF-8 for publication to Machines.
/// Returns an error when the entry is missing, empty, or invalid UTF-8.
pub fn trustee_ca(secret: &Secret) -> Result<&str> {
    std::str::from_utf8(secret_entry(secret, "ca.crt")?)
        .context("Trustee CA certificate is not UTF-8")
}

/// Returns a hex-encoded SHA-256 revision for a Pod template from the source
/// Secret name, `tls.crt`, and optional `ca.crt`. Returns an error when the
/// serving certificate is missing or empty.
fn tls_revision(secret: &Secret, source_name: &str) -> Result<String> {
    let data = secret.data.as_ref().and_then(|data| data.get("ca.crt"));
    let ca = data.map_or(&[][..], |bytes| bytes.0.as_slice());
    let mut hash = openssl::sha::Sha256::new();
    for value in [source_name.as_bytes(), secret_entry(secret, "tls.crt")?, ca] {
        hash.update(&(value.len() as u64).to_be_bytes());
        hash.update(value);
    }
    Ok(hex::encode(hash.finish()))
}

/// Returns the operator-managed Trustee Secret with the source Secret's data
/// and name recorded and the TEC set as owner. Pass an existing managed Secret
/// to retain its metadata for replacement, or a default Secret for creation.
fn managed_secret(mut managed: Secret, source: &Secret, owner: &OwnerReference) -> Secret {
    managed.metadata.name = Some(MANAGED_TRUSTEE_TLS.to_string());
    managed.metadata.owner_references = Some(vec![owner.clone()]);
    let annotations = managed.metadata.annotations.get_or_insert_default();
    annotations.insert(TLS_SOURCE.to_string(), source.name_any());
    managed.data.clone_from(&source.data);
    managed.type_ = Some("kubernetes.io/tls".to_string());
    managed
}

/// Returns the TEC's managed Trustee Secret from the client's default namespace.
/// If absent, creates it from the Secret mounted by the legacy Deployment or,
/// before deployment, from the configured Secret name. Reusing the existing copy
/// preserves the serving credentials while a new CA is staged.
pub async fn ensure_trustee_secret(
    client: &Client,
    configured: &str,
    deployment: Option<&Deployment>,
    owner: &OwnerReference,
) -> Result<Secret> {
    let ctx = format!("{MANAGED_TRUSTEE_TLS} is reserved for the operator's Trustee TLS Secret");
    ensure!(configured != MANAGED_TRUSTEE_TLS, ctx);
    let secrets: Api<Secret> = Api::default_namespaced(client.clone());
    if let Some(managed) = secrets.get_opt(MANAGED_TRUSTEE_TLS).await? {
        return Ok(managed);
    }

    let source_name = match deployment {
        Some(deployment) => {
            let (volume, _) =
                tls_mount(deployment)?.context("Existing Trustee Deployment has no TLS mount")?;
            let name = mounted_secret(volume)?;
            let ctx = format!("Trustee's mounted {MANAGED_TRUSTEE_TLS} Secret is missing");
            ensure!(name != MANAGED_TRUSTEE_TLS, ctx);
            name
        }
        None => configured,
    };
    let source = secrets.get(source_name).await?;
    let secret = managed_secret(Default::default(), &source, owner);
    Ok(secrets.create(&Default::default(), &secret).await?)
}

/// Patches the Deployment through the supplied API with a TLS volume and revision
/// annotation. Uses the Deployment's resource version and returns success when
/// the API accepts the Pod template change that requests a rollout.
async fn patch_tls_template(
    deployments: &Api<Deployment>,
    deployment: &Deployment,
    volume: &Volume,
    revision: &str,
) -> Result<()> {
    let template = json!({
        "metadata": { "annotations": { TLS_REVISION: revision } },
        "spec": { "volumes": [volume] }
    });
    let patch = Patch::Strategic(json!({
        "metadata": { "resourceVersion": deployment.metadata.resource_version },
        "spec": { "template": template }
    }));
    deployments
        .patch(&deployment.name_any(), &PatchParams::default(), &patch)
        .await?;
    Ok(())
}

fn deployed_revision(deployment: &Deployment) -> Option<&str> {
    let meta = deployment.spec.as_ref()?.template.metadata.as_ref()?;
    let annots = meta.annotations.as_ref()?;
    annots.get(TLS_REVISION).map(String::as_str)
}

async fn switch_to_managed_secret(
    deployments: &Api<Deployment>,
    deployment: &Deployment,
    volume: &Volume,
) -> Result<()> {
    let mut managed_volume = volume.clone();
    managed_volume
        .secret
        .as_mut()
        .context("TLS volume has no Secret")?
        .secret_name = Some(MANAGED_TRUSTEE_TLS.to_string());
    deployments
        .patch(
            &deployment.name_any(),
            &PatchParams::default(),
            &Patch::Strategic(json!({
                "metadata": { "resourceVersion": deployment.metadata.resource_version },
                "spec": { "template": { "spec": { "volumes": [managed_volume] } } }
            })),
        )
        .await?;
    Ok(())
}

/// Seeds the managed Secret from the currently mounted Secret and switches a
/// legacy Trustee Deployment to the copy without changing its TLS credentials.
pub async fn migrate_trustee_secret(
    client: &Client,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    let Some(configured) = cluster.spec.trustee_secret.as_deref() else {
        return Ok(());
    };
    let deployments: Api<Deployment> = Api::default_namespaced(client.clone());
    let deployment = deployments.get(TRUSTEE_DEPLOYMENT).await?;
    let owner = generate_owner_reference(cluster)?;
    ensure_trustee_secret(client, configured, Some(&deployment), &owner).await?;
    let (volume, _) = tls_mount(&deployment)?.context("Trustee Deployment has no TLS mount")?;
    if mounted_secret(volume)? != MANAGED_TRUSTEE_TLS {
        switch_to_managed_secret(&deployments, &deployment, volume).await?;
    }
    Ok(())
}

pub async fn reconcile_registration(
    client: &Client,
    deployment_name: &str,
    configured: Option<&str>,
) -> Result<()> {
    let Some(configured) = configured else {
        return Ok(());
    };
    let deployments: Api<Deployment> = Api::default_namespaced(client.clone());
    let Some(deployment) = deployments.get_opt(deployment_name).await? else {
        return Ok(());
    };
    let mounted = tls_mount(&deployment)?;
    let secrets: Api<Secret> = Api::default_namespaced(client.clone());
    let source = secrets.get(configured).await?;
    let revision = tls_revision(&source, configured)?;
    if let Some((current, _)) = mounted
        && mounted_secret(current)? == configured
        && deployed_revision(&deployment) == Some(revision.as_str())
    {
        return Ok(());
    }

    let (volume, mount) = tls_volume(configured);
    if let Some((current, _)) = mounted {
        let mut volume = current.clone();
        let ctx = "Missing TLS volume Secret";
        let secret_name = Some(configured.to_string());
        volume.secret.as_mut().context(ctx)?.secret_name = secret_name;
        return patch_tls_template(&deployments, &deployment, &volume, &revision).await;
    }

    // Older installs could start without TLS while waiting for the configured Secret.
    let depl_spec = deployment.spec.as_ref();
    let pod_spec = depl_spec.and_then(|spec: &DeploymentSpec| spec.template.spec.as_ref());
    let cont = pod_spec.and_then(|pod| {
        let has_name = |cont: &&Container| cont.name == deployment_name;
        pod.containers.iter().find(has_name)
    });
    let mut args = cont.and_then(|c| c.args.clone()).unwrap_or_default();
    args.extend(registration_tls_args());
    let patch = Patch::Strategic(json!({
        "metadata": { "resourceVersion": deployment.metadata.resource_version },
        "spec": { "template": {
            "metadata": { "annotations": { TLS_REVISION: revision } },
            "spec": {
            "volumes": [volume],
            "containers": [{
                "name": deployment_name,
                "args": args,
                "volumeMounts": [mount],
            }]
        } } },
    }));
    let pp = Default::default();
    deployments.patch(deployment_name, &pp, &patch).await?;
    Ok(())
}

/// Reads the configured registration Secret in the client's default namespace.
/// Returns its volume, read-only mount, and TLS revision for the Pod template,
/// or `None` if the name is unset or the Secret is absent.
pub async fn registration_tls(
    client: &Client,
    configured: &Option<String>,
) -> Result<Option<(Volume, VolumeMount, String)>> {
    let Some(name) = configured else {
        return Ok(None);
    };
    let secrets: Api<Secret> = Api::default_namespaced(client.clone());
    let Some(secret) = secrets.get_opt(name).await? else {
        log::warn!("Configured TLS Secret {name} does not exist");
        return Ok(None);
    };
    let (volume, mount) = tls_volume(name);
    Ok(Some((volume, mount, tls_revision(&secret, name)?)))
}

/// Returns the four command-line arguments that point a registration server to
/// the certificate and key in the TLS mount.
pub fn registration_tls_args() -> [String; 4] {
    [
        "--cert-path".to_string(),
        format!("{TLS_DIR}/tls.crt"),
        "--key-path".to_string(),
        format!("{TLS_DIR}/tls.key"),
    ]
}
