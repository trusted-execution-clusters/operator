// SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
// SPDX-FileCopyrightText: Jakob Naucke <jnaucke@redhat.com>
//
// SPDX-License-Identifier: MIT

use std::env;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use futures_util::StreamExt;
use k8s_openapi::api::apps::v1::{DaemonSet, Deployment};
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, OwnerReference};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::{self, ObjectRef, Store};
use kube::runtime::watcher;
use kube::{Api, Client, ResourceExt};
use log::{info, warn};

use operator::*;
use trusted_cluster_operator_lib::{conditions::*, endpoints::*, images::*, *};

mod attestation_key_register;
mod conditions;
mod machine_daemon;
#[cfg(feature = "openshift")]
mod openshift_images;
mod reference_values;
mod register_server;
#[cfg(test)]
mod test_utils;
mod tls;
mod trustee;
use crate::conditions::*;

fn deployment_ready_timeout() -> Duration {
    let secs = std::env::var("DEPLOYMENT_READY_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300);
    Duration::from_secs(secs)
}

/// Default fallback version tag for operator-managed component images from compile time environment variable (comes from operator crate Cargo.toml)
const COMPONENT_VERSION: &str = match option_env!("COMPONENT_VERSION") {
    Some(v) => v,
    None => concat!("v", env!("CARGO_PKG_VERSION")),
};

/// Keep a read timeout to allow hanging operations to retry (same as write timeout). This breaks
/// exec/attach operations without traffic for more than 5 minutes, but we do not use those.
const KUBE_READ_TIMEOUT: Duration = Duration::from_secs(295);

/// Data shared by every reconcile-phase handler. ctx is passed in each handler, and clusters is derived from it.
struct ReconcileState {
    name: String,
    generation: Option<i64>,
    existing_status: Option<TrustedExecutionClusterStatus>,
}

async fn reconcile(
    cluster: Arc<TrustedExecutionCluster>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ControllerError> {
    let generation = cluster.metadata.generation;
    let known_address = cluster.spec.public_trustee_addr.is_some();
    let existing_status = &cluster.status;
    let address_condition =
        known_trustee_address_condition(known_address, generation, existing_status);

    // Get existing conditions or default to empty vector
    let mut conditions = existing_status.as_ref().and_then(|s| s.conditions.clone());
    // Update or insert address condition to prevent rebuilding the status object from scratch every time the reconcile is called.
    let _ = upsert_condition(&mut conditions, address_condition);

    let err = "trusted execution cluster had no name";
    let name = cluster.metadata.name.clone().expect(err);

    let state = ReconcileState {
        name,
        generation,
        existing_status: existing_status.clone(),
    };

    if cluster.metadata.deletion_timestamp.is_some() {
        return Ok(handle_deletion(&state, &ctx, &mut conditions).await?);
    }

    if ctx.tec_store.state().len() > 1 {
        return Ok(handle_non_unique(&state, &ctx, &mut conditions).await?);
    }

    if let Some(action) = handle_upgrade(&state, &ctx, &cluster, &mut conditions).await? {
        return Ok(action);
    }

    Ok(handle_fresh_install(&state, &ctx, &cluster, &mut conditions).await?)
}

async fn handle_deletion(
    state: &ReconcileState,
    ctx: &Arc<OperatorContext>,
    conditions: &mut Option<Vec<Condition>>,
) -> Result<Action> {
    let clusters: Api<TrustedExecutionCluster> = Api::default_namespaced(ctx.client.clone());
    let name = &state.name;
    info!("Registered deletion of TrustedExecutionCluster {name}");
    let uninstall_condition = installed_condition(
        NOT_INSTALLED_REASON_UNINSTALLING,
        state.generation,
        &state.existing_status,
    );
    let changed = upsert_condition(conditions, uninstall_condition);
    if changed {
        update_status!(
            clusters,
            name,
            TrustedExecutionClusterStatus {
                conditions: conditions.clone(),
                observed_operator_version: None
            }
        )?;
    }
    Ok(LONG_REQUEUE)
}

async fn handle_non_unique(
    state: &ReconcileState,
    ctx: &Arc<OperatorContext>,
    conditions: &mut Option<Vec<Condition>>,
) -> Result<Action> {
    let clusters: Api<TrustedExecutionCluster> = Api::default_namespaced(ctx.client.clone());
    let name = &state.name;
    let namespace = ctx.client.default_namespace();
    warn!(
        "More than one TrustedExecutionCluster found in namespace {namespace}. \
         trusted-cluster-operator does not support more than one TrustedExecutionCluster. Requeueing...",
    );
    let non_unique_condition = installed_condition(
        NOT_INSTALLED_REASON_NON_UNIQUE,
        state.generation,
        &state.existing_status,
    );
    let changed = upsert_condition(conditions, non_unique_condition);
    if changed {
        update_status!(
            clusters,
            name,
            TrustedExecutionClusterStatus {
                conditions: conditions.clone(),
                observed_operator_version: None
            }
        )?;
    }
    Ok(Action::requeue(Duration::from_secs(60)))
}

/// Checks whether the cluster is installed and, if so, whether it needs an upgrade.
/// Returns `None` when the cluster is not installed yet, and reconcile falls through to the fresh-install path.
async fn handle_upgrade(
    state: &ReconcileState,
    ctx: &Arc<OperatorContext>,
    cluster: &TrustedExecutionCluster,
    conditions: &mut Option<Vec<Condition>>,
) -> Result<Option<Action>> {
    let clusters: Api<TrustedExecutionCluster> = Api::default_namespaced(ctx.client.clone());
    let name = &state.name;
    let generation = state.generation;
    let existing_status = &state.existing_status;
    let resource_version = &cluster.metadata.resource_version;

    // If not installed.
    if !has_condition(existing_status, INSTALLED_CONDITION, INSTALLED_REASON) {
        return Ok(None);
    }

    // Get the observed operator version from the status.
    let observed = existing_status
        .as_ref()
        .and_then(|s| s.observed_operator_version.as_deref());

    // Reconcile the daemon and TLS settings after install or upgrade is complete.
    if observed == Some(COMPONENT_VERSION) {
        if existing_status
            .as_ref()
            .is_some_and(|s| s.conditions != *conditions)
        {
            // Even though only operator writes to TEC, to avoid writing stale conditions, only apply the patch if resourceVersion of the TEC is same as the one recorded here.
            let patch = kube::api::Patch::Merge(serde_json::json!({
                "metadata": { "resourceVersion": resource_version },
                "status": { "conditions": conditions },
            }));
            clusters
                .patch_status(name, &Default::default(), &patch)
                .await?;
        }
        return Ok(Some(reconcile_tls(ctx, cluster, state, conditions).await?));
    }

    // A previous upgrade failed and requires manual intervention;
    // do not retry automatically.
    let live = clusters.get(name).await?;
    if has_condition(&live.status, UPGRADE_CONDITION, UPGRADE_FAILED) {
        return Ok(Some(LONG_REQUEUE));
    }

    info!("Upgrading TrustedExecutionCluster {name} from {observed:?} to {COMPONENT_VERSION}");
    let upgrade_cond = upgrade_condition(
        UPGRADE_CONDITION,
        UPGRADE_IN_PROGRESS,
        generation,
        existing_status,
        None,
    );
    upsert_condition(conditions, upgrade_cond);
    let status = TrustedExecutionClusterStatus {
        conditions: conditions.clone(),
        observed_operator_version: existing_status
            .as_ref()
            .and_then(|s| s.observed_operator_version.clone()),
    };
    update_status!(clusters, name, status)?;

    // Run the upgrade
    let upgrade_result = run_upgrade(ctx, cluster, conditions, generation, existing_status).await;

    // If the upgrade fails, set the Upgrade=Failed condition and return.
    if let Err(e) = upgrade_result {
        warn!("Upgrade failed: {e:?}. Setting Upgrade=Failed.");

        let failed = upgrade_condition(
            UPGRADE_CONDITION,
            UPGRADE_FAILED,
            generation,
            existing_status,
            Some(&format!("{e:#}")),
        );
        let changed = upsert_condition(conditions, failed);
        if changed {
            update_status!(
                clusters,
                name,
                TrustedExecutionClusterStatus {
                    conditions: conditions.clone(),
                    observed_operator_version: existing_status
                        .as_ref()
                        .and_then(|s| s.observed_operator_version.clone()),
                }
            )?;
        }
        // Manual intervention required, upgrade will NOT retry on next reconcile.
        return Ok(Some(LONG_REQUEUE));
    }

    let upgrade_done = upgrade_condition(
        UPGRADE_CONDITION,
        UPGRADE_COMPLETE,
        generation,
        existing_status,
        None,
    );
    upsert_condition(conditions, upgrade_done);

    // Only updating observed_operator_version with COMPONENT_VERSION if the upgrade was successful.
    let status = TrustedExecutionClusterStatus {
        conditions: conditions.clone(),
        observed_operator_version: Some(COMPONENT_VERSION.to_string()),
    };
    update_status!(clusters, name, status)?;
    Ok(Some(LONG_REQUEUE))
}

async fn reconcile_tls(
    ctx: &OperatorContext,
    cluster: &TrustedExecutionCluster,
    state: &ReconcileState,
    conditions: &mut Option<Vec<Condition>>,
) -> Result<Action> {
    let owner = generate_owner_reference(cluster)?;
    machine_daemon::reconcile(&ctx.client, owner.clone(), &ctx.daemon_image).await?;

    let reg_secret = cluster.spec.register_server_secret.as_deref();
    let ak_secret = cluster.spec.attestation_key_register_secret.as_deref();
    let (trustee, registration, ak_registration) = tokio::join!(
        tls::reconcile_trustee(&ctx.client, cluster, &owner),
        tls::reconcile_registration(&ctx.client, REGISTER_SERVER_DEPLOYMENT, reg_secret),
        tls::reconcile_registration(&ctx.client, ATTESTATION_KEY_REGISTER_DEPLOYMENT, ak_secret),
    );
    let (reason, action) = trustee.context("Failed to reconcile Trustee TLS")?;
    if upsert_condition(conditions, certs_condition(cluster, reason)) {
        let clusters: Api<TrustedExecutionCluster> = Api::default_namespaced(ctx.client.clone());
        let status = TrustedExecutionClusterStatus {
            conditions: conditions.clone(),
            observed_operator_version: Some(COMPONENT_VERSION.to_string()),
        };
        update_status!(clusters, &state.name, status)?;
    }
    registration.context("Failed to reconcile register-server TLS")?;
    ak_registration.context("Failed to reconcile attestation-key-register TLS")?;
    Ok(action)
}

fn tls_secret_mapper(
    secret: &Secret,
    tecs: &Store<TrustedExecutionCluster>,
) -> Vec<ObjectRef<TrustedExecutionCluster>> {
    let name = secret.name_any();
    let has_secret = |tec: &Arc<TrustedExecutionCluster>| {
        let is_secret = |configured: &&Option<String>| configured.as_deref() == Some(&name);
        let secrets = [
            &tec.spec.trustee_secret,
            &tec.spec.register_server_secret,
            &tec.spec.attestation_key_register_secret,
        ];
        secrets.iter().any(is_secret)
    };
    let filter = tecs.state().into_iter().filter(has_secret);
    let make_ref = |tec: Arc<TrustedExecutionCluster>| ObjectRef::from_obj(tec.as_ref());
    filter.map(make_ref).collect::<Vec<_>>()
}

/// Performs a fresh install of the operator-managed components for a newly created cluster.
async fn handle_fresh_install(
    state: &ReconcileState,
    ctx: &Arc<OperatorContext>,
    cluster: &TrustedExecutionCluster,
    conditions: &mut Option<Vec<Condition>>,
) -> Result<Action> {
    let clusters: Api<TrustedExecutionCluster> = Api::default_namespaced(ctx.client.clone());
    let name = &state.name;
    let generation = state.generation;
    let existing_status = &state.existing_status;

    info!("Setting up TrustedExecutionCluster {name}");
    let installing_condition =
        installed_condition(NOT_INSTALLED_REASON_INSTALLING, generation, existing_status);
    let changed = upsert_condition(conditions, installing_condition);
    // Not setting observed_operator_version here, as it will be updated only once the fresh install has completed successfully.
    if changed {
        let status = TrustedExecutionClusterStatus {
            conditions: conditions.clone(),
            observed_operator_version: None,
        };
        update_status!(clusters, name, status)?;
    }

    if let Err(e) = install_components(&ctx.client, cluster).await {
        // warn with `:?` to also get context
        warn!("Installation of a component failed: {e:?}\nRequeueing...");
        return Ok(Action::requeue(Duration::from_secs(60)));
    }
    reference_values::adopt_approved_images(ctx, cluster).await?;

    // Updating observed_operator_version because the fresh install is complete.
    let installed_condition = installed_condition(INSTALLED_REASON, generation, existing_status);
    let changed = upsert_condition(conditions, installed_condition);
    if changed {
        let status = TrustedExecutionClusterStatus {
            conditions: conditions.clone(),
            observed_operator_version: Some(COMPONENT_VERSION.to_string()),
        };
        update_status!(clusters, name, status)?;
    }
    Ok(LONG_REQUEUE)
}

async fn install_components(client: &Client, cluster: &TrustedExecutionCluster) -> Result<()> {
    install_trustee_configuration(client.clone(), cluster).await?;
    install_register_server(client.clone(), cluster).await?;
    install_attestation_key_register(client.clone(), cluster).await?;
    Ok(())
}

// Each time there is a operator upgrade, all approved images are invalidated to trigger PCR recomputation.
async fn invalidate_all_approved_images(client: &Client) -> Result<()> {
    let images: Api<ApprovedImage> = Api::default_namespaced(client.clone());
    let image_list = images.list(&Default::default()).await?;

    for image in image_list.items {
        let name = match image.metadata.name.as_ref() {
            Some(n) => n.clone(),
            None => continue,
        };
        // Deleting any compute pcr job with same unique identifier, so that it can be re-created.
        reference_values::delete_compute_pcrs_job(client, &image.spec.image)
            .await
            .context("Failed to delete compute-pcrs Job before PCR recomputation")?;

        // Setting the not committed condition to trigger PCR recomputation.
        let not_committed = committed_condition(
            NOT_COMMITTED_REASON_COMPUTING,
            image.metadata.generation,
            &image.status,
        );

        let mut conditions = image.status.as_ref().and_then(|s| s.conditions.clone());
        upsert_condition(&mut conditions, not_committed);
        let status = ApprovedImageStatus {
            conditions,
            pcrs: None,
            first_seen: image.status.as_ref().and_then(|s| s.first_seen.clone()),
        };
        update_status!(images, &name, status)?;
        info!("Invalidated ApprovedImage {name} for PCR recomputation");
    }
    Ok(())
}

// Main upgrade function that runs the upgrade process.
async fn run_upgrade(
    ctx: &Arc<OperatorContext>,
    cluster: &TrustedExecutionCluster,
    conditions: &mut Option<Vec<Condition>>,
    generation: Option<i64>,
    existing_status: &Option<TrustedExecutionClusterStatus>,
) -> Result<()> {
    // Upgrade trustee component, with fresh install of trustee.
    converge_trustee(ctx, cluster)
        .await
        .context("Trustee upgrade stage failed")?;
    let trustee_done = upgrade_condition(
        TRUSTEE_UPGRADE_CONDITION,
        UPGRADE_COMPLETE,
        generation,
        existing_status,
        None,
    );
    upsert_condition(conditions, trustee_done);

    // Now upgrading the related images.
    converge_related_images(&ctx.client)
        .await
        .context("Related images upgrade stage failed")?;
    let related_images_done = upgrade_condition(
        RELATED_IMAGES_UPGRADE_CONDITION,
        UPGRADE_COMPLETE,
        generation,
        existing_status,
        None,
    );
    upsert_condition(conditions, related_images_done);

    Ok(())
}

async fn converge_trustee(
    ctx: &Arc<OperatorContext>,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    let client = &ctx.client;
    let deployments: Api<Deployment> = Api::default_namespaced(client.clone());

    // No upgrade if trustee deployment doesn't exist.
    let trustee_depl = match deployments.get_opt(TRUSTEE_DEPLOYMENT).await? {
        Some(d) => d,
        None => return Ok(()),
    };
    let desired_image = get_env(RELATED_IMAGE_TRUSTEE)?;

    // Current image of the trustee deployment.
    let live_image = trustee_depl
        .spec
        .as_ref()
        .and_then(|s| s.template.spec.as_ref())
        .and_then(|ps| ps.containers.first())
        .and_then(|c| c.image.as_deref());

    // If the image is already at the desired version, no need to update.
    if live_image == Some(desired_image.as_str()) {
        info!("Trustee image already at desired version, re-syncing API state");
    } else {
        info!(
            "Trustee image drift detected: live={} desired={desired_image}",
            live_image.unwrap_or("<none>")
        );

        // Deployment or trustee-data ConfigMap is not deleted: old pods mount that
        // ConfigMap, and RollingUpdate (maxUnavailable=0) keeps them serving if the new image never becomes Ready.

        let owner_reference = generate_owner_reference(cluster)?;
        let tls_volumes =
            tls::tls_mount(&trustee_depl)?.map(|(volume, mount)| (volume.clone(), mount.clone()));
        let has_certificate = tls_volumes.is_some();
        install_trustee_resources(client.clone(), cluster, &owner_reference, has_certificate)
            .await
            .context("Failed to converge Trustee configuration")?;

        trustee::apply_kbs_deployment(client.clone(), owner_reference, &desired_image, tls_volumes)
            .await
            .context("Failed to apply Trustee Deployment")?;
        info!("Trustee resources updated for upgrade to {desired_image}");
    }

    wait_for_deployment_rollout(
        client,
        client.default_namespace(),
        TRUSTEE_DEPLOYMENT,
        deployment_ready_timeout(),
    )
    .await
    .context("Trustee pod failed to become ready after upgrade")?;

    invalidate_all_approved_images(client)
        .await
        .context("Failed to invalidate ApprovedImages during Trustee upgrade")?;

    let trustee_depl = deployments.get(TRUSTEE_DEPLOYMENT).await?;

    // Sync attestation policy, reference values, machine luks keys, and attestation keys with API once deployment is available.
    trustee::trustee_deployment_reconcile(Arc::new(trustee_depl), Arc::clone(ctx))
        .await
        .map_err(|e| anyhow!("{e}"))
        .context("Failed to sync Trustee API state after upgrade")?;

    info!("Trustee upgrade complete: API state synced");
    Ok(())
}

async fn converge_related_images(client: &Client) -> Result<()> {
    // As ak-register and register-server are stateless, a simple patch is enough to upgrade them.
    converge_related_image(
        client,
        REGISTER_SERVER_DEPLOYMENT,
        RELATED_IMAGE_REGISTRATION_SERVER,
    )
    .await?;
    converge_related_image(
        client,
        ATTESTATION_KEY_REGISTER_DEPLOYMENT,
        RELATED_IMAGE_ATTESTATION_KEY_REGISTER,
    )
    .await?;
    Ok(())
}

async fn converge_related_image(
    client: &Client,
    deployment_name: &str,
    env_var: &str,
) -> Result<()> {
    let deployments: Api<Deployment> = Api::default_namespaced(client.clone());

    // No upgrade if deployment doesn't exist.
    if deployments.get_opt(deployment_name).await?.is_none() {
        return Ok(());
    }
    let desired_image = get_env(env_var)?;

    // Simple patch to update the container name and image directly. no-op if already at desired version.
    let patch = serde_json::json!({
        "spec": {
            "template": {
                "spec": {
                    "containers": [{
                        "name": deployment_name,
                        "image": desired_image
                    }]
                }
            }
        }
    });

    deployments
        .patch(
            deployment_name,
            &kube::api::PatchParams::default(),
            &kube::api::Patch::Strategic(patch),
        )
        .await
        .context(format!(
            "Failed to patch {deployment_name} Deployment image"
        ))?;
    info!("Patched {deployment_name} to image {desired_image}");

    // Wait for the deployment to be available.
    wait_for_deployment_rollout(
        client,
        client.default_namespace(),
        deployment_name,
        deployment_ready_timeout(),
    )
    .await
    .context(format!(
        "{deployment_name} failed to become ready after upgrade"
    ))?;
    Ok(())
}

async fn install_trustee_configuration(
    client: Client,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    let owner_ref = generate_owner_reference(cluster)?;
    let (tls_volumes, tls_revision) = match cluster.spec.trustee_secret.as_deref() {
        Some(configured) => {
            let deployments: Api<Deployment> = Api::default_namespaced(client.clone());
            let depl = deployments.get_opt(TRUSTEE_DEPLOYMENT).await?;
            let secret =
                tls::ensure_trustee_secret(&client, configured, depl.as_ref(), &owner_ref).await?;
            tls::seed_machine_certs(&client, &owner_ref, tls::trustee_ca(&secret)?).await?;
            let volume = tls::tls_volume(MANAGED_TRUSTEE_TLS);
            let revision = tls::trustee_revision(&secret)?;
            (Some(volume), Some(revision))
        }
        None => (None, None),
    };
    install_trustee_resources(client.clone(), cluster, &owner_ref, tls_volumes.is_some()).await?;
    let trustee_image = get_env(RELATED_IMAGE_TRUSTEE)?;
    trustee::generate_kbs_deployment(client, owner_ref, &trustee_image, tls_volumes, tls_revision)
        .await
        .context("Failed to create the KBS deployment")?;
    info!("Generated the KBS deployment");
    Ok(())
}

/// Prepares the KBS configuration, auth Secret, and Service for an install or upgrade.
/// Uses the client's default namespace, the cluster's KBS port, the supplied owner
/// reference, and `has_certificate` to select HTTPS. Returns success once all three
/// resources are ready for the Deployment to reference.
async fn install_trustee_resources(
    client: Client,
    cluster: &TrustedExecutionCluster,
    owner_reference: &OwnerReference,
    has_certificate: bool,
) -> Result<()> {
    trustee::generate_trustee_data(client.clone(), owner_reference.clone(), has_certificate)
        .await
        .context("Failed to create the KBS configuration configmap")?;
    info!("Generated configmap for the KBS configuration");

    trustee::generate_trustee_auth_keys_secret(client.clone(), owner_reference.clone())
        .await
        .context("Failed to create the auth keys")?;
    info!("Generated auth keys for the KBS API");
    let kbs_port = cluster.spec.trustee_kbs_port;
    trustee::generate_kbs_service(client.clone(), owner_reference.clone(), kbs_port)
        .await
        .context("Failed to create the KBS service")?;
    info!("Generated the KBS service");

    Ok(())
}

async fn install_register_server(client: Client, cluster: &TrustedExecutionCluster) -> Result<()> {
    let owner_reference = generate_owner_reference(cluster)?;

    let register_server_image = get_env(RELATED_IMAGE_REGISTRATION_SERVER)?;
    register_server::create_register_server_deployment(
        client.clone(),
        owner_reference.clone(),
        &register_server_image,
        &cluster.spec.register_server_secret,
    )
    .await
    .context("Failed to create register server deployment")?;
    info!("Register server deployment created/updated successfully");

    let port = cluster.spec.register_server_port;
    register_server::create_register_server_service(client.clone(), owner_reference, port)
        .await
        .context("Failed to create register server service")?;
    info!("Register server service created/updated successfully");

    Ok(())
}

async fn install_attestation_key_register(
    client: Client,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    let owner_reference = generate_owner_reference(cluster)?;

    let attestation_key_register_image = get_env(RELATED_IMAGE_ATTESTATION_KEY_REGISTER)?;
    attestation_key_register::create_attestation_key_register_deployment(
        client.clone(),
        owner_reference.clone(),
        &attestation_key_register_image,
        &cluster.spec.attestation_key_register_secret,
    )
    .await
    .context("Failed to create attestation key register deployment")?;
    info!("Attestation key register deployment created/updated successfully");

    attestation_key_register::create_attestation_key_register_service(
        client.clone(),
        owner_reference,
        cluster.spec.attestation_key_register_port,
    )
    .await
    .context("Failed to create attestation key register service")?;
    info!("Attestation key register service created/updated successfully");

    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger_init();
    let _ = jsonwebtoken_openssl::install_default();
    let mut config = kube::Config::infer().await?;
    config.read_timeout = Some(KUBE_READ_TIMEOUT);
    let kube_client = Client::try_from(config)?;
    info!("trusted execution clusters operator");

    const CACHE_SYNC_TIMEOUT: Duration = Duration::from_secs(60);

    // Create all reflector stores and spawn background watchers.
    let (tec_store, tec_writer) = reflector::store::<TrustedExecutionCluster>();
    let (cm_store, cm_writer) = reflector::store::<ConfigMap>();
    let (machine_store, machine_writer) = reflector::store::<Machine>();
    let (ak_store, ak_writer) = reflector::store::<AttestationKey>();
    let (secret_store, secret_writer) = reflector::store::<Secret>();
    let (image_store, image_writer) = reflector::store::<ApprovedImage>();
    let (deployment_store, deployment_writer) = reflector::store::<Deployment>();

    let tec_kind = "TrustedExecutionCluster";
    spawn_reflector::<TrustedExecutionCluster>(tec_writer, kube_client.clone(), tec_kind);
    spawn_reflector::<ConfigMap>(cm_writer, kube_client.clone(), "ConfigMap");
    spawn_reflector::<Machine>(machine_writer, kube_client.clone(), "Machine");
    spawn_reflector::<AttestationKey>(ak_writer, kube_client.clone(), "AttestationKey");
    spawn_reflector::<Secret>(secret_writer, kube_client.clone(), "Secret");
    spawn_reflector::<ApprovedImage>(image_writer, kube_client.clone(), "ApprovedImage");
    spawn_reflector::<Deployment>(deployment_writer, kube_client.clone(), "Deployment");

    let mut ctx = OperatorContext::new(kube_client.clone());
    ctx.tec_store = tec_store;
    ctx.cm_store = cm_store;
    ctx.machine_store = machine_store;
    ctx.ak_store = ak_store;
    ctx.secret_store = secret_store;
    ctx.image_store = image_store;
    ctx.deployment_store = deployment_store;
    ctx.daemon_image = get_env(RELATED_IMAGE_MACHINE_DAEMON)?;

    #[cfg(feature = "openshift")]
    {
        use trusted_cluster_operator_lib::machineconfigpools::MachineConfigPool;
        use trusted_cluster_operator_lib::machineconfigs::MachineConfig;
        let (mc_store, mc_writer) = reflector::store::<MachineConfig>();
        let (mcp_store, mcp_writer) = reflector::store::<MachineConfigPool>();
        spawn_cluster_reflector::<MachineConfig>(mc_writer, kube_client.clone(), "MachineConfig");
        spawn_cluster_reflector::<MachineConfigPool>(
            mcp_writer,
            kube_client.clone(),
            "MachineConfigPool",
        );
        ctx.mc_store = mc_store;
        ctx.mcp_store = mcp_store;
    }

    let ctx = Arc::new(ctx);

    // Best-effort wait for caches; controllers will work with
    // partially-filled stores if the sync times out.
    macro_rules! sync {
        ($($name:expr => $store:expr),+ $(,)?) => {$(
            if let Err(e) = sync_cache(&$store, $name, CACHE_SYNC_TIMEOUT).await {
                warn!("{} cache sync incomplete, controllers will retry: {e}", $name);
            }
        )+};
    }
    sync! {
        "TrustedExecutionCluster" => ctx.tec_store,
        "ConfigMap" => ctx.cm_store,
        "Machine" => ctx.machine_store,
        "AttestationKey" => ctx.ak_store,
        "Secret" => ctx.secret_store,
        "ApprovedImage" => ctx.image_store,
        "Deployment" => ctx.deployment_store,
    }
    #[cfg(feature = "openshift")]
    {
        sync! {
            "MachineConfig" => ctx.mc_store,
            "MachineConfigPool" => ctx.mcp_store,
        }
    }

    info!("Starting controllers");

    let cl: Api<TrustedExecutionCluster> = Api::default_namespaced(kube_client.clone());

    register_server::launch_keygen_controller(ctx.clone()).await;
    register_server::launch_node_controller(ctx.clone()).await;
    attestation_key_register::launch_ak_controller(ctx.clone()).await;
    attestation_key_register::launch_machine_ak_controller(ctx.clone()).await;
    attestation_key_register::launch_secret_ak_controller(ctx.clone()).await;
    reference_values::launch_rv_image_controller(ctx.clone()).await;
    reference_values::launch_rv_job_controller(ctx.clone()).await;
    trustee::launch_trustee_sync_controller(ctx.clone()).await;
    #[cfg(feature = "openshift")]
    openshift_images::launch_rv_mc_controller(ctx.clone()).await;

    let deployments: Api<Deployment> = Api::default_namespaced(kube_client.clone());
    let machines: Api<Machine> = Api::default_namespaced(kube_client.clone());
    let daemonsets: Api<DaemonSet> = Api::default_namespaced(kube_client.clone());
    let configmaps: Api<ConfigMap> = Api::default_namespaced(kube_client.clone());

    let controller = Controller::new(cl, watcher::Config::default());
    let tecs = controller.store();
    controller
        .owns(machines, Default::default())
        .owns(daemonsets, Default::default())
        .owns(deployments, Default::default())
        .owns(configmaps, Default::default())
        .watches(
            Api::<Secret>::default_namespaced(kube_client),
            Default::default(),
            move |secret| tls_secret_mapper(&secret, &tecs),
        )
        .run(reconcile, controller_error_policy, ctx)
        .for_each(controller_info)
        .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use http::{Method, Request, StatusCode};
    use k8s_openapi::api::apps::v1::Deployment;
    use k8s_openapi::api::core::v1::{ConfigMap, Secret, Service};
    use k8s_openapi::{apimachinery::pkg::apis::meta::v1::Time, jiff::Timestamp};
    use kube::api::ObjectList;
    use kube::client::Body;

    use super::*;
    use crate::test_utils::{dummy_deployment, store_with, with_related_images};
    use trusted_cluster_operator_test_utils::mock_client::*;

    // Compatibility paths that can be removed after 0.5.
    // - Backfill labels on legacy AttestationKey Secrets in
    //   `attestation_key_register::ensure_secret_label`.
    // - Seed the managed TLS Secret from legacy Trustee mounts in
    //   `tls::ensure_trustee_secret` and switch those mounts in
    //   `tls::reconcile_trustee`. Keep hash-mismatch recovery for interrupted rotations.
    // - Preserve legacy direct mounts during image upgrades in `converge_trustee`.
    // - Read the CA from legacy direct mounts in `trustee::get_kbs_connection`.
    #[test]
    fn test_operator_version_below_0_5() {
        let version = env!("CARGO_PKG_VERSION");
        let mut parts = version.split('.');
        let parse = |p: Option<&str>| p.and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
        let major = parse(parts.next());
        let minor = parse(parts.next());
        assert!(
            major == 0 && minor <= 5,
            "operator version {version} is greater than 0.5, review comments above this test to remove compatibility paths"
        );
    }

    fn op_ctx_with_two_tecs(client: Client) -> OperatorContext {
        let mut second = dummy_cluster();
        second.metadata.name = Some("test2".to_string());
        let mut ctx = OperatorContext::new(client);
        ctx.tec_store = store_with(vec![dummy_cluster(), second]);
        ctx
    }

    #[tokio::test]
    async fn test_reconcile_uninstalling() {
        let clos = async |req: Request<Body>, ctr| match req.method() {
            &Method::PATCH => {
                let body = get_body_string(req).await;
                assert!(body.contains(NOT_INSTALLED_REASON_UNINSTALLING),);
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };
        count_check!(1, clos, |client| {
            let mut cluster = dummy_cluster();
            cluster.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
            let result = reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
            assert_eq!(result.unwrap(), LONG_REQUEUE);
        });
    }

    #[tokio::test]
    async fn test_reconcile_non_unique() {
        let clos = async |req: Request<_>, ctr| {
            if ctr == 0 && req.method() == Method::PATCH {
                let body = get_body_string(req).await;
                assert!(body.contains(NOT_INSTALLED_REASON_NON_UNIQUE));
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            } else {
                panic!("unexpected API interaction: {req:?}, counter {ctr}");
            }
        };
        count_check!(1, clos, |client| {
            let cluster = Arc::new(dummy_cluster());
            let ctx = Arc::new(op_ctx_with_two_tecs(client));
            let result = reconcile(cluster, ctx).await;
            assert_eq!(result.unwrap(), Action::requeue(Duration::from_secs(60)));
        });
    }

    #[tokio::test]
    async fn test_reconcile_error() {
        let clos = async |req: Request<_>, _| match req {
            r if r.method() == Method::PATCH => Err(StatusCode::INTERNAL_SERVER_ERROR),
            _ => panic!("unexpected API interaction: {req:?}"),
        };
        count_check!(1, clos, |client| {
            let cluster = Arc::new(dummy_cluster());
            let ctx = Arc::new(op_ctx_with_two_tecs(client));
            let result = reconcile(cluster, ctx).await;
            assert!(result.is_err());
        });
    }

    fn dummy_foreign_condition() -> Condition {
        Condition {
            type_: "ForeignCondition".to_string(),
            status: "True".to_string(),
            reason: "ExternalController".to_string(),
            message: "Set by another controller".to_string(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        }
    }

    // Makes sure that uninstall trigger preserves foreign independent controller conditions, and our operator doesn't overwrite it in the reconcile function. Tests insert of our upsert_condition function.
    #[tokio::test]
    async fn test_reconcile_uninstall_preserves_foreign_controller_condition_by_inserting_owned_condition()
     {
        let foreign_condition = dummy_foreign_condition();

        let clos = async |req: Request<Body>, ctr| match req.method() {
            &Method::PATCH => {
                let body = get_body_string(req).await;
                assert!(body.contains("ForeignCondition"));
                assert!(body.contains("ExternalController"));
                assert!(body.contains(NOT_INSTALLED_REASON_UNINSTALLING));
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };

        count_check!(1, clos, |client| {
            let mut cluster = dummy_cluster();
            cluster.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions: Some(vec![foreign_condition]),
                observed_operator_version: None,
            });
            let result = reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
            assert_eq!(result.unwrap(), LONG_REQUEUE);
        });
    }

    // Tests the update of our upsert functionality, preserving foreign conditions, and updating operator's owned condition.
    // End to end unit test of the reconcile function, to ensure that new conditions are inserted and existing conditions are updated, without overwriting foreign conditions and creating conditions from scratch.
    #[tokio::test]
    async fn test_reconcile_install_preserves_foreign_condition_while_updating_owned_condition() {
        let foreign_condition = dummy_foreign_condition();

        let pre_existing_installed = Condition {
            type_: INSTALLED_CONDITION.to_string(),
            status: "False".to_string(),
            reason: NOT_INSTALLED_REASON_INSTALLING.to_string(),
            message: "Installation is in progress".to_string(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        };

        // generate_trustee_data does get_opt (GET, 404) then create (POST).
        // Remaining installs are POSTs. Final call is a status PATCH.
        let clos = async |req: Request<Body>, ctr| {
            if ctr == 0 && req.method() == Method::GET {
                // get_opt for trustee-data ConfigMap: not found on fresh install
                Err(StatusCode::NOT_FOUND)
            } else if (1..=8).contains(&ctr) && req.method() == Method::POST {
                use serde_json::to_string;
                let resp = match ctr {
                    // install_trustee_configuration
                    1 => to_string(&ConfigMap::default()), // trustee-data
                    2 => to_string(&Secret::default()),    // trustee-auth
                    3 => to_string(&Service::default()),   // kbs-service
                    4 => to_string(&Deployment::default()), // trustee-deployment
                    // install_register_server
                    5 => to_string(&Deployment::default()),
                    6 => to_string(&Service::default()),
                    // install_attestation_key_register
                    7 => to_string(&Deployment::default()),
                    8 => to_string(&Service::default()),
                    _ => unreachable!("unexpected counter {ctr}"),
                };
                Ok(resp.unwrap())
            } else if ctr == 9 && req.method() == Method::PATCH {
                let body = req.into_body().collect_bytes().await.unwrap().to_vec();
                let body = String::from_utf8_lossy(&body);
                assert!(body.contains("ForeignCondition"),);

                // Also assert that the installed condition is updated to True from False, and only 1 installed condition is updated and present.
                let patch: serde_json::Value = serde_json::from_str(&body).unwrap();
                let err = "conditions should be an array";
                let conditions = patch["status"]["conditions"].as_array().expect(err);
                let chk = |c: &&serde_json::Value| c["type"] == "Installed";
                let installed: Vec<_> = conditions.iter().filter(chk).collect();
                assert_eq!(
                    installed.len(),
                    1,
                    "Expected exactly one Installed condition, found {}",
                    installed.len()
                );
                assert_eq!(
                    installed[0]["status"], "True",
                    "Installed condition should be updated to True"
                );
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            } else {
                panic!("unexpected API interaction: {req:?}, counter {ctr}");
            }
        };

        let mut cluster = dummy_cluster();
        cluster.status = Some(TrustedExecutionClusterStatus {
            conditions: Some(vec![pre_existing_installed, foreign_condition]),
            observed_operator_version: None,
        });
        count_check!(10, clos, |client| {
            with_related_images(async {
                let result =
                    reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
                assert_eq!(result.unwrap(), LONG_REQUEUE);
            })
            .await;
        });
    }

    // This test ensures that if the condition is not changed, the status is not patched. The transition_time and all other fields remain same.
    #[tokio::test]
    async fn test_reconcile_no_patch_when_conditions_unchanged() {
        let clos1 = async |req: Request<Body>, _| match *req.method() {
            Method::PATCH => Ok(serde_json::to_string(&dummy_cluster()).unwrap()),
            _ => panic!("unexpected: {req:?}"),
        };

        // Deletion makes 1 patch status.
        count_check!(1, clos1, |client| {
            let mut cluster = dummy_cluster();
            cluster.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
            reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client)))
                .await
                .unwrap();
        });

        // Building the uninstalling cluster state.
        let dummy = dummy_cluster();
        let existing_status = &dummy.status; // None
        let generation = dummy.metadata.generation;
        let known_address = dummy.spec.public_trustee_addr.is_some();

        let mut conditions = None;
        let _ = upsert_condition(
            &mut conditions,
            known_trustee_address_condition(known_address, generation, existing_status),
        );
        let _ = upsert_condition(
            &mut conditions,
            installed_condition(
                NOT_INSTALLED_REASON_UNINSTALLING,
                generation,
                existing_status,
            ),
        );

        assert_eq!(conditions.as_ref().unwrap().len(), 2);

        let clos2 = async |req: Request<Body>, _| panic!("unexpected API call: {req:?}");

        // Reconcile should not send another patch request, as conditions are exactly the same.
        count_check!(0, clos2, |client| {
            let mut cluster = dummy_cluster();
            cluster.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions,
                observed_operator_version: None,
            });
            reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client)))
                .await
                .unwrap();
        });
    }

    // Tests no API calls when the installed condition is set to True, and trustee address is updated.
    #[tokio::test]
    async fn test_reconcile_installed_same_version_returns_long_requeue() {
        let installed = Condition {
            type_: INSTALLED_CONDITION.to_string(),
            status: "True".to_string(),
            reason: INSTALLED_REASON.to_string(),
            message: String::new(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        };

        let trustee_addr_set = Condition {
            type_: KNOWN_TRUSTEE_ADDRESS_CONDITION.to_string(),
            status: "True".to_string(),
            reason: KNOWN_TRUSTEE_ADDRESS_REASON.to_string(),
            message: String::new(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        };

        let clos = async |req: Request<Body>, ctr| {
            assert_eq!(req.method(), Method::PATCH);
            if ctr == 0 {
                assert!(req.uri().path().contains("daemonsets"));
                Ok(serde_json::to_string(&DaemonSet::default()).unwrap())
            } else {
                let body = get_body_string(req).await;
                assert!(body.contains(CERTS_UPDATED_CONDITION));
                assert!(body.contains(CERTS_UPDATED_REASON));
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
        };

        count_check!(2, clos, |client| {
            let mut cluster = dummy_cluster();
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions: Some(vec![installed, trustee_addr_set]),
                observed_operator_version: Some(COMPONENT_VERSION.to_string()),
            });
            let result = reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
            assert_eq!(result.unwrap(), LONG_REQUEUE);
        });
    }

    #[tokio::test]
    async fn test_reconcile_installed_same_version_patches_new_trustee_address() {
        const RESOURCE_VERSION: &str = "42";
        let clos = async |req: Request<Body>, ctr| match (ctr, req.method()) {
            // handle_upgrade: Patch cluster status
            (0, &Method::PATCH) => {
                let patch: serde_json::Value =
                    serde_json::from_str(&get_body_string(req).await).unwrap();
                assert_eq!(patch["metadata"]["resourceVersion"], RESOURCE_VERSION);
                let status = &patch["status"];
                assert!(status.get("observedOperatorVersion").is_none());

                let conditions = status["conditions"].as_array().unwrap();
                assert_eq!(conditions.len(), 2);
                let check_address = |c: &serde_json::Value| {
                    c["type"] == KNOWN_TRUSTEE_ADDRESS_CONDITION
                        && c["reason"] == KNOWN_TRUSTEE_ADDRESS_REASON
                        && c["observedGeneration"] == 2
                };
                assert!(conditions.iter().any(check_address));
                let check_installed = |c: &serde_json::Value| {
                    c["type"] == INSTALLED_CONDITION && c["status"] == "True"
                };
                assert!(conditions.iter().any(check_installed));
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            // machine_daemon::reconcile: patch DaemonSet
            (1, &Method::PATCH) => Ok(serde_json::to_string(&DaemonSet::default()).unwrap()),
            // reconcile_tls: Patch cluster status again
            (2, &Method::PATCH) => {
                let body = &get_body_string(req).await;
                let status = &serde_json::from_str::<serde_json::Value>(body).unwrap()["status"];
                assert!(status.get("observedOperatorVersion").is_some());
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };

        count_check!(3, clos, |client| {
            // The address was added to the spec after the generation-1 installation.
            let mut cluster = dummy_cluster();
            cluster.metadata.generation = Some(2);
            cluster.metadata.resource_version = Some(RESOURCE_VERSION.to_string());
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions: Some(vec![
                    installed_condition(INSTALLED_REASON, Some(1), &None),
                    known_trustee_address_condition(false, Some(1), &None),
                ]),
                observed_operator_version: Some(COMPONENT_VERSION.to_string()),
            });
            let result = reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
            assert_eq!(result.unwrap(), LONG_REQUEUE);
        });
    }

    // Tests that reconcile detects a version mismatch.
    #[tokio::test]
    async fn test_reconcile_upgrade_version_mismatch() {
        let installed = Condition {
            type_: INSTALLED_CONDITION.to_string(),
            status: "True".to_string(),
            reason: INSTALLED_REASON.to_string(),
            message: String::new(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        };

        let clos = async |req: Request<Body>, ctr| match (ctr, req.method()) {
            // has_failed pre-check: get live cluster (no Upgrade=Failed, so proceed)
            (0, &Method::GET) => Ok(serde_json::to_string(&dummy_cluster()).unwrap()),
            // Upgrade Upgrade=InProgress status patch
            (1, &Method::PATCH) => Ok(serde_json::to_string(&dummy_cluster()).unwrap()),
            // converge_trustee: get_opt Deployment (not found = no Trustee to upgrade)
            (2, &Method::GET) => Err(StatusCode::NOT_FOUND),
            // converge_related_images: get_opt register-server (not found)
            (3, &Method::GET) => Err(StatusCode::NOT_FOUND),
            // converge_related_images: get_opt ak-register (not found)
            (4, &Method::GET) => Err(StatusCode::NOT_FOUND),
            // Final upgrade complete status patch
            (5, &Method::PATCH) => {
                // Nothing to upgrade, so Upgrade=Complete status patch.
                let body = get_body_string(req).await;
                assert!(body.contains(UPGRADE_COMPLETE));
                assert!(body.contains(COMPONENT_VERSION));
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };

        count_check!(6, clos, |client| {
            let mut cluster = dummy_cluster();
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions: Some(vec![installed]),
                observed_operator_version: Some("old-version".to_string()),
            });
            let result = reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
            assert_eq!(result.unwrap(), LONG_REQUEUE);
        });
    }

    // Failure path: Upgrade=Failed status patch test.
    #[tokio::test]
    async fn test_reconcile_upgrade_trustee_config_fail_sets_failed() {
        let installed = Condition {
            type_: INSTALLED_CONDITION.to_string(),
            status: "True".to_string(),
            reason: INSTALLED_REASON.to_string(),
            message: String::new(),
            last_transition_time: Time(Timestamp::now()),
            observed_generation: None,
        };

        let clos = async |req: Request<Body>, ctr| match (ctr, req.method()) {
            // has_failed pre-check: get live cluster (no Upgrade=Failed, so proceed)
            (0, &Method::GET) => Ok(serde_json::to_string(&dummy_cluster()).unwrap()),
            // Upgrade InProgress status patch
            (1, &Method::PATCH) => Ok(serde_json::to_string(&dummy_cluster()).unwrap()),
            // converge_trustee: get_opt Deployment -- found with old image
            (2, &Method::GET) => {
                let depl = dummy_deployment(TRUSTEE_DEPLOYMENT, Some("0.1.0"), None, None);
                Ok(serde_json::to_string(&depl).unwrap())
            }
            // generate_trustee_data: ConfigMap already exists
            (3, &Method::GET) => Ok(serde_json::to_string(&ConfigMap::default()).unwrap()),
            // generate_trustee_data: patch ConfigMap -- fail
            (4, &Method::PATCH) => Err(StatusCode::INTERNAL_SERVER_ERROR),
            // Final Upgrade=Failed status patch
            (5, &Method::PATCH) => {
                let body = get_body_string(req).await;
                assert!(
                    body.contains(UPGRADE_FAILED),
                    "Should contain Failed reason, got: {body}"
                );
                assert!(
                    body.contains("0.1.0"),
                    "Should preserve old observedOperatorVersion '0.1.0', got: {body}"
                );
                Ok(serde_json::to_string(&dummy_cluster()).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };

        count_check!(6, clos, |client| {
            let mut cluster = dummy_cluster();
            cluster.status = Some(TrustedExecutionClusterStatus {
                conditions: Some(vec![installed]),
                observed_operator_version: Some("0.1.0".to_string()),
            });
            with_related_images(async {
                let result =
                    reconcile(Arc::new(cluster), Arc::new(OperatorContext::new(client))).await;
                assert_eq!(result.unwrap(), LONG_REQUEUE);
            })
            .await;
        });
    }

    fn mock_approved_image(name: &str, with_first_seen: bool) -> ApprovedImage {
        ApprovedImage {
            metadata: kube::api::ObjectMeta {
                name: Some(name.to_string()),
                ..Default::default()
            },
            spec: trusted_cluster_operator_lib::ApprovedImageSpec {
                image: format!("quay.io/{name}@sha256:abc"),
            },
            status: Some(ApprovedImageStatus {
                conditions: Some(vec![]),
                pcrs: Some(crate::test_utils::dummy_status_pcrs()),
                first_seen: if with_first_seen {
                    Some("2026-01-01T00:00:00Z".to_string())
                } else {
                    None
                },
            }),
        }
    }

    #[tokio::test]
    async fn test_invalidate_clears_pcrs_but_keeps_conditions() {
        let clos = async |req: Request<Body>, ctr| {
            let mut image = mock_approved_image("img1", false);
            let committed = Condition {
                type_: COMMITTED_CONDITION.to_string(),
                status: "True".to_string(),
                reason: COMMITTED_REASON.to_string(),
                message: String::new(),
                last_transition_time: Time(Timestamp::now()),
                observed_generation: None,
            };
            image.status.as_mut().unwrap().conditions = Some(vec![committed]);
            match (ctr, req.method()) {
                (0, &Method::GET) => {
                    let list = ObjectList {
                        items: vec![image],
                        types: Default::default(),
                        metadata: Default::default(),
                    };
                    Ok(serde_json::to_string(&list).unwrap())
                }
                (1, &Method::DELETE) => Err(StatusCode::NOT_FOUND),
                (2, &Method::PATCH) => {
                    let body = get_body_string(req).await;
                    assert!(
                        body.contains(NOT_COMMITTED_REASON_COMPUTING),
                        "Committed should be set to Computing"
                    );
                    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                    let conditions = parsed["status"]["conditions"].as_array().unwrap();
                    assert_eq!(conditions.len(), 1, "Should have exactly one condition");
                    assert_eq!(
                        conditions[0]["reason"], NOT_COMMITTED_REASON_COMPUTING,
                        "Condition reason should be Computing"
                    );
                    Ok(serde_json::to_string(&image).unwrap())
                }
                _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
            }
        };

        count_check!(3, clos, |client| {
            invalidate_all_approved_images(&client)
                .await
                .expect("invalidate should succeed");
        });
    }
}
