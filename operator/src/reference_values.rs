// SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
// SPDX-FileCopyrightText: Jakob Naucke <jnaucke@redhat.com>
//
// SPDX-License-Identifier: MIT

use anyhow::{Context, Result, anyhow};
use compute_pcrs_lib::Pcr;
use futures_util::StreamExt;
use k8s_openapi::api::core::v1::ObjectReference;
use k8s_openapi::api::{
    batch::v1::{Job, JobSpec},
    core::v1::{Container, ImageVolumeSource, Volume, VolumeMount},
    core::v1::{Pod, PodSpec, PodTemplateSpec},
};
use kube::api::{DeleteParams, ListParams, ObjectMeta, Patch};
use kube::runtime::{
    controller::{Action, Controller},
    events::EventType,
    finalizer,
    finalizer::Event,
    watcher,
};
use kube::{Api, Client, Resource};
use log::{info, warn};
use oci_client::secrets::RegistryAuth;
use oci_spec::image::ImageConfiguration;
use serde::Deserialize;
use serde_json::json;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

use crate::trustee;
use operator::*;
use trusted_cluster_operator_lib::images::RELATED_IMAGE_COMPUTE_PCRS;
use trusted_cluster_operator_lib::{conditions::*, record_event, reference_values::*, *};

const APPROVED_IMAGE_ANNOTATION: &str = "approved-image";
/// Requeue to recheck PCR jobs status.
const PCR_COMPUTING_REQUEUE: Duration = Duration::from_secs(30);
const PCR_LABEL: &str = "org.coreos.pcrs";
/// Finalizer name to discard reference values when an image is no longer approved
const APPROVED_IMAGE_FINALIZER: &str = "finalizer.approved-image.trusted-execution-clusters.io";

/// Synchronize with compute_pcrs_cli::Output
#[derive(Deserialize)]
struct ComputePcrsOutput {
    pcrs: Vec<Pcr>,
}

async fn fetch_pcr_label(image_ref: &oci_client::Reference) -> Result<Option<Vec<Pcr>>> {
    let client = oci_client::Client::new(Default::default());
    let (_, _, raw_config) = client
        .pull_manifest_and_config(image_ref, &RegistryAuth::Anonymous)
        .await?;
    let config: ImageConfiguration = serde_json::from_str(&raw_config)?;
    config
        .labels_of_config()
        .and_then(|m| m.get(PCR_LABEL))
        .map(|l| serde_json::from_str::<ComputePcrsOutput>(l).map(|o| o.pcrs))
        .transpose()
        .map_err(Into::into)
}

fn build_compute_pcrs_pod_spec(
    resource_name: &str,
    boot_image: &str,
    pcrs_compute_image: &str,
) -> PodSpec {
    let image_volume_name = "image";
    let mut cmd = vec![PCR_COMMAND_NAME, "--image", boot_image];
    cmd.extend(&["--resource-name", resource_name]);

    PodSpec {
        service_account_name: Some("trusted-cluster-operator".to_string()),
        containers: vec![Container {
            name: PCR_COMMAND_NAME.to_string(),
            image: Some(pcrs_compute_image.to_string()),
            command: Some(cmd.iter().map(|s| s.to_string()).collect()),
            volume_mounts: Some(vec![VolumeMount {
                name: image_volume_name.to_string(),
                mount_path: IMAGE_VOLUME_MOUNTPOINT.to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        }],
        volumes: Some(vec![Volume {
            name: image_volume_name.to_string(),
            image: Some(ImageVolumeSource {
                reference: Some(boot_image.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        }]),
        restart_policy: Some("Never".to_string()),
        ..Default::default()
    }
}

async fn job_reconcile(
    job: Arc<Job>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ControllerError> {
    let err = "Job changed, but had no name";
    let name = &job.metadata.name.clone().context(err)?;
    let err = format!("Job {name} changed, but had no status");
    let status = &job.status.clone().context(err)?;
    if status.completion_time.is_none() {
        info!("Job {name} changed, but had not completed");
        return Ok(Action::requeue(Duration::from_secs(300)));
    }
    let jobs: Api<Job> = Api::default_namespaced(ctx.client.clone());
    // Foreground deletion: Delete the pod too
    let delete = jobs.delete(name, &DeleteParams::foreground()).await;
    delete.map_err(Into::<anyhow::Error>::into)?;

    if let Some(owner) = job
        .metadata
        .owner_references
        .as_ref()
        .and_then(|refs| refs.iter().find(|r| r.kind == "ApprovedImage"))
    {
        let image_ref = ObjectReference {
            api_version: Some(owner.api_version.clone()),
            kind: Some(owner.kind.clone()),
            name: Some(owner.name.clone()),
            namespace: job.metadata.namespace.clone(),
            uid: Some(owner.uid.clone()),
            ..Default::default()
        };
        record_event(
            &ctx.recorder,
            &image_ref,
            EventType::Normal,
            "ComputationCompleted",
            format!("Reference values computed for {}", owner.name),
            "Computing",
            None,
        )
        .await;
    }

    trustee::update_reference_values(&ctx).await?;
    Ok(LONG_REQUEUE)
}

pub async fn launch_rv_job_controller(ctx: Arc<OperatorContext>) {
    let jobs: Api<Job> = Api::default_namespaced(ctx.client.clone());
    let watcher = watcher::Config {
        label_selector: Some(format!("{KIND_LABEL_KEY}={PCR_COMMAND_NAME}")),
        ..Default::default()
    };
    tokio::spawn(
        Controller::new(jobs, watcher)
            .run(job_reconcile, controller_error_policy, ctx)
            .for_each(controller_info),
    );
}

async fn compute_fresh_pcrs(client: Client, image: &ApprovedImage) -> anyhow::Result<()> {
    let job_name = rfc1035(&image.spec.image, PCR_COMMAND_NAME)?;
    let pcrs_compute_image = get_env(RELATED_IMAGE_COMPUTE_PCRS)?;
    let resource_name = image.metadata.name.as_ref().unwrap();
    let pod_spec =
        build_compute_pcrs_pod_spec(resource_name, &image.spec.image, &pcrs_compute_image);
    let job = Job {
        metadata: ObjectMeta {
            name: Some(job_name.clone()),
            labels: Some(BTreeMap::from([(
                KIND_LABEL_KEY.to_string(),
                PCR_COMMAND_NAME.to_string(),
            )])),
            owner_references: Some(vec![generate_owner_reference(image)?]),
            ..Default::default()
        },
        spec: Some(JobSpec {
            template: PodTemplateSpec {
                metadata: Some(ObjectMeta {
                    labels: Some(BTreeMap::from([(
                        APPROVED_IMAGE_ANNOTATION.to_string(),
                        resource_name.to_string(),
                    )])),
                    ..Default::default()
                }),
                spec: Some(pod_spec),
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    create_or_info_if_exists(client, &job).await
}

/// Delete the compute-pcrs Job for `boot_image`, if it exists, so it can be re-created.
pub async fn delete_compute_pcrs_job(client: &Client, boot_image: &str) -> Result<()> {
    let job_name = rfc1035(boot_image, PCR_COMMAND_NAME)?;
    let jobs: Api<Job> = Api::default_namespaced(client.clone());
    // Blocking Foreground deletion so that, once the Job object is gone, its Pods is guaranteed gone too.
    // We need to wait for the deletion to complete before returning, so the caller can safely re-create the new job with the same deterministic Job name.
    match jobs.delete(&job_name, &DeleteParams::foreground()).await {
        Ok(_) => info!("Deleting compute-pcrs Job {job_name}"),
        Err(kube::Error::Api(ae)) if ae.code == 404 => {
            info!("compute-pcrs Job {job_name} does not exist, nothing to delete");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    }
    wait_for_resource_deleted(&jobs, &job_name, Duration::from_secs(120)).await?;
    info!("Deleted compute-pcrs Job {job_name}");
    Ok(())
}

async fn adopt_approved_image(
    client: Client,
    image_name: &str,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    let images: Api<ApprovedImage> = Api::default_namespaced(client.clone());
    let default = "<no name>".to_string();
    let cluster_name = cluster.metadata.name.as_ref().unwrap_or(&default);
    info!(
        "Adding owner reference from TrustedExecutionCluster {cluster_name} \
         to ApprovedImage {image_name}"
    );
    let json = json!({
        "metadata": {
            "ownerReferences": [generate_owner_reference(cluster)?],
        }
    });
    let patch = Patch::Merge(&json);
    let params = Default::default();
    images.patch(image_name, &params, &patch).await?;
    Ok(())
}

pub async fn adopt_approved_images(
    ctx: &OperatorContext,
    cluster: &TrustedExecutionCluster,
) -> Result<()> {
    for image in ctx.image_store.state() {
        if image.metadata.deletion_timestamp.is_none()
            && let Some(name) = image.metadata.name.as_ref()
        {
            adopt_approved_image(ctx.client.clone(), name, cluster).await?;
        }
    }
    Ok(())
}

async fn image_reconcile(
    image: Arc<ApprovedImage>,
    ctx: Arc<OperatorContext>,
) -> Result<Action, ControllerError> {
    let kube_client = ctx.client.clone();
    let err = "ApprovedImage had no name";
    let name = image.metadata.name.clone().context(err)?;
    let cluster = ctx.get_opt_tec().map_err(controller_into)?;

    let uid_owns = |uid: &String| {
        let refs = image.metadata.owner_references.as_ref();
        refs.map(|os| os.iter().any(|o| o.uid == *uid))
    };
    let cluster_owns = |cluster: &TrustedExecutionCluster| {
        let uid = cluster.metadata.uid.as_ref();
        uid.and_then(uid_owns).unwrap_or(false)
    };

    if let Some(ref cluster) = cluster
        && !cluster_owns(cluster)
    {
        adopt_approved_image(kube_client.clone(), &name, cluster)
            .await
            .map_err(controller_into)?;
    }

    let images: Api<ApprovedImage> = Api::default_namespaced(kube_client.clone());
    finalizer(&images, APPROVED_IMAGE_FINALIZER, image, |ev| async {
        match ev {
            Event::Apply(image) => image_add_reconcile(&ctx, &image, cluster)
                .await
                .map_err(|e| finalizer::Error::<ControllerError>::ApplyFailed(e.into())),
            Event::Cleanup(image) => image_remove_reconcile(&ctx, image, cluster)
                .await
                .map_err(|e| finalizer::Error::<ControllerError>::CleanupFailed(e.into())),
        }
    })
    .await
    .map_err(|e| anyhow!("failed to reconcile on image {name}: {e}").into())
}

async fn image_add_reconcile(
    ctx: &OperatorContext,
    image: &ApprovedImage,
    cluster: Option<TrustedExecutionCluster>,
) -> Result<Action> {
    let name = image.metadata.name.as_ref().unwrap();
    let Some(cluster) = cluster else {
        info!("No TrustedExecutionCluster found, deferring image processing for {name}");
        return Ok(Action::requeue(Duration::from_secs(5)));
    };
    // If the cluster is being deleted, defer the image processing
    if cluster.metadata.deletion_timestamp.is_some() {
        info!("TrustedExecutionCluster is being deleted, deferring image processing for {name}");
        return Ok(Action::requeue(Duration::from_secs(5)));
    }
    let image_ref: ObjectReference = image.object_ref(&());
    let (action, reason) = match handle_new_image(ctx, image).await {
        Ok(NOT_COMMITTED_REASON_COMPUTING) => {
            record_event(
                &ctx.recorder,
                &image_ref,
                EventType::Normal,
                "ComputationStarted",
                format!("PCR computation started for {name}"),
                "Computing",
                None,
            )
            .await;
            (
                Action::requeue(PCR_COMPUTING_REQUEUE),
                NOT_COMMITTED_REASON_COMPUTING,
            )
        }
        Ok(NOT_COMMITTED_REASON_FAILED) => {
            record_event(
                &ctx.recorder,
                &image_ref,
                EventType::Warning,
                "ComputationFailed",
                format!("PCR computation for {name} failed, check the compute-pcrs Job"),
                "Computing",
                None,
            )
            .await;
            (LONG_REQUEUE, NOT_COMMITTED_REASON_FAILED)
        }
        Ok(reason) => (LONG_REQUEUE, reason),
        Err(e) => {
            warn!("PCR computation for {name} failed: {e}");
            record_event(
                &ctx.recorder,
                &image_ref,
                EventType::Warning,
                "ComputationFailed",
                format!("PCR computation for {name} failed: {e}"),
                "Computing",
                None,
            )
            .await;
            let action = Action::requeue(Duration::from_secs(60));
            (action, NOT_COMMITTED_REASON_FAILED)
        }
    };
    let committed = committed_condition(reason, image.metadata.generation, &image.status);

    // Upserting the committed condition and keeping the existing conditions intact.
    let mut conditions = image.status.as_ref().and_then(|s| s.conditions.clone());
    let changed = upsert_condition(&mut conditions, committed);
    if changed {
        let images: Api<ApprovedImage> = Api::default_namespaced(ctx.client.clone());
        update_status!(
            images,
            &name,
            ApprovedImageStatus {
                conditions,
                // None fields are ommitted from patch, they are not serialized in the JSON body.
                pcrs: None,
                first_seen: None,
            }
        )
        .map_err(|e| finalizer::Error::<ControllerError>::ApplyFailed(e.into()))?;
    }
    Ok(action)
}

async fn image_remove_reconcile(
    ctx: &OperatorContext,
    image: Arc<ApprovedImage>,
    cluster: Option<TrustedExecutionCluster>,
) -> Result<Action> {
    let default = "<no name>".to_string();
    let name = image.metadata.name.as_ref().unwrap_or(&default);
    if cluster.is_none() {
        info!("No TrustedExecutionCluster found, skipping disallow_image for {name}");
        return Ok(LONG_REQUEUE);
    }
    let cluster = cluster.unwrap();
    let tec_name = cluster.metadata.name.unwrap_or("<no name>".to_string());
    if cluster.metadata.deletion_timestamp.is_some() {
        info!(
            "TrustedExecutionCluster {tec_name} is being deleted, \
             skipping disallow_image for {name}"
        );
        return Ok(LONG_REQUEUE);
    }
    disallow_image(ctx, name).await?;
    Ok(LONG_REQUEUE)
}

pub async fn launch_rv_image_controller(ctx: Arc<OperatorContext>) {
    let images: Api<ApprovedImage> = Api::default_namespaced(ctx.client.clone());
    let jobs: Api<Job> = Api::default_namespaced(ctx.client.clone());
    let wc = watcher::Config::default().labels(&format!("{KIND_LABEL_KEY}={PCR_COMMAND_NAME}"));
    tokio::spawn(
        Controller::new(images, Default::default())
            .owns(jobs, wc)
            .run(image_reconcile, controller_error_policy, ctx)
            .for_each(controller_info),
    );
}

async fn is_pending(client: &Client, resource_name: &str) -> Result<bool> {
    let pods: Api<Pod> = Api::default_namespaced(client.clone());
    let lp = ListParams::default().labels(&format!("{APPROVED_IMAGE_ANNOTATION}={resource_name}"));
    let pod_list = pods.list(&lp).await?;
    Ok(pod_list
        .iter()
        .max_by_key(|pod| pod.metadata.creation_timestamp.as_ref().map(|t| t.0))
        .and_then(|pod| pod.status.as_ref().and_then(|s| s.phase.as_ref()))
        .is_some_and(|phase| phase == "Pending"))
}

async fn failed_compute_pcrs_job(client: &Client, boot_image: &str) -> Result<Option<String>> {
    let job_name = rfc1035(boot_image, PCR_COMMAND_NAME)?;
    let jobs: Api<Job> = Api::default_namespaced(client.clone());
    let Some(job) = jobs.get_opt(&job_name).await? else {
        return Ok(None);
    };
    let failed = job
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .is_some_and(|conditions| {
            conditions
                .iter()
                .any(|c| c.type_ == "Failed" && c.status == "True")
        });
    Ok(failed.then_some(job_name))
}

pub async fn handle_new_image(
    ctx: &OperatorContext,
    image: &ApprovedImage,
) -> Result<&'static str> {
    let resource_name = image.metadata.name.as_ref().unwrap();
    let boot_image: &str = &image.spec.image;

    let is_committed = image
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .is_some_and(|cs| {
            cs.iter()
                .any(|c| c.type_ == COMMITTED_CONDITION && c.status == "True")
        });
    if is_committed
        && image
            .status
            .as_ref()
            .and_then(|s| s.pcrs.as_ref())
            .is_some()
    {
        info!("Image {boot_image} was to be allowed, but already was committed");
        // Trustee Deployment reconcile restores RVs after Trustee restarts.
        // New PCRs are pushed from the label path and job_reconcile.
        return Ok(COMMITTED_REASON);
    }

    let image_ref: oci_client::Reference = boot_image.parse()?;
    if image_ref.digest().is_none() {
        warn!(
            "Image {boot_image} did not specify a digest. \
             Only images with a digest are supported to avoid ambiguity."
        );
        return Ok(NOT_COMMITTED_REASON_NO_DIGEST);
    }
    let label = fetch_pcr_label(&image_ref).await;

    let should_compute_pcrs = match label {
        Err(ref e) => {
            warn!("Fetching PCR label for {image_ref} failed: {e}. Falling back to computation.");
            if is_pending(&ctx.client, resource_name).await? {
                return Ok(NOT_COMMITTED_REASON_PENDING);
            }
            true
        }
        Ok(None) => {
            info!("No {PCR_LABEL} label present for {image_ref}. Computing.");
            true
        }
        _ => false,
    };
    if should_compute_pcrs {
        if let Some(job_name) = failed_compute_pcrs_job(&ctx.client, boot_image).await? {
            warn!(
                "compute-pcrs Job {job_name} failed for {boot_image}. \
                 Read the cause with: kubectl logs job/{job_name}. \
                 Delete the ApprovedImage with --cascade=foreground to retry."
            );
            return Ok(NOT_COMMITTED_REASON_FAILED);
        }
        return compute_fresh_pcrs(ctx.client.clone(), image)
            .await
            .map(|_| NOT_COMMITTED_REASON_COMPUTING);
    }

    let pcrs = label.unwrap().unwrap();
    let status_pcrs = pcrs_to_status(&pcrs);

    let committed = committed_condition(COMMITTED_REASON, image.metadata.generation, &image.status);
    let conditions = Some(vec![committed]);
    let first_seen = image
        .status
        .as_ref()
        .and_then(|s| s.first_seen.clone())
        .or_else(|| Some(chrono::Utc::now().to_rfc3339()));
    let images: Api<ApprovedImage> = Api::default_namespaced(ctx.client.clone());
    let status = ApprovedImageStatus {
        conditions,
        pcrs: Some(status_pcrs),
        first_seen,
    };
    update_status!(images, resource_name, status)?;

    trustee::update_reference_values(ctx)
        .await
        .map(|_| COMMITTED_REASON)
}

pub async fn disallow_image(ctx: &OperatorContext, resource_name: &str) -> Result<()> {
    info!("Disallowing image {resource_name}, recomputing reference values");
    if let Err(e) = trustee::update_reference_values(ctx).await {
        if trustee::is_trustee_available(ctx) {
            return Err(e);
        }
        warn!("Trustee unavailable, skipping reference value sync: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::*;
    use http::{Method, Request, StatusCode};
    use k8s_openapi::api::batch::v1::JobStatus;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
    use k8s_openapi::jiff::Timestamp;
    use kube::{api::ObjectList, client::Body, core::response::StatusSummary};
    use trusted_cluster_operator_test_utils::mock_client::*;
    use trusted_cluster_operator_test_utils::{assert_kube_api_error, test_error_method};

    fn op_ctx_with_images(client: Client, images: Vec<ApprovedImage>) -> OperatorContext {
        let mut ctx = OperatorContext::new(client);
        ctx.image_store = store_with(images);
        ctx
    }

    fn dummy_job() -> Job {
        Job {
            metadata: ObjectMeta {
                name: Some("test".to_string()),
                ..Default::default()
            },
            status: Some(JobStatus {
                completion_time: Some(Time(Timestamp::now())),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_job_reconcile_success() {
        let _ = jsonwebtoken_openssl::install_default();
        let cluster = dummy_cluster_with_mock_kbs(4); // There are four reference values (AK, pcr4, pcr7, pcr14), each one creates a new POST request to Trustee.
        let clos = async |req: Request<_>, ctr| match (ctr, req.method()) {
            (0, &Method::DELETE) => Ok(serde_json::to_string(&Job::default()).unwrap()),
            (1, &Method::GET) => {
                let list = ObjectList::<ApprovedImage> {
                    items: vec![],
                    types: Default::default(),
                    metadata: Default::default(),
                };
                Ok(serde_json::to_string(&list).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };
        count_check!(2, clos, |client| {
            let mut auth = dummy_trustee_auth();
            auth.metadata.name = Some("trustee-auth".to_string());
            let mut ctx = OperatorContext::new(client);
            ctx.secret_store = store_with(vec![auth]);
            ctx.tec_store = store_with(vec![cluster.clone()]);
            let job = Arc::new(dummy_job());
            let result = job_reconcile(job, Arc::new(ctx)).await.unwrap();
            assert_eq!(result, LONG_REQUEUE);
        });
    }

    #[tokio::test]
    async fn test_job_reconcile_begun_deletion() {
        let clos = async |req: Request<_>, _| panic!("unexpected API interaction: {req:?}");
        count_check!(0, clos, |client| {
            let mut job = dummy_job();
            let status = job.status.as_mut().unwrap();
            status.completion_time = None;
            let ctx = Arc::new(OperatorContext::new(client));
            let result = job_reconcile(Arc::new(job), ctx).await;
            assert_eq!(result.unwrap(), Action::requeue(Duration::from_secs(300)));
        });
    }

    #[tokio::test]
    async fn test_compute_fresh_pcrs_success() {
        let clos = async |_, _| Ok(serde_json::to_string(&Job::default()).unwrap());
        count_check!(1, clos, |client| {
            with_related_images(async {
                assert!(compute_fresh_pcrs(client, &dummy_image()).await.is_ok());
            })
            .await;
        });
    }

    #[tokio::test]
    async fn test_compute_fresh_pcrs_error() {
        let image = dummy_image();
        let clos = async |req: Request<_>, _| match req.method() {
            &Method::POST => Err(StatusCode::INTERNAL_SERVER_ERROR),
            _ => panic!("unexpected API interaction: {req:?}"),
        };
        count_check!(1, clos, |client| {
            let err = with_related_images(async {
                compute_fresh_pcrs(client, &image).await.unwrap_err()
            })
            .await;
            let msg = "internal server error";
            assert_kube_api_error!(err, 500, "ServerTimeout", msg, Some(StatusSummary::Failure));
        });
    }

    #[tokio::test]
    async fn test_adopt_approved_image() {
        let cluster = dummy_cluster();
        let clos = async |req: Request<Body>, _| {
            assert_body_contains(req, TEST_UID).await;
            Ok(serde_json::to_string(&dummy_image()).unwrap())
        };
        count_check!(1, clos, |client| {
            assert!(adopt_approved_image(client, "test", &cluster).await.is_ok());
        });
    }

    #[tokio::test]
    async fn test_adopt_approved_image_error() {
        let cluster = dummy_cluster();
        let clos = |client| adopt_approved_image(client, "test", &cluster);
        test_error_method!(clos, Method::PATCH);
    }

    #[tokio::test]
    async fn test_adopt_approved_images() {
        let cluster = dummy_cluster();
        let mut deleted = dummy_image();
        deleted.metadata.name = Some("deleted".to_string());
        deleted.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
        let mut second = dummy_image();
        second.metadata.name = Some("second".to_string());
        let clos = async |req: Request<_>, ctr| {
            if ctr < 2 && req.method() == Method::PATCH {
                Ok(serde_json::to_string(&dummy_image()).unwrap())
            } else {
                panic!("unexpected API interaction: {req:?}, counter {ctr}")
            }
        };
        count_check!(2, clos, |client| {
            let ctx = op_ctx_with_images(client, vec![dummy_image(), deleted, second]);
            assert!(adopt_approved_images(&ctx, &cluster).await.is_ok());
        });
    }

    #[tokio::test]
    async fn test_adopt_approved_images_error() {
        let cluster = dummy_cluster();
        let clos = async |req: Request<_>, _| match req.method() {
            &Method::PATCH => Err(StatusCode::INTERNAL_SERVER_ERROR),
            _ => panic!("unexpected API interaction: {req:?}"),
        };
        count_check!(1, clos, |client| {
            let ctx = op_ctx_with_images(client, vec![dummy_image()]);
            assert!(adopt_approved_images(&ctx, &cluster).await.is_err());
        });
    }

    #[tokio::test]
    async fn test_image_remove_reconcile() {
        let _ = jsonwebtoken_openssl::install_default();
        let cluster = dummy_cluster_with_mock_kbs(4); // There are four reference values (AK, pcr4, pcr7, pcr14), each one creates a new POST request to Trustee.
        let image = Arc::new(dummy_image());
        let clos = async |req: Request<_>, ctr| match (ctr, req.method()) {
            (0, &Method::GET) => {
                let list = ObjectList::<ApprovedImage> {
                    items: vec![],
                    types: Default::default(),
                    metadata: Default::default(),
                };
                Ok(serde_json::to_string(&list).unwrap())
            }
            _ => panic!("unexpected API interaction: {req:?}, counter {ctr}"),
        };
        count_check!(1, clos, |client| {
            let mut auth = dummy_trustee_auth();
            auth.metadata.name = Some("trustee-auth".to_string());
            let mut ctx = OperatorContext::new(client);
            ctx.secret_store = store_with(vec![auth]);
            ctx.tec_store = store_with(vec![cluster.clone()]);
            assert_eq!(
                image_remove_reconcile(&ctx, image, Some(cluster.clone()))
                    .await
                    .unwrap(),
                LONG_REQUEUE
            );
        });
    }
}
