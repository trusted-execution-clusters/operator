// SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
// SPDX-FileCopyrightText: Jakob Naucke <jnaucke@redhat.com>
//
// SPDX-License-Identifier: MIT

use anyhow::{Result, anyhow, bail};
use chrono::Utc;
use clap::Parser;
use compute_pcrs_lib::{rootfs::RootFSTree, *};
use kube::{Api, Client};
use std::{fs::File, fs::read_dir, io::Read, path::Path};

use trusted_cluster_operator_lib::{conditions::COMMITTED_REASON, reference_values::*, *};

const MOK_VARIABLES_DIR: &str = "/reference-values/mok-variables";

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// ApprovedImage resource name
    #[arg(short, long)]
    resource_name: String,
    /// Image reference
    #[arg(short, long)]
    image: String,
}

fn available_mok_variables() -> String {
    let Ok(entries) = read_dir(MOK_VARIABLES_DIR) else {
        return "unreadable".to_string();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let rootfs_tree = RootFSTree::new(IMAGE_VOLUME_MOUNTPOINT)?;
    let mut os_release_file = File::open(format!("{IMAGE_VOLUME_MOUNTPOINT}/etc/os-release"))?;
    let mut os_release_content = String::new();
    os_release_file.read_to_string(&mut os_release_content)?;
    let get_val = |key: &str| {
        os_release_content
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim_matches('"'))
            .ok_or(anyhow!("/etc/os-release missed key: {key}"))
    };
    let os_id = get_val("ID")?;
    let os_version_id = get_val("VERSION_ID")?;

    let mokvars = format!("{MOK_VARIABLES_DIR}/{os_id}-{os_version_id}");
    if !Path::new(&mokvars).exists() {
        bail!(
            "The OS version {os_id}-{os_version_id} is not supported. \
             This build supports: {}. \
             Use a compatible OS image ",
            available_mok_variables()
        );
    }

    let pcrs = vec![
        compute_pcr4(rootfs_tree.vmlinuz(), rootfs_tree.esp(), false, true),
        // TODO: compute pcr7 when platform EFI vars can be elucidated
        compute_pcr14(&mokvars),
    ];

    let status_pcrs = pcrs_to_status(&pcrs);

    let client = Client::try_default().await?;
    let approved_images: Api<ApprovedImage> = Api::default_namespaced(client);
    let image = approved_images.get(&args.resource_name).await?;
    let committed = committed_condition(COMMITTED_REASON, image.metadata.generation, &None);
    let conditions = Some(vec![committed]);
    // Not used anywhere yet.
    let first_seen = image
        .status
        .as_ref()
        .and_then(|s| s.first_seen.clone())
        .or_else(|| Some(Utc::now().to_rfc3339()));
    let status = ApprovedImageStatus {
        conditions,
        pcrs: Some(status_pcrs),
        first_seen,
    };
    update_status!(approved_images, &args.resource_name, status)?;
    Ok(())
}
