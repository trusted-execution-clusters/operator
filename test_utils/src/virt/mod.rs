// SPDX-FileCopyrightText: Alice Frosi <afrosi@redhat.com>
// SPDX-FileCopyrightText: Jakob Naucke <jnaucke@redhat.com>
//
// SPDX-License-Identifier: MIT

pub mod azure;
pub mod kubevirt;

use anyhow::{Context, Result, anyhow};
use blockdev::{BlockDevice, BlockDevices, DeviceType};
use clevis_pin_trustee_lib::Key as ClevisKey;
use k8s_openapi::api::core::v1::Secret;
use kube::{Api, Client};
use std::{env, path::PathBuf, time::Duration};
use tokio::process::Command;

use endpoints::*;
use trusted_cluster_operator_lib::*;

use super::Poller;
use crate::{VirtProvider, get_cluster_url, get_encoded_root_pem, get_env, get_virt_provider};

#[derive(Clone)]
pub struct VmConfig {
    pub client: Client,
    pub namespace: String,
    pub vm_name: String,
    pub ssh_public_key: String,
    pub ssh_private_key: PathBuf,
    pub image: String,
    pub encoded_ca_pem: String,
}

impl VmConfig {
    fn cleanup(&self) {
        let _ = std::fs::remove_file(&self.ssh_private_key);
    }
}

pub fn generate_ssh_key_pair() -> Result<(String, PathBuf)> {
    use ssh_key::private::{KeypairData, RsaKeypair};
    use ssh_key::{LineEnding, PrivateKey};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command as StdCommand;

    let rsa_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 4096)?;
    let keypair = RsaKeypair::try_from(rsa_key)?;
    let private_key = PrivateKey::try_from(KeypairData::from(keypair))?;
    let private_key_str = private_key.to_openssh(LineEnding::LF)?.to_string();
    let public_key = private_key.public_key();
    let public_key_str = public_key.to_openssh()?;

    // Save private key to a temporary file
    let temp_dir = env::temp_dir();
    let key_path = temp_dir.join(format!("ssh_key_{}", uuid::Uuid::new_v4()));
    fs::write(&key_path, &private_key_str)?;

    // Set proper permissions (0600) for SSH key
    let mut perms = fs::metadata(&key_path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(&key_path, perms)?;

    // Add key to ssh-agent using synchronous command
    let ssh_add_output = StdCommand::new("ssh-add")
        .arg(key_path.to_str().unwrap())
        .output()?;

    if !ssh_add_output.status.success() {
        let stderr = String::from_utf8_lossy(&ssh_add_output.stderr);
        // Clean up the key file if ssh-add fails
        let _ = fs::remove_file(&key_path);
        return Err(anyhow!("Failed to add SSH key to agent: {stderr}"));
    }

    Ok((public_key_str, key_path))
}

pub async fn generate_ignition(config: &VmConfig) -> Result<serde_json::Value> {
    use ignition_config::v3_6::*;
    let client = config.client.clone();
    let ns = &config.namespace;
    let port = Some(REGISTER_SERVER_PORT);
    let register_server_url = get_cluster_url(&client, ns, REGISTER_SERVER_SERVICE, port).await?;
    let ignition = Ignition {
        version: "3.6.0".to_string(),
        config: Some(IgnitionConfig {
            merge: Some(vec![Resource {
                source: Some(format!(
                    "https://{register_server_url}/{REGISTER_SERVER_RESOURCE}"
                )),
                ..Default::default()
            }]),
            ..Default::default()
        }),
        security: Some(Security {
            tls: Some(SecurityTls {
                certificate_authorities: Some(vec![Resource {
                    source: Some(config.encoded_ca_pem.clone()),
                    ..Default::default()
                }]),
            }),
        }),
        ..Default::default()
    };

    let mut user = User::new("core".to_string());
    user.ssh_authorized_keys = Some(vec![config.ssh_public_key.clone()]);
    let mut serial_getty = Unit::new("serial-getty@ttyS0.service".to_string());
    serial_getty.dropins = Some(vec![Dropin {
        name: "autologin-core.conf".to_string(),
        contents: Some("[Service]\n# Override Execstart in main unit\nExecStart=\n# Add new Execstart with `-` prefix to ignore failure`\nExecStart=-/usr/sbin/agetty --autologin core --noclear %I $TERM\n".to_string()),
    }]);
    let mut pager = File::new("/etc/profile.d/systemd-pager.sh".to_string());
    pager.contents = Some(Resource {
        source: Some("data:,%23%20Tell%20systemd%20to%20not%20use%20a%20pager%20when%20printing%20information%0Aexport%20SYSTEMD_PAGER%3Dcat%0A".to_string()),
        compression: Some(String::new()),
        ..Default::default()
    });
    pager.mode = Some(0o644);
    let ignition_config = Config {
        ignition,
        kernel_arguments: None,
        passwd: Some(Passwd {
            users: Some(vec![user]),
            ..Default::default()
        }),
        storage: Some(Storage {
            files: Some(vec![pager]),
            ..Default::default()
        }),
        systemd: Some(Systemd {
            units: Some(vec![Unit::new("zincati.service".to_string()), serial_getty]),
        }),
    };

    let ignition_json = serde_json::to_value(&ignition_config)?;
    Ok(ignition_json)
}

pub async fn sh_exec(command: &mut Command) -> Result<String> {
    let output = command.output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("ssh command failed: {stderr}"));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub async fn create_backend(
    client: Client,
    namespace: &str,
    vm_name: &str,
) -> Result<Box<dyn VmBackend>> {
    let encoded_ca_pem = get_encoded_root_pem(client.clone(), namespace).await?;
    let provider = get_virt_provider()?;
    let (public_key, key_path) = generate_ssh_key_pair()?;
    let image = get_env("TEST_IMAGE")?;
    let config = VmConfig {
        client,
        namespace: namespace.to_string(),
        vm_name: vm_name.to_string(),
        ssh_public_key: public_key,
        ssh_private_key: key_path,
        image,
        encoded_ca_pem,
    };
    match provider {
        VirtProvider::Kubevirt => Ok(Box::new(kubevirt::KubevirtBackend(config))),
        VirtProvider::Azure => Ok(Box::new(azure::AzureBackend::new(config)?)),
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Box)]
pub trait NodeBackend: Send + Sync {
    async fn ssh_exec(&self, command: &str) -> Result<String>;

    async fn get_root_volume(&self) -> Result<String> {
        let lsblk_cmd = "lsblk -J";
        let ctx = "Failed to get block devices from VM";
        let blk_json = self.ssh_exec(lsblk_cmd).await.context(ctx)?;
        let blkdevs: BlockDevices = serde_json::from_str(&blk_json)?;
        let ctx = "No block device's child mounted at /sysroot";
        let is_root = |m: &Option<String>| m.as_deref() == Some("/sysroot");
        let has_root = |d: &BlockDevice| {
            d.mountpoints.iter().any(is_root) && d.device_type == DeviceType::Crypt
        };
        let has_root_child = |d: &&BlockDevice| d.children.iter().flatten().any(has_root);
        let dev = blkdevs.iter_all().find(has_root_child).context(ctx)?;
        Ok(dev.name.clone())
    }

    async fn get_root_key(&self, client: Client, namespace: &str) -> Result<Vec<u8>> {
        // Extract the UUID from the Clevis token in the LUKS header
        let root_volume = self.get_root_volume().await?;
        let uuid_cmd = format!(
            "sudo cryptsetup token export --token-id 0 /dev/{root_volume} | jq -r '.jwe.protected' | jose b64 dec -i-"
        );
        let ctx = "Failed to extract UUID from VM";
        let jwe_output = self.ssh_exec(&uuid_cmd).await.context(ctx)?;
        let jwe_json = serde_json::from_str::<serde_json::Value>(&jwe_output)?;
        let clevis_config = jwe_json.get("clevis").context(ctx)?;
        // TODO can revert this to simpler jq & cut once pin & paths are stabilized in all CoreOSs
        let path = if let Some(json_path) = clevis_config.get("path") {
            json_path.as_str().unwrap()
        } else if let Some(json_path) = clevis_config.get("trustee").and_then(|t| t.get("path")) {
            json_path.as_str().unwrap()
        } else {
            return Err(anyhow!("No path found in Clevis config"));
        };
        let uuid = path.split('/').rev().nth(1).unwrap_or_default();

        if uuid.is_empty() {
            return Err(anyhow!("Retrieved empty UUID from VM"));
        }

        // Use the UUID to get the secret (secrets are named with just the UUID)
        let secrets: Api<Secret> = Api::namespaced(client, namespace);
        let ctx = format!("Failed to get secret for UUID {uuid}");
        let secret = secrets.get(uuid).await.context(ctx)?;
        Ok(secret.data.unwrap().get("root").unwrap().0.clone())
    }

    async fn verify_encrypted_root(&self, encryption_key: &[u8]) -> Result<()> {
        let dev = self.get_root_volume().await?;
        let key = serde_json::from_slice::<ClevisKey>(encryption_key)?.key;
        let cmd = format!(
            "jose jwe dec \
               -k <(jose fmt -j '{{}}' -q oct -s kty -Uq $(printf {key} | jose b64 enc -I-) -s k -Uo-) \
               -i <(sudo cryptsetup token export --token-id 0 /dev/{dev} | jose fmt -j- -Og jwe -o-) \
               | sudo cryptsetup luksOpen --test-passphrase --key-file=- /dev/{dev}",
        );
        self.ssh_exec(&cmd).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
#[auto_impl::auto_impl(Box)]
pub trait VmBackend: Send + Sync + NodeBackend {
    async fn create_vm(&self) -> Result<()>;
    async fn wait_for_running(&self, timeout_secs: u64) -> Result<()>;
    async fn cleanup(&self) -> Result<()>;

    async fn get_boot_id(&self) -> Result<String> {
        let id = self.ssh_exec("cat /proc/sys/kernel/random/boot_id").await?;
        Ok(id.trim().to_string())
    }

    async fn wait_for_vm_ssh_ready(
        &self,
        timeout_secs: u64,
        prev_boot_id: Option<&str>,
    ) -> Result<()> {
        let err = format!("SSH access to VM did not become available after {timeout_secs} seconds");
        let poller = Poller::new()
            .with_timeout(Duration::from_secs(timeout_secs))
            .with_interval(Duration::from_secs(10))
            .with_error_message(err);

        let check_fn = || async move {
            let cat = self.ssh_exec("cat /proc/sys/kernel/random/boot_id").await;
            let boot_id = cat.map_err(|e| anyhow!("SSH not available yet: {e}"))?;
            if let Some(prev) = prev_boot_id
                && boot_id.trim() == prev
            {
                return Err(anyhow!("VM has not rebooted yet (boot ID unchanged)"));
            }
            Ok(())
        };
        poller.poll_async(check_fn).await
    }
}
