mod dns;
#[derive(uniffi::Record)]
pub struct AvailableUpdate {
    pub version: String,
    pub notes: String,
}
#[uniffi::export]
pub fn check_update_available(
    node_id: String,
    state_path: String,
    current_version: String,
) -> Result<Option<AvailableUpdate>, MeshError> {
    let rt = runtime()?;
    Ok(rt.block_on(async move {
        let node_id = node_id.parse::<mesh_protocol::NodeId>()?;
        let s = mesh_node::NodeNetworkState::load(std::path::Path::new(&state_path))?;
        let n = mesh_protocol::NetworkId::decode(&s.network_id)?;
        let pem = std::fs::read_to_string(
            std::path::Path::new(&state_path).with_file_name("identity.pem"),
        )?;
        let id = mesh_protocol::DeviceIdentity::from_pkcs8_pem(&pem)?;
        anyhow::ensure!(id.node_id() == node_id, "identity mismatch");
        let target = "android-arm64-v8a";
        let Some(d) = s
            .control_client()?
            .get_upgrade_directive(&n.key().uuid_hex(), &id, &current_version, target)
            .await?
        else {
            return Ok::<_, anyhow::Error>(None);
        };
        let root = s
            .cached_snapshot
            .ok_or_else(|| anyhow::anyhow!("no trusted snapshot"))?
            .delegation
            .root_pubkey;
        let m = d.manifest.verify_root(root, n.root_fingerprint, 1)?;
        Ok(
            (m.version != current_version && m.artifacts.iter().any(|a| a.target == target))
                .then_some(AvailableUpdate {
                    version: m.version,
                    notes: m.notes,
                }),
        )
    })?)
}
mod join;
#[cfg(all(unix, test))]
mod tests;
#[cfg(unix)]
mod tunnel;

pub use join::*;
#[cfg(unix)]
pub use tunnel::*;

use std::sync::OnceLock;
use tokio::runtime::Runtime;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MeshError {
    #[error("{detail}")]
    Failure { detail: String },
}

impl From<anyhow::Error> for MeshError {
    fn from(err: anyhow::Error) -> Self {
        Self::Failure {
            detail: format!("{err:#}"),
        }
    }
}

fn runtime() -> Result<&'static Runtime, MeshError> {
    static RT: OnceLock<std::io::Result<Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("mesh-rt")
            .enable_all()
            .build()
    })
    .as_ref()
    .map_err(|e| MeshError::Failure {
        detail: e.to_string(),
    })
}

fn validate_paths(identity: &str, state: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !identity.trim().is_empty() && !state.trim().is_empty() && identity != state,
        "distinct identity and state paths required"
    );
    Ok(())
}

#[uniffi::export]
pub fn generate_identity_pem() -> Result<String, MeshError> {
    Ok(mesh_protocol::DeviceIdentity::generate()
        .to_pkcs8_pem()
        .map_err(anyhow::Error::from)?)
}
