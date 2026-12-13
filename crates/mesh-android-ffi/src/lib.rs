mod dns;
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
    #[error("{message}")]
    Failure { message: String },
}

impl From<anyhow::Error> for MeshError {
    fn from(err: anyhow::Error) -> Self {
        Self::Failure {
            message: format!("{err:#}"),
        }
    }
}

fn runtime() -> Result<&'static Runtime, MeshError> {
    static RT: OnceLock<std::io::Result<Runtime>> = OnceLock::new();
    RT.get_or_init(Runtime::new)
        .as_ref()
        .map_err(|e| MeshError::Failure {
            message: e.to_string(),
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
