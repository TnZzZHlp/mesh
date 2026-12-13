use anyhow::{Context, Result, anyhow};
use mesh_bootstrap::{BootstrapSource, fetch_and_verify_bootstrap};
use mesh_control::ControlClient;
use mesh_protocol::{DeviceIdentity, NodeId, SignedSnapshot};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
/// Persisted per-network node state (`<state_dir>/network.json`).
/// Allows restarts without re-contacting Iroh/bootstrap and offline operation until snapshot expires.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeNetworkState {
    pub network_id: String,
    pub control_addr: SocketAddr,
    pub control_cert_spki_sha256_hex: String,
    pub virtual_ip: Option<Ipv4Addr>,
    pub leaf_cert_der_hex: Option<String>,
    pub ca_cert_der_hex: Option<String>,
    pub cached_snapshot: Option<SignedSnapshot>,
    pub max_revision: u64,
}

impl NodeNetworkState {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read state file {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(self)?;
        #[cfg(target_os = "android")]
        {
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            std::fs::File::options()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
                .write_all(json.as_bytes())?;
        }
        #[cfg(not(target_os = "android"))]
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn spki_sha256(&self) -> Result<[u8; 32]> {
        let bytes = hex::decode(&self.control_cert_spki_sha256_hex)?;
        bytes
            .try_into()
            .map_err(|_| anyhow!("invalid control_cert_spki_sha256 length"))
    }
}

#[derive(Debug, Serialize)]
pub struct JoinResult {
    pub request_id: String,
    pub node_id: NodeId,
    pub status: String,
    pub control_addr: SocketAddr,
}
/// First-time join workflow:
/// 1. Fetch & cryptographically verify `SignedBootstrapManifest` against `NetworkId` root fingerprint.
/// 2. Connect to controller over hybrid-PQ HTTPS (`X25519MLKEM768` + SPKI pin).
/// 3. Submit signed challenge-response join request.
/// 4. Persist `network.json` so bootstrap/Iroh is never needed again.
pub async fn join_network(
    identity_path: &Path,
    state_path: &Path,
    network_id_str: &str,
    bootstrap_addr: Option<SocketAddr>,
    manifest_file: Option<PathBuf>,
    nickname: Option<String>,
) -> Result<JoinResult> {
    let pem = std::fs::read_to_string(identity_path)
        .with_context(|| format!("read identity {}", identity_path.display()))?;
    let identity = DeviceIdentity::from_pkcs8_pem(&pem)?;
    let (network_id, embedded) = crate::parse_invite(network_id_str)?;
    let bootstrap_addr = bootstrap_addr.or(embedded.filter(|_| manifest_file.is_none()));

    let source = if let Some(addr) = bootstrap_addr {
        BootstrapSource::ManualEndpoint(addr)
    } else if let Some(file) = manifest_file {
        BootstrapSource::ManifestFile(file)
    } else {
        BootstrapSource::IrohEndpoint(network_id.bootstrap_endpoint_id)
    };

    let manifest = fetch_and_verify_bootstrap(&network_id, source).await?;
    let control_url = manifest
        .control_urls
        .first()
        .ok_or_else(|| anyhow!("bootstrap manifest contained no control_urls"))?;
    let control_addr = parse_control_addr(control_url)?;

    let client = ControlClient::new(control_addr, manifest.control_cert_spki_sha256)?;
    let uuid_hex = hex::encode(network_id.network_uuid);
    let rec = client.submit_join(&uuid_hex, &identity, nickname).await?;

    let state = NodeNetworkState {
        network_id: network_id.encode(),
        control_addr,
        control_cert_spki_sha256_hex: hex::encode(manifest.control_cert_spki_sha256),
        virtual_ip: None,
        leaf_cert_der_hex: None,
        ca_cert_der_hex: None,
        cached_snapshot: None,
        max_revision: 0,
    };
    state.save(state_path)?;

    Ok(JoinResult {
        request_id: rec.request_id,
        node_id: identity.node_id(),
        status: rec.status,
        control_addr,
    })
}
pub fn parse_control_addr(url: &str) -> Result<SocketAddr> {
    let stripped = url
        .strip_prefix("mesh://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host_port = stripped.split('/').next().unwrap_or(stripped);
    host_port
        .parse::<SocketAddr>()
        .with_context(|| format!("invalid control url SocketAddr '{url}'"))
}
