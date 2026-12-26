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
    #[serde(default)]
    pub exit_node: Option<NodeId>,
    #[serde(default)]
    pub exit_bypass: crate::ExitBypassConfig,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub local_path_overrides: std::collections::BTreeMap<String, Vec<String>>,
    pub network_id: String,
    pub control_addr: SocketAddr,
    #[serde(default)]
    pub control_alternatives: Vec<SocketAddr>,
    #[serde(default)]
    pub bootstrap_addr: Option<SocketAddr>,
    #[serde(default)]
    pub offline_manifest: bool,
    pub control_cert_spki_sha256_hex: String,
    pub virtual_ip: Option<Ipv4Addr>,
    pub leaf_cert_der_hex: Option<String>,
    pub ca_cert_der_hex: Option<String>,
    pub cached_snapshot: Option<SignedSnapshot>,
    pub max_revision: u64,
}

fn candidates(urls: &[String]) -> Vec<SocketAddr> {
    let mut addresses = Vec::new();
    for addr in urls.iter().filter_map(|url| parse_control_addr(url).ok()) {
        if addr.port() != 0
            && !addr.ip().is_unspecified()
            && !addr.ip().is_multicast()
            && !addresses.contains(&addr)
        {
            addresses.push(addr);
            if addresses.len() == 8 {
                break;
            }
        }
    }
    addresses
}

impl NodeNetworkState {
    pub fn control_client(&self) -> Result<ControlClient> {
        let pin = self.spki_sha256()?;
        let client = ControlClient::new(self.control_addr, pin)?
            .with_alternatives(&self.control_alternatives);
        if self.offline_manifest || self.control_addr.ip().is_loopback() {
            return Ok(client);
        }
        let network = mesh_protocol::NetworkId::decode(&self.network_id)?;
        let manual = self.bootstrap_addr;
        Ok(client.with_refresh(move || async move {
            let source = manual
                .map(BootstrapSource::ManualEndpoint)
                .unwrap_or(BootstrapSource::IrohEndpoint(network.bootstrap_endpoint_id));
            match fetch_and_verify_bootstrap(&network, source).await {
                Ok(manifest) if manifest.control_cert_spki_sha256 == pin => {
                    candidates(&manifest.control_urls)
                }
                Ok(_) => {
                    tracing::warn!("refusing changed controller certificate pin");
                    Vec::new()
                }
                Err(e) => {
                    tracing::warn!(error = %e, "controller rediscovery failed");
                    Vec::new()
                }
            }
        }))
    }

    pub fn remember_controller(&mut self, client: &ControlClient) {
        let mut addresses = client.addresses();
        self.control_addr = addresses.remove(0);
        self.control_alternatives = addresses;
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read state file {}", path.display()))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let nonce: u64 = rand::random();
        let tmp = path.with_extension(format!("json.tmp.{}.{nonce:016x}", std::process::id()));
        let json = serde_json::to_string_pretty(self)?;
        let write_res = (|| -> std::io::Result<()> {
            use std::io::Write;
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)?
            };
            #[cfg(not(unix))]
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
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

    let offline_manifest = manifest_file.is_some() && bootstrap_addr.is_none();
    let source = if let Some(addr) = bootstrap_addr {
        BootstrapSource::ManualEndpoint(addr)
    } else if let Some(file) = manifest_file {
        BootstrapSource::ManifestFile(file)
    } else {
        BootstrapSource::IrohEndpoint(network_id.bootstrap_endpoint_id)
    };

    let manifest = fetch_and_verify_bootstrap(&network_id, source).await?;
    let addresses = candidates(&manifest.control_urls);
    let first = *addresses
        .first()
        .context("bootstrap manifest contained no usable control address")?;
    let client =
        ControlClient::new(first, manifest.control_cert_spki_sha256)?.with_alternatives(&addresses);
    let uuid_hex = hex::encode(network_id.network_uuid);
    let rec = client.submit_join(&uuid_hex, &identity, nickname).await?;

    let mut state = NodeNetworkState {
        local_path_overrides: Default::default(),
        exit_node: None,
        exit_bypass: Default::default(),
        network_id: network_id.encode(),
        control_addr: first,
        control_alternatives: Vec::new(),
        bootstrap_addr,
        offline_manifest,
        control_cert_spki_sha256_hex: hex::encode(manifest.control_cert_spki_sha256),
        virtual_ip: None,
        leaf_cert_der_hex: None,
        ca_cert_der_hex: None,
        cached_snapshot: None,
        max_revision: 0,
    };
    state.remember_controller(&client);
    let control_addr = state.control_addr;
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
