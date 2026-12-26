use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use chrono::Utc;
use mesh_protocol::{BootstrapManifest, NetworkId, SignedBootstrapManifest};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

const MAX_BOOTSTRAP_BYTES: usize = 32 * 1024;
pub const IROH_BOOTSTRAP_ALPN: &[u8] = b"mesh/bootstrap/1";

#[derive(Debug, Error)]
pub enum BootstrapError {
    #[error("protocol verification failed: {0}")]
    Protocol(#[from] mesh_protocol::ProtocolError),

    #[error("bootstrap payload too large: {0} bytes")]
    PayloadTooLarge(usize),

    #[error("bootstrap provider unavailable: {0}")]
    Unavailable(String),

    #[error("iroh bootstrap error: {0}")]
    Iroh(String),

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub enum BootstrapSource {
    /// Manual fallback TCP bootstrap endpoint (undergoes identical signature & root-fingerprint check).
    ManualEndpoint(SocketAddr),
    /// Offline signed manifest file (e.g., air-gapped or QR-transferred).
    ManifestFile(PathBuf),
    /// Iroh Endpoint ID extracted from NetworkId (only used for first-time discovery).
    IrohEndpoint([u8; 32]),
}

/// Compute the 32-byte Iroh EndpointId corresponding to a 32-byte Ed25519 secret key.
#[cfg(feature = "iroh")]
pub fn iroh_endpoint_id_from_secret(secret_bytes: [u8; 32]) -> [u8; 32] {
    let sk = iroh::SecretKey::from_bytes(&secret_bytes);
    *sk.public().as_bytes()
}

#[derive(Clone)]
pub struct BootstrapFeed(tokio::sync::watch::Sender<std::sync::Arc<[u8]>>);

impl BootstrapFeed {
    fn encode(manifest: &SignedBootstrapManifest) -> Result<std::sync::Arc<[u8]>, BootstrapError> {
        let payload =
            serde_json::to_vec(manifest).map_err(|e| BootstrapError::Serde(e.to_string()))?;
        if payload.len() > MAX_BOOTSTRAP_BYTES {
            return Err(BootstrapError::PayloadTooLarge(payload.len()));
        }
        Ok(payload.into())
    }

    pub fn new(manifest: &SignedBootstrapManifest) -> Result<Self, BootstrapError> {
        Ok(Self(tokio::sync::watch::channel(Self::encode(manifest)?).0))
    }

    pub fn publish(&self, manifest: &SignedBootstrapManifest) -> Result<(), BootstrapError> {
        self.0.send_replace(Self::encode(manifest)?);
        Ok(())
    }
}

#[cfg(feature = "iroh")]
pub async fn serve_bootstrap_iroh(
    secret_bytes: [u8; 32],
    signed_manifest: SignedBootstrapManifest,
) -> Result<([u8; 32], tokio::task::JoinHandle<()>), BootstrapError> {
    serve_live_iroh(secret_bytes, BootstrapFeed::new(&signed_manifest)?).await
}

#[cfg(feature = "iroh")]
pub async fn serve_live_iroh(
    secret_bytes: [u8; 32],
    feed: BootstrapFeed,
) -> Result<([u8; 32], tokio::task::JoinHandle<()>), BootstrapError> {
    let secret_key = iroh::SecretKey::from_bytes(&secret_bytes);
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::N0)
        .secret_key(secret_key)
        .alpns(vec![IROH_BOOTSTRAP_ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| BootstrapError::Iroh(format!("iroh endpoint bind: {e}")))?;

    let ep_id: [u8; 32] = *ep.id().as_bytes();
    // Wait briefly for relay/DNS discovery registration so peers can dial by EndpointId immediately
    let _ = tokio::time::timeout(Duration::from_secs(5), ep.online()).await;
    info!(endpoint_id = %ep.id(), "Iroh first-time bootstrap responder online");

    let handle = tokio::spawn(async move {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
        while let Some(incoming) = ep.accept().await {
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                debug!("iroh bootstrap connection limit reached; dropping incoming");
                continue;
            };
            let data = feed.0.borrow().clone();
            tokio::spawn(async move {
                let _permit = permit;
                let res = tokio::time::timeout(Duration::from_secs(10), async {
                    match incoming.await {
                        Ok(conn) => match conn.open_uni().await {
                            Ok(mut send) => {
                                let len = (data.len() as u32).to_be_bytes();
                                let _ = send.write_all(&len).await;
                                let _ = send.write_all(&data).await;
                                let _ = send.finish();
                                let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                                    .await;
                            }
                            Err(e) => debug!(error = %e, "iroh bootstrap open_uni failed"),
                        },
                        Err(e) => debug!(error = %e, "iroh bootstrap accept failed"),
                    }
                })
                .await;
                if res.is_err() {
                    debug!("iroh bootstrap responder timed out");
                }
            });
        }
    });

    Ok((ep_id, handle))
}

/// Serve a signed bootstrap manifest over a one-shot TCP listener (manual fallback).
pub async fn serve_bootstrap_tcp(
    bind_addr: SocketAddr,
    signed_manifest: SignedBootstrapManifest,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), BootstrapError> {
    serve_live_tcp(bind_addr, BootstrapFeed::new(&signed_manifest)?).await
}

pub async fn serve_live_tcp(
    bind_addr: SocketAddr,
    feed: BootstrapFeed,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), BootstrapError> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            match listener.accept().await {
                Ok((mut stream, _)) => {
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        debug!("tcp bootstrap connection limit reached; dropping incoming");
                        continue;
                    };
                    let data = feed.0.borrow().clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(Duration::from_secs(10), async {
                            let len = (data.len() as u32).to_be_bytes();
                            let _ = stream.write_all(&len).await;
                            let _ = stream.write_all(&data).await;
                            let _ = stream.shutdown().await;
                        })
                        .await;
                    });
                }
                Err(e) => {
                    debug!(error = %e, "tcp bootstrap accept error; retrying");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    Ok((local_addr, handle))
}

/// Fetch a `SignedBootstrapManifest` from the given source and verify its Ed25519 signature,
/// pinned root key fingerprint, network UUID, and validity window against `network_id`.
pub async fn fetch_and_verify_bootstrap(
    network_id: &NetworkId,
    source: BootstrapSource,
) -> Result<BootstrapManifest, BootstrapError> {
    let raw = match source {
        BootstrapSource::ManualEndpoint(addr) => {
            tokio::time::timeout(Duration::from_secs(15), async {
                let mut stream = TcpStream::connect(addr).await?;
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).await?;
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 || len > MAX_BOOTSTRAP_BYTES {
                    return Err(BootstrapError::PayloadTooLarge(len));
                }
                let mut buf = vec![0u8; len];
                stream.read_exact(&mut buf).await?;
                Ok::<Vec<u8>, BootstrapError>(buf)
            })
            .await
            .map_err(|_| {
                BootstrapError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "manual bootstrap fetch timed out",
                ))
            })??
        }
        BootstrapSource::ManifestFile(path) => tokio::fs::read(path).await?,
        BootstrapSource::IrohEndpoint(ep_id) => {
            if ep_id == [0u8; 32] {
                return Err(BootstrapError::Unavailable(
                    "NetworkId has no Iroh endpoint ID; use --bootstrap <host:port>".into(),
                ));
            }
            fetch_via_iroh(ep_id).await?
        }
    };

    let signed: SignedBootstrapManifest =
        serde_json::from_slice(&raw).map_err(|e| BootstrapError::Serde(e.to_string()))?;
    let now = Utc::now().timestamp();
    let verified = signed.verify(&network_id.key(), now)?;
    Ok(verified)
}

#[cfg(feature = "iroh")]
async fn fetch_via_iroh(ep_id: [u8; 32]) -> Result<Vec<u8>, BootstrapError> {
    let target = iroh::EndpointId::from_bytes(&ep_id)
        .map_err(|e| BootstrapError::Iroh(format!("invalid iroh endpoint id: {e}")))?;

    info!(target = %target, "discovering controller via Iroh first-time bootstrap...");
    let ep = iroh::Endpoint::bind(iroh::endpoint::presets::N0)
        .await
        .map_err(|e| BootstrapError::Iroh(format!("iroh client bind: {e}")))?;

    let res = tokio::time::timeout(Duration::from_secs(20), async {
        let conn = ep
            .connect(target, IROH_BOOTSTRAP_ALPN)
            .await
            .map_err(|e| BootstrapError::Iroh(format!("iroh connect to {target}: {e}")))?;
        let mut recv = conn
            .accept_uni()
            .await
            .map_err(|e| BootstrapError::Iroh(format!("iroh accept_uni: {e}")))?;
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| BootstrapError::Iroh(format!("iroh read len: {e}")))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_BOOTSTRAP_BYTES {
            return Err(BootstrapError::PayloadTooLarge(len));
        }
        let mut buf = vec![0u8; len];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| BootstrapError::Iroh(format!("iroh read body: {e}")))?;
        conn.close(0u32.into(), b"bootstrap-done");
        Ok(buf)
    })
    .await;

    // Immediately shut down the ephemeral Iroh endpoint — never kept alive for data plane!
    ep.close().await;

    match res {
        Ok(inner) => inner,
        Err(_) => {
            warn!(%target, "Iroh bootstrap timed out after 20s");
            Err(BootstrapError::Iroh(
                "Iroh bootstrap timed out (you can retry or pass --bootstrap <host:port>)".into(),
            ))
        }
    }
}

#[cfg(not(feature = "iroh"))]
async fn fetch_via_iroh(ep_id: [u8; 32]) -> Result<Vec<u8>, BootstrapError> {
    Err(BootstrapError::Unavailable(format!(
        "Iroh discovery for endpoint {}.. requires the 'iroh' feature; use --bootstrap <host:port>",
        hex::encode(&ep_id[..6])
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_protocol::{DeviceIdentity, RootKeyFingerprint};

    #[tokio::test]
    async fn bootstrap_manifest_verified_and_wrong_root_rejected() {
        let root = DeviceIdentity::from_secret_bytes([70u8; 32]);
        let wrong_root = DeviceIdentity::from_secret_bytes([71u8; 32]);
        let root_fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
        let net_id = NetworkId::new_random(root_fp, [0u8; 32]);
        let now = Utc::now().timestamp();

        let manifest = BootstrapManifest {
            version: 1,
            network_uuid: net_id.network_uuid,
            root_fingerprint: root_fp,
            control_urls: vec!["https://127.0.0.1:8443".into()],
            control_cert_spki_sha256: [0x42; 32],
            issued_at: now - 10,
            expires_at: now + 3600,
        };
        let signed = SignedBootstrapManifest::sign(&manifest, root.signing_key()).unwrap();
        let feed = BootstrapFeed::new(&signed).unwrap();
        let (addr, server) = serve_live_tcp("127.0.0.1:0".parse().unwrap(), feed.clone())
            .await
            .unwrap();

        let got = fetch_and_verify_bootstrap(&net_id, BootstrapSource::ManualEndpoint(addr))
            .await
            .unwrap();
        assert_eq!(got.control_urls, vec!["https://127.0.0.1:8443"]);
        let mut updated = manifest;
        updated
            .control_urls
            .insert(0, "mesh://192.0.2.1:8443".into());
        feed.publish(&SignedBootstrapManifest::sign(&updated, root.signing_key()).unwrap())
            .unwrap();
        let refreshed = fetch_and_verify_bootstrap(&net_id, BootstrapSource::ManualEndpoint(addr))
            .await
            .unwrap();
        assert_eq!(refreshed, updated);

        // Wrong NetworkId / wrong root fingerprint MUST fail verification
        let other_fp = RootKeyFingerprint::from_verifying_key(&wrong_root.verifying_key());
        let wrong_net_id = NetworkId {
            version: 1,
            network_uuid: net_id.network_uuid,
            root_fingerprint: other_fp,
            bootstrap_endpoint_id: [0u8; 32],
        };
        assert!(
            fetch_and_verify_bootstrap(&wrong_net_id, BootstrapSource::ManualEndpoint(addr))
                .await
                .is_err()
        );
        server.abort();
    }
}
