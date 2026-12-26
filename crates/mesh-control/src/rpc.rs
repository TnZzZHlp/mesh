use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mesh_protocol::cbor::{from_cbor, to_deterministic_cbor};
use mesh_protocol::{
    DeviceIdentity, EndpointCandidate, NodeId, SignedSnapshot, snapshot::JOIN_REQUEST_DOMAIN,
};
use mesh_transport::{
    MemberCertBundle, TransportError, build_control_client_config_pinned, create_member_csr_pem,
};
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info};

use crate::error::ControlError;
use crate::store::{ControlStore, JoinRequestRecord};

/// Maximum binary CBOR RPC frame size (256 KiB). Checked strictly BEFORE allocation.
use mesh_protocol::{LinkMetric, NodeLinkReport};
const MAX_RPC_FRAME_BYTES: usize = 256 * 1024;
const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_RPC_CONCURRENT_CONNS: usize = 128;
const RPC_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const RPC_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
pub(crate) const RPC_AUTH_DOMAIN: &[u8] = b"mesh-rpc-auth-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcAuth {
    pub node_id: NodeId,
    pub timestamp: i64,
    #[serde(default)]
    pub nonce: u64,
    pub signature: Vec<u8>,
}

impl ControlRpcRequest {
    /// Strict allowlist of pure read-only RPCs that are safe to silently retry on a stale pooled
    /// connection. All mutations and challenge-allocating calls are excluded.
    fn is_idempotent(&self) -> bool {
        matches!(
            self,
            Self::GetSnapshot { .. }
                | Self::GetEndpoints { .. }
                | Self::GetTopology { .. }
                | Self::GetUpgradeDirective { .. }
                | Self::FetchReleaseChunk { .. }
        )
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpcRequest {
    ReportUpgradeStatus {
        network_uuid: String,
        status: mesh_protocol::NodeUpgradeStatus,
        signature: Vec<u8>,
    },
    GetUpgradeDirective {
        network_uuid: String,
        node_id: NodeId,
        current_version: String,
        target: String,
        timestamp: i64,
        signature: Vec<u8>,
    },
    FetchReleaseChunk {
        network_uuid: String,
        version: String,
        target: String,
        offset: u64,
        len: u32,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
    ReportLinks {
        network_uuid: String,
        node_id: NodeId,
        allow_relay: bool,
        #[serde(default)]
        relay_up_mbps: Option<f32>,
        #[serde(default)]
        relay_down_mbps: Option<f32>,
        #[serde(default)]
        supports_forward_v2: bool,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
    GetTopology {
        network_uuid: String,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
    RequestChallenge {
        network_uuid: String,
    },
    SubmitJoin {
        network_uuid: String,
        ed25519_pubkey: [u8; 32],
        challenge_hex: String,
        signature: Vec<u8>,
        nickname: Option<String>,
    },
    CredentialsRenew {
        network_uuid: String,
        node_id: NodeId,
        csr_pem: String,
        timestamp: i64,
        signature: Vec<u8>,
    },
    GetSnapshot {
        network_uuid: String,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
    PutEndpoints {
        network_uuid: String,
        node_id: NodeId,
        candidates: Vec<EndpointCandidate>,
        ttl_secs: u32,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
    GetEndpoints {
        network_uuid: String,
        #[serde(default)]
        auth: Option<RpcAuth>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpcResponse {
    UpgradeDirective(Option<mesh_protocol::UpgradeDirective>),
    ReleaseChunk {
        #[serde(with = "chunk_bytes")]
        data: Vec<u8>,
        total_size: u64,
    },
    Topology(Vec<NodeLinkReport>),
    Challenge {
        challenge_hex: String,
    },
    JoinRecord(JoinRequestRecord),
    Credentials {
        leaf_cert_der: Vec<u8>,
        ca_cert_der: Vec<u8>,
        virtual_ip: Ipv4Addr,
    },
    Snapshot(SignedSnapshot),
    Ok,
    Endpoints(Vec<(NodeId, Vec<EndpointCandidate>)>),
    Error {
        code: u16,
        message: String,
    },
}

mod chunk_bytes {
    use serde::{Deserializer, Serializer, de::Visitor};
    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(data)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct Chunk;
        impl<'de> Visitor<'de> for Chunk {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("release bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v.len() > mesh_protocol::CHUNK_LIMIT as usize {
                    return Err(E::custom("oversized chunk"));
                }
                Ok(v.to_vec())
            }
        }
        d.deserialize_byte_buf(Chunk)
    }
}
#[test]
fn full_release_chunk_wire_roundtrip() {
    let data = vec![0xab; mesh_protocol::CHUNK_LIMIT as usize];
    let encoded = to_deterministic_cbor(&ControlRpcResponse::ReleaseChunk {
        data: data.clone(),
        total_size: data.len() as u64,
    })
    .unwrap();
    assert!(encoded.len() <= MAX_RPC_RESPONSE_BYTES);
    let ControlRpcResponse::ReleaseChunk { data: decoded, .. } = from_cbor(&encoded).unwrap()
    else {
        panic!("missing chunk")
    };
    assert_eq!(decoded, data);
}
/// Serve the control plane directly over TLS 1.3 + X25519MLKEM768 (ALPN `mesh-control/1`)
/// using length-prefixed deterministic CBOR frames — zero HTTP/JSON overhead.
pub async fn serve_control_rpc(
    bind_addr: SocketAddr,
    server_tls: Arc<ServerConfig>,
    store: ControlStore,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), ControlError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
    let acceptor = TlsAcceptor::from(server_tls);

    let handle = tokio::spawn(async move {
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_RPC_CONCURRENT_CONNS));
        loop {
            match listener.accept().await {
                Ok((stream, remote)) => {
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        debug!(%remote, "rejected control rpc connection: concurrency limit reached");
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let acc = acceptor.clone();
                    let st = store.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut tls =
                            match tokio::time::timeout(RPC_HANDSHAKE_TIMEOUT, acc.accept(stream))
                                .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(e)) => {
                                    debug!(%remote, error = %e, "control rpc tls handshake failed");
                                    return;
                                }
                                Err(_) => {
                                    debug!(%remote, "control rpc tls handshake timed out");
                                    return;
                                }
                            };
                        // Serve multiple sequential RPC frames on the same TLS connection
                        loop {
                            let mut len_buf = [0u8; 4];
                            match tokio::time::timeout(RPC_IO_TIMEOUT, tls.read_exact(&mut len_buf))
                                .await
                            {
                                Ok(Ok(_)) => {}
                                _ => break,
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            if len == 0 || len > MAX_RPC_FRAME_BYTES {
                                debug!(%remote, len, "rejected oversized/empty control rpc frame");
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            match tokio::time::timeout(RPC_IO_TIMEOUT, tls.read_exact(&mut buf))
                                .await
                            {
                                Ok(Ok(_)) => {}
                                _ => break,
                            }
                            let resp = match from_cbor::<ControlRpcRequest>(&buf) {
                                Ok(req) => {
                                    let st_blocking = st.clone();
                                    match tokio::task::spawn_blocking(move || {
                                        dispatch_rpc(&st_blocking, req)
                                    })
                                    .await
                                    {
                                        Ok(r) => r,
                                        Err(_) => ControlRpcResponse::Error {
                                            code: 500,
                                            message: "internal RPC worker failure".into(),
                                        },
                                    }
                                }
                                Err(e) => ControlRpcResponse::Error {
                                    code: 400,
                                    message: format!("invalid CBOR RPC request: {e}"),
                                },
                            };
                            let encoded = match to_deterministic_cbor(&resp) {
                                Ok(b) if b.len() <= MAX_RPC_RESPONSE_BYTES => b,
                                _ => break,
                            };
                            let write_res = tokio::time::timeout(RPC_IO_TIMEOUT, async {
                                tls.write_all(&(encoded.len() as u32).to_be_bytes()).await?;
                                tls.write_all(&encoded).await?;
                                tls.flush().await
                            })
                            .await;
                            if !matches!(write_res, Ok(Ok(()))) {
                                break;
                            }
                        }
                    });
                }
                Err(e) => {
                    debug!(error = %e, "control rpc accept error; retrying");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    });

    info!(
        %local_addr,
        "control plane binary CBOR RPC listening (TLS 1.3 + X25519MLKEM768, ALPN mesh-control/1)"
    );
    Ok((local_addr, handle))
}

fn map_err(e: ControlError) -> ControlRpcResponse {
    let code = match &e {
        ControlError::NetworkNotFound(_) | ControlError::MemberNotFound(_) => 404,
        ControlError::Unauthorized(_) => 403,
        ControlError::MemberRevoked(_) => 410,
        ControlError::Conflict(_) => 409,
        ControlError::BadRequest(_) | ControlError::Protocol(_) => 400,
        _ => 500,
    };
    ControlRpcResponse::Error {
        code,
        message: e.to_string(),
    }
}

fn extract_rpc_auth<'a, T: Serialize>(
    network_uuid: &str,
    auth: Option<&'a RpcAuth>,
    expected_node: Option<NodeId>,
    payload: &T,
) -> Result<(&'a RpcAuth, Vec<u8>), ControlError> {
    let Some(auth) = auth else {
        return Err(ControlError::Unauthorized(
            "missing RPC authentication (upgrade node binary to a version supporting signed control RPCs)".into(),
        ));
    };
    if let Some(expected) = expected_node
        && auth.node_id != expected
    {
        return Err(ControlError::Unauthorized(
            "RPC signer does not match target node_id".into(),
        ));
    }
    let bytes = to_deterministic_cbor(&(
        network_uuid,
        auth.node_id,
        auth.timestamp,
        auth.nonce,
        payload,
    ))?;
    Ok((auth, bytes))
}

fn verify_rpc_auth<T: Serialize>(
    store: &ControlStore,
    network_uuid: &str,
    auth: Option<&RpcAuth>,
    expected_node: Option<NodeId>,
    op: &'static str,
    is_mutation: bool,
    payload: &T,
) -> Result<(), ControlError> {
    let (auth, bytes) = extract_rpc_auth(network_uuid, auth, expected_node, payload)?;
    store.verify_active_member_rpc_auth(
        network_uuid,
        &auth.node_id,
        auth.timestamp,
        auth.nonce,
        op,
        is_mutation,
        &auth.signature,
        &bytes,
    )
}

fn dispatch_rpc(store: &ControlStore, req: ControlRpcRequest) -> ControlRpcResponse {
    match req {
        ControlRpcRequest::ReportUpgradeStatus {
            network_uuid,
            status,
            signature,
        } => store
            .report_upgrade_status(&network_uuid, status, signature)
            .map(|_| ControlRpcResponse::Ok)
            .unwrap_or_else(map_err),
        ControlRpcRequest::GetUpgradeDirective {
            network_uuid,
            node_id,
            current_version,
            target,
            timestamp,
            signature,
        } => store
            .upgrade_directive(
                &network_uuid,
                node_id,
                &current_version,
                &target,
                timestamp,
                signature,
            )
            .map(ControlRpcResponse::UpgradeDirective)
            .unwrap_or_else(map_err),
        ControlRpcRequest::FetchReleaseChunk {
            network_uuid,
            version,
            target,
            offset,
            len,
            auth,
        } => {
            if let Err(e) = verify_rpc_auth(
                store,
                &network_uuid,
                auth.as_ref(),
                None,
                "fetch_release_chunk",
                false,
                &("fetch_release_chunk", &version, &target, offset, len),
            ) {
                return map_err(e);
            }
            store
                .fetch_release_chunk(&network_uuid, &version, &target, offset, len)
                .map(|(data, total_size)| ControlRpcResponse::ReleaseChunk { data, total_size })
                .unwrap_or_else(map_err)
        }
        ControlRpcRequest::ReportLinks {
            network_uuid,
            node_id,
            allow_relay,
            relay_up_mbps,
            relay_down_mbps,
            supports_forward_v2,
            links,
            ttl_secs,
            auth,
        } => {
            let (auth, bytes) = match extract_rpc_auth(
                &network_uuid,
                auth.as_ref(),
                Some(node_id),
                &(
                    "report_links",
                    allow_relay,
                    relay_up_mbps,
                    relay_down_mbps,
                    supports_forward_v2,
                    &links,
                    ttl_secs,
                ),
            ) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            store
                .report_links_with_caps_authed(
                    &network_uuid,
                    node_id,
                    auth.timestamp,
                    auth.nonce,
                    &auth.signature,
                    &bytes,
                    allow_relay,
                    relay_up_mbps,
                    relay_down_mbps,
                    supports_forward_v2,
                    links,
                    ttl_secs,
                )
                .map(|_| ControlRpcResponse::Ok)
                .unwrap_or_else(map_err)
        }
        ControlRpcRequest::GetTopology { network_uuid, auth } => {
            if let Err(e) = verify_rpc_auth(
                store,
                &network_uuid,
                auth.as_ref(),
                None,
                "get_topology",
                false,
                &"get_topology",
            ) {
                return map_err(e);
            }
            store
                .get_topology(&network_uuid)
                .map(ControlRpcResponse::Topology)
                .unwrap_or_else(map_err)
        }
        ControlRpcRequest::RequestChallenge { network_uuid } => {
            match store.issue_challenge(&network_uuid) {
                Ok(challenge_hex) => ControlRpcResponse::Challenge { challenge_hex },
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::SubmitJoin {
            network_uuid,
            ed25519_pubkey,
            challenge_hex,
            signature,
            nickname,
        } => {
            let Ok(sig): Result<[u8; 64], _> = signature.try_into() else {
                return ControlRpcResponse::Error {
                    code: 400,
                    message: "signature must be 64 bytes".into(),
                };
            };
            match store.submit_join_request(
                &network_uuid,
                ed25519_pubkey,
                &challenge_hex,
                sig,
                nickname,
            ) {
                Ok(rec) => ControlRpcResponse::JoinRecord(rec),
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::CredentialsRenew {
            network_uuid,
            node_id,
            csr_pem,
            timestamp,
            signature,
        } => {
            let Ok(sig): Result<[u8; 64], _> = signature.try_into() else {
                return ControlRpcResponse::Error {
                    code: 400,
                    message: "signature must be 64 bytes".into(),
                };
            };
            match store.sign_member_csr_if_active(&network_uuid, &node_id, &csr_pem, timestamp, sig)
            {
                Ok((leaf_cert_der, ca_cert_der, virtual_ip)) => ControlRpcResponse::Credentials {
                    leaf_cert_der,
                    ca_cert_der,
                    virtual_ip,
                },
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::GetSnapshot { network_uuid, auth } => {
            if let Err(e) = verify_rpc_auth(
                store,
                &network_uuid,
                auth.as_ref(),
                None,
                "get_snapshot",
                false,
                &"get_snapshot",
            ) {
                return map_err(e);
            }
            match store.build_signed_snapshot(&network_uuid) {
                Ok(snap) => ControlRpcResponse::Snapshot(snap),
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::PutEndpoints {
            network_uuid,
            node_id,
            candidates,
            ttl_secs,
            auth,
        } => {
            let (auth, bytes) = match extract_rpc_auth(
                &network_uuid,
                auth.as_ref(),
                Some(node_id),
                &("put_endpoints", &candidates, ttl_secs),
            ) {
                Ok(v) => v,
                Err(e) => return map_err(e),
            };
            match store.put_candidates_authed(
                &network_uuid,
                &node_id,
                auth.timestamp,
                auth.nonce,
                &auth.signature,
                &bytes,
                candidates,
                ttl_secs,
            ) {
                Ok(()) => ControlRpcResponse::Ok,
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::GetEndpoints { network_uuid, auth } => {
            if let Err(e) = verify_rpc_auth(
                store,
                &network_uuid,
                auth.as_ref(),
                None,
                "get_endpoints",
                false,
                &"get_endpoints",
            ) {
                return map_err(e);
            }
            match store.get_candidates(&network_uuid) {
                Ok(list) => ControlRpcResponse::Endpoints(list),
                Err(e) => map_err(e),
            }
        }
    }
}

/// Binary CBOR-over-TLS control-plane client pinned to the controller's SPKI SHA-256
/// from `BootstrapManifest` (TLS 1.3 + X25519MLKEM768, ALPN `mesh-control/1`).
#[derive(Clone)]
pub struct ControlClient {
    dialer: Arc<crate::dial::Dialer>,
    spki_sha256: [u8; 32],
    connector: TlsConnector,
    identity: Option<Arc<DeviceIdentity>>,
    next_nonce: Arc<std::sync::atomic::AtomicU64>,
    conn: Arc<tokio::sync::Mutex<Option<tokio_rustls::client::TlsStream<TcpStream>>>>,
}

impl ControlClient {
    fn next_monotonic_nonce(&self) -> u64 {
        let now_us = (chrono::Utc::now().timestamp_micros().max(1)) as u64;
        let mut cur = self.next_nonce.load(std::sync::atomic::Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(1).max(now_us);
            match self.next_nonce.compare_exchange_weak(
                cur,
                next,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => cur = actual,
            }
        }
    }

    fn sign_auth<T: Serialize>(
        &self,
        network_uuid: &str,
        payload: &T,
    ) -> Result<Option<RpcAuth>, ControlError> {
        let Some(ref id) = self.identity else {
            return Ok(None);
        };
        let node_id = id.node_id();
        let timestamp = chrono::Utc::now().timestamp();
        let nonce = self.next_monotonic_nonce();
        let bytes = to_deterministic_cbor(&(network_uuid, node_id, timestamp, nonce, payload))?;
        let signature = id.sign_domain(RPC_AUTH_DOMAIN, &bytes).to_vec();
        Ok(Some(RpcAuth {
            node_id,
            timestamp,
            nonce,
            signature,
        }))
    }

    pub fn with_identity(mut self, identity: Arc<DeviceIdentity>) -> Self {
        self.identity = Some(identity);
        self
    }
    pub async fn report_upgrade_status(
        &self,
        n: &str,
        id: &mesh_protocol::DeviceIdentity,
        mut status: mesh_protocol::NodeUpgradeStatus,
    ) -> Result<(), ControlError> {
        status.updated_at = chrono::Utc::now().timestamp_millis().max(status.updated_at);
        let signature = mesh_protocol::sign_with_domain(
            id.signing_key(),
            b"mesh-upgrade-report-v1",
            &mesh_protocol::cbor::to_deterministic_cbor(&(n, &status))?,
        )
        .to_vec();
        match self
            .call(&ControlRpcRequest::ReportUpgradeStatus {
                network_uuid: n.into(),
                status,
                signature,
            })
            .await?
        {
            ControlRpcResponse::Ok => Ok(()),
            _ => Err(ControlError::BadRequest("invalid status response".into())),
        }
    }
    pub async fn get_upgrade_directive(
        &self,
        n: &str,
        id: &mesh_protocol::DeviceIdentity,
        current: &str,
        target: &str,
    ) -> Result<Option<mesh_protocol::UpgradeDirective>, ControlError> {
        let node_id = id.node_id();
        let timestamp = chrono::Utc::now().timestamp();
        let signature = mesh_protocol::sign_with_domain(
            id.signing_key(),
            b"mesh-upgrade-directive-v1",
            &mesh_protocol::cbor::to_deterministic_cbor(&(n, node_id, current, target, timestamp))?,
        )
        .to_vec();
        match self
            .call(&ControlRpcRequest::GetUpgradeDirective {
                timestamp,
                signature,
                network_uuid: n.into(),
                node_id,
                current_version: current.into(),
                target: target.into(),
            })
            .await?
        {
            ControlRpcResponse::UpgradeDirective(d) => Ok(d),
            _ => Err(ControlError::BadRequest("invalid directive".into())),
        }
    }
    pub async fn fetch_release_chunk(
        &self,
        n: &str,
        v: &str,
        t: &str,
        offset: u64,
        len: u32,
    ) -> Result<(Vec<u8>, u64), ControlError> {
        match self
            .call_with(|| {
                Ok(ControlRpcRequest::FetchReleaseChunk {
                    network_uuid: n.into(),
                    version: v.into(),
                    target: t.into(),
                    offset,
                    len,
                    auth: self.sign_auth(n, &("fetch_release_chunk", v, t, offset, len))?,
                })
            })
            .await?
        {
            ControlRpcResponse::ReleaseChunk { data, total_size } => Ok((data, total_size)),
            _ => Err(ControlError::BadRequest("invalid chunk".into())),
        }
    }
    pub async fn report_links(
        &self,
        uuid: &str,
        node_id: NodeId,
        allow_relay: bool,
        relay_up_mbps: Option<f32>,
        relay_down_mbps: Option<f32>,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        match self
            .call_with(|| {
                let auth = self.sign_auth(
                    uuid,
                    &(
                        "report_links",
                        allow_relay,
                        relay_up_mbps,
                        relay_down_mbps,
                        true,
                        &links,
                        ttl_secs,
                    ),
                )?;
                Ok(ControlRpcRequest::ReportLinks {
                    network_uuid: uuid.into(),
                    node_id,
                    allow_relay,
                    relay_up_mbps,
                    relay_down_mbps,
                    supports_forward_v2: true,
                    links: links.clone(),
                    ttl_secs,
                    auth,
                })
            })
            .await?
        {
            ControlRpcResponse::Ok => Ok(()),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn get_topology(&self, uuid: &str) -> Result<Vec<NodeLinkReport>, ControlError> {
        match self
            .call_with(|| {
                Ok(ControlRpcRequest::GetTopology {
                    network_uuid: uuid.into(),
                    auth: self.sign_auth(uuid, &"get_topology")?,
                })
            })
            .await?
        {
            ControlRpcResponse::Topology(reports) => Ok(reports),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub fn new(server_addr: SocketAddr, spki_sha256: [u8; 32]) -> Result<Self, ControlError> {
        let tls_cfg = build_control_client_config_pinned(spki_sha256)?;
        Ok(Self {
            dialer: crate::dial::Dialer::new(server_addr, &[], None),
            spki_sha256,
            connector: TlsConnector::from(tls_cfg),
            identity: None,
            next_nonce: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            conn: Arc::new(tokio::sync::Mutex::new(None)),
        })
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.dialer.addresses()[0]
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.dialer.addresses()
    }

    pub fn with_alternatives(mut self, addresses: &[SocketAddr]) -> Self {
        self.dialer = crate::dial::Dialer::new(self.server_addr(), addresses, None);
        self.conn = Arc::new(tokio::sync::Mutex::new(None));
        self
    }

    pub fn with_refresh<F, Fut>(mut self, refresh: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Vec<SocketAddr>> + Send + 'static,
    {
        self.dialer = crate::dial::Dialer::new(
            self.server_addr(),
            &self.addresses(),
            Some(Box::new(move || Box::pin(refresh()))),
        );
        self.conn = Arc::new(tokio::sync::Mutex::new(None));
        self
    }

    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }

    async fn call(&self, req: &ControlRpcRequest) -> Result<ControlRpcResponse, ControlError> {
        let body = to_deterministic_cbor(req)?;
        if body.len() > MAX_RPC_FRAME_BYTES {
            return Err(ControlError::BadRequest("RPC request too large".into()));
        }
        // Non-idempotent requests (e.g. SubmitJoin consuming a single-use challenge) MUST NOT
        // silently retry on a stale pooled socket; use a fresh connection directly.
        if !req.is_idempotent() {
            let mut tls = self.dialer.connect(&self.connector).await?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.exchange_encoded(&body, &mut tls),
            )
            .await
            .map_err(|_| {
                ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
            })??;
            *self.conn.lock().await = Some(tls);
            return self.unwrap_response(resp);
        }
        let cached = self.conn.lock().await.take();
        if let Some(mut tls) = cached {
            match tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.exchange_encoded(&body, &mut tls),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    *self.conn.lock().await = Some(tls);
                    return self.unwrap_response(resp);
                }
                Ok(Err(ControlError::Transport(_))) | Err(_) => {}
                Ok(Err(e)) => return Err(e),
            }
        }
        let mut tls = self.dialer.connect(&self.connector).await?;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.exchange_encoded(&body, &mut tls),
        )
        .await
        .map_err(|_| {
            ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
        })??;
        *self.conn.lock().await = Some(tls);
        self.unwrap_response(resp)
    }

    async fn call_with<F>(&self, mut build: F) -> Result<ControlRpcResponse, ControlError>
    where
        F: FnMut() -> Result<ControlRpcRequest, ControlError>,
    {
        let first_req = build()?;
        let idempotent = first_req.is_idempotent();
        let first_body = to_deterministic_cbor(&first_req)?;
        if first_body.len() > MAX_RPC_FRAME_BYTES {
            return Err(ControlError::BadRequest("RPC request too large".into()));
        }
        // Non-idempotent mutations (e.g. PutEndpoints, ReportLinks) MUST NOT silently retry on a
        // stale pooled socket; send once over a fresh connection directly.
        if !idempotent {
            let mut tls = self.dialer.connect(&self.connector).await?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.exchange_encoded(&first_body, &mut tls),
            )
            .await
            .map_err(|_| {
                ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
            })??;
            *self.conn.lock().await = Some(tls);
            return self.unwrap_response(resp);
        }
        let cached = self.conn.lock().await.take();
        if let Some(mut tls) = cached {
            match tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.exchange_encoded(&first_body, &mut tls),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    *self.conn.lock().await = Some(tls);
                    return self.unwrap_response(resp);
                }
                Ok(Err(ControlError::Transport(_))) | Err(_) => {
                    // Pure read-only RPC: re-sign with a fresh monotonic nonce on retry.
                }
                Ok(Err(e)) => return Err(e),
            }
            let retry_req = build()?;
            let retry_body = to_deterministic_cbor(&retry_req)?;
            if retry_body.len() > MAX_RPC_FRAME_BYTES {
                return Err(ControlError::BadRequest("RPC request too large".into()));
            }
            let mut tls = self.dialer.connect(&self.connector).await?;
            let resp = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.exchange_encoded(&retry_body, &mut tls),
            )
            .await
            .map_err(|_| {
                ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
            })??;
            *self.conn.lock().await = Some(tls);
            return self.unwrap_response(resp);
        }

        let mut tls = self.dialer.connect(&self.connector).await?;
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.exchange_encoded(&first_body, &mut tls),
        )
        .await
        .map_err(|_| {
            ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
        })??;
        *self.conn.lock().await = Some(tls);
        self.unwrap_response(resp)
    }

    async fn exchange_encoded(
        &self,
        body: &[u8],
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    ) -> Result<ControlRpcResponse, ControlError> {
        tls.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
        tls.write_all(body)
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
        tls.flush()
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;

        let mut len_buf = [0u8; 4];
        tls.read_exact(&mut len_buf)
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        if resp_len == 0 || resp_len > MAX_RPC_RESPONSE_BYTES {
            return Err(ControlError::BadRequest(format!(
                "invalid RPC response length {resp_len}"
            )));
        }
        let mut resp_buf = vec![0u8; resp_len];
        tls.read_exact(&mut resp_buf)
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;

        Ok(from_cbor(&resp_buf)?)
    }

    fn unwrap_response(&self, resp: ControlRpcResponse) -> Result<ControlRpcResponse, ControlError> {
        if let ControlRpcResponse::Error { code, message } = resp {
            return match code {
                403 => Err(ControlError::Unauthorized(message)),
                404 => Err(ControlError::NetworkNotFound(message)),
                409 => Err(ControlError::Conflict(message)),
                410 => Err(ControlError::MemberRevoked(message)),
                _ => Err(ControlError::BadRequest(format!("RPC {code}: {message}"))),
            };
        }
        Ok(resp)
    }

    pub async fn request_challenge(&self, network_uuid_hex: &str) -> Result<String, ControlError> {
        match self
            .call(&ControlRpcRequest::RequestChallenge {
                network_uuid: network_uuid_hex.to_string(),
            })
            .await?
        {
            ControlRpcResponse::Challenge { challenge_hex } => Ok(challenge_hex),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn submit_join(
        &self,
        network_uuid_hex: &str,
        identity: &DeviceIdentity,
        nickname: Option<String>,
    ) -> Result<JoinRequestRecord, ControlError> {
        let challenge_hex = self.request_challenge(network_uuid_hex).await?;
        let msg = format!("{network_uuid_hex}:{challenge_hex}");
        let sig = identity.sign_domain(JOIN_REQUEST_DOMAIN, msg.as_bytes());
        match self
            .call(&ControlRpcRequest::SubmitJoin {
                network_uuid: network_uuid_hex.to_string(),
                ed25519_pubkey: identity.public_key_bytes(),
                challenge_hex,
                signature: sig.to_vec(),
                nickname,
            })
            .await?
        {
            ControlRpcResponse::JoinRecord(rec) => Ok(rec),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn issue_or_renew_credentials(
        &self,
        network_uuid_hex: &str,
        identity: &DeviceIdentity,
    ) -> Result<(MemberCertBundle, Ipv4Addr), ControlError> {
        let (csr_pem, leaf_key_der) = create_member_csr_pem(identity)?;
        let timestamp = chrono::Utc::now().timestamp();
        let sign_payload = format!("{network_uuid_hex}:{timestamp}:{csr_pem}");
        let sig = identity.sign_domain(b"mesh-cred-renew-v1", sign_payload.as_bytes());
        match self
            .call(&ControlRpcRequest::CredentialsRenew {
                network_uuid: network_uuid_hex.to_string(),
                node_id: identity.node_id(),
                csr_pem,
                timestamp,
                signature: sig.to_vec(),
            })
            .await?
        {
            ControlRpcResponse::Credentials {
                leaf_cert_der,
                ca_cert_der,
                virtual_ip,
            } => Ok((
                MemberCertBundle {
                    node_id: identity.node_id(),
                    ca_cert_der: CertificateDer::from(ca_cert_der),
                    leaf_cert_der: CertificateDer::from(leaf_cert_der),
                    leaf_key_der,
                },
                virtual_ip,
            )),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn get_snapshot(
        &self,
        network_uuid_hex: &str,
    ) -> Result<SignedSnapshot, ControlError> {
        match self
            .call_with(|| {
                Ok(ControlRpcRequest::GetSnapshot {
                    network_uuid: network_uuid_hex.to_string(),
                    auth: self.sign_auth(network_uuid_hex, &"get_snapshot")?,
                })
            })
            .await?
        {
            ControlRpcResponse::Snapshot(snap) => Ok(snap),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn put_endpoints(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
        candidates: Vec<EndpointCandidate>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        match self
            .call_with(|| {
                let auth = self.sign_auth(
                    network_uuid_hex,
                    &("put_endpoints", &candidates, ttl_secs),
                )?;
                Ok(ControlRpcRequest::PutEndpoints {
                    network_uuid: network_uuid_hex.to_string(),
                    node_id,
                    candidates: candidates.clone(),
                    ttl_secs,
                    auth,
                })
            })
            .await?
        {
            ControlRpcResponse::Ok => Ok(()),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn get_endpoints(
        &self,
        network_uuid_hex: &str,
    ) -> Result<Vec<(NodeId, Vec<EndpointCandidate>)>, ControlError> {
        match self
            .call_with(|| {
                Ok(ControlRpcRequest::GetEndpoints {
                    network_uuid: network_uuid_hex.to_string(),
                    auth: self.sign_auth(network_uuid_hex, &"get_endpoints")?,
                })
            })
            .await?
        {
            ControlRpcResponse::Endpoints(list) => Ok(list),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }
}
