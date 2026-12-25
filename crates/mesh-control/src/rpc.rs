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
    },
    GetTopology {
        network_uuid: String,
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
    },
    PutEndpoints {
        network_uuid: String,
        node_id: NodeId,
        candidates: Vec<EndpointCandidate>,
        ttl_secs: u32,
    },
    GetEndpoints {
        network_uuid: String,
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
        loop {
            match listener.accept().await {
                Ok((stream, remote)) => {
                    let _ = stream.set_nodelay(true);
                    let acc = acceptor.clone();
                    let st = store.clone();
                    tokio::spawn(async move {
                        let mut tls = match acc.accept(stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                debug!(%remote, error = %e, "control rpc tls handshake failed");
                                return;
                            }
                        };
                        // Serve multiple sequential RPC frames on the same TLS connection
                        loop {
                            let mut len_buf = [0u8; 4];
                            if tls.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            if len == 0 || len > MAX_RPC_FRAME_BYTES {
                                debug!(%remote, len, "rejected oversized/empty control rpc frame");
                                break;
                            }
                            let mut buf = vec![0u8; len];
                            if tls.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                            let resp = match from_cbor::<ControlRpcRequest>(&buf) {
                                Ok(req) => dispatch_rpc(&st, req),
                                Err(e) => ControlRpcResponse::Error {
                                    code: 400,
                                    message: format!("invalid CBOR RPC request: {e}"),
                                },
                            };
                            let encoded = match to_deterministic_cbor(&resp) {
                                Ok(b) if b.len() <= MAX_RPC_RESPONSE_BYTES => b,
                                _ => break,
                            };
                            if tls
                                .write_all(&(encoded.len() as u32).to_be_bytes())
                                .await
                                .is_err()
                                || tls.write_all(&encoded).await.is_err()
                                || tls.flush().await.is_err()
                            {
                                break;
                            }
                        }
                    });
                }
                Err(e) => {
                    debug!(error = %e, "control rpc accept error");
                    break;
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
        ControlError::Conflict(_) => 409,
        ControlError::BadRequest(_) | ControlError::Protocol(_) => 400,
        _ => 500,
    };
    ControlRpcResponse::Error {
        code,
        message: e.to_string(),
    }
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
        } => store
            .fetch_release_chunk(&network_uuid, &version, &target, offset, len)
            .map(|(data, total_size)| ControlRpcResponse::ReleaseChunk { data, total_size })
            .unwrap_or_else(map_err),
        ControlRpcRequest::ReportLinks {
            network_uuid,
            node_id,
            allow_relay,
            relay_up_mbps,
            relay_down_mbps,
            supports_forward_v2,
            links,
            ttl_secs,
        } => store
            .report_links_with_caps(
                &network_uuid,
                node_id,
                allow_relay,
                relay_up_mbps,
                relay_down_mbps,
                supports_forward_v2,
                links,
                ttl_secs,
            )
            .map(|_| ControlRpcResponse::Ok)
            .unwrap_or_else(map_err),
        ControlRpcRequest::GetTopology { network_uuid } => store
            .get_topology(&network_uuid)
            .map(ControlRpcResponse::Topology)
            .unwrap_or_else(map_err),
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
        ControlRpcRequest::GetSnapshot { network_uuid } => {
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
        } => match store.put_candidates(&network_uuid, &node_id, candidates, ttl_secs) {
            Ok(()) => ControlRpcResponse::Ok,
            Err(e) => map_err(e),
        },
        ControlRpcRequest::GetEndpoints { network_uuid } => {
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
}

impl ControlClient {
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
            .call(&ControlRpcRequest::FetchReleaseChunk {
                network_uuid: n.into(),
                version: v.into(),
                target: t.into(),
                offset,
                len,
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
            .call(&ControlRpcRequest::ReportLinks {
                network_uuid: uuid.into(),
                node_id,
                allow_relay,
                relay_up_mbps,
                relay_down_mbps,
                supports_forward_v2: true,
                links,
                ttl_secs,
            })
            .await?
        {
            ControlRpcResponse::Ok => Ok(()),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn get_topology(&self, uuid: &str) -> Result<Vec<NodeLinkReport>, ControlError> {
        match self
            .call(&ControlRpcRequest::GetTopology {
                network_uuid: uuid.into(),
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
        self
    }

    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }

    async fn call(&self, req: &ControlRpcRequest) -> Result<ControlRpcResponse, ControlError> {
        let tls = self.dialer.connect(&self.connector).await?;
        tokio::time::timeout(std::time::Duration::from_secs(15), self.exchange(req, tls))
            .await
            .map_err(|_| {
                ControlError::Transport(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
            })?
    }

    async fn exchange(
        &self,
        req: &ControlRpcRequest,
        mut tls: tokio_rustls::client::TlsStream<TcpStream>,
    ) -> Result<ControlRpcResponse, ControlError> {
        let body = to_deterministic_cbor(req)?;
        if body.len() > MAX_RPC_FRAME_BYTES {
            return Err(ControlError::BadRequest("RPC request too large".into()));
        }
        tls.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
        tls.write_all(&body)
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

        let resp: ControlRpcResponse = from_cbor(&resp_buf)?;
        if let ControlRpcResponse::Error { code, message } = resp {
            return match code {
                403 => Err(ControlError::Unauthorized(message)),
                404 => Err(ControlError::NetworkNotFound(message)),
                409 => Err(ControlError::Conflict(message)),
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
            .call(&ControlRpcRequest::GetSnapshot {
                network_uuid: network_uuid_hex.to_string(),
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
            .call(&ControlRpcRequest::PutEndpoints {
                network_uuid: network_uuid_hex.to_string(),
                node_id,
                candidates,
                ttl_secs,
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
            .call(&ControlRpcRequest::GetEndpoints {
                network_uuid: network_uuid_hex.to_string(),
            })
            .await?
        {
            ControlRpcResponse::Endpoints(list) => Ok(list),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }
}
