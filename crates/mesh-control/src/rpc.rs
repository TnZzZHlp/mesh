use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use mesh_protocol::cbor::{from_cbor, to_deterministic_cbor};
use mesh_protocol::{
    DeviceIdentity, EndpointCandidate, NodeId, SignedRelayTicket, SignedSnapshot,
    snapshot::JOIN_REQUEST_DOMAIN,
};
use mesh_transport::{
    MemberCertBundle, TransportError, build_control_client_config_pinned, create_member_csr_pem,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info};

use crate::error::ControlError;
use crate::store::{ControlStore, JoinRequestRecord, PendingRelayOffer};

/// Maximum binary CBOR RPC frame size (256 KiB). Checked strictly BEFORE allocation.
use mesh_protocol::{LinkMetric, NodeLinkReport};
const MAX_RPC_FRAME_BYTES: usize = 256 * 1024;
const MAX_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpcRequest {
    ReportLinks {
        network_uuid: String,
        node_id: NodeId,
        allow_relay: bool,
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
    RequestRelayTicket {
        network_uuid: String,
        initiator_node_id: NodeId,
        relay_node_id: NodeId,
        responder_node_id: NodeId,
        timestamp: i64,
        signature: Vec<u8>,
    },
    PollRelayOffers {
        network_uuid: String,
        node_id: NodeId,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum ControlRpcResponse {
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
    RelayTicket(SignedRelayTicket),
    RelayOffers(Vec<PendingRelayOffer>),
    Error {
        code: u16,
        message: String,
    },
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
        ControlRpcRequest::ReportLinks {
            network_uuid,
            node_id,
            allow_relay,
            links,
            ttl_secs,
        } => store
            .report_links(&network_uuid, node_id, allow_relay, links, ttl_secs)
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
        ControlRpcRequest::RequestRelayTicket {
            network_uuid,
            initiator_node_id,
            relay_node_id,
            responder_node_id,
            timestamp,
            signature,
        } => {
            let Ok(sig): Result<[u8; 64], _> = signature.try_into() else {
                return ControlRpcResponse::Error {
                    code: 400,
                    message: "signature must be 64 bytes".into(),
                };
            };
            match store.issue_relay_ticket(
                &network_uuid,
                &initiator_node_id,
                &relay_node_id,
                &responder_node_id,
                timestamp,
                sig,
            ) {
                Ok(ticket) => ControlRpcResponse::RelayTicket(ticket),
                Err(e) => map_err(e),
            }
        }
        ControlRpcRequest::PollRelayOffers {
            network_uuid,
            node_id,
        } => ControlRpcResponse::RelayOffers(store.take_relay_offers(&network_uuid, &node_id)),
    }
}

/// Binary CBOR-over-TLS control-plane client pinned to the controller's SPKI SHA-256
/// from `BootstrapManifest` (TLS 1.3 + X25519MLKEM768, ALPN `mesh-control/1`).
#[derive(Clone)]
pub struct ControlClient {
    server_addr: SocketAddr,
    spki_sha256: [u8; 32],
    connector: TlsConnector,
}

impl ControlClient {
    pub async fn report_links(
        &self,
        uuid: &str,
        node_id: NodeId,
        allow_relay: bool,
        links: Vec<LinkMetric>,
        ttl_secs: u32,
    ) -> Result<(), ControlError> {
        match self
            .call(&ControlRpcRequest::ReportLinks {
                network_uuid: uuid.into(),
                node_id,
                allow_relay,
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
            server_addr,
            spki_sha256,
            connector: TlsConnector::from(tls_cfg),
        })
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub fn spki_sha256(&self) -> [u8; 32] {
        self.spki_sha256
    }

    async fn call(&self, req: &ControlRpcRequest) -> Result<ControlRpcResponse, ControlError> {
        let tcp = TcpStream::connect(self.server_addr)
            .await
            .map_err(|e| ControlError::Transport(TransportError::Io(e)))?;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from("control.mesh.local".to_string())
            .map_err(|e| ControlError::Transport(TransportError::Tls(e.to_string())))?;
        let mut tls = self
            .connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| {
                ControlError::Transport(TransportError::Tls(format!("control tls connect: {e}")))
            })?;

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

    pub async fn request_relay_ticket(
        &self,
        network_uuid_hex: &str,
        identity: &DeviceIdentity,
        relay_node_id: NodeId,
        target_peer_id: NodeId,
    ) -> Result<SignedRelayTicket, ControlError> {
        let timestamp = chrono::Utc::now().timestamp();
        let payload = format!(
            "{network_uuid_hex}:{}:{}:{timestamp}",
            relay_node_id.to_hex(),
            target_peer_id.to_hex()
        );
        let sig = identity.sign_domain(b"mesh-relay-ticket-req-v1", payload.as_bytes());
        match self
            .call(&ControlRpcRequest::RequestRelayTicket {
                network_uuid: network_uuid_hex.to_string(),
                initiator_node_id: identity.node_id(),
                relay_node_id,
                responder_node_id: target_peer_id,
                timestamp,
                signature: sig.to_vec(),
            })
            .await?
        {
            ControlRpcResponse::RelayTicket(ticket) => Ok(ticket),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }

    pub async fn poll_relay_offers(
        &self,
        network_uuid_hex: &str,
        node_id: NodeId,
    ) -> Result<Vec<PendingRelayOffer>, ControlError> {
        match self
            .call(&ControlRpcRequest::PollRelayOffers {
                network_uuid: network_uuid_hex.to_string(),
                node_id,
            })
            .await?
        {
            ControlRpcResponse::RelayOffers(offers) => Ok(offers),
            _ => Err(ControlError::BadRequest("unexpected RPC response".into())),
        }
    }
}
