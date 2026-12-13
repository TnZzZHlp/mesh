use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use dashmap::DashMap;
use mesh_protocol::{NodeId, SignedRelayTicket};
use mesh_transport::{
    accept_tls_stream, connect_tls_stream, extract_node_id_from_cert_der, server_name_for_node,
    TcpPeerConn, TransportError,
};
use rustls::{ClientConfig, ServerConfig};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const MAX_RELAY_HANDSHAKE_LEN: usize = 8 * 1024;

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("protocol error: {0}")]
    Protocol(#[from] mesh_protocol::ProtocolError),

    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    #[error("unauthorized relay request: {0}")]
    Unauthorized(String),

    #[error("relay quota exceeded")]
    QuotaExceeded,

    #[error("relay rendezvous timeout")]
    Timeout,

    #[error("serialization error: {0}")]
    Serde(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Serialize, Deserialize)]
struct RelayBindRequest {
    ticket: SignedRelayTicket,
}

#[derive(Debug, Serialize, Deserialize)]
struct RelayBindResponse {
    ok: bool,
    error: Option<String>,
}

#[derive(Clone)]
pub struct RelayConfig {
    pub relay_node_id: NodeId,
    pub allowed_network_uuid: [u8; 16],
    pub ticket_signer_pubkey: [u8; 32],
    pub max_active_sessions: usize,
    pub rendezvous_timeout: Duration,
}

struct PendingPeer {
    stream: ServerTlsStream<TcpStream>,
    peer_id: NodeId,
    ready_tx: oneshot::Sender<Result<(), String>>,
}

/// Authenticated single-hop TCP rendezvous relay.
/// Pairs two authorized peers from the same network using a single-use, peer-bound SignedRelayTicket,
/// then forwards opaque bytes (end-to-end inner TLS 1.3 + X25519MLKEM768 runs inside).
pub struct RelayServer {
    cfg: RelayConfig,
    outer_server_tls: Arc<ServerConfig>,
    pending: Arc<DashMap<[u8; 16], PendingPeer>>,
    used_tickets: Arc<Mutex<HashSet<[u8; 16]>>>,
    active_sessions: Arc<AtomicUsize>,
}

impl RelayServer {
    pub fn new(cfg: RelayConfig, outer_server_tls: Arc<ServerConfig>) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            outer_server_tls,
            pending: Arc::new(DashMap::new()),
            used_tickets: Arc::new(Mutex::new(HashSet::new())),
            active_sessions: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn active_connections(&self) -> usize {
        self.active_sessions.load(Ordering::Relaxed)
    }

    pub async fn listen(
        self: Arc<Self>,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), RelayError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(self.outer_server_tls.clone());

        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, remote)) => {
                        let _ = stream.set_nodelay(true);
                        let srv = self.clone();
                        let acc = acceptor.clone();
                        tokio::spawn(async move {
                            if let Err(e) = srv.handle_conn(stream, acc).await {
                                debug!(%remote, error = %e, "relay connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "relay accept error");
                        break;
                    }
                }
            }
        });

        Ok((local_addr, handle))
    }

    async fn handle_conn(
        self: Arc<Self>,
        stream: TcpStream,
        acceptor: TlsAcceptor,
    ) -> Result<(), RelayError> {
        if self.active_sessions.load(Ordering::Relaxed) >= self.cfg.max_active_sessions {
            return Err(RelayError::QuotaExceeded);
        }

        let mut tls = acceptor
            .accept(stream)
            .await
            .map_err(|e| TransportError::Tls(format!("relay outer tls accept: {e}")))?;

        let peer_id = {
            let (_, conn) = tls.get_ref();
            let leaf = conn
                .peer_certificates()
                .and_then(|c| c.first())
                .ok_or_else(|| RelayError::Unauthorized("missing client cert".into()))?;
            extract_node_id_from_cert_der(leaf.as_ref())?
        };

        // Read bounded RelayBindRequest
        let mut len_buf = [0u8; 2];
        tls.read_exact(&mut len_buf).await?;
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_RELAY_HANDSHAKE_LEN {
            return Err(RelayError::Unauthorized("invalid relay bind frame length".into()));
        }
        let mut buf = vec![0u8; len];
        tls.read_exact(&mut buf).await?;
        let req: RelayBindRequest =
            serde_json::from_slice(&buf).map_err(|e| RelayError::Serde(e.to_string()))?;

        // Verify signed ticket against network, relay NodeId, expiry, and peer identity
        let now = Utc::now().timestamp();
        let ticket = match req.ticket.verify(
            &self.cfg.ticket_signer_pubkey,
            &self.cfg.allowed_network_uuid,
            &self.cfg.relay_node_id,
            now,
        ) {
            Ok(t) => t,
            Err(e) => {
                let _ = write_bind_response(&mut tls, false, Some(e.to_string())).await;
                return Err(RelayError::Protocol(e));
            }
        };

        if peer_id != ticket.initiator_node_id && peer_id != ticket.responder_node_id {
            let _ = write_bind_response(
                &mut tls,
                false,
                Some("peer_id not bound to relay ticket".into()),
            )
            .await;
            return Err(RelayError::Unauthorized(
                "connecting peer does not match ticket initiator or responder".into(),
            ));
        }

        {
            let used = self.used_tickets.lock().await;
            if used.contains(&ticket.ticket_id) {
                let _ = write_bind_response(&mut tls, false, Some("ticket already used".into())).await;
                return Err(RelayError::Unauthorized("relay ticket replay rejected".into()));
            }
        }

        // Pair with the other side of the ticket
        if let Some((_, mut waiting)) = self.pending.remove(&ticket.ticket_id) {
            if waiting.peer_id == peer_id {
                let _ = write_bind_response(&mut tls, false, Some("duplicate peer on ticket".into())).await;
                let _ = waiting.ready_tx.send(Err("duplicate peer".into()));
                return Err(RelayError::Unauthorized("same peer connected twice for ticket".into()));
            }
            {
                let mut used = self.used_tickets.lock().await;
                used.insert(ticket.ticket_id);
            }

            write_bind_response(&mut waiting.stream, true, None).await?;
            write_bind_response(&mut tls, true, None).await?;
            let _ = waiting.ready_tx.send(Ok(()));

            self.active_sessions.fetch_add(1, Ordering::Relaxed);
            info!(
                peer_a = %waiting.peer_id.short_hex(),
                peer_b = %peer_id.short_hex(),
                "paired relay session (forwarding opaque end-to-end ciphertext)"
            );
            let _ = tokio::io::copy_bidirectional(&mut waiting.stream, &mut tls).await;
            self.active_sessions.fetch_sub(1, Ordering::Relaxed);
            Ok(())
        } else {
            let (tx, rx) = oneshot::channel();
            self.pending.insert(
                ticket.ticket_id,
                PendingPeer {
                    stream: tls,
                    peer_id,
                    ready_tx: tx,
                },
            );
            match tokio::time::timeout(self.cfg.rendezvous_timeout, rx).await {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(e))) => Err(RelayError::Unauthorized(e)),
                _ => {
                    self.pending.remove(&ticket.ticket_id);
                    Err(RelayError::Timeout)
                }
            }
        }
    }
}

/// Dial a relay and upgrade the paired byte stream to an end-to-end inner mutual-TLS `TcpPeerConn`
/// (acting as inner TLS client when `is_initiator == true`, inner TLS server otherwise).
pub async fn connect_via_relay(
    relay_addr: SocketAddr,
    relay_node_id: NodeId,
    peer_node_id: NodeId,
    ticket: SignedRelayTicket,
    outer_client_tls: Arc<ClientConfig>,
    inner_client_tls: Arc<ClientConfig>,
    inner_server_tls: Arc<ServerConfig>,
    is_initiator: bool,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, RelayError> {
    let tcp = TcpStream::connect(relay_addr).await?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(outer_client_tls);
    let server_name = server_name_for_node(&relay_node_id)?;
    let mut outer_tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| TransportError::Tls(format!("relay outer tls connect: {e}")))?;

    // Send RelayBindRequest
    let req = RelayBindRequest { ticket };
    let body = serde_json::to_vec(&req).map_err(|e| RelayError::Serde(e.to_string()))?;
    outer_tls.write_all(&(body.len() as u16).to_be_bytes()).await?;
    outer_tls.write_all(&body).await?;
    outer_tls.flush().await?;

    // Read RelayBindResponse
    let mut len_buf = [0u8; 2];
    outer_tls.read_exact(&mut len_buf).await?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > MAX_RELAY_HANDSHAKE_LEN {
        return Err(RelayError::Unauthorized("invalid relay response length".into()));
    }
    let mut resp_buf = vec![0u8; resp_len];
    outer_tls.read_exact(&mut resp_buf).await?;
    let resp: RelayBindResponse =
        serde_json::from_slice(&resp_buf).map_err(|e| RelayError::Serde(e.to_string()))?;
    if !resp.ok {
        return Err(RelayError::Unauthorized(
            resp.error.unwrap_or_else(|| "relay rejected bind".into()),
        ));
    }

    // Run end-to-end inner mutual TLS 1.3 + X25519MLKEM768 directly over the relayed stream!
    let inner_conn = if is_initiator {
        connect_tls_stream(outer_tls, peer_node_id, inner_client_tls, max_inner_mtu).await?
    } else {
        let conn = accept_tls_stream(outer_tls, inner_server_tls, max_inner_mtu).await?;
        if conn.peer_node_id() != peer_node_id {
            return Err(RelayError::Transport(TransportError::PeerIdentityMismatch {
                expected: peer_node_id.to_hex(),
                actual: conn.peer_node_id().to_hex(),
            }));
        }
        conn
    };
    Ok(inner_conn)
}

async fn write_bind_response(
    stream: &mut ServerTlsStream<TcpStream>,
    ok: bool,
    error: Option<String>,
) -> Result<(), RelayError> {
    let resp = RelayBindResponse { ok, error };
    let body = serde_json::to_vec(&resp).map_err(|e| RelayError::Serde(e.to_string()))?;
    stream.write_all(&(body.len() as u16).to_be_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_protocol::{
        decode_data_frame, encode_data_datagram, DataHeader, DeviceIdentity, RelayTicket,
        DEFAULT_INNER_MTU,
    };
    use mesh_transport::{
        build_client_config, build_server_config, NetworkCa, ALPN_MESH_RELAY,
        ALPN_MESH_RELAY_INNER,
    };

    #[tokio::test]
    async fn single_hop_relay_end_to_end_inner_tls_and_security_checks() {
        let ca = NetworkCa::generate("relay-test").unwrap();
        let signer = DeviceIdentity::from_secret_bytes([50u8; 32]);
        let relay_id = DeviceIdentity::from_secret_bytes([69u8; 32]);
        let a_id = DeviceIdentity::from_secret_bytes([11u8; 32]);
        let b_id = DeviceIdentity::from_secret_bytes([141u8; 32]);
        let net_uuid = [0xAA; 16];

        let relay_bundle = ca.issue_member_cert(&relay_id).unwrap();
        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();

        let relay_srv = RelayServer::new(
            RelayConfig {
                relay_node_id: relay_id.node_id(),
                allowed_network_uuid: net_uuid,
                ticket_signer_pubkey: signer.public_key_bytes(),
                max_active_sessions: 16,
                rendezvous_timeout: Duration::from_secs(5),
            },
            build_server_config(&relay_bundle, ALPN_MESH_RELAY).unwrap(),
        );
        let (relay_addr, _handle) = relay_srv
            .clone()
            .listen("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let now = Utc::now().timestamp();
        let ticket = RelayTicket {
            version: 1,
            network_uuid: net_uuid,
            ticket_id: [0x11; 16],
            relay_node_id: relay_id.node_id(),
            initiator_node_id: a_id.node_id(),
            responder_node_id: b_id.node_id(),
            issued_at: now - 5,
            expires_at: now + 60,
        };
        let signed_ticket = SignedRelayTicket::sign(&ticket, signer.signing_key()).unwrap();

        let a_outer = build_client_config(&a_bundle, ALPN_MESH_RELAY).unwrap();
        let a_inner_cli = build_client_config(&a_bundle, ALPN_MESH_RELAY_INNER).unwrap();
        let a_inner_srv = build_server_config(&a_bundle, ALPN_MESH_RELAY_INNER).unwrap();

        let b_outer = build_client_config(&b_bundle, ALPN_MESH_RELAY).unwrap();
        let b_inner_cli = build_client_config(&b_bundle, ALPN_MESH_RELAY_INNER).unwrap();
        let b_inner_srv = build_server_config(&b_bundle, ALPN_MESH_RELAY_INNER).unwrap();

        let t_a = signed_ticket.clone();
        let t_b = signed_ticket.clone();
        let (res_a, res_b) = tokio::join!(
            connect_via_relay(
                relay_addr,
                relay_id.node_id(),
                b_id.node_id(),
                t_a,
                a_outer.clone(),
                a_inner_cli.clone(),
                a_inner_srv.clone(),
                true,
                DEFAULT_INNER_MTU,
            ),
            connect_via_relay(
                relay_addr,
                relay_id.node_id(),
                a_id.node_id(),
                t_b,
                b_outer,
                b_inner_cli,
                b_inner_srv,
                false,
                DEFAULT_INNER_MTU,
            )
        );
        let conn_a = res_a.unwrap();
        let mut conn_b = res_b.unwrap();
        assert_eq!(conn_a.negotiated_kx(), Some("X25519MLKEM768"));
        assert_eq!(conn_b.negotiated_kx(), Some("X25519MLKEM768"));

        let hdr = DataHeader::new(0, 1, 1, 0);
        let frame = encode_data_datagram(&hdr, b"secret-inner-ip-packet", DEFAULT_INNER_MTU).unwrap();
        conn_a.send_data(frame).await.unwrap();
        let got = conn_b.recv_data().await.unwrap();
        let (_, payload) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
        assert_eq!(payload, b"secret-inner-ip-packet");

        // Replay of the same ticket MUST be rejected
        let replay = connect_via_relay(
            relay_addr,
            relay_id.node_id(),
            b_id.node_id(),
            signed_ticket,
            a_outer,
            a_inner_cli,
            a_inner_srv,
            true,
            DEFAULT_INNER_MTU,
        )
        .await;
        assert!(replay.is_err(), "replayed relay ticket must be rejected");
    }
}
