mod stun;

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mesh_protocol::{
    ControlMessage, DATA_HEADER_LEN, MAX_CONTROL_FRAME_LEN, NodeId, validate_tcp_frame_len,
    wrap_tcp_frame,
};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig,
    ServerConfig as QuinnServerConfig, TransportConfig,
};
use rustls::{ClientConfig, ServerConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::Mutex;

use crate::error::TransportError;
use crate::pki::{extract_node_id_from_cert_der, node_dns_name};
use crate::tcp::normalize_socket_addr;

const UDP_SOCK_BUF_BYTES: usize = 8 * 1024 * 1024;
pub const QUIC_DGRAM_BUF_BYTES: usize = 512 * 1024;
const QUIC_DGRAM_RECV_BUF_BYTES: usize = 2 * 1024 * 1024;
/// Minimum usable QUIC datagram payload accepted at handshake before PLPMTUD probes larger MTUs.
const MIN_QUIC_HANDSHAKE_PAYLOAD: usize = 1000;

#[derive(Clone, Copy, Debug)]
pub struct QuicPathStats {
    pub rtt: Duration,
    pub cwnd: u64,
    pub lost_packets: u64,
    pub sent_packets: u64,
    pub datagram_send_buffer_space: usize,
}

pub struct QuicPeerConn {
    conn: Connection,
    peer_node_id: NodeId,
    local_port: u16,
    ctrl_send: Arc<Mutex<quinn::SendStream>>,
    ctrl_recv: Arc<Mutex<quinn::RecvStream>>,
}

impl QuicPeerConn {
    pub fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn local_ip(&self) -> Option<std::net::IpAddr> {
        self.conn.local_ip().map(|ip| ip.to_canonical())
    }

    pub fn remote_addr(&self) -> SocketAddr {
        normalize_socket_addr(self.conn.remote_address())
    }

    pub fn path_stats(&self) -> QuicPathStats {
        let path = self.conn.stats().path;
        QuicPathStats {
            rtt: path.rtt,
            cwnd: path.cwnd,
            lost_packets: path.lost_packets,
            sent_packets: path.sent_packets,
            datagram_send_buffer_space: self.datagram_send_buffer_space(),
        }
    }

    pub fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    /// Approximate bytes currently queued in QUIC's datagram send buffer.
    #[inline]
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.conn.datagram_send_buffer_space()
    }

    /// Maximum inner IP payload bytes that fit inside a QUIC DATAGRAM after the 24-byte DataHeader.
    #[inline]
    pub fn max_inner_payload(&self) -> usize {
        self.conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(DATA_HEADER_LEN)
    }

    /// Send an encoded DataHeader + IP payload as an unreliable QUIC DATAGRAM.
    #[inline]
    pub fn send_data(&self, datagram: Bytes) -> Result<(), TransportError> {
        self.conn
            .send_datagram(datagram)
            .map_err(|e| TransportError::Closed(format!("quic send_datagram: {e}")))
    }

    /// Receive an encoded DataHeader + IP payload from QUIC DATAGRAM.
    pub async fn recv_data(&self) -> Result<Bytes, TransportError> {
        self.conn
            .read_datagram()
            .await
            .map_err(|e| TransportError::Closed(format!("quic read_datagram: {e}")))
    }

    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        let frame = msg.encode_frame()?;
        let wire = wrap_tcp_frame(&frame, MAX_CONTROL_FRAME_LEN)?;
        let mut send = self.ctrl_send.lock().await;
        send.write_all(&wire)
            .await
            .map_err(|e| TransportError::Closed(format!("quic ctrl write: {e}")))?;
        Ok(())
    }

    pub async fn recv_control(&self) -> Result<ControlMessage, TransportError> {
        let mut recv = self.ctrl_recv.lock().await;
        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|e| TransportError::Closed(format!("quic ctrl read len: {e}")))?;
        let wire_len = u16::from_be_bytes(len_buf);
        let n = validate_tcp_frame_len(wire_len, 0)?;
        if n > MAX_CONTROL_FRAME_LEN {
            return Err(TransportError::Protocol(
                mesh_protocol::ProtocolError::FrameTooLarge {
                    size: n,
                    limit: MAX_CONTROL_FRAME_LEN,
                },
            ));
        }
        let mut buf = vec![0u8; n];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| TransportError::Closed(format!("quic ctrl read body: {e}")))?;
        Ok(ControlMessage::decode_frame(&buf)?)
    }

    pub fn close(&self, reason: &str) {
        self.conn.close(0u32.into(), reason.as_bytes());
    }

    pub fn clone_handle(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            peer_node_id: self.peer_node_id,
            local_port: self.local_port,
            ctrl_send: self.ctrl_send.clone(),
            ctrl_recv: self.ctrl_recv.clone(),
        }
    }
}

pub struct QuicTransport {
    // Must be declared before `endpoint` and `socket` so Drop unregisters
    // the raw socket handle before the underlying UDP socket closes.
    _underlay_guard: Option<crate::underlay::UnderlaySocketGuard>,
    endpoint: Endpoint,
    socket: Arc<stun::Socket>,
    client_cfg: QuinnClientConfig,
}

impl QuicTransport {
    pub fn bind(
        addr: SocketAddr,
        server_tls: Arc<ServerConfig>,
        client_tls: Arc<ClientConfig>,
    ) -> Result<Self, TransportError> {
        let transport_cfg = build_transport_config();

        let quic_server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|e| TransportError::Tls(format!("quic server tls: {e}")))?;
        let mut quinn_server = QuinnServerConfig::with_crypto(Arc::new(quic_server_crypto));
        quinn_server.transport_config(transport_cfg.clone());

        let quic_client_crypto = QuicClientConfig::try_from(client_tls)
            .map_err(|e| TransportError::Tls(format!("quic client tls: {e}")))?;
        let mut quinn_client = QuinnClientConfig::new(Arc::new(quic_client_crypto));
        quinn_client.transport_config(transport_cfg);

        // Create tuned UDP socket with 8 MiB send/recv buffers to prevent kernel drops under burst load
        let domain = match addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let supports_ipv4 = match addr {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => sock.set_only_v6(false).is_ok(),
            SocketAddr::V6(_) => false,
        };
        let supports_ipv6 = addr.is_ipv6();
        crate::protect_underlay_socket(&sock, Some(addr.ip()), supports_ipv4, supports_ipv6)?;
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_send_buffer_size(UDP_SOCK_BUF_BYTES);
        let _ = sock.set_recv_buffer_size(UDP_SOCK_BUF_BYTES);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        #[cfg(target_os = "windows")]
        let raw_handle = {
            use std::os::windows::io::AsRawSocket;
            sock.as_raw_socket()
        };
        #[cfg(not(target_os = "windows"))]
        let raw_handle = ();
        let std_udp: std::net::UdpSocket = sock.into();

        let runtime = quinn::default_runtime()
            .ok_or_else(|| TransportError::Tls("no tokio runtime for quinn".into()))?;
        let socket = Arc::new(stun::Socket::new(runtime.wrap_udp_socket(std_udp)?));
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(quinn_server),
            socket.clone(),
            runtime,
        )?;
        let underlay_guard = if addr.ip().is_unspecified() {
            Some(crate::underlay::register_underlay_socket_raw(
                raw_handle,
                supports_ipv4,
                supports_ipv6,
            )?)
        } else {
            None
        };

        Ok(Self {
            _underlay_guard: underlay_guard,
            endpoint,
            socket,
            client_cfg: quinn_client,
        })
    }

    pub async fn probe_stun_ipv4<T>(&self, servers: &[T], timeout: Duration) -> Option<SocketAddrV4>
    where
        T: tokio::net::ToSocketAddrs + Clone + Send + Sync + 'static,
    {
        let mut probes = tokio::task::JoinSet::new();
        for server in servers {
            let server = server.clone();
            let socket = self.socket.clone();
            probes.spawn(async move {
                let addr = tokio::net::lookup_host(server)
                    .await
                    .ok()?
                    .map(normalize_socket_addr)
                    .find(SocketAddr::is_ipv4)?;
                socket.probe(addr).await
            });
        }
        tokio::time::timeout(timeout, async {
            while let Some(result) = probes.join_next().await {
                if let Ok(Some(mapped)) = result {
                    return Some(mapped);
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected_peer: NodeId,
        required_inner_mtu: u16,
    ) -> Result<QuicPeerConn, TransportError> {
        // When connecting to an IPv4 remote from a dual-stack [::] socket, map IPv4 -> ::ffff:a.b.c.d
        let dial_addr = match (self.endpoint.local_addr(), addr) {
            (Ok(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
                SocketAddr::new(std::net::IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            _ => addr,
        };
        let server_name = node_dns_name(&expected_peer);
        let connecting = self
            .endpoint
            .connect_with(self.client_cfg.clone(), dial_addr, &server_name)
            .map_err(|e| TransportError::Tls(format!("quic connect init: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| TransportError::Tls(format!("quic handshake failed: {e}")))?;

        let actual_node_id = extract_quic_peer_node_id(&conn)?;
        if actual_node_id != expected_peer {
            conn.close(1u32.into(), b"peer identity mismatch");
            return Err(TransportError::PeerIdentityMismatch {
                expected: expected_peer.to_hex(),
                actual: actual_node_id.to_hex(),
            });
        }

        let usable = conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(DATA_HEADER_LEN);
        let min_required = usize::from(required_inner_mtu).min(MIN_QUIC_HANDSHAKE_PAYLOAD);
        if usable < min_required {
            conn.close(2u32.into(), b"mtu too small");
            return Err(TransportError::MtuTooSmall {
                usable,
                required: min_required,
            });
        }

        let (ctrl_send, ctrl_recv) = conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Closed(format!("quic open control stream: {e}")))?;

        let local_port = self.endpoint.local_addr().map(|a| a.port()).unwrap_or(0);
        Ok(QuicPeerConn {
            conn,
            peer_node_id: actual_node_id,
            local_port,
            ctrl_send: Arc::new(Mutex::new(ctrl_send)),
            ctrl_recv: Arc::new(Mutex::new(ctrl_recv)),
        })
    }

    /// Accept the next raw incoming QUIC connection without blocking on handshake completion.
    pub async fn accept_incoming(&self) -> Result<quinn::Incoming, TransportError> {
        self.endpoint
            .accept()
            .await
            .ok_or_else(|| TransportError::Closed("quic endpoint closed".into()))
    }

    /// Complete the QUIC handshake, certificate identity verification, MTU check, and control stream
    /// acceptance for an incoming connection with a bounded timeout to prevent slow-handshake DoS.
    pub async fn finish_accept(
        &self,
        incoming: quinn::Incoming,
        required_inner_mtu: u16,
    ) -> Result<QuicPeerConn, TransportError> {
        const ACCEPT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
        let conn = tokio::time::timeout(ACCEPT_HANDSHAKE_TIMEOUT, incoming)
            .await
            .map_err(|_| TransportError::Tls("quic accept handshake timed out".into()))?
            .map_err(|e| TransportError::Tls(format!("quic accept handshake failed: {e}")))?;

        let peer_node_id = extract_quic_peer_node_id(&conn)?;
        let usable = conn
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_sub(DATA_HEADER_LEN);
        let min_required = usize::from(required_inner_mtu).min(MIN_QUIC_HANDSHAKE_PAYLOAD);
        if usable < min_required {
            conn.close(2u32.into(), b"mtu too small");
            return Err(TransportError::MtuTooSmall {
                usable,
                required: min_required,
            });
        }

        let (ctrl_send, ctrl_recv) =
            tokio::time::timeout(ACCEPT_HANDSHAKE_TIMEOUT, conn.accept_bi())
                .await
                .map_err(|_| {
                    conn.close(3u32.into(), b"control stream timeout");
                    TransportError::Closed("quic accept control stream timed out".into())
                })?
                .map_err(|e| TransportError::Closed(format!("quic accept control stream: {e}")))?;

        let local_port = self.endpoint.local_addr().map(|a| a.port()).unwrap_or(0);
        Ok(QuicPeerConn {
            conn,
            peer_node_id,
            local_port,
            ctrl_send: Arc::new(Mutex::new(ctrl_send)),
            ctrl_recv: Arc::new(Mutex::new(ctrl_recv)),
        })
    }

    pub async fn accept(&self, required_inner_mtu: u16) -> Result<QuicPeerConn, TransportError> {
        let incoming = self.accept_incoming().await?;
        self.finish_accept(incoming, required_inner_mtu).await
    }
}

fn build_transport_config() -> Arc<TransportConfig> {
    let mut cfg = TransportConfig::default();
    // Allow power-aware dataplane probes (up to 60s in Idle mode) to govern keepalive cadence
    // instead of waking mobile radios every few seconds with transport-level QUIC PINGs.
    cfg.max_idle_timeout(Some(Duration::from_secs(180).try_into().unwrap()));
    cfg.keep_alive_interval(None);
    cfg.initial_rtt(Duration::from_millis(80));
    cfg.datagram_receive_buffer_size(Some(QUIC_DGRAM_RECV_BUF_BYTES));
    cfg.datagram_send_buffer_size(QUIC_DGRAM_BUF_BYTES);
    cfg.send_window(8 * 1024 * 1024);
    // Negotiate RFC 9000 ACK Frequency (gracefully ignored by peers without the extension):
    // ACK every ~11 packets at high packet rates (5.5x fewer QUIC ACK packets/sec) while keeping
    // max_ack_delay at 2ms and reordering_threshold at 2 so weak-net & loss recovery stay snappy.
    let mut ack_freq = quinn::AckFrequencyConfig::default();
    ack_freq
        .ack_eliciting_threshold(10u32.into())
        .max_ack_delay(Some(Duration::from_millis(2)))
        .reordering_threshold(2u32.into());
    cfg.ack_frequency_config(Some(ack_freq));
    cfg.congestion_controller_factory(Arc::new(BbrConfig::default()));
    Arc::new(cfg)
}

fn extract_quic_peer_node_id(conn: &Connection) -> Result<NodeId, TransportError> {
    let identity = conn
        .peer_identity()
        .ok_or_else(|| TransportError::Cert("quic peer presented no identity".into()))?;
    let certs = identity
        .downcast::<Vec<rustls_pki_types::CertificateDer<'static>>>()
        .map_err(|_| TransportError::Cert("unexpected quic peer identity type".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| TransportError::Cert("empty quic peer certificate chain".into()))?;
    extract_node_id_from_cert_der(leaf.as_ref())
}
