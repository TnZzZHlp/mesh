use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use mesh_protocol::{
    ControlMessage, DATA_HEADER_LEN, DataHeader, FrameKind, MAX_CONTROL_FRAME_LEN, NodeId,
    validate_tcp_frame_len,
};
use rustls::{ClientConfig, ServerConfig};
use socket2::{SockRef, Socket};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::debug;

use crate::error::TransportError;
use crate::pki::{extract_node_id_from_cert_der, server_name_for_node};

const CONTROL_QUEUE_CAP: usize = 128;
const DATA_QUEUE_CAP: usize = 512;
const READ_BATCH_FRAMES: usize = 128;
const WRITE_BATCH_MAX_BYTES: usize = 64 * 1024;
const WRITE_BUFFER_CAP: usize = 72 * 1024;
const WRITE_BATCH_MAX_FRAMES: usize = 128;
const READ_BUF_CAP: usize = 256 * 1024;
const TCP_SOCK_BUF_BYTES: usize = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const TCP_NOTSENT_LOWAT_DEFAULT: u32 = 32 * 1024;
#[cfg(target_os = "linux")]
const TCP_NOTSENT_LOWAT_FAST: u32 = 512 * 1024;

#[derive(Clone)]
pub struct TcpDial {
    local: IpAddr,
    remote: SocketAddr,
    config: Arc<ClientConfig>,
}

impl TcpDial {
    pub async fn connect(&self, peer: NodeId, mtu: u16) -> Result<TcpPeerConn, TransportError> {
        connect_tcp_peer_from(
            Some(self.local),
            self.remote,
            peer,
            self.config.clone(),
            mtu,
        )
        .await
    }
}

/// Authenticated TCP/TLS peer connection with bounded control-prioritized coalescing writer
/// and zero-copy batched framing reader.
pub struct TcpPeerConn {
    pub dial: Option<TcpDial>,
    peer_node_id: NodeId,
    negotiated_kx: Option<String>,
    max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    ctrl_tx: mpsc::Sender<Bytes>,
    data_tx: DataTx,
    ctrl_rx: mpsc::Receiver<ControlMessage>,
    data_rx: TcpDataReceiver,
    backlog: Arc<Backlog>,
}

impl TcpPeerConn {
    pub fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    pub fn negotiated_kx(&self) -> Option<&str> {
        self.negotiated_kx.as_deref()
    }

    pub fn max_inner_mtu(&self) -> u16 {
        self.max_inner_mtu.load(Ordering::Acquire)
    }

    pub fn set_max_inner_mtu(&self, mtu: u16) {
        self.max_inner_mtu.store(mtu, Ordering::Release);
    }

    pub fn try_send_data(&self, frame: Bytes) -> Result<(), TransportError> {
        self.data_tx.try_send(TxItem::One(frame))
    }

    pub async fn send_data(&self, frame: Bytes) -> Result<(), TransportError> {
        self.data_tx.send(frame).await
    }

    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        let frame = msg.encode_frame()?;
        self.ctrl_tx
            .send(frame)
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))
    }

    pub async fn recv_data(&mut self) -> Result<Bytes, TransportError> {
        self.data_rx
            .recv()
            .await
            .ok_or_else(|| TransportError::Closed("tcp reader closed".into()))
    }

    pub async fn recv_control(&mut self) -> Result<ControlMessage, TransportError> {
        self.ctrl_rx
            .recv()
            .await
            .ok_or_else(|| TransportError::Closed("tcp control reader closed".into()))
    }

    pub fn split(self) -> (TcpPeerSender, TcpPeerReceiver) {
        (
            TcpPeerSender {
                peer_node_id: self.peer_node_id,
                max_inner_mtu: self.max_inner_mtu,
                ctrl_tx: self.ctrl_tx,
                data_tx: self.data_tx,
                backlog: self.backlog,
            },
            TcpPeerReceiver {
                peer_node_id: self.peer_node_id,
                ctrl_rx: self.ctrl_rx,
                data_rx: self.data_rx,
            },
        )
    }
}

#[derive(Clone)]
pub struct TcpPeerSender {
    pub peer_node_id: NodeId,
    max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    ctrl_tx: mpsc::Sender<Bytes>,
    data_tx: DataTx,
    backlog: Arc<Backlog>,
}

impl TcpPeerSender {
    pub fn max_inner_mtu(&self) -> u16 {
        self.max_inner_mtu
            .load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn set_max_inner_mtu(&self, mtu: u16) {
        self.max_inner_mtu
            .store(mtu, std::sync::atomic::Ordering::Release);
    }
    #[inline]
    pub fn try_send_data(&self, frame: Bytes) -> Result<(), TransportError> {
        self.data_tx.try_send(TxItem::One(frame))
    }

    pub fn try_send_batch(&self, frames: Vec<Bytes>) -> Result<(), TransportError> {
        if frames.is_empty() {
            return Ok(());
        }
        self.data_tx.try_send(TxItem::Batch(frames))
    }

    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        let frame = msg.encode_frame()?;
        self.ctrl_tx
            .send(frame)
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))
    }

    pub fn try_send_gso(
        &self,
        header: DataHeader,
        buffer: &mut Vec<u8>,
        n: usize,
    ) -> Result<(), TransportError> {
        let cur_mtu = self.max_inner_mtu();
        let Some(validated) = mesh_protocol::gso::ValidatedGso::new(buffer, n, cur_mtu) else {
            return Err(TransportError::Tls("invalid TCP GSO payload".into()));
        };
        self.try_send_gso_validated(header, validated)
    }

    /// Enqueue a TCP GSO buffer whose virtio/IP/TCP header has already been validated
    /// into a `ValidatedGso` borrowing proof token.
    pub fn try_send_gso_validated(
        &self,
        header: DataHeader,
        validated: mesh_protocol::gso::ValidatedGso<'_>,
    ) -> Result<(), TransportError> {
        use mesh_protocol::gso::{BUFFER_LEN, HEADROOM};
        let cur_mtu = self.max_inner_mtu();
        let (buffer, n, mtu) = validated.into_parts();
        if mtu != cur_mtu || buffer.len() != BUFFER_LEN || n > BUFFER_LEN - HEADROOM {
            return Err(TransportError::Tls("invalid TCP GSO payload".into()));
        }
        let frames = n.div_ceil(usize::from(cur_mtu));
        let len = HEADROOM + n;
        self.data_tx.try_enqueue(frames, len, || {
            buffer[..2].fill(0);
            buffer[2..6].copy_from_slice(&((len - 6) as u32).to_be_bytes());
            header.encode((&mut buffer[6..HEADROOM]).try_into().unwrap());
            let next = self
                .backlog
                .gso
                .lock()
                .unwrap()
                .pop()
                .unwrap_or_else(|| vec![0; BUFFER_LEN]);
            TxItem::Gso {
                buffer: std::mem::replace(buffer, next),
                len,
                frames,
            }
        })
    }

    pub fn try_send_ip_batch(&self, packets: &[(DataHeader, &[u8])]) -> Result<(), TransportError> {
        if packets.is_empty() {
            return Ok(());
        }
        if packets.len() > WRITE_BATCH_MAX_FRAMES {
            return Err(TransportError::QueueFull);
        }
        let mut wire = self.backlog.take_buffer();
        let limit = (DATA_HEADER_LEN + usize::from(self.max_inner_mtu())).min(u16::MAX as usize);
        for (header, payload) in packets {
            let size = DATA_HEADER_LEN + payload.len();
            if size > limit {
                self.backlog.recycle(wire);
                return Err(mesh_protocol::ProtocolError::FrameTooLarge { size, limit }.into());
            }
            wire.put_u16(size as u16);
            let mut encoded = [0; DATA_HEADER_LEN];
            header.encode(&mut encoded);
            wire.put_slice(&encoded);
            wire.put_slice(payload);
        }
        let bytes = wire.len();
        let mut wire = Some(wire);
        let res = self.data_tx.try_enqueue(packets.len(), bytes, || {
            TxItem::Wire(wire.take().unwrap(), packets.len())
        });
        if let Some(unused) = wire {
            self.backlog.recycle(unused);
        }
        res
    }

    #[inline]
    pub fn queue_len_approx(&self) -> usize {
        DATA_QUEUE_CAP - self.backlog.slots.available_permits()
    }

    #[inline]
    pub fn queued_bytes_approx(&self) -> usize {
        self.queued_bytes(false)
    }

    pub fn queued_bytes(&self, include_unacked: bool) -> usize {
        self.buffered_bytes() + self.backlog.socket_queue(include_unacked)
    }

    pub fn buffered_bytes(&self) -> usize {
        self.backlog.bytes.load(Ordering::Relaxed) + self.backlog.writing.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn queue_cap(&self) -> usize {
        DATA_QUEUE_CAP
    }

    pub fn set_fast_mode(&self, fast: bool) {
        self.backlog.fast_mode.store(fast, Ordering::Relaxed);
        #[cfg(target_os = "linux")]
        {
            let mut applied = self.backlog.applied_fast_lowat.lock().unwrap();
            if *applied == Some(fast) {
                return;
            }
            if let Some(socket) = self.backlog.socket.upgrade() {
                let lowat = if fast {
                    TCP_NOTSENT_LOWAT_FAST
                } else {
                    TCP_NOTSENT_LOWAT_DEFAULT
                };
                if unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        libc::TCP_NOTSENT_LOWAT,
                        (&lowat as *const u32).cast(),
                        size_of_val(&lowat) as libc::socklen_t,
                    )
                } == 0
                {
                    *applied = Some(fast);
                } else {
                    debug!(
                        error = %std::io::Error::last_os_error(),
                        fast,
                        "failed to update TCP_NOTSENT_LOWAT"
                    );
                }
            }
        }
    }
}

pub struct TcpPeerReceiver {
    pub peer_node_id: NodeId,
    pub ctrl_rx: mpsc::Receiver<ControlMessage>,
    pub data_rx: TcpDataReceiver,
}

pub struct TcpDataReceiver {
    batches: mpsc::Receiver<Vec<Bytes>>,
    pending: std::vec::IntoIter<Bytes>,
}

impl TcpDataReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        if self.pending.len() == 0 {
            self.pending = self.batches.recv().await?.into_iter();
        }
        self.pending.next()
    }

    pub fn try_recv(&mut self) -> Result<Bytes, mpsc::error::TryRecvError> {
        loop {
            if let Some(frame) = self.pending.next() {
                return Ok(frame);
            }
            self.pending = self.batches.try_recv()?.into_iter();
        }
    }

    pub async fn recv_batch(&mut self) -> Option<Vec<Bytes>> {
        if self.pending.len() > 0 {
            return Some(self.pending.by_ref().collect());
        }
        let mut frames = self.batches.recv().await?;
        while frames.len() < 64 {
            let Ok(next) = self.batches.try_recv() else {
                break;
            };
            frames.extend(next);
        }
        Some(frames)
    }
}

struct Backlog {
    gso: std::sync::Mutex<Vec<Vec<u8>>>,
    pool: std::sync::Mutex<Vec<BytesMut>>,
    slots: Semaphore,
    bytes: AtomicUsize,
    writing: AtomicUsize,
    fast_mode: AtomicBool,
    #[cfg(target_os = "linux")]
    applied_fast_lowat: std::sync::Mutex<Option<bool>>,
    #[cfg(target_os = "linux")]
    socket: std::sync::Weak<Socket>,
}

impl Backlog {
    fn take_buffer(&self) -> BytesMut {
        self.pool
            .try_lock()
            .ok()
            .and_then(|mut pool| pool.pop())
            .unwrap_or_else(|| BytesMut::with_capacity(WRITE_BUFFER_CAP))
    }

    fn recycle(&self, mut buf: BytesMut) {
        if buf.capacity() <= 2 * WRITE_BUFFER_CAP
            && let Ok(mut pool) = self.pool.try_lock()
            && pool.len() < 16
        {
            buf.clear();
            pool.push(buf);
        }
    }

    fn socket_queue(&self, include_unacked: bool) -> usize {
        #[cfg(not(target_os = "linux"))]
        let _ = include_unacked;
        #[cfg(target_os = "linux")]
        if let Some(socket) = self.socket.upgrade() {
            const SIOCOUTQNSD: libc::c_ulong = 0x894B;
            let mut bytes: libc::c_int = 0;
            let request = if include_unacked {
                libc::TIOCOUTQ as libc::c_ulong
            } else {
                SIOCOUTQNSD
            };
            if unsafe { libc::ioctl(socket.as_raw_fd(), request as _, &mut bytes) } == 0 {
                return bytes.max(0) as usize;
            }
        }
        0
    }
}

fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "linux")]
    {
        let lowat: u32 = TCP_NOTSENT_LOWAT_DEFAULT;
        if unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&lowat as *const u32).cast(),
                size_of_val(&lowat) as libc::socklen_t,
            )
        } != 0
        {
            debug!(error = %std::io::Error::last_os_error(), "TCP_NOTSENT_LOWAT unavailable");
        }
    }
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_keepalive(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::time::Duration;
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(60))
            .with_interval(Duration::from_secs(15))
            .with_retries(4);
        if let Err(e) = sock_ref.set_tcp_keepalive(&keepalive) {
            debug!(error = %e, "TCP keepalive tuning unavailable");
        }
        if let Err(e) = sock_ref.set_tcp_user_timeout(Some(Duration::from_secs(30))) {
            debug!(error = %e, "TCP_USER_TIMEOUT unavailable");
        }
    }
    let _ = sock_ref.set_send_buffer_size(TCP_SOCK_BUF_BYTES);
    let _ = sock_ref.set_recv_buffer_size(TCP_SOCK_BUF_BYTES);
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) back to plain IPv4 SocketAddr
/// so dual-stack listeners report true IPv4 family and IP.
#[inline]
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        v4 => v4,
    }
}

/// Connect over TCP + mutual TLS 1.3 (X25519MLKEM768).
pub async fn connect_tcp_peer(
    addr: SocketAddr,
    expected_peer: NodeId,
    client_cfg: Arc<ClientConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError> {
    connect_tcp_peer_from(None, addr, expected_peer, client_cfg, max_inner_mtu).await
}

/// Connect over TCP + mutual TLS 1.3 (X25519MLKEM768), optionally binding to a specific
/// local physical interface IP for multi-NIC path separation.
pub async fn connect_tcp_peer_from(
    local_ip: Option<IpAddr>,
    addr: SocketAddr,
    expected_peer: NodeId,
    client_cfg: Arc<ClientConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError> {
    let stream = if let Some(lip) = local_ip {
        let domain = match addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock = Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        let supports_ipv4 = match addr {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => sock.set_only_v6(false).is_ok(),
            SocketAddr::V6(_) => false,
        };
        let supports_ipv6 = addr.is_ipv6();
        crate::protect_underlay_socket(&sock, Some(lip), supports_ipv4, supports_ipv6)?;
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_send_buffer_size(TCP_SOCK_BUF_BYTES);
        let _ = sock.set_recv_buffer_size(TCP_SOCK_BUF_BYTES);
        sock.bind(&SocketAddr::new(lip, 0).into())?;
        sock.set_nonblocking(true)?;
        let tokio_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
        tokio_sock.connect(addr).await?
    } else {
        let sock = Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        crate::protect_underlay_socket(&sock, None, addr.is_ipv4(), addr.is_ipv6())?;
        sock.set_nonblocking(true)?;
        tokio::net::TcpSocket::from_std_stream(sock.into())
            .connect(addr)
            .await?
    };
    tune_tcp_stream(&stream);
    let dial = TcpDial {
        local: stream.local_addr()?.ip(),
        remote: addr,
        config: client_cfg.clone(),
    };
    let mut conn = connect_tls_stream(stream, expected_peer, client_cfg, max_inner_mtu).await?;
    conn.dial = Some(dial);
    Ok(conn)
}

/// Upgrade any bidirectional byte stream (direct TCP or relayed byte channel) as a TLS client.
pub async fn connect_tls_stream<S>(
    stream: S,
    expected_peer: NodeId,
    client_cfg: Arc<ClientConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let connector = TlsConnector::from(client_cfg);
    let server_name = server_name_for_node(&expected_peer)?;
    let tls = connector
        .connect(
            server_name,
            tokio::io::BufReader::with_capacity(128 * 1024, stream),
        )
        .await
        .map_err(|e| TransportError::Tls(format!("tls client handshake failed: {e}")))?;

    let (_, conn) = tls.get_ref();
    let negotiated_kx = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let peer_certs = conn
        .peer_certificates()
        .ok_or_else(|| TransportError::Cert("server presented no certificate".into()))?;
    let leaf = peer_certs
        .first()
        .ok_or_else(|| TransportError::Cert("empty peer certificate chain".into()))?;
    let actual_node_id = extract_node_id_from_cert_der(leaf.as_ref())?;
    if actual_node_id != expected_peer {
        return Err(TransportError::PeerIdentityMismatch {
            expected: expected_peer.to_hex(),
            actual: actual_node_id.to_hex(),
        });
    }

    Ok(spawn_framed_driver(
        tokio_rustls::TlsStream::from(tls),
        actual_node_id,
        negotiated_kx,
        max_inner_mtu,
    ))
}

/// Upgrade an accepted byte stream (direct TCP or relayed byte channel) as a TLS server.
pub async fn accept_tls_stream<S>(
    stream: S,
    server_cfg: Arc<ServerConfig>,
    max_inner_mtu: u16,
) -> Result<TcpPeerConn, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls = acceptor
        .accept(tokio::io::BufReader::with_capacity(128 * 1024, stream))
        .await
        .map_err(|e| TransportError::Tls(format!("tls server handshake failed: {e}")))?;

    let (_, conn) = tls.get_ref();
    let negotiated_kx = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let peer_certs = conn
        .peer_certificates()
        .ok_or_else(|| TransportError::Cert("client presented no certificate".into()))?;
    let leaf = peer_certs
        .first()
        .ok_or_else(|| TransportError::Cert("empty client certificate chain".into()))?;
    let peer_node_id = extract_node_id_from_cert_der(leaf.as_ref())?;

    Ok(spawn_framed_driver(
        tokio_rustls::TlsStream::from(tls),
        peer_node_id,
        negotiated_kx,
        max_inner_mtu,
    ))
}

pub struct TcpPeerListener {
    // Must be declared before `listener` so Drop unregisters the raw socket
    // handle before the underlying TCP listener closes.
    _underlay_guard: Option<crate::underlay::UnderlaySocketGuard>,
    listener: TcpListener,
    server_cfg: Arc<ServerConfig>,
    max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
}

impl TcpPeerListener {
    pub async fn bind(
        addr: SocketAddr,
        server_cfg: Arc<ServerConfig>,
        max_inner_mtu: u16,
    ) -> Result<Self, TransportError> {
        let domain = match addr {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock = Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        let supports_ipv4 = match addr {
            SocketAddr::V4(_) => true,
            SocketAddr::V6(v6) if v6.ip().is_unspecified() => sock.set_only_v6(false).is_ok(),
            SocketAddr::V6(_) => false,
        };
        let supports_ipv6 = addr.is_ipv6();
        crate::protect_underlay_socket(&sock, Some(addr.ip()), supports_ipv4, supports_ipv6)?;
        let _ = sock.set_reuse_address(true);
        let _ = sock.set_send_buffer_size(TCP_SOCK_BUF_BYTES);
        let _ = sock.set_recv_buffer_size(TCP_SOCK_BUF_BYTES);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;
        sock.listen(1024)?;
        let std_listener: std::net::TcpListener = sock.into();
        let listener = TcpListener::from_std(std_listener)?;
        #[cfg(target_os = "windows")]
        let raw_handle = {
            use std::os::windows::io::AsRawSocket;
            listener.as_raw_socket()
        };
        #[cfg(not(target_os = "windows"))]
        let raw_handle = ();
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
            listener,
            server_cfg,
            max_inner_mtu: Arc::new(std::sync::atomic::AtomicU16::new(max_inner_mtu)),
        })
    }

    pub fn set_max_inner_mtu(&self, mtu: u16) {
        self.max_inner_mtu.store(mtu, Ordering::Release);
    }

    pub fn max_inner_mtu(&self) -> u16 {
        self.max_inner_mtu.load(Ordering::Acquire)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept the next raw TCP connection without blocking on TLS handshake completion.
    pub async fn accept_raw(&self) -> Result<(TcpStream, SocketAddr, SocketAddr), TransportError> {
        let (stream, remote) = self.listener.accept().await?;
        let local = normalize_socket_addr(stream.local_addr()?);
        tune_tcp_stream(&stream);
        Ok((stream, local, normalize_socket_addr(remote)))
    }

    /// Complete the TLS 1.3 handshake for an accepted TCP stream with a bounded timeout.
    /// Returns a `'static` future so callers can spawn handshakes concurrently without borrowing the listener.
    pub fn finish_accept(
        &self,
        stream: TcpStream,
    ) -> impl std::future::Future<Output = Result<TcpPeerConn, TransportError>> + Send + 'static {
        const ACCEPT_TLS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        let server_cfg = self.server_cfg.clone();
        let max_inner_mtu = self.max_inner_mtu.load(Ordering::Acquire);
        async move {
            tokio::time::timeout(
                ACCEPT_TLS_TIMEOUT,
                accept_tls_stream(stream, server_cfg, max_inner_mtu),
            )
            .await
            .map_err(|_| TransportError::Tls("tls server handshake timed out".into()))?
        }
    }

    pub async fn accept(&self) -> Result<(TcpPeerConn, SocketAddr), TransportError> {
        let (conn, _, remote) = self.accept_with_addresses().await?;
        Ok((conn, remote))
    }

    pub async fn accept_with_addresses(
        &self,
    ) -> Result<(TcpPeerConn, SocketAddr, SocketAddr), TransportError> {
        let (stream, local, remote) = self.accept_raw().await?;
        let conn = self.finish_accept(stream).await?;
        Ok((conn, local, remote))
    }
}

#[inline]
fn append_wire_frame(batch: &mut BytesMut, frame: &[u8], max_frame_len: usize) -> bool {
    if frame.is_empty() || frame.len() > max_frame_len || frame.len() > usize::from(u16::MAX) {
        return false;
    }
    batch.put_u16(frame.len() as u16);
    batch.put_slice(frame);
    true
}

enum TxItem {
    One(Bytes),
    Batch(Vec<Bytes>),
    Wire(BytesMut, usize),
    Gso {
        buffer: Vec<u8>,
        len: usize,
        frames: usize,
    },
}

#[derive(Clone)]
struct DataTx {
    tx: mpsc::Sender<TxItem>,
    backlog: Arc<Backlog>,
}

impl DataTx {
    fn try_send(&self, item: TxItem) -> Result<(), TransportError> {
        let (count, bytes) = item.size();
        self.try_enqueue(count, bytes, || item)
    }

    fn try_enqueue(
        &self,
        count: usize,
        bytes: usize,
        make: impl FnOnce() -> TxItem,
    ) -> Result<(), TransportError> {
        let slots = self
            .backlog
            .slots
            .try_acquire_many(count.try_into().map_err(|_| TransportError::QueueFull)?)
            .map_err(|e| match e {
                tokio::sync::TryAcquireError::Closed => {
                    TransportError::Closed("tcp writer closed".into())
                }
                tokio::sync::TryAcquireError::NoPermits => TransportError::QueueFull,
            })?;
        let permit = self.tx.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => TransportError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => {
                TransportError::Closed("tcp writer closed".into())
            }
        })?;
        let item = make();
        self.backlog.bytes.fetch_add(bytes, Ordering::Relaxed);
        slots.forget();
        permit.send(item);
        Ok(())
    }

    async fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        let closed = |_| TransportError::Closed("tcp writer closed".into());
        let slot = self.backlog.slots.acquire().await.map_err(closed)?;
        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))?;
        self.backlog
            .bytes
            .fetch_add(frame.len() + 2, Ordering::Relaxed);
        slot.forget();
        permit.send(TxItem::One(frame));
        Ok(())
    }
}

impl TxItem {
    fn size(&self) -> (usize, usize) {
        let frames = match self {
            Self::One(frame) => std::slice::from_ref(frame),
            Self::Batch(frames) => frames.as_slice(),
            Self::Gso { len, frames, .. } => return (*frames, *len),
            Self::Wire(wire, count) => return (*count, wire.len()),
        };
        (frames.len(), frames.iter().map(|f| f.len() + 2).sum())
    }
}

struct FrameWriter {
    control: mpsc::Receiver<Bytes>,
    data: mpsc::Receiver<TxItem>,
    stashed: Option<TxItem>,
    pending: std::vec::IntoIter<Bytes>,
    batch: BytesMut,
    gso: Vec<(Vec<u8>, usize)>,
    offset: usize,
    max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    backlog: Arc<Backlog>,
}

impl Drop for FrameWriter {
    fn drop(&mut self) {
        self.backlog.slots.close();
    }
}

impl FrameWriter {
    fn fill_batch(&mut self, cx: &mut Context<'_>) -> Poll<bool> {
        let mut count = 0;
        let mut bytes = 0;
        let mut gso_bytes = 0usize;
        let fast = self.backlog.fast_mode.load(Ordering::Relaxed);
        let max_gso = if fast { 4 } else { 1 };
        let max_len = MAX_CONTROL_FRAME_LEN
            .max(DATA_HEADER_LEN + usize::from(self.max_inner_mtu.load(Ordering::Acquire)));
        for _ in 0..WRITE_BATCH_MAX_FRAMES {
            if self.batch.len() >= WRITE_BATCH_MAX_BYTES {
                break;
            }
            let empty = self.batch.is_empty() && self.gso.is_empty();
            let ctrl = if !self.gso.is_empty() {
                None
            } else if empty {
                match self.control.poll_recv(cx) {
                    Poll::Ready(None) => return Poll::Ready(false),
                    Poll::Ready(frame) => frame,
                    Poll::Pending => None,
                }
            } else {
                self.control.try_recv().ok()
            };
            let frame = if let Some(frame) = ctrl {
                frame
            } else {
                let frame = if !self.gso.is_empty() {
                    let Ok(item) = self.data.try_recv() else {
                        break;
                    };
                    match item {
                        TxItem::Gso {
                            buffer: buf,
                            len,
                            frames,
                        } => {
                            count += frames;
                            bytes += len;
                            gso_bytes += len;
                            self.gso.push((buf, len));
                            if self.gso.len() >= max_gso
                                || self.batch.len() + gso_bytes >= 256 * 1024
                            {
                                break;
                            }
                            continue;
                        }
                        other => {
                            self.stashed = Some(other);
                            break;
                        }
                    }
                } else if let Some(frame) = self.pending.next() {
                    frame
                } else {
                    let item = if let Some(item) = self.stashed.take() {
                        item
                    } else if empty {
                        let Some(item) = ready!(self.data.poll_recv(cx)) else {
                            return Poll::Ready(false);
                        };
                        item
                    } else {
                        let Ok(item) = self.data.try_recv() else {
                            break;
                        };
                        item
                    };
                    match item {
                        TxItem::One(frame) => frame,
                        TxItem::Gso {
                            buffer: buf,
                            len,
                            frames,
                        } => {
                            count += frames;
                            bytes += len;
                            gso_bytes += len;
                            self.gso.push((buf, len));
                            if self.gso.len() >= max_gso
                                || self.batch.len() + gso_bytes >= 256 * 1024
                            {
                                break;
                            }
                            continue;
                        }
                        TxItem::Wire(mut wire, frames) => {
                            bytes += wire.len();
                            count += frames;
                            if self.batch.is_empty() {
                                std::mem::swap(&mut self.batch, &mut wire);
                            } else {
                                self.batch.extend_from_slice(&wire);
                            }
                            self.backlog.recycle(wire);
                            if count >= WRITE_BATCH_MAX_FRAMES {
                                break;
                            }
                            continue;
                        }
                        TxItem::Batch(frames) => {
                            self.pending = frames.into_iter();
                            self.pending.next().unwrap()
                        }
                    }
                };
                count += 1;
                bytes += frame.len() + 2;
                frame
            };
            if !append_wire_frame(&mut self.batch, &frame, max_len) {
                return Poll::Ready(false);
            }
        }
        if count != 0 {
            self.backlog.slots.add_permits(count);
            self.backlog.bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        self.backlog.writing.store(
            self.batch.len() + gso_bytes,
            Ordering::Relaxed,
        );
        Poll::Ready(true)
    }

    fn poll_tls<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
    ) -> Poll<std::io::Result<()>> {
        let fast = self.backlog.fast_mode.load(Ordering::Relaxed);
        let budget = if fast { 16 } else { 4 };
        let mut written_this_poll = 0usize;
        for _ in 0..budget {
            // Drain any previously encrypted TLS ciphertext before encrypting more.
            while tls_wants_write(stream) {
                if ready!(poll_write_tls(stream, cx))? == 0 {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
            }
            if self.batch.is_empty() && self.gso.is_empty() {
                if !ready!(self.fill_batch(cx)) {
                    return Poll::Ready(Ok(()));
                }
            }
            let total = self.batch.len() + self.gso.iter().map(|g| g.1).sum::<usize>();
            while self.offset < total {
                // Feed all slices in this batch into rustls before flushing via a single writev.
                let before = self.offset;
                let mut skip = self.offset;
                let mut filled = false;
                if !self.batch.is_empty() {
                    if skip < self.batch.len() {
                        let rem = self.batch.len() - skip;
                        let n = tls_encrypt_slice(stream, &self.batch[skip..])?;
                        self.offset += n;
                        skip = 0;
                        if n < rem {
                            filled = true;
                        }
                    } else {
                        skip -= self.batch.len();
                    }
                }
                if !filled {
                    for (buf, len) in &self.gso {
                        if skip < *len {
                            let rem = *len - skip;
                            let n = tls_encrypt_slice(stream, &buf[skip..*len])?;
                            self.offset += n;
                            skip = 0;
                            if n < rem {
                                break;
                            }
                        } else {
                            skip -= *len;
                        }
                    }
                }
                while tls_wants_write(stream) {
                    if ready!(poll_write_tls(stream, cx))? == 0 {
                        return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                    }
                }
                ready!(poll_flush_underlay(stream, cx))?;
                if self.offset == before {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
            }
            written_this_poll += total;
            if !self.gso.is_empty() {
                let mut pool = self.backlog.gso.lock().unwrap();
                for (buf, _) in self.gso.drain(..) {
                    if pool.len() < 16 {
                        pool.push(buf);
                    }
                }
            }
            self.offset = 0;
            self.batch.clear();
            self.backlog.writing.store(0, Ordering::Relaxed);
            if written_this_poll >= 512 * 1024 {
                break;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[inline]
fn tls_wants_write<S>(stream: &tokio_rustls::TlsStream<tokio::io::BufReader<S>>) -> bool {
    match stream {
        tokio_rustls::TlsStream::Client(tls) => tls.get_ref().1.wants_write(),
        tokio_rustls::TlsStream::Server(tls) => tls.get_ref().1.wants_write(),
    }
}

#[inline]
fn tls_encrypt_slice<S>(
    stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
    data: &[u8],
) -> std::io::Result<usize> {
    use std::io::Write;
    match stream {
        tokio_rustls::TlsStream::Client(tls) => tls.get_mut().1.writer().write(data),
        tokio_rustls::TlsStream::Server(tls) => tls.get_mut().1.writer().write(data),
    }
}

fn poll_write_tls<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<usize>> {
    struct SyncWrite<'a, 'b, W> {
        io: &'a mut W,
        cx: &'a mut Context<'b>,
    }
    impl<W: AsyncWrite + Unpin> std::io::Write for SyncWrite<'_, '_, W> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
            }
        }
        fn write_vectored(&mut self, bufs: &[std::io::IoSlice<'_>]) -> std::io::Result<usize> {
            match Pin::new(&mut *self.io).poll_write_vectored(self.cx, bufs) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            match Pin::new(&mut *self.io).poll_flush(self.cx) {
                Poll::Ready(res) => res,
                Poll::Pending => Err(std::io::ErrorKind::WouldBlock.into()),
            }
        }
    }
    let res = match stream {
        tokio_rustls::TlsStream::Client(tls) => {
            let (io, conn) = tls.get_mut();
            conn.write_tls(&mut SyncWrite {
                io: io.get_mut(),
                cx,
            })
        }
        tokio_rustls::TlsStream::Server(tls) => {
            let (io, conn) = tls.get_mut();
            conn.write_tls(&mut SyncWrite {
                io: io.get_mut(),
                cx,
            })
        }
    };
    match res {
        Ok(n) => Poll::Ready(Ok(n)),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

#[inline]
fn poll_flush_underlay<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<()>> {
    match stream {
        tokio_rustls::TlsStream::Client(tls) => Pin::new(tls.get_mut().0.get_mut()).poll_flush(cx),
        tokio_rustls::TlsStream::Server(tls) => Pin::new(tls.get_mut().0.get_mut()).poll_flush(cx),
    }
}

async fn deliver_frames(
    read_buf: &mut BytesMut,
    max_inner_mtu: &std::sync::atomic::AtomicU16,
    peer_node_id: NodeId,
    ctrl_in_tx: &mpsc::Sender<ControlMessage>,
    data_in_tx: &mpsc::Sender<Vec<Bytes>>,
) -> bool {
    let mut frames = Vec::new();
    let cur_mtu = max_inner_mtu.load(Ordering::Acquire);
    loop {
        if read_buf.len() < 2 {
            break;
        }
        let wire_len = u16::from_be_bytes([read_buf[0], read_buf[1]]);
        let (prefix, frame_len) = if wire_len == 0 {
            if read_buf.len() < 6 {
                break;
            }
            let size = u32::from_be_bytes(read_buf[2..6].try_into().unwrap()) as usize;
            if !(DATA_HEADER_LEN + 1..=mesh_protocol::gso::MAX_GSO_FRAME).contains(&size) {
                return false;
            }
            (6, size)
        } else {
            (
                2,
                match validate_tcp_frame_len(wire_len, cur_mtu) {
                    Ok(n) => n,
                    Err(e) => {
                        debug!(%peer_node_id, error = %e, wire_len, "rejected oversized/invalid tcp frame length");
                        return false;
                    }
                },
            )
        };
        if read_buf.len() < prefix + frame_len {
            break;
        }
        read_buf.advance(prefix);
        let frame = read_buf.split_to(frame_len).freeze();
        let raw = frame[0] == FrameKind::Data as u8 && frame.get(DATA_HEADER_LEN) == Some(&1);
        if prefix == 6 && !raw {
            return false;
        }
        match FrameKind::try_from(frame[0]) {
            Ok(FrameKind::Control) => match ControlMessage::decode_frame(&frame) {
                Ok(msg) => {
                    if ctrl_in_tx.send(msg).await.is_err() {
                        return false;
                    }
                }
                Err(e) => {
                    debug!(%peer_node_id, error = %e, "invalid control frame on tcp");
                    return false;
                }
            },
            Ok(FrameKind::Data | FrameKind::Forward | FrameKind::ForwardV2 | FrameKind::Ping) => {
                if frames.is_empty() {
                    frames.reserve(16);
                }
                frames.push(frame);
                if frames.len() == READ_BATCH_FRAMES
                    && data_in_tx.send(std::mem::take(&mut frames)).await.is_err()
                {
                    return false;
                }
            }
            Err(e) => {
                debug!(%peer_node_id, error = %e, "unknown frame kind on tcp");
                return false;
            }
        }
    }
    if !frames.is_empty() && data_in_tx.send(frames).await.is_err() {
        return false;
    }
    true
}

fn spawn_framed_driver<S>(
    stream: tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
    peer_node_id: NodeId,
    negotiated_kx: Option<String>,
    max_inner_mtu: u16,
) -> TcpPeerConn
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    #[cfg(target_os = "linux")]
    let socket = (stream.get_ref().0.get_ref() as &dyn std::any::Any)
        .downcast_ref::<TcpStream>()
        .and_then(|tcp| SockRef::from(tcp).try_clone().ok())
        .map(Arc::new);
    let backlog = Arc::new(Backlog {
        #[cfg(target_os = "linux")]
        socket: socket.as_ref().map(Arc::downgrade).unwrap_or_default(),
        pool: Default::default(),
        gso: Default::default(),
        slots: Semaphore::new(DATA_QUEUE_CAP),
        bytes: AtomicUsize::new(0),
        writing: AtomicUsize::new(0),
        fast_mode: AtomicBool::new(false),
        #[cfg(target_os = "linux")]
        applied_fast_lowat: std::sync::Mutex::new(None),
    });
    let (ctrl_tx, control) = mpsc::channel(CONTROL_QUEUE_CAP);
    let (tx, data) = mpsc::channel(DATA_QUEUE_CAP);
    let data_tx = DataTx {
        tx,
        backlog: backlog.clone(),
    };
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMessage>(CONTROL_QUEUE_CAP);
    let (data_in_tx, batches) = mpsc::channel::<Vec<Bytes>>(32);
    let shared_mtu = Arc::new(std::sync::atomic::AtomicU16::new(max_inner_mtu));
    let mut writer = FrameWriter {
        control,
        data,
        stashed: None,
        pending: Vec::new().into_iter(),
        batch: BytesMut::with_capacity(WRITE_BUFFER_CAP),
        gso: Vec::with_capacity(4),
        offset: 0,
        max_inner_mtu: shared_mtu.clone(),
        backlog: backlog.clone(),
    };
    let rx_mtu = shared_mtu.clone();

    tokio::spawn(async move {
        #[cfg(target_os = "linux")]
        let _socket = socket;
        let mut stream = stream;
        let mut applied_tls_fast = false;
        let set_tls_limit = |stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>,
                             fast: bool| {
            let limit = Some(if fast {
                512 * 1024
            } else {
                WRITE_BATCH_MAX_BYTES * 2
            });
            match stream {
                tokio_rustls::TlsStream::Client(tls) => tls.get_mut().1.set_buffer_limit(limit),
                tokio_rustls::TlsStream::Server(tls) => tls.get_mut().1.set_buffer_limit(limit),
            }
        };
        set_tls_limit(&mut stream, false);
        let mut slab_size = READ_BUF_CAP;
        let mut read_buf = BytesMut::with_capacity(slab_size);
        let mut retired = std::collections::VecDeque::<BytesMut>::new();
        let drive = async {
            loop {
                if !read_buf.try_reclaim(64 * 1024) {
                    if read_buf.len() > 16 * 1024 {
                        slab_size = READ_BUF_CAP * 2;
                    }
                    let mut slab = retired
                        .iter_mut()
                        .position(|buf| buf.try_reclaim(slab_size))
                        .map(|idx| retired.swap_remove_back(idx).unwrap())
                        .unwrap_or_else(|| BytesMut::with_capacity(slab_size));
                    slab.extend_from_slice(&read_buf);
                    read_buf.clear();
                    while retired.len() >= 4 {
                        retired.pop_front();
                    }
                    retired.push_back(std::mem::replace(&mut read_buf, slab));
                }
                let mut eof = false;
                let read = poll_fn(|cx| {
                    let fast = writer.backlog.fast_mode.load(Ordering::Relaxed);
                    if fast != applied_tls_fast {
                        set_tls_limit(&mut stream, fast);
                        applied_tls_fast = fast;
                    }
                    if let Poll::Ready(result) = writer.poll_tls(cx, &mut stream) {
                        return Poll::Ready(result.map(|_| 0));
                    }
                    let mut total = 0;
                    for _ in 0..32 {
                        match pin!(stream.read_buf(&mut read_buf)).poll(cx) {
                            Poll::Ready(Ok(0)) => {
                                eof = true;
                                break;
                            }
                            Poll::Ready(Ok(n)) => total += n,
                            Poll::Ready(Err(e)) => {
                                debug!(%peer_node_id, error = %e, "tcp read error");
                                eof = true;
                                break;
                            }
                            Poll::Pending if total == 0 => return Poll::Pending,
                            Poll::Pending => break,
                        }
                        if read_buf.capacity() - read_buf.len() < 64 * 1024 {
                            break;
                        }
                    }
                    Poll::Ready(Ok(total))
                })
                .await;
                match read {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        debug!(%peer_node_id, error = %e, "tcp io error");
                        break;
                    }
                }
                let mut deliver = pin!(deliver_frames(
                    &mut read_buf,
                    &rx_mtu,
                    peer_node_id,
                    &ctrl_in_tx,
                    &data_in_tx
                ));
                if !poll_fn(|cx| {
                    if let Poll::Ready(ok) = deliver.as_mut().poll(cx) {
                        return Poll::Ready(ok);
                    }
                    let fast = writer.backlog.fast_mode.load(Ordering::Relaxed);
                    if fast != applied_tls_fast {
                        set_tls_limit(&mut stream, fast);
                        applied_tls_fast = fast;
                    }
                    writer.poll_tls(cx, &mut stream).map(|_| false)
                })
                .await
                    || eof
                {
                    break;
                }
            }
        };
        tokio::select! {
            _ = data_in_tx.closed() => {}
            _ = ctrl_in_tx.closed() => {}
            _ = drive => {}
        }
        writer.backlog.writing.store(0, Ordering::Relaxed);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), stream.shutdown()).await;
    });

    TcpPeerConn {
        dial: None,
        peer_node_id,
        negotiated_kx,
        max_inner_mtu: shared_mtu,
        ctrl_tx,
        data_tx,
        ctrl_rx,
        data_rx: TcpDataReceiver {
            batches,
            pending: Default::default(),
        },
        backlog,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ALPN_MESH_DATA, NetworkCa, build_client_config, build_server_config};
    use mesh_protocol::{
        DEFAULT_INNER_MTU, DataHeader, DeviceIdentity, decode_data_frame, encode_data_datagram,
    };

    #[tokio::test]
    async fn tcp_tls_full_duplex_under_backpressure() {
        async fn send(tx: &TcpPeerSender, tag: u8) {
            let frame = |seq| {
                let hdr = DataHeader::new(0, seq, 1, seq);
                encode_data_datagram(&hdr, &[tag; 1120], DEFAULT_INNER_MTU).unwrap()
            };
            tx.try_send_batch((0..128).map(frame).collect()).unwrap();
            assert_eq!(tx.queue_len_approx(), 128);
            let payload = [tag; 1120];
            let burst: Vec<_> = (128..176)
                .map(|seq| (DataHeader::new(0, seq, 1, seq), payload.as_slice()))
                .collect();
            tx.try_send_ip_batch(&burst).unwrap();
            assert_eq!(tx.queue_len_approx(), 176);
            for seq in 176..8192 {
                tx.data_tx.send(frame(seq)).await.unwrap();
            }
        }
        async fn receive(rx: &mut TcpDataReceiver, tag: u8) {
            for seq in 0..8192 {
                let frame = rx.recv().await.unwrap();
                let (hdr, payload) = decode_data_frame(&frame, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
                assert_eq!(payload, &[tag; 1120]);
            }
        }

        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            let ca = NetworkCa::generate("duplex").unwrap();
            let a = DeviceIdentity::from_secret_bytes([1; 32]);
            let b = DeviceIdentity::from_secret_bytes([2; 32]);
            let server =
                build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
            let client =
                build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
            let listener =
                TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server, DEFAULT_INNER_MTU)
                    .await
                    .unwrap();
            let connect = connect_tcp_peer(
                listener.local_addr().unwrap(),
                b.node_id(),
                client,
                DEFAULT_INNER_MTU,
            );
            let (a, b) = tokio::join!(connect, listener.accept());
            let (a_tx, mut a_rx) = a.unwrap().split();
            let (b_tx, mut b_rx) = b.unwrap().0.split();
            use mesh_protocol::gso::{BUFFER_LEN, HEADROOM, VNET_LEN};
            let mut buffer = vec![0; BUFFER_LEN];
            let raw = &mut buffer[HEADROOM..];
            raw[..VNET_LEN].copy_from_slice(&[1, 1, 40, 0, 56, 4, 20, 0, 16, 0]);
            raw[10] = 0x45;
            raw[12..14].copy_from_slice(&u16::MAX.to_be_bytes());
            raw[19] = 6;
            raw[42] = 0x50;
            let expected = raw.to_vec();
            a_tx.try_send_gso(DataHeader::new(0, 42, 1, 1), &mut buffer, expected.len())
                .unwrap();
            buffer.fill(0xff);
            let frame = b_rx.data_rx.recv().await.unwrap();
            assert_eq!(DataHeader::decode(&frame).unwrap().packet_seq, 42);
            assert_eq!(&frame[DATA_HEADER_LEN..], expected);

            tokio::join!(send(&a_tx, 1), async {
                while b_rx.data_rx.batches.capacity() != 0 {
                    tokio::task::yield_now().await;
                }
                b_tx.send_control(&ControlMessage::ProbePing(mesh_protocol::ProbePing {
                    probe_id: 7,
                    tx_mono_us: 42,
                }))
                .await
                .unwrap();
                assert!(matches!(
                    a_rx.ctrl_rx.recv().await,
                    Some(ControlMessage::ProbePing(_))
                ));
                tokio::join!(
                    send(&b_tx, 2),
                    receive(&mut a_rx.data_rx, 2),
                    receive(&mut b_rx.data_rx, 1)
                );
            });
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hot_update_mtu_allows_1280_on_existing_and_new_connections() {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let ca = NetworkCa::generate("mtu-hot-update").unwrap();
            let a = DeviceIdentity::from_secret_bytes([11; 32]);
            let b = DeviceIdentity::from_secret_bytes([12; 32]);
            let server =
                build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
            let client =
                build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();

            let listener = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server, 1200)
                .await
                .unwrap();
            assert_eq!(listener.max_inner_mtu(), 1200);

            let connect = connect_tcp_peer(
                listener.local_addr().unwrap(),
                b.node_id(),
                client.clone(),
                1200,
            );
            let (a_conn, b_conn) = tokio::join!(connect, listener.accept());
            let (a_tx, mut a_rx) = a_conn.unwrap().split();
            let (b_tx, mut b_rx) = b_conn.unwrap().0.split();

            let payload_v6 = vec![0x60u8; 1280];

            // At MTU 1200, try_send_ip_batch MUST reject a 1280-byte IPv6 payload.
            assert!(
                a_tx.try_send_ip_batch(&[(DataHeader::new(0, 1, 1, 1), payload_v6.as_slice())])
                    .is_err()
            );

            // Hot-upgrade existing TCP connection from 1200 -> 1280 on both sides.
            a_tx.set_max_inner_mtu(1280);
            b_tx.set_max_inner_mtu(1280);

            a_tx.try_send_ip_batch(&[(DataHeader::new(0, 2, 1, 2), payload_v6.as_slice())])
                .unwrap();
            let got_b = b_rx.data_rx.recv().await.unwrap();
            let (hdr_b, decoded_b) = decode_data_frame(&got_b, 1280).unwrap();
            assert_eq!(hdr_b.packet_seq, 2);
            assert_eq!(decoded_b.len(), 1280);

            b_tx.try_send_ip_batch(&[(DataHeader::new(0, 3, 1, 3), payload_v6.as_slice())])
                .unwrap();
            let got_a = a_rx.data_rx.recv().await.unwrap();
            let (hdr_a, decoded_a) = decode_data_frame(&got_a, 1280).unwrap();
            assert_eq!(hdr_a.packet_seq, 3);
            assert_eq!(decoded_a.len(), 1280);

            // Hot-downgrade back to 1200: 1280-byte IP batch MUST be rejected again.
            a_tx.set_max_inner_mtu(1200);
            assert!(
                a_tx.try_send_ip_batch(&[(DataHeader::new(0, 4, 1, 4), payload_v6.as_slice())])
                    .is_err()
            );

            // Hot-upgrade listener and verify subsequent accepted connections inherit 1280.
            listener.set_max_inner_mtu(1280);
            assert_eq!(listener.max_inner_mtu(), 1280);
            let connect2 =
                connect_tcp_peer(listener.local_addr().unwrap(), b.node_id(), client, 1280);
            let (a2, b2) = tokio::join!(connect2, listener.accept());
            let (a2_tx, _a2_rx) = a2.unwrap().split();
            let (b2_tx, mut b2_rx) = b2.unwrap().0.split();
            assert_eq!(b2_tx.max_inner_mtu(), 1280);
            a2_tx
                .try_send_ip_batch(&[(DataHeader::new(0, 5, 1, 5), payload_v6.as_slice())])
                .unwrap();
            let got2 = b2_rx.data_rx.recv().await.unwrap();
            let (hdr2, decoded2) = decode_data_frame(&got2, 1280).unwrap();
            assert_eq!(hdr2.packet_seq, 5);
            assert_eq!(decoded2.len(), 1280);
        })
        .await
        .unwrap();
    }
}
