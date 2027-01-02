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

pub(crate) const CONTROL_QUEUE_CAP: usize = 128;
pub(crate) const DATA_QUEUE_CAP: usize = 512;
pub(crate) const READ_BATCH_FRAMES: usize = 128;
const WRITE_BATCH_MAX_BYTES: usize = 64 * 1024;
pub(crate) const WRITE_BUFFER_CAP: usize = 72 * 1024;
const WRITE_BATCH_MAX_FRAMES: usize = 128;
pub(crate) const READ_BUF_CAP: usize = 256 * 1024;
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

/// Inbound event produced by `TcpDirectReceiver::recv_event` (zero-hop RX on `fast_tls`).
pub enum TcpRxEvent {
    Control(ControlMessage),
    Data(Vec<Bytes>),
}

pub(crate) enum TcpPeerRx {
    Channel {
        ctrl_rx: mpsc::Receiver<ControlMessage>,
        data_rx: TcpDataReceiver,
        ctrl_open: bool,
    },
    FastTls(Box<crate::fast_tls::FastTlsRx>),
}

/// Authenticated TCP/TLS peer connection with bounded control-prioritized coalescing writer
/// and zero-copy batched framing reader.
pub struct TcpPeerConn {
    pub dial: Option<TcpDial>,
    pub(crate) peer_node_id: NodeId,
    pub(crate) negotiated_kx: Option<String>,
    pub(crate) max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    pub(crate) ctrl_tx: mpsc::Sender<QueuedControl>,
    pub(crate) data_tx: DataTx,
    pub(crate) rx: TcpPeerRx,
    pub(crate) backlog: Arc<Backlog>,
    pub(crate) direct_tx: Option<Arc<crate::fast_tls::FastTlsDirectTx>>,
    pub(crate) fast_tls: bool,
}

/// Drop-accounted queued control frame. Even if `FrameWriter::drop` closes & drains the channel
/// while a sender still holds an outstanding Tokio `mpsc::Permit`, Tokio drops the `QueuedControl`
/// upon `permit.send`, reconciling `ctrl_pending` cleanly without leaks or underflow.
pub(crate) struct QueuedControl {
    frame: Option<Bytes>,
    backlog: Arc<Backlog>,
}

impl QueuedControl {
    pub(crate) fn new(frame: Bytes, backlog: Arc<Backlog>) -> Self {
        backlog.ctrl_pending.fetch_add(1, Ordering::Release);
        Self {
            frame: Some(frame),
            backlog,
        }
    }

    #[inline]
    fn into_frame(mut self) -> Bytes {
        self.frame.take().expect("QueuedControl consumed once")
    }
}

impl Drop for QueuedControl {
    fn drop(&mut self) {
        if self.frame.is_some() {
            self.backlog.ctrl_pending.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Drop-accounted queued data item. Owns both `backlog.bytes` and `backlog.slots` permits across
/// channel queuing and outstanding Tokio `mpsc::Permit` reservations so writer shutdown can never
/// leak queue occupancy or phantom byte accounting.
pub(crate) struct QueuedData {
    item: Option<TxItem>,
    slots: usize,
    bytes: usize,
    backlog: Arc<Backlog>,
}

impl QueuedData {
    fn new(item: TxItem, slots: usize, bytes: usize, backlog: Arc<Backlog>) -> Self {
        backlog.bytes.fetch_add(bytes, Ordering::Release);
        Self {
            item: Some(item),
            slots,
            bytes,
            backlog,
        }
    }

    #[inline]
    fn is_gso(&self) -> bool {
        matches!(self.item, Some(TxItem::Gso { .. }))
    }

    #[inline]
    fn into_parts(mut self) -> (TxItem, usize, usize) {
        let item = self.item.take().expect("QueuedData consumed once");
        let slots = std::mem::replace(&mut self.slots, 0);
        let bytes = std::mem::replace(&mut self.bytes, 0);
        (item, slots, bytes)
    }
}

impl Drop for QueuedData {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.backlog.bytes.fetch_sub(self.bytes, Ordering::AcqRel);
        }
        if self.slots > 0 {
            self.backlog.slots.add_permits(self.slots);
        }
    }
}

impl TcpPeerConn {
    pub fn is_fast_tls(&self) -> bool {
        self.fast_tls
    }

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
        if let Some(direct) = &self.direct_tx {
            match direct.try_send_frame_direct(&frame, MAX_CONTROL_FRAME_LEN) {
                crate::fast_tls::DirectTxResult::Sent => return Ok(()),
                crate::fast_tls::DirectTxResult::Error(err) => return Err(err),
                crate::fast_tls::DirectTxResult::FallbackQueue => {}
            }
        }
        let queued = QueuedControl::new(frame, self.backlog.clone());
        let permit = self
            .ctrl_tx
            .reserve()
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))?;
        self.backlog.publish_control(permit, queued)
    }

    pub async fn recv_data(&mut self) -> Result<Bytes, TransportError> {
        match &mut self.rx {
            TcpPeerRx::Channel { data_rx, .. } => data_rx
                .recv()
                .await
                .ok_or_else(|| TransportError::Closed("tcp reader closed".into())),
            TcpPeerRx::FastTls(rx) => rx
                .recv_data()
                .await
                .ok_or_else(|| TransportError::Closed("tcp reader closed".into())),
        }
    }

    pub async fn recv_control(&mut self) -> Result<ControlMessage, TransportError> {
        match &mut self.rx {
            TcpPeerRx::Channel { ctrl_rx, .. } => ctrl_rx
                .recv()
                .await
                .ok_or_else(|| TransportError::Closed("tcp control reader closed".into())),
            TcpPeerRx::FastTls(rx) => rx.recv_control().await,
        }
    }

    /// Split into sender and zero-hop direct receiver (no intermediate RX task/channel on fast_tls).
    pub fn split_direct(self) -> (TcpPeerSender, TcpDirectReceiver) {
        (
            TcpPeerSender {
                peer_node_id: self.peer_node_id,
                max_inner_mtu: self.max_inner_mtu,
                ctrl_tx: self.ctrl_tx,
                data_tx: self.data_tx,
                backlog: self.backlog,
                direct_tx: self.direct_tx,
            },
            TcpDirectReceiver {
                peer_node_id: self.peer_node_id,
                rx: self.rx,
            },
        )
    }

    pub fn split(self) -> (TcpPeerSender, TcpPeerReceiver) {
        let (ctrl_rx, data_rx) = match self.rx {
            TcpPeerRx::Channel {
                ctrl_rx, data_rx, ..
            } => (ctrl_rx, data_rx),
            TcpPeerRx::FastTls(rx) => crate::fast_tls::spawn_rx_bridge(*rx),
        };
        (
            TcpPeerSender {
                peer_node_id: self.peer_node_id,
                max_inner_mtu: self.max_inner_mtu,
                ctrl_tx: self.ctrl_tx,
                data_tx: self.data_tx,
                backlog: self.backlog,
                direct_tx: self.direct_tx,
            },
            TcpPeerReceiver {
                peer_node_id: self.peer_node_id,
                ctrl_rx,
                data_rx,
            },
        )
    }
}

#[derive(Clone)]
pub struct TcpPeerSender {
    pub peer_node_id: NodeId,
    max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    pub(crate) ctrl_tx: mpsc::Sender<QueuedControl>,
    pub(crate) data_tx: DataTx,
    pub(crate) backlog: Arc<Backlog>,
    pub(crate) direct_tx: Option<Arc<crate::fast_tls::FastTlsDirectTx>>,
}

impl TcpPeerSender {
    #[inline]
    pub fn supports_direct_tx(&self) -> bool {
        self.direct_tx.is_some()
    }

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
        if let Some(direct) = &self.direct_tx {
            let max_len = MAX_CONTROL_FRAME_LEN.max(DATA_HEADER_LEN + usize::from(self.max_inner_mtu()));
            match direct.try_send_frame_direct(&frame, max_len) {
                crate::fast_tls::DirectTxResult::Sent => return Ok(()),
                crate::fast_tls::DirectTxResult::Error(err) => return Err(err),
                crate::fast_tls::DirectTxResult::FallbackQueue => {}
            }
        }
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
        if let Some(direct) = &self.direct_tx {
            match direct.try_send_frame_direct(&frame, MAX_CONTROL_FRAME_LEN) {
                crate::fast_tls::DirectTxResult::Sent => return Ok(()),
                crate::fast_tls::DirectTxResult::Error(err) => return Err(err),
                crate::fast_tls::DirectTxResult::FallbackQueue => {}
            }
        }
        let queued = QueuedControl::new(frame, self.backlog.clone());
        let permit = self
            .ctrl_tx
            .reserve()
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))?;
        self.backlog.publish_control(permit, queued)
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
    /// into a `ValidatedGso` borrowing proof token. GSO stays pipelined onto the lane's
    /// dedicated L2-hot TX task so single-flow throughput pipelines TUN reads with AES-GCM + TCP
    /// writes across cores and colliding TUN flows still encrypt in parallel across TCP lanes.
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
        let limit = (DATA_HEADER_LEN + usize::from(self.max_inner_mtu())).min(u16::MAX as usize);
        if let Some(direct) = &self.direct_tx {
            match direct.try_send_ip_batch_direct(packets, limit) {
                crate::fast_tls::DirectTxResult::Sent => return Ok(()),
                crate::fast_tls::DirectTxResult::Error(err) => return Err(err),
                crate::fast_tls::DirectTxResult::FallbackQueue => {}
            }
        }
        let mut wire = self.backlog.take_buffer();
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
        if self.backlog.slots.is_closed() {
            return 0;
        }
        DATA_QUEUE_CAP.saturating_sub(self.backlog.slots.available_permits())
    }

    #[inline]
    pub fn queued_bytes_approx(&self) -> usize {
        self.queued_bytes(false)
    }

    pub fn queued_bytes(&self, include_unacked: bool) -> usize {
        self.buffered_bytes() + self.backlog.socket_queue(include_unacked)
    }

    pub fn buffered_bytes(&self) -> usize {
        if self.backlog.slots.is_closed() {
            return 0;
        }
        self.backlog.bytes.load(Ordering::Relaxed)
            + self.backlog.writing.load(Ordering::Relaxed)
            + self.backlog.direct_writing.load(Ordering::Relaxed)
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

/// Zero-hop direct TCP receiver returned by `TcpPeerConn::split_direct`.
pub struct TcpDirectReceiver {
    pub peer_node_id: NodeId,
    pub(crate) rx: TcpPeerRx,
}

impl TcpDirectReceiver {
    /// Receive the next control message or data batch directly from the transport.
    /// Cancel-safe for use inside `tokio::select!`.
    pub async fn recv_event(&mut self) -> Option<TcpRxEvent> {
        match &mut self.rx {
            TcpPeerRx::FastTls(rx) => rx.recv_event().await,
            TcpPeerRx::Channel {
                ctrl_rx,
                data_rx,
                ctrl_open,
            } => loop {
                tokio::select! {
                    biased;
                    maybe_ctrl = ctrl_rx.recv(), if *ctrl_open => match maybe_ctrl {
                        Some(msg) => return Some(TcpRxEvent::Control(msg)),
                        None => *ctrl_open = false,
                    },
                    maybe_data = data_rx.recv_batch() => {
                        return maybe_data.map(TcpRxEvent::Data);
                    }
                }
            },
        }
    }

    /// Wait until this receiver observes fatal cancellation (FastTls) or control closure/event
    /// (Channel), without consuming any queued data frames.
    pub async fn wait_fatal_or_ctrl(&mut self) {
        match &mut self.rx {
            TcpPeerRx::FastTls(rx) => rx.wait_fatal().await,
            TcpPeerRx::Channel { ctrl_rx, .. } => {
                // Only abort a pre-barrier wait on an unexpected control message; clean peer EOF
                // (`None`) may still have valid data frames buffered in `data_rx` that must be
                // drained once the primary-lane barrier arrives.
                if ctrl_rx.recv().await.is_none() {
                    std::future::pending::<()>().await;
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
    pub(crate) batches: mpsc::Receiver<Vec<Bytes>>,
    pub(crate) pending: std::vec::IntoIter<Bytes>,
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

const PUBLISH_CLOSED: usize = 1usize << (usize::BITS - 1);

struct PublishGuard<'a>(&'a AtomicUsize);

impl Drop for PublishGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) struct Backlog {
    pub(crate) gso: std::sync::Mutex<Vec<Vec<u8>>>,
    pub(crate) pool: std::sync::Mutex<Vec<BytesMut>>,
    pub(crate) slots: Semaphore,
    pub(crate) bytes: AtomicUsize,
    pub(crate) writing: AtomicUsize,
    pub(crate) direct_writing: AtomicUsize,
    pub(crate) ctrl_pending: AtomicUsize,
    /// Lock-free publish/shutdown barrier: high bit = `PUBLISH_CLOSED` set by `FrameWriter::drop`,
    /// low bits = active `permit.send(...)` publishers. Guarantees no reserved Tokio `mpsc::Permit`
    /// can publish an item into a dead channel after `FrameWriter::drop` finishes draining.
    pub(crate) publish_state: AtomicUsize,
    pub(crate) fast_mode: AtomicBool,
    #[cfg(target_os = "linux")]
    pub(crate) applied_fast_lowat: std::sync::Mutex<Option<bool>>,
    #[cfg(target_os = "linux")]
    pub(crate) socket: std::sync::Weak<Socket>,
}

impl Backlog {
    #[inline]
    pub(crate) fn publish_control(
        &self,
        permit: mpsc::Permit<'_, QueuedControl>,
        queued: QueuedControl,
    ) -> Result<(), TransportError> {
        let prev = self.publish_state.fetch_add(1, Ordering::AcqRel);
        let _guard = PublishGuard(&self.publish_state);
        if prev & PUBLISH_CLOSED != 0 {
            drop(permit);
            drop(queued);
            return Err(TransportError::Closed("tcp writer closed".into()));
        }
        permit.send(queued);
        Ok(())
    }

    #[inline]
    pub(crate) fn publish_data(
        self: &Arc<Self>,
        permit: mpsc::Permit<'_, QueuedData>,
        slots: tokio::sync::SemaphorePermit<'_>,
        item: TxItem,
        count: usize,
        bytes: usize,
    ) -> Result<(), TransportError> {
        let prev = self.publish_state.fetch_add(1, Ordering::AcqRel);
        let _guard = PublishGuard(&self.publish_state);
        if prev & PUBLISH_CLOSED != 0 {
            drop(permit);
            drop(slots);
            return Err(TransportError::Closed("tcp writer closed".into()));
        }
        let queued = QueuedData::new(item, count, bytes, self.clone());
        slots.forget();
        permit.send(queued);
        Ok(())
    }

    fn close_publishers_and_wait(&self) {
        self.publish_state
            .fetch_or(PUBLISH_CLOSED, Ordering::AcqRel);
        while self.publish_state.load(Ordering::Acquire) & !PUBLISH_CLOSED != 0 {
            std::hint::spin_loop();
        }
    }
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
    if client_cfg.enable_secret_extraction && crate::fast_tls::is_enabled() {
        let mut conn =
            crate::fast_tls::connect_tcp_fast_tls(stream, expected_peer, client_cfg, max_inner_mtu)
                .await?;
        conn.dial = Some(dial);
        return Ok(conn);
    }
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
            if server_cfg.enable_secret_extraction && crate::fast_tls::is_enabled() {
                return tokio::time::timeout(
                    ACCEPT_TLS_TIMEOUT,
                    crate::fast_tls::accept_tcp_fast_tls(stream, server_cfg, max_inner_mtu),
                )
                .await
                .map_err(|_| TransportError::Tls("tls server handshake timed out".into()))?;
            }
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

pub(crate) enum TxItem {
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
pub(crate) struct DataTx {
    pub(crate) tx: mpsc::Sender<QueuedData>,
    pub(crate) backlog: Arc<Backlog>,
    /// Optional lifetime token held by all `TcpPeerConn`/`TcpPeerSender` handles for the fallback
    /// `tokio_rustls` driver so it detects sender drop immediately even while queued frames remain.
    pub(crate) _alive: Option<Arc<tokio::sync::oneshot::Sender<()>>>,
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
        self.backlog
            .publish_data(permit, slots, item, count, bytes)
    }

    pub(crate) async fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        let closed = |_| TransportError::Closed("tcp writer closed".into());
        let slot = self.backlog.slots.acquire().await.map_err(closed)?;
        let permit = self
            .tx
            .reserve()
            .await
            .map_err(|_| TransportError::Closed("tcp writer closed".into()))?;
        let bytes = frame.len() + 2;
        self.backlog
            .publish_data(permit, slot, TxItem::One(frame), 1, bytes)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FillBatch {
    Ready,
    Closed,
    InvalidFrame,
}

pub(crate) struct FrameWriter {
    pub(crate) control: mpsc::Receiver<QueuedControl>,
    pub(crate) data: mpsc::Receiver<QueuedData>,
    pub(crate) control_closed: bool,
    pub(crate) data_closed: bool,
    pub(crate) stashed: Option<QueuedData>,
    pub(crate) pending: std::vec::IntoIter<Bytes>,
    pub(crate) batch: BytesMut,
    pub(crate) gso: Vec<(Vec<u8>, usize)>,
    pub(crate) offset: usize,
    pub(crate) max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
    pub(crate) backlog: Arc<Backlog>,
}

impl Drop for FrameWriter {
    fn drop(&mut self) {
        self.backlog.slots.close();
        self.data.close();
        self.control.close();
        // Fence off all concurrent `permit.send(...)` publishers BEFORE draining the channels so
        // no sender holding an already-reserved Tokio `mpsc::Permit` can leave an undrained item
        // stranded in a closed channel while surviving senders still exist.
        self.backlog.close_publishers_and_wait();
        let _ = self.stashed.take();
        let mut pending_slots = 0usize;
        let mut pending_bytes = 0usize;
        for frame in self.pending.by_ref() {
            pending_slots = pending_slots.saturating_add(1);
            pending_bytes = pending_bytes.saturating_add(frame.len() + 2);
        }
        if pending_bytes > 0 {
            self.backlog.bytes.fetch_sub(pending_bytes, Ordering::AcqRel);
        }
        if pending_slots > 0 {
            self.backlog.slots.add_permits(pending_slots);
        }
        while self.data.try_recv().is_ok() {}
        while self.control.try_recv().is_ok() {}
        self.backlog.writing.store(0, Ordering::Release);
        self.backlog.direct_writing.store(0, Ordering::Release);
    }
}

impl FrameWriter {
    pub(crate) fn new(
        control: mpsc::Receiver<QueuedControl>,
        data: mpsc::Receiver<QueuedData>,
        max_inner_mtu: Arc<std::sync::atomic::AtomicU16>,
        backlog: Arc<Backlog>,
    ) -> Self {
        Self {
            control,
            data,
            control_closed: false,
            data_closed: false,
            stashed: None,
            pending: Vec::new().into_iter(),
            batch: BytesMut::with_capacity(WRITE_BUFFER_CAP),
            gso: Vec::with_capacity(4),
            offset: 0,
            max_inner_mtu,
            backlog,
        }
    }

    pub(crate) fn fill_batch(&mut self, cx: &mut Context<'_>) -> Poll<FillBatch> {
        let mut count = 0usize;
        let mut ctrl_count = 0usize;
        let mut bytes = 0usize;
        let mut gso_bytes = 0usize;
        let fast = self.backlog.fast_mode.load(Ordering::Relaxed);
        let max_gso = if fast { 4 } else { 1 };
        let max_len = MAX_CONTROL_FRAME_LEN
            .max(DATA_HEADER_LEN + usize::from(self.max_inner_mtu.load(Ordering::Acquire)));
        let mut invalid = false;

        for _ in 0..WRITE_BATCH_MAX_FRAMES {
            if self.batch.len() >= WRITE_BATCH_MAX_BYTES {
                break;
            }
            let empty = self.batch.is_empty() && self.gso.is_empty();
            let ctrl = if !self.gso.is_empty() || self.control_closed {
                None
            } else if empty {
                match self.control.poll_recv(cx) {
                    Poll::Ready(None) => {
                        self.control_closed = true;
                        None
                    }
                    Poll::Ready(frame) => frame,
                    Poll::Pending => None,
                }
            } else {
                match self.control.try_recv() {
                    Ok(frame) => Some(frame),
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        self.control_closed = true;
                        None
                    }
                    Err(mpsc::error::TryRecvError::Empty) => None,
                }
            };
            let frame = if let Some(queued) = ctrl {
                ctrl_count += 1;
                queued.into_frame()
            } else {
                let frame = if !self.gso.is_empty() {
                    if self.data_closed {
                        break;
                    }
                    let queued = match self.data.try_recv() {
                        Ok(item) => item,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            self.data_closed = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    };
                    if !queued.is_gso() {
                        self.stashed = Some(queued);
                        break;
                    }
                    let (
                        TxItem::Gso {
                            buffer: buf,
                            len,
                            frames,
                        },
                        q_slots,
                        q_bytes,
                    ) = queued.into_parts()
                    else {
                        unreachable!()
                    };
                    debug_assert_eq!((q_slots, q_bytes), (frames, len));
                    count += q_slots;
                    bytes += q_bytes;
                    gso_bytes += len;
                    self.gso.push((buf, len));
                    if self.gso.len() >= max_gso || self.batch.len() + gso_bytes >= 256 * 1024 {
                        break;
                    }
                    continue;
                } else if let Some(frame) = self.pending.next() {
                    frame
                } else {
                    let queued = if let Some(item) = self.stashed.take() {
                        item
                    } else if self.data_closed {
                        if empty {
                            if self.control_closed {
                                return Poll::Ready(FillBatch::Closed);
                            }
                            // Control channel is still open and was already polled Pending above.
                            return Poll::Pending;
                        }
                        break;
                    } else if empty {
                        match self.data.poll_recv(cx) {
                            Poll::Ready(Some(item)) => item,
                            Poll::Ready(None) => {
                                self.data_closed = true;
                                if self.control_closed {
                                    return Poll::Ready(FillBatch::Closed);
                                }
                                // Control channel may still have messages; re-poll it once now.
                                match self.control.poll_recv(cx) {
                                    Poll::Ready(Some(queued)) => {
                                        ctrl_count += 1;
                                        let frame = queued.into_frame();
                                        if !append_wire_frame(&mut self.batch, &frame, max_len) {
                                            invalid = true;
                                        }
                                        break;
                                    }
                                    Poll::Ready(None) => {
                                        self.control_closed = true;
                                        return Poll::Ready(FillBatch::Closed);
                                    }
                                    Poll::Pending => return Poll::Pending,
                                }
                            }
                            Poll::Pending => return Poll::Pending,
                        }
                    } else {
                        match self.data.try_recv() {
                            Ok(item) => item,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                self.data_closed = true;
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                        }
                    };
                    let (item, q_slots, q_bytes) = queued.into_parts();
                    match item {
                        TxItem::One(frame) => {
                            debug_assert_eq!((q_slots, q_bytes), (1, frame.len() + 2));
                            frame
                        }
                        TxItem::Gso {
                            buffer: buf,
                            len,
                            frames,
                        } => {
                            debug_assert_eq!((q_slots, q_bytes), (frames, len));
                            count += q_slots;
                            bytes += q_bytes;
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
                            debug_assert_eq!((q_slots, q_bytes), (frames, wire.len()));
                            bytes += q_bytes;
                            count += q_slots;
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
                            let Some(first) = self.pending.next() else {
                                continue;
                            };
                            first
                        }
                    }
                };
                count += 1;
                bytes += frame.len() + 2;
                frame
            };
            if !append_wire_frame(&mut self.batch, &frame, max_len) {
                invalid = true;
                break;
            }
        }
        if invalid {
            if count != 0 {
                self.backlog.slots.add_permits(count);
                self.backlog.bytes.fetch_sub(bytes, Ordering::AcqRel);
            }
            if ctrl_count != 0 {
                self.backlog
                    .ctrl_pending
                    .fetch_sub(ctrl_count, Ordering::AcqRel);
            }
            self.batch.clear();
            self.gso.clear();
            self.backlog.writing.store(0, Ordering::Release);
            return Poll::Ready(FillBatch::InvalidFrame);
        }
        // Publish `writing` BEFORE decrementing `bytes`/`ctrl_pending` so concurrent direct-TX
        // checks (which load `bytes` -> `ctrl_pending` -> `writing` with Acquire) never observe a
        // transient zero while a dequeued batch is waiting to be sealed and written.
        self.backlog
            .writing
            .store(self.batch.len() + gso_bytes, Ordering::Release);
        if count != 0 {
            self.backlog.slots.add_permits(count);
            self.backlog.bytes.fetch_sub(bytes, Ordering::AcqRel);
        }
        if ctrl_count != 0 {
            self.backlog
                .ctrl_pending
                .fetch_sub(ctrl_count, Ordering::AcqRel);
        }
        Poll::Ready(FillBatch::Ready)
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
                match ready!(self.fill_batch(cx)) {
                    FillBatch::Ready => {}
                    FillBatch::Closed => return Poll::Ready(Ok(())),
                    FillBatch::InvalidFrame => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "invalid outbound tcp frame",
                        )));
                    }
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
                    if pool.len() < 32 {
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

pub(crate) async fn deliver_frames(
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
        direct_writing: AtomicUsize::new(0),
        ctrl_pending: AtomicUsize::new(0),
        publish_state: AtomicUsize::new(0),
        fast_mode: AtomicBool::new(false),
        #[cfg(target_os = "linux")]
        applied_fast_lowat: std::sync::Mutex::new(None),
    });
    let (ctrl_tx, control) = mpsc::channel(CONTROL_QUEUE_CAP);
    let (tx, data) = mpsc::channel(DATA_QUEUE_CAP);
    let (tx_alive, mut tx_dropped) = tokio::sync::oneshot::channel::<()>();
    let data_tx = DataTx {
        tx,
        backlog: backlog.clone(),
        _alive: Some(Arc::new(tx_alive)),
    };
    let (ctrl_in_tx, ctrl_rx) = mpsc::channel::<ControlMessage>(CONTROL_QUEUE_CAP);
    let (data_in_tx, batches) = mpsc::channel::<Vec<Bytes>>(32);
    let shared_mtu = Arc::new(std::sync::atomic::AtomicU16::new(max_inner_mtu));
    let mut writer = FrameWriter::new(control, data, shared_mtu.clone(), backlog.clone());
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
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum WriteState {
            Active,
            ShuttingDown,
            Closed,
        }
        let mut write_state = WriteState::Active;
        let mut read_closed = false;
        let mut tx_alive = true;
        let mut drain_deadline: Option<tokio::time::Instant> = None;
        let mut ctrl_in_tx = Some(ctrl_in_tx);
        let mut data_in_tx = Some(data_in_tx);
        let poll_write_side = |cx: &mut Context<'_>,
                               write_state: &mut WriteState,
                               writer: &mut FrameWriter,
                               stream: &mut tokio_rustls::TlsStream<tokio::io::BufReader<S>>|
         -> Poll<std::io::Result<bool>> {
            loop {
                match *write_state {
                    WriteState::Active => match writer.poll_tls(cx, stream) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => *write_state = WriteState::ShuttingDown,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    },
                    WriteState::ShuttingDown => match Pin::new(&mut *stream).poll_shutdown(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) => {
                            *write_state = WriteState::Closed;
                            return Poll::Ready(Ok(true));
                        }
                        Poll::Ready(Err(e)) => {
                            debug!(%peer_node_id, error = %e, "tcp half-close shutdown error");
                            *write_state = WriteState::Closed;
                            return Poll::Ready(Ok(true));
                        }
                    },
                    WriteState::Closed => return Poll::Pending,
                }
            }
        };
        while !read_closed || write_state != WriteState::Closed {
            if read_closed {
                // Remote sent clean EOF (half-close); allow unrestricted outbound TX while any
                // local sender handle remains alive, then enforce a bounded 1s final drain once
                // all local senders drop so a non-reading peer can never leak the task/stream.
                let write_fut = poll_fn(|cx| {
                    let fast = writer.backlog.fast_mode.load(Ordering::Relaxed);
                    if fast != applied_tls_fast {
                        set_tls_limit(&mut stream, fast);
                        applied_tls_fast = fast;
                    }
                    poll_write_side(cx, &mut write_state, &mut writer, &mut stream)
                });
                tokio::pin!(write_fut);
                let res = loop {
                    tokio::select! {
                        biased;
                        res = &mut write_fut => break res,
                        _ = &mut tx_dropped, if tx_alive => {
                            tx_alive = false;
                            drain_deadline = Some(
                                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                            );
                        }
                        _ = tokio::time::sleep_until(
                            drain_deadline.unwrap_or_else(tokio::time::Instant::now),
                        ), if drain_deadline.is_some() => {
                            debug!(%peer_node_id, "fallback tcp half-close drain timed out after sender drop");
                            write_state = WriteState::Closed;
                            break Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "half-close write drain timed out",
                            ));
                        }
                    }
                };
                if let Err(e) = res {
                    debug!(%peer_node_id, error = %e, "tcp half-close write error");
                    break;
                }
                continue;
            }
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
            let mut read_err = false;
            let data_closed = data_in_tx.as_ref().unwrap().closed();
            let ctrl_closed = ctrl_in_tx.as_ref().unwrap().closed();
            let read_res = tokio::select! {
                _ = data_closed => {
                    // Local receiver dropped: abort connection immediately.
                    break;
                }
                _ = ctrl_closed => {
                    break;
                }
                res = poll_fn(|cx| {
                    let fast = writer.backlog.fast_mode.load(Ordering::Relaxed);
                    if fast != applied_tls_fast {
                        set_tls_limit(&mut stream, fast);
                        applied_tls_fast = fast;
                    }
                    if let Poll::Ready(Err(e)) =
                        poll_write_side(cx, &mut write_state, &mut writer, &mut stream)
                    {
                        return Poll::Ready(Err(e));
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
                                read_err = true;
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
                }) => res,
            };
            if let Err(e) = read_res {
                debug!(%peer_node_id, error = %e, "tcp io error");
                break;
            }
            if read_err {
                break;
            }
            if !read_buf.is_empty() {
                let mut deliver = pin!(deliver_frames(
                    &mut read_buf,
                    &rx_mtu,
                    peer_node_id,
                    ctrl_in_tx.as_ref().unwrap(),
                    data_in_tx.as_ref().unwrap(),
                ));
                let delivered = poll_fn(|cx| {
                    if let Poll::Ready(ok) = deliver.as_mut().poll(cx) {
                        return Poll::Ready(ok);
                    }
                    let fast = writer.backlog.fast_mode.load(Ordering::Relaxed);
                    if fast != applied_tls_fast {
                        set_tls_limit(&mut stream, fast);
                        applied_tls_fast = fast;
                    }
                    match poll_write_side(cx, &mut write_state, &mut writer, &mut stream) {
                        Poll::Ready(Err(_)) => Poll::Ready(false),
                        _ => Poll::Pending,
                    }
                })
                .await;
                if !delivered {
                    break;
                }
            }
            if eof {
                read_closed = true;
                ctrl_in_tx = None;
                data_in_tx = None;
            }
        }
        writer.backlog.writing.store(0, Ordering::Relaxed);
        if write_state != WriteState::Closed {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), stream.shutdown()).await;
        }
    });

    TcpPeerConn {
        dial: None,
        peer_node_id,
        negotiated_kx,
        max_inner_mtu: shared_mtu,
        ctrl_tx,
        data_tx,
        rx: TcpPeerRx::Channel {
            ctrl_rx,
            data_rx: TcpDataReceiver {
                batches,
                pending: Default::default(),
            },
            ctrl_open: true,
        },
        backlog,
        direct_tx: None,
        fast_tls: false,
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

    #[tokio::test]
    async fn fallback_tls_bidirectional_half_close_preserves_opposite_direction() {
        let ca = NetworkCa::generate("fallback-half-close").unwrap();
        let a = DeviceIdentity::generate();
        let b = DeviceIdentity::generate();
        let client = build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
        let server = build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();

        let (s_cli, s_srv) = tokio::io::duplex(64 * 1024);
        let (a_conn, b_conn) = tokio::try_join!(
            connect_tls_stream(s_cli, b.node_id(), client, DEFAULT_INNER_MTU),
            accept_tls_stream(s_srv, server, DEFAULT_INNER_MTU),
        )
        .unwrap();
        let (a_tx, mut a_rx) = a_conn.split();
        let (b_tx, mut b_rx) = b_conn.split();

        for seq in 0..64u64 {
            let f = encode_data_datagram(
                &DataHeader::new(0, seq, 1, seq),
                &[seq as u8; 1000],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            a_tx.try_send_data(f).unwrap();
        }
        // Local TX half-close on A: drains all 64 queued frames and sends close_notify.
        drop(a_tx);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for seq in 0..64u64 {
                let got = b_rx.data_rx.recv().await.expect("missing drained frame");
                let (hdr, _) = decode_data_frame(&got, DEFAULT_INNER_MTU).unwrap();
                assert_eq!(hdr.packet_seq, seq);
            }
            assert!(b_rx.data_rx.recv().await.is_none());
            assert!(b_rx.ctrl_rx.recv().await.is_none());

            // Remote EOF on B MUST NOT terminate B's outbound TX: B sends a reply after EOF!
            let reply = encode_data_datagram(
                &DataHeader::new(0, 999, 2, 0),
                &[0xbb; 200],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            b_tx.try_send_data(reply).unwrap();
            drop(b_tx);

            let got_reply = a_rx
                .data_rx
                .recv()
                .await
                .expect("half-closed peer reply lost in fallback TLS driver");
            assert_eq!(
                decode_data_frame(&got_reply, DEFAULT_INNER_MTU)
                    .unwrap()
                    .0
                    .packet_seq,
                999
            );
            assert!(a_rx.data_rx.recv().await.is_none());
        })
        .await
        .unwrap();

        // Backpressured non-reading peer after remote half-close: once local handles drop,
        // the fallback driver MUST exit within the bounded drain window and drop the stream.
        struct DropNotifyStream {
            inner: tokio::io::DuplexStream,
            dropped: Option<tokio::sync::oneshot::Sender<()>>,
        }
        impl Drop for DropNotifyStream {
            fn drop(&mut self) {
                if let Some(tx) = self.dropped.take() {
                    let _ = tx.send(());
                }
            }
        }
        impl AsyncRead for DropNotifyStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for DropNotifyStream {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let client2 =
            build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
        let server2 =
            build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
        let (s_cli2, s_srv2) = tokio::io::duplex(4096);
        let (drop_tx, mut drop_rx) = tokio::sync::oneshot::channel();
        let tracked_srv = DropNotifyStream {
            inner: s_srv2,
            dropped: Some(drop_tx),
        };
        // Connect peer A directly with raw `TlsConnector` (no background reader task!) so after
        // A sends `close_notify` via `shutdown()`, A genuinely stops reading the duplex pipe.
        let connector2 = TlsConnector::from(client2);
        let server_name2 = server_name_for_node(&b.node_id()).unwrap();
        let (mut a_tls2, b_conn2) = tokio::try_join!(
            async {
                connector2
                    .connect(server_name2, s_cli2)
                    .await
                    .map_err(|e| TransportError::Tls(e.to_string()))
            },
            accept_tls_stream(tracked_srv, server2, DEFAULT_INNER_MTU),
        )
        .unwrap();
        let (b_tx2, mut b_rx2) = b_conn2.split();

        // Peer A sends TLS `close_notify` and then genuinely stops reading `a_tls2`.
        a_tls2.shutdown().await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), b_rx2.data_rx.recv())
                .await
                .unwrap()
                .is_none()
        );
        // Peer B floods outbound TX far beyond the 4 KiB duplex pipe, permanently backpressuring
        // `spawn_framed_driver` in its `read_closed` branch.
        for seq in 0..64u64 {
            let f = encode_data_datagram(
                &DataHeader::new(0, seq, 1, seq),
                &[0xcc; 1024],
                DEFAULT_INNER_MTU,
            )
            .unwrap();
            b_tx2.try_send_data(f).unwrap();
        }
        // While `b_tx2` remains alive, B's driver must NOT time out or drop the stream.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            drop_rx.try_recv().is_err(),
            "driver must stay alive while local sender handle is still held"
        );

        let dropped_at = std::time::Instant::now();
        drop(b_tx2);
        drop(b_rx2);

        // Once all local handles drop, B's fallback driver MUST hit the bounded 1s drain deadline
        // and drop the underlying stream (no task/stream/buffer leak).
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut drop_rx)
            .await
            .expect("fallback TLS driver leaked stream/task under permanent half-close backpressure")
            .expect("stream drop notifier cancelled");
        assert!(
            dropped_at.elapsed() >= std::time::Duration::from_millis(900),
            "expected writer to remain blocked until the 1s drain deadline (elapsed {:?})",
            dropped_at.elapsed()
        );
        drop(a_tls2);
    }
}
