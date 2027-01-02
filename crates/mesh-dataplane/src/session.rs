use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use mesh_protocol::{
    CAP_PER_PACKET_SCHED, CAP_QUIC_DATAGRAM, CAP_TCP_FRAMED, ControlMessage, DATA_HEADER_LEN,
    DataHeader, DeliveryReport, FLAG_INTERACTIVE, FLAG_REORDER_ELIGIBLE, FlowKey, IPPROTO_TCP,
    NodeId, PROTOCOL_VERSION, ParsedIp, PeerHello, ProbePing, ProbePong, RootKeyFingerprint,
    decode_data_frame, parse_ip,
};
use mesh_transport::{
    QUIC_DGRAM_BUF_BYTES, QuicPeerConn, TcpPeerConn, TcpPeerSender, TransportError,
};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::path::{PathDiagnostic, PathIdentity, PathState, PathStats, TransportKind};
use crate::reorder::ReorderBuffer;
mod batch;
mod lanes;
use lanes::Lanes;
mod probe;
mod protection;
use crate::scheduler::{EedScheduler, SchedulerConfig, SchedulingMode};
pub use probe::PathProbeResult;

/// Sender handle for an attached transport path (QUIC or TCP).
#[derive(Clone)]
pub enum PathSender {
    Quic(Arc<QuicPeerConn>),
    Tcp(TcpPeerSender),
}

impl PathSender {
    #[inline]
    pub fn send_data(&self, frame: Bytes) -> Result<(), TransportError> {
        match self {
            PathSender::Quic(q) => q.send_data(frame),
            PathSender::Tcp(t) => t.try_send_data(frame),
        }
    }

    pub async fn send_control(&self, msg: &ControlMessage) -> Result<(), TransportError> {
        match self {
            PathSender::Quic(q) => q.send_control(msg).await,
            PathSender::Tcp(t) => t.send_control(msg).await,
        }
    }

    /// Approximate bytes currently buffered in the underlying transport send queue.
    #[inline]
    pub fn queued_bytes_approx(&self) -> usize {
        match self {
            PathSender::Quic(q) => {
                QUIC_DGRAM_BUF_BYTES.saturating_sub(q.datagram_send_buffer_space())
            }
            PathSender::Tcp(t) => t.queued_bytes_approx(),
        }
    }

    /// True if the underlying transport send queue is near capacity (> 75% full).
    #[inline]
    pub fn is_congested(&self) -> bool {
        match self {
            PathSender::Quic(q) => q.datagram_send_buffer_space() < QUIC_DGRAM_BUF_BYTES / 4,
            PathSender::Tcp(t) => t.queue_len_approx() > (t.queue_cap() * 3) / 4,
        }
    }
}

/// Keep recently downed paths briefly for diagnostics before pruning them.
const DOWN_PATH_RETENTION: Duration = Duration::from_secs(60);
/// Cap retained Down paths per peer so rapid flapping or NAT port churn cannot bloat session state.
const MAX_RETAINED_DOWN_PATHS: usize = 4;

enum Prepared<'a> {
    Ip(DataHeader, &'a [u8], bool, bool),
    Raw(Bytes, bool),
}

const MAX_TX_FLOW_IDS: usize = 8192;
const TX_FLOW_IDLE_TTL: Duration = Duration::from_secs(60);

/// TX-side hot-path state: contiguous `path_stats` slice and reusable `tx_slab` enable
/// zero-allocation per-packet framing and EED scheduling.
struct TxState {
    tails: protection::Tails,
    queue_sample: Option<(Instant, u8)>,
    peer_boot_epoch: Option<u64>,
    inner_mtu: u16,
    next_packet_seq: u64,
    next_flow_id: u32,
    flow_ids: mesh_protocol::packet_map::PacketMap<FlowKey, (u32, u64, Instant)>,
    fragment_flow_seq: u64,
    scheduler: EedScheduler,
    /// Reusable 256 KiB slab for zero-malloc per-packet frame creation (`split().freeze()`).
    tx_slab: BytesMut,
    spare_slab: BytesMut,
    /// Parallel contiguous arrays: `path_stats[i]` corresponds to `path_senders[i]`.
    path_stats: Vec<PathStats>,
    path_senders: Vec<PathIo>,
}

impl TxState {
    fn has_active_path(&self, request: &PathIdentity, network_change: bool) -> bool {
        self.path_stats.iter().any(|p| {
            let old = &p.identity;
            p.state != PathState::Down
                && old.transport == request.transport
                && old.family == request.family
                && old.remote_addr.ip() == request.remote_addr.ip()
                && match (old.local_addr, request.local_addr) {
                    (Some(a), Some(b)) => a.ip() == b.ip(),
                    (None, Some(_)) => !network_change,
                    (_, None) => true,
                }
        })
    }

    fn handover_slot(
        &self,
        identity: &PathIdentity,
        network_change: bool,
        warm: bool,
    ) -> Option<bool> {
        let standby = warm
            && self
                .path_stats
                .iter()
                .any(|p| !p.standby && p.state != PathState::Down);
        let duplicate = self.has_active_path(identity, network_change)
            && (!standby
                || self.path_stats.iter().any(|p| {
                    p.standby
                        && p.state != PathState::Down
                        && p.identity.transport == identity.transport
                        && p.identity.remote_addr.ip() == identity.remote_addr.ip()
                }));
        (!duplicate).then_some(standby)
    }
    fn refresh_underlays(&mut self) {
        for i in 0..self.path_stats.len() {
            let path = &self.path_stats[i];
            self.path_stats[i].shared_underlay = self.path_stats.iter().any(|other| {
                other.path_id != path.path_id
                    && other.state != PathState::Down
                    && path.same_underlay(other)
            });
        }
        self.queue_sample = None;
    }

    fn remove_path_at(
        &mut self,
        idx: usize,
        removed_ids: &mut Vec<u64>,
        removed_senders: &mut Vec<PathSender>,
    ) {
        let stats = self.path_stats.remove(idx);
        let io = self.path_senders.remove(idx);
        removed_ids.push(stats.path_id);
        removed_senders.push(io.sender);
    }

    /// Remove historical Down paths matching the same `(transport, local_ip, remote_ip)` before
    /// attaching a replacement path, preventing unbounded zombie buildup on reconnects.
    fn remove_down_matching(
        &mut self,
        transport: TransportKind,
        local_ip: Option<std::net::IpAddr>,
        remote_ip: std::net::IpAddr,
        removed_ids: &mut Vec<u64>,
        removed_senders: &mut Vec<PathSender>,
    ) {
        let mut idx = 0;
        while idx < self.path_stats.len() {
            let p = &self.path_stats[idx];
            if p.state == PathState::Down
                && p.identity.transport == transport
                && p.identity.remote_addr.ip() == remote_ip
                && p.identity.local_addr.map(|a| a.ip()) == local_ip
            {
                self.remove_path_at(idx, removed_ids, removed_senders);
            } else {
                idx += 1;
            }
        }
    }

    /// Garbage-collect expired Down paths and enforce `MAX_RETAINED_DOWN_PATHS`.
    fn prune_down_paths(
        &mut self,
        now: Instant,
        retention: Duration,
        max_retained: usize,
        removed_ids: &mut Vec<u64>,
        removed_senders: &mut Vec<PathSender>,
    ) {
        let mut idx = 0;
        while idx < self.path_stats.len() {
            let expired = self.path_stats[idx].state == PathState::Down
                && self.path_stats[idx]
                    .down_since
                    .is_some_and(|t| now.saturating_duration_since(t) >= retention);
            if expired {
                self.remove_path_at(idx, removed_ids, removed_senders);
            } else {
                idx += 1;
            }
        }

        let down_count = self
            .path_stats
            .iter()
            .filter(|p| p.state == PathState::Down)
            .count();
        if down_count <= max_retained {
            return;
        }
        let mut excess = down_count - max_retained;
        while excess > 0 {
            let oldest_idx = self
                .path_stats
                .iter()
                .enumerate()
                .filter(|(_, p)| p.state == PathState::Down)
                .min_by_key(|(_, p)| (p.down_since, p.path_id))
                .map(|(i, _)| i);
            let Some(i) = oldest_idx else { break };
            self.remove_path_at(i, removed_ids, removed_senders);
            excess -= 1;
        }
    }
}

const GSO_RX_V4: u8 = 1;
const GSO_RX_V6: u8 = 2;

struct PathIo {
    lanes: Option<Box<Lanes>>,
    sender: PathSender,
    rx: Arc<PathRxCounters>,
    tcp_gso_rx: Arc<std::sync::atomic::AtomicU8>,
    remote_mtu: u16,
    remote_gso: bool,
    remote_gso_v6: bool,
    mtu_tx: Option<watch::Sender<u16>>,
    lane0_pause: Arc<AtomicUsize>,
    lane0_inflight: Arc<AtomicUsize>,
}

pub(super) struct Lane0InflightGuard(pub(super) Arc<AtomicUsize>);

impl Drop for Lane0InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[derive(Default)]
struct PathRxCounters {
    bulk_flows: AtomicU64,
    bytes: AtomicU64,
    packets: AtomicU64,
    /// Serializes `(timestamp, byte_baseline)` updates coherently across all lanes via nonblocking
    /// `try_lock` (called at most once per 1ms per lane) while keeping `bytes` lock-free atomic.
    rate_sample: StdMutex<Option<(Instant, u64)>>,
}

impl PathRxCounters {
    fn record(&self, bytes: u64, packets: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Coherent aggregate RX rate sample shared across ALL lanes (primary + secondary) every
    /// >=25ms without blocking any lane.
    fn try_sample_rate(&self, now: Instant) -> Option<(u64, u64)> {
        let Ok(mut state) = self.rate_sample.try_lock() else {
            return None;
        };
        let cur_bytes = self.bytes.load(Ordering::Relaxed);
        match *state {
            None => {
                *state = Some((now, cur_bytes));
                None
            }
            Some((prev_at, prev_bytes)) => {
                let dt_us = now.saturating_duration_since(prev_at).as_micros() as u64;
                if dt_us < 25_000 {
                    return None;
                }
                *state = Some((now, cur_bytes));
                Some((cur_bytes.saturating_sub(prev_bytes), dt_us))
            }
        }
    }
}

#[derive(Clone, Default)]
struct RxHandlers {
    sink: Option<FastRxSink>,
    batch_sink: Option<FastRxBatchSink>,
    forward: Option<ForwardRxHandler>,
}

struct RxLoop {
    secondary: bool,
    tcp_gso: Arc<std::sync::atomic::AtomicU8>,
    updates: watch::Receiver<RxHandlers>,
    handlers: RxHandlers,
    ready: Vec<Bytes>,
    decoded: Vec<(Option<(u32, u64)>, Bytes)>,
    last_activity: Option<Instant>,
}

impl RxLoop {
    fn new(mut updates: watch::Receiver<RxHandlers>) -> Self {
        let handlers = updates.borrow_and_update().clone();
        Self {
            secondary: false,
            tcp_gso: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            updates,
            handlers,
            ready: Vec::with_capacity(64),
            decoded: Vec::with_capacity(64),
            last_activity: None,
        }
    }
}

type BatchWrite<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
pub type FastRxBatchSink =
    Arc<dyn for<'a> Fn(NodeId, &'a mut Vec<Bytes>) -> Option<BatchWrite<'a>> + Send + Sync>;

/// Optional synchronous zero-hop RX sink (returns `true` if packet was delivered directly to TUN,
/// or `false` to fall back to the async `inbound_ip_tx` channel).
pub type FastRxSink = Arc<dyn Fn(NodeId, &[u8]) -> bool + Send + Sync>;
pub type ForwardRxHandler = Arc<dyn Fn(NodeId, Bytes) + Send + Sync>;

struct ProbeCadence {
    local_interval: Duration,
    peer_idle: bool,
}

impl ProbeCadence {
    fn effective(&self) -> Duration {
        const PEER_IDLE_PROBE_INTERVAL: Duration = Duration::from_secs(60);
        if self.peer_idle {
            self.local_interval.max(PEER_IDLE_PROBE_INTERVAL)
        } else {
            self.local_interval
        }
    }
}

const FLUSHER_SLEEPING: u8 = 0;
const FLUSHER_SLOW_TIMER: u8 = 1;
const FLUSHER_FAST_TIMER: u8 = 2;

/// `ProbePing.tx_mono_us` is otherwise unused (always echoed verbatim); in-band anti-entropy for the
/// peer's power state rides in it so any ordering race between per-path `PeerHello`s self-heals on
/// the very next probe. Legacy senders emit 0 (= "unknown").
const PING_POWER_KNOWN: u64 = 1 << 62;
const PING_POWER_IDLE: u64 = 1;

const DELIVERY_SHARDS: usize = 8;

/// Logical session with a single peer across multiple heterogeneous paths (QUIC, TCP).
/// Split TX/RX locks (`std::sync::Mutex`) eliminate async mutex overhead and TX/RX contention.
pub struct PeerSession {
    peer_node_id: NodeId,
    local_node_id: NodeId,
    local_boot_epoch: u64,
    warming: AtomicBool,
    self_weak: std::sync::OnceLock<std::sync::Weak<Self>>,
    reconnect: std::sync::OnceLock<mpsc::Sender<NodeId>>,
    network_uuid: [u8; 16],
    root_fingerprint: RootKeyFingerprint,
    probe_cadence: StdMutex<ProbeCadence>,
    local_idle: watch::Sender<bool>,
    activity: watch::Sender<u64>,
    activity_seq: Arc<AtomicU64>,
    idle_waiters: Arc<AtomicUsize>,
    probe_interval: watch::Sender<Duration>,
    paths_closed: watch::Sender<()>,
    peer_epoch: watch::Sender<Option<u64>>,
    revoked: AtomicBool,
    next_path_id: AtomicU64,
    inner_mtu: AtomicU16,
    bulk_pacing_eligible: AtomicBool,
    multi_lane_active: AtomicBool,
    recent_packets: [AtomicU64; 1024],
    local_gso: std::sync::atomic::AtomicBool,
    peer_capabilities: std::sync::atomic::AtomicU32,
    probe_waiters: Arc<probe::Waiters>,
    tx: Arc<StdMutex<TxState>>,
    rx: StdMutex<ReorderBuffer>,
    rx_notify: Arc<tokio::sync::Notify>,
    rx_flusher_state: Arc<std::sync::atomic::AtomicU8>,
    /// Flow-striped ordered delivery locks (always acquired in ascending shard index 0..DELIVERY_SHARDS
    /// to preserve strict per-flow FIFO across `ReorderBuffer` -> TUN while allowing unrelated flows
    /// on concurrent TCP lanes to inject into TUN in parallel without global serialization).
    ordered_delivery: [tokio::sync::Mutex<()>; DELIVERY_SHARDS],
    probes: Arc<StdMutex<HashMap<u64, HashMap<u64, Instant>>>>,
    handlers: watch::Sender<RxHandlers>,
    inbound_ip_tx: mpsc::Sender<(NodeId, Bytes)>,
}

#[derive(Default)]
pub struct IpBatch<'a> {
    direct: bool,
    peer: Option<Arc<PeerSession>>,
    packets: Vec<(&'a [u8], ParsedIp)>,
}

impl<'a> IpBatch<'a> {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            direct: capacity == 1,
            peer: None,
            packets: if capacity == 1 {
                Vec::new()
            } else {
                Vec::with_capacity(capacity)
            },
        }
    }

    pub fn push(&mut self, peer: &Arc<PeerSession>, pkt: &'a [u8], parsed: ParsedIp) -> usize {
        if self.direct {
            let now = Instant::now();
            return usize::from(
                peer.send_scheduled(|st| PeerSession::prepare_ip(st, pkt, &parsed, now))
                    .is_err(),
            );
        }
        let mut dropped = 0;
        if !self.peer.as_ref().is_some_and(|p| Arc::ptr_eq(p, peer)) {
            dropped = self.flush();
            self.peer = Some(peer.clone());
        }
        self.packets.push((pkt, parsed));
        dropped
    }

    pub fn flush(&mut self) -> usize {
        let Some(peer) = self.peer.take() else {
            return 0;
        };
        let dropped = self.packets.len() - peer.send_ip_batch(&self.packets);
        self.packets.clear();
        dropped
    }
}

trait TcpEventSource {
    async fn next_event(&mut self) -> Option<mesh_transport::TcpRxEvent>;
}

impl TcpEventSource for mesh_transport::TcpDirectReceiver {
    async fn next_event(&mut self) -> Option<mesh_transport::TcpRxEvent> {
        self.recv_event().await
    }
}

#[cfg(test)]
struct ChannelEventSource<D> {
    ctrl_rx: mpsc::Receiver<ControlMessage>,
    data_rx: D,
    ctrl_open: bool,
}

#[cfg(test)]
impl<D: BatchSource> TcpEventSource for ChannelEventSource<D> {
    async fn next_event(&mut self) -> Option<mesh_transport::TcpRxEvent> {
        loop {
            tokio::select! {
                biased;
                maybe_ctrl = self.ctrl_rx.recv(), if self.ctrl_open => match maybe_ctrl {
                    Some(msg) => return Some(mesh_transport::TcpRxEvent::Control(msg)),
                    None => self.ctrl_open = false,
                },
                maybe_data = self.data_rx.next_batch() => {
                    return maybe_data.map(mesh_transport::TcpRxEvent::Data);
                }
            }
        }
    }
}

#[cfg(test)]
trait BatchSource {
    async fn next_batch(&mut self) -> Option<Vec<Bytes>>;
}

#[cfg(test)]
impl BatchSource for std::collections::VecDeque<Vec<Bytes>> {
    async fn next_batch(&mut self) -> Option<Vec<Bytes>> {
        self.pop_front()
    }
}

impl PeerSession {
    pub fn new(
        local_node_id: NodeId,
        local_boot_epoch: u64,
        peer_node_id: NodeId,
        network_uuid: [u8; 16],
        root_fingerprint: RootKeyFingerprint,
        inner_mtu: u16,
        scheduler_cfg: SchedulerConfig,
        inbound_ip_tx: mpsc::Sender<(NodeId, Bytes)>,
    ) -> Arc<Self> {
        let rx_notify = Arc::new(tokio::sync::Notify::new());
        let rx_flusher_state = Arc::new(std::sync::atomic::AtomicU8::new(FLUSHER_SLEEPING));
        let session = Arc::new(Self {
            local_node_id,
            local_boot_epoch,
            warming: AtomicBool::new(false),
            self_weak: std::sync::OnceLock::new(),
            reconnect: Default::default(),
            network_uuid,
            root_fingerprint,
            probe_cadence: StdMutex::new(ProbeCadence {
                local_interval: Duration::from_secs(1),
                peer_idle: false,
            }),
            local_idle: watch::Sender::new(false),
            activity: watch::Sender::new(0),
            activity_seq: Arc::new(AtomicU64::new(0)),
            idle_waiters: Arc::new(AtomicUsize::new(0)),
            probe_interval: watch::Sender::new(Duration::from_secs(1)),
            paths_closed: watch::Sender::new(()),
            peer_epoch: watch::Sender::new(None),
            revoked: AtomicBool::new(false),
            peer_node_id,
            next_path_id: AtomicU64::new(1),
            inner_mtu: AtomicU16::new(inner_mtu),
            bulk_pacing_eligible: AtomicBool::new(false),
            multi_lane_active: AtomicBool::new(false),
            recent_packets: [const { AtomicU64::new(0) }; 1024],
            local_gso: Default::default(),
            peer_capabilities: Default::default(),
            probe_waiters: Default::default(),
            tx: Arc::new(StdMutex::new(TxState {
                tails: Default::default(),
                queue_sample: None,
                peer_boot_epoch: None,
                inner_mtu,
                next_packet_seq: 1,
                next_flow_id: 1,
                flow_ids: mesh_protocol::packet_map::PacketMap::with_capacity_and_hasher(
                    256,
                    Default::default(),
                ),
                fragment_flow_seq: 0,
                scheduler: EedScheduler::new(scheduler_cfg),
                tx_slab: BytesMut::with_capacity(256 * 1024),
                spare_slab: BytesMut::new(),
                path_stats: Vec::with_capacity(8),
                path_senders: Vec::with_capacity(8),
            })),
            rx: StdMutex::new(ReorderBuffer::default()),
            rx_notify: rx_notify.clone(),
            rx_flusher_state: rx_flusher_state.clone(),
            ordered_delivery: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            probes: Arc::new(StdMutex::new(HashMap::new())),
            handlers: watch::channel(RxHandlers::default()).0,
            inbound_ip_tx,
        });
        let _ = session.self_weak.set(Arc::downgrade(&session));

        // Event-driven reorder-buffer expiry flusher (0 wakeups when idle, <=200Hz under active traffic)
        let weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            loop {
                let notified = rx_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let delay = {
                    let Some(sess) = weak.upgrade() else { break };
                    let rb = sess.rx.lock().unwrap();
                    let delay = rb.next_flush_delay(Instant::now());
                    // Publish the flusher state while still holding the `rx` lock: a receiver that
                    // pushes after this critical section necessarily observes the new state (and
                    // notifies if the timer is too slow), and one that pushed before it is already
                    // accounted for in `delay` (M1).
                    let state = match delay {
                        None => FLUSHER_SLEEPING,
                        Some(d) if d <= Duration::from_millis(5) => FLUSHER_FAST_TIMER,
                        Some(_) => FLUSHER_SLOW_TIMER,
                    };
                    rx_flusher_state.store(state, Ordering::Release);
                    delay
                };
                match delay {
                    None => {
                        notified.await;
                        continue;
                    }
                    Some(d) if d.is_zero() => {}
                    Some(d) => {
                        let woken_early = tokio::select! {
                            _ = tokio::time::sleep(d) => false,
                            _ = notified => true,
                        };
                        if woken_early {
                            // Recompute exact deadline instead of prematurely flushing on every batch.
                            continue;
                        }
                    }
                }
                let Some(sess) = weak.upgrade() else { break };
                // Acquire all delivery shards in strictly ascending index order (matching
                // `handle_inbound_batch`) to prevent lock-order inversion while draining timeouts.
                let mut _orders: [Option<tokio::sync::MutexGuard<'_, ()>>; DELIVERY_SHARDS] =
                    Default::default();
                for (i, shard) in sess.ordered_delivery.iter().enumerate() {
                    _orders[i] = Some(shard.lock().await);
                }
                let mut flushed = sess.rx.lock().unwrap().flush_expired(Instant::now());
                if !flushed.is_empty() {
                    let handlers = sess.handlers.borrow().clone();
                    sess.deliver_ready(&handlers, &mut flushed).await;
                }
            }
        });

        session
    }

    pub fn new_with_handover(
        local: NodeId,
        epoch: u64,
        peer: NodeId,
        net: [u8; 16],
        root: RootKeyFingerprint,
        mtu: u16,
        cfg: SchedulerConfig,
        tx: mpsc::Sender<(NodeId, Bytes)>,
        old_seq: Option<u64>,
    ) -> Arc<Self> {
        let s = Self::new(local, epoch, peer, net, root, mtu, cfg, tx);
        if let Some(seq) = old_seq {
            s.tx.lock().unwrap().next_packet_seq = seq.saturating_add(65536);
        }
        s
    }
    pub fn export_handover_state(&self) -> (u64, u64) {
        (
            self.local_boot_epoch,
            self.tx.lock().unwrap().next_packet_seq,
        )
    }
    pub fn set_warming(&self, warming: bool) {
        self.warming.store(warming, Ordering::Release)
    }
    pub fn advance_handover_seq(&self, old: u64) {
        let mut st = self.tx.lock().unwrap();
        st.next_packet_seq = st.next_packet_seq.max(old.saturating_add(65536));
    }
    pub fn reconnect_on_upgrade(&self, tx: mpsc::Sender<NodeId>) {
        let _ = self.reconnect.set(tx);
    }
    pub async fn send_go_away(&self, reason: &str) {
        let mut sends = tokio::task::JoinSet::new();
        for path in &self.tx.lock().unwrap().path_senders {
            let sender = path.sender.clone();
            let msg = ControlMessage::GoAway {
                reason: reason.into(),
            };
            sends.spawn(async move {
                let _ = sender.send_control(&msg).await;
            });
        }
        while sends.join_next().await.is_some() {}
    }
    pub async fn peer_node_id(&self) -> NodeId {
        self.peer_node_id
    }

    pub async fn set_scheduling_mode(&self, mode: SchedulingMode) {
        self.tx.lock().unwrap().scheduler.set_mode(mode);
    }

    pub fn enable_tcp_gso(&self) {
        self.local_gso.store(
            cfg!(all(target_os = "linux", target_endian = "little")),
            Ordering::Relaxed,
        );
    }

    pub fn set_fast_rx_batch_sink(&self, sink: FastRxBatchSink) {
        self.handlers.send_modify(|h| h.batch_sink = Some(sink));
    }

    pub fn set_fast_rx_sink(&self, sink: FastRxSink) {
        self.handlers.send_modify(|h| h.sink = Some(sink));
    }

    /// Perform PeerHello handshake over a newly authenticated QUIC path and attach it to this session.
    pub async fn attach_quic_path(
        self: &Arc<Self>,
        conn: QuicPeerConn,
        identity: PathIdentity,
    ) -> Result<u64, TransportError> {
        self.attach_quic_path_with_policy(conn, identity, false)
            .await
    }

    pub async fn attach_quic_path_with_policy(
        self: &Arc<Self>,
        conn: QuicPeerConn,
        identity: PathIdentity,
        network_change: bool,
    ) -> Result<u64, TransportError> {
        const PEER_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
        if self.revoked.load(Ordering::Acquire) {
            conn.close("session revoked");
            return Err(TransportError::Closed("session revoked".into()));
        }
        let generation = self.paths_closed.subscribe();
        let peer_id = conn.peer_node_id();
        let (expected_peer, inner_mtu) = {
            let st = self.tx.lock().unwrap();
            (self.peer_node_id, st.inner_mtu)
        };
        if peer_id != expected_peer {
            return Err(TransportError::PeerIdentityMismatch {
                expected: expected_peer.to_hex(),
                actual: peer_id.to_hex(),
            });
        }

        let max_payload = conn.max_inner_payload();
        let min_required = usize::from(inner_mtu).min(1000);
        if max_payload < min_required {
            return Err(TransportError::MtuTooSmall {
                usable: max_payload,
                required: min_required,
            });
        }

        let hello = self.build_peer_hello(inner_mtu);
        let handshake_idle = hello.capabilities & mesh_protocol::CAP_PEER_IDLE != 0;
        let remote_msg = tokio::time::timeout(PEER_HELLO_TIMEOUT, async {
            conn.send_control(&ControlMessage::PeerHello(hello)).await?;
            conn.recv_control().await
        })
        .await
        .map_err(|_| {
            conn.close("peer hello timeout");
            TransportError::Closed("QUIC PeerHello handshake timed out".into())
        })??;
        let remote_hello = self.parse_peer_hello(remote_msg, peer_id)?;
        let remote_idle = remote_hello.capabilities & mesh_protocol::CAP_PEER_IDLE != 0;
        let remote_warm = remote_hello.capabilities & mesh_protocol::control::CAP_WARM_PATH != 0;

        let mut removed_ids = Vec::new();
        let mut removed_senders = Vec::new();
        let epoch_changed;
        let attached_epoch = Some(remote_hello.boot_epoch);
        let path_id;
        let initial_activity_seq;
        let rx = Arc::new(PathRxCounters::default());
        let conn = Arc::new(conn);
        {
            let mut st = self.tx.lock().unwrap();
            if self.revoked.load(Ordering::Acquire) {
                drop(st);
                conn.close("session revoked");
                return Err(TransportError::Closed("session revoked".into()));
            }
            if generation.has_changed().unwrap_or(true) {
                drop(st);
                conn.close("paths reset during handshake");
                return Err(TransportError::Closed(
                    "paths reset during handshake".into(),
                ));
            }
            epoch_changed = self.apply_peer_hello_locked(
                &mut st,
                &remote_hello,
                peer_id,
                &mut removed_ids,
                &mut removed_senders,
            );
            let Some(standby) = st.handover_slot(&identity, network_change, remote_warm) else {
                drop(st);
                debug!(%peer_id, ?identity, "deduplicating simultaneous QUIC path");
                conn.close("duplicate path");
                return Ok(0);
            };
            initial_activity_seq = self.activity_seq.load(Ordering::SeqCst);
            path_id = self.next_path_id.fetch_add(1, Ordering::Relaxed);
            let now = Instant::now();
            let mut stats = PathStats::new(path_id, identity.clone(), max_payload, now);
            stats.standby = standby;
            stats.record_probe_rtt(conn.rtt().max(Duration::from_micros(200)), now);
            stats.peer_idle = remote_idle;
            st.remove_down_matching(
                TransportKind::Quic,
                identity.local_addr.map(|a| a.ip()),
                identity.remote_addr.ip(),
                &mut removed_ids,
                &mut removed_senders,
            );
            st.prune_down_paths(
                now,
                DOWN_PATH_RETENTION,
                MAX_RETAINED_DOWN_PATHS,
                &mut removed_ids,
                &mut removed_senders,
            );
            st.path_stats.push(stats);
            st.path_senders.push(PathIo {
                lanes: None,
                sender: PathSender::Quic(conn.clone()),
                rx: rx.clone(),
                tcp_gso_rx: Arc::new(std::sync::atomic::AtomicU8::new(0)),
                remote_mtu: 0,
                remote_gso: false,
                remote_gso_v6: false,
                mtu_tx: None,
                lane0_pause: Arc::new(AtomicUsize::new(0)),
                lane0_inflight: Arc::new(AtomicUsize::new(0)),
            });
            st.refresh_underlays();
            self.refresh_bulk_pacing_locked(&st);
            self.refresh_multi_lane_locked(&st);
            self.recompute_peer_idle_locked(&st);
            // Publish epoch transition and clear old probe waiters strictly inside the tx lock
            // so concurrent epoch updates can never publish notifications out of commit order.
            if epoch_changed {
                self.peer_epoch.send_replace(attached_epoch);
                self.probe_waiters.clear();
            }
        }
        self.cleanup_removed_paths(
            removed_ids,
            removed_senders,
            if epoch_changed {
                "peer boot epoch changed"
            } else {
                "pruned down path"
            },
        );
        info!(%peer_id, path_id, ?identity, "attached QUIC path to PeerSession");

        self.spawn_quic_path_loops(
            path_id,
            conn,
            rx,
            handshake_idle,
            generation,
            attached_epoch,
            initial_activity_seq,
        );
        Ok(path_id)
    }

    /// Perform PeerHello handshake over a newly authenticated TCP/TLS (or relayed) path and attach it.
    pub async fn attach_tcp_path(
        self: &Arc<Self>,
        conn: TcpPeerConn,
        identity: PathIdentity,
    ) -> Result<u64, TransportError> {
        self.attach_tcp_path_with_policy(conn, identity, false)
            .await
    }

    pub async fn attach_tcp_path_with_policy(
        self: &Arc<Self>,
        mut conn: TcpPeerConn,
        identity: PathIdentity,
        network_change: bool,
    ) -> Result<u64, TransportError> {
        const PEER_HELLO_TIMEOUT: Duration = Duration::from_secs(10);
        if self.revoked.load(Ordering::Acquire) {
            return Err(TransportError::Closed("session revoked".into()));
        }
        let generation = self.paths_closed.subscribe();
        let peer_id = conn.peer_node_id();
        let (expected_peer, inner_mtu) = {
            let st = self.tx.lock().unwrap();
            (self.peer_node_id, st.inner_mtu)
        };
        if peer_id != expected_peer {
            return Err(TransportError::PeerIdentityMismatch {
                expected: expected_peer.to_hex(),
                actual: peer_id.to_hex(),
            });
        }

        let mut hello = self.build_peer_hello(inner_mtu);
        let handshake_idle = hello.capabilities & mesh_protocol::CAP_PEER_IDLE != 0;
        let local = self.local_gso.load(Ordering::Relaxed);
        if local {
            hello.capabilities |= mesh_protocol::gso::CAP_TCP_GSO
                | mesh_protocol::gso::CAP_TCP_GSO_V6
                | mesh_protocol::CAP_TCP_MULTI_LANE;
        }
        let nonce = hello.conn_nonce;
        let remote_msg = tokio::time::timeout(PEER_HELLO_TIMEOUT, async {
            conn.send_control(&ControlMessage::PeerHello(hello)).await?;
            conn.recv_control().await
        })
        .await
        .map_err(|_| TransportError::Closed("TCP PeerHello handshake timed out".into()))??;
        let remote_hello = self.parse_peer_hello(remote_msg, peer_id)?;
        let remote_idle = remote_hello.capabilities & mesh_protocol::CAP_PEER_IDLE != 0;
        let remote_warm = remote_hello.capabilities & mesh_protocol::control::CAP_WARM_PATH != 0;
        let remote_mtu = remote_hello.max_recv_payload;
        let remote_gso = remote_hello.capabilities & mesh_protocol::gso::CAP_TCP_GSO != 0;
        let remote_gso_v6 = remote_hello.capabilities & mesh_protocol::gso::CAP_TCP_GSO_V6 != 0;
        let tcp_gso = local && remote_gso && remote_mtu == inner_mtu;
        let mut lanes = None;
        if remote_hello.capabilities & mesh_protocol::CAP_TCP_DATA_LANE != 0 {
            if !tcp_gso || conn.dial.is_some() {
                return Err(TransportError::Tls("incompatible data lane".into()));
            }
            return self
                .accept_lane(conn, &remote_hello, nonce, identity.remote_addr.ip())
                .await;
        }
        if tcp_gso && remote_hello.capabilities & mesh_protocol::CAP_TCP_MULTI_LANE != 0 {
            lanes = Some(Box::new(Lanes::new(
                conn.dial.take(),
                nonce,
                remote_hello.conn_nonce,
            )));
        }

        let mut removed_ids = Vec::new();
        let mut removed_senders = Vec::new();
        let epoch_changed;
        let attached_epoch = Some(remote_hello.boot_epoch);
        let path_id;
        let initial_activity_seq;
        let rx = Arc::new(PathRxCounters::default());
        let (sender, receiver) = conn.split_direct();
        let (mtu_tx, mtu_rx) = watch::channel(inner_mtu);
        let tx_mtu;
        let effective_gso;
        let tcp_gso_rx;
        {
            let mut st = self.tx.lock().unwrap();
            if self.revoked.load(Ordering::Acquire) {
                return Err(TransportError::Closed("session revoked".into()));
            }
            if generation.has_changed().unwrap_or(true) {
                return Err(TransportError::Closed(
                    "paths reset during handshake".into(),
                ));
            }
            epoch_changed = self.apply_peer_hello_locked(
                &mut st,
                &remote_hello,
                peer_id,
                &mut removed_ids,
                &mut removed_senders,
            );
            let Some(standby) = st.handover_slot(&identity, network_change, remote_warm) else {
                debug!(%peer_id, ?identity, "deduplicating simultaneous TCP path");
                return Ok(0);
            };
            initial_activity_seq = self.activity_seq.load(Ordering::SeqCst);
            tx_mtu = st.inner_mtu;
            effective_gso = local && remote_gso && remote_mtu == tx_mtu;
            let effective_gso_v6 = local && remote_gso_v6 && remote_mtu == tx_mtu;
            let gso_rx_mask = if local && remote_gso { GSO_RX_V4 } else { 0 }
                | if local && remote_gso_v6 { GSO_RX_V6 } else { 0 };
            tcp_gso_rx = Arc::new(std::sync::atomic::AtomicU8::new(gso_rx_mask));
            sender.set_max_inner_mtu(tx_mtu);
            if tx_mtu != inner_mtu {
                mtu_tx.send_replace(tx_mtu);
            }
            path_id = self.next_path_id.fetch_add(1, Ordering::Relaxed);
            let now = Instant::now();
            // TCP framing carries full-MTU ForwardV2 frames (up to MAX_FORWARD_V2_HEADER_LEN overhead).
            let tcp_cap = usize::from(tx_mtu)
                + mesh_protocol::MAX_FORWARD_V2_HEADER_LEN.saturating_sub(DATA_HEADER_LEN);
            let mut stats = PathStats::new(path_id, identity.clone(), tcp_cap, now);
            stats.standby = standby;
            stats.tcp_gso = effective_gso;
            stats.tcp_gso_v6 = effective_gso_v6;
            stats.peer_idle = remote_idle;
            stats.state = PathState::Healthy;
            st.remove_down_matching(
                identity.transport,
                identity.local_addr.map(|a| a.ip()),
                identity.remote_addr.ip(),
                &mut removed_ids,
                &mut removed_senders,
            );
            st.prune_down_paths(
                now,
                DOWN_PATH_RETENTION,
                MAX_RETAINED_DOWN_PATHS,
                &mut removed_ids,
                &mut removed_senders,
            );
            st.path_stats.push(stats);
            st.path_senders.push(PathIo {
                lanes,
                sender: PathSender::Tcp(sender.clone()),
                rx: rx.clone(),
                tcp_gso_rx: tcp_gso_rx.clone(),
                remote_mtu,
                remote_gso,
                remote_gso_v6,
                mtu_tx: Some(mtu_tx),
                lane0_pause: Arc::new(AtomicUsize::new(0)),
                lane0_inflight: Arc::new(AtomicUsize::new(0)),
            });
            st.refresh_underlays();
            self.refresh_bulk_pacing_locked(&st);
            self.refresh_multi_lane_locked(&st);
            self.recompute_peer_idle_locked(&st);
            // Publish epoch transition and clear old probe waiters strictly inside the tx lock
            // so concurrent epoch updates can never publish notifications out of commit order.
            if epoch_changed {
                self.peer_epoch.send_replace(attached_epoch);
                self.probe_waiters.clear();
            }
        }
        self.cleanup_removed_paths(
            removed_ids,
            removed_senders,
            if epoch_changed {
                "peer boot epoch changed"
            } else {
                "pruned down path"
            },
        );
        info!(%peer_id, path_id, ?identity, "attached TCP/TLS path to PeerSession");

        self.spawn_tcp_path_loops(
            path_id,
            generation,
            attached_epoch,
            sender,
            receiver,
            rx,
            tcp_gso_rx,
            mtu_rx,
            handshake_idle,
            initial_activity_seq,
        );
        Ok(path_id)
    }

    pub fn set_inner_mtu(&self, inner_mtu: u16) {
        let mut st = self.tx.lock().unwrap();
        if st.inner_mtu == inner_mtu {
            return;
        }
        st.inner_mtu = inner_mtu;
        let local_gso = self.local_gso.load(Ordering::Relaxed);
        let tcp_cap = usize::from(inner_mtu)
            + mesh_protocol::MAX_FORWARD_V2_HEADER_LEN.saturating_sub(DATA_HEADER_LEN);
        let TxState {
            path_stats,
            path_senders,
            ..
        } = &mut *st;
        for (stats, io) in path_stats.iter_mut().zip(path_senders.iter_mut()) {
            if let PathSender::Tcp(sender) = &io.sender {
                stats.max_inner_payload = tcp_cap;
                let gso_tx_ok = local_gso && io.remote_gso && io.remote_mtu == inner_mtu;
                let gso_v6_tx_ok = local_gso && io.remote_gso_v6 && io.remote_mtu == inner_mtu;
                let gso_rx_mask = if local_gso && io.remote_gso { GSO_RX_V4 } else { 0 }
                    | if local_gso && io.remote_gso_v6 {
                        GSO_RX_V6
                    } else {
                        0
                    };
                stats.tcp_gso = gso_tx_ok;
                stats.tcp_gso_v6 = gso_v6_tx_ok;
                io.tcp_gso_rx.store(gso_rx_mask, Ordering::Release);
                sender.set_max_inner_mtu(inner_mtu);
                if stats.state != PathState::Down
                    && let Some(tx) = &io.mtu_tx
                {
                    tx.send_replace(inner_mtu);
                }
            }
            if let Some(lanes) = &io.lanes {
                lanes.set_inner_mtu(inner_mtu);
            }
        }
        self.inner_mtu.store(inner_mtu, Ordering::Release);
    }

    /// Route an outbound IPv4/IPv6 packet through the zero-allocation EED scheduler onto the best healthy path.
    #[inline]
    pub async fn send_ip_packet(&self, ip_pkt: &[u8]) -> Result<u64, TransportError> {
        let parsed = parse_ip(ip_pkt)?;
        self.send_ip_packet_parsed(ip_pkt, &parsed).await
    }

    pub async fn send_ip_packet_parsed(
        &self,
        ip_pkt: &[u8],
        parsed: &ParsedIp,
    ) -> Result<u64, TransportError> {
        self.send_scheduled(|st| Self::prepare_ip(st, ip_pkt, parsed, Instant::now()))
    }

    fn prepare_ip<'a>(
        st: &mut TxState,
        ip_pkt: &'a [u8],
        parsed: &ParsedIp,
        now: Instant,
    ) -> Result<Prepared<'a>, TransportError> {
        if ip_pkt.len() > usize::from(st.inner_mtu) {
            return Err(mesh_protocol::ProtocolError::FrameTooLarge {
                size: ip_pkt.len(),
                limit: usize::from(st.inner_mtu),
            }
            .into());
        }

        let hdr = Self::next_ip_header(st, parsed, now);
        Ok(Prepared::Ip(
            hdr,
            ip_pkt,
            hdr.flow_id != 0 && parsed.proto == IPPROTO_TCP,
            parsed.is_pure_tcp_ack,
        ))
    }

    fn next_ip_header(st: &mut TxState, parsed: &ParsedIp, now: Instant) -> DataHeader {
        let (flow_id, flow_seq, flags) = if parsed.is_fragment || parsed.flow_key.is_none() {
            let seq = st.fragment_flow_seq;
            st.fragment_flow_seq += 1;
            let f = if parsed.is_interactive_hint {
                FLAG_INTERACTIVE
            } else {
                0
            };
            (0u32, seq, f)
        } else {
            let fk = parsed.flow_key.unwrap();
            if !st.flow_ids.contains_key(&fk) && st.flow_ids.len() >= MAX_TX_FLOW_IDS {
                st.flow_ids
                    .retain(|_, (_, _, at)| now.saturating_duration_since(*at) < TX_FLOW_IDLE_TTL);
                if st.flow_ids.len() >= MAX_TX_FLOW_IDS {
                    let mut entries: Vec<(FlowKey, Instant)> =
                        st.flow_ids.iter().map(|(&k, &(_, _, at))| (k, at)).collect();
                    entries.sort_unstable_by_key(|&(_, at)| at);
                    for (k, _) in entries.into_iter().take(st.flow_ids.len() / 2) {
                        st.flow_ids.remove(&k);
                    }
                }
            }
            let next_fid = st.next_flow_id;
            let (fid, fseq, inserted) = {
                let mut inserted = false;
                let entry = st.flow_ids.entry(fk).or_insert_with(|| {
                    inserted = true;
                    (next_fid, 0, now)
                });
                let fid = entry.0;
                let fseq = entry.1;
                entry.1 += 1;
                entry.2 = now;
                (fid, fseq, inserted)
            };
            if inserted {
                st.next_flow_id = st.next_flow_id.wrapping_add(1).max(1);
            }

            let mut f = 0u8;
            if parsed.is_interactive_hint {
                f |= FLAG_INTERACTIVE;
            }
            (fid, fseq, f)
        };

        let pkt_seq = st.next_packet_seq;
        st.next_packet_seq += 1;
        DataHeader::new(flags, pkt_seq, flow_id, flow_seq)
    }

    pub fn set_forward_rx_handler(&self, handler: ForwardRxHandler) {
        self.handlers.send_modify(|h| h.forward = Some(handler));
    }

    pub async fn best_direct_link_metric(&self) -> Option<mesh_protocol::LinkMetric> {
        let now = Instant::now();
        self.tx
            .lock()
            .unwrap()
            .path_stats
            .iter()
            .filter(|p| {
                p.has_rtt_sample
                    && (p.state == PathState::Healthy
                        || (p.state == PathState::Degraded && p.probe_ok_count >= 2))
            })
            .map(|p| mesh_protocol::LinkMetric {
                neighbor_node_id: self.peer_node_id,
                rtt_ms: ((0.7 * p.topo_rtt_us + 0.3 * p.min_rtt_us) / 1000.) as f32,
                loss_rate: p.topo_loss_rate as f32,
                jitter_ms: (p.topo_jitter_us / 1000.) as f32,
                effective_mbps: (p.effective_rate_bps * 8. / 1e6) as f32,
                bandwidth_measured: p.is_bandwidth_measured(now),
                degraded: p.state == PathState::Degraded,
            })
            .min_by(|a, b| {
                a.degraded
                    .cmp(&b.degraded)
                    .then_with(|| {
                        crate::topology::direct_cost(a).total_cmp(&crate::topology::direct_cost(b))
                    })
                    .then_with(|| b.bandwidth_measured.cmp(&a.bandwidth_measured))
            })
    }

    pub async fn has_usable_direct_path(&self) -> bool {
        self.best_direct_link_metric().await.is_some()
    }

    pub async fn send_raw_frame(
        &self,
        frame: Bytes,
        is_interactive: bool,
    ) -> Result<u64, TransportError> {
        self.send_scheduled(|_| Ok(Prepared::Raw(frame, is_interactive)))
    }

    #[inline]
    fn refresh_bulk_pacing_locked(&self, st: &TxState) {
        self.bulk_pacing_eligible.store(
            EedScheduler::bulk_pause_eligible(&st.path_stats),
            Ordering::Relaxed,
        );
    }

    #[inline]
    fn refresh_multi_lane_locked(&self, st: &TxState) {
        let active = st
            .path_senders
            .iter()
            .any(|io| io.lanes.as_ref().is_some_and(|l| l.active()));
        self.multi_lane_active.store(active, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn note_data_activity(&self) {
        let seq = self
            .activity_seq
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.idle_waiters.load(Ordering::SeqCst) > 0 {
            // First data after a slow idle cadence: wake sleeping probe loops so feedback and
            // loss detection resume immediately instead of after up to a full idle period (H1).
            self.activity.send_replace(seq);
        }
    }

    fn send_scheduled<'a>(
        &self,
        prepare: impl FnOnce(&mut TxState) -> Result<Prepared<'a>, TransportError>,
    ) -> Result<u64, TransportError> {
        self.note_data_activity();
        let now = Instant::now();
        let (path_id, lane, sender, frame, copy, _lane0_guard) = {
            let mut st = self.tx.lock().unwrap();
            let mut prepared = prepare(&mut st)?;
            let decision = Self::schedule(&mut st, &mut prepared, now, 1)
                .ok_or_else(|| TransportError::Closed("no healthy path available".into()))?;
            let (lane, sender) = st.path_senders[decision.path_idx].route(&prepared);
            let sender = sender.clone();
            let guard = if lane == 0 && matches!(sender, PathSender::Tcp(_)) {
                let io = &st.path_senders[decision.path_idx];
                if io.lane0_pause.load(Ordering::Acquire) == 0 {
                    io.lane0_inflight.fetch_add(1, Ordering::AcqRel);
                    Some(Lane0InflightGuard(io.lane0_inflight.clone()))
                } else {
                    None
                }
            } else {
                None
            };
            let (frame, duplicate) = Self::datagram(&mut st, prepared, decision.path_idx, now);
            let copy = duplicate.map(|backup| (backup, frame.clone()));
            if lane == 0 && matches!(sender, PathSender::Tcp(_)) && guard.is_none() {
                // Fence serialization in progress on lane 0: enqueue before releasing tx lock.
                if let Err(err) = sender.send_data(frame) {
                    self.record_failure(&mut st, decision.path_id, lane, &err, now);
                    return Err(err);
                }
                drop(st);
                if let Some((backup, copy)) = copy {
                    let _ = backup.send_data(copy);
                }
                return Ok(decision.path_id);
            }
            (decision.path_id, lane, sender, frame, copy, guard)
        };
        if let Err(err) = sender.send_data(frame) {
            let mut st = self.tx.lock().unwrap();
            self.record_failure(&mut st, path_id, lane, &err, now);
            return Err(err);
        }
        if let Some((backup, copy)) = copy {
            let _ = backup.send_data(copy);
        }
        Ok(path_id)
    }

    fn record_failure(&self, st: &mut TxState, id: u64, lane: usize, err: &TransportError, now: Instant) {
        if let Some(i) = st.path_stats.iter().position(|p| p.path_id == id) {
            if lane != 0 && !matches!(err, TransportError::QueueFull) {
                if let Some(lanes) = &mut st.path_senders[i].lanes {
                    lanes.remove(lane);
                }
                self.refresh_multi_lane_locked(st);
                return;
            }
            let p = &mut st.path_stats[i];
            if matches!(err, TransportError::QueueFull) {
                p.record_backpressure(Duration::from_millis(2), now);
            } else {
                p.mark_down();
                st.path_senders[i].lanes = None;
                st.refresh_underlays();
                self.refresh_multi_lane_locked(st);
            }
            self.refresh_bulk_pacing_locked(st);
        }
    }

    fn sample_queues(st: &mut TxState, now: Instant, batch_size: u8, interactive: bool) {
        // Reflect actual transport queue depth into `reserved_until` / `writable_at` before scheduling
        let sample_queues = match &mut st.queue_sample {
            _ if batch_size == 0 => false,
            Some((at, n))
                if n.saturating_add(batch_size) <= 64
                    && now.duration_since(*at) < Duration::from_micros(100) =>
            {
                *n += batch_size;
                false
            }
            _ => {
                st.queue_sample = Some((now, batch_size));
                true
            }
        };
        if sample_queues {
            for i in 0..st.path_stats.len() {
                if st.path_stats[i].state == PathState::Down {
                    continue;
                }
                let sender = &st.path_senders[i].sender;
                let path = &mut st.path_stats[i];
                let elapsed = path
                    .last_queue_probe
                    .map(|at| now.saturating_duration_since(at))
                    .unwrap_or(Duration::MAX);
                let queued = match sender {
                    PathSender::Quic(q) => {
                        let current_max = q.max_inner_payload();
                        if current_max > 0 {
                            path.max_inner_payload = current_max;
                        }
                        if !path.queue_saturated(now)
                            && (elapsed < Duration::from_micros(400)
                                || (path.tx_bytes == path.queue_sample_bytes
                                    && path.queue_until <= now))
                        {
                            continue;
                        }
                        path.last_queue_probe = Some(now);
                        if path.low_latency() && path.effective_rate_bps < 32_000_000. {
                            let delay = q.rtt().as_secs_f64() * 1000.;
                            if elapsed > Duration::from_millis(100) {
                                path.restart_until = now + Duration::from_millis(100);
                            }
                            let floor = if now < path.restart_until { 1.25 } else { 0.85 };
                            path.pacing_gain = (1. + 0.04 * (delay - 9.)).clamp(floor, 1.5);
                        } else {
                            path.pacing_gain = 1.;
                        }
                        sender.queued_bytes_approx()
                    }
                    PathSender::Tcp(t) => {
                        if elapsed > Duration::from_millis(100) && path.include_inflight() {
                            path.restart_until = now + Duration::from_millis(64);
                        }
                        let interval =
                            if now < path.restart_until && path.effective_rate_bps > 32_000_000. {
                                Duration::from_millis(4)
                            } else if interactive || path.effective_rate_bps > 32_000_000. {
                                Duration::from_millis(8)
                            } else {
                                Duration::from_micros(500)
                            };
                        if elapsed >= interval {
                            path.last_queue_probe = Some(now);
                            let queued = t.queued_bytes(path.include_inflight())
                                + st.path_senders[i].extra_queue(Some(path.include_inflight()));
                            path.observe_tcp_drain(queued, now);
                            queued
                        } else {
                            let remaining = path.queue_until.saturating_duration_since(now);
                            (t.buffered_bytes() + st.path_senders[i].extra_queue(None))
                                .max((remaining.as_secs_f64() * path.effective_rate_bps) as usize)
                        }
                    }
                };
                let congested = match sender {
                    PathSender::Quic(_) => {
                        let limit = QUIC_DGRAM_BUF_BYTES * 3 / 4;
                        let budget = if path.low_latency() {
                            ((path.effective_rate_bps * 0.02) as usize).clamp(64 * 1024, limit)
                        } else {
                            limit
                        };
                        queued >= budget
                    }
                    PathSender::Tcp(t) => {
                        t.queue_len_approx() >= t.queue_cap() * 3 / 4
                            || st.path_senders[i]
                                .lanes
                                .as_ref()
                                .is_some_and(|l| l.congested())
                    }
                };
                if congested {
                    st.queue_sample = None;
                }
                st.path_stats[i].observe_queue(queued, congested, now);
            }
        }
    }

    fn schedule(
        st: &mut TxState,
        prepared: &mut Prepared<'_>,
        now: Instant,
        batch_size: u8,
    ) -> Option<crate::ScheduleDecision> {
        let (wire_bytes, flow_id, interactive, reorder, pure_ack) = match &prepared {
            Prepared::Ip(hdr, pkt, tcp, pure_ack) => (
                DATA_HEADER_LEN + pkt.len(),
                hdr.flow_id,
                hdr.is_interactive(),
                *tcp,
                *pure_ack,
            ),
            Prepared::Raw(frame, interactive) => (frame.len(), 0, *interactive, false, false),
        };
        Self::sample_queues(st, now, batch_size, interactive);
        let TxState {
            ref mut scheduler,
            ref mut path_stats,
            ..
        } = *st;

        let decision = scheduler.select_path_with_ack(
            path_stats,
            wire_bytes,
            flow_id,
            interactive,
            reorder,
            pure_ack,
            now,
        )?;
        if decision.recent_multipath
            && let Prepared::Ip(hdr, _, true, _) = prepared
        {
            hdr.flags |= FLAG_REORDER_ELIGIBLE;
        }
        Some(decision)
    }

    fn datagram(
        st: &mut TxState,
        prepared: Prepared<'_>,
        idx: usize,
        now: Instant,
    ) -> (Bytes, Option<PathSender>) {
        let (frame, flow_id, interactive) = match prepared {
            Prepared::Ip(hdr, pkt, _, _) => {
                if !st.tx_slab.try_reclaim(DATA_HEADER_LEN + pkt.len()) {
                    std::mem::swap(&mut st.tx_slab, &mut st.spare_slab);
                    if !st.tx_slab.try_reclaim(256 * 1024) {
                        st.tx_slab = BytesMut::with_capacity(256 * 1024);
                    }
                }
                let mut encoded = [0; DATA_HEADER_LEN];
                hdr.encode(&mut encoded);
                st.tx_slab.put_slice(&encoded);
                st.tx_slab.put_slice(pkt);
                (
                    st.tx_slab.split().freeze(),
                    hdr.flow_id,
                    hdr.is_interactive(),
                )
            }
            Prepared::Raw(frame, interactive) => (frame, 0, interactive),
        };
        let duplicate = st
            .tails
            .protect(&st.path_stats[idx], flow_id, &frame, interactive, now);
        let backup = duplicate.then(|| {
            st.protection_path(Some(idx), frame.len(), now)
                .unwrap_or(&st.path_senders[idx].sender)
                .clone()
        });
        (frame, backup)
    }

    pub async fn diagnostics(&self) -> Vec<PathDiagnostic> {
        let now = Instant::now();
        let mut removed_ids = Vec::new();
        let mut removed_senders = Vec::new();
        let out = {
            let mut st = self.tx.lock().unwrap();
            st.prune_down_paths(
                now,
                DOWN_PATH_RETENTION,
                MAX_RETAINED_DOWN_PATHS,
                &mut removed_ids,
                &mut removed_senders,
            );
            st.path_stats
                .iter()
                .zip(&st.path_senders)
                .map(|(p, io)| Self::diagnostic(p, io, now))
                .collect()
        };
        self.cleanup_removed_paths(removed_ids, removed_senders, "pruned down path");
        out
    }

    fn cleanup_removed_paths(
        &self,
        removed_ids: Vec<u64>,
        removed_senders: Vec<PathSender>,
        reason: &str,
    ) {
        if !removed_ids.is_empty() {
            let mut pm = self.probes.lock().unwrap();
            for id in removed_ids {
                pm.remove(&id);
            }
        }
        for sender in removed_senders {
            if let PathSender::Quic(q) = sender {
                q.close(reason);
            }
        }
    }

    pub async fn mark_path_down(&self, path_id: u64) {
        let now = Instant::now();
        let mut removed_ids = Vec::new();
        let mut removed_senders = Vec::new();
        let mut downed_quic = None;
        {
            let mut st = self.tx.lock().unwrap();
            if let Some(idx) = st.path_stats.iter().position(|p| p.path_id == path_id) {
                st.path_stats[idx].mark_down_at(now);
                if !st
                    .path_stats
                    .iter()
                    .any(|p| !p.standby && p.state != PathState::Down)
                {
                    for p in &mut st.path_stats {
                        p.standby = false;
                    }
                }
                st.path_senders[idx].lanes = None;
                st.refresh_underlays();
                if let PathSender::Quic(q) = &st.path_senders[idx].sender {
                    downed_quic = Some(q.clone());
                }
            }
            st.prune_down_paths(
                now,
                DOWN_PATH_RETENTION,
                MAX_RETAINED_DOWN_PATHS,
                &mut removed_ids,
                &mut removed_senders,
            );
            self.refresh_bulk_pacing_locked(&st);
            self.refresh_multi_lane_locked(&st);
            self.recompute_peer_idle_locked(&st);
        }
        self.probes.lock().unwrap().remove(&path_id);
        self.probe_waiters.cancel_path(path_id);
        if let Some(q) = downed_quic {
            q.close("path down");
        }
        self.cleanup_removed_paths(removed_ids, removed_senders, "pruned down path");
    }

    pub fn probe_now(&self) {
        self.probe_interval.send_modify(|_| {});
    }

    fn update_probe_cadence(&self, mutate: impl FnOnce(&mut ProbeCadence)) {
        let mut cadence = self.probe_cadence.lock().unwrap();
        mutate(&mut cadence);
        let effective = cadence.effective();
        self.probe_interval.send_if_modified(|old| {
            let changed = *old != effective;
            *old = effective;
            changed
        });
    }

    pub fn current_probe_interval(&self) -> Duration {
        *self.probe_interval.borrow()
    }

    pub fn set_probe_interval(&self, interval: Duration) {
        let interval = interval.max(Duration::from_millis(5));
        self.update_probe_cadence(|c| c.local_interval = interval);
    }

    pub fn set_power_idle(&self, idle: bool) {
        self.local_idle.send_if_modified(|old| {
            let changed = *old != idle;
            *old = idle;
            changed
        });
    }

    /// Irreversibly revoke this session so no concurrent/stale handshake can attach paths after removal.
    pub async fn revoke(&self, reason: &str) {
        self.revoked.store(true, Ordering::Release);
        self.close_all_paths(reason).await;
    }

    pub async fn close_all_paths(&self, reason: &str) {
        let mut st = self.tx.lock().unwrap();
        self.paths_closed.send_replace(());
        self.probes.lock().unwrap().clear();
        self.probe_waiters.clear();
        for p in st.path_stats.iter_mut() {
            p.mark_down();
        }
        for s in st.path_senders.iter() {
            if let PathSender::Quic(q) = &s.sender {
                q.close(reason);
            }
        }
        st.path_stats.clear();
        st.path_senders.clear();
        self.bulk_pacing_eligible.store(false, Ordering::Relaxed);
        self.multi_lane_active.store(false, Ordering::Relaxed);
    }

    pub async fn total_switches(&self) -> u64 {
        self.tx.lock().unwrap().scheduler.total_switches
    }

    pub async fn has_active_path_to(&self, addr: SocketAddr, transport: TransportKind) -> bool {
        let st = self.tx.lock().unwrap();
        st.path_stats.iter().any(|p| {
            p.state != PathState::Down
                && p.identity.transport == transport
                && p.identity.remote_addr.ip() == addr.ip()
        })
    }

    pub async fn has_active_path_matching(
        &self,
        local_ip: Option<std::net::IpAddr>,
        remote_ip: std::net::IpAddr,
        transport: TransportKind,
    ) -> bool {
        self.has_active_path_with_policy(local_ip, remote_ip, transport, false)
    }

    pub fn has_active_path_with_policy(
        &self,
        local_ip: Option<std::net::IpAddr>,
        remote_ip: std::net::IpAddr,
        transport: TransportKind,
        network_change: bool,
    ) -> bool {
        let remote_addr = SocketAddr::new(remote_ip, 0);
        self.tx.lock().unwrap().has_active_path(
            &PathIdentity {
                transport,
                family: crate::path::AddressFamily::from_addr(remote_addr),
                local_addr: local_ip.map(|ip| SocketAddr::new(ip, 0)),
                remote_addr,
            },
            network_change,
        )
    }

    pub async fn active_path_count(&self) -> usize {
        let st = self.tx.lock().unwrap();
        st.path_stats
            .iter()
            .filter(|p| p.state != PathState::Down)
            .count()
    }

    pub async fn has_active_public_ipv4_quic_on_port(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let st = self.tx.lock().unwrap();
        st.path_stats.iter().zip(&st.path_senders).any(|(p, io)| {
            p.state != PathState::Down
                && p.identity.transport == TransportKind::Quic
                && p.identity.family == crate::path::AddressFamily::V4
                && is_public_ipv4(p.identity.remote_addr.ip())
                && matches!(&io.sender, PathSender::Quic(q) if q.local_port() == port)
        })
    }

    #[cfg(test)]
    pub(crate) fn idle_waiter_count(&self) -> usize {
        self.idle_waiters.load(Ordering::SeqCst)
    }

    fn build_peer_hello(&self, inner_mtu: u16) -> PeerHello {
        self.build_peer_hello_with_idle(inner_mtu, *self.local_idle.borrow())
    }

    /// Effective peer power state = every live path last advertised Idle (per-path tracking avoids
    /// cross-path message reordering from latching a stale state).
    fn recompute_peer_idle_locked(&self, st: &TxState) {
        let mut live = st
            .path_stats
            .iter()
            .filter(|p| p.state != PathState::Down)
            .peekable();
        let idle = live.peek().is_some() && live.all(|p| p.peer_idle);
        self.update_probe_cadence(|c| c.peer_idle = idle);
    }

    fn set_path_peer_idle_locked(&self, st: &mut TxState, path_id: u64, idle: bool) {
        if let Some(p) = st.path_stats.iter_mut().find(|p| p.path_id == path_id) {
            p.peer_idle = idle;
        }
        self.recompute_peer_idle_locked(st);
    }

    fn build_peer_hello_with_idle(&self, inner_mtu: u16, idle: bool) -> PeerHello {
        let mut capabilities = CAP_QUIC_DATAGRAM
            | mesh_protocol::CAP_GRACEFUL_UPGRADE
            | CAP_TCP_FRAMED
            | CAP_PER_PACKET_SCHED
            | mesh_protocol::CAP_FORWARD_V2
            | mesh_protocol::CAP_MESH_PING;
        if self.warming.load(Ordering::Acquire) {
            capabilities |= mesh_protocol::control::CAP_WARM_PATH;
        }
        if idle {
            capabilities |= mesh_protocol::CAP_PEER_IDLE;
        }
        PeerHello {
            protocol_version: PROTOCOL_VERSION,
            network_uuid: self.network_uuid,
            root_fingerprint: self.root_fingerprint,
            node_id: self.local_node_id,
            boot_epoch: self.local_boot_epoch,
            conn_nonce: rand::random(),
            capabilities,
            max_recv_payload: inner_mtu,
        }
    }

    fn parse_peer_hello(
        &self,
        msg: ControlMessage,
        tls_peer_id: NodeId,
    ) -> Result<PeerHello, TransportError> {
        let ControlMessage::PeerHello(hello) = msg else {
            return Err(TransportError::Tls(
                "expected PeerHello as first control message".into(),
            ));
        };
        if hello.network_uuid != self.network_uuid
            || hello.root_fingerprint != self.root_fingerprint
        {
            return Err(TransportError::Tls("PeerHello network mismatch".into()));
        }
        if hello.node_id != tls_peer_id {
            return Err(TransportError::PeerIdentityMismatch {
                expected: tls_peer_id.to_hex(),
                actual: hello.node_id.to_hex(),
            });
        }
        Ok(hello)
    }

    fn apply_peer_hello_locked(
        &self,
        st: &mut TxState,
        hello: &PeerHello,
        tls_peer_id: NodeId,
        removed_ids: &mut Vec<u64>,
        removed_senders: &mut Vec<PathSender>,
    ) -> bool {
        self.peer_capabilities
            .store(hello.capabilities, Ordering::Relaxed);
        match st.peer_boot_epoch {
            None => {
                st.peer_boot_epoch = Some(hello.boot_epoch);
                self.peer_epoch.send_replace(Some(hello.boot_epoch));
                false
            }
            Some(existing) if existing != hello.boot_epoch => {
                info!(%tls_peer_id, old_epoch = existing, new_epoch = hello.boot_epoch, "peer boot epoch changed, resetting session state");
                st.peer_boot_epoch = Some(hello.boot_epoch);
                st.tails = Default::default();
                st.flow_ids.clear();
                for seq in &self.recent_packets {
                    seq.store(0, Ordering::Relaxed);
                }
                removed_ids.extend(st.path_stats.drain(..).map(|p| p.path_id));
                removed_senders.extend(st.path_senders.drain(..).map(|io| io.sender));
                *self.rx.lock().unwrap() = ReorderBuffer::default();
                true
            }
            Some(_) => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_quic_path_loops(
        self: &Arc<Self>,
        path_id: u64,
        conn: Arc<QuicPeerConn>,
        rx: Arc<PathRxCounters>,
        handshake_idle: bool,
        generation: watch::Receiver<()>,
        my_epoch: Option<u64>,
        initial_activity_seq: u64,
    ) {
        let mut state = RxLoop::new(self.handlers.subscribe());
        let sess = self.clone();
        let c_data = conn.clone();
        let mut data_gen = generation.clone();
        let mut data_epoch = self.peer_epoch.subscribe();
        tokio::spawn(async move {
            let mut frames = Vec::with_capacity(128);
            loop {
                if *data_epoch.borrow_and_update() != my_epoch {
                    break;
                }
                let recv = tokio::select! {
                    biased;
                    _ = data_gen.changed() => break,
                    res = data_epoch.changed() => {
                        if res.is_err() || *data_epoch.borrow_and_update() != my_epoch {
                            break;
                        }
                        continue;
                    }
                    r = c_data.recv_data() => r,
                };
                match recv {
                    Ok(dgram) => {
                        if dgram.is_empty() {
                            sess.record_inbound(path_id, Instant::now(), None);
                            continue;
                        }
                        frames.push(dgram);
                        while frames.len() < 128 {
                            let mut next = std::pin::pin!(c_data.recv_data());
                            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                            let std::task::Poll::Ready(Ok(frame)) = next.as_mut().poll(&mut cx)
                            else {
                                break;
                            };
                            if frame.is_empty() {
                                sess.record_inbound(path_id, Instant::now(), None);
                                break;
                            }
                            frames.push(frame);
                        }
                        sess.handle_inbound_batch(path_id, frames.drain(..), &mut state, &rx)
                            .await;
                    }
                    Err(e) => {
                        debug!(path_id, error = %e, "quic data recv ended");
                        sess.mark_path_down(path_id).await;
                        break;
                    }
                }
            }
        });

        let sess_c = self.clone();
        let c_ctrl = conn.clone();
        let mut ctrl_gen = generation.clone();
        let mut ctrl_epoch = self.peer_epoch.subscribe();
        tokio::spawn(async move {
            loop {
                if *ctrl_epoch.borrow_and_update() != my_epoch {
                    break;
                }
                let recv = tokio::select! {
                    biased;
                    _ = ctrl_gen.changed() => break,
                    res = ctrl_epoch.changed() => {
                        if res.is_err() || *ctrl_epoch.borrow_and_update() != my_epoch {
                            break;
                        }
                        continue;
                    }
                    r = c_ctrl.recv_control() => r,
                };
                match recv {
                    Ok(msg) => {
                        sess_c.handle_control_msg(path_id, msg).await;
                    }
                    Err(e) => {
                        debug!(path_id, error = %e, "quic ctrl recv ended");
                        sess_c.mark_path_down(path_id).await;
                        break;
                    }
                }
            }
        });

        self.spawn_probe_and_report_loop(path_id, handshake_idle, generation, initial_activity_seq);
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_tcp_path_loops(
        self: &Arc<Self>,
        path_id: u64,
        generation: watch::Receiver<()>,
        my_epoch: Option<u64>,
        sender: mesh_transport::TcpPeerSender,
        receiver: mesh_transport::TcpDirectReceiver,
        rx: Arc<PathRxCounters>,
        tcp_gso: Arc<std::sync::atomic::AtomicU8>,
        mtu_rx: watch::Receiver<u16>,
        handshake_idle: bool,
        initial_activity_seq: u64,
    ) {
        let probe_generation = generation.clone();
        let mut epoch_rx = self.peer_epoch.subscribe();
        let sess = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = async {
                    loop {
                        if *epoch_rx.borrow_and_update() != my_epoch {
                            break;
                        }
                        if epoch_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => {}
                _ = sess.drive_tcp_path_loop(
                    path_id,
                    generation,
                    move |msg| {
                        let sender = sender.clone();
                        async move { sender.send_control(&msg).await }
                    },
                    receiver,
                    rx,
                    tcp_gso,
                    mtu_rx,
                ) => {}
            }
        });

        self.spawn_probe_and_report_loop(
            path_id,
            handshake_idle,
            probe_generation,
            initial_activity_seq,
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn drive_tcp_path_loop<F, Fut, E>(
        self: &Arc<Self>,
        path_id: u64,
        mut generation: watch::Receiver<()>,
        mut send_ctrl: F,
        mut events: E,
        rx: Arc<PathRxCounters>,
        tcp_gso: Arc<std::sync::atomic::AtomicU8>,
        mut mtu_rx: watch::Receiver<u16>,
    ) where
        F: FnMut(ControlMessage) -> Fut,
        Fut: std::future::Future<Output = Result<(), TransportError>>,
        E: TcpEventSource,
    {
        let mut state = RxLoop::new(self.handlers.subscribe());
        state.tcp_gso = tcp_gso.clone();
        let mut mtu_open = true;
        // Single-flow RX pipeline: when only the primary TCP lane is active, offload pure-GSO
        // TUN injection onto a dedicated 4-slot worker so AES-GCM decryption and TUN write
        // overlap across 2 cores (+40% single-flow throughput). Automatically drains and switches
        // to zero-hop direct RX whenever extra TCP lanes activate or non-GSO/barrier/control
        // frames arrive, keeping multi-flow LLC misses minimal and FIFO ordering 100% strict.
        let mut rx_pipe: Option<(mpsc::Sender<Vec<Bytes>>, tokio::task::JoinHandle<()>)> = None;
        async fn drain_rx_pipe(
            pipe: &mut Option<(mpsc::Sender<Vec<Bytes>>, tokio::task::JoinHandle<()>)>,
        ) {
            if let Some((tx, handle)) = pipe.take() {
                drop(tx);
                let _ = handle.await;
            }
        }
        loop {
            tokio::select! {
                biased;
                _ = generation.changed() => break,
                res = mtu_rx.changed(), if mtu_open => {
                    if res.is_err() {
                        mtu_open = false;
                        continue;
                    }
                    let new_mtu = *mtu_rx.borrow_and_update();
                    let mut hello = self.build_peer_hello(new_mtu);
                    if self.local_gso.load(Ordering::Relaxed) {
                        hello.capabilities |= mesh_protocol::gso::CAP_TCP_GSO
                            | mesh_protocol::gso::CAP_TCP_GSO_V6
                            | mesh_protocol::CAP_TCP_MULTI_LANE;
                    }
                    if let Err(e) = send_ctrl(ControlMessage::PeerHello(hello)).await {
                        debug!(path_id, error = %e, "failed to send updated PeerHello on tcp; draining rx queue");
                        mtu_open = false;
                    }
                }
                maybe_ev = events.next_event() => {
                    match maybe_ev {
                        Some(mesh_transport::TcpRxEvent::Control(msg)) => {
                            drain_rx_pipe(&mut rx_pipe).await;
                            self.handle_control_msg(path_id, msg).await;
                        }
                        Some(mesh_transport::TcpRxEvent::Data(frames)) => {
                            let pure_gso = !self.multi_lane_active.load(Ordering::Relaxed)
                                && !frames.is_empty()
                                && frames.iter().all(|f| {
                                    f.first() == Some(&(mesh_protocol::FrameKind::Data as u8))
                                        && f.get(DATA_HEADER_LEN) == Some(&1)
                                        && lanes::marker(f).is_none()
                                });
                            if pure_gso {
                                if rx_pipe.is_none() {
                                    let (ptx, mut prx) = mpsc::channel::<Vec<Bytes>>(4);
                                    let sess_p = self.clone();
                                    let rx_p = rx.clone();
                                    let gso_p = tcp_gso.clone();
                                    let handle = tokio::spawn(async move {
                                        let mut pstate = RxLoop::new(sess_p.handlers.subscribe());
                                        pstate.tcp_gso = gso_p;
                                        while let Some(batch) = prx.recv().await {
                                            if sess_p.revoked.load(Ordering::Acquire) {
                                                break;
                                            }
                                            sess_p
                                                .handle_inbound_batch(path_id, batch, &mut pstate, &rx_p)
                                                .await;
                                        }
                                    });
                                    rx_pipe = Some((ptx, handle));
                                }
                                if let Some((ptx, _)) = &rx_pipe {
                                    let sent = tokio::select! {
                                        biased;
                                        _ = generation.changed() => break,
                                        res = ptx.send(frames) => res.is_ok(),
                                    };
                                    if sent {
                                        continue;
                                    }
                                    drain_rx_pipe(&mut rx_pipe).await;
                                }
                            } else {
                                drain_rx_pipe(&mut rx_pipe).await;
                                let barrier = frames.iter().any(|f| lanes::marker(f).is_some());
                                if barrier {
                                    self.receive_barriers(path_id, frames, &mut state, &rx).await;
                                } else {
                                    self.handle_inbound_batch(path_id, frames, &mut state, &rx).await;
                                }
                            }
                        }
                        None => {
                            drain_rx_pipe(&mut rx_pipe).await;
                            self.mark_path_down(path_id).await;
                            break;
                        }
                    }
                }
            }
        }
        drain_rx_pipe(&mut rx_pipe).await;
    }

    fn pending_verify_deadline(&self, path_id: u64) -> Option<tokio::time::Instant> {
        let earliest = {
            let pm = self.probes.lock().unwrap();
            pm.get(&path_id)?.values().copied().min()?
        };
        let timeout = {
            let st = self.tx.lock().unwrap();
            st.path_stats
                .iter()
                .find(|p| p.path_id == path_id)?
                .probe_timeout()
        };
        let remaining = timeout.saturating_sub(Instant::now().saturating_duration_since(earliest));
        Some(tokio::time::Instant::now() + remaining)
    }

    /// 200ms receiver delivery feedback + active RTT probe loop (power-aware in Idle mode,
    /// serialized per-path `CAP_PEER_IDLE` advertisement, and automatic fast-feedback when data flows).
    fn spawn_probe_and_report_loop(
        self: &Arc<Self>,
        path_id: u64,
        handshake_idle: bool,
        mut generation: watch::Receiver<()>,
        initial_activity_seq: u64,
    ) {
        let weak = Arc::downgrade(self);
        let mut cadence = self.probe_interval.subscribe();
        let mut idle_rx = self.local_idle.subscribe();
        let mut act_rx = self.activity.subscribe();
        let activity_seq = self.activity_seq.clone();
        let idle_waiters = self.idle_waiters.clone();
        tokio::spawn(async move {
            if generation.has_changed().unwrap_or(true) {
                return;
            }
            struct IdleWaiterGuard<'a>(&'a AtomicUsize);
            impl Drop for IdleWaiterGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let send_power_hello = |sess: &PeerSession, idle: bool| -> Option<(PathSender, ControlMessage)> {
                let st = sess.tx.lock().unwrap();
                let idx = st.path_stats.iter().position(|p| p.path_id == path_id)?;
                if st.path_stats[idx].state == PathState::Down {
                    return None;
                }
                let sender = st.path_senders[idx].sender.clone();
                let is_tcp = matches!(sender, PathSender::Tcp(_));
                let inner_mtu = st.inner_mtu;
                drop(st);
                let mut hello = sess.build_peer_hello_with_idle(inner_mtu, idle);
                if is_tcp && sess.local_gso.load(Ordering::Relaxed) {
                    hello.capabilities |= mesh_protocol::gso::CAP_TCP_GSO
                        | mesh_protocol::gso::CAP_TCP_GSO_V6
                        | mesh_protocol::CAP_TCP_MULTI_LANE;
                }
                Some((sender, ControlMessage::PeerHello(hello)))
            };
            let make_interval = |probe_every: Duration, traffic_active: bool| {
                let idle_cadence = !traffic_active && probe_every >= Duration::from_secs(10);
                let step = if idle_cadence {
                    probe_every
                } else {
                    (probe_every.min(Duration::from_secs(1)) / 5).max(Duration::from_millis(5))
                };
                let mut iv = tokio::time::interval(step);
                iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                (iv, idle_cadence)
            };
            // Reconcile any power-mode transition that occurred while this path was handshaking (H3).
            {
                let latest_idle = *idle_rx.borrow_and_update();
                if latest_idle != handshake_idle {
                    let Some(sess) = weak.upgrade() else { return };
                    if let Some((sender, msg)) = send_power_hello(&sess, latest_idle) {
                        if sender.send_control(&msg).await.is_err() {
                            sess.mark_path_down(path_id).await;
                            return;
                        }
                    }
                }
            }
            let mut current_probe_every = *cadence.borrow_and_update();
            let mut traffic_active = false;
            let mut verify_at: Option<tokio::time::Instant> = None;
            let mut last_data_at: Option<Instant> = None;
            let (mut interval, mut idle_cadence) =
                make_interval(current_probe_every, traffic_active);
            // Anchor to the sequence captured before this path became visible to senders/receivers,
            // so a first packet arriving before this task's initial poll is never swallowed (M1).
            let mut seen_activity_seq = initial_activity_seq;
            act_rx.borrow_and_update();
            let mut tick_count: u64 = 0;
            let mut probe_seq: u64 = 1;
            let mut previous_quic = None;
            let mut recovering = false;
            let mut recovery_index = 0;
            let mut last_rx_bytes: u64 = 0;
            let mut last_rx_pkts: u64 = 0;
            let mut last_tx_bytes: u64 = 0;
            let mut last_report_time = Instant::now();

            loop {
                let mut forced_probe = false;
                let _idle_waiter = if idle_cadence {
                    act_rx.borrow_and_update();
                    idle_waiters.fetch_add(1, Ordering::SeqCst);
                    let guard = IdleWaiterGuard(&idle_waiters);
                    // Dekker handshake: after registering as an idle waiter, re-check activity_seq
                    // so any packet that arrived during the transition to Idle cannot be lost (M1).
                    let cur_seq = activity_seq.load(Ordering::SeqCst);
                    if cur_seq != seen_activity_seq {
                        seen_activity_seq = cur_seq;
                        drop(guard);
                        last_data_at = Some(Instant::now());
                        traffic_active = true;
                        let (iv, idle) = make_interval(current_probe_every, true);
                        interval = iv;
                        idle_cadence = idle;
                        tick_count = 0;
                        continue;
                    }
                    Some(guard)
                } else {
                    None
                };
                tokio::select! {
                    _ = generation.changed() => break,
                    _ = interval.tick() => {},
                    changed = act_rx.changed(), if idle_cadence => {
                        if changed.is_err() { break; }
                        seen_activity_seq = *act_rx.borrow_and_update();
                        last_data_at = Some(Instant::now());
                        traffic_active = true;
                        let (iv, idle) = make_interval(current_probe_every, true);
                        interval = iv;
                        idle_cadence = idle;
                        tick_count = 0;
                        continue;
                    }
                    _ = tokio::time::sleep_until(verify_at.unwrap_or_else(tokio::time::Instant::now)), if verify_at.is_some() => {
                        // Idle cadence: verify the outstanding probe as soon as its timeout elapses
                        // instead of waiting a whole idle period (M8).
                        verify_at = None;
                        let Some(sess) = weak.upgrade() else { break };
                        let pending = sess
                            .probes
                            .lock()
                            .unwrap()
                            .get(&path_id)
                            .is_some_and(|m| !m.is_empty());
                        if !pending { continue; }
                        forced_probe = true;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(20)), if recovering => {
                        let Some(sess)=weak.upgrade() else {break};
                        let st=sess.tx.lock().unwrap();
                        let Some(idx)=st.path_stats.iter().position(|p|p.path_id==path_id) else{break};
                        let sender=&st.path_senders[idx].sender;
                        recovering = protection::Tails::probing(&st.path_stats[idx], Instant::now());
                        if recovering && !sender.is_congested() {
                            let probe = st.tails.recovery_burst(&st.path_stats[idx], Instant::now())
                                .map(|(_, frames)| {
                                    let index = recovery_index % frames.len().min(4);
                                    recovery_index = index + 1;
                                    frames[index].clone()
                                })
                                .unwrap_or_default();
                            let _ = sender.send_data(probe);
                        }
                        continue;
                    }
                    changed = idle_rx.changed() => {
                        if changed.is_err() { break; }
                        // Always advertise the latest observed state; the watch channel already
                        // coalesces identical values, and any ordering race on other paths or
                        // MTU-update hellos self-heals via the in-band ping marker.
                        let latest_idle = *idle_rx.borrow_and_update();
                        let Some(sess) = weak.upgrade() else { break };
                        if let Some((sender, msg)) = send_power_hello(&sess, latest_idle) {
                            if sender.send_control(&msg).await.is_err() {
                                sess.mark_path_down(path_id).await;
                                break;
                            }
                        }
                        continue;
                    }
                    changed = cadence.changed() => {
                        if changed.is_err() { break; }
                        let next_probe_every = *cadence.borrow_and_update();
                        let entering_idle =
                            next_probe_every >= Duration::from_secs(10) && next_probe_every > current_probe_every;
                        current_probe_every = next_probe_every;
                        let (mut next_iv, next_idle) =
                            make_interval(current_probe_every, traffic_active);
                        if entering_idle && next_idle {
                            next_iv.reset();
                            // Keep `seen_activity_seq` anchored to the last *sampled* sequence
                            // (do NOT advance it to current `activity_seq`), so any packet that
                            // arrived between the last sample and `cadence.changed()` is caught
                            // by the Dekker check on the next loop iteration (H1).
                            act_rx.borrow_and_update();
                            if let Some(sess) = weak.upgrade() {
                                verify_at = sess.pending_verify_deadline(path_id);
                            }
                        } else if !next_idle {
                            verify_at = None;
                        }
                        interval = next_iv;
                        idle_cadence = next_idle;
                        tick_count = 0;
                        continue;
                    }
                }
                drop(_idle_waiter);
                tick_count += 1;
                let Some(sess) = weak.upgrade() else { break };
                let now = Instant::now();
                let seq_before_sample = activity_seq.load(Ordering::SeqCst);
                let do_probe = forced_probe || idle_cadence || tick_count % 5 == 1;
                let tick_was_idle = idle_cadence;

                let (sender, report_opt, is_down, recovery_probe, had_data, probe_timeout, is_suspect) = {
                    let mut st = sess.tx.lock().unwrap();
                    let Some(idx) = st.path_stats.iter().position(|p| p.path_id == path_id) else {
                        break;
                    };
                    if st.path_stats[idx].state == PathState::Down {
                        break;
                    }
                    if let PathSender::Quic(q) = &st.path_senders[idx].sender {
                        let sample = q.path_stats();
                        if let Some(prev) = previous_quic.replace(sample) {
                            st.path_stats[idx].observe_quic(prev, sample);
                        }
                    }
                    let rx_b = st.path_senders[idx].rx.bytes.load(Ordering::Relaxed);
                    let rx_p = st.path_senders[idx].rx.packets.load(Ordering::Relaxed);
                    let tx_b = st.path_stats[idx].tx_bytes;
                    let path = &mut st.path_stats[idx];
                    if do_probe {
                        let mut probes_map = sess.probes.lock().unwrap();
                        let entry = probes_map.entry(path_id).or_default();
                        let timeout = path.probe_timeout();
                        let mut missed = false;
                        entry.retain(|_, sent| {
                            let expired = now.saturating_duration_since(*sent) >= timeout;
                            missed |= expired && *sent > path.last_rx_at;
                            !expired
                        });
                        if missed {
                            path.record_probe_failure_at(now);
                        }
                        if path.state != PathState::Down {
                            entry.insert(probe_seq, now);
                        }
                    }
                    let down = path.state == PathState::Down;
                    let delta_bytes = rx_b.saturating_sub(last_rx_bytes);
                    let delta_pkts = rx_p.saturating_sub(last_rx_pkts);
                    let delta_tx = tx_b.saturating_sub(last_tx_bytes);
                    last_rx_bytes = rx_b;
                    last_rx_pkts = rx_p;
                    last_tx_bytes = tx_b;
                    let win_us = now.saturating_duration_since(last_report_time).as_micros() as u64;
                    last_report_time = now;

                    let report = if delta_pkts > 0 && win_us > 0 {
                        Some(DeliveryReport {
                            window_us: win_us,
                            delivered_bytes: delta_bytes,
                            delivered_packets: delta_pkts,
                            lost_packets: 0,
                            max_packet_seq: rx_p,
                        })
                    } else {
                        None
                    };
                    let io = &mut st.path_senders[idx];
                    let lanes_changed = if let Some(lanes) = &mut io.lanes {
                        lanes.observe_rx(delta_bytes, win_us);
                        let incoming = io.rx.bulk_flows.swap(0, Ordering::Relaxed);
                        let cleared = lanes.tick(&sess, path_id, now, incoming);
                        let fast_tx = lanes.fast_tx(now);
                        let fast_tx_until = lanes.fast_tx_until();
                        let fast_rx_until = lanes.fast_rx_until();
                        io.set_fast_mode(fast_tx);
                        st.path_stats[idx].fast_tcp_tx_until = fast_tx_until;
                        st.path_stats[idx].fast_tcp_rx_until = fast_rx_until;
                        cleared
                    } else {
                        false
                    };
                    if lanes_changed {
                        sess.refresh_multi_lane_locked(&st);
                    }
                    sess.refresh_bulk_pacing_locked(&st);
                    let sender = &st.path_senders[idx].sender;
                    let recovery_probe = if !recovering && !sender.is_congested() {
                        st.tails.recovery_burst(&st.path_stats[idx], now)
                    } else {
                        None
                    };
                    recovering = protection::Tails::probing(&st.path_stats[idx], now);
                    let probe_timeout = st.path_stats[idx].probe_timeout();
                    let is_suspect = st.path_stats[idx].consecutive_probe_failures > 0;
                    (
                        sender.clone(),
                        report,
                        down,
                        recovery_probe,
                        delta_pkts > 0 || delta_tx > 0,
                        probe_timeout,
                        is_suspect,
                    )
                };

                let seq_advanced = seq_before_sample != seen_activity_seq;
                if seq_advanced || (had_data && !tick_was_idle) {
                    last_data_at = Some(now);
                }
                seen_activity_seq = seq_before_sample;
                let next_traffic_active = is_suspect
                    || last_data_at
                        .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(5));
                if next_traffic_active != traffic_active {
                    traffic_active = next_traffic_active;
                    let (mut next_iv, next_idle) =
                        make_interval(current_probe_every, traffic_active);
                    if next_idle {
                        next_iv.reset();
                        act_rx.borrow_and_update();
                        verify_at = sess.pending_verify_deadline(path_id);
                    } else {
                        verify_at = None;
                    }
                    interval = next_iv;
                    idle_cadence = next_idle;
                    tick_count = 0;
                }

                if is_down {
                    sess.mark_path_down(path_id).await;
                    break;
                }
                if let Some((_, frames)) = recovery_probe {
                    for frame in frames.into_iter().take(4) {
                        let _ = sender.send_data(frame);
                    }
                }
                if do_probe {
                    let power = PING_POWER_KNOWN
                        | if *idle_rx.borrow() { PING_POWER_IDLE } else { 0 };
                    let ping = ControlMessage::ProbePing(ProbePing {
                        probe_id: probe_seq,
                        tx_mono_us: power,
                    });
                    probe_seq = (probe_seq + 1) & !probe::ON_DEMAND;
                    if sender.send_control(&ping).await.is_err() {
                        sess.mark_path_down(path_id).await;
                        break;
                    }
                    verify_at = if idle_cadence && !traffic_active {
                        sess.pending_verify_deadline(path_id)
                            .or_else(|| Some(tokio::time::Instant::now() + probe_timeout))
                    } else {
                        None
                    };
                }
                if let Some(rep) = report_opt {
                    let _ = sender
                        .send_control(&ControlMessage::DeliveryReport(rep))
                        .await;
                }
            }
        });
    }

    #[inline]
    async fn handle_inbound_batch(
        &self,
        path_id: u64,
        frames: impl IntoIterator<Item = Bytes>,
        state: &mut RxLoop,
        rx: &PathRxCounters,
    ) {
        if self.revoked.load(Ordering::Acquire) {
            return;
        }
        let inner_mtu = self.inner_mtu.load(Ordering::Acquire);
        if state.updates.has_changed().unwrap_or(false) {
            state.handlers = state.updates.borrow_and_update().clone();
        }
        let peer_id = self.peer_node_id;
        let (mut bytes, mut packets) = (0, 0);
        let mut reorder_shards = 0u8;
        let mut rx_multi_flow_mask = 0u64;
        for mut frame in frames {
            let len = frame.len() as u64;
            if frame.first() == Some(&(mesh_protocol::FrameKind::Forward as u8))
                || frame.first() == Some(&(mesh_protocol::FrameKind::ForwardV2 as u8))
                || frame.first() == Some(&(mesh_protocol::FrameKind::Ping as u8))
            {
                if self.revoked.load(Ordering::Acquire) {
                    return;
                }
                if let Some(forward) = &state.handlers.forward {
                    forward(peer_id, frame);
                }
            } else {
                let decoded = if frame.get(DATA_HEADER_LEN) == Some(&1) {
                    let mask = state.tcp_gso.load(Ordering::Acquire);
                    if !mesh_protocol::gso::valid_for_mask(
                        &frame[DATA_HEADER_LEN..],
                        inner_mtu,
                        (mask & GSO_RX_V4) != 0,
                        (mask & GSO_RX_V6) != 0,
                    ) {
                        continue;
                    }
                    DataHeader::decode(&frame).map(|h| (h, &frame[DATA_HEADER_LEN..]))
                } else {
                    decode_data_frame(&frame, inner_mtu)
                };
                let (hdr, payload) = match decoded {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(path_id, error = %e, "dropped malformed data frame");
                        continue;
                    }
                };
                if (hdr.is_interactive() && payload.len() <= 160 || !hdr.is_reorder_eligible())
                    && hdr.packet_seq != 0
                    && self.recent_packets[hdr.packet_seq as usize % self.recent_packets.len()]
                        .swap(hdr.packet_seq, Ordering::Relaxed)
                        == hdr.packet_seq
                {
                    continue;
                }
                if len > u64::from(inner_mtu) + DATA_HEADER_LEN as u64 && !state.secondary {
                    let bit = 1u64 << (hdr.flow_id % 64);
                    let prev = rx.bulk_flows.fetch_or(bit, Ordering::Relaxed);
                    let combined = prev | bit;
                    if prev.count_ones() < 2 && combined.count_ones() >= 2 {
                        rx_multi_flow_mask = combined;
                    }
                }
                frame.advance(DATA_HEADER_LEN);
                let key = hdr
                    .is_reorder_eligible()
                    .then_some((hdr.flow_id, hdr.flow_seq));
                if key.is_some() {
                    reorder_shards |= 1u8 << ((hdr.flow_id as usize) % DELIVERY_SHARDS);
                }
                state.decoded.push((key, frame));
            }
            bytes += len;
            packets += 1;
        }
        rx.record(bytes, packets);
        if packets > 0 {
            let now = Instant::now();
            if rx_multi_flow_mask != 0
                || state
                    .last_activity
                    .is_none_or(|last| now.duration_since(last) >= Duration::from_millis(1))
            {
                let rx_sample = rx.try_sample_rate(now);
                self.record_inbound_with_rx_rate(
                    path_id,
                    now,
                    None,
                    rx_sample,
                    rx_multi_flow_mask,
                );
                self.note_data_activity();
                state.last_activity = Some(now);
            } else if self.idle_waiters.load(Ordering::Acquire) > 0 {
                self.note_data_activity();
            }
        }
        let reorder = reorder_shards != 0;
        let mut _orders: [Option<tokio::sync::MutexGuard<'_, ()>>; DELIVERY_SHARDS] =
            Default::default();
        if reorder {
            // Fast path: 1-flow GSO batch acquires only its single flow shard; multi-flow batches
            // acquire each touched shard in strictly ascending index order (zero-alloc, deadlock-free).
            for (shard, slot) in _orders.iter_mut().enumerate() {
                if reorder_shards & (1u8 << shard) != 0 {
                    *slot = Some(self.ordered_delivery[shard].lock().await);
                }
            }
        }
        let (has_work, needs_fast) = {
            let mut buffer = reorder.then(|| self.rx.lock().unwrap());
            for (key, payload) in state.decoded.drain(..) {
                if let (Some((flow, seq)), Some(rb)) = (key, buffer.as_mut()) {
                    rb.push_into(flow, seq, payload, None, &mut state.ready);
                } else {
                    state.ready.push(payload);
                }
            }
            buffer.as_ref().map_or((false, false), |rb| {
                (rb.has_pending_work(), rb.has_buffered_or_arrivals())
            })
        };
        if has_work {
            let flusher_state = self.rx_flusher_state.load(Ordering::Acquire);
            if flusher_state == FLUSHER_SLEEPING
                || (flusher_state == FLUSHER_SLOW_TIMER && needs_fast)
            {
                self.rx_notify.notify_one();
            }
        }
        self.deliver_ready(&state.handlers, &mut state.ready).await;
    }

    async fn wait_revoked(&self) {
        let mut closed = self.paths_closed.subscribe();
        loop {
            if self.revoked.load(Ordering::Acquire) {
                return;
            }
            if closed.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    async fn deliver_ready(&self, handlers: &RxHandlers, ready: &mut Vec<Bytes>) {
        if self.revoked.load(Ordering::Acquire) {
            ready.clear();
            return;
        }
        let peer_id = self.peer_node_id;
        if (ready.len() > 1 || ready.first().and_then(|p| p.first()) == Some(&1))
            && let Some(sink) = &handlers.batch_sink
        {
            let handled = match sink(peer_id, ready) {
                Some(write) => tokio::select! {
                    biased;
                    _ = self.wait_revoked() => true,
                    _ = write => true,
                },
                None => false,
            };
            if handled {
                ready.clear();
                return;
            }
        }
        for pkt in ready.drain(..) {
            if self.revoked.load(Ordering::Acquire) {
                return;
            }
            if pkt.first() == Some(&1) {
                continue;
            }
            if let Some(sink) = &handlers.sink
                && sink(peer_id, &pkt)
            {
                continue;
            }
            match self.inbound_ip_tx.try_send((peer_id, pkt)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(item)) => {
                    tokio::select! {
                        biased;
                        _ = self.wait_revoked() => return,
                        _ = self.inbound_ip_tx.send(item) => {}
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    }

    fn record_inbound(&self, path_id: u64, now: Instant, rtt: Option<Duration>) {
        self.record_inbound_with_rx_rate(path_id, now, rtt, None, 0);
    }

    fn record_inbound_with_rx_rate(
        &self,
        path_id: u64,
        now: Instant,
        rtt: Option<Duration>,
        rx_sample: Option<(u64, u64)>,
        rx_multi_flow_mask: u64,
    ) {
        let replay = {
            let mut st = self.tx.lock().unwrap();
            let replay = st.receive(path_id, now, rtt);
            if (rx_sample.is_some() || rx_multi_flow_mask != 0)
                && let Some(idx) = st.path_stats.iter().position(|p| p.path_id == path_id)
            {
                let TxState {
                    path_stats,
                    path_senders,
                    ..
                } = &mut *st;
                if let Some(lanes) = &mut path_senders[idx].lanes {
                    if let Some((delta_bytes, win_us)) = rx_sample {
                        lanes.observe_rx(delta_bytes, win_us);
                        path_stats[idx].fast_tcp_rx_until = lanes.fast_rx_until();
                    }
                    if rx_multi_flow_mask != 0
                        && lanes.fast(now)
                        && let Some(sess) = self.self_weak.get().and_then(|w| w.upgrade())
                    {
                        lanes.trigger_if_multi_flow_with_incoming(
                            &sess,
                            path_id,
                            now,
                            rx_multi_flow_mask,
                        );
                    }
                }
            }
            if rtt.is_some() {
                self.refresh_bulk_pacing_locked(&st);
            }
            replay
        };
        if let Some((sender, frames)) = replay {
            for frame in frames {
                let _ = sender.send_data(frame);
            }
        }
    }

    async fn handle_control_msg(&self, path_id: u64, msg: ControlMessage) {
        if !matches!(
            msg,
            ControlMessage::ProbePong(_) | ControlMessage::GoAway { .. }
        ) {
            self.record_inbound(path_id, Instant::now(), None);
        }
        match msg {
            ControlMessage::ProbePing(ping) => {
                if ping.tx_mono_us & PING_POWER_KNOWN != 0 {
                    let mut st = self.tx.lock().unwrap();
                    self.set_path_peer_idle_locked(
                        &mut st,
                        path_id,
                        ping.tx_mono_us & PING_POWER_IDLE != 0,
                    );
                }
                let sender = {
                    let st = self.tx.lock().unwrap();
                    st.path_stats
                        .iter()
                        .position(|p| p.path_id == path_id)
                        .map(|i| st.path_senders[i].sender.clone())
                };
                if let Some(s) = sender {
                    let pong = ControlMessage::ProbePong(ProbePong {
                        probe_id: ping.probe_id,
                        echo_tx_mono_us: ping.tx_mono_us,
                        rx_mono_us: 0,
                    });
                    let _ = s.send_control(&pong).await;
                }
            }
            ControlMessage::ProbePong(pong) => {
                let now = Instant::now();
                let waiter = self.probe_waiters.take(path_id, pong.probe_id);
                let sent_at = if let Some((start, _)) = &waiter {
                    Some(*start)
                } else {
                    let mut pm = self.probes.lock().unwrap();
                    pm.get_mut(&path_id).and_then(|m| m.remove(&pong.probe_id))
                };
                let rtt = sent_at.map(|sent| now.saturating_duration_since(sent));
                self.record_inbound(path_id, now, rtt);
                if let (Some(rtt), Some((_, tx))) = (rtt, waiter) {
                    let _ = tx.send(rtt);
                }
            }
            ControlMessage::DeliveryReport(rep) => {
                let now = Instant::now();
                let mut st = self.tx.lock().unwrap();
                if let Some(i) = st.path_stats.iter().position(|p| p.path_id == path_id) {
                    if let Some(lanes) = &mut st.path_senders[i].lanes {
                        lanes.observe_tx(rep.delivered_bytes, rep.window_us);
                        let fast_tx = lanes.fast_tx(now);
                        let fast_tx_until = lanes.fast_tx_until();
                        if fast_tx && let Some(sess) = self.self_weak.get().and_then(|w| w.upgrade()) {
                            lanes.trigger_if_multi_flow(&sess, path_id, now);
                        }
                        st.path_senders[i].set_fast_mode(fast_tx);
                        st.path_stats[i].fast_tcp_tx_until = fast_tx_until;
                    }
                    st.path_stats[i].apply_delivery_report(
                        rep.window_us,
                        rep.delivered_bytes,
                        rep.delivered_packets,
                        rep.lost_packets,
                        now,
                    );
                }
                self.refresh_bulk_pacing_locked(&st);
                let active = st.path_stats.iter().filter(|p| p.state != PathState::Down);
                let jitter_us = match (active.clone().next(), active.clone().nth(1)) {
                    (Some(first), Some(_))
                        if active.clone().skip(1).all(|p| first.shares_weak_link(p)) =>
                    {
                        active
                            .filter(|p| p.identity.transport == TransportKind::Quic)
                            .map(|p| p.rtt_var_us as u64)
                            .max()
                            .unwrap_or(0)
                    }
                    (_, Some(_)) => active
                        .map(|p| (p.srtt_us - p.min_rtt_us + 4.0 * p.rtt_var_us) as u64)
                        .max()
                        .unwrap_or(0),
                    _ => 0,
                };
                drop(st);
                self.rx
                    .lock()
                    .unwrap()
                    .set_path_jitter(Duration::from_micros(jitter_us));
            }
            ControlMessage::PeerHello(hello) => {
                if hello.protocol_version == PROTOCOL_VERSION
                    && hello.network_uuid == self.network_uuid
                    && hello.node_id == self.peer_node_id
                {
                    self.peer_capabilities
                        .store(hello.capabilities, Ordering::Relaxed);
                    let peer_idle = hello.capabilities & mesh_protocol::CAP_PEER_IDLE != 0;
                    let mut st = self.tx.lock().unwrap();
                    self.set_path_peer_idle_locked(&mut st, path_id, peer_idle);
                    let cur_mtu = st.inner_mtu;
                    let remote_gso = hello.capabilities & mesh_protocol::gso::CAP_TCP_GSO != 0;
                    let remote_gso_v6 =
                        hello.capabilities & mesh_protocol::gso::CAP_TCP_GSO_V6 != 0;
                    let local_gso = self.local_gso.load(Ordering::Relaxed);
                    if let Some(i) = st.path_stats.iter().position(|p| p.path_id == path_id)
                        && matches!(st.path_senders[i].sender, PathSender::Tcp(_))
                    {
                        st.path_senders[i].remote_mtu = hello.max_recv_payload;
                        st.path_senders[i].remote_gso = remote_gso;
                        st.path_senders[i].remote_gso_v6 = remote_gso_v6;
                        let gso_tx_ok =
                            local_gso && remote_gso && hello.max_recv_payload == cur_mtu;
                        let gso_v6_tx_ok =
                            local_gso && remote_gso_v6 && hello.max_recv_payload == cur_mtu;
                        let gso_rx_mask = if local_gso && remote_gso { GSO_RX_V4 } else { 0 }
                            | if local_gso && remote_gso_v6 {
                                GSO_RX_V6
                            } else {
                                0
                            };
                        st.path_stats[i].tcp_gso = gso_tx_ok;
                        st.path_stats[i].tcp_gso_v6 = gso_v6_tx_ok;
                        st.path_senders[i]
                            .tcp_gso_rx
                            .store(gso_rx_mask, Ordering::Release);
                    }
                }
            }
            ControlMessage::GoAway { reason } => {
                info!(path_id, %reason, "received GoAway on path");
                self.mark_path_down(path_id).await;
                if reason == "upgrading" {
                    for p in &mut self.tx.lock().unwrap().path_stats {
                        p.standby = false;
                    }
                    if let Some(tx) = self.reconnect.get() {
                        let _ = tx.try_send(self.peer_node_id);
                    }
                }
            }
            _ => {}
        }
    }
}

impl Drop for PeerSession {
    fn drop(&mut self) {
        self.rx_notify.notify_waiters();
    }
}

fn is_public_ipv4(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (b & 0xc0) == 64;
            let is_ietf_protocol = a == 192 && b == 0 && c == 0;
            let is_benchmark = a == 198 && (b == 18 || b == 19);
            let is_reserved = a >= 240;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_this_network
                && !is_cgnat
                && !is_ietf_protocol
                && !is_benchmark
                && !is_reserved
        }
        std::net::IpAddr::V6(_) => false,
    }
}

pub fn default_scheduler_config() -> SchedulerConfig {
    SchedulerConfig {
        mode: SchedulingMode::PerPacket,
        reorder_budget: Duration::from_millis(15),
        max_queue_delay: Duration::from_millis(150),
    }
}

#[cfg(test)]
#[tokio::test]
async fn upgrade_go_away_requests_redial() {
    let peer = test_peer();
    let (tx, mut rx) = mpsc::channel(1);
    peer.reconnect_on_upgrade(tx);
    peer.handle_control_msg(
        42,
        ControlMessage::GoAway {
            reason: "upgrading".into(),
        },
    )
    .await;
    assert_eq!(rx.try_recv().unwrap(), NodeId([2; 32]))
}
#[tokio::test]
async fn warm_session_preserves_epoch_and_reserves_sequences() {
    let (epoch, seq) = test_peer().export_handover_state();
    let next = PeerSession::new_with_handover(
        NodeId([1; 32]),
        epoch,
        NodeId([2; 32]),
        [0; 16],
        RootKeyFingerprint([1; 32]),
        1280,
        default_scheduler_config(),
        mpsc::channel(1).0,
        Some(seq),
    );
    assert_eq!(next.export_handover_state(), (epoch, seq + 65536));
    assert_eq!(next.build_peer_hello(1280).boot_epoch, epoch)
}
#[cfg(test)]
fn test_peer() -> Arc<PeerSession> {
    PeerSession::new(
        NodeId([1; 32]),
        1,
        NodeId([2; 32]),
        [0; 16],
        RootKeyFingerprint([1; 32]),
        1280,
        default_scheduler_config(),
        mpsc::channel(1).0,
    )
}

#[tokio::test]
async fn unknown_local_matches_unless_explicitly_changing_network() {
    let peer = test_peer();
    let remote: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let local: SocketAddr = "192.0.2.2:1234".parse().unwrap();
    let other = "192.0.2.3".parse().unwrap();
    for transport in [TransportKind::Tcp, TransportKind::Quic] {
        let mut path = PathStats::new(
            1,
            PathIdentity {
                transport,
                family: crate::path::AddressFamily::V4,
                local_addr: None,
                remote_addr: remote,
            },
            1280,
            Instant::now(),
        );
        path.state = PathState::Healthy;
        peer.tx.lock().unwrap().path_stats = vec![path.clone()];
        assert!(
            peer.has_active_path_matching(Some(local.ip()), remote.ip(), transport)
                .await
        );
        assert!(!peer.has_active_path_with_policy(Some(local.ip()), remote.ip(), transport, true));
        path.identity.local_addr = Some(local);
        peer.tx.lock().unwrap().path_stats = vec![path];
        assert!(
            peer.has_active_path_matching(None, remote.ip(), transport)
                .await
        );
        assert!(peer.has_active_path_with_policy(Some(local.ip()), remote.ip(), transport, true));
        assert!(
            !peer
                .has_active_path_matching(Some(other), remote.ip(), transport)
                .await
        );
    }
}

#[tokio::test]
async fn topology_excludes_unsampled_and_down_paths_and_prefers_healthy() {
    let peer = test_peer();
    let now = Instant::now();
    let mut p = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Tcp,
            family: crate::path::AddressFamily::V4,
            local_addr: None,
            remote_addr: "127.0.0.1:1".parse().unwrap(),
        },
        1280,
        now,
    );
    let set = |paths| peer.tx.lock().unwrap().path_stats = paths;
    set(vec![p.clone()]);
    assert!(peer.best_direct_link_metric().await.is_none());
    p.state = PathState::Healthy;
    set(vec![p.clone()]);
    assert!(peer.best_direct_link_metric().await.is_none());
    p.record_probe_rtt(Duration::from_millis(5), now);
    set(vec![p.clone()]);
    assert_eq!(peer.best_direct_link_metric().await.unwrap().rtt_ms, 5.);
    let mut measured = p.clone();
    measured.record_backpressure(Duration::from_millis(1), now);
    set(vec![p.clone(), measured]);
    assert!(
        peer.best_direct_link_metric()
            .await
            .unwrap()
            .bandwidth_measured
    );
    let mut healthy = p.clone();
    healthy.record_probe_rtt(Duration::from_millis(1000), now);
    p.state = PathState::Degraded;
    set(vec![p.clone()]);
    assert!(peer.best_direct_link_metric().await.is_none());
    p.record_probe_rtt(Duration::from_millis(5), now);
    p.record_probe_failure_at(now);
    p.record_probe_failure_at(now);
    set(vec![p.clone(), healthy]);
    assert!(!peer.best_direct_link_metric().await.unwrap().degraded);
    set(vec![p.clone()]);
    assert!(peer.best_direct_link_metric().await.unwrap().degraded);
    p.mark_down_at(now);
    set(vec![p]);
    assert!(peer.best_direct_link_metric().await.is_none());
}

#[tokio::test]
async fn tcp_path_loop_drains_buffered_data_when_ctrl_closed_and_mtu_send_fails() {
    let (in_tx, mut in_rx) = mpsc::channel(16);
    let local = NodeId::from_ed25519_pubkey_bytes(&[1u8; 32]);
    let remote = NodeId::from_ed25519_pubkey_bytes(&[2u8; 32]);
    let peer = PeerSession::new(
        local,
        1,
        remote,
        [3u8; 16],
        RootKeyFingerprint([4u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );

    // 1. Control channel is already closed (EOF).
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<ControlMessage>(4);
    drop(ctrl_tx);

    // 2. MTU watch is already changed AND control send deterministically fails (writer closed).
    let (mtu_tx, mtu_rx) = watch::channel(1200u16);
    mtu_tx.send_replace(1280);
    let mtu_attempts = Arc::new(AtomicU64::new(0));
    let mtu_attempts_c = mtu_attempts.clone();

    // 3. Two data batches are already buffered before EOF.
    let mut pkt1 = vec![0u8; 1280];
    pkt1[0] = 0x60;
    pkt1[4..6].copy_from_slice(&(1240u16).to_be_bytes());
    pkt1[6] = 17;
    pkt1[40..44].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    let mut pkt2 = pkt1.clone();
    pkt2[40..44].copy_from_slice(&[0x55, 0x66, 0x77, 0x88]);
    let f1 =
        mesh_protocol::encode_data_datagram(&DataHeader::new(0, 1, 1, 1), &pkt1, 1280).unwrap();
    let f2 =
        mesh_protocol::encode_data_datagram(&DataHeader::new(0, 2, 1, 2), &pkt2, 1280).unwrap();
    let queued = std::collections::VecDeque::from([vec![f1], vec![f2]]);

    let gen_rx = peer.paths_closed.subscribe();
    let rx_counters = Arc::new(PathRxCounters::default());
    let gso = Arc::new(std::sync::atomic::AtomicU8::new(0));

    peer.drive_tcp_path_loop(
        9,
        gen_rx,
        move |_| {
            mtu_attempts_c.fetch_add(1, Ordering::Relaxed);
            async { Err(TransportError::Closed("writer closed".into())) }
        },
        ChannelEventSource {
            ctrl_rx,
            data_rx: queued,
            ctrl_open: true,
        },
        rx_counters,
        gso,
        mtu_rx,
    )
    .await;

    assert_eq!(mtu_attempts.load(Ordering::Relaxed), 1);
    let (from1, got1) = in_rx.try_recv().unwrap();
    let (from2, got2) = in_rx.try_recv().unwrap();
    assert_eq!(from1, remote);
    assert_eq!(from2, remote);
    assert_eq!(&got1[..], &pkt1[..]);
    assert_eq!(&got2[..], &pkt2[..]);
    assert!(in_rx.try_recv().is_err());
}

#[tokio::test]
async fn local_idle_state_is_latest_value_and_advertised_in_new_hellos() {
    let (in_tx, _in_rx) = mpsc::channel(8);
    let peer = PeerSession::new(
        NodeId([1u8; 32]),
        1,
        NodeId([2u8; 32]),
        [3u8; 16],
        RootKeyFingerprint([4u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );
    let idle_bit = mesh_protocol::CAP_PEER_IDLE;
    assert_eq!(peer.build_peer_hello(1280).capabilities & idle_bit, 0);
    // Rapid Idle -> Active -> Idle flapping must converge on the last value (H2/H3):
    // a handshake started now always reads the latest state, never a stale snapshot.
    peer.set_power_idle(true);
    peer.set_power_idle(false);
    peer.set_power_idle(true);
    assert!(*peer.local_idle.borrow());
    assert_ne!(peer.build_peer_hello(1280).capabilities & idle_bit, 0);
    peer.set_power_idle(false);
    assert_eq!(peer.build_peer_hello(1280).capabilities & idle_bit, 0);
}

#[tokio::test]
async fn concurrent_cadence_updates_never_publish_a_stale_interval() {
    let (in_tx, _in_rx) = mpsc::channel(8);
    let peer = PeerSession::new(
        NodeId([1u8; 32]),
        1,
        NodeId([2u8; 32]),
        [3u8; 16],
        RootKeyFingerprint([4u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );
    let mut handles = Vec::new();
    for i in 0..8 {
        let p = peer.clone();
        handles.push(std::thread::spawn(move || {
            for n in 0..500 {
                p.set_probe_interval(Duration::from_secs(if (n + i) % 2 == 0 { 1 } else { 60 }));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // Verify published watch value strictly matches the locked cadence state right after concurrent writes.
    let expected = peer.probe_cadence.lock().unwrap().effective();
    assert_eq!(peer.current_probe_interval(), expected);
}

#[tokio::test]
async fn peer_idle_capability_slows_and_restores_probe_interval() {
    let (in_tx, _in_rx) = mpsc::channel(8);
    let local = NodeId([1u8; 32]);
    let remote = NodeId([2u8; 32]);
    let net_uuid = [3u8; 16];
    let fp = RootKeyFingerprint([4u8; 32]);
    let peer = PeerSession::new(
        local,
        1,
        remote,
        net_uuid,
        fp,
        1280,
        default_scheduler_config(),
        in_tx,
    );

    assert_eq!(peer.current_probe_interval(), Duration::from_secs(1));

    // Two live paths: the peer is only considered idle once *every* path last advertised Idle,
    // so a stale Idle hello arriving late on one path can never latch the whole session (H2).
    let now = Instant::now();
    let mk = |id: u64| {
        let mut p = PathStats::new(
            id,
            PathIdentity {
                transport: TransportKind::Quic,
                family: crate::path::AddressFamily::V4,
                local_addr: None,
                remote_addr: format!("127.0.0.1:{}", 1000 + id).parse().unwrap(),
            },
            1200,
            now,
        );
        p.state = PathState::Healthy;
        p
    };
    {
        let mut st = peer.tx.lock().unwrap();
        st.path_stats.push(mk(1));
        st.path_stats.push(mk(2));
        peer.set_path_peer_idle_locked(&mut st, 1, true);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(1), "one idle path of two");
    {
        let mut st = peer.tx.lock().unwrap();
        peer.set_path_peer_idle_locked(&mut st, 2, true);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(60));
    {
        // Path 2 reports Active (newer), then a delayed Idle on path 1 arrives: still Active overall.
        let mut st = peer.tx.lock().unwrap();
        peer.set_path_peer_idle_locked(&mut st, 2, false);
        peer.set_path_peer_idle_locked(&mut st, 1, true);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(1));
    {
        // Active path goes down: remaining all-idle live paths make the peer idle again.
        let mut st = peer.tx.lock().unwrap();
        st.path_stats[1].state = PathState::Down;
        peer.recompute_peer_idle_locked(&st);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(60));
    {
        // No live paths at all -> never idle.
        let mut st = peer.tx.lock().unwrap();
        st.path_stats[0].state = PathState::Down;
        peer.recompute_peer_idle_locked(&st);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(1));
    {
        let mut st = peer.tx.lock().unwrap();
        st.path_stats[0].state = PathState::Healthy;
        peer.set_path_peer_idle_locked(&mut st, 1, true);
    }
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(60));

    // Local idle overrides active peer
    peer.set_probe_interval(Duration::from_secs(60));
    assert_eq!(peer.current_probe_interval(), Duration::from_secs(60));
}

#[test]
fn public_ipv4_filter_excludes_lan_loopback_link_local_and_cgnat() {
    assert!(!is_public_ipv4("0.1.2.3".parse().unwrap()));
    assert!(!is_public_ipv4("127.0.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("192.168.1.10".parse().unwrap()));
    assert!(!is_public_ipv4("10.0.0.5".parse().unwrap()));
    assert!(!is_public_ipv4("172.16.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("169.254.1.1".parse().unwrap()));
    assert!(!is_public_ipv4("100.64.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("192.0.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("198.18.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("198.19.255.254".parse().unwrap()));
    assert!(!is_public_ipv4("240.0.0.1".parse().unwrap()));
    assert!(!is_public_ipv4("2001:db8::1".parse().unwrap()));
    assert!(is_public_ipv4("1.1.1.1".parse().unwrap()));
    assert!(is_public_ipv4("8.8.8.8".parse().unwrap()));
}

#[tokio::test]
async fn entering_idle_with_unacked_probe_arms_verify_deadline() {
    let (in_tx, _in_rx) = mpsc::channel(8);
    let peer = PeerSession::new(
        NodeId([1u8; 32]),
        1,
        NodeId([2u8; 32]),
        [3u8; 16],
        RootKeyFingerprint([4u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );
    let now = Instant::now();
    let mut p = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Quic,
            family: crate::path::AddressFamily::V4,
            local_addr: None,
            remote_addr: "1.1.1.1:443".parse().unwrap(),
        },
        1280,
        now,
    );
    p.state = PathState::Healthy;
    peer.tx.lock().unwrap().path_stats.push(p);

    // No pending probes -> None
    assert!(peer.pending_verify_deadline(1).is_none());

    // Multiple unacked probes: an older probe sent 3s ago AND a brand-new probe sent now
    // (simulating do_probe == true on the exact tick entering Idle). Production
    // `pending_verify_deadline` must pick the EARLIEST probe (~1s remaining, not 4s).
    {
        let mut pm = peer.probes.lock().unwrap();
        let entry = pm.entry(1).or_default();
        entry.insert(41, now - Duration::from_secs(3));
        entry.insert(42, now);
    }
    let deadline = peer
        .pending_verify_deadline(1)
        .expect("pending probes must arm verify deadline");
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    assert!(
        remaining <= Duration::from_millis(1200),
        "must preserve earliest probe deadline (~1s), got {remaining:?}"
    );
}

#[tokio::test]
async fn revoked_session_stays_revoked_and_clears_paths() {
    let (in_tx, _in_rx) = mpsc::channel(8);
    let peer = PeerSession::new(
        NodeId([1u8; 32]),
        1,
        NodeId([2u8; 32]),
        [3u8; 16],
        RootKeyFingerprint([4u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );
    let now = Instant::now();
    let mut p = PathStats::new(
        1,
        PathIdentity {
            transport: TransportKind::Quic,
            family: crate::path::AddressFamily::V4,
            local_addr: None,
            remote_addr: "1.1.1.1:443".parse().unwrap(),
        },
        1280,
        now,
    );
    p.state = PathState::Healthy;
    peer.tx.lock().unwrap().path_stats.push(p);
    assert!(!peer.revoked.load(Ordering::Acquire));

    peer.revoke("member revoked").await;
    assert!(peer.revoked.load(Ordering::Acquire));
    assert!(peer.tx.lock().unwrap().path_stats.is_empty());
}

/// F5, F6, F9 regression tests:
/// - F5: Expiring one TCP path's secondary lanes must NOT clear session-wide `multi_lane_active`
///   while another TCP path still has active secondary lanes.
/// - F6: QUIC `observe_quic` crossing `min_rtt_us < 1000` must refresh `bulk_pacing_eligible`.
/// - F9: Reverse TCP ACK affinity requires pure TCP ACK, fresh time-qualified fast measurement,
///   uncongested/unshaped state, and compares qualifying TCP paths by estimated arrival.
#[tokio::test]
async fn round2_dataplane_invariants_multi_lane_pacing_and_ack_affinity() {
    use crate::path::AddressFamily;
    use mesh_protocol::DeviceIdentity;
    use mesh_transport::{
        ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
        connect_tcp_peer,
    };

    // --- F9: Scheduler reverse TCP ACK affinity ---
    let mut sched = EedScheduler::new(default_scheduler_config());
    let now = Instant::now();
    let mk_path = |id, transport, rtt_us| {
        let mut p = PathStats::new(
            id,
            PathIdentity {
                transport,
                family: AddressFamily::V4,
                local_addr: None,
                remote_addr: format!("10.0.{id}.2:443").parse().unwrap(),
            },
            1280,
            now,
        );
        p.record_probe_rtt(Duration::from_micros(rtt_us), now);
        p.effective_rate_bps = 100_000_000.;
        p
    };

    // Path 1: QUIC 150us; Path 2: TCP 600us (fast); Path 3: TCP 350us (fast, faster arrival!).
    let mut paths = vec![
        mk_path(1, TransportKind::Quic, 150),
        mk_path(2, TransportKind::Tcp, 600),
        mk_path(3, TransportKind::Tcp, 350),
    ];
    paths[1].fast_tcp_rx_until = Some(now + Duration::from_millis(200));
    paths[2].fast_tcp_rx_until = Some(now + Duration::from_millis(200));

    // 1. Pure TCP ACK picks faster qualifying TCP path (id=3, 350us) over vector-first TCP (id=2)
    //    and over QUIC (id=1).
    let d_ack = sched
        .select_path_with_ack(&mut paths, 76, 1, true, true, true, now)
        .unwrap();
    assert_eq!(d_ack.path_id, 3);

    // 2. Non-ACK interactive TCP packet (e.g. small SSH/PSH: is_pure_tcp_ack = false) uses full EED
    //    and picks lowest-RTT QUIC (id=1, 150us).
    let d_ssh = sched
        .select_path_with_ack(&mut paths, 76, 2, true, true, false, now)
        .unwrap();
    assert_eq!(d_ssh.path_id, 1);

    // 3. After 300ms (past 280ms lifetime), cached fast_tcp_rx_until expires -> falls back to QUIC!
    let t2 = now + Duration::from_millis(300);
    let d_expired = sched
        .select_path_with_ack(&mut paths, 76, 3, true, true, true, t2)
        .unwrap();
    assert_eq!(d_expired.path_id, 1);

    // 4. Recent backpressure or asymmetric rate reduction disqualifies TCP -> falls back to QUIC!
    let t3 = t2 + Duration::from_millis(50);
    paths[1].fast_tcp_rx_until = None;
    paths[2].fast_tcp_rx_until = None;
    paths[2].fast_tcp_tx_until = Some(t3 + Duration::from_millis(200));
    paths[2].effective_rate_bps = 10_000_000.; // asymmetrically shaped below 32 MB/s
    let d_shaped = sched
        .select_path_with_ack(&mut paths, 76, 4, true, true, true, t3)
        .unwrap();
    assert_eq!(d_shaped.path_id, 1);

    let t4 = t3 + Duration::from_millis(50);
    paths[2].effective_rate_bps = 100_000_000.;
    paths[2].recent_backpressure = true;
    let d_bp = sched
        .select_path_with_ack(&mut paths, 76, 5, true, true, true, t4)
        .unwrap();
    assert_eq!(d_bp.path_id, 1);

    // 5. Clean single-NIC `shared_underlay` (mesh host/join) qualifies for pure-ACK affinity,
    //    while weak-net / lossy `shared_underlay` stays excluded and falls back to QUIC!
    let t5 = t4 + Duration::from_millis(50);
    paths[2].recent_backpressure = false;
    paths[2].shared_underlay = true;
    paths[2].fast_tcp_rx_until = Some(t5 + Duration::from_millis(300));
    let d_shared_clean = sched
        .select_path_with_ack(&mut paths, 76, 6, true, true, true, t5)
        .unwrap();
    assert_eq!(d_shared_clean.path_id, 3);
    let t6 = t5 + Duration::from_millis(50);
    paths[2].loss_rate = 0.02;
    let d_shared_lossy = sched
        .select_path_with_ack(&mut paths, 76, 7, true, true, true, t6)
        .unwrap();
    assert_eq!(d_shared_lossy.path_id, 1);
    paths[2].loss_rate = 0.0;
    paths[2].shared_underlay = false;

    // Verify ParsedIp::is_pure_tcp_ack for both IPv4 and IPv6 (including zero-payload PSH+ACK / URG+ACK).
    let mut ack_v4 = [0u8; 40];
    ack_v4[0] = 0x45;
    ack_v4[3] = 40;
    ack_v4[9] = IPPROTO_TCP;
    ack_v4[32] = 0x50;
    ack_v4[33] = 0x10; // pure ACK
    assert!(mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    ack_v4[33] = 0x50; // ECN ECE + pure ACK
    assert!(mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    ack_v4[33] = 0x18; // zero-payload PSH+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    ack_v4[33] = 0x30; // zero-payload URG+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    ack_v4[33] = 0x12; // SYN+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    ack_v4[33] = 0x11; // FIN+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v4).unwrap().is_pure_tcp_ack);
    let mut data_v4 = [0u8; 44];
    data_v4[..40].copy_from_slice(&ack_v4);
    data_v4[3] = 44;
    data_v4[33] = 0x10; // ACK with 4B payload -> MUST be false
    assert!(!mesh_protocol::parse_ip(&data_v4).unwrap().is_pure_tcp_ack);

    let mut ack_v6 = [0u8; 60];
    ack_v6[0] = 0x60;
    ack_v6[5] = 20; // payload_len = 20 (TCP header only)
    ack_v6[6] = IPPROTO_TCP;
    ack_v6[52] = 0x50;
    ack_v6[53] = 0x10; // pure ACK
    assert!(mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    ack_v6[53] = 0x50; // ECN ECE + pure ACK
    assert!(mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    ack_v6[53] = 0x18; // zero-payload PSH+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    ack_v6[53] = 0x30; // zero-payload URG+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    ack_v6[53] = 0x12; // SYN+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    ack_v6[53] = 0x11; // FIN+ACK -> MUST be false
    assert!(!mesh_protocol::parse_ip(&ack_v6).unwrap().is_pure_tcp_ack);
    let mut data_v6 = [0u8; 64];
    data_v6[..60].copy_from_slice(&ack_v6);
    data_v6[5] = 24;
    data_v6[53] = 0x10; // ACK with 4B payload -> MUST be false
    assert!(!mesh_protocol::parse_ip(&data_v6).unwrap().is_pure_tcp_ack);

    // --- F6: QUIC observe_quic crossing min_rtt_us < 1000 refreshes bulk_pacing_eligible ---
    let (in_tx, _in_rx) = mpsc::channel(8);
    let peer = PeerSession::new(
        NodeId([10u8; 32]),
        1,
        NodeId([20u8; 32]),
        [30u8; 16],
        RootKeyFingerprint([40u8; 32]),
        1280,
        default_scheduler_config(),
        in_tx,
    );
    {
        let mut st = peer.tx.lock().unwrap();
        let mut p_tcp = mk_path(1, TransportKind::Tcp, 400);
        p_tcp.effective_rate_bps = 10_000_000.;
        let mut p_quic = mk_path(2, TransportKind::Quic, 2000);
        p_quic.effective_rate_bps = 10_000_000.;
        st.path_stats.push(p_tcp);
        st.path_stats.push(p_quic);
        peer.refresh_bulk_pacing_locked(&st);
        assert!(!peer.bulk_pacing_eligible.load(Ordering::Relaxed));

        let prev = mesh_transport::QuicPathStats {
            rtt: Duration::from_micros(2000),
            cwnd: 65536,
            lost_packets: 0,
            sent_packets: 10,
            datagram_send_buffer_space: 512 * 1024,
        };
        let next = mesh_transport::QuicPathStats {
            rtt: Duration::from_micros(500),
            cwnd: 65536,
            lost_packets: 0,
            sent_packets: 50,
            datagram_send_buffer_space: 512 * 1024,
        };
        st.path_stats[1].observe_quic(prev, next);
        peer.refresh_bulk_pacing_locked(&st);
        assert!(peer.bulk_pacing_eligible.load(Ordering::Relaxed));
    }

    // --- F5: Two active multi-lane TCP paths, expiring only one preserves multi_lane_active ---
    let ca = NetworkCa::generate("f5-lanes").unwrap();
    let a = DeviceIdentity::from_secret_bytes([81; 32]);
    let b = DeviceIdentity::from_secret_bytes([82; 32]);
    let client_cfg = build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
    let server_cfg = build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
    let listener1 = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server_cfg.clone(), 1120)
        .await
        .unwrap();
    let listener2 = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server_cfg, 1120)
        .await
        .unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let id1 = PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: Some("127.0.0.1:0".parse().unwrap()),
        remote_addr: addr1,
    };
    let id2 = PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: Some("127.0.0.2:0".parse().unwrap()),
        remote_addr: addr2,
    };
    let left = PeerSession::new(
        a.node_id(),
        1,
        b.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1120,
        default_scheduler_config(),
        mpsc::channel(4).0,
    );
    let right = PeerSession::new(
        b.node_id(),
        2,
        a.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1120,
        default_scheduler_config(),
        mpsc::channel(4).0,
    );
    left.enable_tcp_gso();
    right.enable_tcp_gso();
    let (c1, (s1, _)) = tokio::try_join!(
        connect_tcp_peer(addr1, b.node_id(), client_cfg.clone(), 1120),
        listener1.accept()
    )
    .unwrap();
    let (c2, (s2, _)) = tokio::try_join!(
        connect_tcp_peer(addr2, b.node_id(), client_cfg, 1120),
        listener2.accept()
    )
    .unwrap();
    let (pid1, _) = tokio::try_join!(
        left.attach_tcp_path(c1, id1.clone()),
        right.attach_tcp_path(s1, id1.clone())
    )
    .unwrap();
    let (pid2, _) = tokio::try_join!(
        left.attach_tcp_path(c2, id2.clone()),
        right.attach_tcp_path(s2, id2.clone())
    )
    .unwrap();
    // Open 1 secondary lane on BOTH path 1 and path 2.
    let (dial1, nonce1, dial2, nonce2) = {
        let mut st = left.tx.lock().unwrap();
        let i1 = st.path_stats.iter().position(|p| p.path_id == pid1).unwrap();
        let i2 = st.path_stats.iter().position(|p| p.path_id == pid2).unwrap();
        let l1 = st.path_senders[i1].lanes.as_mut().unwrap();
        l1.observe_tx(20_000_000, 200_000);
        let d1 = (l1.dial.clone().unwrap(), l1.nonce);
        let l2 = st.path_senders[i2].lanes.as_mut().unwrap();
        l2.observe_tx(20_000_000, 200_000);
        let d2 = (l2.dial.clone().unwrap(), l2.nonce);
        (d1.0, d1.1, d2.0, d2.1)
    };
    tokio::try_join!(left.open_lane(pid1, dial1, nonce1, 0), async {
        let (conn, _) = listener1.accept().await?;
        right.attach_tcp_path(conn, id1).await
    })
    .unwrap();
    tokio::try_join!(left.open_lane(pid2, dial2, nonce2, 0), async {
        let (conn, _) = listener2.accept().await?;
        right.attach_tcp_path(conn, id2).await
    })
    .unwrap();
    assert!(left.multi_lane_active.load(Ordering::Relaxed));

    // Wait briefly for secondary-lane handshake TIOCOUTQ ACKs to drain (async fallback TLS).
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let busy = {
                let st = left.tx.lock().unwrap();
                st.path_senders.iter().any(|io| io.extra_queue(Some(true)) != 0)
            };
            if !busy {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("secondary lane handshake TIOCOUTQ did not drain");

    // Expire ONLY path 1 via tick() well past FAST_LANE_TTL -> multi_lane_active MUST stay true!
    {
        let mut st = left.tx.lock().unwrap();
        let i1 = st.path_stats.iter().position(|p| p.path_id == pid1).unwrap();
        let expire_now = Instant::now() + Duration::from_secs(2);
        let lanes1 = st.path_senders[i1].lanes.as_mut().unwrap();
        let cleared = lanes1.tick(&left, pid1, expire_now, 0) || lanes1.tick(&left, pid1, expire_now, 0);
        assert!(cleared);
        left.refresh_multi_lane_locked(&st);
    }
    assert!(
        left.multi_lane_active.load(Ordering::Relaxed),
        "expiring path 1 must not clear multi_lane_active while path 2 still has active lanes"
    );

    // Expire path 2 as well -> now multi_lane_active MUST flip to false!
    {
        let mut st = left.tx.lock().unwrap();
        let i2 = st.path_stats.iter().position(|p| p.path_id == pid2).unwrap();
        let expire_now = Instant::now() + Duration::from_secs(2);
        let lanes2 = st.path_senders[i2].lanes.as_mut().unwrap();
        let cleared = lanes2.tick(&left, pid2, expire_now, 0) || lanes2.tick(&left, pid2, expire_now, 0);
        assert!(cleared);
        left.refresh_multi_lane_locked(&st);
    }
    assert!(!left.multi_lane_active.load(Ordering::Relaxed));
}

/// Regression tests for all Round 3 `pi` findings (P1-1, P2-1..P2-6):
/// - P1-1: Clearing `fast_rx`/`fast_tx` on slow windows must still run `slow_ticks` teardown.
/// - P2-1: `PathRxCounters::try_sample_rate` publishes coherent non-overlapping deltas.
/// - P2-2: Shared-underlay `extend_tcp_run` records every appended segment into `Tails` history.
/// - P2-3: RX-qualified ACK affinity rejects positively measured slow outbound links.
/// - P2-4: `SchedulingMode::PerFlowFallback` keeps pinned flows on QUIC even for pure TCP ACKs.
/// - P2-5: Fast-TCP bulk pinning enforces `fast_tcp_tx_until` directly at scheduling time.
/// - P2-6: Retiring a secondary lane drains remote in-flight RX frames instead of cancelling delivery.
#[tokio::test]
async fn round3_pi_invariants_teardown_sampling_protection_and_scheduler() {
    use crate::path::AddressFamily;
    use mesh_protocol::{DeviceIdentity, IPPROTO_TCP};
    use mesh_transport::{
        ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
        connect_tcp_peer,
    };

    let now = Instant::now();
    let mk_path = |id: u64, transport: TransportKind, rtt_us: u64| {
        let mut p = PathStats::new(
            id,
            PathIdentity {
                transport,
                family: AddressFamily::V4,
                local_addr: None,
                remote_addr: format!("10.200.0.{id}:4433").parse().unwrap(),
            },
            1280,
            now,
        );
        p.record_probe_rtt(Duration::from_micros(rtt_us), now);
        p.state = PathState::Healthy;
        p
    };

    // --- P2-1: Coherent PathRxCounters::try_sample_rate ---
    let counters = PathRxCounters::default();
    counters.record(10_000, 10);
    assert!(counters.try_sample_rate(now).is_none()); // baseline init
    counters.record(50_000, 50);
    assert!(counters.try_sample_rate(now + Duration::from_millis(10)).is_none()); // < 25ms
    let (db1, dt1) = counters
        .try_sample_rate(now + Duration::from_millis(30))
        .expect("expected 30ms sample");
    assert_eq!(db1, 50_000);
    assert_eq!(dt1, 30_000);
    counters.record(25_000, 25);
    let (db2, dt2) = counters
        .try_sample_rate(now + Duration::from_millis(60))
        .expect("expected second 30ms sample");
    assert_eq!(db2, 25_000);
    assert_eq!(dt2, 30_000);

    // --- P2-3: RX-qualified ACK affinity enforces outbound capacity when measured ---
    let mut sched = EedScheduler::new(default_scheduler_config());
    let mut paths = vec![
        mk_path(1, TransportKind::Quic, 150),
        mk_path(2, TransportKind::Tcp, 400),
    ];
    paths[1].fast_tcp_rx_until = Some(now + Duration::from_millis(300));
    // Unmeasured unidirectional receiver (`bandwidth_measured == false`): stays on fast TCP!
    assert!(!paths[1].is_bandwidth_measured(now));
    assert_eq!(
        sched
            .select_path_with_ack(&mut paths, 76, 1, true, true, true, now)
            .unwrap()
            .path_id,
        2
    );
    // Positively measured slow outbound TCP (10 Mbps): MUST fall back to lower-RTT QUIC!
    let t1 = now + Duration::from_millis(10);
    paths[1].bandwidth_measured = true;
    paths[1].bandwidth_measured_at = Some(t1);
    paths[1].effective_rate_bps = 1_250_000.;
    assert_eq!(
        sched
            .select_path_with_ack(&mut paths, 76, 2, true, true, true, t1)
            .unwrap()
            .path_id,
        1
    );

    // --- P2-4: PerFlowFallback keeps pinned flow on QUIC even for pure TCP ACKs ---
    let mut fb_sched = EedScheduler::new(SchedulerConfig {
        mode: SchedulingMode::PerFlowFallback,
        ..default_scheduler_config()
    });
    let mut fb_paths = vec![
        mk_path(1, TransportKind::Quic, 150),
        mk_path(2, TransportKind::Tcp, 400),
    ];
    // Establish flow 7 on QUIC (lowest RTT, interactive seed avoids QUIC bulk coalescing_cost).
    assert_eq!(
        fb_sched
            .select_path_with_ack(&mut fb_paths, 76, 7, true, true, false, now)
            .unwrap()
            .path_id,
        1
    );
    // Now TCP becomes fast; pure ACK for flow 7 MUST remain pinned on QUIC!
    fb_paths[1].fast_tcp_rx_until = Some(now + Duration::from_millis(300));
    assert_eq!(
        fb_sched
            .select_path_with_ack(&mut fb_paths, 76, 7, true, true, true, now + Duration::from_millis(5))
            .unwrap()
            .path_id,
        1
    );

    // --- P2-5: Fast-TCP bulk flow pinning expires strictly at fast_tcp_tx_until ---
    let mut pin_sched = EedScheduler::new(default_scheduler_config());
    let mut pin_paths = vec![
        mk_path(1, TransportKind::Quic, 100),
        mk_path(2, TransportKind::Tcp, 1200),
    ];
    pin_paths[1].min_rtt_us = 400.0; // clean_low_latency requires min_rtt < 1000us
    pin_paths[0].effective_rate_bps = 10_000_000.; // 1280B tx = 128us + 50us = 178us < TCP 606us
    pin_paths[1].effective_rate_bps = 200_000_000.;
    pin_paths[1].fast_tcp_tx_until = Some(now + Duration::from_millis(200));
    // Seed flow 9 on TCP by temporarily bumping QUIC RTT.
    pin_paths[0].srtt_us = 4_000.0;
    assert_eq!(
        pin_sched
            .select_path_with_ack(&mut pin_paths, 1280, 9, false, true, false, now)
            .unwrap()
            .path_id,
        2
    );
    // Restore QUIC to 100us: while within fast_tcp_tx_until, flow 9 stays pinned on TCP!
    pin_paths[0].srtt_us = 100.0;
    assert_eq!(
        pin_sched
            .select_path_with_ack(
                &mut pin_paths,
                1280,
                9,
                false,
                true,
                false,
                now + Duration::from_millis(50),
            )
            .unwrap()
            .path_id,
        2
    );
    // Once past fast_tcp_tx_until (250ms > 200ms), pinning expires -> switches to faster QUIC!
    assert_eq!(
        pin_sched
            .select_path_with_ack(
                &mut pin_paths,
                1280,
                9,
                false,
                true,
                false,
                now + Duration::from_millis(250),
            )
            .unwrap()
            .path_id,
        1
    );

    // --- P2-2: Shared-underlay extend_tcp_run populates Tails history for appended segments ---
    let mut tx_peer = PeerSession::new(
        NodeId([1; 32]),
        1,
        NodeId([2; 32]),
        [0; 16],
        RootKeyFingerprint([1; 32]),
        1280,
        default_scheduler_config(),
        mpsc::channel(4).0,
    );
    {
        let mut st = tx_peer.tx.lock().unwrap();
        let mut p_tcp = mk_path(1, TransportKind::Tcp, 400);
        p_tcp.shared_underlay = true;
        p_tcp.srtt_us = 2_000.0; // > 1ms -> protect_shared_stream active, while clean_low_latency true!
        p_tcp.effective_rate_bps = 200_000_000.;
        let mut p_quic = mk_path(2, TransportKind::Quic, 400);
        p_quic.identity.remote_addr = p_tcp.identity.remote_addr;
        p_quic.shared_underlay = true;
        p_quic.last_rx_at = now;
        st.path_stats.push(p_tcp);
        st.path_stats.push(p_quic);
        let mk_seg = |seq: u32| {
            let mut p = vec![0u8; 512];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(512u16).to_be_bytes());
            p[9] = IPPROTO_TCP;
            p[24..28].copy_from_slice(&seq.to_be_bytes());
            p[32] = 0x50;
            p[33] = 0x10;
            p
        };
        let p0 = mk_seg(1000);
        let p1 = mk_seg(1472);
        let p2 = mk_seg(1944);
        let ip0 = mesh_protocol::parse_ip(&p0).unwrap();
        let ip1 = mesh_protocol::parse_ip(&p1).unwrap();
        let ip2 = mesh_protocol::parse_ip(&p2).unwrap();
        let Prepared::Ip(h0, _, _, _) = PeerSession::prepare_ip(&mut st, &p0, &ip0, now).unwrap()
        else {
            unreachable!()
        };
        st.protect_shared_stream(0, &h0, &p0, now);
        let mut packets = vec![(h0, p0.as_slice())];
        let rest = [(p1.as_slice(), ip1), (p2.as_slice(), ip2)];
        assert_eq!(st.extend_tcp_run(0, now, &ip0, &mut packets, &rest), 2);
        // After silence on the shared underlay, a retransmit of p0 seeds pending recovery_head,
        // and recovery_burst MUST pull both appended segments (p1, p2) from Tails history!
        let silent_now = now + Duration::from_secs(2);
        st.protect_shared_stream(0, &h0, &p0, silent_now);
        let (_, burst) = st
            .tails
            .recovery_burst(&st.path_stats[1], silent_now)
            .expect("expected shared-stream recovery history");
        assert_eq!(
            burst.len(),
            3,
            "extend_tcp_run must record every appended segment into Tails"
        );
    }
    let _ = &mut tx_peer;

    // --- P1-1 & P2-6: Slow-window immediate clear STILL tears down active secondary lanes,
    //     AND retiring a lane drains remote in-flight RX frames instead of cancelling delivery ---
    let ca = NetworkCa::generate("r3-lanes").unwrap();
    let a = DeviceIdentity::from_secret_bytes([77; 32]);
    let b = DeviceIdentity::from_secret_bytes([78; 32]);
    let server_cfg =
        build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
    let client_cfg =
        build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
    let listener = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server_cfg, 1280)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let id = PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: Some("127.0.0.1:0".parse().unwrap()),
        remote_addr: addr,
    };
    let (left_in_tx, mut left_in_rx) = mpsc::channel(16);
    let left = PeerSession::new(
        a.node_id(),
        1,
        b.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1280,
        default_scheduler_config(),
        left_in_tx,
    );
    let right = PeerSession::new(
        b.node_id(),
        2,
        a.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1280,
        default_scheduler_config(),
        mpsc::channel(16).0,
    );
    left.enable_tcp_gso();
    right.enable_tcp_gso();
    let (c, (s, _)) = tokio::try_join!(
        connect_tcp_peer(addr, b.node_id(), client_cfg, 1280),
        listener.accept()
    )
    .unwrap();
    let (pid, _) = tokio::try_join!(
        left.attach_tcp_path(c, id.clone()),
        right.attach_tcp_path(s, id.clone())
    )
    .unwrap();
    let (dial, nonce) = {
        let mut st = left.tx.lock().unwrap();
        let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
        let lanes = st.path_senders[i].lanes.as_mut().unwrap();
        lanes.observe_tx(20_000_000, 200_000);
        (lanes.dial.clone().unwrap(), lanes.nonce)
    };
    tokio::try_join!(left.open_lane(pid, dial, nonce, 0), async {
        let (conn, _) = listener.accept().await?;
        right.attach_tcp_path(conn, id).await
    })
    .unwrap();
    assert!(left.multi_lane_active.load(Ordering::Relaxed));

    // Wait briefly so right's secondary lane passes its barrier gate.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Right sends a packet on its secondary lane (slot 0 -> flow_id=1) right BEFORE left retires it!
    let mut pkt = vec![0u8; 64];
    pkt[0] = 0x45;
    pkt[3] = 64;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
    pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&5678u16.to_be_bytes());
    let hdr = DataHeader::new(0, 42, 1, 1);
    let encoded = mesh_protocol::encode_data_datagram(&hdr, &pkt, 1280).unwrap();
    {
        let st = right.tx.lock().unwrap();
        let i = st.path_stats.iter().position(|p| p.path_id == 1).unwrap();
        let (_, sender) = st.path_senders[i].lane(1);
        sender.send_data(encoded).unwrap();
    }

    // P1-1: Clear BOTH fast_rx and fast_tx via slow 200ms reports -> tick() MUST STILL run
    //       5-tick teardown while traffic is active (delivered == true) instead of early-returning!
    {
        let mut st = left.tx.lock().unwrap();
        let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
        let lanes = st.path_senders[i].lanes.as_mut().unwrap();
        lanes.observe_rx(100_000, 200_000); // clears fast_rx -> None
        lanes.observe_tx(100_000, 200_000); // clears fast_tx -> None
        let tick_now = Instant::now();
        for _ in 0..4 {
            lanes.observe_rx(100_000, 200_000); // sets delivered = true, keeps fast_rx = None
            assert!(!lanes.tick(&left, pid, tick_now, 0));
            assert!(lanes.active());
        }
        // 5th slow tick with drained secondary send queues MUST retire the lane!
        lanes.observe_rx(100_000, 200_000);
        assert!(lanes.tick(&left, pid, tick_now, 0));
        assert!(!lanes.active());
        left.refresh_multi_lane_locked(&st);
    }
    assert!(!left.multi_lane_active.load(Ordering::Relaxed));

    // P2-6: The packet sent by right on secondary lane slot 0 MUST still be drained and delivered!
    let (from_peer, delivered) = tokio::time::timeout(Duration::from_secs(3), left_in_rx.recv())
        .await
        .expect("timed out waiting for drained secondary-lane RX packet")
        .expect("inbound_ip_tx closed");
    assert_eq!(from_peer, b.node_id());
    assert_eq!(delivered.as_ref(), pkt.as_slice());

    // And right MUST cleanly retire its side upon receiving left's graceful close_notify!
    tokio::time::timeout(Duration::from_secs(3), async {
        while right.multi_lane_active.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("right did not retire secondary lane after left half-closed");
}

/// Regression tests for Round 3 re-review findings:
/// - P1-2: `revoke()` immediately aborts established secondary lanes (no 3s drain) and prevents
///   `handle_inbound_batch` / `deliver_ready` from forwarding or delivering packets after revocation.
/// - P2-1: Graceful lane retirement BEFORE primary-lane barrier completion retains the pending
///   barrier and drains peer in-flight secondary frames once the fence arrives.
#[tokio::test]
async fn round3_pi_lane_revocation_and_pre_barrier_retirement() {
    use crate::path::AddressFamily;
    use mesh_protocol::{DeviceIdentity, IPPROTO_TCP};
    use mesh_transport::{
        ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
        connect_tcp_peer,
    };

    let ca = NetworkCa::generate("r3-revoke-barrier").unwrap();
    let a = DeviceIdentity::from_secret_bytes([81; 32]);
    let b = DeviceIdentity::from_secret_bytes([82; 32]);
    let server_cfg =
        build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
    let client_cfg =
        build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
    let listener = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server_cfg, 1280)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let id = PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: Some("127.0.0.1:0".parse().unwrap()),
        remote_addr: addr,
    };

    let mk_pkt = |tag: u8| {
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[3] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&5678u16.to_be_bytes());
        pkt[63] = tag;
        pkt
    };

    // --- Part 1 (P1-2): Revocation aborts secondary lane immediately & blocks inbound dispatch ---
    {
        let (left_in_tx, mut left_in_rx) = mpsc::channel(1);
        let left = PeerSession::new(
            a.node_id(),
            1,
            b.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            left_in_tx,
        );
        let right = PeerSession::new(
            b.node_id(),
            2,
            a.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            mpsc::channel(16).0,
        );
        let forwarded = Arc::new(AtomicUsize::new(0));
        {
            let forwarded = forwarded.clone();
            left.set_forward_rx_handler(Arc::new(move |_, _| {
                forwarded.fetch_add(1, Ordering::Relaxed);
            }));
        }
        left.enable_tcp_gso();
        right.enable_tcp_gso();
        let (c, (s, _)) = tokio::try_join!(
            connect_tcp_peer(addr, b.node_id(), client_cfg.clone(), 1280),
            listener.accept()
        )
        .unwrap();
        let (pid, _) = tokio::try_join!(
            left.attach_tcp_path(c, id.clone()),
            right.attach_tcp_path(s, id.clone())
        )
        .unwrap();
        let (dial, nonce) = {
            let mut st = left.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
            let lanes = st.path_senders[i].lanes.as_mut().unwrap();
            lanes.observe_tx(20_000_000, 200_000);
            (lanes.dial.clone().unwrap(), lanes.nonce)
        };
        tokio::try_join!(left.open_lane(pid, dial, nonce, 0), async {
            let (conn, _) = listener.accept().await?;
            right.attach_tcp_path(conn, id.clone()).await
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Send two packets on right's secondary lane: pkt1 fills the 1-slot channel, pkt2 blocks
        // delivery inside `handle_inbound_batch` -> `deliver_ready`.
        let pkt1 = mk_pkt(0x11);
        let pkt2 = mk_pkt(0x22);
        let f1 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 1, 1, 1), &pkt1, 1280).unwrap();
        let f2 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 2, 1, 2), &pkt2, 1280).unwrap();
        {
            let st = right.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == 1).unwrap();
            let (_, sender) = st.path_senders[i].lane(1);
            sender.send_data(f1).unwrap();
            sender.send_data(f2).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Revoke left while right keeps its secondary lane open (no EOF!).
        left.revoke("member revoked").await;
        // Drain the single pre-revocation buffered packet (pkt1).
        let (_, first) = tokio::time::timeout(Duration::from_millis(200), left_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), pkt1.as_slice());

        // Right sends a post-revocation packet on its still-open secondary lane.
        let pkt3 = mk_pkt(0x33);
        let f3 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 3, 1, 3), &pkt3, 1280).unwrap();
        {
            let st = right.tx.lock().unwrap();
            if let Some(i) = st.path_stats.iter().position(|p| p.path_id == 1) {
                let (_, sender) = st.path_senders[i].lane(1);
                let _ = sender.send_data(f3);
            }
        }
        // Neither blocked pkt2 nor post-revocation pkt3 may be delivered after revoke()!
        assert!(
            tokio::time::timeout(Duration::from_millis(120), left_in_rx.recv())
                .await
                .is_err(),
            "revoked session must NOT deliver blocked or post-revocation secondary-lane packets"
        );
        // Direct handle_inbound_batch call after revoke() must also drop data & forward frames.
        let mut state = RxLoop::new(left.handlers.subscribe());
        let rx = PathRxCounters::default();
        left.handle_inbound_batch(
            pid,
            vec![
                Bytes::from_static(&[mesh_protocol::FrameKind::Forward as u8, 1, 2, 3]),
                mesh_protocol::encode_data_datagram(&DataHeader::new(0, 4, 1, 4), &pkt3, 1280)
                    .unwrap(),
            ],
            &mut state,
            &rx,
        )
        .await;
        assert_eq!(forwarded.load(Ordering::Relaxed), 0);
        assert!(left_in_rx.try_recv().is_err());
    }

    // --- Part 2 (P2-1): Graceful retirement BEFORE barrier completion still drains frames ---
    {
        let (left_in_tx, mut left_in_rx) = mpsc::channel(16);
        let left = PeerSession::new(
            a.node_id(),
            1,
            b.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            left_in_tx,
        );
        let right = PeerSession::new(
            b.node_id(),
            2,
            a.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            mpsc::channel(16).0,
        );
        left.enable_tcp_gso();
        right.enable_tcp_gso();
        let (c0, (s0, _)) = tokio::try_join!(
            connect_tcp_peer(addr, b.node_id(), client_cfg.clone(), 1280),
            listener.accept()
        )
        .unwrap();
        let (pid, _) = tokio::try_join!(
            left.attach_tcp_path(c0, id.clone()),
            right.attach_tcp_path(s0, id.clone())
        )
        .unwrap();
        {
            let mut st = left.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
            st.path_senders[i]
                .lanes
                .as_mut()
                .unwrap()
                .observe_tx(20_000_000, 200_000);
        }

        // Open a raw secondary TLS connection directly and install it on `left` with a token
        // whose primary-lane fence marker has NOT arrived yet.
        let token = 0xCAFE_BABE_0001u64;
        let (c_lane, (s_lane, _)) = tokio::try_join!(
            connect_tcp_peer(addr, b.node_id(), client_cfg.clone(), 1280),
            listener.accept()
        )
        .unwrap();
        left.install_lane(pid, 0, token, c_lane).await.unwrap();
        assert!(left.multi_lane_active.load(Ordering::Relaxed));

        // Peer sends an in-flight data frame on the secondary lane while the primary barrier is
        // still delayed.
        let pkt = mk_pkt(0x77);
        let hdr = DataHeader::new(0, 77, 1, 1);
        let frame = mesh_protocol::encode_data_datagram(&hdr, &pkt, 1280).unwrap();
        let (s_tx, mut s_rx) = s_lane.split_direct();
        s_tx.try_send_data(frame).unwrap();

        // Wait briefly for the TLS handshake ACK to clear kernel TIOCOUTQ on `c_lane` so
        // `Lanes::tick` sees `secondary_busy == false` (matters in async fallback TLS mode).
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let busy = {
                    let st = left.tx.lock().unwrap();
                    let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
                    st.path_senders[i].extra_queue(Some(true)) != 0
                };
                if !busy {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("secondary lane handshake TIOCOUTQ did not drain");

        // Gracefully retire the secondary lane on `left` BEFORE the primary barrier arrives!
        {
            let mut st = left.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
            let lanes = st.path_senders[i].lanes.as_mut().unwrap();
            lanes.observe_rx(0, 200_000);
            lanes.observe_tx(0, 200_000);
            let retire_now = Instant::now() + Duration::from_secs(1);
            let retired =
                lanes.tick(&left, pid, retire_now, 0) || lanes.tick(&left, pid, retire_now, 0);
            assert!(retired);
            assert!(!lanes.active());
            left.refresh_multi_lane_locked(&st);
        }

        // Wait until `left`'s secondary receiver has definitely observed `LaneStop::Graceful`
        // (and peer observes left's half-close EOF).
        assert!(
            tokio::time::timeout(Duration::from_secs(2), s_rx.recv_event())
                .await
                .unwrap()
                .is_none()
        );
        // Peer now closes its write half cleanly (normal symmetric teardown after seeing EOF).
        drop(s_tx);

        // NOW deliver the delayed primary-lane fence marker for `slot 0, token`!
        let mut fence = BytesMut::with_capacity(10);
        fence.put_u8(mesh_protocol::FrameKind::Data as u8);
        fence.put_u8(0u8);
        fence.put_u64(token);
        {
            let st = right.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == 1).unwrap();
            st.path_senders[i].sender.send_data(fence.freeze()).unwrap();
        }

        // The pre-barrier secondary-lane frame MUST still be drained and delivered!
        let (from_peer, delivered) =
            tokio::time::timeout(Duration::from_secs(2), left_in_rx.recv())
                .await
                .expect("timed out waiting for pre-barrier drained secondary-lane packet")
                .expect("inbound_ip_tx closed");
        assert_eq!(from_peer, b.node_id());
        assert_eq!(delivered.as_ref(), pkt.as_slice());
    }

    // --- Part 3 (P1): Primary TCP loop blocked in deliver_ready aborts immediately on revoke ---
    {
        let (left_in_tx, mut left_in_rx) = mpsc::channel(1);
        let left = PeerSession::new(
            a.node_id(),
            1,
            b.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            left_in_tx,
        );
        let right = PeerSession::new(
            b.node_id(),
            2,
            a.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            mpsc::channel(16).0,
        );
        let (c0, (s0, _)) = tokio::try_join!(
            connect_tcp_peer(addr, b.node_id(), client_cfg.clone(), 1280),
            listener.accept()
        )
        .unwrap();
        let (_, _) = tokio::try_join!(
            left.attach_tcp_path(c0, id.clone()),
            right.attach_tcp_path(s0, id.clone())
        )
        .unwrap();

        let pkt1 = mk_pkt(0x41);
        let pkt2 = mk_pkt(0x42);
        let f1 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 1, 1, 1), &pkt1, 1280).unwrap();
        let f2 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 2, 1, 2), &pkt2, 1280).unwrap();
        {
            let st = right.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == 1).unwrap();
            st.path_senders[i].sender.send_data(f1).unwrap();
            st.path_senders[i].sender.send_data(f2).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Revoke while primary TCP RX is blocked on 1-slot `inbound_ip_tx` sending `pkt2`.
        left.revoke("primary revoked").await;
        let (_, first) = tokio::time::timeout(Duration::from_millis(200), left_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), pkt1.as_slice());
        assert!(
            tokio::time::timeout(Duration::from_millis(120), left_in_rx.recv())
                .await
                .is_err(),
            "blocked primary TCP delivery MUST NOT complete after revoke()"
        );

        // Async `batch_sink` future blocked indefinitely MUST also abort immediately on revoke().
        let left2 = PeerSession::new(
            a.node_id(),
            1,
            b.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            mpsc::channel(1).0,
        );
        let sink_started = Arc::new(tokio::sync::Notify::new());
        let sink_started_clone = sink_started.clone();
        left2.set_fast_rx_batch_sink(Arc::new(move |_, _| {
            sink_started_clone.notify_one();
            Some(Box::pin(std::future::pending::<()>()))
        }));
        let mut ready = vec![Bytes::from(pkt1.clone()), Bytes::from(pkt2.clone())];
        let handlers = left2.handlers.borrow().clone();
        let left2_rev = left2.clone();
        let revoker = tokio::spawn(async move {
            sink_started.notified().await;
            left2_rev.revoke("batch sink revoked").await;
        });
        tokio::time::timeout(Duration::from_millis(500), left2.deliver_ready(&handlers, &mut ready))
            .await
            .expect("blocked async batch_sink delivery did not abort on revoke()");
        revoker.await.unwrap();
        assert!(ready.is_empty());
    }

    // --- Part 4 (P2): Individual Lanes::remove aborts a blocked secondary delivery immediately ---
    {
        let (left_in_tx, mut left_in_rx) = mpsc::channel(1);
        let left = PeerSession::new(
            a.node_id(),
            1,
            b.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            left_in_tx,
        );
        let right = PeerSession::new(
            b.node_id(),
            2,
            a.node_id(),
            [0; 16],
            RootKeyFingerprint([0; 32]),
            1280,
            default_scheduler_config(),
            mpsc::channel(16).0,
        );
        left.enable_tcp_gso();
        right.enable_tcp_gso();
        let (c0, (s0, _)) = tokio::try_join!(
            connect_tcp_peer(addr, b.node_id(), client_cfg.clone(), 1280),
            listener.accept()
        )
        .unwrap();
        let (pid, _) = tokio::try_join!(
            left.attach_tcp_path(c0, id.clone()),
            right.attach_tcp_path(s0, id.clone())
        )
        .unwrap();
        let (dial, nonce) = {
            let mut st = left.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
            let lanes = st.path_senders[i].lanes.as_mut().unwrap();
            lanes.observe_tx(20_000_000, 200_000);
            (lanes.dial.clone().unwrap(), lanes.nonce)
        };
        tokio::try_join!(left.open_lane(pid, dial, nonce, 0), async {
            let (conn, _) = listener.accept().await?;
            right.attach_tcp_path(conn, id.clone()).await
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let pkt1 = mk_pkt(0x51);
        let pkt2 = mk_pkt(0x52);
        let f1 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 1, 1, 1), &pkt1, 1280).unwrap();
        let f2 =
            mesh_protocol::encode_data_datagram(&DataHeader::new(0, 2, 1, 2), &pkt2, 1280).unwrap();
        {
            let st = right.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == 1).unwrap();
            let (_, sender) = st.path_senders[i].lane(1);
            sender.send_data(f1).unwrap();
            sender.send_data(f2).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Remove ONLY lane 1 (without session-wide revoke): blocked secondary delivery must abort!
        {
            let mut st = left.tx.lock().unwrap();
            let i = st.path_stats.iter().position(|p| p.path_id == pid).unwrap();
            st.path_senders[i].lanes.as_mut().unwrap().remove(1);
            left.refresh_multi_lane_locked(&st);
        }
        let (_, first) = tokio::time::timeout(Duration::from_millis(200), left_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), pkt1.as_slice());
        assert!(
            tokio::time::timeout(Duration::from_millis(120), left_in_rx.recv())
                .await
                .is_err(),
            "individual Lanes::remove must immediately cancel blocked secondary-lane delivery"
        );
    }
}
