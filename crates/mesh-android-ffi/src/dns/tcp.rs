use super::wire::{Endpoint, Question, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpSegment};
use super::{DNS, DNS_IP};
use mesh_node::{InterceptOutcome, TunInjector};
use std::{
    collections::{HashMap, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU16, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Notify, Semaphore, watch},
    time::timeout,
};

const MAX_TCP_SESSIONS: usize = 32;
const MAX_TCP_QUERY_BYTES: usize = 4096;
const MAX_RX_BUF: usize = 2 + MAX_TCP_QUERY_BYTES;
/// Cap outstanding unacknowledged response bytes per session (fits one max RFC 1035 64 KiB reply
/// or multiple pipelined replies) while suspending further query consumption when reached.
const MAX_TX_BUF: usize = 65_536 + 2;
const TCP_SESSION_TTL: Duration = Duration::from_secs(10);
const RETRANSMIT_TIMEOUT: Duration = Duration::from_millis(250);
const INJECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RETRIES: u8 = 4;
const FORWARD_TOTAL_TIMEOUT: Duration = Duration::from_secs(4);
const FORWARD_PER_SERVER_TIMEOUT: Duration = Duration::from_millis(1500);
/// RFC 879 default IPv4 MSS when peer omits the TCP MSS option in SYN.
const DEFAULT_IPV4_MSS: u16 = 536;
const MIN_TX_MSS: u16 = 68;

struct TcpSession {
    client: Endpoint,
    /// Effective TX MSS: `min(local_mtu - 40, peer_advertised_mss)`.
    mss: u16,
    client_next_seq: u32,
    client_fin_received: bool,
    peer_window: u16,
    rx_buf: Vec<u8>,
    active_query: bool,
    tx_unacked_seq: u32,
    tx_buf: VecDeque<u8>,
    tx_sent_len: usize,
    tx_fin_queued: bool,
    tx_fin_sent: bool,
    tx_fin_acked: bool,
    closed: bool,
    last_activity: Instant,
    /// Broadcast cancellation channel so blocked `injector.inject()` futures abort immediately
    /// when a session is closed, replaced, or DNS is reconfigured.
    close_tx: watch::Sender<bool>,
    /// Single-consumer permit-retaining notifications (MUST use `notify_one()` so wakeups
    /// occurring between predicate checks and `.notified().await` are never lost).
    rx_notify: Arc<Notify>,
    tx_notify: Arc<Notify>,
}

impl TcpSession {
    fn recv_window(&self) -> u16 {
        MAX_RX_BUF
            .saturating_sub(self.rx_buf.len())
            .min(u16::MAX as usize) as u16
    }

    fn current_server_seq(&self) -> u32 {
        self.tx_unacked_seq
            .wrapping_add(self.tx_sent_len as u32)
            .wrapping_add(u32::from(self.tx_fin_sent))
    }

    /// True only if `rx_buf` contains at least one COMPLETE length-prefixed DNS frame (not an
    /// abandoned partial prefix/fragment).
    fn has_complete_query(&self) -> bool {
        if self.rx_buf.len() < 2 {
            return false;
        }
        let msg_len = u16::from_be_bytes([self.rx_buf[0], self.rx_buf[1]]) as usize;
        msg_len > 0 && msg_len <= MAX_TCP_QUERY_BYTES && self.rx_buf.len() >= 2 + msg_len
    }

    /// Active work that must NOT be discarded by idle expiration: an executing upstream query,
    /// a complete queued query, buffered/unacked response bytes, or a pending/unacked FIN.
    /// Partial/abandoned incomplete receive frames are intentionally excluded so they expire cleanly.
    fn has_active_work(&self) -> bool {
        self.active_query
            || self.has_complete_query()
            || !self.tx_buf.is_empty()
            || self.tx_fin_queued
            || (self.tx_fin_sent && !self.tx_fin_acked)
    }

    fn mark_closed(&mut self) {
        self.closed = true;
        self.close_tx.send_replace(true);
        self.rx_notify.notify_one();
        self.tx_notify.notify_one();
    }

    fn handle_ack(&mut self, ack: u32) -> bool {
        let outstanding = self.tx_sent_len + usize::from(self.tx_fin_sent && !self.tx_fin_acked);
        if outstanding == 0 {
            return false;
        }
        let delta = ack.wrapping_sub(self.tx_unacked_seq) as usize;
        if delta == 0 || delta > outstanding {
            return false;
        }
        let data_acked = delta.min(self.tx_sent_len);
        if data_acked > 0 {
            self.tx_buf.drain(..data_acked);
            self.tx_sent_len -= data_acked;
            self.tx_unacked_seq = self.tx_unacked_seq.wrapping_add(data_acked as u32);
        }
        if delta > data_acked && self.tx_fin_sent && !self.tx_fin_acked {
            self.tx_fin_acked = true;
            self.tx_unacked_seq = self.tx_unacked_seq.wrapping_add(1);
        }
        true
    }
}

#[derive(Default)]
pub(super) struct TcpDnsState {
    sessions: HashMap<Endpoint, Arc<Mutex<TcpSession>>>,
    isn_counter: AtomicU32,
}

impl TcpDnsState {
    fn next_isn(&self, client: Endpoint) -> u32 {
        let base = self.isn_counter.fetch_add(0x0001_0001, Ordering::Relaxed);
        base.wrapping_add(u32::from(client.port) << 16)
            .wrapping_add(u32::from_be_bytes(client.ip.octets()))
            .max(1)
    }

    fn prune(&mut self, now: Instant) {
        self.sessions.retain(|_, s| {
            let mut guard = s.lock().unwrap_or_else(|e| e.into_inner());
            let alive = !guard.closed
                && (guard.has_active_work()
                    || now.saturating_duration_since(guard.last_activity) < TCP_SESSION_TTL);
            if !alive {
                guard.mark_closed();
            }
            alive
        });
    }

    pub(super) fn clear(&mut self) {
        for (_, s) in self.sessions.drain() {
            let mut guard = s.lock().unwrap_or_else(|e| e.into_inner());
            guard.mark_closed();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn intercept_tcp(
    packet: &[u8],
    injector: &TunInjector,
    names: &Arc<RwLock<HashMap<String, Ipv4Addr>>>,
    config: &watch::Sender<Option<Arc<[SocketAddr]>>>,
    permits: &Arc<Semaphore>,
    mtu: &Arc<AtomicU16>,
    tcp_state: &Arc<Mutex<TcpDnsState>>,
) -> InterceptOutcome {
    use InterceptOutcome::*;
    let Some(seg) = TcpSegment::parse(packet, DNS_IP) else {
        return PassThrough;
    };
    let changes = config.subscribe();
    let Some(servers) = changes.borrow().clone() else {
        return PassThrough;
    };
    let now = Instant::now();
    let current_mtu = mtu.load(Ordering::Acquire);
    let local_mss = current_mtu.saturating_sub(40).max(DEFAULT_IPV4_MSS);

    // Handle RST immediately
    if seg.flags & TCP_RST != 0 {
        let removed = {
            let mut st = tcp_state.lock().unwrap_or_else(|e| e.into_inner());
            st.sessions.remove(&seg.client)
        };
        if let Some(s) = removed {
            let mut guard = s.lock().unwrap_or_else(|e| e.into_inner());
            guard.mark_closed();
        }
        return Consumed;
    }

    // Handle SYN (new connection)
    if seg.flags & TCP_SYN != 0 && seg.flags & TCP_ACK == 0 {
        let peer_mss = seg.mss.unwrap_or(DEFAULT_IPV4_MSS).max(MIN_TX_MSS);
        let tx_mss = local_mss.min(peer_mss);
        let (isn, client_next, session, close_rx) = {
            let mut st = tcp_state.lock().unwrap_or_else(|e| e.into_inner());
            st.prune(now);
            if st.sessions.len() >= MAX_TCP_SESSIONS && !st.sessions.contains_key(&seg.client) {
                return Reply(DNS.send_tcp(
                    seg.client,
                    0,
                    seg.seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    0,
                    None,
                    &[],
                ));
            }
            if let Some(old) = st.sessions.remove(&seg.client) {
                let mut g = old.lock().unwrap_or_else(|e| e.into_inner());
                g.mark_closed();
            }
            let isn = st.next_isn(seg.client);
            let client_next = seg.seq.wrapping_add(1);
            let (close_tx, close_rx) = watch::channel(false);
            let session = Arc::new(Mutex::new(TcpSession {
                client: seg.client,
                mss: tx_mss,
                client_next_seq: client_next,
                client_fin_received: false,
                peer_window: seg.window,
                rx_buf: Vec::with_capacity(256),
                active_query: false,
                tx_unacked_seq: isn.wrapping_add(1),
                tx_buf: VecDeque::new(),
                tx_sent_len: 0,
                tx_fin_queued: false,
                tx_fin_sent: false,
                tx_fin_acked: false,
                closed: false,
                last_activity: now,
                close_tx,
                rx_notify: Arc::new(Notify::new()),
                tx_notify: Arc::new(Notify::new()),
            }));
            st.sessions.insert(seg.client, Arc::clone(&session));
            (isn, client_next, session, close_rx)
        };

        spawn_session_tasks(
            session,
            close_rx,
            injector.clone(),
            Arc::clone(names),
            servers,
            changes,
            Arc::clone(permits),
            Arc::clone(tcp_state),
        );

        return Reply(DNS.send_tcp(
            seg.client,
            isn,
            client_next,
            TCP_SYN | TCP_ACK,
            MAX_RX_BUF as u16,
            Some(local_mss),
            &[],
        ));
    }

    // Existing session packet
    let session = {
        let mut st = tcp_state.lock().unwrap_or_else(|e| e.into_inner());
        st.prune(now);
        st.sessions.get(&seg.client).cloned()
    };
    let Some(session) = session else {
        return Reply(DNS.send_tcp(
            seg.client,
            seg.ack,
            seg.seq.wrapping_add(seg.payload.len() as u32),
            TCP_RST | TCP_ACK,
            0,
            None,
            &[],
        ));
    };

    let mut ack_pkt = None;
    let mut remove_session = false;

    {
        let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
        if sess.closed {
            return Consumed;
        }
        sess.last_activity = now;

        let prev_win = sess.peer_window;
        sess.peer_window = seg.window;
        if seg.window > prev_win && sess.tx_sent_len < sess.tx_buf.len() {
            sess.tx_notify.notify_one();
        }

        // 1. Process incoming ACK advancing our reliable TX buffer and unblocking RX worker if
        //    tx_buf drops below high-water mark.
        if seg.flags & TCP_ACK != 0 && sess.handle_ack(seg.ack) {
            sess.tx_notify.notify_one();
            if sess.tx_buf.len() < MAX_TX_BUF {
                sess.rx_notify.notify_one();
            }
            if sess.tx_fin_acked {
                sess.mark_closed();
                remove_session = true;
            }
        }

        // 2. Accept in-order payload strictly bounded by available receive window (never ACK
        //    unaccepted bytes).
        let mut advanced = false;
        let mut accepted_all_payload = true;
        if !seg.payload.is_empty() && !sess.client_fin_received {
            let expected = sess.client_next_seq;
            let diff = expected.wrapping_sub(seg.seq) as i32;
            if diff >= 0 {
                let skip = diff as usize;
                if skip < seg.payload.len() {
                    let fresh = &seg.payload[skip..];
                    let avail = MAX_RX_BUF.saturating_sub(sess.rx_buf.len());
                    let take = fresh.len().min(avail);
                    if take < fresh.len() {
                        accepted_all_payload = false;
                    }
                    if take > 0 {
                        sess.rx_buf.extend_from_slice(&fresh[..take]);
                        sess.client_next_seq = expected.wrapping_add(take as u32);
                        advanced = true;
                        sess.rx_notify.notify_one();
                    }
                }
            } else {
                accepted_all_payload = false;
            }
        }

        // 3. Process client FIN only if all preceding bytes were accepted in order.
        if !sess.client_fin_received
            && accepted_all_payload
            && seg.flags & TCP_FIN != 0
            && seg.seq.wrapping_add(seg.payload.len() as u32) == sess.client_next_seq
        {
            sess.client_fin_received = true;
            sess.client_next_seq = sess.client_next_seq.wrapping_add(1);
            advanced = true;
            sess.rx_notify.notify_one();
        }

        if advanced {
            ack_pkt = Some(DNS.send_tcp(
                seg.client,
                sess.current_server_seq(),
                sess.client_next_seq,
                TCP_ACK,
                sess.recv_window(),
                None,
                &[],
            ));
        }
    }

    if remove_session {
        remove_session_entry(&session, tcp_state);
    }

    if let Some(pkt) = ack_pkt {
        Reply(pkt)
    } else {
        Consumed
    }
}

async fn inject_cancellable(
    injector: &TunInjector,
    pkt: bytes::Bytes,
    close_rx: &mut watch::Receiver<bool>,
    changes: &mut watch::Receiver<Option<Arc<[SocketAddr]>>>,
) -> bool {
    if *close_rx.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = close_rx.wait_for(|&closed| closed) => false,
        _ = changes.changed() => false,
        res = timeout(INJECT_TIMEOUT, injector.inject(pkt)) => matches!(res, Ok(Ok(()))),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_session_tasks(
    session: Arc<Mutex<TcpSession>>,
    mut close_rx: watch::Receiver<bool>,
    injector: TunInjector,
    names: Arc<RwLock<HashMap<String, Ipv4Addr>>>,
    servers: Arc<[SocketAddr]>,
    mut changes: watch::Receiver<Option<Arc<[SocketAddr]>>>,
    permits: Arc<Semaphore>,
    tcp_state: Arc<Mutex<TcpDnsState>>,
) {
    let worker_session = Arc::clone(&session);
    let mut worker_changes = changes.clone();
    let mut worker_close_rx = close_rx.clone();
    let worker_injector = injector.clone();
    let worker_tcp_state = Arc::clone(&tcp_state);

    // 1. Ordered query worker: drains complete length-prefixed DNS queries from `rx_buf`
    //    in FIFO order, suspending consumption whenever `tx_buf` reaches `MAX_TX_BUF`.
    tokio::spawn(async move {
        let rx_notify = {
            let sess = worker_session.lock().unwrap_or_else(|e| e.into_inner());
            Arc::clone(&sess.rx_notify)
        };
        loop {
            enum NextRx {
                Query(Vec<u8>),
                FinClean,
                Reset(bytes::Bytes),
                Wait,
                Stop,
            }
            let next = {
                let mut sess = worker_session.lock().unwrap_or_else(|e| e.into_inner());
                if sess.closed {
                    NextRx::Stop
                } else if sess.tx_buf.len() >= MAX_TX_BUF {
                    NextRx::Wait
                } else if sess.rx_buf.len() >= 2 {
                    let msg_len = u16::from_be_bytes([sess.rx_buf[0], sess.rx_buf[1]]) as usize;
                    if msg_len == 0 || msg_len > MAX_TCP_QUERY_BYTES {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.current_server_seq(),
                            sess.client_next_seq,
                            TCP_RST | TCP_ACK,
                            0,
                            None,
                            &[],
                        );
                        sess.mark_closed();
                        NextRx::Reset(pkt)
                    } else if sess.rx_buf.len() >= 2 + msg_len {
                        let query = sess.rx_buf[2..2 + msg_len].to_vec();
                        sess.rx_buf.drain(..2 + msg_len);
                        sess.active_query = true;
                        sess.last_activity = Instant::now();
                        NextRx::Query(query)
                    } else if sess.client_fin_received {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.current_server_seq(),
                            sess.client_next_seq,
                            TCP_RST | TCP_ACK,
                            0,
                            None,
                            &[],
                        );
                        sess.mark_closed();
                        NextRx::Reset(pkt)
                    } else {
                        NextRx::Wait
                    }
                } else if sess.client_fin_received {
                    if !sess.rx_buf.is_empty() {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.current_server_seq(),
                            sess.client_next_seq,
                            TCP_RST | TCP_ACK,
                            0,
                            None,
                            &[],
                        );
                        sess.mark_closed();
                        NextRx::Reset(pkt)
                    } else {
                        sess.tx_fin_queued = true;
                        sess.tx_notify.notify_one();
                        NextRx::FinClean
                    }
                } else {
                    NextRx::Wait
                }
            };

            let query = match next {
                NextRx::Stop | NextRx::FinClean => return,
                NextRx::Reset(pkt) => {
                    remove_session_entry(&worker_session, &worker_tcp_state);
                    let _ = worker_injector.try_inject(pkt);
                    return;
                }
                NextRx::Wait => {
                    tokio::select! {
                        biased;
                        _ = worker_close_rx.wait_for(|&c| c) => return,
                        _ = worker_changes.changed() => {
                            close_session(&worker_session, &worker_tcp_state);
                            return;
                        }
                        _ = rx_notify.notified() => continue,
                    }
                }
                NextRx::Query(q) => q,
            };

            let Some(question) = Question::parse(&query) else {
                let rst = {
                    let mut sess = worker_session.lock().unwrap_or_else(|e| e.into_inner());
                    sess.active_query = false;
                    let pkt = DNS.send_tcp(
                        sess.client,
                        sess.current_server_seq(),
                        sess.client_next_seq,
                        TCP_RST | TCP_ACK,
                        0,
                        None,
                        &[],
                    );
                    sess.mark_closed();
                    pkt
                };
                remove_session_entry(&worker_session, &worker_tcp_state);
                let _ = worker_injector.try_inject(rst);
                return;
            };

            let response = if let Some(label) = question.mesh_label {
                let ip = std::str::from_utf8(label).ok().and_then(|name| {
                    names
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&name.to_ascii_lowercase())
                        .copied()
                });
                let flags = if ip.is_some() { 0x0400 } else { 0x0403 };
                question.answer(flags, ip)
            } else if servers.is_empty() {
                question.answer(2, None)
            } else {
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let res = tokio::select! {
                            biased;
                            _ = worker_close_rx.wait_for(|&c| c) => {
                                drop(permit);
                                return;
                            }
                            _ = worker_changes.changed() => {
                                drop(permit);
                                close_session(&worker_session, &worker_tcp_state);
                                return;
                            }
                            r = forward_tcp(&query, &servers) => r,
                        };
                        drop(permit);
                        res
                    }
                    Err(_) => question.answer(2, None),
                }
            };

            let len_u16 = u16::try_from(response.len()).ok();
            let should_stop = {
                let mut sess = worker_session.lock().unwrap_or_else(|e| e.into_inner());
                sess.active_query = false;
                sess.last_activity = Instant::now();
                if sess.closed {
                    true
                } else {
                    if let Some(l) = len_u16 {
                        sess.tx_buf.extend(l.to_be_bytes());
                        sess.tx_buf.extend(response);
                        sess.tx_notify.notify_one();
                    }
                    false
                }
            };
            if should_stop {
                return;
            }
        }
    });

    // 2. Reliable TX pump task: cancellable async backpressure-aware injection, peer receive window
    //    and peer MSS enforcement, ACK-progress-driven retransmission, and atomic idle expiration.
    tokio::spawn(async move {
        let (tx_notify, mut last_ack_seq) = {
            let sess = session.lock().unwrap_or_else(|e| e.into_inner());
            (Arc::clone(&sess.tx_notify), sess.tx_unacked_seq)
        };
        let mut retries: u8 = 0;
        let mut rtx_deadline: Option<Instant> = None;

        loop {
            // Drain unsent segments strictly within `peer_window` and `sess.mss`.
            loop {
                let next_seg = {
                    let sess = session.lock().unwrap_or_else(|e| e.into_inner());
                    if sess.closed {
                        None
                    } else {
                        let win_limit = sess.tx_buf.len().min(usize::from(sess.peer_window));
                        if sess.tx_sent_len < win_limit {
                            let chunk_size = usize::from(sess.mss).max(usize::from(MIN_TX_MSS));
                            let end = (sess.tx_sent_len + chunk_size).min(win_limit);
                            let chunk: Vec<u8> = sess
                                .tx_buf
                                .iter()
                                .skip(sess.tx_sent_len)
                                .take(end - sess.tx_sent_len)
                                .copied()
                                .collect();
                            let send_fin = sess.tx_fin_queued
                                && !sess.tx_fin_sent
                                && end == sess.tx_buf.len();
                            let flags = TCP_ACK | TCP_PSH | if send_fin { TCP_FIN } else { 0 };
                            let seq = sess.tx_unacked_seq.wrapping_add(sess.tx_sent_len as u32);
                            let pkt = DNS.send_tcp(
                                sess.client,
                                seq,
                                sess.client_next_seq,
                                flags,
                                sess.recv_window(),
                                None,
                                &chunk,
                            );
                            Some((pkt, chunk.len(), send_fin))
                        } else if sess.tx_fin_queued
                            && !sess.tx_fin_sent
                            && sess.tx_sent_len == sess.tx_buf.len()
                        {
                            let seq = sess.tx_unacked_seq.wrapping_add(sess.tx_sent_len as u32);
                            let pkt = DNS.send_tcp(
                                sess.client,
                                seq,
                                sess.client_next_seq,
                                TCP_ACK | TCP_FIN,
                                sess.recv_window(),
                                None,
                                &[],
                            );
                            Some((pkt, 0usize, true))
                        } else {
                            None
                        }
                    }
                };
                let Some((pkt, sent_bytes, sent_fin)) = next_seg else {
                    break;
                };
                if !inject_cancellable(&injector, pkt, &mut close_rx, &mut changes).await {
                    close_session(&session, &tcp_state);
                    return;
                }
                let closed = {
                    let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
                    if sess.closed {
                        true
                    } else {
                        sess.tx_sent_len = (sess.tx_sent_len + sent_bytes).min(sess.tx_buf.len());
                        if sent_fin {
                            sess.tx_fin_sent = true;
                        }
                        sess.last_activity = Instant::now();
                        false
                    }
                };
                if closed {
                    remove_session_entry(&session, &tcp_state);
                    return;
                }
            }

            // Atomically inspect state AND expire/close inside the SAME mutex critical section so
            // no inbound packet can accept a query between checking expiration and marking closed.
            let now = Instant::now();
            enum PumpWait {
                Expired,
                Continue {
                    has_unacked: bool,
                    stalled_zero_win: bool,
                    has_work: bool,
                    unacked_seq: u32,
                    idle_rem: Duration,
                },
            }
            let state_check = {
                let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
                if sess.closed {
                    PumpWait::Expired
                } else {
                    let has_unacked =
                        sess.tx_sent_len > 0 || (sess.tx_fin_sent && !sess.tx_fin_acked);
                    let stalled_zero_win =
                        !has_unacked && !sess.tx_buf.is_empty() && sess.peer_window == 0;
                    let has_work = sess.has_active_work();
                    let elapsed = now.saturating_duration_since(sess.last_activity);
                    let idle_rem = TCP_SESSION_TTL.saturating_sub(elapsed);
                    if !has_unacked && !stalled_zero_win && !has_work && idle_rem.is_zero() {
                        sess.mark_closed();
                        PumpWait::Expired
                    } else {
                        PumpWait::Continue {
                            has_unacked,
                            stalled_zero_win,
                            has_work,
                            unacked_seq: sess.tx_unacked_seq,
                            idle_rem,
                        }
                    }
                }
            };
            let PumpWait::Continue {
                has_unacked,
                stalled_zero_win,
                has_work,
                unacked_seq,
                idle_rem,
            } = state_check
            else {
                remove_session_entry(&session, &tcp_state);
                return;
            };

            if unacked_seq != last_ack_seq {
                last_ack_seq = unacked_seq;
                retries = 0;
                rtx_deadline = (has_unacked || stalled_zero_win).then(|| now + RETRANSMIT_TIMEOUT);
            } else if has_unacked || stalled_zero_win {
                rtx_deadline.get_or_insert(now + RETRANSMIT_TIMEOUT);
            } else {
                retries = 0;
                rtx_deadline = None;
            }

            let wait_dur = if let Some(deadline) = rtx_deadline {
                deadline.saturating_duration_since(now)
            } else if has_work {
                Duration::from_secs(1)
            } else {
                idle_rem
            };

            let woke = tokio::select! {
                biased;
                _ = close_rx.wait_for(|&c| c) => {
                    remove_session_entry(&session, &tcp_state);
                    return;
                }
                _ = changes.changed() => {
                    close_session(&session, &tcp_state);
                    return;
                }
                _ = tx_notify.notified() => true,
                _ = tokio::time::sleep(wait_dur) => false,
            };

            let now = Instant::now();
            let rtx_due = rtx_deadline.is_some_and(|d| now >= d);
            if !woke && !rtx_due {
                // Atomic expiration check + transition under the same mutex critical section!
                let expired = {
                    let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
                    if sess.closed {
                        true
                    } else if !sess.has_active_work()
                        && now.saturating_duration_since(sess.last_activity) >= TCP_SESSION_TTL
                    {
                        sess.mark_closed();
                        true
                    } else {
                        false
                    }
                };
                if expired {
                    remove_session_entry(&session, &tcp_state);
                    return;
                }
                continue;
            }

            if rtx_due {
                enum RtxAction {
                    None,
                    CloseOnly,
                    SendAndContinue(bytes::Bytes),
                    SendRstAndClose(bytes::Bytes),
                }
                let action = {
                    let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
                    if sess.closed {
                        RtxAction::CloseOnly
                    } else if sess.tx_unacked_seq != last_ack_seq {
                        RtxAction::None
                    } else if retries >= MAX_RETRIES {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.current_server_seq(),
                            sess.client_next_seq,
                            TCP_RST | TCP_ACK,
                            0,
                            None,
                            &[],
                        );
                        sess.mark_closed();
                        RtxAction::SendRstAndClose(pkt)
                    } else if sess.tx_sent_len > 0 {
                        let chunk_size = usize::from(sess.mss).max(usize::from(MIN_TX_MSS));
                        let win_cap = usize::from(sess.peer_window).max(1);
                        let end = chunk_size.min(sess.tx_sent_len).min(win_cap);
                        let chunk: Vec<u8> = sess.tx_buf.iter().take(end).copied().collect();
                        let send_fin =
                            sess.tx_fin_sent && !sess.tx_fin_acked && end == sess.tx_buf.len();
                        let flags = TCP_ACK | TCP_PSH | if send_fin { TCP_FIN } else { 0 };
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.tx_unacked_seq,
                            sess.client_next_seq,
                            flags,
                            sess.recv_window(),
                            None,
                            &chunk,
                        );
                        RtxAction::SendAndContinue(pkt)
                    } else if sess.tx_fin_sent && !sess.tx_fin_acked {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.tx_unacked_seq,
                            sess.client_next_seq,
                            TCP_ACK | TCP_FIN,
                            sess.recv_window(),
                            None,
                            &[],
                        );
                        RtxAction::SendAndContinue(pkt)
                    } else if !sess.tx_buf.is_empty() && sess.peer_window == 0 {
                        let pkt = DNS.send_tcp(
                            sess.client,
                            sess.current_server_seq(),
                            sess.client_next_seq,
                            TCP_ACK,
                            sess.recv_window(),
                            None,
                            &[],
                        );
                        RtxAction::SendAndContinue(pkt)
                    } else {
                        RtxAction::None
                    }
                };
                match action {
                    RtxAction::None => {
                        rtx_deadline = None;
                    }
                    RtxAction::CloseOnly => {
                        remove_session_entry(&session, &tcp_state);
                        return;
                    }
                    RtxAction::SendRstAndClose(pkt) => {
                        remove_session_entry(&session, &tcp_state);
                        let _ = injector.try_inject(pkt);
                        return;
                    }
                    RtxAction::SendAndContinue(pkt) => {
                        if !inject_cancellable(&injector, pkt, &mut close_rx, &mut changes).await {
                            close_session(&session, &tcp_state);
                            return;
                        }
                        retries = retries.saturating_add(1);
                        rtx_deadline = Some(Instant::now() + RETRANSMIT_TIMEOUT);
                    }
                }
            }
        }
    });
}

fn remove_session_entry(session: &Arc<Mutex<TcpSession>>, tcp_state: &Arc<Mutex<TcpDnsState>>) {
    let client = session.lock().unwrap_or_else(|e| e.into_inner()).client;
    let mut st = tcp_state.lock().unwrap_or_else(|e| e.into_inner());
    if st
        .sessions
        .get(&client)
        .is_some_and(|cur| Arc::ptr_eq(cur, session))
    {
        st.sessions.remove(&client);
    }
}

fn close_session(session: &Arc<Mutex<TcpSession>>, tcp_state: &Arc<Mutex<TcpDnsState>>) {
    let client = {
        let mut sess = session.lock().unwrap_or_else(|e| e.into_inner());
        sess.mark_closed();
        sess.client
    };
    let mut st = tcp_state.lock().unwrap_or_else(|e| e.into_inner());
    if st
        .sessions
        .get(&client)
        .is_some_and(|cur| Arc::ptr_eq(cur, session))
    {
        st.sessions.remove(&client);
    }
}

async fn forward_tcp(raw: &[u8], servers: &[SocketAddr]) -> Vec<u8> {
    let Some(q) = Question::parse(raw) else {
        return Vec::new();
    };
    let Ok(qlen) = u16::try_from(raw.len()) else {
        return q.answer(2, None);
    };
    let overall_deadline = tokio::time::Instant::now() + FORWARD_TOTAL_TIMEOUT;
    for &server in servers {
        let remaining = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let step_timeout = remaining.min(FORWARD_PER_SERVER_TIMEOUT);
        let exchange = async {
            let mut stream = TcpStream::connect(server).await?;
            let _ = stream.set_nodelay(true);
            stream.write_all(&qlen.to_be_bytes()).await?;
            stream.write_all(raw).await?;
            stream.flush().await?;
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await?;
            let resp_len = usize::from(u16::from_be_bytes(len_buf));
            if resp_len < 12 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "short DNS TCP reply",
                ));
            }
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            if !q.accepts(&resp) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "mismatched DNS TCP reply",
                ));
            }
            Ok::<_, std::io::Error>(resp)
        };
        if let Ok(Ok(resp)) = timeout(step_timeout, exchange).await {
            if resp[3] & 15 == 2 {
                continue;
            }
            return resp;
        }
    }
    q.answer(2, None)
}
