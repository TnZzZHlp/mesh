use super::*;
use mesh_protocol::{CAP_TCP_DATA_LANE, CAP_TCP_MULTI_LANE};
use mesh_transport::tcp::TcpDial;
use tokio::sync::oneshot;

const EXTRA: usize = 3;
const SLOT_SHIFT: u32 = 7;

struct Lane {
    sender: PathSender,
    token: u64,
    _stop: oneshot::Sender<()>,
}

pub(super) struct Lanes {
    dial: Option<TcpDial>,
    nonce: u64,
    slots: [Option<Lane>; EXTRA],
    gates: [watch::Sender<u64>; EXTRA],
    fast_rx: Option<Instant>,
    fast_tx: Option<Instant>,
    retry: Option<Instant>,
    outgoing: u64,
    delivered: bool,
}

impl Lanes {
    pub(super) fn remove(&mut self, lane: usize) {
        self.slots[lane - 1] = None;
    }
    pub(super) fn new(dial: Option<TcpDial>, local: u64, remote: u64) -> Self {
        Self {
            nonce: if dial.is_some() { remote } else { local },
            dial,
            slots: Default::default(),
            gates: std::array::from_fn(|_| watch::channel(0).0),
            fast_rx: None,
            fast_tx: None,
            retry: None,
            outgoing: 0,
            delivered: false,
        }
    }

    pub(super) fn observe_rx(&mut self, bytes: u64, us: u64) {
        self.delivered |= bytes != 0;
        if us >= 10_000 && bytes > us.saturating_mul(63) {
            self.fast_rx = Some(Instant::now());
        }
    }

    pub(super) fn observe_tx(&mut self, bytes: u64, us: u64) {
        self.delivered |= bytes != 0;
        if us >= 10_000 && bytes > us.saturating_mul(63) {
            self.fast_tx = Some(Instant::now());
        }
    }

    pub(super) fn set_inner_mtu(&self, mtu: u16) {
        for lane in self.slots.iter().flatten() {
            if let PathSender::Tcp(sender) = &lane.sender {
                sender.set_max_inner_mtu(mtu);
            }
        }
    }

    pub(super) fn set_fast_mode(&self, fast: bool) {
        for lane in self.slots.iter().flatten() {
            if let PathSender::Tcp(sender) = &lane.sender {
                sender.set_fast_mode(fast);
            }
        }
    }

    pub(super) fn bulk_flow(&mut self, id: u32) {
        self.outgoing |= 1 << (id % 64);
    }

    pub(super) fn fast_tx(&self, now: Instant) -> bool {
        self.fast_tx
            .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(280))
    }

    pub(super) fn fast(&self, now: Instant) -> bool {
        self.fast_tx(now)
            || self
                .fast_rx
                .is_some_and(|at| now.saturating_duration_since(at) < Duration::from_millis(280))
    }

    fn active(&self) -> bool {
        self.slots.iter().any(Option::is_some)
    }

    pub(super) fn congested(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|lane| lane.sender.is_congested())
    }

    pub(super) fn tick(&mut self, sess: &Arc<PeerSession>, id: u64, now: Instant, incoming: u64) {
        let outgoing = std::mem::take(&mut self.outgoing);
        let Some(dial) = &self.dial else { return };
        let delivered = std::mem::take(&mut self.delivered);
        if self.fast_rx.is_none() && self.fast_tx.is_none() {
            return;
        }
        if !self.fast(now) {
            if self.active() && (delivered || outgoing != 0 || self.slots.iter().flatten().any(|lane| {
                matches!(&lane.sender, PathSender::Tcp(t) if t.queued_bytes(true) != 0)
            })) {
                return;
            }
            self.slots = Default::default();
            self.fast_rx = None;
            self.fast_tx = None;
            self.retry = None;
            return;
        }
        if incoming.count_ones() < 2 && outgoing.count_ones() < 2 && !self.active() {
            return;
        }
        if self.retry.is_some_and(|at| now < at) {
            return;
        }
        self.retry = Some(now + Duration::from_secs(3));
        for (slot, lane) in self.slots.iter().enumerate() {
            if lane.is_some() {
                continue;
            }
            let sess = sess.clone();
            let dial = dial.clone();
            let nonce = self.nonce;
            tokio::spawn(async move {
                let result = tokio::time::timeout(
                    Duration::from_secs(2),
                    sess.open_lane(id, dial, nonce, slot),
                )
                .await;
                if !matches!(result, Ok(Ok(()))) {
                    debug!(id, slot, ?result, "TCP data lane unavailable");
                }
            });
        }
    }
}

impl PathIo {
    pub(super) fn set_fast_mode(&self, fast: bool) {
        if let PathSender::Tcp(t) = &self.sender {
            t.set_fast_mode(fast);
        }
        if let Some(lanes) = &self.lanes {
            lanes.set_fast_mode(fast);
        }
    }

    pub(super) fn route(&self, packet: &Prepared<'_>) -> (usize, &PathSender) {
        match packet {
            Prepared::Ip(h, _, _) => self.lane(h.flow_id),
            _ => (0, &self.sender),
        }
    }

    pub(super) fn lane(&self, flow: u32) -> (usize, &PathSender) {
        let index = flow as usize % (EXTRA + 1);
        if index != 0
            && let Some(lanes) = &self.lanes
            && let Some(lane) = &lanes.slots[index - 1]
        {
            return (index, &lane.sender);
        }
        (0, &self.sender)
    }

    pub(super) fn extra_queue(&self, inflight: Option<bool>) -> usize {
        let Some(lanes) = &self.lanes else { return 0 };
        lanes
            .slots
            .iter()
            .flatten()
            .map(|l| match &l.sender {
                PathSender::Tcp(t) => match inflight {
                    Some(full) => t.queued_bytes(full),
                    None => t.buffered_bytes(),
                },
                _ => unreachable!(),
            })
            .sum()
    }
}

pub(super) fn marker(frame: &[u8]) -> Option<(usize, u64)> {
    if frame.len() != 10
        || frame[0] != mesh_protocol::FrameKind::Data as u8
        || frame[1] as usize >= EXTRA
    {
        return None;
    }
    Some((
        frame[1] as usize,
        u64::from_be_bytes(frame[2..].try_into().unwrap()),
    ))
}

fn invalid() -> TransportError {
    TransportError::Closed("stale or invalid TCP data lane".into())
}

impl PeerSession {
    async fn open_lane(
        self: &Arc<Self>,
        id: u64,
        dial: TcpDial,
        nonce: u64,
        slot: usize,
    ) -> Result<(), TransportError> {
        let mtu = self.tx.lock().unwrap().inner_mtu;
        let mut conn = dial.connect(self.peer_node_id, mtu).await?;
        let mut hello = self.build_peer_hello(mtu);
        hello.conn_nonce = nonce;
        hello.capabilities |= mesh_protocol::gso::CAP_TCP_GSO
            | mesh_protocol::gso::CAP_TCP_GSO_V6
            | CAP_TCP_MULTI_LANE
            | CAP_TCP_DATA_LANE
            | ((slot as u32) << SLOT_SHIFT);
        conn.send_control(&ControlMessage::PeerHello(hello)).await?;
        let ControlMessage::PeerHello(remote) = conn.recv_control().await? else {
            return Err(invalid());
        };
        if remote.capabilities & CAP_TCP_MULTI_LANE == 0
            || remote.capabilities & mesh_protocol::gso::CAP_TCP_GSO == 0
            || remote.max_recv_payload != mtu
            || !self.lane_peer(&remote)
        {
            return Err(invalid());
        }
        if !matches!(
            conn.recv_control().await?,
            ControlMessage::PeerHelloAck { accepted: true, .. }
        ) {
            return Err(invalid());
        }
        self.install_lane(id, slot, remote.conn_nonce, conn)
    }

    fn lane_peer(&self, h: &PeerHello) -> bool {
        h.node_id == self.peer_node_id
            && h.network_uuid == self.network_uuid
            && h.root_fingerprint == self.root_fingerprint
            && self.tx.lock().unwrap().peer_boot_epoch == Some(h.boot_epoch)
    }

    pub(super) async fn accept_lane(
        self: &Arc<Self>,
        conn: TcpPeerConn,
        h: &PeerHello,
        token: u64,
        ip: std::net::IpAddr,
    ) -> Result<u64, TransportError> {
        let slot = ((h.capabilities >> SLOT_SHIFT) & 3) as usize;
        if slot >= EXTRA || h.capabilities & CAP_TCP_MULTI_LANE == 0 || !self.lane_peer(h) {
            return Err(invalid());
        }
        let id = {
            let st = self.tx.lock().unwrap();
            st.path_stats
                .iter()
                .zip(&st.path_senders)
                .find(|(p, io)| {
                    p.identity.remote_addr.ip() == ip
                        && io.lanes.as_ref().is_some_and(|l| {
                            l.dial.is_none() && l.nonce == h.conn_nonce && l.slots[slot].is_none()
                        })
                })
                .map(|(p, _)| p.path_id)
                .ok_or_else(invalid)?
        };
        conn.send_control(&ControlMessage::PeerHelloAck {
            accepted: true,
            reason: None,
        })
        .await?;
        self.install_lane(id, slot, token, conn)?;
        Ok(id)
    }

    fn install_lane(
        self: &Arc<Self>,
        id: u64,
        slot: usize,
        token: u64,
        conn: TcpPeerConn,
    ) -> Result<(), TransportError> {
        let (sender, mut receiver) = conn.split();
        let (stop, mut stopped) = oneshot::channel();
        let (mut gate, rx, tcp_gso_rx) = {
            let mut st = self.tx.lock().unwrap();
            let i = st
                .path_stats
                .iter()
                .position(|p| p.path_id == id && p.state != PathState::Down)
                .ok_or_else(invalid)?;
            let cur_mtu = st.inner_mtu;
            let io = &mut st.path_senders[i];
            let lanes = io.lanes.as_mut().ok_or_else(invalid)?;
            if lanes.slots[slot].is_some()
                || (lanes.dial.is_some() && lanes.fast_rx.is_none() && lanes.fast_tx.is_none())
            {
                return Err(invalid());
            }
            let fast_tx = lanes.fast_tx(Instant::now());
            let mut fence = BytesMut::with_capacity(10);
            fence.put_u8(mesh_protocol::FrameKind::Data as u8);
            fence.put_u8(slot as u8);
            fence.put_u64(token);
            io.sender.send_data(fence.freeze())?;
            sender.set_max_inner_mtu(cur_mtu);
            sender.set_fast_mode(fast_tx);
            lanes.slots[slot] = Some(Lane {
                sender: PathSender::Tcp(sender),
                token,
                _stop: stop,
            });
            (
                lanes.gates[slot].subscribe(),
                io.rx.clone(),
                io.tcp_gso_rx.clone(),
            )
        };
        info!(id, slot, "attached encrypted TCP data lane");
        let sess = self.clone();
        tokio::spawn(async move {
            let mut state = RxLoop::new(sess.handlers.subscribe());
            state.tcp_gso = tcp_gso_rx;
            state.secondary = true;
            tokio::select! {
                _ = &mut stopped => return,
                _ = receiver.ctrl_rx.recv() => {},
                _ = async {
                    if !matches!(tokio::time::timeout(Duration::from_secs(3),gate.wait_for(|v| *v == token)).await, Ok(Ok(_))) { return; }
                    while let Some(frames) = receiver.data_rx.recv_batch().await {
                        sess.handle_inbound_batch(id, frames, &mut state, &rx).await;
                    }
                } => {}
            }
            let mut st = sess.tx.lock().unwrap();
            if let Some(i) = st.path_stats.iter().position(|p| p.path_id == id)
                && let Some(lanes) = &mut st.path_senders[i].lanes
                && lanes.slots[slot].as_ref().is_some_and(|l| l.token == token)
            {
                lanes.slots[slot] = None;
            }
        });
        Ok(())
    }

    pub(super) async fn receive_barriers(
        &self,
        id: u64,
        frames: Vec<Bytes>,
        state: &mut RxLoop,
        rx: &PathRxCounters,
    ) {
        for frame in frames {
            if let Some((slot, token)) = marker(&frame) {
                let st = self.tx.lock().unwrap();
                if let Some(i) = st.path_stats.iter().position(|p| p.path_id == id)
                    && let Some(lanes) = &st.path_senders[i].lanes
                {
                    lanes.gates[slot].send_replace(token);
                }
            } else {
                self.handle_inbound_batch(id, [frame], state, rx).await;
            }
        }
    }
}

#[tokio::test]
async fn data_lane_keeps_one_path_and_drains_primary_first() {
    use crate::AddressFamily;
    use mesh_protocol::DeviceIdentity;
    use mesh_transport::{
        ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
        connect_tcp_peer,
    };
    let ca = NetworkCa::generate("lanes").unwrap();
    let a = DeviceIdentity::from_secret_bytes([1; 32]);
    let b = DeviceIdentity::from_secret_bytes([2; 32]);
    let client = build_client_config(&ca.issue_member_cert(&a).unwrap(), ALPN_MESH_DATA).unwrap();
    let server = build_server_config(&ca.issue_member_cert(&b).unwrap(), ALPN_MESH_DATA).unwrap();
    let listener = TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), server, 1120)
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let identity = PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: None,
        remote_addr: addr,
    };
    let (tx, mut rx) = mpsc::channel(4);
    let left = PeerSession::new(
        a.node_id(),
        1,
        b.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1120,
        default_scheduler_config(),
        mpsc::channel(1).0,
    );
    let right = PeerSession::new(
        b.node_id(),
        2,
        a.node_id(),
        [0; 16],
        RootKeyFingerprint([0; 32]),
        1120,
        default_scheduler_config(),
        tx,
    );
    left.enable_tcp_gso();
    right.enable_tcp_gso();
    let (outgoing, (incoming, _)) = tokio::try_join!(
        connect_tcp_peer(addr, b.node_id(), client, 1120),
        listener.accept()
    )
    .unwrap();
    let (id, _) = tokio::try_join!(
        left.attach_tcp_path(outgoing, identity.clone()),
        right.attach_tcp_path(incoming, identity.clone())
    )
    .unwrap();
    let mut packet = [0u8; 40];
    packet[0] = 0x45;
    packet[3] = 40;
    packet[9] = IPPROTO_TCP;
    packet[32] = 0x50;
    left.send_ip_packet(&packet).await.unwrap();
    let (dial, nonce) = {
        let mut st = left.tx.lock().unwrap();
        let lanes = st.path_senders[0].lanes.as_mut().unwrap();
        lanes.observe_tx(1_500_000, 200_000);
        assert!(lanes.fast_tx.is_none());
        lanes.observe_tx(20_000_000, 200_000);
        lanes.retry = Some(Instant::now() + Duration::from_secs(5));
        (lanes.dial.clone().unwrap(), lanes.nonce)
    };
    tokio::try_join!(left.open_lane(id, dial, nonce, 0), async {
        let (conn, _) = listener.accept().await?;
        right.attach_tcp_path(conn, identity).await
    })
    .unwrap();
    assert_eq!(right.active_path_count().await, 1);
    assert_eq!(left.tx.lock().unwrap().path_senders[0].lane(1).0, 1);
    packet[39] = 1;
    left.send_ip_packet(&packet).await.unwrap();
    for seq in 0..2 {
        let (_, payload) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload[39], seq);
    }
    // Verify fast_rx does not enable fast_tx, and set_fast_mode propagates to secondary lanes.
    {
        let mut st = left.tx.lock().unwrap();
        let io = &mut st.path_senders[0];
        let now = Instant::now();
        {
            let lanes = io.lanes.as_mut().unwrap();
            lanes.fast_tx = None;
            lanes.fast_rx = None;
            lanes.observe_rx(20_000_000, 200_000);
            assert!(lanes.fast(now));
            assert!(!lanes.fast_tx(now));
        }
        io.set_fast_mode(false);
        {
            let lanes = io.lanes.as_mut().unwrap();
            lanes.observe_tx(20_000_000, 200_000);
            assert!(lanes.fast_tx(now));
        }
        io.set_fast_mode(true);
        io.set_fast_mode(false);
    }
}
