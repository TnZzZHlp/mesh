use std::collections::HashSet;
use std::sync::Arc;
use std::sync::RwLock;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use tokio::sync::mpsc;
use tracing::trace;
use tracing::{debug, error, info, warn};

use crate::control::peer_manager::{GossipApplyStats, PeerManager, UpdateResult};
use crate::control::session::Session;
use crate::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use crate::nat::is_public_routable_addr;
use crate::proto::gossip::{
    GossipPull, GossipPush, GossipSync, compute_missing_for_remote, compute_pull,
};
use crate::proto::node_record::{NodeId, NodeRecord};
use crate::proto::wire::{
    GossipPullWire, GossipPushWire, GossipSyncWire, NodeRecordWire, WireEndpoint, WireMessage,
};
use crate::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use crate::transport::link_state::LinkEvent;
use crate::transport::quic::QuicEndpoint;
use crate::transport::tcp::{
    HEARTBEAT_INTERVAL, HEARTBEAT_MAX_CONSECUTIVE_LOSSES, HEARTBEAT_TIMEOUT, ReconnectBackoff,
    TcpConnectionState,
};

const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;
const TCP_STABLE_HEARTBEAT_THRESHOLD: u32 = 2;
const QUIC_PROBE_INITIAL_INTERVAL_MS: u64 = 2_000;
const QUIC_PROBE_MAX_INTERVAL_MS: u64 = 30_000;

#[derive(Debug, Clone)]
pub struct GossipConfig {
    pub fanout: usize,
    pub max_push_records: usize,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            fanout: 2,
            max_push_records: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GossipWorker {
    pub peers: Arc<PeerManager>,
    pub sessions: Arc<SessionManager>,
    pub local_record: Arc<RwLock<NodeRecord>>,
    local_signing_key: Arc<SigningKey>,
    config: GossipConfig,
    endpoint: Option<Arc<QuicEndpoint>>,
}

impl GossipWorker {
    pub fn new(
        peers: Arc<PeerManager>,
        sessions: Arc<SessionManager>,
        local_record: NodeRecord,
        local_signing_key: Arc<SigningKey>,
        config: GossipConfig,
    ) -> Self {
        Self {
            peers,
            sessions,
            local_record: Arc::new(RwLock::new(local_record)),
            local_signing_key,
            config,
            endpoint: None,
        }
    }

    pub fn set_endpoint(&mut self, endpoint: Arc<QuicEndpoint>) {
        self.endpoint = Some(endpoint);
    }

    pub fn get_local_record(&self) -> NodeRecord {
        self.local_record.read().unwrap().clone()
    }

    pub fn add_observed_endpoint(&self, addr: std::net::SocketAddr) {
        if !is_public_routable_addr(addr) {
            return;
        }

        let mut record = self.local_record.write().unwrap();
        if !record.has_endpoint(addr) {
            let endpoint = crate::proto::node_record::Endpoint::new_quic(addr);
            record.add_endpoint(endpoint.clone());

            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            record.ts_ms = now_ms.max(record.ts_ms.saturating_add(1));

            if let Err(e) = record.sign(self.local_signing_key.as_ref()) {
                error!(error = %e, %addr, "重签本地节点记录失败，忽略 observed endpoint");
                return;
            }

            let _ = self.peers.upsert_record(record.clone(), now_ms);
            info!(%addr, "从对端观察到新的外部地址，已添加到本地记录");
        }
    }

    pub fn build_sync(&self) -> GossipSync {
        let digests = self.peers.snapshot_digests();
        GossipSync {
            digests,
            push_hint: self.config.max_push_records as u16,
        }
    }

    pub fn build_new_node_push(record: &NodeRecord) -> WireMessage {
        WireMessage::GossipPush(GossipPushWire::from(GossipPush {
            records: vec![record.clone()],
        }))
    }

    pub fn handle_sync(&self, remote_sync: &GossipSync) -> (GossipPull, Vec<NodeId>) {
        let local = self.peers.snapshot_digests();
        let pull = compute_pull(&remote_sync.digests, &local);
        let missing_for_remote = compute_missing_for_remote(&remote_sync.digests, &local);
        (pull, missing_for_remote)
    }

    pub fn build_push_from_pull(&self, pull: &GossipPull) -> GossipPush {
        let want: HashSet<NodeId> = pull.want.iter().copied().collect();
        let records = self
            .peers
            .snapshot_records()
            .into_iter()
            .filter(|record| want.contains(&record.node_id))
            .take(self.config.max_push_records)
            .collect();

        GossipPush { records }
    }

    pub fn build_push_for_missing(&self, missing: &[NodeId]) -> GossipPush {
        let want: HashSet<NodeId> = missing.iter().copied().collect();
        let records = self
            .peers
            .snapshot_records()
            .into_iter()
            .filter(|record| want.contains(&record.node_id))
            .take(self.config.max_push_records)
            .collect();

        GossipPush { records }
    }

    pub fn apply_push(
        &self,
        push: GossipPush,
        now_ms: u64,
        transport_tx: mpsc::Sender<Bytes>,
    ) -> GossipApplyStats {
        let local_node_id = self.local_record.read().unwrap().node_id;
        let mut stats = GossipApplyStats::default();
        for record in push.records {
            if record.node_id == local_node_id {
                stats.ignored += 1;
                continue;
            }
            let res = self.peers.upsert_record(record.clone(), now_ms);
            match res {
                UpdateResult::Inserted => {
                    debug!(
                        node_id = %record.node_id,
                        virtual_ip = %record.virtual_ip,
                        endpoints = ?record.endpoints,
                        epoch = record.epoch,
                        ts_ms = record.ts_ms,
                        "收到新节点记录"
                    );
                    stats.inserted += 1;
                    self.maybe_connect_new_peer(record, transport_tx.clone());
                }
                UpdateResult::Updated => {
                    debug!(
                        node_id = %record.node_id,
                        virtual_ip = %record.virtual_ip,
                        endpoints = ?record.endpoints,
                        epoch = record.epoch,
                        ts_ms = record.ts_ms,
                        "更新节点记录"
                    );
                    stats.updated += 1;
                    if !self
                        .sessions
                        .contains_kind(&record.node_id, SessionKind::Quic)
                    {
                        self.maybe_connect_new_peer(record, transport_tx.clone());
                    }
                }
                UpdateResult::IgnoredStale => stats.ignored += 1,
                UpdateResult::RejectedInvalidSignature => stats.rejected += 1,
                UpdateResult::RejectedDuplicateVirtualIp => stats.duplicate += 1,
            }
        }
        stats
    }

    pub fn maybe_connect_new_peer(&self, record: NodeRecord, transport_tx: mpsc::Sender<Bytes>) {
        let node_id = record.node_id;
        let hostname = record.hostname.clone().unwrap_or_else(|| "-".to_string());
        let virtual_ip = record.virtual_ip;
        let endpoints = record.endpoints.clone();
        let local_node_id = self.local_record.read().unwrap().node_id;
        if self.sessions.contains_kind(&node_id, SessionKind::Quic) || node_id == local_node_id {
            return;
        }

        let Some(endpoint) = self.endpoint.clone() else {
            let hostname = hostname.as_str();
            error!(%node_id, %hostname, "未设置 QuicEndpoint，无法连接新节点");
            return;
        };

        let sessions = self.sessions.clone();
        let worker = self.clone();
        let local_record = self.get_local_record();

        tokio::spawn(async move {
            let hostname = hostname.as_str();
            info!(%node_id, %hostname, %virtual_ip, ?endpoints, "尝试连接新发现的节点");

            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let quic_endpoints =
                worker
                    .peers
                    .connection_candidates(node_id, now_ms, LEARNED_ENDPOINT_MAX_AGE_MS);

            if quic_endpoints.is_empty() {
                warn!(%node_id, %hostname, "未找到发现节点的 QUIC 端点，尝试向已连接节点查询 EndpointInfo");
                request_endpoint_info(sessions.clone(), node_id).await;
                return;
            }

            let Some((link, candidate, elapsed)) =
                endpoint.connect_best(&quic_endpoints).await.ok()
            else {
                warn!(%node_id, %hostname, "连接发现节点失败：全部端点均不可达，尝试查询 EndpointInfo");
                request_endpoint_info(sessions.clone(), node_id).await;
                return;
            };
            info!(%node_id, %hostname, %candidate, rtt_ms = elapsed.as_millis(), "发现节点连接成功（最小时延候选）");

            let (transport, runtime) = DualLinkTransport::with_quic_only(
                link,
                SelectionPolicy::PreferQuic,
                SendTimeouts::default(),
                1024,
            );
            let session = Session::new(node_id, transport, runtime);

            let _ = session
                .send(&WireMessage::NodeRecord(NodeRecordWire::from(
                    &local_record,
                )))
                .await;

            let (data_tx, _data_rx) = mpsc::channel(1024);
            let session_id = sessions.insert(
                node_id,
                SessionHandle {
                    session_id: 0,
                    session: session.clone(),
                    data_tx,
                    relay_in_tx: None,
                    kind: SessionKind::Quic,
                },
            );

            info!(%node_id, %hostname, "已连接到发现节点");
            crate::control::gossip_worker::spawn_session_loop(
                session,
                SessionKind::Quic,
                session_id,
                worker,
                transport_tx,
            );
        });
    }

    pub fn handle_gossip_message(
        &self,
        msg: &WireMessage,
        now_ms: u64,
        transport_tx: mpsc::Sender<Bytes>,
    ) -> Vec<WireMessage> {
        match msg {
            WireMessage::GossipSync(wire_sync) => {
                let sync = GossipSync::from(wire_sync.clone());
                let (pull, missing) = self.handle_sync(&sync);
                let mut replies = Vec::new();

                if !pull.want.is_empty() {
                    replies.push(WireMessage::GossipPull(GossipPullWire::from(pull)));
                }

                if !missing.is_empty() {
                    let push = self.build_push_for_missing(&missing);
                    if !push.records.is_empty() {
                        replies.push(WireMessage::GossipPush(GossipPushWire::from(push)));
                    }
                }

                replies
            }
            WireMessage::GossipPull(wire_pull) => {
                let pull = GossipPull::from(wire_pull.clone());
                let push = self.build_push_from_pull(&pull);
                if push.records.is_empty() {
                    vec![]
                } else {
                    vec![WireMessage::GossipPush(GossipPushWire::from(push))]
                }
            }
            WireMessage::GossipPush(wire_push) => {
                let push = GossipPush::from(wire_push.clone());
                self.apply_push(push, now_ms, transport_tx);
                vec![]
            }
            _ => vec![],
        }
    }

    pub fn fanout(&self) -> usize {
        self.config.fanout
    }
}

pub fn spawn_session_loop(
    session: Session,
    session_kind: SessionKind,
    session_id: u64,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
) {
    let node_id = *session.node_id();
    let hostname = worker
        .peers
        .get_hostname(node_id)
        .unwrap_or_else(|| "-".to_string());
    let sessions = worker.sessions.clone();

    tokio::spawn(async move {
        let mut heartbeat_tick = tokio::time::interval(HEARTBEAT_INTERVAL);
        let mut awaiting_pong_deadline_ms: Option<u64> = None;
        let mut stable_heartbeat_successes: u32 = 0;
        let mut quic_probe_interval_ms: u64 = QUIC_PROBE_INITIAL_INTERVAL_MS;
        let mut next_quic_probe_at_ms: u64 = now_ms().saturating_add(quic_probe_interval_ms);

        loop {
            tokio::select! {
                recv = session.recv() => {
                    let Ok((_path, msg)) = recv else {
                        break;
                    };

                    let now_ms = now_ms();
                    match msg {
                        WireMessage::Data(payload) => {
                            let _ = transport_tx.send(payload).await;
                        }
                        WireMessage::HeartbeatPing { ts_ms, seq } => {
                            let pong = WireMessage::HeartbeatPong { ts_ms, seq };
                            if let Err(e) = session.send(&pong).await {
                                debug!(error = %e, "发送 HeartbeatPong 失败");
                                let err_str = e.to_string();
                                if err_str.contains("Closed") || err_str.contains("channel closed") {
                                    warn!(%node_id, %hostname, "传输通道已关闭，立即退出会话循环");
                                    break;
                                }
                            }
                        }
                        WireMessage::HeartbeatPong { ts_ms, seq } => {
                            awaiting_pong_deadline_ms = None;
                            let _ = session.on_heartbeat_pong(now_ms);
                            stable_heartbeat_successes = stable_heartbeat_successes.saturating_add(1);
                            let _ = worker.peers.report_link_event(node_id, LinkEvent::HeartbeatOk, now_ms);
                            let _ = worker.peers.report_link_event(node_id, LinkEvent::TcpOk, now_ms);
                            trace!(ts_ms, seq, from = %node_id, %hostname, "收到 HeartbeatPong");
                        }
                        WireMessage::NodeRecord(wire) => {
                            let record = NodeRecord::from(wire);
                            let record_hostname = record.hostname.as_deref().unwrap_or("-");
                            debug!(
                                node_id = %record.node_id,
                                %record_hostname,
                                virtual_ip = %record.virtual_ip,
                                endpoints = ?record.endpoints,
                                epoch = record.epoch,
                                ts_ms = record.ts_ms,
                                "收到节点记录消息"
                            );
                            match worker.peers.upsert_record(record.clone(), now_ms) {
                                UpdateResult::RejectedInvalidSignature => {
                                    warn!(
                                        node_id = %record.node_id,
                                        %record_hostname,
                                        "收到无效签名 NodeRecord，已拒绝"
                                    );
                                }
                                UpdateResult::RejectedDuplicateVirtualIp => {
                                    warn!(
                                        node_id = %record.node_id,
                                        %record_hostname,
                                        virtual_ip = %record.virtual_ip,
                                        "收到 virtual_ip 冲突 NodeRecord，已拒绝"
                                    );
                                }
                                _ => {}
                            }
                        }
                        WireMessage::EndpointReport {
                            node_id: report_node_id,
                            addrs,
                            ts_ms,
                        } => {
                            let reporter = NodeId(report_node_id);
                            if reporter != node_id {
                                let reporter_hostname = worker
                                    .peers
                                    .get_hostname(reporter)
                                    .unwrap_or_else(|| "-".to_string());
                                warn!(expected = %node_id, %hostname, got = %reporter, %reporter_hostname, "EndpointReport node_id 与会话身份不一致，已忽略");
                                continue;
                            }

                            let addrs = wire_endpoints_to_socket_addrs(addrs);
                            worker.peers.apply_endpoint_info(reporter, addrs, ts_ms);
                        }
                        WireMessage::EndpointQuery { target } => {
                            let target = NodeId(target);
                            if let Some(snapshot) = worker.peers.endpoint_info(target) {
                                let reply = WireMessage::EndpointInfo {
                                    target: target.0,
                                    addrs: socket_addrs_to_wire_endpoints(snapshot.addrs),
                                    ts_ms: snapshot.ts_ms,
                                };
                                let _ = session.send(&reply).await;
                            }
                        }
                        WireMessage::EndpointInfo {
                            target,
                            addrs,
                            ts_ms,
                        } => {
                            let target = NodeId(target);
                            worker.peers.apply_endpoint_info(
                                target,
                                wire_endpoints_to_socket_addrs(addrs),
                                ts_ms,
                            );
                        }
                        WireMessage::GossipSync(_)
                        | WireMessage::GossipPull(_)
                        | WireMessage::GossipPush(_) => {
                            let replies = worker.handle_gossip_message(&msg, now_ms, transport_tx.clone());
                            for reply in replies {
                                let _ = session.send(&reply).await;
                            }
                        }
                        WireMessage::Relay(relay_msg) => {
                            match relay_msg {
                                crate::proto::wire::RelayMessageWire::Forward { to, data } => {
                                    let fwd_msg = WireMessage::Relay(crate::proto::wire::RelayMessageWire::Data {
                                        from: node_id.0,
                                        data,
                                    });
                                    let target_id = crate::proto::node_record::NodeId(to);
                                    let _ = worker.sessions.send_to(&target_id, &fwd_msg, None).await;
                                }
                                crate::proto::wire::RelayMessageWire::Data { from, data } => {
                                    let source_id = crate::proto::node_record::NodeId(from);
                                    worker.sessions.inject_relay_data(&source_id, data).await;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ = heartbeat_tick.tick() => {
                    let now_ms = now_ms();
                    if let Some(deadline) = awaiting_pong_deadline_ms
                        && now_ms >= deadline
                    {
                        let state = session.on_heartbeat_timeout(HEARTBEAT_MAX_CONSECUTIVE_LOSSES);
                        let losses = session.consecutive_heartbeat_losses();
                        stable_heartbeat_successes = 0;
                        let _ = worker.peers.report_link_event(node_id, LinkEvent::HeartbeatTimeout, now_ms);
                        warn!(%node_id, %hostname, losses, ?state, "心跳超时");

                        if state == TcpConnectionState::Reconnecting {
                            session.mark_reconnecting();
                            let rebind_ok = attempt_session_rebind(node_id, worker.clone(), transport_tx.clone()).await;
                            if rebind_ok {
                                info!(%node_id, %hostname, "重连成功，已重绑定新会话");
                            }
                            break;
                        }
                        awaiting_pong_deadline_ms = Some(now_ms.saturating_add(HEARTBEAT_TIMEOUT.as_millis() as u64));
                    }

                    let (seq, ts_ms) = session.next_heartbeat_ping(now_ms);
                    let ping = WireMessage::HeartbeatPing { ts_ms, seq };
                    if let Err(e) = session.send(&ping).await {
                        warn!(%node_id, %hostname, error = %e, "发送 HeartbeatPing 失败");
                        let _ = session.on_heartbeat_timeout(HEARTBEAT_MAX_CONSECUTIVE_LOSSES);
                        stable_heartbeat_successes = 0;
                        let _ = worker.peers.report_link_event(node_id, LinkEvent::HeartbeatTimeout, now_ms);
                        let err_str = e.to_string();
                        if err_str.contains("Closed") || err_str.contains("channel closed") {
                            warn!(%node_id, %hostname, "传输通道已关闭，立即退出会话循环");
                            break;
                        }
                    } else {
                        awaiting_pong_deadline_ms = Some(now_ms.saturating_add(HEARTBEAT_TIMEOUT.as_millis() as u64));
                    }

                    if session_kind == SessionKind::Tcp
                        && stable_heartbeat_successes >= TCP_STABLE_HEARTBEAT_THRESHOLD
                        && now_ms >= next_quic_probe_at_ms
                        && !worker.sessions.contains_kind(&node_id, SessionKind::Quic)
                    {
                        let rebind_ok = attempt_session_rebind(node_id, worker.clone(), transport_tx.clone()).await;
                        if rebind_ok {
                            let _ = worker.peers.report_link_event(node_id, LinkEvent::QuicOk, now_ms);
                            quic_probe_interval_ms = QUIC_PROBE_INITIAL_INTERVAL_MS;
                            next_quic_probe_at_ms = now_ms.saturating_add(quic_probe_interval_ms);
                        } else {
                            let _ = worker.peers.report_link_event(node_id, LinkEvent::QuicTimeout, now_ms);
                            quic_probe_interval_ms = (quic_probe_interval_ms.saturating_mul(2))
                                .min(QUIC_PROBE_MAX_INTERVAL_MS);
                            let jitter = ((quic_probe_interval_ms as f64) * 0.2 * rand::random::<f64>()) as u64;
                            next_quic_probe_at_ms = now_ms
                                .saturating_add(quic_probe_interval_ms)
                                .saturating_add(jitter);
                        }
                    }
                }
            }
        }

        sessions.remove_if_session(&node_id, session_id);
        info!(%node_id, %hostname, %session_kind, "会话已关闭，尝试重连");

        // 尝试 QUIC 重连
        if session_kind == SessionKind::Quic {
            if attempt_session_rebind(node_id, worker.clone(), transport_tx.clone()).await {
                return;
            }

            // QUIC 重连失败，尝试 TCP fallback
            if let Some(peer_addr) = worker.peers.get_primary_endpoint(node_id) {
                debug!(%node_id, %peer_addr, "QUIC 重连失败，尝试 TCP fallback");
                if establish_tcp_fallback(node_id, peer_addr, worker.clone(), transport_tx.clone())
                    .await
                {
                    return;
                }
            }
        }

        info!(%node_id, %hostname, "所有重连尝试失败");
    });
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn attempt_session_rebind(
    node_id: NodeId,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
) -> bool {
    if worker.sessions.contains_kind(&node_id, SessionKind::Quic) {
        return true;
    }

    let Some(endpoint) = worker.endpoint.clone() else {
        return false;
    };

    let mut backoff = ReconnectBackoff::phase_4_2_defaults();
    let local_record = worker.get_local_record();

    for _ in 0..8 {
        let candidates =
            worker
                .peers
                .connection_candidates(node_id, now_ms(), LEARNED_ENDPOINT_MAX_AGE_MS);
        if candidates.is_empty() {
            return false;
        }

        if let Ok((link, candidate, elapsed)) = endpoint.connect_best(&candidates).await {
            debug!(%node_id, %candidate, rtt_ms = elapsed.as_millis(), "重连候选成功（最小时延）");

            let (transport, runtime) = DualLinkTransport::with_quic_only(
                link,
                SelectionPolicy::PreferQuic,
                SendTimeouts::default(),
                1024,
            );
            let rebound = Session::new(node_id, transport, runtime);
            let _ = rebound
                .send(&WireMessage::NodeRecord(NodeRecordWire::from(
                    &local_record,
                )))
                .await;

            let (data_tx, _data_rx) = mpsc::channel(1024);
            let session_id = worker.sessions.insert(
                node_id,
                SessionHandle {
                    session_id: 0,
                    session: rebound.clone(),
                    data_tx,
                    relay_in_tx: None,
                    kind: SessionKind::Quic,
                },
            );

            spawn_session_loop(rebound, SessionKind::Quic, session_id, worker, transport_tx);
            return true;
        }

        let delay = backoff.next_delay_with_jitter();
        tokio::time::sleep(delay).await;
    }

    false
}

pub async fn establish_tcp_fallback(
    node_id: NodeId,
    peer_addr: std::net::SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
) -> bool {
    if worker.sessions.contains_kind(&node_id, SessionKind::Tcp) {
        debug!(%node_id, "TCP 会话已存在，跳过 fallback");
        return true;
    }

    let tcp = match crate::transport::tcp::TcpLink::connect(peer_addr).await {
        Ok(t) => t,
        Err(e) => {
            warn!(%node_id, %peer_addr, error = %e, "TCP fallback 连接失败");
            return false;
        }
    };

    let (transport, runtime) = DualLinkTransport::with_tcp_only(
        tcp,
        SelectionPolicy::PreferTcp,
        SendTimeouts::default(),
        1024,
    );

    let session = Session::new(node_id, transport, runtime);
    let local_record = worker.get_local_record();

    if let Err(e) = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await
    {
        warn!(%node_id, %peer_addr, error = %e, "TCP fallback 发送 NodeRecord 失败");
        return false;
    }

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let record_node_id = record.node_id;
            if record_node_id != node_id {
                warn!(expected = %node_id, got = %record_node_id, "TCP fallback NodeRecord 身份不匹配");
                return false;
            }

            let now_ms_val = now_ms();
            let upsert = worker.peers.upsert_record(record.clone(), now_ms_val);
            if matches!(upsert, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %peer_addr, "TCP fallback NodeRecord 验签失败");
                return false;
            }
            if matches!(upsert, UpdateResult::RejectedDuplicateVirtualIp) {
                warn!(
                    %node_id,
                    %peer_addr,
                    virtual_ip = %record.virtual_ip,
                    "TCP fallback NodeRecord virtual_ip 冲突，拒绝会话"
                );
                return false;
            }

            let (data_tx, _data_rx) = mpsc::channel(1024);
            let session_id = worker.sessions.insert(
                node_id,
                SessionHandle {
                    session_id: 0,
                    session: session.clone(),
                    data_tx,
                    relay_in_tx: None,
                    kind: SessionKind::Tcp,
                },
            );

            spawn_session_loop(session, SessionKind::Tcp, session_id, worker, transport_tx);
            info!(%node_id, %peer_addr, "TCP fallback 会话已建立");
            true
        }
        Ok((_path, msg)) => {
            warn!(%node_id, %peer_addr, ?msg, "TCP fallback 期望 NodeRecord，收到其他消息");
            false
        }
        Err(e) => {
            warn!(%node_id, %peer_addr, error = ?e, "TCP fallback 接收 NodeRecord 失败");
            false
        }
    }
}

fn wire_endpoints_to_socket_addrs(endpoints: Vec<WireEndpoint>) -> Vec<std::net::SocketAddr> {
    endpoints
        .into_iter()
        .map(crate::proto::node_record::Endpoint::from)
        .map(|e| e.addr)
        .collect()
}

fn socket_addrs_to_wire_endpoints(addrs: Vec<std::net::SocketAddr>) -> Vec<WireEndpoint> {
    addrs
        .into_iter()
        .filter(|addr| is_public_routable_addr(*addr))
        .map(crate::proto::node_record::Endpoint::new_quic)
        .map(|e| WireEndpoint::from(&e))
        .collect()
}

async fn request_endpoint_info(sessions: Arc<SessionManager>, target: NodeId) {
    let msg = WireMessage::EndpointQuery { target: target.0 };
    for peer in sessions.node_ids() {
        let _ = sessions.send_to(&peer, &msg, None).await;
    }
}

pub async fn gossip_sync_loop(
    worker: GossipWorker,
    interval: std::time::Duration,
    tx: tokio::sync::broadcast::Sender<WireMessage>,
) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        let sync = worker.build_sync();
        let msg = WireMessage::GossipSync(GossipSyncWire::from(sync));
        if tx.send(msg).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::proto::node_record::{Endpoint, NodeRecord, TransportKind};

    fn record(seed: u8, vip: IpAddr, epoch: u64, ts_ms: u64) -> NodeRecord {
        let mut record = NodeRecord::new(
            vip,
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1000)),
                transport: TransportKind::Quic,
            }],
            vec![],
            epoch,
            ts_ms,
            0,
            None,
        );
        record.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
        record
    }

    fn local_record(seed: u8, vip: IpAddr) -> NodeRecord {
        let mut r = NodeRecord::new(vip, vec![], vec![], 1, 1, 0, None);
        r.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
        r
    }

    fn local_signing_key(seed: u8) -> Arc<SigningKey> {
        Arc::new(SigningKey::from_bytes(&[seed; 32]))
    }

    #[test]
    fn gossip_pull_requests_unknown_records() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
        peers.upsert_record(record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 1, 1), 1);
        let worker = GossipWorker::new(
            peers,
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );

        let mut remote_sync = worker.build_sync();
        remote_sync
            .digests
            .push(record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1).digest());
        let (pull, _missing) = worker.handle_sync(&remote_sync);
        assert_eq!(pull.want.len(), 1);
    }

    #[tokio::test]
    async fn gossip_push_applies_remote_record() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
        let worker = GossipWorker::new(
            peers.clone(),
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );
        let push = GossipPush {
            records: vec![record(3, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 1, 1)],
        };
        let (tx, _rx) = mpsc::channel(1);
        let stats = worker.apply_push(push, 1, tx);
        assert_eq!(stats.inserted, 1);
        assert!(
            peers
                .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)))
                .is_some()
        );
    }

    #[test]
    fn gossip_push_counts_duplicate_virtual_ip() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
        let existing = record(5, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)), 1, 1);
        let existing_node_id = existing.node_id;
        let _ = peers.upsert_record(existing, 1);

        let worker = GossipWorker::new(
            peers.clone(),
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );
        let push = GossipPush {
            records: vec![record(6, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)), 1, 1)],
        };
        let (tx, _rx) = mpsc::channel(1);
        let stats = worker.apply_push(push, 2, tx);
        assert_eq!(stats.duplicate, 1);

        let route = peers
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)))
            .unwrap();
        assert_eq!(route.node_id, existing_node_id);
    }

    #[test]
    fn handle_gossip_message_sync_returns_pull() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
        let worker = GossipWorker::new(
            peers,
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );

        let mut remote_sync = worker.build_sync();
        remote_sync
            .digests
            .push(record(4, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 1, 1).digest());

        let msg = WireMessage::GossipSync(GossipSyncWire::from(remote_sync));
        let (tx, _rx) = mpsc::channel(1);
        let replies = worker.handle_gossip_message(&msg, 1, tx);

        assert!(
            replies
                .iter()
                .any(|r| matches!(r, WireMessage::GossipPull(_)))
        );
    }

    #[tokio::test]
    async fn gossip_sync_loop_broadcasts() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
        let worker = GossipWorker::new(
            peers,
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );
        let (tx, mut rx) = tokio::sync::broadcast::channel(1);

        let handle = tokio::spawn(gossip_sync_loop(
            worker,
            std::time::Duration::from_millis(10),
            tx,
        ));

        let msg = rx.recv().await.unwrap();
        assert!(matches!(msg, WireMessage::GossipSync(_)));

        handle.abort();
    }

    #[test]
    fn add_observed_endpoint_resigns_local_record_and_updates_peer_store() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local_vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
        let local = local_record(0, local_vip);
        let initial_ts = local.ts_ms;
        let local_id = local.node_id;
        let _ = peers.upsert_record(local.clone(), initial_ts);

        let worker = GossipWorker::new(
            peers.clone(),
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 10), 41000));
        worker.add_observed_endpoint(observed);

        let updated_local = worker.get_local_record();
        assert_eq!(updated_local.node_id, local_id);
        assert!(updated_local.has_endpoint(observed));
        assert!(updated_local.ts_ms > initial_ts);
        updated_local.verify().unwrap();

        let route = peers.resolve_dst(local_vip).unwrap();
        assert!(route.endpoints.iter().any(|e| e.addr == observed));
    }

    #[test]
    fn add_observed_endpoint_ignores_non_public_addresses() {
        let peers = Arc::new(PeerManager::new());
        let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
        let local_vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
        let local = local_record(0, local_vip);
        let initial_ts = local.ts_ms;
        let _ = peers.upsert_record(local.clone(), initial_ts);

        let worker = GossipWorker::new(
            peers,
            sessions,
            local,
            local_signing_key(0),
            GossipConfig::default(),
        );

        worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            41001,
        )));
        worker.add_observed_endpoint(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            41002,
            0,
            0,
        )));
        worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            41003,
        )));
        worker.add_observed_endpoint(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            41004,
            0,
            0,
        )));
        worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 10, 23),
            41005,
        )));

        let updated_local = worker.get_local_record();
        assert_eq!(updated_local.ts_ms, initial_ts);
        assert!(
            !updated_local.has_endpoint(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                41001,
            )))
        );
        assert!(
            !updated_local.has_endpoint(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::LOCALHOST,
                41002,
                0,
                0,
            )))
        );
        assert!(
            !updated_local.has_endpoint(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(192, 168, 10, 23),
                41005,
            )))
        );
    }

    #[test]
    fn socket_addrs_to_wire_endpoints_filters_non_public_addresses() {
        let addrs = vec![
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42001)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 42002, 0, 0)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 42003)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 42004, 0, 0)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 10, 10, 7), 42005)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 42006)),
        ];

        let wire = socket_addrs_to_wire_endpoints(addrs);
        let propagated: Vec<SocketAddr> = wire
            .into_iter()
            .map(crate::proto::node_record::Endpoint::from)
            .map(|e| e.addr)
            .collect();

        assert_eq!(propagated.len(), 1);
        assert_eq!(
            propagated[0],
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, 4), 42006))
        );
    }
}
