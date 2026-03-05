use std::sync::Arc;
use std::sync::RwLock;
use std::time::Instant;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use tokio::sync::mpsc;
use tracing::trace;
use tracing::{debug, error, info, warn};

use crate::control::peer_manager::{PeerManager, UpdateResult};
use crate::control::session::Session;
use crate::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use crate::nat::is_public_routable_addr;
use crate::proto::node_record::{NodeId, NodeRecord};
use crate::proto::wire::{NodeRecordWire, WireEndpoint, WireMessage};
use crate::time::now_ms as time_now_ms;
use crate::transport::dual_link::{DualLinkTransport, SendTimeouts};
use crate::transport::link_state::LinkEvent;
use crate::transport::quic::QuicEndpoint;

const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;
const HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);
const HEARTBEAT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const HEARTBEAT_MAX_CONSECUTIVE_LOSSES: u32 = 2;
const DATA_FORWARD_WARN_LATENCY_MS: u128 = 50;

#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub fanout: usize,
    pub max_push_records: usize,
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            fanout: 2,
            max_push_records: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct P2pWorker {
    pub peers: Arc<PeerManager>,
    pub sessions: Arc<SessionManager>,
    pub local_record: Arc<RwLock<NodeRecord>>,
    local_signing_key: Arc<SigningKey>,
    endpoint: Option<Arc<QuicEndpoint>>,
}

impl P2pWorker {
    pub fn new(
        peers: Arc<PeerManager>,
        sessions: Arc<SessionManager>,
        local_record: NodeRecord,
        local_signing_key: Arc<SigningKey>,
        _config: P2pConfig,
    ) -> Self {
        Self {
            peers,
            sessions,
            local_record: Arc::new(RwLock::new(local_record)),
            local_signing_key,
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

            let now_ms = time_now_ms();
            record.ts_ms = now_ms.max(record.ts_ms.saturating_add(1));

            if let Err(e) = record.sign(self.local_signing_key.as_ref()) {
                error!(error = %e, %addr, "重签本地节点记录失败，忽略 observed endpoint");
                return;
            }

            let _ = self.peers.upsert_record(record.clone(), now_ms);
            info!(%addr, "从对端观察到新的外部地址，已添加到本地记录");
        }
    }
}

pub fn spawn_session_loop(
    session: Session,
    session_kind: SessionKind,
    session_id: u64,
    worker: P2pWorker,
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

        loop {
            tokio::select! {
                            recv = session.recv() => {
                                let Ok(msg) = recv else {
                                    break;
                                };

                                let now_ms = now_ms();
                                match msg {
                                    WireMessage::Data(payload) => {
                                        let payload_len = payload.len();
                                        let send_started = Instant::now();
                                        match transport_tx.send(payload).await {
                                            Ok(()) => {
                                                let elapsed_ms = send_started.elapsed().as_millis();
                                                if elapsed_ms >= DATA_FORWARD_WARN_LATENCY_MS {
                                                    warn!(
                                                        %node_id,
                                                        %hostname,
                                                        payload_len,
                                                        elapsed_ms,
                                                        "入站数据转发到 TUN 通道耗时过高"
                                                    );
                                                } else {
                                                    trace!(
                                                        %node_id,
                                                        %hostname,
                                                        payload_len,
                                                        elapsed_ms,
                                                        "入站数据已转发到 TUN 通道"
                                                    );
                                                }
                                            }
                                            Err(e) => {
                                                warn!(
                                                    %node_id,
                                                    %hostname,
                                                    payload_len,
                                                    error = %e,
                                                    "入站数据转发失败：TUN 通道已关闭"
                                                );
                                                break;
                                            }
                                        }
                                    }
                                    WireMessage::HeartbeatPing { ts_ms, seq } => {
                                        trace!(ts_ms, seq, from = %node_id, %hostname, "收到 HeartbeatPing");
                                        let pong = WireMessage::HeartbeatPong { ts_ms, seq };
                                        if let Err(e) = session.send(&pong).await {
                                            debug!(error = %e, "发送 HeartbeatPong 失败");
                                            let err_str = e.to_string();
                                            if err_str.contains("Closed") || err_str.contains("channel closed") {
                                                warn!(%node_id, %hostname, "传输通道已关闭，立即退出会话循环");
                                                break;
                                            }
                                        } else {
                                            trace!(ts_ms, seq, to = %node_id, %hostname, "发送 HeartbeatPong");
                                        }
                                    }
            WireMessage::HeartbeatPong { ts_ms, seq } => {
                                        awaiting_pong_deadline_ms = None;
                                        let _ = session.on_heartbeat_pong(now_ms);
                                        worker.peers.report_link_event(node_id, LinkEvent::HeartbeatOk, now_ms);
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
                                }
                            }
                            _ = heartbeat_tick.tick() => {
                                let now_ms = now_ms();
                                if let Some(deadline) = awaiting_pong_deadline_ms
                                    && now_ms >= deadline
                                {
                                    let state = session.on_heartbeat_timeout(HEARTBEAT_MAX_CONSECUTIVE_LOSSES);
                                    let losses = session.consecutive_heartbeat_losses();
                                    worker.peers.report_link_event(node_id, LinkEvent::HeartbeatTimeout, now_ms);
                                    warn!(%node_id, %hostname, losses, ?state, "心跳超时");

                                    if state == crate::control::session::HeartbeatState::Reconnecting {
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
                                trace!(%node_id, %hostname, seq, ts_ms, "发送 HeartbeatPing");
                                if let Err(e) = session.send(&ping).await {
                                    warn!(%node_id, %hostname, error = %e, "发送 HeartbeatPing 失败");
                                    let _ = session.on_heartbeat_timeout(HEARTBEAT_MAX_CONSECUTIVE_LOSSES);
                                    worker.peers.report_link_event(node_id, LinkEvent::HeartbeatTimeout, now_ms);
                                    let err_str = e.to_string();
                                    if err_str.contains("Closed") || err_str.contains("channel closed") {
                                        warn!(%node_id, %hostname, "传输通道已关闭，立即退出会话循环");
                                        break;
                                    }
                                } else {
                                    awaiting_pong_deadline_ms = Some(now_ms.saturating_add(HEARTBEAT_TIMEOUT.as_millis() as u64));
                                }
                            }
                        }
        }

        sessions.remove_if_session(&node_id, session_id);
        info!(%node_id, %hostname, %session_kind, "会话已关闭，尝试重连");

        if session_kind == SessionKind::Quic
            && attempt_session_rebind(node_id, worker.clone(), transport_tx.clone()).await
        {
            return;
        }

        info!(%node_id, %hostname, "所有重连尝试失败");
    });
}

fn now_ms() -> u64 {
    time_now_ms()
}

async fn attempt_session_rebind(
    node_id: NodeId,
    worker: P2pWorker,
    transport_tx: mpsc::Sender<Bytes>,
) -> bool {
    if worker.sessions.contains_kind(&node_id, SessionKind::Quic) {
        debug!(%node_id, "attempt_session_rebind: 会话已存在，跳过重连");
        return true;
    }

    let Some(endpoint) = worker.endpoint.clone() else {
        warn!(%node_id, "attempt_session_rebind: 无可用QUIC端点");
        return false;
    };

    let mut backoff_ms = 500_u64;
    let local_record = worker.get_local_record();

    loop {
        let candidates =
            worker
                .peers
                .connection_candidates(node_id, now_ms(), LEARNED_ENDPOINT_MAX_AGE_MS);
        if candidates.is_empty() {
            warn!(%node_id, "attempt_session_rebind: 无可用连接候选，重连失败");
            return false;
        }

        debug!(%node_id, candidates = candidates.len(), "attempt_session_rebind: 尝试连接候选");

        if let Ok((link, candidate, elapsed)) = endpoint.connect_best(&candidates).await {
            info!(%node_id, %candidate, rtt_ms = elapsed.as_millis(), "attempt_session_rebind: 重连成功");

            let (transport, runtime) =
                DualLinkTransport::with_quic_only(link, SendTimeouts::default(), 1024);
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
                    kind: SessionKind::Quic,
                },
            );

            spawn_session_loop(rebound, SessionKind::Quic, session_id, worker, transport_tx);
            return true;
        }

        debug!(%node_id, backoff_ms, "attempt_session_rebind: 连接失败，等待重试");
        tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
        backoff_ms = (backoff_ms.saturating_mul(2)).min(5_000);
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
