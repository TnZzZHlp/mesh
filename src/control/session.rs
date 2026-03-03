use anyhow::{Context, Result};
use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::proto::node_record::NodeId;
use crate::proto::wire::WireMessage;
use crate::transport::dual_link::{DualLinkRuntime, DualLinkTransport};
use crate::transport::link_state::LinkPath;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeartbeatState {
    Connected,
    Degraded,
    Reconnecting,
}

#[derive(Debug)]
pub enum RecvError {
    Closed,
    Decode(anyhow::Error),
}

#[derive(Clone, Debug)]
pub struct Session {
    pub node_id: NodeId,
    pub transport: Arc<DualLinkTransport>,
    pub _runtime: Arc<DualLinkRuntime>,
    heartbeat: Arc<SessionHeartbeat>,
}

#[derive(Debug)]
struct SessionHeartbeat {
    next_seq: AtomicU64,
    last_ping_ts_ms: AtomicU64,
    last_pong_ts_ms: AtomicU64,
    consecutive_losses: AtomicU32,
    state: AtomicU32,
}

impl SessionHeartbeat {
    fn new() -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            last_ping_ts_ms: AtomicU64::new(0),
            last_pong_ts_ms: AtomicU64::new(0),
            consecutive_losses: AtomicU32::new(0),
            state: AtomicU32::new(HeartbeatState::Connected as u32),
        }
    }

    fn load_state(&self) -> HeartbeatState {
        match self.state.load(Ordering::Relaxed) {
            1 => HeartbeatState::Degraded,
            2 => HeartbeatState::Reconnecting,
            _ => HeartbeatState::Connected,
        }
    }

    fn store_state(&self, state: HeartbeatState) {
        let raw = match state {
            HeartbeatState::Connected => 0,
            HeartbeatState::Degraded => 1,
            HeartbeatState::Reconnecting => 2,
        };
        self.state.store(raw, Ordering::Relaxed);
    }
}

impl Session {
    pub fn new(node_id: NodeId, transport: DualLinkTransport, runtime: DualLinkRuntime) -> Self {
        Self {
            node_id,
            transport: Arc::new(transport),
            _runtime: Arc::new(runtime),
            heartbeat: Arc::new(SessionHeartbeat::new()),
        }
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub fn clone_with_node_id(&self, node_id: NodeId) -> Self {
        Self {
            node_id,
            transport: self.transport.clone(),
            _runtime: self._runtime.clone(),
            heartbeat: Arc::new(SessionHeartbeat::new()),
        }
    }

    pub async fn send(&self, msg: &WireMessage) -> Result<LinkPath> {
        let payload = msg.encode().context("failed to encode WireMessage")?;
        self.send_payload(Bytes::from(payload)).await
    }

    pub async fn send_payload(&self, payload: Bytes) -> Result<LinkPath> {
        self.transport
            .send(payload)
            .await
            .map_err(|e| anyhow::anyhow!("transport send error: {:?}", e))
    }

    pub async fn recv(&self) -> Result<(LinkPath, WireMessage), RecvError> {
        match self.transport.recv().await {
            Some((path, bytes)) => {
                let msg = WireMessage::decode(&bytes).map_err(RecvError::Decode)?;
                Ok((path, msg))
            }
            None => Err(RecvError::Closed),
        }
    }

    pub fn next_heartbeat_ping(&self, now_ms: u64) -> (u64, u64) {
        let seq = self.heartbeat.next_seq.fetch_add(1, Ordering::Relaxed);
        self.heartbeat
            .last_ping_ts_ms
            .store(now_ms, Ordering::Relaxed);
        (seq, now_ms)
    }

    pub fn on_heartbeat_pong(&self, ts_ms: u64) -> HeartbeatState {
        self.heartbeat
            .last_pong_ts_ms
            .store(ts_ms, Ordering::Relaxed);
        self.heartbeat
            .consecutive_losses
            .store(0, Ordering::Relaxed);
        self.heartbeat.store_state(HeartbeatState::Connected);
        HeartbeatState::Connected
    }

    pub fn on_heartbeat_timeout(&self, max_losses: u32) -> HeartbeatState {
        let losses = self
            .heartbeat
            .consecutive_losses
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);

        let state = if losses >= max_losses {
            HeartbeatState::Reconnecting
        } else {
            HeartbeatState::Degraded
        };
        self.heartbeat.store_state(state);
        state
    }

    pub fn mark_reconnecting(&self) {
        self.heartbeat.store_state(HeartbeatState::Reconnecting);
    }

    pub fn connection_state(&self) -> HeartbeatState {
        self.heartbeat.load_state()
    }

    pub fn consecutive_heartbeat_losses(&self) -> u32 {
        self.heartbeat.consecutive_losses.load(Ordering::Relaxed)
    }
}

