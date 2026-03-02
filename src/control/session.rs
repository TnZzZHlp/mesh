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

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::transport::channel::OutboundPacket;
    use crate::transport::dual_link::{SelectionPolicy, SendTimeouts};

    type MockSessionParts = (Session, mpsc::Receiver<OutboundPacket>, mpsc::Sender<Bytes>);

    fn build_mock_session() -> MockSessionParts {
        let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            None,
            quic_in_rx,
            None,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
        );

        let node_id = NodeId([1u8; 32]);
        let session = Session::new(
            node_id,
            transport,
            DualLinkRuntime::new(tokio::spawn(async {}), tokio::spawn(async {})),
        );

        (session, quic_send_rx, quic_in_tx)
    }

    #[tokio::test]
    async fn session_send_encodes_wire_message() {
        let (session, mut quic_send_rx, _) = build_mock_session();

        let msg = WireMessage::Data(Bytes::from(vec![1, 2, 3]));
        let send_task = tokio::spawn(async move { session.send(&msg).await.unwrap() });

        let packet = quic_send_rx.recv().await.unwrap();
        let _ = packet.ack.send(Ok(()));
        let path = send_task.await.unwrap();
        assert_eq!(path, LinkPath::QuicDirect);

        let decoded = WireMessage::decode(&packet.payload).unwrap();
        assert!(matches!(decoded, WireMessage::Data(ref d) if d.as_ref() == [1_u8, 2, 3]));
    }

    #[tokio::test]
    async fn session_recv_decodes_wire_message() {
        let (session, _, quic_in_tx) = build_mock_session();

        let msg = WireMessage::Data(Bytes::from(vec![4, 5, 6]));
        let encoded = msg.encode().unwrap();
        quic_in_tx.send(Bytes::from(encoded)).await.unwrap();

        let (path, received) = session.recv().await.unwrap();
        assert_eq!(path, LinkPath::QuicDirect);
        assert!(matches!(received, WireMessage::Data(ref d) if d.as_ref() == [4_u8, 5, 6]));
    }

    #[tokio::test]
    async fn session_recv_returns_closed_when_transport_closed() {
        let (session, _, quic_in_tx) = build_mock_session();
        drop(quic_in_tx);

        let result = session.recv().await;
        assert!(matches!(result, Err(RecvError::Closed)));
    }

    #[tokio::test]
    async fn heartbeat_timeout_transitions_connected_to_reconnecting() {
        let (session, _, _) = build_mock_session();

        assert_eq!(session.connection_state(), HeartbeatState::Connected);

        let first = session.on_heartbeat_timeout(3);
        assert_eq!(first, HeartbeatState::Degraded);
        assert_eq!(session.consecutive_heartbeat_losses(), 1);

        let second = session.on_heartbeat_timeout(3);
        assert_eq!(second, HeartbeatState::Degraded);
        assert_eq!(session.consecutive_heartbeat_losses(), 2);

        let third = session.on_heartbeat_timeout(3);
        assert_eq!(third, HeartbeatState::Reconnecting);
        assert_eq!(session.connection_state(), HeartbeatState::Reconnecting);

        let recovered = session.on_heartbeat_pong(1234);
        assert_eq!(recovered, HeartbeatState::Connected);
        assert_eq!(session.connection_state(), HeartbeatState::Connected);
        assert_eq!(session.consecutive_heartbeat_losses(), 0);
    }
}
