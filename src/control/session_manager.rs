use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

use crate::control::session::Session;
use crate::proto::node_record::NodeId;
use crate::proto::wire::WireMessage;
use crate::transport::link_state::LinkPath;

#[derive(Debug)]
pub struct SessionHandle {
    pub session_id: u64,
    pub session: Session,
    pub data_tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Debug)]
pub struct SessionManager {
    sessions: DashMap<NodeId, SessionHandle>,
    local_node_id: NodeId,
    next_session_id: AtomicU64,
}

impl SessionManager {
    pub fn new(local_node_id: NodeId) -> Self {
        Self {
            sessions: DashMap::new(),
            local_node_id,
            next_session_id: AtomicU64::new(1),
        }
    }

    pub fn local_node_id(&self) -> &NodeId {
        &self.local_node_id
    }

    pub fn insert(&self, node_id: NodeId, mut handle: SessionHandle) -> u64 {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        handle.session_id = session_id;
        self.sessions.insert(node_id, handle);
        session_id
    }

    pub fn get(&self, node_id: &NodeId) -> bool {
        self.sessions.contains_key(node_id)
    }

    pub fn remove(&self, node_id: &NodeId) {
        self.sessions.remove(node_id);
    }

    pub fn remove_if_session(&self, node_id: &NodeId, session_id: u64) -> bool {
        if let Some(entry) = self.sessions.get(node_id)
            && entry.session_id != session_id
        {
            return false;
        }
        self.sessions.remove(node_id).is_some()
    }

    pub fn contains(&self, node_id: &NodeId) -> bool {
        self.sessions.contains_key(node_id)
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    pub async fn send_to(
        &self,
        node_id: &NodeId,
        msg: &WireMessage,
    ) -> Option<Result<LinkPath, anyhow::Error>> {
        let entry = self.sessions.get(node_id)?;
        Some(entry.session.send(msg).await)
    }

    pub async fn send_data(
        &self,
        node_id: &NodeId,
        data: Vec<u8>,
    ) -> Option<Result<LinkPath, anyhow::Error>> {
        self.send_to(node_id, &WireMessage::Data(data)).await
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.sessions.iter().map(|entry| *entry.key()).collect()
    }

    pub async fn broadcast(
        &self,
        msg: &WireMessage,
    ) -> Vec<(NodeId, Result<LinkPath, anyhow::Error>)> {
        let mut results = Vec::new();
        for entry in self.sessions.iter() {
            let node_id = *entry.key();
            let result = entry.session.send(msg).await;
            results.push((node_id, result));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::transport::channel::OutboundPacket;
    use crate::transport::dual_link::{
        DualLinkRuntime, DualLinkTransport, SelectionPolicy, SendTimeouts,
    };

    fn build_mock_session_handle(id: u8) -> (SessionHandle, mpsc::Receiver<OutboundPacket>) {
        let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
        let (tcp_send_tx, _tcp_send_rx) = mpsc::channel(8);
        let (_quic_in_tx, quic_in_rx) = mpsc::channel(8);
        let (_tcp_in_tx, tcp_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            tcp_send_tx,
            quic_in_rx,
            tcp_in_rx,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
        );

        let node_id = NodeId([id; 32]);
        let session = Session::new(
            node_id,
            transport,
            DualLinkRuntime::new(
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
            ),
        );

        let (data_tx, _) = mpsc::channel(8);
        (
            SessionHandle {
                session_id: 0,
                session,
                data_tx,
            },
            quic_send_rx,
        )
    }

    #[tokio::test]
    async fn broadcast_sends_to_all_sessions() {
        let manager = SessionManager::new(NodeId([0u8; 32]));

        let (handle1, mut rx1) = build_mock_session_handle(1);
        let (handle2, mut rx2) = build_mock_session_handle(2);

        let node_id1 = *handle1.session.node_id();
        let node_id2 = *handle2.session.node_id();

        manager.insert(node_id1, handle1);
        manager.insert(node_id2, handle2);

        let msg = WireMessage::Data(vec![1, 2, 3]);
        let results = manager.broadcast(&msg).await;

        assert_eq!(results.len(), 2);

        let packet1 = rx1.recv().await.unwrap();
        let _ = packet1.ack.send(Ok(()));
        let packet2 = rx2.recv().await.unwrap();
        let _ = packet2.ack.send(Ok(()));
    }

    #[tokio::test]
    async fn broadcast_returns_empty_when_no_sessions() {
        let manager = SessionManager::new(NodeId([0u8; 32]));
        let msg = WireMessage::Data(vec![1, 2, 3]);
        let results = manager.broadcast(&msg).await;
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn get_returns_false_for_unknown_node() {
        let manager = SessionManager::new(NodeId([0u8; 32]));
        let unknown = NodeId([99u8; 32]);
        assert!(!manager.get(&unknown));
    }

    #[tokio::test]
    async fn insert_and_get_session() {
        let manager = SessionManager::new(NodeId([0u8; 32]));
        let (handle, _) = build_mock_session_handle(1);
        let node_id = *handle.session.node_id();

        manager.insert(node_id, handle);
        assert!(manager.get(&node_id));
        assert_eq!(manager.len(), 1);
    }

    #[tokio::test]
    async fn remove_session() {
        let manager = SessionManager::new(NodeId([0u8; 32]));
        let (handle, _) = build_mock_session_handle(1);
        let node_id = *handle.session.node_id();

        manager.insert(node_id, handle);
        assert_eq!(manager.len(), 1);

        manager.remove(&node_id);
        assert_eq!(manager.len(), 0);
        assert!(!manager.get(&node_id));
    }

    #[tokio::test]
    async fn remove_if_session_does_not_remove_newer_rebound_session() {
        let manager = SessionManager::new(NodeId([0u8; 32]));

        let (first_handle, _) = build_mock_session_handle(1);
        let node_id = *first_handle.session.node_id();
        let first_id = manager.insert(node_id, first_handle);

        let (second_handle, _) = build_mock_session_handle(1);
        let second_id = manager.insert(node_id, second_handle);
        assert_ne!(first_id, second_id);

        let removed = manager.remove_if_session(&node_id, first_id);
        assert!(!removed);
        assert!(manager.get(&node_id));

        let removed_new = manager.remove_if_session(&node_id, second_id);
        assert!(removed_new);
        assert!(!manager.get(&node_id));
    }
}
