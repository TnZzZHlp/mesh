use bytes::Bytes;
use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

use crate::control::session::Session;
use crate::proto::node_record::NodeId;
use crate::proto::wire::WireMessage;
use crate::transport::link_state::LinkPath;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionKind {
    Quic,
}

impl std::fmt::Display for SessionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionKind::Quic => write!(f, "QUIC"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SessionHandle {
    pub session_id: u64,
    pub session: Session,
    pub data_tx: mpsc::Sender<Bytes>,
    pub relay_in_tx: Option<mpsc::Sender<Bytes>>,
    pub kind: SessionKind,
}

#[derive(Clone, Debug, Default)]
struct SessionSet {
    quic: Option<SessionHandle>,
}

impl SessionSet {
    fn is_empty(&self) -> bool {
        self.quic.is_none()
    }

    fn get_by_kind(&self, kind: SessionKind) -> Option<SessionHandle> {
        match kind {
            SessionKind::Quic => self.quic.clone(),
        }
    }

    fn put(&mut self, handle: SessionHandle) {
        self.quic = Some(handle);
    }

    fn remove_by_session_id(&mut self, session_id: u64) -> bool {
        if self
            .quic
            .as_ref()
            .is_some_and(|handle| handle.session_id == session_id)
        {
            self.quic = None;
            return true;
        }

        false
    }

    fn preferred_order(&self, _preferred_path: Option<LinkPath>) -> Vec<SessionHandle> {
        let mut ordered = Vec::new();
        if let Some(handle) = self.get_by_kind(SessionKind::Quic) {
            ordered.push(handle);
        }
        ordered
    }
}

#[derive(Debug)]
pub struct SessionManager {
    sessions: DashMap<NodeId, SessionSet>,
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
        self.sessions.entry(node_id).or_default().put(handle);
        session_id
    }

    pub fn get(&self, node_id: &NodeId) -> bool {
        self.contains(node_id)
    }

    pub fn remove(&self, node_id: &NodeId) {
        self.sessions.remove(node_id);
    }

    pub fn remove_if_session(&self, node_id: &NodeId, session_id: u64) -> bool {
        let mut should_remove_node = false;
        let removed = if let Some(mut entry) = self.sessions.get_mut(node_id) {
            let removed = entry.remove_by_session_id(session_id);
            if removed && entry.is_empty() {
                should_remove_node = true;
            }
            removed
        } else {
            false
        };

        if should_remove_node {
            let _ = self.sessions.remove(node_id);
        }

        removed
    }

    pub fn contains(&self, node_id: &NodeId) -> bool {
        self.sessions
            .get(node_id)
            .is_some_and(|entry| !entry.is_empty())
    }

    pub fn contains_kind(&self, node_id: &NodeId, kind: SessionKind) -> bool {
        self.sessions
            .get(node_id)
            .is_some_and(|entry| entry.get_by_kind(kind).is_some())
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
        preferred_path: Option<LinkPath>,
    ) -> Option<Result<LinkPath, anyhow::Error>> {
        let candidates = self.sessions.get(node_id)?.preferred_order(preferred_path);
        if candidates.is_empty() {
            return None;
        }

        let payload = match msg.encode() {
            Ok(encoded) => Bytes::from(encoded),
            Err(err) => return Some(Err(err.context("failed to encode WireMessage"))),
        };

        let mut last_error = None;
        for handle in candidates {
            match handle.session.send_payload(payload.clone()).await {
                Ok(path) => return Some(Ok(path)),
                Err(err) => last_error = Some(err),
            }
        }

        Some(Err(
            last_error.unwrap_or_else(|| anyhow::anyhow!("no available session"))
        ))
    }

    pub async fn send_data(
        &self,
        node_id: &NodeId,
        data: Bytes,
        preferred_path: Option<LinkPath>,
    ) -> Option<Result<LinkPath, anyhow::Error>> {
        self.send_to(node_id, &WireMessage::Data(data), preferred_path)
            .await
    }

    pub async fn inject_relay_data(&self, node_id: &NodeId, data: Bytes) {
        if let Some(entry) = self.sessions.get(node_id)
            && let Some(handle) = entry.preferred_order(None).first()
            && let Some(tx) = &handle.relay_in_tx
        {
            let _ = tx.send(data).await;
        }
    }

    pub async fn forward_via_relay(&self, target: NodeId, payload: Bytes) {
        for entry in self.sessions.iter() {
            let node_id = *entry.key();
            if node_id == target {
                continue;
            }
            if let Some(handle) = entry.preferred_order(None).first() {
                let msg = WireMessage::Relay(crate::proto::wire::RelayMessageWire::Forward {
                    to: target.0,
                    data: payload,
                });
                let _ = handle.session.send(&msg).await;
                return;
            }
        }
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.sessions.iter().map(|entry| *entry.key()).collect()
    }

    pub async fn broadcast(
        &self,
        msg: &WireMessage,
    ) -> Vec<(NodeId, Result<LinkPath, anyhow::Error>)> {
        let mut results = Vec::new();
        let payload = match msg.encode() {
            Ok(encoded) => Bytes::from(encoded),
            Err(err) => {
                let message = format!("failed to encode WireMessage: {err:#}");
                for entry in self.sessions.iter() {
                    results.push((*entry.key(), Err(anyhow::anyhow!(message.clone()))));
                }
                return results;
            }
        };

        for entry in self.sessions.iter() {
            let node_id = *entry.key();
            let candidates = entry.preferred_order(None);
            if candidates.is_empty() {
                continue;
            }

            let mut last_error = None;
            let mut sent = false;
            for handle in candidates {
                match handle.session.send_payload(payload.clone()).await {
                    Ok(path) => {
                        results.push((node_id, Ok(path)));
                        sent = true;
                        break;
                    }
                    Err(err) => {
                        last_error = Some(err);
                    }
                }
            }

            if !sent {
                results.push((
                    node_id,
                    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no available session"))),
                ));
            }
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
        let (_quic_in_tx, quic_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            None,
            quic_in_rx,
            None,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
        );

        let node_id = NodeId([id; 32]);
        let session = Session::new(
            node_id,
            transport,
            DualLinkRuntime::new(tokio::spawn(async {}), tokio::spawn(async {})),
        );

        let (data_tx, _) = mpsc::channel(8);
        (
            SessionHandle {
                session_id: 0,
                session,
                data_tx,
                relay_in_tx: None,
                kind: SessionKind::Quic,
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

        let msg = WireMessage::Data(Bytes::from(vec![1, 2, 3]));
        let send_task = tokio::spawn(async move { manager.broadcast(&msg).await });

        let packet1 = rx1.recv().await.unwrap();
        let _ = packet1.ack.send(Ok(()));
        let packet2 = rx2.recv().await.unwrap();
        let _ = packet2.ack.send(Ok(()));

        let results = send_task.await.unwrap();
        assert_eq!(results.len(), 2);
    }
}
