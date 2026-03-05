use bytes::Bytes;
use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use tracing::{debug, trace};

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
        debug!(%node_id, session_id, "insert: 注册新会话");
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

        debug!(%node_id, session_id, removed, "remove_if_session: 移除会话");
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
            debug!(%node_id, ?preferred_path, "send_to: 无可用会话");
            return None;
        }

        trace!(%node_id, candidates = candidates.len(), ?preferred_path, "send_to: 尝试发送");

        let payload = match msg.encode() {
            Ok(encoded) => Bytes::from(encoded),
            Err(err) => return Some(Err(err.context("failed to encode WireMessage"))),
        };

        let mut last_error = None;
        for handle in candidates {
            match handle.session.send_payload(payload.clone()).await {
                Ok(path) => {
                    trace!(%node_id, ?path, "send_to: 发送成功");
                    return Some(Ok(path));
                }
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
