use std::sync::Arc;

use dashmap::DashMap;
use tokio::sync::mpsc;

use crate::control::session::{RecvError, Session};
use crate::proto::node_record::NodeId;
use crate::proto::wire::WireMessage;
use crate::transport::dual_link::SendError;
use crate::transport::link_state::LinkPath;

#[derive(Clone)]
pub struct SessionHandle {
    pub session: Session,
    pub data_tx: mpsc::Sender<Vec<u8>>,
}

pub struct SessionManager {
    sessions: DashMap<NodeId, SessionHandle>,
    local_node_id: NodeId,
}

impl SessionManager {
    pub fn new(local_node_id: NodeId) -> Self {
        Self {
            sessions: DashMap::new(),
            local_node_id,
        }
    }

    pub fn local_node_id(&self) -> &NodeId {
        &self.local_node_id
    }

    pub fn insert(&self, node_id: NodeId, handle: SessionHandle) {
        self.sessions.insert(node_id, handle);
    }

    pub fn get(&self, node_id: &NodeId) -> Option<SessionHandle> {
        self.sessions.get(node_id).map(|entry| entry.value().clone())
    }

    pub fn remove(&self, node_id: &NodeId) {
        self.sessions.remove(node_id);
    }

    pub fn contains(&self, node_id: &NodeId) -> bool {
        self.sessions.contains_key(node_id)
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub async fn send_to(&self, node_id: &NodeId, msg: &WireMessage) -> Result<LinkPath, SendError> {
        let handle = self.sessions.get(node_id).ok_or(SendError {
            path: LinkPath::QuicDirect,
            kind: crate::transport::dual_link::SendErrorKind::Closed,
        })?;
        handle.session.send(msg).await
    }

    pub async fn send_data(&self, node_id: &NodeId, data: Vec<u8>) -> Result<LinkPath, SendError> {
        self.send_to(node_id, &WireMessage::Data(data)).await
    }

    pub fn node_ids(&self) -> Vec<NodeId> {
        self.sessions.iter().map(|entry| *entry.key()).collect()
    }
}