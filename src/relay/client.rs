use tokio::sync::mpsc;
use tracing::debug;

use bytes::Bytes;

use crate::proto::node_record::NodeId;
use crate::relay::RelayMessage;

/// Client to communicate with a Relay Server
#[derive(Clone)]
pub struct RelayClient {
    node_id: NodeId,
    sender: mpsc::Sender<RelayMessage>,
}

impl RelayClient {
    /// Creates a new `RelayClient`
    pub fn new(node_id: NodeId, sender: mpsc::Sender<RelayMessage>) -> Self {
        Self { node_id, sender }
    }

    /// Register with the relay server
    pub async fn register(&self) -> Result<(), mpsc::error::SendError<RelayMessage>> {
        debug!(node_id = %self.node_id, "正在向中继服务器注册");
        self.sender
            .send(RelayMessage::Register {
                node_id: self.node_id,
            })
            .await
    }

    /// Send data to another node via the relay server
    pub async fn send(
        &self,
        to: NodeId,
        data: Bytes,
    ) -> Result<(), mpsc::error::SendError<RelayMessage>> {
        debug!(from = %self.node_id, to = %to, data_len = data.len(), "正在通过中继发送数据");
        self.sender.send(RelayMessage::Forward { to, data }).await
    }
}
