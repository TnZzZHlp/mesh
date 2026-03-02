pub mod client;
pub mod server;

use bytes::Bytes;

use crate::proto::node_record::NodeId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMessage {
    Register { node_id: NodeId },
    Forward { to: NodeId, data: Bytes },
    Data { from: NodeId, data: Bytes },
}
