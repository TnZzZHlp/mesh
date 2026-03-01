pub mod client;
pub mod server;

use crate::proto::node_record::NodeId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayMessage {
    Register { node_id: NodeId },
    Forward { to: NodeId, data: Vec<u8> },
    Data { from: NodeId, data: Vec<u8> },
}
