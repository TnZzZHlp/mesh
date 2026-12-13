use crate::NodeId;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LinkMetric {
    pub neighbor_node_id: NodeId,
    pub rtt_ms: f32,
    pub loss_rate: f32,
    pub effective_mbps: f32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeLinkReport {
    pub node_id: NodeId,
    pub virtual_ip: Ipv4Addr,
    pub allow_relay: bool,
    pub links: Vec<LinkMetric>,
    pub updated_at: i64,
}
