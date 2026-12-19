use crate::NodeId;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LinkMetric {
    pub neighbor_node_id: NodeId,
    pub rtt_ms: f32,
    pub loss_rate: f32,
    pub effective_mbps: f32,
    #[serde(default)]
    pub jitter_ms: f32,
    #[serde(default)]
    pub degraded: bool,
    #[serde(default)]
    pub bandwidth_measured: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeLinkReport {
    pub node_id: NodeId,
    pub virtual_ip: Ipv4Addr,
    pub allow_relay: bool,
    pub links: Vec<LinkMetric>,
    pub updated_at: i64,
    #[serde(default)]
    pub relay_up_mbps: Option<f32>,
    #[serde(default)]
    pub relay_down_mbps: Option<f32>,
    #[serde(default)]
    pub supports_forward_v2: bool,
}

#[test]
fn legacy_topology_cbor_defaults_to_unknown_bandwidth() {
    use crate::cbor::{from_cbor, to_deterministic_cbor};
    #[derive(Serialize, Deserialize)]
    struct LegacyLink {
        neighbor_node_id: NodeId,
        rtt_ms: f32,
        loss_rate: f32,
        effective_mbps: f32,
    }
    #[derive(Serialize, Deserialize)]
    struct LegacyReport {
        node_id: NodeId,
        virtual_ip: Ipv4Addr,
        allow_relay: bool,
        links: Vec<LegacyLink>,
        updated_at: i64,
    }
    let legacy = LegacyReport {
        node_id: NodeId([1; 32]),
        virtual_ip: Ipv4Addr::LOCALHOST,
        allow_relay: true,
        updated_at: 1,
        links: vec![LegacyLink {
            neighbor_node_id: NodeId([2; 32]),
            rtt_ms: 15.,
            loss_rate: 0.,
            effective_mbps: 200.,
        }],
    };
    let current: NodeLinkReport = from_cbor(&to_deterministic_cbor(&legacy).unwrap()).unwrap();
    assert_eq!(
        (current.relay_up_mbps, current.relay_down_mbps),
        (None, None)
    );
    let m = &current.links[0];
    assert_eq!(m.jitter_ms, 0.);
    assert!(!m.degraded && !m.bandwidth_measured);
    let decoded: LegacyReport = from_cbor(&to_deterministic_cbor(&current).unwrap()).unwrap();
    assert_eq!(decoded.links[0].effective_mbps, 200.);
}
