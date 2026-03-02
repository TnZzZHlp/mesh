use anyhow::{Context, Result};
use bytes::Bytes;
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};

use crate::proto::gossip::{GossipDigest, GossipPull, GossipPush, GossipSync};
use crate::proto::node_record::{AdvertisedRoute, NodeId, NodeRecord};
use crate::relay::RelayMessage;

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct NodeRecordWire {
    pub node_id: [u8; 32],
    pub pubkey: [u8; 32],
    pub virtual_ip: WireIpAddr,
    pub endpoints: Vec<WireEndpoint>,
    pub advertise_routes: Vec<WireRoutePrefix>,
    pub epoch: u64,
    pub ts_ms: u64,
    pub features: u32,
    pub hostname: Option<String>,
    pub sig: Vec<u8>,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct WireEndpoint {
    pub ip: WireIpAddr,
    pub port: u16,
    pub transport: u8,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct WireRoutePrefix {
    pub ip: WireIpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct WireSocketAddr {
    pub ip: WireIpAddr,
    pub port: u16,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum WireIpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct GossipDigestWire {
    pub node_id: [u8; 32],
    pub epoch: u64,
    pub ts_ms: u64,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct GossipSyncWire {
    pub digests: Vec<GossipDigestWire>,
    pub push_hint: u16,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct GossipPullWire {
    pub want: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct GossipPushWire {
    pub records: Vec<NodeRecordWire>,
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum RelayMessageWire {
    Register { node_id: [u8; 32] },
    Forward { to: [u8; 32], data: Bytes },
    Data { from: [u8; 32], data: Bytes },
}

#[derive(Clone, Debug, Archive, RkyvSerialize, RkyvDeserialize)]
pub enum WireMessage {
    Data(Bytes),
    HeartbeatPing {
        ts_ms: u64,
        seq: u64,
    },
    HeartbeatPong {
        ts_ms: u64,
        seq: u64,
    },
    NodeRecord(NodeRecordWire),
    EndpointReport {
        node_id: [u8; 32],
        addrs: Vec<WireEndpoint>,
        ts_ms: u64,
    },
    EndpointQuery {
        target: [u8; 32],
    },
    EndpointInfo {
        target: [u8; 32],
        addrs: Vec<WireEndpoint>,
        ts_ms: u64,
    },
    GossipSync(GossipSyncWire),
    GossipPull(GossipPullWire),
    GossipPush(GossipPushWire),
    Relay(RelayMessageWire),
}

impl From<std::net::IpAddr> for WireIpAddr {
    fn from(value: std::net::IpAddr) -> Self {
        match value {
            std::net::IpAddr::V4(v4) => Self::V4(v4.octets()),
            std::net::IpAddr::V6(v6) => Self::V6(v6.octets()),
        }
    }
}

impl From<WireIpAddr> for std::net::IpAddr {
    fn from(value: WireIpAddr) -> Self {
        match value {
            WireIpAddr::V4(octets) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(octets)),
            WireIpAddr::V6(octets) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)),
        }
    }
}

impl From<&crate::proto::node_record::Endpoint> for WireEndpoint {
    fn from(value: &crate::proto::node_record::Endpoint) -> Self {
        use crate::proto::node_record::TransportKind;
        Self {
            ip: WireIpAddr::from(value.addr.ip()),
            port: value.addr.port(),
            transport: match value.transport {
                TransportKind::Quic => 0,
                TransportKind::TcpRelayCapable => 1,
            },
        }
    }
}

impl From<WireEndpoint> for crate::proto::node_record::Endpoint {
    fn from(value: WireEndpoint) -> Self {
        use crate::proto::node_record::TransportKind;
        Self {
            addr: std::net::SocketAddr::new(value.ip.into(), value.port),
            transport: match value.transport {
                0 => TransportKind::Quic,
                _ => TransportKind::TcpRelayCapable,
            },
        }
    }
}

impl From<std::net::SocketAddr> for WireSocketAddr {
    fn from(value: std::net::SocketAddr) -> Self {
        Self {
            ip: WireIpAddr::from(value.ip()),
            port: value.port(),
        }
    }
}

impl From<WireSocketAddr> for std::net::SocketAddr {
    fn from(value: WireSocketAddr) -> Self {
        std::net::SocketAddr::new(value.ip.into(), value.port)
    }
}

impl From<&NodeRecord> for NodeRecordWire {
    fn from(value: &NodeRecord) -> Self {
        Self {
            node_id: value.node_id.0,
            pubkey: value.pubkey,
            virtual_ip: WireIpAddr::from(value.virtual_ip),
            endpoints: value.endpoints.iter().map(WireEndpoint::from).collect(),
            advertise_routes: value
                .advertise_routes
                .iter()
                .map(WireRoutePrefix::from)
                .collect(),
            epoch: value.epoch,
            ts_ms: value.ts_ms,
            features: value.features,
            hostname: value.hostname.clone(),
            sig: value.sig.clone(),
        }
    }
}

impl From<NodeRecordWire> for NodeRecord {
    fn from(value: NodeRecordWire) -> Self {
        Self {
            node_id: NodeId(value.node_id),
            pubkey: value.pubkey,
            virtual_ip: value.virtual_ip.into(),
            endpoints: value
                .endpoints
                .into_iter()
                .map(crate::proto::node_record::Endpoint::from)
                .collect(),
            advertise_routes: value
                .advertise_routes
                .into_iter()
                .filter_map(|prefix| AdvertisedRoute::try_from(prefix).ok())
                .collect(),
            epoch: value.epoch,
            ts_ms: value.ts_ms,
            features: value.features,
            hostname: value.hostname,
            sig: value.sig,
        }
    }
}

impl From<&AdvertisedRoute> for WireRoutePrefix {
    fn from(value: &AdvertisedRoute) -> Self {
        Self {
            ip: WireIpAddr::from(value.network),
            prefix_len: value.prefix_len,
        }
    }
}

impl TryFrom<WireRoutePrefix> for AdvertisedRoute {
    type Error = anyhow::Error;

    fn try_from(value: WireRoutePrefix) -> Result<Self, Self::Error> {
        AdvertisedRoute::new(value.ip.into(), value.prefix_len)
    }
}

impl From<GossipDigest> for GossipDigestWire {
    fn from(value: GossipDigest) -> Self {
        Self {
            node_id: value.node_id.0,
            epoch: value.epoch,
            ts_ms: value.ts_ms,
        }
    }
}

impl From<GossipDigestWire> for GossipDigest {
    fn from(value: GossipDigestWire) -> Self {
        Self {
            node_id: NodeId(value.node_id),
            epoch: value.epoch,
            ts_ms: value.ts_ms,
        }
    }
}

impl From<GossipSync> for GossipSyncWire {
    fn from(value: GossipSync) -> Self {
        Self {
            digests: value
                .digests
                .into_iter()
                .map(GossipDigestWire::from)
                .collect(),
            push_hint: value.push_hint,
        }
    }
}

impl From<GossipSyncWire> for GossipSync {
    fn from(value: GossipSyncWire) -> Self {
        Self {
            digests: value.digests.into_iter().map(GossipDigest::from).collect(),
            push_hint: value.push_hint,
        }
    }
}

impl From<GossipPull> for GossipPullWire {
    fn from(value: GossipPull) -> Self {
        Self {
            want: value.want.into_iter().map(|id| id.0).collect(),
        }
    }
}

impl From<GossipPullWire> for GossipPull {
    fn from(value: GossipPullWire) -> Self {
        Self {
            want: value.want.into_iter().map(NodeId).collect(),
        }
    }
}

impl From<GossipPush> for GossipPushWire {
    fn from(value: GossipPush) -> Self {
        Self {
            records: value.records.iter().map(NodeRecordWire::from).collect(),
        }
    }
}

impl From<GossipPushWire> for GossipPush {
    fn from(value: GossipPushWire) -> Self {
        Self {
            records: value.records.into_iter().map(NodeRecord::from).collect(),
        }
    }
}

impl From<RelayMessage> for RelayMessageWire {
    fn from(value: RelayMessage) -> Self {
        match value {
            RelayMessage::Register { node_id } => Self::Register { node_id: node_id.0 },
            RelayMessage::Forward { to, data } => Self::Forward { to: to.0, data },
            RelayMessage::Data { from, data } => Self::Data { from: from.0, data },
        }
    }
}

impl From<RelayMessageWire> for RelayMessage {
    fn from(value: RelayMessageWire) -> Self {
        match value {
            RelayMessageWire::Register { node_id } => Self::Register {
                node_id: NodeId(node_id),
            },
            RelayMessageWire::Forward { to, data } => Self::Forward {
                to: NodeId(to),
                data,
            },
            RelayMessageWire::Data { from, data } => Self::Data {
                from: NodeId(from),
                data,
            },
        }
    }
}

impl WireMessage {
    pub fn encoded_len_hint(&self) -> usize {
        const BASE_OVERHEAD: usize = 64;
        match self {
            Self::Data(data) => BASE_OVERHEAD + data.len(),
            Self::HeartbeatPing { .. } | Self::HeartbeatPong { .. } => 32,
            Self::NodeRecord(record) => {
                let endpoints_bytes = record.endpoints.len() * 32;
                let routes_bytes = record.advertise_routes.len() * 24;
                let hostname_bytes = record.hostname.as_ref().map_or(0, String::len);
                BASE_OVERHEAD
                    + 128
                    + endpoints_bytes
                    + routes_bytes
                    + hostname_bytes
                    + record.sig.len()
            }
            Self::EndpointReport { addrs, .. } | Self::EndpointInfo { addrs, .. } => {
                BASE_OVERHEAD + 48 + (addrs.len() * 32)
            }
            Self::EndpointQuery { .. } => 48,
            Self::GossipSync(sync) => BASE_OVERHEAD + 16 + (sync.digests.len() * 56),
            Self::GossipPull(pull) => BASE_OVERHEAD + 8 + (pull.want.len() * 32),
            Self::GossipPush(push) => {
                let records_bytes: usize = push
                    .records
                    .iter()
                    .map(|record| {
                        let endpoints_bytes = record.endpoints.len() * 32;
                        let routes_bytes = record.advertise_routes.len() * 24;
                        let hostname_bytes = record.hostname.as_ref().map_or(0, String::len);
                        160 + endpoints_bytes + routes_bytes + hostname_bytes + record.sig.len()
                    })
                    .sum();
                BASE_OVERHEAD + records_bytes
            }
            Self::Relay(relay) => match relay {
                RelayMessageWire::Register { .. } => 48,
                RelayMessageWire::Forward { data, .. } | RelayMessageWire::Data { data, .. } => {
                    BASE_OVERHEAD + 64 + data.len()
                }
            },
        }
    }

    pub fn encode_with_capacity(&self, capacity: usize) -> Result<Vec<u8>> {
        let bytes = rkyv::api::high::to_bytes_in::<_, rkyv::rancor::Error>(
            self,
            rkyv::util::AlignedVec::<16>::with_capacity(capacity),
        )
        .context("failed to encode WireMessage with rkyv")?;
        Ok(bytes.into_vec())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_with_capacity(self.encoded_len_hint())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let archived = rkyv::access::<ArchivedWireMessage, rkyv::rancor::Error>(bytes)
            .context("failed to access archived WireMessage")?;
        rkyv::deserialize::<Self, rkyv::rancor::Error>(archived)
            .context("failed to deserialize WireMessage")
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;
    use crate::proto::node_record::{Endpoint, NodeRecord, TransportKind};

    fn test_node_record() -> NodeRecord {
        NodeRecord {
            node_id: NodeId([1u8; 32]),
            pubkey: [2u8; 32],
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            endpoints: vec![Endpoint {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 4444),
                transport: TransportKind::Quic,
            }],
            advertise_routes: vec![
                AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap(),
                AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 0)), 64)
                    .unwrap(),
            ],
            epoch: 1,
            ts_ms: 1000,
            features: 0,
            hostname: Some("test-node".to_string()),
            sig: vec![3u8; 64],
        }
    }

    #[test]
    fn data_roundtrip() {
        let msg = WireMessage::Data(Bytes::from(vec![1, 2, 3, 4, 5]));
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();
        assert!(matches!(decoded, WireMessage::Data(ref d) if d.as_ref() == [1_u8, 2, 3, 4, 5]));
    }

    #[test]
    fn empty_data_roundtrip() {
        let msg = WireMessage::Data(Bytes::new());
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();
        assert!(matches!(decoded, WireMessage::Data(ref d) if d.is_empty()));
    }

    #[test]
    fn heartbeat_ping_roundtrip() {
        let msg = WireMessage::HeartbeatPing {
            ts_ms: 123_456,
            seq: 42,
        };

        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        assert!(matches!(
            decoded,
            WireMessage::HeartbeatPing {
                ts_ms: 123_456,
                seq: 42
            }
        ));
    }

    #[test]
    fn heartbeat_pong_roundtrip() {
        let msg = WireMessage::HeartbeatPong {
            ts_ms: 123_999,
            seq: 43,
        };

        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        assert!(matches!(
            decoded,
            WireMessage::HeartbeatPong {
                ts_ms: 123_999,
                seq: 43
            }
        ));
    }

    #[test]
    fn node_record_roundtrip() {
        let record = test_node_record();
        let wire = NodeRecordWire::from(&record);
        let msg = WireMessage::NodeRecord(wire);
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::NodeRecord(wire) = decoded {
            let recovered = NodeRecord::from(wire);
            assert_eq!(recovered.node_id, record.node_id);
            assert_eq!(recovered.pubkey, record.pubkey);
            assert_eq!(recovered.virtual_ip, record.virtual_ip);
            assert_eq!(recovered.endpoints.len(), record.endpoints.len());
            assert_eq!(recovered.advertise_routes, record.advertise_routes);
            assert_eq!(recovered.epoch, record.epoch);
            assert_eq!(recovered.ts_ms, record.ts_ms);
            assert_eq!(recovered.features, record.features);
            assert_eq!(recovered.sig, record.sig);
        } else {
            panic!("expected NodeRecord variant");
        }
    }

    #[test]
    fn gossip_sync_roundtrip() {
        let sync = GossipSync {
            digests: vec![
                GossipDigest {
                    node_id: NodeId([1u8; 32]),
                    epoch: 1,
                    ts_ms: 100,
                },
                GossipDigest {
                    node_id: NodeId([2u8; 32]),
                    epoch: 2,
                    ts_ms: 200,
                },
            ],
            push_hint: 64,
        };
        let msg = WireMessage::GossipSync(GossipSyncWire::from(sync));
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::GossipSync(wire) = decoded {
            let recovered = GossipSync::from(wire);
            assert_eq!(recovered.digests.len(), 2);
            assert_eq!(recovered.push_hint, 64);
        } else {
            panic!("expected GossipSync variant");
        }
    }

    #[test]
    fn gossip_pull_roundtrip() {
        let pull = GossipPull {
            want: vec![NodeId([1u8; 32]), NodeId([2u8; 32])],
        };
        let msg = WireMessage::GossipPull(GossipPullWire::from(pull));
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::GossipPull(wire) = decoded {
            let recovered = GossipPull::from(wire);
            assert_eq!(recovered.want.len(), 2);
        } else {
            panic!("expected GossipPull variant");
        }
    }

    #[test]
    fn gossip_push_roundtrip() {
        let push = GossipPush {
            records: vec![test_node_record()],
        };
        let msg = WireMessage::GossipPush(GossipPushWire::from(push));
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::GossipPush(wire) = decoded {
            let recovered = GossipPush::from(wire);
            assert_eq!(recovered.records.len(), 1);
        } else {
            panic!("expected GossipPush variant");
        }
    }

    #[test]
    fn ipv6_virtual_ip_roundtrip() {
        let mut record = test_node_record();
        record.virtual_ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        let wire = NodeRecordWire::from(&record);
        let msg = WireMessage::NodeRecord(wire);
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::NodeRecord(wire) = decoded {
            let recovered = NodeRecord::from(wire);
            assert!(matches!(recovered.virtual_ip, IpAddr::V6(_)));
        } else {
            panic!("expected NodeRecord variant");
        }
    }

    #[test]
    fn endpoint_report_roundtrip() {
        let msg = WireMessage::EndpointReport {
            node_id: [9u8; 32],
            addrs: vec![WireEndpoint {
                ip: WireIpAddr::V4([203, 0, 113, 5]),
                port: 40123,
                transport: 0,
            }],
            ts_ms: 123456,
        };

        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::EndpointReport {
            node_id,
            addrs,
            ts_ms,
        } = decoded
        {
            assert_eq!(node_id, [9u8; 32]);
            assert_eq!(addrs.len(), 1);
            assert_eq!(ts_ms, 123456);
        } else {
            panic!("expected EndpointReport variant");
        }
    }

    #[test]
    fn endpoint_query_roundtrip() {
        let msg = WireMessage::EndpointQuery { target: [7u8; 32] };
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::EndpointQuery { target } = decoded {
            assert_eq!(target, [7u8; 32]);
        } else {
            panic!("expected EndpointQuery variant");
        }
    }

    #[test]
    fn endpoint_info_roundtrip() {
        let msg = WireMessage::EndpointInfo {
            target: [8u8; 32],
            addrs: vec![WireEndpoint {
                ip: WireIpAddr::V6(Ipv6Addr::LOCALHOST.octets()),
                port: 443,
                transport: 0,
            }],
            ts_ms: 999,
        };
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::EndpointInfo {
            target,
            addrs,
            ts_ms,
        } = decoded
        {
            assert_eq!(target, [8u8; 32]);
            assert_eq!(addrs.len(), 1);
            assert_eq!(ts_ms, 999);
        } else {
            panic!("expected EndpointInfo variant");
        }
    }

    #[test]
    fn wire_endpoint_roundtrip_preserves_embedded_addrs() {
        let wire = WireEndpoint {
            ip: WireIpAddr::V4([203, 0, 113, 9]),
            port: 45000,
            transport: 0,
        };

        let endpoint = crate::proto::node_record::Endpoint::from(wire.clone());
        let back = WireEndpoint::from(&endpoint);

        assert_eq!(
            endpoint.addr,
            std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9)),
                45000
            )
        );
        assert_eq!(back.port, 45000);
    }

    #[test]
    fn relay_message_roundtrip() {
        let msg = WireMessage::Relay(RelayMessageWire::Register { node_id: [1u8; 32] });
        let encoded = msg.encode().unwrap();
        let decoded = WireMessage::decode(&encoded).unwrap();

        if let WireMessage::Relay(RelayMessageWire::Register { node_id }) = decoded {
            assert_eq!(node_id, [1u8; 32]);
        } else {
            panic!("expected Relay(Register) variant");
        }
    }
}
