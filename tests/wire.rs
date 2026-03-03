use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use mesh::proto::gossip::{GossipDigest, GossipPull, GossipPush, GossipSync};
use mesh::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord, TransportKind};
use mesh::proto::wire::{
    GossipPullWire, GossipPushWire, GossipSyncWire, NodeRecordWire, WireEndpoint, WireIpAddr,
    WireMessage,
};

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

    let endpoint = mesh::proto::node_record::Endpoint::from(wire.clone());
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
