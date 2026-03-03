use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ed25519_dalek::SigningKey;
use mesh::control::peer_manager::PeerManager;
use mesh::core::router::Router;
use mesh::proto::node_record::{AdvertisedRoute, Endpoint, NodeRecord, TransportKind};

#[test]
fn route_outbound_uses_peer_manager() {
    let peers = PeerManager::new();
    let mut record = NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3333)),
            transport: TransportKind::Quic,
        }],
        vec![],
        1,
        1,
        0,
        None,
    );
    record.sign(&SigningKey::from_bytes(&[42_u8; 32])).unwrap();
    peers.upsert_record(record.clone(), 1);

    let mut packet = [0_u8; 20];
    packet[0] = 0x45;
    packet[16..20].copy_from_slice(&[10, 10, 0, 9]);
    let decision = Router::route_outbound(&packet, &peers).unwrap();
    assert_eq!(decision.node_id, record.node_id);
}

#[test]
fn route_outbound_ipv6_uses_peer_manager() {
    let peers = PeerManager::new();
    let mut record = NodeRecord::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9)),
        vec![Endpoint {
            addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3333, 0, 0)),
            transport: TransportKind::Quic,
        }],
        vec![],
        1,
        1,
        0,
        None,
    );
    record.sign(&SigningKey::from_bytes(&[88_u8; 32])).unwrap();
    peers.upsert_record(record.clone(), 1);

    let mut packet = [0_u8; 40];
    packet[0] = 0x60;
    packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets());
    let decision = Router::route_outbound(&packet, &peers).unwrap();
    assert_eq!(decision.node_id, record.node_id);
}

#[test]
fn route_outbound_uses_advertised_route() {
    let peers = PeerManager::new();
    let mut record = NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3333)),
            transport: TransportKind::Quic,
        }],
        vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()],
        1,
        1,
        0,
        None,
    );
    record.sign(&SigningKey::from_bytes(&[99_u8; 32])).unwrap();
    peers.upsert_record(record.clone(), 1);

    let mut packet = [0_u8; 20];
    packet[0] = 0x45;
    packet[16..20].copy_from_slice(&[192, 168, 2, 7]);
    let decision = Router::route_outbound(&packet, &peers).unwrap();
    assert_eq!(decision.node_id, record.node_id);
}
