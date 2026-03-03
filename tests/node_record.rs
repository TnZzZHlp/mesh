use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

use ed25519_dalek::SigningKey;
use mesh::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord, TransportKind};

fn test_key() -> SigningKey {
    SigningKey::from_bytes(&[7_u8; 32])
}

fn test_record() -> NodeRecord {
    NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 4444)),
            transport: TransportKind::Quic,
        }],
        vec![],
        1,
        1000,
        0,
        Some("test-node".to_string()),
    )
}

#[test]
fn record_verify_passes_with_valid_node_id() {
    let key = test_key();
    let mut record = test_record();
    record.sign(&key).unwrap();
    record.verify().unwrap();
}

#[test]
fn record_verify_fails_on_node_id_mismatch() {
    let key = test_key();
    let mut record = test_record();
    record.sign(&key).unwrap();
    record.node_id = NodeId([0; 32]);
    let err = record.verify().unwrap_err();
    assert!(err.to_string().contains("node_id mismatch"));
}

#[test]
fn compare_newer_version() {
    let mut old = test_record();
    old.epoch = 2;
    old.ts_ms = 10;

    let mut new = test_record();
    new.epoch = 2;
    new.ts_ms = 11;
    assert!(new.is_newer_than(&old));
}

#[test]
fn supports_ipv6_virtual_address() {
    let mut record = NodeRecord::new(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        vec![],
        vec![],
        1,
        1000,
        0,
        None,
    );
    record.sign(&test_key()).unwrap();
    record.verify().unwrap();
    assert!(matches!(record.virtual_ip, IpAddr::V6(_)));
}

#[test]
fn advertised_route_new_masks_network_bits() {
    let route = AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 24).unwrap();
    assert_eq!(route.network, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)));
    assert_eq!(route.prefix_len, 24);
}

#[test]
fn advertised_route_contains_and_overlaps() {
    let left = AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24).unwrap();
    let right = AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 128)), 25).unwrap();
    assert!(left.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(left.overlaps(&right));
}

#[test]
fn advertised_route_host_route_check() {
    let host = AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 128).unwrap();
    assert!(host.is_host_route_for(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}
