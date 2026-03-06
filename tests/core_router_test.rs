use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use ed25519_dalek::{SigningKey, VerifyingKey};
use ipnet::IpNet;

use mesh::Router;
use mesh::control::{PeerInfo, PeerManager};

fn create_test_key() -> VerifyingKey {
    let bytes: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    let signing_key = SigningKey::from_bytes(&bytes);
    signing_key.verifying_key()
}

fn create_ipv4_packet(dst_ip: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[16..20].copy_from_slice(&dst_ip.octets());
    packet
}

fn create_ipv6_packet(dst_ip: Ipv6Addr) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[24..40].copy_from_slice(&dst_ip.octets());
    packet
}

#[test]
fn test_router_extract_dst_ipv4() {
    let dst_ip = Ipv4Addr::new(192, 168, 1, 100);
    let packet = create_ipv4_packet(dst_ip);

    let result = Router::extract_dst(&packet).unwrap();
    assert_eq!(result, IpAddr::from(dst_ip));
}

#[test]
fn test_router_extract_dst_ipv6() {
    let dst_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let packet = create_ipv6_packet(dst_ip);

    let result = Router::extract_dst(&packet).unwrap();
    assert_eq!(result, IpAddr::from(dst_ip));
}

#[test]
fn test_router_extract_dst_invalid() {
    let empty_packet: Vec<u8> = vec![];
    let result = Router::extract_dst(&empty_packet);
    assert!(result.is_err());

    let short_ipv4 = vec![0x45];
    let result = Router::extract_dst(&short_ipv4);
    assert!(result.is_err());

    let short_ipv6 = vec![0x60];
    let result = Router::extract_dst(&short_ipv6);
    assert!(result.is_err());

    let unknown_version = vec![0x00];
    let result = Router::extract_dst(&unknown_version);
    assert!(result.is_err());
}

#[test]
fn test_router_route_found() {
    let peer_manager = Arc::new(PeerManager::new());
    let local_ip = IpAddr::from(Ipv4Addr::new(10, 0, 0, 1));
    let router = Router::new(peer_manager.clone(), local_ip);

    let public_key = create_test_key();
    let peer_ip = IpAddr::from(Ipv4Addr::new(10, 0, 1, 2));
    let allowed_ip: IpNet = "10.0.1.0/24".parse().unwrap();

    let peer_info = PeerInfo {
        public_key,
        endpoint: SocketAddr::from(([127, 0, 0, 1], 30003)),
        virtual_ip: peer_ip,
        allowed_ips: vec![allowed_ip],
        link_state: mesh::transport::LinkState::new(),
    };

    peer_manager.add_peer(peer_info);

    let dst_ip = Ipv4Addr::new(10, 0, 1, 100);
    let packet = create_ipv4_packet(dst_ip);

    let result = router.route(&packet).unwrap();
    assert!(result.is_some());
    assert_eq!(result.unwrap(), public_key);
}

#[test]
fn test_router_route_not_found() {
    let peer_manager = Arc::new(PeerManager::new());
    let local_ip = IpAddr::from(Ipv4Addr::new(10, 0, 0, 1));
    let router = Router::new(peer_manager.clone(), local_ip);

    let public_key = create_test_key();
    let peer_ip = IpAddr::from(Ipv4Addr::new(10, 0, 1, 2));
    let allowed_ip: IpNet = "10.0.1.0/24".parse().unwrap();

    let peer_info = PeerInfo {
        public_key,
        endpoint: SocketAddr::from(([127, 0, 0, 1], 30003)),
        virtual_ip: peer_ip,
        allowed_ips: vec![allowed_ip],
        link_state: mesh::transport::LinkState::new(),
    };

    peer_manager.add_peer(peer_info);

    let dst_ip = Ipv4Addr::new(192, 168, 1, 100);
    let packet = create_ipv4_packet(dst_ip);

    let result = router.route(&packet).unwrap();
    assert!(result.is_none());
}

#[test]
fn test_router_is_local() {
    let peer_manager = Arc::new(PeerManager::new());
    let local_ip = IpAddr::from(Ipv4Addr::new(10, 0, 0, 1));
    let router = Router::new(peer_manager, local_ip);

    assert!(router.is_local(IpAddr::from(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!router.is_local(IpAddr::from(Ipv4Addr::new(10, 0, 0, 2))));
    assert!(!router.is_local(IpAddr::from(Ipv6Addr::new(
        0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
    ))));
}
