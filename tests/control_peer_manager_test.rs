use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::thread;

use ipnet::IpNet;
use mesh::crypto::KeyPair;
use mesh::{PeerInfo, PeerManager};

fn generate_test_keypair() -> KeyPair {
    KeyPair::generate()
}

fn create_test_peer_info(id: u8) -> PeerInfo {
    let keypair = generate_test_keypair();
    let public_key = keypair.public;
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, id)), 30003);
    let virtual_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, id));
    let routes = vec![IpNet::from_str(&format!("10.0.{}.0/24", id)).unwrap()];

    PeerInfo {
        public_key,
        endpoints: vec![endpoint],
        virtual_ip,
        routes,
        link_state: mesh::transport::SharedLinkState::new(),
    }
}

fn create_unhealthy_link_state() -> mesh::transport::LinkState {
    let mut state = mesh::transport::LinkState::new();
    state.quic_timeout();
    state.quic_timeout();
    state.quic_timeout();
    state
}

#[test]
fn test_peer_manager_add_peer() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);

    manager.add_peer(peer_info).unwrap();

    assert_eq!(manager.peer_count(), 1);
    assert_eq!(manager.route_count(), 1);
}

#[test]
fn test_peer_manager_remove_peer() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;

    manager.add_peer(peer_info).unwrap();
    assert_eq!(manager.peer_count(), 1);

    manager.remove_peer(&public_key);
    assert_eq!(manager.peer_count(), 0);
    assert_eq!(manager.route_count(), 0);
}

#[test]
fn test_peer_manager_get_peer() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;
    let expected_endpoints = peer_info.endpoints.clone();

    manager.add_peer(peer_info).unwrap();

    let retrieved = manager.get_peer(&public_key);
    assert!(retrieved.is_some());

    let retrieved_info = retrieved.unwrap();
    assert_eq!(retrieved_info.public_key, public_key);
    assert_eq!(retrieved_info.endpoints, expected_endpoints);
}

#[test]
fn test_peer_manager_lookup_route_by_virtual_ip() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;
    let virtual_ip = peer_info.virtual_ip;

    manager.add_peer(peer_info).unwrap();

    let route = manager.lookup_route(virtual_ip);

    assert!(route.is_some());
    assert_eq!(route.unwrap(), public_key);
}

#[test]
fn test_peer_manager_get_peer_preserves_link_state() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;

    manager.add_peer(peer_info).unwrap();

    let new_state = create_unhealthy_link_state();
    let expected_last_seen = new_state.last_seen();
    manager.update_link_state(&public_key, new_state);

    let retrieved = manager.get_peer(&public_key).unwrap();

    assert!(retrieved.link_state.should_reconnect());
    assert!(!retrieved.link_state.is_healthy());
    assert_eq!(retrieved.link_state.last_seen(), expected_last_seen);
}

#[test]
fn test_peer_manager_get_nonexistent_peer() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();

    let retrieved = manager.get_peer(&keypair.public);
    assert!(retrieved.is_none());
}

#[test]
fn test_peer_manager_lookup_route() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;

    manager.add_peer(peer_info).unwrap();

    let dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100));
    let route = manager.lookup_route(dst_ip);

    assert!(route.is_some());
    assert_eq!(route.unwrap(), public_key);
}

#[test]
fn test_peer_manager_lookup_route_not_found() {
    let manager = PeerManager::new();

    let dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 99, 100));
    let route = manager.lookup_route(dst_ip);

    assert!(route.is_none());
}

#[test]
fn test_peer_manager_overlapping_routes() {
    let manager = PeerManager::new();

    let keypair1 = generate_test_keypair();
    let peer_info1 = PeerInfo {
        public_key: keypair1.public,
        endpoints: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            30003,
        )],
        virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        routes: vec![IpNet::from_str("10.0.0.0/16").unwrap()],
        link_state: mesh::transport::SharedLinkState::new(),
    };

    let keypair2 = generate_test_keypair();
    let peer_info2 = PeerInfo {
        public_key: keypair2.public,
        endpoints: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            30003,
        )],
        virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        routes: vec![IpNet::from_str("10.0.1.0/24").unwrap()],
        link_state: mesh::transport::SharedLinkState::new(),
    };

    manager.add_peer(peer_info1).unwrap();
    manager.add_peer(peer_info2).unwrap();

    let dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50));
    let route = manager.lookup_route(dst_ip);

    assert!(route.is_some());
    assert_eq!(route.unwrap(), keypair2.public);
}

#[test]
fn test_route_longest_prefix_match() {
    let manager = PeerManager::new();

    let v4_wide_keypair = generate_test_keypair();
    manager
        .add_peer(PeerInfo {
            public_key: v4_wide_keypair.public,
            endpoints: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1)),
                30003,
            )],
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            routes: vec![IpNet::from_str("10.1.0.0/16").unwrap()],
            link_state: mesh::transport::SharedLinkState::new(),
        })
        .unwrap();

    let v4_narrow_keypair = generate_test_keypair();
    manager
        .add_peer(PeerInfo {
            public_key: v4_narrow_keypair.public,
            endpoints: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 10, 2)),
                30003,
            )],
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
            routes: vec![IpNet::from_str("10.1.1.0/24").unwrap()],
            link_state: mesh::transport::SharedLinkState::new(),
        })
        .unwrap();

    let v6_wide_keypair = generate_test_keypair();
    manager
        .add_peer(PeerInfo {
            public_key: v6_wide_keypair.public,
            endpoints: vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
                30003,
            )],
            virtual_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 0, 0, 0, 0, 0, 1)),
            routes: vec![IpNet::from_str("fd00:1::/32").unwrap()],
            link_state: mesh::transport::SharedLinkState::new(),
        })
        .unwrap();

    let v6_narrow_keypair = generate_test_keypair();
    manager
        .add_peer(PeerInfo {
            public_key: v6_narrow_keypair.public,
            endpoints: vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2)),
                30003,
            )],
            virtual_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 1, 0, 0, 0, 0, 1)),
            routes: vec![IpNet::from_str("fd00:1:1::/64").unwrap()],
            link_state: mesh::transport::SharedLinkState::new(),
        })
        .unwrap();

    assert_eq!(
        manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 42))),
        Some(v4_narrow_keypair.public)
    );
    assert_eq!(
        manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 1, 200, 42))),
        Some(v4_wide_keypair.public)
    );
    assert_eq!(
        manager.lookup_route(IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 1, 0, 0, 0, 0, 42))),
        Some(v6_narrow_keypair.public)
    );
    assert_eq!(
        manager.lookup_route(IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 2, 0, 0, 0, 0, 42))),
        Some(v6_wide_keypair.public)
    );
}

#[test]
fn test_peer_manager_multiple_routes() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();

    let peer_info = PeerInfo {
        public_key: keypair.public,
        endpoints: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            30003,
        )],
        virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        routes: vec![
            IpNet::from_str("10.0.1.0/24").unwrap(),
            IpNet::from_str("10.0.2.0/24").unwrap(),
            IpNet::from_str("192.168.100.0/24").unwrap(),
        ],
        link_state: mesh::transport::SharedLinkState::new(),
    };

    manager.add_peer(peer_info).unwrap();

    assert_eq!(manager.route_count(), 3);

    let route1 = manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50)));
    assert!(route1.is_some());
    assert_eq!(route1.unwrap(), keypair.public);

    let route2 = manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 50)));
    assert!(route2.is_some());
    assert_eq!(route2.unwrap(), keypair.public);

    let route3 = manager.lookup_route(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 50)));
    assert!(route3.is_some());
    assert_eq!(route3.unwrap(), keypair.public);
}

#[test]
fn test_peer_manager_concurrent_access() {
    let manager = Arc::new(PeerManager::new());
    let mut handles = vec![];

    for i in 0..10 {
        let manager_clone = Arc::clone(&manager);
        let handle = thread::spawn(move || {
            let peer_info = create_test_peer_info(i);
            manager_clone.add_peer(peer_info).unwrap();
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(manager.peer_count(), 10);
}

#[test]
fn test_peer_manager_update_link_state() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;

    manager.add_peer(peer_info).unwrap();

    let mut new_state = mesh::transport::LinkState::new();
    new_state.quic_timeout();
    new_state.quic_timeout();
    new_state.quic_timeout();

    manager.update_link_state(&public_key, new_state);
}

#[test]
fn test_peer_manager_get_link_state_returns_actual_state() {
    let manager = PeerManager::new();
    let peer_info = create_test_peer_info(1);
    let public_key = peer_info.public_key;

    manager.add_peer(peer_info).unwrap();

    let new_state = create_unhealthy_link_state();
    let expected_last_seen = new_state.last_seen();
    manager.update_link_state(&public_key, new_state);

    let retrieved = manager.get_link_state(&public_key).unwrap();

    assert!(retrieved.should_reconnect());
    assert!(!retrieved.is_healthy());
    assert_eq!(retrieved.last_seen(), expected_last_seen);
}

#[test]
fn test_peer_manager_list_peers() {
    let manager = PeerManager::new();

    let peer1 = create_test_peer_info(1);
    let key1 = peer1.public_key;
    manager.add_peer(peer1).unwrap();

    let peer2 = create_test_peer_info(2);
    let key2 = peer2.public_key;
    manager.add_peer(peer2).unwrap();

    let peers = manager.list_peers();
    assert_eq!(peers.len(), 2);
    assert!(peers.contains(&key1));
    assert!(peers.contains(&key2));
}

#[test]
fn test_peer_manager_ipv6_route() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();

    let peer_info = PeerInfo {
        public_key: keypair.public,
        endpoints: vec![SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            30003,
        )],
        virtual_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        routes: vec![IpNet::from_str("fd00::/48").unwrap()],
        link_state: mesh::transport::SharedLinkState::new(),
    };

    manager.add_peer(peer_info).unwrap();

    let dst_ip = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x100));
    let route = manager.lookup_route(dst_ip);

    assert!(route.is_some());
    assert_eq!(route.unwrap(), keypair.public);
}

#[test]
fn test_peer_manager_reject_duplicate_route() {
    let manager = PeerManager::new();

    let peer_info1 = create_test_peer_info(1);
    let public_key1 = peer_info1.public_key;

    let keypair2 = generate_test_keypair();
    let peer_info2 = PeerInfo {
        public_key: keypair2.public,
        endpoints: vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
            30003,
        )],
        virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 9, 2)),
        routes: vec![IpNet::from_str("10.0.1.0/24").unwrap()],
        link_state: mesh::transport::SharedLinkState::new(),
    };

    manager.add_peer(peer_info1).unwrap();

    let error = manager.add_peer(peer_info2).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("route prefix 10.0.1.0/24 is already assigned to another peer")
    );
    assert_eq!(manager.peer_count(), 1);
    assert_eq!(manager.route_count(), 1);
    assert_eq!(
        manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 42))),
        Some(public_key1)
    );
}

#[test]
fn test_route_add_remove() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();
    let public_key = keypair.public;

    manager
        .add_peer(PeerInfo {
            public_key,
            endpoints: vec![SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1)),
                30003,
            )],
            virtual_ip: IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 1)),
            routes: vec![
                IpNet::from_str("10.20.0.0/16").unwrap(),
                IpNet::from_str("fd00:2::/48").unwrap(),
            ],
            link_state: mesh::transport::SharedLinkState::new(),
        })
        .unwrap();

    assert_eq!(
        manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 1))),
        Some(public_key)
    );
    assert_eq!(
        manager.lookup_route(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 99))),
        Some(public_key)
    );

    manager.remove_peer(&public_key);

    assert_eq!(manager.route_count(), 0);
    assert_eq!(
        manager.lookup_route(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 1))),
        None
    );
    assert_eq!(
        manager.lookup_route(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 99))),
        None
    );
}

#[test]
fn test_peer_manager_remove_nonexistent_peer() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();

    manager.remove_peer(&keypair.public);
    assert_eq!(manager.peer_count(), 0);
}

#[test]
fn test_peer_manager_update_nonexistent_link_state() {
    let manager = PeerManager::new();
    let keypair = generate_test_keypair();

    let state = mesh::transport::LinkState::new();
    manager.update_link_state(&keypair.public, state);
}
