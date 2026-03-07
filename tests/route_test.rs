use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ed25519_dalek::{SigningKey, VerifyingKey};
use ipnet::IpNet;

use mesh::control::PeerInfo;
use mesh::route::{collect_system_routes, filter_installable_system_routes};
use mesh::transport::SharedLinkState;

fn create_test_key(seed: u8) -> VerifyingKey {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    let signing_key = SigningKey::from_bytes(&bytes);
    signing_key.verifying_key()
}

fn create_peer_info(public_key: VerifyingKey, allowed_ips: Vec<IpNet>) -> PeerInfo {
    PeerInfo {
        public_key,
        endpoints: vec![SocketAddr::from(([127, 0, 0, 1], 30003))],
        virtual_ip: IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)),
        allowed_ips,
        link_state: SharedLinkState::new(),
    }
}

#[test]
fn test_collect_system_routes_empty_peers() {
    let peers: Vec<&PeerInfo> = vec![];
    let routes = collect_system_routes(peers);
    assert!(routes.is_empty());
}

#[test]
fn test_collect_system_routes_single_peer_with_routes() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
    ];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&allowed_ips[0]));
    assert!(routes.contains(&allowed_ips[1]));
}

#[test]
fn test_collect_system_routes_multiple_peers() {
    let key1 = create_test_key(1);
    let key2 = create_test_key(2);
    let allowed_ips1: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
    let allowed_ips2: Vec<IpNet> = vec!["10.0.2.0/24".parse().unwrap()];

    let peer1 = create_peer_info(key1, allowed_ips1);
    let peer2 = create_peer_info(key2, allowed_ips2);

    let routes = collect_system_routes([&peer1, &peer2]);

    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&"10.0.1.0/24".parse::<IpNet>().unwrap()));
    assert!(routes.contains(&"10.0.2.0/24".parse::<IpNet>().unwrap()));
}

#[test]
fn test_collect_system_routes_peer_with_empty_allowed_ips() {
    let key = create_test_key(1);
    let peer = create_peer_info(key, vec![]);
    let routes = collect_system_routes([&peer]);
    assert!(routes.is_empty());
}

#[test]
fn test_collect_system_routes_ipv6_routes() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec![
        "fd00:1::/64".parse().unwrap(),
        "fd00:2::/64".parse().unwrap(),
    ];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&allowed_ips[0]));
    assert!(routes.contains(&allowed_ips[1]));
}

#[test]
fn test_collect_system_routes_mixed_ipv4_ipv6() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> =
        vec!["10.0.1.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&allowed_ips[0]));
    assert!(routes.contains(&allowed_ips[1]));
}

#[test]
fn test_filter_installable_routes_empty_input() {
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&[], &existing);
    assert!(filtered.is_empty());
}

#[test]
fn test_filter_installable_routes_none_exist() {
    let routes: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.2.0/24".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 2);
    assert!(filtered.contains(&routes[0]));
    assert!(filtered.contains(&routes[1]));
}

#[test]
fn test_filter_installable_routes_all_exist() {
    let routes: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.2.0/24".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = routes.iter().copied().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert!(filtered.is_empty());
}

#[test]
fn test_filter_installable_routes_some_exist() {
    let routes: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.2.0/24".parse().unwrap(),
        "10.0.3.0/24".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = vec![routes[0], routes[1]].into_iter().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[2]));
}

#[test]
fn test_filter_installable_routes_ipv6() {
    let routes: Vec<IpNet> = vec![
        "fd00:1::/64".parse().unwrap(),
        "fd00:2::/64".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = vec![routes[0]].into_iter().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[1]));
}

#[test]
fn test_filter_installable_routes_mixed_ipv4_ipv6() {
    let routes: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()];
    let existing: HashSet<IpNet> = vec![routes[0]].into_iter().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[1]));
}

#[test]
fn test_filter_installable_routes_preserves_order() {
    let routes: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.2.0/24".parse().unwrap(),
        "10.0.3.0/24".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = vec![routes[1]].into_iter().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0], routes[0]);
    assert_eq!(filtered[1], routes[2]);
}

#[test]
fn test_collect_system_routes_single_host_ipv4() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec!["10.0.0.1/32".parse().unwrap()];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 1);
    assert!(routes.contains(&allowed_ips[0]));
}

#[test]
fn test_collect_system_routes_single_host_ipv6() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec!["fd00::1/128".parse().unwrap()];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 1);
    assert!(routes.contains(&allowed_ips[0]));
}

#[test]
fn test_collect_system_routes_default_route_ipv4() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 1);
    assert!(routes.contains(&allowed_ips[0]));
}

#[test]
fn test_collect_system_routes_default_route_ipv6() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec!["::/0".parse().unwrap()];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 1);
    assert!(routes.contains(&allowed_ips[0]));
}

#[test]
fn test_collect_system_routes_preserves_order() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.2.0/24".parse().unwrap(),
        "10.0.3.0/24".parse().unwrap(),
    ];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes, allowed_ips);
}

#[test]
fn test_collect_system_routes_multiple_peers_preserves_order() {
    let key1 = create_test_key(1);
    let key2 = create_test_key(2);
    let allowed_ips1: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
    let allowed_ips2: Vec<IpNet> = vec!["10.0.2.0/24".parse().unwrap()];

    let peer1 = create_peer_info(key1, allowed_ips1.clone());
    let peer2 = create_peer_info(key2, allowed_ips2.clone());

    let routes = collect_system_routes([&peer1, &peer2]);

    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0], allowed_ips1[0]);
    assert_eq!(routes[1], allowed_ips2[0]);
}

#[test]
fn test_collect_system_routes_duplicate_routes_from_different_peers() {
    let key1 = create_test_key(1);
    let key2 = create_test_key(2);
    let allowed_ips: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];

    let peer1 = create_peer_info(key1, allowed_ips.clone());
    let peer2 = create_peer_info(key2, allowed_ips.clone());

    let routes = collect_system_routes([&peer1, &peer2]);

    assert_eq!(routes.len(), 2);
    assert!(routes.contains(&allowed_ips[0]));
}

#[test]
fn test_collect_system_routes_large_route_count() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = (0..100)
        .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
        .collect();
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 100);
    for route in &allowed_ips {
        assert!(routes.contains(route));
    }
}

#[test]
fn test_collect_system_routes_various_prefix_lengths_ipv4() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().unwrap(),
        "192.168.0.0/16".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
        "192.168.1.1/32".parse().unwrap(),
    ];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 4);
    for route in &allowed_ips {
        assert!(routes.contains(route));
    }
}

#[test]
fn test_collect_system_routes_various_prefix_lengths_ipv6() {
    let key = create_test_key(1);
    let allowed_ips: Vec<IpNet> = vec![
        "fd00::/8".parse().unwrap(),
        "fd00:1::/32".parse().unwrap(),
        "fd00:1:2::/48".parse().unwrap(),
        "fd00:1:2:3::/64".parse().unwrap(),
        "fd00::1/128".parse().unwrap(),
    ];
    let peer = create_peer_info(key, allowed_ips.clone());
    let routes = collect_system_routes([&peer]);

    assert_eq!(routes.len(), 5);
    for route in &allowed_ips {
        assert!(routes.contains(route));
    }
}

#[test]
fn test_filter_installable_routes_single_host_ipv4() {
    let routes: Vec<IpNet> = vec!["10.0.0.1/32".parse().unwrap()];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_single_host_ipv6() {
    let routes: Vec<IpNet> = vec!["fd00::1/128".parse().unwrap()];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_default_route_ipv4() {
    let routes: Vec<IpNet> = vec!["0.0.0.0/0".parse().unwrap()];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_default_route_ipv6() {
    let routes: Vec<IpNet> = vec!["::/0".parse().unwrap()];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_single_host_already_exists() {
    let routes: Vec<IpNet> = vec!["10.0.0.1/32".parse().unwrap()];
    let existing: HashSet<IpNet> = routes.iter().copied().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert!(filtered.is_empty());
}

#[test]
fn test_filter_installable_routes_large_route_count() {
    let routes: Vec<IpNet> = (0..100)
        .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
        .collect();
    let existing: HashSet<IpNet> = routes.iter().take(50).copied().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 50);
    for route in routes.iter().skip(50) {
        assert!(filtered.contains(route));
    }
}

#[test]
fn test_filter_installable_routes_various_prefix_lengths() {
    let routes: Vec<IpNet> = vec![
        "10.0.0.0/8".parse().unwrap(),
        "192.168.0.0/16".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
        "192.168.1.1/32".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = vec![routes[1]].into_iter().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 3);
    assert!(filtered.contains(&routes[0]));
    assert!(filtered.contains(&routes[2]));
    assert!(filtered.contains(&routes[3]));
}

#[test]
fn test_filter_installable_routes_broader_prefix_not_filtered_by_specific() {
    let routes: Vec<IpNet> = vec!["10.0.0.0/16".parse().unwrap()];
    let existing: HashSet<IpNet> = vec!["10.0.1.0/24".parse::<IpNet>().unwrap()]
        .into_iter()
        .collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_specific_prefix_not_filtered_by_broader() {
    let routes: Vec<IpNet> = vec!["10.0.1.0/24".parse().unwrap()];
    let existing: HashSet<IpNet> = vec!["10.0.0.0/16".parse::<IpNet>().unwrap()]
        .into_iter()
        .collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 1);
    assert!(filtered.contains(&routes[0]));
}

#[test]
fn test_filter_installable_routes_duplicate_routes_in_input() {
    let routes: Vec<IpNet> = vec![
        "10.0.1.0/24".parse().unwrap(),
        "10.0.1.0/24".parse().unwrap(),
    ];
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0], routes[0]);
    assert_eq!(filtered[1], routes[1]);
}

#[test]
fn test_filter_installable_routes_all_routes_exist() {
    let routes: Vec<IpNet> = (0..10)
        .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
        .collect();
    let existing: HashSet<IpNet> = routes.iter().copied().collect();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert!(filtered.is_empty());
}

#[test]
fn test_filter_installable_routes_no_routes_exist() {
    let routes: Vec<IpNet> = (0..10)
        .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
        .collect();
    let existing: HashSet<IpNet> = HashSet::new();
    let filtered = filter_installable_system_routes(&routes, &existing);

    assert_eq!(filtered.len(), 10);
    for route in &routes {
        assert!(filtered.contains(route));
    }
}
