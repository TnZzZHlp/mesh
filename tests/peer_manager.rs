use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use ed25519_dalek::SigningKey;
use mesh::control::peer_manager::{PeerManager, UpdateResult};
use mesh::proto::node_record::{AdvertisedRoute, Endpoint, NodeRecord, TransportKind};
use mesh::transport::link_state::{LinkEvent, LinkPath};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn record(seed: u8, vip: IpAddr, epoch: u64, ts_ms: u64) -> NodeRecord {
    let key = signing_key(seed);
    let mut record = NodeRecord::new(
        vip,
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3000)),
            transport: TransportKind::Quic,
        }],
        vec![],
        epoch,
        ts_ms,
        0,
        None,
    );
    record.sign(&key).unwrap();
    record
}

fn record_with_routes(seed: u8, vip: IpAddr, routes: Vec<AdvertisedRoute>) -> NodeRecord {
    let key = signing_key(seed);
    let mut record = NodeRecord::new(
        vip,
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3000)),
            transport: TransportKind::Quic,
        }],
        routes,
        1,
        1,
        0,
        None,
    );
    record.sign(&key).unwrap();
    record
}

#[test]
fn insert_and_resolve() {
    let manager = PeerManager::new();
    let r = record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1);
    assert_eq!(manager.upsert_record(r.clone(), 10), UpdateResult::Inserted);

    let route = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)))
        .unwrap();
    assert_eq!(route.node_id, r.node_id);
    assert_eq!(route.path, LinkPath::QuicDirect);
}

#[test]
fn stale_record_is_ignored() {
    let manager = PeerManager::new();
    let old = record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 2, 20);
    let stale = record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 2, 19);
    assert_eq!(manager.upsert_record(old, 10), UpdateResult::Inserted);
    assert_eq!(manager.upsert_record(stale, 11), UpdateResult::IgnoredStale);
}

#[test]
fn reject_duplicate_virtual_ip_on_insert() {
    let manager = PeerManager::new();
    let first = record(13, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)), 1, 1);
    let second = record(14, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)), 1, 1);
    assert_eq!(
        manager.upsert_record(first.clone(), 10),
        UpdateResult::Inserted
    );
    assert_eq!(
        manager.upsert_record(second, 11),
        UpdateResult::RejectedDuplicateVirtualIp
    );

    let route = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)))
        .unwrap();
    assert_eq!(route.node_id, first.node_id);
}

#[test]
fn reject_change_ip_to_existing_owner() {
    let manager = PeerManager::new();
    let node_a_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 21));
    let node_b_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 22));
    let node_a = record(15, node_a_ip, 1, 1);
    let node_b = record(16, node_b_ip, 1, 1);
    assert_eq!(
        manager.upsert_record(node_a.clone(), 10),
        UpdateResult::Inserted
    );
    assert_eq!(
        manager.upsert_record(node_b.clone(), 11),
        UpdateResult::Inserted
    );

    let node_a_conflict = record(15, node_b_ip, 2, 2);
    assert_eq!(
        manager.upsert_record(node_a_conflict, 12),
        UpdateResult::RejectedDuplicateVirtualIp
    );

    let route_a = manager.resolve_dst(node_a_ip).unwrap();
    let route_b = manager.resolve_dst(node_b_ip).unwrap();
    assert_eq!(route_a.node_id, node_a.node_id);
    assert_eq!(route_b.node_id, node_b.node_id);
}

#[test]
fn allow_same_node_update_same_ip() {
    let manager = PeerManager::new();
    let vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 23));
    let old = record(17, vip, 1, 1);
    let newer = record(17, vip, 1, 2);
    assert_eq!(manager.upsert_record(old, 10), UpdateResult::Inserted);
    assert_eq!(manager.upsert_record(newer, 11), UpdateResult::Updated);
}

#[test]
fn link_event_updates_routing_path() {
    let manager = PeerManager::new();
    let r = record(3, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 1, 1);
    let node_id = r.node_id;
    manager.upsert_record(r, 10);

    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 1);
    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 2);
    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 3);

    let route = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)))
        .unwrap();
    assert_eq!(route.path, LinkPath::QuicDirect);
}

#[test]
fn resolve_ipv6_destination() {
    let manager = PeerManager::new();
    let mut r = NodeRecord::new(
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
        vec![Endpoint {
            addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3000, 0, 0)),
            transport: TransportKind::Quic,
        }],
        vec![],
        1,
        1,
        0,
        None,
    );
    r.sign(&signing_key(9)).unwrap();
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r, 1), UpdateResult::Inserted);

    let route = manager
        .resolve_dst(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)))
        .unwrap();
    assert_eq!(route.node_id, node_id);
}

#[test]
fn resolve_destination_from_advertised_route() {
    let manager = PeerManager::new();
    let record = record_with_routes(
        30,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 30)),
        vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()],
    );
    let node_id = record.node_id;
    assert_eq!(manager.upsert_record(record, 1), UpdateResult::Inserted);

    let decision = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9)))
        .unwrap();
    assert_eq!(decision.node_id, node_id);
}

#[test]
fn resolve_destination_prefers_virtual_ip_over_advertised_route() {
    let manager = PeerManager::new();
    let with_advertised = record_with_routes(
        31,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 31)),
        vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 0)), 16).unwrap()],
    );
    let exact = record(32, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 32)), 1, 1);
    let exact_node_id = exact.node_id;

    assert_eq!(
        manager.upsert_record(with_advertised, 1),
        UpdateResult::Inserted
    );
    assert_eq!(manager.upsert_record(exact, 2), UpdateResult::Inserted);

    let decision = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 32)))
        .unwrap();
    assert_eq!(decision.node_id, exact_node_id);
}

#[test]
fn overlapping_advertised_routes_longest_prefix_wins() {
    let manager = PeerManager::new();
    let first = record_with_routes(
        33,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 33)),
        vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 16).unwrap()],
    );
    let first_node_id = first.node_id;
    let second = record_with_routes(
        34,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 34)),
        vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 0)), 24).unwrap()],
    );
    let second_node_id = second.node_id;

    assert_eq!(manager.upsert_record(first, 1), UpdateResult::Inserted);
    assert_eq!(manager.upsert_record(second, 2), UpdateResult::Inserted);

    let decision = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 1)))
        .unwrap();
    assert_eq!(decision.node_id, second_node_id);

    let decision = manager
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)))
        .unwrap();
    assert_eq!(decision.node_id, first_node_id);

    let effective = manager.effective_advertised_routes();
    assert_eq!(effective.len(), 2);
}

#[test]
fn resolve_ipv6_destination_from_advertised_route() {
    let manager = PeerManager::new();
    let record = record_with_routes(
        35,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 35)),
        vec![
            AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 0)), 64)
                .unwrap(),
        ],
    );
    let node_id = record.node_id;
    assert_eq!(manager.upsert_record(record, 1), UpdateResult::Inserted);

    let decision = manager
        .resolve_dst(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 8)))
        .unwrap();
    assert_eq!(decision.node_id, node_id);
}

#[test]
fn list_peers_keeps_record_and_observed_for_same_addr() {
    let manager = PeerManager::new();
    let r = record(4, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 8)), 1, 1);
    let node_id = r.node_id;
    let same_addr = r.endpoints[0].addr;

    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);
    manager.add_observed_endpoint(node_id, same_addr);

    let peers = manager.list_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].endpoints, vec![same_addr.to_string()]);
}

#[test]
fn observed_endpoint_visible_when_record_has_none() {
    let manager = PeerManager::new();
    let key = signing_key(5);
    let mut r = NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
        vec![],
        vec![],
        1,
        1,
        0,
        None,
    );
    r.sign(&key).unwrap();
    let node_id = r.node_id;

    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 10), 39521));
    manager.add_observed_endpoint(node_id, observed);
    manager.add_observed_endpoint(node_id, observed);

    let peers = manager.list_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].endpoints, vec![observed.to_string()]);
}

#[test]
fn resolve_prefers_recent_learned_then_configured() {
    let manager = PeerManager::new();
    let r = record(6, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 1, 1);
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 1), 41001));
    let configured = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 41002));
    let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 2), 41003));

    manager.add_private_endpoint_at(node_id, private, 100);
    manager.add_configured_endpoint(node_id, configured, 200);
    manager.add_observed_endpoint_at(node_id, observed, 300);

    let route = manager
        .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 350, 1_000)
        .unwrap();

    let ordered: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();
    assert_eq!(ordered[0], observed);
    assert_eq!(ordered[1], private);
    assert_eq!(ordered[2], configured);
}

#[test]
fn resolve_filters_expired_learned_endpoints() {
    let manager = PeerManager::new();
    let r = record(7, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 1, 1);
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r.clone(), 10), UpdateResult::Inserted);

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 9), 42000));
    manager.add_observed_endpoint_at(node_id, observed, 100);

    let route = manager
        .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 5_000, 50)
        .unwrap();
    let addrs: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();

    assert!(!addrs.contains(&observed));
    assert!(addrs.contains(&r.endpoints[0].addr));
}

#[test]
fn endpoint_info_snapshot_contains_only_public_addrs() {
    let manager = PeerManager::new();
    let r = record(8, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 12)), 1, 1);
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 7), 43000));
    let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 43001));

    manager.apply_endpoint_info(node_id, vec![observed, private], 555);

    let snapshot = manager.endpoint_info(node_id).unwrap();
    assert_eq!(snapshot.addrs.len(), 1);
    assert!(snapshot.addrs.contains(&observed));
    assert!(!snapshot.addrs.contains(&private));
    assert_eq!(snapshot.ts_ms, 555);
}

#[test]
fn connection_candidates_filters_loopback_and_unspecified() {
    let manager = PeerManager::new();
    let mut r = NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 14)),
        vec![
            Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5001)),
                transport: TransportKind::Quic,
            },
            Endpoint {
                addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5002, 0, 0)),
                transport: TransportKind::Quic,
            },
            Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5003)),
                transport: TransportKind::Quic,
            },
            Endpoint {
                addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5004, 0, 0)),
                transport: TransportKind::Quic,
            },
        ],
        vec![],
        1,
        1,
        0,
        None,
    );
    r.sign(&signing_key(12)).unwrap();
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

    let valid_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 20), 5005));
    let valid_v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 20),
        5006,
        0,
        0,
    ));
    manager.add_observed_endpoint_at(
        node_id,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6001)),
        101,
    );
    manager.add_observed_endpoint_at(
        node_id,
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 6002, 0, 0)),
        102,
    );
    manager.add_observed_endpoint_at(
        node_id,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 6003)),
        103,
    );
    manager.add_observed_endpoint_at(
        node_id,
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 6004, 0, 0)),
        104,
    );
    manager.add_observed_endpoint_at(
        node_id,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 1, 8), 6005)),
        105,
    );
    manager.add_observed_endpoint_at(node_id, valid_v4, 105);
    manager.add_observed_endpoint_at(node_id, valid_v6, 106);

    let candidates = manager.connection_candidates(node_id, 200, 1_000);
    assert!(candidates.contains(&valid_v4));
    assert!(candidates.contains(&valid_v6));
    assert!(!candidates.contains(&SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 1, 1, 8),
        6005,
    ))));
    assert!(!candidates.iter().any(|a| a.ip().is_loopback()));
    assert!(!candidates.iter().any(|a| a.ip().is_unspecified()));
}

#[test]
fn endpoint_report_snapshot_splits_local_and_learned_rows() {
    let manager = PeerManager::new();

    let local = record(9, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 1, 1);
    let local_node_id = local.node_id;
    assert_eq!(manager.upsert_record(local, 10), UpdateResult::Inserted);
    manager.set_local_node_id(local_node_id);

    let remote = record(10, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1);
    let remote_node_id = remote.node_id;
    assert_eq!(manager.upsert_record(remote, 11), UpdateResult::Inserted);

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 33), 44000));
    let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 23), 44001));
    manager.add_observed_endpoint_at(remote_node_id, observed, 2000);
    manager.add_private_endpoint_at(remote_node_id, private, 1999);

    let report = manager.endpoint_report_snapshot();
    let local_row = report.local.expect("local row should exist");
    assert_eq!(local_row.virtual_ip, "10.10.0.1");

    assert_eq!(report.learned.len(), 1);
    assert_eq!(report.learned[0].virtual_ip, "10.10.0.2");
    assert!(
        report.learned[0]
            .learned_addrs
            .contains(&observed.to_string())
    );
    assert!(
        report.learned[0]
            .learned_addrs
            .contains(&private.to_string())
    );
    assert_eq!(report.learned[0].latest_ts_ms, 2000);
}

#[test]
fn list_peers_contains_active_path() {
    let manager = PeerManager::new();
    let r = record(11, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 13)), 1, 1);
    let node_id = r.node_id;
    assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 1);
    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 2);
    manager.report_link_event(node_id, LinkEvent::QuicTimeout, 3);

    let peers = manager.list_peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].active_path, "quic-direct");
}
