use bytes::Bytes;
use ed25519_dalek::SigningKey;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use tokio::sync::mpsc;

use mesh::app::{
    build_endpoint_report_addrs, dedup_socket_addrs_stable, drain_transport_batch,
    has_established_session_for_candidates, parse_advertise_routes, socket_addrs_to_wire,
};
use mesh::control::p2p_worker::{P2pConfig, P2pWorker};
use mesh::control::peer_manager::PeerManager;
use mesh::control::session::Session;
use mesh::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use mesh::proto::node_record::{AdvertisedRoute, Endpoint, NodeRecord};
use mesh::transport::dual_link::{
    DualLinkRuntime, DualLinkTransport, SelectionPolicy, SendTimeouts,
};

#[test]
fn dedup_socket_addrs_stable_keeps_first_seen_order() {
    let a: SocketAddr = "159.75.182.249:30003".parse().unwrap();
    let b: SocketAddr = "[2402:4e00:1013:e500::1]:30003".parse().unwrap();
    let c: SocketAddr = "198.51.100.9:40000".parse().unwrap();

    let deduped = dedup_socket_addrs_stable(&[a, b, a, c, b, c]);
    assert_eq!(deduped, vec![a, b, c]);
}

#[test]
fn socket_addrs_to_wire_filters_loopback_and_unspecified() {
    let addrs = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1002, 0, 0)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1003)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 1004, 0, 0)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 1005)),
    ];

    let wire = socket_addrs_to_wire(&addrs);
    let propagated: Vec<SocketAddr> = wire
        .into_iter()
        .map(mesh::proto::node_record::Endpoint::from)
        .map(|e| e.addr)
        .collect();

    assert_eq!(propagated.len(), 1);
    assert_eq!(
        propagated[0],
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 1005))
    );
}

#[test]
fn build_endpoint_report_addrs_keeps_manual_private_and_filters_auto_private() {
    let mut local_record = NodeRecord::new(
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        vec![
            Endpoint::new_quic(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(192, 168, 1, 20),
                12000,
            ))),
            Endpoint::new_quic(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                12001,
            ))),
        ],
        vec![],
        1,
        1,
        0,
        None,
    );
    local_record
        .sign(&SigningKey::from_bytes(&[9; 32]))
        .unwrap();

    let local_addrs = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 13000)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 13001)),
    ];

    let addrs = build_endpoint_report_addrs(&local_record, &local_addrs);
    assert_eq!(addrs.len(), 2);
    assert!(addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(192, 168, 1, 20),
        12000,
    ))));
    assert!(addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(8, 8, 8, 8),
        13000,
    ))));
    assert!(!addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(10, 1, 2, 3),
        13001,
    ))));
    assert!(!addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        12001,
    ))));
}

#[test]
fn parse_advertise_routes_parses_and_dedups() {
    let routes = parse_advertise_routes(
        Some("192.168.2.1/24,192.168.2.0/24,fd00::/64"),
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
    )
    .unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(
        routes[0],
        AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()
    );
    assert_eq!(
        routes[1],
        AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)), 64).unwrap()
    );
}

#[test]
fn parse_advertise_routes_rejects_local_host_route() {
    let err = parse_advertise_routes(
        Some("10.10.0.1/32"),
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
    )
    .unwrap_err();
    assert!(err.to_string().contains("local virtual ip host route"));
}

#[test]
fn parse_advertise_routes_rejects_invalid_cidr() {
    let err = parse_advertise_routes(Some("192.168.2.0"), IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)))
        .unwrap_err();
    assert!(err.to_string().contains("invalid CIDR"));
}

#[tokio::test]
async fn drain_transport_batch_limits_size_and_preserves_order() {
    let (tx, mut rx) = mpsc::channel(8);
    tx.send(Bytes::from_static(b"a")).await.unwrap();
    tx.send(Bytes::from_static(b"b")).await.unwrap();
    tx.send(Bytes::from_static(b"c")).await.unwrap();

    let first = rx.recv().await.unwrap();
    let mut batch = Vec::new();
    drain_transport_batch(&mut batch, first, &mut rx, 2);

    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0], Bytes::from_static(b"a"));
    assert_eq!(batch[1], Bytes::from_static(b"b"));

    let remaining = rx.recv().await.unwrap();
    assert_eq!(remaining, Bytes::from_static(b"c"));
}

#[tokio::test]
async fn drain_transport_batch_handles_disconnected_channel() {
    let (tx, mut rx) = mpsc::channel(2);
    tx.send(Bytes::from_static(b"one")).await.unwrap();
    drop(tx);

    let first = rx.recv().await.unwrap();
    let mut batch = Vec::new();
    drain_transport_batch(&mut batch, first, &mut rx, 8);

    assert_eq!(batch, vec![Bytes::from_static(b"one")]);
}

fn build_record(seed: u8, vip: IpAddr, endpoints: Vec<Endpoint>) -> NodeRecord {
    let mut record = NodeRecord::new(vip, endpoints, vec![], 1, 1, 0, None);
    record.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
    record
}

#[tokio::test]
async fn established_session_for_candidates_accepts_single_side_connection() {
    let peers = Arc::new(PeerManager::new());
    let local = build_record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), vec![]);
    peers.set_local_node_id(local.node_id);
    let _ = peers.upsert_record(local.clone(), 1);

    let sessions = Arc::new(SessionManager::new(local.node_id));
    let worker = P2pWorker::new(
        peers.clone(),
        sessions.clone(),
        local,
        Arc::new(SigningKey::from_bytes(&[1; 32])),
        P2pConfig::default(),
    );

    let candidate: SocketAddr = "198.51.100.10:32000".parse().unwrap();
    let remote = build_record(
        2,
        IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)),
        vec![Endpoint::new_quic(candidate)],
    );
    let remote_node_id = remote.node_id;
    let _ = peers.upsert_record(remote, 2);

    assert!(!has_established_session_for_candidates(
        &worker,
        &[candidate]
    ));

    let (quic_send_tx, _quic_send_rx) = mpsc::channel(8);
    let (_quic_in_tx, quic_in_rx) = mpsc::channel(8);
    let transport = DualLinkTransport::new(
        quic_send_tx,
        quic_in_rx,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
    );
    let session = Session::new(
        remote_node_id,
        transport,
        DualLinkRuntime::new(tokio::spawn(async {}), tokio::spawn(async {})),
    );
    let (data_tx, _data_rx) = mpsc::channel(8);
    sessions.insert(
        remote_node_id,
        SessionHandle {
            session_id: 0,
            session,
            data_tx,
            kind: SessionKind::Quic,
        },
    );

    assert!(has_established_session_for_candidates(
        &worker,
        &[candidate]
    ));
}
