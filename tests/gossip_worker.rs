use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use mesh::control::gossip_worker::{GossipConfig, GossipWorker, gossip_sync_loop};
use mesh::control::peer_manager::PeerManager;
use mesh::control::session_manager::SessionManager;
use mesh::proto::gossip::GossipPush;
use mesh::proto::node_record::{Endpoint, NodeId, NodeRecord, TransportKind};
use mesh::proto::wire::{GossipSyncWire, WireMessage};
use tokio::sync::mpsc;

fn record(seed: u8, vip: IpAddr, epoch: u64, ts_ms: u64) -> NodeRecord {
    let mut record = NodeRecord::new(
        vip,
        vec![Endpoint {
            addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1000)),
            transport: TransportKind::Quic,
        }],
        vec![],
        epoch,
        ts_ms,
        0,
        None,
    );
    record.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
    record
}

fn local_record(seed: u8, vip: IpAddr) -> NodeRecord {
    let mut r = NodeRecord::new(vip, vec![], vec![], 1, 1, 0, None);
    r.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
    r
}

fn local_signing_key(seed: u8) -> Arc<SigningKey> {
    Arc::new(SigningKey::from_bytes(&[seed; 32]))
}

#[test]
fn gossip_pull_requests_unknown_records() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
    peers.upsert_record(record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 1, 1), 1);
    let worker = GossipWorker::new(
        peers,
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );

    let mut remote_sync = worker.build_sync();
    remote_sync
        .digests
        .push(record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1).digest());
    let (pull, _missing) = worker.handle_sync(&remote_sync);
    assert_eq!(pull.want.len(), 1);
}

#[tokio::test]
async fn gossip_push_applies_remote_record() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
    let worker = GossipWorker::new(
        peers.clone(),
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );
    let push = GossipPush {
        records: vec![record(3, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 1, 1)],
    };
    let (tx, _rx) = mpsc::channel(1);
    let stats = worker.apply_push(push, 1, tx);
    assert_eq!(stats.inserted, 1);
    assert!(
        peers
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)))
            .is_some()
    );
}

#[test]
fn gossip_push_counts_duplicate_virtual_ip() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
    let existing = record(5, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)), 1, 1);
    let existing_node_id = existing.node_id;
    let _ = peers.upsert_record(existing, 1);

    let worker = GossipWorker::new(
        peers.clone(),
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );
    let push = GossipPush {
        records: vec![record(6, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)), 1, 1)],
    };
    let (tx, _rx) = mpsc::channel(1);
    let stats = worker.apply_push(push, 2, tx);
    assert_eq!(stats.duplicate, 1);

    let route = peers
        .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 6)))
        .unwrap();
    assert_eq!(route.node_id, existing_node_id);
}

#[test]
fn handle_gossip_message_sync_returns_pull() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
    let worker = GossipWorker::new(
        peers,
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );

    let mut remote_sync = worker.build_sync();
    remote_sync
        .digests
        .push(record(4, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 1, 1).digest());

    let msg = WireMessage::GossipSync(GossipSyncWire::from(remote_sync));
    let (tx, _rx) = mpsc::channel(1);
    let replies = worker.handle_gossip_message(&msg, 1, tx);

    assert!(
        replies
            .iter()
            .any(|r| matches!(r, WireMessage::GossipPull(_)))
    );
}

#[tokio::test]
async fn gossip_sync_loop_broadcasts() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local = local_record(0, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)));
    let worker = GossipWorker::new(
        peers,
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );
    let (tx, mut rx) = tokio::sync::broadcast::channel(1);

    let handle = tokio::spawn(gossip_sync_loop(
        worker,
        std::time::Duration::from_millis(10),
        tx,
    ));

    let msg = rx.recv().await.unwrap();
    assert!(matches!(msg, WireMessage::GossipSync(_)));

    handle.abort();
}

#[test]
fn add_observed_endpoint_resigns_local_record_and_updates_peer_store() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local_vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
    let local = local_record(0, local_vip);
    let initial_ts = local.ts_ms;
    let local_id = local.node_id;
    let _ = peers.upsert_record(local.clone(), initial_ts);

    let worker = GossipWorker::new(
        peers.clone(),
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );

    let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 10), 41000));
    worker.add_observed_endpoint(observed);

    let updated_local = worker.get_local_record();
    assert_eq!(updated_local.node_id, local_id);
    assert!(updated_local.has_endpoint(observed));
    assert!(updated_local.ts_ms > initial_ts);
    updated_local.verify().unwrap();

    let route = peers.resolve_dst(local_vip).unwrap();
    assert!(route.endpoints.iter().any(|e| e.addr == observed));
}

#[test]
fn add_observed_endpoint_ignores_non_public_addresses() {
    let peers = Arc::new(PeerManager::new());
    let sessions = Arc::new(SessionManager::new(NodeId([0; 32])));
    let local_vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
    let local = local_record(0, local_vip);
    let initial_ts = local.ts_ms;
    let _ = peers.upsert_record(local.clone(), initial_ts);

    let worker = GossipWorker::new(
        peers,
        sessions,
        local,
        local_signing_key(0),
        GossipConfig::default(),
    );

    worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::LOCALHOST,
        41001,
    )));
    worker.add_observed_endpoint(SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        41002,
        0,
        0,
    )));
    worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::UNSPECIFIED,
        41003,
    )));
    worker.add_observed_endpoint(SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::UNSPECIFIED,
        41004,
        0,
        0,
    )));
    worker.add_observed_endpoint(SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(192, 168, 10, 23),
        41005,
    )));

    let updated_local = worker.get_local_record();
    assert_eq!(updated_local.ts_ms, initial_ts);
    assert!(
        !updated_local.has_endpoint(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            41001,
        )))
    );
    assert!(
        !updated_local.has_endpoint(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 10, 23),
            41005,
        )))
    );
}
