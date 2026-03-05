use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use mesh::control::p2p_worker::{P2pConfig, P2pWorker};
use mesh::control::peer_manager::PeerManager;
use mesh::control::session_manager::SessionManager;
use mesh::proto::node_record::{NodeId, NodeRecord};

fn local_record(seed: u8, vip: IpAddr) -> NodeRecord {
    let mut r = NodeRecord::new(vip, vec![], vec![], 1, 1, 0, None);
    r.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
    r
}

fn local_signing_key(seed: u8) -> Arc<SigningKey> {
    Arc::new(SigningKey::from_bytes(&[seed; 32]))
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

    let worker = P2pWorker::new(
        peers.clone(),
        sessions,
        local,
        local_signing_key(0),
        P2pConfig::default(),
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

    let worker = P2pWorker::new(
        peers,
        sessions,
        local,
        local_signing_key(0),
        P2pConfig::default(),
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
