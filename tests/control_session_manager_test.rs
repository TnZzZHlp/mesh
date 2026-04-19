use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use ipnet::IpNet;
use mesh::crypto::KeyPair;
use mesh::transport::{QuicEndpoint, SharedLinkState};
use mesh::{PeerInfo, PeerManager, Router, Session, SessionManager};

fn create_test_peer_info(id: u8, keypair: &KeyPair) -> PeerInfo {
    let public_key = keypair.public;
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, id)), 30003);
    let virtual_ip = IpAddr::V4(Ipv4Addr::new(10, 0, id, 1));
    let routes = vec![IpNet::from_str(&format!("10.0.{}.0/24", id)).unwrap()];

    PeerInfo {
        public_key,
        endpoints: vec![endpoint],
        virtual_ip,
        routes,
        link_state: SharedLinkState::new(),
    }
}

async fn create_session_pair() -> (Session, Session) {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    let server_addr = endpoint2.local_addr().unwrap();

    let connect_future = async {
        tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
            .await
            .expect("connection timeout")
    };

    let accept_future = async {
        let mut stream = pin!(endpoint2.accept());
        tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("accept timeout")
            .expect("no connection")
    };

    let (conn1, conn2_result) = tokio::join!(connect_future, accept_future);
    let conn2 = conn2_result.expect("accept failed");
    let conn1 = conn1.expect("connect failed");

    let session1 = Session::new(conn1, pub2, SharedLinkState::new());
    let session2 = Session::new(conn2, pub1, SharedLinkState::new());

    (session1, session2)
}

fn create_ipv4_packet(dst_ip: Ipv4Addr) -> Bytes {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[16..20].copy_from_slice(&dst_ip.octets());
    Bytes::from(packet)
}

#[tokio::test]
async fn test_session_manager_add_session() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair = KeyPair::generate();
    let (session, _) = create_session_pair().await;

    assert_eq!(session_manager.session_count(), 0);
    session_manager.add_session(keypair.public, session);
    assert_eq!(session_manager.session_count(), 1);
}

#[tokio::test]
async fn test_session_manager_remove_session() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair = KeyPair::generate();
    let (session, _) = create_session_pair().await;

    session_manager.add_session(keypair.public, session);
    assert_eq!(session_manager.session_count(), 1);

    session_manager.remove_session(&keypair.public);
    assert_eq!(session_manager.session_count(), 0);
}

#[tokio::test]
async fn test_session_manager_route_packet() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager.clone(),
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair1 = KeyPair::generate();

    let peer_info = create_test_peer_info(1, &keypair1);
    peer_manager.add_peer(peer_info).unwrap();

    let (session1, session2) = create_session_pair().await;
    session_manager.add_session(keypair1.public, session1);

    let dst_ip = Ipv4Addr::new(10, 0, 1, 100);
    let packet = create_ipv4_packet(dst_ip);

    let send_result = session_manager.route_and_send(packet.clone()).await;
    assert!(send_result.is_ok());

    let mut recv_stream = pin!(session2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    assert_eq!(received, packet);

    let stats = session_manager.stats_snapshot();
    assert_eq!(stats.routed_packets, 1);
    assert_eq!(stats.routed_bytes, packet.len() as u64);
    assert_eq!(stats.route_lookups_failed, 0);
    assert_eq!(stats.session_lookups_failed, 0);
    assert_eq!(stats.route_parse_failed, 0);
    assert_eq!(stats.send_failures, 0);
}

#[tokio::test]
async fn test_session_manager_route_unknown() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let dst_ip = Ipv4Addr::new(10, 0, 99, 100);
    let packet = create_ipv4_packet(dst_ip);

    let result = session_manager.route_and_send(packet).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("no route"));

    let stats = session_manager.stats_snapshot();
    assert_eq!(stats.route_lookups_failed, 1);
}

#[tokio::test]
async fn test_session_manager_route_no_session() {
    let peer_manager = Arc::new(PeerManager::new());

    let keypair = KeyPair::generate();
    let peer_info = create_test_peer_info(1, &keypair);
    peer_manager.add_peer(peer_info).unwrap();

    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let dst_ip = Ipv4Addr::new(10, 0, 1, 100);
    let packet = create_ipv4_packet(dst_ip);

    let result = session_manager.route_and_send(packet).await;
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("no session"));

    let stats = session_manager.stats_snapshot();
    assert_eq!(stats.session_lookups_failed, 1);
}

#[tokio::test]
async fn test_session_manager_route_invalid_packet_counts_parse_failure() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let err = session_manager
        .route_and_send(Bytes::from_static(&[0x30]))
        .await
        .expect_err("invalid packet should fail");

    assert!(err.to_string().contains("unknown IP version"));

    let stats = session_manager.stats_snapshot();
    assert_eq!(stats.route_parse_failed, 1);
}

#[tokio::test]
async fn test_session_manager_concurrent_sessions() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(
        peer_manager.clone(),
        "10.0.0.1".parse().unwrap(),
    ))));

    let mut handles = vec![];

    for i in 0..5 {
        let session_manager_clone = Arc::clone(&session_manager);
        let peer_manager_clone = Arc::clone(&peer_manager);

        let handle = tokio::spawn(async move {
            let keypair = KeyPair::generate();
            let peer_info = create_test_peer_info(i, &keypair);
            peer_manager_clone.add_peer(peer_info).unwrap();

            let (session, _) = create_session_pair().await;
            session_manager_clone.add_session(keypair.public, session);
        });

        handles.push(handle);
    }

    for handle in handles {
        handle.await.expect("task failed");
    }

    assert_eq!(session_manager.session_count(), 5);
}

#[test]
fn test_session_manager_get_session() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair = KeyPair::generate();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let session = rt.block_on(async {
        let (s, _) = create_session_pair().await;
        s
    });

    session_manager.add_session(keypair.public, session.clone());

    let retrieved = session_manager.get_session(&keypair.public);
    assert!(retrieved.is_some());

    let nonexistent = session_manager.get_session(&KeyPair::generate().public);
    assert!(nonexistent.is_none());
}

#[test]
fn test_session_manager_concurrent_add_remove() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    ))));

    let mut handles = vec![];

    for i in 0..10 {
        let session_manager_clone = Arc::clone(&session_manager);

        let handle = thread::spawn(move || {
            let keypair = KeyPair::generate();
            let rt = tokio::runtime::Runtime::new().unwrap();
            let session = rt.block_on(async {
                let (s, _) = create_session_pair().await;
                s
            });

            if i % 2 == 0 {
                session_manager_clone.add_session(keypair.public, session);
            } else {
                session_manager_clone.remove_session(&keypair.public);
            }
        });

        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }
}

#[tokio::test]
async fn test_session_manager_replace_session() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager,
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair = KeyPair::generate();

    let (session1, _) = create_session_pair().await;
    let (session2, _) = create_session_pair().await;

    assert_eq!(session_manager.session_count(), 0);

    let old = session_manager.replace_session(keypair.public, session1.clone());
    assert!(old.is_none());
    assert_eq!(session_manager.session_count(), 1);

    let old = session_manager.replace_session(keypair.public, session2.clone());
    assert!(old.is_some());
    let old_session = old.unwrap();
    assert!(old_session.is_connected());
    assert_eq!(session_manager.session_count(), 1);

    let retrieved = session_manager.get_session(&keypair.public);
    assert!(retrieved.is_some());
    assert!(retrieved.unwrap().is_connected());

    old_session.close().await;
    assert!(!session1.is_connected());
}

#[tokio::test]
async fn test_session_manager_multiple_routes() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(
        peer_manager.clone(),
        "10.0.0.1".parse().unwrap(),
    )));

    let keypair1 = KeyPair::generate();
    let peer_info1 = create_test_peer_info(1, &keypair1);
    peer_manager.add_peer(peer_info1).unwrap();

    let keypair2 = KeyPair::generate();
    let peer_info2 = create_test_peer_info(2, &keypair2);
    peer_manager.add_peer(peer_info2).unwrap();

    let (session1a, session1b) = create_session_pair().await;
    let (session2a, session2b) = create_session_pair().await;

    session_manager.add_session(keypair1.public, session1a);
    session_manager.add_session(keypair2.public, session2a);

    let packet1 = create_ipv4_packet(Ipv4Addr::new(10, 0, 1, 50));
    let send_result = session_manager.route_and_send(packet1.clone()).await;
    assert!(send_result.is_ok());

    let mut recv_stream1 = pin!(session1b.recv());
    let received1 = tokio::time::timeout(Duration::from_secs(2), recv_stream1.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");
    assert_eq!(received1, packet1);

    let packet2 = create_ipv4_packet(Ipv4Addr::new(10, 0, 2, 50));
    let send_result = session_manager.route_and_send(packet2.clone()).await;
    assert!(send_result.is_ok());

    let mut recv_stream2 = pin!(session2b.recv());
    let received2 = tokio::time::timeout(Duration::from_secs(2), recv_stream2.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");
    assert_eq!(received2, packet2);
}
