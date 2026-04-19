use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use mesh::crypto::KeyPair;
use mesh::transport::{QuicEndpoint, SharedLinkState};
use mesh::{
    DisconnectReason, PeerManager, ReconnectConfig, ReconnectManager, Router, Session, SessionManager,
};
use tokio::select;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_reconnect_after_server_restart() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1.clone(), vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2.clone(), vec![pub1]).unwrap();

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

    assert!(session1.is_connected());
    assert!(session2.is_connected());

    session2.close().await;

    let reason = tokio::time::timeout(Duration::from_secs(3), session1.wait_for_disconnect())
        .await
        .expect("timeout waiting for disconnect");
    assert_eq!(reason, DisconnectReason::ConnectionError);

    let connect_future2 = async {
        tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
            .await
            .expect("reconnection timeout")
    };

    let accept_future2 = async {
        let mut stream = pin!(endpoint2.accept());
        tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("accept timeout on reconnect")
            .expect("no connection on reconnect")
    };

    let (conn3, conn4_result) = tokio::join!(connect_future2, accept_future2);
    let conn4 = conn4_result.expect("accept failed on reconnect");
    let conn3 = conn3.expect("connect failed on reconnect");

    let session3 = Session::new(conn3, pub2, SharedLinkState::new());
    let session4 = Session::new(conn4, pub1, SharedLinkState::new());

    assert!(session3.is_connected());
    assert!(session4.is_connected());
}

#[tokio::test]
async fn test_reconnect_backoff_prevents_storm() {
    let config = ReconnectConfig {
        initial_interval: Duration::from_millis(50),
        max_interval: Duration::from_millis(400),
        backoff_multiplier: 2.0,
        max_attempts: 0,
    };
    let manager = ReconnectManager::new(config);
    let keypair = KeyPair::generate();
    let peer = keypair.public;

    for i in 0..4 {
        manager.record_failure(&peer);

        let expected = match i {
            0 => Duration::from_millis(50),
            1 => Duration::from_millis(100),
            2 => Duration::from_millis(200),
            3 => Duration::from_millis(400),
            _ => Duration::from_millis(400),
        };
        assert_eq!(manager.get_backoff(&peer), Some(expected));
    }
}

#[tokio::test]
async fn test_session_replaced_on_peer_reconnect() {
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = SessionManager::new(Arc::new(Router::new(peer_manager, "10.0.0.1".parse().unwrap())));

    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1.clone(), vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2.clone(), vec![pub1]).unwrap();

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

    let _session1 = Session::new(conn1, pub2, SharedLinkState::new());
    let session2 = Session::new(conn2, pub1, SharedLinkState::new());

    session_manager.add_session(pub1, session2.clone());

    assert!(session_manager.get_session(&pub1).is_some());
    assert!(session2.is_connected());

    let old_session = session_manager.replace_session(pub1, session2.clone());

    assert!(old_session.is_some());
    let old = old_session.unwrap();
    assert!(old.is_connected());

    let current = session_manager.get_session(&pub1);
    assert!(current.is_some());
}

#[tokio::test]
async fn test_multiple_peers_independent_reconnect() {
    let config = ReconnectConfig {
        initial_interval: Duration::from_millis(50),
        max_interval: Duration::from_millis(500),
        backoff_multiplier: 2.0,
        max_attempts: 0,
    };
    let manager = ReconnectManager::new(config);

    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let keypair3 = KeyPair::generate();

    let peer1 = keypair1.public;
    let peer2 = keypair2.public;
    let peer3 = keypair3.public;

    assert!(manager.should_attempt(&peer1));
    assert!(manager.should_attempt(&peer2));
    assert!(manager.should_attempt(&peer3));

    manager.record_failure(&peer1);
    manager.record_failure(&peer1);
    manager.record_failure(&peer2);
    manager.record_failure(&peer3);
    manager.record_failure(&peer3);
    manager.record_failure(&peer3);

    assert_eq!(
        manager.get_backoff(&peer1),
        Some(Duration::from_millis(100))
    );
    assert_eq!(manager.get_backoff(&peer2), Some(Duration::from_millis(50)));
    assert_eq!(
        manager.get_backoff(&peer3),
        Some(Duration::from_millis(200))
    );

    manager.record_success(&peer1);
    assert_eq!(manager.get_backoff(&peer1), Some(Duration::ZERO));
    assert_eq!(manager.get_backoff(&peer2), Some(Duration::from_millis(50)));
    assert_eq!(
        manager.get_backoff(&peer3),
        Some(Duration::from_millis(200))
    );

    assert!(manager.should_attempt(&peer1));
    assert!(manager.should_attempt(&peer2));
    assert!(manager.should_attempt(&peer3));
}

#[tokio::test]
async fn test_reconnect_respects_shutdown() {
    let config = ReconnectConfig {
        initial_interval: Duration::from_millis(10),
        max_interval: Duration::from_millis(100),
        backoff_multiplier: 2.0,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(config));
    let cancel_token = CancellationToken::new();

    let keypair_server = KeyPair::generate();
    let keypair_client = KeyPair::generate();

    let pub_server = keypair_server.public;
    let _pub_client = keypair_client.public;

    let addr_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 12345);
    let addr_client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint_client =
        QuicEndpoint::bind(addr_client, keypair_client.clone(), vec![pub_server]).unwrap();

    let cancel_clone = cancel_token.clone();
    let reconnect_mgr_clone = reconnect_manager.clone();
    let endpoint_clone = endpoint_client.clone();

    let handle = tokio::spawn(async move {
        let peer_key = pub_server;
        loop {
            if !reconnect_mgr_clone.should_attempt(&peer_key) {
                break;
            }

            if let Some(backoff) = reconnect_mgr_clone.get_backoff(&peer_key)
                && !backoff.is_zero()
            {
                select! {
                    _ = cancel_clone.cancelled() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
            }

            if cancel_clone.is_cancelled() {
                break;
            }

            let connect_result = select! {
                _ = cancel_clone.cancelled() => {
                    break;
                },
                result = tokio::time::timeout(Duration::from_millis(100), endpoint_clone.connect(addr_server)) => {
                    result
                }
            };

            match connect_result {
                Ok(Ok(_)) => {
                    reconnect_mgr_clone.record_success(&peer_key);
                }
                _ => {
                    reconnect_mgr_clone.record_failure(&peer_key);
                }
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    cancel_token.cancel();

    let result = tokio::time::timeout(Duration::from_millis(500), handle).await;
    assert!(
        result.is_ok(),
        "reconnect loop should exit quickly after shutdown"
    );
}
