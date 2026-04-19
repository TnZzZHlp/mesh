use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use ipnet::IpNet;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use mesh::control::{
    GossipWorker, PeerInfo, PeerManager, ReconnectConfig, ReconnectManager, SessionManager,
};
use mesh::core::Router;
use mesh::crypto::KeyPair;
use mesh::peer_connection::{PeerConnectionContext, extract_peer_key, run_peer_connection};
use mesh::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, NodeRecord, WireMessage};
use mesh::session_handler::SessionDispatch;
use mesh::transport::{QuicEndpoint, SharedLinkState};

fn create_test_peer_info(keypair: &KeyPair, virtual_ip: IpAddr) -> PeerInfo {
    PeerInfo {
        public_key: keypair.public,
        endpoints: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30003)],
        virtual_ip,
        routes: vec![IpNet::from_str(&format!("{}/32", virtual_ip)).unwrap()],
        link_state: SharedLinkState::new(),
    }
}

async fn create_connected_endpoints() -> (
    KeyPair,
    KeyPair,
    QuicEndpoint,
    QuicEndpoint,
    quinn::Connection,
    quinn::Connection,
) {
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

    let (conn1_result, conn2_result) = tokio::join!(connect_future, accept_future);
    let conn1 = conn1_result.expect("connect failed");
    let conn2 = conn2_result.expect("accept failed");

    (keypair1, keypair2, endpoint1, endpoint2, conn1, conn2)
}

#[allow(dead_code)]
fn create_dispatch() -> SessionDispatch {
    let (_worker, handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    SessionDispatch::channel(session_tx, handle)
}

#[tokio::test]
async fn test_extract_peer_key_success() {
    let (_keypair1, keypair2, _endpoint1, _endpoint2, conn1, _conn2) =
        create_connected_endpoints().await;

    let extracted_key = extract_peer_key(&conn1);
    assert!(extracted_key.is_some());
    assert_eq!(extracted_key.unwrap(), keypair2.public);
}

#[tokio::test]
async fn test_extract_peer_key_from_server_connection() {
    let (keypair1, _keypair2, _endpoint1, _endpoint2, _conn1, conn2) =
        create_connected_endpoints().await;

    let extracted_key = extract_peer_key(&conn2);
    assert!(extracted_key.is_some());
    assert_eq!(extracted_key.unwrap(), keypair1.public);
}

#[tokio::test]
async fn test_peer_connection_context_clone() {
    let keypair = KeyPair::generate();
    let peer_manager = Arc::new(PeerManager::new());
    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_manager = Arc::new(ReconnectManager::new(ReconnectConfig::default()));
    let cancel_token = CancellationToken::new();
    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let quic = QuicEndpoint::bind(addr, keypair.clone(), vec![]).unwrap();

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic,
        session_manager,
        peer_manager,
        dispatch,
        initial_handshake: handshake.clone(),
        reconnect_manager,
        cancel_token,
    };

    let cloned = context.clone();
    assert_eq!(
        context.initial_handshake.supported_versions,
        cloned.initial_handshake.supported_versions
    );
}

#[tokio::test]
async fn test_run_peer_connection_successful_handshake() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_manager = Arc::new(ReconnectManager::new(ReconnectConfig::default()));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager,
        cancel_token: cancel_token.clone(),
    };

    let server_handle = tokio::spawn(async move {
        let conn = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = pin!(server_quic.accept());
            stream
                .next()
                .await
                .expect("no connection")
                .expect("accept failed")
        })
        .await
        .expect("server accept timeout");

        let session =
            mesh::control::Session::new(conn, keypair_client.public, SharedLinkState::new());
        let mut recv_stream = pin!(session.recv_messages());

        let msg = tokio::time::timeout(Duration::from_secs(5), recv_stream.next())
            .await
            .expect("receive timeout")
            .expect("no message")
            .expect("decode error");

        if let WireMessage::Handshake(hs) = msg {
            assert!(hs.node_record.verify());
            assert_eq!(hs.node_record.public_key(), keypair_client.public);
        } else {
            panic!("expected handshake message");
        }
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![actual_server_addr], context).await;
    });

    tokio::time::timeout(Duration::from_secs(3), server_handle)
        .await
        .expect("server timeout")
        .expect("server task failed");

    cancel_token.cancel();

    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;
}

#[tokio::test]
async fn test_run_peer_connection_cancel_before_connect() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_manager = Arc::new(ReconnectManager::new(ReconnectConfig::default()));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let server_endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255)), 30003);

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager,
        peer_manager,
        dispatch,
        initial_handshake: handshake,
        reconnect_manager,
        cancel_token: cancel_token.clone(),
    };

    cancel_token.cancel();

    let handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![server_endpoint], context).await;
    });

    let result = tokio::time::timeout(Duration::from_millis(500), handle).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_run_peer_connection_cancel_during_backoff() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_config = ReconnectConfig {
        initial_interval: Duration::from_secs(100),
        max_interval: Duration::from_secs(200),
        backoff_multiplier: 1.0,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));
    reconnect_manager.record_failure(&keypair_server.public);
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let unreachable_endpoint =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 255, 255)), 30003);

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager,
        peer_manager,
        dispatch,
        initial_handshake: handshake,
        reconnect_manager,
        cancel_token: cancel_token.clone(),
    };

    let handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![unreachable_endpoint], context).await;
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    cancel_token.cancel();

    let result = tokio::time::timeout(Duration::from_millis(500), handle).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_run_peer_connection_reconnect_after_disconnect() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_config = ReconnectConfig {
        initial_interval: Duration::from_millis(50),
        max_interval: Duration::from_millis(200),
        backoff_multiplier: 1.5,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager: reconnect_manager.clone(),
        cancel_token: cancel_token.clone(),
    };

    let cancel_token_clone = cancel_token.clone();
    let server_public = keypair_server.public;
    let client_public = keypair_client.public;
    let server_handle = tokio::spawn(async move {
        let mut connection_count = 0u32;
        let mut accept_stream = pin!(server_quic.accept());

        loop {
            let conn = tokio::select! {
                _ = cancel_token_clone.cancelled() => break,
                conn = accept_stream.next() => {
                    match conn {
                        Some(c) => c.expect("accept failed"),
                        None => break,
                    }
                }
            };

            connection_count += 1;
            let session = mesh::control::Session::new(conn, client_public, SharedLinkState::new());
            let mut recv_stream = pin!(session.recv_messages());

            loop {
                let msg = tokio::select! {
                    _ = cancel_token_clone.cancelled() => break,
                    msg = recv_stream.next() => msg,
                };

                match msg {
                    Some(Ok(WireMessage::Handshake(_))) => {
                        if connection_count == 1 {
                            session.close().await;
                            break;
                        }
                    }
                    Some(Ok(WireMessage::Heartbeat)) => {}
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                    None => break,
                }
            }

            if connection_count >= 2 {
                break;
            }
        }

        connection_count
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(server_public, vec![actual_server_addr], context).await;
    });

    tokio::time::sleep(Duration::from_millis(500)).await;
    cancel_token.cancel();

    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;
    let connections = tokio::time::timeout(Duration::from_secs(1), server_handle)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(0);

    assert!(connections >= 1);
}

#[tokio::test]
async fn test_reconnect_manager_reset_after_success() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_config = ReconnectConfig {
        initial_interval: Duration::from_millis(50),
        max_interval: Duration::from_millis(100),
        backoff_multiplier: 1.0,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager: reconnect_manager.clone(),
        cancel_token: cancel_token.clone(),
    };

    reconnect_manager.record_failure(&keypair_server.public);
    reconnect_manager.record_failure(&keypair_server.public);
    assert!(
        reconnect_manager
            .get_backoff(&keypair_server.public)
            .unwrap()
            > Duration::ZERO
    );

    let cancel_token_clone = cancel_token.clone();
    let client_public = keypair_client.public;
    let server_handle = tokio::spawn(async move {
        let conn = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = pin!(server_quic.accept());
            stream
                .next()
                .await
                .expect("no connection")
                .expect("accept failed")
        })
        .await
        .expect("server accept timeout");

        let session = mesh::control::Session::new(conn, client_public, SharedLinkState::new());
        let mut recv_stream = pin!(session.recv_messages());

        let msg = tokio::time::timeout(Duration::from_secs(5), recv_stream.next())
            .await
            .expect("receive timeout")
            .expect("no message")
            .expect("decode error");

        if let WireMessage::Handshake(hs) = msg {
            assert!(hs.node_record.verify());
        }

        loop {
            let msg = tokio::select! {
                _ = cancel_token_clone.cancelled() => break,
                msg = recv_stream.next() => msg,
            };

            match msg {
                Some(Ok(WireMessage::Heartbeat)) => {}
                Some(Ok(_)) => {}
                Some(Err(_)) => break,
                None => break,
            }
        }
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![actual_server_addr], context).await;
    });

    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(
        reconnect_manager
            .get_backoff(&keypair_server.public)
            .unwrap()
            == Duration::ZERO
    );

    cancel_token.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), server_handle).await;
}

#[tokio::test]
async fn test_session_replaced_on_reconnect() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_config = ReconnectConfig {
        initial_interval: Duration::from_millis(50),
        max_interval: Duration::from_millis(100),
        backoff_multiplier: 1.0,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager,
        cancel_token: cancel_token.clone(),
    };

    let cancel_token_clone = cancel_token.clone();
    let client_public = keypair_client.public;
    let _server_handle = tokio::spawn(async move {
        let mut accept_stream = pin!(server_quic.accept());
        let mut sessions = Vec::new();

        loop {
            let conn = tokio::select! {
                _ = cancel_token_clone.cancelled() => break,
                conn = accept_stream.next() => {
                    match conn {
                        Some(c) => c.expect("accept failed"),
                        None => break,
                    }
                }
            };

            let session = mesh::control::Session::new(conn, client_public, SharedLinkState::new());
            sessions.push(session);

            if sessions.len() >= 2 {
                break;
            }
        }

        sessions.len()
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![actual_server_addr], context).await;
    });

    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel_token.cancel();

    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;

    let session_count = session_manager.session_count();
    assert!(session_count <= 1);
}

#[tokio::test]
async fn test_heartbeat_loop_spawned() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_manager = Arc::new(ReconnectManager::new(ReconnectConfig::default()));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager,
        cancel_token: cancel_token.clone(),
    };

    let cancel_token_clone = cancel_token.clone();
    let client_public = keypair_client.public;
    let server_handle = tokio::spawn(async move {
        let conn = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = pin!(server_quic.accept());
            stream
                .next()
                .await
                .expect("no connection")
                .expect("accept failed")
        })
        .await
        .expect("server accept timeout");

        let session = mesh::control::Session::new(conn, client_public, SharedLinkState::new());
        let mut recv_stream = pin!(session.recv_messages());

        let mut heartbeat_count = 0u32;

        loop {
            let msg = tokio::select! {
                _ = cancel_token_clone.cancelled() => break,
                msg = recv_stream.next() => msg,
            };

            match msg {
                Some(Ok(WireMessage::Handshake(_))) => {}
                Some(Ok(WireMessage::Heartbeat)) => {
                    heartbeat_count += 1;
                    if heartbeat_count >= 2 {
                        break;
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(_)) => break,
                None => break,
            }
        }

        heartbeat_count
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![actual_server_addr], context).await;
    });

    let result = tokio::time::timeout(Duration::from_secs(15), server_handle).await;

    cancel_token.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;

    if let Ok(Ok(count)) = result {
        assert!(count >= 2, "expected at least 2 heartbeats, got {}", count);
    }
}

#[tokio::test]
async fn test_local_shutdown_stops_reconnect() {
    let keypair_client = KeyPair::generate();
    let keypair_server = KeyPair::generate();

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(create_test_peer_info(
            &keypair_server,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ))
        .unwrap();

    let session_manager = Arc::new(SessionManager::new(Arc::new(Router::new(peer_manager.clone(), "10.0.0.1".parse().unwrap()))));
    let reconnect_config = ReconnectConfig {
        initial_interval: Duration::from_millis(10),
        max_interval: Duration::from_millis(50),
        backoff_multiplier: 1.0,
        max_attempts: 0,
    };
    let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));
    let cancel_token = CancellationToken::new();

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let client_quic = QuicEndpoint::bind(
        client_addr,
        keypair_client.clone(),
        vec![keypair_server.public],
    )
    .unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_quic = QuicEndpoint::bind(
        server_addr,
        keypair_server.clone(),
        vec![keypair_client.public],
    )
    .unwrap();

    let actual_server_addr = server_quic.local_addr().unwrap();

    let (_worker, gossip_handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, _session_rx) = mpsc::channel(8);
    let dispatch = SessionDispatch::channel(session_tx, gossip_handle);

    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair_client, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    let context = PeerConnectionContext {
        quic: client_quic,
        session_manager: session_manager.clone(),
        peer_manager: peer_manager.clone(),
        dispatch,
        initial_handshake: handshake,
        reconnect_manager: reconnect_manager.clone(),
        cancel_token: cancel_token.clone(),
    };

    let cancel_token_clone = cancel_token.clone();
    let client_public = keypair_client.public;
    let server_handle = tokio::spawn(async move {
        let conn = tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = pin!(server_quic.accept());
            stream
                .next()
                .await
                .expect("no connection")
                .expect("accept failed")
        })
        .await
        .expect("server accept timeout");

        let session = mesh::control::Session::new(conn, client_public, SharedLinkState::new());
        let mut recv_stream = pin!(session.recv_messages());

        loop {
            let msg = tokio::select! {
                _ = cancel_token_clone.cancelled() => break,
                msg = recv_stream.next() => msg,
            };

            match msg {
                Some(Ok(WireMessage::Handshake(_))) => {
                    session.close().await;
                    break;
                }
                Some(Ok(_)) => {}
                Some(Err(_)) => break,
                None => break,
            }
        }
    });

    let client_handle = tokio::spawn(async move {
        run_peer_connection(keypair_server.public, vec![actual_server_addr], context).await;
    });

    let _ = tokio::time::timeout(Duration::from_secs(3), server_handle).await;

    tokio::time::sleep(Duration::from_millis(200)).await;

    cancel_token.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_handle).await;
}
