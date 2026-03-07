use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use mesh::crypto::KeyPair;
use mesh::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, NodeRecord, WireMessage};
use mesh::transport::QuicEndpoint;
use mesh::{DisconnectReason, Session};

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

    let session1 = Session::new(conn1, pub2);
    let session2 = Session::new(conn2, pub1);

    (session1, session2)
}

fn create_ipv4_packet(src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Bytes {
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[12..16].copy_from_slice(&src_ip.octets());
    packet[16..20].copy_from_slice(&dst_ip.octets());
    Bytes::from(packet)
}

fn create_handshake(keypair: &KeyPair, virtual_ip: Ipv4Addr) -> HandshakeMessage {
    HandshakeMessage {
        node_record: NodeRecord::new(keypair, IpAddr::V4(virtual_ip)),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    }
}

#[tokio::test]
async fn test_session_create() {
    let (session1, session2) = create_session_pair().await;

    assert!(session1.is_healthy().await);
    assert!(session2.is_healthy().await);
}

#[tokio::test]
async fn test_session_send_recv() {
    let (session1, session2) = create_session_pair().await;

    let data = create_ipv4_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    session1.send(data.clone()).await.expect("send failed");

    let mut recv_stream = pin!(session2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    assert_eq!(received, data);
}

#[tokio::test]
async fn test_session_send_recv_message() {
    let (session1, session2) = create_session_pair().await;

    session1
        .send_message(WireMessage::Heartbeat)
        .await
        .expect("send failed");

    let mut recv_stream = pin!(session2.recv_messages());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    assert_eq!(received, WireMessage::Heartbeat);
}

#[tokio::test]
async fn test_session_send_handshake_helper() {
    let keypair = KeyPair::generate();
    let (session1, session2) = create_session_pair().await;

    session1
        .send_handshake(create_handshake(&keypair, Ipv4Addr::new(10, 0, 0, 10)))
        .await
        .expect("send handshake failed");

    let mut recv_stream = pin!(session2.recv_messages());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    match received {
        WireMessage::Handshake(handshake) => {
            assert_eq!(
                handshake.node_record.virtual_ip,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))
            );
            assert_eq!(
                handshake.supported_versions,
                vec![CURRENT_WIRE_PROTOCOL_VERSION]
            );
        }
        other => panic!("expected handshake, got {other:?}"),
    }
}

#[tokio::test]
async fn test_session_record_handshake_updates_state() {
    let (session1, _session2) = create_session_pair().await;

    session1.heartbeat_timeout().await;
    session1.heartbeat_timeout().await;
    session1.heartbeat_timeout().await;
    assert!(!session1.is_healthy().await);
    assert!(!session1.handshake_complete());

    session1.record_handshake_received().await;

    assert!(session1.is_healthy().await);
    assert!(session1.handshake_complete());
}

#[tokio::test]
async fn test_session_record_heartbeat_updates_state() {
    let (session1, _session2) = create_session_pair().await;

    session1.heartbeat_timeout().await;
    session1.heartbeat_timeout().await;
    session1.heartbeat_timeout().await;
    assert!(!session1.is_healthy().await);

    session1.record_heartbeat_received().await;

    assert!(session1.is_healthy().await);
}

#[tokio::test]
async fn test_session_close() {
    let (session1, session2) = create_session_pair().await;

    session1.close().await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut recv_stream = pin!(session2.recv());
    let result = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout");

    assert!(result.is_none() || result.unwrap().is_err());
}

#[tokio::test]
async fn test_session_connection_error() {
    let (session1, _session2) = create_session_pair().await;

    session1.close().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let data = create_ipv4_packet(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let result = session1.send(data).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_session_peer_public_key() {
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

    let session1 = Session::new(conn1, pub2);
    let session2 = Session::new(conn2, pub1);

    assert_eq!(session1.peer_public_key(), pub2);
    assert_eq!(session2.peer_public_key(), pub1);
}

#[tokio::test]
async fn test_session_clone() {
    let (session1, _session2) = create_session_pair().await;

    let session1_clone = session1.clone();

    assert!(session1_clone.is_healthy().await);
}

#[tokio::test]
async fn test_session_link_state() {
    let (session1, _session2) = create_session_pair().await;

    assert!(session1.is_healthy().await);

    session1.quic_timeout().await;
    assert!(session1.is_healthy().await);

    session1.quic_timeout().await;
    session1.quic_timeout().await;
    assert!(!session1.is_healthy().await);
}

#[tokio::test]
async fn test_session_disconnect_detection() {
    let (session1, session2) = create_session_pair().await;

    assert!(session1.is_connected());
    assert!(session2.is_connected());
    assert!(session1.disconnect_reason().is_none());
    assert!(session2.disconnect_reason().is_none());
}

#[tokio::test]
async fn test_session_state_after_close() {
    let (session1, _session2) = create_session_pair().await;

    session1.close().await;

    assert!(!session1.is_connected());
    assert_eq!(
        session1.disconnect_reason(),
        Some(DisconnectReason::LocalShutdown)
    );
}

#[tokio::test]
async fn test_session_wait_for_disconnect() {
    let (session1, session2) = create_session_pair().await;

    session1.close().await;

    let reason = tokio::time::timeout(Duration::from_secs(2), session2.wait_for_disconnect())
        .await
        .expect("timeout waiting for disconnect");

    assert!(!session2.is_connected());
    assert_eq!(reason, DisconnectReason::ConnectionError);
}
