use bytes::Bytes;
use mesh::control::session::{HeartbeatState, RecvError, Session};
use mesh::proto::node_record::NodeId;
use mesh::proto::wire::WireMessage;
use mesh::transport::channel::OutboundPacket;
use mesh::transport::dual_link::{
    DualLinkRuntime, DualLinkTransport, SelectionPolicy, SendTimeouts,
};
use mesh::transport::link_state::LinkPath;
use tokio::sync::mpsc;

type MockSessionParts = (Session, mpsc::Receiver<OutboundPacket>, mpsc::Sender<Bytes>);

fn build_mock_session() -> MockSessionParts {
    let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
    let (quic_in_tx, quic_in_rx) = mpsc::channel(8);

    let transport = DualLinkTransport::new(
        quic_send_tx,
        quic_in_rx,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
    );

    let node_id = NodeId([1u8; 32]);
    let session = Session::new(
        node_id,
        transport,
        DualLinkRuntime::new(tokio::spawn(async {}), tokio::spawn(async {})),
    );

    (session, quic_send_rx, quic_in_tx)
}

#[tokio::test]
async fn session_send_encodes_wire_message() {
    let (session, mut quic_send_rx, _) = build_mock_session();

    let msg = WireMessage::Data(Bytes::from(vec![1, 2, 3]));
    let send_task = tokio::spawn(async move { session.send(&msg).await.unwrap() });

    let packet = quic_send_rx.recv().await.unwrap();
    let _ = packet.ack.send(Ok(()));
    let path = send_task.await.unwrap();
    assert_eq!(path, LinkPath::QuicDirect);

    let decoded = WireMessage::decode(&packet.payload).unwrap();
    assert!(matches!(decoded, WireMessage::Data(ref d) if d.as_ref() == [1_u8, 2, 3]));
}

#[tokio::test]
async fn session_recv_decodes_wire_message() {
    let (session, _, quic_in_tx) = build_mock_session();

    let msg = WireMessage::Data(Bytes::from(vec![4, 5, 6]));
    let encoded = msg.encode().unwrap();
    quic_in_tx.send(Bytes::from(encoded)).await.unwrap();

    let (path, received) = session.recv().await.unwrap();
    assert_eq!(path, LinkPath::QuicDirect);
    assert!(matches!(received, WireMessage::Data(ref d) if d.as_ref() == [4_u8, 5, 6]));
}

#[tokio::test]
async fn session_recv_returns_closed_when_transport_closed() {
    let (session, _, quic_in_tx) = build_mock_session();
    drop(quic_in_tx);

    let result = session.recv().await;
    assert!(matches!(result, Err(RecvError::Closed)));
}

#[tokio::test]
async fn heartbeat_timeout_transitions_connected_to_reconnecting() {
    let (session, _, _) = build_mock_session();

    assert_eq!(session.connection_state(), HeartbeatState::Connected);

    let first = session.on_heartbeat_timeout(3);
    assert_eq!(first, HeartbeatState::Degraded);
    assert_eq!(session.consecutive_heartbeat_losses(), 1);

    let second = session.on_heartbeat_timeout(3);
    assert_eq!(second, HeartbeatState::Degraded);
    assert_eq!(session.consecutive_heartbeat_losses(), 2);

    let third = session.on_heartbeat_timeout(3);
    assert_eq!(third, HeartbeatState::Reconnecting);
    assert_eq!(session.connection_state(), HeartbeatState::Reconnecting);

    let recovered = session.on_heartbeat_pong(1234);
    assert_eq!(recovered, HeartbeatState::Connected);
    assert_eq!(session.connection_state(), HeartbeatState::Connected);
    assert_eq!(session.consecutive_heartbeat_losses(), 0);
}
