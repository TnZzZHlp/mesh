use bytes::Bytes;
use mesh::control::session::Session;
use mesh::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use mesh::proto::node_record::NodeId;
use mesh::proto::wire::WireMessage;
use mesh::transport::channel::OutboundPacket;
use mesh::transport::dual_link::{
    DualLinkRuntime, DualLinkTransport, SelectionPolicy, SendTimeouts,
};
use tokio::sync::mpsc;

fn build_mock_session_handle(id: u8) -> (SessionHandle, mpsc::Receiver<OutboundPacket>) {
    let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
    let (_quic_in_tx, quic_in_rx) = mpsc::channel(8);

    let transport = DualLinkTransport::new(
        quic_send_tx,
        quic_in_rx,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
    );

    let node_id = NodeId([id; 32]);
    let session = Session::new(
        node_id,
        transport,
        DualLinkRuntime::new(tokio::spawn(async {}), tokio::spawn(async {})),
    );

    let (data_tx, _) = mpsc::channel(8);
    (
        SessionHandle {
            session_id: 0,
            session,
            data_tx,
            kind: SessionKind::Quic,
        },
        quic_send_rx,
    )
}

#[tokio::test]
async fn broadcast_sends_to_all_sessions() {
    let manager = SessionManager::new(NodeId([0u8; 32]));

    let (handle1, mut rx1) = build_mock_session_handle(1);
    let (handle2, mut rx2) = build_mock_session_handle(2);

    let node_id1 = *handle1.session.node_id();
    let node_id2 = *handle2.session.node_id();

    manager.insert(node_id1, handle1);
    manager.insert(node_id2, handle2);

    let msg = WireMessage::Data(Bytes::from(vec![1, 2, 3]));
    let send_task = tokio::spawn(async move { manager.broadcast(&msg).await });

    let packet1 = rx1.recv().await.unwrap();
    let _ = packet1.ack.send(Ok(()));
    let packet2 = rx2.recv().await.unwrap();
    let _ = packet2.ack.send(Ok(()));

    let results = send_task.await.unwrap();
    assert_eq!(results.len(), 2);
}
