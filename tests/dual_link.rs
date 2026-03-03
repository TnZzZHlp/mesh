use anyhow::Result;
use bytes::Bytes;
use mesh::transport::channel::OutboundPacket;
use mesh::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use mesh::transport::link_state::LinkPath;
use mesh::transport::quic::QuicLink;
use tokio::sync::mpsc;

type MockTransportParts = (
    DualLinkTransport,
    mpsc::Receiver<OutboundPacket>,
    mpsc::Sender<Bytes>,
);

fn build_transport() -> MockTransportParts {
    let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
    let (quic_in_tx, quic_in_rx) = mpsc::channel(8);

    let transport = DualLinkTransport::new(
        quic_send_tx,
        quic_in_rx,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
    );
    (transport, quic_send_rx, quic_in_tx)
}

async fn quic_pair() -> Result<(QuicLink, QuicLink)> {
    QuicLink::localhost_pair().await
}

fn should_skip_quic_test(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

#[tokio::test]
async fn send_uses_quic_when_available() {
    let (transport, mut quic_send_rx, _quic_in_tx) = build_transport();

    let send_task =
        tokio::spawn(async move { transport.send(Bytes::from(vec![1, 2, 3])).await.unwrap() });
    let quic_packet = quic_send_rx.recv().await.unwrap();
    let quic_payload = quic_packet.payload.clone();
    let _ = quic_packet.ack.send(Ok(()));
    let path = send_task.await.unwrap();

    assert_eq!(path, LinkPath::QuicDirect);
    assert_eq!(&quic_payload[..], &[1, 2, 3]);
}

#[tokio::test]
async fn recv_returns_quic_packets() {
    let (transport, _quic_send_rx, quic_in_tx) = build_transport();
    quic_in_tx.send(Bytes::from(vec![1])).await.unwrap();

    let received = transport.recv().await.unwrap();
    assert_eq!(received.0, LinkPath::QuicDirect);
    assert_eq!(&received.1[..], &[1]);
}

#[tokio::test]
async fn real_links_exchange_payload_with_quic_preferred() {
    let (left_quic, right_quic) = match quic_pair().await {
        Ok(pair) => pair,
        Err(err) if should_skip_quic_test(&err) => return,
        Err(err) => panic!("{err:#}"),
    };

    let (left, _left_runtime) = DualLinkTransport::with_quic_only(
        left_quic,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        16,
    );
    let (right, _right_runtime) = DualLinkTransport::with_quic_only(
        right_quic,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        16,
    );

    let send_path = left.send(Bytes::from(vec![7, 8, 9])).await.unwrap();
    assert_eq!(send_path, LinkPath::QuicDirect);

    let received = right.recv().await.unwrap();
    assert_eq!(received.0, LinkPath::QuicDirect);
    assert_eq!(&received.1[..], &[7, 8, 9]);
}
