use std::sync::Arc;
use anyhow::{Context, Result};

use crate::proto::node_record::NodeId;
use crate::proto::wire::WireMessage;
use crate::transport::dual_link::{DualLinkRuntime, DualLinkTransport};
use crate::transport::link_state::LinkPath;

#[derive(Debug)]
pub enum RecvError {
    Closed,
    Decode(anyhow::Error),
}

#[derive(Clone, Debug)]
pub struct Session {
    pub node_id: NodeId,
    pub transport: Arc<DualLinkTransport>,
    pub _runtime: Arc<DualLinkRuntime>,
}

impl Session {
    pub fn new(node_id: NodeId, transport: DualLinkTransport, runtime: DualLinkRuntime) -> Self {
        Self {
            node_id,
            transport: Arc::new(transport),
            _runtime: Arc::new(runtime),
        }
    }

    pub fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub async fn send(&self, msg: &WireMessage) -> Result<LinkPath> {
        let payload = msg.encode().context("failed to encode WireMessage")?;
        self.transport
            .send(payload)
            .await
            .map_err(|e| anyhow::anyhow!("transport send error: {:?}", e))
    }

    pub async fn recv(&self) -> Result<(LinkPath, WireMessage), RecvError> {
        match self.transport.recv().await {
            Some((path, bytes)) => {
                let msg = WireMessage::decode(&bytes).map_err(RecvError::Decode)?;
                Ok((path, msg))
            }
            None => Err(RecvError::Closed),
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;

    use super::*;
    use crate::transport::channel::OutboundPacket;
    use crate::transport::dual_link::{SelectionPolicy, SendTimeouts};

    type MockSessionParts = (
        Session,
        mpsc::Receiver<OutboundPacket>,
        mpsc::Receiver<OutboundPacket>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
    );

    fn build_mock_session() -> MockSessionParts {
        let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
        let (tcp_send_tx, tcp_send_rx) = mpsc::channel(8);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(8);
        let (tcp_in_tx, tcp_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            tcp_send_tx,
            quic_in_rx,
            tcp_in_rx,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
        );

        let node_id = NodeId([1u8; 32]);
        let session = Session::new(
            node_id,
            transport,
            DualLinkRuntime::new(
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
            ),
        );

        (session, quic_send_rx, tcp_send_rx, quic_in_tx, tcp_in_tx)
    }

    #[tokio::test]
    async fn session_send_encodes_wire_message() {
        let (session, mut quic_send_rx, _tcp_send_rx, _, _) = build_mock_session();

        let msg = WireMessage::Data(vec![1, 2, 3]);
        let send_task = tokio::spawn(async move { session.send(&msg).await.unwrap() });

        let packet = quic_send_rx.recv().await.unwrap();
        let _ = packet.ack.send(Ok(()));
        let path = send_task.await.unwrap();
        assert_eq!(path, LinkPath::QuicDirect);

        let decoded = WireMessage::decode(&packet.payload).unwrap();
        assert!(matches!(decoded, WireMessage::Data(ref d) if d == &[1, 2, 3]));
    }

    #[tokio::test]
    async fn session_recv_decodes_wire_message() {
        let (session, _, _, quic_in_tx, _) = build_mock_session();

        let msg = WireMessage::Data(vec![4, 5, 6]);
        let encoded = msg.encode().unwrap();
        quic_in_tx.send(encoded).await.unwrap();

        let (path, received) = session.recv().await.unwrap();
        assert_eq!(path, LinkPath::QuicDirect);
        assert!(matches!(received, WireMessage::Data(ref d) if d == &[4, 5, 6]));
    }

    #[tokio::test]
    async fn session_roundtrip_data_message() {
        let (quic_send_tx, mut quic_send_rx) = mpsc::channel(8);
        let (tcp_send_tx, _tcp_send_rx) = mpsc::channel(8);
        let (_quic_in_tx, quic_in_rx) = mpsc::channel(8);
        let (_tcp_in_tx, tcp_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            tcp_send_tx,
            quic_in_rx,
            tcp_in_rx,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
        );

        let node_id = NodeId([1u8; 32]);
        let session = Session::new(
            node_id,
            transport,
            DualLinkRuntime::new(
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
                tokio::spawn(async {}),
            ),
        );

        let send_task =
            tokio::spawn(async move { session.send(&WireMessage::Data(vec![7, 8, 9])).await });

        let packet = quic_send_rx.recv().await.unwrap();
        let payload = packet.payload.clone();
        let _ = packet.ack.send(Ok(()));
        let send_result = send_task.await.unwrap();
        assert!(send_result.is_ok());

        let decoded = WireMessage::decode(&payload).unwrap();
        assert!(matches!(decoded, WireMessage::Data(ref d) if d == &[7, 8, 9]));
    }

    #[tokio::test]
    async fn session_recv_returns_closed_when_transport_closed() {
        let (session, _, _, quic_in_tx, tcp_in_tx) = build_mock_session();
        drop(quic_in_tx);
        drop(tcp_in_tx);

        let result = session.recv().await;
        assert!(matches!(result, Err(RecvError::Closed)));
    }

    #[tokio::test]
    async fn session_recv_returns_decode_error_for_invalid_bytes() {
        let (session, _, _, quic_in_tx, _) = build_mock_session();

        quic_in_tx.send(vec![0xff, 0xfe, 0xfd]).await.unwrap();

        let result = session.recv().await;
        assert!(matches!(result, Err(RecvError::Decode(_))));
    }
}
