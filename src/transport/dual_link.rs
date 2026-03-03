use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::transport::channel::OutboundPacket;
use crate::transport::link_state::LinkPath;
use crate::transport::quic::QuicLink;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionPolicy {
    PreferQuic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendTimeouts {
    pub quic: Duration,
}

impl Default for SendTimeouts {
    fn default() -> Self {
        Self {
            quic: Duration::from_millis(100),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendErrorKind {
    Timeout,
    Closed,
    Io,
}

#[derive(Debug)]
pub struct SendError {
    pub error: anyhow::Error,
    pub path: LinkPath,
    pub kind: SendErrorKind,
}

pub struct DualLinkRuntime {
    quic_send_task: JoinHandle<()>,
    quic_recv_task: JoinHandle<()>,
}

impl fmt::Debug for DualLinkRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualLinkRuntime").finish_non_exhaustive()
    }
}

impl DualLinkRuntime {
    pub fn new(quic_send_task: JoinHandle<()>, quic_recv_task: JoinHandle<()>) -> Self {
        Self {
            quic_send_task,
            quic_recv_task,
        }
    }

    pub fn abort_quic(&self) {
        self.quic_send_task.abort();
        self.quic_recv_task.abort();
    }
}

impl Drop for DualLinkRuntime {
    fn drop(&mut self) {
        self.quic_send_task.abort();
        self.quic_recv_task.abort();
    }
}

#[derive(Debug)]
pub struct DualLinkTransport {
    quic_tx: mpsc::Sender<OutboundPacket>,
    quic_rx: Mutex<mpsc::Receiver<Bytes>>,
    policy: SelectionPolicy,
    send_timeouts: SendTimeouts,
}

impl DualLinkTransport {
    pub fn new(
        quic_tx: mpsc::Sender<OutboundPacket>,
        quic_rx: mpsc::Receiver<Bytes>,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
    ) -> Self {
        Self {
            quic_tx,
            quic_rx: Mutex::new(quic_rx),
            policy,
            send_timeouts,
        }
    }

    pub fn with_quic_only(
        quic: QuicLink,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
        channel_capacity: usize,
    ) -> (Self, DualLinkRuntime) {
        let capacity = channel_capacity.max(1);

        let (quic_send_tx, quic_send_rx) = mpsc::channel(capacity);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(capacity);

        let (quic_send_task, quic_recv_task) = quic.spawn(quic_send_rx, quic_in_tx);

        (
            Self::new(quic_send_tx, quic_in_rx, policy, send_timeouts),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        match self.policy {
            SelectionPolicy::PreferQuic => self.send_quic(payload).await,
        }
    }

    pub async fn recv(&self) -> Option<(LinkPath, Bytes)> {
        let mut quic_rx = self.quic_rx.lock().await;
        quic_rx.recv().await.map(|p| (LinkPath::QuicDirect, p))
    }

    async fn send_quic(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        let quic_tx = self.quic_tx.clone();
        let quic_timeout = self.send_timeouts.quic;

        timed_send(quic_tx, payload, LinkPath::QuicDirect, quic_timeout).await
    }
}

async fn timed_send(
    tx: mpsc::Sender<OutboundPacket>,
    payload: Bytes,
    path: LinkPath,
    deadline: Duration,
) -> Result<LinkPath, SendError> {
    let (ack_tx, ack_rx) = oneshot::channel();
    let packet = OutboundPacket {
        payload,
        ack: ack_tx,
    };

    match timeout(deadline, tx.send(packet)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            return Err(SendError {
                error: e.into(),
                path,
                kind: SendErrorKind::Closed,
            });
        }
        Err(e) => {
            return Err(SendError {
                error: e.into(),
                path,
                kind: SendErrorKind::Timeout,
            });
        }
    }

    match timeout(deadline, ack_rx).await {
        Ok(Ok(Ok(()))) => Ok(path),
        Ok(Ok(Err(e))) => Err(SendError {
            error: e.into(),
            path,
            kind: SendErrorKind::Io,
        }),
        Ok(Err(e)) => Err(SendError {
            error: e.into(),
            path,
            kind: SendErrorKind::Closed,
        }),
        Err(e) => Err(SendError {
            error: e.into(),
            path,
            kind: SendErrorKind::Timeout,
        }),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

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
}
