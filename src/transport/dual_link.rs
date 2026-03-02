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
    pub relay: Duration,
}

impl Default for SendTimeouts {
    fn default() -> Self {
        Self {
            quic: Duration::from_millis(100),
            relay: Duration::from_millis(150),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendErrorKind {
    Timeout,
    Closed,
    Io,
    FallbackUnavailable,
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
    relay_tx: Option<mpsc::Sender<OutboundPacket>>,
    quic_rx: Mutex<mpsc::Receiver<Bytes>>,
    relay_rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
    policy: SelectionPolicy,
    send_timeouts: SendTimeouts,
}

impl DualLinkTransport {
    pub fn new(
        quic_tx: mpsc::Sender<OutboundPacket>,
        relay_tx: Option<mpsc::Sender<OutboundPacket>>,
        quic_rx: mpsc::Receiver<Bytes>,
        relay_rx: Option<mpsc::Receiver<Bytes>>,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
    ) -> Self {
        Self {
            quic_tx,
            relay_tx,
            quic_rx: Mutex::new(quic_rx),
            relay_rx: Mutex::new(relay_rx),
            policy,
            send_timeouts,
        }
    }

    pub fn attach_relay(
        &mut self,
        relay_tx: mpsc::Sender<OutboundPacket>,
        relay_rx: mpsc::Receiver<Bytes>,
    ) {
        self.relay_tx = Some(relay_tx);
        *self.relay_rx.get_mut() = Some(relay_rx);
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
            Self::new(quic_send_tx, None, quic_in_rx, None, policy, send_timeouts),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        match self.policy {
            SelectionPolicy::PreferQuic => self.send_prefer_quic(payload).await,
        }
    }

    pub async fn recv(&self) -> Option<(LinkPath, Bytes)> {
        let mut quic_rx = self.quic_rx.lock().await;
        let mut relay_rx_guard = self.relay_rx.lock().await;

        let relay_fut = async {
            if let Some(rx) = relay_rx_guard.as_mut() {
                rx.recv().await
            } else {
                None
            }
        };
        tokio::pin!(relay_fut);

        tokio::select! {
            biased;
            quic = quic_rx.recv() => {
                match quic {
                    Some(p) => Some((LinkPath::QuicDirect, p)),
                    None => relay_fut.await.map(|p| (LinkPath::QuicRelay, p)),
                }
            }
            relay = &mut relay_fut => {
                match relay {
                    Some(p) => Some((LinkPath::QuicRelay, p)),
                    None => quic_rx.recv().await.map(|p| (LinkPath::QuicDirect, p)),
                }
            }
        }
    }

    async fn send_prefer_quic(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        let relay_payload = self.relay_tx.as_ref().map(|_| payload.clone());
        let quic_tx = self.quic_tx.clone();
        let quic_timeout = self.send_timeouts.quic;
        let relay_timeout = self.send_timeouts.relay;

        let result = timed_send(quic_tx, payload, LinkPath::QuicDirect, quic_timeout).await;
        if result.is_ok() {
            return result;
        }

        if let (Some(relay_tx), Some(relay_payload)) = (&self.relay_tx, relay_payload) {
            return timed_send(
                relay_tx.clone(),
                relay_payload,
                LinkPath::QuicRelay,
                relay_timeout,
            )
            .await;
        }

        result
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
        Option<mpsc::Receiver<OutboundPacket>>,
        mpsc::Sender<Bytes>,
        Option<mpsc::Sender<Bytes>>,
    );

    fn build_transport(with_relay: bool) -> MockTransportParts {
        let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(8);

        if with_relay {
            let (relay_send_tx, relay_send_rx) = mpsc::channel(8);
            let (relay_in_tx, relay_in_rx) = mpsc::channel(8);
            let transport = DualLinkTransport::new(
                quic_send_tx,
                Some(relay_send_tx),
                quic_in_rx,
                Some(relay_in_rx),
                SelectionPolicy::PreferQuic,
                SendTimeouts::default(),
            );
            (
                transport,
                quic_send_rx,
                Some(relay_send_rx),
                quic_in_tx,
                Some(relay_in_tx),
            )
        } else {
            let transport = DualLinkTransport::new(
                quic_send_tx,
                None,
                quic_in_rx,
                None,
                SelectionPolicy::PreferQuic,
                SendTimeouts::default(),
            );
            (transport, quic_send_rx, None, quic_in_tx, None)
        }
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
        let (transport, mut quic_send_rx, _relay_send_rx, _quic_in_tx, _relay_in_tx) =
            build_transport(false);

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
    async fn send_falls_back_to_relay_when_quic_closed() {
        let (transport, quic_send_rx, relay_send_rx, _quic_in_tx, _relay_in_tx) =
            build_transport(true);
        drop(quic_send_rx);

        let mut relay_send_rx = relay_send_rx.unwrap();
        let send_task =
            tokio::spawn(async move { transport.send(Bytes::from(vec![9])).await.unwrap() });
        let relay_packet = relay_send_rx.recv().await.unwrap();
        let relay_payload = relay_packet.payload.clone();
        let _ = relay_packet.ack.send(Ok(()));
        let path = send_task.await.unwrap();

        assert_eq!(path, LinkPath::QuicRelay);
        assert_eq!(&relay_payload[..], &[9]);
    }

    #[tokio::test]
    async fn recv_prefers_quic_when_both_have_packets() {
        let (transport, _quic_send_rx, _relay_send_rx, quic_in_tx, relay_in_tx) =
            build_transport(true);
        quic_in_tx.send(Bytes::from(vec![1])).await.unwrap();
        relay_in_tx
            .unwrap()
            .send(Bytes::from(vec![2]))
            .await
            .unwrap();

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
