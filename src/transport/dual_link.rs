use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::transport::channel::OutboundPacket;
use crate::transport::link_state::LinkPath;
use crate::transport::quic::QuicLink;
use crate::transport::tcp::TcpLink;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionPolicy {
    PreferQuic,
    PreferTcp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendTimeouts {
    pub quic: Duration,
    pub tcp: Duration,
}

impl Default for SendTimeouts {
    fn default() -> Self {
        Self {
            quic: Duration::from_millis(100),
            tcp: Duration::from_millis(150),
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
    tcp_send_task: JoinHandle<()>,
    tcp_recv_task: JoinHandle<()>,
}

impl fmt::Debug for DualLinkRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DualLinkRuntime").finish_non_exhaustive()
    }
}

impl DualLinkRuntime {
    pub fn new(
        quic_send_task: JoinHandle<()>,
        quic_recv_task: JoinHandle<()>,
        tcp_send_task: JoinHandle<()>,
        tcp_recv_task: JoinHandle<()>,
    ) -> Self {
        Self {
            quic_send_task,
            quic_recv_task,
            tcp_send_task,
            tcp_recv_task,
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
        self.tcp_send_task.abort();
        self.tcp_recv_task.abort();
    }
}

#[derive(Debug)]
pub struct DualLinkTransport {
    quic_tx: mpsc::Sender<OutboundPacket>,
    tcp_tx: mpsc::Sender<OutboundPacket>,
    relay_tx: Option<mpsc::Sender<OutboundPacket>>,
    quic_rx: Mutex<mpsc::Receiver<Bytes>>,
    tcp_rx: Mutex<mpsc::Receiver<Bytes>>,
    relay_rx: Mutex<Option<mpsc::Receiver<Bytes>>>,
    policy: SelectionPolicy,
    send_timeouts: SendTimeouts,
    tcp_enabled: bool,
}

impl DualLinkTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        quic_tx: mpsc::Sender<OutboundPacket>,
        tcp_tx: mpsc::Sender<OutboundPacket>,
        relay_tx: Option<mpsc::Sender<OutboundPacket>>,
        quic_rx: mpsc::Receiver<Bytes>,
        tcp_rx: mpsc::Receiver<Bytes>,
        relay_rx: Option<mpsc::Receiver<Bytes>>,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
        tcp_enabled: bool,
    ) -> Self {
        Self {
            quic_tx,
            tcp_tx,
            relay_tx,
            quic_rx: Mutex::new(quic_rx),
            tcp_rx: Mutex::new(tcp_rx),
            relay_rx: Mutex::new(relay_rx),
            policy,
            send_timeouts,
            tcp_enabled,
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

    pub fn with_links(
        quic: QuicLink,
        tcp: TcpLink,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
        channel_capacity: usize,
    ) -> (Self, DualLinkRuntime) {
        let capacity = channel_capacity.max(1);

        let (quic_send_tx, quic_send_rx) = mpsc::channel(capacity);
        let (tcp_send_tx, tcp_send_rx) = mpsc::channel(capacity);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(capacity);
        let (tcp_in_tx, tcp_in_rx) = mpsc::channel(capacity);

        let (quic_send_task, quic_recv_task) = quic.spawn(quic_send_rx, quic_in_tx);
        let (tcp_send_task, tcp_recv_task) = tcp.spawn(tcp_send_rx, tcp_in_tx);

        (
            Self::new(
                quic_send_tx,
                tcp_send_tx,
                None,
                quic_in_rx,
                tcp_in_rx,
                None,
                policy,
                send_timeouts,
                true,
            ),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
                tcp_send_task,
                tcp_recv_task,
            },
        )
    }

    pub fn with_quic_only(
        quic: QuicLink,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
        channel_capacity: usize,
    ) -> (Self, DualLinkRuntime) {
        let capacity = channel_capacity.max(1);

        let (quic_send_tx, quic_send_rx) = mpsc::channel(capacity);
        let (tcp_send_tx, _tcp_send_rx) = mpsc::channel(capacity);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(capacity);
        let (_tcp_in_tx, tcp_in_rx) = mpsc::channel(capacity);

        let (quic_send_task, quic_recv_task) = quic.spawn(quic_send_rx, quic_in_tx);

        // Dummy tasks for TCP that do nothing but wait
        let tcp_send_task = tokio::spawn(async move {
            let _forever = tokio::sync::oneshot::channel::<()>().1;
            let _ = _forever.await;
        });
        let tcp_recv_task = tokio::spawn(async move {
            let _forever = tokio::sync::oneshot::channel::<()>().1;
            let _ = _forever.await;
        });

        (
            Self::new(
                quic_send_tx,
                tcp_send_tx,
                None,
                quic_in_rx,
                tcp_in_rx,
                None,
                policy,
                send_timeouts,
                false,
            ),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
                tcp_send_task,
                tcp_recv_task,
            },
        )
    }

    pub fn with_tcp_only(
        tcp: TcpLink,
        policy: SelectionPolicy,
        send_timeouts: SendTimeouts,
        channel_capacity: usize,
    ) -> (Self, DualLinkRuntime) {
        let capacity = channel_capacity.max(1);

        let (quic_send_tx, _quic_send_rx) = mpsc::channel(capacity);
        let (tcp_send_tx, tcp_send_rx) = mpsc::channel(capacity);
        let (_quic_in_tx, quic_in_rx) = mpsc::channel(capacity);
        let (tcp_in_tx, tcp_in_rx) = mpsc::channel(capacity);

        // Dummy tasks for QUIC that do nothing but wait.
        let quic_send_task = tokio::spawn(async move {
            let _forever = tokio::sync::oneshot::channel::<()>().1;
            let _ = _forever.await;
        });
        let quic_recv_task = tokio::spawn(async move {
            let _forever = tokio::sync::oneshot::channel::<()>().1;
            let _ = _forever.await;
        });

        let (tcp_send_task, tcp_recv_task) = tcp.spawn(tcp_send_rx, tcp_in_tx);

        (
            Self::new(
                quic_send_tx,
                tcp_send_tx,
                None,
                quic_in_rx,
                tcp_in_rx,
                None,
                policy,
                send_timeouts,
                true,
            ),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
                tcp_send_task,
                tcp_recv_task,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        match self.policy {
            SelectionPolicy::PreferQuic => self.send_prefer_quic(payload).await,
            SelectionPolicy::PreferTcp => self.send_prefer_tcp(payload).await,
        }
    }

    pub async fn recv(&self) -> Option<(LinkPath, Bytes)> {
        let mut quic_rx = self.quic_rx.lock().await;
        let mut tcp_rx = self.tcp_rx.lock().await;
        let mut relay_rx_guard = self.relay_rx.lock().await;

        match self.policy {
            SelectionPolicy::PreferQuic => {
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
                            None => {
                                tokio::select! {
                                    biased;
                                    tcp = tcp_rx.recv() => {
                                        match tcp {
                                            Some(p) => Some((LinkPath::TcpRelay, p)),
                                            None => relay_fut.await.map(|p| (LinkPath::QuicRelay, p)),
                                        }
                                    }
                                    relay = &mut relay_fut => {
                                        match relay {
                                            Some(p) => Some((LinkPath::QuicRelay, p)),
                                            None => tcp_rx.recv().await.map(|p| (LinkPath::TcpRelay, p)),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    tcp = tcp_rx.recv() => {
                        match tcp {
                            Some(p) => Some((LinkPath::TcpRelay, p)),
                            None => {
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
                        }
                    }
                    relay = &mut relay_fut => {
                        match relay {
                            Some(p) => Some((LinkPath::QuicRelay, p)),
                            None => {
                                tokio::select! {
                                    biased;
                                    quic = quic_rx.recv() => {
                                        match quic {
                                            Some(p) => Some((LinkPath::QuicDirect, p)),
                                            None => tcp_rx.recv().await.map(|p| (LinkPath::TcpRelay, p)),
                                        }
                                    }
                                    tcp = tcp_rx.recv() => {
                                        match tcp {
                                            Some(p) => Some((LinkPath::TcpRelay, p)),
                                            None => quic_rx.recv().await.map(|p| (LinkPath::QuicDirect, p)),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            SelectionPolicy::PreferTcp => {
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
                    tcp = tcp_rx.recv() => {
                        match tcp {
                            Some(p) => Some((LinkPath::TcpRelay, p)),
                            None => {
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
                        }
                    }
                    quic = quic_rx.recv() => {
                        match quic {
                            Some(p) => Some((LinkPath::QuicDirect, p)),
                            None => {
                                tokio::select! {
                                    biased;
                                    tcp = tcp_rx.recv() => {
                                        match tcp {
                                            Some(p) => Some((LinkPath::TcpRelay, p)),
                                            None => relay_fut.await.map(|p| (LinkPath::QuicRelay, p)),
                                        }
                                    }
                                    relay = &mut relay_fut => {
                                        match relay {
                                            Some(p) => Some((LinkPath::QuicRelay, p)),
                                            None => tcp_rx.recv().await.map(|p| (LinkPath::TcpRelay, p)),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    relay = &mut relay_fut => {
                        match relay {
                            Some(p) => Some((LinkPath::QuicRelay, p)),
                            None => {
                                tokio::select! {
                                    biased;
                                    tcp = tcp_rx.recv() => {
                                        match tcp {
                                            Some(p) => Some((LinkPath::TcpRelay, p)),
                                            None => quic_rx.recv().await.map(|p| (LinkPath::QuicDirect, p)),
                                        }
                                    }
                                    quic = quic_rx.recv() => {
                                        match quic {
                                            Some(p) => Some((LinkPath::QuicDirect, p)),
                                            None => tcp_rx.recv().await.map(|p| (LinkPath::TcpRelay, p)),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn send_prefer_quic(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        let relay_payload = self.relay_tx.as_ref().map(|_| payload.clone());
        let tcp_payload = payload.clone();
        let quic_tx = self.quic_tx.clone();
        let tcp_tx = self.tcp_tx.clone();
        let quic_timeout = self.send_timeouts.quic;
        let tcp_timeout = self.send_timeouts.tcp;
        let tcp_enabled = self.tcp_enabled;

        let quic_fut =
            async move { timed_send(quic_tx, payload, LinkPath::QuicDirect, quic_timeout).await };

        let result = if tcp_enabled {
            let tcp_fut = async move {
                timed_send(tcp_tx, tcp_payload, LinkPath::TcpRelay, tcp_timeout).await
            };

            tokio::pin!(quic_fut);
            tokio::pin!(tcp_fut);
            tokio::select! {
                biased;
                first = &mut quic_fut => match first {
                    Ok(path) => Ok(path),
                    Err(_) => tcp_fut.await,
                },
                first = &mut tcp_fut => match first {
                    Ok(path) => Ok(path),
                    Err(_) => quic_fut.await,
                }
            }
        } else {
            quic_fut.await
        };

        if result.is_ok() {
            return result;
        }

        if let (Some(relay_tx), Some(relay_payload)) = (&self.relay_tx, relay_payload) {
            return timed_send(
                relay_tx.clone(),
                relay_payload,
                LinkPath::QuicRelay,
                tcp_timeout,
            )
            .await;
        }

        result
    }

    async fn send_prefer_tcp(&self, payload: Bytes) -> Result<LinkPath, SendError> {
        let relay_payload = self.relay_tx.as_ref().map(|_| payload.clone());
        let quic_payload = payload.clone();
        let quic_tx = self.quic_tx.clone();
        let tcp_tx = self.tcp_tx.clone();
        let quic_timeout = self.send_timeouts.quic;
        let tcp_timeout = self.send_timeouts.tcp;

        let tcp_fut =
            async move { timed_send(tcp_tx, payload, LinkPath::TcpRelay, tcp_timeout).await };

        let quic_fut = async move {
            timed_send(quic_tx, quic_payload, LinkPath::QuicDirect, quic_timeout).await
        };

        tokio::pin!(tcp_fut);
        tokio::pin!(quic_fut);
        let result = tokio::select! {
            biased;
            first = &mut tcp_fut => match first {
                Ok(path) => Ok(path),
                Err(_) => quic_fut.await,
            },
            first = &mut quic_fut => match first {
                Ok(path) => Ok(path),
                Err(_) => tcp_fut.await,
            }
        };

        if result.is_ok() {
            return result;
        }

        if let (Some(relay_tx), Some(relay_payload)) = (&self.relay_tx, relay_payload) {
            return timed_send(
                relay_tx.clone(),
                relay_payload,
                LinkPath::QuicRelay,
                tcp_timeout,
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
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use anyhow::Result;
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    use super::*;

    type MockTransportParts = (
        DualLinkTransport,
        mpsc::Receiver<OutboundPacket>,
        mpsc::Receiver<OutboundPacket>,
        mpsc::Sender<Bytes>,
        mpsc::Sender<Bytes>,
    );

    fn build_transport(policy: SelectionPolicy) -> MockTransportParts {
        let (quic_send_tx, quic_send_rx) = mpsc::channel(8);
        let (tcp_send_tx, tcp_send_rx) = mpsc::channel(8);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(8);
        let (tcp_in_tx, tcp_in_rx) = mpsc::channel(8);

        let transport = DualLinkTransport::new(
            quic_send_tx,
            tcp_send_tx,
            None,
            quic_in_rx,
            tcp_in_rx,
            None,
            policy,
            SendTimeouts::default(),
            true,
        );
        (transport, quic_send_rx, tcp_send_rx, quic_in_tx, tcp_in_tx)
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

    async fn tcp_pair() -> (TcpLink, TcpLink) {
        let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let listen_addr = listener.local_addr().unwrap();
        let dial_task = tokio::spawn(async move { TcpLink::connect(listen_addr).await.unwrap() });
        let (accepted, _) = listener.accept().await.unwrap();
        let server = TcpLink::accept(accepted).await.unwrap();
        let client = dial_task.await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn send_prefers_quic_when_both_available() {
        let (transport, mut quic_send_rx, mut _tcp_send_rx, _, _) =
            build_transport(SelectionPolicy::PreferQuic);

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
    async fn send_falls_back_to_tcp_when_quic_closed() {
        let (transport, quic_send_rx, mut tcp_send_rx, _, _) =
            build_transport(SelectionPolicy::PreferQuic);
        drop(quic_send_rx);

        let send_task =
            tokio::spawn(async move { transport.send(Bytes::from(vec![9])).await.unwrap() });
        let tcp_packet = tcp_send_rx.recv().await.unwrap();
        let tcp_payload = tcp_packet.payload.clone();
        let _ = tcp_packet.ack.send(Ok(()));
        let path = send_task.await.unwrap();

        assert_eq!(path, LinkPath::TcpRelay);
        assert_eq!(&tcp_payload[..], &[9]);
    }

    #[tokio::test]
    async fn recv_prefers_quic_when_both_have_packets() {
        let (transport, _, _, quic_in_tx, tcp_in_tx) = build_transport(SelectionPolicy::PreferQuic);
        quic_in_tx.send(Bytes::from(vec![1])).await.unwrap();
        tcp_in_tx.send(Bytes::from(vec![2])).await.unwrap();

        let received = transport.recv().await.unwrap();
        assert_eq!(received.0, LinkPath::QuicDirect);
        assert_eq!(&received.1[..], &[1]);
    }

    #[tokio::test]
    async fn recv_prefers_tcp_when_policy_is_prefer_tcp() {
        let (transport, _, _, quic_in_tx, tcp_in_tx) = build_transport(SelectionPolicy::PreferTcp);
        quic_in_tx.send(Bytes::from(vec![1])).await.unwrap();
        tcp_in_tx.send(Bytes::from(vec![2])).await.unwrap();

        let received = transport.recv().await.unwrap();
        assert_eq!(received.0, LinkPath::TcpRelay);
        assert_eq!(&received.1[..], &[2]);
    }

    #[tokio::test]
    async fn real_links_exchange_payload_with_quic_preferred() {
        let (left_quic, right_quic) = match quic_pair().await {
            Ok(pair) => pair,
            Err(err) if should_skip_quic_test(&err) => return,
            Err(err) => panic!("{err:#}"),
        };
        let (left_tcp, right_tcp) = tcp_pair().await;

        let (left, _left_runtime) = DualLinkTransport::with_links(
            left_quic,
            left_tcp,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
            16,
        );
        let (right, _right_runtime) = DualLinkTransport::with_links(
            right_quic,
            right_tcp,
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

    #[tokio::test]
    async fn forced_quic_failure_falls_back_to_tcp() {
        let (left_quic, right_quic) = match quic_pair().await {
            Ok(pair) => pair,
            Err(err) if should_skip_quic_test(&err) => return,
            Err(err) => panic!("{err:#}"),
        };
        let (left_tcp, right_tcp) = tcp_pair().await;

        let (left, left_runtime) = DualLinkTransport::with_links(
            left_quic,
            left_tcp,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
            16,
        );
        let (right, _right_runtime) = DualLinkTransport::with_links(
            right_quic,
            right_tcp,
            SelectionPolicy::PreferQuic,
            SendTimeouts::default(),
            16,
        );

        left_runtime.abort_quic();
        sleep(Duration::from_millis(20)).await;

        let send_path = left.send(Bytes::from(vec![4, 5, 6])).await.unwrap();
        assert_eq!(send_path, LinkPath::TcpRelay);

        let received = right.recv().await.unwrap();
        assert_eq!(received.0, LinkPath::TcpRelay);
        assert_eq!(&received.1[..], &[4, 5, 6]);
    }

    #[tokio::test]
    async fn tcp_only_transport_exchanges_payload() {
        let (left_tcp, right_tcp) = tcp_pair().await;

        let (left, _left_runtime) = DualLinkTransport::with_tcp_only(
            left_tcp,
            SelectionPolicy::PreferTcp,
            SendTimeouts::default(),
            16,
        );
        let (right, _right_runtime) = DualLinkTransport::with_tcp_only(
            right_tcp,
            SelectionPolicy::PreferTcp,
            SendTimeouts::default(),
            16,
        );

        let send_path = left.send(Bytes::from(vec![10, 11, 12])).await.unwrap();
        assert_eq!(send_path, LinkPath::TcpRelay);

        let received = right.recv().await.unwrap();
        assert_eq!(received.0, LinkPath::TcpRelay);
        assert_eq!(&received.1[..], &[10, 11, 12]);
    }
}
