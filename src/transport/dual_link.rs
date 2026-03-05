use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{trace, warn};

use crate::transport::channel::OutboundPacket;
use crate::transport::quic::QuicLink;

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
    send_timeouts: SendTimeouts,
}

impl DualLinkTransport {
    pub fn new(
        quic_tx: mpsc::Sender<OutboundPacket>,
        quic_rx: mpsc::Receiver<Bytes>,
        send_timeouts: SendTimeouts,
    ) -> Self {
        Self {
            quic_tx,
            quic_rx: Mutex::new(quic_rx),
            send_timeouts,
        }
    }

    pub fn with_quic_only(
        quic: QuicLink,
        send_timeouts: SendTimeouts,
        channel_capacity: usize,
    ) -> (Self, DualLinkRuntime) {
        let capacity = channel_capacity.max(1);

        let (quic_send_tx, quic_send_rx) = mpsc::channel(capacity);
        let (quic_in_tx, quic_in_rx) = mpsc::channel(capacity);

        let (quic_send_task, quic_recv_task) = quic.spawn(quic_send_rx, quic_in_tx);

        (
            Self::new(quic_send_tx, quic_in_rx, send_timeouts),
            DualLinkRuntime {
                quic_send_task,
                quic_recv_task,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<(), SendError> {
        trace!(payload_len = payload.len(), "send: 开始发送");
        self.send_quic(payload).await
    }

    pub async fn recv(&self) -> Option<Bytes> {
        let mut quic_rx = self.quic_rx.lock().await;
        let result = quic_rx.recv().await;
        if let Some(ref bytes) = result {
            trace!(len = bytes.len(), "recv: 接收到数据");
        }
        result
    }

    async fn send_quic(&self, payload: Bytes) -> Result<(), SendError> {
        trace!(
            timeout_ms = self.send_timeouts.quic.as_millis(),
            payload_len = payload.len(),
            "send_quic: QUIC发送"
        );
        let quic_tx = self.quic_tx.clone();
        let quic_timeout = self.send_timeouts.quic;

        timed_send(quic_tx, payload, quic_timeout).await
    }
}

async fn timed_send(
    tx: mpsc::Sender<OutboundPacket>,
    payload: Bytes,
    deadline: Duration,
) -> Result<(), SendError> {
    trace!(
        timeout_ms = deadline.as_millis(),
        payload_len = payload.len(),
        "timed_send: 等待发送"
    );

    let (ack_tx, ack_rx) = oneshot::channel();
    let packet = OutboundPacket {
        payload,
        ack: ack_tx,
    };

    match timeout(deadline, tx.send(packet)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            warn!(kind = ?SendErrorKind::Closed, error = %e, "timed_send: 发送通道已关闭");
            return Err(SendError {
                error: e.into(),
                kind: SendErrorKind::Closed,
            });
        }
        Err(e) => {
            warn!(kind = ?SendErrorKind::Timeout, "timed_send: 发送超时");
            return Err(SendError {
                error: e.into(),
                kind: SendErrorKind::Timeout,
            });
        }
    }

    match timeout(deadline, ack_rx).await {
        Ok(Ok(Ok(()))) => {
            trace!("timed_send: 发送成功");
            Ok(())
        }
        Ok(Ok(Err(e))) => {
            warn!(kind = ?SendErrorKind::Io, error = %e, "timed_send: IO错误");
            Err(SendError {
                error: e.into(),
                kind: SendErrorKind::Io,
            })
        }
        Ok(Err(e)) => {
            warn!(kind = ?SendErrorKind::Closed, error = %e, "timed_send: ACK通道已关闭");
            Err(SendError {
                error: e.into(),
                kind: SendErrorKind::Closed,
            })
        }
        Err(e) => {
            warn!(kind = ?SendErrorKind::Timeout, "timed_send: 等待ACK超时");
            Err(SendError {
                error: e.into(),
                kind: SendErrorKind::Timeout,
            })
        }
    }
}
