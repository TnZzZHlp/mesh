use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsStream;
use tracing::warn;

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpConnectionState {
    Connected,
    Degraded,
    Reconnecting,
}

#[derive(Clone, Debug)]
pub struct ReconnectBackoff {
    base_delay: Duration,
    max_delay: Duration,
    factor: f64,
    jitter_ratio: f64,
    attempts: u32,
}

impl ReconnectBackoff {
    pub fn new(base_delay: Duration, max_delay: Duration, factor: f64, jitter_ratio: f64) -> Self {
        Self {
            base_delay,
            max_delay,
            factor,
            jitter_ratio,
            attempts: 0,
        }
    }

    pub fn phase_4_2_defaults() -> Self {
        Self::new(
            Duration::from_millis(100),
            Duration::from_secs(3),
            2.0,
            0.20,
        )
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn next_delay_with_jitter(&mut self) -> Duration {
        let exponential = self.factor.powi(self.attempts as i32);
        let raw_secs = self.base_delay.as_secs_f64() * exponential;
        let capped_secs = raw_secs.min(self.max_delay.as_secs_f64());

        self.attempts = self.attempts.saturating_add(1);

        let random_unit: f64 = rand::random();
        let lower = (1.0 - self.jitter_ratio).max(0.0);
        let upper = 1.0 + self.jitter_ratio;
        let jitter_scale = lower + (upper - lower) * random_unit;
        Duration::from_secs_f64(capped_secs * jitter_scale)
    }
}

pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(1);
pub const HEARTBEAT_MAX_CONSECUTIVE_LOSSES: u32 = 2;

pub struct TcpLink {
    stream: TlsStream<TcpStream>,
}

impl TcpLink {
    pub async fn connect(peer: SocketAddr) -> std::io::Result<Self> {
        let stream = TcpStream::connect(peer).await?;
        let connector = crypto::shared_tcp_connector().map_err(to_io_error)?;
        let server_name = crypto::shared_server_name().map_err(to_io_error)?;
        let tls_stream = connector
            .connect(server_name, stream)
            .await
            .map_err(to_io_error)?;
        Ok(Self {
            stream: TlsStream::Client(tls_stream),
        })
    }

    pub async fn accept(stream: TcpStream) -> std::io::Result<Self> {
        let acceptor = crypto::shared_tcp_acceptor().map_err(to_io_error)?;
        let tls_stream = acceptor.accept(stream).await.map_err(to_io_error)?;
        Ok(Self {
            stream: TlsStream::Server(tls_stream),
        })
    }

    pub fn spawn(
        self,
        mut outbound_rx: mpsc::Receiver<OutboundPacket>,
        inbound_tx: mpsc::Sender<Bytes>,
    ) -> (JoinHandle<()>, JoinHandle<()>) {
        let (mut reader, mut writer) = split(self.stream);

        let send_task = tokio::spawn(async move {
            while let Some(packet) = outbound_rx.recv().await {
                let frame_len = match u32::try_from(packet.payload.len()) {
                    Ok(len) => len,
                    Err(_) => {
                        let err = std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "payload too large for tcp frame",
                        );
                        let _ = packet.ack.send(Err(err));
                        continue;
                    }
                };

                let result = async {
                    writer.write_u32(frame_len).await?;
                    writer.write_all(&packet.payload).await?;
                    writer.flush().await
                }
                .await;

                let send_failed = result.is_err();
                let _ = packet.ack.send(result);
                if send_failed {
                    break;
                }
            }
        });

        let recv_task = tokio::spawn(async move {
            loop {
                let frame_len = match reader.read_u32().await {
                    Ok(len) => len as usize,
                    Err(err) => {
                        if err.kind() != std::io::ErrorKind::UnexpectedEof {
                            warn!(error = %err, "TCP 接收任务已停止");
                        }
                        break;
                    }
                };

                let mut payload = vec![0_u8; frame_len];
                if let Err(err) = reader.read_exact(&mut payload).await {
                    if err.kind() != std::io::ErrorKind::UnexpectedEof {
                        warn!(error = %err, "TCP 接收任务读取帧失败");
                    }
                    break;
                }

                if inbound_tx.send(Bytes::from(payload)).await.is_err() {
                    break;
                }
            }
        });

        (send_task, recv_task)
    }
}

fn to_io_error(err: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_defaults_match_phase_4_1_contract() {
        assert_eq!(HEARTBEAT_INTERVAL, Duration::from_secs(2));
        assert_eq!(HEARTBEAT_TIMEOUT, Duration::from_secs(1));
        assert_eq!(HEARTBEAT_MAX_CONSECUTIVE_LOSSES, 2);
    }

    #[test]
    fn reconnect_backoff_defaults_match_phase_4_2_contract() {
        let mut backoff = ReconnectBackoff::phase_4_2_defaults();

        let first = backoff.next_delay_with_jitter();
        let second = backoff.next_delay_with_jitter();

        assert!(first >= Duration::from_millis(80));
        assert!(first <= Duration::from_millis(120));

        assert!(second >= Duration::from_millis(160));
        assert!(second <= Duration::from_millis(240));
    }

    #[test]
    fn reconnect_backoff_reset_restarts_sequence() {
        let mut backoff = ReconnectBackoff::phase_4_2_defaults();

        let _ = backoff.next_delay_with_jitter();
        let _ = backoff.next_delay_with_jitter();
        backoff.reset();

        let delay = backoff.next_delay_with_jitter();
        assert!(delay >= Duration::from_millis(80));
        assert!(delay <= Duration::from_millis(120));
    }
}
