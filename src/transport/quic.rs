use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use quinn::{Connection, Endpoint, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

const DEFAULT_POOL_SIZE: usize = 4;
const MAX_POOL_SIZE: usize = 16;

#[derive(Debug)]
pub struct QuicEndpoint {
    endpoint: Endpoint,
}

#[derive(Debug)]
pub enum QuicAcceptError {
    EndpointClosed,
    HandshakeFailed(anyhow::Error),
}

impl QuicAcceptError {
    pub fn is_recoverable(&self) -> bool {
        matches!(self, Self::HandshakeFailed(_))
    }
}

impl QuicEndpoint {
    pub fn bind(addr: SocketAddr) -> Result<Self> {
        let server_config = crypto::shared_quic_server_config()?;
        let mut endpoint =
            Endpoint::server(server_config, addr).context("failed to bind quic endpoint")?;
        endpoint.set_default_client_config(crypto::shared_quic_client_config()?);
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub async fn accept(&self) -> std::result::Result<QuicLink, QuicAcceptError> {
        let connecting = self
            .endpoint
            .accept()
            .await
            .ok_or(QuicAcceptError::EndpointClosed)?;
        let conn = connecting
            .await
            .map_err(|e| QuicAcceptError::HandshakeFailed(e.into()))?;
        Ok(QuicLink::from_connection(self.endpoint.clone(), conn))
    }

    pub async fn connect(&self, server_addr: SocketAddr) -> Result<QuicLink> {
        let conn = self
            .endpoint
            .connect(server_addr, crypto::SHARED_SERVER_NAME)
            .context("failed to start quic connect")?
            .await
            .context("quic handshake failed")?;
        Ok(QuicLink::from_connection(self.endpoint.clone(), conn))
    }

    pub async fn connect_best(
        &self,
        candidates: &[SocketAddr],
    ) -> Result<(QuicLink, SocketAddr, Duration)> {
        if candidates.is_empty() {
            bail!("no connection candidates available");
        }

        let (tx, rx) = oneshot::channel();
        let tx = Arc::new(Mutex::new(Some(tx)));
        let mut tasks = JoinSet::new();

        for candidate in candidates {
            let endpoint = self.endpoint.clone();
            let tx = tx.clone();
            let addr = *candidate;
            tasks.spawn(async move {
                let started = Instant::now();
                match endpoint.connect(addr, crypto::SHARED_SERVER_NAME) {
                    Ok(connecting) => match connecting.await {
                        Ok(conn) => {
                            let elapsed = started.elapsed();
                            if let Some(tx) = tx.lock().await.take() {
                                let _ = tx.send(Ok((elapsed, addr, conn)));
                            }
                        }
                        Err(e) => {
                            debug!(%addr, error = %e, "QUIC 握手失败");
                        }
                    },
                    Err(e) => {
                        debug!(%addr, error = %e, "QUIC 连接启动失败");
                    }
                }
            });
        }

        let result = rx.await;
        tasks.shutdown().await;

        match result {
            Ok(Ok((elapsed, addr, conn))) => Ok((
                QuicLink::from_connection(self.endpoint.clone(), conn),
                addr,
                elapsed,
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => bail!("all connection attempts failed"),
        }
    }
}

pub struct QuicLink {
    endpoint: Endpoint,
    conn: Connection,
}

struct StreamEntry {
    send: SendStream,
}

struct StreamPool {
    conn: Connection,
    pool: Vec<StreamEntry>,
    semaphore: Arc<Semaphore>,
}

impl StreamPool {
    fn new(conn: Connection, pool_size: usize, max_size: usize) -> Self {
        let pool_size = pool_size.clamp(1, MAX_POOL_SIZE);
        let max_size = max_size.clamp(pool_size, MAX_POOL_SIZE);
        Self {
            conn,
            pool: Vec::with_capacity(pool_size),
            semaphore: Arc::new(Semaphore::new(max_size)),
        }
    }

    async fn acquire(&mut self) -> std::io::Result<StreamEntry> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))?;

        if let Some(stream) = self.pool.pop() {
            return Ok(stream);
        }

        let (send, _recv) = self.conn.open_bi().await.map_err(map_connection_error)?;
        Ok(StreamEntry { send })
    }

    fn release(&mut self, stream: StreamEntry) {
        self.pool.push(stream);
    }
}

impl QuicLink {
    pub fn from_connection(endpoint: Endpoint, conn: Connection) -> Self {
        Self { endpoint, conn }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub fn spawn(
        self,
        outbound_rx: mpsc::Receiver<OutboundPacket>,
        inbound_tx: mpsc::Sender<Bytes>,
    ) -> (JoinHandle<()>, JoinHandle<()>) {
        self.spawn_with_pool_size(outbound_rx, inbound_tx, DEFAULT_POOL_SIZE, MAX_POOL_SIZE)
    }

    pub fn spawn_with_pool_size(
        self,
        mut outbound_rx: mpsc::Receiver<OutboundPacket>,
        inbound_tx: mpsc::Sender<Bytes>,
        pool_size: usize,
        max_pool_size: usize,
    ) -> (JoinHandle<()>, JoinHandle<()>) {
        let send_conn = self.conn.clone();
        let send_task = tokio::spawn(async move {
            let mut pool = StreamPool::new(send_conn.clone(), pool_size, max_pool_size);
            while let Some(packet) = outbound_rx.recv().await {
                let mut stream = match pool.acquire().await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = packet.ack.send(Err(e));
                        break;
                    }
                };

                let result = async {
                    let len = u32::try_from(packet.payload.len()).map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "payload too large")
                    })?;
                    stream.send.write_u32(len).await?;
                    stream.send.write_all(&packet.payload).await?;
                    stream.send.flush().await?;
                    Ok::<_, std::io::Error>(())
                }
                .await;

                match result {
                    Ok(()) => {
                        pool.release(stream);
                        let _ = packet.ack.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = packet.ack.send(Err(e));
                        break;
                    }
                }
            }
        });

        let recv_conn = self.conn;
        let inbound_tx_clone = inbound_tx.clone();
        let recv_task = tokio::spawn(async move {
            loop {
                let accept_result = recv_conn.accept_bi().await;
                let (send, mut recv) = match accept_result {
                    Ok(pair) => pair,
                    Err(quinn::ConnectionError::LocallyClosed) => break,
                    Err(err) => {
                        warn!(error = %err, "QUIC 连接已断开，关闭接收通道");
                        break;
                    }
                };

                let inbound_tx = inbound_tx_clone.clone();
                tokio::spawn(async move {
                    let _send = send;
                    loop {
                        let frame_len = match recv.read_u32().await {
                            Ok(len) => len as usize,
                            Err(e) => {
                                if e.kind() != std::io::ErrorKind::UnexpectedEof {
                                    debug!(error = %e, "QUIC 流读取长度失败");
                                }
                                break;
                            }
                        };

                        let mut payload = vec![0u8; frame_len];
                        match recv.read_exact(&mut payload).await {
                            Ok(()) => {}
                            Err(quinn::ReadExactError::FinishedEarly(_)) => break,
                            Err(quinn::ReadExactError::ReadError(e)) => {
                                debug!(error = %e, "QUIC 流读取载荷失败");
                                break;
                            }
                        }

                        if inbound_tx.send(Bytes::from(payload)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            drop(inbound_tx);
        });

        (send_task, recv_task)
    }

    pub async fn localhost_pair() -> Result<(Self, Self)> {
        let server_config = crypto::shared_quic_server_config()?;
        let server_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server_endpoint =
            Endpoint::server(server_config, server_bind).context("failed to bind quic server")?;
        let server_addr = server_endpoint
            .local_addr()
            .context("failed to get quic server local addr")?;

        let client_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut client_endpoint =
            Endpoint::client(client_bind).context("failed to bind quic client")?;
        client_endpoint.set_default_client_config(crypto::shared_quic_client_config()?);

        let connect_fut = client_endpoint
            .connect(server_addr, crypto::SHARED_SERVER_NAME)
            .context("failed to start quic connect")?;
        let accept_fut = async {
            let connecting = server_endpoint
                .accept()
                .await
                .context("server endpoint closed before accepting connection")?;
            connecting.await.context("quic server handshake failed")
        };

        let (client_conn, server_conn) = tokio::try_join!(
            async { connect_fut.await.context("quic client handshake failed") },
            accept_fut
        )?;

        Ok((
            Self::from_connection(client_endpoint, client_conn),
            Self::from_connection(server_endpoint, server_conn),
        ))
    }
}

fn map_connection_error(err: quinn::ConnectionError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_accept_error_marks_handshake_as_recoverable() {
        let err = QuicAcceptError::HandshakeFailed(anyhow::anyhow!("handshake failed"));
        assert!(err.is_recoverable());
    }

    #[test]
    fn quic_accept_error_marks_endpoint_closed_as_non_recoverable() {
        let err = QuicAcceptError::EndpointClosed;
        assert!(!err.is_recoverable());
    }

    fn should_skip_quic_test(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
        })
    }

    #[tokio::test]
    async fn test_quic_endpoint_bind() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint = QuicEndpoint::bind(bind_addr);

        if let Err(ref e) = endpoint
            && should_skip_quic_test(e)
        {
            eprintln!("跳过测试：UDP 绑定权限被拒绝");
            return;
        }

        let endpoint = endpoint.expect("failed to bind quic endpoint");
        let local_addr = endpoint.local_addr().expect("failed to get local addr");
        assert!(local_addr.port() > 0);
    }

    #[tokio::test]
    async fn test_quic_endpoint_accept_and_connect() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicEndpoint::bind(bind_addr) {
            Ok(e) => e,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("跳过测试：UDP 绑定权限被拒绝");
                    return;
                }
                panic!("failed to bind quic endpoint: {}", e);
            }
        };

        let server_addr = server.local_addr().expect("failed to get local addr");
        let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to bind client endpoint");

        let accept_task = tokio::spawn(async move { server.accept().await });
        let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

        let server_link = accept_task
            .await
            .expect("accept task panicked")
            .expect("accept failed");
        let client_link = connect_task
            .await
            .expect("connect task panicked")
            .expect("connect failed");

        assert!(server_link.local_addr().is_ok());
        assert!(client_link.local_addr().is_ok());
    }

    #[tokio::test]
    async fn test_quic_stream_send_recv() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicEndpoint::bind(bind_addr) {
            Ok(e) => e,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("跳过测试：UDP 绑定权限被拒绝");
                    return;
                }
                panic!("failed to bind quic endpoint: {}", e);
            }
        };

        let server_addr = server.local_addr().expect("failed to get local addr");
        let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to bind client endpoint");

        let accept_task = tokio::spawn(async move { server.accept().await });
        let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

        let server_link = accept_task
            .await
            .expect("accept task panicked")
            .expect("accept failed");
        let client_link = connect_task
            .await
            .expect("connect task panicked")
            .expect("connect failed");

        let (_server_send_tx, server_send_rx) = mpsc::channel(8);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);
        let (client_send_tx, client_send_rx) = mpsc::channel(8);
        let (client_recv_tx, _client_recv_rx) = mpsc::channel(8);

        let _ = server_link.spawn(server_send_rx, server_recv_tx);
        let _ = client_link.spawn(client_send_rx, client_recv_tx);

        tokio::time::sleep(Duration::from_millis(50)).await;

        let (ack_tx, ack_rx) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from(vec![1, 2, 3]),
                ack: ack_tx,
            })
            .await
            .expect("send failed");
        ack_rx
            .await
            .expect("ack failed")
            .expect("send stream failed");

        let received = server_recv_rx.recv().await.expect("recv failed");
        assert_eq!(received, vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn test_quic_stream_large_payload() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicEndpoint::bind(bind_addr) {
            Ok(e) => e,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("跳过测试：UDP 绑定权限被拒绝");
                    return;
                }
                panic!("failed to bind quic endpoint: {}", e);
            }
        };

        let server_addr = server.local_addr().expect("failed to get local addr");
        let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to bind client endpoint");

        let accept_task = tokio::spawn(async move { server.accept().await });
        let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

        let server_link = accept_task
            .await
            .expect("accept task panicked")
            .expect("accept failed");
        let client_link = connect_task
            .await
            .expect("connect task panicked")
            .expect("connect failed");

        let (_server_send_tx, server_send_rx) = mpsc::channel(8);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);
        let (client_send_tx, client_send_rx) = mpsc::channel(8);
        let (client_recv_tx, _client_recv_rx) = mpsc::channel(8);

        let _ = server_link.spawn(server_send_rx, server_recv_tx);
        let _ = client_link.spawn(client_send_rx, client_recv_tx);

        tokio::time::sleep(Duration::from_millis(50)).await;

        let large_payload: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
        let (ack_tx, ack_rx) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from(large_payload.clone()),
                ack: ack_tx,
            })
            .await
            .expect("send failed");
        ack_rx
            .await
            .expect("ack failed")
            .expect("send stream failed");

        let received = server_recv_rx.recv().await.expect("recv failed");
        assert_eq!(received, large_payload);
    }

    #[tokio::test]
    async fn test_quic_stream_concurrent_sends() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server = match QuicEndpoint::bind(bind_addr) {
            Ok(e) => e,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("跳过测试：UDP 绑定权限被拒绝");
                    return;
                }
                panic!("failed to bind quic endpoint: {}", e);
            }
        };

        let server_addr = server.local_addr().expect("failed to get local addr");
        let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to bind client endpoint");

        let accept_task = tokio::spawn(async move { server.accept().await });
        let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

        let server_link = accept_task
            .await
            .expect("accept task panicked")
            .expect("accept failed");
        let client_link = connect_task
            .await
            .expect("connect task panicked")
            .expect("connect failed");

        let (_server_send_tx, server_send_rx) = mpsc::channel(16);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(16);
        let (client_send_tx, client_send_rx) = mpsc::channel(16);
        let (client_recv_tx, _client_recv_rx) = mpsc::channel(16);

        let _ = server_link.spawn(server_send_rx, server_recv_tx);
        let _ = client_link.spawn(client_send_rx, client_recv_tx);

        tokio::time::sleep(Duration::from_millis(50)).await;

        let mut acks = Vec::new();
        for i in 0..5 {
            let (ack_tx, ack_rx) = oneshot::channel();
            client_send_tx
                .send(OutboundPacket {
                    payload: Bytes::from(vec![i; 100]),
                    ack: ack_tx,
                })
                .await
                .expect("send failed");
            acks.push(ack_rx);
        }

        for ack_rx in acks {
            ack_rx.await.expect("ack failed").expect("send failed");
        }

        let mut received_count = 0;
        while received_count < 5 {
            if server_recv_rx.recv().await.is_some() {
                received_count += 1;
            } else {
                break;
            }
        }
        assert_eq!(received_count, 5);
    }
}
