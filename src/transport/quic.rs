use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{Connection, Endpoint, RecvStream, SendStream, StreamId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, mpsc, oneshot};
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
    id: StreamId,
    send: SendStream,
}

struct StreamPool {
    pool: Vec<StreamEntry>,
    max_size: usize,
}

impl StreamPool {
    fn new(pool_size: usize, max_size: usize) -> Self {
        let pool_size = pool_size.clamp(1, MAX_POOL_SIZE);
        let max_size = max_size.clamp(pool_size, MAX_POOL_SIZE);
        Self {
            pool: Vec::with_capacity(pool_size),
            max_size,
        }
    }

    fn acquire(&mut self) -> Option<StreamEntry> {
        self.pool.pop()
    }

    fn release(&mut self, stream: StreamEntry) {
        if self.pool.len() < self.max_size {
            self.pool.push(stream);
        }
    }
}

impl StreamEntry {
    fn new(send: SendStream) -> Self {
        let id = send.id();
        Self { id, send }
    }
}

fn spawn_recv_loop(mut recv: RecvStream, inbound_tx: mpsc::Sender<Bytes>) {
    tokio::spawn(async move {
        let mut read_buf = BytesMut::with_capacity(2048);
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

            read_buf.clear();
            read_buf.reserve(frame_len);
            let spare = read_buf.spare_capacity_mut();
            if spare.len() < frame_len {
                debug!(
                    frame_len,
                    spare_len = spare.len(),
                    "QUIC 接收缓冲区容量不足"
                );
                break;
            }
            let recv_buf = unsafe {
                std::slice::from_raw_parts_mut(spare.as_mut_ptr().cast::<u8>(), frame_len)
            };

            match recv.read_exact(recv_buf).await {
                Ok(()) => {}
                Err(quinn::ReadExactError::FinishedEarly(_)) => break,
                Err(quinn::ReadExactError::ReadError(e)) => {
                    debug!(error = %e, "QUIC 流读取载荷失败");
                    break;
                }
            }

            unsafe {
                read_buf.advance_mut(frame_len);
            }

            if inbound_tx.send(read_buf.clone().freeze()).await.is_err() {
                break;
            }
        }
    });
}

async fn return_send_stream(pool: &Arc<Mutex<StreamPool>>, stream: StreamEntry) {
    let mut guard = pool.lock().await;
    guard.release(stream);
}

async fn acquire_send_stream(
    conn: &Connection,
    pool: &Arc<Mutex<StreamPool>>,
    inbound_tx: &mpsc::Sender<Bytes>,
    force_new: bool,
) -> std::io::Result<StreamEntry> {
    if !force_new {
        let mut guard = pool.lock().await;
        if let Some(stream) = guard.acquire() {
            return Ok(stream);
        }
    }

    let (send, recv) = conn.open_bi().await.map_err(map_connection_error)?;
    spawn_recv_loop(recv, inbound_tx.clone());
    Ok(StreamEntry::new(send))
}

async fn write_packet_on_stream(stream: &mut SendStream, payload: &Bytes) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "payload too large"))?;
    stream.write_u32(len).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

async fn send_with_retry(
    conn: &Connection,
    pool: &Arc<Mutex<StreamPool>>,
    inbound_tx: &mpsc::Sender<Bytes>,
    payload: &Bytes,
) -> std::io::Result<()> {
    let mut stream = acquire_send_stream(conn, pool, inbound_tx, false).await?;
    match write_packet_on_stream(&mut stream.send, payload).await {
        Ok(()) => {
            return_send_stream(pool, stream).await;
            Ok(())
        }
        Err(first_err) => {
            debug!(stream_id = ?stream.id, error = %first_err, "QUIC 流写入失败，丢弃流并重试");
            drop(stream);
            let mut retry_stream = acquire_send_stream(conn, pool, inbound_tx, true).await?;
            match write_packet_on_stream(&mut retry_stream.send, payload).await {
                Ok(()) => {
                    return_send_stream(pool, retry_stream).await;
                    Ok(())
                }
                Err(retry_err) => {
                    debug!(
                        stream_id = ?retry_stream.id,
                        error = %retry_err,
                        "QUIC 流重试写入失败，丢弃流"
                    );
                    Err(retry_err)
                }
            }
        }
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
        let stream_pool = Arc::new(Mutex::new(StreamPool::new(pool_size, max_pool_size)));
        let send_pool = stream_pool.clone();
        let send_inbound_tx = inbound_tx.clone();
        let send_task = tokio::spawn(async move {
            while let Some(packet) = outbound_rx.recv().await {
                match send_with_retry(&send_conn, &send_pool, &send_inbound_tx, &packet.payload)
                    .await
                {
                    Ok(()) => {
                        let _ = packet.ack.send(Ok(()));
                    }
                    Err(e) => {
                        let _ = packet.ack.send(Err(e));
                    }
                }
            }
        });

        let recv_conn = self.conn;
        let recv_pool = stream_pool;
        let inbound_tx_clone = inbound_tx.clone();
        let recv_task = tokio::spawn(async move {
            loop {
                let accept_result = recv_conn.accept_bi().await;
                let (send, recv) = match accept_result {
                    Ok(pair) => pair,
                    Err(quinn::ConnectionError::LocallyClosed) => break,
                    Err(err) => {
                        warn!(error = %err, "QUIC 连接已断开，关闭接收通道");
                        break;
                    }
                };

                return_send_stream(&recv_pool, StreamEntry::new(send)).await;
                spawn_recv_loop(recv, inbound_tx_clone.clone());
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

    async fn localhost_pair_or_skip() -> Option<(QuicLink, QuicLink)> {
        match QuicLink::localhost_pair().await {
            Ok(pair) => Some(pair),
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("跳过测试：UDP 绑定权限被拒绝");
                    None
                } else {
                    panic!("failed to create localhost quic pair: {}", e);
                }
            }
        }
    }

    #[tokio::test]
    async fn remote_opened_stream_is_reusable_for_reverse_send() {
        let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
            return;
        };

        let (client_send_tx, client_send_rx) = mpsc::channel(8);
        let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
        let (server_send_tx, server_send_rx) = mpsc::channel(8);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

        let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
        let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

        let (ack_tx_a, ack_rx_a) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"a-to-b"),
                ack: ack_tx_a,
            })
            .await
            .expect("send failed");
        ack_rx_a
            .await
            .expect("ack failed")
            .expect("send stream failed");

        let received_a = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
            .await
            .expect("server recv timeout")
            .expect("server recv closed");
        assert_eq!(received_a, Bytes::from_static(b"a-to-b"));

        let (ack_tx_b, ack_rx_b) = oneshot::channel();
        server_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"b-to-a"),
                ack: ack_tx_b,
            })
            .await
            .expect("send failed");
        ack_rx_b
            .await
            .expect("ack failed")
            .expect("reverse send failed");

        let received_b = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
            .await
            .expect("client recv timeout")
            .expect("client recv closed");
        assert_eq!(received_b, Bytes::from_static(b"b-to-a"));
    }

    #[tokio::test]
    async fn locally_opened_stream_can_receive_reverse_data() {
        let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
            return;
        };

        let (client_send_tx, client_send_rx) = mpsc::channel(8);
        let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
        let (server_send_tx, server_send_rx) = mpsc::channel(8);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

        let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
        let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

        let (ack_tx_a, ack_rx_a) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"hello"),
                ack: ack_tx_a,
            })
            .await
            .expect("send failed");
        ack_rx_a
            .await
            .expect("ack failed")
            .expect("send stream failed");

        let received_a = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
            .await
            .expect("server recv timeout")
            .expect("server recv closed");
        assert_eq!(received_a, Bytes::from_static(b"hello"));

        let (ack_tx_b, ack_rx_b) = oneshot::channel();
        server_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"world"),
                ack: ack_tx_b,
            })
            .await
            .expect("send failed");
        ack_rx_b
            .await
            .expect("ack failed")
            .expect("reverse send failed");

        let received_b = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
            .await
            .expect("client recv timeout")
            .expect("client recv closed");
        assert_eq!(received_b, Bytes::from_static(b"world"));
    }

    #[tokio::test]
    async fn accepted_stream_send_half_enters_pool() {
        let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
            return;
        };

        let (client_send_tx, client_send_rx) = mpsc::channel(8);
        let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
        let (server_send_tx, server_send_rx) = mpsc::channel(8);
        let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

        let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
        let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

        let (ack_tx_a, ack_rx_a) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"seed-stream"),
                ack: ack_tx_a,
            })
            .await
            .expect("send failed");
        ack_rx_a
            .await
            .expect("ack failed")
            .expect("send stream failed");

        let _ = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
            .await
            .expect("server recv timeout")
            .expect("server recv closed");

        let (ack_tx_b, ack_rx_b) = oneshot::channel();
        server_send_tx
            .send(OutboundPacket {
                payload: Bytes::from_static(b"reuse-accepted-send"),
                ack: ack_tx_b,
            })
            .await
            .expect("send failed");
        ack_rx_b
            .await
            .expect("ack failed")
            .expect("reverse send failed");

        let received = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
            .await
            .expect("client recv timeout")
            .expect("client recv closed");
        assert_eq!(received, Bytes::from_static(b"reuse-accepted-send"));
    }

    #[tokio::test]
    async fn write_failure_drops_stream_and_retries_once() {
        let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
            return;
        };

        let client_conn = client_link.conn.clone();
        let server_conn = server_link.conn.clone();
        let pool = Arc::new(Mutex::new(StreamPool::new(1, 1)));
        let (inbound_tx, mut inbound_rx) = mpsc::channel(8);

        let (bad_send, _bad_recv) = client_conn.open_bi().await.expect("open bad stream failed");
        let mut bad_entry = StreamEntry::new(bad_send);
        let _ = bad_entry.send.reset(quinn::VarInt::from_u32(1));
        return_send_stream(&pool, bad_entry).await;

        let payload = Bytes::from_static(b"retry-payload");
        send_with_retry(&client_conn, &pool, &inbound_tx, &payload)
            .await
            .expect("retry send should succeed");

        let mut received = None;
        for _ in 0..4 {
            let accept = tokio::time::timeout(Duration::from_secs(2), server_conn.accept_bi())
                .await
                .expect("accept timeout")
                .expect("accept failed");
            let (_send, mut recv) = accept;

            let Ok(len) = recv.read_u32().await else {
                continue;
            };
            let mut buf = vec![0u8; len as usize];
            if recv.read_exact(&mut buf).await.is_ok() {
                received = Some(buf);
                break;
            }
        }

        assert_eq!(received, Some(payload.to_vec()));

        assert!(
            tokio::time::timeout(Duration::from_millis(100), inbound_rx.recv())
                .await
                .is_err()
        );
    }
}
