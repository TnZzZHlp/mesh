use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use quinn::{Connection, Endpoint, SendDatagramError};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

#[derive(Debug)]
pub struct QuicEndpoint {
    endpoint: Endpoint,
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

    pub async fn accept(&self) -> Result<QuicLink> {
        let connecting = self
            .endpoint
            .accept()
            .await
            .context("quic endpoint closed")?;
        let conn = connecting.await.context("quic handshake failed")?;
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
                            if let Some(tx) = tx.lock().unwrap().take() {
                                let _ = tx.send(Ok((elapsed, addr, conn)));
                            }
                        }
                        Err(e) => {
                            debug!(%addr, error = %e, "QUIC handshake failed");
                        }
                    },
                    Err(e) => {
                        debug!(%addr, error = %e, "QUIC connect start failed");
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
        mut outbound_rx: mpsc::Receiver<OutboundPacket>,
        inbound_tx: mpsc::Sender<Vec<u8>>,
    ) -> (JoinHandle<()>, JoinHandle<()>) {
        let send_conn = self.conn.clone();
        let send_task = tokio::spawn(async move {
            while let Some(packet) = outbound_rx.recv().await {
                let result = send_conn.send_datagram(Bytes::from(packet.payload));
                let send_failed = should_break_after_send_result(&result);
                let _ = packet.ack.send(result.map_err(map_send_error));
                if send_failed {
                    break;
                }
            }
        });

        let recv_conn = self.conn;
        let recv_task = tokio::spawn(async move {
            loop {
                match recv_conn.read_datagram().await {
                    Ok(payload) => {
                        if inbound_tx.send(payload.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(quinn::ConnectionError::LocallyClosed) => break,
                    Err(err) => {
                        warn!(error = %err, "QUIC 数据报接收任务已停止");
                        break;
                    }
                }
            }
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

fn should_break_after_send_result(result: &Result<(), SendDatagramError>) -> bool {
    matches!(
        result,
        Err(SendDatagramError::ConnectionLost(_)
            | SendDatagramError::Disabled
            | SendDatagramError::UnsupportedByPeer)
    )
}

fn map_send_error(err: SendDatagramError) -> std::io::Error {
    match err {
        SendDatagramError::ConnectionLost(conn_err) => {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, conn_err.to_string())
        }
        SendDatagramError::TooLarge => {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "quic datagram too large")
        }
        SendDatagramError::Disabled | SendDatagramError::UnsupportedByPeer => {
            std::io::Error::new(std::io::ErrorKind::Unsupported, err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    async fn test_quic_endpoint_send_recv() {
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

        let (ack_tx, ack_rx) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: vec![1, 2, 3],
                ack: ack_tx,
            })
            .await
            .expect("send failed");
        ack_rx
            .await
            .expect("ack failed")
            .expect("send datagram failed");

        let received = server_recv_rx.recv().await.expect("recv failed");
        assert_eq!(received, vec![1, 2, 3]);
    }

    use tokio::sync::oneshot;
}
