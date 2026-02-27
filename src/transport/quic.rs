use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};
use bytes::Bytes;
use quinn::{Connection, Endpoint, SendDatagramError};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

pub struct QuicListener {
    endpoint: Endpoint,
}

impl QuicListener {
    pub fn bind(addr: SocketAddr) -> Result<Self> {
        let server_config = crypto::shared_quic_server_config()?;
        let endpoint =
            Endpoint::server(server_config, addr).context("failed to bind quic server")?;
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
            .context("quic listener closed")?;
        let conn = connecting.await.context("quic handshake failed")?;
        Ok(QuicLink::from_connection(self.endpoint.clone(), conn))
    }
}

pub struct QuicLink {
    _endpoint: Endpoint,
    conn: Connection,
}

impl QuicLink {
    pub fn from_connection(endpoint: Endpoint, conn: Connection) -> Self {
        Self {
            _endpoint: endpoint,
            conn,
        }
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self._endpoint.local_addr()
    }

    pub fn client_endpoint(bind: SocketAddr) -> Result<Endpoint> {
        let mut endpoint = Endpoint::client(bind).context("failed to bind quic client")?;
        endpoint.set_default_client_config(crypto::shared_quic_client_config()?);
        Ok(endpoint)
    }

    pub async fn connect(endpoint: Endpoint, server_addr: SocketAddr) -> Result<Self> {
        let conn = endpoint
            .connect(server_addr, crypto::SHARED_SERVER_NAME)
            .context("failed to start quic connect")?
            .await
            .context("quic handshake failed")?;
        Ok(Self::from_connection(endpoint, conn))
    }

    pub async fn dial(server_addr: SocketAddr) -> Result<Self> {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let endpoint = Self::client_endpoint(bind)?;
        Self::connect(endpoint, server_addr).await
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
                        warn!(error = %err, "quic datagram receive task stopped");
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
    async fn test_quic_listener_bind() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = QuicListener::bind(bind_addr);

        if let Err(ref e) = listener {
            if should_skip_quic_test(e) {
                eprintln!("Skipping test: permission denied for UDP bind");
                return;
            }
        }

        let listener = listener.expect("failed to bind quic listener");
        let local_addr = listener.local_addr().expect("failed to get local addr");
        assert!(local_addr.port() > 0);
    }

    #[tokio::test]
    async fn test_quic_listener_accept_and_connect() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = match QuicListener::bind(bind_addr) {
            Ok(l) => l,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("Skipping test: permission denied for UDP bind");
                    return;
                }
                panic!("failed to bind quic listener: {}", e);
            }
        };

        let server_addr = listener.local_addr().expect("failed to get local addr");
        let client_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let accept_task = tokio::spawn(async move { listener.accept().await });

        let client_endpoint =
            QuicLink::client_endpoint(client_bind).expect("failed to create client endpoint");
        let connect_task =
            tokio::spawn(async move { QuicLink::connect(client_endpoint, server_addr).await });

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
    async fn test_quic_link_dial() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = match QuicListener::bind(bind_addr) {
            Ok(l) => l,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("Skipping test: permission denied for UDP bind");
                    return;
                }
                panic!("failed to bind quic listener: {}", e);
            }
        };

        let server_addr = listener.local_addr().expect("failed to get local addr");

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let dial_task = tokio::spawn(async move { QuicLink::dial(server_addr).await });

        let server_link = accept_task
            .await
            .expect("accept task panicked")
            .expect("accept failed");
        let client_link = dial_task
            .await
            .expect("dial task panicked")
            .expect("dial failed");

        assert!(server_link.local_addr().is_ok());
        assert!(client_link.local_addr().is_ok());
    }

    #[tokio::test]
    async fn test_quic_link_client_endpoint() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint = QuicLink::client_endpoint(bind_addr);

        if let Err(ref e) = endpoint {
            if should_skip_quic_test(e) {
                eprintln!("Skipping test: permission denied for UDP bind");
                return;
            }
        }

        let endpoint = endpoint.expect("failed to create client endpoint");
        let local_addr = endpoint.local_addr().expect("failed to get local addr");
        assert!(local_addr.port() > 0);
    }

    #[tokio::test]
    async fn test_quic_listener_send_recv() {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let listener = match QuicListener::bind(bind_addr) {
            Ok(l) => l,
            Err(e) => {
                if should_skip_quic_test(&e) {
                    eprintln!("Skipping test: permission denied for UDP bind");
                    return;
                }
                panic!("failed to bind quic listener: {}", e);
            }
        };

        let server_addr = listener.local_addr().expect("failed to get local addr");
        let client_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let client_endpoint =
            QuicLink::client_endpoint(client_bind).expect("failed to create client endpoint");
        let connect_task =
            tokio::spawn(async move { QuicLink::connect(client_endpoint, server_addr).await });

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
