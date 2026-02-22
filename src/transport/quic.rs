use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::{Context, Result};
use bytes::Bytes;
use quinn::{Connection, Endpoint, SendDatagramError};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

pub struct QuicLink {
    // Endpoint must be kept alive for the underlying connection driver.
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
