use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt, split};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::TlsStream;
use tracing::warn;

use crate::transport::channel::OutboundPacket;
use crate::transport::crypto;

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
        inbound_tx: mpsc::Sender<Vec<u8>>,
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
                            warn!(error = %err, "tcp receive task stopped");
                        }
                        break;
                    }
                };

                let mut payload = vec![0_u8; frame_len];
                if let Err(err) = reader.read_exact(&mut payload).await {
                    if err.kind() != std::io::ErrorKind::UnexpectedEof {
                        warn!(error = %err, "tcp receive task failed while reading frame");
                    }
                    break;
                }

                if inbound_tx.send(payload).await.is_err() {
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
