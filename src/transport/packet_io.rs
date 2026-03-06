use anyhow::{Context, Result, bail};
use async_stream::stream;
use bytes::{Bytes, BytesMut};
use futures_util::Stream;
use quinn::{Connection, ReadExactError, RecvStream};
use tokio::select;
use tracing::warn;

const DATAGRAM_THRESHOLD: usize = 1000;

#[derive(Clone)]
pub struct PacketIO {
    connection: Connection,
}

impl PacketIO {
    pub fn new(connection: Connection) -> Self {
        Self { connection }
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        if data.len() < DATAGRAM_THRESHOLD {
            self.send_datagram(data).await
        } else {
            self.send_stream(data).await
        }
    }

    async fn send_datagram(&self, data: Bytes) -> Result<()> {
        self.connection
            .send_datagram(data.clone())
            .context("failed to send datagram")?;
        Ok(())
    }

    async fn send_stream(&self, data: Bytes) -> Result<()> {
        let (mut send, _recv) = self
            .connection
            .open_bi()
            .await
            .context("failed to open bidirectional stream")?;

        let encoded = encode_stream_message(&data)?;
        send.write_chunk(encoded)
            .await
            .context("failed to write to stream")?;
        send.finish().context("failed to finish stream")?;

        Ok(())
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        stream! {
            loop {
                select! {
                    datagram = self.connection.read_datagram() => {
                        match datagram {
                            Ok(data) => yield Ok(data),
                            Err(e) => {
                                warn!("read_datagram error: {}", e);
                                yield Err(e).context("failed to read datagram");
                                break;
                            }
                        }
                    }
                    bi_stream = self.connection.accept_bi() => {
                        match bi_stream {
                            Ok((send, recv)) => {
                                drop(send);
                                match decode_stream_message(recv).await {
                                    Ok(Some(data)) => yield Ok(data),
                                    Ok(None) => continue,
                                    Err(e) => {
                                        yield Err(e);
                                        continue;
                                    }
                                }
                            }
                            Err(e) => {
                                warn!("accept_bi error: {}", e);
                                yield Err(e).context("failed to accept bi stream");
                                continue;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn encode_stream_message(data: &Bytes) -> Result<Bytes> {
    if data.len() > u32::MAX as usize {
        bail!("message too large: {} bytes", data.len());
    }

    let len = data.len() as u32;
    let mut buf = BytesMut::with_capacity(4 + data.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);

    Ok(buf.freeze())
}

async fn decode_stream_message(mut recv: RecvStream) -> Result<Option<Bytes>> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(ReadExactError::FinishedEarly(_)) => {
            return Ok(None);
        }
        Err(e) => {
            return Err(e).context("failed to read message length");
        }
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    let mut data = BytesMut::with_capacity(len);
    unsafe {
        data.set_len(len);
    }

    recv.read_exact(&mut data)
        .await
        .context("failed to read message payload")?;

    Ok(Some(data.freeze()))
}
