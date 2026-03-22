use anyhow::{Context, Result, bail};
use async_stream::stream;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::Stream;
use quinn::{Connection, RecvStream, SendStream};
use tokio::select;
use tokio::sync::{mpsc, oneshot};
use tracing::warn;

const DATAGRAM_THRESHOLD: usize = 768;
const STREAM_SEND_QUEUE_CAPACITY: usize = 256;

#[derive(Clone)]
pub struct PacketIO {
    connection: Connection,
    stream_send_tx: mpsc::Sender<StreamSendRequest>,
}

struct FramedRecvStream {
    stream: RecvStream,
    buffer: BytesMut,
    expected_len: Option<usize>,
}

struct StreamSendRequest {
    data: Bytes,
    result_tx: oneshot::Sender<Result<()>>,
}

impl PacketIO {
    pub fn new(connection: Connection) -> Self {
        let (stream_send_tx, stream_send_rx) = mpsc::channel(STREAM_SEND_QUEUE_CAPACITY);
        tokio::spawn(run_stream_writer(connection.clone(), stream_send_rx));

        Self {
            connection,
            stream_send_tx,
        }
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
            .send_datagram_wait(data)
            .await
            .context("failed to send datagram")?;
        Ok(())
    }

    async fn send_stream(&self, data: Bytes) -> Result<()> {
        let (result_tx, result_rx) = oneshot::channel();
        self.stream_send_tx
            .send(StreamSendRequest { data, result_tx })
            .await
            .map_err(|_| anyhow::anyhow!("stream writer task stopped unexpectedly"))?;

        result_rx
            .await
            .map_err(|_| anyhow::anyhow!("stream writer task dropped send result"))?
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        stream! {
            let mut recv_stream: Option<FramedRecvStream> = None;

            loop {
                if let Some(stream) = recv_stream.as_mut() {
                    select! {
                        datagram = self.connection.read_datagram() => {
                            match datagram {
                                Ok(data) => yield Ok(data),
                                Err(err) => {
                                    warn!("read_datagram error: {}", err);
                                    yield Err(err).context("failed to read datagram");
                                    break;
                                }
                            }
                        }
                        message = decode_stream_message(stream) => {
                            match message {
                                Ok(Some(data)) => yield Ok(data),
                                Ok(None) => {
                                    recv_stream = None;
                                }
                                Err(err) => {
                                    recv_stream = None;
                                    yield Err(err);
                                }
                            }
                        }
                    }
                } else {
                    select! {
                        datagram = self.connection.read_datagram() => {
                            match datagram {
                                Ok(data) => yield Ok(data),
                                Err(err) => {
                                    warn!("read_datagram error: {}", err);
                                    yield Err(err).context("failed to read datagram");
                                    break;
                                }
                            }
                        }
                        stream = self.connection.accept_uni() => {
                            match stream {
                                Ok(stream) => {
                                    recv_stream = Some(FramedRecvStream::new(stream));
                                }
                                Err(err) => {
                                    warn!("accept_uni error: {}", err);
                                    yield Err(err).context("failed to accept uni stream");
                                    continue;
                                }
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

impl FramedRecvStream {
    fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            buffer: BytesMut::new(),
            expected_len: None,
        }
    }

    async fn read_message(&mut self) -> Result<Option<Bytes>> {
        loop {
            if let Some(expected_len) = self.expected_len {
                if self.buffer.len() >= expected_len {
                    let data = self.buffer.split_to(expected_len).freeze();
                    self.expected_len = None;
                    return Ok(Some(data));
                }
            } else if self.buffer.len() >= 4 {
                let len = u32::from_be_bytes(self.buffer[..4].try_into().unwrap()) as usize;
                self.buffer.advance(4);
                self.expected_len = Some(len);
                continue;
            }

            match self
                .stream
                .read_chunk(usize::MAX, true)
                .await
                .context("failed to read stream chunk")?
            {
                Some(chunk) => self.buffer.extend_from_slice(&chunk.bytes),
                None => {
                    if self.expected_len.is_none() && self.buffer.is_empty() {
                        return Ok(None);
                    }

                    bail!("stream ended in the middle of a framed packet");
                }
            }
        }
    }
}

async fn decode_stream_message(recv: &mut FramedRecvStream) -> Result<Option<Bytes>> {
    recv.read_message().await
}

async fn run_stream_writer(
    connection: Connection,
    mut stream_send_rx: mpsc::Receiver<StreamSendRequest>,
) {
    let mut send_stream: Option<SendStream> = None;

    while let Some(request) = stream_send_rx.recv().await {
        let result = send_stream_message(&connection, &mut send_stream, &request.data).await;
        let _ = request.result_tx.send(result);
    }
}

async fn send_stream_message(
    connection: &Connection,
    send_stream: &mut Option<SendStream>,
    data: &Bytes,
) -> Result<()> {
    let encoded = encode_stream_message(data)?;

    for attempt in 0..2 {
        if send_stream.is_none() {
            *send_stream = Some(
                connection
                    .open_uni()
                    .await
                    .context("failed to open unidirectional stream")?,
            );
        }

        let write_result = send_stream
            .as_mut()
            .expect("send stream should be initialized")
            .write_chunk(encoded.clone())
            .await;

        match write_result {
            Ok(_) => return Ok(()),
            Err(err) if attempt == 0 => {
                warn!("stream write failed, reopening send stream: {}", err);
                *send_stream = None;
            }
            Err(err) => return Err(err).context("failed to write to stream"),
        }
    }

    bail!("failed to write to stream after retry")
}
