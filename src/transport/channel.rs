use bytes::Bytes;
use tokio::sync::oneshot;

#[derive(Debug)]
pub struct OutboundPacket {
    pub payload: Bytes,
    pub ack: oneshot::Sender<std::io::Result<()>>,
}
