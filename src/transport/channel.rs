use tokio::sync::oneshot;

#[derive(Debug)]
pub struct OutboundPacket {
    pub payload: Vec<u8>,
    pub ack: oneshot::Sender<std::io::Result<()>>,
}
