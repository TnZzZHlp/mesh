use std::net::IpAddr;

use bytes::Bytes;
use tokio::sync::mpsc;

pub struct OutboundPacket {
    pub dst_ip: IpAddr,
    pub data: Bytes,
}

pub struct OutboundChannel {
    sender: mpsc::Sender<OutboundPacket>,
}

impl OutboundChannel {
    pub async fn send(
        &self,
        packet: OutboundPacket,
    ) -> Result<(), mpsc::error::SendError<OutboundPacket>> {
        self.sender.send(packet).await
    }

    pub fn try_send(
        &self,
        packet: OutboundPacket,
    ) -> Result<(), mpsc::error::TrySendError<OutboundPacket>> {
        self.sender.try_send(packet)
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub fn capacity(&self) -> usize {
        self.sender.capacity()
    }
}

pub struct InboundPacket {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub data: Bytes,
}

pub struct InboundChannel {
    receiver: mpsc::Receiver<InboundPacket>,
}

impl InboundChannel {
    pub async fn recv(&mut self) -> Option<InboundPacket> {
        self.receiver.recv().await
    }

    pub fn try_recv(&mut self) -> Result<InboundPacket, mpsc::error::TryRecvError> {
        self.receiver.try_recv()
    }

    pub fn close(&mut self) {
        self.receiver.close()
    }

    pub fn is_closed(&self) -> bool {
        self.receiver.is_closed()
    }
}

pub struct InboundSender {
    sender: mpsc::Sender<InboundPacket>,
}

impl InboundSender {
    pub async fn send(
        &self,
        packet: InboundPacket,
    ) -> Result<(), mpsc::error::SendError<InboundPacket>> {
        self.sender.send(packet).await
    }
}

pub struct OutboundReceiver {
    receiver: mpsc::Receiver<OutboundPacket>,
}

impl OutboundReceiver {
    pub async fn recv(&mut self) -> Option<OutboundPacket> {
        self.receiver.recv().await
    }
}

pub fn create_channels(
    capacity: usize,
) -> (
    OutboundChannel,
    InboundChannel,
    OutboundReceiver,
    InboundSender,
) {
    let (outbound_sender, outbound_receiver) = mpsc::channel(capacity);
    let (inbound_sender, inbound_receiver) = mpsc::channel(capacity);
    (
        OutboundChannel {
            sender: outbound_sender,
        },
        InboundChannel {
            receiver: inbound_receiver,
        },
        OutboundReceiver {
            receiver: outbound_receiver,
        },
        InboundSender {
            sender: inbound_sender,
        },
    )
}
