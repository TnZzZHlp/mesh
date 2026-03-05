use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use bytes::Bytes;
use rkyv::{Archive, Deserialize, Serialize};

use crate::proto::NodeRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    Data = 0x01,
    Handshake = 0x02,
    GossipDigest = 0x10,
    GossipPull = 0x11,
    GossipPush = 0x12,
    Heartbeat = 0x20,
}

impl TryFrom<u8> for MessageType {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0x01 => Ok(MessageType::Data),
            0x02 => Ok(MessageType::Handshake),
            0x10 => Ok(MessageType::GossipDigest),
            0x11 => Ok(MessageType::GossipPull),
            0x12 => Ok(MessageType::GossipPush),
            0x20 => Ok(MessageType::Heartbeat),
            _ => bail!("invalid message type: 0x{:02x}", value),
        }
    }
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct DataMessage {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub payload: Bytes,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct HandshakeMessage {
    pub node_record: NodeRecord,
    pub supported_versions: Vec<u32>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipDigest {
    pub entries: Vec<DigestEntry>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct DigestEntry {
    pub public_key_bytes: [u8; 32],
    pub epoch: u64,
    pub ts_ms: u32,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipPull {
    pub requested_keys: Vec<[u8; 32]>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipPush {
    pub records: Vec<NodeRecord>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub enum WireMessage {
    Data(DataMessage),
    Handshake(HandshakeMessage),
    GossipDigest(GossipDigest),
    GossipPull(GossipPull),
    GossipPush(GossipPush),
    Heartbeat,
}

pub fn encode_message(msg: &WireMessage) -> Result<Bytes> {
    let msg_type = match msg {
        WireMessage::Data(_) => MessageType::Data,
        WireMessage::Handshake(_) => MessageType::Handshake,
        WireMessage::GossipDigest(_) => MessageType::GossipDigest,
        WireMessage::GossipPull(_) => MessageType::GossipPull,
        WireMessage::GossipPush(_) => MessageType::GossipPush,
        WireMessage::Heartbeat => MessageType::Heartbeat,
    };

    let payload =
        rkyv::to_bytes::<rkyv::rancor::Error>(msg).context("failed to serialize WireMessage")?;

    let mut buffer = Vec::with_capacity(1 + payload.len());
    buffer.push(msg_type as u8);
    buffer.extend_from_slice(&payload);

    Ok(Bytes::from(buffer))
}

pub fn decode_message(data: &[u8]) -> Result<WireMessage> {
    if data.is_empty() {
        bail!("message is empty");
    }

    let msg_type = MessageType::try_from(data[0]).context("failed to parse message type")?;

    if data.len() < 2 {
        bail!("message payload is empty");
    }

    let payload = &data[1..];

    let aligned_payload: Vec<u8> = payload.to_vec();

    let archived =
        rkyv::access::<rkyv::Archived<WireMessage>, rkyv::rancor::Error>(&aligned_payload)
            .context("failed to access archived WireMessage")?;

    let msg: WireMessage = rkyv::deserialize::<WireMessage, rkyv::rancor::Error>(archived)
        .context("failed to deserialize WireMessage")?;

    let actual_type = match &msg {
        WireMessage::Data(_) => MessageType::Data,
        WireMessage::Handshake(_) => MessageType::Handshake,
        WireMessage::GossipDigest(_) => MessageType::GossipDigest,
        WireMessage::GossipPull(_) => MessageType::GossipPull,
        WireMessage::GossipPush(_) => MessageType::GossipPush,
        WireMessage::Heartbeat => MessageType::Heartbeat,
    };

    if actual_type != msg_type {
        bail!(
            "message type mismatch: header says {:?}, payload says {:?}",
            msg_type,
            actual_type
        );
    }

    Ok(msg)
}
