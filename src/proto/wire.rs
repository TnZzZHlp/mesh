use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use rkyv::util::AlignedVec;
use rkyv::{Archive, Archived, Deserialize, Serialize};

use crate::proto::NodeRecord;
use crate::proto::gossip::{GossipDigest, GossipPull, GossipPush};

const WIRE_FRAME_ALIGNMENT: usize = 16;
const WIRE_HEADER_LEN: usize = 16;
const WIRE_MAGIC: [u8; 4] = *b"MSH2";
const WIRE_VERSION: u8 = 2;
pub const CURRENT_WIRE_PROTOCOL_VERSION: u32 = WIRE_VERSION as u32;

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
pub enum WireMessage {
    Data(DataMessage),
    Handshake(HandshakeMessage),
    GossipDigest(GossipDigest),
    GossipPull(GossipPull),
    GossipPush(GossipPush),
    Heartbeat,
}

pub fn encode_data_packet(packet: Bytes) -> Result<Bytes> {
    if packet.len() > u32::MAX as usize {
        bail!("message payload too large: {} bytes", packet.len());
    }

    let mut buffer =
        AlignedVec::<WIRE_FRAME_ALIGNMENT>::with_capacity(WIRE_HEADER_LEN + packet.len());
    buffer.extend_from_slice(&WIRE_MAGIC);
    buffer.push(WIRE_VERSION);
    buffer.push(MessageType::Data as u8);
    buffer.push(WIRE_HEADER_LEN as u8);
    buffer.push(0);
    buffer.extend_from_slice(&(packet.len() as u32).to_be_bytes());
    buffer.extend_from_slice(&[0; 4]);
    buffer.extend_from_slice(&packet);

    Ok(Bytes::from_owner(buffer))
}

pub fn encode_message(msg: &WireMessage) -> Result<Bytes> {
    if let WireMessage::Data(data) = msg {
        return encode_data_packet(data.payload.clone());
    }

    let msg_type = match msg {
        WireMessage::Data(_) => unreachable!("data messages use dedicated framing"),
        WireMessage::Handshake(_) => MessageType::Handshake,
        WireMessage::GossipDigest(_) => MessageType::GossipDigest,
        WireMessage::GossipPull(_) => MessageType::GossipPull,
        WireMessage::GossipPush(_) => MessageType::GossipPush,
        WireMessage::Heartbeat => MessageType::Heartbeat,
    };

    let payload =
        rkyv::to_bytes::<rkyv::rancor::Error>(msg).context("failed to serialize WireMessage")?;

    if payload.len() > u32::MAX as usize {
        bail!("message payload too large: {} bytes", payload.len());
    }

    let mut buffer =
        AlignedVec::<WIRE_FRAME_ALIGNMENT>::with_capacity(WIRE_HEADER_LEN + payload.len());
    buffer.extend_from_slice(&WIRE_MAGIC);
    buffer.push(WIRE_VERSION);
    buffer.push(msg_type as u8);
    buffer.push(WIRE_HEADER_LEN as u8);
    buffer.push(0);
    buffer.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buffer.extend_from_slice(&[0; 4]);
    buffer.extend_from_slice(&payload);

    Ok(Bytes::from_owner(buffer))
}

pub fn decode_message(data: &[u8]) -> Result<WireMessage> {
    if data.is_empty() {
        bail!("message is empty");
    }

    if data.len() < WIRE_HEADER_LEN {
        bail!("message too short for wire header: {} bytes", data.len());
    }

    if data[..4] != WIRE_MAGIC {
        bail!("invalid wire magic");
    }

    decode_v2_message(data)
}

fn decode_v2_message(data: &[u8]) -> Result<WireMessage> {
    if data.len() < WIRE_HEADER_LEN {
        bail!("message too short for wire header: {} bytes", data.len());
    }

    let version = data[4];
    if version != WIRE_VERSION {
        bail!("unsupported wire version: {}", version);
    }

    let msg_type = MessageType::try_from(data[5]).context("failed to parse message type")?;
    let header_len = data[6] as usize;
    if header_len != WIRE_HEADER_LEN {
        bail!("unsupported wire header length: {}", header_len);
    }

    let payload_len = u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize;
    let expected_len = header_len + payload_len;
    if data.len() != expected_len {
        bail!(
            "wire payload length mismatch: header says {} bytes, frame has {} bytes",
            payload_len,
            data.len().saturating_sub(header_len)
        );
    }

    let payload = &data[header_len..];

    if msg_type == MessageType::Data {
        return decode_data_frame(payload);
    }

    decode_payload(msg_type, payload)
}

fn decode_data_frame(payload: &[u8]) -> Result<WireMessage> {
    let (src_ip, dst_ip) = extract_data_endpoints(payload)?;

    Ok(WireMessage::Data(DataMessage {
        src_ip,
        dst_ip,
        payload: Bytes::copy_from_slice(payload),
    }))
}

fn decode_payload(msg_type: MessageType, payload: &[u8]) -> Result<WireMessage> {
    let archived = if is_aligned(payload.as_ptr(), WIRE_FRAME_ALIGNMENT) {
        rkyv::access::<Archived<WireMessage>, rkyv::rancor::Error>(payload)
            .context("failed to access archived WireMessage")?
    } else {
        let mut aligned_payload = AlignedVec::<WIRE_FRAME_ALIGNMENT>::with_capacity(payload.len());
        aligned_payload.extend_from_slice(payload);
        return decode_payload_from_archived(msg_type, &aligned_payload);
    };

    decode_archived_message(msg_type, archived)
}

fn decode_payload_from_archived(msg_type: MessageType, payload: &[u8]) -> Result<WireMessage> {
    let archived = rkyv::access::<Archived<WireMessage>, rkyv::rancor::Error>(payload)
        .context("failed to access archived WireMessage")?;

    decode_archived_message(msg_type, archived)
}

fn decode_archived_message(
    msg_type: MessageType,
    archived: &Archived<WireMessage>,
) -> Result<WireMessage> {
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

fn is_aligned(ptr: *const u8, alignment: usize) -> bool {
    (ptr as usize).is_multiple_of(alignment)
}

fn extract_data_endpoints(packet: &[u8]) -> Result<(IpAddr, IpAddr)> {
    if packet.is_empty() {
        bail!("packet is empty");
    }

    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                bail!("IPv4 packet too short: {} bytes", packet.len());
            }

            let src = IpAddr::from(
                <[u8; 4]>::try_from(&packet[12..16]).context("failed to extract IPv4 source")?,
            );
            let dst = IpAddr::from(
                <[u8; 4]>::try_from(&packet[16..20])
                    .context("failed to extract IPv4 destination")?,
            );

            Ok((src, dst))
        }
        6 => {
            if packet.len() < 40 {
                bail!("IPv6 packet too short: {} bytes", packet.len());
            }

            let src = IpAddr::from(
                <[u8; 16]>::try_from(&packet[8..24]).context("failed to extract IPv6 source")?,
            );
            let dst = IpAddr::from(
                <[u8; 16]>::try_from(&packet[24..40])
                    .context("failed to extract IPv6 destination")?,
            );

            Ok((src, dst))
        }
        version => bail!("unknown IP version: {}", version),
    }
}
