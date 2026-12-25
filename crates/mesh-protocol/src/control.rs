use serde::{Deserialize, Serialize};

use crate::cbor::{from_cbor, to_deterministic_cbor};
use crate::error::ProtocolError;
use crate::frame::{PROTOCOL_VERSION, decode_control_frame, encode_control_frame};
use crate::identity::{NodeId, RootKeyFingerprint};

/// Capability bitmask advertised in PeerHello.
pub const CAP_TCP_MULTI_LANE: u32 = 1 << 5;
pub const CAP_TCP_DATA_LANE: u32 = 1 << 6;
// Note: bits 7..=8 are reserved by TCP multi-lane slot encoding (`SLOT_SHIFT = 7`).
pub const CAP_FORWARD_V2: u32 = 1 << 9;
pub const CAP_PEER_IDLE: u32 = 1 << 10;
pub const CAP_MESH_PING: u32 = 1 << 3;
pub const CAP_WARM_PATH: u32 = 1 << 12;
pub const CAP_GRACEFUL_UPGRADE: u32 = 1 << 11;
pub const CAP_QUIC_DATAGRAM: u32 = 1 << 0;
pub const CAP_TCP_FRAMED: u32 = 1 << 1;
pub const CAP_PER_PACKET_SCHED: u32 = 1 << 2;

/// Exchanged over an authenticated TLS connection before attaching a path to a logical session.
/// Note: `node_id` MUST match the NodeId derived from the peer's verified TLS leaf public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHello {
    pub protocol_version: u8,
    pub network_uuid: [u8; 16],
    pub root_fingerprint: RootKeyFingerprint,
    pub node_id: NodeId,
    /// Random per-process boot epoch (not a secret); used as deduplication and cleanup boundary.
    pub boot_epoch: u64,
    /// Per-connection nonce for simultaneous-dial tie-breaking.
    pub conn_nonce: u64,
    pub capabilities: u32,
    pub max_recv_payload: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbePing {
    pub probe_id: u64,
    pub tx_mono_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbePong {
    pub probe_id: u64,
    pub echo_tx_mono_us: u64,
    pub rx_mono_us: u64,
}

/// Receiver-side delivery report used by the Earliest Estimated Delivery scheduler
/// to measure actual delivered goodput per path (never trusting local send() or outer ACK).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReport {
    pub window_us: u64,
    pub delivered_bytes: u64,
    pub delivered_packets: u64,
    pub lost_packets: u64,
    pub max_packet_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    PeerHello(PeerHello),
    PeerHelloAck {
        accepted: bool,
        reason: Option<String>,
    },
    ProbePing(ProbePing),
    ProbePong(ProbePong),
    DeliveryReport(DeliveryReport),
    GoAway {
        reason: String,
    },
}

impl ControlMessage {
    pub fn encode_frame(&self) -> Result<bytes::Bytes, ProtocolError> {
        let cbor = to_deterministic_cbor(self)?;
        encode_control_frame(&cbor)
    }

    pub fn decode_frame(frame: &[u8]) -> Result<Self, ProtocolError> {
        let cbor = decode_control_frame(frame)?;
        let msg: Self = from_cbor(cbor)?;
        if let ControlMessage::PeerHello(ref h) = msg
            && h.protocol_version != PROTOCOL_VERSION
        {
            return Err(ProtocolError::UnsupportedVersion(h.protocol_version));
        }
        Ok(msg)
    }
}
