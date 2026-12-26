use bytes::{BufMut, Bytes, BytesMut};

use crate::error::ProtocolError;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HopTrace {
    pub from_vip: Ipv4Addr,
    pub to_vip: Ipv4Addr,
    pub transport: String,
    pub family: String,
    pub local_addr: Option<String>,
    pub remote_addr: Option<String>,
    pub link_rtt_ms: Option<f32>,
    pub loss_rate: Option<f32>,
    pub effective_mbps: Option<f32>,
    pub hop_overhead_us: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PingFrame {
    pub ping_id: u64,
    pub seq: u32,
    pub is_reply: bool,
    pub src_vip: Ipv4Addr,
    pub dst_vip: Ipv4Addr,
    pub hop_idx: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub hops: Vec<Ipv4Addr>,
    #[serde(with = "traces")]
    pub forward_trace: Vec<HopTrace>,
    #[serde(with = "traces")]
    pub return_trace: Vec<HopTrace>,
}

mod traces {
    use super::*;
    use serde::{Deserializer, Serializer};

    type WireHop = (
        Ipv4Addr,
        Ipv4Addr,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<f32>,
        Option<f32>,
        Option<f32>,
        Option<u64>,
    );

    pub fn serialize<S: Serializer>(hops: &[HopTrace], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(hops.iter().map(|h| {
            (
                h.from_vip,
                h.to_vip,
                &h.transport,
                &h.family,
                &h.local_addr,
                &h.remote_addr,
                h.link_rtt_ms,
                h.loss_rate,
                h.effective_mbps,
                h.hop_overhead_us,
            )
        }))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<HopTrace>, D::Error> {
        Ok(Vec::<WireHop>::deserialize(d)?
            .into_iter()
            .map(
                |(
                    from_vip,
                    to_vip,
                    transport,
                    family,
                    local_addr,
                    remote_addr,
                    link_rtt_ms,
                    loss_rate,
                    effective_mbps,
                    hop_overhead_us,
                )| HopTrace {
                    from_vip,
                    to_vip,
                    transport,
                    family,
                    local_addr,
                    remote_addr,
                    link_rtt_ms,
                    loss_rate,
                    effective_mbps,
                    hop_overhead_us,
                },
            )
            .collect())
    }
}

impl PingFrame {
    fn validate(&self) -> Result<(), ProtocolError> {
        if !(1..=MAX_FORWARD_HOPS).contains(&self.hops.len())
            || self.hops.len() != self.hop_count as usize
            || self.hop_idx >= self.hop_count
            || self.ttl == 0
            || self.hops.last() != Some(&self.dst_vip)
            || self.forward_trace.len() > MAX_FORWARD_HOPS
            || self.return_trace.len() > MAX_FORWARD_HOPS
            || (!self.is_reply && !self.return_trace.is_empty())
        {
            return Err(ProtocolError::InvalidPing);
        }
        for h in self.forward_trace.iter().chain(&self.return_trace) {
            if !matches!(h.transport.as_str(), "tcp" | "quic" | "unknown")
                || !matches!(h.family.as_str(), "v4" | "v6" | "unknown")
                || [&h.local_addr, &h.remote_addr]
                    .into_iter()
                    .flatten()
                    .any(|a| a.parse::<std::net::SocketAddr>().is_err())
                || [h.link_rtt_ms, h.loss_rate, h.effective_mbps]
                    .into_iter()
                    .flatten()
                    .any(|x| !x.is_finite() || x < 0.)
                || h.loss_rate.is_some_and(|x| x > 1.)
            {
                return Err(ProtocolError::InvalidPing);
            }
        }
        Ok(())
    }
}

fn check_ping_size(size: usize, mtu: u16) -> Result<(), ProtocolError> {
    if size > mtu as usize {
        return Err(ProtocolError::FrameTooLarge {
            size,
            limit: mtu as usize,
        });
    }
    Ok(())
}

pub fn encode_ping_frame(frame: &PingFrame, mtu: u16) -> Result<Bytes, ProtocolError> {
    frame.validate()?;
    let mut buf = vec![FrameKind::Ping as u8];
    buf.extend_from_slice(&crate::cbor::to_deterministic_cbor(frame)?);
    check_ping_size(buf.len(), mtu)?;
    Ok(buf.into())
}

pub fn decode_ping_frame(buf: &[u8], mtu: u16) -> Result<PingFrame, ProtocolError> {
    check_ping_size(buf.len(), mtu)?;
    let mut payload = buf
        .strip_prefix(&[FrameKind::Ping as u8])
        .ok_or(ProtocolError::InvalidPing)?;
    crate::cbor::check_cbor_depth(payload).map_err(|_| ProtocolError::InvalidPing)?;
    let frame: PingFrame =
        ciborium::from_reader(&mut payload).map_err(|_| ProtocolError::InvalidPing)?;
    if !payload.is_empty() {
        return Err(ProtocolError::InvalidPing);
    }
    frame.validate()?;
    Ok(frame)
}

pub const MAX_FORWARD_HOPS: usize = 4;
pub const FORWARD_BASE_HEADER_LEN: usize = 8;
pub const MAX_FORWARD_HEADER_LEN: usize = FORWARD_BASE_HEADER_LEN + MAX_FORWARD_HOPS * 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardHeader {
    pub kind: FrameKind,
    pub hop_idx: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub src_vip: Ipv4Addr,
    pub hops: [Ipv4Addr; MAX_FORWARD_HOPS],
}

impl ForwardHeader {
    fn validate(&self, size: usize, mtu: u16) -> Result<(), ProtocolError> {
        if self.kind != FrameKind::Forward
            || self.hop_idx >= self.hop_count
            || self.hop_count as usize > MAX_FORWARD_HOPS
            || self.ttl == 0
            || size == 0
        {
            return Err(ProtocolError::InvalidForward);
        }
        if size > mtu as usize {
            return Err(ProtocolError::FrameTooLarge {
                size,
                limit: mtu as usize,
            });
        }
        Ok(())
    }
}

pub fn encode_forward_frame(
    h: &ForwardHeader,
    payload: &[u8],
    mtu: u16,
) -> Result<Bytes, ProtocolError> {
    h.validate(payload.len(), mtu)?;
    let mut buf = BytesMut::with_capacity(MAX_FORWARD_HEADER_LEN + payload.len());
    buf.extend_from_slice(&[h.kind as u8, h.hop_idx, h.hop_count, h.ttl]);
    buf.extend_from_slice(&h.src_vip.octets());
    for ip in &h.hops[..h.hop_count as usize] {
        buf.extend_from_slice(&ip.octets());
    }
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

pub fn decode_forward_frame(buf: &[u8], mtu: u16) -> Result<(ForwardHeader, &[u8]), ProtocolError> {
    if buf.len() < FORWARD_BASE_HEADER_LEN {
        return Err(ProtocolError::InvalidForward);
    }
    let end = FORWARD_BASE_HEADER_LEN + buf[2] as usize * 4;
    let payload = buf.get(end..).ok_or(ProtocolError::InvalidForward)?;
    let ip = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]);
    let mut h = ForwardHeader {
        kind: FrameKind::try_from(buf[0])?,
        hop_idx: buf[1],
        hop_count: buf[2],
        ttl: buf[3],
        src_vip: ip(&buf[4..8]),
        hops: [Ipv4Addr::UNSPECIFIED; MAX_FORWARD_HOPS],
    };
    h.validate(payload.len(), mtu)?;
    for (slot, bytes) in h
        .hops
        .iter_mut()
        .zip(buf[FORWARD_BASE_HEADER_LEN..end].chunks_exact(4))
    {
        *slot = ip(bytes);
    }
    Ok((h, payload))
}

pub fn advance_forward_frame(buf: &[u8], mtu: u16) -> Result<(Ipv4Addr, Bytes), ProtocolError> {
    let (mut h, payload) = decode_forward_frame(buf, mtu)?;
    if h.ttl <= 1 || h.hop_idx + 1 >= h.hop_count {
        return Err(ProtocolError::InvalidForward);
    }
    h.hop_idx += 1;
    h.ttl -= 1;
    Ok((
        h.hops[h.hop_idx as usize],
        encode_forward_frame(&h, payload, mtu)?,
    ))
}

pub type NodeTag = [u8; 8];
pub const FORWARD_V2_AUTH_TAG_LEN: usize = 16;
pub const FORWARD_V2_BASE_HEADER_LEN: usize = 12 + FORWARD_V2_AUTH_TAG_LEN; // kind(1) + hop_idx(1) + hop_count(1) + ttl(1) + src_tag(8) + auth_tag(16)
pub const MAX_FORWARD_V2_HEADER_LEN: usize = FORWARD_V2_BASE_HEADER_LEN + MAX_FORWARD_HOPS * 8;

/// Derive a symmetric 32-byte end-to-end authentication key between `local` and `peer_ed25519_pubkey`
/// within `network_uuid` via X25519 ECDH converted from their Ed25519 identity keys.
pub fn derive_forward_pair_key(
    local: &ed25519_dalek::SigningKey,
    peer_ed25519_pubkey: &[u8; 32],
    network_uuid: &[u8; 16],
) -> Result<[u8; 32], ProtocolError> {
    use curve25519_dalek::scalar::Scalar;
    use sha2::{Digest, Sha256};
    use subtle::ConstantTimeEq;
    use zeroize::Zeroizing;

    let peer_vk = ed25519_dalek::VerifyingKey::from_bytes(peer_ed25519_pubkey)
        .map_err(|e| ProtocolError::CryptoError(format!("invalid peer ed25519 pubkey: {e}")))?;
    let peer_mont = peer_vk.to_montgomery();
    let mut scalar_bytes = Zeroizing::new(local.to_scalar_bytes());
    scalar_bytes[0] &= 248;
    scalar_bytes[31] &= 127;
    scalar_bytes[31] |= 64;
    let scalar = Scalar::from_bytes_mod_order(*scalar_bytes);
    let shared = Zeroizing::new((scalar * peer_mont).to_bytes());
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err(ProtocolError::CryptoError(
            "low-order peer public key produced all-zero shared secret".into(),
        ));
    }

    let mut h = Sha256::new();
    h.update(b"mesh-forward-v2-auth-v1");
    h.update(network_uuid);
    h.update(shared.as_slice());
    Ok(h.finalize().into())
}

fn hmac_sha256_16(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let full = outer.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Compute end-to-end 128-bit HMAC-SHA256 authentication tag for a ForwardV2 packet.
pub fn compute_forward_v2_mac(
    pair_key: &[u8; 32],
    src_tag: &NodeTag,
    dst_tag: &NodeTag,
    payload: &[u8],
) -> [u8; 16] {
    hmac_sha256_16(pair_key, &[b"mesh-fwd2-mac", src_tag, dst_tag, payload])
}

/// Constant-time verification of a ForwardV2 end-to-end authentication tag.
pub fn verify_forward_v2_mac(
    pair_key: &[u8; 32],
    src_tag: &NodeTag,
    dst_tag: &NodeTag,
    payload: &[u8],
    tag: &[u8; 16],
) -> bool {
    use subtle::ConstantTimeEq;
    let expected = compute_forward_v2_mac(pair_key, src_tag, dst_tag, payload);
    bool::from(expected.ct_eq(tag))
}

/// IP-agnostic multi-hop forwarding header keyed by 8-byte NodeId tags with end-to-end MAC.
/// Works identically for IPv4-only, IPv6-only, and dual-stack peers, and survives peer IP changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardHeaderV2 {
    pub kind: FrameKind,
    pub hop_idx: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub src_tag: NodeTag,
    pub auth_tag: [u8; FORWARD_V2_AUTH_TAG_LEN],
    pub hops: [NodeTag; MAX_FORWARD_HOPS],
}

impl ForwardHeaderV2 {
    fn validate(&self, size: usize, mtu: u16) -> Result<(), ProtocolError> {
        if self.kind != FrameKind::ForwardV2
            || self.hop_idx >= self.hop_count
            || self.hop_count as usize > MAX_FORWARD_HOPS
            || self.ttl == 0
            || size == 0
        {
            return Err(ProtocolError::InvalidForward);
        }
        if size > mtu as usize {
            return Err(ProtocolError::FrameTooLarge {
                size,
                limit: mtu as usize,
            });
        }
        Ok(())
    }
}

pub fn encode_forward_v2_frame(
    h: &ForwardHeaderV2,
    payload: &[u8],
    mtu: u16,
) -> Result<Bytes, ProtocolError> {
    h.validate(payload.len(), mtu)?;
    let mut buf = BytesMut::with_capacity(
        FORWARD_V2_BASE_HEADER_LEN + h.hop_count as usize * 8 + payload.len(),
    );
    buf.extend_from_slice(&[h.kind as u8, h.hop_idx, h.hop_count, h.ttl]);
    buf.extend_from_slice(&h.src_tag);
    buf.extend_from_slice(&h.auth_tag);
    for tag in &h.hops[..h.hop_count as usize] {
        buf.extend_from_slice(tag);
    }
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

pub fn decode_forward_v2_frame(
    buf: &[u8],
    mtu: u16,
) -> Result<(ForwardHeaderV2, &[u8]), ProtocolError> {
    if buf.len() < FORWARD_V2_BASE_HEADER_LEN {
        return Err(ProtocolError::InvalidForward);
    }
    let end = FORWARD_V2_BASE_HEADER_LEN + buf[2] as usize * 8;
    let payload = buf.get(end..).ok_or(ProtocolError::InvalidForward)?;
    let mut src_tag = [0u8; 8];
    src_tag.copy_from_slice(&buf[4..12]);
    let mut auth_tag = [0u8; FORWARD_V2_AUTH_TAG_LEN];
    auth_tag.copy_from_slice(&buf[12..28]);
    let mut h = ForwardHeaderV2 {
        kind: FrameKind::try_from(buf[0])?,
        hop_idx: buf[1],
        hop_count: buf[2],
        ttl: buf[3],
        src_tag,
        auth_tag,
        hops: [[0u8; 8]; MAX_FORWARD_HOPS],
    };
    h.validate(payload.len(), mtu)?;
    for (slot, bytes) in h
        .hops
        .iter_mut()
        .zip(buf[FORWARD_V2_BASE_HEADER_LEN..end].chunks_exact(8))
    {
        slot.copy_from_slice(bytes);
    }
    Ok((h, payload))
}

pub fn advance_forward_v2_frame(buf: &[u8], mtu: u16) -> Result<(NodeTag, Bytes), ProtocolError> {
    let (mut h, payload) = decode_forward_v2_frame(buf, mtu)?;
    if h.ttl <= 1 || h.hop_idx + 1 >= h.hop_count {
        return Err(ProtocolError::InvalidForward);
    }
    h.hop_idx += 1;
    h.ttl -= 1;
    Ok((
        h.hops[h.hop_idx as usize],
        encode_forward_v2_frame(&h, payload, mtu)?,
    ))
}

pub const PROTOCOL_VERSION: u8 = 1;
pub const DEFAULT_INNER_MTU: u16 = 1280;
pub const IPV6_MIN_MTU: u16 = 1280;
pub const DATA_HEADER_LEN: usize = 24;
pub const CONTROL_HEADER_LEN: usize = 4;
pub const MAX_CONTROL_FRAME_LEN: usize = 16 * 1024; // 16 KiB
pub const MAX_DATA_FRAME_LEN: usize = DATA_HEADER_LEN + 9000;

/// Bit flags for DataHeader::flags. Bits 2..=7 are reserved and MUST be 0.
pub const FLAG_INTERACTIVE: u8 = 0b0000_0001;
pub const FLAG_REORDER_ELIGIBLE: u8 = 0b0000_0010;
pub const VALID_DATA_FLAGS_MASK: u8 = FLAG_INTERACTIVE | FLAG_REORDER_ELIGIBLE;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Data = 1,
    Control = 2,
    Forward = 3,
    Ping = 4,
    ForwardV2 = 5,
}

impl TryFrom<u8> for FrameKind {
    type Error = ProtocolError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            1 => Ok(Self::Data),
            2 => Ok(Self::Control),
            3 => Ok(Self::Forward),
            4 => Ok(Self::Ping),
            5 => Ok(Self::ForwardV2),
            other => Err(ProtocolError::InvalidFrameKind(other)),
        }
    }
}

/// Fixed 24-byte network-byte-order header for every inner IP data packet.
/// Layout:
/// - `kind: u8` (= 1 for Data)
/// - `flags: u8` (bit 0 = interactive, bit 1 = reorder_eligible, bits 2..7 = 0)
/// - `reserved: u16` (MUST be 0)
/// - `packet_seq: u64` (per-session monotonic sequence number in one direction)
/// - `flow_id: u32` (per-session unique flow identifier, never reused within epoch)
/// - `flow_seq: u64` (per-flow sequence starting from 0 for bounded reordering)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataHeader {
    pub kind: FrameKind,
    pub flags: u8,
    pub reserved: u16,
    pub packet_seq: u64,
    pub flow_id: u32,
    pub flow_seq: u64,
}

impl DataHeader {
    pub fn new(flags: u8, packet_seq: u64, flow_id: u32, flow_seq: u64) -> Self {
        Self {
            kind: FrameKind::Data,
            flags: flags & VALID_DATA_FLAGS_MASK,
            reserved: 0,
            packet_seq,
            flow_id,
            flow_seq,
        }
    }

    pub fn is_interactive(&self) -> bool {
        (self.flags & FLAG_INTERACTIVE) != 0
    }

    pub fn is_reorder_eligible(&self) -> bool {
        (self.flags & FLAG_REORDER_ELIGIBLE) != 0
    }

    pub fn encode(&self, out: &mut [u8; DATA_HEADER_LEN]) {
        out[0] = self.kind as u8;
        out[1] = self.flags;
        out[2..4].copy_from_slice(&self.reserved.to_be_bytes());
        out[4..12].copy_from_slice(&self.packet_seq.to_be_bytes());
        out[12..16].copy_from_slice(&self.flow_id.to_be_bytes());
        out[16..24].copy_from_slice(&self.flow_seq.to_be_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtocolError> {
        if buf.len() < DATA_HEADER_LEN {
            return Err(ProtocolError::Truncated {
                expected: DATA_HEADER_LEN,
                actual: buf.len(),
            });
        }
        let kind = FrameKind::try_from(buf[0])?;
        if kind != FrameKind::Data {
            return Err(ProtocolError::InvalidFrameKind(buf[0]));
        }
        let flags = buf[1];
        if (flags & !VALID_DATA_FLAGS_MASK) != 0 {
            return Err(ProtocolError::NonZeroReserved("DataHeader.flags"));
        }
        let reserved = u16::from_be_bytes([buf[2], buf[3]]);
        if reserved != 0 {
            return Err(ProtocolError::NonZeroReserved("DataHeader.reserved"));
        }
        let packet_seq = u64::from_be_bytes(buf[4..12].try_into().unwrap());
        let flow_id = u32::from_be_bytes(buf[12..16].try_into().unwrap());
        let flow_seq = u64::from_be_bytes(buf[16..24].try_into().unwrap());
        Ok(Self {
            kind,
            flags,
            reserved,
            packet_seq,
            flow_id,
            flow_seq,
        })
    }
}

/// Encode a complete data frame (24-byte header + IP payload) for QUIC DATAGRAM.
/// No TCP length prefix is added.
pub fn encode_data_datagram(
    header: &DataHeader,
    ip_payload: &[u8],
    max_inner_mtu: u16,
) -> Result<Bytes, ProtocolError> {
    let limit = usize::from(max_inner_mtu);
    if ip_payload.len() > limit {
        return Err(ProtocolError::FrameTooLarge {
            size: ip_payload.len(),
            limit,
        });
    }
    let mut buf = BytesMut::with_capacity(DATA_HEADER_LEN + ip_payload.len());
    let mut hdr = [0u8; DATA_HEADER_LEN];
    header.encode(&mut hdr);
    buf.put_slice(&hdr);
    buf.put_slice(ip_payload);
    Ok(buf.freeze())
}

/// Decode a data frame (24-byte header + IP payload), enforcing `max_inner_mtu`.
pub fn decode_data_frame(
    buf: &[u8],
    max_inner_mtu: u16,
) -> Result<(DataHeader, &[u8]), ProtocolError> {
    let limit = DATA_HEADER_LEN + usize::from(max_inner_mtu);
    if buf.len() > limit {
        return Err(ProtocolError::FrameTooLarge {
            size: buf.len(),
            limit,
        });
    }
    let header = DataHeader::decode(buf)?;
    let payload = &buf[DATA_HEADER_LEN..];
    if payload.is_empty() {
        return Err(ProtocolError::Truncated {
            expected: DATA_HEADER_LEN + 1,
            actual: buf.len(),
        });
    }
    Ok((header, payload))
}

/// Encode a control frame: `[kind=2: u8][version: u8][reserved=0: u16][cbor_payload]`.
pub fn encode_control_frame(cbor_payload: &[u8]) -> Result<Bytes, ProtocolError> {
    let total = CONTROL_HEADER_LEN + cbor_payload.len();
    if total > MAX_CONTROL_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            size: total,
            limit: MAX_CONTROL_FRAME_LEN,
        });
    }
    let mut buf = BytesMut::with_capacity(total);
    buf.put_u8(FrameKind::Control as u8);
    buf.put_u8(PROTOCOL_VERSION);
    buf.put_u16(0);
    buf.put_slice(cbor_payload);
    Ok(buf.freeze())
}

/// Decode a control frame header and return the CBOR payload slice.
pub fn decode_control_frame(buf: &[u8]) -> Result<&[u8], ProtocolError> {
    if buf.len() > MAX_CONTROL_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            size: buf.len(),
            limit: MAX_CONTROL_FRAME_LEN,
        });
    }
    if buf.len() < CONTROL_HEADER_LEN {
        return Err(ProtocolError::Truncated {
            expected: CONTROL_HEADER_LEN,
            actual: buf.len(),
        });
    }
    let kind = FrameKind::try_from(buf[0])?;
    if kind != FrameKind::Control {
        return Err(ProtocolError::InvalidFrameKind(buf[0]));
    }
    let version = buf[1];
    if version != PROTOCOL_VERSION {
        return Err(ProtocolError::UnsupportedVersion(version));
    }
    let reserved = u16::from_be_bytes([buf[2], buf[3]]);
    if reserved != 0 {
        return Err(ProtocolError::NonZeroReserved("ControlHeader.reserved"));
    }
    Ok(&buf[CONTROL_HEADER_LEN..])
}

/// Wrap any already-encoded frame with a 2-byte big-endian TCP length prefix.
pub fn wrap_tcp_frame(frame: &[u8], max_frame_len: usize) -> Result<Bytes, ProtocolError> {
    if frame.is_empty() {
        return Err(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        });
    }
    if frame.len() > max_frame_len || frame.len() > usize::from(u16::MAX) {
        return Err(ProtocolError::FrameTooLarge {
            size: frame.len(),
            limit: max_frame_len.min(usize::from(u16::MAX)),
        });
    }
    let mut buf = BytesMut::with_capacity(2 + frame.len());
    buf.put_u16(frame.len() as u16);
    buf.put_slice(frame);
    Ok(buf.freeze())
}

/// Validate a TCP u16 length prefix BEFORE allocating a receive buffer.
pub fn validate_tcp_frame_len(len: u16, max_inner_mtu: u16) -> Result<usize, ProtocolError> {
    let n = usize::from(len);
    let max_allowed = MAX_CONTROL_FRAME_LEN.max(DATA_HEADER_LEN + usize::from(max_inner_mtu));
    if n == 0 {
        return Err(ProtocolError::Truncated {
            expected: 1,
            actual: 0,
        });
    }
    if n > max_allowed {
        return Err(ProtocolError::FrameTooLarge {
            size: n,
            limit: max_allowed,
        });
    }
    Ok(n)
}
