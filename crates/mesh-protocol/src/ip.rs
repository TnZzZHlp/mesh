use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::ProtocolError;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIp {
    pub version: IpVersion,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub proto: u8,
    pub total_len: u32,
    pub header_len: usize,
    pub is_fragment: bool,
    pub flow_key: Option<FlowKey>,
    pub is_interactive_hint: bool,
    pub is_pure_tcp_ack: bool,
}

#[inline]
fn is_pure_tcp_ack(pkt: &[u8], header_len: usize, proto: u8, is_fragment: bool) -> bool {
    if is_fragment || proto != IPPROTO_TCP || pkt.len() < header_len + 20 {
        return false;
    }
    let tcp_hdr_len = usize::from(pkt[header_len + 12] >> 4) * 4;
    if tcp_hdr_len < 20 || header_len + tcp_hdr_len != pkt.len() {
        return false;
    }
    // Pure TCP ACK: ACK (0x10) set; FIN (0x01), SYN (0x02), RST (0x04), PSH (0x08), URG (0x20)
    // all clear; ECN bits (ECE 0x40 / CWR 0x80) allowed; zero TCP payload.
    (pkt[header_len + 13] & 0x3f) == 0x10
}

fn validated_v4_header(pkt: &[u8]) -> Result<(usize, u16), ProtocolError> {
    if pkt.len() < 20 {
        return Err(ProtocolError::InvalidIp(
            "IPv4 packet shorter than 20 bytes",
        ));
    }
    if (pkt[0] >> 4) != 4 {
        return Err(ProtocolError::InvalidIp("not IPv4"));
    }
    let ihl_bytes = usize::from(pkt[0] & 0x0f) * 4;
    if ihl_bytes < 20 || pkt.len() < ihl_bytes {
        return Err(ProtocolError::InvalidIp("invalid IPv4 IHL"));
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]);
    if usize::from(total_len) < ihl_bytes || usize::from(total_len) > pkt.len() {
        return Err(ProtocolError::InvalidIp("invalid IPv4 total_len"));
    }
    Ok((ihl_bytes, total_len))
}

fn validated_v6_header(pkt: &[u8]) -> Result<u32, ProtocolError> {
    if pkt.len() < 40 {
        return Err(ProtocolError::InvalidIp(
            "IPv6 packet shorter than 40 bytes",
        ));
    }
    if (pkt[0] >> 4) != 6 {
        return Err(ProtocolError::InvalidIp("not IPv6"));
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]);
    let total = 40u32 + u32::from(payload_len);
    if (total as usize) > pkt.len() {
        return Err(ProtocolError::InvalidIp("invalid IPv6 payload_len"));
    }
    Ok(total)
}

/// Zero-copy source IP parser supporting both IPv4 and IPv6.
pub fn parse_ip_source(pkt: &[u8]) -> Result<IpAddr, ProtocolError> {
    let version = pkt
        .first()
        .ok_or(ProtocolError::InvalidIp("empty packet"))?
        >> 4;
    match version {
        4 => {
            validated_v4_header(pkt)?;
            Ok(IpAddr::V4(Ipv4Addr::new(
                pkt[12], pkt[13], pkt[14], pkt[15],
            )))
        }
        6 => {
            validated_v6_header(pkt)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[8..24]);
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(ProtocolError::InvalidIp("unsupported IP version")),
    }
}

/// Zero-copy IPv4/IPv6 header parser for routing, source-IP ACL, and flow classification.
pub fn parse_ip(pkt: &[u8]) -> Result<ParsedIp, ProtocolError> {
    let version = pkt
        .first()
        .ok_or(ProtocolError::InvalidIp("empty packet"))?
        >> 4;
    match version {
        4 => parse_v4(pkt),
        6 => parse_v6(pkt),
        _ => Err(ProtocolError::InvalidIp("unsupported IP version")),
    }
}

fn parse_v4(pkt: &[u8]) -> Result<ParsedIp, ProtocolError> {
    let (ihl_bytes, total_len) = validated_v4_header(pkt)?;
    let dscp = pkt[1] >> 2;
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_frags = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1fff;
    let is_fragment = more_frags || frag_offset != 0;

    let proto = pkt[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));

    let limit = usize::from(total_len);
    let flow_key = extract_flow_key(&pkt[..limit], ihl_bytes, src_ip, dst_ip, proto, is_fragment);
    let is_interactive_hint = proto == IPPROTO_ICMP
        || dscp >= 32
        || (limit <= 160 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP))
        || flow_key
            .map(|fk| matches!(fk.dst_port, 22 | 53) || matches!(fk.src_port, 22 | 53))
            .unwrap_or(false);

    let is_pure_tcp_ack = is_pure_tcp_ack(&pkt[..limit], ihl_bytes, proto, is_fragment);

    Ok(ParsedIp {
        version: IpVersion::V4,
        src_ip,
        dst_ip,
        proto,
        total_len: u32::from(total_len),
        header_len: ihl_bytes,
        is_fragment,
        flow_key,
        is_interactive_hint,
        is_pure_tcp_ack,
    })
}

fn parse_v6(pkt: &[u8]) -> Result<ParsedIp, ProtocolError> {
    let total_len = validated_v6_header(pkt)?;
    let traffic_class = ((pkt[0] & 0x0f) << 4) | (pkt[1] >> 4);
    let dscp = traffic_class >> 2;

    let mut src_octets = [0u8; 16];
    src_octets.copy_from_slice(&pkt[8..24]);
    let mut dst_octets = [0u8; 16];
    dst_octets.copy_from_slice(&pkt[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

    let mut next_header = pkt[6];
    let mut offset = 40usize;
    let mut is_fragment = false;
    let limit = (total_len as usize).min(pkt.len());

    // Walk standard IPv6 extension headers (bounded to prevent malicious loops).
    let mut ext_count = 0usize;
    loop {
        match next_header {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if ext_count >= 8 {
                    return Err(ProtocolError::InvalidIp("too many IPv6 extension headers"));
                }
                ext_count += 1;
                if offset + 2 > limit {
                    return Err(ProtocolError::InvalidIp("truncated IPv6 extension header"));
                }
                let ext_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                if offset + ext_len > limit {
                    return Err(ProtocolError::InvalidIp(
                        "IPv6 extension header exceeds packet",
                    ));
                }
                next_header = pkt[offset];
                offset += ext_len;
            }
            // Fragment (44): fixed 8-byte header
            44 => {
                if ext_count >= 8 {
                    return Err(ProtocolError::InvalidIp("too many IPv6 extension headers"));
                }
                ext_count += 1;
                if offset + 8 > limit {
                    return Err(ProtocolError::InvalidIp("truncated IPv6 fragment header"));
                }
                let frag_off_flags = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                let frag_offset = frag_off_flags >> 3;
                let more_frags = (frag_off_flags & 0x0001) != 0;
                if frag_offset != 0 || more_frags {
                    is_fragment = true;
                }
                next_header = pkt[offset];
                offset += 8;
                if is_fragment {
                    break;
                }
            }
            _ => break,
        }
    }

    let proto = next_header;
    let flow_key = extract_flow_key(&pkt[..limit], offset, src_ip, dst_ip, proto, is_fragment);
    let is_interactive_hint = proto == IPPROTO_ICMPV6
        || dscp >= 32
        || (limit <= 180 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP))
        || flow_key
            .map(|fk| matches!(fk.dst_port, 22 | 53) || matches!(fk.src_port, 22 | 53))
            .unwrap_or(false);

    let is_pure_tcp_ack = is_pure_tcp_ack(&pkt[..limit], offset, proto, is_fragment);

    Ok(ParsedIp {
        version: IpVersion::V6,
        src_ip,
        dst_ip,
        proto,
        total_len,
        header_len: offset,
        is_fragment,
        flow_key,
        is_interactive_hint,
        is_pure_tcp_ack,
    })
}

fn extract_flow_key(
    pkt: &[u8],
    header_len: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    is_fragment: bool,
) -> Option<FlowKey> {
    if is_fragment {
        return None;
    }
    if proto == IPPROTO_TCP || proto == IPPROTO_UDP {
        if pkt.len() >= header_len + 4 {
            let src_port = u16::from_be_bytes([pkt[header_len], pkt[header_len + 1]]);
            let dst_port = u16::from_be_bytes([pkt[header_len + 2], pkt[header_len + 3]]);
            Some(FlowKey {
                src_ip,
                dst_ip,
                proto,
                src_port,
                dst_port,
            })
        } else {
            None
        }
    } else if proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6 {
        Some(FlowKey {
            src_ip,
            dst_ip,
            proto,
            src_port: 0,
            dst_port: 0,
        })
    } else {
        None
    }
}
