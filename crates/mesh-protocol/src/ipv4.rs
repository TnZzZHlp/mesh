use std::net::Ipv4Addr;

use crate::error::ProtocolError;

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub proto: u8,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4 {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub proto: u8,
    pub total_len: u16,
    pub ihl_bytes: usize,
    pub is_fragment: bool,
    pub flow_key: Option<FlowKey>,
    pub is_interactive_hint: bool,
}

fn validated_header(pkt: &[u8]) -> Result<(usize, u16), ProtocolError> {
    if pkt.len() < 20 {
        return Err(ProtocolError::InvalidIpv4("packet shorter than 20 bytes"));
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return Err(ProtocolError::InvalidIpv4("not IPv4"));
    }
    let ihl_bytes = usize::from(pkt[0] & 0x0f) * 4;
    if ihl_bytes < 20 || pkt.len() < ihl_bytes {
        return Err(ProtocolError::InvalidIpv4("invalid IPv4 IHL"));
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]);
    if usize::from(total_len) < ihl_bytes || usize::from(total_len) > pkt.len() {
        return Err(ProtocolError::InvalidIpv4("invalid IPv4 total_len"));
    }

    Ok((ihl_bytes, total_len))
}

pub fn parse_ipv4_source(pkt: &[u8]) -> Result<Ipv4Addr, ProtocolError> {
    validated_header(pkt)?;
    Ok(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

/// Zero-copy IPv4 header parser for routing, source-IP ACL, and flow classification.
pub fn parse_ipv4(pkt: &[u8]) -> Result<ParsedIpv4, ProtocolError> {
    let (ihl_bytes, total_len) = validated_header(pkt)?;
    let dscp = pkt[1] >> 2;
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let more_frags = (flags_frag & 0x2000) != 0;
    let frag_offset = flags_frag & 0x1fff;
    let is_fragment = more_frags || frag_offset != 0;

    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    let flow_key = if !is_fragment && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        if usize::from(total_len) >= ihl_bytes + 4 {
            let src_port = u16::from_be_bytes([pkt[ihl_bytes], pkt[ihl_bytes + 1]]);
            let dst_port = u16::from_be_bytes([pkt[ihl_bytes + 2], pkt[ihl_bytes + 3]]);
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
    } else if !is_fragment && proto == IPPROTO_ICMP {
        Some(FlowKey {
            src_ip,
            dst_ip,
            proto,
            src_port: 0,
            dst_port: 0,
        })
    } else {
        None
    };

    // Heuristic interactive hint: ICMP, small TCP ACK/SSH/DNS packets, or EF/CS4+ DSCP.
    let is_interactive_hint = proto == IPPROTO_ICMP
        || dscp >= 32
        || (usize::from(total_len) <= 160 && (proto == IPPROTO_TCP || proto == IPPROTO_UDP))
        || flow_key
            .map(|fk| matches!(fk.dst_port, 22 | 53) || matches!(fk.src_port, 22 | 53))
            .unwrap_or(false);

    Ok(ParsedIpv4 {
        src_ip,
        dst_ip,
        proto,
        total_len,
        ihl_bytes,
        is_fragment,
        flow_key,
        is_interactive_hint,
    })
}
