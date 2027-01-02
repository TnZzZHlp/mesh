pub const CAP_TCP_GSO: u32 = 1 << 4;
pub const CAP_TCP_GSO_V6: u32 = 1 << 13;
pub const GSO_TCPV4: u8 = 1;
pub const GSO_TCPV6: u8 = 4;
pub const VNET_LEN: usize = 10;
pub const MAX_GSO_FRAME: usize = crate::DATA_HEADER_LEN + VNET_LEN + u16::MAX as usize;

pub const HEADROOM: usize = 6 + crate::DATA_HEADER_LEN;
pub const BUFFER_LEN: usize = 6 + MAX_GSO_FRAME;

#[inline]
pub fn ip_payload(packet: &[u8]) -> &[u8] {
    if packet.first() == Some(&1) {
        packet.get(VNET_LEN..).unwrap_or_default()
    } else {
        packet
    }
}

#[inline]
pub fn is_gso_v6(packet: &[u8]) -> bool {
    packet.len() >= 2 && packet[0] == 1 && packet[1] == GSO_TCPV6
}

/// Proof that `buffer[HEADROOM..HEADROOM + len]` is a valid TCP GSO frame for `mtu`.
/// Holding `&mut Vec<u8>` prevents callers from substituting or mutating another buffer
/// between validation and enqueue.
#[derive(Debug)]
pub struct ValidatedGso<'a> {
    buffer: &'a mut Vec<u8>,
    mtu: u16,
    len: usize,
}

impl<'a> ValidatedGso<'a> {
    #[inline]
    pub fn new(buffer: &'a mut Vec<u8>, n: usize, mtu: u16) -> Option<Self> {
        Self::new_with_v6(buffer, n, mtu, false)
    }

    #[inline]
    pub fn new_with_v6(
        buffer: &'a mut Vec<u8>,
        n: usize,
        mtu: u16,
        allow_v6: bool,
    ) -> Option<Self> {
        if buffer.len() != BUFFER_LEN {
            return None;
        }
        let raw = buffer.get_mut(HEADROOM..)?.get_mut(..n)?;
        // Normalize Linux IPv6 GSO super-packets that arrive with payload_len == 0
        // into the exact payload length so receivers can strictly validate payload_len.
        if allow_v6 && is_gso_v6(raw) && raw.len() >= VNET_LEN + 60 {
            let ip = &mut raw[VNET_LEN..];
            if (ip[0] >> 4) == 6 && ip[4] == 0 && ip[5] == 0 {
                let Ok(payload_len) = u16::try_from(ip.len() - 40) else {
                    return None;
                };
                ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
            }
        }
        if !valid_for_mask(raw, mtu, true, allow_v6) {
            return None;
        }
        Some(Self {
            buffer,
            mtu,
            len: n,
        })
    }

    #[inline]
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn into_parts(self) -> (&'a mut Vec<u8>, usize, u16) {
        (self.buffer, self.len, self.mtu)
    }
}

#[inline]
pub fn valid(packet: &[u8], mtu: u16) -> bool {
    valid_for_mask(packet, mtu, true, true)
}

#[inline]
pub fn valid_for(packet: &[u8], mtu: u16, allow_v6: bool) -> bool {
    valid_for_mask(packet, mtu, true, allow_v6)
}

#[inline]
pub fn valid_for_mask(packet: &[u8], mtu: u16, allow_v4: bool, allow_v6: bool) -> bool {
    if packet.len() < VNET_LEN + 40 || packet[0] != 1 {
        return false;
    }
    match packet[1] {
        GSO_TCPV4 if allow_v4 => valid_v4(packet, mtu),
        GSO_TCPV6 if allow_v6 => valid_v6(packet, mtu),
        _ => false,
    }
}

fn valid_v4(packet: &[u8], mtu: u16) -> bool {
    let ip = &packet[VNET_LEN..];
    let word = |i| u16::from_le_bytes([packet[i], packet[i + 1]]) as usize;
    let ihl = usize::from(ip[0] & 15) * 4;
    if ip[0] >> 4 != 4
        || ihl < 20
        || ip.len() < ihl + 20
        || ip[9] != 6
        || u16::from_be_bytes([ip[2], ip[3]]) as usize != ip.len()
        || ip[6] & 0x3f != 0
        || ip[7] != 0
        || word(6) != ihl
        || word(8) != 16
    {
        return false;
    }
    let tcp = usize::from(ip[ihl + 12] >> 4) * 4;
    let header = ihl + tcp;
    let mss = word(4);
    tcp >= 20
        && word(2) == header
        && mss > 0
        && header + mss <= usize::from(mtu)
        && ip.len() > header + mss
        && ip.len() - header <= 128 * mss
}

#[inline]
pub fn parse_ip_gso(raw: &[u8]) -> Result<crate::ParsedIp, crate::ProtocolError> {
    let ip = ip_payload(raw);
    if is_gso_v6(raw) && ip.len() >= 60 && (ip[0] >> 4) == 6 && ip[4] == 0 && ip[5] == 0 && ip[6] == 6 {
        let mut src_octets = [0u8; 16];
        src_octets.copy_from_slice(&ip[8..24]);
        let mut dst_octets = [0u8; 16];
        dst_octets.copy_from_slice(&ip[24..40]);
        let src_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(src_octets));
        let dst_ip = std::net::IpAddr::V6(std::net::Ipv6Addr::from(dst_octets));
        let src_port = u16::from_be_bytes([ip[40], ip[41]]);
        let dst_port = u16::from_be_bytes([ip[42], ip[43]]);
        let dscp = (((ip[0] & 0x0f) << 4) | (ip[1] >> 4)) >> 2;
        let flow_key = crate::FlowKey {
            src_ip,
            dst_ip,
            proto: crate::IPPROTO_TCP,
            src_port,
            dst_port,
        };
        let is_interactive_hint =
            dscp >= 32 || matches!(dst_port, 22 | 53) || matches!(src_port, 22 | 53);
        return Ok(crate::ParsedIp {
            version: crate::IpVersion::V6,
            src_ip,
            dst_ip,
            proto: crate::IPPROTO_TCP,
            total_len: ip.len() as u32,
            header_len: 40,
            is_fragment: false,
            flow_key: Some(flow_key),
            is_interactive_hint,
            is_pure_tcp_ack: false,
        });
    }
    crate::parse_ip(ip)
}

fn valid_v6(packet: &[u8], mtu: u16) -> bool {
    let ip = &packet[VNET_LEN..];
    let word = |i| u16::from_le_bytes([packet[i], packet[i + 1]]) as usize;
    if ip.len() < 60
        || ip.len() > usize::from(u16::MAX)
        || ip[0] >> 4 != 6
        || ip[6] != 6
        || word(6) != 40
        || word(8) != 16
    {
        return false;
    }
    let payload_len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
    if payload_len + 40 != ip.len() {
        return false;
    }
    let tcp = usize::from(ip[40 + 12] >> 4) * 4;
    let header = 40 + tcp;
    let mss = word(4);
    tcp >= 20
        && word(2) == header
        && mss > 0
        && header + mss <= usize::from(mtu)
        && ip.len() > header + mss
        && ip.len() - header <= 128 * mss
}

#[test]
fn full_size_tcp_gso_requires_consistent_checksum_offsets() {
    let mut raw = vec![0; VNET_LEN + 65535];
    raw[..VNET_LEN].copy_from_slice(&[1, 1, 40, 0, 56, 4, 20, 0, 16, 0]);
    raw[10] = 0x45;
    raw[12..14].copy_from_slice(&u16::MAX.to_be_bytes());
    raw[19] = 6;
    raw[42] = 0x50;
    assert!(valid(&raw, 1120));
    raw[8] = 18;
    assert!(!valid(&raw, 1120));
}

#[test]
fn full_size_tcp_v6_gso_validation() {
    let mss: u16 = 1220; // 40 + 20 + 1220 = 1280
    let payload_len: u16 = 20 + mss * 4;
    let mut raw = vec![0; VNET_LEN + 40 + usize::from(payload_len)];
    let mss_le = mss.to_le_bytes();
    raw[..VNET_LEN].copy_from_slice(&[1, GSO_TCPV6, 60, 0, mss_le[0], mss_le[1], 40, 0, 16, 0]);
    raw[VNET_LEN] = 0x60;
    raw[VNET_LEN + 4..VNET_LEN + 6].copy_from_slice(&payload_len.to_be_bytes());
    raw[VNET_LEN + 6] = 6; // TCP
    raw[VNET_LEN + 40 + 12] = 0x50; // 20-byte TCP header
    assert!(valid_for(&raw, 1280, true));
    assert!(!valid_for(&raw, 1280, false));
    assert!(!valid_for_mask(&raw, 1280, true, false));
    assert!(!valid_for(&raw, 1200, true));
    // ValidatedGso normalizes Linux payload_len == 0 before strict validation.
    let mut buf = vec![0u8; BUFFER_LEN];
    let n = raw.len();
    buf[HEADROOM..HEADROOM + n].copy_from_slice(&raw);
    buf[HEADROOM + VNET_LEN + 4..HEADROOM + VNET_LEN + 6].fill(0);
    assert!(!valid_for(&buf[HEADROOM..HEADROOM + n], 1280, true));
    assert!(parse_ip_gso(&buf[HEADROOM..HEADROOM + n]).is_ok_and(|p| p.flow_key.is_some()));
    assert!(ValidatedGso::new_with_v6(&mut buf, n, 1280, true).is_some());
    assert_eq!(
        u16::from_be_bytes([buf[HEADROOM + VNET_LEN + 4], buf[HEADROOM + VNET_LEN + 5]]),
        payload_len
    );
    raw[VNET_LEN + 6] = 17; // UDP is not TCPv6 GSO
    assert!(!valid_for(&raw, 1280, true));
}
