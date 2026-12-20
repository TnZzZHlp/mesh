pub const CAP_TCP_GSO: u32 = 1 << 4;
pub const VNET_LEN: usize = 10;
pub const MAX_GSO_FRAME: usize = crate::DATA_HEADER_LEN + VNET_LEN + u16::MAX as usize;

pub const HEADROOM: usize = 6 + crate::DATA_HEADER_LEN;
pub const BUFFER_LEN: usize = 6 + MAX_GSO_FRAME;

pub fn ip_payload(packet: &[u8]) -> &[u8] {
    if packet.first() == Some(&1) {
        packet.get(VNET_LEN..).unwrap_or_default()
    } else {
        packet
    }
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
        let raw = buffer.get(HEADROOM..).and_then(|b| b.get(..n))?;
        if buffer.len() != BUFFER_LEN || !valid(raw, mtu) {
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

pub fn valid(packet: &[u8], mtu: u16) -> bool {
    if packet.len() < VNET_LEN + 40 || packet[..2] != [1, 1] {
        return false;
    }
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
