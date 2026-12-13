use bytes::Bytes;
use std::net::Ipv4Addr;

fn word(data: &[u8], pos: usize) -> u16 {
    u16::from_be_bytes([data[pos], data[pos + 1]])
}

fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial;
    for pair in data.chunks(2) {
        sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy)]
pub(super) struct Endpoint {
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl Endpoint {
    pub fn request(packet: &[u8], dns: Ipv4Addr) -> Option<(Self, &[u8])> {
        if packet.len() < 28
            || packet[0] >> 4 != 4
            || packet[9] != 17
            || packet[16..20] != dns.octets()
            || word(packet, 6) & 0x3fff != 0
        {
            return None;
        }
        let header = usize::from(packet[0] & 15) * 4;
        let total = word(packet, 2) as usize;
        let udp = packet.get(header..total)?;
        if header < 20 || udp.len() < 8 || word(udp, 2) != 53 || word(udp, 4) as usize != udp.len()
        {
            return None;
        }
        Some((
            Self {
                ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
                port: word(udp, 0),
            },
            &udp[8..],
        ))
    }

    pub fn send_to(self, dest: Self, payload: &[u8]) -> Bytes {
        let udp_len = (8 + payload.len()) as u16;
        let mut data = Vec::with_capacity(20 + usize::from(udp_len));
        data.extend([0x45, 0]);
        data.extend((20 + udp_len).to_be_bytes());
        data.extend([0, 0, 0, 0, 64, 17, 0, 0]);
        data.extend(self.ip.octets());
        data.extend(dest.ip.octets());
        let ip_sum = checksum(&data, 0);
        data[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        data.extend(self.port.to_be_bytes());
        data.extend(dest.port.to_be_bytes());
        data.extend(udp_len.to_be_bytes());
        data.extend([0, 0]);
        data.extend(payload);
        let udp_sum = checksum(&data[12..], 17 + u32::from(udp_len));
        data[26..28].copy_from_slice(&if udp_sum == 0 { u16::MAX } else { udp_sum }.to_be_bytes());
        data.into()
    }
}

pub(super) struct Question<'a> {
    raw: &'a [u8],
    end: usize,
    pub mesh_label: Option<&'a [u8]>,
}

impl<'a> Question<'a> {
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 17
            || raw[2] & 0xf8 != 0
            || word(raw, 4) != 1
            || word(raw, 6) != 0
            || word(raw, 8) != 0
        {
            return None;
        }
        let mut pos = 12;
        let mut count = 0;
        let mut first = &raw[0..0];
        let mut last = first;
        loop {
            let len = *raw.get(pos)? as usize;
            pos += 1;
            if len > 63 || pos + len > 12 + 255 {
                return None;
            }
            if len == 0 {
                break;
            }
            last = raw.get(pos..pos + len)?;
            if count == 0 {
                first = last;
            }
            count += 1;
            pos += len;
        }
        let end = pos + 4;
        raw.get(..end)?;
        let mesh_label =
            last.eq_ignore_ascii_case(b"mesh")
                .then_some(if count == 2 { first } else { &[] });
        Some(Self {
            raw,
            end,
            mesh_label,
        })
    }

    pub fn accepts(&self, response: &[u8]) -> bool {
        response.len() >= self.end
            && response[..2] == self.raw[..2]
            && response[2] & 0xf8 == 0x80
            && word(response, 4) == 1
            && response[12..self.end - 4].eq_ignore_ascii_case(&self.raw[12..self.end - 4])
            && response[self.end - 4..self.end] == self.raw[self.end - 4..self.end]
    }

    pub fn answer(&self, flags: u16, address: Option<Ipv4Addr>) -> Vec<u8> {
        let address = address
            .filter(|_| word(self.raw, self.end - 4) == 1 && word(self.raw, self.end - 2) == 1);
        let mut msg = self.raw[..self.end].to_vec();
        let flags = 0x8080 | (word(self.raw, 2) & 0x0110) | flags;
        msg[2..4].copy_from_slice(&flags.to_be_bytes());
        msg[6..12].fill(0);
        if let Some(ip) = address {
            msg[7] = 1;
            msg.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
            msg.extend(ip.octets());
        }
        msg
    }
}
