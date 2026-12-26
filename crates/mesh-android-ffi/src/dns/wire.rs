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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Endpoint {
    pub ip: Ipv4Addr,
    pub port: u16,
}

pub(super) const TCP_FIN: u8 = 0x01;
pub(super) const TCP_SYN: u8 = 0x02;
pub(super) const TCP_RST: u8 = 0x04;
pub(super) const TCP_PSH: u8 = 0x08;
pub(super) const TCP_ACK: u8 = 0x10;

pub(super) struct TcpSegment<'a> {
    pub client: Endpoint,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub payload: &'a [u8],
}

impl<'a> TcpSegment<'a> {
    pub fn parse(packet: &'a [u8], dns: Ipv4Addr) -> Option<Self> {
        if packet.len() < 40
            || packet[0] >> 4 != 4
            || packet[9] != 6
            || packet[16..20] != dns.octets()
            || word(packet, 6) & 0x3fff != 0
        {
            return None;
        }
        let ip_hdr = usize::from(packet[0] & 15) * 4;
        let total = word(packet, 2) as usize;
        let tcp = packet.get(ip_hdr..total)?;
        if ip_hdr < 20 || tcp.len() < 20 || word(tcp, 2) != 53 {
            return None;
        }
        let tcp_hdr = usize::from(tcp[12] >> 4) * 4;
        if tcp_hdr < 20 || tcp_hdr > tcp.len() {
            return None;
        }
        let mut mss = None;
        let opts = &tcp[20..tcp_hdr];
        let mut i = 0;
        while i < opts.len() {
            match opts[i] {
                0 => break,
                1 => i += 1,
                kind => {
                    let Some(&len) = opts.get(i + 1) else { break };
                    let len = usize::from(len);
                    if len < 2 || i + len > opts.len() {
                        break;
                    }
                    if kind == 2 && len == 4 {
                        mss = Some(word(opts, i + 2));
                    }
                    i += len;
                }
            }
        }
        Some(Self {
            client: Endpoint {
                ip: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
                port: word(tcp, 0),
            },
            seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            flags: tcp[13],
            window: word(tcp, 14),
            mss,
            payload: &tcp[tcp_hdr..],
        })
    }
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
        let max_payload = usize::from(u16::MAX) - 28;
        let payload = &payload[..payload.len().min(max_payload)];
        let udp_len = (8usize + payload.len()) as u16;
        let total_len = 20u16.saturating_add(udp_len);
        let mut data = Vec::with_capacity(usize::from(total_len));
        data.extend([0x45, 0]);
        data.extend(total_len.to_be_bytes());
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

    #[allow(clippy::too_many_arguments)]
    pub fn send_tcp(
        self,
        dest: Self,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        mss: Option<u16>,
        payload: &[u8],
    ) -> Bytes {
        let opt_len = if mss.is_some() { 4usize } else { 0usize };
        let tcp_hdr_len = 20 + opt_len;
        let max_payload = usize::from(u16::MAX) - 20 - tcp_hdr_len;
        let payload = &payload[..payload.len().min(max_payload)];
        let tcp_len = (tcp_hdr_len + payload.len()) as u16;
        let total_len = 20u16.saturating_add(tcp_len);
        let mut data = Vec::with_capacity(usize::from(total_len));
        // IPv4 header
        data.extend([0x45, 0]);
        data.extend(total_len.to_be_bytes());
        data.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
        data.extend(self.ip.octets());
        data.extend(dest.ip.octets());
        let ip_sum = checksum(&data, 0);
        data[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        // TCP header
        data.extend(self.port.to_be_bytes());
        data.extend(dest.port.to_be_bytes());
        data.extend(seq.to_be_bytes());
        data.extend(ack.to_be_bytes());
        data.push(((tcp_hdr_len / 4) as u8) << 4);
        data.push(flags);
        data.extend(window.to_be_bytes());
        data.extend([0, 0, 0, 0]); // checksum + urgent ptr
        if let Some(m) = mss {
            data.extend([2, 4]);
            data.extend(m.to_be_bytes());
        }
        data.extend(payload);
        let tcp_sum = checksum(&data[12..], 6 + u32::from(tcp_len));
        data[36..38].copy_from_slice(&tcp_sum.to_be_bytes());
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

    /// Clamp any EDNS0 OPT record UDP payload size in the outgoing query to `max_udp_payload`
    /// (RFC 6891) so upstream resolvers fit their UDP replies inside the Android TUN MTU without
    /// requiring DNS-over-TCP retries (since the local virtual DNS interceptor is UDP-only).
    pub fn clamp_edns_udp_size(&self, max_udp_payload: u16) -> Vec<u8> {
        let mut out = self.raw.to_vec();
        let arcount = word(&out, 10);
        if arcount == 0 {
            return out;
        }
        let target_size = max_udp_payload.clamp(512, 4096);
        let mut pos = self.end;
        let skip_name = |buf: &[u8], mut p: usize| -> Option<usize> {
            let mut steps = 0;
            loop {
                let len = *buf.get(p)?;
                if len == 0 {
                    return Some(p + 1);
                }
                if len & 0xc0 == 0xc0 {
                    buf.get(p + 1)?;
                    return Some(p + 2);
                }
                if len & 0xc0 != 0 || steps > 128 {
                    return None;
                }
                p = p.checked_add(1 + usize::from(len))?;
                if p > buf.len() {
                    return None;
                }
                steps += 1;
            }
        };
        for _ in 0..arcount {
            let Some(after_name) = skip_name(&out, pos) else {
                break;
            };
            if after_name + 10 > out.len() {
                break;
            }
            let rr_type = word(&out, after_name);
            let rr_class = word(&out, after_name + 2);
            let rdlen = usize::from(word(&out, after_name + 8));
            if rr_type == 41 && rr_class > target_size {
                out[after_name + 2..after_name + 4].copy_from_slice(&target_size.to_be_bytes());
            }
            let Some(next) = after_name.checked_add(10 + rdlen) else {
                break;
            };
            if next > out.len() {
                break;
            }
            pos = next;
        }
        out
    }
}
