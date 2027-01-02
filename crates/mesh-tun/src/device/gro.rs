use bytes::Bytes;
use tun_rs::VIRTIO_NET_HDR_LEN;

const IP: usize = 20;
const IP6: usize = 40;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const NEEDS_CSUM: u8 = 1;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn sum_avx2(data: &[u8]) -> u32 {
    use std::arch::x86_64::*;

    let (blocks, tail) = data.as_chunks::<32>();
    let sign = _mm256_set1_epi16(i16::MIN);
    let ones = _mm256_set1_epi16(1);
    let mut total = _mm256_setzero_si256();
    for block in blocks {
        let words = unsafe { _mm256_loadu_si256(block.as_ptr().cast()) };
        let pairs = _mm256_madd_epi16(_mm256_xor_si256(words, sign), ones);
        total = _mm256_add_epi32(total, pairs);
    }
    let lanes: [i32; 8] = unsafe { std::mem::transmute(total) };
    let bias = blocks.len() as i64 * 16 * 32768;
    let partial = (bias + lanes.into_iter().map(i64::from).sum::<i64>()) as u64;
    let folded_hi = (partial & 0xffff_ffff) + (partial >> 32);
    let folded32 = ((folded_hi & 0xffff_ffff) + (folded_hi >> 32)) as u32;
    fold(u16::from_be(fold(folded32)) as u32 + scalar_sum(tail)) as u32
}

#[inline]
fn sum(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= 128 && std::is_x86_feature_detected!("avx2") {
        return unsafe { sum_avx2(data) };
    }
    scalar_sum(data)
}

#[inline]
fn scalar_sum(data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<4>();
    let mut total: u64 = words.iter().map(|w| u32::from_ne_bytes(*w) as u64).sum();
    if !tail.is_empty() {
        let mut word = [0; 4];
        word[..tail.len()].copy_from_slice(tail);
        total += u32::from_ne_bytes(word) as u64;
    }
    let partial = (total & 0xffff_ffff) + (total >> 32);
    u16::from_be(fold((partial & 0xffff) as u32 + (partial >> 16) as u32)) as u32
}

fn fold(value: u32) -> u16 {
    let value = (value & 0xffff) + (value >> 16);
    (value + (value >> 16)) as u16
}

pub(super) fn tcp_train(packets: &[Bytes], out: &mut Vec<u8>) -> usize {
    if packets.len() < 3 {
        return 0;
    }
    match packets[0].first().map(|b| b >> 4) {
        Some(4) => tcp_train_v4(packets, out),
        Some(6) => tcp_train_v6(packets, out),
        _ => 0,
    }
}

fn tcp_train_v4(packets: &[Bytes], out: &mut Vec<u8>) -> usize {
    let first = &packets[0];
    if first.len() <= 40
        || first[0] != 0x45
        || first[6..8] != [0x40, 0]
        || first[9] != mesh_protocol::IPPROTO_TCP
        || first[33] != ACK
    {
        return 0;
    }
    let header = match first[32] {
        0x50 => 40,
        0x80 if first.len() > 52 && first[40..44] == [1, 1, 8, 10] => 52,
        _ => return 0,
    };
    let segment = first.len() - header;
    let pseudo = sum(&first[12..20]) + u32::from(first[9]);
    let mut seq = u32::from_be_bytes(first[24..28].try_into().unwrap());
    let mut len = header;
    let mut count = 0;
    for packet in packets {
        if packet.len() <= header
            || packet.len() > first.len()
            || len + packet.len() - header > usize::from(u16::MAX)
            || packet[..2] != first[..2]
            || packet[6..10] != first[6..10]
            || packet[12..24] != first[12..24]
            || packet[24..28] != seq.to_be_bytes()
            || packet[28..33] != first[28..33]
            || packet[33] & !PSH != ACK
            || packet[34..36] != first[34..36]
            || packet[38..header] != first[38..header]
            || packet[2..4] != (packet.len() as u16).to_be_bytes()
            || sum(&packet[..IP]) != 0xffff
            || fold(pseudo + (packet.len() - IP) as u32 + sum(&packet[IP..])) != 0xffff
        {
            break;
        }
        len += packet.len() - header;
        seq = seq.wrapping_add(segment as u32);
        count += 1;
        if packet.len() != first.len() || packet[33] & PSH != 0 {
            break;
        }
    }
    if count < 3 {
        return 0;
    }
    out.clear();
    out.extend_from_slice(&[NEEDS_CSUM, GSO_TCPV4]);
    for field in [header, segment, IP, 16] {
        out.extend_from_slice(&(field as u16).to_ne_bytes());
    }
    out.resize(VIRTIO_NET_HDR_LEN, 0);
    out.extend_from_slice(&first[..header]);
    for packet in &packets[..count] {
        out.extend_from_slice(&packet[header..]);
    }
    let ip = &mut out[VIRTIO_NET_HDR_LEN..];
    ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    ip[10..12].fill(0);
    let checksum = !(sum(&ip[..IP]) as u16);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    ip[33] = packets[count - 1][33];
    ip[36..38].copy_from_slice(&fold(pseudo + (len - IP) as u32).to_be_bytes());
    count
}

fn tcp_train_v6(packets: &[Bytes], out: &mut Vec<u8>) -> usize {
    let first = &packets[0];
    if first.len() <= IP6 + 20
        || (first[0] >> 4) != 6
        || first[6] != mesh_protocol::IPPROTO_TCP
        || first[53] != ACK
    {
        return 0;
    }
    let header = match first[52] {
        0x50 => IP6 + 20,
        0x80 if first.len() > IP6 + 32 && first[60..64] == [1, 1, 8, 10] => IP6 + 32,
        _ => return 0,
    };
    let segment = first.len() - header;
    let pseudo = sum(&first[8..40]) + u32::from(first[6]);
    let mut seq = u32::from_be_bytes(first[44..48].try_into().unwrap());
    let mut len = header;
    let mut count = 0;
    for packet in packets {
        if packet.len() <= header
            || packet.len() > first.len()
            || (len - IP6) + (packet.len() - header) > usize::from(u16::MAX)
            || packet[..4] != first[..4]
            || packet[4..6] != ((packet.len() - IP6) as u16).to_be_bytes()
            || packet[6..44] != first[6..44]
            || packet[44..48] != seq.to_be_bytes()
            || packet[48..53] != first[48..53]
            || packet[53] & !PSH != ACK
            || packet[54..56] != first[54..56]
            || packet[58..header] != first[58..header]
            || fold(pseudo + (packet.len() - IP6) as u32 + sum(&packet[IP6..])) != 0xffff
        {
            break;
        }
        len += packet.len() - header;
        seq = seq.wrapping_add(segment as u32);
        count += 1;
        if packet.len() != first.len() || packet[53] & PSH != 0 {
            break;
        }
    }
    if count < 3 {
        return 0;
    }
    out.clear();
    out.extend_from_slice(&[NEEDS_CSUM, GSO_TCPV6]);
    for field in [header, segment, IP6, 16] {
        out.extend_from_slice(&(field as u16).to_ne_bytes());
    }
    out.resize(VIRTIO_NET_HDR_LEN, 0);
    out.extend_from_slice(&first[..header]);
    for packet in &packets[..count] {
        out.extend_from_slice(&packet[header..]);
    }
    let ip = &mut out[VIRTIO_NET_HDR_LEN..];
    let payload_len = (len - IP6) as u16;
    ip[4..6].copy_from_slice(&payload_len.to_be_bytes());
    ip[53] = packets[count - 1][53];
    ip[56..58].copy_from_slice(&fold(pseudo + u32::from(payload_len)).to_be_bytes());
    count
}

#[test]
fn wide_checksum_matches_scalar_for_unaligned_tails() {
    let bytes: Vec<_> = (0..=u16::MAX).map(|i| i as u8).collect();
    for len in (127..161).chain(1100..1132).chain([65535]) {
        let slice = &bytes[1..=len];
        assert_eq!(sum(slice), scalar_sum(slice));
    }
}

#[test]
fn tcp_train_validates_each_segment_before_offloading() {
    let segment = |seq: u32, payload: &[u8], flags| {
        let mut p = vec![0; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(40 + payload.len() as u16).to_be_bytes());
        p[6] = 0x40;
        p[8] = 64;
        p[9] = 6;
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p.extend_from_slice(payload);
        let ip = !(sum(&p[..IP]) as u16);
        p[10..12].copy_from_slice(&ip.to_be_bytes());
        let tcp = !fold(6 + 20 + payload.len() as u32 + sum(&p[IP..]));
        p[36..38].copy_from_slice(&tcp.to_be_bytes());
        Bytes::from(p)
    };
    let mut packets = [
        segment(0, b"abc", ACK),
        segment(3, b"def", ACK),
        segment(6, b"gh", ACK | PSH),
    ];
    let mut out = Vec::new();
    assert_eq!(tcp_train(&packets, &mut out), 3);
    let ip = &out[VIRTIO_NET_HDR_LEN..];
    assert_eq!(&ip[40..], b"abcdefgh");
    assert_eq!(ip[33], ACK | PSH);
    assert_eq!(sum(&ip[..IP]), 0xffff);
    assert_eq!(ip[36..38], 34u16.to_be_bytes());
    let mut bad = packets[1].to_vec();
    bad[40] ^= 1;
    packets[1] = Bytes::from(bad);
    assert_eq!(tcp_train(&packets, &mut out), 0);
}

#[test]
fn tcp_train_v6_validates_each_segment_before_offloading() {
    let segment = |seq: u32, payload: &[u8], flags| {
        let mut p = vec![0; IP6 + 20];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = mesh_protocol::IPPROTO_TCP;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[52] = 0x50;
        p[53] = flags;
        p.extend_from_slice(payload);
        let pseudo = sum(&p[8..40]) + u32::from(mesh_protocol::IPPROTO_TCP);
        let tcp = !fold(pseudo + (20 + payload.len()) as u32 + sum(&p[IP6..]));
        p[56..58].copy_from_slice(&tcp.to_be_bytes());
        Bytes::from(p)
    };
    let mut packets = [
        segment(100, b"abc", ACK),
        segment(103, b"def", ACK),
        segment(106, b"gh", ACK | PSH),
    ];
    let mut out = Vec::new();
    assert_eq!(tcp_train(&packets, &mut out), 3);
    assert_eq!(out[0], NEEDS_CSUM);
    assert_eq!(out[1], GSO_TCPV6);
    let ip = &out[VIRTIO_NET_HDR_LEN..];
    assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 28);
    assert_eq!(&ip[60..], b"abcdefgh");
    assert_eq!(ip[53], ACK | PSH);
    let pseudo = sum(&ip[8..40]) + u32::from(mesh_protocol::IPPROTO_TCP);
    assert_eq!(
        u16::from_be_bytes([ip[56], ip[57]]),
        fold(pseudo + 28)
    );
    let mut bad = packets[1].to_vec();
    bad[60] ^= 1;
    packets[1] = Bytes::from(bad);
    assert_eq!(tcp_train(&packets, &mut out), 0);
}
