use std::io;
use tun_rs::{
    VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4,
    VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};

pub(super) fn unpack(
    raw: &mut [u8],
    buffers: &mut [Vec<u8>],
    sizes: &mut [usize],
) -> io::Result<usize> {
    let mut hdr = VirtioNetHdr::decode(raw)?;
    let ip = &mut raw[VIRTIO_NET_HDR_LEN..];
    let start = usize::from(hdr.csum_start);
    let at = start + usize::from(hdr.csum_offset);
    let invalid = || io::Error::other("invalid TUN offload header");
    if hdr.gso_type == 0 {
        if hdr.flags & 1 != 0 {
            if at + 2 > ip.len() {
                return Err(invalid());
            }
            let sum = !tun_rs::checksum(&ip[start..], 0);
            ip[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        }
        buffers[0]
            .get_mut(..ip.len())
            .ok_or_else(invalid)?
            .copy_from_slice(ip);
        sizes[0] = ip.len();
        return Ok(1);
    }
    if hdr.gso_size == 0 || at + 2 > ip.len() {
        return Err(invalid());
    }
    const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let version = ip[0] >> 4;
    let transport = match (version, gso_type) {
        (4 | 6, VIRTIO_NET_HDR_GSO_UDP_L4) => 8,
        (4, VIRTIO_NET_HDR_GSO_TCPV4) | (6, VIRTIO_NET_HDR_GSO_TCPV6) => {
            let n = usize::from(ip.get(start + 12).ok_or_else(invalid)? >> 4) * 4;
            if n < 20 {
                return Err(invalid());
            }
            n
        }
        _ => return Err(invalid()),
    };
    if start + transport > ip.len() {
        return Err(invalid());
    }
    hdr.gso_type = gso_type;
    hdr.hdr_len = u16::try_from(start + transport).map_err(|_| invalid())?;
    tun_rs::gso_split(ip, hdr, buffers, sizes, 0, version == 6)
}
