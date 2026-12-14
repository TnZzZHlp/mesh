use std::net::Ipv4Addr;
use tokio::net::UdpSocket;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub(super) async fn discover(server: &str) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(server).await.ok()?;
    let mut request = [0u8; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE);
    request[8..].copy_from_slice(&rand::random::<[u8; 12]>());
    socket.send(&request).await.ok()?;
    let mut packet = [0; 1500];
    let n = socket.recv(&mut packet).await.ok()?;
    mapped_ip(&packet[..n], &request)
}

fn mapped_ip(packet: &[u8], request: &[u8; 20]) -> Option<Ipv4Addr> {
    let header = packet.get(..20)?;
    let mut attrs = &packet[20..];
    if header[..2] != [1, 1]
        || header[4..] != request[4..]
        || usize::from(u16::from_be_bytes([header[2], header[3]])) != attrs.len()
    {
        return None;
    }
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = attrs.get(4..4 + len)?;
        if kind == 0x20 && len == 8 && value[1] == 1 {
            let ip: [u8; 4] = std::array::from_fn(|i| value[4 + i] ^ COOKIE[i]);
            return Some(ip.into());
        }
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_address_is_bound_to_the_transaction() {
        let mut request = [0; 20];
        request[4..8].copy_from_slice(&COOKIE);
        let mut reply = request.to_vec();
        reply[..4].copy_from_slice(&[1, 1, 0, 12]);
        reply.extend([0, 32, 0, 8, 0, 1, 0, 1, 0x29, 0x1a, 0xac, 0x4a]);
        assert_eq!(mapped_ip(&reply, &request), Some(Ipv4Addr::new(8, 8, 8, 8)));
        reply[8] ^= 1;
        assert_eq!(mapped_ip(&reply, &request), None);
    }
}
