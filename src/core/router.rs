use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};

use crate::control::peer_manager::{PeerManager, RouteDecision};

pub struct Router;

const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;

impl Router {
    pub fn route_outbound(packet: &[u8], peers: &PeerManager) -> Result<RouteDecision> {
        let dst_ip = parse_ip_dst(packet).context("failed to parse outbound packet destination")?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        peers
            .resolve_dst_with_endpoint_ttl(dst_ip, now_ms, LEARNED_ENDPOINT_MAX_AGE_MS)
            .with_context(|| format!("no route for virtual destination {dst_ip}"))
    }
}

fn parse_ip_dst(packet: &[u8]) -> Result<IpAddr> {
    if packet.is_empty() {
        anyhow::bail!("packet too short: 0");
    }

    match packet[0] >> 4 {
        4 => parse_ipv4_dst(packet).map(IpAddr::V4),
        6 => parse_ipv6_dst(packet).map(IpAddr::V6),
        version => anyhow::bail!("unsupported ip version: {version}"),
    }
}

fn parse_ipv4_dst(packet: &[u8]) -> Result<Ipv4Addr> {
    if packet.len() < 20 {
        anyhow::bail!("packet too short for ipv4: {}", packet.len());
    }
    Ok(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ))
}

fn parse_ipv6_dst(packet: &[u8]) -> Result<Ipv6Addr> {
    if packet.len() < 40 {
        anyhow::bail!("packet too short for ipv6: {}", packet.len());
    }
    let mut dst = [0_u8; 16];
    dst.copy_from_slice(&packet[24..40]);
    Ok(Ipv6Addr::from(dst))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::proto::node_record::{AdvertisedRoute, Endpoint, NodeRecord, TransportKind};

    #[test]
    fn parse_ipv4_destination() {
        let mut packet = [0_u8; 20];
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&[10, 10, 0, 9]);
        let dst = parse_ipv4_dst(&packet).unwrap();
        assert_eq!(dst, Ipv4Addr::new(10, 10, 0, 9));
    }

    #[test]
    fn parse_ipv6_destination() {
        let mut packet = [0_u8; 40];
        packet[0] = 0x60;
        let dst = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets();
        packet[24..40].copy_from_slice(&dst);
        let parsed = parse_ip_dst(&packet).unwrap();
        assert_eq!(
            parsed,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9))
        );
    }

    #[test]
    fn route_outbound_uses_peer_manager() {
        let peers = PeerManager::new();
        let mut record = NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3333)),
                transport: TransportKind::Quic,
            }],
            vec![],
            1,
            1,
            0,
            None,
        );
        record.sign(&SigningKey::from_bytes(&[42_u8; 32])).unwrap();
        peers.upsert_record(record.clone(), 1);

        let mut packet = [0_u8; 20];
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&[10, 10, 0, 9]);
        let decision = Router::route_outbound(&packet, &peers).unwrap();
        assert_eq!(decision.node_id, record.node_id);
    }

    #[test]
    fn route_outbound_ipv6_uses_peer_manager() {
        let peers = PeerManager::new();
        let mut record = NodeRecord::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9)),
            vec![Endpoint {
                addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3333, 0, 0)),
                transport: TransportKind::Quic,
            }],
            vec![],
            1,
            1,
            0,
            None,
        );
        record.sign(&SigningKey::from_bytes(&[88_u8; 32])).unwrap();
        peers.upsert_record(record.clone(), 1);

        let mut packet = [0_u8; 40];
        packet[0] = 0x60;
        packet[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9).octets());
        let decision = Router::route_outbound(&packet, &peers).unwrap();
        assert_eq!(decision.node_id, record.node_id);
    }

    #[test]
    fn route_outbound_uses_advertised_route() {
        let peers = PeerManager::new();
        let mut record = NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3333)),
                transport: TransportKind::Quic,
            }],
            vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()],
            1,
            1,
            0,
            None,
        );
        record.sign(&SigningKey::from_bytes(&[99_u8; 32])).unwrap();
        peers.upsert_record(record.clone(), 1);

        let mut packet = [0_u8; 20];
        packet[0] = 0x45;
        packet[16..20].copy_from_slice(&[192, 168, 2, 7]);
        let decision = Router::route_outbound(&packet, &peers).unwrap();
        assert_eq!(decision.node_id, record.node_id);
    }
}
