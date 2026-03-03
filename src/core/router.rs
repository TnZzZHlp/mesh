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
