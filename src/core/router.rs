use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use tracing::{trace, warn};

use crate::control::peer_manager::{PeerManager, RouteDecision};
use crate::time::now_ms;

pub struct Router;

const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;

impl Router {
    pub fn route_outbound(packet: &[u8], peers: &PeerManager) -> Result<RouteDecision> {
        let dst_ip = parse_ip_dst(packet).context("failed to parse outbound packet destination")?;
        trace!(%dst_ip, "route_outbound: 开始路由查找");

        match peers.resolve_dst_with_endpoint_ttl(dst_ip, now_ms(), LEARNED_ENDPOINT_MAX_AGE_MS) {
            Some(decision) => {
                trace!(
                    %dst_ip,
                    node_id = %decision.node_id,
                    endpoints = ?decision.endpoints,
                    "route_outbound: 路由解析成功"
                );
                Ok(decision)
            }
            None => {
                let known_vips: Vec<_> = peers
                    .list_peers()
                    .iter()
                    .map(|p| format!("{}({})", p.virtual_ip, p.node_id))
                    .collect();
                warn!(
                    %dst_ip,
                    known_peers = ?known_vips,
                    "route_outbound: 路由解析失败，未找到目标节点"
                );
                Err(anyhow::anyhow!("no route for virtual destination {dst_ip}"))
            }
        }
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
