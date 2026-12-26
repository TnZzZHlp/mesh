use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_protocol::{
    IPV6_MIN_MTU, IpAssignmentConfig, Ipv4Pool, Ipv6Pool, NodeId, rfc4193_address, rfc4193_prefix,
};
use rand::{RngExt, seq::SliceRandom};

use crate::error::ControlError;

pub fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => {
            let x = x.trunc();
            let y = y.trunc();
            x.contains(&y.network()) || y.contains(&x.network())
        }
        (IpNet::V6(x), IpNet::V6(y)) => {
            let x = x.trunc();
            let y = y.trunc();
            x.contains(&y.network()) || y.contains(&x.network())
        }
        _ => false,
    }
}

pub fn is_protected_net(net: IpNet) -> bool {
    match net {
        IpNet::V4(v4) => {
            let v4 = v4.trunc();
            let protected: [Ipv4Net; 5] = [
                "0.0.0.0/8".parse().unwrap(),
                "127.0.0.0/8".parse().unwrap(),
                "169.254.0.0/16".parse().unwrap(),
                "224.0.0.0/4".parse().unwrap(),
                "240.0.0.0/4".parse().unwrap(),
            ];
            protected
                .iter()
                .any(|p| nets_overlap(IpNet::V4(v4), IpNet::V4(*p)))
        }
        IpNet::V6(v6) => {
            let v6 = v6.trunc();
            let protected: [Ipv6Net; 4] = [
                "::/128".parse().unwrap(),
                "::1/128".parse().unwrap(),
                "fe80::/10".parse().unwrap(),
                "ff00::/8".parse().unwrap(),
            ];
            protected
                .iter()
                .any(|p| nets_overlap(IpNet::V6(v6), IpNet::V6(*p)))
        }
    }
}

pub fn is_protected_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Normalize and validate an `IpAssignmentConfig` against MTU and existing subnet routes.
pub fn validate_and_normalize_ip_config(
    cfg: &IpAssignmentConfig,
    network_uuid: &[u8; 16],
    inner_mtu: u16,
    existing_routes: &[IpNet],
) -> Result<IpAssignmentConfig, ControlError> {
    if !(576..=1500).contains(&inner_mtu) {
        return Err(ControlError::BadRequest(
            "inner_mtu must be between 576 and 1500".into(),
        ));
    }
    if cfg.has_ipv6() && inner_mtu < IPV6_MIN_MTU {
        return Err(ControlError::BadRequest(format!(
            "IPv6 requires inner_mtu >= {IPV6_MIN_MTU} (got {inner_mtu})"
        )));
    }
    if cfg.ipv4_pools.len() > 16 || cfg.ipv6_pools.len() > 16 {
        return Err(ControlError::BadRequest(
            "at most 16 pools per address family".into(),
        ));
    }

    let mut normalized_v4 = Vec::with_capacity(cfg.ipv4_pools.len());
    let mut overlay_nets: Vec<IpNet> = Vec::new();

    for pool in &cfg.ipv4_pools {
        let net: Ipv4Net = pool.cidr.trim().parse().map_err(|e| {
            ControlError::BadRequest(format!("invalid IPv4 pool CIDR '{}': {e}", pool.cidr))
        })?;
        if net.prefix_len() == 0 || net.prefix_len() > 29 {
            return Err(ControlError::BadRequest(format!(
                "IPv4 pool CIDR '{}' prefix must be between /1 and /29",
                pool.cidr
            )));
        }
        let trunc = net.trunc();
        if is_protected_net(IpNet::V4(trunc)) {
            return Err(ControlError::BadRequest(format!(
                "IPv4 pool '{}' overlaps protected address space",
                trunc
            )));
        }
        let (min_host, max_host) = v4_usable_bounds(trunc);
        let start = pool.start.unwrap_or(min_host);
        let end = pool.end.unwrap_or(max_host);
        if !trunc.contains(&start)
            || !trunc.contains(&end)
            || u32::from(start) < u32::from(min_host)
            || u32::from(end) > u32::from(max_host)
            || u32::from(start) > u32::from(end)
        {
            return Err(ControlError::BadRequest(format!(
                "invalid IPv4 pool range {start}-{end} for {trunc}"
            )));
        }
        overlay_nets.push(IpNet::V4(trunc));
        normalized_v4.push(Ipv4Pool {
            cidr: trunc.to_string(),
            start: pool.start,
            end: pool.end,
        });
    }

    if cfg.ipv6_rfc4193 {
        overlay_nets.push(IpNet::V6(rfc4193_prefix(network_uuid)));
    }

    let mut normalized_v6 = Vec::with_capacity(cfg.ipv6_pools.len());
    for pool in &cfg.ipv6_pools {
        let net: Ipv6Net = pool.cidr.trim().parse().map_err(|e| {
            ControlError::BadRequest(format!("invalid IPv6 pool CIDR '{}': {e}", pool.cidr))
        })?;
        if net.prefix_len() == 0 || net.prefix_len() > 120 {
            return Err(ControlError::BadRequest(format!(
                "IPv6 pool CIDR '{}' prefix must be between /1 and /120",
                pool.cidr
            )));
        }
        let trunc = net.trunc();
        if is_protected_net(IpNet::V6(trunc)) {
            return Err(ControlError::BadRequest(format!(
                "IPv6 pool '{}' overlaps protected address space",
                trunc
            )));
        }
        let (min_host, max_host) = v6_usable_bounds(trunc);
        let start = pool.start.unwrap_or(min_host);
        let end = pool.end.unwrap_or(max_host);
        if !trunc.contains(&start)
            || !trunc.contains(&end)
            || u128::from(start) < u128::from(min_host)
            || u128::from(end) > u128::from(max_host)
            || u128::from(start) > u128::from(end)
        {
            return Err(ControlError::BadRequest(format!(
                "invalid IPv6 pool range {start}-{end} for {trunc}"
            )));
        }
        overlay_nets.push(IpNet::V6(trunc));
        normalized_v6.push(Ipv6Pool {
            cidr: trunc.to_string(),
            start: pool.start,
            end: pool.end,
        });
    }

    for i in 0..overlay_nets.len() {
        for j in (i + 1)..overlay_nets.len() {
            if nets_overlap(overlay_nets[i], overlay_nets[j]) {
                return Err(ControlError::Conflict(format!(
                    "overlay pool {} overlaps overlay pool {}",
                    overlay_nets[i], overlay_nets[j]
                )));
            }
        }
    }

    for route in existing_routes {
        for overlay in &overlay_nets {
            if nets_overlap(*route, *overlay) {
                return Err(ControlError::Conflict(format!(
                    "overlay pool {overlay} overlaps existing subnet route {route}"
                )));
            }
        }
    }

    Ok(IpAssignmentConfig {
        ipv4_auto_assign: cfg.ipv4_auto_assign,
        ipv4_pools: normalized_v4,
        ipv6_rfc4193: cfg.ipv6_rfc4193,
        ipv6_auto_assign: cfg.ipv6_auto_assign,
        ipv6_pools: normalized_v6,
    })
}

pub fn overlay_nets_from_config(cfg: &IpAssignmentConfig, network_uuid: &[u8; 16]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for p in &cfg.ipv4_pools {
        if let Ok(n) = p.cidr.parse::<Ipv4Net>() {
            out.push(IpNet::V4(n.trunc()));
        }
    }
    if cfg.ipv6_rfc4193 {
        out.push(IpNet::V6(rfc4193_prefix(network_uuid)));
    }
    for p in &cfg.ipv6_pools {
        if let Ok(n) = p.cidr.parse::<Ipv6Net>() {
            out.push(IpNet::V6(n.trunc()));
        }
    }
    out
}

/// Parse a user-supplied managed IP string (`IP` or `IP/prefix`).
/// If prefix length is omitted, infer from matching network pool (or RFC4193 `/88`),
/// otherwise fall back to `/32` (IPv4) or `/128` (IPv6).
pub fn parse_managed_ip(
    raw: &str,
    network_uuid: &[u8; 16],
    cfg: &IpAssignmentConfig,
) -> Result<IpNet, ControlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ControlError::BadRequest("empty IP address".into()));
    }
    let parsed: IpNet = if trimmed.contains('/') {
        trimmed
            .parse::<IpNet>()
            .map_err(|e| ControlError::BadRequest(format!("invalid IP/prefix '{trimmed}': {e}")))?
    } else {
        let ip: IpAddr = trimmed.parse().map_err(|e| {
            ControlError::BadRequest(format!("invalid IP address '{trimmed}': {e}"))
        })?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = cfg
                    .ipv4_pools
                    .iter()
                    .filter_map(|p| p.cidr.parse::<Ipv4Net>().ok())
                    .find(|n| n.contains(&v4))
                    .map(|n| n.prefix_len())
                    .unwrap_or(32);
                IpNet::V4(
                    Ipv4Net::new(v4, prefix)
                        .map_err(|e| ControlError::BadRequest(format!("invalid IPv4: {e}")))?,
                )
            }
            IpAddr::V6(v6) => {
                let rfc_pfx = rfc4193_prefix(network_uuid);
                let prefix = if cfg.ipv6_rfc4193 && rfc_pfx.contains(&v6) {
                    88
                } else {
                    cfg.ipv6_pools
                        .iter()
                        .filter_map(|p| p.cidr.parse::<Ipv6Net>().ok())
                        .find(|n| n.contains(&v6))
                        .map(|n| n.prefix_len())
                        .unwrap_or(128)
                };
                IpNet::V6(
                    Ipv6Net::new(v6, prefix)
                        .map_err(|e| ControlError::BadRequest(format!("invalid IPv6: {e}")))?,
                )
            }
        }
    };

    if is_protected_ip(parsed.addr()) || is_protected_net(parsed.trunc()) {
        return Err(ControlError::BadRequest(format!(
            "IP {} (prefix {}) overlaps a protected or non-unicast range",
            parsed.addr(),
            parsed.trunc()
        )));
    }
    match parsed {
        IpNet::V4(v4) => {
            if v4.prefix_len() == 0 {
                return Err(ControlError::BadRequest("prefix /0 is not allowed".into()));
            }
            if v4.prefix_len() < 31 && (v4.addr() == v4.network() || v4.addr() == v4.broadcast()) {
                return Err(ControlError::BadRequest(format!(
                    "IP {} cannot be the network or broadcast address of {}",
                    v4.addr(),
                    v4.trunc()
                )));
            }
        }
        IpNet::V6(v6) => {
            if v6.prefix_len() == 0 {
                return Err(ControlError::BadRequest("prefix /0 is not allowed".into()));
            }
        }
    }
    Ok(parsed)
}

fn v4_usable_bounds(net: Ipv4Net) -> (Ipv4Addr, Ipv4Addr) {
    let min = u32::from(net.network()).saturating_add(1);
    let max = u32::from(net.broadcast()).saturating_sub(1);
    (Ipv4Addr::from(min), Ipv4Addr::from(max))
}

fn v6_usable_bounds(net: Ipv6Net) -> (Ipv6Addr, Ipv6Addr) {
    let min = u128::from(net.network()).saturating_add(1);
    let max = u128::from(net.broadcast());
    (Ipv6Addr::from(min), Ipv6Addr::from(max))
}

/// If `ip` falls inside an enabled IPv4 pool's usable `[start, end]` range and is not protected,
/// returns that pool's prefix length.
pub(crate) fn match_ipv4_pool_prefix(cfg: &IpAssignmentConfig, ip: Ipv4Addr) -> Option<u8> {
    if is_protected_ip(IpAddr::V4(ip)) {
        return None;
    }
    let ip_u32 = u32::from(ip);
    for pool in &cfg.ipv4_pools {
        let Ok(net) = pool.cidr.parse::<Ipv4Net>() else {
            continue;
        };
        let trunc = net.trunc();
        let (min_host, max_host) = v4_usable_bounds(trunc);
        let start = u32::from(pool.start.unwrap_or(min_host)).max(u32::from(min_host));
        let end = u32::from(pool.end.unwrap_or(max_host)).min(u32::from(max_host));
        if start <= end && ip_u32 >= start && ip_u32 <= end {
            return Some(trunc.prefix_len());
        }
    }
    None
}

/// If `ip` falls inside an enabled custom IPv6 pool's usable `[start, end]` range and is not
/// protected, returns that pool's prefix length.
pub(crate) fn match_ipv6_pool_prefix(cfg: &IpAssignmentConfig, ip: Ipv6Addr) -> Option<u8> {
    if is_protected_ip(IpAddr::V6(ip)) {
        return None;
    }
    let ip_u128 = u128::from(ip);
    for pool in &cfg.ipv6_pools {
        let Ok(net) = pool.cidr.parse::<Ipv6Net>() else {
            continue;
        };
        let trunc = net.trunc();
        let (min_host, max_host) = v6_usable_bounds(trunc);
        let start = u128::from(pool.start.unwrap_or(min_host)).max(u128::from(min_host));
        let end = u128::from(pool.end.unwrap_or(max_host)).min(u128::from(max_host));
        if start <= end && ip_u128 >= start && ip_u128 <= end {
            return Some(trunc.prefix_len());
        }
    }
    None
}

/// Randomly allocate one unused IPv4 from `cfg.ipv4_pools` (ZeroTier-style random allocation).
pub fn allocate_random_v4(
    cfg: &IpAssignmentConfig,
    unavailable: &HashSet<IpAddr>,
) -> Option<IpNet> {
    if !cfg.ipv4_auto_assign || cfg.ipv4_pools.is_empty() {
        return None;
    }
    let mut rng = rand::rng();
    let mut pools: Vec<_> = cfg.ipv4_pools.iter().collect();
    pools.shuffle(&mut rng);
    for pool in pools {
        let Ok(net) = pool.cidr.parse::<Ipv4Net>() else {
            continue;
        };
        let trunc = net.trunc();
        let (min_host, max_host) = v4_usable_bounds(trunc);
        let start = u32::from(pool.start.unwrap_or(min_host)).max(u32::from(min_host));
        let end = u32::from(pool.end.unwrap_or(max_host)).min(u32::from(max_host));
        if start > end {
            continue;
        }
        let span = u64::from(end - start) + 1;
        // Phase 1: random probing
        for _ in 0..64 {
            let offset = rng.random_range(0..span) as u32;
            let cand = Ipv4Addr::from(start + offset);
            if !unavailable.contains(&IpAddr::V4(cand)) && !is_protected_ip(IpAddr::V4(cand)) {
                return Ipv4Net::new(cand, trunc.prefix_len()).ok().map(IpNet::V4);
            }
        }
        // Phase 2: fallback linear scan from a random starting offset (handles dense pools)
        let max_steps = span.min((unavailable.len() as u64).saturating_add(64));
        let first = rng.random_range(0..span) as u32;
        for step in 0..max_steps {
            let offset = ((u64::from(first) + step) % span) as u32;
            let cand = Ipv4Addr::from(start + offset);
            if !unavailable.contains(&IpAddr::V4(cand)) && !is_protected_ip(IpAddr::V4(cand)) {
                return Ipv4Net::new(cand, trunc.prefix_len()).ok().map(IpNet::V4);
            }
        }
    }
    None
}

/// Randomly allocate one unused IPv6 from `cfg.ipv6_pools`.
pub fn allocate_random_v6(
    cfg: &IpAssignmentConfig,
    unavailable: &HashSet<IpAddr>,
) -> Option<IpNet> {
    if !cfg.ipv6_auto_assign || cfg.ipv6_pools.is_empty() {
        return None;
    }
    let mut rng = rand::rng();
    let mut pools: Vec<_> = cfg.ipv6_pools.iter().collect();
    pools.shuffle(&mut rng);
    for pool in pools {
        let Ok(net) = pool.cidr.parse::<Ipv6Net>() else {
            continue;
        };
        let trunc = net.trunc();
        let (min_host, max_host) = v6_usable_bounds(trunc);
        let start = u128::from(pool.start.unwrap_or(min_host)).max(u128::from(min_host));
        let end = u128::from(pool.end.unwrap_or(max_host)).min(u128::from(max_host));
        if start > end {
            continue;
        }
        for _ in 0..128 {
            let cand_u128 = rng.random_range(start..=end);
            let cand = Ipv6Addr::from(cand_u128);
            if !unavailable.contains(&IpAddr::V6(cand)) && !is_protected_ip(IpAddr::V6(cand)) {
                return Ipv6Net::new(cand, trunc.prefix_len()).ok().map(IpNet::V6);
            }
        }
        // Phase 2: deterministic fallback linear scan guaranteed to find a free address if any exists
        // in O(min(span, |unavailable| + 1)) steps regardless of pool size.
        let span = end.saturating_sub(start).saturating_add(1);
        let max_steps = span.min((unavailable.len() as u128).saturating_add(64));
        let first = rng.random_range(0..span);
        for step in 0..max_steps {
            let offset = (first + step) % span;
            let cand = Ipv6Addr::from(start + offset);
            if !unavailable.contains(&IpAddr::V6(cand)) && !is_protected_ip(IpAddr::V6(cand)) {
                return Ipv6Net::new(cand, trunc.prefix_len()).ok().map(IpNet::V6);
            }
        }
    }
    None
}

/// Auto-allocate all enabled IP families (IPv4 pool, IPv6 RFC4193, IPv6 custom pool)
/// for a member, skipping any family already present in `existing_member_ips`.
pub fn auto_allocate_for_member(
    network_uuid: &[u8; 16],
    node_id: &NodeId,
    cfg: &IpAssignmentConfig,
    unavailable: &HashSet<IpAddr>,
    existing_member_ips: &[IpNet],
) -> Result<Vec<IpNet>, ControlError> {
    let mut allocated = Vec::new();
    let mut blocked = unavailable.clone();

    let has_v4 = existing_member_ips
        .iter()
        .any(|n| matches!(n, IpNet::V4(_)));
    if !has_v4 && cfg.ipv4_auto_assign && !cfg.ipv4_pools.is_empty() {
        let ip = allocate_random_v4(cfg, &blocked)
            .ok_or_else(|| ControlError::IpPoolExhausted(hex::encode(network_uuid)))?;
        blocked.insert(ip.addr());
        allocated.push(ip);
    }

    if cfg.ipv6_rfc4193 {
        let rfc = IpNet::V6(rfc4193_address(network_uuid, node_id));
        let already_has_rfc = existing_member_ips.iter().any(|n| n.addr() == rfc.addr());
        if !already_has_rfc {
            if blocked.contains(&rfc.addr()) {
                return Err(ControlError::Conflict(format!(
                    "RFC4193 address {} is already allocated or in revocation cooldown",
                    rfc.addr()
                )));
            }
            blocked.insert(rfc.addr());
            allocated.push(rfc);
        }
    }

    let has_pool_v6 = existing_member_ips.iter().any(|n| {
        if let IpNet::V6(v6) = n {
            cfg.ipv6_pools.iter().any(|p| {
                p.cidr
                    .parse::<Ipv6Net>()
                    .is_ok_and(|pn| pn.contains(&v6.addr()))
            })
        } else {
            false
        }
    });
    if !has_pool_v6 && cfg.ipv6_auto_assign && !cfg.ipv6_pools.is_empty() {
        let ip = allocate_random_v6(cfg, &blocked)
            .ok_or_else(|| ControlError::IpPoolExhausted(hex::encode(network_uuid)))?;
        blocked.insert(ip.addr());
        allocated.push(ip);
    }

    Ok(allocated)
}
