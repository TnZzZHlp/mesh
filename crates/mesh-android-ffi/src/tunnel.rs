use crate::{
    MeshError,
    dns::{DNS_IP, LocalDns},
    runtime, validate_paths,
};
use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_node::{InjectedInterfaces, NodeConfig, NodePlatform, NodeRuntimeHandle, PowerMode};
use mesh_protocol::{DeviceIdentity, NetworkId, NodeId};
use mesh_tun::{MeshTun, TunConfig};
use std::{
    collections::BTreeSet,
    os::fd::{FromRawFd, IntoRawFd, OwnedFd},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[derive(Clone, uniffi::Record)]
pub struct AndroidConfig {
    pub identity_path: String,
    pub state_path: String,
    pub allow_relay: bool,
    pub dns_enabled: bool,
    pub upstreams: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub exit_node_id: Option<String>,
    pub exit_bypass_cidrs: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct ParsedBypassList {
    pub cidrs: Vec<String>,
    pub ipv4_count: u32,
    pub ipv6_count: u32,
    pub ipv6_skipped: u32,
    pub invalid_count: u32,
}
#[derive(uniffi::Record)]
pub struct AndroidVpnRoutePlan {
    pub add_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub effective_bypass_cidrs: Vec<String>,
    pub effective_bypass_count: u32,
    pub dropped_bypass_count: u32,
}
fn strings<T: ToString>(n: &[T]) -> Vec<String> {
    n.iter().map(ToString::to_string).collect()
}
fn strict(v: &[String]) -> Result<Vec<IpNet>> {
    let r = mesh_tun::parse_bypass_text(&v.join("\n"));
    ensure!(
        r.invalid_lines.is_empty(),
        "请输入有效的 IPv4 或 IPv6 地址/CIDR"
    );
    let mut out = Vec::with_capacity(r.ipv4_nets.len() + r.ipv6_nets.len());
    out.extend(r.ipv4_nets.into_iter().map(IpNet::V4));
    out.extend(r.ipv6_nets.into_iter().map(IpNet::V6));
    Ok(out)
}
fn split_ip_nets(nets: Vec<IpNet>) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for n in nets {
        match n {
            IpNet::V4(a) => v4.push(a),
            IpNet::V6(b) => v6.push(b),
        }
    }
    (v4, v6)
}
#[uniffi::export]
pub fn parse_bypass_list_text(text: String) -> ParsedBypassList {
    let r = mesh_tun::parse_bypass_text(&text);
    let mut cidrs = strings(&r.ipv4_nets);
    cidrs.extend(strings(&r.ipv6_nets));
    ParsedBypassList {
        cidrs,
        ipv4_count: r.ipv4_nets.len() as _,
        ipv6_count: r.ipv6_nets.len() as _,
        ipv6_skipped: r.ipv6_skipped as _,
        invalid_count: r.invalid_lines.len() as _,
    }
}
#[uniffi::export]
pub fn normalize_bypass_cidrs(values: Vec<String>) -> Result<Vec<String>, MeshError> {
    Ok(strings(&strict(&values)?))
}
#[uniffi::export]
pub fn private_bypass_cidrs() -> Vec<String> {
    mesh_tun::PRIVATE_BYPASS_CIDRS
        .into_iter()
        .chain(mesh_tun::PRIVATE_BYPASS_CIDRS_V6)
        .map(String::from)
        .collect()
}

/// Android ConnectivityService dispatches LinkProperties via oneway Binder (508 KB cap).
/// Each RouteInfo takes ~142 bytes in a Parcel, so capping total VPN routes at 2400 keeps
/// LinkProperties around ~340 KB with comfortable headroom against TransactionTooLargeException.
pub const MAX_ANDROID_VPN_ROUTES: usize = 2400;

const COMPACT_INF: u32 = 1 << 28;

#[derive(Default)]
struct CompactNode {
    child: [u32; 2],
    excluded: bool,
    cost: [u32; 2],
    flip: [bool; 2],
}

fn contains_loopback(ip: u32, depth: u8) -> bool {
    if depth == 0 {
        true
    } else if depth <= 8 {
        let shift = 32 - depth;
        (ip >> shift) == ((127u32 << 24) >> shift)
    } else {
        (ip >> 24) == 127
    }
}

/// Minimum longest-prefix table for disjoint IPv4 exclusions under a fixed `0.0.0.0/0` VPN route,
/// with local DP constraint that no excluded or restored prefix ever covers/emits `127.0.0.0/8`.
fn compact_v4_exclusions(excludes: &[Ipv4Net], emit_routes: bool) -> (usize, Vec<Ipv4Net>, Vec<Ipv4Net>) {
    let default_v4 = Ipv4Net::default();
    if excludes.is_empty() {
        return (1, if emit_routes { vec![default_v4] } else { vec![] }, vec![]);
    }
    let mut nodes = Vec::with_capacity(excludes.len() * 4 + 1);
    nodes.push(CompactNode::default());
    for net in excludes {
        let prefix = net.prefix_len();
        if prefix == 0 {
            continue;
        }
        let ip = u32::from(net.network());
        let mut cur = 0usize;
        for bit in (32 - prefix..32).rev() {
            let k = ((ip >> bit) & 1) as usize;
            let next = nodes[cur].child[k] as usize;
            if next == 0 {
                let id = nodes.len() as u32;
                nodes.push(CompactNode::default());
                nodes[cur].child[k] = id;
                cur = id as usize;
            } else {
                cur = next;
            }
        }
        nodes[cur].excluded = true;
    }

    fn solve(nodes: &mut [CompactNode], idx: usize, ip: u32, depth: u8) {
        let c0 = nodes[idx].child[0] as usize;
        let c1 = nodes[idx].child[1] as usize;
        if c0 != 0 {
            solve(nodes, c0, ip, depth + 1);
        }
        if c1 != 0 {
            solve(nodes, c1, ip | (1u32 << (31 - depth)), depth + 1);
        }
        if nodes[idx].excluded {
            nodes[idx].cost = [1, 0];
            return;
        }
        let mut cost = [0u32; 2];
        for (side, child_idx) in [(0u32, c0), (1u32, c1)] {
            if child_idx != 0 {
                cost[0] = cost[0].saturating_add(nodes[child_idx].cost[0]).min(COMPACT_INF);
                cost[1] = cost[1].saturating_add(nodes[child_idx].cost[1]).min(COMPACT_INF);
            } else {
                // Missing subtree inherits VPN (state 0). Under inherited=1 it must emit a
                // restoring VPN route; forbid emitting anything under 127.0.0.0/8.
                let child_ip = ip | (side << (31 - depth));
                let child_depth = depth + 1;
                let restore_cost = if contains_loopback(child_ip, child_depth) {
                    COMPACT_INF
                } else {
                    1
                };
                cost[1] = cost[1].saturating_add(restore_cost).min(COMPACT_INF);
            }
        }
        let mut flip = [false; 2];
        // Never flip into state 1 (exclude) on any prefix covering 127.0.0.0/8.
        if depth > 0 && !contains_loopback(ip, depth) && cost[0] > 1u32.saturating_add(cost[1]) {
            cost[0] = 1 + cost[1];
            flip[0] = true;
        }
        if depth > 0 && cost[1] > 1u32.saturating_add(cost[0]) {
            cost[1] = 1 + cost[0];
            flip[1] = true;
        }
        nodes[idx].cost = cost;
        nodes[idx].flip = flip;
    }

    solve(&mut nodes, 0, 0, 0);
    let total = 1 + nodes[0].cost[0] as usize;
    if !emit_routes {
        return (total, vec![], vec![]);
    }

    let mut add = vec![default_v4];
    let mut exc = Vec::new();
    fn emit(
        nodes: &[CompactNode],
        idx: usize,
        ip: u32,
        depth: u8,
        inherited: usize,
        add: &mut Vec<Ipv4Net>,
        exc: &mut Vec<Ipv4Net>,
    ) {
        let node = &nodes[idx];
        let state = if node.excluded {
            1
        } else if depth > 0 && node.flip[inherited] {
            1 - inherited
        } else {
            inherited
        };
        if state != inherited {
            let net = Ipv4Net::new(ip.into(), depth).expect("valid trie prefix");
            if state == 0 {
                add.push(net);
            } else {
                exc.push(net);
            }
        }
        if node.excluded {
            return;
        }
        for (side, child_idx) in [(0u32, node.child[0] as usize), (1u32, node.child[1] as usize)] {
            let child_ip = ip | (side << (31 - depth));
            let child_depth = depth + 1;
            if child_idx != 0 {
                emit(nodes, child_idx, child_ip, child_depth, state, add, exc);
            } else if state == 1 {
                add.push(Ipv4Net::new(child_ip.into(), child_depth).expect("valid restore prefix"));
            }
        }
    }

    emit(&nodes, 0, 0, 0, 0, &mut add, &mut exc);
    (add.len() + exc.len(), add, exc)
}

fn contains_loopback_v6(ip: u128, depth: u8) -> bool {
    if depth == 0 {
        true
    } else if depth == 128 {
        ip == 1u128
    } else {
        let shift = 128 - depth;
        (ip >> shift) == (1u128 >> shift)
    }
}

/// Minimum longest-prefix table for disjoint IPv6 exclusions under a fixed `::/0` VPN route,
/// with local DP constraint that no excluded or restored prefix ever covers/emits `::1/128`.
fn compact_v6_exclusions(
    excludes: &[Ipv6Net],
    emit_routes: bool,
) -> (usize, Vec<Ipv6Net>, Vec<Ipv6Net>) {
    let default_v6 = Ipv6Net::default();
    if excludes.is_empty() {
        return (
            1,
            if emit_routes {
                vec![default_v6]
            } else {
                vec![]
            },
            vec![],
        );
    }
    let mut nodes = Vec::with_capacity(excludes.len().saturating_mul(8) + 1);
    nodes.push(CompactNode::default());
    for net in excludes {
        let prefix = net.prefix_len();
        if prefix == 0 {
            continue;
        }
        let ip = u128::from(net.network());
        let mut cur = 0usize;
        for bit in (128 - prefix..128).rev() {
            let k = ((ip >> bit) & 1) as usize;
            let next = nodes[cur].child[k] as usize;
            if next == 0 {
                let id = nodes.len() as u32;
                nodes.push(CompactNode::default());
                nodes[cur].child[k] = id;
                cur = id as usize;
            } else {
                cur = next;
            }
        }
        nodes[cur].excluded = true;
    }

    fn solve(nodes: &mut [CompactNode], idx: usize, ip: u128, depth: u8) {
        let c0 = nodes[idx].child[0] as usize;
        let c1 = nodes[idx].child[1] as usize;
        if c0 != 0 {
            solve(nodes, c0, ip, depth + 1);
        }
        if c1 != 0 {
            solve(nodes, c1, ip | (1u128 << (127 - depth)), depth + 1);
        }
        if nodes[idx].excluded {
            nodes[idx].cost = [1, 0];
            return;
        }
        let mut cost = [0u32; 2];
        for (side, child_idx) in [(0u128, c0), (1u128, c1)] {
            if child_idx != 0 {
                cost[0] = cost[0]
                    .saturating_add(nodes[child_idx].cost[0])
                    .min(COMPACT_INF);
                cost[1] = cost[1]
                    .saturating_add(nodes[child_idx].cost[1])
                    .min(COMPACT_INF);
            } else {
                let child_ip = ip | (side << (127 - depth));
                let child_depth = depth + 1;
                let restore_cost = if contains_loopback_v6(child_ip, child_depth) {
                    COMPACT_INF
                } else {
                    1
                };
                cost[1] = cost[1].saturating_add(restore_cost).min(COMPACT_INF);
            }
        }
        let mut flip = [false; 2];
        if depth > 0
            && !contains_loopback_v6(ip, depth)
            && cost[0] > 1u32.saturating_add(cost[1])
        {
            cost[0] = 1 + cost[1];
            flip[0] = true;
        }
        if depth > 0 && cost[1] > 1u32.saturating_add(cost[0]) {
            cost[1] = 1 + cost[0];
            flip[1] = true;
        }
        nodes[idx].cost = cost;
        nodes[idx].flip = flip;
    }

    solve(&mut nodes, 0, 0, 0);
    let total = 1 + nodes[0].cost[0] as usize;
    if !emit_routes {
        return (total, vec![], vec![]);
    }

    let mut add = vec![default_v6];
    let mut exc = Vec::new();
    fn emit(
        nodes: &[CompactNode],
        idx: usize,
        ip: u128,
        depth: u8,
        inherited: usize,
        add: &mut Vec<Ipv6Net>,
        exc: &mut Vec<Ipv6Net>,
    ) {
        let node = &nodes[idx];
        let state = if node.excluded {
            1
        } else if depth > 0 && node.flip[inherited] {
            1 - inherited
        } else {
            inherited
        };
        if state != inherited {
            let net = Ipv6Net::new(ip.into(), depth).expect("valid v6 trie prefix");
            if state == 0 {
                add.push(net);
            } else {
                exc.push(net);
            }
        }
        if node.excluded {
            return;
        }
        for (side, child_idx) in [(0u128, node.child[0] as usize), (1u128, node.child[1] as usize)]
        {
            let child_ip = ip | (side << (127 - depth));
            let child_depth = depth + 1;
            if child_idx != 0 {
                emit(nodes, child_idx, child_ip, child_depth, state, add, exc);
            } else if state == 1 {
                add.push(
                    Ipv6Net::new(child_ip.into(), child_depth).expect("valid v6 restore prefix"),
                );
            }
        }
    }

    emit(&nodes, 0, 0, 0, 0, &mut add, &mut exc);
    (add.len() + exc.len(), add, exc)
}

fn fit_family_budget<N, FCost, FCombine, FKey>(
    pinned: &[N],
    mut optional: Vec<N>,
    budget: usize,
    route_cost: FCost,
    combine: FCombine,
    sort_key: FKey,
    prefix_len: impl Fn(&N) -> u8,
) -> Result<(Vec<N>, u32, usize), MeshError>
where
    N: Copy,
    FCost: Fn(&[N]) -> usize,
    FCombine: Fn(&[N]) -> Vec<N>,
    FKey: Fn(&N) -> (u8, u128),
{
    let all_nets = combine(&optional);
    let full_cost = route_cost(&all_nets);
    if full_cost <= budget {
        return Ok((all_nets, 0, full_cost));
    }
    optional.sort_unstable_by_key(sort_key);
    let mut bucket_ends = Vec::with_capacity(130);
    bucket_ends.push(0usize);
    for i in 0..optional.len() {
        if i + 1 == optional.len() || prefix_len(&optional[i]) != prefix_len(&optional[i + 1]) {
            bucket_ends.push(i + 1);
        }
    }
    let mut best_k: Option<usize> = None;
    for w in bucket_ends.windows(2).rev() {
        let (start, end) = (w[0], w[1]);
        if end < optional.len() && route_cost(&combine(&optional[..end])) <= budget {
            best_k = Some(end);
            break;
        }
        let span = end - start;
        if span <= 64 {
            for k in (start + 1..end).rev() {
                if route_cost(&combine(&optional[..k])) <= budget {
                    best_k = Some(k);
                    break;
                }
            }
            if best_k.is_some() {
                break;
            }
        } else if route_cost(&combine(&optional[..start])) <= budget {
            let mut lo = start;
            let mut hi = end - 1;
            while lo < hi {
                let mid = (lo + hi).div_ceil(2);
                if route_cost(&combine(&optional[..mid])) <= budget {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            best_k = Some(lo);
            break;
        }
    }
    if best_k.is_none() && route_cost(pinned) <= budget {
        best_k = Some(0);
    }
    if best_k.is_none() {
        'fallback: for w in bucket_ends.windows(2) {
            let (start, end) = (w[0], w[1]);
            if end - start <= 64 {
                continue;
            }
            for k in start + 1..end {
                if route_cost(&combine(&optional[..k])) <= budget {
                    let mut lo = k;
                    let mut hi = end - 1;
                    while lo < hi {
                        let mid = (lo + hi).div_ceil(2);
                        if route_cost(&combine(&optional[..mid])) <= budget {
                            lo = mid;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    best_k = Some(lo);
                    break 'fallback;
                }
            }
        }
    }
    let Some(chosen_k) = best_k else {
        let pinned_cost = route_cost(pinned);
        return Err(anyhow::anyhow!(
            "必须保留的手动/私有直连规则产生 {} 条路由，超过 Android 安全上限 {}，请精简手动规则",
            pinned_cost,
            budget
        )
        .into());
    };
    let dropped = (optional.len() - chosen_k) as u32;
    let chosen = combine(&optional[..chosen_k]);
    let cost = route_cost(&chosen);
    Ok((chosen, dropped, cost))
}

#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn compute_android_exit_routes(
    overlay_cidrs: Vec<String>,
    approved_subnets: Vec<String>,
    dns_ips: Vec<String>,
    bypass_private: bool,
    pinned_bypass_cidrs: Vec<String>,
    optional_bypass_cidrs: Vec<String>,
    supports_exclude_route: bool,
    has_ipv6: bool,
) -> Result<AndroidVpnRoutePlan, MeshError> {
    let mut protected_v4_raw = Vec::new();
    let mut protected_v6_raw = Vec::new();
    let mut passthrough_v6 = Vec::new();
    for cidr in approved_subnets.into_iter().chain(overlay_cidrs) {
        match cidr.trim().parse::<IpNet>() {
            Ok(IpNet::V4(v4)) => protected_v4_raw.push(v4.trunc()),
            Ok(IpNet::V6(v6)) => {
                protected_v6_raw.push(v6.trunc());
                passthrough_v6.push(v6.trunc().to_string());
            }
            Err(_) if !cidr.trim().is_empty() => {
                return Err(anyhow::anyhow!("无效的子网路由：{cidr}").into());
            }
            Err(_) => {}
        }
    }
    let (dns_v4, dns_v6) = split_ip_nets(strict(&dns_ips)?);
    protected_v4_raw.extend(dns_v4);
    protected_v6_raw.extend(dns_v6);

    let (pinned_raw_v4, pinned_raw_v6) = split_ip_nets(strict(&pinned_bypass_cidrs)?);
    let (optional_raw_v4, optional_raw_v6) = split_ip_nets(strict(&optional_bypass_cidrs)?);

    let loopback_v4: Ipv4Net = "127.0.0.0/8".parse().unwrap();
    let protected_v4 = mesh_tun::subtract_ipv4_nets(&protected_v4_raw, &[loopback_v4]);
    let pinned_v4 = mesh_tun::subtract_ipv4_nets(
        &mesh_tun::compute_effective_bypass(&pinned_raw_v4, bypass_private, &protected_v4),
        &[loopback_v4],
    );
    let mut optional_v4 = mesh_tun::subtract_ipv4_nets(
        &mesh_tun::compute_effective_bypass(&optional_raw_v4, false, &protected_v4),
        &[loopback_v4],
    );
    let pinned_v4_set = mesh_tun::Ipv4RangeSet::new(&pinned_v4);
    optional_v4.retain(|net| {
        !(pinned_v4_set.contains(net.network())
            && pinned_v4_set.contains(net.broadcast())
            && mesh_tun::subtract_ipv4_nets(&[*net], &pinned_v4).is_empty())
    });

    let route_cost_v4 = |nets: &[Ipv4Net]| -> usize {
        if supports_exclude_route {
            compact_v4_exclusions(nets, false).0
        } else {
            let mut without_loopback = nets.to_vec();
            without_loopback.push(loopback_v4);
            mesh_tun::compute_exit_complement(&without_loopback, &protected_v4).len()
        }
    };
    let combine_v4 = |opt_slice: &[Ipv4Net]| -> Vec<Ipv4Net> {
        if opt_slice.is_empty() {
            return pinned_v4.clone();
        }
        let mut merged = Vec::with_capacity(pinned_v4.len() + opt_slice.len());
        merged.extend_from_slice(&pinned_v4);
        merged.extend_from_slice(opt_slice);
        mesh_tun::collapse_ipv4_nets(&merged)
    };

    if !has_ipv6 {
        passthrough_v6.sort();
        passthrough_v6.dedup();
        if passthrough_v6.len() >= MAX_ANDROID_VPN_ROUTES {
            return Err(anyhow::anyhow!(
                "IPv6 路由数量（{}）已超过 Android 系统安全上限（{}）",
                passthrough_v6.len(),
                MAX_ANDROID_VPN_ROUTES
            )
            .into());
        }
        let v4_budget = MAX_ANDROID_VPN_ROUTES - passthrough_v6.len();
        let (effective_v4, dropped_v4, _) = fit_family_budget(
            &pinned_v4,
            optional_v4,
            v4_budget,
            route_cost_v4,
            combine_v4,
            |n| (n.prefix_len(), u128::from(u32::from(n.network()))),
            Ipv4Net::prefix_len,
        )?;
        let (mut add_routes, exclude_routes) = if supports_exclude_route {
            let (_, add, exc) = compact_v4_exclusions(&effective_v4, true);
            (strings(&add), strings(&exc))
        } else {
            let mut without_loopback = effective_v4.clone();
            without_loopback.push(loopback_v4);
            let add = mesh_tun::compute_exit_complement(&without_loopback, &protected_v4);
            (strings(&add), vec![])
        };
        add_routes.extend(passthrough_v6);
        debug_assert!(add_routes.len() + exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);

        let effective_bypass_cidrs = strings(&effective_v4);
        let effective_bypass_count = effective_bypass_cidrs.len() as u32;
        return Ok(AndroidVpnRoutePlan {
            add_routes,
            exclude_routes,
            effective_bypass_cidrs,
            effective_bypass_count,
            dropped_bypass_count: dropped_v4,
        });
    }

    let loopback_v6: Ipv6Net = "::1/128".parse().unwrap();
    let protected_v6 = mesh_tun::subtract_ipv6_nets(&protected_v6_raw, &[loopback_v6]);
    let pinned_v6 = mesh_tun::subtract_ipv6_nets(
        &mesh_tun::compute_effective_bypass_v6(&pinned_raw_v6, bypass_private, &protected_v6),
        &[loopback_v6],
    );
    let mut optional_v6 = mesh_tun::subtract_ipv6_nets(
        &mesh_tun::compute_effective_bypass_v6(&optional_raw_v6, false, &protected_v6),
        &[loopback_v6],
    );
    let pinned_v6_set = mesh_tun::Ipv6RangeSet::new(&pinned_v6);
    optional_v6.retain(|net| {
        !(pinned_v6_set.contains(net.network())
            && pinned_v6_set.contains(net.broadcast())
            && mesh_tun::subtract_ipv6_nets(&[*net], &pinned_v6).is_empty())
    });

    let route_cost_v6 = |nets: &[Ipv6Net]| -> usize {
        if supports_exclude_route {
            compact_v6_exclusions(nets, false).0
        } else {
            let mut without_loopback = nets.to_vec();
            without_loopback.push(loopback_v6);
            mesh_tun::compute_exit_complement_v6(&without_loopback, &protected_v6).len()
        }
    };
    let combine_v6 = |opt_slice: &[Ipv6Net]| -> Vec<Ipv6Net> {
        if opt_slice.is_empty() {
            return pinned_v6.clone();
        }
        let mut merged = Vec::with_capacity(pinned_v6.len() + opt_slice.len());
        merged.extend_from_slice(&pinned_v6);
        merged.extend_from_slice(opt_slice);
        mesh_tun::collapse_ipv6_nets(&merged)
    };

    let full_v4 = combine_v4(&optional_v4);
    let full_v6 = combine_v6(&optional_v6);
    let full_cost_v4 = route_cost_v4(&full_v4);
    let full_cost_v6 = route_cost_v6(&full_v6);

    let (effective_v4, dropped_v4, effective_v6, dropped_v6) =
        if full_cost_v4 + full_cost_v6 <= MAX_ANDROID_VPN_ROUTES {
            (full_v4, 0u32, full_v6, 0u32)
        } else {
            let pinned_cost_v4 = route_cost_v4(&pinned_v4);
            let pinned_cost_v6 = route_cost_v6(&pinned_v6);
            let target_v6_budget = if full_cost_v6 <= MAX_ANDROID_VPN_ROUTES / 3
                && full_cost_v6 + pinned_cost_v4 <= MAX_ANDROID_VPN_ROUTES
            {
                full_cost_v6
            } else {
                let max_for_v6 = MAX_ANDROID_VPN_ROUTES.saturating_sub(pinned_cost_v4);
                let fair_v6 = pinned_cost_v6
                    .saturating_add(
                        MAX_ANDROID_VPN_ROUTES
                            .saturating_sub(pinned_cost_v4.saturating_add(pinned_cost_v6))
                            / 2,
                    );
                fair_v6.min(max_for_v6).min(full_cost_v6)
            };
            let (eff_v6, drop_v6, used_v6) = fit_family_budget(
                &pinned_v6,
                optional_v6,
                target_v6_budget,
                route_cost_v6,
                combine_v6,
                |n| (n.prefix_len(), u128::from(n.network())),
                Ipv6Net::prefix_len,
            )?;
            let v4_budget = MAX_ANDROID_VPN_ROUTES.saturating_sub(used_v6);
            let (eff_v4, drop_v4, _) = fit_family_budget(
                &pinned_v4,
                optional_v4,
                v4_budget,
                route_cost_v4,
                combine_v4,
                |n| (n.prefix_len(), u128::from(u32::from(n.network()))),
                Ipv4Net::prefix_len,
            )?;
            (eff_v4, drop_v4, eff_v6, drop_v6)
        };

    let (mut add_routes, mut exclude_routes) = if supports_exclude_route {
        let (_, add4, exc4) = compact_v4_exclusions(&effective_v4, true);
        let (_, add6, exc6) = compact_v6_exclusions(&effective_v6, true);
        let mut add = strings(&add4);
        add.extend(strings(&add6));
        let mut exc = strings(&exc4);
        exc.extend(strings(&exc6));
        (add, exc)
    } else {
        let mut v4_wo_lo = effective_v4.clone();
        v4_wo_lo.push(loopback_v4);
        let mut v6_wo_lo = effective_v6.clone();
        v6_wo_lo.push(loopback_v6);
        let mut add = strings(&mesh_tun::compute_exit_complement(&v4_wo_lo, &protected_v4));
        add.extend(strings(&mesh_tun::compute_exit_complement_v6(
            &v6_wo_lo,
            &protected_v6,
        )));
        (add, vec![])
    };
    add_routes.shrink_to_fit();
    exclude_routes.shrink_to_fit();
    debug_assert!(add_routes.len() + exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);

    let mut effective_bypass_cidrs = strings(&effective_v4);
    effective_bypass_cidrs.extend(strings(&effective_v6));
    let effective_bypass_count = effective_bypass_cidrs.len() as u32;
    Ok(AndroidVpnRoutePlan {
        add_routes,
        exclude_routes,
        effective_bypass_cidrs,
        effective_bypass_count,
        dropped_bypass_count: dropped_v4 + dropped_v6,
    })
}
fn parse_exit_node(value: Option<&str>) -> Result<Option<NodeId>> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let node_id: NodeId = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("无效的出口节点 Node ID：{raw}"))?;
    Ok(Some(node_id))
}

fn parse_exclusions(values: &[String]) -> Result<Vec<IpNet>> {
    let mut networks = BTreeSet::new();
    for value in values {
        let net = value
            .parse::<IpNet>()
            .map_err(|_| anyhow::anyhow!("无效的路径网段：{value}"))?;
        networks.insert(net.trunc());
    }
    Ok(networks.into_iter().collect())
}

#[uniffi::export]
pub fn normalize_excluded_cidrs(values: Vec<String>) -> Result<Vec<String>, MeshError> {
    Ok(parse_exclusions(&values)?
        .into_iter()
        .map(|net| net.to_string())
        .collect())
}

impl AndroidConfig {
    fn node(&self) -> Result<NodeConfig> {
        validate_paths(&self.identity_path, &self.state_path)?;
        let exit_node = parse_exit_node(self.exit_node_id.as_deref())?;
        ensure!(
            !(self.dns_enabled && exit_node.is_some()),
            "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
        );
        Ok(NodeConfig {
            relay_up_mbps: None,
            relay_down_mbps: None,
            identity_path: self.identity_path.clone().into(),
            state_path: self.state_path.clone().into(),
            tun_name: "vpn".into(),
            allow_relay: self.allow_relay,
            quic_port: 0,
            tcp_port: 0,
            poll_secs: 5,
            advertise_ip: None,
            exclude_cidr: parse_exclusions(&self.excluded_cidrs)?,
            per_flow_fallback: false,
            skip_conflict_check: true,
            exit_node,
            exit_bypass: Default::default(),
            exit_bypass_cidrs: strict(&self.exit_bypass_cidrs)?,
        })
    }
}

#[derive(Clone, uniffi::Record)]
pub struct TunnelConfig {
    pub config: AndroidConfig,
    pub virtual_ip: String,
    pub prefix_len: u8,
    pub managed_ips: Vec<String>,
    pub mtu: u16,
    pub overlay_cidrs: Vec<String>,
    pub approved_subnets: Vec<String>,
    pub dns_ip: String,
}

#[uniffi::export]
pub fn prepare_tunnel(config: AndroidConfig) -> Result<TunnelConfig, MeshError> {
    LocalDns::new(config.dns_enabled, config.upstreams.clone())?;
    let prepared = runtime()?.block_on(mesh_node::prepare_node_tunnel(&config.node()?))?;
    Ok(TunnelConfig {
        config,
        virtual_ip: prepared.virtual_ip.to_string(),
        prefix_len: prepared.prefix_len,
        managed_ips: prepared
            .managed_ips
            .iter()
            .map(ToString::to_string)
            .collect(),
        mtu: prepared.mtu,
        overlay_cidrs: prepared
            .overlay_cidrs
            .iter()
            .map(|n| n.trunc().to_string())
            .collect(),
        approved_subnets: prepared
            .approved_subnets
            .iter()
            .map(ToString::to_string)
            .collect(),
        dns_ip: DNS_IP.to_string(),
    })
}

#[uniffi::export(callback_interface)]
pub trait AndroidPlatformCallback: Send + Sync {
    fn on_routes_changed(&self, subnets: Vec<String>);
    fn on_state_changed(&self, state: String, message: String);
}

enum Event {
    Routes,
    State(&'static str, String),
}

struct CallbackQueue {
    tx: mpsc::Sender<Event>,
    latest_routes: Arc<Mutex<Option<Vec<String>>>>,
}

impl CallbackQueue {
    fn send_routes(&self, routes: Vec<String>) {
        let mut guard = self
            .latest_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let was_empty = guard.is_none();
        *guard = Some(routes);
        drop(guard);
        if was_empty {
            let _ = self.tx.send(Event::Routes);
        }
    }

    fn send_state(&self, state: &'static str, message: String) {
        let _ = self.tx.send(Event::State(state, message));
    }
}

fn callbacks(callback: Box<dyn AndroidPlatformCallback>) -> Result<Arc<CallbackQueue>> {
    let (tx, rx) = mpsc::channel();
    let latest_routes: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
    let consumer_routes = latest_routes.clone();
    std::thread::Builder::new()
        .name("mesh-callback".into())
        .spawn(move || {
            for event in rx {
                match event {
                    Event::Routes => {
                        let next = consumer_routes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take();
                        if let Some(routes) = next {
                            callback.on_routes_changed(routes);
                        }
                    }
                    Event::State(state, message) => {
                        callback.on_state_changed(state.into(), message)
                    }
                }
            }
        })?;
    Ok(Arc::new(CallbackQueue { tx, latest_routes }))
}

fn take_fd(fd: i32) -> Result<OwnedFd> {
    ensure!(
        fd >= 0 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
        "invalid TUN fd"
    );
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open(fd: OwnedFd, cfg: &TunConfig) -> Result<MeshTun> {
    Ok(unsafe { MeshTun::from_raw_fd_ips(fd.into_raw_fd(), cfg.ips.clone(), cfg.mtu) }?)
}

#[derive(uniffi::Record)]
pub struct AvailableUpdate {
    pub version: String,
    pub notes: String,
}

#[derive(uniffi::Object)]
pub struct MeshAndroidHandle {
    node: NodeRuntimeHandle,
    identity: DeviceIdentity,
    state_path: PathBuf,
    tun: Arc<Mutex<TunConfig>>,
    live_config: Arc<Mutex<TunnelConfig>>,
    interfaces: Arc<InjectedInterfaces>,
    dns: Arc<LocalDns>,
    config_lock: Mutex<()>,
    stopped: Arc<AtomicBool>,
}

#[uniffi::export]
pub fn start_tunnel(
    tun_fd: Option<i32>,
    config: TunnelConfig,
    callback: Box<dyn AndroidPlatformCallback>,
) -> Result<Arc<MeshAndroidHandle>, MeshError> {
    let fd = tun_fd.map(take_fd).transpose()?;
    let args = config.config.node()?;
    let dns = Arc::new(LocalDns::new(
        config.config.dns_enabled,
        config.config.upstreams.clone(),
    )?);
    dns.set_mtu(config.mtu);
    let ips: Vec<IpNet> = if !config.managed_ips.is_empty() {
        config
            .managed_ips
            .iter()
            .map(|s| s.parse::<IpNet>().map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()?
    } else {
        let v4: std::net::Ipv4Addr = config.virtual_ip.parse().map_err(anyhow::Error::from)?;
        if v4.is_unspecified() || config.prefix_len == 0 {
            return Err(anyhow::anyhow!("tunnel has no valid managed IP configured").into());
        }
        vec![IpNet::V4(
            Ipv4Net::new(v4, config.prefix_len).map_err(anyhow::Error::from)?,
        )]
    };
    let tun = Arc::new(Mutex::new(TunConfig::with_ips("vpn", ips, config.mtu)));
    let live_config = Arc::new(Mutex::new(config));
    let expected = tun.lock().unwrap().clone();
    let interfaces = Arc::new(InjectedInterfaces::default());
    let events = callbacks(callback)?;
    let routes = events.clone();
    struct AndroidRouteReconciler {
        events: Arc<CallbackQueue>,
        tun: Arc<Mutex<TunConfig>>,
        live_config: Arc<Mutex<TunnelConfig>>,
        dns: Arc<LocalDns>,
    }
    impl mesh_node::RouteReconciler for AndroidRouteReconciler {
        fn reconcile(&self, _: Option<&MeshTun>, desired: &BTreeSet<IpNet>) -> Result<()> {
            let subnets: Vec<String> = desired.iter().map(ToString::to_string).collect();
            {
                let mut cfg = self.live_config.lock().unwrap_or_else(|e| e.into_inner());
                cfg.approved_subnets = subnets.clone();
            }
            self.events.send_routes(subnets);
            Ok(())
        }
        fn on_state_persisted(&self) {
            self.events.send_state("persisted", String::new());
        }
        fn on_local_config_changed(&self, ips: &[IpNet], overlay_cidrs: &[IpNet], mtu: u16) {
            self.dns.set_mtu(mtu);
            {
                let mut guard = self.tun.lock().unwrap_or_else(|e| e.into_inner());
                guard.ips = ips.to_vec();
                guard.mtu = mtu;
            }
            let changed = {
                let mut cfg = self.live_config.lock().unwrap_or_else(|e| e.into_inner());
                let primary_v4 = ips.iter().find_map(|n| match n {
                    IpNet::V4(v4) => Some(*v4),
                    IpNet::V6(_) => None,
                });
                let next_virtual_ip = primary_v4
                    .map(|n| n.addr())
                    .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)
                    .to_string();
                let next_prefix_len = primary_v4.map(|n| n.prefix_len()).unwrap_or(0);
                let next_managed_ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
                let next_overlay_cidrs: Vec<String> = overlay_cidrs
                    .iter()
                    .map(|n| n.trunc().to_string())
                    .collect();
                let diff = cfg.managed_ips != next_managed_ips
                    || cfg.mtu != mtu
                    || cfg.overlay_cidrs != next_overlay_cidrs;
                cfg.virtual_ip = next_virtual_ip;
                cfg.prefix_len = next_prefix_len;
                cfg.managed_ips = next_managed_ips;
                cfg.mtu = mtu;
                cfg.overlay_cidrs = next_overlay_cidrs;
                diff
            };
            if changed {
                let summary = ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                self.events.send_state(
                    "reconfigure",
                    format!("ips={summary};mtu={mtu}"),
                );
            }
        }
    }
    let platform = NodePlatform {
        interfaces: interfaces.clone(),
        interceptor: Some(dns.clone()),
        routes: Arc::new(AndroidRouteReconciler {
            events: routes,
            tun: tun.clone(),
            live_config: live_config.clone(),
            dns: dns.clone(),
        }),
        open_tun: Box::new(move |cfg| {
            // If policy drifted between prepareTunnel() and start_node(), discard the stale
            // prepared FD and start detached; start_node() immediately invokes
            // on_local_config_changed() which triggers Android to establish a fresh FD (M-02).
            if cfg.ips != expected.ips || cfg.mtu != expected.mtu {
                drop(fd);
                return Ok(None);
            }
            fd.map(|fd| open(fd, cfg)).transpose()
        }),
    };
    let rt = runtime()?;
    events.send_state("starting", String::new());
    let identity = DeviceIdentity::from_pkcs8_pem(
        &std::fs::read_to_string(&args.identity_path).context("read device identity")?,
    )
    .context("parse device identity")?;
    let state_path = args.state_path.clone();
    let node = match rt.block_on(mesh_node::start_node(args, platform)) {
        Ok(node) => node,
        Err(err) => {
            events.send_state("error", format!("{err:#}"));
            return Err(err.into());
        }
    };
    events.send_state("running", String::new());
    let stopped = Arc::new(AtomicBool::new(false));
    let handle = Arc::new(MeshAndroidHandle {
        node: node.clone(),
        identity,
        state_path,
        tun,
        live_config,
        interfaces,
        dns,
        config_lock: Mutex::new(()),
        stopped: stopped.clone(),
    });
    rt.spawn(async move {
        let result = node.wait().await;
        stopped.store(true, Ordering::Release);
        match result {
            Ok(()) => events.send_state("stopped", String::new()),
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.contains("node revoked from network") {
                    events.send_state("revoked", msg);
                } else {
                    events.send_state("error", msg);
                }
            }
        }
    });
    Ok(handle)
}

impl MeshAndroidHandle {
    fn active(&self) -> Result<()> {
        ensure!(!self.stopped.load(Ordering::Acquire), "node stopped");
        Ok(())
    }
}

#[uniffi::export]
impl MeshAndroidHandle {
    pub fn check_update_available(
        &self,
        current_version: String,
        target: String,
    ) -> Result<Option<AvailableUpdate>, MeshError> {
        self.active()?;
        let state = mesh_node::NodeNetworkState::load(&self.state_path)?;
        let network = NetworkId::decode(&state.network_id).context("decode network ID")?;
        let client = state.control_client()?;
        let Some(directive) = runtime()?
            .block_on(client.get_upgrade_directive(
                &network.key().uuid_hex(),
                &self.identity,
                &current_version,
                &target,
            ))
            .context("request upgrade directive")?
        else {
            return Ok(None);
        };
        let root = state
            .cached_snapshot
            .context("no trusted snapshot")?
            .delegation
            .root_pubkey;
        let manifest = directive
            .manifest
            .verify_root(root, network.root_fingerprint, 1)
            .context("verify upgrade manifest")?;
        Ok((manifest.version != current_version
            && manifest.artifacts.iter().any(|a| a.target == target))
        .then_some(AvailableUpdate {
            version: manifest.version,
            notes: manifest.notes,
        }))
    }

    pub fn current_tunnel_config(&self) -> Result<TunnelConfig, MeshError> {
        self.active()?;
        Ok(self
            .live_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone())
    }

    pub fn replace_tun_fd(&self, new_fd: i32) -> Result<(), MeshError> {
        let fd = take_fd(new_fd)?;
        self.active()?;
        let cfg = self.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(runtime()?.block_on(async { self.node.replace_tun(open(fd, &cfg)?).await })?)
    }

    pub fn detach_tun(&self) -> Result<(), MeshError> {
        self.active()?;
        Ok(runtime()?.block_on(self.node.detach_tun())?)
    }

    pub fn update_link_addresses(&self, ips: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let ips = ips
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, _>>()
            .map_err(anyhow::Error::from)?;
        self.interfaces.update(ips);
        Ok(())
    }

    pub fn notify_network_change(&self) -> Result<(), MeshError> {
        self.active()?;
        self.node.notify_network_change();
        Ok(())
    }

    pub fn set_power_mode(&self, idle: bool) -> Result<(), MeshError> {
        self.active()?;
        self.node.set_power_mode(if idle {
            PowerMode::Idle
        } else {
            PowerMode::Active
        });
        Ok(())
    }

    pub fn set_dns_config(&self, enabled: bool, upstreams: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        if enabled
            && runtime()?
                .block_on(self.node.configured_exit_node())
                .is_some()
        {
            return Err(anyhow::anyhow!(
                "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
            )
            .into());
        }
        Ok(self.dns.configure(enabled, upstreams)?)
    }

    pub fn set_exit_bypass_cidrs(&self, cidrs: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(runtime()?.block_on(self.node.set_exit_bypass_cidrs(strict(&cidrs)?))?)
    }
    pub fn set_exit_node(&self, node_id: Option<String>) -> Result<(), MeshError> {
        self.active()?;
        let parsed = parse_exit_node(node_id.as_deref())?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        if parsed.is_some() && self.dns.is_enabled() {
            return Err(anyhow::anyhow!(
                "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
            )
            .into());
        }
        Ok(runtime()?.block_on(self.node.set_exit_node(parsed))?)
    }

    pub fn get_diagnostics(&self) -> Result<String, MeshError> {
        self.active()?;
        Ok(runtime()?.block_on(async {
            let mut snapshot = self.node.snapshot().await;
            snapshot["topology"] = self.node.topology().await;
            snapshot.to_string()
        }))
    }

    pub fn shutdown(&self) -> Result<(), MeshError> {
        self.stopped.store(true, Ordering::Release);
        self.dns.configure(false, vec![])?;
        Ok(runtime()?.block_on(self.node.shutdown())?)
    }
}

impl Drop for MeshAndroidHandle {
    fn drop(&mut self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            let _ = self.dns.configure(false, vec![]);
            if let Ok(rt) = runtime() {
                let node = self.node.clone();
                rt.spawn(async move {
                    let _ = node.shutdown().await;
                });
            }
        }
    }
}
