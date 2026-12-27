use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_protocol::{NodeId, RouteRecord};

use crate::error::TunError;

/// Check whether `target_cidr` overlaps any existing local interface IPv4/IPv6 subnet
/// (ignoring loopback, link-local, and our own TUN interface name).
pub fn check_local_route_conflict(
    target_cidr: impl Into<IpNet>,
    own_iface_name: Option<&str>,
) -> Result<(), TunError> {
    let target_cidr = target_cidr.into().trunc();
    let ifaces = if_addrs::get_if_addrs()?;
    for iface in ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let Some(own) = own_iface_name
            && iface.name == own
        {
            continue;
        }
        match (target_cidr, &iface.addr) {
            (IpNet::V4(target_v4), if_addrs::IfAddr::V4(v4)) => {
                let prefix_len = mask_to_prefix_v4(v4.netmask);
                if let Ok(existing) = Ipv4Net::new(v4.ip, prefix_len) {
                    let existing_net = existing.trunc();
                    if networks_overlap(target_v4, existing_net) {
                        return Err(TunError::RouteConflict {
                            requested: target_v4.to_string(),
                            interface: iface.name,
                            existing: existing_net.to_string(),
                        });
                    }
                }
            }
            (IpNet::V6(target_v6), if_addrs::IfAddr::V6(v6)) => {
                // Ignore IPv6 link-local (fe80::/10)
                if (v6.ip.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
                let prefix_len = mask_to_prefix_v6(v6.netmask);
                if let Ok(existing) = Ipv6Net::new(v6.ip, prefix_len) {
                    let existing_net = existing.trunc();
                    if ip_networks_overlap(IpNet::V6(target_v6), IpNet::V6(existing_net)) {
                        return Err(TunError::RouteConflict {
                            requested: target_v6.to_string(),
                            interface: iface.name,
                            existing: existing_net.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate that approved subnet routes (IPv4 and IPv6) are permitted:
/// - No default route (`0.0.0.0/0` or `::/0`)
/// - No loopback, link-local, or multicast
/// - No overlap with any overlay network CIDR
/// - No overlap with another approved subnet route from a different gateway
pub fn validate_subnet_routes(
    overlay_cidrs: &[IpNet],
    routes: &[RouteRecord],
) -> Result<Vec<(IpNet, NodeId, bool)>, TunError> {
    let protected_v4: [Ipv4Net; 3] = [
        "127.0.0.0/8".parse().unwrap(),
        "169.254.0.0/16".parse().unwrap(),
        "224.0.0.0/4".parse().unwrap(),
    ];
    let protected_v6: [Ipv6Net; 3] = [
        "::1/128".parse().unwrap(),
        "fe80::/10".parse().unwrap(),
        "ff00::/8".parse().unwrap(),
    ];
    let mut parsed: Vec<(IpNet, NodeId, bool)> = Vec::with_capacity(routes.len());

    for r in routes {
        let net: IpNet = r
            .cidr
            .parse()
            .map_err(|e| TunError::ForbiddenRoute(format!("invalid CIDR '{}': {e}", r.cidr)))?;
        let net = net.trunc();
        if net.prefix_len() == 0 {
            return Err(TunError::ForbiddenRoute(
                "default route (0.0.0.0/0 or ::/0) is forbidden as a subnet route".into(),
            ));
        }
        let is_protected = match net {
            IpNet::V4(v4) => protected_v4.iter().any(|p| networks_overlap(v4, *p)),
            IpNet::V6(v6) => protected_v6
                .iter()
                .any(|p| ip_networks_overlap(IpNet::V6(v6), IpNet::V6(*p))),
        };
        if is_protected {
            return Err(TunError::ForbiddenRoute(format!(
                "protected local/multicast range cannot be overridden: {net}"
            )));
        }
        for &overlay in overlay_cidrs {
            if ip_networks_overlap(net, overlay.trunc()) {
                return Err(TunError::ForbiddenRoute(format!(
                    "subnet route {net} overlaps overlay network {overlay}"
                )));
            }
        }
        for (existing_net, existing_gw, _) in &parsed {
            if ip_networks_overlap(net, *existing_net) && *existing_gw != r.gateway_node_id {
                return Err(TunError::OverlappingRoute {
                    new_cidr: net.to_string(),
                    existing_cidr: existing_net.to_string(),
                });
            }
        }
        parsed.push((net, r.gateway_node_id, r.snat_enabled));
    }
    Ok(parsed)
}

/// Dual-stack longest-prefix-match lookup table for overlay members (IPv4 + IPv6),
/// approved single-owner subnet routes (IPv4 + IPv6), and an optional dual-stack default exit node.
#[derive(Debug, Clone, Default)]
pub struct RoutingTable {
    members_by_ip: mesh_protocol::packet_map::PacketMap<IpAddr, NodeId>,
    overlay_cidrs: Vec<IpNet>,
    subnet_routes_v4: Vec<(Ipv4Net, NodeId)>,
    subnet_routes_v6: Vec<(Ipv6Net, NodeId)>,
    exit_node: Option<NodeId>,
    exit_v4_enabled: bool,
    exit_v6_enabled: bool,
    exit_bypass: crate::Ipv4RangeSet,
    exit_bypass_v6: crate::Ipv6RangeSet,
    bypass_count: usize,
    bypass_count_v6: usize,
}

impl RoutingTable {
    pub fn new(
        members: impl IntoIterator<Item = (impl Into<IpAddr>, NodeId)>,
        subnet_routes: Vec<(IpNet, NodeId)>,
    ) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (net, gw) in subnet_routes {
            match net {
                IpNet::V4(n) => v4.push((n.trunc(), gw)),
                IpNet::V6(n) => v6.push((n.trunc(), gw)),
            }
        }
        // Sort longest prefix first for deterministic LPM
        v4.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));
        v6.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));
        Self {
            members_by_ip: members
                .into_iter()
                .map(|(ip, id)| (ip.into(), id))
                .collect(),
            overlay_cidrs: Vec::new(),
            subnet_routes_v4: v4,
            subnet_routes_v6: v6,
            exit_node: None,
            exit_v4_enabled: false,
            exit_v6_enabled: false,
            exit_bypass: Default::default(),
            exit_bypass_v6: Default::default(),
            bypass_count: 0,
            bypass_count_v6: 0,
        }
    }

    pub fn with_overlay_cidr(mut self, overlay_cidr: Ipv4Net) -> Self {
        self.overlay_cidrs.push(IpNet::V4(overlay_cidr.trunc()));
        self
    }

    pub fn with_overlay_cidrs(mut self, overlay_cidrs: Vec<IpNet>) -> Self {
        self.overlay_cidrs = overlay_cidrs.into_iter().map(|n| n.trunc()).collect();
        self
    }

    pub fn with_exit_bypass(mut self, n: &[Ipv4Net]) -> Self {
        self.set_exit_bypass(n);
        self
    }

    pub fn with_exit_bypass_v6(mut self, n: &[Ipv6Net]) -> Self {
        self.set_exit_bypass_v6(n);
        self
    }

    pub fn set_exit_bypass(&mut self, n: &[Ipv4Net]) {
        self.exit_bypass = crate::Ipv4RangeSet::new(n);
        self.bypass_count = n.len();
    }

    pub fn set_exit_bypass_v6(&mut self, n: &[Ipv6Net]) {
        self.exit_bypass_v6 = crate::Ipv6RangeSet::new(n);
        self.bypass_count_v6 = n.len();
    }

    pub fn set_exit_families(&mut self, v4_enabled: bool, v6_enabled: bool) {
        self.exit_v4_enabled = v4_enabled;
        self.exit_v6_enabled = v6_enabled;
    }

    pub fn exit_v4_enabled(&self) -> bool {
        self.exit_node.is_some() && self.exit_v4_enabled
    }

    pub fn exit_v6_enabled(&self) -> bool {
        self.exit_node.is_some() && self.exit_v6_enabled
    }

    pub fn exit_bypass_count(&self) -> usize {
        self.bypass_count + self.bypass_count_v6
    }

    pub fn exit_bypass_count_v4(&self) -> usize {
        self.bypass_count
    }

    pub fn exit_bypass_count_v6(&self) -> usize {
        self.bypass_count_v6
    }

    pub fn with_exit_node(mut self, exit_node: Option<NodeId>) -> Self {
        self.set_exit_node(exit_node);
        self
    }

    pub fn set_exit_node(&mut self, exit_node: Option<NodeId>) {
        self.exit_node = exit_node;
        let enabled = exit_node.is_some();
        self.exit_v4_enabled = enabled;
        self.exit_v6_enabled = enabled;
    }

    pub fn exit_node(&self) -> Option<NodeId> {
        self.exit_node
    }

    pub fn copy_exit_state_from(&mut self, other: &Self) {
        self.exit_node = other.exit_node;
        self.exit_v4_enabled = other.exit_v4_enabled;
        self.exit_v6_enabled = other.exit_v6_enabled;
        self.exit_bypass = other.exit_bypass.clone();
        self.exit_bypass_v6 = other.exit_bypass_v6.clone();
        self.bypass_count = other.bypass_count;
        self.bypass_count_v6 = other.bypass_count_v6;
    }

    fn in_overlay(&self, ip: IpAddr) -> bool {
        self.overlay_cidrs.iter().any(|net| net.contains(&ip))
    }

    /// Resolve destination IPv4/IPv6 to next-hop NodeId. Returns None for unknown destinations (drop, never flood).
    pub fn lookup(&self, dst: impl Into<IpAddr>) -> Option<NodeId> {
        self.lookup_with_kind(dst).map(|(node, _)| node)
    }

    /// Resolve destination IPv4/IPv6 to `(next_hop, via_exit_node)`.
    /// Member VIPs and approved subnet routes take precedence over the default exit node.
    /// Unassigned addresses inside `overlay_cidrs` are always dropped so internal overlay space
    /// never leaks to an external exit node.
    pub fn lookup_with_kind(&self, dst: impl Into<IpAddr>) -> Option<(NodeId, bool)> {
        let dst = dst.into();
        if let Some(node) = self.members_by_ip.get(&dst) {
            return Some((*node, false));
        }
        if self.in_overlay(dst) {
            return None;
        }
        match dst {
            IpAddr::V4(v4) => {
                for (net, gw) in &self.subnet_routes_v4 {
                    if net.contains(&v4) {
                        return Some((*gw, false));
                    }
                }
                if self.exit_v4_enabled && !self.exit_bypass.contains(v4) && is_exit_routable(v4) {
                    return self.exit_node.map(|exit| (exit, true));
                }
                None
            }
            IpAddr::V6(v6) => {
                for (net, gw) in &self.subnet_routes_v6 {
                    if net.contains(&v6) {
                        return Some((*gw, false));
                    }
                }
                if self.exit_v6_enabled
                    && !self.exit_bypass_v6.contains(v6)
                    && is_exit_routable_v6(v6)
                {
                    return self.exit_node.map(|exit| (exit, true));
                }
                None
            }
        }
    }

    /// Verify that `peer` is authorized to send packets with source IP `src` for overlay member
    /// or approved subnet routes only (excluding exit-node wildcard authorization).
    pub fn is_member_or_subnet_source_authorized(
        &self,
        peer: &NodeId,
        src: impl Into<IpAddr>,
    ) -> bool {
        let src = src.into();
        if let Some(owner) = self.members_by_ip.get(&src) {
            return owner == peer;
        }
        if self.in_overlay(src) {
            return false;
        }
        match src {
            IpAddr::V4(v4) => self
                .subnet_routes_v4
                .iter()
                .any(|(net, gw)| gw == peer && net.contains(&v4)),
            IpAddr::V6(v6) => self
                .subnet_routes_v6
                .iter()
                .any(|(net, gw)| gw == peer && net.contains(&v6)),
        }
    }

    /// Verify that `peer` is authorized to send packets with source IP `src`.
    pub fn is_source_authorized(&self, peer: &NodeId, src: impl Into<IpAddr>) -> bool {
        let src = src.into();
        if let Some(owner) = self.members_by_ip.get(&src) {
            return owner == peer;
        }
        if self.in_overlay(src) {
            return false;
        }
        match src {
            IpAddr::V4(v4) => {
                let mut matched_subnet = false;
                for (net, gw) in &self.subnet_routes_v4 {
                    if net.contains(&v4) {
                        matched_subnet = true;
                        if gw == peer {
                            return true;
                        }
                    }
                }
                if matched_subnet {
                    return false;
                }
                self.exit_v4_enabled
                    && self.exit_node == Some(*peer)
                    && !self.exit_bypass.contains(v4)
                    && is_exit_routable(v4)
            }
            IpAddr::V6(v6) => {
                let mut matched_subnet = false;
                for (net, gw) in &self.subnet_routes_v6 {
                    if net.contains(&v6) {
                        matched_subnet = true;
                        if gw == peer {
                            return true;
                        }
                    }
                }
                if matched_subnet {
                    return false;
                }
                self.exit_v6_enabled
                    && self.exit_node == Some(*peer)
                    && !self.exit_bypass_v6.contains(v6)
                    && is_exit_routable_v6(v6)
            }
        }
    }
}

fn is_exit_routable(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0
        && first < 240
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
}

fn is_exit_routable_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0
            && seg[1] == 0
            && seg[2] == 0
            && seg[3] == 0
            && seg[4] == 0
            && seg[5] == 0xffff)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
        || (seg[0] == 0x2001 && seg[1] == 0x0db8))
}

/// Tracks routes explicitly owned by this daemon so exit/revocation/reconciliation
/// never removes unrelated system, LAN, or ZeroTier routes.
#[derive(Debug, Default)]
pub struct OwnedRouteTracker {
    owned: BTreeSet<IpNet>,
}

impl OwnedRouteTracker {
    pub fn owned_routes(&self) -> &BTreeSet<IpNet> {
        &self.owned
    }

    pub fn diff(&self, desired: &BTreeSet<IpNet>) -> (Vec<IpNet>, Vec<IpNet>) {
        let to_add = desired.difference(&self.owned).copied().collect();
        let to_remove = self.owned.difference(desired).copied().collect();
        (to_add, to_remove)
    }

    pub fn mark_added(&mut self, net: IpNet) {
        self.owned.insert(net);
    }

    pub fn mark_removed(&mut self, net: IpNet) {
        self.owned.remove(&net);
    }
}

pub fn networks_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

pub fn ip_networks_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => networks_overlap(x.trunc(), y.trunc()),
        (IpNet::V6(x), IpNet::V6(y)) => {
            let x = x.trunc();
            let y = y.trunc();
            x.contains(&y.network()) || y.contains(&x.network())
        }
        _ => false,
    }
}

fn mask_to_prefix_v4(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}

fn mask_to_prefix_v6(mask: Ipv6Addr) -> u8 {
    u128::from(mask).count_ones() as u8
}
