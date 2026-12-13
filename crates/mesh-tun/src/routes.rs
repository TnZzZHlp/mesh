use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use mesh_protocol::{NodeId, RouteRecord};

use crate::error::TunError;

/// Check whether `target_cidr` overlaps any existing local interface IPv4 subnet
/// (ignoring loopback and our own TUN interface name).
pub fn check_local_route_conflict(
    target_cidr: Ipv4Net,
    own_iface_name: Option<&str>,
) -> Result<(), TunError> {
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
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            let prefix_len = mask_to_prefix(v4.netmask);
            if let Ok(existing) = Ipv4Net::new(v4.ip, prefix_len) {
                let existing_net = existing.trunc();
                let target_net = target_cidr.trunc();
                if networks_overlap(target_net, existing_net) {
                    return Err(TunError::RouteConflict {
                        requested: target_net.to_string(),
                        interface: iface.name,
                        existing: existing_net.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Validate that a route is permitted in v0.1:
/// - No default route (`0.0.0.0/0`)
/// - No loopback (`127.0.0.0/8`) or link-local (`169.254.0.0/16`)
/// - No overlap with the overlay network's own CIDR
/// - No overlap with another approved subnet route from a different gateway
pub fn validate_subnet_routes(
    overlay_cidr: Ipv4Net,
    routes: &[RouteRecord],
) -> Result<Vec<(Ipv4Net, NodeId, bool)>, TunError> {
    let loopback: Ipv4Net = "127.0.0.0/8".parse().unwrap();
    let link_local: Ipv4Net = "169.254.0.0/16".parse().unwrap();
    let mut parsed: Vec<(Ipv4Net, NodeId, bool)> = Vec::with_capacity(routes.len());

    for r in routes {
        let net: Ipv4Net = r
            .cidr
            .parse()
            .map_err(|e| TunError::ForbiddenRoute(format!("invalid CIDR '{}': {e}", r.cidr)))?;
        let net = net.trunc();
        if net.prefix_len() == 0 {
            return Err(TunError::ForbiddenRoute(
                "default route 0.0.0.0/0 is forbidden in v0.1".into(),
            ));
        }
        if networks_overlap(net, loopback) || networks_overlap(net, link_local) {
            return Err(TunError::ForbiddenRoute(format!(
                "protected local range cannot be overridden: {net}"
            )));
        }
        if networks_overlap(net, overlay_cidr.trunc()) {
            return Err(TunError::ForbiddenRoute(format!(
                "subnet route {net} overlaps overlay network {overlay_cidr}"
            )));
        }
        for (existing_net, existing_gw, _) in &parsed {
            if networks_overlap(net, *existing_net) && *existing_gw != r.gateway_node_id {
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

/// Longest-prefix-match lookup table for overlay members + approved single-owner subnet routes.
#[derive(Debug, Clone, Default)]
pub struct RoutingTable {
    members_by_ip: mesh_protocol::packet_map::PacketMap<Ipv4Addr, NodeId>,
    subnet_routes: Vec<(Ipv4Net, NodeId)>,
}

impl RoutingTable {
    pub fn new(
        members: impl IntoIterator<Item = (Ipv4Addr, NodeId)>,
        subnet_routes: Vec<(Ipv4Net, NodeId)>,
    ) -> Self {
        let mut sorted = subnet_routes;
        // Sort longest prefix first for deterministic LPM
        sorted.sort_by(|a, b| b.0.prefix_len().cmp(&a.0.prefix_len()));
        Self {
            members_by_ip: members.into_iter().collect(),
            subnet_routes: sorted,
        }
    }

    /// Resolve destination IPv4 to next-hop NodeId. Returns None for unknown destinations (drop, never flood).
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<NodeId> {
        if let Some(node) = self.members_by_ip.get(&dst) {
            return Some(*node);
        }
        for (net, gw) in &self.subnet_routes {
            if net.contains(&dst) {
                return Some(*gw);
            }
        }
        None
    }

    /// Verify that `peer` is authorized to send packets with source IP `src`:
    /// either `src` is `peer`'s own virtual IP, or `src` falls inside a subnet route owned by `peer`.
    pub fn is_source_authorized(&self, peer: &NodeId, src: Ipv4Addr) -> bool {
        if self.members_by_ip.get(&src) == Some(peer) {
            return true;
        }
        self.subnet_routes
            .iter()
            .any(|(net, gw)| gw == peer && net.contains(&src))
    }
}

/// Tracks routes explicitly owned by this daemon so exit/revocation/reconciliation
/// never removes unrelated system, LAN, or ZeroTier routes.
#[derive(Debug, Default)]
pub struct OwnedRouteTracker {
    owned: BTreeSet<Ipv4Net>,
}

impl OwnedRouteTracker {
    pub fn owned_routes(&self) -> &BTreeSet<Ipv4Net> {
        &self.owned
    }

    pub fn diff(&self, desired: &BTreeSet<Ipv4Net>) -> (Vec<Ipv4Net>, Vec<Ipv4Net>) {
        let to_add = desired.difference(&self.owned).copied().collect();
        let to_remove = self.owned.difference(desired).copied().collect();
        (to_add, to_remove)
    }

    pub fn mark_added(&mut self, net: Ipv4Net) {
        self.owned.insert(net);
    }

    pub fn mark_removed(&mut self, net: Ipv4Net) {
        self.owned.remove(&net);
    }
}

pub fn networks_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn mask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}
