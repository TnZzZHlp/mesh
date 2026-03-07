use std::collections::HashSet;

use ipnet::IpNet;
use tracing::{info, warn};

use crate::control::PeerInfo;
use crate::tun::TunDevice;

pub fn collect_system_routes<'a>(peers: impl IntoIterator<Item = &'a PeerInfo>) -> Vec<IpNet> {
    peers
        .into_iter()
        .flat_map(|peer| peer.allowed_ips.iter().copied())
        .collect()
}

pub fn filter_installable_system_routes(
    routes: &[IpNet],
    existing_routes: &HashSet<IpNet>,
) -> Vec<IpNet> {
    routes
        .iter()
        .copied()
        .filter(|route| !existing_routes.contains(route))
        .collect()
}

pub fn install_system_routes(tun: &TunDevice, routes: &[IpNet]) -> Vec<IpNet> {
    let existing_routes = match tun.existing_routes() {
        Ok(routes) => routes,
        Err(error) => {
            warn!(
                "failed to inspect existing system routes on {}: {:#}; falling back to add attempts",
                tun.name(),
                error
            );
            HashSet::new()
        }
    };

    let mut installed_routes = Vec::new();

    for route in filter_installable_system_routes(routes, &existing_routes) {
        if let Err(error) = tun.add_route(route) {
            warn!(
                "failed to add system route {} via {}: {:#}",
                route,
                tun.name(),
                error
            );
        } else {
            installed_routes.push(route);
        }
    }

    for route in routes {
        if existing_routes.contains(route) {
            info!(
                "skipping system route {} via {} because the exact prefix already exists",
                route,
                tun.name()
            );
        }
    }

    installed_routes
}

pub fn remove_system_routes(tun: &TunDevice, routes: &[IpNet]) {
    for route in routes {
        if let Err(error) = tun.remove_route(*route) {
            warn!(
                "failed to remove system route {} via {}: {:#}",
                route,
                tun.name(),
                error
            );
        }
    }
}
