use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use if_addrs::get_if_addrs;

fn is_private_ipv4(ip: &Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn is_private_ipv6(ip: &Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_unspecified()
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(&v4),
        IpAddr::V6(v6) => is_private_ipv6(&v6),
    }
}

pub fn collect_private_addrs(listen: SocketAddr, configured: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    let mut push_if_private = |addr: SocketAddr| {
        if is_private_ip(addr.ip()) && seen.insert(addr) {
            out.push(addr);
        }
    };

    push_if_private(listen);
    for &addr in configured {
        push_if_private(addr);
    }

    if let Ok(ifaces) = get_if_addrs() {
        for iface in ifaces {
            let ip = iface.ip();
            if is_private_ip(ip) {
                let addr = SocketAddr::new(ip, listen.port());
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_private_configured_addrs() {
        let listen = "0.0.0.0:11000".parse().unwrap();
        let configured = vec![
            "192.168.1.20:12000".parse().unwrap(),
            "203.0.113.20:12001".parse().unwrap(),
        ];

        let addrs = collect_private_addrs(listen, &configured);
        assert!(addrs.contains(&"192.168.1.20:12000".parse().unwrap()));
        assert!(!addrs.contains(&"203.0.113.20:12001".parse().unwrap()));
    }
}
