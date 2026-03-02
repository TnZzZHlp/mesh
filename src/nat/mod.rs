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

pub fn is_public_routable_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_documentation_ipv4(ip)
        || is_benchmarking_ipv4(ip)
        || is_reserved_ipv4(ip)
        || is_ietf_protocol_assignments_ipv4(ip)
    {
        return false;
    }

    let [a, b, ..] = ip.octets();
    if a == 0 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }

    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || ip.is_multicast()
        || is_documentation_ipv6(ip)
    {
        return false;
    }

    let first = ip.octets()[0];
    (first & 0xe0) == 0x20
}

fn is_documentation_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

fn is_benchmarking_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

fn is_reserved_ipv4(ip: Ipv4Addr) -> bool {
    let [a, ..] = ip.octets();
    a >= 240
}

fn is_ietf_protocol_assignments_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, ..] = ip.octets();
    a == 192 && b == 0 && c == 0
}

fn is_documentation_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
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

    #[test]
    fn is_public_routable_addr_keeps_only_global_addresses() {
        assert!(is_public_routable_addr("8.8.8.8:53".parse().unwrap()));
        assert!(is_public_routable_addr(
            "[2001:4860:4860::8888]:53".parse().unwrap()
        ));
        assert!(!is_public_routable_addr(
            "192.168.1.20:12000".parse().unwrap()
        ));
        assert!(!is_public_routable_addr(
            "203.0.113.20:12001".parse().unwrap()
        ));
    }
}
