pub mod bypass;
pub use bypass::*;
pub use device::{MESH_EXIT_TABLE, MESH_FWMARK};
pub mod device;
pub mod error;
pub mod routes;
#[cfg(any(target_os = "windows", test))]
mod windows_exit;

pub use device::{MeshTun, TunConfig};
pub use error::TunError;
pub use routes::{
    OwnedRouteTracker, RoutingTable, check_local_route_conflict, ip_networks_overlap,
    networks_overlap, validate_subnet_routes,
};

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_protocol::{DeviceIdentity, RouteRecord};
    use std::net::Ipv4Addr;

    #[cfg(unix)]
    #[tokio::test]
    async fn external_fd_packet_io_and_ownership() {
        use std::os::{fd::IntoRawFd, unix::net::UnixStream};
        let (device, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ip = Ipv4Addr::new(10, 20, 0, 1);
        let tun = unsafe { MeshTun::from_raw_fd(device.into_raw_fd(), ip, 24, 1280) }.unwrap();
        assert_eq!(
            (tun.local_ip(), tun.prefix_len(), tun.mtu()),
            (ip, 24, 1280)
        );
        tun.reconcile_subnet_routes(&["192.0.2.0/24".parse().unwrap()].into())
            .unwrap();
        let mut buf = [0; 3];
        assert_eq!(
            tun.try_recv(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        peer.write_all(b"abcdef").await.unwrap();
        assert_eq!(tun.recv(&mut buf).await.unwrap(), 3);
        assert_eq!(&buf, b"abc");
        assert_eq!(tun.try_recv(&mut buf).unwrap(), 3);
        assert_eq!(&buf, b"def");
        assert_eq!(tun.send(b"one").await.unwrap(), 3);
        assert_eq!(tun.try_send(b"two").unwrap(), 3);
        let mut output = [0; 6];
        peer.read_exact(&mut output).await.unwrap();
        assert_eq!(&output, b"onetwo");
        drop(tun);
        assert_eq!(peer.read(&mut buf).await.unwrap(), 0);
    }

    #[test]
    fn routing_table_lpm_and_source_acl() {
        let a = DeviceIdentity::from_secret_bytes([1u8; 32]).node_id();
        let b = DeviceIdentity::from_secret_bytes([2u8; 32]).node_id();
        let gw = DeviceIdentity::from_secret_bytes([3u8; 32]).node_id();

        let rt = RoutingTable::new(
            [
                (Ipv4Addr::new(10, 203, 0, 11), a),
                (Ipv4Addr::new(10, 203, 0, 141), b),
                (Ipv4Addr::new(10, 203, 0, 69), gw),
            ],
            vec![("192.168.50.0/24".parse().unwrap(), gw)],
        );

        assert_eq!(rt.lookup(Ipv4Addr::new(10, 203, 0, 141)), Some(b));
        assert_eq!(rt.lookup(Ipv4Addr::new(192, 168, 50, 42)), Some(gw));
        assert_eq!(rt.lookup(Ipv4Addr::new(8, 8, 8, 8)), None);

        // Source ACL checks
        assert!(rt.is_source_authorized(&a, Ipv4Addr::new(10, 203, 0, 11)));
        assert!(!rt.is_source_authorized(&a, Ipv4Addr::new(10, 203, 0, 141)));
        assert!(!rt.is_source_authorized(&a, Ipv4Addr::new(192, 168, 50, 10)));
        assert!(rt.is_source_authorized(&gw, Ipv4Addr::new(192, 168, 50, 10)));
    }

    #[test]
    fn routing_table_exit_node_precedence_and_anti_spoof() {
        let a = DeviceIdentity::from_secret_bytes([1u8; 32]).node_id();
        let b = DeviceIdentity::from_secret_bytes([2u8; 32]).node_id();
        let gw = DeviceIdentity::from_secret_bytes([3u8; 32]).node_id();
        let exit = DeviceIdentity::from_secret_bytes([4u8; 32]).node_id();

        let mut rt = RoutingTable::new(
            [
                (Ipv4Addr::new(10, 203, 0, 11), a),
                (Ipv4Addr::new(10, 203, 0, 141), b),
                (Ipv4Addr::new(10, 203, 0, 69), gw),
                (Ipv4Addr::new(10, 203, 0, 99), exit),
            ],
            vec![("192.168.50.0/24".parse().unwrap(), gw)],
        )
        .with_overlay_cidr("10.203.0.0/24".parse().unwrap())
        .with_exit_node(Some(exit));

        // Member VIP and approved subnet still take precedence over exit node
        assert_eq!(
            rt.lookup_with_kind(Ipv4Addr::new(10, 203, 0, 141)),
            Some((b, false))
        );
        assert_eq!(
            rt.lookup_with_kind(Ipv4Addr::new(192, 168, 50, 42)),
            Some((gw, false))
        );
        // Unassigned overlay CIDR addresses (including network/broadcast) are dropped, never leaked or spoofable
        for overlay_unassigned in [
            Ipv4Addr::new(10, 203, 0, 0),
            Ipv4Addr::new(10, 203, 0, 200),
            Ipv4Addr::new(10, 203, 0, 255),
        ] {
            assert_eq!(rt.lookup(overlay_unassigned), None);
            assert!(!rt.is_source_authorized(&exit, overlay_unassigned));
        }
        // Public and other unicast IPs fall back to exit node
        assert_eq!(
            rt.lookup_with_kind(Ipv4Addr::new(1, 1, 1, 1)),
            Some((exit, true))
        );
        assert_eq!(
            rt.lookup_with_kind(Ipv4Addr::new(192, 168, 1, 1)),
            Some((exit, true))
        );
        // Non-routable local/multicast/broadcast/reserved IPs are never forwarded to exit node
        for blocked in [
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
            Ipv4Addr::new(0, 0, 0, 0),
        ] {
            assert_eq!(rt.lookup(blocked), None, "expected {blocked} to be dropped");
            assert!(!rt.is_source_authorized(&exit, blocked));
        }

        // Exit node can return external traffic, but cannot spoof member VIPs or another gateway's subnet
        assert!(rt.is_source_authorized(&exit, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(!rt.is_member_or_subnet_source_authorized(&exit, Ipv4Addr::new(1, 1, 1, 1)));
        assert!(rt.is_source_authorized(&exit, Ipv4Addr::new(10, 203, 0, 99)));
        assert!(rt.is_member_or_subnet_source_authorized(&exit, Ipv4Addr::new(10, 203, 0, 99)));
        assert!(!rt.is_source_authorized(&exit, Ipv4Addr::new(10, 203, 0, 141)));
        assert!(!rt.is_source_authorized(&exit, Ipv4Addr::new(192, 168, 50, 10)));
        assert!(!rt.is_source_authorized(&b, Ipv4Addr::new(1, 1, 1, 1)));

        // Clearing exit node restores strict behavior
        rt.set_exit_node(None);
        assert_eq!(rt.lookup(Ipv4Addr::new(1, 1, 1, 1)), None);
        assert!(!rt.is_source_authorized(&exit, Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[test]
    fn route_validation_rejects_default_and_overlaps() {
        let gw1 = DeviceIdentity::from_secret_bytes([10u8; 32]).node_id();
        let gw2 = DeviceIdentity::from_secret_bytes([11u8; 32]).node_id();
        let overlay: [ipnet::IpNet; 2] = [
            "10.203.0.0/24".parse().unwrap(),
            "fd12:3456:789a::/88".parse().unwrap(),
        ];

        // Default routes forbidden (IPv4 & IPv6)
        for def in ["0.0.0.0/0", "::/0"] {
            let res = validate_subnet_routes(
                &overlay,
                &[RouteRecord {
                    cidr: def.into(),
                    gateway_node_id: gw1,
                    snat_enabled: false,
                }],
            );
            assert!(res.is_err());
        }

        // Overlapping routes from different gateways forbidden
        let res2 = validate_subnet_routes(
            &overlay,
            &[
                RouteRecord {
                    cidr: "192.168.10.0/24".into(),
                    gateway_node_id: gw1,
                    snat_enabled: false,
                },
                RouteRecord {
                    cidr: "192.168.10.0/25".into(),
                    gateway_node_id: gw2,
                    snat_enabled: false,
                },
            ],
        );
        assert!(matches!(res2, Err(TunError::OverlappingRoute { .. })));

        // Valid IPv6 subnet route passes
        let res3 = validate_subnet_routes(
            &overlay,
            &[RouteRecord {
                cidr: "fd00:abcd::/48".into(),
                gateway_node_id: gw1,
                snat_enabled: false,
            }],
        );
        assert_eq!(res3.unwrap().len(), 1);
    }

    #[test]
    fn dual_stack_routing_table_ipv6_lookup_and_acl() {
        use std::net::{IpAddr, Ipv6Addr};
        let a = DeviceIdentity::from_secret_bytes([21u8; 32]).node_id();
        let gw = DeviceIdentity::from_secret_bytes([22u8; 32]).node_id();
        let v6_a: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let rt = RoutingTable::new(
            [(IpAddr::V6(v6_a), a)],
            vec![("fd00:cafe::/48".parse().unwrap(), gw)],
        )
        .with_overlay_cidrs(vec!["fd12:3456::/64".parse().unwrap()]);

        assert_eq!(rt.lookup(v6_a), Some(a));
        assert_eq!(
            rt.lookup("fd12:3456::999".parse::<Ipv6Addr>().unwrap()),
            None
        );
        assert_eq!(
            rt.lookup("fd00:cafe::42".parse::<Ipv6Addr>().unwrap()),
            Some(gw)
        );
        assert!(rt.is_source_authorized(&a, v6_a));
        assert!(!rt.is_source_authorized(&gw, v6_a));
        assert!(rt.is_source_authorized(&gw, "fd00:cafe::42".parse::<Ipv6Addr>().unwrap()));
    }

    #[test]
    fn routing_table_ipv6_exit_precedence_anti_spoof_and_family_gating() {
        use std::net::{IpAddr, Ipv6Addr};
        let a = DeviceIdentity::from_secret_bytes([31u8; 32]).node_id();
        let gw = DeviceIdentity::from_secret_bytes([32u8; 32]).node_id();
        let exit = DeviceIdentity::from_secret_bytes([33u8; 32]).node_id();

        let v6_a: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let v6_exit: Ipv6Addr = "fd12:3456::99".parse().unwrap();
        let mut rt = RoutingTable::new(
            [
                (IpAddr::V4(Ipv4Addr::new(10, 203, 0, 1)), a),
                (IpAddr::V6(v6_a), a),
                (IpAddr::V6(v6_exit), exit),
            ],
            vec![("fd00:cafe::/48".parse().unwrap(), gw)],
        )
        .with_overlay_cidrs(vec![
            "10.203.0.0/24".parse().unwrap(),
            "fd12:3456::/64".parse().unwrap(),
        ])
        .with_exit_node(Some(exit))
        .with_exit_bypass_v6(&["2400:da00::/32".parse().unwrap()]);

        // Member VIP and approved IPv6 subnet beat exit node
        assert_eq!(rt.lookup_with_kind(v6_a), Some((a, false)));
        assert_eq!(
            rt.lookup_with_kind("fd00:cafe::1".parse::<Ipv6Addr>().unwrap()),
            Some((gw, false))
        );
        // Unassigned overlay IPv6 must never leak to exit node
        assert_eq!(
            rt.lookup_with_kind("fd12:3456::dead".parse::<Ipv6Addr>().unwrap()),
            None
        );
        assert!(!rt.is_source_authorized(&exit, "fd12:3456::dead".parse::<Ipv6Addr>().unwrap()));

        // Bypassed IPv6 prefix is dropped and unauthorized from exit
        let bypassed: Ipv6Addr = "2400:da00::1".parse().unwrap();
        assert_eq!(rt.lookup_with_kind(bypassed), None);
        assert!(!rt.is_source_authorized(&exit, bypassed));

        // Public IPv6 routes via exit node and authorizes return traffic
        let pub_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(rt.lookup_with_kind(pub_v6), Some((exit, true)));
        assert!(rt.is_source_authorized(&exit, pub_v6));
        assert!(!rt.is_member_or_subnet_source_authorized(&exit, pub_v6));
        // Exit cannot spoof member VIPs or another gateway's IPv6 subnet
        assert!(!rt.is_source_authorized(&exit, v6_a));
        assert!(!rt.is_source_authorized(&exit, "fd00:cafe::1".parse::<Ipv6Addr>().unwrap()));
        assert!(!rt.is_source_authorized(&a, pub_v6));

        // Non-routable IPv6 ranges must never route via exit or be authorized
        for blocked in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:1.2.3.4",
            "100::1",
            "2001:db8::1",
        ] {
            let ip: Ipv6Addr = blocked.parse().unwrap();
            assert_eq!(rt.lookup_with_kind(ip), None, "expected {ip} dropped");
            assert!(!rt.is_source_authorized(&exit, ip));
        }

        // Family gating: disabling IPv6 exit (e.g. IPv4-only local TUN or MTU < 1280) blocks IPv6 exit & anti-spoof
        rt.set_exit_families(true, false);
        assert_eq!(rt.lookup_with_kind(pub_v6), None);
        assert!(!rt.is_source_authorized(&exit, pub_v6));
        assert_eq!(
            rt.lookup_with_kind(Ipv4Addr::new(1, 1, 1, 1)),
            Some((exit, true))
        );

        // Family gating: IPv6-only local TUN disables IPv4 exit while keeping IPv6 exit active
        rt.set_exit_families(false, true);
        assert_eq!(rt.lookup_with_kind(Ipv4Addr::new(1, 1, 1, 1)), None);
        assert!(!rt.is_source_authorized(&exit, Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(rt.lookup_with_kind(pub_v6), Some((exit, true)));
        assert!(rt.is_source_authorized(&exit, pub_v6));
    }
}
