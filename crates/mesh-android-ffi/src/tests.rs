use super::*;
use mesh_protocol::{
    DEFAULT_INNER_MTU, DeviceIdentity, MemberRecord, MemberRole, NetworkId, NetworkSnapshot,
    RootKeyFingerprint, RouteRecord, SignedSnapshot, SignerDelegation,
};
use std::{
    fs,
    net::UdpSocket,
    os::{fd::IntoRawFd, unix::net::UnixDatagram},
    sync::mpsc,
    time::Duration,
};

#[test]
fn bypass_plans() {
    assert_eq!(
        normalize_bypass_cidrs(vec!["::1".into(), "2400:da00::/32".into()]).unwrap(),
        vec!["::1/128", "2400:da00::/32"]
    );
    let parsed = parse_bypass_list_text("1.2.3.4\n2400:da00::/32\ninvalid".into());
    assert_eq!(parsed.ipv4_count, 1);
    assert_eq!(parsed.ipv6_count, 1);
    assert_eq!(parsed.ipv6_skipped, 0);
    assert_eq!(parsed.invalid_count, 1);
    let plan = |modern, pinned, optional| {
        compute_android_exit_routes(
            vec!["10.203.0.0/24".into(), "10.204.0.0/24".into()],
            vec!["192.168.2.0/24".into()],
            vec!["8.8.8.8".into()],
            true,
            pinned,
            optional,
            modern,
            false,
        )
    };
    for modern in [true, false] {
        let p = plan(modern, vec!["8.0.0.0/8".into()], vec![]).unwrap();
        let eff = mesh_tun::Ipv4RangeSet::new(
            &mesh_tun::parse_bypass_text(&p.effective_bypass_cidrs.join(",")).ipv4_nets,
        );
        for ip in [
            [8, 8, 8, 8],
            [10, 203, 0, 2],
            [10, 204, 0, 2],
            [192, 168, 2, 1],
        ] {
            assert!(!eff.contains(ip.into()));
        }
        assert!(eff.contains([10, 1, 2, 3].into()));
        // Loopback 127.0.0.0/8 must never be passed to Android VpnService.Builder (addRoute or excludeRoute)
        assert!(!eff.contains([127, 0, 0, 1].into()));
        assert!(
            p.add_routes
                .iter()
                .chain(p.exclude_routes.iter())
                .all(|r| !r.starts_with("127."))
        );
    }
    // Even with bypass_private=false and adjacent 126.0.0.0/8 bypassed, legacy complement must not emit 127.0.0.0/8
    let legacy = compute_android_exit_routes(
        vec!["10.203.0.0/24".into()],
        vec![],
        vec!["8.8.8.8".into()],
        false,
        vec!["126.0.0.0/8".into()],
        vec![],
        false,
        false,
    )
    .unwrap();
    let legacy_set = mesh_tun::Ipv4RangeSet::new(
        &mesh_tun::parse_bypass_text(&legacy.add_routes.join(",")).ipv4_nets,
    );
    assert!(!legacy_set.contains([127, 0, 0, 1].into()));
    // Pinned rules exceeding legacy budget must fail loudly instead of silently dropping manual rules
    assert!(
        plan(
            false,
            (0..2600)
                .map(|i| format!("11.{}.{}.1/32", i / 256, i % 256))
                .collect(),
            vec![],
        )
        .is_err()
    );
}

#[test]
fn loopback_local_dp_constraint_preserves_other_compaction() {
    // 120.0.0.0/6 + 124.0.0.0/7 + 126.0.0.0/8 covers 120..126 right next to 127.0.0.0/8,
    // plus 255 /32s in 31.0.0.1..255 that should still compact to 2 routes.
    let mut optional: Vec<String> = vec![
        "120.0.0.0/6".into(),
        "124.0.0.0/7".into(),
        "126.0.0.0/8".into(),
    ];
    for host in 1..=255 {
        optional.push(format!("31.0.0.{host}/32"));
    }
    let p = compute_android_exit_routes(
        vec!["10.203.0.0/24".into(), "fd85:22b4:953b::/48".into()],
        vec![],
        vec!["8.8.8.8".into()],
        false,
        vec![],
        optional,
        true,
        false,
    )
    .unwrap();
    assert_eq!(p.dropped_bypass_count, 0);
    // Must not emit any 127.* route in either add_routes or exclude_routes
    assert!(
        p.add_routes
            .iter()
            .chain(p.exclude_routes.iter())
            .all(|r| !r.starts_with("127."))
    );
    // 31.0.0.1..255 must still have been compacted (far fewer than 255 routes)
    assert!(p.add_routes.len() + p.exclude_routes.len() < 20);
    assert!(p.add_routes.contains(&"fd85:22b4:953b::/48".to_string()));
}

fn android_lpm_routes_via_vpn(plan: &AndroidVpnRoutePlan, ip: std::net::Ipv4Addr) -> bool {
    let best_match = |routes: &[String]| -> Option<u8> {
        routes
            .iter()
            .filter_map(|r| r.parse::<ipnet::Ipv4Net>().ok())
            .filter(|net| net.contains(&ip))
            .map(|net| net.prefix_len())
            .max()
    };
    let best_add = best_match(&plan.add_routes);
    let best_exc = best_match(&plan.exclude_routes);
    match (best_add, best_exc) {
        (Some(a), Some(e)) => a > e,
        (Some(_), None) => true,
        _ => false,
    }
}

#[test]
fn budget_trim_keeps_pinned_and_matches_rust_routing_table() {
    // Create >3000 disjoint /24 optional routes + a pinned /32 manual route + bypass_private
    let mut optional = Vec::new();
    for i in 0..3200u32 {
        let a = 20 + (i / 128);
        let b = (i % 128) * 2;
        optional.push(format!("{a}.{b}.1.0/24"));
    }
    let manual = "198.51.100.42/32".to_string();
    let v6_overlay = "fd85:22b4:953b:d1ec:c599:9300::/88".to_string();
    for modern in [true, false] {
        let p = compute_android_exit_routes(
            vec!["10.203.0.0/24".into(), v6_overlay.clone()],
            vec![],
            vec!["1.1.1.1".into()],
            true,
            vec![manual.clone()],
            optional.clone(),
            modern,
            false,
        )
        .unwrap();
        assert!(p.add_routes.len() + p.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
        assert!(p.add_routes.contains(&v6_overlay));
        assert!(p.dropped_bypass_count > 0);

        // Verify cross-layer consistency between Android LPM and Rust RoutingTable (prevents P0-1 blackhole)
        let exit_id = DeviceIdentity::generate().node_id();
        let eff_nets =
            mesh_tun::parse_bypass_text(&p.effective_bypass_cidrs.join("\n")).ipv4_nets;
        let rt = mesh_tun::RoutingTable::new(
            std::iter::empty::<(std::net::IpAddr, mesh_protocol::NodeId)>(),
            vec![],
        )
        .with_exit_node(Some(exit_id))
        .with_exit_bypass(&eff_nets);

        let sample_ips: Vec<std::net::Ipv4Addr> = vec![
            std::net::Ipv4Addr::new(198, 51, 100, 42), // pinned manual /32
            std::net::Ipv4Addr::new(198, 51, 100, 43), // neighbor of manual /32
            std::net::Ipv4Addr::new(192, 168, 1, 1),   // private LAN
            std::net::Ipv4Addr::new(10, 203, 0, 5),    // protected overlay
            std::net::Ipv4Addr::new(1, 1, 1, 1),       // protected DNS
            std::net::Ipv4Addr::new(8, 8, 8, 8),       // public non-bypass
            std::net::Ipv4Addr::new(20, 0, 1, 10),     // kept optional /24
            std::net::Ipv4Addr::new(44, 254, 1, 10),   // dropped optional /24
            std::net::Ipv4Addr::new(126, 1, 1, 1),     // loopback neighbor
        ];
        for ip in sample_ips {
            let android_vpn = android_lpm_routes_via_vpn(&p, ip);
            let rust_bypassed = mesh_tun::Ipv4RangeSet::new(&eff_nets).contains(ip);
            assert_eq!(
                android_vpn, !rust_bypassed,
                "cross-layer mismatch for {ip} (modern={modern}): android_vpn={android_vpn}, rust_bypassed={rust_bypassed}"
            );
        }

        // Manual /32 and private LAN must still be bypassed (not dropped)
        assert_eq!(
            rt.lookup_with_kind(std::net::Ipv4Addr::new(198, 51, 100, 42)),
            None
        );
        assert_eq!(
            rt.lookup_with_kind(std::net::Ipv4Addr::new(192, 168, 1, 1)),
            None
        );
        // Dropped optional /24 must be routed via VPN on Android AND forwarded via exit on Rust
        let dropped_ip = std::net::Ipv4Addr::new(44, 254, 1, 10);
        assert!(android_lpm_routes_via_vpn(&p, dropped_ip));
        assert_eq!(rt.lookup_with_kind(dropped_ip), Some((exit_id, true)));
    }
}

#[test]
fn pinned_over_budget_alone_succeeds_when_optional_fills_holes() {
    // 2500 disjoint /32 pinned rules in 30.0.0.0/16 (alone > 2400 routes),
    // while optional covers all of 30.0.0.0/16 so combined cost is just 2 routes.
    let pinned: Vec<String> = (0..2500u32)
        .map(|i| format!("30.0.{}.{}/32", (i * 2) / 256, (i * 2) % 256))
        .collect();
    let p = compute_android_exit_routes(
        vec!["10.203.0.0/24".into()],
        vec![],
        vec!["1.1.1.1".into()],
        false,
        pinned.clone(),
        vec!["30.0.0.0/16".into()],
        true,
        false,
    )
    .unwrap();
    assert_eq!(p.dropped_bypass_count, 0);
    assert!(p.add_routes.len() + p.exclude_routes.len() <= 4);
    assert!(!android_lpm_routes_via_vpn(
        &p,
        std::net::Ipv4Addr::new(30, 0, 0, 0)
    ));

    // Even when full (pinned + hole-filler + 3000 extra disjoint /32s) exceeds budget AND
    // pinned alone exceeds budget, bucket scan must still find the feasible subset (pinned + /16 + some /32s).
    let mut optional_overflow = vec!["30.0.0.0/16".into()];
    for i in 0..3000u32 {
        optional_overflow.push(format!("40.{}.{}.1/32", i / 128, (i % 128) * 2));
    }
    let p2 = compute_android_exit_routes(
        vec!["10.203.0.0/24".into()],
        vec![],
        vec!["1.1.1.1".into()],
        false,
        pinned,
        optional_overflow,
        true,
        false,
    )
    .unwrap();
    assert!(p2.add_routes.len() + p2.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
    assert!(p2.dropped_bypass_count > 0);
    assert!(!android_lpm_routes_via_vpn(
        &p2,
        std::net::Ipv4Addr::new(30, 0, 0, 0)
    ));
}

#[test]
fn non_monotonic_same_prefix_bucket_finds_hole_filling_subset() {
    // Fill budget to leave v4_budget = 3 using IPv6 passthrough routes.
    let v6_fill: Vec<String> = (0..(MAX_ANDROID_VPN_ROUTES - 3))
        .map(|i| format!("fd01:{i:x}::/64"))
        .collect();
    // Pinned: 30.0.0.0/32 + 30.0.0.2/31 -> cost = 1 (0/0) + 2 = 3
    let pinned = vec!["30.0.0.0/32".into(), "30.0.0.2/31".into()];
    // Optional /32s sorted by addr:
    //   k=0 -> cost 3 (feasible)
    //   k=1 (+20.0.0.1/32) -> cost 4 (overflow)
    //   k=2 (+30.0.0.1/32 fills hole -> 30.0.0.0/30) -> cost 3 (feasible!)
    //   k=3 (+40.0.0.1/32) -> cost 4 (overflow)
    let optional = vec![
        "20.0.0.1/32".into(),
        "30.0.0.1/32".into(),
        "40.0.0.1/32".into(),
    ];
    let p = compute_android_exit_routes(
        v6_fill,
        vec![],
        vec![],
        false,
        pinned,
        optional,
        true,
        false,
    )
    .unwrap();
    assert!(p.add_routes.len() + p.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
    // Must have kept k=2 (only dropped 40.0.0.1/32) rather than prematurely falling back to k=0.
    assert_eq!(p.dropped_bypass_count, 1);
    assert!(!android_lpm_routes_via_vpn(
        &p,
        std::net::Ipv4Addr::new(20, 0, 0, 1)
    ));
    assert!(!android_lpm_routes_via_vpn(
        &p,
        std::net::Ipv4Addr::new(30, 0, 0, 1)
    ));
    assert!(android_lpm_routes_via_vpn(
        &p,
        std::net::Ipv4Addr::new(40, 0, 0, 1)
    ));

    // Also verify 3 -> 2 -> 3 where BOTH bucket boundaries (k=0 and k=2) exceed v4_budget=2,
    // while k=1 fills the hole and succeeds with cost 2.
    let v6_fill_2: Vec<String> = (0..(MAX_ANDROID_VPN_ROUTES - 2))
        .map(|i| format!("fd02:{i:x}::/64"))
        .collect();
    let p_inner = compute_android_exit_routes(
        v6_fill_2,
        vec![],
        vec![],
        false,
        vec!["30.0.0.0/32".into(), "30.0.0.2/31".into()],
        vec!["30.0.0.1/32".into(), "40.0.0.1/32".into()],
        true,
        false,
    )
    .unwrap();
    assert!(p_inner.add_routes.len() + p_inner.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
    assert_eq!(p_inner.dropped_bypass_count, 1);
    assert!(!android_lpm_routes_via_vpn(
        &p_inner,
        std::net::Ipv4Addr::new(30, 0, 0, 1)
    ));
    assert!(android_lpm_routes_via_vpn(
        &p_inner,
        std::net::Ipv4Addr::new(40, 0, 0, 1)
    ));

    // Also verify large bucket (span = 65 > 64) where BOTH boundaries (k=0 and k=65) overflow
    // v4_budget=2, while k=1 fills the hole and succeeds with cost 2.
    let v6_fill_3: Vec<String> = (0..(MAX_ANDROID_VPN_ROUTES - 2))
        .map(|i| format!("fd03:{i:x}::/64"))
        .collect();
    let mut large_bucket_opt = vec!["30.0.0.1/32".to_string()];
    for i in 0..64u32 {
        large_bucket_opt.push(format!("40.0.{}.1/32", i * 2));
    }
    let p_large = compute_android_exit_routes(
        v6_fill_3,
        vec![],
        vec![],
        false,
        vec!["30.0.0.0/32".into(), "30.0.0.2/31".into()],
        large_bucket_opt,
        true,
        false,
    )
    .unwrap();
    assert!(p_large.add_routes.len() + p_large.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
    assert_eq!(p_large.dropped_bypass_count, 64);
    assert!(!android_lpm_routes_via_vpn(
        &p_large,
        std::net::Ipv4Addr::new(30, 0, 0, 1)
    ));
    assert!(android_lpm_routes_via_vpn(
        &p_large,
        std::net::Ipv4Addr::new(40, 0, 0, 1)
    ));
}

#[test]
fn protected_loopback_never_leaks_into_legacy_complement() {
    let p = compute_android_exit_routes(
        vec!["10.203.0.0/24".into()],
        vec!["127.0.0.1/32".into()],
        vec!["1.1.1.1".into()],
        false,
        vec![],
        vec![],
        false,
        false,
    )
    .unwrap();
    assert!(
        p.add_routes
            .iter()
            .chain(p.exclude_routes.iter())
            .all(|r| !r.starts_with("127."))
    );
}

#[test]
fn ipv6_routes_filling_budget_are_rejected() {
    let v6s: Vec<String> = (0..MAX_ANDROID_VPN_ROUTES)
        .map(|i| format!("fd00:{i:x}::/64"))
        .collect();
    assert!(
        compute_android_exit_routes(v6s, vec![], vec![], false, vec![], vec![], true, false)
            .is_err()
    );
}

fn android_lpm_routes_via_vpn_v6(plan: &AndroidVpnRoutePlan, ip: std::net::Ipv6Addr) -> bool {
    let best_match = |routes: &[String]| -> Option<u8> {
        routes
            .iter()
            .filter_map(|r| r.parse::<ipnet::Ipv6Net>().ok())
            .filter(|net| net.contains(&ip))
            .map(|net| net.prefix_len())
            .max()
    };
    let best_add = best_match(&plan.add_routes);
    let best_exc = best_match(&plan.exclude_routes);
    match (best_add, best_exc) {
        (Some(a), Some(e)) => a > e,
        (Some(_), None) => true,
        _ => false,
    }
}

#[test]
fn dual_stack_ipv6_exit_plans_and_budget() {
    let mut optional = Vec::new();
    for i in 0..2000u32 {
        optional.push(format!("20.{}.{}.0/24", i / 128, (i % 128) * 2));
    }
    for i in 0..300u32 {
        optional.push(format!("2400:{:x}::/32", i * 2 + 1));
    }
    let exit_id = DeviceIdentity::generate().node_id();
    for modern in [true, false] {
        let p = compute_android_exit_routes(
            vec![
                "10.203.0.0/24".into(),
                "fd85:22b4:953b:d1ec:c599:9300::/88".into(),
            ],
            vec!["fd12:3456::/48".into()],
            vec![
                "1.1.1.1".into(),
                "8.8.8.8".into(),
                "2606:4700:4700::1111".into(),
                "2001:4860:4860::8888".into(),
            ],
            true,
            vec!["2409:8000::/20".into(), "198.51.100.42/32".into()],
            optional.clone(),
            modern,
            true,
        )
        .unwrap();
        assert!(p.add_routes.len() + p.exclude_routes.len() <= MAX_ANDROID_VPN_ROUTES);
        if modern {
            assert!(p.add_routes.contains(&"0.0.0.0/0".to_string()));
            assert!(p.add_routes.contains(&"::/0".to_string()));
        }
        // Loopback ::1/128 must never be emitted as a non-/0 route
        for r in p.add_routes.iter().chain(p.exclude_routes.iter()) {
            if let Ok(v6) = r.parse::<ipnet::Ipv6Net>()
                && v6.prefix_len() > 0
            {
                assert!(
                    !v6.contains(&std::net::Ipv6Addr::LOCALHOST),
                    "emitted loopback-covering IPv6 route {v6} (modern={modern})"
                );
            }
        }
        let parsed_eff = mesh_tun::parse_bypass_text(&p.effective_bypass_cidrs.join("\n"));
        let eff_v6_set = mesh_tun::Ipv6RangeSet::new(&parsed_eff.ipv6_nets);
        let rt = mesh_tun::RoutingTable::new(
            std::iter::empty::<(std::net::IpAddr, mesh_protocol::NodeId)>(),
            vec![("fd12:3456::/48".parse().unwrap(), exit_id)],
        )
        .with_overlay_cidrs(vec![
            "10.203.0.0/24".parse().unwrap(),
            "fd85:22b4:953b:d1ec:c599:9300::/88".parse().unwrap(),
        ])
        .with_exit_node(Some(exit_id))
        .with_exit_bypass(&parsed_eff.ipv4_nets)
        .with_exit_bypass_v6(&parsed_eff.ipv6_nets);

        for ip_s in [
            "2409:8000::1",                         // pinned manual v6 bypass
            "fc00::1",                              // private ULA bypassed
            "fd85:22b4:953b:d1ec:c599:9300::1",     // protected overlay
            "fd12:3456::1",                         // protected subnet
            "2606:4700:4700::1111",                 // protected DNS v6
            "2607:f8b0:4005:80b::200e",             // public non-bypass v6
        ] {
            let ip: std::net::Ipv6Addr = ip_s.parse().unwrap();
            assert_eq!(
                android_lpm_routes_via_vpn_v6(&p, ip),
                !eff_v6_set.contains(ip),
                "cross-layer v6 mismatch for {ip} (modern={modern})"
            );
        }
        assert_eq!(
            rt.lookup_with_kind("2409:8000::1".parse::<std::net::Ipv6Addr>().unwrap()),
            None
        );
        assert_eq!(
            rt.lookup_with_kind("2607:f8b0:4005:80b::200e".parse::<std::net::Ipv6Addr>().unwrap()),
            Some((exit_id, true))
        );
    }
}
struct Callback(mpsc::Sender<String>);
impl AndroidPlatformCallback for Callback {
    fn on_routes_changed(&self, subnets: Vec<String>) {
        let _ = self.0.send(subnets.join(","));
    }
    fn on_state_changed(&self, state: String, _: String) {
        let _ = self.0.send(state);
    }
}

#[test]
fn invalid_parameters() {
    assert!(validate_paths("a", "a").is_err());
    assert!(validate_paths("", "b").is_err());
    assert!(join_network("a".into(), "b".into(), "mesh://join?".into(), None, None).is_err());
    for upstream in ["not-an-ip", "169.254.203.53", "1.1.1.1:0", "::"] {
        assert!(dns::LocalDns::new(true, vec![upstream.into()]).is_err());
    }
}

#[test]
fn offline_lifecycle_and_inflight_dns_survive_tun_swap() -> anyhow::Result<()> {
    let pem = generate_identity_pem()?;
    let member = DeviceIdentity::from_pkcs8_pem(&pem)?;
    let root = DeviceIdentity::generate();
    let fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
    let network = NetworkId::new_random(fp, [0; 32]);
    let now = chrono::Utc::now().timestamp();
    let delegation = SignerDelegation::create(
        root.signing_key(),
        network.network_uuid,
        member.public_key_bytes(),
        "snapshot-signer",
        now - 1,
        now + 3600,
    )?;
    let ip = "10.203.0.11".parse()?;
    let snapshot = NetworkSnapshot {
        peer_path_overrides: vec![],
        version: 1,
        network_uuid: network.network_uuid,
        root_fingerprint: fp,
        revision: 7,
        issued_at: now,
        expires_at: now + 600,
        inner_mtu: DEFAULT_INNER_MTU,
        network_cidr: "10.203.0.0/24".into(),
        members: vec![MemberRecord {
            node_id: member.node_id(),
            ed25519_pubkey: member.public_key_bytes(),
            virtual_ip: ip,
            roles: vec![MemberRole::Member],
            nickname: Some("Phone".into()),
            managed_ips: vec![],
        }],
        routes: vec![RouteRecord {
            cidr: "192.168.20.0/24".into(),
            gateway_node_id: member.node_id(),
            snat_enabled: false,
        }],
        ip_config: None,
    };
    let cert = mesh_transport::NetworkCa::generate("offline")?.issue_member_cert(&member)?;
    let state = mesh_node::NodeNetworkState {
        local_path_overrides: Default::default(),
        exit_node: None,
        exit_bypass: Default::default(),
        network_id: network.encode(),
        control_addr: "127.0.0.1:0".parse()?,
        control_alternatives: Vec::new(),
        bootstrap_addr: None,
        offline_manifest: false,
        control_cert_spki_sha256_hex: "00".repeat(32),
        virtual_ip: Some(ip),
        leaf_cert_der_hex: Some(hex::encode(cert.leaf_cert_der.as_ref())),
        ca_cert_der_hex: Some(hex::encode(cert.ca_cert_der.as_ref())),
        cached_snapshot: Some(SignedSnapshot::sign(
            &snapshot,
            member.signing_key(),
            delegation,
        )?),
        max_revision: 7,
    };
    let dir = std::env::temp_dir().join(format!("mesh-android-{}", member.node_id()));
    let identity = dir.join("identity.pem");
    let path = dir.join("network.json");
    state.save(&path)?;
    fs::write(&identity, pem)?;
    let server = UdpSocket::bind("127.0.0.1:0")?;
    let timeout = Duration::from_secs(3);
    server.set_read_timeout(Some(timeout))?;
    let config = prepare_tunnel(AndroidConfig {
        identity_path: identity.display().to_string(),
        state_path: path.display().to_string(),
        allow_relay: false,
        dns_enabled: true,
        upstreams: vec![server.local_addr()?.to_string()],
        exit_bypass_cidrs: vec![],
        excluded_cidrs: Vec::new(),
        exit_node_id: None,
    })?;
    assert_eq!(config.virtual_ip, ip.to_string());
    assert_eq!(config.prefix_len, 24);
    assert_eq!(config.mtu, DEFAULT_INNER_MTU);
    assert_eq!(config.overlay_cidrs, ["10.203.0.0/24"]);
    assert_eq!(config.approved_subnets, ["192.168.20.0/24"]);
    assert_eq!(config.dns_ip, "169.254.203.53");
    let (tx, rx) = mpsc::channel();
    let (tun, client) = UnixDatagram::pair()?;
    let handle = start_tunnel(Some(tun.into_raw_fd()), config, Box::new(Callback(tx)))?;
    for event in ["starting", "192.168.20.0/24", "running"] {
        assert_eq!(rx.recv_timeout(timeout)?, event);
    }
    assert!(handle.replace_tun_fd(-1).is_err());
    assert!(handle.update_link_addresses(vec!["bad".into()]).is_err());
    handle.update_link_addresses(vec!["192.0.2.1".into(), "2001:db8::1".into()])?;
    handle.set_power_mode(true)?;
    handle.notify_network_change()?;
    handle.set_power_mode(false)?;
    let diagnostics: serde_json::Value = serde_json::from_str(&handle.get_diagnostics()?)?;
    assert!(diagnostics["topology"].is_array());
    assert_eq!(diagnostics["revision"], 7);
    assert!(handle.set_exit_node(Some("not-a-node-id".into())).is_err());
    assert!(
        handle
            .set_exit_node(Some(member.node_id().to_hex()))
            .is_err()
    );
    let peer_exit = DeviceIdentity::generate().node_id().to_hex();
    // Local DNS is enabled above; exit node must be rejected to prevent DNS bypass
    assert!(handle.set_exit_node(Some(peer_exit.clone())).is_err());
    let mut query = vec![
        0x45, 0, 0, 51, 0, 0, 0, 0, 64, 17, 0, 0, 10, 203, 0, 11, 169, 254, 203, 53, 123, 42, 0,
        53, 0, 31, 0, 0,
    ];
    query.extend(b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x01a\x03org\0\0\x01\0\x01");
    client.send(&query)?;
    let mut buf = [0; 512];
    let (n, peer) = server.recv_from(&mut buf)?;
    assert_eq!(&buf[..n], &query[28..]);
    let (replacement, new_client) = UnixDatagram::pair()?;
    new_client.set_read_timeout(Some(timeout))?;
    handle.replace_tun_fd(replacement.into_raw_fd())?;
    buf[2] |= 128;
    server.send_to(&buf[..n], peer)?;
    assert_eq!(new_client.recv(&mut buf)?, query.len());
    assert_eq!(&buf[28..31], &[1, 0x23, 0x81]);
    handle.set_dns_config(false, vec![])?;
    handle.set_exit_node(Some(peer_exit.clone()))?;
    let diag: serde_json::Value = serde_json::from_str(&handle.get_diagnostics()?)?;
    assert_eq!(diag["configured_exit_node"], peer_exit);
    assert!(diag["effective_exit_node"].is_null());
    assert_eq!(diag["exit_status"], "not_member");
    assert!(handle.set_dns_config(true, vec![]).is_err());
    handle.set_exit_node(None)?;
    let diag: serde_json::Value = serde_json::from_str(&handle.get_diagnostics()?)?;
    assert!(diag["configured_exit_node"].is_null());
    assert_eq!(diag["exit_status"], "disabled");
    handle.detach_tun()?;
    let diag: serde_json::Value = serde_json::from_str(&handle.get_diagnostics()?)?;
    assert_eq!(diag["tun_attached"], false);
    let (reattached, _) = UnixDatagram::pair()?;
    handle.replace_tun_fd(reattached.into_raw_fd())?;
    let diag: serde_json::Value = serde_json::from_str(&handle.get_diagnostics()?)?;
    assert_eq!(diag["tun_attached"], true);
    handle.shutdown()?;
    handle.shutdown()?;
    assert_eq!(rx.recv_timeout(timeout)?, "stopped");
    assert!(handle.notify_network_change().is_err());

    // Start directly without TUN (trusted Wi-Fi standby), then attach later
    let config = prepare_tunnel(AndroidConfig {
        identity_path: identity.display().to_string(),
        state_path: path.display().to_string(),
        allow_relay: false,
        dns_enabled: false,
        upstreams: Vec::new(),
        exit_bypass_cidrs: vec![],
        excluded_cidrs: Vec::new(),
        exit_node_id: None,
    })?;
    let (tx2, rx2) = mpsc::channel();
    let standby = start_tunnel(None, config, Box::new(Callback(tx2)))?;
    for event in ["starting", "192.168.20.0/24", "running"] {
        assert_eq!(rx2.recv_timeout(timeout)?, event);
    }
    fs::remove_file(&identity)?;
    let result = standby.check_update_available("1.0.0".into(), "android-x86_64".into());
    assert!(
        matches!(result, Err(MeshError::Failure { detail }) if detail.starts_with("request upgrade directive"))
    );
    let diag: serde_json::Value = serde_json::from_str(&standby.get_diagnostics()?)?;
    assert_eq!(diag["tun_attached"], false);
    let (attached, _) = UnixDatagram::pair()?;
    standby.replace_tun_fd(attached.into_raw_fd())?;
    let diag: serde_json::Value = serde_json::from_str(&standby.get_diagnostics()?)?;
    assert_eq!(diag["tun_attached"], true);
    standby.shutdown()?;
    assert_eq!(rx2.recv_timeout(timeout)?, "stopped");

    fs::remove_dir_all(dir)?;
    Ok(())
}
