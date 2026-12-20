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
    assert!(normalize_bypass_cidrs(vec!["::1".into()]).is_err());
    let plan = |modern, raw| {
        compute_android_exit_routes(
            vec!["10.203.0.0/24".into(), "10.204.0.0/24".into()],
            vec!["192.168.2.0/24".into()],
            vec!["8.8.8.8".into()],
            true,
            raw,
            modern,
        )
    };
    for modern in [true, false] {
        let p = plan(modern, vec!["8.0.0.0/8".into()]).unwrap();
        let nets = if modern {
            p.exclude_routes
        } else {
            p.add_routes
        };
        let s =
            mesh_tun::Ipv4RangeSet::new(&mesh_tun::parse_bypass_text(&nets.join(",")).ipv4_nets);
        for ip in [
            [8, 8, 8, 8],
            [10, 203, 0, 2],
            [10, 204, 0, 2],
            [192, 168, 2, 1],
        ] {
            assert_ne!(s.contains(ip.into()), modern)
        }
        assert_eq!(s.contains([10, 1, 2, 3].into()), modern);
        // Loopback 127.0.0.0/8 must never be passed to Android VpnService.Builder (addRoute or excludeRoute)
        assert!(!s.contains([127, 0, 0, 1].into()));
    }
    // Even with bypass_private=false and adjacent 126.0.0.0/8 bypassed, legacy complement must not emit 127.0.0.0/8
    let legacy = compute_android_exit_routes(
        vec!["10.203.0.0/24".into()],
        vec![],
        vec!["8.8.8.8".into()],
        false,
        vec!["126.0.0.0/8".into()],
        false,
    )
    .unwrap();
    let legacy_set = mesh_tun::Ipv4RangeSet::new(
        &mesh_tun::parse_bypass_text(&legacy.add_routes.join(",")).ipv4_nets,
    );
    assert!(!legacy_set.contains([127, 0, 0, 1].into()));
    assert!(
        plan(
            false,
            (0..1000)
                .map(|i| format!("11.{}.{}.1", i / 256, i % 256))
                .collect()
        )
        .is_err()
    );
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
        leaf_cert_der_hex: Some(hex::encode(cert.leaf_cert_der)),
        ca_cert_der_hex: Some(hex::encode(cert.ca_cert_der)),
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
