use super::*;
use std::time::Duration;

#[test]
fn injected_interfaces_replace_link_addresses() {
    let links = InjectedInterfaces::default();
    let old = "192.0.2.1".parse().unwrap();
    let new = "2001:db8::1".parse().unwrap();
    links.update(vec![old]);
    assert_eq!(links.addresses("tun0"), [old]);
    links.update(vec![new]);
    assert_eq!(links.addresses("tun0"), [new]);
    links.update(vec![]);
    assert!(links.addresses("tun0").is_empty());
}

#[test]
fn idle_slows_polling_and_probing() {
    let active = PowerMode::default();
    assert_eq!(active.poll_interval(1), Duration::from_secs(2));
    assert_eq!(active.poll_interval(5), Duration::from_secs(5));
    assert_eq!(active.probe_interval(), Duration::from_secs(1));
    assert_eq!(active.reconnect_interval(), Duration::from_millis(1500));
    assert_eq!(PowerMode::Idle.poll_interval(5), Duration::from_secs(120));
    assert_eq!(PowerMode::Idle.probe_interval(), Duration::from_secs(60));
    assert_eq!(
        PowerMode::Idle.reconnect_interval(),
        Duration::from_secs(120)
    );
}

#[tokio::test]
async fn stale_controller_recovers_from_verified_bootstrap() -> anyhow::Result<()> {
    let store = mesh_control::ControlStore::open_in_memory()?;
    let net = store.create_network("10.203.0.0/24", None, [0; 32])?;
    let uuid = &net.network_uuid_hex;
    let (tls, pin) = store.build_controller_tls(uuid)?;
    let local = "127.0.0.1:0".parse()?;
    let (addr, _rpc) = mesh_control::serve_control_rpc(local, tls, store.clone()).await?;
    let manifest = store.build_bootstrap_manifest(uuid, vec![format!("mesh://{addr}")], pin)?;
    let (bootstrap, _server) = mesh_bootstrap::serve_bootstrap_tcp(local, manifest).await?;
    let mut state: NodeNetworkState = serde_json::from_value(serde_json::json!({
        "network_id": net.network_id.encode(),
        "control_addr": "0.0.0.0:0",
        "control_cert_spki_sha256_hex": hex::encode(pin),
        "max_revision": 0
    }))?;
    state.bootstrap_addr = Some(bootstrap);
    let client = state.control_client()?;
    client.request_challenge(uuid).await?;
    state.remember_controller(&client);
    assert_eq!(state.control_addr, addr);
    Ok(())
}

#[test]
fn control_address_preserves_ipv6_and_rejects_missing_ports() {
    assert_eq!(
        parse_control_addr("mesh://[::1]:19401/path").unwrap(),
        "[::1]:19401".parse().unwrap()
    );
    assert!(parse_control_addr("https://127.0.0.1").is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn cached_node_intercepts_before_routing_across_tun_swap() -> anyhow::Result<()> {
    use chrono::Utc;
    use mesh_protocol::{
        DEFAULT_INNER_MTU, DeviceIdentity, MemberRecord, MemberRole, NetworkId, NetworkSnapshot,
        RootKeyFingerprint, SignedSnapshot, SignerDelegation,
    };
    use mesh_tun::MeshTun;
    use std::{
        fs,
        os::{fd::IntoRawFd, unix::net::UnixDatagram},
        sync::Arc,
    };
    struct Echo;
    impl PacketInterceptor for Echo {
        fn intercept(&self, packet: &[u8], _: &TunInjector) -> InterceptOutcome {
            match packet {
                b"query" => InterceptOutcome::Reply(bytes::Bytes::from_static(b"reply")),
                _ => InterceptOutcome::PassThrough,
            }
        }
    }
    let member = DeviceIdentity::generate();
    let root = DeviceIdentity::generate();
    let fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
    let network = NetworkId::new_random(fp, [0; 32]);
    let now = Utc::now().timestamp();
    let delegation = SignerDelegation::create(
        root.signing_key(),
        network.network_uuid,
        member.public_key_bytes(),
        "snapshot-signer",
        now - 1,
        now + 3600,
    )?;
    let ip = "10.203.0.11".parse()?;
    let other = DeviceIdentity::generate();
    let snapshot = NetworkSnapshot {
        peer_path_overrides: vec![mesh_protocol::PeerPathOverride {
            src_node_id: member.node_id(),
            dst_node_id: other.node_id(),
            relays: vec![],
        }],
        version: 1,
        network_uuid: network.network_uuid,
        root_fingerprint: fp,
        revision: 7,
        issued_at: now,
        expires_at: now + 600,
        inner_mtu: DEFAULT_INNER_MTU,
        network_cidr: "10.203.0.0/24".into(),
        members: vec![
            MemberRecord {
                node_id: member.node_id(),
                ed25519_pubkey: member.public_key_bytes(),
                virtual_ip: ip,
                roles: vec![MemberRole::Member],
                nickname: None,
                managed_ips: vec![],
            },
            MemberRecord {
                node_id: other.node_id(),
                ed25519_pubkey: other.public_key_bytes(),
                virtual_ip: "10.203.0.12".parse()?,
                roles: vec![MemberRole::Member],
                nickname: Some("offline".into()),
                managed_ips: vec![],
            },
        ],
        routes: vec![],
        ip_config: None,
    };
    let cert = mesh_transport::NetworkCa::generate("offline")?.issue_member_cert(&member)?;
    let state = NodeNetworkState {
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
    let dir = std::env::temp_dir().join(format!("mesh-node-{}", member.node_id()));
    let state_path = dir.join("network.json");
    let identity_path = dir.join("identity.pem");
    state.save(&state_path)?;
    assert_eq!(NodeNetworkState::load(&state_path)?.max_revision, 7);
    fs::write(&identity_path, member.to_pkcs8_pem()?)?;
    let config = NodeConfig {
        relay_up_mbps: None,
        relay_down_mbps: None,
        allow_relay: false,
        identity_path,
        state_path,
        tun_name: "vpn".into(),
        quic_port: 0,
        tcp_port: 0,
        poll_secs: 5,
        advertise_ip: None,
        exclude_cidr: Vec::new(),
        per_flow_fallback: false,
        skip_conflict_check: false,
        exit_node: None,
        exit_bypass: Default::default(),
        exit_bypass_cidrs: vec![],
    };
    let pair = move || -> anyhow::Result<_> {
        let (device, peer) = UnixDatagram::pair()?;
        peer.set_nonblocking(true)?;
        let tun = unsafe { MeshTun::from_raw_fd(device.into_raw_fd(), ip, 24, DEFAULT_INNER_MTU) }?;
        Ok((tun, tokio::net::UnixDatagram::from_std(peer)?))
    };
    let (tun, peer) = pair()?;
    let platform = NodePlatform {
        open_tun: Box::new(move |_| Ok(Some(tun))),
        interceptor: Some(Arc::new(Echo)),
        interfaces: Arc::new(InjectedInterfaces::default()),
        ..Default::default()
    };
    let handle = start_node(config, platform).await?;
    let target = other.node_id().to_hex();
    assert_eq!(
        handle.path_overrides().await["effective"][0]["source"],
        "controller"
    );
    assert!(
        handle
            .set_local_path_override("offline", vec![target.clone()])
            .await
            .is_err()
    );
    handle.set_local_path_override("offline", vec![]).await?;
    let persisted = NodeNetworkState::load(&dir.join("network.json"))?;
    assert!(persisted.local_path_overrides[&target].is_empty());
    let routes = handle.topology().await;
    assert_eq!(routes[0]["manual_source"], "local");
    assert_eq!(routes[0]["mode"], "manual");
    assert_eq!(routes[0]["available"], false);
    assert!(routes[0]["cost_ms"].is_null());
    let err = handle
        .ping(crate::ping::PingRequest {
            target: target.clone(),
            seq: 1,
            timeout_ms: 100,
            all_paths: true,
        })
        .await
        .unwrap_err();
    assert!(err.to_string().contains("manual path unavailable"));
    let drops = &handle.diagnostics.datagram_drops;
    let before = drops.load(std::sync::atomic::Ordering::Relaxed);
    peer.send(&[
        0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 203, 0, 11, 10, 203, 0, 12, 0, 1, 0, 2, 0, 8,
        0, 0,
    ])
    .await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while drops.load(std::sync::atomic::Ordering::Relaxed) == before {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(handle.clear_local_path_override("10.203.0.12").await?);
    assert!(!handle.clear_local_path_override(&target).await?);
    assert_eq!(handle.topology().await[0]["manual_source"], "controller");
    assert!(
        NodeNetworkState::load(&dir.join("network.json"))?
            .local_path_overrides
            .is_empty()
    );
    let snap = handle.snapshot().await;
    assert_eq!(snap["revision"], 7);
    assert!(snap["exit_node"].is_null());
    assert!(snap["configured_exit_node"].is_null());
    assert!(snap["effective_exit_node"].is_null());
    assert_eq!(snap["exit_status"], "disabled");
    assert!(handle.set_exit_node(Some(member.node_id())).await.is_err());
    handle.set_exit_node(Some(other.node_id())).await?;
    handle
        .set_exit_bypass_config(crate::ExitBypassConfig {
            manual_cidrs: vec!["9.9.9.9,8.8.8.8".into()],
            ..Default::default()
        })
        .await?;
    assert_eq!(handle.snapshot().await["exit_bypass_count"], 1);
    let saved = NodeNetworkState::load(&dir.join("network.json"))?;
    assert_eq!(saved.exit_node, Some(other.node_id()));
    assert_eq!(saved.exit_bypass.manual_cidrs, ["9.9.9.9,8.8.8.8"]);
    let snap = handle.snapshot().await;
    assert_eq!(snap["exit_node"], other.node_id().to_hex());
    assert_eq!(snap["configured_exit_node"], other.node_id().to_hex());
    assert_eq!(snap["effective_exit_node"], other.node_id().to_hex());
    assert_eq!(snap["exit_status"], "unreachable");
    let unknown = DeviceIdentity::generate().node_id();
    handle.set_exit_node(Some(unknown)).await?;
    let snap = handle.snapshot().await;
    assert_eq!(snap["configured_exit_node"], unknown.to_hex());
    assert!(snap["effective_exit_node"].is_null());
    assert!(snap["exit_node"].is_null());
    assert_eq!(snap["exit_status"], "not_member");
    handle.set_exit_node(None).await?;
    let snap = handle.snapshot().await;
    assert!(snap["exit_node"].is_null());
    assert_eq!(snap["exit_status"], "disabled");
    for target in ["offline", "10.203.0.12", &other.node_id().short_hex()] {
        let error = handle
            .ping(crate::ping::PingRequest {
                target: target.into(),
                seq: 1,
                timeout_ms: 100,
                all_paths: false,
            })
            .await
            .unwrap_err();
        assert!(error.to_string().contains("unreachable"), "{error}");
    }
    let session = handle.diagnostics.sessions.read().await[&other.node_id()].clone();
    let exchange = async |peer: &tokio::net::UnixDatagram| -> anyhow::Result<()> {
        peer.send(b"query").await?;
        let mut buf = [0; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.recv(&mut buf)).await??;
        assert_eq!(&buf[..n], b"reply");
        Ok(())
    };
    exchange(&peer).await?;
    handle.set_power_mode(PowerMode::Idle);
    handle.notify_network_change();
    let (tun, peer2) = pair()?;
    handle.replace_tun(tun).await?;
    assert!(Arc::ptr_eq(
        &session,
        &handle.diagnostics.sessions.read().await[&other.node_id()]
    ));
    exchange(&peer2).await?;

    // P1-2: Detach TUN while keeping background sessions alive — ALL 4 outbound workers
    // (including inactive workers 1..3 on a single-queue TUN) MUST have dropped their strong
    // `Arc<MeshTun>` BEFORE `detach_tun()` returns, closing the underlying fd immediately!
    handle.detach_tun().await?;
    assert!(
        peer2.send(b"after-detach").await.is_err(),
        "detached TUN fd must already be closed when detach_tun() returns (no leaked strong Arc<MeshTun>)"
    );
    let snap = handle.snapshot().await;
    assert_eq!(snap["tun_attached"], false);
    assert!(Arc::ptr_eq(
        &session,
        &handle.diagnostics.sessions.read().await[&other.node_id()]
    ));
    let (tun, peer3) = pair()?;
    handle.replace_tun(tun).await?;
    let snap = handle.snapshot().await;
    assert_eq!(snap["tun_attached"], true);
    exchange(&peer3).await?;

    tokio::time::timeout(Duration::from_secs(2), handle.shutdown()).await??;
    fs::remove_dir_all(dir)?;
    Ok(())
}

/// P1-1 regression test: `outbound_queue`'s `Weak<MeshTun>` cache MUST be invalidated on every
/// `tun_rx.changed()` wakeup, even when another strong `Arc<MeshTun>` to the old TUN is still
/// alive (otherwise `has_changed()` returns `false` and `cached_tun.upgrade()` pins the worker
/// onto the obsolete TUN across replacement or blocks `OutboundDrain::wait_idle()` across detach).
#[cfg(unix)]
#[tokio::test]
async fn outbound_queue_invalidates_cached_tun_when_old_arc_remains_alive() -> anyhow::Result<()> {
    use chrono::Utc;
    use mesh_protocol::{
        DEFAULT_INNER_MTU, DeviceIdentity, MemberRecord, MemberRole, NetworkId, NetworkSnapshot,
        RootKeyFingerprint,
    };
    use mesh_tun::MeshTun;
    use std::{
        collections::HashMap,
        os::{fd::IntoRawFd, unix::net::UnixDatagram},
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64},
        },
    };

    struct TagInterceptor;
    impl PacketInterceptor for TagInterceptor {
        fn intercept(&self, packet: &[u8], _: &TunInjector) -> InterceptOutcome {
            InterceptOutcome::Reply(bytes::Bytes::copy_from_slice(packet))
        }
    }

    let ip: std::net::Ipv4Addr = "10.204.0.1".parse()?;
    let pair = move || -> anyhow::Result<(Arc<MeshTun>, tokio::net::UnixDatagram)> {
        let (a, b) = UnixDatagram::pair()?;
        b.set_nonblocking(true)?;
        let tun = unsafe { MeshTun::from_raw_fd(a.into_raw_fd(), ip, 24, DEFAULT_INNER_MTU) }?;
        Ok((Arc::new(tun), tokio::net::UnixDatagram::from_std(b)?))
    };

    let member = DeviceIdentity::generate();
    let root = DeviceIdentity::generate();
    let fp = RootKeyFingerprint::from_verifying_key(&root.verifying_key());
    let network = NetworkId::new_random(fp, [0; 32]);
    let now = Utc::now().timestamp();
    let snapshot = NetworkSnapshot {
        version: 1,
        network_uuid: network.network_uuid,
        root_fingerprint: fp,
        revision: 1,
        issued_at: now - 1,
        expires_at: now + 3600,
        inner_mtu: DEFAULT_INNER_MTU,
        network_cidr: "10.204.0.0/24".into(),
        members: vec![MemberRecord {
            node_id: member.node_id(),
            ed25519_pubkey: member.public_key_bytes(),
            nickname: Some("self".into()),
            roles: vec![MemberRole::Member],
            virtual_ip: ip,
            managed_ips: Vec::new(),
        }],
        routes: Vec::new(),
        peer_path_overrides: Vec::new(),
        ip_config: None,
    };
    let diag = crate::diagnostics::Diagnostics {
        pings: crate::ping::PingWaiters::default(),
        topology: Arc::new(tokio::sync::RwLock::new(
            mesh_dataplane::TopologyRouter::new(member.node_id(), ip),
        )),
        local_node_id: member.node_id(),
        local_ips: Arc::new(tokio::sync::RwLock::new(vec!["10.204.0.1/32".parse()?])),
        pair_keys: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        mtu: Arc::new(AtomicU16::new(DEFAULT_INNER_MTU)),
        policy_issued_at: Arc::new(AtomicI64::new(now)),
        policy_expired: Arc::new(AtomicBool::new(false)),
        tun_attached: Arc::new(AtomicBool::new(true)),
        datagram_drops: Arc::new(AtomicU64::new(0)),
        sessions: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        snapshot: Arc::new(tokio::sync::RwLock::new(snapshot)),
        routing_table: Arc::new(tokio::sync::RwLock::new(mesh_tun::RoutingTable::default())),
        exit_node: Arc::new(tokio::sync::RwLock::new(None)),
        policy_lock: Arc::new(tokio::sync::Mutex::new(())),
    };
    let routing_table = Arc::new(tokio::sync::RwLock::new(mesh_tun::RoutingTable::default()));
    let policy_rev = Arc::new(AtomicU64::new(1));
    let (injector, mut inj_rx) = TunInjector::channel(16);
    let drain = crate::packets::OutboundDrain::default();

    let (old_tun, old_peer) = pair()?;
    let (new_tun, new_peer) = pair()?;
    let (tun_tx, tun_rx0) = tokio::sync::watch::channel(Some(old_tun.clone()));
    let tun_rx1 = tun_tx.subscribe();

    // Spawn BOTH an active worker (queue 0) and an inactive worker (queue 1 >= queue_count 1).
    let w0 = {
        let routing_table = routing_table.clone();
        let policy_rev = policy_rev.clone();
        let diag = diag.clone();
        let injector = injector.clone();
        let drain = drain.clone();
        tokio::spawn(async move {
            let interceptor = TagInterceptor;
            crate::packets::outbound_queue(
                0,
                tun_rx0,
                &routing_table,
                &policy_rev,
                &diag,
                Some(&interceptor),
                &injector,
                &drain,
            )
            .await
        })
    };
    let w1 = {
        let routing_table = routing_table.clone();
        let policy_rev = policy_rev.clone();
        let diag = diag.clone();
        let injector = injector.clone();
        let drain = drain.clone();
        tokio::spawn(async move {
            let interceptor = TagInterceptor;
            crate::packets::outbound_queue(
                1,
                tun_rx1,
                &routing_table,
                &policy_rev,
                &diag,
                Some(&interceptor),
                &injector,
                &drain,
            )
            .await
        })
    };

    // 1. Prime worker 0 on old_tun so its `cached_tun` Weak points to `old_tun`.
    old_peer.send(b"from-old").await?;
    let msg = tokio::time::timeout(Duration::from_secs(1), inj_rx.recv())
        .await?
        .expect("expected reply from old_tun");
    assert_eq!(msg.as_ref(), b"from-old");

    // 2. Replace TUN while holding `old_tun` alive externally (simulating another worker still
    //    holding the old Arc<MeshTun>). Worker 0 MUST switch to `new_tun`, not re-upgrade `old_tun`!
    tun_tx.send_replace(Some(new_tun.clone()));
    new_peer.send(b"from-new").await?;
    let msg = tokio::time::timeout(Duration::from_secs(1), inj_rx.recv())
        .await?
        .expect("worker stayed pinned on stale old_tun instead of reading new_tun");
    assert_eq!(msg.as_ref(), b"from-new");

    // 3. Detach TUN while holding BOTH `old_tun` and `new_tun` alive externally. Both workers
    //    MUST observe `None` and drop their `_active_guard`, allowing `wait_idle()` to complete!
    tun_tx.send_replace(None);
    tokio::time::timeout(Duration::from_secs(1), drain.wait_idle())
        .await
        .expect("OutboundDrain::wait_idle hung because a worker upgraded a stale cached_tun");

    drop(tun_tx);
    w0.await??;
    w1.await??;
    drop(old_tun);
    drop(new_tun);
    Ok(())
}
