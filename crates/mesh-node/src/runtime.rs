use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use ipnet::Ipv4Net;
use mesh_control::ControlClient;
use mesh_dataplane::{PeerSession, SchedulerConfig, SchedulingMode};
use mesh_protocol::{
    CandidateTransport, DeviceIdentity, EndpointCandidate, NetworkId, NetworkSnapshot, NodeId,
    SnapshotVerifierState,
};
use mesh_transport::{
    ALPN_MESH_DATA, MemberCertBundle, QuicTransport, TcpPeerListener, build_client_config,
    build_server_config,
};
use mesh_tun::{MeshTun, RoutingTable, TunConfig, validate_subnet_routes};
use rustls::pki_types::CertificateDer;
use tokio::sync::{RwLock, mpsc};
use tracing::{debug, info, warn};

use crate::{NodeNetworkState, NodePlatform, PowerMode, diagnostics::Diagnostics};
use tokio::sync::{oneshot, watch};

mod exit;
mod paths;
use paths::effective_manual_overrides;

pub struct NodeConfig {
    pub allow_relay: bool,
    pub relay_up_mbps: Option<f32>,
    pub relay_down_mbps: Option<f32>,
    pub identity_path: PathBuf,
    pub state_path: PathBuf,
    pub tun_name: String,
    pub quic_port: u16,
    pub tcp_port: u16,
    pub poll_secs: u64,
    pub advertise_ip: Option<IpAddr>,
    pub exclude_cidr: Vec<ipnet::IpNet>,
    pub per_flow_fallback: bool,
    pub skip_conflict_check: bool,
    pub exit_node: Option<NodeId>,
    pub exit_bypass: crate::ExitBypassConfig,
    pub exit_bypass_cidrs: Vec<Ipv4Net>,
}

#[derive(Clone)]
pub struct NodeRuntimeHandle {
    pub(crate) exit_policy: exit::ExitPolicy,
    tun: watch::Receiver<Option<Arc<MeshTun>>>,
    refresh_lock: Arc<tokio::sync::Mutex<()>>,
    refresh_signal: Arc<tokio::sync::Notify>,
    pub(crate) diagnostics: Diagnostics,
    state_path: PathBuf,
    saved_state: Arc<tokio::sync::Mutex<NodeNetworkState>>,
    local_path_overrides: Arc<RwLock<paths::LocalPaths>>,
    routing_table: Arc<RwLock<RoutingTable>>,
    policy_revision: Arc<AtomicU64>,
    policy_lock: Arc<tokio::sync::Mutex<()>>,
    power: watch::Sender<PowerMode>,
    network: watch::Sender<()>,
    stop: watch::Sender<bool>,
    replace: mpsc::Sender<(Option<MeshTun>, oneshot::Sender<Result<()>>)>,
    done: watch::Receiver<Option<Result<(), String>>>,
}

impl NodeRuntimeHandle {
    pub async fn configured_exit_node(&self) -> Option<NodeId> {
        *self.diagnostics.exit_node.read().await
    }

    pub async fn set_exit_node(&self, exit_node: Option<NodeId>) -> Result<()> {
        anyhow::ensure!(
            exit_node != Some(self.diagnostics.local_node_id),
            "cannot use local node as exit node"
        );
        self.update_exit(Some(exit_node), None, true).await
    }
    pub fn set_power_mode(&self, mode: PowerMode) {
        self.power.send_if_modified(|old| {
            let changed = *old != mode;
            *old = mode;
            changed
        });
    }
    pub fn notify_network_change(&self) {
        self.network.send_replace(());
    }
    pub async fn replace_tun(&self, tun: MeshTun) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.replace
            .send((Some(tun), tx))
            .await
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await?
    }
    pub async fn detach_tun(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.replace
            .send((None, tx))
            .await
            .map_err(|_| anyhow!("node stopped"))?;
        rx.await?
    }
    pub async fn wait(&self) -> Result<()> {
        let mut done = self.done.clone();
        let result = done
            .wait_for(Option::is_some)
            .await
            .context("node task terminated")?
            .clone()
            .unwrap();
        result.map_err(anyhow::Error::msg)
    }
    pub async fn shutdown(&self) -> Result<()> {
        self.stop.send_replace(true);
        self.wait().await
    }
}

pub struct PreparedTunnel {
    pub virtual_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub mtu: u16,
    pub overlay_cidr: Ipv4Net,
    pub approved_subnets: BTreeSet<Ipv4Net>,
}

struct Startup {
    identity: DeviceIdentity,
    state: NodeNetworkState,
    network_id: NetworkId,
    client: ControlClient,
    cert_bundle: MemberCertBundle,
    verifier_state: SnapshotVerifierState,
    initial_snapshot: NetworkSnapshot,
    tunnel: PreparedTunnel,
}

pub async fn prepare_node_tunnel(args: &NodeConfig) -> Result<PreparedTunnel> {
    Ok(load_startup(args).await?.tunnel)
}

async fn load_startup(args: &NodeConfig) -> Result<Startup> {
    let pem = std::fs::read_to_string(&args.identity_path)
        .with_context(|| format!("read identity {}", args.identity_path.display()))?;
    let identity = DeviceIdentity::from_pkcs8_pem(&pem)?;
    let local_node_id = identity.node_id();

    let mut state = NodeNetworkState::load(&args.state_path)?;
    let network_id = NetworkId::decode(&state.network_id)?;
    let uuid_hex = hex::encode(network_id.network_uuid);
    let client = state.control_client()?;

    // Obtain or load operational member cert bundle (via CSR if not yet cached)
    let (cert_bundle, virtual_ip) = if let (Some(leaf_hex), Some(ca_hex), Some(ip)) = (
        state.leaf_cert_der_hex.as_ref(),
        state.ca_cert_der_hex.as_ref(),
        state.virtual_ip,
    ) {
        let (_, leaf_key_der) = mesh_transport::create_member_csr_pem(&identity)?;
        (
            MemberCertBundle {
                node_id: local_node_id,
                ca_cert_der: CertificateDer::from(hex::decode(ca_hex)?),
                leaf_cert_der: CertificateDer::from(hex::decode(leaf_hex)?),
                leaf_key_der,
            },
            ip,
        )
    } else {
        info!("requesting member certificate via CSR from controller");
        let (bundle, ip) = client
            .issue_or_renew_credentials(&uuid_hex, &identity)
            .await
            .map_err(|err| match err {
                mesh_control::ControlError::Unauthorized(reason) => {
                    anyhow::anyhow!("controller denied credentials: {reason}")
                }
                other => anyhow::Error::new(other),
            })?;
        state.remember_controller(&client);
        state.virtual_ip = Some(ip);
        state.leaf_cert_der_hex = Some(hex::encode(bundle.leaf_cert_der.as_ref()));
        state.ca_cert_der_hex = Some(hex::encode(bundle.ca_cert_der.as_ref()));
        state.save(&args.state_path)?;
        (bundle, ip)
    };

    // Fetch initial signed snapshot (or fall back to cached snapshot if controller is offline)
    let mut verifier_state = SnapshotVerifierState {
        max_revision: state.max_revision,
        last_payload_cbor: state
            .cached_snapshot
            .as_ref()
            .map(|s| s.payload_cbor.clone()),
    };
    let now = Utc::now().timestamp();
    let initial_snapshot = match client.get_snapshot(&uuid_hex).await {
        Ok(signed) => {
            let verified = signed.verify(&network_id.key(), now, Some(&mut verifier_state))?;
            state.max_revision = verifier_state.max_revision;
            state.cached_snapshot = Some(signed);
            state.remember_controller(&client);
            state.save(&args.state_path)?;
            verified
        }
        Err(e) => {
            warn!(error = %e, "controller unreachable on startup; trying cached snapshot");
            let cached = state
                .cached_snapshot
                .as_ref()
                .ok_or_else(|| anyhow!("controller unreachable and no cached snapshot"))?;
            cached.verify(&network_id.key(), now, Some(&mut verifier_state))?
        }
    };

    let member = initial_snapshot
        .member_by_node_id(&local_node_id)
        .context("this node is not an active member in the current snapshot")?;
    anyhow::ensure!(
        member.virtual_ip == virtual_ip,
        "credential IP differs from snapshot"
    );
    let overlay_net: Ipv4Net = initial_snapshot.network_cidr.parse()?;
    let tunnel = PreparedTunnel {
        virtual_ip,
        prefix_len: overlay_net.prefix_len(),
        mtu: initial_snapshot.inner_mtu,
        overlay_cidr: overlay_net.trunc(),
        approved_subnets: validate_subnet_routes(overlay_net, &initial_snapshot.routes)?
            .into_iter()
            .map(|(net, _, _)| net)
            .collect(),
    };
    Ok(Startup {
        identity,
        state,
        network_id,
        client,
        cert_bundle,
        verifier_state,
        initial_snapshot,
        tunnel,
    })
}

pub async fn start_node(args: NodeConfig, platform: NodePlatform) -> Result<NodeRuntimeHandle> {
    let Startup {
        identity,
        state,
        network_id,
        client,
        cert_bundle,
        verifier_state,
        initial_snapshot,
        tunnel,
    } = load_startup(&args).await?;
    let local_node_id = identity.node_id();
    let boot_epoch: u64 = rand::random();
    let uuid_hex = hex::encode(network_id.network_uuid);
    let PreparedTunnel {
        virtual_ip,
        overlay_cidr: overlay_net,
        mtu: inner_mtu,
        ..
    } = tunnel;

    // Open L3 TUN device
    let mut tun_cfg = TunConfig::new(&args.tun_name, virtual_ip, overlay_net.prefix_len());
    tun_cfg.mtu = inner_mtu;
    tun_cfg.skip_conflict_check = args.skip_conflict_check;
    let tun = (platform.open_tun)(&tun_cfg)?.map(Arc::new);
    if let Some(tun) = tun.as_deref() {
        ensure_tun(tun, &tun_cfg)?;
    }
    let tun_attached = Arc::new(AtomicBool::new(tun.is_some()));

    // Build initial routing table & reconcile approved subnet routes
    anyhow::ensure!(
        args.exit_node != Some(local_node_id),
        "cannot use local node as exit node"
    );
    let exit_node = Arc::new(RwLock::new(args.exit_node));
    let initial_exit = resolve_exit_node(local_node_id, args.exit_node, &initial_snapshot);
    let mut rules = crate::bypass_rules::Rules::load(&args.state_path, args.exit_bypass.clone())?;
    rules.raw.extend_from_slice(&args.exit_bypass_cidrs);
    let exit_policy = exit::ExitPolicy {
        routes: platform.routes.clone(),
        rules: Arc::new(RwLock::new(rules)),
        overlay: overlay_net,
        cleanup_pending: Arc::new(AtomicBool::new(false)),
    };
    let mut initial_rt = build_routing_table(overlay_net, &initial_snapshot, initial_exit)?;
    let mut applied_routes = None;
    let mut reconcile = move |tun: Option<&MeshTun>, snapshot: &NetworkSnapshot| {
        let desired = extract_subnet_set(overlay_net, snapshot);
        if applied_routes.as_ref() == Some(&desired) {
            return;
        }
        match platform.routes.reconcile(tun, &desired) {
            Ok(()) => applied_routes = Some(desired),
            Err(e) => {
                applied_routes = None;
                warn!(error = %e, "failed to reconcile subnet routes");
            }
        }
    };
    reconcile(tun.as_deref(), &initial_snapshot);
    exit_policy.apply(
        tun.as_deref(),
        &initial_snapshot,
        &mut initial_rt,
        &*exit_policy.rules.read().await,
    )?;
    if let Some(hook) = &platform.interceptor {
        hook.update_members(&initial_snapshot.members);
    }
    let routing_table = Arc::new(RwLock::new(initial_rt));
    let current_snapshot = Arc::new(RwLock::new(initial_snapshot.clone()));
    let policy_issued_at = Arc::new(AtomicI64::new(initial_snapshot.issued_at));
    let policy_revision = Arc::new(AtomicU64::new(initial_snapshot.revision));
    let policy_expired = Arc::new(AtomicBool::new(false));
    let datagram_drops = Arc::new(AtomicU64::new(0));

    let server_tls = build_server_config(&cert_bundle, ALPN_MESH_DATA)?;
    let client_tls = build_client_config(&cert_bundle, ALPN_MESH_DATA)?;

    let (tun_tx, tun_rx) = watch::channel(tun);
    let tun_tx = Arc::new(tun_tx);
    let bind_server = server_tls.clone();
    let bind_client = client_tls.clone();
    let bind = move || {
        let server_tls = bind_server.clone();
        let client_tls = bind_client.clone();
        async move {
            // Start dual-stack [::] QUIC & TCP listeners (accepts BOTH IPv4 and IPv6; falls back to 0.0.0.0 if IPv6 disabled)
            let quic_bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), args.quic_port);
            let quic_bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), args.quic_port);
            let quic_ep = Arc::new(
                QuicTransport::bind(quic_bind_v6, server_tls.clone(), client_tls.clone()).or_else(
                    |_| QuicTransport::bind(quic_bind_v4, server_tls.clone(), client_tls.clone()),
                )?,
            );

            let tcp_bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), args.tcp_port);
            let tcp_bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), args.tcp_port);
            let tcp_listener =
                match TcpPeerListener::bind(tcp_bind_v6, server_tls.clone(), inner_mtu).await {
                    Ok(l) => l,
                    Err(_) => {
                        TcpPeerListener::bind(tcp_bind_v4, server_tls.clone(), inner_mtu).await?
                    }
                };
            info!(
                %virtual_ip,
                quic_listen = %quic_ep.local_addr()?,
                tcp_listen = %tcp_listener.local_addr()?,
                mtu = inner_mtu,
                "dynamic mesh daemon started (dual-stack IPv4/IPv6, TLS 1.3 + X25519MLKEM768)"
            );

            Ok::<_, anyhow::Error>((quic_ep, tcp_listener))
        }
    };
    let listeners = bind().await?;
    let (inbound_tx, inbound_rx) = mpsc::channel::<(NodeId, bytes::Bytes)>(4096);
    let sched_mode = if args.per_flow_fallback {
        SchedulingMode::PerFlowFallback
    } else {
        SchedulingMode::PerPacket
    };
    let sessions: Arc<RwLock<HashMap<NodeId, Arc<PeerSession>>>> =
        Arc::new(RwLock::new(HashMap::new()));

    // Ensure PeerSessions exist for all active peers in snapshot
    let fast_sink = crate::packets::make_dynamic_fast_sink(
        Arc::downgrade(&tun_tx),
        routing_table.clone(),
        policy_expired.clone(),
        datagram_drops.clone(),
    );
    let allow_relay = args.allow_relay;
    let relay_up_mbps = args.relay_up_mbps;
    let relay_down_mbps = args.relay_down_mbps;
    let vip_to_node = Arc::new(RwLock::new(crate::forwarding::members(&initial_snapshot)));
    let topology_router = Arc::new(RwLock::new(mesh_dataplane::TopologyRouter::new(
        local_node_id,
        virtual_ip,
    )));
    let paths = paths::decode(&state, local_node_id)?;
    topology_router
        .write()
        .await
        .set_manual_overrides(effective_manual_overrides(
            local_node_id,
            &initial_snapshot,
            &paths,
        ));
    let local_path_overrides = Arc::new(RwLock::new(paths));
    let pings = crate::ping::PingWaiters::default();
    let forward_rx = crate::forwarding::Forwarder {
        pings: pings.clone(),
        topology: topology_router.clone(),
        local: virtual_ip,
        mtu: inner_mtu,
        allow_relay,
        expired: policy_expired.clone(),
        members: vip_to_node.clone(),
        routing_table: Some(routing_table.clone()),
        sessions: Arc::downgrade(&sessions),
        fast_sink: Some(fast_sink.0.clone()),
        inbound: inbound_tx.clone(),
    }
    .start();
    sync_peer_sessions(
        &sessions,
        &initial_snapshot,
        local_node_id,
        boot_epoch,
        sched_mode,
        &inbound_tx,
        &fast_sink,
        &forward_rx,
    )
    .await;

    let policy_lock = Arc::new(tokio::sync::Mutex::new(()));
    let diagnostics = Diagnostics {
        pings,
        local_node_id,
        local_ip: virtual_ip,
        mtu: inner_mtu,
        policy_issued_at: policy_issued_at.clone(),
        policy_expired: policy_expired.clone(),
        tun_attached: tun_attached.clone(),
        datagram_drops: datagram_drops.clone(),
        sessions: sessions.clone(),
        snapshot: current_snapshot.clone(),
        routing_table: routing_table.clone(),
        topology: topology_router.clone(),
        exit_node: exit_node.clone(),
        policy_lock: policy_lock.clone(),
    };

    let (power, mut modes) = watch::channel(PowerMode::Active);
    let mut probe_modes = modes.clone();
    let (expiry, mut deadlines) = watch::channel(initial_snapshot.expires_at);
    let (network, mut changes) = watch::channel(());
    let (stop, mut stopped) = watch::channel(false);
    let (replace, mut replacements) =
        mpsc::channel::<(Option<MeshTun>, oneshot::Sender<Result<()>>)>(1);
    let (finished, done) = watch::channel(None);
    let saved_state = Arc::new(tokio::sync::Mutex::new(state));
    let handle = NodeRuntimeHandle {
        exit_policy: exit_policy.clone(),
        tun: tun_rx.clone(),
        refresh_lock: Default::default(),
        refresh_signal: Default::default(),
        saved_state: saved_state.clone(),
        state_path: args.state_path.clone(),
        local_path_overrides: local_path_overrides.clone(),
        diagnostics: diagnostics.clone(),
        routing_table: routing_table.clone(),
        policy_revision: policy_revision.clone(),
        policy_lock: policy_lock.clone(),
        power,
        network,
        stop,
        replace,
        done,
    };

    let worker = async move {
        let result: Result<()> = async {
            let inbound = crate::packets::inbound(tun_rx.clone(), inbound_rx, &routing_table, &diagnostics);
            let (injector, packets) = crate::TunInjector::channel(256);
            let inject = crate::packets::inject(tun_rx.clone(), packets, &diagnostics);
            let outbound = crate::packets::outbound(
                tun_rx,
                &routing_table,
                &policy_revision,
                &diagnostics,
                platform.interceptor.as_deref(),
                &injector,
            );
            let filter = crate::path_filter::PathFilter(&args.exclude_cidr);
            let discovery = crate::discovery::Discovery {
                filter,
                sessions: &sessions,
                local_node_id,
                inner_mtu,
                tls: &client_tls,
                server_tls: &server_tls,
            };
            let probes = async {
                while probe_modes.changed().await.is_ok() {
                    let mode = *probe_modes.borrow_and_update();
                    for session in sessions.read().await.values() {
                        session.set_probe_interval(mode.probe_interval());
                    }
                }
            };
            let enforce_expiry = async {
                loop {
                    let deadline = *deadlines.borrow_and_update();
                    let remaining = deadline.saturating_sub(Utc::now().timestamp());
                    if remaining < 0 {
                        policy_expired.store(true, Ordering::Relaxed);
                        if deadlines.changed().await.is_err() { break; }
                    } else {
                        tokio::select! {
                            _ = deadlines.changed() => {},
                            _ = tokio::time::sleep(std::time::Duration::from_secs(remaining as u64 + 1)) => {},
                        }
                    }
                }
            };
            let reconfigure = async {
                while let Some((tun, ack)) = replacements.recv().await {
                    let result = match tun {
                        Some(tun) => ensure_tun(&tun, &tun_cfg).map(|()| {
                            tun_tx.send_replace(Some(Arc::new(tun)));
                            tun_attached.store(true, Ordering::Release);
                        }),
                        None => {
                            tun_tx.send_replace(None);
                            tun_attached.store(false, Ordering::Release);
                            Ok(())
                        }
                    };
                    let _ = ack.send(result);
                }
            };
            let mut verifier = verifier_state;
            let adv_ip = args.advertise_ip;
            let (endpoints, mut cached) = watch::channel(Arc::new(crate::discovery::Endpoints::new()));
            let mut publish_changes = changes.clone();
            let physical_ips = || {
                if args.exclude_cidr.is_empty() && adv_ip.is_some() {
                    adv_ip.into_iter().collect()
                } else {
                    platform.interfaces.addresses(&args.tun_name)
                }
            };
            let mut control = async |actual_quic_port: u16, actual_tcp_port: u16, mut reflected: tokio::sync::watch::Receiver<Option<SocketAddrV4>>| {
                let mut cached_topology_reports = Vec::<mesh_protocol::NodeLinkReport>::new();
                let mut interval = tokio::time::interval(modes.borrow_and_update().poll_interval(args.poll_secs));
                loop {
                    tokio::select! {
                        _ = interval.tick() => {},
                        Ok(()) = reflected.changed(), if adv_ip.is_none() => {},
                        changed = modes.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            let mode = *modes.borrow_and_update();
                            interval = tokio::time::interval(mode.poll_interval(args.poll_secs));
                            if mode == PowerMode::Idle {
                                interval.reset();
                            }
                            continue;
                        }
                        Ok(()) = publish_changes.changed() => {},
                    }
                    #[cfg(target_os = "windows")]
                    {
                        let _guard = policy_lock.lock().await;
                        let configured_exit = *exit_node.read().await;
                        let snap = current_snapshot.read().await;
                        let effective_exit = resolve_exit_node(local_node_id, configured_exit, &snap);
                        let current_exit = routing_table.read().await.exit_node();
                        let needs_cleanup = exit_policy.cleanup_pending.load(Ordering::Acquire);
                        if effective_exit.is_some() || current_exit.is_some() || needs_cleanup {
                            if let Ok(mut next_rt) =
                                build_routing_table(overlay_net, &snap, effective_exit)
                            {
                                let current = tun_tx.borrow().clone();
                                let rules = exit_policy.rules.read().await;
                                match exit_policy.apply(
                                    current.as_deref(),
                                    &snap,
                                    &mut next_rt,
                                    &rules,
                                ) {
                                    Ok(()) => {
                                        *routing_table.write().await = next_rt;
                                    }
                                    Err(e) => {
                                        warn!(error = %e, "failed to refresh Windows exit routes after gateway check");
                                    }
                                }
                            }
                        }
                    }

                    let local_phys_ips = physical_ips();
                    let advertised = adv_ip.map(|ip| vec![ip]).unwrap_or_else(|| local_phys_ips.clone());
                    let mapped = *reflected.borrow_and_update();
                    let now = Utc::now().timestamp();

                    // 1. Publish own local physical candidates (excluding loopback & own TUN)
                    let own_cands =
                        discover_local_candidates(advertised, mapped, filter, actual_quic_port, actual_tcp_port, now);
                    if let Err(e) = client.put_endpoints(&uuid_hex, local_node_id, own_cands, 60).await {
                        debug!(error = %e, "put_endpoints failed (controller may be offline)");
                    }

                    // 2. Poll signed snapshot & enforce anti-rollback / revocation / expiry
                    match client.get_snapshot(&uuid_hex).await {
                        Ok(signed) => match signed.verify(&network_id.key(), Utc::now().timestamp(), Some(&mut verifier)) {
                            Ok(new_snap) => {
                                policy_issued_at.store(new_snap.issued_at, Ordering::Relaxed);
                                expiry.send_replace(new_snap.expires_at);
                                policy_expired.store(false, Ordering::Relaxed);
                                {
                                    let mut state = saved_state.lock().await;
                                    state.max_revision = verifier.max_revision;
                                    state.cached_snapshot = Some(signed);
                                    state.remember_controller(&client);
                                    if let Err(e) = state.save(&args.state_path) {
                                        warn!(error = %e, "saving network state failed");
                                    }
                                }

                                if new_snap.member_by_node_id(&local_node_id).is_none() {
                                    warn!("THIS NODE WAS REVOKED! Tearing down all sessions & routes.");
                                    policy_expired.store(true, Ordering::Relaxed);

                                    return;
                                }

                                sync_peer_sessions(
                                    &sessions,
                                    &new_snap,
                                    local_node_id,
                                    boot_epoch,
                                    sched_mode,
                                    &inbound_tx,
                                    &fast_sink,
                                    &forward_rx,
                                )
                                .await;
                                {
                                    let _guard = policy_lock.lock().await;
                                    let configured_exit = *exit_node.read().await;
                                    let effective_exit = resolve_exit_node(
                                        local_node_id,
                                        configured_exit,
                                        &new_snap,
                                    );
                                    if let Ok(mut new_rt) = build_routing_table(
                                        overlay_net,
                                        &new_snap,
                                        effective_exit,
                                    ) {
                                        let current = tun_tx.borrow().clone();
                                        let rules = exit_policy.rules.read().await;
                                        if let Err(e) = exit_policy.apply(current.as_deref(), &new_snap, &mut new_rt, &rules) {
                                            warn!("exit policy: {e}");
                                            let prev_table = routing_table.read().await;
                                            let prev_exit = prev_table.exit_node();
                                            let prev_still_valid = prev_exit
                                                .is_some_and(|id| resolve_exit_node(local_node_id, Some(id), &new_snap).is_some());
                                            if prev_still_valid {
                                                // Keep previously committed exit node & bypass set aligned with OS routes.
                                                new_rt.copy_exit_state_from(&prev_table);
                                            } else {
                                                drop(prev_table);
                                                new_rt.set_exit_node(None);
                                                let _ = exit_policy.apply(current.as_deref(), &new_snap, &mut new_rt, &rules);
                                            }
                                        }
                                        *routing_table.write().await = new_rt;
                                    }
                                    let members = crate::forwarding::members(&new_snap);
                                    if *vip_to_node.read().await != members {
                                        topology_router.write().await.retain_members(&members);
                                        cached_topology_reports.retain(|report| {
                                            members.get(&report.virtual_ip) == Some(&report.node_id)
                                        });
                                        *vip_to_node.write().await = members;
                                    }
                                    if let Some(hook) = &platform.interceptor
                                        && current_snapshot.read().await.members != new_snap.members
                                    {
                                        hook.update_members(&new_snap.members);
                                    }
                                    let paths = local_path_overrides.read().await;
                                    let overrides = effective_manual_overrides(local_node_id, &new_snap, &paths);
                                    topology_router.write().await.set_manual_overrides(overrides);
                                    *current_snapshot.write().await = new_snap.clone();
                                    policy_revision.fetch_add(1, Ordering::Release);
                                }
                                let current = tun_tx.borrow().clone();
                                reconcile(current.as_deref(), &new_snap);
                                let mode = *modes.borrow();
                                for session in sessions.read().await.values() {
                                    session.set_probe_interval(mode.probe_interval());
                                }
                            }
                            Err(e) => warn!(error = %e, "rejected invalid/rollback snapshot"),
                        },
                        Err(e) => debug!(error = %e, "snapshot poll failed"),
                    }

                    let latest = client.get_endpoints(&uuid_hex).await;
                    {
                        let sessions = sessions.read().await;
                        endpoints.send_modify(|cache| {
                            let cache = Arc::make_mut(cache);
                            cache.retain(|peer, _| sessions.contains_key(peer));
                            if let Ok(all) = latest {
                                cache.extend(all.into_iter().filter(|(peer, _)| sessions.contains_key(peer)));
                            }
                        });
                    }

                    crate::forwarding::refresh_topology(
                        &client,
                        &uuid_hex,
                        local_node_id,
                        allow_relay, relay_up_mbps, relay_down_mbps,
                        &sessions,
                        &vip_to_node,
                        &topology_router,
                        &mut cached_topology_reports,
                    )
                    .await;
                    policy_revision.fetch_add(1, Ordering::Release);
                }
            };
            let transport = async {
                let (quic_ep, tcp_listener) = listeners;
                let actual_quic_port = quic_ep.local_addr()?.port();
                let actual_tcp_port = tcp_listener.local_addr()?.port();
                let (tx, reflected) = watch::channel(None);
                let reconnect = async {
                    use crate::discovery::DialReason;
                    let mut pending = crate::discovery::Dials::default();
                    let mut retry = tokio::time::interval(std::time::Duration::from_millis(1500));
                    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let mut ips = physical_ips();
                    loop {
                        let reason = tokio::select! {
                            _ = retry.tick() => DialReason::Retry,
                            Ok(()) = cached.changed() => {
                                ips = physical_ips();
                                DialReason::Refresh
                            },
                            result = changes.changed() => {
                                if result.is_err() { return; }
                                ips = physical_ips();
                                for session in sessions.read().await.values() {
                                    session.probe_now();
                                }
                                policy_revision.fetch_add(1, Ordering::Release);
                                DialReason::NetworkChange
                            }
                        };
                        let candidates = cached.borrow().clone();
                        discovery.direct(&mut pending, &candidates, reason, &quic_ep, &ips).await;
                    }
                };
                tokio::select! {
                    _ = crate::discovery::accept(&quic_ep, &tcp_listener, &sessions, inner_mtu, filter) => unreachable!(),
                    _ = refresh_mapping(&quic_ep, tx), if adv_ip.is_none() => unreachable!(),
                    _ = control(actual_quic_port, actual_tcp_port, reflected) => Ok::<(), anyhow::Error>(()),
                    _ = reconnect => Ok(()),
                }
            };
            tokio::select! {
                _ = stopped.changed() => Ok(()),
                _ = probes => Ok(()),
                _ = enforce_expiry => Ok(()),
                _ = reconfigure => Ok(()),
                _ = inbound => Ok(()),
                _ = inject => Ok(()),
                result = outbound => result,
                result = transport => result,
            }
        }
        .await;
        policy_expired.store(true, Ordering::Relaxed);
        for (_, session) in sessions.write().await.drain() {
            session.close_all_paths("node stopped").await;
        }
        if let Some(tun) = tun_tx.borrow().as_deref() {
            tun.cleanup_exit_routes();
            tun.cleanup_owned_routes();
        }
        let _ = mesh_transport::set_windows_underlay_if_index(None);
        tun_tx.send_replace(None);
        tun_attached.store(false, Ordering::Release);
        drop(tun_tx);
        finished.send_replace(Some(result.map_err(|e| format!("{e:#}"))));
    };
    tokio::spawn(worker);
    let mut bg = handle.clone();
    bg.stop = watch::channel(false).0;
    let mut done = bg.done.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = done.changed() => {},
            _ = bg.refresh_loop() => {},
        }
    });
    Ok(handle)
}
fn ensure_tun(tun: &MeshTun, cfg: &TunConfig) -> Result<()> {
    anyhow::ensure!(
        tun.local_ip() == cfg.virtual_ip
            && tun.prefix_len() == cfg.prefix_len
            && tun.mtu() == cfg.mtu,
        "TUN parameters do not match node policy"
    );
    Ok(())
}

async fn sync_peer_sessions(
    sessions: &RwLock<HashMap<NodeId, Arc<PeerSession>>>,
    snapshot: &NetworkSnapshot,
    local_node_id: NodeId,
    boot_epoch: u64,
    sched_mode: SchedulingMode,
    inbound_tx: &mpsc::Sender<(NodeId, bytes::Bytes)>,
    fast_sink: &(
        mesh_dataplane::FastRxSink,
        mesh_dataplane::FastRxBatchSink,
        bool,
    ),
    forward_rx: &mesh_dataplane::ForwardRxHandler,
) {
    let active_ids: HashSet<NodeId> = snapshot
        .members
        .iter()
        .map(|m| m.node_id)
        .filter(|id| *id != local_node_id)
        .collect();

    // Remove & close sessions for revoked peers
    let to_remove: Vec<NodeId> = {
        let map = sessions.read().await;
        map.keys()
            .filter(|id| !active_ids.contains(id))
            .copied()
            .collect()
    };
    for revoked_id in to_remove {
        if let Some(sess) = sessions.write().await.remove(&revoked_id) {
            info!(%revoked_id, "peer revoked; closing all paths immediately");
            sess.close_all_paths("peer revoked").await;
        }
    }

    // Add sessions for new active peers
    let mut map = sessions.write().await;
    for peer_id in active_ids {
        map.entry(peer_id).or_insert_with(|| {
            let sess = PeerSession::new(
                local_node_id,
                boot_epoch,
                peer_id,
                snapshot.network_uuid,
                snapshot.root_fingerprint,
                snapshot.inner_mtu,
                SchedulerConfig {
                    mode: sched_mode,
                    ..Default::default()
                },
                inbound_tx.clone(),
            );
            sess.set_fast_rx_sink(fast_sink.0.clone());
            sess.set_fast_rx_batch_sink(fast_sink.1.clone());
            if fast_sink.2 {
                sess.enable_tcp_gso();
            }
            sess.set_forward_rx_handler(forward_rx.clone());
            sess
        });
    }
}

fn resolve_exit_node(
    local_node_id: NodeId,
    configured: Option<NodeId>,
    snapshot: &NetworkSnapshot,
) -> Option<NodeId> {
    configured.filter(|id| *id != local_node_id && snapshot.member_by_node_id(id).is_some())
}

fn build_routing_table(
    overlay_net: Ipv4Net,
    snapshot: &NetworkSnapshot,
    exit_node: Option<NodeId>,
) -> Result<RoutingTable> {
    let members = snapshot.members.iter().map(|m| (m.virtual_ip, m.node_id));
    let validated = validate_subnet_routes(overlay_net, &snapshot.routes)?;
    let subnets = validated
        .into_iter()
        .map(|(net, gw, _)| (net, gw))
        .collect();
    Ok(RoutingTable::new(members, subnets)
        .with_overlay_cidr(overlay_net)
        .with_exit_node(exit_node))
}

fn extract_subnet_set(overlay_net: Ipv4Net, snapshot: &NetworkSnapshot) -> BTreeSet<Ipv4Net> {
    validate_subnet_routes(overlay_net, &snapshot.routes)
        .unwrap_or_default()
        .into_iter()
        .map(|(net, _, _)| net)
        .collect()
}

async fn refresh_mapping(
    endpoint: &QuicTransport,
    tx: tokio::sync::watch::Sender<Option<SocketAddrV4>>,
) {
    use std::time::Duration;

    let servers = [
        "stun.cloudflare.com:3478",
        "stun.l.google.com:19302",
        "stun.miwifi.com:3478",
    ];
    let mut interval = tokio::time::interval(Duration::from_secs(25));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let mapped = endpoint
            .probe_stun_ipv4(&servers, Duration::from_secs(3))
            .await;
        tx.send_if_modified(|old| {
            if *old == mapped {
                return false;
            }
            *old = mapped;
            true
        });
    }
}

fn discover_local_candidates(
    ips: Vec<IpAddr>,
    mapped: Option<SocketAddrV4>,
    filter: crate::path_filter::PathFilter<'_>,
    quic_port: u16,
    tcp_port: u16,
    now: i64,
) -> Vec<EndpointCandidate> {
    let mut out = Vec::new();
    let mut add = |addr, transport| {
        if !out
            .iter()
            .any(|c: &EndpointCandidate| c.addr == addr && c.transport == transport)
        {
            out.push(EndpointCandidate {
                addr,
                transport,
                ttl_secs: 60,
                observed_at: now,
            });
        }
    };
    let mut seen = HashSet::new();
    for ip in ips
        .iter()
        .copied()
        .filter(|ip| filter.allows(*ip) && seen.insert(*ip))
        .take(6)
    {
        add(SocketAddr::new(ip, quic_port), CandidateTransport::Quic);
        add(SocketAddr::new(ip, tcp_port), CandidateTransport::Tcp);
    }
    if let Some(mapped) = mapped {
        let ip = IpAddr::V4(*mapped.ip());
        if filter.allows(ip) {
            add(SocketAddr::V4(mapped), CandidateTransport::Quic);
            if mapped.port() == quic_port && !ips.iter().any(|addr| addr.to_canonical() == ip) {
                add(SocketAddr::new(ip, tcp_port), CandidateTransport::Tcp);
            }
        }
    }
    out
}

#[cfg(test)]
mod candidate_tests;
