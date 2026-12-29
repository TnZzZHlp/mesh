use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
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
    pub exit_bypass_cidrs: Vec<IpNet>,
}

#[derive(Clone)]
pub struct NodeRuntimeHandle {
    upgrade: upgrade::RuntimeUpgrade,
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
    revoked: watch::Sender<Option<String>>,
    replace: mpsc::Sender<(Option<MeshTun>, oneshot::Sender<Result<()>>)>,
    done: watch::Receiver<Option<Result<(), String>>>,
}

pub mod upgrade;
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
        self.go_away().await;
        self.stop.send_replace(true);
        self.wait().await
    }
}

pub struct PreparedTunnel {
    pub virtual_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub managed_ips: Vec<IpNet>,
    pub mtu: u16,
    pub overlay_cidrs: Vec<IpNet>,
    pub approved_subnets: BTreeSet<IpNet>,
}

struct Startup {
    identity: Arc<DeviceIdentity>,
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
    let identity = Arc::new(DeviceIdentity::from_pkcs8_pem(&pem)?);
    let local_node_id = identity.node_id();

    let mut state = NodeNetworkState::load(&args.state_path)?;
    let network_id = NetworkId::decode(&state.network_id)?;
    let uuid_hex = hex::encode(network_id.network_uuid);
    let client = state.control_client()?.with_identity(identity.clone());

    // Obtain or load operational member cert bundle (via CSR if not yet cached).
    // Do NOT require `state.virtual_ip` so IPv6-only nodes can boot offline from cached certs & snapshot.
    let (cert_bundle, virtual_ip) = if let (Some(leaf_hex), Some(ca_hex)) = (
        state.leaf_cert_der_hex.as_ref(),
        state.ca_cert_der_hex.as_ref(),
    ) {
        let leaf_key_der = mesh_transport::extract_pkcs8_der(&identity)?;
        (
            MemberCertBundle {
                node_id: local_node_id,
                ca_cert_der: CertificateDer::from(hex::decode(ca_hex)?),
                leaf_cert_der: CertificateDer::from(hex::decode(leaf_hex)?),
                leaf_key_der,
            },
            state.virtual_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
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
    let mut trial_verifier = verifier_state.clone();
    let fast = args
        .state_path
        .with_file_name("upgrade")
        .join("pending.json")
        .exists()
        || std::env::var_os("MESH_HANDOVER_STATE").is_some();
    let cached = state
        .cached_snapshot
        .as_ref()
        .filter(|_| fast)
        .and_then(|s| {
            s.verify(&network_id.key(), now, Some(&mut trial_verifier))
                .ok()
        });
    let (initial_snapshot, fetched_signed) = if let Some(cached) = cached {
        (cached, None)
    } else {
        match client.get_snapshot(&uuid_hex).await {
            Ok(signed) => {
                let verified = signed.verify(&network_id.key(), now, Some(&mut trial_verifier))?;
                (verified, Some(signed))
            }
            Err(mesh_control::ControlError::MemberRevoked(_)) => {
                if let Err(e) = persist_revocation(
                    &mut state,
                    trial_verifier.max_revision,
                    &client,
                    &args.state_path,
                ) {
                    anyhow::bail!(
                        "node revoked from network (and failed to invalidate cached state: {e:#})"
                    );
                }
                anyhow::bail!(
                    "node revoked from network: controller reported this member is revoked"
                );
            }
            Err(e) => {
                warn!(error = %e, "controller unreachable on startup; trying cached snapshot");
                let cached = state
                    .cached_snapshot
                    .as_ref()
                    .ok_or_else(|| anyhow!("controller unreachable and no cached snapshot"))?;
                (
                    cached.verify(&network_id.key(), now, Some(&mut trial_verifier))?,
                    None,
                )
            }
        }
    };

    // Validate local membership & subnet routes BEFORE committing verifier state or overwriting cached snapshot.
    let Some(member) = initial_snapshot.member_by_node_id(&local_node_id) else {
        // Persist verified revocation revision & invalidate cached operational snapshot so
        // subsequent offline startups cannot replay the revoked membership (H-01).
        if fetched_signed.is_some() {
            if let Err(e) = persist_revocation(
                &mut state,
                trial_verifier.max_revision,
                &client,
                &args.state_path,
            ) {
                anyhow::bail!(
                    "node revoked from network (and failed to invalidate cached state: {e:#})"
                );
            }
        }
        anyhow::bail!(
            "node revoked from network: this node is not an active member in the current snapshot"
        );
    };
    let effective_initial_snap =
        effective_routing_snapshot(&initial_snapshot, initial_snapshot.inner_mtu);
    let managed_ips = effective_initial_snap
        .member_by_node_id(&local_node_id)
        .map(|m| m.effective_ips(effective_initial_snap.fallback_v4_prefix()))
        .unwrap_or_else(|| member.effective_ips(initial_snapshot.fallback_v4_prefix()));
    let overlay_cidrs = effective_initial_snap.overlay_cidrs();
    let approved_subnets: BTreeSet<IpNet> =
        validate_subnet_routes(&overlay_cidrs, &effective_initial_snap.routes)?
            .into_iter()
            .map(|(net, _, _)| net)
            .collect();

    verifier_state = trial_verifier;
    let primary_v4 = managed_ips.iter().find_map(|n| match n {
        IpNet::V4(v4) => Some(*v4),
        IpNet::V6(_) => None,
    });
    let effective_v4 = primary_v4
        .map(|n| n.addr())
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let effective_prefix = primary_v4.map(|n| n.prefix_len()).unwrap_or(0);
    let desired_state_v4 = (!effective_v4.is_unspecified()).then_some(effective_v4);
    let mut state_dirty = false;
    if let Some(signed) = fetched_signed {
        state.max_revision = verifier_state.max_revision;
        state.cached_snapshot = Some(signed);
        state.remember_controller(&client);
        state_dirty = true;
    }
    if state.virtual_ip != desired_state_v4 {
        state.virtual_ip = desired_state_v4;
        state_dirty = true;
    }
    if state_dirty {
        state.save(&args.state_path)?;
    }
    let _ = virtual_ip;
    let tunnel = PreparedTunnel {
        virtual_ip: effective_v4,
        prefix_len: effective_prefix,
        managed_ips,
        mtu: initial_snapshot.inner_mtu,
        overlay_cidrs,
        approved_subnets,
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
    let inherited = upgrade::HandoverState::load(&args.state_path)?;
    let boot_epoch = inherited
        .as_ref()
        .map(|s| s.boot_epoch)
        .unwrap_or_else(rand::random);
    let (redial, mut reconnect) = mpsc::channel(256);
    let mut warm = inherited.unwrap_or_default();
    let (endpoints, mut cached) = watch::channel(Arc::new(
        std::mem::take(&mut warm.endpoints)
            .into_iter()
            .collect::<crate::discovery::Endpoints>(),
    ));
    let draining = Arc::new(AtomicBool::new(false));
    let uuid_hex = hex::encode(network_id.network_uuid);
    let PreparedTunnel {
        virtual_ip,
        managed_ips,
        overlay_cidrs,
        mtu: inner_mtu,
        ..
    } = tunnel;

    // Open dual-stack L3 TUN device
    let mut tun_cfg = TunConfig::with_ips(&args.tun_name, managed_ips.clone(), inner_mtu);
    tun_cfg.skip_conflict_check = args.skip_conflict_check;
    let tun = upgrade::open(&tun_cfg, platform.open_tun, warm.offload)?.map(Arc::new);
    if let Some(tun) = tun.as_deref() {
        #[cfg(target_os = "linux")]
        if std::env::var_os("MESH_HANDOVER_TUN_FD").is_some() {
            warm.adopt_routes(tun)?;
        }
        ensure_tun(tun, &tun_cfg.ips, tun_cfg.mtu)?;
    }
    let tun_attached = Arc::new(AtomicBool::new(tun.is_some()));

    // Build initial routing table & reconcile approved subnet routes + cross-subnet peer host routes
    anyhow::ensure!(
        args.exit_node != Some(local_node_id),
        "cannot use local node as exit node"
    );
    let exit_node = Arc::new(RwLock::new(args.exit_node));
    let initial_routing_snap = effective_routing_snapshot(&initial_snapshot, inner_mtu);
    let initial_exit = resolve_exit_node(local_node_id, args.exit_node, &initial_routing_snap);
    let mut rules = crate::bypass_rules::Rules::load(&args.state_path, args.exit_bypass.clone())?;
    for net in &args.exit_bypass_cidrs {
        match net {
            IpNet::V4(v4) => rules.raw_v4.push(*v4),
            IpNet::V6(v6) => rules.raw_v6.push(*v6),
        }
    }
    let exit_policy = exit::ExitPolicy {
        local_node_id,
        routes: platform.routes.clone(),
        rules: Arc::new(RwLock::new(rules)),
        cleanup_pending: Arc::new(AtomicBool::new(false)),
    };
    let mut initial_rt = build_routing_table(&initial_routing_snap, initial_exit)?;
    let mut applied_routes = None;
    let mut reconcile =
        move |tun: Option<&MeshTun>, local_ips: &[IpNet], snapshot: &NetworkSnapshot| {
            let desired = extract_desired_routes(local_node_id, local_ips, snapshot);
            if applied_routes.as_ref() == Some(&desired) {
                return;
            }
            match platform.routes.reconcile(tun, &desired) {
                Ok(()) => applied_routes = Some(desired),
                Err(e) => {
                    applied_routes = None;
                    warn!(error = %e, "failed to reconcile routes");
                }
            }
        };
    reconcile(tun.as_deref(), &managed_ips, &initial_routing_snap);
    exit_policy.apply(
        tun.as_deref(),
        &initial_routing_snap,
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
    let bind = move |temporary: bool| {
        let server_tls = bind_server.clone();
        let client_tls = bind_client.clone();
        async move {
            // Start dual-stack [::] QUIC & TCP listeners (accepts BOTH IPv4 and IPv6; falls back to 0.0.0.0 if IPv6 disabled)
            let (quic_port, tcp_port) = if temporary {
                (0, 0)
            } else {
                (args.quic_port, args.tcp_port)
            };
            let quic_bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), quic_port);
            let quic_bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), quic_port);
            let quic_ep = Arc::new(
                QuicTransport::bind(quic_bind_v6, server_tls.clone(), client_tls.clone()).or_else(
                    |_| QuicTransport::bind(quic_bind_v4, server_tls.clone(), client_tls.clone()),
                )?,
            );

            let tcp_bind_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), tcp_port);
            let tcp_bind_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), tcp_port);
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
    let joining = std::env::var_os("MESH_HANDOVER_JOIN").is_some();
    warm.warming = joining;
    let takeover = Arc::new(tokio::sync::Notify::new());
    let listeners = bind(joining).await?;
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
    let local_ips = Arc::new(RwLock::new(managed_ips));
    let local_vip = Arc::new(RwLock::new(virtual_ip));
    let current_mtu = Arc::new(AtomicU16::new(inner_mtu));
    let pair_keys = Arc::new(RwLock::new(build_pair_keys(&identity, &initial_snapshot)));
    let vip_to_node = Arc::new(RwLock::new(crate::forwarding::members(&initial_snapshot)));
    let tag_to_node = Arc::new(RwLock::new(crate::forwarding::member_tags(
        &initial_snapshot,
    )));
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
        local: local_vip.clone(),
        local_node: local_node_id,
        mtu: current_mtu.clone(),
        allow_relay,
        expired: policy_expired.clone(),
        members: vip_to_node.clone(),
        tags: tag_to_node.clone(),
        pair_keys: pair_keys.clone(),
        routing_table: Some(routing_table.clone()),
        sessions: Arc::downgrade(&sessions),
        fast_sink: Some(fast_sink.0.clone()),
        inbound: inbound_tx.clone(),
    }
    .start_with_drops(datagram_drops.clone());
    sync_peer_sessions(
        &warm,
        &redial,
        &sessions,
        &initial_snapshot,
        local_node_id,
        boot_epoch,
        current_mtu.load(Ordering::Acquire),
        sched_mode,
        &inbound_tx,
        &fast_sink,
        &forward_rx,
    )
    .await;
    warm.warming = false;
    // Notify platform reconciler of the actual startup snapshot config so any drift
    // between prepareTunnel() and start_node() (e.g. overlay CIDRs) is reconciled (M-02).
    {
        let initial_ips = local_ips.read().await;
        exit_policy
            .routes
            .on_local_config_changed(&initial_ips, &overlay_cidrs, inner_mtu);
    }

    let policy_lock = Arc::new(tokio::sync::Mutex::new(()));
    let diagnostics = Diagnostics {
        pings,
        local_node_id,
        local_ips: local_ips.clone(),
        pair_keys: pair_keys.clone(),
        mtu: current_mtu.clone(),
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
    let reconnect_modes = modes.clone();
    let stun_modes = modes.clone();
    let (expiry, mut deadlines) = watch::channel(initial_snapshot.expires_at);
    let (network, mut changes) = watch::channel(());
    let (stop, mut stopped) = watch::channel(false);
    let (revoked, mut revoked_rx) = watch::channel::<Option<String>>(None);
    let revoked_flag = Arc::new(AtomicBool::new(false));
    let (replace, mut replacements) =
        mpsc::channel::<(Option<MeshTun>, oneshot::Sender<Result<()>>)>(1);
    let (finished, done) = watch::channel(None);
    let saved_state = Arc::new(tokio::sync::Mutex::new(state));
    let handle = NodeRuntimeHandle {
        upgrade: upgrade::RuntimeUpgrade {
            takeover: takeover.clone(),
            sessions: sessions.clone(),
            draining: draining.clone(),
            policy_expired: policy_expired.clone(),
            revoked_flag: revoked_flag.clone(),
            identity: identity.clone(),
            local_node_id,
            boot_epoch,
            endpoints: cached.clone(),
            cfg: tun_cfg,
        },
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
        revoked,
        replace,
        done,
    };

    let worker = async move {
        let result: Result<()> = async {
            let inbound = crate::packets::inbound(tun_rx.clone(), inbound_rx, &routing_table, &diagnostics);
            let (injector, packets) = crate::TunInjector::channel(256);
            let inject = crate::packets::inject(tun_rx.clone(), packets, &diagnostics);
            let outbound_drain = crate::packets::OutboundDrain::default();
            let outbound = crate::packets::outbound(
                tun_rx,
                &routing_table,
                &policy_revision,
                &diagnostics,
                platform.interceptor.as_deref(),
                &injector,
                &outbound_drain,
            );
            let filter = crate::path_filter::PathFilter(&args.exclude_cidr);
            let discovery = crate::discovery::Discovery {
                filter,
                sessions: &sessions,
                local_node_id,
                inner_mtu: &current_mtu,
                tls: &client_tls,
                server_tls: &server_tls,
            };
            let probes = async {
                while probe_modes.changed().await.is_ok() {
                    let mode = *probe_modes.borrow_and_update();
                    let idle = mode == PowerMode::Idle;
                    for session in sessions.read().await.values() {
                        session.set_probe_interval(mode.probe_interval());
                        session.set_power_idle(idle);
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
                        Some(tun) => {
                            let cur_ips = local_ips.read().await.clone();
                            let cur_mtu = current_mtu.load(Ordering::Acquire);
                            ensure_tun(&tun, &cur_ips, cur_mtu).map(|()| {
                                tun_tx.send_replace(Some(Arc::new(tun)));
                                tun_attached.store(true, Ordering::Release);
                            })
                        }
                        None => {
                            tun_tx.send_replace(None);
                            tun_attached.store(false, Ordering::Release);
                            outbound_drain.wait_idle().await;
                            Ok(())
                        }
                    };
                    let _ = ack.send(result);
                }
            };
            let mut verifier = verifier_state;
            let adv_ip = args.advertise_ip;

            let mut publish_changes = changes.clone();
            let physical_ips = || {
                if args.exclude_cidr.is_empty() && adv_ip.is_some() {
                    adv_ip.into_iter().collect()
                } else {
                    platform.interfaces.addresses(&args.tun_name)
                }
            };
            let mut control = async |actual_quic_port: u16, actual_tcp_port: u16, tcp_listener: &TcpPeerListener, mut reflected: tokio::sync::watch::Receiver<Option<SocketAddrV4>>| -> Result<()> {
                let mut cached_topology_reports = Vec::<mesh_protocol::NodeLinkReport>::new();
                let mut last_overlay_cidrs = current_snapshot.read().await.overlay_cidrs();
                let mut state_dirty = false;
                let mut current_mode = *modes.borrow_and_update();
                let mut interval = tokio::time::interval(current_mode.poll_interval(args.poll_secs));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = interval.tick() => {},
                        Ok(()) = reflected.changed(), if adv_ip.is_none() => {},
                        changed = modes.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            current_mode = *modes.borrow_and_update();
                            interval = tokio::time::interval(current_mode.poll_interval(args.poll_secs));
                            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                            // Reset the next periodic tick and immediately execute one publish/poll
                            // so transitioning Active -> Idle renews endpoint/topology leases with
                            // long Idle TTLs before sleeping 120s (H1).
                            interval.reset();
                        }
                        Ok(()) = publish_changes.changed() => {},
                    }
                    {
                        let _guard = policy_lock.lock().await;
                        let configured_exit = *exit_node.read().await;
                        let snap = current_snapshot.read().await;
                        let routing_snap = effective_routing_snapshot(
                            &snap,
                            current_mtu.load(Ordering::Acquire),
                        );
                        let effective_exit =
                            resolve_exit_node(local_node_id, configured_exit, &routing_snap);
                        let current_exit = routing_table.read().await.exit_node();
                        let needs_cleanup = exit_policy.cleanup_pending.load(Ordering::Acquire);
                        let should_reconcile = if cfg!(target_os = "windows") {
                            effective_exit.is_some() || current_exit.is_some() || needs_cleanup
                        } else {
                            needs_cleanup
                        };
                        if should_reconcile {
                            if let Ok(mut next_rt) =
                                build_routing_table(&routing_snap, effective_exit)
                            {
                                let current = tun_tx.borrow().clone();
                                let rules = exit_policy.rules.read().await;
                                match exit_policy.apply(
                                    current.as_deref(),
                                    &routing_snap,
                                    &mut next_rt,
                                    &rules,
                                ) {
                                    Ok(()) => {
                                        *routing_table.write().await = next_rt;
                                    }
                                    Err(e) => {
                                        warn!(error = %e, "failed to refresh exit routes during periodic check");
                                    }
                                }
                            }
                        }
                    }

                    let local_phys_ips = physical_ips();
                    let advertised = adv_ip.map(|ip| vec![ip]).unwrap_or_else(|| local_phys_ips.clone());
                    let mapped = *reflected.borrow_and_update();
                    let now = Utc::now().timestamp();
                    let effective_poll_secs = current_mode.poll_interval(args.poll_secs).as_secs();
                    let endpoint_ttl = (effective_poll_secs.saturating_mul(3)).clamp(60, 600) as u32;
                    let topology_ttl = (effective_poll_secs.saturating_mul(3)).clamp(90, 300) as u32;

                    // 1. Publish own local physical candidates (excluding loopback & own TUN)
                    let own_cands =
                        discover_local_candidates(advertised, mapped, filter, actual_quic_port, actual_tcp_port, now);
                    match client.put_endpoints(&uuid_hex, local_node_id, own_cands, endpoint_ttl).await {
                        Ok(()) => {}
                        Err(mesh_control::ControlError::MemberRevoked(_)) => {
                            return enforce_runtime_revocation(
                                &sessions,
                                &saved_state,
                                verifier.max_revision,
                                &client,
                                &args.state_path,
                                &policy_expired,
                                &revoked_flag,
                                "put_endpoints 410",
                            )
                            .await;
                        }
                        Err(e) => {
                            debug!(error = %e, "put_endpoints failed (controller may be offline)");
                        }
                    }

                    // 2. Poll signed snapshot & enforce anti-rollback / revocation / expiry
                    match client.get_snapshot(&uuid_hex).await {
                        Ok(signed) => {
                            let mut trial_verifier = verifier.clone();
                            match signed.verify(&network_id.key(), Utc::now().timestamp(), Some(&mut trial_verifier)) {
                            Ok(new_snap) => {
                                let Some(local_member) = new_snap.member_by_node_id(&local_node_id) else {
                                    verifier = trial_verifier;
                                    return enforce_runtime_revocation(
                                        &sessions,
                                        &saved_state,
                                        verifier.max_revision,
                                        &client,
                                        &args.state_path,
                                        &policy_expired,
                                        &revoked_flag,
                                        "removed from snapshot",
                                    )
                                    .await;
                                };

                                // Validate subnet routes BEFORE advancing verifier or mutating any state (H-04).
                                let new_overlay_cidrs = new_snap.overlay_cidrs();
                                if let Err(e) = validate_subnet_routes(&new_overlay_cidrs, &new_snap.routes) {
                                    warn!(error = %e, "rejected snapshot with invalid/conflicting routes; retaining previous state");
                                    continue;
                                }

                                {
                                    let mut state = saved_state.lock().await;
                                    // Terminal revocation guard: never restore cached_snapshot or clear
                                    // policy_expired if an auxiliary caller (e.g. upgrade agent) has already
                                    // transitioned this node into revoked state.
                                    if revoked_flag.load(Ordering::SeqCst) {
                                        anyhow::bail!("node revoked from network");
                                    }
                                    verifier = trial_verifier;
                                    policy_issued_at.store(new_snap.issued_at, Ordering::Relaxed);
                                    expiry.send_replace(new_snap.expires_at);
                                    policy_expired.store(false, Ordering::SeqCst);
                                    let prev_rev = state.max_revision;
                                    let prev_addr = state.control_addr;
                                    let prev_alts = state.control_alternatives.clone();
                                    let snap_changed = state.cached_snapshot.as_ref() != Some(&signed);
                                    state.max_revision = verifier.max_revision;
                                    state.cached_snapshot = Some(signed);
                                    state.remember_controller(&client);
                                    let state_changed = snap_changed
                                        || state.max_revision != prev_rev
                                        || state.control_addr != prev_addr
                                        || state.control_alternatives != prev_alts;
                                    if state_changed {
                                        state_dirty = true;
                                    }
                                    if state_dirty {
                                        match state.save(&args.state_path) {
                                            Ok(()) => {
                                                state_dirty = false;
                                                exit_policy.routes.on_state_persisted();
                                            }
                                            Err(e) => warn!(error = %e, "saving network state failed"),
                                        }
                                    }
                                }

                                let new_local_ips = local_member.effective_ips(new_snap.fallback_v4_prefix());
                                let new_mtu = new_snap.inner_mtu;
                                let old_mtu = current_mtu.load(Ordering::Acquire);
                                let has_v6 = new_local_ips.iter().any(|n| matches!(n, IpNet::V6(_)));
                                let effective_tun_mtu = if has_v6 {
                                    new_mtu.max(mesh_protocol::IPV6_MIN_MTU)
                                } else {
                                    new_mtu
                                };
                                let mut local_cfg_changed = false;
                                let mut mtu_ok = true;
                                if new_mtu != old_mtu {
                                    let current_tun = tun_tx.borrow().clone();
                                    if new_mtu > old_mtu {
                                        // Raising MTU: widen dataplane & listener before TUN so outbound
                                        // packets up to `new_mtu` never hit stale session limits.
                                        tcp_listener.set_max_inner_mtu(new_mtu);
                                        for sess in sessions.read().await.values() {
                                            sess.set_inner_mtu(new_mtu);
                                        }
                                        current_mtu.store(new_mtu, Ordering::Release);
                                        if let Some(tun) = current_tun
                                            && let Err(e) = tun.set_mtu(effective_tun_mtu)
                                        {
                                            warn!(error = %e, mtu = effective_tun_mtu, "failed to hot-update TUN MTU; rolling back dataplane MTU and will retry");
                                            current_mtu.store(old_mtu, Ordering::Release);
                                            tcp_listener.set_max_inner_mtu(old_mtu);
                                            for sess in sessions.read().await.values() {
                                                sess.set_inner_mtu(old_mtu);
                                            }
                                            mtu_ok = false;
                                        }
                                    } else {
                                        // Lowering MTU: shrink TUN first so no new oversized packets enter
                                        // before dataplane limits tighten.
                                        if let Some(tun) = current_tun
                                            && let Err(e) = tun.set_mtu(effective_tun_mtu)
                                        {
                                            warn!(error = %e, mtu = effective_tun_mtu, "failed to hot-update TUN MTU; will retry");
                                            mtu_ok = false;
                                        }
                                        if mtu_ok {
                                            current_mtu.store(new_mtu, Ordering::Release);
                                            tcp_listener.set_max_inner_mtu(new_mtu);
                                            for sess in sessions.read().await.values() {
                                                sess.set_inner_mtu(new_mtu);
                                            }
                                        }
                                    }
                                    if mtu_ok {
                                        local_cfg_changed = true;
                                    }
                                }
                                let effective_mtu = current_mtu.load(Ordering::Acquire);
                                let allow_v6 = effective_mtu >= mesh_protocol::IPV6_MIN_MTU;
                                let effective_local_ips: Vec<IpNet> = if allow_v6 {
                                    new_local_ips
                                } else {
                                    new_local_ips
                                        .into_iter()
                                        .filter(|n| matches!(n, IpNet::V4(_)))
                                        .collect()
                                };
                                let current_tun = tun_tx.borrow().clone();
                                let tun_needs_ip_sync = match &current_tun {
                                    Some(t) => t.local_ips() != effective_local_ips || t.ips_dirty(),
                                    None => *local_ips.read().await != effective_local_ips,
                                };
                                if tun_needs_ip_sync {
                                    let ips_ok = if let Some(t) = &current_tun {
                                        match t.reconcile_ips(&effective_local_ips) {
                                            Ok(()) => true,
                                            Err(e) => {
                                                warn!(error = %e, "failed to hot-update TUN IPs; will retry on next poll");
                                                false
                                            }
                                        }
                                    } else {
                                        true
                                    };
                                    if ips_ok {
                                        let new_v4 = effective_local_ips
                                            .iter()
                                            .find_map(|n| match n {
                                                IpNet::V4(v4) => Some(v4.addr()),
                                                IpNet::V6(_) => None,
                                            })
                                            .unwrap_or(Ipv4Addr::UNSPECIFIED);
                                        topology_router.write().await.set_local_vip(new_v4);
                                        *local_vip.write().await = new_v4;
                                        *local_ips.write().await = effective_local_ips.clone();
                                        let mut state = saved_state.lock().await;
                                        if revoked_flag.load(Ordering::SeqCst) {
                                            anyhow::bail!("node revoked from network");
                                        }
                                        let desired_v4 = (!new_v4.is_unspecified()).then_some(new_v4);
                                        if state.virtual_ip != desired_v4 {
                                            state.virtual_ip = desired_v4;
                                            state_dirty = true;
                                        }
                                        if state_dirty {
                                            match state.save(&args.state_path) {
                                                Ok(()) => {
                                                    state_dirty = false;
                                                    exit_policy.routes.on_state_persisted();
                                                }
                                                Err(e) => warn!(error = %e, "saving network state failed"),
                                            }
                                        }
                                        local_cfg_changed = true;
                                    }
                                }
                                let applied_overlay_cidrs: Vec<IpNet> = if allow_v6 {
                                    new_overlay_cidrs
                                } else {
                                    new_overlay_cidrs
                                        .into_iter()
                                        .filter(|n| matches!(n, IpNet::V4(_)))
                                        .collect()
                                };
                                if applied_overlay_cidrs != last_overlay_cidrs {
                                    last_overlay_cidrs = applied_overlay_cidrs;
                                    local_cfg_changed = true;
                                }
                                if local_cfg_changed {
                                    let cur_ips = local_ips.read().await.clone();
                                    exit_policy.routes.on_local_config_changed(
                                        &cur_ips,
                                        &last_overlay_cidrs,
                                        effective_mtu,
                                    );
                                }
                                *pair_keys.write().await = build_pair_keys(&identity, &new_snap);

                                sync_peer_sessions(
                                    &warm,
                                    &redial,
                                    &sessions,
                                    &new_snap,
                                    local_node_id,
                                    boot_epoch,
                                    effective_mtu,
                                    sched_mode,
                                    &inbound_tx,
                                    &fast_sink,
                                    &forward_rx,
                                )
                                .await;
                                let routing_snap =
                                    effective_routing_snapshot(&new_snap, effective_mtu);
                                {
                                    // Read configured_exit & build routing table strictly INSIDE policy_lock (H-07).
                                    let _guard = policy_lock.lock().await;
                                    let configured_exit = *exit_node.read().await;
                                    let effective_exit = resolve_exit_node(
                                        local_node_id,
                                        configured_exit,
                                        &routing_snap,
                                    );
                                    if let Ok(mut validated_rt) = build_routing_table(&routing_snap, effective_exit) {
                                        let current = tun_tx.borrow().clone();
                                        let rules = exit_policy.rules.read().await;
                                        if let Err(e) = exit_policy.apply(current.as_deref(), &routing_snap, &mut validated_rt, &rules) {
                                            warn!("exit policy: {e}");
                                            let prev_table = routing_table.read().await;
                                            let prev_exit = prev_table.exit_node();
                                            let prev_still_valid = prev_exit
                                                .is_some_and(|id| resolve_exit_node(local_node_id, Some(id), &routing_snap).is_some());
                                            if prev_still_valid {
                                                validated_rt.copy_exit_state_from(&prev_table);
                                            } else {
                                                drop(prev_table);
                                                validated_rt.set_exit_node(None);
                                                let _ = exit_policy.apply(current.as_deref(), &routing_snap, &mut validated_rt, &rules);
                                            }
                                        }
                                        *routing_table.write().await = validated_rt;
                                    }
                                    let members = crate::forwarding::members(&new_snap);
                                    let tags = crate::forwarding::member_tags(&new_snap);
                                    let active_ids: HashSet<NodeId> =
                                        new_snap.members.iter().map(|m| m.node_id).collect();
                                    if *vip_to_node.read().await != members
                                        || *tag_to_node.read().await != tags
                                    {
                                        topology_router.write().await.retain_active_nodes(&active_ids);
                                        cached_topology_reports
                                            .retain(|report| active_ids.contains(&report.node_id));
                                        *vip_to_node.write().await = members;
                                        *tag_to_node.write().await = tags;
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
                                let cur_ips = local_ips.read().await.clone();
                                reconcile(current.as_deref(), &cur_ips, &routing_snap);
                                let mode = *modes.borrow();
                                let idle = mode == PowerMode::Idle;
                                for session in sessions.read().await.values() {
                                    session.set_probe_interval(mode.probe_interval());
                                    session.set_power_idle(idle);
                                }
                            }
                            Err(e) => warn!(error = %e, "rejected invalid/rollback snapshot"),
                        }
                        }
                        Err(mesh_control::ControlError::MemberRevoked(_)) => {
                            return enforce_runtime_revocation(
                                &sessions,
                                &saved_state,
                                verifier.max_revision,
                                &client,
                                &args.state_path,
                                &policy_expired,
                                &revoked_flag,
                                "get_snapshot 410",
                            )
                            .await;
                        }
                        Err(e) => debug!(error = %e, "snapshot poll failed"),
                    }

                    let latest = match client.get_endpoints(&uuid_hex).await {
                        Ok(all) => Ok(all),
                        Err(mesh_control::ControlError::MemberRevoked(_)) => {
                            return enforce_runtime_revocation(
                                &sessions,
                                &saved_state,
                                verifier.max_revision,
                                &client,
                                &args.state_path,
                                &policy_expired,
                                &revoked_flag,
                                "get_endpoints 410",
                            )
                            .await;
                        }
                        Err(e) => Err(e),
                    };
                    {
                        let sessions = sessions.read().await;
                        endpoints.send_if_modified(|cache| {
                            let next: crate::discovery::Endpoints = match latest {
                                // Authoritative controller snapshot: prune expired/offline peers immediately (M3).
                                Ok(all) => all
                                    .into_iter()
                                    .filter(|(peer, _)| sessions.contains_key(peer))
                                    .collect(),
                                // Controller unreachable: keep cached endpoints for active members.
                                Err(_) => (**cache)
                                    .iter()
                                    .filter(|(peer, _)| sessions.contains_key(peer))
                                    .map(|(peer, cands)| (*peer, cands.clone()))
                                    .collect(),
                            };
                            let changed = !endpoints_addresses_equal(cache, &next);
                            *cache = Arc::new(next);
                            changed
                        });
                    }

                    if let Err(mesh_control::ControlError::MemberRevoked(_)) =
                        crate::forwarding::refresh_topology(
                            &client,
                            &uuid_hex,
                            local_node_id,
                            allow_relay && !draining.load(Ordering::Acquire),
                            relay_up_mbps,
                            relay_down_mbps,
                            topology_ttl,
                            &sessions,
                            &vip_to_node,
                            &tag_to_node,
                            &topology_router,
                            &mut cached_topology_reports,
                        )
                        .await
                    {
                        return enforce_runtime_revocation(
                            &sessions,
                            &saved_state,
                            verifier.max_revision,
                            &client,
                            &args.state_path,
                            &policy_expired,
                            &revoked_flag,
                            "topology 410",
                        )
                        .await;
                    }
                    policy_revision.fetch_add(1, Ordering::Release);
                }
            };
            let transport = async {
                let (quic_ep, tcp_listener) = if joining {
                    let mut pending = crate::discovery::Dials::default();
                    let saved = cached.borrow().clone();
                    discovery.direct(
                        &mut pending,
                        &saved,
                        crate::discovery::DialReason::Refresh,
                        false,
                        &listeners.0,
                        &physical_ips(),
                    ).await;
                    takeover.notified().await;
                    bind(false).await?
                } else {
                    listeners
                };
                let actual_quic_port = quic_ep.local_addr()?.port();
                let actual_tcp_port = tcp_listener.local_addr()?.port();
                let (tx, reflected) = watch::channel(None);
                let mut reconnect_modes = reconnect_modes;
                let stun_changes = changes.clone();
                let reconnect = async {
                    use crate::discovery::DialReason;
                    let mut pending = crate::discovery::Dials::default();
                    let mut cur_mode = *reconnect_modes.borrow_and_update();
                    let mut retry = tokio::time::interval(cur_mode.reconnect_interval());
                    retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    // Low-frequency active-only multipath recovery so a peer that lost one path
                    // (e.g. QUIC) while keeping another (e.g. TCP) still heals even when endpoint
                    // addresses did not change; completely disabled in Idle mode (M2).
                    let mut multipath_heal = tokio::time::interval(std::time::Duration::from_secs(30));
                    multipath_heal.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    multipath_heal.reset();
                    let mut ips = physical_ips();
                    loop {
                        let reason = tokio::select! {
                            Some(peer) = reconnect.recv() => {
                                pending.upgrading(peer);
                                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                                while let Ok(peer) = reconnect.try_recv() {
                                    pending.upgrading(peer);
                                }
                                DialReason::Refresh
                            },
                            _ = retry.tick() => DialReason::Retry,
                            _ = multipath_heal.tick(), if cur_mode == PowerMode::Active => {
                                ips = physical_ips();
                                DialReason::Refresh
                            },
                            Ok(()) = cached.changed() => {
                                ips = physical_ips();
                                DialReason::Refresh
                            },
                            changed = reconnect_modes.changed() => {
                                if changed.is_err() { return; }
                                cur_mode = *reconnect_modes.borrow_and_update();
                                retry = tokio::time::interval(cur_mode.reconnect_interval());
                                retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                                if cur_mode == PowerMode::Idle {
                                    retry.reset();
                                    continue;
                                }
                                multipath_heal.reset();
                                pending.reset_backoff();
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
                        discovery
                            .direct(
                                &mut pending,
                                &candidates,
                                reason,
                                cur_mode == PowerMode::Idle,
                                &quic_ep,
                                &ips,
                            )
                            .await;
                    }
                };
                tokio::select! {
                    _ = crate::discovery::accept(&quic_ep, &tcp_listener, &sessions, &current_mtu, filter) => unreachable!(),
                    _ = refresh_mapping(&quic_ep, tx, stun_modes, stun_changes, &sessions), if adv_ip.is_none() => unreachable!(),
                    result = control(actual_quic_port, actual_tcp_port, &tcp_listener, reflected) => result,
                    _ = reconnect => Ok(()),
                }
            };
            tokio::select! {
                _ = stopped.changed() => Ok(()),
                _ = revoked_rx.changed() => {
                    let msg = revoked_rx
                        .borrow()
                        .clone()
                        .unwrap_or_else(|| "node revoked from network".into());
                    Err(anyhow!("{msg}"))
                }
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
        policy_expired.store(true, Ordering::SeqCst);
        if revoked_flag.load(Ordering::SeqCst) {
            // Barrier: ensure any concurrent auxiliary revocation (e.g. upgrade agent) has
            // finished persisting `cached_snapshot = None` to disk before runtime exits.
            let _ = saved_state.lock().await;
        }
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
#[allow(clippy::too_many_arguments)]
async fn enforce_runtime_revocation(
    sessions: &RwLock<HashMap<NodeId, Arc<PeerSession>>>,
    saved_state: &tokio::sync::Mutex<NodeNetworkState>,
    revoked_revision: u64,
    client: &ControlClient,
    state_path: &std::path::Path,
    policy_expired: &AtomicBool,
    revoked_flag: &AtomicBool,
    source: &str,
) -> Result<()> {
    warn!(
        source,
        "THIS NODE WAS REVOKED! Persisting revocation, revoking all peer sessions, and exiting."
    );
    // Serialize terminal-state transition (`revoked_flag`, `policy_expired`) AND disk cache
    // invalidation strictly inside `saved_state` lock so no concurrent snapshot commit can ever
    // clear `policy_expired`, restore `cached_snapshot`, or exit before invalidation completes.
    let persist_res = {
        let mut state = saved_state.lock().await;
        revoked_flag.store(true, Ordering::SeqCst);
        policy_expired.store(true, Ordering::SeqCst);
        let rev = state.max_revision.max(revoked_revision);
        persist_revocation(&mut state, rev, client, state_path)
    };
    let active_sessions: Vec<Arc<PeerSession>> =
        sessions.read().await.values().cloned().collect();
    for sess in active_sessions {
        sess.revoke("local node revoked").await;
    }
    if let Err(e) = persist_res {
        anyhow::bail!("node revoked from network (and failed to invalidate cached state: {e:#})");
    }
    anyhow::bail!("node revoked from network")
}

fn persist_revocation(
    state: &mut NodeNetworkState,
    revoked_revision: u64,
    client: &ControlClient,
    state_path: &std::path::Path,
) -> Result<()> {
    state.max_revision = revoked_revision;
    state.cached_snapshot = None;
    state.remember_controller(client);
    match state.save(state_path) {
        Ok(()) => Ok(()),
        Err(save_err) => {
            warn!(error = %save_err, path = %state_path.display(), "failed to save revocation state; attempting fail-closed invalidation");
            // Try in-place rewrite first (works even if parent dir is read-only), then unlink.
            let payload = serde_json::to_vec_pretty(state)?;
            if std::fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(state_path)
                .and_then(|mut f| {
                    use std::io::Write;
                    f.write_all(&payload)?;
                    f.sync_all()
                })
                .is_ok()
            {
                return Ok(());
            }
            match std::fs::remove_file(state_path) {
                Ok(()) => Ok(()),
                Err(rm_err) if rm_err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(rm_err) => {
                    anyhow::bail!("save failed ({save_err:#}) and remove_file failed ({rm_err})")
                }
            }
        }
    }
}

pub(super) fn effective_routing_snapshot(
    snap: &NetworkSnapshot,
    effective_mtu: u16,
) -> NetworkSnapshot {
    if effective_mtu >= mesh_protocol::IPV6_MIN_MTU {
        snap.clone()
    } else {
        strip_ipv6_from_snapshot(snap)
    }
}

fn strip_ipv6_from_snapshot(snap: &NetworkSnapshot) -> NetworkSnapshot {
    let mut filtered = snap.clone();
    for m in &mut filtered.members {
        m.managed_ips.retain(|ip| !ip.contains(':'));
    }
    filtered.routes.retain(|r| !r.cidr.contains(':'));
    if let Some(cfg) = &mut filtered.ip_config {
        cfg.ipv6_rfc4193 = false;
        cfg.ipv6_auto_assign = false;
        cfg.ipv6_pools.clear();
    }
    filtered
}

fn ensure_tun(tun: &MeshTun, ips: &[IpNet], mtu: u16) -> Result<()> {
    let has_v6 = ips.iter().any(|n| matches!(n, IpNet::V6(_)));
    let expected_mtu = if has_v6 {
        mtu.max(mesh_protocol::IPV6_MIN_MTU)
    } else {
        mtu
    };
    let actual_ips: BTreeSet<IpNet> = tun.local_ips().into_iter().collect();
    let expected_ips: BTreeSet<IpNet> = ips.iter().copied().collect();
    anyhow::ensure!(
        tun.mtu() == expected_mtu && actual_ips == expected_ips,
        "TUN parameters (IPs/MTU) do not match node policy"
    );
    Ok(())
}

async fn sync_peer_sessions(
    warm: &upgrade::HandoverState,
    redial: &mpsc::Sender<NodeId>,
    sessions: &RwLock<HashMap<NodeId, Arc<PeerSession>>>,
    snapshot: &NetworkSnapshot,
    local_node_id: NodeId,
    boot_epoch: u64,
    session_mtu: u16,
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
            info!(%revoked_id, "peer revoked; revoking session and closing all paths immediately");
            sess.revoke("peer revoked").await;
        }
    }

    // Add sessions for new active peers
    let mut map = sessions.write().await;
    for peer_id in active_ids {
        map.entry(peer_id).or_insert_with(|| {
            let sess = PeerSession::new_with_handover(
                local_node_id,
                boot_epoch,
                peer_id,
                snapshot.network_uuid,
                snapshot.root_fingerprint,
                session_mtu,
                SchedulerConfig {
                    mode: sched_mode,
                    ..Default::default()
                },
                inbound_tx.clone(),
                warm.peer_tx_seqs.get(&peer_id.to_hex()).copied(),
            );
            sess.reconnect_on_upgrade(redial.clone());
            sess.set_warming(warm.warming);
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

fn build_pair_keys(
    identity: &DeviceIdentity,
    snapshot: &NetworkSnapshot,
) -> HashMap<NodeId, [u8; 32]> {
    let mut map = HashMap::with_capacity(snapshot.members.len());
    for m in &snapshot.members {
        if let Ok(key) = mesh_protocol::derive_forward_pair_key(
            identity.signing_key(),
            &m.ed25519_pubkey,
            &snapshot.network_uuid,
        ) {
            map.insert(m.node_id, key);
        }
    }
    map
}

fn build_routing_table(
    snapshot: &NetworkSnapshot,
    exit_node: Option<NodeId>,
) -> Result<RoutingTable> {
    let fallback_pfx = snapshot.fallback_v4_prefix();
    let overlay_cidrs = snapshot.overlay_cidrs();
    let mut members: Vec<(IpAddr, NodeId)> = Vec::new();
    for m in &snapshot.members {
        for net in m.effective_ips(fallback_pfx) {
            members.push((net.addr(), m.node_id));
        }
    }
    let validated = validate_subnet_routes(&overlay_cidrs, &snapshot.routes)?;
    let subnets = validated
        .into_iter()
        .map(|(net, gw, _)| (net, gw))
        .collect();
    Ok(RoutingTable::new(members, subnets)
        .with_overlay_cidrs(overlay_cidrs)
        .with_exit_node(exit_node))
}

fn extract_subnet_set(snapshot: &NetworkSnapshot) -> BTreeSet<IpNet> {
    let overlay_cidrs = snapshot.overlay_cidrs();
    validate_subnet_routes(&overlay_cidrs, &snapshot.routes)
        .unwrap_or_default()
        .into_iter()
        .map(|(net, _, _)| net)
        .collect()
}

/// Desired OS routes = approved v4/v6 subnet routes + host routes (`/32` or `/128`) for any
/// remote peer IP not already covered by our local TUN's directly-connected prefixes.
fn extract_desired_routes(
    local_node_id: NodeId,
    local_ips: &[IpNet],
    snapshot: &NetworkSnapshot,
) -> BTreeSet<IpNet> {
    let mut routes = extract_subnet_set(snapshot);
    let fallback_pfx = snapshot.fallback_v4_prefix();
    let local_prefixes: Vec<IpNet> = local_ips.iter().map(|n| n.trunc()).collect();
    for m in &snapshot.members {
        if m.node_id == local_node_id {
            continue;
        }
        for net in m.effective_ips(fallback_pfx) {
            let ip = net.addr();
            if !local_prefixes.iter().any(|pfx| pfx.contains(&ip)) {
                let host_route = match ip {
                    IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).unwrap()),
                    IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).unwrap()),
                };
                routes.insert(host_route);
            }
        }
    }
    routes
}

fn endpoints_addresses_equal(
    old: &crate::discovery::Endpoints,
    new: &crate::discovery::Endpoints,
) -> bool {
    if old.len() != new.len() {
        return false;
    }
    old.iter().all(|(peer, old_cands)| {
        new.get(peer).is_some_and(|new_cands| {
            let old_set: HashSet<(SocketAddr, CandidateTransport)> =
                old_cands.iter().map(|c| (c.addr, c.transport)).collect();
            let new_set: HashSet<(SocketAddr, CandidateTransport)> =
                new_cands.iter().map(|c| (c.addr, c.transport)).collect();
            old_set == new_set
        })
    })
}

async fn refresh_mapping(
    endpoint: &QuicTransport,
    tx: tokio::sync::watch::Sender<Option<SocketAddrV4>>,
    mut modes: watch::Receiver<PowerMode>,
    mut changes: watch::Receiver<()>,
    sessions: &crate::forwarding::Sessions,
) {
    use std::time::Duration;

    let servers = [
        "stun.cloudflare.com:3478",
        "stun.l.google.com:19302",
        "stun.miwifi.com:3478",
    ];
    let mut interval = tokio::time::interval(Duration::from_secs(25));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.reset();
    let mut cur_mode = *modes.borrow_and_update();
    let mut initial_probe = true;
    // Track both monotonic Instant and wall-clock timestamp: Android/Linux CLOCK_MONOTONIC pauses
    // during deep suspend, so checking wall-clock elapsed time as well ensures mappings older than
    // 10 minutes of real time (including suspend) are always revalidated.
    let mut last_good_probe: Option<(tokio::time::Instant, i64)> = None;
    const IDLE_MAX_STUN_AGE: Duration = Duration::from_secs(600);
    const IDLE_MAX_STUN_AGE_SECS: i64 = 600;
    loop {
        if initial_probe {
            // Always run one initial STUN discovery immediately even if we boot directly into Idle.
            initial_probe = false;
        } else if cur_mode == PowerMode::Idle {
            tokio::select! {
                res = modes.changed() => {
                    if res.is_err() {
                        return;
                    }
                    cur_mode = *modes.borrow_and_update();
                    if cur_mode == PowerMode::Idle {
                        continue;
                    }
                    interval.reset();
                }
                res = changes.changed() => {
                    if res.is_err() {
                        return;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(120)) => {
                    // While Idle the primary IPv4 UDP NAT mapping is only kept warm by live
                    // *public* IPv4 QUIC paths bound to the primary QUIC endpoint port (LAN /
                    // loopback / TCP-only / IPv6-only / secondary-port paths do not traverse or
                    // refresh the public IPv4 NAT binding). Only skip STUN when we already have a
                    // recent successful mapping (< 10 min including suspend); failed probes retry
                    // every 120s.
                    let primary_port = endpoint.local_addr().map(|a| a.port()).unwrap_or(0);
                    let peers: Vec<_> = sessions.read().await.values().cloned().collect();
                    let mut any_primary_public_v4_quic = false;
                    if primary_port != 0 {
                        for peer in peers {
                            if peer.has_active_public_ipv4_quic_on_port(primary_port).await {
                                any_primary_public_v4_quic = true;
                                break;
                            }
                        }
                    }
                    let now_wall = Utc::now().timestamp();
                    let mapping_fresh = last_good_probe.is_some_and(|(mono, wall)| {
                        mono.elapsed() < IDLE_MAX_STUN_AGE
                            && now_wall >= wall
                            && (now_wall - wall) < IDLE_MAX_STUN_AGE_SECS
                    });
                    if any_primary_public_v4_quic && mapping_fresh {
                        continue;
                    }
                }
            }
        } else {
            tokio::select! {
                _ = interval.tick() => {},
                res = modes.changed() => {
                    if res.is_err() {
                        return;
                    }
                    cur_mode = *modes.borrow_and_update();
                    continue;
                }
                res = changes.changed() => {
                    if res.is_err() {
                        return;
                    }
                    interval.reset();
                }
            }
        }
        let mapped = endpoint
            .probe_stun_ipv4(&servers, Duration::from_secs(3))
            .await;
        last_good_probe = mapped.map(|_| (tokio::time::Instant::now(), Utc::now().timestamp()));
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
