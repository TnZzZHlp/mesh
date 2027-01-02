use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use mesh_dataplane::{
    AddressFamily, PathDiagnostic, PathIdentity, PeerSession, SchedulerConfig, SchedulingMode,
    TransportKind,
};
use mesh_node::ping::{PingRequest, PingResponse};
use mesh_protocol::{DEFAULT_INNER_MTU, DeviceIdentity, NodeId, RootKeyFingerprint, parse_ip};
use mesh_transport::{
    ALPN_MESH_DATA, MemberCertBundle, NetworkCa, QuicTransport, TcpPeerListener,
    build_client_config, build_server_config, connect_tcp_peer,
};
use mesh_tun::{MeshTun, RoutingTable, TunConfig};
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, mpsc};
use tracing::{debug, info, warn};

/// Static peer configuration for M0 cross-platform bring-up & netns testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticPeerConfig {
    pub nickname: String,
    pub node_id: NodeId,
    pub virtual_ip: Ipv4Addr,
    pub quic_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    #[serde(default)]
    pub subnets: Vec<String>,
}

/// Static M0 daemon config file (JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticDaemonConfig {
    pub tun_name: String,
    pub virtual_ip: Ipv4Addr,
    pub prefix_len: u8,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    pub quic_listen: SocketAddr,
    pub tcp_listen: SocketAddr,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    #[serde(default)]
    pub skip_conflict_check: bool,
    #[serde(default)]
    pub per_flow_fallback: bool,
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub identity_key_path: PathBuf,
    pub peers: Vec<StaticPeerConfig>,
}

fn default_mtu() -> u16 {
    DEFAULT_INNER_MTU
}

fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:19400".parse().unwrap()
}

#[derive(Clone)]
struct AdminState {
    local_node_id: NodeId,
    local_ip: Ipv4Addr,
    mtu: u16,
    sessions: Arc<RwLock<HashMap<NodeId, Arc<PeerSession>>>>,
    peer_meta: Arc<HashMap<NodeId, StaticPeerConfig>>,
}

pub async fn run_static_daemon(cfg: StaticDaemonConfig) -> Result<()> {
    let key_pem = std::fs::read_to_string(&cfg.identity_key_path)
        .with_context(|| format!("read identity key {:?}", cfg.identity_key_path))?;
    let identity = DeviceIdentity::from_pkcs8_pem(&key_pem)?;
    let local_node_id = identity.node_id();
    let boot_epoch: u64 = rand::random();
    let net_uuid = [0x01u8; 16];
    let root_fp = RootKeyFingerprint([0x02u8; 32]);

    let ca = NetworkCa::from_pem(&cfg.ca_cert_pem, &cfg.ca_key_pem)?;
    let cert_bundle: MemberCertBundle = ca.issue_member_cert(&identity)?;
    let server_tls = build_server_config(&cert_bundle, ALPN_MESH_DATA)?;
    let client_tls = build_client_config(&cert_bundle, ALPN_MESH_DATA)?;

    // Build routing table (overlay members + approved subnets)
    let mut members_map = vec![(cfg.virtual_ip, local_node_id)];
    let mut subnet_routes = Vec::new();
    let mut peer_meta_map = HashMap::new();
    for p in &cfg.peers {
        members_map.push((p.virtual_ip, p.node_id));
        peer_meta_map.insert(p.node_id, p.clone());
        for cidr_s in &p.subnets {
            let net: ipnet::IpNet = cidr_s.parse()?;
            subnet_routes.push((net, p.node_id));
        }
    }
    let routing_table = Arc::new(RoutingTable::new(members_map, subnet_routes));

    // Open L3 TUN device
    let mut tun_cfg = TunConfig::new(&cfg.tun_name, cfg.virtual_ip, cfg.prefix_len);
    tun_cfg.mtu = cfg.mtu;
    tun_cfg.skip_conflict_check = cfg.skip_conflict_check;
    let tun = Arc::new(MeshTun::open(&tun_cfg)?);

    // Channel from all PeerSessions -> TUN writer (with source-IP ACL check)
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<(NodeId, bytes::Bytes)>(4096);

    // Create PeerSessions for each configured peer
    let sched_mode = if cfg.per_flow_fallback {
        SchedulingMode::PerFlowFallback
    } else {
        SchedulingMode::PerPacket
    };
    let sessions: Arc<RwLock<HashMap<NodeId, Arc<PeerSession>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    {
        let tun_fast = tun.clone();
        let rt_fast = routing_table.clone();
        let fast_sink: mesh_dataplane::FastRxSink = Arc::new(move |from_peer, pkt| {
                let Ok(src_ip) = mesh_protocol::parse_ip_source(pkt) else {
                    return true; // drop malformed
                };
                if !rt_fast.is_source_authorized(&from_peer, src_ip) {
                    return true; // drop spoofed
                }
                tun_fast.try_send(pkt).is_ok()
            });
        let tun_batch = tun.clone();
        let rt_batch = routing_table.clone();
        let batch_sink: mesh_dataplane::FastRxBatchSink = Arc::new(move |peer, packets| {
            if !tun_batch.offload_enabled() {
                return None;
            }
            let mut last_ok: Option<std::net::IpAddr> = None;
            packets.retain(|pkt| {
                mesh_protocol::parse_ip_source(mesh_protocol::gso::ip_payload(pkt)).is_ok_and(
                    |ip| {
                        if last_ok == Some(ip) {
                            true
                        } else if rt_batch.is_source_authorized(&peer, ip) {
                            last_ok = Some(ip);
                            true
                        } else {
                            false
                        }
                    },
                )
            });
            if packets.is_empty() {
                return None;
            }
            let (sent, err) = tun_batch.try_send_gso_batch(packets);
            if sent > 0 {
                packets.drain(..sent);
            }
            if let Some(e) = err {
                debug!(error = %e, remaining = packets.len(), "tun gso batch send error");
                packets.clear();
                return None;
            }
            if packets.is_empty() {
                return None;
            }
            let tun = tun_batch.clone();
            Some(Box::pin(async move {
                if let Err(e) = tun.send_batch(packets).await {
                    debug!(error = %e, "tun batch send error");
                }
            }))
        });
        let mut map = sessions.write().await;
        for p in &cfg.peers {
            let sess = PeerSession::new(
                local_node_id,
                boot_epoch,
                p.node_id,
                net_uuid,
                root_fp,
                cfg.mtu,
                SchedulerConfig {
                    mode: sched_mode,
                    ..Default::default()
                },
                inbound_tx.clone(),
            );
            sess.set_fast_rx_sink(fast_sink.clone());
            sess.set_fast_rx_batch_sink(batch_sink.clone());
            if tun.offload_enabled() {
                sess.enable_tcp_gso();
            }
            map.insert(p.node_id, sess);
        }
    }

    // Start QUIC listener
    let quic_ep = Arc::new(QuicTransport::bind(
        cfg.quic_listen,
        server_tls.clone(),
        client_tls.clone(),
    )?);
    info!(addr = %quic_ep.local_addr()?, "QUIC transport listening (TLS 1.3 + X25519MLKEM768)");
    {
        let q = quic_ep.clone();
        let sessions_q = sessions.clone();
        let mtu = cfg.mtu;
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        tokio::spawn(async move {
            loop {
                match q.accept_incoming().await {
                    Ok(incoming) => {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            incoming.refuse();
                            continue;
                        };
                        let q_inner = q.clone();
                        let sessions_inner = sessions_q.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                                let conn = match q_inner.finish_accept(incoming, mtu).await {
                                    Ok(conn) => conn,
                                    Err(e) => {
                                        debug!(error = %e, "QUIC accept handshake error");
                                        return;
                                    }
                                };
                                let peer_id = conn.peer_node_id();
                                let remote = conn.remote_addr();
                                if let Some(sess) = sessions_inner.read().await.get(&peer_id).cloned() {
                                    if let Err(e) = sess
                                        .attach_quic_path(
                                            conn,
                                            PathIdentity {
                                                transport: TransportKind::Quic,
                                                family: AddressFamily::from_addr(remote),
                                                local_addr: None,
                                                remote_addr: remote,
                                            },
                                        )
                                        .await
                                    {
                                        warn!(%peer_id, error = %e, "failed to attach accepted QUIC path");
                                    }
                                } else {
                                    warn!(%peer_id, "rejected QUIC connection from unknown peer");
                                    conn.close("unauthorized");
                                }
                            })
                            .await;
                        });
                    }
                    Err(e) => {
                        debug!(error = %e, "QUIC accept error");
                        break;
                    }
                }
            }
        });
    }

    // Start TCP/TLS listener
    let tcp_listener = TcpPeerListener::bind(cfg.tcp_listen, server_tls.clone(), cfg.mtu).await?;
    info!(addr = %tcp_listener.local_addr()?, "TCP/TLS transport listening (TLS 1.3 + X25519MLKEM768)");
    {
        let sessions_t = sessions.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        tokio::spawn(async move {
            loop {
                match tcp_listener.accept_raw().await {
                    Ok((stream, _, remote)) => {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            continue;
                        };
                        let handshake = tcp_listener.finish_accept(stream);
                        let sessions_inner = sessions_t.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                                let conn = match handshake.await {
                                    Ok(conn) => conn,
                                    Err(e) => {
                                        debug!(error = %e, "TCP accept handshake error");
                                        return;
                                    }
                                };
                                let peer_id = conn.peer_node_id();
                                if let Some(sess) = sessions_inner.read().await.get(&peer_id).cloned() {
                                    if let Err(e) = sess
                                        .attach_tcp_path(
                                            conn,
                                            PathIdentity {
                                                transport: TransportKind::Tcp,
                                                family: AddressFamily::from_addr(remote),
                                                local_addr: None,
                                                remote_addr: remote,
                                            },
                                        )
                                        .await
                                    {
                                        warn!(%peer_id, error = %e, "failed to attach accepted TCP path");
                                    }
                                } else {
                                    warn!(%peer_id, "rejected TCP connection from unknown peer");
                                }
                            })
                            .await;
                        });
                    }
                    Err(e) => {
                        debug!(error = %e, "TCP accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }

    // Dial configured peers (smaller NodeId dials immediately; larger NodeId staggers 750ms
    // to prevent simultaneous-dial race while still supporting asymmetric NAT)
    for peer in cfg.peers.clone() {
        let sess_opt = sessions.read().await.get(&peer.node_id).cloned();
        let Some(sess) = sess_opt else { continue };
        let stagger = if local_node_id > peer.node_id {
            Duration::from_millis(750)
        } else {
            Duration::ZERO
        };

        if let Some(q_addr) = peer.quic_addr {
            let q = quic_ep.clone();
            let s = sess.clone();
            let peer_id = peer.node_id;
            let mtu = cfg.mtu;
            tokio::spawn(async move {
                let mut retry = tokio::time::interval(Duration::from_millis(1500));
                retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    retry.tick().await;
                    if s.has_active_path_to(q_addr, TransportKind::Quic).await {
                        continue;
                    }
                    if !stagger.is_zero() {
                        tokio::time::sleep(stagger).await;
                        if s.has_active_path_to(q_addr, TransportKind::Quic).await {
                            continue;
                        }
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(6), async {
                        match q.connect(q_addr, peer_id, mtu).await {
                            Ok(conn) => {
                                if let Err(e) = s
                                    .attach_quic_path(
                                        conn,
                                        PathIdentity {
                                            transport: TransportKind::Quic,
                                            family: AddressFamily::from_addr(q_addr),
                                            local_addr: None,
                                            remote_addr: q_addr,
                                        },
                                    )
                                    .await
                                {
                                    warn!(%peer_id, error = %e, "attach dialed QUIC failed");
                                }
                            }
                            Err(e) => {
                                debug!(%peer_id, error = %e, "QUIC dial retry");
                            }
                        }
                    })
                    .await;
                }
            });
        }

        if let Some(t_addr) = peer.tcp_addr {
            let tls = client_tls.clone();
            let s = sess.clone();
            let peer_id = peer.node_id;
            let mtu = cfg.mtu;
            tokio::spawn(async move {
                let mut retry = tokio::time::interval(Duration::from_millis(1500));
                retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    retry.tick().await;
                    if s.has_active_path_to(t_addr, TransportKind::Tcp).await {
                        continue;
                    }
                    if !stagger.is_zero() {
                        tokio::time::sleep(stagger).await;
                        if s.has_active_path_to(t_addr, TransportKind::Tcp).await {
                            continue;
                        }
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(6), async {
                        match connect_tcp_peer(t_addr, peer_id, tls.clone(), mtu).await {
                            Ok(conn) => {
                                if let Err(e) = s
                                    .attach_tcp_path(
                                        conn,
                                        PathIdentity {
                                            transport: TransportKind::Tcp,
                                            family: AddressFamily::from_addr(t_addr),
                                            local_addr: None,
                                            remote_addr: t_addr,
                                        },
                                    )
                                    .await
                                {
                                    warn!(%peer_id, error = %e, "attach dialed TCP failed");
                                }
                            }
                            Err(e) => {
                                debug!(%peer_id, error = %e, "TCP dial retry");
                            }
                        }
                    })
                    .await;
                }
            });
        }
    }

    // Start local loopback-only admin & Prometheus metrics HTTP server
    let admin_state = AdminState {
        local_node_id,
        local_ip: cfg.virtual_ip,
        mtu: cfg.mtu,
        sessions: sessions.clone(),
        peer_meta: Arc::new(peer_meta_map),
    };
    let admin_app = Router::new()
        .route("/admin/peers", get(admin_peers))
        .route("/admin/ping", post(admin_ping))
        .route("/metrics", get(admin_metrics))
        .with_state(admin_state);
    let admin_listener = tokio::net::TcpListener::bind(cfg.admin_listen).await?;
    info!(addr = %cfg.admin_listen, "local admin/metrics API listening");
    tokio::spawn(async move {
        let _ = axum::serve(admin_listener, admin_app).await;
    });

    // Inbound peer -> TUN writer loop (enforces source-IP ACL before injecting into TUN!)
    let tun_w = tun.clone();
    let rt_in = routing_table.clone();
    tokio::spawn(async move {
        while let Some((from_peer, pkt)) = inbound_rx.recv().await {
            match parse_ip(&pkt) {
                Ok(parsed) => {
                    if !rt_in.is_source_authorized(&from_peer, parsed.src_ip) {
                        warn!(
                            %from_peer,
                            src_ip = %parsed.src_ip,
                            "dropped spoofed packet: peer not authorized for source IP"
                        );
                        continue;
                    }
                    if let Err(e) = tun_w.send(&pkt).await {
                        debug!(error = %e, "tun send error");
                    }
                }
                Err(e) => {
                    debug!(%from_peer, error = %e, "dropped non-IPv4 inbound packet");
                }
            }
        }
    });

    // Outbound TUN reader -> EED PeerSession scheduler loop (zero-lock, zero-select! hot path with try_recv batch drain)
    let static_sessions: HashMap<NodeId, Arc<PeerSession>> = sessions.read().await.clone();
    let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    {
        let sd = shutdown.clone();
        let sd_tx = shutdown_tx.clone();
        let peers = static_sessions.clone();
        tokio::spawn(async move {
            let _ = crate::upgrade::shutdown().await;
            info!("received shutdown signal, shutting down mesh daemon cleanly");
            let _ = tokio::time::timeout(std::time::Duration::from_millis(300), async move {
                let mut sends = tokio::task::JoinSet::new();
                for peer in peers.into_values() {
                    sends.spawn(async move { peer.send_go_away("upgrading").await });
                }
                while sends.join_next().await.is_some() {}
            })
            .await;
            sd.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = sd_tx.send(true);
        });
    }
    async fn run_static_outbound_queue(
        queue: usize,
        tun: Arc<MeshTun>,
        routing_table: Arc<RoutingTable>,
        static_sessions: Arc<HashMap<NodeId, Arc<PeerSession>>>,
        local_node_id: NodeId,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        let mut cached_dst: Option<(std::net::IpAddr, Arc<PeerSession>)> = None;
        loop {
            if shutdown.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            if let Some((_, peer)) = &cached_dst {
                peer.pace_bulk().await;
            }
            let mut gso_activity_peer: Option<Arc<PeerSession>> = None;
            let mut note_gso_peer = |sess: &Arc<PeerSession>| match &gso_activity_peer {
                Some(prev) if Arc::ptr_eq(prev, sess) => {}
                Some(prev) => {
                    prev.finish_tx_activity();
                    gso_activity_peer = Some(sess.clone());
                }
                None => gso_activity_peer = Some(sess.clone()),
            };
            let mut received = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if let Some(peer) = gso_activity_peer.take() {
                        peer.finish_tx_activity();
                    }
                    break;
                }
                res = tun.recv_with_gso_on(queue, |buffer, n| {
                    let raw = &buffer[mesh_protocol::gso::HEADROOM..][..n];
                    let Ok(ip) = mesh_protocol::gso::parse_ip_gso(raw) else {
                        return false;
                    };
                    if let Some((dst, sess)) = &cached_dst
                        && *dst == ip.dst_ip
                    {
                        if sess.try_send_gso_deferred_activity(buffer, n, &ip) {
                            note_gso_peer(sess);
                            return true;
                        }
                        return false;
                    }
                    routing_table
                        .lookup(ip.dst_ip)
                        .filter(|nh| *nh != local_node_id)
                        .and_then(|nh| static_sessions.get(&nh))
                        .is_some_and(|s| {
                            cached_dst = Some((ip.dst_ip, s.clone()));
                            if s.try_send_gso_deferred_activity(buffer, n, &ip) {
                                note_gso_peer(s);
                                true
                            } else {
                                false
                            }
                        })
                }) => res?,
            };
            if let Some(peer) = gso_activity_peer.take() {
                peer.finish_tx_activity();
            }
            let packets = received.packets();
            let mut batch = mesh_dataplane::IpBatch::with_capacity(packets.len());
            for pkt in packets {
                if let Ok(parsed) = parse_ip(pkt) {
                    let sess_opt = match &cached_dst {
                        Some((ip, s)) if *ip == parsed.dst_ip => Some(s),
                        _ => {
                            if let Some(nh) = routing_table.lookup(parsed.dst_ip)
                                && nh != local_node_id
                                && let Some(s) = static_sessions.get(&nh)
                            {
                                cached_dst = Some((parsed.dst_ip, s.clone()));
                                cached_dst.as_ref().map(|(_, s)| s)
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(sess) = sess_opt {
                        batch.push(sess, pkt, parsed);
                    }
                }
            }
            batch.flush();
        }
        Ok(())
    }

    let static_sessions = Arc::new(static_sessions);
    let mut workers = tokio::task::JoinSet::new();
    for q in 0..tun.queue_count() {
        let tun_q = tun.clone();
        let rt_q = routing_table.clone();
        let sess_q = static_sessions.clone();
        let sd_q = shutdown.clone();
        let sd_rx_q = shutdown_rx.clone();
        workers.spawn(async move {
            run_static_outbound_queue(q, tun_q, rt_q, sess_q, local_node_id, sd_q, sd_rx_q).await
        });
    }
    let mut first_err: Option<anyhow::Error> = None;
    if let Some(joined) = workers.join_next().await {
        match joined {
            Ok(Ok(())) => {}
            Ok(Err(e)) => first_err = Some(e),
            Err(e) => first_err = Some(anyhow::anyhow!("outbound queue worker panicked: {e}")),
        }
        shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = shutdown_tx.send(true);
    }
    while let Some(joined) = workers.join_next().await {
        if first_err.is_none() {
            match joined {
                Ok(Ok(())) => {}
                Ok(Err(e)) => first_err = Some(e),
                Err(e) => first_err = Some(anyhow::anyhow!("outbound queue worker panicked: {e}")),
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

#[derive(Serialize)]
struct PeerAdminView {
    nickname: String,
    node_id: String,
    virtual_ip: String,
    paths: Vec<PathDiagnostic>,
}

async fn admin_ping(
    State(st): State<AdminState>,
    Json(req): Json<PingRequest>,
) -> Result<Json<PingResponse>, (axum::http::StatusCode, String)> {
    let result = async {
        let (id, target) = mesh_node::ping::resolve(
            &req.target,
            st.peer_meta.values().map(|p| {
                (
                    p.node_id,
                    mesh_node::ping::PingPeer::new(
                        p.node_id,
                        p.virtual_ip,
                        Some(p.nickname.clone()),
                    ),
                )
            }),
        )?;
        let session = st
            .sessions
            .read()
            .await
            .get(&id)
            .cloned()
            .context("unreachable: no session")?;
        PingResponse::direct(&req, target, &session).await
    }
    .await;
    result
        .map(Json)
        .map_err(|e| (axum::http::StatusCode::BAD_REQUEST, e.to_string()))
}

async fn admin_peers(State(st): State<AdminState>) -> Json<serde_json::Value> {
    let sessions = st.sessions.read().await;
    let mut peers = Vec::new();
    for (nid, sess) in sessions.iter() {
        let meta = st.peer_meta.get(nid);
        peers.push(PeerAdminView {
            nickname: meta
                .map(|m| m.nickname.clone())
                .unwrap_or_else(|| nid.short_hex()),
            node_id: nid.to_hex(),
            virtual_ip: meta.map(|m| m.virtual_ip.to_string()).unwrap_or_default(),
            paths: sess.diagnostics().await,
        });
    }
    Json(serde_json::json!({
        "local_node_id": st.local_node_id.to_hex(),
        "local_ip": st.local_ip.to_string(),
        "mtu": st.mtu,
        "peers": peers
    }))
}

async fn admin_metrics(State(st): State<AdminState>) -> String {
    let sessions = st.sessions.read().await;
    let mut out = String::new();
    out.push_str("# TYPE mesh_path_rx_bytes counter\n");
    out.push_str("# TYPE mesh_path_rtt_ms gauge\n");
    out.push_str("# TYPE mesh_path_queue_delay_ms gauge\n");
    for sess in sessions.values() {
        for p in sess.diagnostics().await {
            let proto = format!("{:?}", p.identity.transport).to_lowercase();
            let fam = format!("{:?}", p.identity.family).to_lowercase();
            out.push_str(&format!(
                "mesh_path_rx_bytes{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {}\n",
                p.path_id, proto, fam, p.rx_bytes
            ));
            out.push_str(&format!(
                "mesh_path_rtt_ms{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {:.3}\n",
                p.path_id, proto, fam, p.rtt_ms
            ));
            out.push_str(&format!(
                "mesh_path_queue_delay_ms{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {:.3}\n",
                p.path_id, proto, fam, p.queue_delay_ms
            ));
        }
    }
    out
}
