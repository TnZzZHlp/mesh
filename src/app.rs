use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(target_os = "freebsd")]
use tokio::process::Command as ProcessCommand;

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tracing::{debug, error, info, trace, warn};

use crate::control::gossip_worker::{
    GossipConfig, GossipWorker, gossip_sync_loop, spawn_session_loop,
};
use crate::control::peer_manager::{PeerManager, UpdateResult};
use crate::control::route_manager::RouteManager;
use crate::control::session::Session;
use crate::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use crate::control::socket::{self, print_endpoint_report_table, print_peers_table};
use crate::core::router::Router;
use crate::nat::{collect_private_addrs, is_public_routable_addr};
use crate::proto::gossip::GossipPush;
use crate::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord, TransportKind};
use crate::proto::wire::{GossipPushWire, NodeRecordWire, WireEndpoint, WireMessage};
use crate::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use crate::transport::quic::{QuicAcceptError, QuicEndpoint};
use crate::transport::tcp::TcpLink;
use crate::tun::device::{Ipv6Config, TunQueue};

const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(200);
const ROUTE_SYNC_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(target_os = "freebsd")]
const FREEBSD_DESTROY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh P2P Network")]
pub struct Cli {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Daemon(DaemonArgs),
    Peers(PeersArgs),
    ReportEndpoint(ReportEndpointArgs),
}

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[arg(long, default_value = "mesh0")]
    pub name: String,

    #[arg(long, default_value = "10.10.0.1")]
    pub ipv4: Ipv4Addr,

    #[arg(long, default_value = "255.255.255.0")]
    pub netmask: Ipv4Addr,

    #[arg(long)]
    pub ipv6: Option<Ipv6Addr>,

    #[arg(long, default_value_t = 64)]
    pub ipv6_prefix_len: u8,

    #[arg(long, default_value_t = 1280)]
    pub mtu: i32,

    #[arg(long, default_value = "0.0.0.0:0")]
    pub bind: SocketAddr,

    #[arg(long)]
    pub peer: Option<SocketAddr>,

    #[arg(long)]
    pub advertise_addr: Option<SocketAddr>,

    #[arg(long)]
    pub advertise_routes: Option<String>,

    #[arg(long)]
    pub hostname: Option<String>,

    #[arg(short = 'v')]
    pub verbose: bool,

    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket_path: PathBuf,
}

#[derive(Debug, Args)]
pub struct PeersArgs {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,

    #[arg(short = 'v')]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct ReportEndpointArgs {
    #[arg(long, default_value = "/var/run/mesh.sock")]
    pub socket: PathBuf,
}

fn get_hostname() -> Option<String> {
    hostname::get().ok().and_then(|h| h.into_string().ok())
}

const KEY_DIR: &str = "/var/lib/mesh/keys";

fn key_path_for_ip(ipv4: Ipv4Addr) -> PathBuf {
    PathBuf::from(KEY_DIR).join(format!("{}.key", ipv4))
}

fn load_or_generate_key(ipv4: Ipv4Addr) -> Result<SigningKey> {
    let key_path = key_path_for_ip(ipv4);

    if key_path.exists() {
        let bytes = fs::read(&key_path)
            .with_context(|| format!("failed to read key file: {:?}", key_path))?;
        if bytes.len() != 32 {
            anyhow::bail!("invalid key file length: expected 32, got {}", bytes.len());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        info!("已从 {:?} 加载现有签名密钥", key_path);
        return Ok(SigningKey::from_bytes(&arr));
    }

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create key directory: {:?}", parent))?;
    }

    let mut bytes = [0u8; 32];
    use rand::RngExt;
    rand::rng().fill(&mut bytes);
    let signing_key = SigningKey::from_bytes(&bytes);

    fs::write(&key_path, bytes)
        .with_context(|| format!("failed to write key file: {:?}", key_path))?;
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to set key file permissions: {:?}", key_path))?;

    info!("已生成并保存新签名密钥到 {:?}", key_path);
    Ok(signing_key)
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Some(Command::Daemon(args)) => run_daemon(args).await,
        Some(Command::Peers(args)) => run_peers(args).await,
        Some(Command::ReportEndpoint(args)) => run_report_endpoint(args).await,
        None => anyhow::bail!("no command provided; try 'mesh daemon' or 'mesh peers'"),
    }
}

async fn run_peers(args: PeersArgs) -> Result<()> {
    let peers = socket::list_peers_client(&args.socket).await?;
    print_peers_table(&peers, args.verbose);
    Ok(())
}

async fn run_report_endpoint(args: ReportEndpointArgs) -> Result<()> {
    let report = socket::report_endpoint_client(&args.socket).await?;
    print_endpoint_report_table(&report);
    Ok(())
}

async fn run_daemon(args: DaemonArgs) -> Result<()> {
    let signing_key = load_or_generate_key(args.ipv4)?;

    let mut endpoints = Vec::new();
    if let Some(advertise) = args.advertise_addr {
        endpoints.push(Endpoint {
            addr: advertise,
            transport: TransportKind::Quic,
        });
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let hostname = args.hostname.clone().or_else(get_hostname);
    let advertise_routes =
        parse_advertise_routes(args.advertise_routes.as_deref(), IpAddr::V4(args.ipv4))?;

    let mut local_record = NodeRecord::new(
        IpAddr::V4(args.ipv4),
        endpoints,
        advertise_routes,
        0,
        now_ms,
        0,
        hostname,
    );
    local_record.sign(&signing_key)?;

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager.set_local_node_id(local_record.node_id);
    peer_manager.upsert_record(local_record.clone(), now_ms);

    if RouteManager::is_supported_platform() {
        let route_manager = Arc::new(RouteManager::new(args.name.clone()));
        let route_peer_manager = peer_manager.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(ROUTE_SYNC_INTERVAL);
            loop {
                ticker.tick().await;
                let routes = route_peer_manager.effective_advertised_routes();
                match route_manager.sync_from_snapshot(routes) {
                    Ok(stats) => {
                        if stats.added > 0
                            || stats.skipped_existing > 0
                            || stats.deleted > 0
                            || stats.failed > 0
                        {
                            info!(
                                desired = stats.desired,
                                added = stats.added,
                                skipped_existing = stats.skipped_existing,
                                deleted = stats.deleted,
                                failed = stats.failed,
                                "本地系统路由同步完成"
                            );
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "本地系统路由同步失败");
                    }
                }
            }
        });
    } else {
        warn!("当前平台不支持系统路由同步，已跳过");
    }

    let session_manager = Arc::new(SessionManager::new(local_record.node_id));
    let mut gossip_worker = GossipWorker::new(
        peer_manager.clone(),
        session_manager.clone(),
        local_record.clone(),
        Arc::new(signing_key),
        GossipConfig::default(),
    );

    let endpoint = Arc::new(QuicEndpoint::bind(args.bind)?);
    let local_addr = endpoint.local_addr()?;
    gossip_worker.set_endpoint(endpoint.clone());
    let tcp_listener = Arc::new(TcpListener::bind(args.bind).await?);

    let mut configured_private_sources = Vec::new();
    if let Some(peer) = args.peer {
        configured_private_sources.push(peer);
    }
    if let Some(advertise) = args.advertise_addr {
        configured_private_sources.push(advertise);
    }
    let private_addrs = Arc::new(collect_private_addrs(
        local_addr,
        &configured_private_sources,
    ));

    info!(
        node_id = %local_record.node_id,
        hostname = ?local_record.hostname,
        virtual_ip = %args.ipv4,
        %local_addr,
        "本地节点初始化完成"
    );

    let socket_path = args.socket_path.clone();
    let pm = peer_manager.clone();
    tokio::spawn(async move {
        if let Err(e) = socket::run_server(&socket_path, pm).await {
            error!(error = %e, "控制套接字服务器失败");
        }
    });

    let opened = open_tun_queues(&args)?;
    #[cfg(target_os = "freebsd")]
    let tun_names: Vec<String> = opened.iter().filter_map(|q| q.interface_name()).collect();
    let opened_arc: Vec<_> = opened.into_iter().map(Arc::new).collect();

    let (transport_tx, transport_rx) = mpsc::channel::<Bytes>(1024);
    let mut set = JoinSet::new();

    for (queue_id, queue) in opened_arc.iter().enumerate() {
        set.spawn(tun_to_transport(
            queue_id,
            queue.clone(),
            peer_manager.clone(),
            session_manager.clone(),
        ));
    }

    if let Some(first_queue) = opened_arc.first() {
        set.spawn(transport_to_tun(first_queue.clone(), transport_rx));
    }

    let (gossip_tx, gossip_rx) = broadcast::channel(128);

    let gw = gossip_worker.clone();
    let g_tx = gossip_tx.clone();
    set.spawn(async move {
        gossip_sync_loop(gw, Duration::from_secs(5), g_tx).await;
        Ok(())
    });

    let sm = session_manager.clone();
    set.spawn(async move {
        let mut rx = gossip_rx.resubscribe();
        while let Ok(msg) = rx.recv().await {
            sm.broadcast(&msg).await;
        }
        Ok(())
    });

    let ep = endpoint.clone();
    let worker = gossip_worker.clone();
    let tx = transport_tx.clone();
    let g_tx = gossip_tx.clone();
    let private = private_addrs.clone();
    set.spawn(async move {
        loop {
            match ep.accept().await {
                Ok(link) => {
                    info!("接受传入连接");
                    tokio::spawn(handle_incoming_link(
                        link,
                        worker.clone(),
                        tx.clone(),
                        g_tx.clone(),
                        private.clone(),
                    ));
                }
                Err(QuicAcceptError::HandshakeFailed(err)) => {
                    debug!(error = %err, "accept 握手失败，继续监听");
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
                Err(QuicAcceptError::EndpointClosed) => {
                    warn!("QUIC endpoint 已关闭，退出 accept 循环");
                    break;
                }
            }
        }
        Ok(())
    });

    let listener = tcp_listener.clone();
    let worker = gossip_worker.clone();
    let tx = transport_tx.clone();
    let g_tx = gossip_tx.clone();
    let private = private_addrs.clone();
    set.spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, remote_addr)) => {
                    info!(%remote_addr, "接受传入 TCP 连接");
                    tokio::spawn(handle_incoming_tcp_stream(
                        stream,
                        remote_addr,
                        worker.clone(),
                        tx.clone(),
                        g_tx.clone(),
                        private.clone(),
                    ));
                }
                Err(e) => {
                    let kind = e.kind();
                    if is_recoverable_tcp_accept_error(kind) {
                        warn!(error = %e, kind = ?kind, "TCP accept 失败，继续监听");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                    warn!(error = %e, kind = ?kind, "TCP accept 不可恢复错误，退出循环");
                    break;
                }
            }
        }
        Ok(())
    });

    if let Some(peer_addr) = args.peer {
        let ep = endpoint.clone();
        let worker = gossip_worker.clone();
        let tx = transport_tx.clone();
        let g_tx = gossip_tx.clone();
        let private = private_addrs.clone();
        tokio::spawn(async move {
            if let Err(e) = connect_to_peer(
                ep.clone(),
                peer_addr,
                worker.clone(),
                tx.clone(),
                g_tx.clone(),
                private.clone(),
            )
            .await
            {
                warn!(error = %e, "QUIC 连接失败，尝试 TCP fallback");
                let _ = connect_to_peer_tcp(peer_addr, worker, tx, g_tx, private).await;
            }
        });
    }

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let shutdown_reason = tokio::select! {
        _ = sigint.recv() => "SIGINT",
        _ = sigterm.recv() => "SIGTERM",
        Some(result) = set.join_next() => {
            match result {
                Ok(Ok(())) => "task exited",
                Ok(Err(err)) => {
                    error!(error = ?err, "任务异常退出");
                    "task error"
                }
                Err(err) => {
                    error!(error = ?err, "任务崩溃");
                    "task panic"
                }
            }
        }
    };

    info!(reason = shutdown_reason, "shutting down");

    set.shutdown().await;

    #[cfg(target_os = "freebsd")]
    {
        drop(opened_arc);
        cleanup_freebsd_tuns(&tun_names).await;
    }

    Ok(())
}

fn parse_advertise_routes(
    raw: Option<&str>,
    local_virtual_ip: IpAddr,
) -> Result<Vec<AdvertisedRoute>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };

    let mut routes = Vec::new();
    for fragment in raw.split(',') {
        let fragment = fragment.trim();
        if fragment.is_empty() {
            continue;
        }

        let (ip, prefix_len) = fragment
            .split_once('/')
            .with_context(|| format!("invalid CIDR '{fragment}': expected <ip>/<prefix>"))?;
        let ip: IpAddr = ip
            .parse()
            .with_context(|| format!("invalid CIDR '{fragment}': invalid IP"))?;
        let prefix_len: u8 = prefix_len
            .parse()
            .with_context(|| format!("invalid CIDR '{fragment}': invalid prefix length"))?;
        let route = AdvertisedRoute::new(ip, prefix_len)
            .with_context(|| format!("invalid CIDR '{fragment}'"))?;
        if route.is_host_route_for(local_virtual_ip) {
            anyhow::bail!(
                "advertise-routes cannot include local virtual ip host route: {}",
                route
            );
        }
        routes.push(route);
    }

    routes.sort_by(AdvertisedRoute::stable_cmp);
    routes.dedup();
    Ok(routes)
}

#[cfg(target_os = "freebsd")]
async fn cleanup_freebsd_tuns(tun_names: &[String]) {
    for name in tun_names {
        info!(name = %name, "destroying tun interface on shutdown");
        match tokio::time::timeout(
            FREEBSD_DESTROY_TIMEOUT,
            ProcessCommand::new("ifconfig")
                .args([name, "destroy"])
                .output(),
        )
        .await
        {
            Ok(Ok(output)) if output.status.success() => {}
            Ok(Ok(output)) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                warn!(
                    name = %name,
                    status = ?output.status.code(),
                    %stderr,
                    "failed to destroy tun interface on shutdown"
                );
            }
            Ok(Err(err)) => {
                warn!(
                    name = %name,
                    error = %err,
                    "failed to execute ifconfig destroy on shutdown"
                );
            }
            Err(_) => {
                warn!(
                    name = %name,
                    timeout_secs = FREEBSD_DESTROY_TIMEOUT.as_secs(),
                    "timed out destroying tun interface on shutdown"
                );
            }
        }
    }
}

fn open_tun_queues(args: &DaemonArgs) -> Result<Vec<TunQueue>> {
    if args.ipv6.is_some() && args.ipv6_prefix_len > 128 {
        anyhow::bail!("ipv6-prefix-len must be <= 128");
    }

    let ipv6 = args.ipv6.map(|addr| Ipv6Config {
        addr,
        prefix_len: args.ipv6_prefix_len,
    });
    TunQueue::open(&args.name, args.ipv4, args.netmask, ipv6, args.mtu)
        .map(|queue| vec![queue])
        .context("failed to open TUN device")
}

async fn tun_to_transport(
    queue_id: usize,
    queue: Arc<TunQueue>,
    peer_manager: Arc<PeerManager>,
    session_manager: Arc<SessionManager>,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(65535);
    buf.resize(65535, 0);
    loop {
        let len = queue
            .recv(&mut buf[..])
            .await
            .with_context(|| format!("queue {queue_id}: read failed"))?;
        buf.truncate(len);
        let payload = buf.split().freeze();
        buf.resize(65535, 0);

        match Router::route_outbound(&payload, &peer_manager) {
            Ok(decision) => {
                let hostname = peer_manager
                    .get_hostname(decision.node_id)
                    .unwrap_or_else(|| "-".to_string());
                if let Some(res) = session_manager
                    .send_data(&decision.node_id, payload, Some(decision.path))
                    .await
                {
                    match res {
                        Err(e) => {
                            error!(%decision.node_id, %hostname, error = %e, "向节点发送数据失败");
                        }
                        Ok(path) => {
                            let now_ms = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis() as u64;
                            match path {
                                crate::transport::link_state::LinkPath::QuicDirect => {
                                    let _ = peer_manager.report_link_event(
                                        decision.node_id,
                                        crate::transport::link_state::LinkEvent::QuicOk,
                                        now_ms,
                                    );
                                }
                                crate::transport::link_state::LinkPath::QuicRelay => {
                                    // Let LinkState know that QUIC direct might have timed out
                                    // if it had to fallback to relay for this packet.
                                    let _ = peer_manager.report_link_event(
                                        decision.node_id,
                                        crate::transport::link_state::LinkEvent::QuicTimeout,
                                        now_ms,
                                    );
                                    let _ = peer_manager.report_link_event(
                                        decision.node_id,
                                        crate::transport::link_state::LinkEvent::RelayOk,
                                        now_ms,
                                    );
                                }
                                crate::transport::link_state::LinkPath::TcpRelay => {
                                    let _ = peer_manager.report_link_event(
                                        decision.node_id,
                                        crate::transport::link_state::LinkEvent::QuicTimeout,
                                        now_ms,
                                    );
                                    let _ = peer_manager.report_link_event(
                                        decision.node_id,
                                        crate::transport::link_state::LinkEvent::TcpOk,
                                        now_ms,
                                    );
                                }
                            }
                        }
                    }
                } else {
                    debug!(%decision.node_id, %hostname, "路由目标没有活跃会话");
                }
            }
            Err(e) => {
                trace_packet_error(&payload, e);
            }
        }
    }
}

fn trace_packet_error(payload: &[u8], e: anyhow::Error) {
    if payload.len() > 4 {
        trace!(error = %e, "路由出站数据包失败");
    }
}

async fn transport_to_tun(
    queue: Arc<TunQueue>,
    mut transport_rx: mpsc::Receiver<Bytes>,
) -> Result<()> {
    while let Some(payload) = transport_rx.recv().await {
        if let Err(e) = queue.send(&payload).await {
            error!(error = %e, "写入 TUN 失败");
        }
    }
    Ok(())
}

async fn handle_incoming_link(
    link: crate::transport::quic::QuicLink,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
    gossip_tx: broadcast::Sender<WireMessage>,
    private_addrs: Arc<Vec<SocketAddr>>,
) {
    let remote_addr = link.remote_address();
    let (mut transport, runtime) = DualLinkTransport::with_quic_only(
        link,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        1024,
    );

    let (relay_out_tx, mut relay_out_rx) = mpsc::channel(1024);
    let (relay_in_tx, relay_in_rx) = mpsc::channel(1024);
    transport.attach_relay(relay_out_tx, relay_in_rx);

    let session = Session::new(NodeId([0; 32]), transport, runtime);

    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %hostname, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return;
            }
            if matches!(result, UpdateResult::RejectedDuplicateVirtualIp) {
                warn!(
                    %node_id,
                    %hostname,
                    virtual_ip = %record.virtual_ip,
                    %remote_addr,
                    "远端 NodeRecord virtual_ip 冲突，拒绝注册会话"
                );
                return;
            }

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, %hostname, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            let sm = worker.sessions.clone();
            tokio::spawn(async move {
                while let Some(packet) = relay_out_rx.recv().await {
                    sm.forward_via_relay(node_id, packet.payload).await;
                    let _ = packet.ack.send(Ok(()));
                }
            });

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Quic,
                worker.clone(),
                transport_tx,
                remote_addr,
                None,
                Some(relay_in_tx),
            );
            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(_) => {
            warn!("匿名会话的首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
    }
}

async fn handle_incoming_tcp_stream(
    stream: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
    gossip_tx: broadcast::Sender<WireMessage>,
    private_addrs: Arc<Vec<SocketAddr>>,
) {
    let tcp = match TcpLink::accept(stream).await {
        Ok(link) => link,
        Err(e) => {
            warn!(%remote_addr, error = %e, "接受 TCP 连接失败");
            return;
        }
    };

    let (mut transport, runtime) = DualLinkTransport::with_tcp_only(
        tcp,
        SelectionPolicy::PreferTcp,
        SendTimeouts::default(),
        1024,
    );

    let (relay_out_tx, mut relay_out_rx) = mpsc::channel(1024);
    let (relay_in_tx, relay_in_rx) = mpsc::channel(1024);
    transport.attach_relay(relay_out_tx, relay_in_rx);

    let session = Session::new(NodeId([0; 32]), transport, runtime);
    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %hostname, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册 TCP 会话");
                return;
            }
            if matches!(result, UpdateResult::RejectedDuplicateVirtualIp) {
                warn!(
                    %node_id,
                    %hostname,
                    virtual_ip = %record.virtual_ip,
                    %remote_addr,
                    "远端 NodeRecord virtual_ip 冲突，拒绝注册 TCP 会话"
                );
                return;
            }

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, %hostname, "发现新节点（TCP），广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            let sm = worker.sessions.clone();
            tokio::spawn(async move {
                while let Some(packet) = relay_out_rx.recv().await {
                    sm.forward_via_relay(node_id, packet.payload).await;
                    let _ = packet.ack.send(Ok(()));
                }
            });

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Tcp,
                worker.clone(),
                transport_tx,
                remote_addr,
                None,
                Some(relay_in_tx),
            );
            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(_) => {
            warn!(%remote_addr, "匿名 TCP 会话首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(%remote_addr, error = ?e, "TCP 会话身份识别失败");
        }
    }
}

async fn connect_to_peer(
    endpoint: Arc<QuicEndpoint>,
    peer_addr: SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
    gossip_tx: broadcast::Sender<WireMessage>,
    private_addrs: Arc<Vec<SocketAddr>>,
) -> Result<()> {
    let mut candidates = vec![peer_addr];
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    if let Some(node_id) = worker.peers.find_node_by_endpoint(peer_addr) {
        candidates.extend(worker.peers.connection_candidates(
            node_id,
            now_ms,
            LEARNED_ENDPOINT_MAX_AGE_MS,
        ));
    }

    let mut unique = HashSet::new();
    candidates.retain(|addr| unique.insert(*addr));

    info!(%peer_addr, candidates = ?candidates, "正在连接初始节点（全候选探测）");
    let (link, selected_addr, selected_rtt) = endpoint.connect_best(&candidates).await?;
    info!(candidate = %selected_addr, rtt_ms = selected_rtt.as_millis(), "已连接初始节点（最小时延候选）");

    let remote_addr = link.remote_address();
    let (mut transport, runtime) = DualLinkTransport::with_quic_only(
        link,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        1024,
    );

    let (relay_out_tx, mut relay_out_rx) = mpsc::channel(1024);
    let (relay_in_tx, relay_in_rx) = mpsc::channel(1024);
    transport.attach_relay(relay_out_tx, relay_in_rx);

    let session = Session::new(NodeId([0; 32]), transport, runtime);

    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %hostname, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return Ok(());
            }
            if matches!(result, UpdateResult::RejectedDuplicateVirtualIp) {
                warn!(
                    %node_id,
                    %hostname,
                    virtual_ip = %record.virtual_ip,
                    %remote_addr,
                    "远端 NodeRecord virtual_ip 冲突，拒绝注册会话"
                );
                return Ok(());
            }

            worker
                .peers
                .add_configured_endpoint(node_id, peer_addr, now_ms);
            worker
                .peers
                .add_observed_endpoint_at(node_id, remote_addr, now_ms);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, %hostname, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            let sm = worker.sessions.clone();
            tokio::spawn(async move {
                while let Some(packet) = relay_out_rx.recv().await {
                    sm.forward_via_relay(node_id, packet.payload).await;
                    let _ = packet.ack.send(Ok(()));
                }
            });

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Quic,
                worker.clone(),
                transport_tx,
                remote_addr,
                Some(peer_addr),
                Some(relay_in_tx),
            );

            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(_) => {
            warn!("匿名会话的首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
    }

    Ok(())
}

async fn connect_to_peer_tcp(
    peer_addr: SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
    gossip_tx: broadcast::Sender<WireMessage>,
    private_addrs: Arc<Vec<SocketAddr>>,
) -> Result<()> {
    let tcp = match TcpLink::connect(peer_addr).await {
        Ok(t) => t,
        Err(e) => {
            warn!(%peer_addr, error = %e, "TCP 连接失败，跳过 TCP fallback");
            return Ok(());
        }
    };
    let (mut transport, runtime) = DualLinkTransport::with_tcp_only(
        tcp,
        SelectionPolicy::PreferTcp,
        SendTimeouts::default(),
        1024,
    );

    let (relay_out_tx, mut relay_out_rx) = mpsc::channel(1024);
    let (relay_in_tx, relay_in_rx) = mpsc::channel(1024);
    transport.attach_relay(relay_out_tx, relay_in_rx);

    let session = Session::new(NodeId([0; 32]), transport, runtime);
    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %hostname, %peer_addr, "远端 NodeRecord 验签失败，拒绝注册 TCP 会话");
                return Ok(());
            }
            if matches!(result, UpdateResult::RejectedDuplicateVirtualIp) {
                warn!(
                    %node_id,
                    %hostname,
                    virtual_ip = %record.virtual_ip,
                    %peer_addr,
                    "远端 NodeRecord virtual_ip 冲突，拒绝注册 TCP 会话"
                );
                return Ok(());
            }

            worker
                .peers
                .add_configured_endpoint(node_id, peer_addr, now_ms);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, %hostname, "发现新节点（TCP），广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            let sm = worker.sessions.clone();
            tokio::spawn(async move {
                while let Some(packet) = relay_out_rx.recv().await {
                    sm.forward_via_relay(node_id, packet.payload).await;
                    let _ = packet.ack.send(Ok(()));
                }
            });

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Tcp,
                worker.clone(),
                transport_tx,
                peer_addr,
                Some(peer_addr),
                Some(relay_in_tx),
            );

            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(_) => {
            warn!(%peer_addr, "匿名 TCP 会话首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(%peer_addr, error = ?e, "TCP 会话身份识别失败");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn register_and_spawn_session(
    session: Session,
    node_id: NodeId,
    session_kind: SessionKind,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Bytes>,
    remote_addr: SocketAddr,
    configured_addr: Option<SocketAddr>,
    relay_in_tx: Option<mpsc::Sender<Bytes>>,
) {
    let actual_session = session.clone_with_node_id(node_id);

    let (data_tx, _data_rx) = mpsc::channel(1024);
    let session_id = worker.sessions.insert(
        node_id,
        SessionHandle {
            session_id: 0,
            session: actual_session.clone(),
            data_tx,
            relay_in_tx,
            kind: session_kind,
        },
    );

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    worker
        .peers
        .add_observed_endpoint_at(node_id, remote_addr, now_ms);
    if let Some(configured) = configured_addr {
        worker
            .peers
            .add_configured_endpoint(node_id, configured, now_ms);
    }

    let hostname = worker
        .peers
        .get_hostname(node_id)
        .unwrap_or_else(|| "-".to_string());
    info!(%node_id, %hostname, %remote_addr, "会话已识别并注册");

    spawn_session_loop(
        actual_session,
        session_kind,
        session_id,
        worker,
        transport_tx,
    );
}

fn socket_addrs_to_wire(addrs: &[SocketAddr]) -> Vec<WireEndpoint> {
    addrs
        .iter()
        .copied()
        .filter(|addr| is_propagatable_addr(*addr))
        .map(Endpoint::new_quic)
        .map(|e| WireEndpoint::from(&e))
        .collect()
}

fn is_propagatable_addr(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    !ip.is_loopback() && !ip.is_unspecified()
}

fn is_recoverable_tcp_accept_error(kind: std::io::ErrorKind) -> bool {
    !matches!(
        kind,
        std::io::ErrorKind::AddrInUse
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::Unsupported
    )
}

async fn send_endpoint_report(
    local_record: &NodeRecord,
    worker: &GossipWorker,
    local_addrs: &[SocketAddr],
    remote_node_id: NodeId,
) {
    let addrs = socket_addrs_to_wire(&build_endpoint_report_addrs(local_record, local_addrs));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let node_id = local_record.node_id;
    let msg = WireMessage::EndpointReport {
        node_id: node_id.0,
        addrs,
        ts_ms,
    };
    let _ = worker.sessions.send_to(&remote_node_id, &msg, None).await;
}

fn build_endpoint_report_addrs(
    local_record: &NodeRecord,
    local_addrs: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = local_record
        .endpoints
        .iter()
        .map(|e| e.addr)
        .filter(|addr| is_propagatable_addr(*addr))
        .collect();
    addrs.extend(
        local_addrs
            .iter()
            .copied()
            .filter(|addr| is_public_routable_addr(*addr)),
    );
    let mut unique = HashSet::new();
    addrs.retain(|addr| unique.insert(*addr));
    addrs
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use super::*;

    #[test]
    fn socket_addrs_to_wire_filters_loopback_and_unspecified() {
        let addrs = vec![
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 1002, 0, 0)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1003)),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 1004, 0, 0)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 1005)),
        ];

        let wire = socket_addrs_to_wire(&addrs);
        let propagated: Vec<SocketAddr> = wire
            .into_iter()
            .map(crate::proto::node_record::Endpoint::from)
            .map(|e| e.addr)
            .collect();

        assert_eq!(propagated.len(), 1);
        assert_eq!(
            propagated[0],
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 1005))
        );
    }

    #[test]
    fn build_endpoint_report_addrs_keeps_manual_private_and_filters_auto_private() {
        let mut local_record = NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            vec![
                Endpoint::new_quic(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(192, 168, 1, 20),
                    12000,
                ))),
                Endpoint::new_quic(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    12001,
                ))),
            ],
            vec![],
            1,
            1,
            0,
            None,
        );
        local_record
            .sign(&SigningKey::from_bytes(&[9; 32]))
            .unwrap();

        let local_addrs = vec![
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 13000)),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 13001)),
        ];

        let addrs = build_endpoint_report_addrs(&local_record, &local_addrs);
        assert_eq!(addrs.len(), 2);
        assert!(addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(192, 168, 1, 20),
            12000,
        ))));
        assert!(addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(8, 8, 8, 8),
            13000,
        ))));
        assert!(!addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 1, 2, 3),
            13001,
        ))));
        assert!(!addrs.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            12001,
        ))));
    }

    #[test]
    fn tcp_accept_error_connection_aborted_is_recoverable() {
        assert!(is_recoverable_tcp_accept_error(
            std::io::ErrorKind::ConnectionAborted
        ));
    }

    #[test]
    fn tcp_accept_error_permission_denied_is_not_recoverable() {
        assert!(!is_recoverable_tcp_accept_error(
            std::io::ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn parse_advertise_routes_parses_and_dedups() {
        let routes = parse_advertise_routes(
            Some("192.168.2.1/24,192.168.2.0/24,fd00::/64"),
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(
            routes[0],
            AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()
        );
        assert_eq!(
            routes[1],
            AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)), 64)
                .unwrap()
        );
    }

    #[test]
    fn parse_advertise_routes_rejects_local_host_route() {
        let err = parse_advertise_routes(
            Some("10.10.0.1/32"),
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("local virtual ip host route"));
    }

    #[test]
    fn parse_advertise_routes_rejects_invalid_cidr() {
        let err =
            parse_advertise_routes(Some("192.168.2.0"), IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)))
                .unwrap_err();
        assert!(err.to_string().contains("invalid CIDR"));
    }
}
