use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[cfg(target_os = "freebsd")]
use tokio::process::Command as ProcessCommand;

use anyhow::{Context, Result};
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;
use tokio::task::JoinSet;
use tracing::{debug, error, info, trace, warn};

use crate::cli::{DaemonArgs, get_hostname};
use crate::control::p2p_worker::{P2pConfig, P2pWorker, spawn_session_loop};
use crate::control::peer_manager::{PeerManager, UpdateResult};
use crate::control::route_manager::RouteManager;
use crate::control::session::Session;
use crate::control::session_manager::{SessionHandle, SessionKind, SessionManager};
use crate::control::socket;
use crate::core::router::Router;
use crate::nat::{collect_private_addrs, is_public_routable_addr};
use crate::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord, TransportKind};
use crate::proto::wire::{NodeRecordWire, WireEndpoint, WireMessage};
use crate::time::now_ms;
use crate::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use crate::transport::quic::{QuicAcceptError, QuicEndpoint};
use crate::tun::device::{Ipv6Config, TunQueue, summarize_packet};

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(200);
const ROUTE_SYNC_INTERVAL: Duration = Duration::from_secs(5);
const TUN_RECV_BUFFER_SIZE: usize = 65_535;
const TUN_TX_BATCH_SIZE: usize = 8;
const TUN_RX_BATCH_SIZE: usize = 32;
#[cfg(target_os = "freebsd")]
const FREEBSD_DESTROY_TIMEOUT: Duration = Duration::from_secs(2);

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

pub async fn run_daemon(args: DaemonArgs) -> Result<()> {
    let signing_key = load_or_generate_key(args.ipv4)?;

    let mut endpoints = Vec::new();
    if let Some(advertise) = args.advertise_addr {
        endpoints.push(Endpoint {
            addr: advertise,
            transport: TransportKind::Quic,
        });
    }

    let now_ms = now_ms();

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
    let mut p2p_worker = P2pWorker::new(
        peer_manager.clone(),
        session_manager.clone(),
        local_record.clone(),
        Arc::new(signing_key),
        P2pConfig::default(),
    );

    let endpoint = Arc::new(QuicEndpoint::bind(args.bind)?);
    let local_addr = endpoint.local_addr()?;
    p2p_worker.set_endpoint(endpoint.clone());

    let bootstrap_candidates = dedup_socket_addrs_stable(&args.peers);

    let mut configured_private_sources = Vec::new();
    configured_private_sources.extend(bootstrap_candidates.iter().copied());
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

    let ep = endpoint.clone();
    let worker = p2p_worker.clone();
    let tx = transport_tx.clone();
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

    if !bootstrap_candidates.is_empty() {
        let ep = endpoint.clone();
        let worker = p2p_worker.clone();
        let tx = transport_tx.clone();
        let private = private_addrs.clone();
        let candidates = bootstrap_candidates.clone();
        tokio::spawn(async move {
            let mut backoff = Duration::from_millis(500);
            let max_backoff = Duration::from_secs(5);
            loop {
                if has_established_session_for_candidates(&worker, &candidates) {
                    info!(
                        candidates = ?candidates,
                        "已通过任一方向建立会话，停止主动连接重试"
                    );
                    break;
                }

                match connect_to_peer(
                    ep.clone(),
                    &candidates,
                    worker.clone(),
                    tx.clone(),
                    private.clone(),
                )
                .await
                {
                    Ok(()) => {
                        break;
                    }
                    Err(e) => {
                        if has_established_session_for_candidates(&worker, &candidates) {
                            info!(
                                candidates = ?candidates,
                                "连接探测失败但已存在会话，停止主动连接重试"
                            );
                            break;
                        }

                        warn!(error = %e, backoff_ms = backoff.as_millis(), candidates = ?candidates, "候选组连接失败，准备重试");
                        tokio::time::sleep(backoff).await;
                        backoff = std::cmp::min(max_backoff, backoff.saturating_mul(2));
                    }
                }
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

pub fn parse_advertise_routes(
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
    let mtu = TUN_RECV_BUFFER_SIZE;
    let batch_size = TUN_RX_BATCH_SIZE;
    let mut original_buffer = vec![0u8; mtu * batch_size];
    let mut bufs: Vec<Vec<u8>> = (0..batch_size).map(|_| vec![0u8; mtu]).collect();
    let mut sizes = vec![0usize; batch_size];

    loop {
        let count = recv_tun_batch(&queue, &mut original_buffer, &mut bufs, &mut sizes, mtu)
            .await
            .with_context(|| format!("queue {queue_id}: batch read failed"))?;

        if count == 0 {
            warn!(queue_id, "TUN 批量读取返回 0 个数据包");
            continue;
        }

        for i in 0..count {
            let payload = Bytes::copy_from_slice(&bufs[i][..sizes[i]]);
            let packet_summary = summarize_packet(payload.as_ref());

            match Router::route_outbound(&payload, &peer_manager) {
                Ok(decision) => {
                    let hostname = peer_manager
                        .get_hostname(decision.node_id)
                        .unwrap_or_else(|| "-".to_string());
                    trace!(
                        queue_id,
                        packet_len = payload.len(),
                        %packet_summary,
                        node_id = %decision.node_id,
                        %hostname,
                        path = ?decision.path,
                        "TUN 出站数据已路由，准备发送"
                    );
                    if let Some(res) = session_manager
                        .send_data(&decision.node_id, payload.clone(), Some(decision.path))
                        .await
                    {
                        match res {
                            Err(e) => {
                                warn!(
                                    %decision.node_id,
                                    %hostname,
                                    path = ?decision.path,
                                    error = %e,
                                    "向节点发送数据失败"
                                );
                            }
                            Ok(_path) => {
                                trace!(
                                    queue_id,
                                    packet_len = payload.len(),
                                    %packet_summary,
                                    node_id = %decision.node_id,
                                    %hostname,
                                    "TUN 出站数据发送成功"
                                );
                                let _ = peer_manager.report_link_event(
                                    decision.node_id,
                                    crate::transport::link_state::LinkEvent::QuicOk,
                                    now_ms(),
                                );
                            }
                        }
                    } else {
                        warn!(%decision.node_id, %hostname, "路由目标没有活跃会话");
                    }
                }
                Err(e) => {
                    trace_packet_error(&payload, e);
                }
            }
        }
    }
}

async fn recv_tun_batch(
    queue: &TunQueue,
    original_buffer: &mut [u8],
    bufs: &mut [Vec<u8>],
    sizes: &mut [usize],
    mtu: usize,
) -> std::io::Result<usize> {
    for buf in bufs.iter_mut() {
        if buf.len() != mtu {
            buf.resize(mtu, 0);
        }
    }
    sizes.fill(0);

    queue.recv_batch(original_buffer, bufs, sizes, 0).await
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
    let mut batch = Vec::with_capacity(TUN_TX_BATCH_SIZE);
    while let Some(payload) = transport_rx.recv().await {
        drain_transport_batch(&mut batch, payload, &mut transport_rx, TUN_TX_BATCH_SIZE);
        trace!(batch_size = batch.len(), "transport_to_tun: 准备写入 TUN");

        if batch.len() == 1 {
            if let Err(e) = queue.send(&batch[0]).await {
                error!(error = %e, "写入 TUN 失败");
            } else {
                trace!(batch_size = 1, "transport_to_tun: 单包写入成功");
            }
            continue;
        }

        match queue.send_batch_bytes(&batch).await {
            Ok(sent) if sent < batch.len() => {
                warn!(
                    sent,
                    batch_size = batch.len(),
                    "批量写入 TUN 未发送完整，回退剩余单包写入"
                );
                for payload in &batch[sent..] {
                    if let Err(single_err) = queue.send(payload).await {
                        error!(error = %single_err, "回退单包写入 TUN 失败");
                    }
                }
            }
            Ok(_) => {
                trace!(batch_size = batch.len(), "transport_to_tun: 批量写入成功");
            }
            Err(e) => {
                warn!(
                    error = %e,
                    batch_size = batch.len(),
                    "批量写入 TUN 失败，回退单包写入"
                );
                for payload in &batch {
                    if let Err(single_err) = queue.send(payload).await {
                        error!(error = %single_err, "回退单包写入 TUN 失败");
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn drain_transport_batch(
    batch: &mut Vec<Bytes>,
    first: Bytes,
    transport_rx: &mut mpsc::Receiver<Bytes>,
    max_batch: usize,
) {
    batch.clear();
    batch.push(first);
    while batch.len() < max_batch {
        match transport_rx.try_recv() {
            Ok(payload) => batch.push(payload),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
        }
    }
}

async fn handle_incoming_link(
    link: crate::transport::quic::QuicLink,
    worker: P2pWorker,
    transport_tx: mpsc::Sender<Bytes>,
    private_addrs: Arc<Vec<SocketAddr>>,
) {
    let remote_addr = link.remote_address();
    let (transport, runtime) = DualLinkTransport::with_quic_only(
        link,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        1024,
    );

    let session = Session::new(NodeId([0; 32]), transport, runtime);

    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    let handshake_timeout = Duration::from_secs(5);
    let handshake_result = tokio::time::timeout(handshake_timeout, async {
        loop {
            match session.recv().await {
                Ok((_path, WireMessage::NodeRecord(wire))) => break Ok(wire),
                Ok(msg) => {
                    debug!(?msg, "在 NodeRecord 握手完成前收到其他消息，已忽略");
                }
                Err(e) => break Err(e),
            }
        }
    })
    .await;

    match handshake_result {
        Ok(Ok(wire)) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = now_ms();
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
                info!(%node_id, %hostname, "发现新节点并建立会话");
            }

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Quic,
                worker.clone(),
                transport_tx,
                remote_addr,
                None,
            );
            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(Err(e)) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
        Err(_) => {
            warn!("匿名会话握手超时；正在关闭");
        }
    }
}

async fn connect_to_peer(
    endpoint: Arc<QuicEndpoint>,
    peer_candidates: &[SocketAddr],
    worker: P2pWorker,
    transport_tx: mpsc::Sender<Bytes>,
    private_addrs: Arc<Vec<SocketAddr>>,
) -> Result<()> {
    let candidates = dedup_socket_addrs_stable(peer_candidates);
    if candidates.is_empty() {
        anyhow::bail!("empty bootstrap candidates");
    }

    info!(candidates = ?candidates, "正在连接初始节点（全候选探测）");
    let (link, selected_addr, selected_rtt) = endpoint.connect_best(&candidates).await?;
    info!(candidate = %selected_addr, rtt_ms = selected_rtt.as_millis(), "已连接初始节点（最小时延候选）");

    let remote_addr = link.remote_address();
    let (transport, runtime) = DualLinkTransport::with_quic_only(
        link,
        SelectionPolicy::PreferQuic,
        SendTimeouts::default(),
        1024,
    );

    let session = Session::new(NodeId([0; 32]), transport, runtime);

    let local_record = worker.get_local_record();
    let _ = session
        .send(&WireMessage::NodeRecord(NodeRecordWire::from(
            &local_record,
        )))
        .await;

    let handshake_timeout = Duration::from_secs(5);
    let handshake_result = tokio::time::timeout(handshake_timeout, async {
        loop {
            match session.recv().await {
                Ok((_path, WireMessage::NodeRecord(wire))) => break Ok(wire),
                Ok(msg) => {
                    debug!(?msg, "在 NodeRecord 握手完成前收到其他消息，已忽略");
                }
                Err(e) => break Err(e),
            }
        }
    })
    .await;

    match handshake_result {
        Ok(Ok(wire)) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;
            let hostname = record.hostname.as_deref().unwrap_or("-");

            let now_ms = now_ms();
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
                .add_configured_endpoint(node_id, selected_addr, now_ms);
            for configured_addr in &candidates {
                worker
                    .peers
                    .add_configured_endpoint(node_id, *configured_addr, now_ms);
            }
            worker
                .peers
                .add_observed_endpoint_at(node_id, remote_addr, now_ms);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, %hostname, "发现新节点并建立会话");
            }

            register_and_spawn_session(
                session,
                node_id,
                SessionKind::Quic,
                worker.clone(),
                transport_tx,
                remote_addr,
                None,
            );

            send_endpoint_report(&local_record, &worker, &private_addrs, node_id).await;
        }
        Ok(Err(e)) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
        Err(_) => {
            warn!("匿名会话握手超时；正在关闭");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn register_and_spawn_session(
    session: Session,
    node_id: NodeId,
    session_kind: SessionKind,
    worker: P2pWorker,
    transport_tx: mpsc::Sender<Bytes>,
    remote_addr: SocketAddr,
    configured_addr: Option<SocketAddr>,
) {
    let actual_session = session.clone_with_node_id(node_id);

    let (data_tx, _data_rx) = mpsc::channel(1024);
    let session_id = worker.sessions.insert(
        node_id,
        SessionHandle {
            session_id: 0,
            session: actual_session.clone(),
            data_tx,
            kind: session_kind,
        },
    );

    let now_ms = now_ms();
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

pub fn socket_addrs_to_wire(addrs: &[SocketAddr]) -> Vec<WireEndpoint> {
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

async fn send_endpoint_report(
    local_record: &NodeRecord,
    worker: &P2pWorker,
    local_addrs: &[SocketAddr],
    remote_node_id: NodeId,
) {
    let addrs = socket_addrs_to_wire(&build_endpoint_report_addrs(local_record, local_addrs));
    let ts_ms = now_ms();

    let node_id = local_record.node_id;
    let msg = WireMessage::EndpointReport {
        node_id: node_id.0,
        addrs,
        ts_ms,
    };
    let _ = worker.sessions.send_to(&remote_node_id, &msg, None).await;
}

pub fn build_endpoint_report_addrs(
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

pub fn dedup_socket_addrs_stable(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut unique = HashSet::new();
    addrs
        .iter()
        .copied()
        .filter(|addr| unique.insert(*addr))
        .collect()
}

pub fn has_established_session_for_candidates(
    worker: &P2pWorker,
    candidates: &[SocketAddr],
) -> bool {
    candidates.iter().copied().any(|candidate| {
        worker
            .peers
            .find_node_by_endpoint(candidate)
            .is_some_and(|node_id| worker.sessions.contains(&node_id))
    })
}
