use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::control::gossip_worker::{
    GossipConfig, GossipWorker, gossip_sync_loop, spawn_session_loop,
};
use crate::control::peer_manager::{PeerManager, UpdateResult};
use crate::control::session::Session;
use crate::control::session_manager::{SessionHandle, SessionManager};
use crate::control::socket::{self, print_peers_table};
use crate::core::router::Router;
use crate::proto::gossip::GossipPush;
use crate::proto::node_record::{Endpoint, NatType, NodeId, NodeRecord, TransportKind};
use crate::proto::wire::{GossipPushWire, NodeRecordWire, WireEndpoint, WireMessage};
use crate::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use crate::transport::quic::QuicEndpoint;
use crate::tun::device::{Ipv6Config, TunQueue};

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh P2P Network")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Daemon(DaemonArgs),
    Peers(PeersArgs),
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

    #[arg(long, default_value_t = 1400)]
    pub mtu: i32,

    #[arg(long, default_value_t = 2)]
    pub queues: usize,

    #[arg(long, default_value = "0.0.0.0:0")]
    pub bind: SocketAddr,

    #[arg(long)]
    pub peer: Option<SocketAddr>,

    #[arg(long)]
    pub advertise_addr: Option<SocketAddr>,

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
}

fn get_hostname() -> Option<String> {
    hostname::get().ok().and_then(|h| h.into_string().ok())
}

pub async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Daemon(args) => run_daemon(args).await,
        Command::Peers(args) => run_peers(args).await,
    }
}

async fn run_peers(args: PeersArgs) -> Result<()> {
    let peers = socket::list_peers_client(&args.socket).await?;
    print_peers_table(&peers);
    Ok(())
}

async fn run_daemon(args: DaemonArgs) -> Result<()> {
    if args.queues == 0 {
        anyhow::bail!("queues must be >= 1");
    }

    let mut bytes = [0u8; 32];
    use rand::RngExt;
    rand::rng().fill(&mut bytes);
    let signing_key = SigningKey::from_bytes(&bytes);

    let mut endpoints = Vec::new();
    if let Some(advertise) = args.advertise_addr {
        endpoints.push(Endpoint {
            addr: advertise,
            transport: TransportKind::Quic,
            nat: NatType::Unknown,
        });
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let hostname = args.hostname.clone().or_else(get_hostname);

    let mut local_record =
        NodeRecord::new(IpAddr::V4(args.ipv4), endpoints, 0, now_ms, 0, hostname);
    local_record.sign(&signing_key)?;

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager.upsert_record(local_record.clone(), now_ms);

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
            error!(error = %e, "control socket server failed");
        }
    });

    let opened = open_tun_queues(&args)?;
    let opened_arc: Vec<_> = opened.into_iter().map(Arc::new).collect();

    let (transport_tx, transport_rx) = mpsc::channel::<Vec<u8>>(1024);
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
                    ));
                }
                Err(e) => {
                    error!(error = %e, "accept 失败，退出循环");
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
        set.spawn(async move { connect_to_peer(ep, peer_addr, worker, tx, g_tx).await });
    }

    while let Some(result) = set.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => error!(error = ?err, "任务异常退出"),
            Err(err) => error!(error = ?err, "任务崩溃"),
        }
    }

    Ok(())
}

fn open_tun_queues(args: &DaemonArgs) -> Result<Vec<TunQueue>> {
    if args.ipv6.is_some() && args.ipv6_prefix_len > 128 {
        anyhow::bail!("ipv6-prefix-len must be <= 128");
    }

    if args.queues > 1 {
        warn!(
            requested_queues = args.queues,
            "tun crate 目前仅支持单队列；回退到 1 个队列"
        );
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
    let mut buf = vec![0_u8; 65535];
    loop {
        let len = queue
            .recv(&mut buf)
            .await
            .with_context(|| format!("queue {queue_id}: read failed"))?;
        let payload = buf[..len].to_vec();

        match Router::route_outbound(&payload, &peer_manager) {
            Ok(decision) => {
                if let Some(res) = session_manager.send_data(&decision.node_id, payload).await {
                    if let Err(e) = res {
                        error!(%decision.node_id, error = %e, "向节点发送数据失败");
                    }
                } else {
                    warn!(%decision.node_id, "路由目标没有活跃会话");
                }
            }
            Err(e) => {
                debug_packet_error(&payload, e);
            }
        }
    }
}

fn debug_packet_error(payload: &[u8], e: anyhow::Error) {
    if payload.len() > 4 {
        debug!(error = %e, "路由出站数据包失败");
    }
}

async fn transport_to_tun(
    queue: Arc<TunQueue>,
    mut transport_rx: mpsc::Receiver<Vec<u8>>,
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
    transport_tx: mpsc::Sender<Vec<u8>>,
    gossip_tx: broadcast::Sender<WireMessage>,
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
    let observed_wire = WireEndpoint::from(&Endpoint::new_quic(remote_addr));

    let _ = session
        .send(&WireMessage::NodeRecordWithObserved {
            record: NodeRecordWire::from(&local_record),
            observed_addr: observed_wire,
        })
        .await;

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return;
            }

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            register_and_spawn_session(session, node_id, worker, transport_tx, remote_addr, None);
        }
        Ok((
            _path,
            WireMessage::NodeRecordWithObserved {
                record: wire,
                observed_addr,
            },
        )) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return;
            }

            let observed: Endpoint = observed_addr.into();
            worker.add_observed_endpoint(observed.addr);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            register_and_spawn_session(
                session,
                node_id,
                worker,
                transport_tx,
                remote_addr,
                Some(observed.addr),
            );
        }
        Ok(_) => {
            warn!("匿名会话的首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
    }
}

async fn connect_to_peer(
    endpoint: Arc<QuicEndpoint>,
    peer_addr: SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Vec<u8>>,
    gossip_tx: broadcast::Sender<WireMessage>,
) -> Result<()> {
    info!(%peer_addr, "正在连接初始节点");
    let link = endpoint.connect(peer_addr).await?;
    info!(%peer_addr, "已连接初始节点");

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

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return Ok(());
            }

            worker.peers.add_observed_endpoint(node_id, peer_addr);
            worker.peers.add_observed_endpoint(node_id, remote_addr);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            register_and_spawn_session(session, node_id, worker, transport_tx, remote_addr, None);
        }
        Ok((
            _path,
            WireMessage::NodeRecordWithObserved {
                record: wire,
                observed_addr,
            },
        )) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let result = worker.peers.upsert_record(record.clone(), now_ms);

            if matches!(result, UpdateResult::RejectedInvalidSignature) {
                warn!(%node_id, %remote_addr, "远端 NodeRecord 验签失败，拒绝注册会话");
                return Ok(());
            }

            worker.peers.add_observed_endpoint(node_id, peer_addr);
            worker.peers.add_observed_endpoint(node_id, remote_addr);

            let observed: Endpoint = observed_addr.into();
            worker.add_observed_endpoint(observed.addr);

            if matches!(result, UpdateResult::Inserted) {
                info!(%node_id, "发现新节点，广播到网络");
                let msg = WireMessage::GossipPush(GossipPushWire::from(GossipPush {
                    records: vec![record.clone()],
                }));
                let _ = gossip_tx.send(msg);
            }

            register_and_spawn_session(
                session,
                node_id,
                worker,
                transport_tx,
                remote_addr,
                Some(observed.addr),
            );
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

fn register_and_spawn_session(
    session: Session,
    node_id: NodeId,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Vec<u8>>,
    remote_addr: SocketAddr,
    observed_addr: Option<SocketAddr>,
) {
    let actual_session = Session {
        node_id,
        transport: session.transport.clone(),
        _runtime: session._runtime.clone(),
    };

    let (data_tx, _data_rx) = mpsc::channel(1024);
    worker.sessions.insert(
        node_id,
        SessionHandle {
            session: actual_session.clone(),
            data_tx,
        },
    );

    worker.peers.add_observed_endpoint(node_id, remote_addr);

    if let Some(obs) = observed_addr {
        info!(%node_id, %remote_addr, observed = %obs, "会话已识别并注册（获知外部地址）");
    } else {
        info!(%node_id, %remote_addr, "会话已识别并注册");
    }

    spawn_session_loop(actual_session, worker, transport_tx);
}
