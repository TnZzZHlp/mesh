use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use ed25519_dalek::SigningKey;
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

use crate::control::gossip_worker::{
    GossipConfig, GossipWorker, gossip_sync_loop, spawn_session_loop,
};
use crate::control::peer_manager::PeerManager;
use crate::control::session::Session;
use crate::control::session_manager::SessionHandle;
use crate::control::session_manager::SessionManager;
use crate::core::router::Router;
use crate::proto::node_record::{Endpoint, NatType, NodeId, NodeRecord, TransportKind};
use crate::proto::wire::{NodeRecordWire, WireMessage};
use crate::transport::dual_link::{DualLinkTransport, SelectionPolicy, SendTimeouts};
use crate::transport::quic::{QuicLink, QuicListener};
use crate::tun::device::{Ipv6Config, TunQueue};

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh Milestone 2.3 Node Discovery")]
pub struct Args {
    /// TUN interface name
    #[arg(long, default_value = "mesh0")]
    pub name: String,

    /// Virtual IPv4 address
    #[arg(long, default_value = "10.10.0.1")]
    pub ipv4: Ipv4Addr,

    /// IPv4 netmask
    #[arg(long, default_value = "255.255.255.0")]
    pub netmask: Ipv4Addr,

    /// Optional virtual IPv6 address (example: fd00::1)
    #[arg(long)]
    pub ipv6: Option<Ipv6Addr>,

    /// IPv6 prefix length when --ipv6 is set
    #[arg(long, default_value_t = 64)]
    pub ipv6_prefix_len: u8,

    /// TUN MTU
    #[arg(long, default_value_t = 1400)]
    pub mtu: i32,

    /// Number of queues to open. 1 disables multi-queue.
    #[arg(long, default_value_t = 2)]
    pub queues: usize,

    /// Local address to listen on (e.g. 0.0.0.0:11000)
    #[arg(long)]
    pub listen: Option<SocketAddr>,

    /// Peer address to connect to (e.g. 127.0.0.1:11000)
    #[arg(long)]
    pub peer: Option<SocketAddr>,

    /// External address to advertise to peers (e.g. 192.168.1.5:11000)
    #[arg(long)]
    pub advertise_addr: Option<SocketAddr>,

    /// Act as a server
    #[arg(long)]
    pub server: bool,

    /// Enable debug level logging
    #[arg(short = 'v')]
    pub verbose: bool,
}

pub async fn run(args: Args) -> Result<()> {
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

    let mut local_record = NodeRecord::new(
        IpAddr::V4(args.ipv4),
        endpoints,
        0,
        now_ms,
        if args.server { 1 } else { 0 },
    );
    local_record.sign(&signing_key)?;

    let peer_manager = Arc::new(PeerManager::new());
    peer_manager.upsert_record(local_record.clone(), now_ms);

    let session_manager = Arc::new(SessionManager::new(local_record.node_id));
    let gossip_worker = GossipWorker::new(
        peer_manager.clone(),
        session_manager.clone(),
        local_record.clone(),
        GossipConfig::default(),
    );

    info!(
        node_id = %local_record.node_id,
        virtual_ip = %args.ipv4,
        "本地节点初始化完成"
    );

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

    let (gossip_tx, mut gossip_rx) = broadcast::channel(128);
    let gw = gossip_worker.clone();
    let g_tx = gossip_tx.clone();
    set.spawn(async move {
        gossip_sync_loop(gw, Duration::from_secs(5), g_tx).await;
        Ok(())
    });

    // Handle broadcasted GossipSync messages by sending them to all sessions
    let sm = session_manager.clone();
    set.spawn(async move {
        while let Ok(msg) = gossip_rx.recv().await {
            sm.broadcast(&msg).await;
        }
        Ok(())
    });

    if let Some(listen_addr) = args.listen {
        let listener = QuicListener::bind(listen_addr)?;
        set.spawn(accept_incoming(
            listener,
            gossip_worker.clone(),
            transport_tx.clone(),
        ));
    }

    if let Some(peer_addr) = args.peer {
        set.spawn(connect_initial_peer(
            peer_addr,
            gossip_worker.clone(),
            transport_tx.clone(),
        ));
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

fn open_tun_queues(args: &Args) -> Result<Vec<TunQueue>> {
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
                // Ignore small non-routable packets or non-IP packets if necessary
                debug_packet_error(&payload, e);
            }
        }
    }
}

fn debug_packet_error(payload: &[u8], e: anyhow::Error) {
    // Only log if it's likely an interesting failure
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

async fn accept_incoming(
    listener: QuicListener,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    info!("等待传入连接");
    loop {
        let link = match listener.accept().await {
            Ok(l) => l,
            Err(e) => {
                error!(error = %e, "接受连接失败");
                continue;
            }
        };
        info!("已接受传入连接");

        tokio::spawn(spawn_anonymous_session_loop(
            link,
            worker.clone(),
            transport_tx.clone(),
            true,
        ));
    }
}

async fn connect_initial_peer(
    peer_addr: SocketAddr,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    info!(%peer_addr, "正在连接初始节点");
    let link = QuicLink::dial(peer_addr).await?;
    info!(%peer_addr, "已连接初始节点");

    spawn_anonymous_session_loop(link, worker, transport_tx, false).await;
    Ok(())
}

async fn spawn_anonymous_session_loop(
    link: QuicLink,
    worker: GossipWorker,
    transport_tx: mpsc::Sender<Vec<u8>>,
    is_incoming: bool,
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
    let observed_wire = crate::proto::wire::WireEndpoint::from(
        &crate::proto::node_record::Endpoint::new_quic(remote_addr),
    );

    if is_incoming {
        let _ = session
            .send(&WireMessage::NodeRecordWithObserved {
                record: NodeRecordWire::from(&local_record),
                observed_addr: observed_wire,
            })
            .await;
    } else {
        let _ = session
            .send(&WireMessage::NodeRecord(NodeRecordWire::from(
                &local_record,
            )))
            .await;
    }

    match session.recv().await {
        Ok((_path, WireMessage::NodeRecord(wire))) => {
            let record = NodeRecord::from(wire);
            let node_id = record.node_id;

            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            worker.peers.upsert_record(record, now_ms);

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

            info!(%node_id, observed_by = %remote_addr, "会话已识别并注册");
            spawn_session_loop(actual_session, worker, transport_tx);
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
            worker.peers.upsert_record(record, now_ms);

            let endpoint: crate::proto::node_record::Endpoint = observed_addr.into();
            worker.add_observed_endpoint(endpoint.addr);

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

            info!(%node_id, observed_addr = %endpoint.addr, "会话已识别并注册（获知外部地址）");
            spawn_session_loop(actual_session, worker, transport_tx);
        }
        Ok(_) => {
            warn!("匿名会话的首条消息不是 NodeRecord；正在关闭");
        }
        Err(e) => {
            error!(error = ?e, "从匿名会话接收身份识别失败");
        }
    }
}
