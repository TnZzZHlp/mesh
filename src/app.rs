use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::Parser;
use ed25519_dalek::SigningKey;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use crate::control::peer_manager::PeerManager;
use crate::proto::node_record::{Endpoint, NatType, NodeRecord, TransportKind};
use crate::transport::channel::OutboundPacket;
use crate::transport::quic::{QuicLink, QuicListener};
use crate::tun::device::{Ipv6Config, TunQueue, summarize_packet};

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh milestone 1.5 TUN to Transport")]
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

    /// Act as a server
    #[arg(long)]
    pub server: bool,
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
    if let Some(listen_addr) = args.listen {
        endpoints.push(Endpoint {
            addr: listen_addr,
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

    info!(
        node_id = %local_record.node_id,
        virtual_ip = %args.ipv4,
        "Local node initialized"
    );

    let opened = open_tun_queues(&args)?;

    let queue_count = opened.len();
    info!(
        ifname = %args.name,
        mtu = args.mtu,
        queues = queue_count,
        ipv4 = %args.ipv4,
        netmask = %args.netmask,
        "TUN configured"
    );

    let (tun_tx, _) = broadcast::channel::<Vec<u8>>(1024);
    let (transport_tx, transport_rx) = mpsc::channel::<Vec<u8>>(1024);

    let opened_arc: Vec<_> = opened.into_iter().map(Arc::new).collect();
    let mut set = JoinSet::new();

    for (queue_id, queue) in opened_arc.iter().enumerate() {
        let queue_cloned = queue.clone();
        let tun_tx_cloned = tun_tx.clone();
        set.spawn(async move {
            tun_to_transport(queue_id, queue_cloned, tun_tx_cloned).await
        });
    }

    if let Some(first_queue) = opened_arc.first() {
        let q_write = first_queue.clone();
        set.spawn(async move {
            transport_to_tun(q_write, transport_rx).await
        });
    }

    if let Some(listen_addr) = args.listen {
        let listener = QuicListener::bind(listen_addr)?;
        let t_tx = tun_tx.clone();
        let tr_tx = transport_tx.clone();
        set.spawn(async move {
            accept_incoming(listener, t_tx, tr_tx).await
        });
    }

    if let Some(peer_addr) = args.peer {
        let t_rx = tun_tx.subscribe();
        let tr_tx = transport_tx.clone();
        set.spawn(async move {
            connect_to_peer(peer_addr, t_rx, tr_tx).await
        });
    }

    while let Some(result) = set.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => error!(error = ?err, "task exited with error"),
            Err(err) => error!(error = ?err, "task panicked"),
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
            "tun crate currently supports single queue only; falling back to 1 queue"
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
    tun_tx: broadcast::Sender<Vec<u8>>,
) -> Result<()> {
    let mut buf = vec![0_u8; 65535];
    loop {
        let len = queue
            .recv(&mut buf)
            .await
            .with_context(|| format!("queue {queue_id}: read failed"))?;
        let payload = buf[..len].to_vec();

        info!(
            queue = queue_id,
            summary = %summarize_packet(&payload),
            "packet read from TUN, sending to transport"
        );
        let _ = tun_tx.send(payload);
    }
}

async fn transport_to_tun(
    queue: Arc<TunQueue>,
    mut transport_rx: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    while let Some(payload) = transport_rx.recv().await {
        info!(
            summary = %summarize_packet(&payload),
            "packet received from transport, writing to TUN"
        );
        if let Err(e) = queue.send(&payload).await {
            error!(error = %e, "Failed to write to TUN");
        }
    }
    Ok(())
}

async fn connect_to_peer(
    peer_addr: SocketAddr,
    mut tun_rx: broadcast::Receiver<Vec<u8>>,
    transport_tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    info!(%peer_addr, "Connecting to peer");
    let link = QuicLink::dial(peer_addr).await?;
    info!("Connected to peer");

    let (outbound_tx, outbound_rx) = mpsc::channel(1024);
    let (send_task, recv_task) = link.spawn(outbound_rx, transport_tx);

    let forward_task = tokio::spawn(async move {
        while let Ok(payload) = tun_rx.recv().await {
            let (ack_tx, ack_rx) = oneshot::channel();
            if outbound_tx
                .send(OutboundPacket {
                    payload,
                    ack: ack_tx,
                })
                .await
                .is_err()
            {
                break;
            }
            let _ = ack_rx.await;
        }
    });

    let _ = tokio::join!(send_task, recv_task, forward_task);
    Ok(())
}

async fn accept_incoming(
    listener: QuicListener,
    tun_tx: broadcast::Sender<Vec<u8>>,
    transport_tx: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    info!("Waiting for incoming connections");
    loop {
        let link = match listener.accept().await {
            Ok(l) => l,
            Err(e) => {
                error!(error = %e, "Accept failed");
                continue;
            }
        };
        info!("Accepted incoming connection");

        let mut tun_rx = tun_tx.subscribe();
        let t_tx = transport_tx.clone();

        tokio::spawn(async move {
            let (outbound_tx, outbound_rx) = mpsc::channel(1024);
            let (send_task, recv_task) = link.spawn(outbound_rx, t_tx);

            let forward_task = tokio::spawn(async move {
                while let Ok(payload) = tun_rx.recv().await {
                    let (ack_tx, ack_rx) = oneshot::channel();
                    if outbound_tx
                        .send(OutboundPacket {
                            payload,
                            ack: ack_tx,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let _ = ack_rx.await;
                }
            });

            let _ = tokio::join!(send_task, recv_task, forward_task);
        });
    }
}
