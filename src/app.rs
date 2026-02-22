use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use clap::Parser;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use crate::tun::device::{Ipv6Config, TunQueue, summarize_packet};

#[derive(Debug, Parser)]
#[command(author, version, about = "Mesh milestone 1.1 TUN bring-up")]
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
}

pub async fn run(args: Args) -> Result<()> {
    if args.queues == 0 {
        anyhow::bail!("queues must be >= 1");
    }

    let opened = open_tun_queues(&args)?;

    let queue_count = opened.len();
    info!(
        ifname = %args.name,
        mtu = args.mtu,
        queues = queue_count,
        ipv4 = %args.ipv4,
        netmask = %args.netmask,
        "TUN configured; waiting for packets"
    );
    if let Some(ipv6) = args.ipv6 {
        info!(
            ifname = %args.name,
            ipv6 = %ipv6,
            ipv6_prefix_len = args.ipv6_prefix_len,
            "IPv6 configured on TUN"
        );
    }

    let mut set = JoinSet::new();
    for (queue_id, queue) in opened.into_iter().enumerate() {
        set.spawn(read_queue(queue_id, queue));
    }

    while let Some(result) = set.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => error!(error = ?err, "queue task exited with error"),
            Err(err) => error!(error = ?err, "queue task panicked"),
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

async fn read_queue(queue_id: usize, queue: TunQueue) -> Result<()> {
    let mut buf = vec![0_u8; 65535];

    loop {
        let len = queue
            .recv(&mut buf)
            .await
            .with_context(|| format!("queue {queue_id}: read failed"))?;
        info!(
            queue = queue_id,
            summary = %summarize_packet(&buf[..len]),
            "packet received"
        );
    }
}
