use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use ipnet::IpNet;
use mesh::control::{PeerInfo, PeerManager};
use mesh::crypto::KeyPair;
use mesh::proto::{DigestEntry, GossipDigest, diff_digests};
use mesh::transport::{PacketIO, QuicEndpoint};

fn deterministic_keypair(index: u32) -> KeyPair {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    bytes[31] = 1;

    let secret = SigningKey::from_bytes(&bytes);
    let public = secret.verifying_key();

    KeyPair { secret, public }
}

fn route_ip(index: u32) -> IpAddr {
    let host = index + 1;
    IpAddr::V4(Ipv4Addr::new(
        10,
        ((host >> 16) & 0xff) as u8,
        ((host >> 8) & 0xff) as u8,
        (host & 0xff) as u8,
    ))
}

fn create_route_peer(index: u32) -> PeerInfo {
    let keypair = deterministic_keypair(index);
    let virtual_ip = route_ip(index);

    PeerInfo {
        public_key: keypair.public,
        endpoints: vec![],
        virtual_ip,
        allowed_ips: vec![IpNet::new(virtual_ip, 32).expect("valid host route")],
        link_state: mesh::transport::SharedLinkState::new(),
    }
}

fn digest_entry(index: u32, epoch: u64, ts_ms: u32) -> DigestEntry {
    let keypair = deterministic_keypair(index);
    DigestEntry {
        public_key_bytes: keypair.public.to_bytes(),
        epoch,
        ts_ms,
    }
}

fn print_perf_baseline(
    name: &str,
    scale: &str,
    iterations: usize,
    total_bytes: usize,
    elapsed: Duration,
    queue_backlog: usize,
    errors: usize,
) {
    let seconds = elapsed.as_secs_f64();
    let throughput = if seconds == 0.0 {
        0.0
    } else {
        iterations as f64 / seconds
    };
    let mib_per_sec = if seconds == 0.0 {
        0.0
    } else {
        total_bytes as f64 / seconds / (1024.0 * 1024.0)
    };

    println!(
        "PERF_BASELINE name={name} scale={scale} iterations={iterations} total_bytes={total_bytes} elapsed_ms={} throughput_ops_per_sec={throughput:.2} throughput_mib_per_sec={mib_per_sec:.2} queue_backlog={queue_backlog} errors={errors}",
        elapsed.as_millis(),
    );
}

async fn create_packet_io_pair() -> Result<(PacketIO, PacketIO)> {
    let keypair1 = deterministic_keypair(200_001);
    let keypair2 = deterministic_keypair(200_002);

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2])?;
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1])?;
    let server_addr = endpoint2.local_addr()?;

    let connect_future = async {
        tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
            .await
            .expect("connection timeout")
    };

    let accept_future = async {
        let mut stream = pin!(endpoint2.accept());
        tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("accept timeout")
            .expect("missing accepted connection")
    };

    let (conn1, conn2_result) = tokio::join!(connect_future, accept_future);
    let conn1 = conn1?;
    let conn2 = conn2_result?;

    Ok((PacketIO::new(conn1), PacketIO::new(conn2)))
}

#[test]
#[ignore = "performance baseline"]
fn perf_baseline_lookup_route() {
    const LOOKUPS_PER_SCALE: usize = 100_000;

    for &route_count in &[1_000usize, 10_000usize, 100_000usize] {
        let manager = PeerManager::new();
        let mut route_targets = Vec::with_capacity(route_count);

        for index in 0..route_count {
            let peer = create_route_peer(index as u32);
            route_targets.push(peer.virtual_ip);
            manager.add_peer(peer).expect("failed to add route peer");
        }

        let start = Instant::now();
        let mut hits = 0usize;
        for lookup in 0..LOOKUPS_PER_SCALE {
            let target = route_targets[lookup % route_targets.len()];
            if black_box(manager.lookup_route(target)).is_some() {
                hits += 1;
            }
        }
        let elapsed = start.elapsed();

        print_perf_baseline(
            "lookup_route",
            &format!("routes={route_count}"),
            LOOKUPS_PER_SCALE,
            0,
            elapsed,
            0,
            LOOKUPS_PER_SCALE - hits,
        );

        assert_eq!(hits, LOOKUPS_PER_SCALE);
    }
}

#[test]
#[ignore = "performance baseline"]
fn perf_baseline_diff_digests() {
    for &(entry_count, iterations) in &[(1_000usize, 1_000usize), (10_000usize, 200usize)] {
        let local = GossipDigest {
            entries: (0..entry_count)
                .map(|index| digest_entry(index as u32, 2, index as u32))
                .collect(),
        };
        let remote = GossipDigest {
            entries: (0..entry_count)
                .step_by(2)
                .map(|index| digest_entry(index as u32, 1, index as u32))
                .collect(),
        };

        let start = Instant::now();
        let mut total_diff_entries = 0usize;
        for _ in 0..iterations {
            total_diff_entries += black_box(diff_digests(&local, &remote)).len();
        }
        let elapsed = start.elapsed();

        print_perf_baseline(
            "diff_digests",
            &format!("entries={entry_count}"),
            iterations,
            0,
            elapsed,
            0,
            0,
        );

        assert_eq!(total_diff_entries, entry_count * iterations);
    }
}

#[tokio::test]
#[ignore = "performance baseline"]
async fn perf_baseline_packet_io_send() -> Result<()> {
    const PACKET_COUNT: usize = 2_048;
    const PAYLOAD_SIZES: [usize; 7] = [64, 256, 768, 999, 1_000, 1_400, 2_048];

    let (packet_io_tx, packet_io_rx) = create_packet_io_pair().await?;
    let payloads = PAYLOAD_SIZES
        .iter()
        .map(|size| Bytes::from(vec![0x5A; *size]))
        .collect::<Vec<_>>();
    let received_packets = Arc::new(AtomicUsize::new(0));
    let receive_errors = Arc::new(AtomicUsize::new(0));
    let received_packets_for_task = Arc::clone(&received_packets);
    let receive_errors_for_task = Arc::clone(&receive_errors);

    let recv_task = tokio::spawn(async move {
        let mut recv_stream = pin!(packet_io_rx.recv());
        while received_packets_for_task.load(Ordering::Relaxed) < PACKET_COUNT {
            match tokio::time::timeout(Duration::from_secs(5), recv_stream.next()).await {
                Ok(Some(Ok(data))) => {
                    black_box(data.len());
                    received_packets_for_task.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Some(Err(_))) | Ok(None) | Err(_) => {
                    receive_errors_for_task.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    });

    let mut sent_packets = 0usize;
    let mut send_errors = 0usize;
    let mut total_bytes = 0usize;
    let mut max_in_flight = 0usize;

    let start = Instant::now();
    for index in 0..PACKET_COUNT {
        let payload = payloads[index % payloads.len()].clone();
        total_bytes += payload.len();

        match packet_io_tx.send(payload).await {
            Ok(()) => {
                sent_packets += 1;
                let received = received_packets.load(Ordering::Relaxed);
                max_in_flight = max_in_flight.max(sent_packets.saturating_sub(received));
            }
            Err(_) => {
                send_errors += 1;
            }
        }
    }
    let elapsed = start.elapsed();

    recv_task.await.expect("receiver task failed");

    let received = received_packets.load(Ordering::Relaxed);
    let errors = send_errors + receive_errors.load(Ordering::Relaxed);

    print_perf_baseline(
        "packet_io_send",
        &format!("packets={PACKET_COUNT}"),
        sent_packets,
        total_bytes,
        elapsed,
        max_in_flight,
        errors,
    );

    assert_eq!(send_errors, 0);
    assert_eq!(receive_errors.load(Ordering::Relaxed), 0);
    assert_eq!(received, PACKET_COUNT);

    Ok(())
}
