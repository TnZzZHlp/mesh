use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use ipnet::IpNet;
use mesh::control::{PeerInfo, PeerManager};
use mesh::crypto::KeyPair;
use mesh::proto::{DigestEntry, GossipDigest, diff_digests};
use mesh::transport::{PacketIO, QuicEndpoint};
use quinn::{Connection, SendStream};
use tokio::sync::Mutex;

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

fn print_perf_comparison(name: &str, scale: &str, legacy: Duration, current: Duration) {
    let legacy_ms = legacy.as_secs_f64() * 1000.0;
    let current_ms = current.as_secs_f64() * 1000.0;
    let speedup = if current_ms == 0.0 {
        0.0
    } else {
        legacy_ms / current_ms
    };

    println!(
        "PERF_COMPARISON name={name} scale={scale} legacy_elapsed_ms={legacy_ms:.2} current_elapsed_ms={current_ms:.2} speedup={speedup:.2}"
    );
}

async fn create_packet_io_pair() -> Result<(PacketIO, PacketIO)> {
    let (conn1, conn2) = create_connection_pair().await?;
    Ok((PacketIO::new(conn1), PacketIO::new(conn2)))
}

async fn create_connection_pair() -> Result<(Connection, Connection)> {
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

    Ok((conn1, conn2))
}

#[derive(Clone)]
struct LegacyMutexPacketIo {
    connection: Connection,
    send_stream: Arc<Mutex<Option<SendStream>>>,
}

impl LegacyMutexPacketIo {
    fn new(connection: Connection) -> Self {
        Self {
            connection,
            send_stream: Arc::new(Mutex::new(None)),
        }
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        let encoded = encode_legacy_stream_message(&data)?;

        for attempt in 0..2 {
            let mut send_stream = self.send_stream.lock().await;

            if send_stream.is_none() {
                *send_stream = Some(
                    self.connection
                        .open_uni()
                        .await
                        .context("failed to open unidirectional stream")?,
                );
            }

            let write_result = send_stream
                .as_mut()
                .expect("send stream should be initialized")
                .write_chunk(encoded.clone())
                .await;

            match write_result {
                Ok(_) => return Ok(()),
                Err(err) if attempt == 0 => {
                    *send_stream = None;
                    black_box(err);
                }
                Err(err) => return Err(err).context("failed to write to legacy stream"),
            }
        }

        anyhow::bail!("failed to write to legacy stream after retry")
    }
}

fn encode_legacy_stream_message(data: &Bytes) -> Result<Bytes> {
    if data.len() > u32::MAX as usize {
        anyhow::bail!("message too large: {} bytes", data.len());
    }

    let len = data.len() as u32;
    let mut buf = BytesMut::with_capacity(4 + data.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);

    Ok(buf.freeze())
}

fn update_max_in_flight(max_in_flight: &AtomicUsize, sent: usize, received: usize) {
    let backlog = sent.saturating_sub(received);
    let mut current = max_in_flight.load(Ordering::Relaxed);
    while backlog > current {
        match max_in_flight.compare_exchange_weak(
            current,
            backlog,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

async fn receive_packets(
    packet_io_rx: PacketIO,
    packet_count: usize,
    received_packets: Arc<AtomicUsize>,
) -> Result<usize> {
    let mut recv_stream = pin!(packet_io_rx.recv());
    let mut received = 0usize;

    while received < packet_count {
        let packet = tokio::time::timeout(Duration::from_secs(5), recv_stream.next())
            .await
            .context("receive timeout")?
            .context("missing packet")??;
        black_box(packet.len());
        received += 1;
        received_packets.store(received, Ordering::Relaxed);
    }

    Ok(received)
}

async fn run_concurrent_large_send_benchmark<F, Fut>(
    name: &str,
    scale: &str,
    send_fn: F,
    packet_io_rx: PacketIO,
    concurrent_senders: usize,
    packets_per_sender: usize,
    payload_size: usize,
) -> Result<Duration>
where
    F: Fn(Bytes) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let total_packets = concurrent_senders * packets_per_sender;
    let total_bytes = total_packets * payload_size;
    let sent_packets = Arc::new(AtomicUsize::new(0));
    let received_packets = Arc::new(AtomicUsize::new(0));
    let receive_errors = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let recv_task = {
        let received_packets = Arc::clone(&received_packets);
        let receive_errors = Arc::clone(&receive_errors);
        tokio::spawn(async move {
            match receive_packets(packet_io_rx, total_packets, received_packets).await {
                Ok(received) => received,
                Err(_) => {
                    receive_errors.fetch_add(1, Ordering::Relaxed);
                    0
                }
            }
        })
    };

    let start = Instant::now();
    let mut send_handles = Vec::with_capacity(concurrent_senders);

    for sender_idx in 0..concurrent_senders {
        let send_fn = send_fn.clone();
        let sent_packets = Arc::clone(&sent_packets);
        let received_packets = Arc::clone(&received_packets);
        let max_in_flight = Arc::clone(&max_in_flight);

        send_handles.push(tokio::spawn(async move {
            let mut send_errors = 0usize;

            for packet_idx in 0..packets_per_sender {
                let marker = ((sender_idx * packets_per_sender + packet_idx) % 251) as u8;
                let payload = Bytes::from(vec![marker; payload_size]);
                match send_fn(payload).await {
                    Ok(()) => {
                        let sent = sent_packets.fetch_add(1, Ordering::Relaxed) + 1;
                        let received = received_packets.load(Ordering::Relaxed);
                        update_max_in_flight(&max_in_flight, sent, received);
                    }
                    Err(_) => {
                        send_errors += 1;
                    }
                }
            }

            send_errors
        }));
    }

    let mut send_errors = 0usize;
    for handle in send_handles {
        send_errors += handle.await.expect("sender task failed");
    }
    let elapsed = start.elapsed();

    let received = recv_task.await.expect("receiver task failed");
    let errors = send_errors + receive_errors.load(Ordering::Relaxed);

    print_perf_baseline(
        name,
        scale,
        total_packets,
        total_bytes,
        elapsed,
        max_in_flight.load(Ordering::Relaxed),
        errors,
    );

    assert_eq!(send_errors, 0);
    assert_eq!(errors, 0);
    assert_eq!(received, total_packets);

    Ok(elapsed)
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

#[tokio::test]
#[ignore = "performance baseline"]
async fn perf_baseline_packet_io_stream_send_compare() -> Result<()> {
    const PACKETS_PER_SENDER: usize = 512;
    const PAYLOAD_SIZE: usize = 2_000;

    for &concurrent_senders in &[1usize, 4usize, 8usize] {
        let scale = format!(
            "senders={concurrent_senders},packets_per_sender={PACKETS_PER_SENDER},payload={PAYLOAD_SIZE}"
        );

        let (legacy_tx_conn, legacy_rx_conn) = create_connection_pair().await?;
        let legacy_tx = LegacyMutexPacketIo::new(legacy_tx_conn);
        let legacy_rx = PacketIO::new(legacy_rx_conn);
        let legacy_elapsed = run_concurrent_large_send_benchmark(
            "packet_io_stream_send_legacy",
            &scale,
            move |payload| {
                let legacy_tx = legacy_tx.clone();
                async move { legacy_tx.send(payload).await }
            },
            legacy_rx,
            concurrent_senders,
            PACKETS_PER_SENDER,
            PAYLOAD_SIZE,
        )
        .await?;

        let (current_tx, current_rx) = create_packet_io_pair().await?;
        let current_elapsed = run_concurrent_large_send_benchmark(
            "packet_io_stream_send_writer_actor",
            &scale,
            move |payload| {
                let current_tx = current_tx.clone();
                async move { current_tx.send(payload).await }
            },
            current_rx,
            concurrent_senders,
            PACKETS_PER_SENDER,
            PAYLOAD_SIZE,
        )
        .await?;

        print_perf_comparison(
            "packet_io_stream_send_compare",
            &scale,
            legacy_elapsed,
            current_elapsed,
        );
    }

    Ok(())
}
