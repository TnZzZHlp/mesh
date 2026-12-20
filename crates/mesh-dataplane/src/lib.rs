pub mod path;
pub mod reorder;
pub mod scheduler;
pub mod session;
pub mod topology;
pub use session::{ForwardRxHandler, PathProbeResult};
pub use topology::{
    ComputedPath, ManualOverride, ManualPathSource, RouteDecision, RouteDecisionV2, RouteMode,
    TopologyRouter,
};

pub use path::{AddressFamily, PathDiagnostic, PathIdentity, PathState, PathStats, TransportKind};
pub use reorder::ReorderBuffer;
pub use scheduler::{
    EedScheduler, ScheduleDecision, SchedulerConfig, SchedulingMode, estimate_arrival,
};
pub use session::{
    FastRxBatchSink, FastRxSink, IpBatch, PathSender, PeerSession, default_scheduler_config,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use mesh_protocol::{DEFAULT_INNER_MTU, DeviceIdentity, RootKeyFingerprint};
    use mesh_transport::{
        ALPN_MESH_DATA, NetworkCa, QuicTransport, TcpPeerListener, build_client_config,
        build_server_config, connect_tcp_peer,
    };
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};
    use tokio::sync::mpsc;

    fn make_path(
        id: u64,
        kind: TransportKind,
        addr: &str,
        rtt_ms: u64,
        mbps: f64,
        now: Instant,
    ) -> PathStats {
        let sa: SocketAddr = addr.parse().unwrap();
        let mut p = PathStats::new(
            id,
            PathIdentity {
                transport: kind,
                family: AddressFamily::from_addr(sa),
                local_addr: None,
                remote_addr: sa,
            },
            usize::from(DEFAULT_INNER_MTU),
            now,
        );
        p.record_probe_rtt(Duration::from_millis(rtt_ms), now);
        p.effective_rate_bps = mbps * 1_000_000.0 / 8.0;
        p
    }

    #[test]
    fn stale_tcp_rate_requires_bottleneck_evidence() {
        let now = Instant::now();
        let mut path = make_path(1, TransportKind::Tcp, "198.51.100.1:4433", 1, 2630.0, now);
        let initial = path.effective_rate_bps;
        path.srtt_us = 3_000.0;
        path.observe_queue(65535, false, now);
        path.apply_delivery_report(200_000, 1_500_000, 1500, 0, now);
        assert_eq!(path.effective_rate_bps, initial);
        path.observe_queue(65536, false, now);
        path.observe_queue(0, false, now);
        path.apply_delivery_report(200_000, 1_500_000, 1500, 0, now);
        assert_eq!(path.effective_rate_bps, 57_000_000.0 / 8.0);
        path.apply_delivery_report(200_000, 500_000, 500, 0, now);
        assert_eq!(path.effective_rate_bps, 57_000_000.0 / 8.0);
    }

    #[test]
    fn low_rtt_tso_burst_preserves_tcp_rate() {
        let now = Instant::now();
        let mut path = make_path(1, TransportKind::Tcp, "198.51.100.1:4433", 1, 4000.0, now);
        path.min_rtt_us = 200.0;
        path.srtt_us = 400.0;
        let initial = path.effective_rate_bps;
        path.observe_queue(146 * 1024, false, now);
        path.apply_delivery_report(200_000, 1_500_000, 1500, 0, now);
        assert_eq!(path.effective_rate_bps, initial);
    }

    #[test]
    fn idle_tcp_tail_ignores_earlier_queue_peak() {
        let now = Instant::now();
        let mut path = make_path(1, TransportKind::Tcp, "198.51.100.1:4433", 1, 4000.0, now);
        let initial = path.effective_rate_bps;
        path.observe_queue(256 * 1024, false, now);
        let report = path.reserved_until + Duration::from_millis(30);
        path.apply_delivery_report(200_000, 1_500_000, 1500, 0, report);
        assert_eq!(path.effective_rate_bps, initial);
    }

    #[test]
    fn quic_feedback_uses_counter_deltas_not_report_window_skew() {
        let now = Instant::now();
        let mut path = make_path(1, TransportKind::Quic, "198.51.100.1:4433", 2, 200.0, now);
        let prev = mesh_transport::QuicPathStats {
            rtt: Duration::from_millis(2),
            cwnd: 10_000,
            sent_packets: 10_000,
            lost_packets: 500,
            datagram_send_buffer_space: mesh_transport::QUIC_DGRAM_BUF_BYTES,
        };
        path.observe_quic(
            prev,
            mesh_transport::QuicPathStats {
                sent_packets: 11_000,
                lost_packets: 510,
                ..prev
            },
        );
        assert_eq!(path.effective_rate_bps, 25_000_000.0);
        path.tx_bytes = 2_000_000;
        path.tx_packets = 2_000;
        path.apply_delivery_report(200_000, 1_000_000, 1_000, 0, now);
        assert!((path.loss_rate - 0.004).abs() < 1e-9);
    }

    #[test]
    fn eed_scheduler_ipv4_ipv6_symmetry_and_queue_spillover() {
        let now = Instant::now();
        // Scenario from spec §5.3:
        // IPv4 QUIC: RTT 20ms, 10 Mbit/s, already has 80KB queued (~64ms queue delay -> ~75ms arrival)
        // IPv6 TCP:  RTT 50ms, 10 Mbit/s, empty queue (~25ms arrival)
        // => IPv6 TCP MUST win!
        let mut p_v4 = make_path(1, TransportKind::Quic, "198.51.100.1:4433", 20, 10.0, now);
        p_v4.reserved_until = now + Duration::from_millis(64);
        let p_v6 = make_path(2, TransportKind::Tcp, "[2001:db8::1]:4433", 50, 10.0, now);

        let mut paths = vec![p_v4, p_v6];
        let mut sched = EedScheduler::new(SchedulerConfig::default());
        let dec = sched
            .select_path(&mut paths, 1144, 1, false, false, now)
            .unwrap();
        assert_eq!(
            dec.path_id, 2,
            "uncongested IPv6 TCP must beat queued IPv4 QUIC"
        );

        // Now swap IPv4 and IPv6 attributes completely: IPv4 TCP must beat queued IPv6 QUIC!
        let mut p_v6_q = make_path(1, TransportKind::Quic, "[2001:db8::1]:4433", 20, 10.0, now);
        p_v6_q.reserved_until = now + Duration::from_millis(64);
        let p_v4_t = make_path(2, TransportKind::Tcp, "198.51.100.1:4433", 50, 10.0, now);
        let mut paths_swapped = vec![p_v6_q, p_v4_t];
        let mut sched2 = EedScheduler::new(SchedulerConfig::default());
        let dec2 = sched2
            .select_path(&mut paths_swapped, 1144, 1, false, false, now)
            .unwrap();
        assert_eq!(
            dec2.path_id, 2,
            "swapping IPv4/IPv6 must produce symmetric result"
        );
    }

    #[test]
    fn eed_scheduler_splits_single_flow_across_equal_paths() {
        let now = Instant::now();
        let p1 = make_path(1, TransportKind::Quic, "198.51.100.1:4433", 20, 40.0, now);
        let p2 = make_path(2, TransportKind::Tcp, "[2001:db8::1]:4433", 20, 60.0, now);
        let mut paths = vec![p1, p2];
        let mut sched = EedScheduler::new(SchedulerConfig::default());

        let mut c1 = 0;
        let mut c2 = 0;
        for _ in 0..100 {
            let dec = sched
                .select_path(&mut paths, 1144, 42, false, true, now)
                .unwrap();
            if dec.path_id == 1 {
                c1 += 1;
            } else {
                c2 += 1;
            }
        }
        assert!(
            c1 > 20 && c2 > 40,
            "expected ~40/60 split across both paths, got {c1}/{c2}"
        );
    }

    #[test]
    fn reorder_window_tracks_last_use_of_the_other_path() {
        let now = Instant::now();
        let mut paths = [
            make_path(1, TransportKind::Quic, "198.51.100.1:4433", 20, 40.0, now),
            make_path(2, TransportKind::Quic, "198.51.100.2:4433", 20, 40.0, now),
        ];
        let mut sched = EedScheduler::new(SchedulerConfig::default());
        let mut recent = |idx: usize, ms| {
            sched
                .select_path(
                    &mut paths[idx..=idx],
                    1144,
                    42,
                    false,
                    true,
                    now + Duration::from_millis(ms),
                )
                .unwrap()
                .recent_multipath
        };
        assert!(!recent(0, 0));
        assert!(recent(1, 100));
        assert!(recent(1, 1999));
        assert!(!recent(1, 2000));
        assert!(!recent(0, 4100));
    }

    #[test]
    fn weak_link_affinity_preserves_independent_paths() {
        let now = Instant::now();
        let mut paths = [
            make_path(1, TransportKind::Quic, "198.51.100.1:4433", 80, 40.0, now),
            make_path(2, TransportKind::Tcp, "198.51.100.1:4434", 80, 60.0, now),
        ];
        paths[0].loss_rate = 0.1;
        let mut sched = EedScheduler::new(SchedulerConfig::default());
        for _ in 0..128 {
            assert_eq!(
                sched
                    .select_path(&mut paths, 1144, 42, false, true, now)
                    .unwrap()
                    .path_id,
                1
            );
        }
        paths[0].observe_queue(512 * 1024, true, now);
        assert_eq!(
            sched
                .select_path(&mut paths, 1144, 42, false, true, now)
                .unwrap()
                .path_id,
            2
        );
        for (i, p) in paths.iter_mut().enumerate() {
            p.identity.local_addr = Some(format!("192.0.2.{}:1234", i + 1).parse().unwrap());
            p.reserved_until = now;
            p.writable_at = now;
        }
        let count = (0..128)
            .filter(|_| {
                sched
                    .select_path(&mut paths, 1144, 42, false, true, now)
                    .unwrap()
                    .path_id
                    == 1
            })
            .count();
        assert!((32..70).contains(&count));
    }

    #[test]
    fn reorder_jitter_cap_and_duplicates_preserve_original_deadline() {
        let now = Instant::now();
        let mut rb = ReorderBuffer::default();
        rb.set_path_jitter(Duration::from_millis(100));
        rb.push(1, 0, Bytes::from_static(b"p0"), now);
        rb.push(1, 2, Bytes::from_static(b"p2"), now);
        let later = now + Duration::from_millis(60);
        assert!(rb.flush_expired(later).is_empty());
        assert!(rb.push(1, 2, Bytes::from_static(b"p2"), later).is_empty());
        assert_eq!(
            rb.flush_expired(now + Duration::from_millis(75)),
            vec![Bytes::from_static(b"p2")]
        );
    }

    #[test]
    fn reorder_buffer_in_order_and_timeout_skip() {
        let now = Instant::now();
        let mut rb = ReorderBuffer::default();
        // Arrive seq 0 -> immediate
        assert_eq!(rb.push(1, 0, Bytes::from_static(b"p0"), now).len(), 1);
        // Arrive seq 2 (gap at 1) -> buffered
        assert_eq!(rb.push(1, 2, Bytes::from_static(b"p2"), now).len(), 0);
        // Arrive seq 1 -> releases 1 and 2 in order!
        let out = rb.push(
            1,
            1,
            Bytes::from_static(b"p1"),
            now + Duration::from_millis(2),
        );
        assert_eq!(
            out,
            vec![Bytes::from_static(b"p1"), Bytes::from_static(b"p2")]
        );

        // Gap at seq 3; seq 4 arrives, then 20ms passes -> gap skipped, seq 4 delivered
        assert_eq!(rb.push(1, 4, Bytes::from_static(b"p4"), now).len(), 0);
        let flushed = rb.flush_expired(now + Duration::from_millis(20));
        assert_eq!(flushed, vec![Bytes::from_static(b"p4")]);
        assert_eq!(rb.gap_skips, 1);

        let late = rb.push(
            1,
            3,
            Bytes::from_static(b"p3"),
            now + Duration::from_millis(25),
        );
        assert_eq!(late, vec![Bytes::from_static(b"p3")]);
        assert_eq!(rb.late_deliveries, 1);
    }

    fn make_dummy_ipv4_udp(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 8 + payload.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total_len)];
        pkt[0] = 0x45; // IPv4, IHL=5
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&54321u16.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[tokio::test]
    async fn peer_session_quic_to_tcp_failover_preserves_session() {
        let ca = NetworkCa::generate("failover").unwrap();
        let a_id = DeviceIdentity::from_secret_bytes([11u8; 32]);
        let b_id = DeviceIdentity::from_secret_bytes([12u8; 32]);
        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();
        let root_fp = RootKeyFingerprint([0x55; 32]);
        let net_uuid = [0x99; 16];

        let (a_in_tx, _a_in_rx) = mpsc::channel(64);
        let (b_in_tx, mut b_in_rx) = mpsc::channel(64);

        let sess_a = PeerSession::new(
            a_id.node_id(),
            1001,
            b_id.node_id(),
            net_uuid,
            root_fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a_in_tx,
        );
        let sess_b = PeerSession::new(
            b_id.node_id(),
            2002,
            a_id.node_id(),
            net_uuid,
            root_fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b_in_tx,
        );

        // Attach QUIC path
        let b_quic = QuicTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            build_client_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
        )
        .unwrap();
        let a_quic = QuicTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
        )
        .unwrap();
        let b_quic_addr = b_quic.local_addr().unwrap();

        let sess_b_q = sess_b.clone();
        let b_q_task = tokio::spawn(async move {
            let conn = b_quic.accept(DEFAULT_INNER_MTU).await.unwrap();
            let remote = conn.remote_addr();
            sess_b_q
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
                .unwrap();
        });

        let a_q_conn = a_quic
            .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        let quic_path_id = sess_a
            .attach_quic_path(
                a_q_conn,
                PathIdentity {
                    transport: TransportKind::Quic,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_quic_addr,
                },
            )
            .await
            .unwrap();
        b_q_task.await.unwrap();

        // Attach TCP path
        let b_tcp = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let b_tcp_addr = b_tcp.local_addr().unwrap();
        let sess_b_t = sess_b.clone();
        let b_t_task = tokio::spawn(async move {
            let (conn, remote) = b_tcp.accept().await.unwrap();
            sess_b_t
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
                .unwrap();
        });
        let a_t_conn = connect_tcp_peer(
            b_tcp_addr,
            b_id.node_id(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let tcp_path_id = sess_a
            .attach_tcp_path(
                a_t_conn,
                PathIdentity {
                    transport: TransportKind::Tcp,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_tcp_addr,
                },
            )
            .await
            .unwrap();
        b_t_task.await.unwrap();

        assert!(sess_a.peer_supports_mesh_ping());
        let timeout = Duration::from_secs(2);
        let (selected, all) = tokio::join!(
            sess_a.probe_selected_path(timeout),
            sess_a.probe_all_paths(timeout)
        );
        let selected = selected.unwrap();
        assert!(selected.rtt_ms.is_some());
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|p| p.error.is_none() && p.rtt_ms.is_some()));
        assert!(all.iter().any(|p| p.path.path_id == selected.path.path_id));

        // Send packet 1 while both QUIC and TCP are up
        let pkt1 = make_dummy_ipv4_udp([10, 203, 0, 11], [10, 203, 0, 141], b"before-failover");
        sess_a.send_ip_packet(&pkt1).await.unwrap();
        let (from1, got1) = tokio::time::timeout(Duration::from_secs(2), b_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from1, a_id.node_id());
        assert_eq!(got1.as_ref(), pkt1.as_slice());

        // Drop QUIC path! Next packet MUST seamlessly deliver over TCP without losing session
        sess_a.mark_path_down(quic_path_id).await;
        let pkt2 = make_dummy_ipv4_udp([10, 203, 0, 11], [10, 203, 0, 141], b"after-quic-drop");
        let used_path = sess_a.send_ip_packet(&pkt2).await.unwrap();
        assert_eq!(used_path, tcp_path_id);
        let remaining = sess_a.probe_all_paths(timeout).await;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].path.path_id, tcp_path_id);
        let (from2, got2) = tokio::time::timeout(Duration::from_secs(2), b_in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from2, a_id.node_id());
        assert_eq!(got2.as_ref(), pkt2.as_slice());
    }

    #[tokio::test]
    async fn down_paths_are_deduplicated_on_reconnect_and_capped() {
        let ca = NetworkCa::generate("down-gc").unwrap();
        let a_id = DeviceIdentity::from_secret_bytes([21u8; 32]);
        let b_id = DeviceIdentity::from_secret_bytes([22u8; 32]);
        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();
        let root_fp = RootKeyFingerprint([0x66; 32]);
        let net_uuid = [0x88; 16];

        let (a_in_tx, _a_in_rx) = mpsc::channel(16);
        let (b_in_tx, _b_in_rx) = mpsc::channel(16);
        let sess_a = PeerSession::new(
            a_id.node_id(),
            1001,
            b_id.node_id(),
            net_uuid,
            root_fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a_in_tx,
        );
        let sess_b = PeerSession::new(
            b_id.node_id(),
            2002,
            a_id.node_id(),
            net_uuid,
            root_fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b_in_tx,
        );

        let b_tcp = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let b_tcp_addr = b_tcp.local_addr().unwrap();
        let a_client_tls = build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap();

        let sess_b_accept = sess_b.clone();
        let accept_task = tokio::spawn(async move {
            for _ in 0..14 {
                let (conn, _) = b_tcp.accept().await.unwrap();
                let _ = sess_b_accept
                    .attach_tcp_path(
                        conn,
                        PathIdentity {
                            transport: TransportKind::Tcp,
                            family: AddressFamily::V4,
                            local_addr: None,
                            remote_addr: b_tcp_addr,
                        },
                    )
                    .await;
            }
        });

        // 1. Reconnect 8 times on the same (local_ip, remote_ip): Down path must be replaced each time.
        for _ in 0..8 {
            let conn = connect_tcp_peer(
                b_tcp_addr,
                b_id.node_id(),
                a_client_tls.clone(),
                DEFAULT_INNER_MTU,
            )
            .await
            .unwrap();
            let pid = sess_a
                .attach_tcp_path(
                    conn,
                    PathIdentity {
                        transport: TransportKind::Tcp,
                        family: AddressFamily::V4,
                        local_addr: Some("127.0.0.1:0".parse().unwrap()),
                        remote_addr: b_tcp_addr,
                    },
                )
                .await
                .unwrap();
            assert!(pid > 0);
            let diags = sess_a.diagnostics().await;
            assert_eq!(
                diags.len(),
                1,
                "expected old Down path to be replaced on reconnect"
            );
            assert_eq!(diags[0].state, PathState::Healthy);
            sess_a.mark_path_down(pid).await;
        }

        // 2. Create 6 distinct Down paths (different remote IPs): retained Down paths must be capped at 4.
        for i in 1u8..=6 {
            let conn = connect_tcp_peer(
                b_tcp_addr,
                b_id.node_id(),
                a_client_tls.clone(),
                DEFAULT_INNER_MTU,
            )
            .await
            .unwrap();
            let fake_remote: std::net::SocketAddr =
                format!("198.51.100.{i}:19434").parse().unwrap();
            let pid = sess_a
                .attach_tcp_path(
                    conn,
                    PathIdentity {
                        transport: TransportKind::Tcp,
                        family: AddressFamily::V4,
                        local_addr: None,
                        remote_addr: fake_remote,
                    },
                )
                .await
                .unwrap();
            assert!(pid > 0);
            sess_a.mark_path_down(pid).await;
        }

        let diags = sess_a.diagnostics().await;
        assert_eq!(
            diags.len(),
            4,
            "retained Down paths must be capped at MAX_RETAINED_DOWN_PATHS"
        );
        assert!(diags.iter().all(|d| d.state == PathState::Down));

        accept_task.abort();
    }

    #[tokio::test]
    async fn peer_session_hot_mtu_upgrade_delivers_1280_ipv6() {
        use mesh_transport::{
            ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
            connect_tcp_peer,
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let ca = NetworkCa::generate("mtu-upgrade-session").unwrap();
            let a_id = DeviceIdentity::from_secret_bytes([51u8; 32]);
            let b_id = DeviceIdentity::from_secret_bytes([52u8; 32]);
            let net_id = RootKeyFingerprint([0x77; 32]);

            let a_client_tls =
                build_client_config(&ca.issue_member_cert(&a_id).unwrap(), ALPN_MESH_DATA).unwrap();
            let b_server_tls =
                build_server_config(&ca.issue_member_cert(&b_id).unwrap(), ALPN_MESH_DATA).unwrap();

            let (tx_a, mut rx_a) = tokio::sync::mpsc::channel(64);
            let (tx_b, mut rx_b) = tokio::sync::mpsc::channel(64);
            let (gso_tx_a, mut gso_rx_a) = tokio::sync::mpsc::unbounded_channel();
            let (gso_tx_b, mut gso_rx_b) = tokio::sync::mpsc::unbounded_channel();

            let sess_a = PeerSession::new(
                a_id.node_id(),
                1,
                b_id.node_id(),
                [0x11; 16],
                net_id,
                1200,
                default_scheduler_config(),
                tx_a,
            );
            sess_a.set_fast_rx_batch_sink(std::sync::Arc::new(move |peer, pkts| {
                for p in pkts.iter() {
                    if p.first() == Some(&1) {
                        let _ = gso_tx_a.send((peer, p.clone()));
                    }
                }
                if pkts.iter().any(|p| p.first() == Some(&1)) {
                    Some(Box::pin(async {}))
                } else {
                    None
                }
            }));
            let sess_b = PeerSession::new(
                b_id.node_id(),
                2,
                a_id.node_id(),
                [0x11; 16],
                net_id,
                1200,
                default_scheduler_config(),
                tx_b,
            );
            sess_b.set_fast_rx_batch_sink(std::sync::Arc::new(move |peer, pkts| {
                for p in pkts.iter() {
                    if p.first() == Some(&1) {
                        let _ = gso_tx_b.send((peer, p.clone()));
                    }
                }
                if pkts.iter().any(|p| p.first() == Some(&1)) {
                    Some(Box::pin(async {}))
                } else {
                    None
                }
            }));
            sess_a.enable_tcp_gso();
            sess_b.enable_tcp_gso();

            let listener =
                TcpPeerListener::bind("127.0.0.1:0".parse().unwrap(), b_server_tls, 1200)
                    .await
                    .unwrap();
            let addr = listener.local_addr().unwrap();

            let b_accept = {
                let sess_b = sess_b.clone();
                tokio::spawn(async move {
                    let (conn, remote) = listener.accept().await.unwrap();
                    sess_b
                        .attach_tcp_path(
                            conn,
                            PathIdentity {
                                transport: TransportKind::Tcp,
                                family: AddressFamily::V4,
                                local_addr: None,
                                remote_addr: remote,
                            },
                        )
                        .await
                        .unwrap();
                })
            };

            let conn_a = connect_tcp_peer(addr, b_id.node_id(), a_client_tls, 1200)
                .await
                .unwrap();
            sess_a
                .attach_tcp_path(
                    conn_a,
                    PathIdentity {
                        transport: TransportKind::Tcp,
                        family: AddressFamily::V4,
                        local_addr: None,
                        remote_addr: addr,
                    },
                )
                .await
                .unwrap();
            b_accept.await.unwrap();

            // Build a valid 1280-byte IPv6 UDP packet.
            let mut pkt_v6 = vec![0u8; 1280];
            pkt_v6[0] = 0x60;
            pkt_v6[4..6].copy_from_slice(&(1240u16).to_be_bytes());
            pkt_v6[6] = 17; // UDP
            pkt_v6[7] = 64;
            pkt_v6[8..24]
                .copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
            pkt_v6[24..40]
                .copy_from_slice(&"fd00::2".parse::<std::net::Ipv6Addr>().unwrap().octets());

            // At MTU 1200, sending 1280-byte IPv6 packet must fail.
            assert!(sess_a.send_ip_packet(&pkt_v6).await.is_err());

            // Helper to construct a valid TCPv4 GSO frame (header=40, mss=1240 or 1160, 2 segments).
            let make_gso_buf = |mss_u16: u16, fill: u8| {
                use mesh_protocol::gso::{BUFFER_LEN, HEADROOM, VNET_LEN};
                let mut buffer = vec![0u8; BUFFER_LEN];
                let ip_len: usize = 40 + usize::from(mss_u16) * 2;
                let n = VNET_LEN + ip_len;
                let raw = &mut buffer[HEADROOM..HEADROOM + n];
                let mss = mss_u16.to_le_bytes();
                raw[..VNET_LEN].copy_from_slice(&[1, 1, 40, 0, mss[0], mss[1], 20, 0, 16, 0]);
                raw[10] = 0x45;
                raw[12..14].copy_from_slice(&(ip_len as u16).to_be_bytes());
                raw[19] = 6;
                raw[42] = 0x50;
                raw[VNET_LEN + 40..].fill(fill);
                let expected = raw.to_vec();
                let parsed = mesh_protocol::parse_ip(&raw[VNET_LEN..]).unwrap();
                (buffer, n, parsed, expected)
            };

            // Staggered upgrade (H-01): A upgrades to 1280 first while B is still at 1200.
            sess_a.set_inner_mtu(1280);
            // Rapid rollback & re-upgrade on A (H-02): watch channel coalesces in-order.
            sess_a.set_inner_mtu(1120);
            sess_a.set_inner_mtu(1280);

            // Deterministically wait until B has processed A's updated PeerHello(1280) and disabled TX GSO at 1200.
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                let (mut buf_1200, n_1200, parsed_1200, _) = make_gso_buf(1160, 0x11);
                if !sess_b.try_send_gso(&mut buf_1200, n_1200, &parsed_1200) {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for B to disable GSO on staggered MTU mismatch"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            // A must also not transmit 1280-MTU GSO while B is still at 1200.
            {
                let (mut buf_a, n_a, parsed_a, _) = make_gso_buf(1240, 0x22);
                assert!(!sess_a.try_send_gso(&mut buf_a, n_a, &parsed_a));
            }

            // Drain any 1200-MTU GSO probe frames emitted before B processed A's PeerHello(1280).
            while gso_rx_a.try_recv().is_ok() {}

            // H-04: B upgrades to 1280 and IMMEDIATELY (zero sleep) sends its first 1280-MTU GSO frame.
            // A already allows GSO RX at 1280, so the very first frame must arrive with identical bytes.
            sess_b.set_inner_mtu(1280);
            {
                let (mut buf_b, n_b, parsed_b, expected_b) = make_gso_buf(1240, 0xAB);
                assert!(sess_b.try_send_gso(&mut buf_b, n_b, &parsed_b));
                let (from_b, got_gso) = loop {
                    let (from, pkt) = gso_rx_a.recv().await.unwrap();
                    if pkt.len() == expected_b.len() {
                        break (from, pkt);
                    }
                };
                assert_eq!(from_b, b_id.node_id());
                assert_eq!(&got_gso[..], &expected_b[..]);
            }

            // Deterministically wait until A receives B's PeerHello(1280), then verify A -> B GSO with full payload match.
            let deadline_a = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
            let expected_a = loop {
                let (mut buf_a, n_a, parsed_a, expected_a) = make_gso_buf(1240, 0xCD);
                if sess_a.try_send_gso(&mut buf_a, n_a, &parsed_a) {
                    break expected_a;
                }
                assert!(
                    tokio::time::Instant::now() < deadline_a,
                    "timed out waiting for A to re-enable GSO after B upgraded to 1280"
                );
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            };
            let (from_a, got_gso_b) = gso_rx_b.recv().await.unwrap();
            assert_eq!(from_a, a_id.node_id());
            assert_eq!(&got_gso_b[..], &expected_a[..]);

            // Sending full 1280-byte IPv6 packet A -> B and B -> A must both arrive intact.
            sess_a.send_ip_packet(&pkt_v6).await.unwrap();
            let (from_a, got_b) = rx_b.recv().await.unwrap();
            assert_eq!(from_a, a_id.node_id());
            assert_eq!(got_b.len(), 1280);
            assert_eq!(&got_b[..], &pkt_v6[..]);

            sess_b.send_ip_packet(&pkt_v6).await.unwrap();
            let (from_b, got_a) = rx_a.recv().await.unwrap();
            assert_eq!(from_b, b_id.node_id());
            assert_eq!(got_a.len(), 1280);
            assert_eq!(&got_a[..], &pkt_v6[..]);

            // H-06: final packet sent right before peer closes TCP path must still be drained on EOF.
            let mut final_pkt = pkt_v6.clone();
            final_pkt[40..44].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
            sess_a.send_ip_packet(&final_pkt).await.unwrap();
            sess_a.close_all_paths("eof-drain-test").await;
            let (from_final, got_final) = rx_b.recv().await.unwrap();
            assert_eq!(from_final, a_id.node_id());
            assert_eq!(&got_final[..], &final_pkt[..]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn idle_probe_loop_wakes_all_paths_catches_cadence_race_and_checks_primary_quic_port() {
        let ca = NetworkCa::generate("idle-test").unwrap();
        let a_id = DeviceIdentity::generate();
        let b_id = DeviceIdentity::generate();
        let uuid = [0x44u8; 16];
        let fp = RootKeyFingerprint([0x55u8; 32]);

        let a_bundle = ca.issue_member_cert(&a_id).unwrap();
        let b_bundle = ca.issue_member_cert(&b_id).unwrap();

        let (a_in_tx, _a_in_rx) = mpsc::channel(64);
        let (b_in_tx, _b_in_rx) = mpsc::channel(64);
        let sess_a = PeerSession::new(
            a_id.node_id(),
            1,
            b_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a_in_tx,
        );
        let sess_b = PeerSession::new(
            b_id.node_id(),
            1,
            a_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b_in_tx,
        );

        // Attach a real TCP path first: TCP-only must NOT count as primary IPv4 QUIC.
        let b_tcp = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let b_tcp_addr = b_tcp.local_addr().unwrap();
        let sess_b_t = sess_b.clone();
        let b_t_task = tokio::spawn(async move {
            let (conn, remote) = b_tcp.accept().await.unwrap();
            sess_b_t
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
                .unwrap();
        });
        let a_t_conn = connect_tcp_peer(
            b_tcp_addr,
            b_id.node_id(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        sess_a
            .attach_tcp_path(
                a_t_conn,
                PathIdentity {
                    transport: TransportKind::Tcp,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_tcp_addr,
                },
            )
            .await
            .unwrap();
        b_t_task.await.unwrap();

        let a_quic = QuicTransport::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
        )
        .unwrap();
        let a_quic_port = a_quic.local_addr().unwrap().port();
        assert!(!sess_a.has_active_public_ipv4_quic_on_port(a_quic_port).await);

        // Now attach a real IPv4 QUIC path bound to `a_quic_port`.
        let b_quic = std::sync::Arc::new(
            QuicTransport::bind(
                "127.0.0.1:0".parse().unwrap(),
                build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
                build_client_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            )
            .unwrap(),
        );
        let b_quic_addr = b_quic.local_addr().unwrap();
        let sess_b_q = sess_b.clone();
        let b_quic_1 = b_quic.clone();
        let b_q_task = tokio::spawn(async move {
            let conn = b_quic_1.accept(DEFAULT_INNER_MTU).await.unwrap();
            let remote = conn.remote_addr();
            sess_b_q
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
                .unwrap();
        });
        let a_q_conn = a_quic
            .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        sess_a
            .attach_quic_path(
                a_q_conn,
                PathIdentity {
                    transport: TransportKind::Quic,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_quic_addr,
                },
            )
            .await
            .unwrap();
        b_q_task.await.unwrap();

        // Loopback (127.0.0.1) QUIC path on primary port must NOT be treated as keeping a public
        // IPv4 NAT mapping alive (Round 7 M1).
        assert!(!sess_a.has_active_public_ipv4_quic_on_port(a_quic_port).await);
        assert!(!sess_a.has_active_public_ipv4_quic_on_port(0).await);

        // A public IPv4 remote QUIC path on `a_quic_port` DOES match, while a different port does not.
        {
            let sb_pub = sess_b.clone();
            let bq_pub = b_quic.clone();
            let pub_task = tokio::spawn(async move {
                let conn = bq_pub.accept(DEFAULT_INNER_MTU).await.unwrap();
                let _ = sb_pub
                    .attach_quic_path(
                        conn,
                        PathIdentity {
                            transport: TransportKind::Quic,
                            family: AddressFamily::V4,
                            local_addr: None,
                            remote_addr: "1.1.1.1:443".parse().unwrap(),
                        },
                    )
                    .await;
            });
            let a_pub_conn = a_quic
                .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
                .await
                .unwrap();
            let _ = sess_a
                .attach_quic_path(
                    a_pub_conn,
                    PathIdentity {
                        transport: TransportKind::Quic,
                        family: AddressFamily::V4,
                        local_addr: None,
                        remote_addr: "1.1.1.1:443".parse().unwrap(),
                    },
                )
                .await
                .unwrap();
            pub_task.await.unwrap();
            assert!(sess_a.has_active_public_ipv4_quic_on_port(a_quic_port).await);
            assert!(
                !sess_a
                    .has_active_public_ipv4_quic_on_port(a_quic_port.wrapping_add(1).max(1))
                    .await
            );
        }

        // 1. Fresh session (zero prior traffic): Active -> note_data_activity() right before
        // cadence.changed() to Idle must NOT swallow the activity and enter 60s sleep (H1).
        tokio::time::sleep(Duration::from_millis(50)).await;
        sess_a.note_data_activity();
        sess_a.set_probe_interval(Duration::from_secs(60));
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            sess_a.idle_waiter_count(),
            0,
            "activity right before entering Idle must keep probe loops in fast feedback"
        );

        // 2. On a fresh idle pair, both attached paths register as idle waiters (`idle_waiters == 2`),
        // and `close_all_paths()` immediately wakes and exits both tasks (`2 -> 0`) while `sess_a`
        // remains alive (M1).
        sess_a.close_all_paths("phase-1-done").await;
        sess_b.close_all_paths("phase-1-done").await;

        let (a2_tx, _a2_rx) = mpsc::channel(64);
        let (b2_tx, mut b2_rx) = mpsc::channel(64);
        let sess_a2 = PeerSession::new(
            a_id.node_id(),
            2,
            b_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a2_tx,
        );
        let sess_b2 = PeerSession::new(
            b_id.node_id(),
            2,
            a_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b2_tx,
        );
        // Attach QUIC + TCP paths to sess_a2 / sess_b2
        let b2_tcp = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let b2_tcp_addr = b2_tcp.local_addr().unwrap();
        let sb2_t = sess_b2.clone();
        let b2_t_task = tokio::spawn(async move {
            let (conn, remote) = b2_tcp.accept().await.unwrap();
            sb2_t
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
                .unwrap();
        });
        let a2_t_conn = connect_tcp_peer(
            b2_tcp_addr,
            b_id.node_id(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        sess_a2
            .attach_tcp_path(
                a2_t_conn,
                PathIdentity {
                    transport: TransportKind::Tcp,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b2_tcp_addr,
                },
            )
            .await
            .unwrap();
        b2_t_task.await.unwrap();

        let sb2_q = sess_b2.clone();
        let b_quic_2 = b_quic.clone();
        let b2_q_task = tokio::spawn(async move {
            let conn = b_quic_2.accept(DEFAULT_INNER_MTU).await.unwrap();
            let remote = conn.remote_addr();
            sb2_q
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
                .unwrap();
        });
        let a2_q_conn = a_quic
            .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        sess_a2
            .attach_quic_path(
                a2_q_conn,
                PathIdentity {
                    transport: TransportKind::Quic,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_quic_addr,
                },
            )
            .await
            .unwrap();
        b2_q_task.await.unwrap();

        sess_a2.set_probe_interval(Duration::from_secs(60));
        let wait_idle = tokio::time::timeout(Duration::from_secs(2), async {
            while sess_a2.idle_waiter_count() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(wait_idle.is_ok(), "both probe loops must register as idle waiters");

        // 3. Single real batch send immediately wakes BOTH idle probe loops (`2 -> 0`).
        let mut pkt = vec![0u8; 64];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(64u16).to_be_bytes());
        pkt[9] = 17;
        let parsed = mesh_protocol::parse_ip(&pkt).unwrap();
        assert_eq!(sess_a2.send_ip_batch(&[(&pkt[..], parsed)]), 1);
        let _ = tokio::time::timeout(Duration::from_secs(2), b2_rx.recv())
            .await
            .expect("batch packet delivered");
        let woke_all = tokio::time::timeout(Duration::from_millis(500), async {
            while sess_a2.idle_waiter_count() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(woke_all.is_ok(), "single batch send must wake both idle probe loops");

        // 4. Verify `2 -> close_all_paths() -> 0` on a fresh idle session while session stays alive.
        sess_a2.close_all_paths("phase-2-done").await;
        sess_b2.close_all_paths("phase-2-done").await;

        let (a3_tx, _a3_rx) = mpsc::channel(64);
        let (b3_tx, _b3_rx) = mpsc::channel(64);
        let sess_a3 = PeerSession::new(
            a_id.node_id(),
            3,
            b_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a3_tx,
        );
        let sess_b3 = PeerSession::new(
            b_id.node_id(),
            3,
            a_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b3_tx,
        );
        let b3_tcp = TcpPeerListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            build_server_config(&b_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        let b3_tcp_addr = b3_tcp.local_addr().unwrap();
        let sb3_t = sess_b3.clone();
        let b3_t_task = tokio::spawn(async move {
            let (conn, remote) = b3_tcp.accept().await.unwrap();
            sb3_t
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
                .unwrap();
        });
        let a3_t_conn = connect_tcp_peer(
            b3_tcp_addr,
            b_id.node_id(),
            build_client_config(&a_bundle, ALPN_MESH_DATA).unwrap(),
            DEFAULT_INNER_MTU,
        )
        .await
        .unwrap();
        sess_a3
            .attach_tcp_path(
                a3_t_conn,
                PathIdentity {
                    transport: TransportKind::Tcp,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b3_tcp_addr,
                },
            )
            .await
            .unwrap();
        b3_t_task.await.unwrap();

        let sb3_q = sess_b3.clone();
        let b_quic_3 = b_quic.clone();
        let b3_q_task = tokio::spawn(async move {
            let conn = b_quic_3.accept(DEFAULT_INNER_MTU).await.unwrap();
            let remote = conn.remote_addr();
            sb3_q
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
                .unwrap();
        });
        let a3_q_conn = a_quic
            .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        sess_a3
            .attach_quic_path(
                a3_q_conn,
                PathIdentity {
                    transport: TransportKind::Quic,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_quic_addr,
                },
            )
            .await
            .unwrap();
        b3_q_task.await.unwrap();

        sess_a3.set_probe_interval(Duration::from_secs(60));
        let wait_idle_3 = tokio::time::timeout(Duration::from_secs(2), async {
            while sess_a3.idle_waiter_count() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(wait_idle_3.is_ok(), "both probe loops must be idle (2) before close");
        assert_eq!(sess_a3.idle_waiter_count(), 2);

        sess_a3.close_all_paths("test-close-while-idle").await;
        assert!(!sess_a3.has_active_public_ipv4_quic_on_port(a_quic_port).await);
        let drained = tokio::time::timeout(Duration::from_millis(500), async {
            while sess_a3.idle_waiter_count() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            drained.is_ok(),
            "close_all_paths() must drop idle_waiters from 2 to 0 while session is alive"
        );
        sess_b3.close_all_paths("test-done").await;

        // 5. Session already in Idle (60s) when path attaches, and a packet is sent IMMEDIATELY
        // (zero sleep before probe loop's first poll): `initial_activity_seq` captured before path
        // registration must prevent swallowing the first packet (Round 6 M1).
        let (a4_tx, _a4_rx) = mpsc::channel(64);
        let (b4_tx, mut b4_rx) = mpsc::channel(64);
        let sess_a4 = PeerSession::new(
            a_id.node_id(),
            4,
            b_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            a4_tx,
        );
        let sess_b4 = PeerSession::new(
            b_id.node_id(),
            4,
            a_id.node_id(),
            uuid,
            fp,
            DEFAULT_INNER_MTU,
            default_scheduler_config(),
            b4_tx,
        );
        sess_a4.set_probe_interval(Duration::from_secs(60));
        let sb4_q = sess_b4.clone();
        let b_quic_4 = b_quic.clone();
        let b4_q_task = tokio::spawn(async move {
            let conn = b_quic_4.accept(DEFAULT_INNER_MTU).await.unwrap();
            let remote = conn.remote_addr();
            sb4_q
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
                .unwrap();
        });
        let a4_q_conn = a_quic
            .connect(b_quic_addr, b_id.node_id(), DEFAULT_INNER_MTU)
            .await
            .unwrap();
        sess_a4
            .attach_quic_path(
                a4_q_conn,
                PathIdentity {
                    transport: TransportKind::Quic,
                    family: AddressFamily::V4,
                    local_addr: None,
                    remote_addr: b_quic_addr,
                },
            )
            .await
            .unwrap();
        // Zero sleep: immediately send a packet right after path registration.
        assert_eq!(sess_a4.send_ip_batch(&[(&pkt[..], parsed)]), 1);
        b4_q_task.await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), b4_rx.recv())
            .await
            .expect("immediate packet delivered");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            sess_a4.idle_waiter_count(),
            0,
            "packet sent immediately after attach in Idle mode must keep probe loop in fast feedback"
        );
        sess_a4.close_all_paths("test-done").await;
        sess_b4.close_all_paths("test-done").await;
    }
}
