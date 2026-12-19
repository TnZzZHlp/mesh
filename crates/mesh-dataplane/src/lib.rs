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
}
