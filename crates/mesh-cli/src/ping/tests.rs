use super::*;
use crate::{Cli, Commands};
use clap::Parser;
use mesh_dataplane::{AddressFamily, PathDiagnostic, PathIdentity, PathState, TransportKind};
use mesh_node::ping::{PingPathInfo, PingPeer};

#[test]
fn defaults_and_continuous_flags() {
    let Commands::Ping(a) = Cli::try_parse_from(["mesh", "ping", "peer"])
        .unwrap()
        .command
    else {
        panic!()
    };
    assert_eq!((a.count, a.interval, a.timeout), (4, 1000, 3000));
    assert_eq!(a.admin.to_string(), "127.0.0.1:19400");
    let Commands::Ping(a) = Cli::try_parse_from([
        "mesh",
        "ping",
        "10.0.0.2",
        "-c",
        "0",
        "-i",
        "10",
        "-t",
        "500",
        "--json",
        "--all-paths",
        "--admin",
        "[::1]:99",
    ])
    .unwrap()
    .command
    else {
        panic!()
    };
    assert_eq!((a.count, a.interval, a.timeout), (0, 10, 500));
    assert!(a.json && a.all_paths);
    assert_eq!(a.admin.port(), 99);
}

#[test]
fn direct_output_distinguishes_rtt_and_smoothed_metrics() {
    let path = PathDiagnostic {
        path_id: 3,
        identity: PathIdentity {
            transport: TransportKind::Quic,
            family: AddressFamily::V4,
            local_addr: None,
            remote_addr: "192.0.2.1:443".parse().unwrap(),
        },
        state: PathState::Healthy,
        rtt_ms: 5.,
        jitter_ms: 1.,
        effective_mbps: 100.,
        loss_rate: 0.02,
        queue_delay_ms: 0.,
        max_inner_payload: 1120,
        tx_bytes: 0,
        rx_bytes: 0,
        tx_packets: 0,
        rx_packets: 0,
    };
    let r = PingResponse {
        seq: 1,
        target: PingPeer::new(
            mesh_protocol::NodeId([1; 32]),
            "10.0.0.2".parse().unwrap(),
            Some("alice".into()),
        ),
        mode: "direct-live".into(),
        active_paths: 2,
        rtt_ms: None,
        estimated_rtt_ms: None,
        error: None,
        paths: vec![
            PingPathInfo {
                path: path.clone(),
                rtt_ms: Some(3.),
                error: None,
            },
            PingPathInfo {
                path: PathDiagnostic { path_id: 4, ..path },
                rtt_ms: None,
                error: Some("timeout".into()),
            },
        ],
        forward_hops: vec![],
        return_hops: vec![],
        return_symmetric: None,
    };
    let output = render(&r, true);
    for part in [
        "PING alice",
        "seq=1 rtt=3.000 ms path_id=3 QUIC/V4",
        "srtt=5.00 ms",
        "loss=2.00%",
        "seq=1 timeout path_id=4",
    ] {
        assert!(output.contains(part), "{output}");
    }
    let mut stats = Stats::default();
    stats.update(&r);
    stats.record(Some(7.));
    assert!(stats.summary(false).contains("3.000/5.000/7.000/2.000"));
    let summary: serde_json::Value = serde_json::from_str(&stats.summary(true)).unwrap();
    assert_eq!(summary["transmitted"], 3);
    assert_eq!(summary["received"], 2);
}

#[test]
fn relay_output_labels_estimates_and_return_route() {
    let peer = |n| {
        PingPeer::new(
            mesh_protocol::NodeId([n; 32]),
            std::net::Ipv4Addr::new(10, 0, 0, n),
            Some(format!("node{n}")),
        )
    };
    let hop = |a, b| mesh_node::ping::PingHopInfo {
        from: peer(a),
        to: peer(b),
        trace: mesh_protocol::HopTrace {
            from_vip: peer(a).virtual_ip,
            to_vip: peer(b).virtual_ip,
            transport: "tcp".into(),
            family: "v4".into(),
            local_addr: None,
            remote_addr: None,
            link_rtt_ms: Some(1.),
            loss_rate: None,
            effective_mbps: None,
            hop_overhead_us: None,
        },
    };
    let mut r = PingResponse {
        seq: 2,
        target: peer(3),
        mode: "relay-e2e".into(),
        active_paths: 0,
        rtt_ms: Some(2.),
        estimated_rtt_ms: None,
        error: None,
        paths: vec![],
        forward_hops: vec![hop(1, 2), hop(2, 3)],
        return_hops: vec![hop(3, 1)],
        return_symmetric: Some(false),
    };
    let output = render(&r, true);
    assert!(output.contains("via node1 -> node2 -> node3"));
    assert!(output.contains("hop 2: node2 -> node3 TCP/V4"));
    assert!(output.contains("return: node3 -> node1"));
    r.mode = "relay-topology-fallback".into();
    r.rtt_ms = None;
    r.estimated_rtt_ms = Some(2.);
    r.return_symmetric = None;
    assert!(render(&r, false).contains("estimated rtt=2.000 ms"));
}
