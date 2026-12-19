use super::*;
use mesh_dataplane::{
    AddressFamily, PathIdentity, TopologyRouter, TransportKind, default_scheduler_config,
};
use mesh_protocol::{
    DEFAULT_INNER_MTU as MTU, DeviceIdentity, LinkMetric, NodeLinkReport, RootKeyFingerprint,
    encode_forward_frame,
};
use mesh_transport::{
    ALPN_MESH_DATA, NetworkCa, TcpPeerListener, build_client_config, build_server_config,
    connect_tcp_peer,
};
use std::time::Duration;

async fn connect(
    ca: &NetworkCa,
    left: &DeviceIdentity,
    right: &DeviceIdentity,
) -> (Arc<PeerSession>, Arc<PeerSession>) {
    let (tx, rx, client, server, a, b) = pair(ca, left, right).await;
    tokio::try_join!(tx.attach_tcp_path(client, a), rx.attach_tcp_path(server, b)).unwrap();
    (tx, rx)
}

async fn pair(
    ca: &NetworkCa,
    left: &DeviceIdentity,
    right: &DeviceIdentity,
) -> (
    Arc<PeerSession>,
    Arc<PeerSession>,
    mesh_transport::TcpPeerConn,
    mesh_transport::TcpPeerConn,
    PathIdentity,
    PathIdentity,
) {
    let a = ca.issue_member_cert(left).unwrap();
    let b = ca.issue_member_cert(right).unwrap();
    let listener = TcpPeerListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        build_server_config(&b, ALPN_MESH_DATA).unwrap(),
        MTU,
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(
        connect_tcp_peer(
            addr,
            right.node_id(),
            build_client_config(&a, ALPN_MESH_DATA).unwrap(),
            MTU
        ),
        listener.accept()
    );
    let (server, remote) = server.unwrap();
    let session = |local, peer| {
        PeerSession::new(
            local,
            1,
            peer,
            [1; 16],
            RootKeyFingerprint([1; 32]),
            MTU,
            default_scheduler_config(),
            mpsc::channel(1).0,
        )
    };
    let tx = session(left.node_id(), right.node_id());
    let rx = session(right.node_id(), left.node_id());
    let path = |remote_addr| PathIdentity {
        transport: TransportKind::Tcp,
        family: AddressFamily::V4,
        local_addr: None,
        remote_addr,
    };
    (tx, rx, client.unwrap(), server, path(addr), path(remote))
}

#[tokio::test]
async fn two_tcp_hops_deliver_original_ipv4_and_source_identity() {
    let ca = NetworkCa::generate("multihop").unwrap();
    let [a, r, b] = [1, 2, 3].map(|n| DeviceIdentity::from_secret_bytes([n; 32]));
    let (ar, ra) = connect(&ca, &a, &r).await;
    let (rb, br) = connect(&ca, &r, &b).await;
    let [src, relay, dst] = [1, 2, 3].map(|n| Ipv4Addr::new(10, 0, 0, n));
    let members = Arc::new(RwLock::new(HashMap::from([
        (src, a.node_id()),
        (relay, r.node_id()),
        (dst, b.node_id()),
    ])));
    let tags = Arc::new(RwLock::new(HashMap::from([
        (a.node_id().tag(), a.node_id()),
        (r.node_id().tag(), r.node_id()),
        (b.node_id().tag(), b.node_id()),
    ])));
    let sessions = Arc::new(RwLock::new(HashMap::from([(b.node_id(), rb)])));
    let (inbound, mut delivery) = mpsc::channel(4);
    let worker = |local, allow_relay, inbound| {
        let local_node = members.try_read().unwrap()[&local];
        Forwarder {
            pings: Default::default(),
            topology: Arc::new(RwLock::new(TopologyRouter::new(local_node, local))),
            local: Arc::new(RwLock::new(local)),
            local_node,
            mtu: Arc::new(std::sync::atomic::AtomicU16::new(MTU)),
            allow_relay,
            expired: Arc::new(AtomicBool::new(false)),
            members: members.clone(),
            tags: tags.clone(),
            pair_keys: Arc::new(RwLock::new(HashMap::new())),
            routing_table: None,
            sessions: Arc::downgrade(&sessions),
            fast_sink: None,
            inbound,
        }
        .start()
    };
    ra.set_forward_rx_handler(worker(relay, true, mpsc::channel(1).0));
    br.set_forward_rx_handler(worker(dst, false, inbound));
    let mut router = TopologyRouter::new(a.node_id(), src);
    let link = |neighbor_node_id| LinkMetric {
        neighbor_node_id,
        rtt_ms: 10.,
        loss_rate: 0.,
        effective_mbps: 10.,
        jitter_ms: 0.,
        degraded: false,
        bandwidth_measured: false,
    };
    let report = |node_id, virtual_ip, links| NodeLinkReport {
        relay_up_mbps: None,
        relay_down_mbps: None,
        node_id,
        virtual_ip,
        allow_relay: true,
        links,
        updated_at: 0,
        supports_forward_v2: true,
    };
    router.update(
        vec![
            report(r.node_id(), relay, vec![link(b.node_id())]),
            report(b.node_id(), dst, vec![]),
        ],
        vec![link(r.node_id())],
    );
    let path = &router.routes()[&b.node_id()];
    assert_eq!(path.next_hop_node_id, ar.peer_node_id().await);
    let mut packet = [0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let frame = encode_forward_frame(&path.forward_header(src).unwrap(), &packet, MTU).unwrap();
    ar.send_raw_frame(frame, true).await.unwrap();
    let (sender, received) = tokio::time::timeout(Duration::from_secs(3), delivery.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, a.node_id());
    assert_eq!(received.as_ref(), packet);
    let table = mesh_tun::RoutingTable::new([(src, a.node_id()), (relay, r.node_id())], vec![]);
    assert!(
        table.is_source_authorized(&sender, mesh_protocol::parse_ip(&received).unwrap().src_ip)
    );
}

use crate::ping::{PingPeer, PingRequest, PingWaiters, relay, topology_trace};

fn request() -> PingRequest {
    PingRequest {
        target: "dest".into(),
        all_paths: false,
        timeout_ms: 1500,
        seq: 42,
    }
}

#[tokio::test]
async fn ping_two_and_three_hops_and_denied_relay() {
    let ca = NetworkCa::generate("ping").unwrap();
    let devices = [1, 2, 3, 4].map(|n| DeviceIdentity::from_secret_bytes([n; 32]));
    let ids = devices.each_ref().map(|d| d.node_id());
    let ips = [1, 2, 3, 4].map(|n| Ipv4Addr::new(10, 0, 0, n));
    let peers = HashMap::from(ips.map(|ip| {
        let id = ids[ip.octets()[3] as usize - 1];
        (ip, (id, PingPeer::new(id, ip, None)))
    }));
    let members = Arc::new(RwLock::new(HashMap::from_iter(ips.into_iter().zip(ids))));
    let link = |i: usize| LinkMetric {
        neighbor_node_id: ids[i],
        rtt_ms: 10.,
        loss_rate: 0.,
        effective_mbps: 40.,
        jitter_ms: 0.,
        degraded: false,
        bandwidth_measured: false,
    };
    let mut sessions = ids.map(|_| HashMap::new());
    for (a, b) in [(0, 1), (1, 2), (2, 3), (3, 0)] {
        let (ab, ba) = connect(&ca, &devices[a], &devices[b]).await;
        sessions[a].insert(ids[b], ab);
        sessions[b].insert(ids[a], ba);
    }
    let sessions = sessions.map(|s| Arc::new(RwLock::new(s)));
    let routers = [0, 1, 2, 3].map(|i| {
        let mut router = TopologyRouter::new(ids[i], ips[i]);
        let reports = (0..4)
            .map(|j| NodeLinkReport {
                relay_up_mbps: None,
                relay_down_mbps: None,
                node_id: ids[j],
                virtual_ip: ips[j],
                allow_relay: true,
                links: match j {
                    1 => vec![link(0), link(2)],
                    2 => vec![link(3)],
                    _ => vec![],
                },
                updated_at: 0,
                supports_forward_v2: true,
            })
            .collect();
        router.update(reports, vec![link(1)]);
        Arc::new(RwLock::new(router))
    });
    let tags = Arc::new(RwLock::new(
        ids.iter()
            .map(|&id| (id.tag(), id))
            .collect::<HashMap<_, _>>(),
    ));
    let pings = PingWaiters::default();
    let worker = |i: usize, allow_relay| Forwarder {
        local: Arc::new(RwLock::new(ips[i])),
        local_node: ids[i],
        mtu: Arc::new(std::sync::atomic::AtomicU16::new(MTU)),
        allow_relay,
        expired: Arc::new(AtomicBool::new(false)),
        pings: if i == 0 {
            pings.clone()
        } else {
            PingWaiters::default()
        },
        topology: routers[i].clone(),
        sessions: Arc::downgrade(&sessions[i]),
        members: members.clone(),
        tags: tags.clone(),
        pair_keys: Arc::new(RwLock::new(HashMap::new())),
        routing_table: None,
        fast_sink: None,
        inbound: mpsc::channel(1).0,
    };
    for i in 0..4 {
        let handler = worker(i, true).start();
        for s in sessions[i].read().await.values() {
            s.set_forward_rx_handler(handler.clone());
        }
    }
    let first = sessions[0].read().await[&ids[1]].clone();
    let router = routers[0].read().await;
    for n in [2, 3] {
        let hops = &router.routes()[&ids[n]].hops_vip;
        let traces = topology_trace(&peers, &router, ips[0], hops).unwrap();
        let res = relay(
            &request(),
            peers[&ips[n]].1.clone(),
            &peers,
            &first,
            &pings,
            MTU,
            traces,
        )
        .await
        .unwrap();
        assert!(res.rtt_ms.is_some(), "{res:?}");
        assert_eq!(res.mode, "relay-e2e");
        assert_eq!(res.forward_hops.len(), n);
        assert!(res.forward_hops.iter().all(|h| h.trace.transport == "tcp"));
        assert_eq!(res.return_symmetric, Some(n == 2));
        assert_eq!(res.return_hops.len(), if n == 2 { 2 } else { 1 });
    }
    sessions[1].read().await[&ids[0]].set_forward_rx_handler(worker(1, false).start());
    let err = pings
        .exchange(
            &PingRequest {
                timeout_ms: 100,
                ..request()
            },
            ips[0],
            ips[1..3].to_vec(),
            &first,
            MTU,
        )
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "timeout");
}

#[tokio::test]
async fn legacy_first_hop_uses_only_live_control_probe_and_topology() {
    use mesh_protocol::{ControlMessage, ProbePong};
    let ca = NetworkCa::generate("legacy").unwrap();
    let [a, b, c] = [1, 2, 3].map(|n| DeviceIdentity::from_secret_bytes([n; 32]));
    let (session, _, client, mut server, path, _) = pair(&ca, &a, &b).await;
    let legacy = async {
        let ControlMessage::PeerHello(mut hello) = server.recv_control().await.unwrap() else {
            panic!()
        };
        hello.node_id = b.node_id();
        hello.capabilities &= !mesh_protocol::CAP_MESH_PING;
        server
            .send_control(&ControlMessage::PeerHello(hello))
            .await
            .unwrap();
    };
    let (attached, ()) = tokio::join!(session.attach_tcp_path(client, path), legacy);
    attached.unwrap();
    assert!(!session.peer_supports_mesh_ping());
    let [src, via, dst] = [1, 2, 3].map(|n| Ipv4Addr::new(10, 0, 0, n));
    let peers = HashMap::from(
        [(src, &a), (via, &b), (dst, &c)]
            .map(|(ip, d)| (ip, (d.node_id(), PingPeer::new(d.node_id(), ip, None)))),
    );
    let mut router = TopologyRouter::new(a.node_id(), src);
    let link = |id| LinkMetric {
        neighbor_node_id: id,
        rtt_ms: 25.,
        loss_rate: 0.01,
        effective_mbps: 45.,
        jitter_ms: 0.,
        degraded: false,
        bandwidth_measured: false,
    };
    router.update(
        vec![
            NodeLinkReport {
                relay_up_mbps: None,
                relay_down_mbps: None,
                node_id: b.node_id(),
                virtual_ip: via,
                allow_relay: true,
                links: vec![link(c.node_id())],
                updated_at: 0,
                supports_forward_v2: false,
            },
            NodeLinkReport {
                relay_up_mbps: None,
                relay_down_mbps: None,
                node_id: c.node_id(),
                virtual_ip: dst,
                allow_relay: false,
                links: vec![],
                updated_at: 0,
                supports_forward_v2: false,
            },
        ],
        vec![link(b.node_id())],
    );
    assert_eq!(router.routes()[&c.node_id()].total_cost_ms, 151.);
    let traces = topology_trace(&peers, &router, src, &[via, dst]).unwrap();
    let responder = async {
        loop {
            if let ControlMessage::ProbePing(p) = server.recv_control().await.unwrap() {
                server
                    .send_control(&ControlMessage::ProbePong(ProbePong {
                        probe_id: p.probe_id,
                        echo_tx_mono_us: 0,
                        rx_mono_us: 0,
                    }))
                    .await
                    .unwrap();
                if p.probe_id >> 63 == 1 {
                    break;
                }
            }
        }
    };
    let req = request();
    let waiters = PingWaiters::default();
    let (res, answered) = tokio::join!(
        relay(
            &req,
            peers[&dst].1.clone(),
            &peers,
            &session,
            &waiters,
            MTU,
            traces
        ),
        tokio::time::timeout(Duration::from_secs(2), responder)
    );
    answered.unwrap();
    let res = res.unwrap();
    assert_eq!(res.mode, "relay-topology-fallback");
    assert!(res.rtt_ms.is_none());
    assert!(res.estimated_rtt_ms.unwrap() >= 25.);
    assert_eq!(res.forward_hops[1].trace.effective_mbps, Some(45.));
    let timeout = session
        .probe_selected_path(Duration::from_millis(20))
        .await
        .unwrap();
    assert_eq!(timeout.error.as_deref(), Some("timeout"));
    let all = session.probe_all_paths(Duration::from_millis(20)).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].error.as_deref(), Some("timeout"));
}

#[tokio::test]
async fn forward_v2_delivers_full_mtu_ipv6_and_rejects_spoofed_mac() {
    let ca = NetworkCa::generate("fwd-v2").unwrap();
    let [a, r, b] = [11, 12, 13].map(|s| DeviceIdentity::from_secret_bytes([s; 32]));
    let (ar, ra) = connect(&ca, &a, &r).await;
    let (rb, br) = connect(&ca, &r, &b).await;
    let net_uuid = [0x42u8; 16];
    let k_ab =
        mesh_protocol::derive_forward_pair_key(a.signing_key(), &b.public_key_bytes(), &net_uuid)
            .unwrap();
    let k_ba =
        mesh_protocol::derive_forward_pair_key(b.signing_key(), &a.public_key_bytes(), &net_uuid)
            .unwrap();
    let tags = Arc::new(RwLock::new(HashMap::from([
        (a.node_id().tag(), a.node_id()),
        (r.node_id().tag(), r.node_id()),
        (b.node_id().tag(), b.node_id()),
    ])));
    let sessions = Arc::new(RwLock::new(HashMap::from([(b.node_id(), rb)])));
    let (inbound, mut delivery) = mpsc::channel(4);
    let src_v6: std::net::Ipv6Addr = "fd42::1".parse().unwrap();
    let dst_v6: std::net::Ipv6Addr = "fd42::2".parse().unwrap();
    let rt = Arc::new(RwLock::new(mesh_tun::RoutingTable::new(
        [(std::net::IpAddr::V6(src_v6), a.node_id())],
        vec![],
    )));

    ra.set_forward_rx_handler(
        Forwarder {
            pings: Default::default(),
            topology: Arc::new(RwLock::new(TopologyRouter::new(
                r.node_id(),
                Ipv4Addr::UNSPECIFIED,
            ))),
            local: Arc::new(RwLock::new(Ipv4Addr::UNSPECIFIED)),
            local_node: r.node_id(),
            mtu: Arc::new(std::sync::atomic::AtomicU16::new(MTU)),
            allow_relay: true,
            expired: Arc::new(AtomicBool::new(false)),
            members: Arc::new(RwLock::new(HashMap::new())),
            tags: tags.clone(),
            pair_keys: Arc::new(RwLock::new(HashMap::new())),
            routing_table: None,
            sessions: Arc::downgrade(&sessions),
            fast_sink: None,
            inbound: mpsc::channel(1).0,
        }
        .start(),
    );
    br.set_forward_rx_handler(
        Forwarder {
            pings: Default::default(),
            topology: Arc::new(RwLock::new(TopologyRouter::new(
                b.node_id(),
                Ipv4Addr::UNSPECIFIED,
            ))),
            local: Arc::new(RwLock::new(Ipv4Addr::UNSPECIFIED)),
            local_node: b.node_id(),
            mtu: Arc::new(std::sync::atomic::AtomicU16::new(MTU)),
            allow_relay: false,
            expired: Arc::new(AtomicBool::new(false)),
            members: Arc::new(RwLock::new(HashMap::new())),
            tags: tags.clone(),
            pair_keys: Arc::new(RwLock::new(HashMap::from([(a.node_id(), k_ba)]))),
            routing_table: Some(rt),
            sessions: Arc::downgrade(&sessions),
            fast_sink: None,
            inbound,
        }
        .start(),
    );

    // Full 1280-byte IPv6 packet (verifies H2 TCP capacity + IPv6-only ForwardV2)
    let mut pkt = vec![0u8; usize::from(MTU)];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&((MTU - 40) as u16).to_be_bytes());
    pkt[6] = mesh_protocol::IPPROTO_ICMPV6;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());

    let mut hdr = mesh_protocol::ForwardHeaderV2 {
        kind: mesh_protocol::FrameKind::ForwardV2,
        hop_idx: 0,
        hop_count: 2,
        ttl: 4,
        src_tag: a.node_id().tag(),
        auth_tag: [0u8; 16],
        hops: [r.node_id().tag(), b.node_id().tag(), [0; 8], [0; 8]],
    };

    // 1. Spoofed/zero auth_tag MUST be dropped by final destination (H1)
    let bad_frame = mesh_protocol::encode_forward_v2_frame(&hdr, &pkt, MTU).unwrap();
    ar.send_raw_frame(bad_frame, false).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(120), delivery.recv())
            .await
            .is_err()
    );

    // 2. Valid end-to-end MAC delivers full 1280-byte IPv6 packet over TCP relay
    hdr.auth_tag =
        mesh_protocol::compute_forward_v2_mac(&k_ab, &hdr.src_tag, &b.node_id().tag(), &pkt);
    let good_frame = mesh_protocol::encode_forward_v2_frame(&hdr, &pkt, MTU).unwrap();
    ar.send_raw_frame(good_frame, false).await.unwrap();
    let (sender, received) = tokio::time::timeout(Duration::from_secs(3), delivery.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, a.node_id());
    assert_eq!(received.len(), usize::from(MTU));
    assert_eq!(received.as_ref(), pkt.as_slice());
}
