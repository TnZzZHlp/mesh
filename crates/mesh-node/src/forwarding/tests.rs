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
        relay_node_id: None,
    };
    tokio::try_join!(
        tx.attach_tcp_path(client.unwrap(), path(addr)),
        rx.attach_tcp_path(server, path(remote))
    )
    .unwrap();
    (tx, rx)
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
    let sessions = Arc::new(RwLock::new(HashMap::from([(b.node_id(), rb)])));
    let (inbound, mut delivery) = mpsc::channel(4);
    let worker = |local, allow_relay, inbound| {
        Forwarder {
            local,
            mtu: MTU,
            allow_relay,
            expired: Arc::new(AtomicBool::new(false)),
            members: members.clone(),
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
    };
    let report = |node_id, virtual_ip, links| NodeLinkReport {
        node_id,
        virtual_ip,
        allow_relay: true,
        links,
        updated_at: 0,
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
    assert!(table.is_source_authorized(&sender, parse_ipv4(&received).unwrap().src_ip));
}
