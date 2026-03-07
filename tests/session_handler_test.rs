use std::collections::HashSet;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use ipnet::IpNet;
use tokio::sync::mpsc;

use mesh::control::{GossipWorker, PeerInfo, PeerManager, Session};
use mesh::crypto::KeyPair;
use mesh::proto::{
    CURRENT_WIRE_PROTOCOL_VERSION, DataMessage, HandshakeMessage, NodeRecord, WireMessage,
};
use mesh::session_handler::{SessionDispatch, handle_session_message};
use mesh::transport::SharedLinkState;

async fn create_session_pair() -> (KeyPair, KeyPair, Session, Session) {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 =
        mesh::transport::QuicEndpoint::bind(addr1, keypair1.clone(), vec![pub2]).unwrap();
    let endpoint2 =
        mesh::transport::QuicEndpoint::bind(addr2, keypair2.clone(), vec![pub1]).unwrap();

    let server_addr = endpoint2.local_addr().unwrap();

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
            .expect("no connection")
    };

    let (conn1, conn2_result) = tokio::join!(connect_future, accept_future);
    let conn2 = conn2_result.expect("accept failed");
    let conn1 = conn1.expect("connect failed");

    (
        keypair1,
        keypair2,
        Session::new(conn1, pub2, SharedLinkState::new()),
        Session::new(conn2, pub1, SharedLinkState::new()),
    )
}

fn create_dispatch_with_capacity(capacity: usize) -> (SessionDispatch, mpsc::Receiver<Bytes>) {
    let (_worker, handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (session_tx, session_rx) = mpsc::channel(capacity);
    (
        SessionDispatch {
            session_tx,
            gossip_handle: handle,
        },
        session_rx,
    )
}

fn create_dispatch() -> SessionDispatch {
    create_dispatch_with_capacity(8).0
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

fn create_peer_manager(
    public_key: VerifyingKey,
    virtual_ip: IpAddr,
    link_state: SharedLinkState,
) -> Arc<PeerManager> {
    let peer_manager = Arc::new(PeerManager::new());
    peer_manager
        .add_peer(PeerInfo {
            public_key,
            endpoint: None,
            virtual_ip,
            allowed_ips: vec![
                IpNet::new(virtual_ip, if virtual_ip.is_ipv4() { 32 } else { 128 }).unwrap(),
            ],
            link_state,
        })
        .unwrap();
    peer_manager
}

#[test]
fn test_collect_system_routes_flattens_all_allowed_ips() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let peers = vec![
        PeerInfo {
            public_key: keypair1.public,
            endpoint: None,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            allowed_ips: vec![
                IpNet::from_str("10.0.0.2/32").unwrap(),
                IpNet::from_str("10.1.0.0/16").unwrap(),
            ],
            link_state: SharedLinkState::new(),
        },
        PeerInfo {
            public_key: keypair2.public,
            endpoint: None,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            allowed_ips: vec![IpNet::from_str("fd00::/64").unwrap()],
            link_state: SharedLinkState::new(),
        },
    ];

    let routes = mesh::route::collect_system_routes(&peers);

    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0], IpNet::from_str("10.0.0.2/32").unwrap());
    assert_eq!(routes[1], IpNet::from_str("10.1.0.0/16").unwrap());
    assert_eq!(routes[2], IpNet::from_str("fd00::/64").unwrap());
}

#[test]
fn test_filter_installable_system_routes_skips_exact_existing_prefixes() {
    let requested = vec![
        IpNet::from_str("10.0.0.0/24").unwrap(),
        IpNet::from_str("10.0.1.0/24").unwrap(),
    ];
    let existing = HashSet::from([IpNet::from_str("10.0.0.0/24").unwrap()]);

    let filtered = mesh::route::filter_installable_system_routes(&requested, &existing);

    assert_eq!(filtered, vec![IpNet::from_str("10.0.1.0/24").unwrap()]);
}

#[test]
fn test_filter_installable_system_routes_keeps_broader_prefix_when_only_more_specific_exists() {
    let requested = vec![IpNet::from_str("10.0.0.0/16").unwrap()];
    let existing = HashSet::from([IpNet::from_str("10.0.1.0/24").unwrap()]);

    let filtered = mesh::route::filter_installable_system_routes(&requested, &existing);

    assert_eq!(filtered, requested);
}

#[tokio::test]
async fn test_handle_session_message_heartbeat_updates_link_state() {
    let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
    let peer_manager = create_peer_manager(
        keypair2.public,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        session2.shared_link_state(),
    );
    let dispatch = create_dispatch();

    session2.heartbeat_timeout();
    session2.heartbeat_timeout();
    session2.heartbeat_timeout();
    assert!(!session2.is_healthy());

    handle_session_message(
        keypair2.public,
        &session2,
        &dispatch,
        WireMessage::Heartbeat,
    )
    .await
    .unwrap();

    assert!(session2.is_healthy());
    assert!(
        peer_manager
            .get_link_state(&keypair2.public)
            .unwrap()
            .is_healthy()
    );
}

#[tokio::test]
async fn test_handle_session_message_handshake_marks_completion() {
    let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
    let peer_manager = create_peer_manager(
        keypair2.public,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        session2.shared_link_state(),
    );
    let dispatch = create_dispatch();
    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
    };

    handle_session_message(
        keypair2.public,
        &session2,
        &dispatch,
        WireMessage::Handshake(handshake),
    )
    .await
    .unwrap();

    assert!(session2.handshake_complete());
    assert!(
        peer_manager
            .get_link_state(&keypair2.public)
            .unwrap()
            .is_healthy()
    );
}

#[tokio::test]
async fn test_handle_session_message_rejects_unsupported_handshake_version() {
    let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
    let dispatch = create_dispatch();
    let handshake = HandshakeMessage {
        node_record: NodeRecord::new(&keypair2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION + 1],
    };

    let err = handle_session_message(
        keypair2.public,
        &session2,
        &dispatch,
        WireMessage::Handshake(handshake),
    )
    .await
    .expect_err("unsupported handshake version should fail");

    assert!(err.to_string().contains("wire protocol version"));
    assert!(!session2.handshake_complete());
}

#[tokio::test]
#[ignore = "performance baseline"]
async fn perf_baseline_handle_session_message() {
    let payload_sizes = [64usize, 512, 1400];

    for &message_count in &[1_000usize, 10_000usize] {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let peer_manager = create_peer_manager(
            keypair2.public,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            session2.shared_link_state(),
        );
        let queue_capacity = message_count + 1;
        let (dispatch, mut session_rx) = create_dispatch_with_capacity(queue_capacity);
        let payloads = payload_sizes
            .iter()
            .map(|size| {
                WireMessage::Data(DataMessage {
                    src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                    dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    payload: Bytes::from(vec![0xAB; *size]),
                })
            })
            .collect::<Vec<_>>();

        let mut total_bytes = 0usize;
        let mut max_backlog = 0usize;
        let mut errors = 0usize;

        let start = Instant::now();
        for idx in 0..message_count {
            let message = payloads[idx % payloads.len()].clone();
            if let WireMessage::Data(data) = &message {
                total_bytes += data.payload.len();
            }

            if handle_session_message(keypair2.public, &session2, &dispatch, message)
                .await
                .is_err()
            {
                errors += 1;
            }

            let backlog = queue_capacity - dispatch.session_tx.capacity();
            max_backlog = max_backlog.max(backlog);
        }
        let elapsed = start.elapsed();

        let mut drained = 0usize;
        while session_rx.try_recv().is_ok() {
            drained += 1;
        }

        print_perf_baseline(
            "handle_session_message",
            &format!("messages={message_count}"),
            message_count,
            total_bytes,
            elapsed,
            max_backlog,
            errors,
        );

        assert_eq!(errors, 0);
        assert_eq!(drained, message_count);
        assert!(black_box(session2.is_healthy()));
        assert!(
            peer_manager
                .get_link_state(&keypair2.public)
                .expect("missing link state after benchmark")
                .is_healthy()
        );
    }
}
