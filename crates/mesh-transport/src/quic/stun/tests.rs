use super::*;
use crate::{ALPN_MESH_DATA, NetworkCa, QuicTransport, build_client_config, build_server_config};
use mesh_protocol::{ControlMessage, DeviceIdentity, ProbePing};
use std::time::Duration;
use tokio::net::UdpSocket;

const XOR: [u8; 12] = [0, 32, 0, 8, 0, 1, 0x33, 0x26, 0x29, 0x1a, 0xa0, 0x46];
const PLAIN: [u8; 12] = [0, 1, 0, 8, 0, 1, 0x12, 0x34, 1, 1, 1, 1];

fn response(id: &[u8], attrs: &[u8]) -> Vec<u8> {
    let mut packet = vec![1, 1, 0, attrs.len() as u8, 0x21, 0x12, 0xa4, 0x42];
    packet.extend_from_slice(id);
    packet.extend_from_slice(attrs);
    packet
}

#[test]
fn binding_codec() {
    let id = [9; 12];
    let request = binding_request(id);
    assert_eq!(&request[..8], &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    assert_eq!(request[8..], id);
    assert_eq!(
        mapped_address(&response(&id, &PLAIN)),
        Some("1.1.1.1:4660".parse().unwrap())
    );
    let attrs = [PLAIN, XOR].concat();
    assert_eq!(
        mapped_address(&response(&id, &attrs)),
        Some("8.8.4.4:4660".parse().unwrap())
    );
    assert_eq!(mapped_address(&response(&id, &XOR[..11])), None);
}

#[test]
fn rejects_non_public_mappings() {
    for ip in [
        "0.1.2.3",
        "10.1.12.11",
        "172.16.34.84",
        "192.168.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
    ] {
        let mut attr = PLAIN;
        attr[8..].copy_from_slice(&ip.parse::<Ipv4Addr>().unwrap().octets());
        assert_eq!(mapped_address(&response(&[0; 12], &attr)), None, "{ip}");
    }
}

#[tokio::test]
async fn dual_stack_probe_and_quic_share_port() {
    let ca = NetworkCa::generate("stun").unwrap();
    let bind = |addr: &str, secret| {
        let id = DeviceIdentity::from_secret_bytes([secret; 32]);
        let bundle = ca.issue_member_cert(&id).unwrap();
        let ep = QuicTransport::bind(
            addr.parse().unwrap(),
            build_server_config(&bundle, ALPN_MESH_DATA).unwrap(),
            build_client_config(&bundle, ALPN_MESH_DATA).unwrap(),
        )
        .unwrap();
        (ep, id.node_id())
    };
    let (client, _) = bind("[::]:0", 5);
    let (server, peer) = bind("127.0.0.1:0", 6);
    let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let servers = [responder.local_addr().unwrap()];
    let port = client.local_addr().unwrap().port();
    let stun = async {
        let mut buf = [0; 64];
        let (n, source) = responder.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 20);
        assert_eq!(source.port(), port);
        let mut wrong = response(&buf[8..20], &PLAIN);
        wrong[8] ^= 1;
        responder.send_to(&wrong, source).await.unwrap();
        responder
            .send_to(&response(&buf[8..20], &XOR), source)
            .await
            .unwrap();
    };
    let dial = async {
        let conn = client
            .connect(server.local_addr().unwrap(), peer, 0)
            .await
            .unwrap();
        conn.send_control(&ControlMessage::ProbePing(ProbePing {
            probe_id: 1,
            tx_mono_us: 2,
        }))
        .await
        .unwrap();
        conn.send_data(bytes::Bytes::from_static(b"data")).unwrap();
        conn
    };
    let accept = async {
        let conn = server.accept(0).await.unwrap();
        assert_eq!(conn.remote_addr().port(), port);
        assert!(matches!(
            conn.recv_control().await.unwrap(),
            ControlMessage::ProbePing(_)
        ));
        assert_eq!(&conn.recv_data().await.unwrap()[..], b"data");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mapped, _, _, _) = tokio::join!(
            client.probe_stun_ipv4(&servers, Duration::from_secs(2)),
            stun,
            dial,
            accept
        );
        assert_eq!(mapped, Some("8.8.4.4:4660".parse().unwrap()));
    })
    .await
    .unwrap();
}

/// F3 + F7: STUN registration occurring after `poll_recv` entry must still intercept the response,
/// and dropping an older duplicate registration must not invalidate the replacement entry.
#[test]
fn stun_post_poll_registration_and_duplicate_ownership() {
    use std::pin::Pin;
    use std::sync::atomic::AtomicBool;
    use std::task::{Context, Poll, Waker};

    struct RaceInner {
        on_poll: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        server: SocketAddr,
        payload: Vec<u8>,
        delivered: AtomicBool,
    }

    impl std::fmt::Debug for RaceInner {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RaceInner").finish()
        }
    }

    #[derive(Debug)]
    struct DummyPoller;
    impl UdpPoller for DummyPoller {
        fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for RaceInner {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(DummyPoller)
        }
        fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
            Ok(())
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if let Some(cb) = self.on_poll.lock().unwrap().take() {
                cb();
            }
            if !self.delivered.swap(true, Ordering::AcqRel) {
                bufs[0][..self.payload.len()].copy_from_slice(&self.payload);
                meta[0] = RecvMeta {
                    addr: self.server,
                    len: self.payload.len(),
                    stride: self.payload.len(),
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
            Poll::Pending
        }
    }

    let server: SocketAddr = "198.51.100.10:3478".parse().unwrap();
    let id = [0x42u8; 12];
    let resp = response(&id, &XOR);
    let inner = Arc::new(RaceInner {
        on_poll: Mutex::new(None),
        server,
        payload: resp,
        delivered: AtomicBool::new(false),
    });
    let sock = Arc::new(Socket::new(inner.clone()));

    // F3: pending_count is 0 upon entering poll_recv; probe registers DURING inner.poll_recv.
    let sock_for_cb = sock.clone();
    let (tx1, rx1) = oneshot::channel();
    *inner.on_poll.lock().unwrap() = Some(Box::new(move || {
        let epoch = sock_for_cb.next_gen.fetch_add(1, Ordering::Relaxed);
        sock_for_cb
            .pending
            .lock()
            .unwrap()
            .insert((server, id), (epoch, tx1));
        sock_for_cb.pending_count.fetch_add(1, Ordering::Release);
    }));

    let mut buf = [0u8; 64];
    let mut slices = [IoSliceMut::new(&mut buf)];
    let mut metas = [RecvMeta::default()];
    let waker = Waker::noop();
    let mut cx = Context::from_waker(&waker);
    // Response must be intercepted (not passed through to QUIC), so poll_recv loops to Pending!
    assert!(matches!(sock.poll_recv(&mut cx, &mut slices, &mut metas), Poll::Pending));
    assert_eq!(rx1.blocking_recv().unwrap(), "8.8.4.4:4660".parse().unwrap());
    assert_eq!(sock.pending_count.load(Ordering::Acquire), 0);

    // F7: Duplicate transaction key — dropping original registration must NOT remove replacement!
    let (old_tx, _old_rx) = oneshot::channel();
    let (new_tx, new_rx) = oneshot::channel();
    let old_reg = sock.register((server, id), old_tx);
    let new_reg = sock.register((server, id), new_tx);
    assert_eq!(sock.pending_count.load(Ordering::Acquire), 1);
    drop(old_reg);
    assert_eq!(sock.pending_count.load(Ordering::Acquire), 1);
    assert!(sock.intercept(server, &response(&id, &XOR)));
    assert_eq!(new_rx.blocking_recv().unwrap(), "8.8.4.4:4660".parse().unwrap());
    drop(new_reg);
    assert_eq!(sock.pending_count.load(Ordering::Acquire), 0);
}
