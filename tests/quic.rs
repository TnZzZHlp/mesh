use bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

use mesh::transport::channel::OutboundPacket;
use mesh::transport::quic::{QuicAcceptError, QuicEndpoint, QuicLink};

fn should_skip_quic_test(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

fn should_skip_ipv6_test(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            io.kind() == std::io::ErrorKind::AddrNotAvailable
                || io.kind() == std::io::ErrorKind::Unsupported
        })
    })
}

#[test]
fn quic_accept_error_marks_handshake_as_recoverable() {
    let err = QuicAcceptError::HandshakeFailed(anyhow::anyhow!("handshake failed"));
    assert!(err.is_recoverable());
}

#[test]
fn quic_accept_error_marks_endpoint_closed_as_non_recoverable() {
    let err = QuicAcceptError::EndpointClosed;
    assert!(!err.is_recoverable());
}

#[tokio::test]
async fn test_quic_endpoint_bind() {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let endpoint = QuicEndpoint::bind(bind_addr);

    if let Err(ref e) = endpoint
        && should_skip_quic_test(e)
    {
        eprintln!("跳过测试：UDP 绑定权限被拒绝");
        return;
    }

    let endpoint = endpoint.expect("failed to bind quic endpoint");
    let local_addr = endpoint.local_addr().expect("failed to get local addr");
    assert!(local_addr.port() > 0);
}

#[tokio::test]
async fn test_quic_endpoint_accept_and_connect() {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = match QuicEndpoint::bind(bind_addr) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                return;
            }
            panic!("failed to bind quic endpoint: {}", e);
        }
    };

    let server_addr = server.local_addr().expect("failed to get local addr");
    let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("failed to bind client endpoint");

    let accept_task = tokio::spawn(async move { server.accept().await });
    let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

    let server_link = accept_task
        .await
        .expect("accept task panicked")
        .expect("accept failed");
    let client_link = connect_task
        .await
        .expect("connect task panicked")
        .expect("connect failed");

    assert!(server_link.local_addr().is_ok());
    assert!(client_link.local_addr().is_ok());
}

#[tokio::test]
async fn test_quic_endpoint_ipv6_dual_stack_accepts_ipv4_client() {
    let server = match QuicEndpoint::bind("[::]:0".parse().expect("parse ipv6 bind addr")) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) || should_skip_ipv6_test(&e) {
                eprintln!("跳过测试：本机不支持 IPv6 双栈监听或权限不足");
                return;
            }
            panic!("failed to bind dual-stack quic endpoint: {}", e);
        }
    };

    let server_port = server
        .local_addr()
        .expect("failed to get local addr")
        .port();
    let server_v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port);

    let client = match QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                return;
            }
            panic!("failed to bind client endpoint: {}", e);
        }
    };

    let accept_task = tokio::spawn(async move { server.accept().await });
    let connect_task = tokio::spawn(async move { client.connect(server_v4_addr).await });

    let server_link = accept_task
        .await
        .expect("accept task panicked")
        .expect("accept failed");
    let client_link = connect_task
        .await
        .expect("connect task panicked")
        .expect("connect failed");

    assert!(server_link.local_addr().is_ok());
    assert!(client_link.local_addr().is_ok());
}

#[tokio::test]
async fn test_quic_stream_send_recv() {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = match QuicEndpoint::bind(bind_addr) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                return;
            }
            panic!("failed to bind quic endpoint: {}", e);
        }
    };

    let server_addr = server.local_addr().expect("failed to get local addr");
    let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("failed to bind client endpoint");

    let accept_task = tokio::spawn(async move { server.accept().await });
    let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

    let server_link = accept_task
        .await
        .expect("accept task panicked")
        .expect("accept failed");
    let client_link = connect_task
        .await
        .expect("connect task panicked")
        .expect("connect failed");

    let (_server_send_tx, server_send_rx) = mpsc::channel(8);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);
    let (client_send_tx, client_send_rx) = mpsc::channel(8);
    let (client_recv_tx, _client_recv_rx) = mpsc::channel(8);

    let _ = server_link.spawn(server_send_rx, server_recv_tx);
    let _ = client_link.spawn(client_send_rx, client_recv_tx);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let (ack_tx, ack_rx) = oneshot::channel();
    client_send_tx
        .send(OutboundPacket {
            payload: Bytes::from(vec![1, 2, 3]),
            ack: ack_tx,
        })
        .await
        .expect("send failed");
    ack_rx
        .await
        .expect("ack failed")
        .expect("send stream failed");

    let received = server_recv_rx.recv().await.expect("recv failed");
    assert_eq!(received, vec![1, 2, 3]);
}

#[tokio::test]
async fn test_quic_stream_large_payload() {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = match QuicEndpoint::bind(bind_addr) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                return;
            }
            panic!("failed to bind quic endpoint: {}", e);
        }
    };

    let server_addr = server.local_addr().expect("failed to get local addr");
    let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("failed to bind client endpoint");

    let accept_task = tokio::spawn(async move { server.accept().await });
    let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

    let server_link = accept_task
        .await
        .expect("accept task panicked")
        .expect("accept failed");
    let client_link = connect_task
        .await
        .expect("connect task panicked")
        .expect("connect failed");

    let (_server_send_tx, server_send_rx) = mpsc::channel(8);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);
    let (client_send_tx, client_send_rx) = mpsc::channel(8);
    let (client_recv_tx, _client_recv_rx) = mpsc::channel(8);

    let _ = server_link.spawn(server_send_rx, server_recv_tx);
    let _ = client_link.spawn(client_send_rx, client_recv_tx);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let large_payload: Vec<u8> = (0..65536).map(|i| (i % 256) as u8).collect();
    let (ack_tx, ack_rx) = oneshot::channel();
    client_send_tx
        .send(OutboundPacket {
            payload: Bytes::from(large_payload.clone()),
            ack: ack_tx,
        })
        .await
        .expect("send failed");
    ack_rx
        .await
        .expect("ack failed")
        .expect("send stream failed");

    let received = server_recv_rx.recv().await.expect("recv failed");
    assert_eq!(received, large_payload);
}

#[tokio::test]
async fn test_quic_stream_concurrent_sends() {
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = match QuicEndpoint::bind(bind_addr) {
        Ok(e) => e,
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                return;
            }
            panic!("failed to bind quic endpoint: {}", e);
        }
    };

    let server_addr = server.local_addr().expect("failed to get local addr");
    let client = QuicEndpoint::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("failed to bind client endpoint");

    let accept_task = tokio::spawn(async move { server.accept().await });
    let connect_task = tokio::spawn(async move { client.connect(server_addr).await });

    let server_link = accept_task
        .await
        .expect("accept task panicked")
        .expect("accept failed");
    let client_link = connect_task
        .await
        .expect("connect task panicked")
        .expect("connect failed");

    let (_server_send_tx, server_send_rx) = mpsc::channel(16);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(16);
    let (client_send_tx, client_send_rx) = mpsc::channel(16);
    let (client_recv_tx, _client_recv_rx) = mpsc::channel(16);

    let _ = server_link.spawn(server_send_rx, server_recv_tx);
    let _ = client_link.spawn(client_send_rx, client_recv_tx);

    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut acks = Vec::new();
    for i in 0..5 {
        let (ack_tx, ack_rx) = oneshot::channel();
        client_send_tx
            .send(OutboundPacket {
                payload: Bytes::from(vec![i; 100]),
                ack: ack_tx,
            })
            .await
            .expect("send failed");
        acks.push(ack_rx);
    }

    for ack_rx in acks {
        ack_rx.await.expect("ack failed").expect("send failed");
    }

    let mut received_count = 0;
    while received_count < 5 {
        if server_recv_rx.recv().await.is_some() {
            received_count += 1;
        } else {
            break;
        }
    }
    assert_eq!(received_count, 5);
}

async fn localhost_pair_or_skip() -> Option<(QuicLink, QuicLink)> {
    match QuicLink::localhost_pair().await {
        Ok(pair) => Some(pair),
        Err(e) => {
            if should_skip_quic_test(&e) {
                eprintln!("跳过测试：UDP 绑定权限被拒绝");
                None
            } else {
                panic!("failed to create localhost quic pair: {}", e);
            }
        }
    }
}

#[tokio::test]
async fn remote_opened_stream_is_reusable_for_reverse_send() {
    let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
        return;
    };

    let (client_send_tx, client_send_rx) = mpsc::channel(8);
    let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
    let (server_send_tx, server_send_rx) = mpsc::channel(8);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

    let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
    let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

    let (ack_tx_a, ack_rx_a) = oneshot::channel();
    client_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"a-to-b"),
            ack: ack_tx_a,
        })
        .await
        .expect("send failed");
    ack_rx_a
        .await
        .expect("ack failed")
        .expect("send stream failed");

    let received_a = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
        .await
        .expect("server recv timeout")
        .expect("server recv closed");
    assert_eq!(received_a, Bytes::from_static(b"a-to-b"));

    let (ack_tx_b, ack_rx_b) = oneshot::channel();
    server_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"b-to-a"),
            ack: ack_tx_b,
        })
        .await
        .expect("send failed");
    ack_rx_b
        .await
        .expect("ack failed")
        .expect("reverse send failed");

    let received_b = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
        .await
        .expect("client recv timeout")
        .expect("client recv closed");
    assert_eq!(received_b, Bytes::from_static(b"b-to-a"));
}

#[tokio::test]
async fn locally_opened_stream_can_receive_reverse_data() {
    let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
        return;
    };

    let (client_send_tx, client_send_rx) = mpsc::channel(8);
    let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
    let (server_send_tx, server_send_rx) = mpsc::channel(8);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

    let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
    let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

    let (ack_tx_a, ack_rx_a) = oneshot::channel();
    client_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"hello"),
            ack: ack_tx_a,
        })
        .await
        .expect("send failed");
    ack_rx_a
        .await
        .expect("ack failed")
        .expect("send stream failed");

    let received_a = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
        .await
        .expect("server recv timeout")
        .expect("server recv closed");
    assert_eq!(received_a, Bytes::from_static(b"hello"));

    let (ack_tx_b, ack_rx_b) = oneshot::channel();
    server_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"world"),
            ack: ack_tx_b,
        })
        .await
        .expect("send failed");
    ack_rx_b
        .await
        .expect("ack failed")
        .expect("reverse send failed");

    let received_b = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
        .await
        .expect("client recv timeout")
        .expect("client recv closed");
    assert_eq!(received_b, Bytes::from_static(b"world"));
}

#[tokio::test]
async fn accepted_stream_send_half_enters_pool() {
    let Some((client_link, server_link)) = localhost_pair_or_skip().await else {
        return;
    };

    let (client_send_tx, client_send_rx) = mpsc::channel(8);
    let (client_recv_tx, mut client_recv_rx) = mpsc::channel(8);
    let (server_send_tx, server_send_rx) = mpsc::channel(8);
    let (server_recv_tx, mut server_recv_rx) = mpsc::channel(8);

    let _ = client_link.spawn_with_pool_size(client_send_rx, client_recv_tx, 1, 1);
    let _ = server_link.spawn_with_pool_size(server_send_rx, server_recv_tx, 1, 1);

    let (ack_tx_a, ack_rx_a) = oneshot::channel();
    client_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"seed-stream"),
            ack: ack_tx_a,
        })
        .await
        .expect("send failed");
    ack_rx_a
        .await
        .expect("ack failed")
        .expect("send stream failed");

    let _ = tokio::time::timeout(Duration::from_secs(2), server_recv_rx.recv())
        .await
        .expect("server recv timeout")
        .expect("server recv closed");

    let (ack_tx_b, ack_rx_b) = oneshot::channel();
    server_send_tx
        .send(OutboundPacket {
            payload: Bytes::from_static(b"reuse-accepted-send"),
            ack: ack_tx_b,
        })
        .await
        .expect("send failed");
    ack_rx_b
        .await
        .expect("ack failed")
        .expect("reverse send failed");

    let received = tokio::time::timeout(Duration::from_secs(2), client_recv_rx.recv())
        .await
        .expect("client recv timeout")
        .expect("client recv closed");
    assert_eq!(received, Bytes::from_static(b"reuse-accepted-send"));
}
