use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use mesh::crypto::KeyPair;
use mesh::transport::{PacketIO, QuicEndpoint};

async fn connect_pair(
    endpoint1: &QuicEndpoint,
    endpoint2: &QuicEndpoint,
) -> (quinn::Connection, quinn::Connection) {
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

    (conn1.expect("connect failed"), conn2)
}

#[tokio::test]
async fn test_quic_endpoint_bind() {
    let keypair = KeyPair::generate();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let result = QuicEndpoint::bind(addr, keypair, vec![]);
    assert!(result.is_ok());

    let endpoint = result.unwrap();
    let local_addr = endpoint.local_addr();
    assert!(local_addr.is_ok());
    assert_ne!(local_addr.unwrap().port(), 0);
}

#[tokio::test]
async fn test_quic_endpoint_bind_ipv6() {
    let keypair = KeyPair::generate();
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

    let endpoint = QuicEndpoint::bind(addr, keypair, vec![]).unwrap();
    let local_addr = endpoint.local_addr().unwrap();

    assert!(local_addr.ip().is_ipv6());
    assert_ne!(local_addr.port(), 0);
}

#[tokio::test]
async fn test_quic_connect_self() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    endpoint1.add_peer_key(pub2);

    let _ = connect_pair(&endpoint1, &endpoint2).await;
}

#[tokio::test]
async fn test_quic_connect_self_ipv6() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    endpoint1.add_peer_key(pub2);

    let _ = connect_pair(&endpoint1, &endpoint2).await;
}

#[cfg(not(target_os = "windows"))]
#[tokio::test]
async fn test_quic_dual_stack_accepts_ipv4_client() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let endpoint1 = QuicEndpoint::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        keypair1,
        vec![pub2],
    )
    .unwrap();
    let endpoint2 = QuicEndpoint::bind(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        keypair2,
        vec![pub1],
    )
    .unwrap();

    endpoint1.add_peer_key(pub2);

    let server_addr = endpoint2.local_addr().unwrap();
    let mapped_server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server_addr.port());

    let connect_future = async {
        tokio::time::timeout(
            Duration::from_secs(5),
            endpoint1.connect(mapped_server_addr),
        )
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
    let _conn2 = conn2_result.expect("accept failed");
    let _conn1 = conn1.expect("connect failed");
}

#[tokio::test]
async fn test_send_small_datagram() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let small_data = Bytes::from(vec![0u8; 100]);
    packet_io1
        .send(small_data.clone())
        .await
        .expect("send failed");

    let mut recv_stream = pin!(packet_io2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data");

    assert_eq!(received.expect("receive error").len(), 100);
}

#[tokio::test]
async fn test_send_large_stream() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let large_data = Bytes::from(vec![0u8; 2000]);
    packet_io1
        .send(large_data.clone())
        .await
        .expect("send failed");

    let mut recv_stream = pin!(packet_io2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data");

    assert_eq!(received.expect("receive error").len(), 2000);
}

#[tokio::test]
async fn test_threshold_999() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let data = Bytes::from(vec![0u8; 999]);
    packet_io1.send(data.clone()).await.expect("send failed");

    let mut recv_stream = pin!(packet_io2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data");

    assert_eq!(received.expect("receive error").len(), 999);
}

#[tokio::test]
async fn test_threshold_1000() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let data = Bytes::from(vec![0u8; 1000]);
    packet_io1.send(data.clone()).await.expect("send failed");

    let mut recv_stream = pin!(packet_io2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data");

    assert_eq!(received.expect("receive error").len(), 1000);
}

#[tokio::test]
async fn test_quic_reject_unknown_peer() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let unknown_keypair = KeyPair::generate();

    let pub1 = keypair1.public;
    let unknown_pub = unknown_keypair.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![unknown_pub]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    let server_addr = endpoint2.local_addr().unwrap();

    let connect_result =
        tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr)).await;

    assert!(connect_result.is_err() || connect_result.unwrap().is_err());
}

#[tokio::test]
async fn test_recv_both_types() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let small_data = Bytes::from(vec![1u8; 100]);
    let large_data = Bytes::from(vec![2u8; 2000]);

    packet_io1
        .send(small_data.clone())
        .await
        .expect("send small failed");
    packet_io1
        .send(large_data.clone())
        .await
        .expect("send large failed");

    let mut recv_stream = pin!(packet_io2.recv());

    let first = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    let second = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    let sizes = [first.len(), second.len()];
    assert!(sizes.contains(&100));
    assert!(sizes.contains(&2000));
}

#[tokio::test]
async fn test_stream_reliable() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let mut expected_data = vec![0u8; 5000];
    for (i, byte) in expected_data.iter_mut().enumerate() {
        *byte = (i % 256) as u8;
    }
    let data = Bytes::from(expected_data.clone());

    packet_io1.send(data).await.expect("send failed");

    let mut recv_stream = pin!(packet_io2.recv());
    let received = tokio::time::timeout(Duration::from_secs(2), recv_stream.next())
        .await
        .expect("receive timeout")
        .expect("no data")
        .expect("receive error");

    assert_eq!(received.as_ref(), expected_data.as_slice());
}

#[tokio::test]
async fn test_concurrent_mixed() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let send_task = async {
        for i in 0..10 {
            let size = if i % 2 == 0 { 100 } else { 2000 };
            let data = Bytes::from(vec![i as u8; size]);
            packet_io1.send(data).await.expect("send failed");
        }
    };

    let recv_task = async {
        let mut recv_stream = pin!(packet_io2.recv());
        let mut small_count = 0;
        let mut large_count = 0;
        while small_count + large_count < 10 {
            let result = tokio::time::timeout(Duration::from_secs(3), recv_stream.next())
                .await
                .expect("receive timeout")
                .expect("no data")
                .expect("receive error");
            if result.len() == 100 {
                small_count += 1;
            } else if result.len() == 2000 {
                large_count += 1;
            } else {
                panic!("unexpected size: {}", result.len());
            }
        }
        assert_eq!(small_count, 5);
        assert_eq!(large_count, 5);
    };

    tokio::join!(send_task, recv_task);
}

#[tokio::test]
async fn test_concurrent_large_stream_sends() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    let (conn1, conn2) = connect_pair(&endpoint1, &endpoint2).await;
    let packet_io1 = PacketIO::new(conn1);
    let packet_io2 = PacketIO::new(conn2);

    let sender1 = packet_io1.clone();
    let sender2 = packet_io1.clone();
    let sender3 = packet_io1.clone();

    let send_task1 = tokio::spawn(async move {
        for i in 0..4u8 {
            sender1
                .send(Bytes::from(vec![i; 2_000]))
                .await
                .expect("send task 1 failed");
        }
    });

    let send_task2 = tokio::spawn(async move {
        for i in 4..8u8 {
            sender2
                .send(Bytes::from(vec![i; 2_000]))
                .await
                .expect("send task 2 failed");
        }
    });

    let send_task3 = tokio::spawn(async move {
        for i in 8..12u8 {
            sender3
                .send(Bytes::from(vec![i; 2_000]))
                .await
                .expect("send task 3 failed");
        }
    });

    let recv_task = tokio::spawn(async move {
        let mut recv_stream = pin!(packet_io2.recv());
        let mut received_markers = Vec::new();

        while received_markers.len() < 12 {
            let packet = tokio::time::timeout(Duration::from_secs(3), recv_stream.next())
                .await
                .expect("receive timeout")
                .expect("no data")
                .expect("receive error");

            assert_eq!(packet.len(), 2_000);
            received_markers.push(packet[0]);
        }

        received_markers.sort_unstable();
        assert_eq!(received_markers, (0..12u8).collect::<Vec<_>>());
    });

    send_task1.await.expect("send task 1 join failed");
    send_task2.await.expect("send task 2 join failed");
    send_task3.await.expect("send task 3 join failed");
    recv_task.await.expect("recv task join failed");
}
