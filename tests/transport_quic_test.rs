use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use futures_util::StreamExt;
use mesh::crypto::KeyPair;
use mesh::transport::{PacketIO, QuicEndpoint};

#[tokio::test]
async fn test_quic_endpoint_bind() {
    let keypair = KeyPair::generate();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let result = QuicEndpoint::bind(addr, keypair, vec![]);
    assert!(result.is_ok());

    let endpoint = result.unwrap();
    let local_addr = endpoint.local_addr();
    assert!(local_addr.is_ok());
}

#[tokio::test]
async fn test_quic_connect_self() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let pub1 = keypair1.public;
    let pub2 = keypair2.public;

    let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let mut endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
    let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

    endpoint1.add_peer_key(pub2);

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

    let (conn_result, _accepted) = tokio::join!(connect_future, accept_future);

    assert!(conn_result.is_ok());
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
