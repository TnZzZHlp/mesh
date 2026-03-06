use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;
use mesh::transport::{InboundPacket, OutboundPacket, create_channels};

#[tokio::test]
async fn test_channel_send_recv() {
    let (outbound, _inbound, mut outbound_recv, inbound_send) = create_channels(10);

    let packet = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        data: Bytes::from("hello"),
    };

    outbound.send(packet).await.unwrap();

    let received = outbound_recv.recv().await.unwrap();
    assert_eq!(received.dst_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
    assert_eq!(received.data, Bytes::from("hello"));

    let inbound_packet = InboundPacket {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        data: Bytes::from("response"),
    };
    inbound_send.send(inbound_packet).await.unwrap();
}

#[tokio::test]
async fn test_channel_capacity() {
    let (outbound, _inbound, mut outbound_recv, _inbound_send) = create_channels(2);

    assert_eq!(outbound.capacity(), 2);

    let packet1 = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        data: Bytes::from("packet1"),
    };
    let packet2 = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
        data: Bytes::from("packet2"),
    };

    outbound.try_send(packet1).unwrap();
    outbound.try_send(packet2).unwrap();

    let packet3 = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 3)),
        data: Bytes::from("packet3"),
    };
    assert!(outbound.try_send(packet3).is_err());

    outbound_recv.recv().await.unwrap();
}

#[tokio::test]
async fn test_channel_backpressure() {
    let (outbound, _inbound, mut outbound_recv, _inbound_send) = create_channels(1);

    let packet1 = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        data: Bytes::from("packet1"),
    };
    outbound.send(packet1).await.unwrap();

    let packet2 = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
        data: Bytes::from("packet2"),
    };

    let send_result =
        tokio::time::timeout(std::time::Duration::from_millis(50), outbound.send(packet2)).await;
    assert!(send_result.is_err());

    let received = outbound_recv.recv().await.unwrap();
    assert_eq!(received.data, Bytes::from("packet1"));
}

#[tokio::test]
async fn test_channel_closed() {
    let (outbound, _inbound, outbound_recv, _inbound_send) = create_channels(10);

    assert!(!outbound.is_closed());

    drop(outbound_recv);

    assert!(outbound.is_closed());

    let packet = OutboundPacket {
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        data: Bytes::from("hello"),
    };
    assert!(outbound.send(packet).await.is_err());
}

#[tokio::test]
async fn test_channel_multiple_packets() {
    let (outbound, _inbound, mut outbound_recv, _inbound_send) = create_channels(5);

    for i in 0..5u8 {
        let packet = OutboundPacket {
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, i)),
            data: Bytes::from(format!("packet{}", i)),
        };
        outbound.send(packet).await.unwrap();
    }

    for i in 0..5u8 {
        let received = outbound_recv.recv().await.unwrap();
        assert_eq!(received.dst_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, i)));
        assert_eq!(received.data, Bytes::from(format!("packet{}", i)));
    }
}
