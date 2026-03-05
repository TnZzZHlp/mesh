use bytes::Bytes;
use mesh::KeyPair;
use mesh::proto::{
    DataMessage, GossipDigest, GossipPull, GossipPush, HandshakeMessage, MessageType, NodeRecord,
    WireMessage, decode_message, encode_message,
};
use std::net::IpAddr;

#[test]
fn test_encode_decode_data_message() {
    let src_ip: IpAddr = "10.0.0.1".parse().unwrap();
    let dst_ip: IpAddr = "10.0.0.2".parse().unwrap();
    let payload = Bytes::from(&b"hello world"[..]);

    let msg = WireMessage::Data(DataMessage {
        src_ip,
        dst_ip,
        payload: payload.clone(),
    });

    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();

    match decoded {
        WireMessage::Data(data) => {
            assert_eq!(data.src_ip, src_ip);
            assert_eq!(data.dst_ip, dst_ip);
            assert_eq!(data.payload, payload);
        }
        _ => panic!("expected Data message"),
    }
}

#[test]
fn test_encode_decode_handshake_message() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let node_record = NodeRecord::new(&keypair, ip);

    let msg = WireMessage::Handshake(HandshakeMessage {
        node_record: node_record.clone(),
        supported_versions: vec![1, 2, 3],
    });

    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();

    match decoded {
        WireMessage::Handshake(handshake) => {
            assert_eq!(
                handshake.node_record.public_key_bytes,
                node_record.public_key_bytes
            );
            assert_eq!(handshake.node_record.virtual_ip, node_record.virtual_ip);
            assert_eq!(handshake.supported_versions, vec![1, 2, 3]);
        }
        _ => panic!("expected Handshake message"),
    }
}

#[test]
fn test_encode_decode_gossip_messages() {
    let msg = WireMessage::GossipDigest(GossipDigest { entries: vec![] });
    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();
    assert!(matches!(decoded, WireMessage::GossipDigest(_)));

    let msg = WireMessage::GossipPull(GossipPull {
        requested_keys: vec![],
    });
    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();
    assert!(matches!(decoded, WireMessage::GossipPull(_)));

    let msg = WireMessage::GossipPush(GossipPush { records: vec![] });
    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();
    assert!(matches!(decoded, WireMessage::GossipPush(_)));
}

#[test]
fn test_message_type_discrimination() {
    let data_msg = WireMessage::Data(DataMessage {
        src_ip: "10.0.0.1".parse().unwrap(),
        dst_ip: "10.0.0.2".parse().unwrap(),
        payload: Bytes::from(&b"test"[..]),
    });
    let encoded = encode_message(&data_msg).unwrap();
    assert_eq!(encoded[0], MessageType::Data as u8);

    let handshake_msg = WireMessage::Handshake(HandshakeMessage {
        node_record: NodeRecord::new(&KeyPair::generate(), "10.0.0.1".parse().unwrap()),
        supported_versions: vec![1],
    });
    let encoded = encode_message(&handshake_msg).unwrap();
    assert_eq!(encoded[0], MessageType::Handshake as u8);

    let heartbeat_msg = WireMessage::Heartbeat;
    let encoded = encode_message(&heartbeat_msg).unwrap();
    assert_eq!(encoded[0], MessageType::Heartbeat as u8);
}

#[test]
fn test_decode_invalid_message() {
    let result = decode_message(&[]);
    assert!(result.is_err());

    let result = decode_message(&[0xFF]);
    assert!(result.is_err());
}

#[test]
fn test_decode_truncated_message() {
    let data_msg = WireMessage::Data(DataMessage {
        src_ip: "10.0.0.1".parse().unwrap(),
        dst_ip: "10.0.0.2".parse().unwrap(),
        payload: Bytes::from(&b"test"[..]),
    });
    let encoded = encode_message(&data_msg).unwrap();

    let truncated = &encoded[..encoded.len() / 2];
    let result = decode_message(truncated);
    assert!(result.is_err());
}
