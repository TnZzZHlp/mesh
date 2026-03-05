use mesh::KeyPair;
use mesh::proto::{NodeRecord, deserialize, serialize};
use std::net::IpAddr;

#[test]
fn test_node_record_create() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record = NodeRecord::new(&keypair, ip);

    assert_eq!(record.public_key_bytes, keypair.public.to_bytes());
    assert_eq!(record.virtual_ip, ip);
}

#[test]
fn test_node_record_verify_valid() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record = NodeRecord::new(&keypair, ip);

    assert!(record.verify());
}

#[test]
fn test_node_record_verify_invalid() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let mut record = NodeRecord::new(&keypair1, ip);
    record.public_key_bytes = keypair2.public.to_bytes();

    assert!(!record.verify());
}

#[test]
fn test_node_record_newer_comparison() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record1 = NodeRecord::new(&keypair, ip);
    std::thread::sleep(std::time::Duration::from_millis(10));
    let record2 = NodeRecord::new(&keypair, ip);

    assert!(record2.is_newer_than(&record1));
    assert!(!record1.is_newer_than(&record2));
}

#[test]
fn test_node_record_serialize_deserialize() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record = NodeRecord::new(&keypair, ip);
    let bytes = serialize(&record);
    let deserialized = deserialize(&bytes).unwrap();

    assert_eq!(record.public_key_bytes, deserialized.public_key_bytes);
    assert_eq!(record.virtual_ip, deserialized.virtual_ip);
    assert_eq!(record.epoch, deserialized.epoch);
    assert_eq!(record.ts_ms, deserialized.ts_ms);
    assert_eq!(record.signature_bytes, deserialized.signature_bytes);
    assert!(deserialized.verify());
}

#[test]
fn test_node_record_tampered_fails_verify() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record = NodeRecord::new(&keypair, ip);
    let mut bytes = serialize(&record);

    bytes[10] ^= 0xFF;

    let deserialized = deserialize(&bytes).unwrap();
    assert!(!deserialized.verify());
}
