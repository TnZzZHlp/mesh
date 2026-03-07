use mesh::KeyPair;
use mesh::proto::{
    DigestEntry, GossipDigest, GossipPull, GossipPush, NodeRecord, WireMessage, decode_message,
    diff_digests, encode_message,
};
use std::net::IpAddr;

#[test]
fn test_gossip_digest_creation() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let ip1: IpAddr = "10.0.0.1".parse().unwrap();
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();

    let record1 = NodeRecord::new(&keypair1, ip1);
    let record2 = NodeRecord::new(&keypair2, ip2);
    let records = vec![record1, record2];

    let digest = GossipDigest::from_records(&records);

    assert_eq!(digest.entries.len(), 2);
    assert!(digest.contains(&record1.public_key_bytes));
    assert!(digest.contains(&record2.public_key_bytes));
}

#[test]
fn test_gossip_digest_from_empty_records() {
    let records: Vec<NodeRecord> = vec![];
    let digest = GossipDigest::from_records(&records);

    assert_eq!(digest.entries.len(), 0);
}

#[test]
fn test_gossip_digest_diff_empty() {
    let local = GossipDigest { entries: vec![] };
    let remote = GossipDigest { entries: vec![] };

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff.len(), 0);
}

#[test]
fn test_gossip_digest_diff_partial() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let keypair3 = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record1 = NodeRecord::new(&keypair1, ip);
    let record2 = NodeRecord::new(&keypair2, ip);
    let record3 = NodeRecord::new(&keypair3, ip);

    let local = GossipDigest::from_records(&[record1, record2]);
    let remote = GossipDigest::from_records(&[record2, record3]);

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0], record1.public_key_bytes);
}

#[test]
fn test_gossip_digest_diff_all_missing() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record1 = NodeRecord::new(&keypair1, ip);
    let record2 = NodeRecord::new(&keypair2, ip);

    let local = GossipDigest::from_records(&[record1]);
    let remote = GossipDigest::from_records(&[record2]);

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0], record1.public_key_bytes);
}

#[test]
fn test_gossip_digest_diff_none() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record = NodeRecord::new(&keypair, ip);

    let local = GossipDigest::from_records(&[record]);
    let remote = GossipDigest::from_records(&[record]);

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff.len(), 0);
}

#[test]
fn test_gossip_pull_encode_decode() {
    let keypair = KeyPair::generate();
    let public_key_bytes = keypair.public.to_bytes();

    let msg = WireMessage::GossipPull(GossipPull {
        requested_keys: vec![public_key_bytes],
    });

    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();

    match decoded {
        WireMessage::GossipPull(pull) => {
            assert_eq!(pull.requested_keys.len(), 1);
            assert_eq!(pull.requested_keys[0], public_key_bytes);
        }
        _ => panic!("expected GossipPull message"),
    }
}

#[test]
fn test_gossip_push_encode_decode() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);

    let msg = WireMessage::GossipPush(GossipPush {
        records: vec![record],
    });

    let encoded = encode_message(&msg).unwrap();
    let decoded = decode_message(&encoded).unwrap();

    match decoded {
        WireMessage::GossipPush(push) => {
            assert_eq!(push.records.len(), 1);
            assert_eq!(push.records[0].public_key_bytes, record.public_key_bytes);
        }
        _ => panic!("expected GossipPush message"),
    }
}

#[test]
fn test_gossip_digest_ordering() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let record1 = NodeRecord::new(&keypair1, ip);
    let record2 = NodeRecord::new(&keypair2, ip);

    let local1 = GossipDigest::from_records(&[record1, record2]);
    let local2 = GossipDigest::from_records(&[record2, record1]);
    let remote = GossipDigest::from_records(&[]);

    let diff1 = diff_digests(&local1, &remote);
    let diff2 = diff_digests(&local2, &remote);

    assert_eq!(diff1.len(), 2);
    assert_eq!(diff2.len(), 2);

    let mut keys1: Vec<_> = diff1.into_iter().collect();
    let mut keys2: Vec<_> = diff2.into_iter().collect();
    keys1.sort();
    keys2.sort();
    assert_eq!(keys1, keys2);
}

#[test]
fn test_digest_entry_is_newer_than() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);

    let entry1 = DigestEntry::from_record(&record);
    let mut entry2 = entry1.clone();
    entry2.epoch += 1;

    assert!(entry2.is_newer_than(&entry1));
    assert!(!entry1.is_newer_than(&entry2));
}

#[test]
fn test_digest_entry_public_key() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);

    let entry = DigestEntry::from_record(&record);
    let public_key = entry.public_key();

    assert_eq!(public_key, keypair.public);
}

#[test]
fn test_gossip_digest_contains() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);

    let digest = GossipDigest::from_records(&[record]);

    assert!(digest.contains(&record.public_key_bytes));

    let other_keypair = KeyPair::generate();
    let other_public_key = other_keypair.public.to_bytes();
    assert!(!digest.contains(&other_public_key));
}

#[test]
fn test_gossip_digest_get() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);

    let digest = GossipDigest::from_records(&[record]);

    let entry = digest.get(&record.public_key_bytes);
    assert!(entry.is_some());
    assert_eq!(entry.unwrap().public_key_bytes, record.public_key_bytes);

    let other_keypair = KeyPair::generate();
    let other_public_key = other_keypair.public.to_bytes();
    let missing_entry = digest.get(&other_public_key);
    assert!(missing_entry.is_none());
}

#[test]
fn test_diff_digests_with_newer_record() {
    let keypair = KeyPair::generate();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();

    let old_record = NodeRecord::new(&keypair, ip);
    std::thread::sleep(std::time::Duration::from_millis(10));
    let new_record = NodeRecord::new(&keypair, ip);

    let local = GossipDigest::from_records(&[new_record]);
    let remote = GossipDigest::from_records(&[old_record]);

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0], new_record.public_key_bytes);
}

#[test]
fn test_diff_digests_prefers_first_remote_duplicate_entry() {
    let public_key_bytes = KeyPair::generate().public.to_bytes();
    let local = GossipDigest {
        entries: vec![DigestEntry {
            public_key_bytes,
            epoch: 2,
            ts_ms: 0,
        }],
    };
    let remote = GossipDigest {
        entries: vec![
            DigestEntry {
                public_key_bytes,
                epoch: 1,
                ts_ms: 0,
            },
            DigestEntry {
                public_key_bytes,
                epoch: 3,
                ts_ms: 0,
            },
        ],
    };

    let diff = diff_digests(&local, &remote);

    assert_eq!(diff, vec![public_key_bytes]);
}
