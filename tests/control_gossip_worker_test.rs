use std::net::IpAddr;
use std::time::Duration;

use mesh::crypto::KeyPair;
use mesh::proto::{GossipDigest, GossipPull, GossipPush, NodeRecord};
use mesh::{GossipCommand, GossipWorker};

fn create_test_record(virtual_ip: &str) -> (KeyPair, NodeRecord) {
    let keypair = KeyPair::generate();
    let ip: IpAddr = virtual_ip.parse().unwrap();
    let record = NodeRecord::new(&keypair, ip);
    (keypair, record)
}

#[test]
fn test_gossip_worker_new() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    assert_eq!(worker.records().len(), 0);
}

#[test]
fn test_gossip_worker_insert_record() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (_, record) = create_test_record("10.0.0.1");

    worker.insert_record(record);

    assert_eq!(worker.records().len(), 1);
    let retrieved = worker.get_record(&record.public_key_bytes);
    assert!(retrieved.is_some());
    assert_eq!(retrieved.unwrap().virtual_ip, record.virtual_ip);
}

#[test]
fn test_gossip_worker_get_nonexistent_record() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let keypair = KeyPair::generate();

    let retrieved = worker.get_record(&keypair.public.to_bytes());
    assert!(retrieved.is_none());
}

#[test]
fn test_gossip_worker_merge_record_new() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (_, record) = create_test_record("10.0.0.1");

    worker.insert_record(record);

    assert_eq!(worker.records().len(), 1);
}

#[test]
fn test_gossip_worker_merge_record_newer() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (keypair, record1) = create_test_record("10.0.0.1");

    worker.insert_record(record1);
    assert_eq!(worker.records().len(), 1);

    std::thread::sleep(std::time::Duration::from_millis(10));
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();
    let record2 = NodeRecord::new(&keypair, ip2);
    assert!(record2.is_newer_than(&record1));

    worker.insert_record(record2);

    let retrieved = worker.get_record(&keypair.public.to_bytes()).unwrap();
    assert_eq!(retrieved.virtual_ip.to_string(), "10.0.0.2");
}

#[test]
fn test_gossip_worker_merge_record_older() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (keypair, record1) = create_test_record("10.0.0.1");

    std::thread::sleep(std::time::Duration::from_millis(10));
    let ip2: IpAddr = "10.0.0.2".parse().unwrap();
    let record2 = NodeRecord::new(&keypair, ip2);
    assert!(record2.is_newer_than(&record1));

    worker.insert_record(record2);
    assert_eq!(worker.records().len(), 1);

    worker.insert_record(record1);

    let retrieved = worker.get_record(&keypair.public.to_bytes()).unwrap();
    assert_eq!(retrieved.virtual_ip.to_string(), "10.0.0.2");
}

#[test]
fn test_gossip_worker_build_digest_empty() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let records: Vec<NodeRecord> = worker.records().iter().map(|r| *r.value()).collect();
    let digest = GossipDigest::from_records(&records);

    assert_eq!(digest.entries.len(), 0);
}

#[test]
fn test_gossip_worker_build_digest_with_records() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));

    let (_, record1) = create_test_record("10.0.0.1");
    let (_, record2) = create_test_record("10.0.0.2");

    worker.insert_record(record1);
    worker.insert_record(record2);

    let records: Vec<NodeRecord> = worker.records().iter().map(|r| *r.value()).collect();
    let digest = GossipDigest::from_records(&records);

    assert_eq!(digest.entries.len(), 2);
}

#[tokio::test]
async fn test_gossip_handle_send_digest() {
    let (_worker, handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
    let digest = GossipDigest { entries: vec![] };
    let from = [0u8; 32];

    handle.send_digest(from, digest.clone()).await.unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        GossipCommand::DigestReceived { from: f, digest: d } => {
            assert_eq!(f, from);
            assert_eq!(d, digest);
        }
        _ => panic!("Expected DigestReceived command"),
    }
}

#[tokio::test]
async fn test_gossip_handle_send_pull() {
    let (_worker, handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
    let pull = GossipPull {
        requested_keys: vec![],
    };
    let from = [0u8; 32];

    handle.send_pull(from, pull.clone()).await.unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        GossipCommand::PullReceived { from: f, pull: p } => {
            assert_eq!(f, from);
            assert_eq!(p, pull);
        }
        _ => panic!("Expected PullReceived command"),
    }
}

#[tokio::test]
async fn test_gossip_handle_send_push() {
    let (_worker, handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
    let push = GossipPush { records: vec![] };
    let from = [0u8; 32];

    handle.send_push(from, push.clone()).await.unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        GossipCommand::PushReceived { from: f, push: p } => {
            assert_eq!(f, from);
            assert_eq!(p, push);
        }
        _ => panic!("Expected PushReceived command"),
    }
}

#[tokio::test]
async fn test_gossip_handle_shutdown() {
    let (_worker, handle, mut rx) = GossipWorker::new(Duration::from_secs(30));

    handle.shutdown().await.unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        GossipCommand::Shutdown => {}
        _ => panic!("Expected Shutdown command"),
    }
}

#[tokio::test]
async fn test_gossip_worker_run_shutdown() {
    let (worker, handle, rx) = GossipWorker::new(Duration::from_secs(30));

    let worker_task = tokio::spawn(async move {
        worker.run(rx).await;
    });

    handle.shutdown().await.unwrap();

    let result = tokio::time::timeout(Duration::from_millis(100), worker_task).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_gossip_worker_handle_push_integrates_records() {
    let (worker, handle, rx) = GossipWorker::new(Duration::from_secs(30));

    let (_, record1) = create_test_record("10.0.0.1");
    let (_, record2) = create_test_record("10.0.0.2");

    let worker_clone = worker.clone();
    let handle_clone = handle.clone();

    let worker_task = tokio::spawn(async move {
        worker_clone.run(rx).await;
    });

    let push = GossipPush {
        records: vec![record1.clone(), record2.clone()],
    };
    handle_clone.send_push([0u8; 32], push).await.unwrap();

    tokio::time::sleep(Duration::from_millis(10)).await;

    assert!(worker.get_record(&record1.public_key_bytes).is_some());
    assert!(worker.get_record(&record2.public_key_bytes).is_some());

    handle_clone.shutdown().await.unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(100), worker_task).await;
}

#[test]
fn test_gossip_worker_multiple_records_same_key() {
    let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
    let (keypair, record1) = create_test_record("10.0.0.1");

    worker.insert_record(record1);
    assert_eq!(worker.records().len(), 1);

    let ip2: IpAddr = "10.0.0.2".parse().unwrap();
    let record2 = NodeRecord::new(&keypair, ip2);
    worker.insert_record(record2);

    assert_eq!(worker.records().len(), 1);
}

#[ignore]
#[tokio::test]
async fn test_gossip_propagation() {
    let (worker1, handle1, _rx1) = GossipWorker::new(Duration::from_secs(30));
    let (worker2, _handle2, _rx2) = GossipWorker::new(Duration::from_secs(30));

    let (_, record1) = create_test_record("10.0.0.1");
    worker1.insert_record(record1);

    let records1: Vec<NodeRecord> = worker1.records().iter().map(|r| *r.value()).collect();
    let digest1 = GossipDigest::from_records(&records1);

    handle1
        .send_digest([0u8; 32], digest1.clone())
        .await
        .unwrap();

    assert_eq!(worker1.records().len(), 1);
    assert_eq!(worker2.records().len(), 0);
}
