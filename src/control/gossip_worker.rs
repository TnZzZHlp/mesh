use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::mpsc;
use tokio::time::interval;

use crate::proto::{GossipDigest, GossipPull, GossipPush, NodeRecord, diff_digests};

#[derive(Clone)]
pub struct GossipWorker {
    records: Arc<DashMap<[u8; 32], NodeRecord>>,
    gossip_interval: Duration,
    command_tx: mpsc::Sender<GossipCommand>,
}

pub enum GossipCommand {
    DigestReceived {
        from: [u8; 32],
        digest: GossipDigest,
    },
    PullReceived {
        from: [u8; 32],
        pull: GossipPull,
    },
    PushReceived {
        from: [u8; 32],
        push: GossipPush,
    },
    BroadcastDigest,
    Shutdown,
}

#[derive(Clone)]
pub struct GossipHandle {
    command_tx: mpsc::Sender<GossipCommand>,
}

impl GossipWorker {
    pub fn new(gossip_interval: Duration) -> (Self, GossipHandle, mpsc::Receiver<GossipCommand>) {
        let records = Arc::new(DashMap::new());
        let (command_tx, command_rx) = mpsc::channel(256);

        let worker = Self {
            records,
            gossip_interval,
            command_tx: command_tx.clone(),
        };

        let handle = GossipHandle { command_tx };

        (worker, handle, command_rx)
    }

    pub fn records(&self) -> &DashMap<[u8; 32], NodeRecord> {
        &self.records
    }

    pub fn get_record(&self, public_key_bytes: &[u8; 32]) -> Option<NodeRecord> {
        self.records.get(public_key_bytes).map(|r| *r.value())
    }

    pub fn insert_record(&self, record: NodeRecord) {
        self.merge_record(record);
    }

    pub async fn run(self, mut command_rx: mpsc::Receiver<GossipCommand>) {
        let mut ticker = interval(self.gossip_interval);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _ = self.command_tx.send(GossipCommand::BroadcastDigest).await;
                }
                Some(cmd) = command_rx.recv() => {
                    match cmd {
                        GossipCommand::Shutdown => break,
                        GossipCommand::DigestReceived { from, digest } => {
                            self.handle_digest(from, digest);
                        }
                        GossipCommand::PullReceived { from, pull } => {
                            self.handle_pull(from, pull);
                        }
                        GossipCommand::PushReceived { from, push } => {
                            self.handle_push(from, push);
                        }
                        GossipCommand::BroadcastDigest => {
                            self.broadcast_digest();
                        }
                    }
                }
            }
        }
    }

    fn handle_digest(&self, _from: [u8; 32], digest: GossipDigest) {
        let local = self.build_digest();
        let missing = diff_digests(&local, &digest);

        if !missing.is_empty() {
            let _ = self.command_tx.try_send(GossipCommand::PullReceived {
                from: _from,
                pull: GossipPull {
                    requested_keys: missing,
                },
            });
        }
    }

    fn handle_pull(&self, _from: [u8; 32], pull: GossipPull) {
        let mut records = Vec::new();

        for key in pull.requested_keys {
            if let Some(record) = self.records.get(&key) {
                records.push(*record.value());
            }
        }

        if !records.is_empty() {
            let _ = self.command_tx.try_send(GossipCommand::PushReceived {
                from: _from,
                push: GossipPush { records },
            });
        }
    }

    fn handle_push(&self, _from: [u8; 32], push: GossipPush) {
        for record in push.records {
            self.merge_record(record);
        }
    }

    fn merge_record(&self, record: NodeRecord) {
        if !record.verify() {
            return;
        }

        self.records
            .entry(record.public_key_bytes)
            .and_modify(|existing| {
                if record.is_newer_than(existing) {
                    *existing = record;
                }
            })
            .or_insert(record);
    }

    fn build_digest(&self) -> GossipDigest {
        let records: Vec<NodeRecord> = self.records.iter().map(|r| *r.value()).collect();
        GossipDigest::from_records(&records)
    }

    fn broadcast_digest(&self) {
        let _digest = self.build_digest();
    }
}

impl GossipHandle {
    pub async fn send_digest(
        &self,
        from: [u8; 32],
        digest: GossipDigest,
    ) -> Result<(), mpsc::error::SendError<GossipCommand>> {
        self.command_tx
            .send(GossipCommand::DigestReceived { from, digest })
            .await
    }

    pub async fn send_pull(
        &self,
        from: [u8; 32],
        pull: GossipPull,
    ) -> Result<(), mpsc::error::SendError<GossipCommand>> {
        self.command_tx
            .send(GossipCommand::PullReceived { from, pull })
            .await
    }

    pub async fn send_push(
        &self,
        from: [u8; 32],
        push: GossipPush,
    ) -> Result<(), mpsc::error::SendError<GossipCommand>> {
        self.command_tx
            .send(GossipCommand::PushReceived { from, push })
            .await
    }

    pub async fn shutdown(&self) -> Result<(), mpsc::error::SendError<GossipCommand>> {
        self.command_tx.send(GossipCommand::Shutdown).await
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use tokio::sync::mpsc::error::TryRecvError;

    use super::*;
    use crate::crypto::KeyPair;

    fn create_test_record(virtual_ip: &str) -> (KeyPair, NodeRecord) {
        let keypair = KeyPair::generate();
        let ip: IpAddr = virtual_ip.parse().unwrap();
        let record = NodeRecord::new(&keypair, ip);
        (keypair, record)
    }

    #[test]
    fn test_merge_record_rejects_invalid_signature() {
        let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
        let (_, mut record) = create_test_record("10.0.0.1");

        record.signature_bytes[0] ^= 0xFF;
        worker.merge_record(record);

        assert!(worker.records().is_empty());
    }

    #[test]
    fn test_handle_digest_enqueues_pull_for_missing_local_records() {
        let (worker, _handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
        let (_, record) = create_test_record("10.0.0.1");
        worker.insert_record(record);

        let remote_digest = GossipDigest { entries: vec![] };
        worker.handle_digest([9u8; 32], remote_digest);

        match rx.try_recv() {
            Ok(GossipCommand::PullReceived { from, pull }) => {
                assert_eq!(from, [9u8; 32]);
                assert_eq!(pull.requested_keys, vec![record.public_key_bytes]);
            }
            Ok(_) => panic!("expected PullReceived command"),
            Err(err) => panic!("expected queued pull request, got {err:?}"),
        }
    }

    #[test]
    fn test_handle_digest_skips_pull_when_remote_is_up_to_date() {
        let (worker, _handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
        let (_, record) = create_test_record("10.0.0.1");
        worker.insert_record(record);

        let remote_digest = GossipDigest::from_records(&[record]);
        worker.handle_digest([7u8; 32], remote_digest);

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn test_handle_pull_enqueues_push_for_requested_existing_records() {
        let (worker, _handle, mut rx) = GossipWorker::new(Duration::from_secs(30));
        let (_, record) = create_test_record("10.0.0.1");
        worker.insert_record(record);

        worker.handle_pull(
            [5u8; 32],
            GossipPull {
                requested_keys: vec![record.public_key_bytes],
            },
        );

        match rx.try_recv() {
            Ok(GossipCommand::PushReceived { from, push }) => {
                assert_eq!(from, [5u8; 32]);
                assert_eq!(push.records, vec![record]);
            }
            Ok(_) => panic!("expected PushReceived command"),
            Err(err) => panic!("expected queued push response, got {err:?}"),
        }
    }

    #[test]
    fn test_handle_pull_skips_push_when_no_requested_records_exist() {
        let (worker, _handle, mut rx) = GossipWorker::new(Duration::from_secs(30));

        worker.handle_pull(
            [4u8; 32],
            GossipPull {
                requested_keys: vec![[1u8; 32]],
            },
        );

        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }

    #[test]
    fn test_handle_push_merges_only_valid_records() {
        let (worker, _handle, _rx) = GossipWorker::new(Duration::from_secs(30));
        let (_, valid_record) = create_test_record("10.0.0.1");
        let (_, mut invalid_record) = create_test_record("10.0.0.2");
        invalid_record.signature_bytes[0] ^= 0xAA;

        worker.handle_push(
            [3u8; 32],
            GossipPush {
                records: vec![valid_record, invalid_record],
            },
        );

        assert!(worker.get_record(&valid_record.public_key_bytes).is_some());
        assert!(
            worker
                .get_record(&invalid_record.public_key_bytes)
                .is_none()
        );
        assert_eq!(worker.records().len(), 1);
    }
}
