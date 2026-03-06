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
