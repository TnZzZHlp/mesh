use std::collections::HashSet;
use std::sync::Arc;

use crate::control::peer_manager::{GossipApplyStats, PeerManager};
use crate::proto::gossip::{GossipPull, GossipPush, GossipSync, compute_pull};
use crate::proto::node_record::NodeId;
use crate::proto::wire::{GossipPullWire, GossipPushWire, GossipSyncWire, WireMessage};

#[derive(Debug, Clone)]
pub struct GossipConfig {
    pub fanout: usize,
    pub max_push_records: usize,
}

impl Default for GossipConfig {
    fn default() -> Self {
        Self {
            fanout: 2,
            max_push_records: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GossipWorker {
    peers: Arc<PeerManager>,
    config: GossipConfig,
}

impl GossipWorker {
    pub fn new(peers: Arc<PeerManager>, config: GossipConfig) -> Self {
        Self { peers, config }
    }

    pub fn build_sync(&self) -> GossipSync {
        let digests = self.peers.snapshot_digests();
        GossipSync {
            digests,
            push_hint: self.config.max_push_records as u16,
        }
    }

    pub fn handle_sync(&self, remote_sync: &GossipSync) -> GossipPull {
        let local = self.peers.snapshot_digests();
        compute_pull(&remote_sync.digests, &local)
    }

    pub fn build_push_from_pull(&self, pull: &GossipPull) -> GossipPush {
        let want: HashSet<NodeId> = pull.want.iter().copied().collect();
        let records = self
            .peers
            .snapshot_records()
            .into_iter()
            .filter(|record| want.contains(&record.node_id))
            .take(self.config.max_push_records)
            .collect();

        GossipPush { records }
    }

    pub fn apply_push(&self, push: GossipPush, now_ms: u64) -> GossipApplyStats {
        self.peers.apply_gossip_push(push, now_ms)
    }

    pub fn handle_gossip_message(&self, msg: &WireMessage, now_ms: u64) -> Option<WireMessage> {
        match msg {
            WireMessage::GossipSync(wire_sync) => {
                let sync = GossipSync::from(wire_sync.clone());
                let pull = self.handle_sync(&sync);
                if pull.want.is_empty() {
                    None
                } else {
                    Some(WireMessage::GossipPull(GossipPullWire::from(pull)))
                }
            }
            WireMessage::GossipPull(wire_pull) => {
                let pull = GossipPull::from(wire_pull.clone());
                let push = self.build_push_from_pull(&pull);
                if push.records.is_empty() {
                    None
                } else {
                    Some(WireMessage::GossipPush(GossipPushWire::from(push)))
                }
            }
            WireMessage::GossipPush(wire_push) => {
                let push = GossipPush::from(wire_push.clone());
                self.apply_push(push, now_ms);
                None
            }
            _ => None,
        }
    }

    pub fn fanout(&self) -> usize {
        self.config.fanout
    }
}

pub async fn gossip_sync_loop(
    worker: GossipWorker,
    interval: std::time::Duration,
    tx: tokio::sync::broadcast::Sender<WireMessage>,
) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        let sync = worker.build_sync();
        let msg = WireMessage::GossipSync(GossipSyncWire::from(sync));
        if tx.send(msg).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::proto::node_record::{Endpoint, NatType, NodeRecord, TransportKind};

    fn record(seed: u8, vip: IpAddr, epoch: u64, ts_ms: u64) -> NodeRecord {
        let mut record = NodeRecord::new(
            vip,
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 1000)),
                transport: TransportKind::Quic,
                nat: NatType::Unknown,
            }],
            epoch,
            ts_ms,
            0,
        );
        record.sign(&SigningKey::from_bytes(&[seed; 32])).unwrap();
        record
    }

    #[test]
    fn gossip_pull_requests_unknown_records() {
        let local = Arc::new(PeerManager::new());
        local.upsert_record(record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 1, 1), 1);
        let worker = GossipWorker::new(local, GossipConfig::default());

        let mut remote_sync = worker.build_sync();
        remote_sync
            .digests
            .push(record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1).digest());
        let pull = worker.handle_sync(&remote_sync);
        assert_eq!(pull.want.len(), 1);
    }

    #[test]
    fn gossip_push_applies_remote_record() {
        let local = Arc::new(PeerManager::new());
        let worker = GossipWorker::new(local.clone(), GossipConfig::default());
        let push = GossipPush {
            records: vec![record(3, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 1, 1)],
        };
        let stats = worker.apply_push(push, 1);
        assert_eq!(stats.inserted, 1);
        assert!(
            local
                .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)))
                .is_some()
        );
    }

    #[test]
    fn handle_gossip_message_sync_returns_pull() {
        let local = Arc::new(PeerManager::new());
        let worker = GossipWorker::new(local, GossipConfig::default());

        let mut remote_sync = worker.build_sync();
        remote_sync
            .digests
            .push(record(4, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 1, 1).digest());

        let msg = WireMessage::GossipSync(GossipSyncWire::from(remote_sync));
        let reply = worker.handle_gossip_message(&msg, 1);

        assert!(matches!(reply, Some(WireMessage::GossipPull(_))));
    }

    #[tokio::test]
    async fn gossip_sync_loop_broadcasts() {
        let local = Arc::new(PeerManager::new());
        let worker = GossipWorker::new(local, GossipConfig::default());
        let (tx, mut rx) = tokio::sync::broadcast::channel(1);

        let handle = tokio::spawn(gossip_sync_loop(
            worker,
            std::time::Duration::from_millis(10),
            tx,
        ));

        let msg = rx.recv().await.unwrap();
        assert!(matches!(msg, WireMessage::GossipSync(_)));

        handle.abort();
    }
}
