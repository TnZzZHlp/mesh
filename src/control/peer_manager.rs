use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::proto::gossip::{GossipDigest, GossipPush, records_to_digests};
use crate::proto::node_record::{Endpoint, NodeId, NodeRecord};
use crate::transport::link_state::{LinkEvent, LinkPath, LinkState, Transition};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerHealth {
    Alive,
    Suspect,
    Dead,
}

#[derive(Clone, Debug)]
pub struct PeerState {
    pub node_record: NodeRecord,
    pub observed_endpoints: Vec<SocketAddr>,
    pub path_state: LinkState,
    pub last_seen_ms: u64,
    pub health: PeerHealth,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateResult {
    Inserted,
    Updated,
    IgnoredStale,
    RejectedInvalidSignature,
}

#[derive(Clone, Debug)]
pub struct RouteDecision {
    pub node_id: NodeId,
    pub path: LinkPath,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GossipApplyStats {
    pub inserted: usize,
    pub updated: usize,
    pub ignored: usize,
    pub rejected: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub virtual_ip: String,
    pub hostname: Option<String>,
    pub endpoints: Vec<String>,
    pub health: String,
}

#[derive(Debug, Default)]
pub struct PeerManager {
    by_node: DashMap<NodeId, PeerState>,
    by_virtual_ip: DashMap<IpAddr, NodeId>,
}

impl PeerManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_record(&self, record: NodeRecord, now_ms: u64) -> UpdateResult {
        if record.verify().is_err() {
            return UpdateResult::RejectedInvalidSignature;
        }

        match self.by_node.get_mut(&record.node_id) {
            Some(mut existing) => {
                if !record.is_newer_than(&existing.node_record) {
                    return UpdateResult::IgnoredStale;
                }

                let hostname = record.hostname.as_deref().unwrap_or("-");
                let endpoints: Vec<_> = record
                    .endpoints
                    .iter()
                    .map(|e| e.addr.to_string())
                    .collect();
                info!(node_id = %record.node_id, hostname, endpoints = ?endpoints, "peer record updated");

                let old_ip = existing.node_record.virtual_ip;
                existing.node_record = record.clone();
                existing.last_seen_ms = now_ms;
                existing.health = PeerHealth::Alive;
                drop(existing);

                if old_ip != record.virtual_ip {
                    self.by_virtual_ip.remove(&old_ip);
                }
                self.by_virtual_ip.insert(record.virtual_ip, record.node_id);
                UpdateResult::Updated
            }
            None => {
                let hostname = record.hostname.as_deref().unwrap_or("-");
                let endpoints: Vec<_> = record
                    .endpoints
                    .iter()
                    .map(|e| e.addr.to_string())
                    .collect();
                info!(node_id = %record.node_id, hostname, endpoints = ?endpoints, "new peer discovered");

                let node_id = record.node_id;
                self.by_virtual_ip.insert(record.virtual_ip, node_id);
                self.by_node.insert(
                    node_id,
                    PeerState {
                        node_record: record,
                        observed_endpoints: Vec::new(),
                        path_state: LinkState::new(),
                        last_seen_ms: now_ms,
                        health: PeerHealth::Alive,
                    },
                );
                UpdateResult::Inserted
            }
        }
    }

    pub fn apply_gossip_push(&self, push: GossipPush, now_ms: u64) -> GossipApplyStats {
        let mut stats = GossipApplyStats::default();
        for record in push.records {
            match self.upsert_record(record, now_ms) {
                UpdateResult::Inserted => stats.inserted += 1,
                UpdateResult::Updated => stats.updated += 1,
                UpdateResult::IgnoredStale => stats.ignored += 1,
                UpdateResult::RejectedInvalidSignature => stats.rejected += 1,
            }
        }
        stats
    }

    pub fn resolve_dst(&self, virtual_ip: IpAddr) -> Option<RouteDecision> {
        let node_id = *self.by_virtual_ip.get(&virtual_ip)?;
        let state = self.by_node.get(&node_id)?;
        Some(RouteDecision {
            node_id,
            path: state.path_state.active_path(),
            endpoints: state.node_record.endpoints.clone(),
        })
    }

    pub fn report_link_event(
        &self,
        node_id: NodeId,
        event: LinkEvent,
        now_ms: u64,
    ) -> Option<Transition> {
        let mut state = self.by_node.get_mut(&node_id)?;
        state.path_state.apply(event, now_ms)
    }

    pub fn snapshot_records(&self) -> Vec<NodeRecord> {
        self.by_node
            .iter()
            .map(|entry| entry.value().node_record.clone())
            .collect()
    }

    pub fn snapshot_digests(&self) -> Vec<GossipDigest> {
        let records = self.snapshot_records();
        records_to_digests(&records)
    }

    pub fn update_local_endpoints(&self, node_id: NodeId, endpoint: Endpoint) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            state.node_record.add_endpoint(endpoint);
        }
    }

    pub fn add_observed_endpoint(&self, node_id: NodeId, addr: SocketAddr) {
        if let Some(mut state) = self.by_node.get_mut(&node_id)
            && !state.observed_endpoints.contains(&addr)
        {
            state.observed_endpoints.push(addr);
        }
    }

    pub fn list_peers(&self) -> Vec<PeerInfo> {
        self.by_node
            .iter()
            .map(|entry| {
                let state = entry.value();
                PeerInfo {
                    node_id: format!("{:.16}", entry.key()),
                    virtual_ip: state.node_record.virtual_ip.to_string(),
                    hostname: state.node_record.hostname.clone(),
                    endpoints: {
                        let mut seen = HashSet::new();
                        let mut output = Vec::new();
                        for endpoint in &state.node_record.endpoints {
                            let addr = endpoint.addr.to_string();
                            if seen.insert(addr.clone()) {
                                output.push(addr);
                            }
                        }
                        for addr in &state.observed_endpoints {
                            let rendered = addr.to_string();
                            if seen.insert(rendered.clone()) {
                                output.push(rendered);
                            }
                        }

                        output
                    },
                    health: match state.health {
                        PeerHealth::Alive => "alive".to_string(),
                        PeerHealth::Suspect => "suspect".to_string(),
                        PeerHealth::Dead => "dead".to_string(),
                    },
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use ed25519_dalek::SigningKey;

    use super::*;
    use crate::proto::node_record::{NatType, TransportKind};

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn record(seed: u8, vip: IpAddr, epoch: u64, ts_ms: u64) -> NodeRecord {
        let key = signing_key(seed);
        let mut record = NodeRecord::new(
            vip,
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3000)),
                transport: TransportKind::Quic,
                nat: NatType::Unknown,
            }],
            epoch,
            ts_ms,
            0,
            None,
        );
        record.sign(&key).unwrap();
        record
    }

    #[test]
    fn insert_and_resolve() {
        let manager = PeerManager::new();
        let r = record(1, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1);
        assert_eq!(manager.upsert_record(r.clone(), 10), UpdateResult::Inserted);

        let route = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)))
            .unwrap();
        assert_eq!(route.node_id, r.node_id);
        assert_eq!(route.path, LinkPath::QuicDirect);
    }

    #[test]
    fn stale_record_is_ignored() {
        let manager = PeerManager::new();
        let old = record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 2, 20);
        let stale = record(2, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 3)), 2, 19);
        assert_eq!(manager.upsert_record(old, 10), UpdateResult::Inserted);
        assert_eq!(manager.upsert_record(stale, 11), UpdateResult::IgnoredStale);
    }

    #[test]
    fn link_event_updates_routing_path() {
        let manager = PeerManager::new();
        let r = record(3, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)), 1, 1);
        let node_id = r.node_id;
        manager.upsert_record(r, 10);

        manager.report_link_event(node_id, LinkEvent::QuicTimeout, 1);
        manager.report_link_event(node_id, LinkEvent::QuicTimeout, 2);
        manager.report_link_event(node_id, LinkEvent::QuicTimeout, 3);

        let route = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 4)))
            .unwrap();
        assert_eq!(route.path, LinkPath::QuicRelay);
    }

    #[test]
    fn resolve_ipv6_destination() {
        let manager = PeerManager::new();
        let mut r = NodeRecord::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
            vec![Endpoint {
                addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 3000, 0, 0)),
                transport: TransportKind::Quic,
                nat: NatType::Unknown,
            }],
            1,
            1,
            0,
            None,
        );
        r.sign(&signing_key(9)).unwrap();
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 1), UpdateResult::Inserted);

        let route = manager
            .resolve_dst(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)))
            .unwrap();
        assert_eq!(route.node_id, node_id);
    }

    #[test]
    fn list_peers_keeps_record_and_observed_for_same_addr() {
        let manager = PeerManager::new();
        let r = record(4, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 8)), 1, 1);
        let node_id = r.node_id;
        let same_addr = r.endpoints[0].addr;

        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);
        manager.add_observed_endpoint(node_id, same_addr);

        let peers = manager.list_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoints, vec![same_addr.to_string()]);
    }

    #[test]
    fn observed_endpoint_visible_when_record_has_none() {
        let manager = PeerManager::new();
        let key = signing_key(5);
        let mut r = NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 9)),
            vec![],
            1,
            1,
            0,
            None,
        );
        r.sign(&key).unwrap();
        let node_id = r.node_id;

        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 2, 10), 39521));
        manager.add_observed_endpoint(node_id, observed);
        manager.add_observed_endpoint(node_id, observed);

        let peers = manager.list_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoints, vec![observed.to_string()]);
    }
}
