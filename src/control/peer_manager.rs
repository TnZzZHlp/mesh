use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;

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
    pub observed_endpoints: Vec<ObservedAddr>,
    pub private_endpoints: Vec<ObservedAddr>,
    pub configured_endpoints: Vec<ObservedAddr>,
    pub path_state: LinkState,
    pub last_seen_ms: u64,
    pub health: PeerHealth,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedAddr {
    pub addr: SocketAddr,
    pub ts_ms: u64,
}

impl ObservedAddr {
    fn new(addr: SocketAddr, ts_ms: u64) -> Self {
        Self { addr, ts_ms }
    }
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

#[derive(Clone, Debug, Default)]
pub struct EndpointInfoSnapshot {
    pub observed_addrs: Vec<SocketAddr>,
    pub private_addrs: Vec<SocketAddr>,
    pub ts_ms: u64,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointReportRow {
    pub node_id: String,
    pub virtual_ip: String,
    pub hostname: Option<String>,
    pub observed_addrs: Vec<String>,
    pub private_addrs: Vec<String>,
    pub configured_addrs: Vec<String>,
    pub latest_ts_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointReportSnapshot {
    pub local: Option<EndpointReportRow>,
    pub learned: Vec<EndpointReportRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkStateRow {
    pub node_id: String,
    pub virtual_ip: String,
    pub hostname: Option<String>,
    pub health: String,
    pub active_path: String,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LinkStateSnapshot {
    pub rows: Vec<LinkStateRow>,
}

#[derive(Debug, Default)]
pub struct PeerManager {
    by_node: DashMap<NodeId, PeerState>,
    by_virtual_ip: DashMap<IpAddr, NodeId>,
    local_node_id: OnceLock<NodeId>,
}

impl PeerManager {
    pub fn set_local_node_id(&self, node_id: NodeId) {
        let _ = self.local_node_id.set(node_id);
    }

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
                Self::ingest_record_endpoint_addrs(&mut existing, record.ts_ms);
                Self::refresh_record_endpoint_addr_sets(&mut existing);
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
                self.by_node.insert(node_id, {
                    let mut state = PeerState {
                        node_record: record,
                        observed_endpoints: Vec::new(),
                        private_endpoints: Vec::new(),
                        configured_endpoints: Vec::new(),
                        path_state: LinkState::new(),
                        last_seen_ms: now_ms,
                        health: PeerHealth::Alive,
                    };
                    let ts_ms = state.node_record.ts_ms;
                    Self::ingest_record_endpoint_addrs(&mut state, ts_ms);
                    Self::refresh_record_endpoint_addr_sets(&mut state);
                    state
                });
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
        let mut rendered = Vec::new();
        for addr in Self::merge_endpoint_candidates(&state, u64::MAX, u64::MAX) {
            rendered.push(Endpoint::new_quic(addr));
        }

        if rendered.is_empty() {
            rendered = state.node_record.endpoints.clone();
        }

        Some(RouteDecision {
            node_id,
            path: state.path_state.active_path(),
            endpoints: rendered,
        })
    }

    pub fn resolve_dst_with_endpoint_ttl(
        &self,
        virtual_ip: IpAddr,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Option<RouteDecision> {
        let node_id = *self.by_virtual_ip.get(&virtual_ip)?;
        let state = self.by_node.get(&node_id)?;
        let mut rendered: Vec<Endpoint> =
            Self::merge_endpoint_candidates(&state, now_ms, max_age_ms)
                .into_iter()
                .map(Endpoint::new_quic)
                .collect();

        if rendered.is_empty() {
            rendered = state.node_record.endpoints.clone();
        }

        Some(RouteDecision {
            node_id,
            path: state.path_state.active_path(),
            endpoints: rendered,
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
        const LEARNED_ENDPOINT_MAX_AGE_MS: u64 = 10 * 60 * 1000;

        self.by_node
            .iter()
            .map(|entry| {
                let state = entry.value();
                let mut record = state.node_record.clone();

                if record.endpoints.is_empty() {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;

                    let candidates =
                        Self::merge_endpoint_candidates(state, now_ms, LEARNED_ENDPOINT_MAX_AGE_MS);

                    record.endpoints = candidates.into_iter().map(Endpoint::new_quic).collect();
                }

                record
            })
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

    pub fn add_configured_endpoint(&self, node_id: NodeId, addr: SocketAddr, ts_ms: u64) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            Self::upsert_timed_addr(&mut state.configured_endpoints, addr, ts_ms);
        }
    }

    pub fn add_observed_endpoint(&self, node_id: NodeId, addr: SocketAddr) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.add_observed_endpoint_at(node_id, addr, now_ms);
    }

    pub fn add_observed_endpoint_at(&self, node_id: NodeId, addr: SocketAddr, ts_ms: u64) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            Self::upsert_timed_addr(&mut state.observed_endpoints, addr, ts_ms);
            Self::refresh_record_endpoint_addr_sets(&mut state);
        }
    }

    pub fn add_private_endpoint_at(&self, node_id: NodeId, addr: SocketAddr, ts_ms: u64) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            Self::upsert_timed_addr(&mut state.private_endpoints, addr, ts_ms);
            Self::refresh_record_endpoint_addr_sets(&mut state);
        }
    }

    pub fn apply_endpoint_info(
        &self,
        node_id: NodeId,
        observed_addrs: Vec<SocketAddr>,
        private_addrs: Vec<SocketAddr>,
        ts_ms: u64,
    ) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            for addr in observed_addrs {
                Self::upsert_timed_addr(&mut state.observed_endpoints, addr, ts_ms);
            }
            for addr in private_addrs {
                Self::upsert_timed_addr(&mut state.private_endpoints, addr, ts_ms);
            }
            Self::refresh_record_endpoint_addr_sets(&mut state);
        }
    }

    pub fn connection_candidates(
        &self,
        node_id: NodeId,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Vec<SocketAddr> {
        let Some(state) = self.by_node.get(&node_id) else {
            return Vec::new();
        };
        Self::merge_endpoint_candidates(&state, now_ms, max_age_ms)
    }

    pub fn find_node_by_endpoint(&self, addr: SocketAddr) -> Option<NodeId> {
        for entry in &self.by_node {
            let node_id = *entry.key();
            let state = entry.value();
            if Self::merge_endpoint_candidates(state, u64::MAX, u64::MAX).contains(&addr) {
                return Some(node_id);
            }
        }
        None
    }

    pub fn endpoint_info(&self, node_id: NodeId) -> Option<EndpointInfoSnapshot> {
        let state = self.by_node.get(&node_id)?;
        let observed_addrs = state.observed_endpoints.iter().map(|e| e.addr).collect();
        let private_addrs = state.private_endpoints.iter().map(|e| e.addr).collect();
        let ts_ms = state
            .observed_endpoints
            .iter()
            .chain(state.private_endpoints.iter())
            .map(|e| e.ts_ms)
            .max()
            .unwrap_or(state.last_seen_ms);
        Some(EndpointInfoSnapshot {
            observed_addrs,
            private_addrs,
            ts_ms,
        })
    }

    pub fn get_hostname(&self, node_id: NodeId) -> Option<String> {
        self.by_node
            .get(&node_id)
            .and_then(|state| state.node_record.hostname.clone())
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
                            let rendered = addr.addr.to_string();
                            if seen.insert(rendered.clone()) {
                                output.push(rendered);
                            }
                        }
                        for addr in &state.private_endpoints {
                            let rendered = addr.addr.to_string();
                            if seen.insert(rendered.clone()) {
                                output.push(rendered);
                            }
                        }
                        for addr in &state.configured_endpoints {
                            let rendered = addr.addr.to_string();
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

    pub fn endpoint_report_snapshot(&self) -> EndpointReportSnapshot {
        let local_node_id = self.local_node_id.get().copied();
        let mut local = None;
        let mut learned = Vec::new();

        for entry in &self.by_node {
            let node_id = *entry.key();
            let state = entry.value();
            let row = Self::build_endpoint_report_row(node_id, state);
            if local_node_id == Some(node_id) {
                local = Some(row);
            } else {
                learned.push(row);
            }
        }

        learned.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        EndpointReportSnapshot { local, learned }
    }

    pub fn link_state_snapshot(&self) -> LinkStateSnapshot {
        let mut rows = self
            .by_node
            .iter()
            .map(|entry| {
                let node_id = *entry.key();
                let state = entry.value();
                LinkStateRow {
                    node_id: format!("{:.16}", node_id),
                    virtual_ip: state.node_record.virtual_ip.to_string(),
                    hostname: state.node_record.hostname.clone(),
                    health: match state.health {
                        PeerHealth::Alive => "alive".to_string(),
                        PeerHealth::Suspect => "suspect".to_string(),
                        PeerHealth::Dead => "dead".to_string(),
                    },
                    active_path: match state.path_state.active_path() {
                        LinkPath::QuicDirect => "quic-direct".to_string(),
                        LinkPath::QuicRelay => "quic-relay".to_string(),
                        LinkPath::TcpRelay => "tcp-relay".to_string(),
                    },
                    last_seen_ms: state.last_seen_ms,
                }
            })
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        LinkStateSnapshot { rows }
    }

    fn upsert_timed_addr(items: &mut Vec<ObservedAddr>, addr: SocketAddr, ts_ms: u64) {
        if let Some(existing) = items.iter_mut().find(|entry| entry.addr == addr) {
            existing.ts_ms = existing.ts_ms.max(ts_ms);
            return;
        }
        items.push(ObservedAddr::new(addr, ts_ms));
    }

    fn ingest_record_endpoint_addrs(state: &mut PeerState, ts_ms: u64) {
        for endpoint in &state.node_record.endpoints {
            for addr in &endpoint.observed_addrs {
                Self::upsert_timed_addr(&mut state.observed_endpoints, *addr, ts_ms);
            }
            for addr in &endpoint.private_addrs {
                Self::upsert_timed_addr(&mut state.private_endpoints, *addr, ts_ms);
            }
        }
    }

    fn refresh_record_endpoint_addr_sets(state: &mut PeerState) {
        let mut observed = Vec::new();
        let mut seen_observed = HashSet::new();
        let mut timed_observed = state.observed_endpoints.clone();
        timed_observed.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in timed_observed {
            if seen_observed.insert(entry.addr) {
                observed.push(entry.addr);
            }
        }
        for endpoint in &state.node_record.endpoints {
            for addr in &endpoint.observed_addrs {
                if seen_observed.insert(*addr) {
                    observed.push(*addr);
                }
            }
        }

        let mut private = Vec::new();
        let mut seen_private = HashSet::new();
        let mut timed_private = state.private_endpoints.clone();
        timed_private.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in timed_private {
            if seen_private.insert(entry.addr) {
                private.push(entry.addr);
            }
        }
        for endpoint in &state.node_record.endpoints {
            for addr in &endpoint.private_addrs {
                if seen_private.insert(*addr) {
                    private.push(*addr);
                }
            }
        }

        for endpoint in &mut state.node_record.endpoints {
            endpoint.observed_addrs = observed.clone();
            endpoint.private_addrs = private.clone();
        }
    }

    fn merge_endpoint_candidates(
        state: &PeerState,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Vec<SocketAddr> {
        let is_fresh = |entry: &ObservedAddr| now_ms.saturating_sub(entry.ts_ms) <= max_age_ms;

        let mut seen = HashSet::new();
        let mut output = Vec::new();

        let mut observed = state.observed_endpoints.clone();
        observed.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in observed.into_iter().filter(is_fresh) {
            if seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        let mut configured = state.configured_endpoints.clone();
        configured.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in configured.into_iter().filter(is_fresh) {
            if seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        let mut private = state.private_endpoints.clone();
        private.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in private.into_iter().filter(is_fresh) {
            if seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        let endpoint_embedded_fresh = now_ms.saturating_sub(state.last_seen_ms) <= max_age_ms;

        if endpoint_embedded_fresh {
            for endpoint in &state.node_record.endpoints {
                for addr in &endpoint.observed_addrs {
                    if seen.insert(*addr) {
                        output.push(*addr);
                    }
                }
            }

            for endpoint in &state.node_record.endpoints {
                for addr in &endpoint.private_addrs {
                    if seen.insert(*addr) {
                        output.push(*addr);
                    }
                }
            }
        }

        for endpoint in &state.node_record.endpoints {
            if seen.insert(endpoint.addr) {
                output.push(endpoint.addr);
            }
        }

        output
    }

    fn stringify_timed_addrs(items: &[ObservedAddr]) -> Vec<String> {
        let mut ordered = items.to_vec();
        ordered.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));

        let mut seen = HashSet::new();
        let mut output = Vec::new();
        for entry in ordered {
            let rendered = entry.addr.to_string();
            if seen.insert(rendered.clone()) {
                output.push(rendered);
            }
        }
        output
    }

    fn build_endpoint_report_row(node_id: NodeId, state: &PeerState) -> EndpointReportRow {
        let latest_ts_ms = state
            .observed_endpoints
            .iter()
            .chain(state.private_endpoints.iter())
            .chain(state.configured_endpoints.iter())
            .map(|e| e.ts_ms)
            .max()
            .unwrap_or(state.last_seen_ms);

        EndpointReportRow {
            node_id: format!("{:.16}", node_id),
            virtual_ip: state.node_record.virtual_ip.to_string(),
            hostname: state.node_record.hostname.clone(),
            observed_addrs: Self::stringify_timed_addrs(&state.observed_endpoints),
            private_addrs: Self::stringify_timed_addrs(&state.private_endpoints),
            configured_addrs: Self::stringify_timed_addrs(&state.configured_endpoints),
            latest_ts_ms,
        }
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
                observed_addrs: vec![],
                private_addrs: vec![],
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
                observed_addrs: vec![],
                private_addrs: vec![],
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

    #[test]
    fn resolve_prefers_recent_observed_then_configured_then_private() {
        let manager = PeerManager::new();
        let r = record(6, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 41001));
        let configured = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 41002));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 2), 41003));

        manager.add_private_endpoint_at(node_id, private, 100);
        manager.add_configured_endpoint(node_id, configured, 200);
        manager.add_observed_endpoint_at(node_id, observed, 300);

        let route = manager
            .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 350, 1_000)
            .unwrap();

        let ordered: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();
        assert_eq!(ordered[0], observed);
        assert_eq!(ordered[1], configured);
        assert_eq!(ordered[2], private);
    }

    #[test]
    fn resolve_filters_expired_learned_endpoints() {
        let manager = PeerManager::new();
        let r = record(7, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r.clone(), 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 42000));
        manager.add_observed_endpoint_at(node_id, observed, 100);

        let route = manager
            .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 5_000, 50)
            .unwrap();
        let addrs: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();

        assert!(!addrs.contains(&observed));
        assert!(addrs.contains(&r.endpoints[0].addr));
    }

    #[test]
    fn endpoint_info_snapshot_contains_observed_and_private() {
        let manager = PeerManager::new();
        let r = record(8, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 12)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 43000));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 43001));

        manager.apply_endpoint_info(node_id, vec![observed], vec![private], 555);

        let snapshot = manager.endpoint_info(node_id).unwrap();
        assert_eq!(snapshot.observed_addrs, vec![observed]);
        assert_eq!(snapshot.private_addrs, vec![private]);
        assert_eq!(snapshot.ts_ms, 555);
    }

    #[test]
    fn endpoint_report_snapshot_splits_local_and_learned_rows() {
        let manager = PeerManager::new();

        let local = record(9, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)), 1, 1);
        let local_node_id = local.node_id;
        assert_eq!(manager.upsert_record(local, 10), UpdateResult::Inserted);
        manager.set_local_node_id(local_node_id);

        let remote = record(10, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2)), 1, 1);
        let remote_node_id = remote.node_id;
        assert_eq!(manager.upsert_record(remote, 11), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 33), 44000));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 23), 44001));
        manager.add_observed_endpoint_at(remote_node_id, observed, 2000);
        manager.add_private_endpoint_at(remote_node_id, private, 1999);

        let report = manager.endpoint_report_snapshot();
        let local_row = report.local.expect("local row should exist");
        assert_eq!(local_row.virtual_ip, "10.10.0.1");

        assert_eq!(report.learned.len(), 1);
        assert_eq!(report.learned[0].virtual_ip, "10.10.0.2");
        assert_eq!(report.learned[0].observed_addrs, vec![observed.to_string()]);
        assert_eq!(report.learned[0].private_addrs, vec![private.to_string()]);
        assert_eq!(report.learned[0].latest_ts_ms, 2000);
    }

    #[test]
    fn link_state_snapshot_contains_active_path() {
        let manager = PeerManager::new();
        let r = record(11, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 13)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 1);
        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 2);
        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 3);

        let snapshot = manager.link_state_snapshot();
        assert_eq!(snapshot.rows.len(), 1);
        assert_eq!(snapshot.rows[0].active_path, "tcp-relay");
    }
}
