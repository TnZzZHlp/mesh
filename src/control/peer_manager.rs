use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use dashmap::DashMap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iptrie::{IpLCTrieMap, IpRTrieMap};
use tracing::{info, warn};

use crate::nat::is_public_routable_addr;
use crate::proto::gossip::{GossipDigest, GossipPush, records_to_digests};
use crate::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord};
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
    pub learned_endpoints: Vec<ObservedAddr>,
    pub configured_endpoints: Vec<ObservedAddr>,
    pub path_state: LinkState,
    pub last_seen_ms: u64,
    pub health: PeerHealth,
    pub join_order: u64,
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
    RejectedDuplicateVirtualIp,
}

#[derive(Clone, Debug)]
pub struct RouteDecision {
    pub node_id: NodeId,
    pub path: LinkPath,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone, Debug, Default)]
pub struct EndpointInfoSnapshot {
    pub addrs: Vec<SocketAddr>,
    pub ts_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GossipApplyStats {
    pub inserted: usize,
    pub updated: usize,
    pub ignored: usize,
    pub rejected: usize,
    pub duplicate: usize,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct PeerInfo {
    pub node_id: String,
    pub virtual_ip: String,
    pub hostname: Option<String>,
    pub endpoints: Vec<String>,
    pub health: String,
    pub active_path: String,
    pub primary_endpoint: Option<String>,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct EndpointReportRow {
    pub node_id: String,
    pub virtual_ip: String,
    pub hostname: Option<String>,
    pub learned_addrs: Vec<String>,
    pub configured_addrs: Vec<String>,
    pub latest_ts_ms: u64,
}

#[derive(Debug, Clone, Archive, RkyvSerialize, RkyvDeserialize)]
pub struct EndpointReportSnapshot {
    pub local: Option<EndpointReportRow>,
    pub learned: Vec<EndpointReportRow>,
}

#[derive(Default)]
pub struct PeerManager {
    by_node: DashMap<NodeId, PeerState>,
    by_virtual_ip: DashMap<IpAddr, NodeId>,
    advertised_routes: RwLock<Option<IpLCTrieMap<NodeId>>>,
    next_join_order: AtomicU64,
    local_node_id: OnceLock<NodeId>,
}

impl fmt::Debug for PeerManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerManager")
            .field("by_node", &self.by_node)
            .field("by_virtual_ip", &self.by_virtual_ip)
            .field("advertised_routes", &"<IpLCTrieMap>")
            .field("next_join_order", &self.next_join_order)
            .field("local_node_id", &self.local_node_id)
            .finish()
    }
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

                let old_ip = existing.node_record.virtual_ip;
                if old_ip != record.virtual_ip
                    && let Some(owner) =
                        self.duplicate_virtual_ip_owner(record.virtual_ip, record.node_id)
                {
                    warn!(
                        virtual_ip = %record.virtual_ip,
                        existing_node_id = %owner,
                        incoming_node_id = %record.node_id,
                        "虚拟 IP 冲突，拒绝更新节点记录"
                    );
                    return UpdateResult::RejectedDuplicateVirtualIp;
                }

                let hostname = record.hostname.as_deref().unwrap_or("-");
                let endpoints: Vec<_> = record
                    .endpoints
                    .iter()
                    .map(|e| e.addr.to_string())
                    .collect();
                info!(node_id = %record.node_id, hostname, endpoints = ?endpoints, "节点记录已更新");

                existing.node_record = record.clone();
                existing.last_seen_ms = now_ms;
                existing.health = PeerHealth::Alive;
                drop(existing);

                if old_ip != record.virtual_ip {
                    self.by_virtual_ip.remove(&old_ip);
                }
                self.by_virtual_ip.insert(record.virtual_ip, record.node_id);
                self.rebuild_advertised_route_table();
                UpdateResult::Updated
            }
            None => {
                if let Some(owner) =
                    self.duplicate_virtual_ip_owner(record.virtual_ip, record.node_id)
                {
                    warn!(
                        virtual_ip = %record.virtual_ip,
                        existing_node_id = %owner,
                        incoming_node_id = %record.node_id,
                        "虚拟 IP 冲突，拒绝插入节点记录"
                    );
                    return UpdateResult::RejectedDuplicateVirtualIp;
                }

                let hostname = record.hostname.as_deref().unwrap_or("-");
                let endpoints: Vec<_> = record
                    .endpoints
                    .iter()
                    .map(|e| e.addr.to_string())
                    .collect();
                info!(node_id = %record.node_id, hostname, endpoints = ?endpoints, "发现新节点");

                let node_id = record.node_id;
                let join_order = self.next_join_order.fetch_add(1, Ordering::Relaxed);
                self.by_virtual_ip.insert(record.virtual_ip, node_id);
                self.by_node.insert(node_id, {
                    PeerState {
                        node_record: record,
                        learned_endpoints: Vec::new(),
                        configured_endpoints: Vec::new(),
                        path_state: LinkState::new(),
                        last_seen_ms: now_ms,
                        health: PeerHealth::Alive,
                        join_order,
                    }
                });
                self.rebuild_advertised_route_table();
                UpdateResult::Inserted
            }
        }
    }

    fn duplicate_virtual_ip_owner(
        &self,
        virtual_ip: IpAddr,
        incoming_node_id: NodeId,
    ) -> Option<NodeId> {
        self.by_virtual_ip.get(&virtual_ip).and_then(|owner| {
            let owner = *owner;
            if owner != incoming_node_id {
                Some(owner)
            } else {
                None
            }
        })
    }

    fn rebuild_advertised_route_table(&self) {
        let mut nodes: Vec<(u64, NodeId, Vec<AdvertisedRoute>)> = self
            .by_node
            .iter()
            .map(|entry| {
                let node_id = *entry.key();
                let state = entry.value();
                (
                    state.join_order,
                    node_id,
                    state.node_record.advertise_routes.clone(),
                )
            })
            .collect();
        nodes.sort_by_key(|entry| entry.0);

        let mut rtrie = IpRTrieMap::new();
        for (_join_order, node_id, routes) in nodes {
            for route in routes {
                let prefix = IpNet::from(&route);
                rtrie.insert(prefix, node_id);
            }
        }

        let lctrie = rtrie.compress();
        if let Ok(mut table) = self.advertised_routes.write() {
            *table = Some(lctrie);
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
                UpdateResult::RejectedDuplicateVirtualIp => stats.duplicate += 1,
            }
        }
        stats
    }

    pub fn resolve_dst(&self, dst_ip: IpAddr) -> Option<RouteDecision> {
        let node_id = self.resolve_node_for_destination(dst_ip)?;
        self.route_for_node(node_id, u64::MAX, u64::MAX)
    }

    pub fn resolve_dst_with_endpoint_ttl(
        &self,
        dst_ip: IpAddr,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Option<RouteDecision> {
        let node_id = self.resolve_node_for_destination(dst_ip)?;
        self.route_for_node(node_id, now_ms, max_age_ms)
    }

    fn route_for_node(
        &self,
        node_id: NodeId,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Option<RouteDecision> {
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

    fn resolve_node_for_destination(&self, dst_ip: IpAddr) -> Option<NodeId> {
        if let Some(node_id) = self.by_virtual_ip.get(&dst_ip) {
            return Some(*node_id);
        }
        self.resolve_advertised_route_owner(dst_ip)
    }

    fn resolve_advertised_route_owner(&self, dst_ip: IpAddr) -> Option<NodeId> {
        let guard = self.advertised_routes.read().ok()?;
        let table = guard.as_ref()?;

        let prefix = match dst_ip {
            IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
            IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128")),
        };

        let (matched, &node_id) = table.lookup(&prefix);

        if matched.prefix_len() == 0 {
            return None;
        }
        Some(node_id)
    }

    pub fn effective_advertised_routes(&self) -> Vec<(AdvertisedRoute, NodeId)> {
        let Ok(guard) = self.advertised_routes.read() else {
            return Vec::new();
        };
        let Some(table) = guard.as_ref() else {
            return Vec::new();
        };

        table
            .iter()
            .filter(|(prefix, _)| prefix.prefix_len() > 0)
            .filter_map(|(prefix, &node_id)| {
                AdvertisedRoute::new(prefix.network(), prefix.prefix_len())
                    .ok()
                    .map(|route| (route, node_id))
            })
            .collect()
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
        if !is_public_routable_addr(addr) {
            return;
        }
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            Self::upsert_timed_addr(&mut state.learned_endpoints, addr, ts_ms);
        }
    }

    pub fn add_private_endpoint_at(&self, node_id: NodeId, addr: SocketAddr, ts_ms: u64) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            Self::upsert_timed_addr(&mut state.learned_endpoints, addr, ts_ms);
        }
    }

    pub fn apply_endpoint_info(&self, node_id: NodeId, addrs: Vec<SocketAddr>, ts_ms: u64) {
        if let Some(mut state) = self.by_node.get_mut(&node_id) {
            for addr in addrs {
                if !is_public_routable_addr(addr) {
                    continue;
                }
                Self::upsert_timed_addr(&mut state.learned_endpoints, addr, ts_ms);
            }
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
        let addrs = state.learned_endpoints.iter().map(|e| e.addr).collect();
        let ts_ms = state
            .learned_endpoints
            .iter()
            .map(|e| e.ts_ms)
            .max()
            .unwrap_or(state.last_seen_ms);
        Some(EndpointInfoSnapshot { addrs, ts_ms })
    }

    pub fn get_hostname(&self, node_id: NodeId) -> Option<String> {
        self.by_node
            .get(&node_id)
            .and_then(|state| state.node_record.hostname.clone())
    }

    pub fn get_primary_endpoint(&self, node_id: NodeId) -> Option<SocketAddr> {
        let state = self.by_node.get(&node_id)?;
        if let Some(endpoint) = state.node_record.endpoints.first() {
            return Some(endpoint.addr);
        }
        state
            .learned_endpoints
            .iter()
            .max_by_key(|e| e.ts_ms)
            .map(|e| e.addr)
            .or_else(|| {
                state
                    .configured_endpoints
                    .iter()
                    .max_by_key(|e| e.ts_ms)
                    .map(|e| e.addr)
            })
    }

    pub fn list_peers(&self) -> Vec<PeerInfo> {
        self.by_node
            .iter()
            .map(|entry| {
                let state = entry.value();
                let primary_endpoint = Self::select_primary_endpoint(state);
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
                        for addr in &state.learned_endpoints {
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
                    active_path: match state.path_state.active_path() {
                        LinkPath::QuicDirect => "quic-direct".to_string(),
                        LinkPath::QuicRelay => "quic-relay".to_string(),
                    },
                    primary_endpoint: primary_endpoint.map(|a| a.to_string()),
                    last_seen_ms: state.last_seen_ms,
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

    fn upsert_timed_addr(items: &mut Vec<ObservedAddr>, addr: SocketAddr, ts_ms: u64) {
        if let Some(existing) = items.iter_mut().find(|entry| entry.addr == addr) {
            existing.ts_ms = existing.ts_ms.max(ts_ms);
            return;
        }
        items.push(ObservedAddr::new(addr, ts_ms));
    }

    fn merge_endpoint_candidates(
        state: &PeerState,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Vec<SocketAddr> {
        let is_fresh = |entry: &ObservedAddr| now_ms.saturating_sub(entry.ts_ms) <= max_age_ms;
        let is_connectable = |addr: SocketAddr| {
            let ip = addr.ip();
            !ip.is_loopback() && !ip.is_unspecified()
        };

        let mut seen = HashSet::new();
        let mut output = Vec::new();

        let mut learned = state.learned_endpoints.clone();
        learned.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in learned.into_iter().filter(is_fresh) {
            if is_connectable(entry.addr) && seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        let mut configured = state.configured_endpoints.clone();
        configured.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in configured.into_iter().filter(is_fresh) {
            if is_connectable(entry.addr) && seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        for endpoint in &state.node_record.endpoints {
            if is_connectable(endpoint.addr) && seen.insert(endpoint.addr) {
                output.push(endpoint.addr);
            }
        }

        output
    }

    fn select_primary_endpoint(state: &PeerState) -> Option<SocketAddr> {
        if let Some(endpoint) = state.node_record.endpoints.first() {
            return Some(endpoint.addr);
        }
        state
            .learned_endpoints
            .iter()
            .max_by_key(|e| e.ts_ms)
            .map(|e| e.addr)
            .or_else(|| {
                state
                    .configured_endpoints
                    .iter()
                    .max_by_key(|e| e.ts_ms)
                    .map(|e| e.addr)
            })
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
            .learned_endpoints
            .iter()
            .chain(state.configured_endpoints.iter())
            .map(|e| e.ts_ms)
            .max()
            .unwrap_or(state.last_seen_ms);

        EndpointReportRow {
            node_id: format!("{:.16}", node_id),
            virtual_ip: state.node_record.virtual_ip.to_string(),
            hostname: state.node_record.hostname.clone(),
            learned_addrs: Self::stringify_timed_addrs(&state.learned_endpoints),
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
    use crate::proto::node_record::{AdvertisedRoute, TransportKind};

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
            }],
            vec![],
            epoch,
            ts_ms,
            0,
            None,
        );
        record.sign(&key).unwrap();
        record
    }

    fn record_with_routes(seed: u8, vip: IpAddr, routes: Vec<AdvertisedRoute>) -> NodeRecord {
        let key = signing_key(seed);
        let mut record = NodeRecord::new(
            vip,
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 3000)),
                transport: TransportKind::Quic,
            }],
            routes,
            1,
            1,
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
    fn reject_duplicate_virtual_ip_on_insert() {
        let manager = PeerManager::new();
        let first = record(13, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)), 1, 1);
        let second = record(14, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)), 1, 1);
        assert_eq!(
            manager.upsert_record(first.clone(), 10),
            UpdateResult::Inserted
        );
        assert_eq!(
            manager.upsert_record(second, 11),
            UpdateResult::RejectedDuplicateVirtualIp
        );

        let route = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 20)))
            .unwrap();
        assert_eq!(route.node_id, first.node_id);
    }

    #[test]
    fn reject_change_ip_to_existing_owner() {
        let manager = PeerManager::new();
        let node_a_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 21));
        let node_b_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 22));
        let node_a = record(15, node_a_ip, 1, 1);
        let node_b = record(16, node_b_ip, 1, 1);
        assert_eq!(
            manager.upsert_record(node_a.clone(), 10),
            UpdateResult::Inserted
        );
        assert_eq!(
            manager.upsert_record(node_b.clone(), 11),
            UpdateResult::Inserted
        );

        let node_a_conflict = record(15, node_b_ip, 2, 2);
        assert_eq!(
            manager.upsert_record(node_a_conflict, 12),
            UpdateResult::RejectedDuplicateVirtualIp
        );

        let route_a = manager.resolve_dst(node_a_ip).unwrap();
        let route_b = manager.resolve_dst(node_b_ip).unwrap();
        assert_eq!(route_a.node_id, node_a.node_id);
        assert_eq!(route_b.node_id, node_b.node_id);
    }

    #[test]
    fn allow_same_node_update_same_ip() {
        let manager = PeerManager::new();
        let vip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 23));
        let old = record(17, vip, 1, 1);
        let newer = record(17, vip, 1, 2);
        assert_eq!(manager.upsert_record(old, 10), UpdateResult::Inserted);
        assert_eq!(manager.upsert_record(newer, 11), UpdateResult::Updated);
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
            }],
            vec![],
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
    fn resolve_destination_from_advertised_route() {
        let manager = PeerManager::new();
        let record = record_with_routes(
            30,
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 30)),
            vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()],
        );
        let node_id = record.node_id;
        assert_eq!(manager.upsert_record(record, 1), UpdateResult::Inserted);

        let decision = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9)))
            .unwrap();
        assert_eq!(decision.node_id, node_id);
    }

    #[test]
    fn resolve_destination_prefers_virtual_ip_over_advertised_route() {
        let manager = PeerManager::new();
        let with_advertised = record_with_routes(
            31,
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 31)),
            vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 0)), 16).unwrap()],
        );
        let exact = record(32, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 32)), 1, 1);
        let exact_node_id = exact.node_id;

        assert_eq!(
            manager.upsert_record(with_advertised, 1),
            UpdateResult::Inserted
        );
        assert_eq!(manager.upsert_record(exact, 2), UpdateResult::Inserted);

        let decision = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 32)))
            .unwrap();
        assert_eq!(decision.node_id, exact_node_id);
    }

    #[test]
    fn overlapping_advertised_routes_longest_prefix_wins() {
        let manager = PeerManager::new();
        let first = record_with_routes(
            33,
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 33)),
            vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 16).unwrap()],
        );
        let first_node_id = first.node_id;
        let second = record_with_routes(
            34,
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 34)),
            vec![AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 0)), 24).unwrap()],
        );
        let second_node_id = second.node_id;

        assert_eq!(manager.upsert_record(first, 1), UpdateResult::Inserted);
        assert_eq!(manager.upsert_record(second, 2), UpdateResult::Inserted);

        let decision = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(172, 16, 10, 1)))
            .unwrap();
        assert_eq!(decision.node_id, second_node_id);

        let decision = manager
            .resolve_dst(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1)))
            .unwrap();
        assert_eq!(decision.node_id, first_node_id);

        let effective = manager.effective_advertised_routes();
        assert_eq!(effective.len(), 2);
    }

    #[test]
    fn resolve_ipv6_destination_from_advertised_route() {
        let manager = PeerManager::new();
        let record = record_with_routes(
            35,
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 35)),
            vec![
                AdvertisedRoute::new(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 0)), 64)
                    .unwrap(),
            ],
        );
        let node_id = record.node_id;
        assert_eq!(manager.upsert_record(record, 1), UpdateResult::Inserted);

        let decision = manager
            .resolve_dst(IpAddr::V6(Ipv6Addr::new(0xfd00, 2, 0, 0, 0, 0, 0, 8)))
            .unwrap();
        assert_eq!(decision.node_id, node_id);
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
            vec![],
            1,
            1,
            0,
            None,
        );
        r.sign(&key).unwrap();
        let node_id = r.node_id;

        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 10), 39521));
        manager.add_observed_endpoint(node_id, observed);
        manager.add_observed_endpoint(node_id, observed);

        let peers = manager.list_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoints, vec![observed.to_string()]);
    }

    #[test]
    fn resolve_prefers_recent_learned_then_configured() {
        let manager = PeerManager::new();
        let r = record(6, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 1), 41001));
        let configured = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 2), 41002));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 2), 41003));

        manager.add_private_endpoint_at(node_id, private, 100);
        manager.add_configured_endpoint(node_id, configured, 200);
        manager.add_observed_endpoint_at(node_id, observed, 300);

        let route = manager
            .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)), 350, 1_000)
            .unwrap();

        let ordered: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();
        assert_eq!(ordered[0], observed);
        assert_eq!(ordered[1], private);
        assert_eq!(ordered[2], configured);
    }

    #[test]
    fn resolve_filters_expired_learned_endpoints() {
        let manager = PeerManager::new();
        let r = record(7, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r.clone(), 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 9), 42000));
        manager.add_observed_endpoint_at(node_id, observed, 100);

        let route = manager
            .resolve_dst_with_endpoint_ttl(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 11)), 5_000, 50)
            .unwrap();
        let addrs: Vec<SocketAddr> = route.endpoints.into_iter().map(|e| e.addr).collect();

        assert!(!addrs.contains(&observed));
        assert!(addrs.contains(&r.endpoints[0].addr));
    }

    #[test]
    fn endpoint_info_snapshot_contains_only_public_addrs() {
        let manager = PeerManager::new();
        let r = record(8, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 12)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 7), 43000));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 7), 43001));

        manager.apply_endpoint_info(node_id, vec![observed, private], 555);

        let snapshot = manager.endpoint_info(node_id).unwrap();
        assert_eq!(snapshot.addrs.len(), 1);
        assert!(snapshot.addrs.contains(&observed));
        assert!(!snapshot.addrs.contains(&private));
        assert_eq!(snapshot.ts_ms, 555);
    }

    #[test]
    fn connection_candidates_filters_loopback_and_unspecified() {
        let manager = PeerManager::new();
        let mut r = NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 14)),
            vec![
                Endpoint {
                    addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5001)),
                    transport: TransportKind::Quic,
                },
                Endpoint {
                    addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5002, 0, 0)),
                    transport: TransportKind::Quic,
                },
                Endpoint {
                    addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5003)),
                    transport: TransportKind::Quic,
                },
                Endpoint {
                    addr: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5004, 0, 0)),
                    transport: TransportKind::Quic,
                },
            ],
            vec![],
            1,
            1,
            0,
            None,
        );
        r.sign(&signing_key(12)).unwrap();
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        let valid_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 20), 5005));
        let valid_v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 20),
            5006,
            0,
            0,
        ));
        manager.add_observed_endpoint_at(
            node_id,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 6001)),
            101,
        );
        manager.add_observed_endpoint_at(
            node_id,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 6002, 0, 0)),
            102,
        );
        manager.add_observed_endpoint_at(
            node_id,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 6003)),
            103,
        );
        manager.add_observed_endpoint_at(
            node_id,
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 6004, 0, 0)),
            104,
        );
        manager.add_observed_endpoint_at(
            node_id,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 1, 1, 8), 6005)),
            105,
        );
        manager.add_observed_endpoint_at(node_id, valid_v4, 105);
        manager.add_observed_endpoint_at(node_id, valid_v6, 106);

        let candidates = manager.connection_candidates(node_id, 200, 1_000);
        assert!(candidates.contains(&valid_v4));
        assert!(candidates.contains(&valid_v6));
        assert!(!candidates.contains(&SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(10, 1, 1, 8),
            6005,
        ))));
        assert!(!candidates.iter().any(|a| a.ip().is_loopback()));
        assert!(!candidates.iter().any(|a| a.ip().is_unspecified()));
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

        let observed = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 33), 44000));
        let private = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 23), 44001));
        manager.add_observed_endpoint_at(remote_node_id, observed, 2000);
        manager.add_private_endpoint_at(remote_node_id, private, 1999);

        let report = manager.endpoint_report_snapshot();
        let local_row = report.local.expect("local row should exist");
        assert_eq!(local_row.virtual_ip, "10.10.0.1");

        assert_eq!(report.learned.len(), 1);
        assert_eq!(report.learned[0].virtual_ip, "10.10.0.2");
        assert!(
            report.learned[0]
                .learned_addrs
                .contains(&observed.to_string())
        );
        assert!(
            report.learned[0]
                .learned_addrs
                .contains(&private.to_string())
        );
        assert_eq!(report.learned[0].latest_ts_ms, 2000);
    }

    #[test]
    fn list_peers_contains_active_path() {
        let manager = PeerManager::new();
        let r = record(11, IpAddr::V4(Ipv4Addr::new(10, 10, 0, 13)), 1, 1);
        let node_id = r.node_id;
        assert_eq!(manager.upsert_record(r, 10), UpdateResult::Inserted);

        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 1);
        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 2);
        manager.report_link_event(node_id, LinkEvent::HeartbeatTimeout, 3);

        let peers = manager.list_peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].active_path, "quic-relay");
    }
}
