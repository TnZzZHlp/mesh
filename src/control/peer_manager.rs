use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};

use dashmap::DashMap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iptrie::{IpLCTrieMap, IpRTrieMap};
use tracing::{debug, info, trace, warn};

use crate::nat::is_public_routable_addr;
use crate::proto::node_record::{AdvertisedRoute, Endpoint, NodeId, NodeRecord};
use crate::time::now_ms;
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
            if rendered.is_empty() {
                debug!(
                    %node_id,
                    learned_count = state.learned_endpoints.len(),
                    configured_count = state.configured_endpoints.len(),
                    record_count = state.node_record.endpoints.len(),
                    "route_for_node: 无可用端点"
                );
            }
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
                    let candidates = Self::merge_endpoint_candidates(
                        state,
                        now_ms(),
                        LEARNED_ENDPOINT_MAX_AGE_MS,
                    );

                    record.endpoints = candidates.into_iter().map(Endpoint::new_quic).collect();
                }

                record
            })
            .collect()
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
        self.add_observed_endpoint_at(node_id, addr, now_ms());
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
        let learned_fresh_count = learned.iter().filter(|e| is_fresh(e)).count();
        for entry in learned.into_iter().filter(is_fresh) {
            if is_connectable(entry.addr) && seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        let mut configured = state.configured_endpoints.clone();
        configured.sort_by_key(|e| std::cmp::Reverse(e.ts_ms));
        for entry in configured {
            if is_connectable(entry.addr) && seen.insert(entry.addr) {
                output.push(entry.addr);
            }
        }

        for endpoint in &state.node_record.endpoints {
            if is_connectable(endpoint.addr) && seen.insert(endpoint.addr) {
                output.push(endpoint.addr);
            }
        }

        if output.is_empty() {
            debug!(
                node_id = %state.node_record.node_id,
                learned_total = state.learned_endpoints.len(),
                learned_fresh = learned_fresh_count,
                configured = state.configured_endpoints.len(),
                record = state.node_record.endpoints.len(),
                now_ms,
                max_age_ms,
                "merge_endpoint_candidates: 无可用端点"
            );
        } else {
            trace!(
                node_id = %state.node_record.node_id,
                output_count = output.len(),
                learned_total = state.learned_endpoints.len(),
                learned_fresh = learned_fresh_count,
                configured = state.configured_endpoints.len(),
                record = state.node_record.endpoints.len(),
                "merge_endpoint_candidates: 端点合并完成"
            );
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
