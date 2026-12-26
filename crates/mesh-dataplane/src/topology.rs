use mesh_protocol::{
    ForwardHeader, ForwardHeaderV2, FrameKind, LinkMetric, MAX_FORWARD_HOPS, NodeId, NodeLinkReport,
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    net::Ipv4Addr,
    time::{Duration, Instant},
};

#[cfg(test)]
mod tests;

pub const HOP_PENALTY_MS: f32 = 35.0;
const MIN_SWITCH_COOLDOWN: Duration = Duration::from_secs(30);
const SWITCH_CONFIRM_STREAK: u32 = 3;

struct Selection {
    path: Vec<NodeId>,
    last_switch_at: Instant,
    pending: Option<(Vec<NodeId>, u32)>,
}

struct Edge {
    endpoint: f32,
    transit: f32,
    healthy: bool,
    failing: bool,
}
type Graph = HashMap<NodeId, HashMap<NodeId, Edge>>;

pub(crate) fn direct_cost(m: &LinkMetric) -> f32 {
    m.rtt_ms.max(0.5)
        + m.loss_rate.clamp(0., 1.) * 300.
        + m.jitter_ms.clamp(0., 80.) * 0.5
        + if m.degraded { 40. } else { 0. }
}

fn bandwidth_penalty<const N: usize>(limits: [Option<f32>; N]) -> f32 {
    let bottleneck = limits
        .into_iter()
        .flatten()
        .filter(|v| v.is_finite() && *v > 0.)
        .fold(f32::INFINITY, f32::min);
    (20. / bottleneck.max(0.5) - 1.).clamp(0., 10.) * 15.
}

fn edge(
    m: &LinkMetric,
    reverse: Option<&LinkMetric>,
    sender: Option<&NodeLinkReport>,
    receiver: &NodeLinkReport,
) -> Edge {
    let risk = reverse.map_or(30., |r| {
        r.loss_rate.clamp(0., 1.) * 150. + if r.degraded { 20. } else { 0. }
    });
    let fixed = direct_cost(m) + risk + if sender.is_some() { HOP_PENALTY_MS } else { 0. };
    let cost = |relay: Option<&NodeLinkReport>| {
        fixed
            + bandwidth_penalty([
                sender.and_then(|n| n.relay_up_mbps),
                relay.and_then(|n| n.relay_down_mbps),
                relay.and_then(|n| n.relay_up_mbps),
                sender.and_then(|n| n.relay_down_mbps),
            ])
    };
    Edge {
        endpoint: cost(None),
        transit: cost(Some(receiver)),
        healthy: !m.degraded
            && m.loss_rate < 0.05
            && reverse.is_none_or(|r| !r.degraded && r.loss_rate < 0.05),
        failing: m.loss_rate >= 0.25 || reverse.is_some_and(|r| r.loss_rate >= 0.25),
    }
}

fn evaluate(graph: &Graph, mut from: NodeId, path: &[NodeId]) -> Option<(f32, bool, bool)> {
    let mut total = 0.;
    let mut healthy = true;
    let mut failing = false;
    for (i, to) in path.iter().enumerate() {
        let e = graph.get(&from)?.get(to)?;
        total += if i + 1 == path.len() {
            e.endpoint
        } else {
            e.transit
        };
        healthy &= e.healthy;
        failing |= e.failing;
        from = *to;
    }
    Some((total, healthy, failing))
}

fn path_supports_v2(nodes: &HashMap<NodeId, NodeLinkReport>, path: &[NodeId]) -> bool {
    path.iter()
        .all(|id| nodes.get(id).is_some_and(|n| n.supports_forward_v2))
}

impl Selection {
    fn consider(
        &mut self,
        local: NodeId,
        graph: &Graph,
        nodes: &HashMap<NodeId, NodeLinkReport>,
        candidate: Vec<NodeId>,
        now: Instant,
    ) -> f32 {
        let (cost, healthy, _) = evaluate(graph, local, &candidate).unwrap();
        if candidate == self.path {
            self.pending = None;
            return cost;
        }
        let old = path_supports_v2(nodes, &self.path)
            .then(|| evaluate(graph, local, &self.path))
            .flatten();
        let reason = if let Some((prev, _, failing)) = old
            && !(failing && healthy)
        {
            let better = cost + 20. < prev && cost < prev * 0.85;
            if !better {
                self.pending = None;
                return prev;
            }
            let streak = self
                .pending
                .take()
                .filter(|(p, _)| *p == candidate)
                .map_or(1, |(_, n)| n.saturating_add(1));
            if streak < SWITCH_CONFIRM_STREAK
                || now.saturating_duration_since(self.last_switch_at) < MIN_SWITCH_COOLDOWN
            {
                self.pending = Some((candidate, streak));
                return prev;
            }
            "hysteresis_confirmed"
        } else {
            "failover"
        };
        tracing::info!(
            target_node = ?candidate.last(),
            old_path = ?self.path,
            new_path = ?candidate,
            old_cost = ?old.map(|v| v.0),
            new_cost = cost,
            reason,
            "topology route switched"
        );
        self.path = candidate;
        self.pending = None;
        self.last_switch_at = now;
        cost
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    Direct,
    AutoMultiHop,
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualPathSource {
    Controller,
    Local,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualOverride {
    pub relays: Vec<NodeId>,
    pub source: ManualPathSource,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecision {
    Direct,
    Forward {
        next_hop: NodeId,
        header: ForwardHeader,
    },

    Blocked,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ComputedPath {
    pub next_hop_node_id: NodeId,
    pub hops_vip: Vec<Ipv4Addr>,
    #[serde(default)]
    pub hops_node_id: Vec<NodeId>,
    #[serde(default)]
    pub all_hops_support_v2: bool,
    pub total_cost_ms: f32,
    pub is_direct: bool,
    pub mode: RouteMode,
    pub manual_source: Option<ManualPathSource>,
    pub available: bool,
}

impl ComputedPath {
    pub fn forward_header(&self, src_vip: Ipv4Addr) -> Option<ForwardHeader> {
        if !self.available
            || self.is_direct
            || !(2..=MAX_FORWARD_HOPS).contains(&self.hops_vip.len())
            || src_vip.is_unspecified()
            || self.hops_vip.iter().any(|ip| ip.is_unspecified())
        {
            return None;
        }
        let mut hops = [Ipv4Addr::UNSPECIFIED; MAX_FORWARD_HOPS];
        hops[..self.hops_vip.len()].copy_from_slice(&self.hops_vip);
        Some(ForwardHeader {
            kind: FrameKind::Forward,
            hop_idx: 0,
            hop_count: self.hops_vip.len() as u8,
            ttl: MAX_FORWARD_HOPS as u8 + 2,
            src_vip,
            hops,
        })
    }

    pub fn forward_header_v2(&self, src: NodeId) -> Option<ForwardHeaderV2> {
        if !self.available
            || self.is_direct
            || !(2..=MAX_FORWARD_HOPS).contains(&self.hops_node_id.len())
        {
            return None;
        }
        let mut hops = [[0u8; 8]; MAX_FORWARD_HOPS];
        for (slot, id) in hops.iter_mut().zip(&self.hops_node_id) {
            *slot = id.tag();
        }
        Some(ForwardHeaderV2 {
            kind: FrameKind::ForwardV2,
            hop_idx: 0,
            hop_count: self.hops_node_id.len() as u8,
            ttl: MAX_FORWARD_HOPS as u8 + 2,
            src_tag: src.tag(),
            auth_tag: [0u8; mesh_protocol::FORWARD_V2_AUTH_TAG_LEN],
            hops,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteDecisionV2 {
    Direct,
    Forward {
        next_hop: NodeId,
        header_v2: Option<ForwardHeaderV2>,
        header_v1: Option<ForwardHeader>,
    },
    Blocked,
}

pub struct TopologyRouter {
    local: NodeId,
    vip: Ipv4Addr,
    routes: HashMap<NodeId, ComputedPath>,
    edges_metrics: HashMap<(NodeId, NodeId), LinkMetric>,
    selected: HashMap<NodeId, Selection>,
    manual_overrides: HashMap<NodeId, ManualOverride>,
    nodes: HashMap<NodeId, NodeLinkReport>,
}

impl TopologyRouter {
    pub fn new(local: NodeId, vip: Ipv4Addr) -> Self {
        Self {
            local,
            vip,
            routes: HashMap::new(),
            selected: HashMap::new(),
            manual_overrides: HashMap::new(),
            nodes: HashMap::new(),
            edges_metrics: HashMap::new(),
        }
    }

    pub fn set_local_vip(&mut self, vip: Ipv4Addr) {
        self.vip = vip;
    }

    pub fn retain_members(&mut self, members: &HashMap<Ipv4Addr, NodeId>) {
        let active: HashSet<NodeId> = members.values().copied().collect();
        self.retain_active_nodes(&active);
    }

    pub fn retain_active_nodes(&mut self, active: &HashSet<NodeId>) {
        let before = self.nodes.len();
        self.nodes
            .retain(|id, _| *id == self.local || active.contains(id));
        if self.nodes.len() != before {
            self.selected
                .retain(|_, state| state.path.iter().all(|id| self.nodes.contains_key(id)));
            self.recompute(Instant::now(), false);
        }
    }

    pub fn resolve_forward_v2(&self, target: NodeId, _src_vip: Ipv4Addr) -> RouteDecisionV2 {
        match self.routes.get(&target) {
            None if self.manual_overrides.contains_key(&target) => RouteDecisionV2::Blocked,
            None => RouteDecisionV2::Direct,
            Some(path) if !path.available => RouteDecisionV2::Blocked,
            Some(path) if path.is_direct => RouteDecisionV2::Direct,
            Some(path) => {
                // Only advertise multi-hop forwarding paths where every hop supports authenticated ForwardV2
                // so routing decisions stay consistent with receiver-side anti-downgrade enforcement.
                if let Some(h2) = path
                    .all_hops_support_v2
                    .then(|| path.forward_header_v2(self.local))
                    .flatten()
                {
                    RouteDecisionV2::Forward {
                        next_hop: path.next_hop_node_id,
                        header_v2: Some(h2),
                        header_v1: None,
                    }
                } else {
                    RouteDecisionV2::Blocked
                }
            }
        }
    }

    pub fn set_manual_overrides(&mut self, overrides: HashMap<NodeId, ManualOverride>) {
        if self.manual_overrides != overrides {
            self.manual_overrides = overrides;
            self.recompute(Instant::now(), false);
        }
    }

    pub fn resolve_forward(&self, target: NodeId, src_vip: Ipv4Addr) -> RouteDecision {
        match self.routes.get(&target) {
            None if self.manual_overrides.contains_key(&target) => RouteDecision::Blocked,
            None => RouteDecision::Direct,
            Some(path) if !path.available => RouteDecision::Blocked,
            Some(path) if path.is_direct => RouteDecision::Direct,
            Some(path) => match path.forward_header(src_vip) {
                Some(header) => RouteDecision::Forward {
                    next_hop: path.next_hop_node_id,
                    header,
                },
                None => RouteDecision::Blocked,
            },
        }
    }

    pub fn edge_metric(&self, from: NodeId, to: NodeId) -> Option<&LinkMetric> {
        self.edges_metrics.get(&(from, to))
    }

    pub fn routes(&self) -> &HashMap<NodeId, ComputedPath> {
        &self.routes
    }

    pub fn update(&mut self, reports: Vec<NodeLinkReport>, direct: Vec<LinkMetric>) {
        self.update_at(reports, direct, Instant::now());
    }
    pub fn update_at(
        &mut self,
        reports: Vec<NodeLinkReport>,
        direct: Vec<LinkMetric>,
        now: Instant,
    ) {
        let mut nodes: HashMap<_, _> = reports.into_iter().map(|r| (r.node_id, r)).collect();
        nodes.insert(
            self.local,
            NodeLinkReport {
                node_id: self.local,
                relay_up_mbps: None,
                relay_down_mbps: None,
                virtual_ip: self.vip,
                allow_relay: true,
                links: direct,
                updated_at: 0,
                supports_forward_v2: true,
            },
        );
        self.nodes = nodes;
        self.recompute(now, true);
    }
    fn recompute(&mut self, now: Instant, fresh: bool) {
        let nodes = &self.nodes;
        self.edges_metrics.clear();
        for (&id, n) in nodes {
            for m in &n.links {
                if !m.rtt_ms.is_finite() || !m.loss_rate.is_finite() || !m.jitter_ms.is_finite() {
                    continue;
                }
                let key = (id, m.neighbor_node_id);
                if self
                    .edges_metrics
                    .get(&key)
                    .is_none_or(|old| direct_cost(m) < direct_cost(old))
                {
                    self.edges_metrics.insert(key, m.clone());
                }
            }
        }
        let mut edges = Graph::new();
        for (&(from, to), m) in &self.edges_metrics {
            if !nodes[&from].allow_relay || to == self.local || !nodes.contains_key(&to) {
                continue;
            }
            let sender = (from != self.local).then_some(&nodes[&from]);
            edges
                .entry(from)
                .or_default()
                .insert(to, edge(m, self.edge_metric(to, from), sender, &nodes[&to]));
        }
        let mut queue = BinaryHeap::from([Reverse((0u32, self.local, Vec::new()))]);
        let mut distances = HashMap::from([((self.local, 0), 0.0)]);
        let mut best = HashMap::new();
        while let Some(Reverse((bits, id, path))) = queue.pop() {
            let cost = f32::from_bits(bits);
            if cost > distances[&(id, path.len())] {
                continue;
            }
            if path.len() == MAX_FORWARD_HOPS {
                continue;
            }
            let Some(out) = edges.get(&id) else { continue };
            for (&to, weight) in out {
                if path.contains(&to) {
                    continue;
                }
                let to_supports_v2 = nodes.get(&to).is_some_and(|n| n.supports_forward_v2);
                // Multi-hop paths (path.len() >= 1) require authenticated ForwardV2 on every hop
                // (both relay hops and destination) so incompatible legacy relays never suppress
                // working V2 routes. Direct 1-hop links are handled separately below.
                if !path.is_empty() && to_supports_v2 {
                    let terminal = cost + weight.endpoint;
                    if best.get(&to).is_none_or(|(c, _)| terminal < *c) {
                        let mut hops = path.clone();
                        hops.push(to);
                        best.insert(to, (terminal, hops));
                    }
                }
                if !to_supports_v2 {
                    continue;
                }
                let next = cost + weight.transit;
                let d = distances
                    .entry((to, path.len() + 1))
                    .or_insert(f32::INFINITY);
                if next < *d {
                    *d = next;
                    let mut hops = path.clone();
                    hops.push(to);
                    queue.push(Reverse((next.to_bits(), to, hops)));
                }
            }
        }
        self.selected.retain(|id, _| best.contains_key(id));
        self.routes.clear();
        for (&target, rule) in &self.manual_overrides {
            if target == self.local {
                continue;
            }
            self.selected.remove(&target);
            best.remove(&target);
            let mut path = rule.relays.clone();
            path.push(target);
            let cost = mesh_protocol::validate_relay_path(self.local, target, &rule.relays)
                .ok()
                .and_then(|_| evaluate(&edges, self.local, &path))
                .map(|v| v.0);
            let all_v2 = path
                .iter()
                .all(|id| nodes.get(id).is_some_and(|n| n.supports_forward_v2));
            let is_direct = path.len() == 1;
            self.routes.insert(
                target,
                ComputedPath {
                    next_hop_node_id: path[0],
                    hops_vip: path
                        .iter()
                        .filter_map(|id| nodes.get(id).map(|n| n.virtual_ip))
                        .collect(),
                    all_hops_support_v2: all_v2,
                    hops_node_id: path.clone(),
                    total_cost_ms: cost.unwrap_or(f32::NAN),
                    is_direct,
                    mode: RouteMode::Manual,
                    manual_source: Some(rule.source),
                    available: cost.is_some() && (is_direct || all_v2),
                },
            );
        }
        if let Some(direct) = edges.get(&self.local) {
            for (&target, edge) in direct {
                if self.manual_overrides.contains_key(&target) {
                    continue;
                }
                self.selected.remove(&target);
                best.remove(&target);
                self.routes.insert(
                    target,
                    ComputedPath {
                        next_hop_node_id: target,
                        hops_vip: vec![nodes[&target].virtual_ip],
                        all_hops_support_v2: nodes[&target].supports_forward_v2,
                        hops_node_id: vec![target],
                        total_cost_ms: edge.endpoint,
                        is_direct: true,
                        mode: RouteMode::Direct,
                        manual_source: None,
                        available: true,
                    },
                );
            }
        }
        for (target, (mut cost, candidate)) in best {
            let selected = match self.selected.entry(target) {
                std::collections::hash_map::Entry::Vacant(v) => v.insert(Selection {
                    path: candidate,
                    last_switch_at: now,
                    pending: None,
                }),
                std::collections::hash_map::Entry::Occupied(o) => {
                    let state = o.into_mut();
                    let old_v2_ok = path_supports_v2(nodes, &state.path);
                    cost = if fresh || !old_v2_ok {
                        state.consider(self.local, &edges, nodes, candidate, now)
                    } else {
                        evaluate(&edges, self.local, &state.path).map_or_else(
                            || state.consider(self.local, &edges, nodes, candidate, now),
                            |v| v.0,
                        )
                    };
                    state
                }
            };
            let path = &selected.path;
            self.routes.insert(
                target,
                ComputedPath {
                    next_hop_node_id: path[0],
                    hops_vip: path.iter().map(|id| nodes[id].virtual_ip).collect(),
                    all_hops_support_v2: path
                        .iter()
                        .all(|id| nodes.get(id).is_some_and(|n| n.supports_forward_v2)),
                    hops_node_id: path.clone(),
                    total_cost_ms: cost,
                    is_direct: false,
                    mode: RouteMode::AutoMultiHop,
                    manual_source: None,
                    available: true,
                },
            );
        }
    }
}
