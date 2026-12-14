use mesh_protocol::{
    ForwardHeader, FrameKind, LinkMetric, MAX_FORWARD_HOPS, NodeId, NodeLinkReport,
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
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

fn base(m: &LinkMetric) -> f32 {
    m.rtt_ms.max(0.5)
        + m.loss_rate.clamp(0., 1.) * 300.
        + m.jitter_ms.max(0.) * 1.5
        + if m.degraded { 40. } else { 0. }
}

fn measured(m: &LinkMetric) -> Option<f32> {
    m.bandwidth_measured.then_some(m.effective_mbps)
}

fn bandwidth_penalty<const N: usize>(limits: [Option<f32>; N]) -> f32 {
    let bottleneck = limits
        .into_iter()
        .flatten()
        .filter(|v| v.is_finite() && *v > 0.)
        .fold(f32::INFINITY, f32::min);
    (20. / bottleneck.max(0.5) - 1.).clamp(0., 10.) * 15.
}

pub(crate) fn direct_cost(m: &LinkMetric) -> f32 {
    base(m) + bandwidth_penalty([measured(m)])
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
    let fixed = base(m) + risk + if sender.is_some() { HOP_PENALTY_MS } else { 0. };
    let cost = |relay: Option<&NodeLinkReport>| {
        fixed
            + bandwidth_penalty([
                measured(m),
                sender.and_then(|n| n.relay_up_mbps),
                relay.and_then(|n| n.relay_down_mbps),
                reverse.and_then(measured),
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
        failing: m.degraded
            || m.loss_rate >= 0.10
            || reverse.is_some_and(|r| r.degraded || r.loss_rate >= 0.10),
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

impl Selection {
    fn consider(
        &mut self,
        local: NodeId,
        graph: &Graph,
        candidate: Vec<NodeId>,
        now: Instant,
    ) -> f32 {
        let (cost, healthy, _) = evaluate(graph, local, &candidate).unwrap();
        if candidate == self.path {
            self.pending = None;
            return cost;
        }
        let old = evaluate(graph, local, &self.path);
        let reason = if let Some((prev, _, failing)) = old
            && !(failing && healthy)
        {
            let better = if self.path.len() == 1 {
                cost + 30. < prev && cost < prev * 0.75
            } else if candidate.len() == 1 {
                cost + 10. < prev || (healthy && cost < prev * 0.95)
            } else {
                cost + 20. < prev && cost < prev * 0.85
            };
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

#[derive(Clone, Debug, serde::Serialize)]
pub struct ComputedPath {
    pub next_hop_node_id: NodeId,
    pub hops_vip: Vec<Ipv4Addr>,
    pub total_cost_ms: f32,
    pub is_direct: bool,
}

impl ComputedPath {
    pub fn forward_header(&self, src_vip: Ipv4Addr) -> Option<ForwardHeader> {
        if self.is_direct || !(2..=MAX_FORWARD_HOPS).contains(&self.hops_vip.len()) {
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
}

pub struct TopologyRouter {
    local: NodeId,
    vip: Ipv4Addr,
    routes: HashMap<NodeId, ComputedPath>,
    edges_metrics: HashMap<(NodeId, NodeId), LinkMetric>,
    selected: HashMap<NodeId, Selection>,
}

impl TopologyRouter {
    pub fn new(local: NodeId, vip: Ipv4Addr) -> Self {
        Self {
            local,
            vip,
            routes: HashMap::new(),
            selected: HashMap::new(),
            edges_metrics: HashMap::new(),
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
            },
        );
        self.edges_metrics.clear();
        for (&id, n) in &nodes {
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
                let terminal = cost + weight.endpoint;
                if best.get(&to).is_none_or(|(c, _)| terminal < *c) {
                    let mut hops = path.clone();
                    hops.push(to);
                    best.insert(to, (terminal, hops));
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
        for (target, (mut cost, candidate)) in best {
            let selected = match self.selected.entry(target) {
                std::collections::hash_map::Entry::Vacant(v) => v.insert(Selection {
                    path: candidate,
                    last_switch_at: now,
                    pending: None,
                }),
                std::collections::hash_map::Entry::Occupied(o) => {
                    let state = o.into_mut();
                    cost = state.consider(self.local, &edges, candidate, now);
                    state
                }
            };
            let path = &selected.path;
            self.routes.insert(
                target,
                ComputedPath {
                    next_hop_node_id: path[0],
                    hops_vip: path.iter().map(|id| nodes[id].virtual_ip).collect(),
                    total_cost_ms: cost,
                    is_direct: path.len() == 1,
                },
            );
        }
    }
}
