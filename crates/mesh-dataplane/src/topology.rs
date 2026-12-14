use mesh_protocol::{
    ForwardHeader, FrameKind, LinkMetric, MAX_FORWARD_HOPS, NodeId, NodeLinkReport,
};
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    net::Ipv4Addr,
};

#[cfg(test)]
mod tests;

pub const HOP_PENALTY_MS: f32 = 20.0;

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
    selected: HashMap<NodeId, Vec<NodeId>>,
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
        let mut nodes: HashMap<_, _> = reports.into_iter().map(|r| (r.node_id, r)).collect();
        nodes.insert(
            self.local,
            NodeLinkReport {
                node_id: self.local,
                virtual_ip: self.vip,
                allow_relay: true,
                links: direct,
                updated_at: 0,
            },
        );
        self.edges_metrics.clear();
        let mut edges = HashMap::new();
        for (&id, n) in &nodes {
            let penalty = if id == self.local {
                0.0
            } else {
                HOP_PENALTY_MS
            };
            let mut out = HashMap::new();
            for m in &n.links {
                let to = m.neighbor_node_id;
                if !m.rtt_ms.is_finite() || !m.loss_rate.is_finite() {
                    continue;
                }
                let cost = m.rtt_ms.max(0.5) + m.loss_rate.clamp(0., 1.) * 300. + penalty;
                if out.get(&to).is_none_or(|&old| cost < old) {
                    self.edges_metrics.insert((id, to), m.clone());
                    out.insert(to, cost);
                }
            }
            if n.allow_relay {
                out.retain(|to, _| *to != self.local && nodes.contains_key(to));
                edges.insert(id, out);
            }
        }

        let mut queue = BinaryHeap::from([Reverse((0u32, self.local, Vec::new()))]);
        let mut distances = HashMap::from([((self.local, 0), 0.0)]);
        let mut best = HashMap::new();
        while let Some(Reverse((bits, id, path))) = queue.pop() {
            let cost = f32::from_bits(bits);
            if cost > distances[&(id, path.len())] {
                continue;
            }
            if id != self.local {
                best.entry(id).or_insert_with(|| (cost, path.clone()));
            }
            if path.len() == MAX_FORWARD_HOPS {
                continue;
            }
            let Some(out) = edges.get(&id) else { continue };
            for (&to, &weight) in out {
                if path.contains(&to) {
                    continue;
                }
                let next = cost + weight;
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
        let previous = std::mem::take(&mut self.selected);
        self.routes.clear();
        for (target, (mut cost, mut path)) in best {
            if let Some(old) = previous.get(&target) {
                let mut from = self.local;
                let old_cost = old.iter().try_fold(0., |sum, to| {
                    let w = edges.get(&from)?.get(to)?;
                    from = *to;
                    Some(sum + w)
                });
                if let Some(c) = old_cost
                    && !(cost + 20. < c && cost < c * 0.85)
                {
                    cost = c;
                    path.clone_from(old);
                }
            }
            self.routes.insert(
                target,
                ComputedPath {
                    next_hop_node_id: path[0],
                    hops_vip: path.iter().map(|id| nodes[id].virtual_ip).collect(),
                    total_cost_ms: cost,
                    is_direct: path.len() == 1,
                },
            );
            self.selected.insert(target, path);
        }
    }
}
