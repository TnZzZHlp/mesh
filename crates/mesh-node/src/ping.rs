pub(crate) use crate::forwarding::ping::PingWaiters;
use crate::{NodeRuntimeHandle, forwarding::ping::trace};
use anyhow::{Context, Result, ensure};
use mesh_dataplane::{PeerSession, TopologyRouter};
use mesh_protocol::{HopTrace, NodeId};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::Ipv4Addr, sync::atomic::Ordering, time::Duration};

pub use mesh_dataplane::PathProbeResult as PingPathInfo;

#[derive(Serialize, Deserialize, Debug)]
pub struct PingRequest {
    pub target: String,
    #[serde(default)]
    pub seq: u32,
    pub timeout_ms: u64,
    #[serde(default)]
    pub all_paths: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PingPeer {
    pub nickname: String,
    pub virtual_ip: Ipv4Addr,
    pub node_id: String,
}

impl PingPeer {
    pub fn new(id: NodeId, virtual_ip: Ipv4Addr, nickname: Option<String>) -> Self {
        Self {
            nickname: nickname.unwrap_or_else(|| id.short_hex()),
            virtual_ip,
            node_id: id.to_hex(),
        }
    }
}

pub fn resolve(
    target: &str,
    peers: impl IntoIterator<Item = (NodeId, PingPeer)>,
) -> Result<(NodeId, PingPeer)> {
    ensure!(!target.is_empty(), "empty target");
    let vip = target.parse::<Ipv4Addr>().ok();
    let mut exact = None;
    let mut prefix = None;
    let mut ambiguous = false;
    for (id, p) in peers {
        if p.nickname == target || Some(p.virtual_ip) == vip || p.node_id == target {
            ensure!(exact.is_none(), "ambiguous target");
            exact = Some((id, p));
        } else if p.node_id.starts_with(target) {
            ambiguous = prefix.replace((id, p)).is_some();
        }
    }
    if let Some(peer) = exact {
        return Ok(peer);
    }
    ensure!(!ambiguous, "ambiguous node ID prefix");
    prefix.context("unknown peer")
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PingHopInfo {
    pub from: PingPeer,
    pub to: PingPeer,
    #[serde(flatten)]
    pub trace: HopTrace,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PingResponse {
    pub seq: u32,
    pub target: PingPeer,
    pub mode: String,
    pub active_paths: usize,
    pub rtt_ms: Option<f64>,
    pub estimated_rtt_ms: Option<f64>,
    pub error: Option<String>,
    pub paths: Vec<PingPathInfo>,
    pub forward_hops: Vec<PingHopInfo>,
    pub return_hops: Vec<PingHopInfo>,
    pub return_symmetric: Option<bool>,
}

impl PingResponse {
    fn new(req: &PingRequest, target: PingPeer, mode: &str) -> Self {
        Self {
            seq: req.seq,
            target,
            mode: mode.into(),
            active_paths: 0,
            rtt_ms: None,
            estimated_rtt_ms: None,
            error: None,
            paths: vec![],
            forward_hops: vec![],
            return_hops: vec![],
            return_symmetric: None,
        }
    }

    pub async fn direct(
        req: &PingRequest,
        target: PingPeer,
        session: &PeerSession,
    ) -> Result<Self> {
        let mut response = Self::new(req, target, "direct-live");
        let timeout = Duration::from_millis(req.timeout_ms);
        response.active_paths = session.active_path_count().await;
        ensure!(response.active_paths > 0, "unreachable: no active paths");
        response.paths = if req.all_paths {
            session.probe_all_paths(timeout).await
        } else {
            vec![session.probe_selected_path(timeout).await?]
        };
        ensure!(!response.paths.is_empty(), "unreachable: no active paths");
        if response.paths.len() == 1 {
            response.rtt_ms = response.paths[0].rtt_ms;
            response.error = response.paths[0].error.clone();
        }
        Ok(response)
    }
}

type Peers = HashMap<Ipv4Addr, (NodeId, PingPeer)>;

fn enrich(peers: &Peers, traces: Vec<HopTrace>) -> Result<Vec<PingHopInfo>> {
    traces
        .into_iter()
        .map(|trace| {
            Ok(PingHopInfo {
                from: peers
                    .get(&trace.from_vip)
                    .context("unknown hop source")?
                    .1
                    .clone(),
                to: peers
                    .get(&trace.to_vip)
                    .context("unknown hop destination")?
                    .1
                    .clone(),
                trace,
            })
        })
        .collect()
}

pub(crate) fn topology_trace(
    peers: &Peers,
    router: &TopologyRouter,
    local: Ipv4Addr,
    hops: &[Ipv4Addr],
) -> Result<Vec<HopTrace>> {
    let mut from_vip = local;
    let mut traces = vec![];
    for &to_vip in hops {
        let from = peers.get(&from_vip).context("stale route")?.0;
        let to = peers.get(&to_vip).context("stale route")?.0;
        let metric = router.edge_metric(from, to);
        traces.push(HopTrace {
            from_vip,
            to_vip,
            transport: "unknown".into(),
            family: "unknown".into(),
            local_addr: None,
            remote_addr: None,
            link_rtt_ms: metric.map(|m| m.rtt_ms),
            loss_rate: metric.map(|m| m.loss_rate),
            effective_mbps: metric.map(|m| m.effective_mbps),
            hop_overhead_us: None,
        });
        from_vip = to_vip;
    }
    Ok(traces)
}

impl NodeRuntimeHandle {
    pub async fn ping(&self, req: PingRequest) -> Result<PingResponse> {
        let st = &self.diagnostics;
        ensure!(
            !st.policy_expired.load(Ordering::Relaxed),
            "network policy expired"
        );
        let peers: Peers = st
            .snapshot
            .read()
            .await
            .members
            .iter()
            .map(|m| {
                (
                    m.virtual_ip,
                    (
                        m.node_id,
                        PingPeer::new(m.node_id, m.virtual_ip, m.nickname.clone()),
                    ),
                )
            })
            .collect();
        let (id, target) = resolve(
            &req.target,
            peers
                .values()
                .filter(|(id, _)| *id != st.local_node_id)
                .cloned(),
        )?;
        let direct = st.sessions.read().await.get(&id).cloned();
        let router = st.topology.read().await;
        let route = router.routes().get(&id);
        if route.is_some_and(|r| !r.available) {
            anyhow::bail!("unreachable: manual path unavailable");
        }
        if req.all_paths
            && route.is_none_or(|r| r.mode != mesh_dataplane::RouteMode::Manual)
            && let Some(session) = direct.as_ref()
            && session.active_path_count().await > 0
        {
            drop(router);
            return PingResponse::direct(&req, target, session).await;
        }
        if let Some(route) = route.filter(|r| !r.is_direct) {
            let next = route.next_hop_node_id;
            let traces = topology_trace(&peers, &router, st.local_ip, &route.hops_vip)?;
            ensure!(
                route.hops_vip.last() == Some(&target.virtual_ip)
                    && route
                        .hops_vip
                        .first()
                        .and_then(|ip| peers.get(ip))
                        .is_some_and(|(id, _)| *id == next),
                "stale route"
            );
            drop(router);
            let session = st
                .sessions
                .read()
                .await
                .get(&next)
                .cloned()
                .context("unreachable: missing relay")?;
            return relay(&req, target, &peers, &session, &st.pings, st.mtu, traces).await;
        }
        drop(router);
        if let Some(session) = direct
            && session.active_path_count().await > 0
        {
            return PingResponse::direct(&req, target, &session).await;
        }
        anyhow::bail!("unreachable: no active route")
    }
}

pub(crate) async fn relay(
    req: &PingRequest,
    target: PingPeer,
    peers: &Peers,
    session: &PeerSession,
    pings: &PingWaiters,
    mtu: u16,
    mut traces: Vec<HopTrace>,
) -> Result<PingResponse> {
    let first = traces.first().context("empty route")?;
    let local = first.from_vip;
    let mut response = PingResponse::new(req, target, "relay-e2e");
    if !session.peer_supports_mesh_ping() {
        response.mode = "relay-topology-fallback".into();
        let result = session
            .probe_selected_path(Duration::from_millis(req.timeout_ms))
            .await?;
        traces[0] = trace(local, first.to_vip, &result.path);
        traces[0].link_rtt_ms = result.rtt_ms.map(|v| v as f32);
        response.error = result.error;
        response.estimated_rtt_ms = traces.iter().map(|h| h.link_rtt_ms.map(f64::from)).sum();
        if response.error.is_none() && response.estimated_rtt_ms.is_none() {
            response.error = Some("incomplete topology metrics".into());
        }
    } else {
        let hops = traces.iter().map(|h| h.to_vip).collect();
        match pings.exchange(req, local, hops, session, mtu).await {
            Ok((reply, rtt)) => {
                ensure!(
                    reply.forward_trace.len() == traces.len()
                        && reply
                            .forward_trace
                            .iter()
                            .zip(&traces)
                            .all(|(a, b)| a.from_vip == b.from_vip && a.to_vip == b.to_vip),
                    "invalid forward trace"
                );
                traces = reply.forward_trace;
                response.rtt_ms = Some(rtt);
                response.return_symmetric = Some(
                    traces.iter().map(|h| (h.from_vip, h.to_vip)).eq(reply
                        .return_trace
                        .iter()
                        .rev()
                        .map(|h| (h.to_vip, h.from_vip))),
                );
                response.return_hops = enrich(peers, reply.return_trace)?;
            }
            Err(e) => response.error = Some(e.to_string()),
        }
    }
    response.forward_hops = enrich(peers, traces)?;
    Ok(response)
}
