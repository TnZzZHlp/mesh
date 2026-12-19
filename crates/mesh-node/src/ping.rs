pub(crate) use crate::forwarding::ping::PingWaiters;
use crate::{NodeRuntimeHandle, forwarding::ping::trace};
use anyhow::{Context, Result, ensure};
use mesh_dataplane::{PeerSession, TopologyRouter};
use mesh_protocol::{HopTrace, NodeId};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::atomic::Ordering,
    time::Duration,
};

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_ips: Vec<String>,
    pub node_id: String,
}

impl PingPeer {
    pub fn new(id: NodeId, virtual_ip: Ipv4Addr, nickname: Option<String>) -> Self {
        Self {
            nickname: nickname.unwrap_or_else(|| id.short_hex()),
            virtual_ip,
            managed_ips: Vec::new(),
            node_id: id.to_hex(),
        }
    }

    pub fn with_managed_ips(mut self, ips: Vec<String>) -> Self {
        self.managed_ips = ips;
        self
    }

    fn matches_ip(&self, ip: IpAddr) -> bool {
        if !self.managed_ips.is_empty() {
            return self.managed_ips.iter().any(|raw| {
                raw.parse::<ipnet::IpNet>()
                    .map(|n| n.addr() == ip)
                    .or_else(|_| raw.parse::<IpAddr>().map(|a| a == ip))
                    .unwrap_or(false)
            });
        }
        matches!(ip, IpAddr::V4(v4) if !self.virtual_ip.is_unspecified() && self.virtual_ip == v4)
    }
}

pub fn resolve(
    target: &str,
    peers: impl IntoIterator<Item = (NodeId, PingPeer)>,
) -> Result<(NodeId, PingPeer)> {
    ensure!(!target.is_empty(), "empty target");
    let target_ip = target.parse::<IpAddr>().ok();
    let mut exact = None;
    let mut prefix = None;
    let mut ambiguous = false;
    for (id, p) in peers {
        if p.nickname == target
            || target_ip.is_some_and(|ip| p.matches_ip(ip))
            || p.node_id == target
        {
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
        let snap = st.snapshot.read().await.clone();
        let fallback_pfx = snap.fallback_v4_prefix();
        let all_peers: Vec<(NodeId, PingPeer)> = snap
            .members
            .iter()
            .map(|m| {
                let ips = m
                    .effective_ips(fallback_pfx)
                    .into_iter()
                    .map(|n| n.to_string())
                    .collect();
                (
                    m.node_id,
                    PingPeer::new(m.node_id, m.virtual_ip, m.nickname.clone())
                        .with_managed_ips(ips),
                )
            })
            .collect();
        let peers: Peers = all_peers
            .iter()
            .filter(|(_, p)| !p.virtual_ip.is_unspecified())
            .map(|(id, p)| (p.virtual_ip, (*id, p.clone())))
            .collect();
        let (id, target) = resolve(
            &req.target,
            all_peers
                .into_iter()
                .filter(|(id, _)| *id != st.local_node_id),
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
            let local_v4 = st
                .local_ips
                .read()
                .await
                .iter()
                .find_map(|n| match n {
                    ipnet::IpNet::V4(v4) => Some(v4.addr()),
                    ipnet::IpNet::V6(_) => None,
                })
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            ensure!(
                !local_v4.is_unspecified()
                    && !target.virtual_ip.is_unspecified()
                    && route.hops_vip.iter().all(|ip| !ip.is_unspecified()),
                "multi-hop mesh ping requires IPv4 VIPs on all hops (direct ping is supported for IPv6-only peers)"
            );
            let traces = topology_trace(&peers, &router, local_v4, &route.hops_vip)?;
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
            return relay(
                &req,
                target,
                &peers,
                &session,
                &st.pings,
                st.mtu.load(Ordering::Acquire),
                traces,
            )
            .await;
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
