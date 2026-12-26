use crate::forwarding::Sessions;
use crate::path_filter::PathFilter;
use mesh_dataplane::{AddressFamily, PathIdentity, TransportKind};
use mesh_protocol::{CandidateTransport, EndpointCandidate, NodeId};
use mesh_transport::{QuicTransport, TcpPeerListener, connect_tcp_peer_from};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::task::JoinSet;
use tracing::{debug, warn};
pub(crate) async fn accept(
    quic_ep: &Arc<QuicTransport>,
    tcp_listener: &TcpPeerListener,
    sessions: &Arc<Sessions>,
    inner_mtu: &Arc<AtomicU16>,
    filter: PathFilter<'_>,
) {
    const MAX_CONCURRENT_HANDSHAKES: usize = 64;
    const INBOUND_ATTACH_DEADLINE: Duration = Duration::from_secs(15);

    // QUIC accept loop: split raw accept from handshake to prevent unauthenticated head-of-line DoS,
    // and look up the live `sessions` map AFTER authentication so revoked sessions can never accept new paths.
    let quic_accept = async {
        let q = quic_ep.clone();
        let sessions_q = sessions.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
        let mut pending = JoinSet::new();
        loop {
            match q.accept_incoming().await {
                Ok(incoming) => {
                    let remote = incoming.remote_address();
                    let local_ip = incoming.local_ip();
                    if !filter.allows(remote.ip()) || local_ip.is_some_and(|ip| !filter.allows(ip))
                    {
                        incoming.refuse();
                        continue;
                    }
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        debug!(%remote, "quic handshake concurrency limit reached; refusing");
                        incoming.refuse();
                        continue;
                    };
                    while pending.try_join_next().is_some() {}
                    let q_inner = q.clone();
                    let cur_mtu = inner_mtu.load(Ordering::Acquire);
                    let sessions_live = sessions_q.clone();
                    pending.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(INBOUND_ATTACH_DEADLINE, async {
                            let conn = match q_inner.finish_accept(incoming, cur_mtu).await {
                                Ok(conn) => conn,
                                Err(e) => {
                                    debug!(%remote, error = %e, "quic accept handshake error");
                                    return;
                                }
                            };
                            let peer_id = conn.peer_node_id();
                            let remote = conn.remote_addr();
                            let local_ip = conn.local_ip();
                            let sess = sessions_live.read().await.get(&peer_id).cloned();
                            if let Some(sess) = sess {
                                if let Err(e) = sess
                                    .attach_quic_path(
                                        conn,
                                        PathIdentity {
                                            transport: TransportKind::Quic,
                                            family: AddressFamily::from_addr(remote),
                                            local_addr: local_ip.map(|ip| SocketAddr::new(ip, 0)),
                                            remote_addr: remote,
                                        },
                                    )
                                    .await
                                {
                                    debug!(%peer_id, error = %e, "failed to attach accepted QUIC path");
                                }
                            } else {
                                warn!(%peer_id, "rejected QUIC connection from unauthorized/revoked peer");
                                conn.close("unauthorized");
                            }
                        })
                        .await;
                    });
                }
                Err(e) => {
                    debug!(error = %e, "quic accept error");
                    break;
                }
            }
        }
    };

    let tcp_accept = async {
        let sessions_t = sessions.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
        let mut pending = JoinSet::new();
        loop {
            match tcp_listener.accept_raw().await {
                Ok((stream, local, remote)) => {
                    if !filter.allows(local.ip()) || !filter.allows(remote.ip()) {
                        continue;
                    }
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        debug!(%remote, "tcp handshake concurrency limit reached; dropping");
                        continue;
                    };
                    while pending.try_join_next().is_some() {}
                    let sessions_live = sessions_t.clone();
                    let handshake = tcp_listener.finish_accept(stream);
                    pending.spawn(async move {
                        let _permit = permit;
                        let _ = tokio::time::timeout(INBOUND_ATTACH_DEADLINE, async {
                            let conn = match handshake.await {
                                Ok(conn) => conn,
                                Err(e) => {
                                    debug!(%remote, error = %e, "tcp accept handshake error");
                                    return;
                                }
                            };
                            let peer_id = conn.peer_node_id();
                            let sess = sessions_live.read().await.get(&peer_id).cloned();
                            if let Some(sess) = sess {
                                if let Err(e) = sess
                                    .attach_tcp_path(
                                        conn,
                                        PathIdentity {
                                            transport: TransportKind::Tcp,
                                            family: AddressFamily::from_addr(remote),
                                            local_addr: Some(local),
                                            remote_addr: remote,
                                        },
                                    )
                                    .await
                                {
                                    debug!(%peer_id, error = %e, "failed to attach accepted TCP path");
                                }
                            } else {
                                warn!(%peer_id, "rejected TCP connection from unauthorized/revoked peer");
                            }
                        })
                        .await;
                    });
                }
                Err(e) => {
                    debug!(error = %e, "tcp accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    };

    tokio::select! {
        _ = quic_accept => {},
        _ = tcp_accept => {},
    }
}

pub(crate) type Endpoints = HashMap<NodeId, Vec<EndpointCandidate>>;
pub(crate) enum DialReason {
    Retry,
    Refresh,
    NetworkChange,
}

type DialKey = (NodeId, Option<IpAddr>, SocketAddr, TransportKind);

#[derive(Default)]
pub(crate) struct Dials {
    tasks: JoinSet<()>,
    active: HashMap<DialKey, tokio::task::AbortHandle>,
    retry_backoff: HashMap<NodeId, (u32, Instant)>,
    last_candidates: HashMap<NodeId, HashSet<(SocketAddr, CandidateTransport)>>,
    secondary_quic: HashMap<IpAddr, Arc<QuicTransport>>,
}

impl Dials {
    pub fn upgrading(&mut self, peer: NodeId) {
        self.retry_backoff.remove(&peer);
        self.last_candidates.remove(&peer);
    }
    pub fn reset_backoff(&mut self) {
        self.retry_backoff.clear();
        self.secondary_quic.clear();
    }
}

pub(crate) struct Discovery<'a> {
    pub filter: PathFilter<'a>,
    pub sessions: &'a Sessions,
    pub local_node_id: NodeId,
    pub inner_mtu: &'a Arc<AtomicU16>,
    pub tls: &'a Arc<rustls::ClientConfig>,
    pub server_tls: &'a Arc<rustls::ServerConfig>,
}
impl Discovery<'_> {
    pub async fn direct(
        &self,
        pending: &mut Dials,
        endpoints: &Endpoints,
        reason: DialReason,
        idle: bool,
        quic: &Arc<QuicTransport>,
        local_phys_ips: &[IpAddr],
    ) {
        let local_node_id = self.local_node_id;
        let inner_mtu = self.inner_mtu.load(Ordering::Acquire);
        let now = Instant::now();
        while pending.tasks.try_join_next().is_some() {}
        pending.active.retain(|_, task| !task.is_finished());
        match reason {
            DialReason::NetworkChange => {
                pending.retry_backoff.clear();
            }
            DialReason::Refresh => {
                for (&peer_id, cands) in endpoints {
                    let cur: HashSet<(SocketAddr, CandidateTransport)> =
                        cands.iter().map(|c| (c.addr, c.transport)).collect();
                    let changed = pending.last_candidates.get(&peer_id) != Some(&cur);
                    if changed {
                        pending.retry_backoff.remove(&peer_id);
                        pending.last_candidates.insert(peer_id, cur);
                    }
                }
            }
            DialReason::Retry => {}
        }
        pending
            .retry_backoff
            .retain(|peer, _| endpoints.contains_key(peer));
        pending
            .last_candidates
            .retain(|peer, _| endpoints.contains_key(peer));
        for (&peer_id, cands) in endpoints {
            if peer_id == local_node_id {
                continue;
            }
            let Some(sess) = self.sessions.read().await.get(&peer_id).cloned() else {
                continue;
            };
            let active = sess.active_path_count().await;
            if active > 0 {
                pending.retry_backoff.remove(&peer_id);
            }
            if active >= 6
                || (active > 0 && matches!(reason, DialReason::Retry))
                || (idle && active > 0 && matches!(reason, DialReason::Refresh))
            {
                continue;
            }
            if !matches!(reason, DialReason::NetworkChange) && active == 0 {
                if let Some(&(_, next_allowed)) = pending.retry_backoff.get(&peer_id)
                    && now < next_allowed
                {
                    continue;
                }
            }
            let had_inflight_dial = pending.active.keys().any(|(p, _, _, _)| *p == peer_id);
            let mut spawned_any = false;
            for cand in cands {
                let kind = match cand.transport {
                    CandidateTransport::Quic => TransportKind::Quic,
                    CandidateTransport::Tcp => TransportKind::Tcp,
                };
                let mut matching_locals = self.filter.sources(local_phys_ips, cand.addr.ip());
                let network_change = matches!(reason, DialReason::NetworkChange);
                if network_change
                    && matching_locals == [None]
                    && sess
                        .has_active_path_matching(None, cand.addr.ip(), kind)
                        .await
                {
                    matching_locals = local_phys_ips
                        .iter()
                        .copied()
                        .filter(|ip| ip.is_ipv4() == cand.addr.is_ipv4() && self.filter.allows(*ip))
                        .map(Some)
                        .collect();
                }
                for local_ip in matching_locals {
                    if sess.has_active_path_with_policy(
                        local_ip,
                        cand.addr.ip(),
                        kind,
                        network_change,
                    ) {
                        continue;
                    }
                    let addr = cand.addr;
                    let key = (peer_id, local_ip, addr, kind);
                    if pending.active.contains_key(&key) {
                        continue;
                    }
                    let s = sess.clone();
                    let q = if let (TransportKind::Quic, Some(lip)) = (kind, local_ip) {
                        match pending.secondary_quic.get(&lip).cloned() {
                            Some(ep) => ep,
                            None => match QuicTransport::bind(
                                SocketAddr::new(lip, 0),
                                self.server_tls.clone(),
                                self.tls.clone(),
                            ) {
                                Ok(ep) => {
                                    let ep = Arc::new(ep);
                                    pending.secondary_quic.insert(lip, ep.clone());
                                    ep
                                }
                                Err(e) => {
                                    debug!(%lip, error = %e, "failed to bind secondary QUIC endpoint");
                                    continue;
                                }
                            },
                        }
                    } else {
                        quic.clone()
                    };
                    let tls = self.tls.clone();
                    let stagger = if local_node_id > peer_id {
                        Duration::from_millis(1200)
                    } else {
                        Duration::ZERO
                    };
                    let task = pending.tasks.spawn(async move {
                        if !stagger.is_zero() {
                            tokio::time::sleep(stagger).await;
                            if s.has_active_path_with_policy(
                                local_ip,
                                addr.ip(),
                                kind,
                                network_change,
                            ) {
                                return;
                            }
                        }
                        let _ = tokio::time::timeout(Duration::from_secs(6), async {
                            match kind {
                                TransportKind::Quic => {
                                    if let Ok(conn) = q.connect(addr, peer_id, inner_mtu).await
                                        && let Err(e) = s
                                            .attach_quic_path_with_policy(
                                                conn,
                                                PathIdentity {
                                                    transport: TransportKind::Quic,
                                                    family: AddressFamily::from_addr(addr),
                                                    local_addr: local_ip
                                                        .map(|ip| SocketAddr::new(ip, 0)),
                                                    remote_addr: addr,
                                                },
                                                network_change,
                                            )
                                            .await
                                    {
                                        debug!(%peer_id, %addr, error = %e, "attach dialed QUIC path failed");
                                    }
                                }
                                TransportKind::Tcp => {
                                    if let Ok(conn) = connect_tcp_peer_from(
                                        local_ip, addr, peer_id, tls, inner_mtu,
                                    )
                                    .await
                                        && let Err(e) = s
                                            .attach_tcp_path_with_policy(
                                                conn,
                                                PathIdentity {
                                                    transport: TransportKind::Tcp,
                                                    family: AddressFamily::from_addr(addr),
                                                    local_addr: local_ip
                                                        .map(|ip| SocketAddr::new(ip, 0)),
                                                    remote_addr: addr,
                                                },
                                                network_change,
                                            )
                                            .await
                                    {
                                        debug!(%peer_id, %addr, error = %e, "attach dialed TCP path failed");
                                    }
                                }
                            }
                        })
                        .await;
                    });
                    pending.active.insert(key, task);
                    spawned_any = true;
                }
            }
            if !matches!(reason, DialReason::NetworkChange)
                && active == 0
                && spawned_any
                && !had_inflight_dial
            {
                let attempts = pending
                    .retry_backoff
                    .get(&peer_id)
                    .map_or(0, |(a, _)| *a)
                    .saturating_add(1);
                let delay_ms = match attempts {
                    1 => 1_500,
                    2 => 3_000,
                    3 => 6_000,
                    4 => 15_000,
                    _ => 30_000,
                };
                pending
                    .retry_backoff
                    .insert(peer_id, (attempts, now + Duration::from_millis(delay_ms)));
            }
        }
    }
}
