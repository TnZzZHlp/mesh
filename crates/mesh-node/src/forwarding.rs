use bytes::Bytes;
use mesh_dataplane::{ForwardRxHandler, PeerSession};
use mesh_protocol::{
    FrameKind, NetworkSnapshot, NodeId, NodeTag, advance_forward_frame, advance_forward_v2_frame,
    decode_forward_frame, decode_forward_v2_frame, parse_ip, parse_ip_source,
    verify_forward_v2_mac,
};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
};
use tokio::sync::{RwLock, mpsc};

pub(crate) mod ping;
#[cfg(test)]
mod tests;

pub type Sessions = RwLock<HashMap<NodeId, Arc<PeerSession>>>;
pub type VipMap = HashMap<Ipv4Addr, NodeId>;
pub type TagMap = HashMap<NodeTag, NodeId>;

pub fn members(snapshot: &NetworkSnapshot) -> VipMap {
    snapshot
        .members
        .iter()
        .filter_map(|m| m.primary_ipv4().map(|ip| (ip, m.node_id)))
        .collect()
}

pub fn member_tags(snapshot: &NetworkSnapshot) -> TagMap {
    snapshot
        .members
        .iter()
        .map(|m| (m.node_id.tag(), m.node_id))
        .collect()
}

pub async fn refresh_topology(
    client: &mesh_control::ControlClient,
    uuid: &str,
    local: NodeId,
    allow_relay: bool,
    relay_up_mbps: Option<f32>,
    relay_down_mbps: Option<f32>,
    ttl_secs: u32,
    sessions: &Sessions,
    vip_to_node: &RwLock<VipMap>,
    tag_to_node: &RwLock<TagMap>,
    router: &RwLock<mesh_dataplane::TopologyRouter>,
    cached_reports: &mut Vec<mesh_protocol::NodeLinkReport>,
) -> Result<(), mesh_control::ControlError> {
    let mut links = Vec::new();
    let peers = sessions.read().await.clone();
    for session in peers.values() {
        if let Some(metric) = session.best_direct_link_metric().await {
            links.push(metric);
        }
    }
    match client
        .report_links(
            uuid,
            local,
            allow_relay,
            relay_up_mbps,
            relay_down_mbps,
            links.clone(),
            ttl_secs,
        )
        .await
    {
        Ok(()) => {}
        Err(e @ mesh_control::ControlError::MemberRevoked(_)) => return Err(e),
        Err(e) => tracing::debug!(error=%e,"link report failed"),
    }
    match client.get_topology(uuid).await {
        Ok(fresh) => *cached_reports = fresh,
        Err(e @ mesh_control::ControlError::MemberRevoked(_)) => return Err(e),
        Err(e) => {
            tracing::debug!(error=%e, "get_topology failed; keeping cached topology reports");
        }
    }
    let mut reports = cached_reports.clone();
    {
        let tags = tag_to_node.read().await;
        let vips = vip_to_node.read().await;
        let active_ids: HashSet<NodeId> = tags.values().copied().collect();
        let node_to_vip: HashMap<NodeId, Ipv4Addr> =
            vips.iter().map(|(&ip, &id)| (id, ip)).collect();
        reports.retain(|r| active_ids.contains(&r.node_id));
        for r in &mut reports {
            r.virtual_ip = node_to_vip
                .get(&r.node_id)
                .copied()
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
        }
        let known: HashSet<_> = reports.iter().map(|r| r.node_id).collect();
        for &node_id in &active_ids {
            if !known.contains(&node_id) {
                reports.push(mesh_protocol::NodeLinkReport {
                    relay_up_mbps: None,
                    relay_down_mbps: None,
                    node_id,
                    virtual_ip: node_to_vip
                        .get(&node_id)
                        .copied()
                        .unwrap_or(Ipv4Addr::UNSPECIFIED),
                    allow_relay: false,
                    links: vec![],
                    updated_at: 0,
                    supports_forward_v2: false,
                });
            }
        }
    }
    router.write().await.update(reports, links);
    Ok(())
}

pub struct Forwarder {
    pub(crate) pings: crate::ping::PingWaiters,
    pub topology: Arc<RwLock<mesh_dataplane::TopologyRouter>>,
    pub local: Arc<RwLock<Ipv4Addr>>,
    pub local_node: NodeId,
    pub mtu: Arc<AtomicU16>,
    pub allow_relay: bool,
    pub expired: Arc<AtomicBool>,
    pub members: Arc<RwLock<VipMap>>,
    pub tags: Arc<RwLock<TagMap>>,
    pub pair_keys: Arc<RwLock<HashMap<NodeId, [u8; 32]>>>,
    pub routing_table: Option<Arc<RwLock<mesh_tun::RoutingTable>>>,
    pub sessions: Weak<Sessions>,
    pub fast_sink: Option<mesh_dataplane::FastRxSink>,
    pub inbound: mpsc::Sender<(NodeId, Bytes)>,
}

impl Forwarder {
    #[cfg(test)]
    pub fn start(self) -> ForwardRxHandler {
        self.start_with_drops(Arc::new(std::sync::atomic::AtomicU64::new(0)))
    }

    pub fn start_with_drops(self, drops: Arc<std::sync::atomic::AtomicU64>) -> ForwardRxHandler {
        let (tx, mut rx) = mpsc::channel::<(NodeId, Bytes)>(4096);
        let drops_rx = drops.clone();
        tokio::spawn(async move {
            while let Some((peer, frame)) = rx.recv().await {
                self.receive(peer, frame, &drops_rx).await;
            }
        });
        Arc::new(move |peer, frame| {
            if tx.try_send((peer, frame)).is_err() {
                drops.fetch_add(1, Ordering::Relaxed);
            }
        })
    }

    async fn deliver_final(
        &self,
        src: NodeId,
        payload: &[u8],
        frame: &Bytes,
        drops: &std::sync::atomic::AtomicU64,
    ) {
        if let Some(ref rt) = self.routing_table {
            let Ok(src_ip) = parse_ip_source(payload) else {
                drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if !rt
                .read()
                .await
                .is_member_or_subnet_source_authorized(&src, src_ip)
            {
                drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        if let Some(ref sink) = self.fast_sink
            && sink(src, payload)
        {
            return;
        }
        if self
            .inbound
            .try_send((src, frame.slice(frame.len() - payload.len()..)))
            .is_err()
        {
            drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn receive(&self, peer: NodeId, frame: Bytes, drops: &std::sync::atomic::AtomicU64) {
        if self.expired.load(Ordering::Relaxed) {
            return;
        }
        let mtu = self.mtu.load(Ordering::Acquire);
        if frame.first() == Some(&(FrameKind::Ping as u8)) {
            if let Ok(ping) = mesh_protocol::decode_ping_frame(&frame, mtu) {
                let _ = self.receive_ping(peer, ping).await;
            }
            return;
        }
        if frame.first() == Some(&(FrameKind::ForwardV2 as u8)) {
            self.receive_v2(peer, frame, mtu, drops).await;
            return;
        }
        let Ok((h, payload)) = decode_forward_frame(&frame, mtu) else {
            return;
        };
        let i = h.hop_idx as usize;
        let local_vip = *self.local.read().await;
        let members = self.members.read().await;
        if members.get(&h.hops[i]) != Some(&self.local_node) && h.hops[i] != local_vip {
            return;
        }
        let Some(&src) = members.get(&h.src_vip) else {
            return;
        };
        let previous = if i == 0 { h.src_vip } else { h.hops[i - 1] };
        if members.get(&previous) != Some(&peer) {
            return;
        }
        if h.hop_idx + 1 == h.hop_count {
            drop(members);
            // Reject unauthenticated V1 frames whenever we have a derived V2 pair key for `src`,
            // preventing malicious relays from downgrading V2 traffic to spoofed V1 frames.
            if self.pair_keys.read().await.contains_key(&src) {
                drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            self.deliver_final(src, payload, &frame, drops).await;
            return;
        }
        if !self.allow_relay {
            return;
        }
        let Ok((vip, next)) = advance_forward_frame(&frame, mtu) else {
            return;
        };
        let Some(&id) = members.get(&vip) else { return };
        drop(members);
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let session = sessions.read().await.get(&id).cloned();
        if let Some(session) = session {
            let interactive = parse_ip(payload).is_ok_and(|p| p.is_interactive_hint);
            if session.send_raw_frame(next, interactive).await.is_err() {
                drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn receive_v2(
        &self,
        peer: NodeId,
        frame: Bytes,
        mtu: u16,
        drops: &std::sync::atomic::AtomicU64,
    ) {
        let Ok((h, payload)) = decode_forward_v2_frame(&frame, mtu) else {
            return;
        };
        let i = h.hop_idx as usize;
        if h.hops[i] != self.local_node.tag() {
            return;
        }
        let tags = self.tags.read().await;
        let Some(&src) = tags.get(&h.src_tag) else {
            return;
        };
        let previous = if i == 0 { h.src_tag } else { h.hops[i - 1] };
        if tags.get(&previous) != Some(&peer) {
            return;
        }
        if h.hop_idx + 1 == h.hop_count {
            drop(tags);
            // Verify end-to-end cryptographic source authentication tag (prevents relay spoofing/tampering).
            let pair_key = self.pair_keys.read().await.get(&src).copied();
            let Some(key) = pair_key else {
                drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let dst_tag = self.local_node.tag();
            if !verify_forward_v2_mac(&key, &h.src_tag, &dst_tag, payload, &h.auth_tag) {
                drops.fetch_add(1, Ordering::Relaxed);
                return;
            }
            self.deliver_final(src, payload, &frame, drops).await;
            return;
        }
        if !self.allow_relay {
            return;
        }
        let Ok((next_tag, next)) = advance_forward_v2_frame(&frame, mtu) else {
            return;
        };
        let Some(&id) = tags.get(&next_tag) else {
            return;
        };
        drop(tags);
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let session = sessions.read().await.get(&id).cloned();
        if let Some(session) = session {
            if !session.peer_supports_forward_v2() {
                return;
            }
            let interactive = parse_ip(payload).is_ok_and(|p| p.is_interactive_hint);
            if session.send_raw_frame(next, interactive).await.is_err() {
                drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
