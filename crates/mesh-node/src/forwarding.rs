use bytes::Bytes;
use mesh_dataplane::{ForwardRxHandler, PeerSession};
use mesh_protocol::{
    NetworkSnapshot, NodeId, advance_forward_frame, decode_forward_frame, parse_ipv4,
};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{RwLock, mpsc};

pub(crate) mod ping;
#[cfg(test)]
mod tests;

pub type Sessions = RwLock<HashMap<NodeId, Arc<PeerSession>>>;
pub type VipMap = HashMap<Ipv4Addr, NodeId>;

pub fn members(snapshot: &NetworkSnapshot) -> VipMap {
    snapshot
        .members
        .iter()
        .map(|m| (m.virtual_ip, m.node_id))
        .collect()
}

pub async fn refresh_topology(
    client: &mesh_control::ControlClient,
    uuid: &str,
    local: NodeId,
    allow_relay: bool,
    relay_up_mbps: Option<f32>,
    relay_down_mbps: Option<f32>,
    sessions: &Sessions,
    vip_to_node: &RwLock<VipMap>,
    router: &RwLock<mesh_dataplane::TopologyRouter>,
    cached_reports: &mut Vec<mesh_protocol::NodeLinkReport>,
) {
    let mut links = Vec::new();
    let peers = sessions.read().await.clone();
    for session in peers.values() {
        if let Some(metric) = session.best_direct_link_metric().await {
            links.push(metric);
        }
    }
    if let Err(e) = client
        .report_links(
            uuid,
            local,
            allow_relay,
            relay_up_mbps,
            relay_down_mbps,
            links.clone(),
            90,
        )
        .await
    {
        tracing::debug!(error=%e,"link report failed");
    }
    match client.get_topology(uuid).await {
        Ok(fresh) => *cached_reports = fresh,
        Err(e) => {
            tracing::debug!(error=%e, "get_topology failed; keeping cached topology reports");
        }
    }
    let mut reports = cached_reports.clone();
    {
        let members = vip_to_node.read().await;
        reports.retain(|r| members.get(&r.virtual_ip) == Some(&r.node_id));
        let known: std::collections::HashSet<_> = reports.iter().map(|r| r.node_id).collect();
        for (&virtual_ip, &node_id) in members.iter() {
            if !known.contains(&node_id) {
                reports.push(mesh_protocol::NodeLinkReport {
                    relay_up_mbps: None,
                    relay_down_mbps: None,
                    node_id,
                    virtual_ip,
                    allow_relay: false,
                    links: vec![],
                    updated_at: 0,
                });
            }
        }
    }
    router.write().await.update(reports, links);
}

pub struct Forwarder {
    pub(crate) pings: crate::ping::PingWaiters,
    pub topology: Arc<RwLock<mesh_dataplane::TopologyRouter>>,
    pub local: Ipv4Addr,
    pub mtu: u16,
    pub allow_relay: bool,
    pub expired: Arc<AtomicBool>,
    pub members: Arc<RwLock<VipMap>>,
    pub routing_table: Option<Arc<RwLock<mesh_tun::RoutingTable>>>,
    pub sessions: Weak<Sessions>,
    pub fast_sink: Option<mesh_dataplane::FastRxSink>,
    pub inbound: mpsc::Sender<(NodeId, Bytes)>,
}

impl Forwarder {
    pub fn start(self) -> ForwardRxHandler {
        let (tx, mut rx) = mpsc::channel::<(NodeId, Bytes)>(4096);
        tokio::spawn(async move {
            while let Some((peer, frame)) = rx.recv().await {
                self.receive(peer, frame).await;
            }
        });
        Arc::new(move |peer, frame| {
            let _ = tx.try_send((peer, frame));
        })
    }

    async fn receive(&self, peer: NodeId, frame: Bytes) {
        if self.expired.load(Ordering::Relaxed) {
            return;
        }
        if frame.first() == Some(&(mesh_protocol::FrameKind::Ping as u8)) {
            if let Ok(ping) = mesh_protocol::decode_ping_frame(&frame, self.mtu) {
                let _ = self.receive_ping(peer, ping).await;
            }
            return;
        }
        let Ok((h, payload)) = decode_forward_frame(&frame, self.mtu) else {
            return;
        };
        let i = h.hop_idx as usize;
        if h.hops[i] != self.local {
            return;
        }
        let members = self.members.read().await;
        let Some(&src) = members.get(&h.src_vip) else {
            return;
        };
        let previous = if i == 0 { h.src_vip } else { h.hops[i - 1] };
        if members.get(&previous) != Some(&peer) {
            return;
        }
        if h.hop_idx + 1 == h.hop_count {
            drop(members);
            if let Some(ref rt) = self.routing_table {
                let Ok(src_ip) = mesh_protocol::parse_ipv4_source(payload) else {
                    return;
                };
                if !rt
                    .read()
                    .await
                    .is_member_or_subnet_source_authorized(&src, src_ip)
                {
                    return;
                }
            }
            if let Some(ref sink) = self.fast_sink
                && sink(src, payload)
            {
                return;
            }
            let _ = self
                .inbound
                .send((src, frame.slice(frame.len() - payload.len()..)))
                .await;
            return;
        }
        if !self.allow_relay {
            return;
        }
        let Ok((vip, next)) = advance_forward_frame(&frame, self.mtu) else {
            return;
        };
        let Some(&id) = members.get(&vip) else { return };
        drop(members);
        let Some(sessions) = self.sessions.upgrade() else {
            return;
        };
        let session = sessions.read().await.get(&id).cloned();
        if let Some(session) = session {
            let interactive = parse_ipv4(payload).is_ok_and(|p| p.is_interactive_hint);
            let _ = session.send_raw_frame(next, interactive).await;
        }
    }
}
