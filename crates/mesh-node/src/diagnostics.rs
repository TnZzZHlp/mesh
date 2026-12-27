use crate::NodeRuntimeHandle;
use chrono::Utc;
use ipnet::IpNet;
use mesh_dataplane::{PathDiagnostic, PeerSession};
use mesh_protocol::{NetworkSnapshot, NodeId};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering},
    },
};
use tokio::sync::RwLock;
#[derive(Clone)]
pub(crate) struct Diagnostics {
    pub(crate) pings: crate::ping::PingWaiters,
    pub(crate) topology: Arc<RwLock<mesh_dataplane::TopologyRouter>>,
    pub(crate) local_node_id: NodeId,
    pub(crate) local_ips: Arc<RwLock<Vec<IpNet>>>,
    pub(crate) pair_keys: Arc<RwLock<HashMap<NodeId, [u8; 32]>>>,
    pub(crate) mtu: Arc<AtomicU16>,
    pub(crate) policy_issued_at: Arc<AtomicI64>,
    pub(crate) policy_expired: Arc<AtomicBool>,
    pub(crate) tun_attached: Arc<AtomicBool>,
    pub(crate) datagram_drops: Arc<AtomicU64>,
    pub(crate) sessions: Arc<RwLock<HashMap<NodeId, Arc<PeerSession>>>>,
    pub(crate) snapshot: Arc<RwLock<NetworkSnapshot>>,
    pub(crate) routing_table: Arc<RwLock<mesh_tun::RoutingTable>>,
    pub(crate) exit_node: Arc<RwLock<Option<NodeId>>>,
    pub(crate) policy_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Serialize)]
struct DynamicPeerView {
    nickname: String,
    node_id: String,
    virtual_ip: String,
    managed_ips: Vec<String>,
    paths: Vec<PathDiagnostic>,
}

impl NodeRuntimeHandle {
    pub async fn topology(&self) -> serde_json::Value {
        let st = &self.diagnostics;
        let router = st.topology.read().await;
        serde_json::Value::Array(router.routes().iter().map(|(id,path)| {
            serde_json::json!({
                "target":id.to_hex(),
                "next_hop":path.next_hop_node_id.to_hex(),
                "hops":path.hops_vip,
                "mode":path.mode,
                "manual_source":path.manual_source,
                "available":path.available,
                "cost_ms":(path.available && path.total_cost_ms.is_finite()).then_some(path.total_cost_ms),
                "is_direct":path.is_direct
            })
        }).collect())
    }

    pub async fn snapshot(&self) -> serde_json::Value {
        let st = &self.diagnostics;
        let (
            snap,
            policy_expired,
            configured_exit,
            effective_exit,
            exit_ipv4_active,
            exit_ipv6_active,
            bypass_count,
            private,
            sources,
        ) = {
            let _guard = st.policy_lock.lock().await;
            let table = st.routing_table.read().await;
            let rules = self.exit_policy.rules.read().await;
            (
                st.snapshot.read().await.clone(),
                st.policy_expired.load(Ordering::Relaxed),
                *st.exit_node.read().await,
                table.exit_node(),
                table.exit_v4_enabled(),
                table.exit_v6_enabled(),
                table.exit_bypass_count(),
                rules.config.bypass_private,
                rules.sources.clone(),
            )
        };
        let sessions = st.sessions.read().await;
        let mut peers = Vec::new();
        for m in &snap.members {
            if m.node_id == st.local_node_id {
                continue;
            }
            let paths = if let Some(sess) = sessions.get(&m.node_id) {
                sess.diagnostics().await
            } else {
                vec![]
            };
            let fallback_pfx = snap.fallback_v4_prefix();
            let managed_ips: Vec<String> = m
                .effective_ips(fallback_pfx)
                .into_iter()
                .map(|n| n.to_string())
                .collect();
            peers.push(DynamicPeerView {
                nickname: m.nickname.clone().unwrap_or_else(|| m.node_id.short_hex()),
                node_id: m.node_id.to_hex(),
                virtual_ip: m
                    .primary_ipv4()
                    .map(|ip| ip.to_string())
                    .or_else(|| m.primary_ipv6().map(|ip| ip.to_string()))
                    .unwrap_or_default(),
                managed_ips,
                paths,
            });
        }
        let exit_status = match (configured_exit, policy_expired, effective_exit) {
            (None, _, _) => "disabled",
            (Some(_), true, _) => "policy_expired",
            (Some(_), false, None) => "not_member",
            (Some(_), false, Some(exit_id)) => {
                let exit_hex = exit_id.to_hex();
                let reachable = peers.iter().any(|p| {
                    p.node_id == exit_hex
                        && p.paths.iter().any(|path| {
                            matches!(
                                path.state,
                                mesh_dataplane::PathState::Healthy
                                    | mesh_dataplane::PathState::Degraded
                            )
                        })
                });
                if reachable { "active" } else { "unreachable" }
            }
        };
        let local_ips = st.local_ips.read().await.clone();
        let local_ip = local_ips
            .iter()
            .find_map(|n| match n {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let local_ips_str: Vec<String> = local_ips.iter().map(ToString::to_string).collect();
        serde_json::json!({
            "local_node_id": st.local_node_id.to_hex(),
            "local_ip": local_ip.to_string(),
            "local_ips": local_ips_str,
            "mtu": st.mtu.load(Ordering::Acquire),
            "revision": snap.revision,
            "policy_expired": policy_expired,
            "tun_attached": st.tun_attached.load(Ordering::Acquire),
            "exit_node": effective_exit.map(|id| id.to_hex()),
            "exit_ipv4_active": exit_ipv4_active,
            "exit_ipv6_active": exit_ipv6_active,
            "exit_bypass_count": bypass_count,
            "exit_bypass_private": private,
            "exit_bypass_sources": sources,
            "configured_exit_node": configured_exit.map(|id| id.to_hex()),
            "effective_exit_node": effective_exit.map(|id| id.to_hex()),
            "exit_status": exit_status,
            "peers": peers
        })
    }

    pub async fn routes(&self) -> serde_json::Value {
        let st = &self.diagnostics;
        let snap = st.snapshot.read().await;
        serde_json::json!({
            "overlay_cidrs": snap.overlay_cidrs().iter().map(ToString::to_string).collect::<Vec<_>>(),
            "revision": snap.revision,
            "routes": snap.routes
        })
    }

    pub async fn metrics(&self) -> String {
        let st = &self.diagnostics;
        let sessions = st.sessions.read().await;
        let now = Utc::now().timestamp();
        let policy_age = (now - st.policy_issued_at.load(Ordering::Relaxed)).max(0);
        let drops = st.datagram_drops.load(Ordering::Relaxed);

        let mut out = String::new();
        out.push_str("# TYPE mesh_path_rx_bytes counter\n");
        out.push_str("# TYPE mesh_path_rtt_ms gauge\n");
        out.push_str("# TYPE mesh_path_queue_delay_ms gauge\n");
        out.push_str("# TYPE mesh_path_switch_total counter\n");
        out.push_str("# TYPE mesh_datagram_drop_total counter\n");
        out.push_str("# TYPE mesh_policy_age_seconds gauge\n");
        out.push_str(&format!("mesh_policy_age_seconds {policy_age}\n"));
        out.push_str(&format!("mesh_datagram_drop_total {drops}\n"));

        let mut total_switches = 0u64;
        for sess in sessions.values() {
            total_switches += sess.total_switches().await;
            for p in sess.diagnostics().await {
                let proto = format!("{:?}", p.identity.transport).to_lowercase();
                let fam = format!("{:?}", p.identity.family).to_lowercase();
                out.push_str(&format!(
                    "mesh_path_rx_bytes{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {}\n",
                    p.path_id, proto, fam, p.rx_bytes
                ));
                out.push_str(&format!(
                    "mesh_path_rtt_ms{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {:.3}\n",
                    p.path_id, proto, fam, p.rtt_ms
                ));
                out.push_str(&format!(
                    "mesh_path_queue_delay_ms{{path_id=\"{}\",proto=\"{}\",family=\"{}\"}} {:.3}\n",
                    p.path_id, proto, fam, p.queue_delay_ms
                ));
            }
        }
        out.push_str(&format!("mesh_path_switch_total {total_switches}\n"));
        out
    }
}
