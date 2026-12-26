use super::*;
use mesh_dataplane::{ManualOverride, ManualPathSource};
use mesh_protocol::validate_relay_path;
use serde_json::json;

pub(super) type LocalPaths = HashMap<NodeId, Vec<NodeId>>;

pub(super) fn decode(state: &NodeNetworkState, local: NodeId) -> Result<LocalPaths> {
    let mut paths = HashMap::new();
    for (target, hops) in &state.local_path_overrides {
        let target = target.parse()?;
        let relays = hops
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, _>>()?;
        validate_relay_path(local, target, &relays)?;
        paths.insert(target, relays);
    }
    Ok(paths)
}

pub(super) fn effective_manual_overrides(
    local: NodeId,
    snapshot: &NetworkSnapshot,
    paths: &LocalPaths,
) -> HashMap<NodeId, ManualOverride> {
    let mut rules = HashMap::new();
    for p in &snapshot.peer_path_overrides {
        if p.src_node_id == local {
            rules.insert(
                p.dst_node_id,
                ManualOverride {
                    relays: p.relays.clone(),
                    source: ManualPathSource::Controller,
                },
            );
        }
    }
    for (&id, relays) in paths {
        rules.insert(
            id,
            ManualOverride {
                relays: relays.clone(),
                source: ManualPathSource::Local,
            },
        );
    }
    rules
}

fn encode(ids: &[NodeId]) -> Vec<String> {
    ids.iter().map(NodeId::to_hex).collect()
}

impl NodeRuntimeHandle {
    pub async fn path_overrides(&self) -> serde_json::Value {
        let _guard = self.policy_lock.lock().await;
        let snap = self.diagnostics.snapshot.read().await;
        let local = self.diagnostics.local_node_id;
        let paths = self.local_path_overrides.read().await;
        let effective = effective_manual_overrides(local, &snap, &paths);
        let view = |id: NodeId, relays: &[NodeId], source: ManualPathSource| json!({"src_node_id":local.to_hex(),"dst_node_id":id.to_hex(),"relays":encode(relays),"source":source});
        json!({
            "local":paths.iter().map(|(&id,r)|view(id,r,ManualPathSource::Local)).collect::<Vec<_>>(),
            "controller":snap.peer_path_overrides.iter().filter(|p|p.src_node_id==local).map(|p|view(p.dst_node_id,&p.relays,ManualPathSource::Controller)).collect::<Vec<_>>(),
            "effective":effective.iter().map(|(&id,p)|view(id,&p.relays,p.source)).collect::<Vec<_>>()
        })
    }

    pub async fn set_local_path_override(&self, target: &str, relays: Vec<String>) -> Result<()> {
        self.change_path(target, Some(relays)).await.map(|_| ())
    }

    pub async fn clear_local_path_override(&self, target: &str) -> Result<bool> {
        self.change_path(target, None).await
    }

    async fn change_path(&self, target: &str, relays: Option<Vec<String>>) -> Result<bool> {
        let _guard = self.policy_lock.lock().await;
        let snap = self.diagnostics.snapshot.read().await;
        let local = self.diagnostics.local_node_id;
        let resolve = |name: &str| {
            crate::ping::resolve(
                name,
                snap.members.iter().filter(|m| m.node_id != local).map(|m| {
                    (
                        m.node_id,
                        crate::ping::PingPeer::new(m.node_id, m.virtual_ip, m.nickname.clone()),
                    )
                }),
            )
            .map(|p| p.0)
        };
        let mut paths = self.local_path_overrides.write().await;
        let mut next = paths.clone();
        if let Some(names) = relays {
            let id = resolve(target)?;
            let hops = names
                .iter()
                .map(|s| resolve(s))
                .collect::<Result<Vec<_>>>()?;
            validate_relay_path(local, id, &hops)?;
            next.insert(id, hops);
        } else {
            let id = match target.parse::<NodeId>() {
                Ok(id) => id,
                Err(_) => resolve(target)?,
            };
            if next.remove(&id).is_none() {
                return Ok(false);
            }
        }
        let mut saved = self.saved_state.lock().await;
        if self.upgrade.revoked_flag.load(Ordering::SeqCst) {
            anyhow::bail!("node revoked from network");
        }
        let mut state = saved.clone();
        state.local_path_overrides = next
            .iter()
            .map(|(id, r)| (id.to_hex(), encode(r)))
            .collect();
        let mut router = self.diagnostics.topology.write().await;
        state.save(&self.state_path)?;
        *saved = state;
        router.set_manual_overrides(effective_manual_overrides(local, &snap, &next));
        *paths = next;
        self.policy_revision.fetch_add(1, Ordering::Release);
        Ok(true)
    }
}
