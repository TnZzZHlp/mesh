use super::*;
use crate::{BypassSourceStatus, ExitBypassConfig, RouteReconciler, bypass_rules::Rules};
#[derive(Clone)]
pub(crate) struct ExitPolicy {
    pub routes: Arc<dyn RouteReconciler>,
    pub rules: Arc<RwLock<Rules>>,
    pub cleanup_pending: Arc<AtomicBool>,
}
impl ExitPolicy {
    pub fn apply(
        &self,
        tun: Option<&MeshTun>,
        snap: &NetworkSnapshot,
        rt: &mut RoutingTable,
        rules: &Rules,
    ) -> Result<()> {
        let active = rt.exit_node().is_some();
        let mut protected: Vec<Ipv4Net> = vec!["1.1.1.1/32".parse()?, "8.8.8.8/32".parse()?];
        for net in snap.overlay_cidrs() {
            if let ipnet::IpNet::V4(v4) = net {
                protected.push(v4);
            }
        }
        for net in extract_subnet_set(snap) {
            if let ipnet::IpNet::V4(v4) = net {
                protected.push(v4);
            }
        }
        let nets = if active {
            mesh_tun::compute_effective_bypass(&rules.raw, rules.config.bypass_private, &protected)
        } else {
            vec![]
        };
        let res = self.routes.reconcile_exit(tun, active, &nets);
        match res {
            Ok(()) => {
                self.cleanup_pending.store(false, Ordering::Release);
                rt.set_exit_bypass(&nets);
                Ok(())
            }
            Err(err) => {
                self.cleanup_pending.store(true, Ordering::Release);
                Err(err)
            }
        }
    }
}
impl NodeRuntimeHandle {
    pub(super) async fn update_exit(
        &self,
        node: Option<Option<NodeId>>,
        rules: Option<Rules>,
        persist: bool,
    ) -> Result<()> {
        let _guard = self.policy_lock.lock().await;
        let snap = self.diagnostics.snapshot.read().await;
        let effective_mtu = self.diagnostics.mtu.load(Ordering::Acquire);
        let routing_snap = super::effective_routing_snapshot(&snap, effective_mtu);
        let configured = node.unwrap_or(*self.diagnostics.exit_node.read().await);
        let mut rt = build_routing_table(
            &routing_snap,
            resolve_exit_node(self.diagnostics.local_node_id, configured, &routing_snap),
        )?;
        let mut current = self.exit_policy.rules.write().await;
        let next = rules.as_ref().unwrap_or(&current);
        let tun = self.tun.borrow().clone();
        let mut table = self.routing_table.write().await;
        self.exit_policy
            .apply(tun.as_deref(), &routing_snap, &mut rt, next)?;
        if persist {
            let mut state = self.saved_state.lock().await;
            if self.upgrade.revoked_flag.load(Ordering::SeqCst) {
                anyhow::bail!("node revoked from network");
            }
            let mut updated = state.clone();
            updated.exit_node = configured;
            updated.exit_bypass = next.config.clone();
            if let Err(err) = updated.save(&self.state_path) {
                self.exit_policy
                    .apply(tun.as_deref(), &routing_snap, &mut table, &current)?;
                return Err(err);
            }
            *state = updated;
        }
        *table = rt;
        if let Some(r) = rules {
            *current = r
        }
        *self.diagnostics.exit_node.write().await = configured;
        self.policy_revision.fetch_add(1, Ordering::Release);
        Ok(())
    }
    pub async fn set_exit_bypass_cidrs(&self, cidrs: Vec<Ipv4Net>) -> Result<()> {
        self.update_exit(
            None,
            Some(Rules {
                raw: cidrs,
                ..Default::default()
            }),
            false,
        )
        .await
    }
    pub async fn set_exit_bypass_config(&self, config: ExitBypassConfig) -> Result<()> {
        let _guard = self.refresh_lock.lock().await;
        let rules = Rules::load(&self.state_path, config)?;
        self.update_exit(None, Some(rules), true).await?;
        self.refresh_signal.notify_one();
        Ok(())
    }
    pub async fn refresh_exit_bypass_urls(&self) -> Result<Vec<BypassSourceStatus>> {
        self.refresh_rules(true).await
    }
    pub(super) async fn refresh_loop(&self) {
        loop {
            if let Err(e) = self.refresh_rules(false).await {
                warn!("refresh bypass: {e}");
            }
            let has_auto_sources = self
                .exit_policy
                .rules
                .read()
                .await
                .config
                .rule_urls
                .iter()
                .any(|u| u.enabled && u.refresh_hours > 0);
            if has_auto_sources {
                tokio::select! {
                    _ = self.refresh_signal.notified() => {},
                    _ = tokio::time::sleep(std::time::Duration::from_secs(300)) => {},
                }
            } else {
                self.refresh_signal.notified().await;
            }
        }
    }

    async fn refresh_rules(&self, force: bool) -> Result<Vec<BypassSourceStatus>> {
        let _guard = self.refresh_lock.lock().await;
        let rules = self.exit_policy.rules.read().await.clone();
        if let Some(next) = rules.refresh(&self.state_path, force).await? {
            if next.raw != rules.raw {
                self.update_exit(None, Some(next), false).await?
            } else {
                self.exit_policy.rules.write().await.sources = next.sources
            }
        }
        Ok(self.exit_policy.rules.read().await.sources.clone())
    }
}
