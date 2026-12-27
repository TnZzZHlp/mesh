use super::*;
use crate::{BypassSourceStatus, ExitBypassConfig, RouteReconciler, bypass_rules::Rules};
use ipnet::Ipv6Net;
#[derive(Clone)]
pub(crate) struct ExitPolicy {
    pub local_node_id: NodeId,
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
        let (has_local_v4, has_local_v6) = if let Some(t) = tun {
            let ips = t.local_ips();
            let snap_has_v6 = snap.member_by_node_id(&self.local_node_id).is_none_or(|me| {
                me.effective_ips(snap.fallback_v4_prefix())
                    .iter()
                    .any(|n| matches!(n, IpNet::V6(_)))
            });
            let v4 = ips.iter().any(|n| matches!(n, IpNet::V4(_)));
            let v6 = ips.iter().any(|n| matches!(n, IpNet::V6(_)))
                && t.mtu() >= mesh_protocol::IPV6_MIN_MTU
                && snap_has_v6;
            (v4, v6)
        } else if let Some(me) = snap.member_by_node_id(&self.local_node_id) {
            let ips = me.effective_ips(snap.fallback_v4_prefix());
            let v4 = ips.iter().any(|n| matches!(n, IpNet::V4(_)));
            let v6 = ips.iter().any(|n| matches!(n, IpNet::V6(_)));
            (v4, v6)
        } else {
            (true, false)
        };
        let active_v4 = active && has_local_v4;
        let active_v6 = active && has_local_v6;

        let mut protected_v4: Vec<Ipv4Net> = vec!["1.1.1.1/32".parse()?, "8.8.8.8/32".parse()?];
        let mut protected_v6: Vec<Ipv6Net> = vec![
            "2606:4700:4700::1111/128".parse()?,
            "2001:4860:4860::8888/128".parse()?,
        ];
        for net in snap.overlay_cidrs() {
            match net {
                IpNet::V4(v4) => protected_v4.push(v4),
                IpNet::V6(v6) => protected_v6.push(v6),
            }
        }
        for net in extract_subnet_set(snap) {
            match net {
                IpNet::V4(v4) => protected_v4.push(v4),
                IpNet::V6(v6) => protected_v6.push(v6),
            }
        }
        let nets_v4 = if active_v4 {
            mesh_tun::compute_effective_bypass(
                &rules.raw_v4,
                rules.config.bypass_private,
                &protected_v4,
            )
        } else {
            vec![]
        };
        let nets_v6 = if active_v6 {
            mesh_tun::compute_effective_bypass_v6(
                &rules.raw_v6,
                rules.config.bypass_private,
                &protected_v6,
            )
        } else {
            vec![]
        };
        let res = self.routes.reconcile_exit(
            tun,
            active_v4.then_some(nets_v4.as_slice()),
            active_v6.then_some(nets_v6.as_slice()),
        );
        match res {
            Ok(()) => {
                self.cleanup_pending.store(false, Ordering::Release);
                rt.set_exit_families(active_v4, active_v6);
                rt.set_exit_bypass(&nets_v4);
                rt.set_exit_bypass_v6(&nets_v6);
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
    pub async fn set_exit_bypass_cidrs(&self, cidrs: Vec<IpNet>) -> Result<()> {
        let mut raw_v4 = Vec::new();
        let mut raw_v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(v4) => raw_v4.push(v4),
                IpNet::V6(v6) => raw_v6.push(v6),
            }
        }
        self.update_exit(
            None,
            Some(Rules {
                raw_v4,
                raw_v6,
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
            if next.raw_v4 != rules.raw_v4 || next.raw_v6 != rules.raw_v6 {
                self.update_exit(None, Some(next), false).await?
            } else {
                self.exit_policy.rules.write().await.sources = next.sources
            }
        }
        Ok(self.exit_policy.rules.read().await.sources.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct CaptureRoutes {
        last: Mutex<Option<(Option<Vec<Ipv4Net>>, Option<Vec<Ipv6Net>>)>>,
    }

    impl RouteReconciler for CaptureRoutes {
        fn reconcile_exit(
            &self,
            _tun: Option<&MeshTun>,
            v4: Option<&[Ipv4Net]>,
            v6: Option<&[Ipv6Net]>,
        ) -> Result<()> {
            *self.last.lock().unwrap() = Some((
                v4.map(|s| s.to_vec()),
                v6.map(|s| s.to_vec()),
            ));
            Ok(())
        }
        fn reconcile(&self, _: Option<&MeshTun>, _: &BTreeSet<IpNet>) -> Result<()> {
            Ok(())
        }
    }

    fn make_snap(local: NodeId, exit: NodeId, local_ips: Vec<&str>, mtu: u16) -> NetworkSnapshot {
        let mut ip_cfg = mesh_protocol::IpAssignmentConfig::from_pool_cidrs(
            vec!["10.203.0.0/24".into()],
            vec!["fd12:3456::/64".into()],
            false,
        );
        ip_cfg.ipv6_auto_assign = true;
        NetworkSnapshot {
            version: 1,
            network_uuid: [7u8; 16],
            revision: 1,
            issued_at: 1,
            expires_at: 9999999999,
            network_cidr: "10.203.0.0/24".into(),
            ip_config: Some(ip_cfg),
            inner_mtu: mtu,
            root_fingerprint: mesh_protocol::RootKeyFingerprint([0u8; 32]),
            members: vec![
                mesh_protocol::MemberRecord {
                    node_id: local,
                    ed25519_pubkey: [1u8; 32],
                    virtual_ip: Ipv4Addr::new(10, 203, 0, 1),
                    managed_ips: local_ips.into_iter().map(String::from).collect(),
                    roles: vec![mesh_protocol::MemberRole::Member],
                    nickname: None,
                },
                mesh_protocol::MemberRecord {
                    node_id: exit,
                    ed25519_pubkey: [2u8; 32],
                    virtual_ip: Ipv4Addr::new(10, 203, 0, 2),
                    managed_ips: vec!["10.203.0.2/24".into(), "fd12:3456::2/64".into()],
                    roles: vec![mesh_protocol::MemberRole::Member],
                    nickname: None,
                },
            ],
            routes: vec![],
            peer_path_overrides: vec![],
        }
    }

    #[test]
    fn exit_policy_tracks_dual_stack_v4_only_v6_only_and_low_mtu() -> Result<()> {
        let local = DeviceIdentity::from_secret_bytes([41u8; 32]).node_id();
        let exit = DeviceIdentity::from_secret_bytes([42u8; 32]).node_id();
        let capture = Arc::new(CaptureRoutes::default());
        let policy = ExitPolicy {
            local_node_id: local,
            routes: capture.clone(),
            rules: Arc::new(RwLock::new(Rules::default())),
            cleanup_pending: Arc::new(AtomicBool::new(false)),
        };
        let mut rules = Rules::default();
        rules.config.bypass_private = true;
        rules.raw_v4 = vec!["198.51.100.0/24".parse()?];
        rules.raw_v6 = vec!["2400:da00::/32".parse()?];

        // 1. Dual-stack with MTU 1380 -> both v4 and v6 active
        let snap_dual = make_snap(local, exit, vec!["10.203.0.1/24", "fd12:3456::1/64"], 1380);
        let mut rt = build_routing_table(&snap_dual, Some(exit))?;
        policy.apply(None, &snap_dual, &mut rt, &rules)?;
        assert!(rt.exit_v4_enabled());
        assert!(rt.exit_v6_enabled());
        let (v4, v6) = capture.last.lock().unwrap().clone().unwrap();
        assert!(v4.is_some());
        let v6_nets = v6.expect("v6 exit active");
        assert!(mesh_tun::Ipv6RangeSet::new(&v6_nets).contains("2400:da00::1".parse()?));
        // Overlay IPv6 and protected IPv6 DNS must be subtracted from bypass
        assert!(!mesh_tun::Ipv6RangeSet::new(&v6_nets).contains("fd12:3456::5".parse()?));
        assert!(!mesh_tun::Ipv6RangeSet::new(&v6_nets).contains("2606:4700:4700::1111".parse()?));

        // 2. Low MTU (< 1280) via effective_routing_snapshot -> v6 stripped, only v4 active
        let snap_low_mtu = super::effective_routing_snapshot(&snap_dual, 1200);
        let mut rt_low = build_routing_table(&snap_low_mtu, Some(exit))?;
        policy.apply(None, &snap_low_mtu, &mut rt_low, &rules)?;
        assert!(rt_low.exit_v4_enabled());
        assert!(!rt_low.exit_v6_enabled());
        let (v4, v6) = capture.last.lock().unwrap().clone().unwrap();
        assert!(v4.is_some());
        assert!(v6.is_none());

        // 3. IPv6-only node -> only v6 active
        let snap_v6_only = make_snap(local, exit, vec!["fd12:3456::1/64"], 1380);
        let mut rt_v6 = build_routing_table(&snap_v6_only, Some(exit))?;
        policy.apply(None, &snap_v6_only, &mut rt_v6, &rules)?;
        assert!(!rt_v6.exit_v4_enabled());
        assert!(rt_v6.exit_v6_enabled());
        let (v4, v6) = capture.last.lock().unwrap().clone().unwrap();
        assert!(v4.is_none());
        assert!(v6.is_some());

        // 4. ExitBypassConfig accepts IPv4 + IPv6 CIDRs
        let cfg = ExitBypassConfig {
            bypass_private: true,
            manual_cidrs: vec!["1.2.3.4".into(), "2400:da00::/32".into()],
            rule_urls: vec![],
        };
        cfg.validate()?;
        Ok(())
    }
}
