use super::*;
use mesh_protocol::{EndpointCandidate, NodeUpgradeStatus, UpgradeDirective};
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct HandoverState {
    #[serde(skip)]
    pub warming: bool,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub exit: Option<Vec<String>>,
    #[serde(default)]
    pub exit_v6: Option<Vec<String>>,
    pub boot_epoch: u64,
    pub peer_tx_seqs: HashMap<String, u64>,
    pub endpoints: Vec<(NodeId, Vec<EndpointCandidate>)>,
    pub offload: bool,
}
impl HandoverState {
    #[cfg(target_os = "linux")]
    pub fn adopt_routes(&self, tun: &MeshTun) -> Result<()> {
        let nets = self
            .routes
            .iter()
            .map(|n| n.parse())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let exit = self
            .exit
            .as_ref()
            .map(|v| {
                v.iter()
                    .map(|n| n.parse())
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()?;
        let exit_v6 = self
            .exit_v6
            .as_ref()
            .map(|v| {
                v.iter()
                    .map(|n| n.parse())
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()?;
        tun.inherit_routes(&nets, exit, exit_v6);
        Ok(())
    }

    pub(super) fn load(state_path: &std::path::Path) -> Result<Option<Self>> {
        let dir = state_path.with_file_name("upgrade");
        std::env::var_os("MESH_HANDOVER_STATE")
            .or_else(|| {
                let saved = dir.join("handover.json");
                (dir.join("pending.json").exists() && saved.is_file())
                    .then(|| saved.into_os_string())
            })
            .map(|p| Ok(serde_json::from_slice(&std::fs::read(p)?)?))
            .transpose()
    }
}
pub(super) fn open(
    cfg: &TunConfig,
    open: Box<dyn FnOnce(&TunConfig) -> Result<Option<MeshTun>> + Send>,
    _offload: bool,
) -> Result<Option<MeshTun>> {
    #[cfg(target_os = "linux")]
    if let Ok(fd) = std::env::var("MESH_HANDOVER_TUN_FD") {
        return Ok(Some(MeshTun::from_inherited_fd(
            fd.parse()?,
            cfg,
            _offload,
        )?));
    }
    open(cfg)
}
#[derive(Clone)]
pub(super) struct RuntimeUpgrade {
    pub takeover: Arc<tokio::sync::Notify>,
    pub sessions: Arc<crate::forwarding::Sessions>,
    pub draining: Arc<AtomicBool>,
    pub policy_expired: Arc<AtomicBool>,
    pub revoked_flag: Arc<AtomicBool>,
    pub identity: Arc<DeviceIdentity>,
    pub local_node_id: NodeId,
    pub boot_epoch: u64,
    pub endpoints: watch::Receiver<Arc<crate::discovery::Endpoints>>,
    pub cfg: TunConfig,
}
impl NodeRuntimeHandle {
    pub async fn adopt_watermarks(&self, seqs: &HashMap<String, u64>) {
        for (id, s) in self.upgrade.sessions.read().await.iter() {
            s.set_warming(false);
            if let Some(seq) = seqs.get(&id.to_hex()) {
                s.advance_handover_seq(*seq)
            }
        }
    }
    pub fn finish_warmup(&self) {
        self.upgrade.takeover.notify_one()
    }
    pub fn current_tun(&self) -> Option<Arc<MeshTun>> {
        self.tun.borrow().clone()
    }
    pub fn tun_config(&self) -> &TunConfig {
        &self.upgrade.cfg
    }
    pub async fn export_handover_state(&self) -> HandoverState {
        let peer_tx_seqs = self
            .upgrade
            .sessions
            .read()
            .await
            .iter()
            .map(|(id, s)| (id.to_hex(), s.export_handover_state().1))
            .collect();
        #[cfg(target_os = "linux")]
        let (routes, exit, exit_v6) = self
            .current_tun()
            .map(|tun| tun.handover_routes())
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        let (routes, exit, exit_v6) = (
            routes.iter().map(ToString::to_string).collect(),
            exit.map(|v| v.iter().map(ToString::to_string).collect()),
            exit_v6.map(|v| v.iter().map(ToString::to_string).collect()),
        );
        #[cfg(not(target_os = "linux"))]
        let (routes, exit, exit_v6) = (vec![], None, None);
        HandoverState {
            warming: false,
            routes,
            exit,
            exit_v6,
            boot_epoch: self.upgrade.boot_epoch,
            peer_tx_seqs,
            endpoints: self
                .upgrade
                .endpoints
                .borrow()
                .iter()
                .map(|(id, v)| (*id, v.clone()))
                .collect(),
            offload: self.current_tun().is_some_and(|t| t.offload_enabled()),
        }
    }
    pub async fn has_peer(&self) -> bool {
        for s in self.upgrade.sessions.read().await.values() {
            if s.active_path_count().await > 0 {
                return true;
            }
        }
        false
    }
    pub async fn go_away(&self) {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(300), async {
            let mut sends = tokio::task::JoinSet::new();
            for s in self.upgrade.sessions.read().await.values().cloned() {
                sends.spawn(async move { s.send_go_away("upgrading").await });
            }
            while sends.join_next().await.is_some() {}
        })
        .await;
    }
    pub fn is_revoked(&self) -> bool {
        self.upgrade.revoked_flag.load(Ordering::SeqCst) || self.revoked.borrow().is_some()
    }

    /// Enforce an authoritative controller revocation received from an auxiliary caller (such as
    /// the upgrade agent during drain, status polling, or artifact download) through the same
    /// terminal revocation mechanism used by the main runtime loop.
    pub async fn trigger_revocation(&self, source: &str) -> Result<()> {
        // Perform terminal flag transition AND persistent cache invalidation atomically under
        // `saved_state` lock BEFORE signalling `self.revoked`, so neither a concurrent snapshot
        // commit nor runtime shutdown can observe revocation with stale cache still on disk.
        let persist_res = {
            let mut state = self.saved_state.lock().await;
            self.upgrade.revoked_flag.store(true, Ordering::SeqCst);
            self.upgrade.policy_expired.store(true, Ordering::SeqCst);
            let rev = state.max_revision;
            match state.control_client() {
                Ok(client) => persist_revocation(&mut state, rev, &client, &self.state_path),
                Err(_) => {
                    state.cached_snapshot = None;
                    state.save(&self.state_path)
                }
            }
        };
        warn!(
            source,
            "THIS NODE WAS REVOKED! Persisted revocation, revoking all peer sessions, and terminating runtime."
        );
        for sess in self.upgrade.sessions.read().await.values().cloned() {
            sess.revoke("local node revoked").await;
        }
        let msg = match persist_res {
            Ok(()) => "node revoked from network".to_string(),
            Err(e) => {
                format!("node revoked from network (and failed to invalidate cached state: {e:#})")
            }
        };
        self.revoked.send_replace(Some(msg.clone()));
        anyhow::bail!("{msg}")
    }

    pub async fn enter_drain_mode(&self) -> Result<()> {
        self.upgrade.draining.store(true, Ordering::Release);
        let (client, uuid) = {
            let s = self.saved_state.lock().await;
            (
                s.control_client()?
                    .with_identity(self.upgrade.identity.clone()),
                hex::encode(NetworkId::decode(&s.network_id)?.network_uuid),
            )
        };
        if let Err(e) = client
            .report_links(
                &uuid,
                self.upgrade.local_node_id,
                false,
                None,
                None,
                vec![],
                90,
            )
            .await
        {
            if matches!(e, mesh_control::ControlError::MemberRevoked(_)) {
                return self.trigger_revocation("upgrade drain report_links 410").await;
            }
            return Err(e.into());
        }
        Ok(())
    }
    pub fn cancel_drain(&self) {
        self.upgrade.draining.store(false, Ordering::Release);
        self.notify_network_change()
    }
    pub async fn poll_upgrade(
        &self,
        status: &NodeUpgradeStatus,
        id: &DeviceIdentity,
    ) -> Result<Option<UpgradeDirective>> {
        let (client, n) = {
            let s = self.saved_state.lock().await;
            (
                s.control_client()?,
                hex::encode(NetworkId::decode(&s.network_id)?.network_uuid),
            )
        };
        if let Err(e) = client.report_upgrade_status(&n, id, status.clone()).await {
            if matches!(e, mesh_control::ControlError::MemberRevoked(_)) {
                return self
                    .trigger_revocation("upgrade report_upgrade_status 410")
                    .await
                    .map(|()| None);
            }
            return Err(e.into());
        }
        if !status.self_update_supported {
            return Ok(None);
        }
        match client
            .get_upgrade_directive(&n, id, &status.version, &status.target)
            .await
        {
            Ok(d) => Ok(d),
            Err(mesh_control::ControlError::MemberRevoked(_)) => self
                .trigger_revocation("upgrade get_upgrade_directive 410")
                .await
                .map(|()| None),
            Err(e) => Err(e.into()),
        }
    }
}
#[test]
fn handover_roundtrip() {
    let mut state = HandoverState {
        boot_epoch: 123,
        exit: Some(vec!["192.168.0.0/16".into()]),
        exit_v6: Some(vec!["2400:da00::/32".into()]),
        ..Default::default()
    };
    state.peer_tx_seqs.insert("peer".into(), 345);
    let copy: HandoverState = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!((copy.boot_epoch, copy.peer_tx_seqs["peer"]), (123, 345));
    assert_eq!(copy.exit.as_deref(), Some(&["192.168.0.0/16".to_string()][..]));
    assert_eq!(copy.exit_v6.as_deref(), Some(&["2400:da00::/32".to_string()][..]));
}
