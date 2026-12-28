pub mod admin;
mod downloader;
pub mod handover;
pub mod health;
mod platform;
use anyhow::{Context, Result};
use mesh_node::NodeRuntimeHandle;
use mesh_protocol::*;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
const TARGET: &str = env!("MESH_TARGET");
pub async fn shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {r=tokio::signal::ctrl_c()=>r,_=term.recv()=>Ok(())}
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
struct Agent {
    dir: PathBuf,
    state: PathBuf,
    id: std::sync::Arc<DeviceIdentity>,
    client: mesh_control::ControlClient,
    net: String,
    status: NodeUpgradeStatus,
    installed: health::Installed,
}
impl Agent {
    async fn report(&mut self, p: UpgradePhase) -> Result<()> {
        self.status.phase = p;
        self.status.updated_at = chrono::Utc::now()
            .timestamp_millis()
            .max(self.status.updated_at + 1);
        self.client
            .report_upgrade_status(&self.net, &self.id, self.status.clone())
            .await?;
        self.status.updated_at = self
            .status
            .updated_at
            .max(chrono::Utc::now().timestamp_millis());
        Ok(())
    }
    async fn apply(&mut self, node: &NodeRuntimeHandle, d: UpgradeDirective) -> Result<()> {
        self.status.active_job_id = Some(d.job_id);
        let exe = std::env::current_exe()?;
        let lock = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(platform::sibling(&exe, ".upgrade.lock"))?;
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("another process is upgrading this binary"))?;
        self.status.detail.clear();
        self.report(UpgradePhase::Downloading).await?;
        let (stage, m, current_hash) = downloader::stage(self, &d, &exe).await?;
        let previous_hash = Some(downloader::digest(&exe).await?);
        let unchanged = previous_hash == Some(current_hash);
        if !unchanged && (d.drain_wait_secs > 0 || self.status.relay) {
            self.report(UpgradePhase::Draining).await?;
            node.enter_drain_mode().await?;
            tokio::time::sleep(Duration::from_secs(d.drain_wait_secs.into())).await;
        }
        anyhow::ensure!(
            self.client
                .get_upgrade_directive(&self.net, &self.id, &self.status.version, TARGET)
                .await?
                .as_ref()
                == Some(&d),
            "rollout paused or changed"
        );
        if unchanged {
            let installed = health::Installed {
                seq: m.release_seq,
                current_hash: Some(current_hash),
                version: m.version,
                previous_version: self.status.version.clone(),
                previous_hash,
            };
            health::save(&self.dir.join("installed.json"), &installed)?;
            self.status.version = installed.version.clone();
            self.installed = installed;
            if let Err(e) = self.report(UpgradePhase::Idle).await {
                tracing::warn!(%e, "upgrade acknowledgement deferred to next poll");
            }
            return Ok(());
        }
        let peers = node.has_peer().await;
        self.report(UpgradePhase::Switching).await?;
        let started_at = chrono::Utc::now().timestamp();
        let pending = health::Pending {
            job: d.job_id,
            from_version: self.status.version.clone(),
            to_version: m.version.clone(),
            prev_path: platform::sibling(&exe, ".prev"),
            started_at,
            deadline: started_at + 30,
            peers,
            next: health::Installed {
                seq: m.release_seq,
                current_hash: Some(current_hash),
                version: m.version,
                previous_version: self.status.version.clone(),
                previous_hash,
            },
        };
        let path = self.dir.join("pending.json");
        health::save(&path, &pending)?;
        if let Err(e) = platform::switch(&exe, &stage.0) {
            fs::remove_file(path)?;
            return Err(e);
        }
        let result = async {
            if self.status.controller {
                tokio::task::spawn_blocking(platform::web_first).await??;
            }
            handover::switch(&exe, &self.dir, node, self.status.controller).await
        }
        .await;
        if let Err(e) = result {
            health::restore(&self.dir, &exe, &pending)?;
            if self.status.controller {
                let _ = platform::web_first();
            }
            if node.current_tun().is_none() {
                platform::restart(platform::command(&exe))?
            }
            return Err(e);
        }
        Ok(())
    }
}
pub async fn run(
    node: NodeRuntimeHandle,
    state: PathBuf,
    identity: PathBuf,
    relay: bool,
    controller: bool,
) -> Result<()> {
    let dir = state.with_file_name("upgrade");
    fs::create_dir_all(&dir)?;
    anyhow::ensure!(
        fs::symlink_metadata(&dir)?.is_dir(),
        "invalid upgrade directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?
    }
    let id = std::sync::Arc::new(crate::ensure_identity(&identity)?);
    let s = mesh_node::NodeNetworkState::load(&state)?;
    let installed = health::load_installed(&dir, &std::env::current_exe()?).await?;
    let support = platform::can_self_update();
    let status = NodeUpgradeStatus {
        node_id: id.node_id(),
        version: installed.version.clone(),
        git_commit: env!("MESH_GIT_COMMIT").into(),
        target: TARGET.into(),
        self_update_supported: support.is_ok(),
        phase: UpgradePhase::Idle,
        active_job_id: None,
        detail: support.err().map(|e| e.to_string()).unwrap_or_default(),
        updated_at: 0,
        controller,
        relay,
        exit_node: s.exit_node,
    };
    let client = s.control_client()?.with_identity(id.clone());
    let mut agent = Agent {
        dir,
        state,
        id,
        client,
        net: hex::encode(NetworkId::decode(&s.network_id)?.network_uuid),
        status,
        installed,
    };
    health::check(&mut agent, &node).await?;
    loop {
        if node.is_revoked() {
            anyhow::bail!("node revoked from network");
        }
        agent.status.exit_node = node.configured_exit_node().await;
        match node.poll_upgrade(&agent.status, &agent.id).await {
            Ok(Some(d)) => {
                if let Err(e) = agent.apply(&node, d).await {
                    if node.is_revoked() {
                        anyhow::bail!("node revoked from network");
                    }
                    if e.chain().any(|cause| {
                        cause
                            .downcast_ref::<mesh_control::ControlError>()
                            .is_some_and(|ce| matches!(ce, mesh_control::ControlError::MemberRevoked(_)))
                    }) {
                        return node.trigger_revocation("upgrade apply 410").await;
                    }
                    node.cancel_drain();
                    agent.status.detail = format!("{e:#}").chars().take(500).collect();
                    tracing::warn!(%e,"upgrade failed");
                    let _ = agent.report(UpgradePhase::Failed).await;
                }
            }
            Ok(None) => {}
            Err(_) if node.is_revoked() => {
                anyhow::bail!("node revoked from network");
            }
            Err(_) => {}
        }
        for _ in 0..20 {
            if node.is_revoked() {
                anyhow::bail!("node revoked from network");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            if fs::remove_file(agent.dir.join("apply")).is_ok() {
                break;
            }
        }
    }
}
