use super::*;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
pub(super) struct Staged(pub PathBuf);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn hash(path: &Path) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut f = fs::File::open(path)?;
    use std::io::Read;
    let mut b = [0u8; 65536];
    loop {
        let n = f.read(&mut b)?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(h.finalize().into())
}
pub async fn digest(path: &Path) -> Result<[u8; 32]> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || hash(&path)).await?
}
#[cfg(unix)]
fn preserve_mode(exe: &Path, stage: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(exe)
        .map(|m| m.permissions().mode() & 0o777)
        .unwrap_or(0o755)
        | 0o100;
    fs::set_permissions(stage, fs::Permissions::from_mode(mode))?;
    Ok(())
}
#[cfg(unix)]
#[test]
fn preserves_executable_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&dir).unwrap();
    let stage = dir.join("stage");
    let exe = dir.join("mesh");
    fs::write(&stage, []).unwrap();
    for (mode, expected) in [(None, 0o755), (Some(0o755), 0o755), (Some(0o4640), 0o740)] {
        if let Some(mode) = mode {
            fs::write(&exe, []).unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(mode)).unwrap();
        }
        preserve_mode(&exe, &stage).unwrap();
        assert_eq!(
            fs::metadata(&stage).unwrap().permissions().mode() & 0o7777,
            expected
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
pub async fn stage(
    agent: &mut Agent,
    d: &UpgradeDirective,
    exe: &Path,
) -> Result<(Staged, ReleaseManifest, [u8; 32])> {
    let state = mesh_node::NodeNetworkState::load(&agent.state)?;
    let net = NetworkId::decode(&state.network_id)?;
    let root = state
        .cached_snapshot
        .context("missing root delegation")?
        .delegation
        .root_pubkey;
    let m = d.manifest.verify_root(
        root,
        net.root_fingerprint,
        agent
            .installed
            .seq
            .checked_add(1)
            .context("sequence exhausted")?,
    )?;
    let staged = Staged(platform::sibling(
        exe,
        &format!(
            ".stage-{}{}",
            uuid::Uuid::new_v4(),
            std::env::consts::EXE_SUFFIX
        ),
    ));
    let stage = &staged.0;
    fs::File::create_new(stage)?;
    let expected = if d.rollback {
        anyhow::ensure!(
            m.artifacts.is_empty()
                && m.notes
                    == format!(
                        "rollback:{}:{}",
                        agent.status.node_id.to_hex(),
                        agent.status.version
                    )
                && agent.installed.previous_version == m.version,
            "rollback not authorized"
        );
        let prev = platform::sibling(exe, ".prev");
        tokio::fs::copy(prev, &stage).await?;
        agent.installed.previous_hash.context("no trusted backup")?
    } else {
        let a = m
            .artifacts
            .iter()
            .find(|a| a.target == TARGET)
            .context("unsupported architecture")?;
        let part = agent.dir.join(format!("{}.part", hex::encode(a.sha256)));
        if let Ok(meta) = fs::symlink_metadata(&part) {
            anyhow::ensure!(meta.is_file(), "invalid staging path");
        }
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&part)
            .await?;
        let mut offset = f.metadata().await?.len();
        if offset > a.size {
            f.set_len(0).await?;
            offset = 0
        }
        let mut heartbeat = tokio::time::Instant::now();
        while offset < a.size {
            if heartbeat.elapsed() >= Duration::from_secs(5) {
                agent.report(UpgradePhase::Downloading).await?;
                anyhow::ensure!(
                    agent
                        .client
                        .get_upgrade_directive(&agent.net, &agent.id, &agent.status.version, TARGET)
                        .await?
                        .as_ref()
                        == Some(d),
                    "rollout paused or changed"
                );
                heartbeat = tokio::time::Instant::now();
            }
            let mut attempts = 0;
            let (data, total) = loop {
                match agent
                    .client
                    .fetch_release_chunk(&agent.net, &m.version, TARGET, offset, CHUNK_LIMIT)
                    .await
                {
                    Ok(chunk) => break chunk,
                    Err(_) if attempts < 3 => {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(250 << attempts)).await;
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            anyhow::ensure!(
                total == a.size
                    && !data.is_empty()
                    && data.len() <= CHUNK_LIMIT as usize
                    && data.len() as u64 <= total - offset,
                "invalid chunk"
            );
            f.write_all(&data).await?;
            offset += data.len() as u64;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        f.flush().await?;
        f.sync_all().await?;
        drop(f);
        agent.report(UpgradePhase::Verifying).await?;
        if digest(&part).await? != a.sha256 {
            fs::remove_file(part)?;
            anyhow::bail!("artifact SHA-256 mismatch")
        }
        tokio::fs::copy(&part, &stage).await?;
        tokio::fs::remove_file(part).await?;
        a.sha256
    };
    anyhow::ensure!(digest(&stage).await? == expected, "staged binary mismatch");
    let staged_file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(stage)
        .await?;
    #[cfg(unix)]
    preserve_mode(exe, stage)?;
    staged_file.sync_all().await?;
    drop(staged_file);
    let result = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::process::Command::new(&stage)
            .arg("--version")
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    anyhow::ensure!(
        result.status.success() && result.stdout.starts_with(b"mesh "),
        "smoke test failed"
    );
    Ok((staged, m, expected))
}
