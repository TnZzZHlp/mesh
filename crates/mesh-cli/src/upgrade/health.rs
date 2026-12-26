use super::*;
#[derive(Clone, Serialize, Deserialize)]
pub struct Installed {
    pub seq: u64,
    #[serde(default)]
    pub current_hash: Option<[u8; 32]>,
    pub version: String,
    pub previous_version: String,
    pub previous_hash: Option<[u8; 32]>,
}
impl Default for Installed {
    fn default() -> Self {
        Self {
            seq: 0,
            current_hash: None,
            version: env!("CARGO_PKG_VERSION").into(),
            previous_version: String::new(),
            previous_hash: None,
        }
    }
}
#[derive(Serialize, Deserialize)]
pub struct Pending {
    pub job: i64,
    pub from_version: String,
    pub to_version: String,
    pub prev_path: PathBuf,
    pub started_at: i64,
    pub deadline: i64,
    pub peers: bool,
    pub next: Installed,
}
pub fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4()));
    let mut f = fs::File::create_new(&tmp)?;
    f.write_all(&serde_json::to_vec(value)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, path)?;
    Ok(())
}
pub fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<Option<T>> {
    match fs::read(p) {
        Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
pub async fn load_installed(dir: &Path, exe: &Path) -> Result<Installed> {
    let path = dir.join("installed.json");
    let mut installed = read::<Installed>(&path)?.unwrap_or_default();
    if !dir.join("pending.json").try_exists()? {
        let hash = downloader::digest(exe).await?;
        if installed.current_hash != Some(hash) {
            if installed.current_hash.is_some() {
                installed.version = env!("CARGO_PKG_VERSION").into();
            }
            installed.current_hash = Some(hash);
            save(&path, &installed)?;
        }
    }
    Ok(installed)
}
#[tokio::test]
async fn external_replacement_preserves_sequence() {
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&dir).unwrap();
    let exe = dir.join("mesh");
    fs::write(&exe, b"old").unwrap();
    let path = dir.join("installed.json");
    fs::write(&path, r#"{"seq":7,"version":"v9","previous_version":"v8"}"#).unwrap();
    assert_eq!(load_installed(&dir, &exe).await.unwrap().version, "v9");
    fs::write(&exe, b"new").unwrap();
    fs::write(dir.join("pending.json"), b"").unwrap();
    assert_eq!(load_installed(&dir, &exe).await.unwrap().version, "v9");
    fs::remove_file(dir.join("pending.json")).unwrap();
    load_installed(&dir, &exe).await.unwrap();
    let saved = read::<Installed>(&path).unwrap().unwrap();
    assert_eq!(saved.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(saved.seq, 7);
    assert_eq!(saved.current_hash, Some(downloader::hash(&exe).unwrap()));
    fs::remove_dir_all(dir).unwrap();
}
fn transition(dir: &Path, job: i64) -> Result<fs::File> {
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("health.lock"))?;
    lock.lock()?;
    anyhow::ensure!(
        read::<Pending>(&dir.join("pending.json"))?.is_some_and(|p| p.job == job),
        "health check already resolved"
    );
    Ok(lock)
}
pub fn restore(dir: &Path, exe: &Path, p: &Pending) -> Result<()> {
    let _lock = transition(dir, p.job)?;
    // If crash happened after saving pending.json but before platform::switch replaced `exe`,
    // `exe` still matches `previous_hash` — clean up pending state cleanly without failing backup check.
    if p.next.previous_hash.is_some() && downloader::hash(exe).ok() == p.next.previous_hash {
        let mut old = read::<Installed>(&dir.join("installed.json"))?.unwrap_or_default();
        old.seq = p.next.seq;
        old.current_hash = p.next.previous_hash;
        old.version = p.from_version.clone();
        save(&dir.join("installed.json"), &old)?;
        save(&dir.join("rolled_back"), &p.job)?;
        fs::remove_file(dir.join("pending.json"))?;
        return Ok(());
    }
    let prev = platform::sibling(exe, ".prev");
    anyhow::ensure!(
        prev == p.prev_path && Some(downloader::hash(&prev)?) == p.next.previous_hash,
        "backup verification failed"
    );
    platform::restore(exe)?;
    let mut old = read::<Installed>(&dir.join("installed.json"))?.unwrap_or_default();
    old.seq = p.next.seq;
    old.current_hash = p.next.previous_hash;
    old.version = p.from_version.clone();
    save(&dir.join("installed.json"), &old)?;
    save(&dir.join("rolled_back"), &p.job)?;
    fs::remove_file(dir.join("pending.json"))?;
    Ok(())
}
pub fn rollback(dir: &Path, p: &Pending, controller: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    restore(dir, &exe, p)?;
    if controller {
        let _ = platform::web_first();
    }
    platform::restart(platform::command(&exe))
}
fn expired(p: &Pending) -> bool {
    p.deadline <= chrono::Utc::now().timestamp()
}
#[test]
fn timeout_restores_previous_binary() {
    let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&dir).unwrap();
    let exe = dir.join("mesh");
    let prev_path = platform::sibling(&exe, ".prev");
    fs::write(&exe, b"broken").unwrap();
    fs::write(&prev_path, b"working").unwrap();
    let next = Installed {
        seq: 4,
        previous_hash: Some(downloader::hash(&prev_path).unwrap()),
        ..Default::default()
    };
    let p = Pending {
        job: 3,
        from_version: "old".into(),
        to_version: "new".into(),
        prev_path,
        started_at: 0,
        deadline: 30,
        peers: true,
        next,
    };
    save(&dir.join("pending.json"), &p).unwrap();
    if expired(&p) {
        restore(&dir, &exe, &p).unwrap()
    }
    assert_eq!(fs::read(exe).unwrap(), b"working");
    assert_eq!(read::<i64>(&dir.join("rolled_back")).unwrap(), Some(3));
    assert!(!dir.join("pending.json").exists());
    fs::remove_dir_all(dir).unwrap()
}
#[cfg(target_os = "linux")]
pub fn launch_rescue(dir: &Path, exe: &Path, owner: u32) -> Result<()> {
    let prev = platform::sibling(exe, ".prev");
    let managed = fs::read_to_string("/proc/self/stat")?
        .rsplit_once(") ")
        .and_then(|(_, s)| s.split_whitespace().nth(1))
        == Some("1")
        && std::env::var_os("INVOCATION_ID").is_some();
    platform::command(&prev)
        .env("TOKIO_WORKER_THREADS", "1")
        .env("MESH_RESCUE_MANAGED", if managed { "1" } else { "0" })
        .env("MESH_RESCUE_DIR", dir)
        .env("MESH_RESCUE_EXE", exe)
        .env("MESH_RESCUE_OWNER", owner.to_string())
        .spawn()?;
    Ok(())
}
#[cfg(target_os = "linux")]
pub async fn rescue(dir: PathBuf) -> Result<()> {
    let owner: u32 = std::env::var("MESH_RESCUE_OWNER")?.parse()?;
    let exe = PathBuf::from(std::env::var_os("MESH_RESCUE_EXE").context("missing executable")?);
    let path = dir.join("pending.json");
    let Some(p) = read::<Pending>(&path)? else {
        return Ok(());
    };
    while read::<Pending>(&path)?.is_some_and(|cur| cur.job == p.job) {
        let dead = fs::read_to_string(format!("/proc/{owner}/stat"))
            .map(|s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with('Z'))
            })
            .unwrap_or(true);
        let stuck = expired(&p)
            && !dir.join("booting").exists()
            && fs::read_link(format!("/proc/{owner}/exe")).is_ok_and(|current| current == exe);
        if dead || stuck {
            restore(&dir, &exe, &p)?;
            if std::env::args_os().nth(1).is_some_and(|s| s == "host") {
                let _ = platform::web_first();
            }
            if stuck {
                std::process::Command::new("kill")
                    .args(["-TERM", &owner.to_string()])
                    .status()?;
            }
            if std::env::var("MESH_RESCUE_MANAGED").as_deref() != Ok("1") {
                return platform::restart(platform::command(&exe));
            }
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}
pub fn guard(state: &Path, controller: bool) -> Result<()> {
    let dir = state.with_file_name("upgrade");
    let path = dir.join("pending.json");
    if let Some(p) = read::<Pending>(&path)? {
        if expired(&p) || dir.join("booting").exists() {
            return rollback(&dir, &p, controller);
        }
        save(&dir.join("booting"), &std::process::id())?;
        std::thread::spawn(move || {
            while path.exists() && chrono::Utc::now().timestamp() < p.deadline {
                std::thread::park_timeout(Duration::from_millis(200));
            }
            if read::<Pending>(&path)
                .ok()
                .flatten()
                .is_some_and(|cur| cur.job == p.job)
                && let Err(e) = rollback(&dir, &p, controller)
            {
                tracing::error!(%e, "rollback failed");
                std::process::exit(75)
            }
        });
    }
    Ok(())
}
fn tunnel_ready(tun: &mesh_tun::MeshTun) -> bool {
    let ips = tun.local_ips();
    if ips.is_empty() || tun.ips_dirty() {
        return false;
    }
    if_addrs::get_if_addrs().is_ok_and(|interfaces| {
        ips.iter().all(|ip| {
            interfaces
                .iter()
                .any(|i| (cfg!(windows) || i.name == tun.name()) && i.ip() == ip.addr())
        })
    })
}

fn is_revoked_err(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<mesh_control::ControlError>()
            .is_some_and(|ce| matches!(ce, mesh_control::ControlError::MemberRevoked(_)))
    })
}

pub(super) async fn check(agent: &mut Agent, node: &NodeRuntimeHandle) -> Result<()> {
    let path = agent.dir.join("pending.json");
    if let Some(p) = read::<Pending>(&path)? {
        agent.status.active_job_id = Some(p.job);
        agent.status.version = p.to_version.clone();
        loop {
            if node.is_revoked() {
                anyhow::bail!("node revoked from network");
            }
            if expired(&p) {
                anyhow::bail!("startup health-check deadline elapsed");
            }
            match agent.report(UpgradePhase::HealthChecking).await {
                Ok(())
                    if node.current_tun().as_deref().is_some_and(tunnel_ready)
                        && (!p.peers || node.has_peer().await) =>
                {
                    let _lock = transition(&agent.dir, p.job)?;
                    anyhow::ensure!(!expired(&p), "startup deadline elapsed");
                    save(&agent.dir.join("installed.json"), &p.next)?;
                    agent.installed = p.next;
                    fs::remove_file(&path)?;
                    drop(_lock);
                    if let Ok(exe) = std::env::current_exe() {
                        platform::cleanup_bad_backups(&exe);
                    }
                    loop {
                        match agent.report(UpgradePhase::Idle).await {
                            Ok(()) => break,
                            Err(e) if is_revoked_err(&e) => {
                                return node.trigger_revocation("upgrade health idle 410").await;
                            }
                            Err(_) if node.is_revoked() => {
                                anyhow::bail!("node revoked from network");
                            }
                            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
                        }
                    }
                    agent.status.active_job_id = None;
                    agent.status.detail.clear();
                    break;
                }
                Err(e) if is_revoked_err(&e) => {
                    return node.trigger_revocation("upgrade health check 410").await;
                }
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    }
    let _ = fs::remove_file(agent.dir.join("booting"));
    let _ = fs::remove_file(agent.dir.join("handover.json"));
    let rolled = agent.dir.join("rolled_back");
    if let Some(id) = read(&rolled)? {
        agent.status.active_job_id = Some(id);
        agent.status.detail = "startup health check failed".into();
        loop {
            match agent.report(UpgradePhase::RolledBack).await {
                Ok(()) => break,
                Err(e) if is_revoked_err(&e) => {
                    return node.trigger_revocation("upgrade health rollback 410").await;
                }
                Err(_) if node.is_revoked() => {
                    anyhow::bail!("node revoked from network");
                }
                Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
            }
        }
        agent.status.active_job_id = None;
        agent.status.detail.clear();
        agent.status.phase = UpgradePhase::Idle;
        fs::remove_file(rolled)?;
    } else {
        agent.status.phase = UpgradePhase::Idle
    }
    Ok(())
}
