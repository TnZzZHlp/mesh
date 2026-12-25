use super::*;
use mesh_control::ControlStore;
#[derive(clap::Args)]
pub struct Args {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    network: Option<String>,
    #[command(subcommand)]
    action: Action,
}
#[derive(clap::Subcommand)]
enum Action {
    Publish {
        #[arg(long)]
        version: String,
        #[arg(long, required = true)]
        file: Vec<String>,
        #[arg(long, default_value = "")]
        notes: String,
        #[arg(long, default_value = "unknown")]
        git_commit: String,
    },
    Sync {
        #[arg(long)]
        from: String,
    },
    Rollout {
        version: String,
        #[arg(long, value_delimiter = ',')]
        nodes: Vec<String>,
        #[arg(long, default_value_t = 2)]
        batch_size: u32,
        #[arg(long, default_value_t = 6)]
        drain_secs: u32,
    },
    Status,
    Resume {
        job_id: i64,
    },
    Pause {
        job_id: Option<i64>,
    },
    Rollback {
        job_id: i64,
    },
    Apply {
        #[arg(long = "self", required = true)]
        local: bool,
    },
}
pub async fn run(a: Args) -> Result<()> {
    let dir = a.data_dir.unwrap_or_else(crate::default_data_dir);
    if matches!(a.action, Action::Apply { .. }) {
        fs::write(dir.join("upgrade/apply"), b"check")?;
        return Ok(());
    }
    let store = ControlStore::open(dir.join("control.db"))?;
    let ids = store.list_network_uuids()?;
    let n = a
        .network
        .or_else(|| (ids.len() == 1).then(|| ids[0].clone()))
        .context("specify --network")?;
    match a.action {
        Action::Publish {
            version,
            file,
            notes,
            git_commit,
        } => {
            let mut files = vec![];
            for f in file {
                let (t, p) = f.split_once('=').context("expected target=path")?;
                files.push((
                    t.into(),
                    Path::new(p)
                        .file_name()
                        .context("filename")?
                        .to_string_lossy()
                        .into_owned(),
                    fs::read(p)?,
                ))
            }
            println!(
                "{}",
                serde_json::to_string(&store.publish_release(
                    &n,
                    &version,
                    &git_commit,
                    &notes,
                    files
                )?)?
            )
        }
        Action::Sync { from } => println!("{}", sync(&store, &n, &from).await?),
        Action::Rollout {
            version,
            nodes,
            batch_size,
            drain_secs,
        } => println!(
            "{}",
            store.rollout(&n, &version, &nodes, batch_size, drain_secs)?
        ),
        Action::Status => println!(
            "{}",
            serde_json::to_string_pretty(&store.upgrade_overview(&n)?)?
        ),
        Action::Resume { job_id } => store.resume_upgrade(&n, job_id)?,
        Action::Pause { job_id } => store.pause_upgrade(
            &n,
            job_id
                .or_else(|| store.upgrade_overview(&n).ok()?.jobs.first().map(|j| j.id))
                .context("no job")?,
        )?,
        Action::Rollback { job_id } => println!("{}", store.rollback_upgrade(&n, job_id)?),
        Action::Apply { .. } => unreachable!(),
    }
    Ok(())
}
#[derive(Deserialize)]
struct Source {
    #[serde(alias = "tag_name")]
    version: String,
    #[serde(default, alias = "body")]
    notes: String,
    #[serde(default)]
    git_commit: String,
    #[serde(alias = "assets")]
    artifacts: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    #[serde(default)]
    target: String,
    #[serde(alias = "name")]
    filename: String,
    #[serde(alias = "browser_download_url")]
    url: String,
    #[serde(default)]
    sha256: Option<String>,
}
async fn get(url: &str, limit: u64) -> Result<Vec<u8>> {
    anyhow::ensure!(url.starts_with("https://"), "HTTPS required");
    let o = tokio::process::Command::new("curl")
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--max-time",
            "120",
            "--max-filesize",
            &limit.to_string(),
            "--",
            url,
        ])
        .kill_on_drop(true)
        .output()
        .await?;
    anyhow::ensure!(
        o.status.success() && o.stdout.len() as u64 <= limit,
        "upstream download failed"
    );
    Ok(o.stdout)
}
fn matches_checksum(data: &[u8], hash: &str) -> bool {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data)).eq_ignore_ascii_case(hash)
}
#[test]
fn accepts_mixed_case_sha256() {
    let hash = "BA7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(matches_checksum(b"abc", hash));
    assert!(!matches_checksum(b"abcd", hash));
}
pub async fn sync(store: &ControlStore, n: &str, url: &str) -> Result<String> {
    let source: Source = serde_json::from_slice(&get(url, 1048576).await?)?;
    let existing = store
        .upgrade_overview(n)?
        .releases
        .into_iter()
        .find(|r| r.version == source.version);
    let mut files = vec![];
    for mut a in source.artifacts {
        if a.target.is_empty() {
            let Some(t) = [
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-musl",
                "x86_64-unknown-linux-gnu",
                "x86_64-pc-windows-gnu",
                "x86_64-pc-windows-msvc",
                "android-arm64-v8a",
            ]
            .into_iter()
            .find(|t| a.filename.contains(t) && !a.filename.ends_with(".sha256")) else {
                continue;
            };
            a.target = t.into()
        }
        if existing
            .as_ref()
            .is_some_and(|r| r.artifacts.iter().any(|old| old.target == a.target))
        {
            continue;
        }
        let data = get(&a.url, 256 * 1024 * 1024).await?;
        if let Some(hash) = a.sha256 {
            anyhow::ensure!(matches_checksum(&data, &hash), "upstream checksum mismatch")
        }
        files.push((a.target, a.filename, data));
    }
    if files.is_empty() && existing.is_some() {
        return Ok(source.version);
    }
    let store = store.clone();
    let net = n.to_owned();
    tokio::task::spawn_blocking(move || {
        store.publish_release(
            &net,
            &source.version,
            &source.git_commit,
            &source.notes,
            files,
        )?;
        Ok(source.version)
    })
    .await?
}
pub fn schedule(store: ControlStore, n: String) {
    tokio::spawn(async move {
        loop {
            let policy = store.upgrade_policy(&n).unwrap_or_default();
            if policy.enabled
                && let Err(e) = sync(&store, &n, &policy.source).await
            {
                tracing::warn!(%e,"release sync failed")
            }
            let wait = if policy.enabled {
                policy.interval_secs.max(60)
            } else {
                60
            };
            for _ in 0..wait.div_ceil(10) {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if store.upgrade_policy(&n).is_ok_and(|p| p != policy) {
                    break;
                }
            }
        }
    });
}
