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
fn is_disallowed_sync_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| is_disallowed_sync_ip(std::net::IpAddr::V4(v4)))
        }
    }
}

fn shared_https_connector() -> Result<tokio_rustls::TlsConnector> {
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> =
        std::sync::OnceLock::new();
    if let Some(c) = CONNECTOR.get() {
        return Ok(c.clone());
    }
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    Ok(CONNECTOR.get_or_init(|| connector).clone())
}

async fn resolve_validated_addrs(url: &url::Url) -> Result<(String, Vec<std::net::SocketAddr>)> {
    anyhow::ensure!(url.scheme() == "https", "HTTPS required");
    let host = url
        .host_str()
        .context("missing host in sync URL")?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let mut addrs = Vec::new();
    for addr in tokio::net::lookup_host((host.as_str(), port)).await? {
        anyhow::ensure!(
            !is_disallowed_sync_ip(addr.ip()),
            "sync URL resolves to disallowed private/loopback address"
        );
        addrs.push(addr);
    }
    anyhow::ensure!(!addrs.is_empty(), "sync URL host did not resolve");
    Ok((host, addrs))
}

async fn get(raw_url: &str, limit: u64) -> Result<Vec<u8>> {
    use http_body_util::{BodyExt, Empty, Limited};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use url::Position::*;

    let limit_usize = usize::try_from(limit).context("invalid download size limit")?;
    let mut current = url::Url::parse(raw_url).context("invalid sync URL")?;
    let connector = shared_https_connector()?;

    tokio::time::timeout(Duration::from_secs(120), async move {
        for _ in 0..=5 {
            let (host, addrs) = resolve_validated_addrs(&current).await?;
            let mut tcp = None;
            let mut last_err = None;
            for addr in addrs {
                match tokio::net::TcpStream::connect(addr).await {
                    Ok(s) => {
                        tcp = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let tcp = tcp.ok_or_else(|| {
                last_err
                    .map(anyhow::Error::new)
                    .unwrap_or_else(|| anyhow::anyhow!("unable to connect to {host}"))
            })?;
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name '{host}'"))?;
            let tls = connector.connect(server_name, tcp).await?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::get(&current[BeforePath..AfterQuery])
                .header("host", &current[BeforeHost..AfterPort])
                .header("user-agent", "mesh-cli/0.1")
                .header("accept", "application/json, application/octet-stream, */*")
                .header("connection", "close")
                .body(Empty::<bytes::Bytes>::new())?;
            let res = sender.send_request(req).await?;
            if matches!(res.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                let location = res
                    .headers()
                    .get("location")
                    .context("redirect missing location header")?
                    .to_str()?;
                let next = current.join(location)?;
                anyhow::ensure!(
                    next.scheme() == "https",
                    "refused non-HTTPS redirect to {}",
                    next.scheme()
                );
                current = next;
                continue;
            }
            anyhow::ensure!(
                res.status().is_success(),
                "upstream HTTP {}",
                res.status()
            );
            let bytes = Limited::new(res.into_body(), limit_usize)
                .collect()
                .await
                .map_err(|e| anyhow::anyhow!("upstream download failed or exceeded limit: {e}"))?
                .to_bytes();
            return Ok(bytes.to_vec());
        }
        anyhow::bail!("too many redirects while downloading upstream artifact")
    })
    .await
    .map_err(|_| anyhow::anyhow!("upstream download timed out"))?
}

/// Stream an HTTPS response body directly to `dest` on disk while computing its SHA-256 digest
/// and enforcing `limit`, avoiding buffering multi-hundred-MiB artifacts in memory.
async fn download_to_file(raw_url: &str, limit: u64, dest: &Path) -> Result<(u64, String)> {
    use http_body_util::{BodyExt, Empty};
    use hyper::Request;
    use hyper_util::rt::TokioIo;
    use sha2::{Digest, Sha256};
    use tokio::io::AsyncWriteExt;
    use url::Position::*;

    let mut current = url::Url::parse(raw_url).context("invalid sync URL")?;
    let connector = shared_https_connector()?;
    let dest = dest.to_path_buf();

    tokio::time::timeout(Duration::from_secs(120), async move {
        for _ in 0..=5 {
            let (host, addrs) = resolve_validated_addrs(&current).await?;
            let mut tcp = None;
            let mut last_err = None;
            for addr in addrs {
                match tokio::net::TcpStream::connect(addr).await {
                    Ok(s) => {
                        tcp = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let tcp = tcp.ok_or_else(|| {
                last_err
                    .map(anyhow::Error::new)
                    .unwrap_or_else(|| anyhow::anyhow!("unable to connect to {host}"))
            })?;
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name '{host}'"))?;
            let tls = connector.connect(server_name, tcp).await?;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::get(&current[BeforePath..AfterQuery])
                .header("host", &current[BeforeHost..AfterPort])
                .header("user-agent", "mesh-cli/0.1")
                .header("accept", "application/json, application/octet-stream, */*")
                .header("connection", "close")
                .body(Empty::<bytes::Bytes>::new())?;
            let res = sender.send_request(req).await?;
            if matches!(res.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                let location = res
                    .headers()
                    .get("location")
                    .context("redirect missing location header")?
                    .to_str()?;
                let next = current.join(location)?;
                anyhow::ensure!(
                    next.scheme() == "https",
                    "refused non-HTTPS redirect to {}",
                    next.scheme()
                );
                current = next;
                continue;
            }
            anyhow::ensure!(res.status().is_success(), "upstream HTTP {}", res.status());
            if let Some(len) = res
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
            {
                anyhow::ensure!(len <= limit, "upstream artifact exceeds size limit");
            }
            let mut file = tokio::fs::File::create(&dest).await?;
            let mut body = res.into_body();
            let mut hasher = Sha256::new();
            let mut written = 0u64;
            while let Some(frame) = body.frame().await {
                let frame = frame?;
                if let Some(chunk) = frame.data_ref() {
                    written = written.saturating_add(chunk.len() as u64);
                    if written > limit {
                        drop(file);
                        let _ = tokio::fs::remove_file(&dest).await;
                        anyhow::bail!("upstream artifact exceeded size limit");
                    }
                    hasher.update(chunk);
                    file.write_all(chunk).await?;
                }
            }
            file.flush().await?;
            return Ok((written, hex::encode(hasher.finalize())));
        }
        anyhow::bail!("too many redirects while downloading upstream artifact")
    })
    .await
    .map_err(|_| anyhow::anyhow!("upstream download timed out"))?
}

fn parse_checksum_text(text: &str, filename: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(trimmed.to_string());
    }
    for line in trimmed.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        match parts.next() {
            None => return Some(hash.to_string()),
            Some(name) => {
                let clean = name.trim_start_matches('*').rsplit('/').next().unwrap_or(name);
                if clean == filename {
                    return Some(hash.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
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
    const MAX_SYNC_ARTIFACTS: usize = 32;
    const MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_TOTAL_SYNC_BYTES: u64 = 512 * 1024 * 1024;

    struct StageDirGuard(PathBuf);
    impl Drop for StageDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let source: Source = serde_json::from_slice(&get(url, 1048576).await?)?;
    let existing = store
        .upgrade_overview(n)?
        .releases
        .into_iter()
        .find(|r| r.version == source.version);
    let allow_unverified = std::env::var("MESH_ALLOW_UNVERIFIED_SYNC").as_deref() == Ok("1");

    // Pre-index companion checksum assets (<filename>.sha256 or SHA256SUMS)
    let mut sha_urls: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut sums_url: Option<String> = None;
    for a in &source.artifacts {
        if let Some(base) = a.filename.strip_suffix(".sha256") {
            sha_urls.insert(base.to_string(), a.url.clone());
        } else if matches!(
            a.filename.as_str(),
            "SHA256SUMS" | "SHA256SUMS.txt" | "sha256sums.txt"
        ) {
            sums_url = Some(a.url.clone());
        }
    }

    // Validate artifact count & target uniqueness upfront BEFORE downloading any payloads.
    let existing_count = existing.as_ref().map_or(0, |r| r.artifacts.len());
    let mut seen_targets = std::collections::HashSet::new();
    let mut pending = Vec::new();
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
        anyhow::ensure!(
            seen_targets.insert(a.target.clone()),
            "duplicate artifact target '{}' in sync manifest",
            a.target
        );
        pending.push(a);
    }
    anyhow::ensure!(
        existing_count + pending.len() <= MAX_SYNC_ARTIFACTS,
        "sync manifest exceeds maximum of {MAX_SYNC_ARTIFACTS} artifacts"
    );
    if pending.is_empty() && existing.is_some() {
        return Ok(source.version);
    }

    let stage_dir = std::env::temp_dir().join(format!("mesh-sync-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&stage_dir)?;
    let _stage_guard = StageDirGuard(stage_dir.clone());

    let mut cached_sums: Option<String> = None;
    let mut remaining_budget = MAX_TOTAL_SYNC_BYTES;
    let mut staged_files = Vec::with_capacity(pending.len());
    for (idx, mut a) in pending.into_iter().enumerate() {
        let expected_hash = if let Some(hash) = a.sha256.take() {
            Some(hash)
        } else if let Some(sha_url) = sha_urls.get(&a.filename) {
            let raw = get(sha_url, 64 * 1024).await?;
            parse_checksum_text(&String::from_utf8_lossy(&raw), &a.filename)
        } else if let Some(ref s_url) = sums_url {
            if cached_sums.is_none() {
                let raw = get(s_url, 256 * 1024).await?;
                cached_sums = Some(String::from_utf8_lossy(&raw).into_owned());
            }
            cached_sums
                .as_deref()
                .and_then(|t| parse_checksum_text(t, &a.filename))
        } else {
            None
        };
        if expected_hash.is_none() && !allow_unverified {
            anyhow::bail!(
                "missing SHA-256 checksum for upstream artifact '{}' (set MESH_ALLOW_UNVERIFIED_SYNC=1 to bypass)",
                a.filename
            );
        }
        anyhow::ensure!(
            remaining_budget > 0,
            "aggregate upstream sync size exceeds {} bytes",
            MAX_TOTAL_SYNC_BYTES
        );
        let artifact_limit = MAX_ARTIFACT_BYTES.min(remaining_budget);
        let stage_path = stage_dir.join(format!("artifact-{idx}.bin"));
        let (written, actual_hash) = download_to_file(&a.url, artifact_limit, &stage_path).await?;
        remaining_budget = remaining_budget.saturating_sub(written);
        if let Some(hash) = expected_hash {
            anyhow::ensure!(
                actual_hash.eq_ignore_ascii_case(&hash),
                "upstream checksum mismatch"
            );
        }
        staged_files.push((a.target, a.filename, stage_path));
    }

    let store = store.clone();
    let net = n.to_owned();
    tokio::task::spawn_blocking(move || {
        store.publish_release_files(
            &net,
            &source.version,
            &source.git_commit,
            &source.notes,
            staged_files,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_ip_filter_blocks_internal_and_mapped_addresses() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ] {
            assert!(
                is_disallowed_sync_ip(blocked.parse().unwrap()),
                "{blocked} must be blocked"
            );
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "140.82.112.4", "2606:4700:4700::1111"] {
            assert!(
                !is_disallowed_sync_ip(allowed.parse().unwrap()),
                "{allowed} must be allowed"
            );
        }
    }
}
