use anyhow::{Result, ensure};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, body::Bytes};
use hyper_util::rt::TokioIo;
use ipnet::{Ipv4Net, Ipv6Net};
use mesh_tun::parse_bypass_text;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};
use url::Url;

fn shared_tls_connector() -> Result<tokio_rustls::TlsConnector> {
    static CONNECTOR: OnceLock<tokio_rustls::TlsConnector> = OnceLock::new();
    if let Some(c) = CONNECTOR.get() {
        return Ok(c.clone());
    }
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    Ok(CONNECTOR.get_or_init(|| connector).clone())
}

async fn connect_protected_tcp(host: &str, port: u16) -> Result<tokio::net::TcpStream> {
    let mut last_err = None;
    for addr in tokio::net::lookup_host((host, port)).await? {
        let domain = match addr {
            std::net::SocketAddr::V4(_) => socket2::Domain::IPV4,
            std::net::SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        let _ = mesh_transport::protect_underlay_socket(&sock, None, addr.is_ipv4(), addr.is_ipv6());
        sock.set_nonblocking(true)?;
        let tcp_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
        match tcp_sock.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err
        .map(anyhow::Error::new)
        .unwrap_or_else(|| anyhow::anyhow!("no resolved address for {host}:{port}")))
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ExitBypassConfig {
    pub bypass_private: bool,
    pub manual_cidrs: Vec<String>,
    pub rule_urls: Vec<BypassRuleUrl>,
}
fn enabled() -> bool {
    true
}
fn hours() -> u32 {
    24
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BypassRuleUrl {
    pub url: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default = "hours")]
    pub refresh_hours: u32,
}
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct BypassSourceStatus {
    pub url: String,
    pub enabled: bool,
    pub updated_at: u64,
    pub entry_count: usize,
    pub ipv4_count: usize,
    pub ipv6_count: usize,
    pub ipv6_skipped: usize,
    pub last_error: Option<String>,
}
#[derive(Clone, Default)]
pub(crate) struct Rules {
    pub config: ExitBypassConfig,
    pub raw_v4: Vec<Ipv4Net>,
    pub raw_v6: Vec<Ipv6Net>,
    pub sources: Vec<BypassSourceStatus>,
}
fn validate(url: &Url) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "http" | "https") && url.host().is_some(),
        "expected HTTP(S) URL"
    );
    Ok(())
}
impl ExitBypassConfig {
    pub fn validate(&self) -> Result<()> {
        let r = parse_bypass_text(&self.manual_cidrs.join("\n"));
        ensure!(r.invalid_lines.is_empty(), "invalid IP bypass list");
        for src in &self.rule_urls {
            validate(&Url::parse(&src.url)?)?
        }
        Ok(())
    }
}
fn cache(state: &Path, url: &str) -> PathBuf {
    state
        .with_file_name("bypass_cache")
        .join(format!("{}.txt", hex::encode(Sha256::digest(url))))
}
impl Rules {
    pub fn load(state: &Path, config: ExitBypassConfig) -> Result<Self> {
        config.validate()?;
        let manual = parse_bypass_text(&config.manual_cidrs.join("\n"));
        let mut raw_v4 = manual.ipv4_nets;
        let mut raw_v6 = manual.ipv6_nets;
        let mut sources = vec![];
        for src in &config.rule_urls {
            let path = cache(state, &src.url);
            let mut status = BypassSourceStatus {
                url: src.url.clone(),
                enabled: src.enabled,
                ..Default::default()
            };
            if let Ok(text) = fs::read_to_string(&path) {
                let r = parse_bypass_text(&text);
                status.ipv4_count = r.ipv4_nets.len();
                status.ipv6_count = r.ipv6_nets.len();
                status.entry_count = status.ipv4_count + status.ipv6_count;
                status.ipv6_skipped = r.ipv6_skipped;
                status.updated_at = path
                    .metadata()?
                    .modified()?
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_secs();
                if src.enabled {
                    raw_v4.extend(r.ipv4_nets);
                    raw_v6.extend(r.ipv6_nets);
                }
            }
            sources.push(status)
        }
        Ok(Self {
            config,
            raw_v4,
            raw_v6,
            sources,
        })
    }
    pub async fn refresh(&self, state: &Path, force: bool) -> Result<Option<Self>> {
        let mut errors = vec![];
        let mut changed = false;
        for (src, status) in self.config.rule_urls.iter().zip(&self.sources) {
            let age = (chrono::Utc::now().timestamp() as u64).saturating_sub(status.updated_at);
            if src.enabled
                && (force
                    || src.refresh_hours > 0
                        && (status.entry_count == 0 || age >= 3600 * u64::from(src.refresh_hours)))
            {
                changed = true;
                errors.push(fetch(state, &src.url).await.err().map(|e| e.to_string()))
            } else {
                errors.push(status.last_error.clone())
            }
        }
        if !changed {
            return Ok(None);
        }
        let mut rules = Self::load(state, self.config.clone())?;
        for (s, e) in rules.sources.iter_mut().zip(errors) {
            s.last_error = e
        }
        Ok(Some(rules))
    }
}
async fn fetch(state: &Path, url: &str) -> Result<()> {
    let text = tokio::time::timeout(Duration::from_secs(15), download(url)).await??;
    let parsed = parse_bypass_text(&text);
    ensure!(
        !parsed.ipv4_nets.is_empty() || !parsed.ipv6_nets.is_empty(),
        "no valid IP rules"
    );
    let path = cache(state, url);
    fs::create_dir_all(path.parent().unwrap())?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(tmp, path)?;
    Ok(())
}
trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
async fn download(raw: &str) -> Result<String> {
    let mut url = Url::parse(raw)?;
    for _ in 0..=5 {
        validate(&url)?;
        let host = url.host().unwrap().to_string();
        let host = host.trim_matches(['[', ']']);
        let tcp = connect_protected_tcp(host, url.port_or_known_default().unwrap()).await?;
        let stream: Box<dyn Stream> = if url.scheme() == "https" {
            Box::new(
                shared_tls_connector()?
                    .connect(host.to_owned().try_into()?, tcp)
                    .await?,
            )
        } else {
            Box::new(tcp)
        };
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        use url::Position::*;
        let req = Request::get(&url[BeforePath..AfterQuery])
            .header("host", &url[BeforeHost..AfterPort])
            .header("user-agent", "mesh-node/0.1")
            .header("connection", "close")
            .body(Empty::<Bytes>::new())?;
        let res = sender.send_request(req).await?;
        if matches!(res.status().as_u16(), 301 | 302 | 307 | 308) {
            let next = url.join(
                res.headers()
                    .get("location")
                    .ok_or_else(|| anyhow::anyhow!("missing location"))?
                    .to_str()?,
            )?;
            ensure!(
                !(url.scheme() == "https" && next.scheme() != "https"),
                "refused HTTPS downgrade redirect to {}",
                next.scheme()
            );
            url = next;
            continue;
        }
        ensure!(res.status().is_success(), "HTTP {}", res.status());
        let bytes = Limited::new(res.into_body(), 8 * 1024 * 1024)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .to_bytes();
        return Ok(String::from_utf8(bytes.to_vec())?);
    }
    anyhow::bail!("too many redirects")
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn redirect_and_offline_cache() -> Result<()> {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/list", server.local_addr()?);
        let dir = std::env::temp_dir().join(format!("mesh-rules-{}", server.local_addr()?.port()));
        let state = dir.join("network.json");
        let task = tokio::spawn(async move {
            for reply in [
                "302 Found\r\nLocation: /rules\r\n\r\n",
                "200 OK\r\n\r\n9.9.9.9\n::1",
                "200 OK\r\n\r\n",
            ] {
                let (mut s, _) = server.accept().await.unwrap();
                let _ = s.read(&mut [0; 2048]).await.unwrap();
                s.write_all(format!("HTTP/1.0 {reply}").as_bytes())
                    .await
                    .unwrap();
                if reply.ends_with("\r\n\r\n") && reply.starts_with("200") {
                    let _ = s.write_all(&vec![b'a'; 8388609]).await;
                }
            }
        });
        fetch(&state, &url).await?;
        assert!(fetch(&state, &url).await.is_err());
        task.await?;
        assert!(fetch(&state, &url).await.is_err());
        assert_eq!(fs::read_to_string(cache(&state, &url))?, "9.9.9.9\n::1");
        assert!(!cache(&state, &url).with_extension("tmp").exists());
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
