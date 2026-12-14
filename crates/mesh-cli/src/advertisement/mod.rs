mod stun;

use mesh_bootstrap::BootstrapFeed;
use mesh_control::ControlStore;

pub struct Advertisement {
    pub listen: SocketAddr,
    pub manual: Vec<String>,
    pub skip: String,
    pub discover: bool,
}

impl Advertisement {
    pub async fn resolve(&self) -> Result<Vec<String>> {
        urls(self.listen, &self.manual, &self.skip, self.discover).await
    }

    pub fn maintain(
        self,
        store: ControlStore,
        uuid: String,
        pin: [u8; 32],
        feed: BootstrapFeed,
        mut current: Vec<String>,
    ) -> Result<()> {
        store.set_control_urls(&uuid, &current)?;
        tracing::info!(?current, "publishing controller candidates");
        tokio::spawn(async move {
            let mut signed_at = tokio::time::Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                let renew = signed_at.elapsed() >= Duration::from_secs(86400);
                let next = match self.resolve().await {
                    Ok(next) => next,
                    Err(error) => {
                        tracing::warn!(%error, "controller discovery failed; keeping previous addresses");
                        current.clone()
                    }
                };
                if next == current && !renew {
                    continue;
                }
                let publish = || -> Result<()> {
                    let signed = store.build_bootstrap_manifest(&uuid, next.clone(), pin)?;
                    if current != next {
                        store.set_control_urls(&uuid, &next)?;
                    }
                    feed.publish(&signed)?;
                    Ok(())
                };
                match publish() {
                    Ok(()) => {
                        tracing::info!(?next, "renewed signed controller addresses");
                        signed_at = tokio::time::Instant::now();
                        current = next;
                    }
                    Err(error) => tracing::warn!(%error, "controller publication failed"),
                }
            }
        });
        Ok(())
    }
}

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, client::conn::http1};
use hyper_util::rt::TokioIo;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{TcpStream, lookup_host},
    time::timeout,
};

fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || (a, b, c) == (192, 0, 0))
}

async fn tencent_ipv4() -> Option<Ipv4Addr> {
    let socket = TcpStream::connect("169.254.0.23:80").await.ok()?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(socket)).await.ok()?;
    let request = Request::get("/latest/meta-data/public-ipv4")
        .header("Host", "metadata.tencentyun.com")
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .ok()?;
    let read = async move {
        let response = sender.send_request(request).await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        let body = Limited::new(response.into_body(), 128)
            .collect()
            .await
            .ok()?
            .to_bytes();
        std::str::from_utf8(&body).ok()?.trim().parse().ok()
    };
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => result,
        _ = connection => read.await,
    }
}

async fn external_ipv4() -> Option<Ipv4Addr> {
    if let Ok(Some(ip)) = timeout(Duration::from_millis(750), tencent_ipv4()).await
        && public(ip)
    {
        tracing::debug!(%ip, "Tencent Cloud public IPv4 candidate");
        return Some(ip);
    }
    let mut probes = tokio::task::JoinSet::new();
    for server in ["stun.cloudflare.com:3478", "stun.l.google.com:19302"] {
        probes.spawn(stun::discover(server));
    }
    while let Some(result) = probes.join_next().await {
        if let Ok(Some(ip)) = result
            && public(ip)
        {
            tracing::debug!(%ip, "STUN public IPv4 candidate; inbound TCP reachability is not guaranteed");
            return Some(ip);
        }
    }
    None
}

async fn urls(
    listen: SocketAddr,
    manual: &[String],
    skip: &str,
    discover: bool,
) -> Result<Vec<String>> {
    let mut addresses = Vec::new();
    if !manual.is_empty() {
        for url in manual {
            let raw = url
                .strip_prefix("mesh://")
                .or_else(|| url.strip_prefix("https://"))
                .or_else(|| url.strip_prefix("http://"))
                .unwrap_or(url);
            let authority = raw.split('/').next().unwrap_or_default();
            let resolved = timeout(Duration::from_secs(3), lookup_host(authority))
                .await
                .context("controller DNS timeout")??;
            for addr in resolved {
                ensure!(
                    !addr.ip().is_unspecified() && !addr.ip().is_multicast() && addr.port() != 0,
                    "invalid advertised address: {addr}"
                );
                if !addresses.contains(&addr) {
                    addresses.push(addr);
                }
            }
        }
    } else {
        let local = if !listen.ip().is_unspecified() {
            listen.ip()
        } else if listen.is_ipv4() {
            crate::paths::detect_primary_ipv4(skip)
        } else {
            if_addrs::get_if_addrs()?.into_iter().filter(|iface| iface.name != skip).map(|iface| iface.ip())
                .find(|ip| matches!(ip, IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unicast_link_local()))
                .context("no IPv6 interface; specify --advertise-url")?
        };
        ensure!(
            listen.port() != 0 && (!local.is_loopback() || listen.ip().is_loopback()),
            "no usable control address; specify an advertised endpoint"
        );
        addresses.push(SocketAddr::new(local, listen.port()));
    }
    if discover
        && listen.is_ipv4()
        && !listen.ip().is_loopback()
        && listen.port() != 0
        && !addresses.is_empty()
        && addresses
            .iter()
            .all(|addr| matches!(addr.ip(), IpAddr::V4(ip) if !public(ip) && !ip.is_loopback()))
        && let Ok(Some(external)) = timeout(Duration::from_secs(3), external_ipv4()).await
    {
        addresses.insert(0, SocketAddr::new(external.into(), listen.port()));
    }
    ensure!(!addresses.is_empty(), "no usable controller addresses");
    addresses.truncate(8);
    Ok(addresses
        .into_iter()
        .map(|addr| format!("mesh://{addr}"))
        .collect())
}
