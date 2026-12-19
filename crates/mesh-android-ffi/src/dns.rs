#[cfg(test)]
mod tests;
mod wire;

use anyhow::{Result, ensure};
use mesh_node::{InterceptOutcome, PacketInterceptor, TunInjector};
use mesh_protocol::MemberRecord;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, watch},
    time::timeout,
};
use wire::{Endpoint, Question};

pub const DNS_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 203, 53);
const DNS: Endpoint = Endpoint {
    ip: DNS_IP,
    port: 53,
};

fn sanitize(nickname: &str) -> String {
    let mut label = String::new();
    for c in nickname.chars() {
        if c.is_ascii_alphanumeric() {
            label.push(c.to_ascii_lowercase());
        } else if !label.is_empty() && !label.ends_with('-') {
            label.push('-');
        }
        if label.len() == 63 {
            break;
        }
    }
    label.trim_end_matches('-').to_owned()
}

fn records(members: &[MemberRecord]) -> HashMap<String, Ipv4Addr> {
    let mut sorted: Vec<_> = members.iter().collect();
    sorted.sort_by_key(|m| m.node_id);
    let mut names = HashMap::new();
    for m in &sorted {
        let Some(v4) = m.primary_ipv4() else {
            continue;
        };
        let id = m.node_id.to_hex();
        for len in 12..=63 {
            if !names.contains_key(&id[..len]) {
                names.insert(id[..len].to_owned(), v4);
                break;
            }
        }
    }
    let mut counters = HashMap::new();
    for m in sorted {
        let Some(v4) = m.primary_ipv4() else {
            continue;
        };
        let base = sanitize(m.nickname.as_deref().unwrap_or_default());
        if base.is_empty() {
            continue;
        }
        let mut label = base.clone();
        let counter = counters.entry(base.clone()).or_insert(1);
        while names.contains_key(&label) {
            *counter += 1;
            let suffix = format!("-{counter}");
            label = format!(
                "{}{}",
                base[..base.len().min(63 - suffix.len())].trim_end_matches('-'),
                suffix
            );
        }
        names.insert(label, v4);
    }
    names
}

pub struct LocalDns {
    names: RwLock<HashMap<String, Ipv4Addr>>,
    config: watch::Sender<Option<Arc<[SocketAddr]>>>,
    permits: Arc<Semaphore>,
}

impl LocalDns {
    pub fn new(enabled: bool, upstreams: Vec<String>) -> Result<Self> {
        let dns = Self {
            names: RwLock::default(),
            config: watch::channel(None).0,
            permits: Arc::new(Semaphore::new(64)),
        };
        dns.configure(enabled, upstreams)?;
        Ok(dns)
    }

    pub fn is_enabled(&self) -> bool {
        self.config.borrow().is_some()
    }

    pub fn configure(&self, enabled: bool, upstreams: Vec<String>) -> Result<()> {
        ensure!(upstreams.len() <= 8, "too many DNS upstreams");
        let mut servers = Vec::new();
        for value in upstreams {
            let addr = match value.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, 53),
                Err(_) => value.parse()?,
            };
            ensure!(
                addr.port() != 0
                    && !addr.ip().is_unspecified()
                    && !addr.ip().is_multicast()
                    && addr.ip() != DNS_IP,
                "invalid DNS upstream"
            );
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
        self.config.send_replace(enabled.then(|| servers.into()));
        Ok(())
    }
}

impl PacketInterceptor for LocalDns {
    fn update_members(&self, members: &[MemberRecord]) {
        let names = records(members);
        let previous = std::mem::replace(&mut *self.names.write().unwrap(), names);
        drop(previous);
    }

    fn intercept(&self, packet: &[u8], injector: &TunInjector) -> InterceptOutcome {
        use InterceptOutcome::*;
        let Some((client, raw)) = Endpoint::request(packet, DNS_IP) else {
            return PassThrough;
        };
        let mut changes = self.config.subscribe();
        let Some(servers) = changes.borrow_and_update().clone() else {
            return PassThrough;
        };
        let Some(question) = Question::parse(raw) else {
            return Consumed;
        };
        if let Some(label) = question.mesh_label {
            let ip = std::str::from_utf8(label).ok().and_then(|name| {
                self.names
                    .read()
                    .unwrap()
                    .get(&name.to_ascii_lowercase())
                    .copied()
            });
            let flags = if ip.is_some() { 0x0400 } else { 0x0403 };
            return Reply(DNS.send_to(client, &question.answer(flags, ip)));
        }
        if servers.is_empty() {
            return Reply(DNS.send_to(client, &question.answer(2, None)));
        }
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return Reply(DNS.send_to(client, &question.answer(2, None)));
        };
        let raw = raw.to_vec();
        let injector = injector.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = changes.changed() => {},
                response = forward(&raw,&servers) => {
                    let _ = injector.try_inject(DNS.send_to(client,&response));
                }
            }
        });
        Consumed
    }
}

async fn forward(raw: &[u8], servers: &[SocketAddr]) -> Vec<u8> {
    let q = Question::parse(raw).unwrap();
    let mut buf = vec![0u8; 65507];
    for &server in servers {
        let exchange = async {
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(server).await?;
            socket.send(raw).await?;
            loop {
                let len = socket.recv(&mut buf).await?;
                if q.accepts(&buf[..len]) {
                    return Ok::<_, std::io::Error>(len);
                }
            }
        };
        if let Ok(Ok(len)) = timeout(Duration::from_millis(1200), exchange).await {
            if buf[3] & 15 == 2 {
                continue;
            }
            buf.truncate(len);
            return buf;
        }
    }
    q.answer(2, None)
}
