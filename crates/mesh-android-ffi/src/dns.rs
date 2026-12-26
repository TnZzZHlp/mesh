#[cfg(test)]
mod tests;
mod tcp;
mod wire;

use anyhow::{Result, ensure};
use mesh_node::{InterceptOutcome, PacketInterceptor, TunInjector};
use mesh_protocol::MemberRecord;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};
use tcp::TcpDnsState;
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
    names: Arc<RwLock<HashMap<String, Ipv4Addr>>>,
    config: watch::Sender<Option<Arc<[SocketAddr]>>>,
    permits: Arc<Semaphore>,
    mtu: Arc<AtomicU16>,
    tcp: Arc<Mutex<TcpDnsState>>,
}

impl LocalDns {
    pub fn new(enabled: bool, upstreams: Vec<String>) -> Result<Self> {
        let dns = Self {
            names: Arc::new(RwLock::default()),
            config: watch::channel(None).0,
            permits: Arc::new(Semaphore::new(64)),
            mtu: Arc::new(AtomicU16::new(1280)),
            tcp: Arc::new(Mutex::new(TcpDnsState::default())),
        };
        dns.configure(enabled, upstreams)?;
        Ok(dns)
    }

    pub fn set_mtu(&self, mtu: u16) {
        self.mtu.store(mtu.max(576), Ordering::Release);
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
        self.tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(())
    }
}

impl PacketInterceptor for LocalDns {
    fn update_members(&self, members: &[MemberRecord]) {
        let names = records(members);
        let mut guard = self.names.write().unwrap_or_else(|e| e.into_inner());
        let previous = std::mem::replace(&mut *guard, names);
        drop(guard);
        drop(previous);
    }

    fn intercept(&self, packet: &[u8], injector: &TunInjector) -> InterceptOutcome {
        use InterceptOutcome::*;
        let Some((client, raw)) = Endpoint::request(packet, DNS_IP) else {
            return tcp::intercept_tcp(
                packet,
                injector,
                &self.names,
                &self.config,
                &self.permits,
                &self.mtu,
                &self.tcp,
            );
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
                    .unwrap_or_else(|e| e.into_inner())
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
        let mtu = self.mtu.load(Ordering::Acquire);
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                biased;
                _ = changes.changed() => {},
                response = forward(&raw, &servers, mtu) => {
                    if !response.is_empty() {
                        let _ = injector.try_inject(DNS.send_to(client, &response));
                    }
                }
            }
        });
        Consumed
    }
}

async fn forward(raw: &[u8], servers: &[SocketAddr], mtu: u16) -> Vec<u8> {
    let Some(q) = Question::parse(raw) else {
        return Vec::new();
    };
    let max_dns_payload = usize::from(mtu).saturating_sub(28).max(512);
    let query_bytes = q.clamp_edns_udp_size(max_dns_payload.min(u16::MAX as usize) as u16);
    let mut buf = vec![0u8; 4096];
    for &server in servers {
        let exchange = async {
            let bind = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(bind).await?;
            socket.connect(server).await?;
            socket.send(&query_bytes).await?;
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
            if len > max_dns_payload {
                // Upstream ignored clamped EDNS0 UDP payload size; return a clean TC=1 truncated
                // reply so the client retries via our DNS-over-TCP responder instead of receiving
                // an unfragmented packet exceeding the TUN MTU.
                return q.answer(0x0200, None);
            }
            buf.truncate(len);
            return buf;
        }
    }
    q.answer(2, None)
}
