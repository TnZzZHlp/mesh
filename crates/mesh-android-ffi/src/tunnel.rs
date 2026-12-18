use crate::{
    MeshError,
    dns::{DNS_IP, LocalDns},
    runtime, validate_paths,
};
use anyhow::{Result, ensure};
use ipnet::{IpNet, Ipv4Net};
use mesh_node::{InjectedInterfaces, NodeConfig, NodePlatform, NodeRuntimeHandle, PowerMode};
use mesh_protocol::NodeId;
use mesh_tun::{MeshTun, TunConfig};
use std::{
    collections::BTreeSet,
    os::fd::{FromRawFd, IntoRawFd, OwnedFd},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};

#[derive(uniffi::Record)]
pub struct AndroidConfig {
    pub identity_path: String,
    pub state_path: String,
    pub allow_relay: bool,
    pub dns_enabled: bool,
    pub upstreams: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub exit_node_id: Option<String>,
    pub exit_bypass_cidrs: Vec<String>,
}

#[derive(uniffi::Record)]
pub struct ParsedBypassList {
    pub cidrs: Vec<String>,
    pub ipv4_count: u32,
    pub ipv6_skipped: u32,
    pub invalid_count: u32,
}
#[derive(uniffi::Record)]
pub struct AndroidVpnRoutePlan {
    pub add_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub effective_bypass_count: u32,
}
fn strings(n: &[Ipv4Net]) -> Vec<String> {
    n.iter().map(ToString::to_string).collect()
}
fn strict(v: &[String]) -> Result<Vec<Ipv4Net>> {
    let r = mesh_tun::parse_bypass_text(&v.join("\n"));
    ensure!(
        r.invalid_lines.is_empty() && r.ipv6_skipped == 0,
        "请输入有效的 IPv4 地址或 CIDR"
    );
    Ok(r.ipv4_nets)
}
#[uniffi::export]
pub fn parse_bypass_list_text(text: String) -> ParsedBypassList {
    let r = mesh_tun::parse_bypass_text(&text);
    ParsedBypassList {
        cidrs: strings(&r.ipv4_nets),
        ipv4_count: r.ipv4_nets.len() as _,
        ipv6_skipped: r.ipv6_skipped as _,
        invalid_count: r.invalid_lines.len() as _,
    }
}
#[uniffi::export]
pub fn normalize_bypass_cidrs(values: Vec<String>) -> Result<Vec<String>, MeshError> {
    Ok(strings(&strict(&values)?))
}
#[uniffi::export]
pub fn private_bypass_cidrs() -> Vec<String> {
    mesh_tun::PRIVATE_BYPASS_CIDRS.map(String::from).to_vec()
}
const MAX_LEGACY_VPN_ROUTES: usize = 6000;
#[uniffi::export]
pub fn compute_android_exit_routes(
    overlay_cidr: String,
    mut approved_subnets: Vec<String>,
    dns_ips: Vec<String>,
    bypass_private: bool,
    raw_bypass_cidrs: Vec<String>,
    supports_exclude_route: bool,
) -> Result<AndroidVpnRoutePlan, MeshError> {
    approved_subnets.push(overlay_cidr);
    approved_subnets.extend(dns_ips);
    let protected = strict(&approved_subnets)?;
    let nets =
        mesh_tun::compute_effective_bypass(&strict(&raw_bypass_cidrs)?, bypass_private, &protected);
    let loopback: Ipv4Net = "127.0.0.0/8".parse().unwrap();
    let count = nets.len() as u32;
    let (add_routes, exclude_routes) = if supports_exclude_route {
        // Android VpnService.Builder.excludeRoute() rejects loopback addresses (127.0.0.0/8).
        let excluded = mesh_tun::subtract_ipv4_nets(&nets, &[loopback]);
        (vec!["0.0.0.0/0".into()], strings(&excluded))
    } else {
        // Never emit loopback subnets into addRoute() either; Android VpnService.Builder.addRoute() rejects them.
        let mut without_loopback = nets;
        without_loopback.push(loopback);
        let add = mesh_tun::compute_exit_complement(&without_loopback, &protected);
        if add.len() > MAX_LEGACY_VPN_ROUTES {
            return Err(anyhow::anyhow!("Android 12 及以下不支持原生排除路由，当前规则补集路由数超限，请精简规则或升级至 Android 13+").into());
        }
        (strings(&add), vec![])
    };
    Ok(AndroidVpnRoutePlan {
        add_routes,
        exclude_routes,
        effective_bypass_count: count,
    })
}
fn parse_exit_node(value: Option<&str>) -> Result<Option<NodeId>> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let node_id: NodeId = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("无效的出口节点 Node ID：{raw}"))?;
    Ok(Some(node_id))
}

fn parse_exclusions(values: &[String]) -> Result<Vec<IpNet>> {
    let mut networks = BTreeSet::new();
    for value in values {
        let net = value
            .parse::<IpNet>()
            .map_err(|_| anyhow::anyhow!("无效的路径网段：{value}"))?;
        networks.insert(net.trunc());
    }
    Ok(networks.into_iter().collect())
}

#[uniffi::export]
pub fn normalize_excluded_cidrs(values: Vec<String>) -> Result<Vec<String>, MeshError> {
    Ok(parse_exclusions(&values)?
        .into_iter()
        .map(|net| net.to_string())
        .collect())
}

impl AndroidConfig {
    fn node(&self) -> Result<NodeConfig> {
        validate_paths(&self.identity_path, &self.state_path)?;
        let exit_node = parse_exit_node(self.exit_node_id.as_deref())?;
        ensure!(
            !(self.dns_enabled && exit_node.is_some()),
            "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
        );
        Ok(NodeConfig {
            relay_up_mbps: None,
            relay_down_mbps: None,
            identity_path: self.identity_path.clone().into(),
            state_path: self.state_path.clone().into(),
            tun_name: "vpn".into(),
            allow_relay: self.allow_relay,
            quic_port: 0,
            tcp_port: 0,
            poll_secs: 5,
            advertise_ip: None,
            exclude_cidr: parse_exclusions(&self.excluded_cidrs)?,
            per_flow_fallback: false,
            skip_conflict_check: true,
            exit_node,
            exit_bypass: Default::default(),
            exit_bypass_cidrs: strict(&self.exit_bypass_cidrs)?,
        })
    }
}

#[derive(uniffi::Record)]
pub struct TunnelConfig {
    pub config: AndroidConfig,
    pub virtual_ip: String,
    pub prefix_len: u8,
    pub mtu: u16,
    pub overlay_cidr: String,
    pub approved_subnets: Vec<String>,
    pub dns_ip: String,
}

#[uniffi::export]
pub fn prepare_tunnel(config: AndroidConfig) -> Result<TunnelConfig, MeshError> {
    LocalDns::new(config.dns_enabled, config.upstreams.clone())?;
    let prepared = runtime()?.block_on(mesh_node::prepare_node_tunnel(&config.node()?))?;
    Ok(TunnelConfig {
        config,
        virtual_ip: prepared.virtual_ip.to_string(),
        prefix_len: prepared.prefix_len,
        mtu: prepared.mtu,
        overlay_cidr: prepared.overlay_cidr.to_string(),
        approved_subnets: prepared
            .approved_subnets
            .iter()
            .map(ToString::to_string)
            .collect(),
        dns_ip: DNS_IP.to_string(),
    })
}

#[uniffi::export(callback_interface)]
pub trait AndroidPlatformCallback: Send + Sync {
    fn on_routes_changed(&self, subnets: Vec<String>);
    fn on_state_changed(&self, state: String, message: String);
}

enum Event {
    Routes(Vec<String>),
    State(&'static str, String),
}

fn callbacks(callback: Box<dyn AndroidPlatformCallback>) -> Result<mpsc::Sender<Event>> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("mesh-callback".into())
        .spawn(move || {
            for event in rx {
                match event {
                    Event::Routes(routes) => callback.on_routes_changed(routes),
                    Event::State(state, message) => {
                        callback.on_state_changed(state.into(), message)
                    }
                }
            }
        })?;
    Ok(tx)
}

fn take_fd(fd: i32) -> Result<OwnedFd> {
    ensure!(
        fd >= 0 && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0,
        "invalid TUN fd"
    );
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open(fd: OwnedFd, cfg: &TunConfig) -> Result<MeshTun> {
    Ok(unsafe { MeshTun::from_raw_fd(fd.into_raw_fd(), cfg.virtual_ip, cfg.prefix_len, cfg.mtu) }?)
}

#[derive(uniffi::Object)]
pub struct MeshAndroidHandle {
    node: NodeRuntimeHandle,
    tun: TunConfig,
    interfaces: Arc<InjectedInterfaces>,
    dns: Arc<LocalDns>,
    config_lock: Mutex<()>,
    stopped: Arc<AtomicBool>,
}

#[uniffi::export]
pub fn start_tunnel(
    tun_fd: Option<i32>,
    config: TunnelConfig,
    callback: Box<dyn AndroidPlatformCallback>,
) -> Result<Arc<MeshAndroidHandle>, MeshError> {
    let fd = tun_fd.map(take_fd).transpose()?;
    let args = config.config.node()?;
    let dns = Arc::new(LocalDns::new(
        config.config.dns_enabled,
        config.config.upstreams,
    )?);
    let mut tun = TunConfig::new(
        "vpn",
        config.virtual_ip.parse().map_err(anyhow::Error::from)?,
        config.prefix_len,
    );
    tun.mtu = config.mtu;
    let expected = tun.clone();
    let interfaces = Arc::new(InjectedInterfaces::default());
    let events = callbacks(callback)?;
    let routes = events.clone();
    let platform = NodePlatform {
        interfaces: interfaces.clone(),
        interceptor: Some(dns.clone()),
        routes: Arc::new(move |desired: &BTreeSet<Ipv4Net>| {
            routes.send(Event::Routes(
                desired.iter().map(ToString::to_string).collect(),
            ))?;
            Ok(())
        }),
        open_tun: Box::new(move |cfg| {
            ensure!(
                cfg.virtual_ip == expected.virtual_ip
                    && cfg.prefix_len == expected.prefix_len
                    && cfg.mtu == expected.mtu,
                "tunnel policy changed; prepare again"
            );
            fd.map(|fd| open(fd, cfg)).transpose()
        }),
    };
    let rt = runtime()?;
    let _ = events.send(Event::State("starting", String::new()));
    let node = match rt.block_on(mesh_node::start_node(args, platform)) {
        Ok(node) => node,
        Err(err) => {
            let _ = events.send(Event::State("error", format!("{err:#}")));
            return Err(err.into());
        }
    };
    let _ = events.send(Event::State("running", String::new()));
    let stopped = Arc::new(AtomicBool::new(false));
    let handle = Arc::new(MeshAndroidHandle {
        node: node.clone(),
        tun,
        interfaces,
        dns,
        config_lock: Mutex::new(()),
        stopped: stopped.clone(),
    });
    rt.spawn(async move {
        let result = node.wait().await;
        stopped.store(true, Ordering::Release);
        let _ = events.send(match result {
            Ok(()) => Event::State("stopped", String::new()),
            Err(err) => Event::State("error", format!("{err:#}")),
        });
    });
    Ok(handle)
}

impl MeshAndroidHandle {
    fn active(&self) -> Result<()> {
        ensure!(!self.stopped.load(Ordering::Acquire), "node stopped");
        Ok(())
    }
}

#[uniffi::export]
impl MeshAndroidHandle {
    pub fn replace_tun_fd(&self, new_fd: i32) -> Result<(), MeshError> {
        let fd = take_fd(new_fd)?;
        self.active()?;
        Ok(runtime()?.block_on(async { self.node.replace_tun(open(fd, &self.tun)?).await })?)
    }

    pub fn detach_tun(&self) -> Result<(), MeshError> {
        self.active()?;
        Ok(runtime()?.block_on(self.node.detach_tun())?)
    }

    pub fn update_link_addresses(&self, ips: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let ips = ips
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, _>>()
            .map_err(anyhow::Error::from)?;
        self.interfaces.update(ips);
        Ok(())
    }

    pub fn notify_network_change(&self) -> Result<(), MeshError> {
        self.active()?;
        self.node.notify_network_change();
        Ok(())
    }

    pub fn set_power_mode(&self, idle: bool) -> Result<(), MeshError> {
        self.active()?;
        self.node.set_power_mode(if idle {
            PowerMode::Idle
        } else {
            PowerMode::Active
        });
        Ok(())
    }

    pub fn set_dns_config(&self, enabled: bool, upstreams: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        if enabled
            && runtime()?
                .block_on(self.node.configured_exit_node())
                .is_some()
        {
            return Err(anyhow::anyhow!(
                "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
            )
            .into());
        }
        Ok(self.dns.configure(enabled, upstreams)?)
    }

    pub fn set_exit_bypass_cidrs(&self, cidrs: Vec<String>) -> Result<(), MeshError> {
        self.active()?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(runtime()?.block_on(self.node.set_exit_bypass_cidrs(strict(&cidrs)?))?)
    }
    pub fn set_exit_node(&self, node_id: Option<String>) -> Result<(), MeshError> {
        self.active()?;
        let parsed = parse_exit_node(node_id.as_deref())?;
        let _guard = self.config_lock.lock().unwrap_or_else(|e| e.into_inner());
        if parsed.is_some() && self.dns.is_enabled() {
            return Err(anyhow::anyhow!(
                "开启全局出口节点时不能同时启用本地 DNS，避免上游 DNS 绕过出口节点"
            )
            .into());
        }
        Ok(runtime()?.block_on(self.node.set_exit_node(parsed))?)
    }

    pub fn get_diagnostics(&self) -> Result<String, MeshError> {
        self.active()?;
        Ok(runtime()?.block_on(async {
            let mut snapshot = self.node.snapshot().await;
            snapshot["topology"] = self.node.topology().await;
            snapshot.to_string()
        }))
    }

    pub fn shutdown(&self) -> Result<(), MeshError> {
        self.stopped.store(true, Ordering::Release);
        self.dns.configure(false, vec![])?;
        Ok(runtime()?.block_on(self.node.shutdown())?)
    }
}

impl Drop for MeshAndroidHandle {
    fn drop(&mut self) {
        if !self.stopped.swap(true, Ordering::AcqRel)
            && let Ok(rt) = runtime()
        {
            let node = self.node.clone();
            rt.spawn(async move {
                let _ = node.shutdown().await;
            });
        }
    }
}
