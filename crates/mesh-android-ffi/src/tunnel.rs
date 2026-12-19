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

#[derive(Clone, uniffi::Record)]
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
    approved_subnets: Vec<String>,
    dns_ips: Vec<String>,
    bypass_private: bool,
    raw_bypass_cidrs: Vec<String>,
    supports_exclude_route: bool,
) -> Result<AndroidVpnRoutePlan, MeshError> {
    // Exit Node is IPv4-only: separate IPv4 vs IPv6 routes so IPv6 subnets/host routes
    // pass straight through to add_routes without failing strict IPv4 complement math.
    let mut protected_v4 = Vec::new();
    let mut passthrough_v6 = Vec::new();
    for cidr in approved_subnets
        .into_iter()
        .chain((!overlay_cidr.trim().is_empty()).then_some(overlay_cidr))
    {
        match cidr.trim().parse::<IpNet>() {
            Ok(IpNet::V4(v4)) => protected_v4.push(v4.trunc().to_string()),
            Ok(IpNet::V6(v6)) => passthrough_v6.push(v6.trunc().to_string()),
            Err(_) if !cidr.trim().is_empty() => {
                return Err(anyhow::anyhow!("无效的子网路由：{cidr}").into());
            }
            Err(_) => {}
        }
    }
    protected_v4.extend(dns_ips);
    let protected = strict(&protected_v4)?;
    let nets =
        mesh_tun::compute_effective_bypass(&strict(&raw_bypass_cidrs)?, bypass_private, &protected);
    let loopback: Ipv4Net = "127.0.0.0/8".parse().unwrap();
    let count = nets.len() as u32;
    let (mut add_routes, exclude_routes) = if supports_exclude_route {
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
    add_routes.extend(passthrough_v6);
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

#[derive(Clone, uniffi::Record)]
pub struct TunnelConfig {
    pub config: AndroidConfig,
    pub virtual_ip: String,
    pub prefix_len: u8,
    pub managed_ips: Vec<String>,
    pub mtu: u16,
    pub overlay_cidr: String,
    pub overlay_cidrs: Vec<String>,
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
        managed_ips: prepared
            .managed_ips
            .iter()
            .map(ToString::to_string)
            .collect(),
        mtu: prepared.mtu,
        overlay_cidr: prepared
            .overlay_cidr
            .map(|n| n.to_string())
            .unwrap_or_default(),
        overlay_cidrs: prepared
            .overlay_cidrs
            .iter()
            .map(|n| n.trunc().to_string())
            .collect(),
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
    Ok(unsafe { MeshTun::from_raw_fd_ips(fd.into_raw_fd(), cfg.ips.clone(), cfg.mtu) }?)
}

#[derive(uniffi::Object)]
pub struct MeshAndroidHandle {
    node: NodeRuntimeHandle,
    tun: Arc<Mutex<TunConfig>>,
    live_config: Arc<Mutex<TunnelConfig>>,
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
        config.config.upstreams.clone(),
    )?);
    let ips: Vec<IpNet> = if !config.managed_ips.is_empty() {
        config
            .managed_ips
            .iter()
            .map(|s| s.parse::<IpNet>().map_err(anyhow::Error::from))
            .collect::<Result<Vec<_>>>()?
    } else {
        let v4: std::net::Ipv4Addr = config.virtual_ip.parse().map_err(anyhow::Error::from)?;
        if v4.is_unspecified() || config.prefix_len == 0 {
            return Err(anyhow::anyhow!("tunnel has no valid managed IP configured").into());
        }
        vec![IpNet::V4(
            Ipv4Net::new(v4, config.prefix_len).map_err(anyhow::Error::from)?,
        )]
    };
    let tun = Arc::new(Mutex::new(TunConfig::with_ips("vpn", ips, config.mtu)));
    let live_config = Arc::new(Mutex::new(config));
    let expected = tun.lock().unwrap().clone();
    let interfaces = Arc::new(InjectedInterfaces::default());
    let events = callbacks(callback)?;
    let routes = events.clone();
    struct AndroidRouteReconciler {
        events: mpsc::Sender<Event>,
        tun: Arc<Mutex<TunConfig>>,
        live_config: Arc<Mutex<TunnelConfig>>,
    }
    impl mesh_node::RouteReconciler for AndroidRouteReconciler {
        fn reconcile(&self, _: Option<&MeshTun>, desired: &BTreeSet<IpNet>) -> Result<()> {
            let subnets: Vec<String> = desired.iter().map(ToString::to_string).collect();
            {
                let mut cfg = self.live_config.lock().unwrap_or_else(|e| e.into_inner());
                cfg.approved_subnets = subnets.clone();
            }
            self.events.send(Event::Routes(subnets))?;
            Ok(())
        }
        fn on_local_config_changed(&self, ips: &[IpNet], overlay_cidrs: &[IpNet], mtu: u16) {
            {
                let mut guard = self.tun.lock().unwrap_or_else(|e| e.into_inner());
                guard.ips = ips.to_vec();
                guard.mtu = mtu;
            }
            let changed = {
                let mut cfg = self.live_config.lock().unwrap_or_else(|e| e.into_inner());
                let primary_v4 = ips.iter().find_map(|n| match n {
                    IpNet::V4(v4) => Some(*v4),
                    IpNet::V6(_) => None,
                });
                let next_virtual_ip = primary_v4
                    .map(|n| n.addr())
                    .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)
                    .to_string();
                let next_prefix_len = primary_v4.map(|n| n.prefix_len()).unwrap_or(0);
                let next_managed_ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
                let next_overlay_cidr = overlay_cidrs
                    .iter()
                    .find_map(|n| match n {
                        IpNet::V4(v4) => Some(v4.trunc().to_string()),
                        IpNet::V6(_) => None,
                    })
                    .unwrap_or_default();
                let next_overlay_cidrs: Vec<String> = overlay_cidrs
                    .iter()
                    .map(|n| n.trunc().to_string())
                    .collect();
                let diff = cfg.managed_ips != next_managed_ips
                    || cfg.mtu != mtu
                    || cfg.overlay_cidrs != next_overlay_cidrs
                    || cfg.overlay_cidr != next_overlay_cidr;
                cfg.virtual_ip = next_virtual_ip;
                cfg.prefix_len = next_prefix_len;
                cfg.managed_ips = next_managed_ips;
                cfg.mtu = mtu;
                cfg.overlay_cidr = next_overlay_cidr;
                cfg.overlay_cidrs = next_overlay_cidrs;
                diff
            };
            if changed {
                let summary = ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                let _ = self.events.send(Event::State(
                    "reconfigure",
                    format!("ips={summary};mtu={mtu}"),
                ));
            }
        }
    }
    let platform = NodePlatform {
        interfaces: interfaces.clone(),
        interceptor: Some(dns.clone()),
        routes: Arc::new(AndroidRouteReconciler {
            events: routes,
            tun: tun.clone(),
            live_config: live_config.clone(),
        }),
        open_tun: Box::new(move |cfg| {
            // If policy drifted between prepareTunnel() and start_node(), discard the stale
            // prepared FD and start detached; start_node() immediately invokes
            // on_local_config_changed() which triggers Android to establish a fresh FD (M-02).
            if cfg.ips != expected.ips || cfg.mtu != expected.mtu {
                drop(fd);
                return Ok(None);
            }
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
        live_config,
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
            Err(err) => {
                let msg = format!("{err:#}");
                if msg.contains("node revoked from network") {
                    Event::State("revoked", msg)
                } else {
                    Event::State("error", msg)
                }
            }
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
    pub fn current_tunnel_config(&self) -> Result<TunnelConfig, MeshError> {
        self.active()?;
        Ok(self
            .live_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone())
    }

    pub fn replace_tun_fd(&self, new_fd: i32) -> Result<(), MeshError> {
        let fd = take_fd(new_fd)?;
        self.active()?;
        let cfg = self.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
        Ok(runtime()?.block_on(async { self.node.replace_tun(open(fd, &cfg)?).await })?)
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
