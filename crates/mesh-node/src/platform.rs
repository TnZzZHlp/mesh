use anyhow::Result;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use mesh_tun::{MeshTun, TunConfig};
use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

pub trait NetworkInterfaceProvider: Send + Sync {
    fn addresses(&self, own_tun: &str) -> Vec<IpAddr>;
}
fn is_ignored_interface(name: &str, own_tun: &str) -> bool {
    name == own_tun
        || name.starts_with("zt")
        || name.starts_with("veth")
        || name.starts_with("docker")
        || name.starts_with("podman")
        || name.starts_with("dae")
}

pub struct SystemInterfaces;
impl NetworkInterfaceProvider for SystemInterfaces {
    fn addresses(&self, own_tun: &str) -> Vec<IpAddr> {
        let mut ips: Vec<IpAddr> = Vec::new();
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                if iface.is_loopback() || is_ignored_interface(&iface.name, own_tun) {
                    continue;
                }
                let ip = iface.ip();
                match ip {
                    IpAddr::V4(v4) if v4.is_link_local() => continue,
                    IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => continue,
                    _ => {}
                }
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
        ips
    }
}
#[derive(Default)]
pub struct InjectedInterfaces(RwLock<Vec<IpAddr>>);
impl InjectedInterfaces {
    pub fn update(&self, ips: Vec<IpAddr>) {
        *self.0.write().unwrap() = ips;
    }
}
impl NetworkInterfaceProvider for InjectedInterfaces {
    fn addresses(&self, _: &str) -> Vec<IpAddr> {
        self.0.read().unwrap().clone()
    }
}

pub trait RouteReconciler: Send + Sync {
    fn reconcile_exit(
        &self,
        _tun: Option<&MeshTun>,
        _v4: Option<&[Ipv4Net]>,
        _v6: Option<&[Ipv6Net]>,
    ) -> Result<()> {
        Ok(())
    }
    fn reconcile(&self, tun: Option<&MeshTun>, desired: &BTreeSet<IpNet>) -> Result<()>;
    fn on_local_config_changed(&self, _ips: &[IpNet], _overlay_cidrs: &[IpNet], _mtu: u16) {}
    /// Called after the node successfully persisted a changed `network.json` (snapshot, revision,
    /// controller addresses or virtual IP) so embedders can checkpoint without polling.
    fn on_state_persisted(&self) {}
}
pub struct SystemRoutes;
impl RouteReconciler for SystemRoutes {
    fn reconcile_exit(
        &self,
        tun: Option<&MeshTun>,
        v4: Option<&[Ipv4Net]>,
        v6: Option<&[Ipv6Net]>,
    ) -> Result<()> {
        if let Some(t) = tun {
            t.reconcile_exit_routes_dual_with_underlay(v4, v6, |v4_if, v6_if| {
                mesh_transport::set_windows_underlay_if_indices(v4_if, v6_if).map_err(|e| {
                    mesh_tun::TunError::RouteCommand(format!("set Windows IP/IPV6_UNICAST_IF: {e}"))
                })
            })?
        } else if v4.is_none() && v6.is_none() {
            let _ = mesh_transport::set_windows_underlay_if_indices(None, None);
        }
        Ok(())
    }
    fn reconcile(&self, tun: Option<&MeshTun>, desired: &BTreeSet<IpNet>) -> Result<()> {
        if let Some(tun) = tun {
            tun.reconcile_subnet_routes(desired)?;
        }
        Ok(())
    }
}
impl<F: Fn(&BTreeSet<IpNet>) -> Result<()> + Send + Sync> RouteReconciler for F {
    fn reconcile(&self, _: Option<&MeshTun>, desired: &BTreeSet<IpNet>) -> Result<()> {
        self(desired)
    }
}

pub enum InterceptOutcome {
    PassThrough,
    Reply(bytes::Bytes),
    Consumed,
}

#[derive(Clone)]
pub struct TunInjector(tokio::sync::mpsc::Sender<bytes::Bytes>);

impl TunInjector {
    pub fn channel(capacity: usize) -> (Self, tokio::sync::mpsc::Receiver<bytes::Bytes>) {
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        (Self(tx), rx)
    }

    pub fn try_inject(
        &self,
        packet: bytes::Bytes,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<bytes::Bytes>> {
        self.0.try_send(packet)
    }

    pub async fn inject(
        &self,
        packet: bytes::Bytes,
    ) -> Result<(), tokio::sync::mpsc::error::SendError<bytes::Bytes>> {
        self.0.send(packet).await
    }
}

pub trait PacketInterceptor: Send + Sync {
    fn update_members(&self, _members: &[mesh_protocol::MemberRecord]) {}
    fn intercept(&self, packet: &[u8], injector: &TunInjector) -> InterceptOutcome;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PowerMode {
    #[default]
    Active,
    Idle,
}
impl PowerMode {
    pub fn poll_interval(self, secs: u64) -> Duration {
        Duration::from_secs(secs.max(match self {
            Self::Active => 2,
            Self::Idle => 120,
        }))
    }
    pub fn probe_interval(self) -> Duration {
        Duration::from_secs(match self {
            Self::Active => 1,
            Self::Idle => 60,
        })
    }
    pub fn reconnect_interval(self) -> Duration {
        match self {
            Self::Active => Duration::from_millis(1500),
            Self::Idle => Duration::from_secs(120),
        }
    }
}

pub struct NodePlatform {
    pub interfaces: Arc<dyn NetworkInterfaceProvider>,
    pub routes: Arc<dyn RouteReconciler>,
    pub interceptor: Option<Arc<dyn PacketInterceptor>>,
    pub open_tun: Box<dyn FnOnce(&TunConfig) -> Result<Option<MeshTun>> + Send>,
}
impl Default for NodePlatform {
    fn default() -> Self {
        Self {
            interfaces: Arc::new(SystemInterfaces),
            routes: Arc::new(SystemRoutes),
            interceptor: None,
            open_tun: Box::new(|config| Ok(Some(MeshTun::open(config)?))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::is_ignored_interface;

    #[test]
    fn ignores_virtual_proxy_and_container_interfaces() {
        for name in [
            "mesh0",
            "ztvwh2cuft",
            "veth1234",
            "docker0",
            "podman0",
            "dae0",
        ] {
            assert!(is_ignored_interface(name, "mesh0"), "should ignore {name}");
        }
        for name in ["eth0", "ens18", "enp3s0", "wlan0", "pppoe-wan"] {
            assert!(!is_ignored_interface(name, "mesh0"), "should allow {name}");
        }
    }
}
