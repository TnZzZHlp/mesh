use std::collections::HashSet;
use std::sync::Mutex;

use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use std::process::Command;

use crate::proto::node_record::{AdvertisedRoute, NodeId};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RouteSyncStats {
    pub desired: usize,
    pub added: usize,
    pub skipped_existing: usize,
    pub deleted: usize,
    pub failed: usize,
    pub unsupported: usize,
}

pub trait RouteCommandRunner: Send + Sync + 'static {
    fn is_supported(&self) -> bool;
    fn route_exists(&self, route: AdvertisedRoute) -> Result<bool>;
    fn add_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()>;
    fn delete_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRouteCommandRunner;

#[cfg(target_os = "linux")]
impl RouteCommandRunner for SystemRouteCommandRunner {
    fn is_supported(&self) -> bool {
        true
    }

    fn route_exists(&self, route: AdvertisedRoute) -> Result<bool> {
        let route_cidr = route.to_string();
        let output = Command::new("ip")
            .args(["route", "show", &route_cidr])
            .output()
            .context("failed to execute `ip route show`")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            anyhow::bail!("`ip route show {route_cidr}` failed: {stderr}");
        }
        Ok(!String::from_utf8_lossy(&output.stdout).trim().is_empty())
    }

    fn add_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()> {
        let route_cidr = route.to_string();
        let output = Command::new("ip")
            .args(["route", "add", &route_cidr, "dev", interface_name])
            .output()
            .context("failed to execute `ip route add`")?;
        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("File exists") {
            return Ok(());
        }

        anyhow::bail!("`ip route add {route_cidr} dev {interface_name}` failed: {stderr}");
    }

    fn delete_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()> {
        let route_cidr = route.to_string();
        let output = Command::new("ip")
            .args(["route", "del", &route_cidr, "dev", interface_name])
            .output()
            .context("failed to execute `ip route del ... dev ...`")?;
        if output.status.success() {
            return Ok(());
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if is_route_absent(&stderr) {
            return Ok(());
        }

        let fallback = Command::new("ip")
            .args(["route", "del", &route_cidr])
            .output()
            .context("failed to execute fallback `ip route del`")?;
        if fallback.status.success() {
            return Ok(());
        }

        let fallback_stderr = String::from_utf8_lossy(&fallback.stderr).trim().to_string();
        if is_route_absent(&fallback_stderr) {
            return Ok(());
        }

        anyhow::bail!(
            "`ip route del {route_cidr}` failed: {stderr}; fallback failed: {fallback_stderr}"
        );
    }
}

#[cfg(not(target_os = "linux"))]
impl RouteCommandRunner for SystemRouteCommandRunner {
    fn is_supported(&self) -> bool {
        false
    }

    fn route_exists(&self, _route: AdvertisedRoute) -> Result<bool> {
        Ok(false)
    }

    fn add_route(&self, _route: AdvertisedRoute, _interface_name: &str) -> Result<()> {
        Ok(())
    }

    fn delete_route(&self, _route: AdvertisedRoute, _interface_name: &str) -> Result<()> {
        Ok(())
    }
}

pub struct RouteManager<R: RouteCommandRunner = SystemRouteCommandRunner> {
    interface_name: String,
    managed_routes: Mutex<HashSet<AdvertisedRoute>>,
    runner: R,
}

impl RouteManager<SystemRouteCommandRunner> {
    pub fn new(interface_name: String) -> Self {
        Self::with_runner(interface_name, SystemRouteCommandRunner)
    }

    pub fn is_supported_platform() -> bool {
        cfg!(target_os = "linux")
    }
}

impl<R: RouteCommandRunner> RouteManager<R> {
    pub fn with_runner(interface_name: String, runner: R) -> Self {
        Self {
            interface_name,
            managed_routes: Mutex::new(HashSet::new()),
            runner,
        }
    }

    pub fn sync_from_snapshot(
        &self,
        routes: Vec<(AdvertisedRoute, NodeId)>,
    ) -> Result<RouteSyncStats> {
        let mut desired = HashSet::new();
        for (route, _) in routes {
            desired.insert(route);
        }

        let mut stats = RouteSyncStats {
            desired: desired.len(),
            ..RouteSyncStats::default()
        };

        if !self.runner.is_supported() {
            stats.unsupported = desired.len();
            return Ok(stats);
        }

        let mut managed = self.managed_routes.lock().unwrap();

        let to_delete: Vec<AdvertisedRoute> = managed
            .iter()
            .copied()
            .filter(|route| !desired.contains(route))
            .collect();
        for route in to_delete {
            match self.runner.delete_route(route, &self.interface_name) {
                Ok(()) => {
                    managed.remove(&route);
                    stats.deleted += 1;
                }
                Err(_) => {
                    stats.failed += 1;
                }
            }
        }

        let to_add: Vec<AdvertisedRoute> = desired
            .iter()
            .copied()
            .filter(|route| !managed.contains(route))
            .collect();
        for route in to_add {
            match self.runner.route_exists(route) {
                Ok(true) => {
                    stats.skipped_existing += 1;
                }
                Ok(false) => match self.runner.add_route(route, &self.interface_name) {
                    Ok(()) => {
                        managed.insert(route);
                        stats.added += 1;
                    }
                    Err(_) => {
                        stats.failed += 1;
                    }
                },
                Err(_) => {
                    stats.failed += 1;
                }
            }
        }

        Ok(stats)
    }
}

#[cfg(target_os = "linux")]
fn is_route_absent(stderr: &str) -> bool {
    stderr.contains("No such process")
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone)]
    struct MockRouteCommandRunner {
        supported: bool,
        existing: Arc<Mutex<HashSet<AdvertisedRoute>>>,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl MockRouteCommandRunner {
        fn new(supported: bool, existing: HashSet<AdvertisedRoute>) -> Self {
            Self {
                supported,
                existing: Arc::new(Mutex::new(existing)),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl RouteCommandRunner for MockRouteCommandRunner {
        fn is_supported(&self) -> bool {
            self.supported
        }

        fn route_exists(&self, route: AdvertisedRoute) -> Result<bool> {
            self.calls.lock().unwrap().push(format!("exists {route}"));
            Ok(self.existing.lock().unwrap().contains(&route))
        }

        fn add_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("add {route} dev {interface_name}"));
            self.existing.lock().unwrap().insert(route);
            Ok(())
        }

        fn delete_route(&self, route: AdvertisedRoute, interface_name: &str) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("del {route} dev {interface_name}"));
            self.existing.lock().unwrap().remove(&route);
            Ok(())
        }
    }

    fn route() -> AdvertisedRoute {
        AdvertisedRoute::new(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 0)), 24).unwrap()
    }

    #[test]
    fn sync_skips_add_when_route_exists_locally() {
        let route = route();
        let runner = MockRouteCommandRunner::new(true, HashSet::from([route]));
        let manager = RouteManager::with_runner("mesh0".to_string(), runner.clone());

        let stats = manager
            .sync_from_snapshot(vec![(route, NodeId([1; 32]))])
            .unwrap();

        assert_eq!(stats.added, 0);
        assert_eq!(stats.skipped_existing, 1);
        assert!(runner.calls().iter().all(|call| !call.starts_with("add ")));
    }

    #[test]
    fn sync_adds_and_deletes_managed_routes() {
        let route = route();
        let runner = MockRouteCommandRunner::new(true, HashSet::new());
        let manager = RouteManager::with_runner("mesh0".to_string(), runner.clone());

        let first = manager
            .sync_from_snapshot(vec![(route, NodeId([2; 32]))])
            .unwrap();
        assert_eq!(first.added, 1);

        let second = manager.sync_from_snapshot(Vec::new()).unwrap();
        assert_eq!(second.deleted, 1);

        let calls = runner.calls();
        assert!(calls.iter().any(|call| call.starts_with("add ")));
        assert!(calls.iter().any(|call| call.starts_with("del ")));
    }

    #[test]
    fn sync_reports_unsupported_platform() {
        let route = route();
        let runner = MockRouteCommandRunner::new(false, HashSet::new());
        let manager = RouteManager::with_runner("mesh0".to_string(), runner.clone());

        let stats = manager
            .sync_from_snapshot(vec![(route, NodeId([3; 32]))])
            .unwrap();

        assert_eq!(stats.unsupported, 1);
        assert!(runner.calls().is_empty());
    }
}
