use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use mesh::control::route_manager::{RouteCommandRunner, RouteManager};
use mesh::proto::node_record::{AdvertisedRoute, NodeId};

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
