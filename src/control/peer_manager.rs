use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;
use ipnet::IpNet;
use iptrie::IpRTrieMap;

use crate::transport::{LinkState, SharedLinkState};

#[derive(Clone)]
pub struct PeerInfo {
    pub public_key: VerifyingKey,
    pub endpoints: Vec<SocketAddr>,
    pub virtual_ip: IpAddr,
    pub routes: Vec<IpNet>,
    pub link_state: SharedLinkState,
}

pub struct PeerManager {
    peers: DashMap<VerifyingKey, PeerInfo>,
    routes: DashMap<IpNet, VerifyingKey>,
    virtual_ip_index: DashMap<IpAddr, VerifyingKey>,
    route_index: ArcSwap<IpRTrieMap<Option<VerifyingKey>>>,
    route_update_lock: Mutex<()>,
}

impl PeerManager {
    pub fn new() -> Self {
        Self {
            peers: DashMap::new(),
            routes: DashMap::new(),
            virtual_ip_index: DashMap::new(),
            route_index: ArcSwap::from_pointee(Self::new_route_index()),
            route_update_lock: Mutex::new(()),
        }
    }

    fn new_route_index() -> IpRTrieMap<Option<VerifyingKey>> {
        IpRTrieMap::with_roots(None, None)
    }

    fn publish_updated_route_index(&self, route_index: IpRTrieMap<Option<VerifyingKey>>) {
        self.route_index.store(Arc::new(route_index));
    }

    pub fn add_peer(&self, info: PeerInfo) -> Result<()> {
        let _route_update_guard = self
            .route_update_lock
            .lock()
            .expect("route update lock poisoned");
        let public_key = info.public_key;
        let routes = info.routes.clone();

        for network in &routes {
            if let Some(existing_key) = self.routes.get(network)
                && *existing_key != public_key
            {
                bail!(
                    "route prefix {} is already assigned to another peer",
                    network
                );
            }
        }

        for network in routes {
            self.routes.insert(network, public_key);
        }

        let mut route_index = (*self.route_index.load_full()).clone();
        for network in &info.routes {
            route_index.insert(*network, Some(public_key));
        }
        self.publish_updated_route_index(route_index);

        self.virtual_ip_index.insert(info.virtual_ip, public_key);
        self.peers.insert(public_key, info);

        Ok(())
    }

    pub fn remove_peer(&self, public_key: &VerifyingKey) {
        let _route_update_guard = self
            .route_update_lock
            .lock()
            .expect("route update lock poisoned");
        if let Some((_, info)) = self.peers.remove(public_key) {
            self.virtual_ip_index.remove(&info.virtual_ip);

            let networks_to_remove: Vec<IpNet> = info
                .routes
                .iter()
                .filter(|network| {
                    self.routes
                        .get(network)
                        .map(|key| *key == *public_key)
                        .unwrap_or(false)
                })
                .cloned()
                .collect();

            for network in &networks_to_remove {
                self.routes.remove(network);
            }

            if !networks_to_remove.is_empty() {
                let mut route_index = (*self.route_index.load_full()).clone();
                for network in &networks_to_remove {
                    route_index.remove(network);
                }
                self.publish_updated_route_index(route_index);
            }
        }
    }

    pub fn get_peer(&self, public_key: &VerifyingKey) -> Option<PeerInfo> {
        self.peers
            .get(public_key)
            .map(|entry| entry.value().clone())
    }

    pub fn lookup_route(&self, dst_ip: IpAddr) -> Option<VerifyingKey> {
        if let Some(public_key) = self.virtual_ip_index.get(&dst_ip) {
            return Some(*public_key);
        }

        let route_index = self.route_index.load();
        let lookup_key = match dst_ip {
            IpAddr::V4(addr) => IpNet::from(addr_to_host_v4(addr)),
            IpAddr::V6(addr) => IpNet::from(addr_to_host_v6(addr)),
        };

        route_index.lookup(&lookup_key).1.as_ref().copied()
    }

    pub fn update_link_state(&self, public_key: &VerifyingKey, state: LinkState) {
        if let Some(entry) = self.peers.get_mut(public_key) {
            entry.link_state.replace(state);
        }
    }

    pub fn get_link_state(&self, public_key: &VerifyingKey) -> Option<LinkState> {
        self.peers
            .get(public_key)
            .map(|entry| entry.value().link_state.snapshot())
    }

    pub fn shared_link_state(&self, public_key: &VerifyingKey) -> Option<SharedLinkState> {
        self.peers
            .get(public_key)
            .map(|entry| entry.value().link_state.clone())
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn list_peers(&self) -> Vec<VerifyingKey> {
        self.peers.iter().map(|entry| *entry.key()).collect()
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

fn addr_to_host_v4(addr: Ipv4Addr) -> ipnet::Ipv4Net {
    ipnet::Ipv4Net::new(addr, 32).expect("ipv4 host prefix length should be valid")
}

fn addr_to_host_v6(addr: Ipv6Addr) -> ipnet::Ipv6Net {
    ipnet::Ipv6Net::new(addr, 128).expect("ipv6 host prefix length should be valid")
}
