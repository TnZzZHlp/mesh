use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, bail};
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;
use ipnet::IpNet;

use crate::transport::LinkState;

#[derive(Clone)]
pub struct PeerInfo {
    pub public_key: VerifyingKey,
    pub endpoint: Option<SocketAddr>,
    pub virtual_ip: IpAddr,
    pub allowed_ips: Vec<IpNet>,
    pub link_state: LinkState,
}

pub struct PeerManager {
    peers: DashMap<VerifyingKey, PeerInfo>,
    routes: DashMap<IpNet, VerifyingKey>,
}

impl PeerManager {
    pub fn new() -> Self {
        Self {
            peers: DashMap::new(),
            routes: DashMap::new(),
        }
    }

    pub fn add_peer(&self, info: PeerInfo) -> Result<()> {
        let public_key = info.public_key;
        let allowed_ips = info.allowed_ips.clone();

        for network in &allowed_ips {
            if let Some(existing_key) = self.routes.get(network)
                && *existing_key != public_key
            {
                bail!(
                    "route prefix {} is already assigned to another peer",
                    network
                );
            }
        }

        for network in allowed_ips {
            self.routes.insert(network, public_key);
        }

        self.peers.insert(public_key, info);

        Ok(())
    }

    pub fn remove_peer(&self, public_key: &VerifyingKey) {
        if let Some((_, info)) = self.peers.remove(public_key) {
            let networks_to_remove: Vec<IpNet> = info
                .allowed_ips
                .iter()
                .filter(|network| {
                    self.routes
                        .get(network)
                        .map(|key| *key == *public_key)
                        .unwrap_or(false)
                })
                .cloned()
                .collect();

            for network in networks_to_remove {
                self.routes.remove(&network);
            }
        }
    }

    pub fn get_peer(&self, public_key: &VerifyingKey) -> Option<PeerInfo> {
        self.peers
            .get(public_key)
            .map(|entry| entry.value().clone())
    }

    pub fn lookup_route(&self, dst_ip: IpAddr) -> Option<VerifyingKey> {
        let mut best_match: Option<(IpNet, VerifyingKey)> = None;

        for entry in self.routes.iter() {
            let (network, key) = entry.pair();
            if network.contains(&dst_ip) {
                match &best_match {
                    None => best_match = Some((*network, *key)),
                    Some((best_net, _)) => {
                        if network.prefix_len() > best_net.prefix_len() {
                            best_match = Some((*network, *key));
                        }
                    }
                }
            }
        }

        best_match.map(|(_, key)| key)
    }

    pub fn update_link_state(&self, public_key: &VerifyingKey, state: LinkState) {
        if let Some(mut entry) = self.peers.get_mut(public_key) {
            entry.link_state = state;
        }
    }

    pub fn get_link_state(&self, public_key: &VerifyingKey) -> Option<LinkState> {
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
