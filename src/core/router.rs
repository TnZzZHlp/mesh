use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;

use crate::control::PeerManager;
use crate::route_table;

const CACHE_TTL: Duration = Duration::from_secs(60);
const CACHE_MAX_SIZE: usize = 10000;

struct CacheEntry {
    peer_key: Option<VerifyingKey>,
    expires_at: Instant,
}

pub struct Router {
    peer_manager: Arc<PeerManager>,
    local_virtual_ip: IpAddr,
    route_cache: DashMap<IpAddr, CacheEntry>,
}

impl Router {
    pub fn new(peer_manager: Arc<PeerManager>, local_virtual_ip: IpAddr) -> Self {
        Self {
            peer_manager,
            local_virtual_ip,
            route_cache: DashMap::new(),
        }
    }

    pub fn extract_endpoints(packet: &[u8]) -> Result<(IpAddr, IpAddr)> {
        if packet.is_empty() {
            bail!("packet is empty");
        }

        let version = packet[0] >> 4;

        match version {
            4 => {
                if packet.len() < 20 {
                    bail!("IPv4 packet too short: {} bytes", packet.len());
                }
                let src_bytes: [u8; 4] = packet[12..16]
                    .try_into()
                    .context("failed to extract IPv4 source")?;
                let dst_bytes: [u8; 4] = packet[16..20]
                    .try_into()
                    .context("failed to extract IPv4 destination")?;
                Ok((IpAddr::from(src_bytes), IpAddr::from(dst_bytes)))
            }
            6 => {
                if packet.len() < 40 {
                    bail!("IPv6 packet too short: {} bytes", packet.len());
                }
                let src_bytes: [u8; 16] = packet[8..24]
                    .try_into()
                    .context("failed to extract IPv6 source")?;
                let dst_bytes: [u8; 16] = packet[24..40]
                    .try_into()
                    .context("failed to extract IPv6 destination")?;
                Ok((IpAddr::from(src_bytes), IpAddr::from(dst_bytes)))
            }
            _ => bail!("unknown IP version: {}", version),
        }
    }

    pub fn extract_dst(packet: &[u8]) -> Result<IpAddr> {
        Ok(Self::extract_endpoints(packet)?.1)
    }

    pub fn extract_src(packet: &[u8]) -> Result<IpAddr> {
        Ok(Self::extract_endpoints(packet)?.0)
    }

    pub fn route(&self, packet: &[u8]) -> Result<Option<VerifyingKey>> {
        let dst_ip = Self::extract_dst(packet)?;
        Ok(self.lookup_route(dst_ip))
    }

    pub fn lookup_route(&self, dst_ip: IpAddr) -> Option<VerifyingKey> {
        if let Some(peer_key) = self.peer_manager.lookup_route(dst_ip) {
            return Some(peer_key);
        }

        if let Some(entry) = self.route_cache.get(&dst_ip) {
            if entry.expires_at > Instant::now() {
                return entry.peer_key;
            }
            drop(entry);
            self.route_cache.remove(&dst_ip);
        }

        let peer_key = self.lookup_route_via_gateway(dst_ip);

        if self.route_cache.len() >= CACHE_MAX_SIZE {
            self.route_cache
                .retain(|_, entry| entry.expires_at > Instant::now());
        }

        self.route_cache.insert(
            dst_ip,
            CacheEntry {
                peer_key,
                expires_at: Instant::now() + CACHE_TTL,
            },
        );

        peer_key
    }

    fn lookup_route_via_gateway(&self, dst_ip: IpAddr) -> Option<VerifyingKey> {
        let route_info = route_table::lookup_route(dst_ip).ok()??;
        let gateway = route_info.gateway?;
        self.peer_manager.lookup_route(gateway)
    }

    pub fn is_local(&self, ip: IpAddr) -> bool {
        ip == self.local_virtual_ip
    }

    pub fn clear_cache(&self) {
        self.route_cache.clear();
    }
}
