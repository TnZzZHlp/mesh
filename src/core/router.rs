use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ed25519_dalek::VerifyingKey;

use crate::control::PeerManager;

pub struct Router {
    peer_manager: Arc<PeerManager>,
    local_virtual_ip: IpAddr,
}

impl Router {
    pub fn new(peer_manager: Arc<PeerManager>, local_virtual_ip: IpAddr) -> Self {
        Self {
            peer_manager,
            local_virtual_ip,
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
        Ok(self.peer_manager.lookup_route(dst_ip))
    }

    pub fn is_local(&self, ip: IpAddr) -> bool {
        ip == self.local_virtual_ip
    }
}
