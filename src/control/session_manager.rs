use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Result, bail};
use bytes::Bytes;
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;

use super::PeerManager;
use crate::control::Session;

pub struct SessionManager {
    sessions: DashMap<VerifyingKey, Session>,
    peer_manager: Arc<PeerManager>,
}

impl SessionManager {
    pub fn new(peer_manager: Arc<PeerManager>) -> Self {
        Self {
            sessions: DashMap::new(),
            peer_manager,
        }
    }

    pub fn add_session(&self, public_key: VerifyingKey, session: Session) {
        self.sessions.insert(public_key, session);
    }

    pub fn replace_session(&self, public_key: VerifyingKey, session: Session) -> Option<Session> {
        let old_session = self.sessions.remove(&public_key).map(|(_, s)| s);
        self.sessions.insert(public_key, session);
        old_session
    }

    pub fn remove_session(&self, public_key: &VerifyingKey) {
        self.sessions.remove(public_key);
    }

    pub fn get_session(&self, public_key: &VerifyingKey) -> Option<Session> {
        self.sessions
            .get(public_key)
            .map(|entry| entry.value().clone())
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub async fn route_and_send(&self, packet: Bytes) -> Result<()> {
        let dst_ip = extract_dst_ip(&packet)?;

        let public_key = self
            .peer_manager
            .lookup_route(dst_ip)
            .ok_or_else(|| anyhow::anyhow!("no route to destination: {}", dst_ip))?;

        let session = self
            .get_session(&public_key)
            .ok_or_else(|| anyhow::anyhow!("no session for peer: {:?}", public_key))?;

        session.send(packet).await
    }
}

fn extract_dst_ip(packet: &[u8]) -> Result<IpAddr> {
    if packet.is_empty() {
        bail!("packet is empty");
    }

    let version = packet[0] >> 4;

    match version {
        4 => {
            if packet.len() < 20 {
                bail!("IPv4 packet too short: {} bytes", packet.len());
            }
            let octets: [u8; 4] = packet[16..20].try_into()?;
            Ok(IpAddr::from(octets))
        }
        6 => {
            if packet.len() < 40 {
                bail!("IPv6 packet too short: {} bytes", packet.len());
            }
            let octets: [u8; 16] = packet[24..40].try_into()?;
            Ok(IpAddr::from(octets))
        }
        _ => bail!("unknown IP version: {}", version),
    }
}
