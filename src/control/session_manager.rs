use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::Result;
use bytes::Bytes;
use dashmap::DashMap;
use ed25519_dalek::VerifyingKey;

use super::PeerManager;
use crate::control::Session;
use crate::core::Router;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionManagerStatsSnapshot {
    pub routed_packets: u64,
    pub routed_bytes: u64,
    pub route_lookups_failed: u64,
    pub session_lookups_failed: u64,
    pub route_parse_failed: u64,
    pub send_failures: u64,
}

impl fmt::Display for SessionManagerStatsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "routed_packets={} routed_bytes={} route_lookups_failed={} session_lookups_failed={} route_parse_failed={} send_failures={}",
            self.routed_packets,
            self.routed_bytes,
            self.route_lookups_failed,
            self.session_lookups_failed,
            self.route_parse_failed,
            self.send_failures,
        )
    }
}

#[derive(Default)]
struct SessionManagerStats {
    routed_packets: AtomicU64,
    routed_bytes: AtomicU64,
    route_lookups_failed: AtomicU64,
    session_lookups_failed: AtomicU64,
    route_parse_failed: AtomicU64,
    send_failures: AtomicU64,
}

impl SessionManagerStats {
    fn snapshot(&self) -> SessionManagerStatsSnapshot {
        SessionManagerStatsSnapshot {
            routed_packets: self.routed_packets.load(Ordering::Relaxed),
            routed_bytes: self.routed_bytes.load(Ordering::Relaxed),
            route_lookups_failed: self.route_lookups_failed.load(Ordering::Relaxed),
            session_lookups_failed: self.session_lookups_failed.load(Ordering::Relaxed),
            route_parse_failed: self.route_parse_failed.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
        }
    }
}

pub struct SessionManager {
    sessions: DashMap<VerifyingKey, Session>,
    peer_manager: Arc<PeerManager>,
    stats: SessionManagerStats,
}

impl SessionManager {
    pub fn new(peer_manager: Arc<PeerManager>) -> Self {
        Self {
            sessions: DashMap::new(),
            peer_manager,
            stats: SessionManagerStats::default(),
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

    pub fn list_sessions(&self) -> Vec<(VerifyingKey, Session)> {
        self.sessions
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    pub fn stats_snapshot(&self) -> SessionManagerStatsSnapshot {
        self.stats.snapshot()
    }

    pub async fn route_and_send(&self, packet: Bytes) -> Result<()> {
        let packet_len = packet.len() as u64;
        let dst_ip = match Router::extract_dst(&packet) {
            Ok(dst_ip) => dst_ip,
            Err(err) => {
                self.stats
                    .route_parse_failed
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        let public_key = self.peer_manager.lookup_route(dst_ip).ok_or_else(|| {
            self.stats
                .route_lookups_failed
                .fetch_add(1, Ordering::Relaxed);
            anyhow::anyhow!("no route to destination: {}", dst_ip)
        })?;

        let session = self.get_session(&public_key).ok_or_else(|| {
            self.stats
                .session_lookups_failed
                .fetch_add(1, Ordering::Relaxed);
            anyhow::anyhow!("no session for peer: {:?}", public_key)
        })?;

        match session.send(packet).await {
            Ok(()) => {
                self.stats.routed_packets.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .routed_bytes
                    .fetch_add(packet_len, Ordering::Relaxed);
                Ok(())
            }
            Err(err) => {
                self.stats.send_failures.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }
}
