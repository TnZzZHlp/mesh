use std::time::Duration;
use std::{fmt, sync::Arc};

use anyhow::{Context, Result};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use tokio::select;
use tokio::sync::mpsc;
use tracing::warn;

use crate::control::{GossipHandle, PeerManager, Session};
use crate::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, WireMessage};
use crate::tun::TunDevice;
use crate::utils::format_peer_id;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_TIMEOUT_GRACE: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub enum PacketSink {
    Channel {
        sender: mpsc::Sender<Bytes>,
        max_capacity: usize,
    },
    Tun(Arc<TunDevice>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketSinkKind {
    Channel,
    Tun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSinkStatsSnapshot {
    pub sink_kind: PacketSinkKind,
    pub forwarded_packets: u64,
    pub forwarded_bytes: u64,
    pub forward_failures: u64,
    pub backlog_high_water: usize,
}

#[derive(Default)]
struct PacketSinkStats {
    forwarded_packets: std::sync::atomic::AtomicU64,
    forwarded_bytes: std::sync::atomic::AtomicU64,
    forward_failures: std::sync::atomic::AtomicU64,
    backlog_high_water: std::sync::atomic::AtomicUsize,
}

impl PacketSinkStats {
    fn record_forward(&self, packet_len: usize, backlog: usize) {
        self.forwarded_packets
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.forwarded_bytes
            .fetch_add(packet_len as u64, std::sync::atomic::Ordering::Relaxed);
        self.update_backlog_high_water(backlog);
    }

    fn record_failure(&self) {
        self.forward_failures
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn snapshot(&self, sink_kind: PacketSinkKind) -> PacketSinkStatsSnapshot {
        PacketSinkStatsSnapshot {
            sink_kind,
            forwarded_packets: self
                .forwarded_packets
                .load(std::sync::atomic::Ordering::Relaxed),
            forwarded_bytes: self
                .forwarded_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            forward_failures: self
                .forward_failures
                .load(std::sync::atomic::Ordering::Relaxed),
            backlog_high_water: self
                .backlog_high_water
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn update_backlog_high_water(&self, backlog: usize) {
        let mut current = self
            .backlog_high_water
            .load(std::sync::atomic::Ordering::Relaxed);
        while backlog > current {
            match self.backlog_high_water.compare_exchange_weak(
                current,
                backlog,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }
}

impl fmt::Display for PacketSinkStatsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sink={:?} forwarded_packets={} forwarded_bytes={} forward_failures={} backlog_high_water={}",
            self.sink_kind,
            self.forwarded_packets,
            self.forwarded_bytes,
            self.forward_failures,
            self.backlog_high_water,
        )
    }
}

#[derive(Clone)]
pub struct SessionDispatch {
    pub packet_sink: PacketSink,
    pub gossip_handle: GossipHandle,
    packet_sink_stats: Arc<PacketSinkStats>,
}

impl SessionDispatch {
    pub fn channel(session_tx: mpsc::Sender<Bytes>, gossip_handle: GossipHandle) -> Self {
        let max_capacity = session_tx.capacity();
        Self {
            packet_sink: PacketSink::Channel {
                sender: session_tx,
                max_capacity,
            },
            gossip_handle,
            packet_sink_stats: Arc::new(PacketSinkStats::default()),
        }
    }

    pub fn tun(tun: Arc<TunDevice>, gossip_handle: GossipHandle) -> Self {
        Self {
            packet_sink: PacketSink::Tun(tun),
            gossip_handle,
            packet_sink_stats: Arc::new(PacketSinkStats::default()),
        }
    }

    pub async fn forward_packet(&self, packet: Bytes) -> Result<()> {
        let packet_len = packet.len();
        match &self.packet_sink {
            PacketSink::Channel {
                sender,
                max_capacity,
            } => {
                let backlog = max_capacity.saturating_sub(sender.capacity());
                let result = sender
                    .send(packet)
                    .await
                    .context("failed to forward packet to packet sink");
                match result {
                    Ok(()) => {
                        self.packet_sink_stats
                            .record_forward(packet_len, backlog + 1);
                        Ok(())
                    }
                    Err(err) => {
                        self.packet_sink_stats.record_failure();
                        Err(err)
                    }
                }
            }
            PacketSink::Tun(tun) => {
                let result = tun
                    .send(packet)
                    .await
                    .context("failed to forward packet to TUN device");
                match result {
                    Ok(()) => {
                        self.packet_sink_stats.record_forward(packet_len, 0);
                        Ok(())
                    }
                    Err(err) => {
                        self.packet_sink_stats.record_failure();
                        Err(err)
                    }
                }
            }
        }
    }

    pub fn channel_capacity(&self) -> Option<usize> {
        match &self.packet_sink {
            PacketSink::Channel { sender, .. } => Some(sender.capacity()),
            PacketSink::Tun(_) => None,
        }
    }

    pub fn packet_sink_stats(&self) -> PacketSinkStatsSnapshot {
        let sink_kind = match &self.packet_sink {
            PacketSink::Channel { .. } => PacketSinkKind::Channel,
            PacketSink::Tun(_) => PacketSinkKind::Tun,
        };
        self.packet_sink_stats.snapshot(sink_kind)
    }
}

pub async fn handle_session_message(
    peer_key: VerifyingKey,
    session: &Session,
    dispatch: &SessionDispatch,
    message: WireMessage,
) -> Result<()> {
    match message {
        WireMessage::Data(data) => {
            session.record_inbound_message();
            dispatch.forward_packet(data.payload).await?;
        }
        WireMessage::GossipDigest(digest) => {
            session.record_inbound_message();
            dispatch
                .gossip_handle
                .send_digest(peer_key.to_bytes(), digest)
                .await
                .context("failed to enqueue gossip digest")?;
        }
        WireMessage::GossipPull(pull) => {
            session.record_inbound_message();
            dispatch
                .gossip_handle
                .send_pull(peer_key.to_bytes(), pull)
                .await
                .context("failed to enqueue gossip pull")?;
        }
        WireMessage::GossipPush(push) => {
            session.record_inbound_message();
            dispatch
                .gossip_handle
                .send_push(peer_key.to_bytes(), push)
                .await
                .context("failed to enqueue gossip push")?;
        }
        WireMessage::Heartbeat => {
            session.record_heartbeat_received();
        }
        WireMessage::Handshake(handshake) => {
            validate_handshake(peer_key, &handshake)?;
            session.record_handshake_received();
        }
    }

    Ok(())
}

pub async fn initialize_session(session: &Session, handshake: &HandshakeMessage) -> Result<()> {
    session
        .send_handshake(handshake.clone())
        .await
        .context("failed to send initial handshake")?;
    Ok(())
}

pub fn spawn_heartbeat_loop(session: Session, cancel_token: tokio_util::sync::CancellationToken) {
    tokio::spawn(async move {
        loop {
            select! {
                _ = cancel_token.cancelled() => break,
                _ = tokio::time::sleep(HEARTBEAT_INTERVAL) => {}
            }

            if !session.is_connected() {
                break;
            }

            if session.last_seen().elapsed() >= HEARTBEAT_TIMEOUT_GRACE {
                session.heartbeat_timeout();
            }

            if let Err(err) = session.send_heartbeat().await {
                warn!(
                    "failed to send heartbeat to {}: {}",
                    format_peer_id(&session.peer_public_key()),
                    err
                );
                break;
            }
        }
    });
}

pub fn build_session(
    peer_manager: &PeerManager,
    connection: quinn::Connection,
    public_key: VerifyingKey,
) -> Result<Session> {
    let link_state = peer_manager
        .shared_link_state(&public_key)
        .ok_or_else(|| anyhow::anyhow!("missing peer configuration for session"))?;
    Ok(Session::new(connection, public_key, link_state))
}

fn validate_handshake(peer_key: VerifyingKey, handshake: &HandshakeMessage) -> Result<()> {
    if !handshake.node_record.verify() {
        anyhow::bail!("received handshake with invalid node record signature");
    }

    if handshake.node_record.public_key() != peer_key {
        anyhow::bail!("received handshake for unexpected peer identity");
    }

    if !handshake
        .supported_versions
        .contains(&CURRENT_WIRE_PROTOCOL_VERSION)
    {
        anyhow::bail!(
            "peer does not advertise wire protocol version {}",
            CURRENT_WIRE_PROTOCOL_VERSION
        );
    }

    Ok(())
}
