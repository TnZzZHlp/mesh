use anyhow::{Context, Result, anyhow};
use async_stream::stream;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Instant;

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::{Stream, StreamExt};
use quinn::Connection;

use crate::core::Router;
use crate::proto::{DataMessage, HandshakeMessage, WireMessage, decode_message, encode_message};
use crate::transport::{LinkState, PacketIO, SharedLinkState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DisconnectReason {
    ConnectionError = 0,
    RemoteClosed = 1,
    Timeout = 2,
    LocalShutdown = 3,
}

#[derive(Clone)]
pub struct Session {
    peer_public_key: VerifyingKey,
    connection: Connection,
    packet_io: PacketIO,
    link_state: SharedLinkState,
    connected: std::sync::Arc<AtomicBool>,
    disconnect_reason: std::sync::Arc<AtomicU8>,
    handshake_complete: std::sync::Arc<AtomicBool>,
}

impl Session {
    pub fn new(
        connection: Connection,
        peer_public_key: VerifyingKey,
        link_state: SharedLinkState,
    ) -> Self {
        let packet_io = PacketIO::new(connection.clone());
        let connected = std::sync::Arc::new(AtomicBool::new(true));
        let disconnect_reason = std::sync::Arc::new(AtomicU8::new(0xFF));
        let handshake_complete = std::sync::Arc::new(AtomicBool::new(false));
        Self {
            peer_public_key,
            connection,
            packet_io,
            link_state,
            connected,
            disconnect_reason,
            handshake_complete,
        }
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        let (src_ip, dst_ip) =
            Router::extract_endpoints(&data).context("failed to extract packet endpoints")?;

        self.send_message(WireMessage::Data(DataMessage {
            src_ip,
            dst_ip,
            payload: data,
        }))
        .await?;

        self.link_state.quic_ok();
        Ok(())
    }

    pub async fn send_handshake(&self, handshake: HandshakeMessage) -> Result<()> {
        self.send_message(WireMessage::Handshake(handshake)).await
    }

    pub async fn send_heartbeat(&self) -> Result<()> {
        self.send_message(WireMessage::Heartbeat).await
    }

    pub async fn send_message(&self, message: WireMessage) -> Result<()> {
        let encoded = encode_message(&message).context("failed to encode wire message")?;
        self.packet_io.send(encoded).await
    }

    pub fn recv_messages(&self) -> impl Stream<Item = Result<WireMessage>> + '_ {
        stream! {
            let mut recv_stream = std::pin::pin!(self.packet_io.recv());

            while let Some(packet) = recv_stream.next().await {
                match packet {
                    Ok(data) => yield decode_message(&data).context("failed to decode wire message"),
                    Err(err) => yield Err(err),
                }
            }
        }
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        stream! {
            let mut recv_stream = std::pin::pin!(self.recv_messages());

            while let Some(message) = recv_stream.next().await {
                match message {
                    Ok(WireMessage::Data(data)) => yield Ok(data.payload),
                    Ok(other) => {
                        yield Err(anyhow!("unexpected non-data wire message: {:?}", other));
                    }
                    Err(err) => yield Err(err),
                }
            }
        }
    }

    pub async fn close(&self) {
        self.connected.store(false, Ordering::SeqCst);
        self.disconnect_reason
            .store(DisconnectReason::LocalShutdown as u8, Ordering::SeqCst);
        self.connection.close(0u32.into(), b"session closed");
    }

    pub fn peer_public_key(&self) -> VerifyingKey {
        self.peer_public_key
    }

    pub fn is_healthy(&self) -> bool {
        self.link_state.is_healthy()
    }

    pub fn quic_timeout(&self) {
        self.link_state.quic_timeout();
    }

    pub fn heartbeat_ok(&self) {
        self.link_state.heartbeat_ok();
    }

    pub fn heartbeat_timeout(&self) {
        self.link_state.heartbeat_timeout();
    }

    pub fn record_inbound_message(&self) {
        self.link_state.record_inbound_message();
    }

    pub fn record_heartbeat_received(&self) {
        self.link_state.record_heartbeat_received();
    }

    pub fn record_handshake_received(&self) {
        self.handshake_complete.store(true, Ordering::SeqCst);
        self.link_state.record_handshake_received();
    }

    pub fn handshake_complete(&self) -> bool {
        self.handshake_complete.load(Ordering::SeqCst)
    }

    pub fn link_state(&self) -> LinkState {
        self.link_state.snapshot()
    }

    pub fn last_seen(&self) -> Instant {
        self.link_state.last_seen()
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    pub fn shared_link_state(&self) -> SharedLinkState {
        self.link_state.clone()
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    pub fn disconnect_reason(&self) -> Option<DisconnectReason> {
        let value = self.disconnect_reason.load(Ordering::SeqCst);
        if value == 0xFF {
            None
        } else {
            Some(match value {
                0 => DisconnectReason::ConnectionError,
                1 => DisconnectReason::RemoteClosed,
                2 => DisconnectReason::Timeout,
                3 => DisconnectReason::LocalShutdown,
                _ => return None,
            })
        }
    }

    pub async fn wait_for_disconnect(&self) -> DisconnectReason {
        if let Some(reason) = self.disconnect_reason() {
            return reason;
        }
        let _error = self.connection.closed().await;
        let reason = DisconnectReason::ConnectionError;
        self.connected.store(false, Ordering::SeqCst);
        self.disconnect_reason.store(reason as u8, Ordering::SeqCst);
        reason
    }
}
