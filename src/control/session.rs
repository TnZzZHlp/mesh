use anyhow::{Context, Result, anyhow};
use async_stream::stream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Instant;

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::{Stream, StreamExt};
use quinn::Connection;
use tokio::sync::Mutex;

use crate::core::Router;
use crate::proto::{DataMessage, HandshakeMessage, WireMessage, decode_message, encode_message};
use crate::transport::{LinkState, PacketIO};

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
    link_state: Arc<Mutex<LinkState>>,
    connected: Arc<AtomicBool>,
    disconnect_reason: Arc<AtomicU8>,
    handshake_complete: Arc<AtomicBool>,
}

impl Session {
    pub fn new(connection: Connection, peer_public_key: VerifyingKey) -> Self {
        let packet_io = PacketIO::new(connection.clone());
        let link_state = Arc::new(Mutex::new(LinkState::new()));
        let connected = Arc::new(AtomicBool::new(true));
        let disconnect_reason = Arc::new(AtomicU8::new(0xFF));
        let handshake_complete = Arc::new(AtomicBool::new(false));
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

        self.link_state.lock().await.quic_ok();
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

    pub async fn is_healthy(&self) -> bool {
        self.link_state.lock().await.is_healthy()
    }

    pub async fn quic_timeout(&self) {
        self.link_state.lock().await.quic_timeout();
    }

    pub async fn heartbeat_ok(&self) {
        self.link_state.lock().await.heartbeat_ok();
    }

    pub async fn heartbeat_timeout(&self) {
        self.link_state.lock().await.heartbeat_timeout();
    }

    pub async fn record_inbound_message(&self) {
        self.link_state.lock().await.quic_ok();
    }

    pub async fn record_heartbeat_received(&self) {
        let mut link_state = self.link_state.lock().await;
        link_state.quic_ok();
        link_state.heartbeat_ok();
    }

    pub async fn record_handshake_received(&self) {
        self.handshake_complete.store(true, Ordering::SeqCst);
        let mut link_state = self.link_state.lock().await;
        link_state.quic_ok();
        link_state.heartbeat_ok();
    }

    pub fn handshake_complete(&self) -> bool {
        self.handshake_complete.load(Ordering::SeqCst)
    }

    pub async fn link_state(&self) -> LinkState {
        self.link_state.lock().await.clone()
    }

    pub async fn last_seen(&self) -> Instant {
        self.link_state.lock().await.last_seen()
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
