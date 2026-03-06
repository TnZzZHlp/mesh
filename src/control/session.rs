use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::Stream;
use quinn::Connection;
use tokio::sync::Mutex;

use crate::transport::{LinkState, PacketIO};

#[derive(Clone)]
pub struct Session {
    peer_public_key: VerifyingKey,
    connection: Connection,
    packet_io: PacketIO,
    link_state: Arc<Mutex<LinkState>>,
}

impl Session {
    pub fn new(connection: Connection, peer_public_key: VerifyingKey) -> Self {
        let packet_io = PacketIO::new(connection.clone());
        let link_state = Arc::new(Mutex::new(LinkState::new()));
        Self {
            peer_public_key,
            connection,
            packet_io,
            link_state,
        }
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.packet_io.send(data).await?;
        self.link_state.lock().await.quic_ok();
        Ok(())
    }

    pub fn recv(&self) -> impl Stream<Item = Result<Bytes>> + '_ {
        self.packet_io.recv()
    }

    pub async fn close(&self) {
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
}
