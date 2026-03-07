use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use tokio::select;
use tokio::sync::mpsc;
use tracing::warn;

use crate::control::{GossipHandle, PeerManager, Session};
use crate::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, WireMessage};
use crate::utils::format_peer_id;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_TIMEOUT_GRACE: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct SessionDispatch {
    pub session_tx: mpsc::Sender<Bytes>,
    pub gossip_handle: GossipHandle,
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
            dispatch
                .session_tx
                .send(data.payload)
                .await
                .context("failed to forward packet to TUN writer")?;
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
