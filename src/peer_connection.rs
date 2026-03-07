use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use tokio::select;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::control::{DisconnectReason, PeerManager, ReconnectManager};
use crate::proto::HandshakeMessage;
use crate::session_handler::{
    SessionDispatch, build_session, handle_session_message, initialize_session,
    spawn_heartbeat_loop,
};
use crate::transport::QuicEndpoint;
use crate::utils::format_peer_id;

#[derive(Clone)]
pub struct PeerConnectionContext {
    pub quic: QuicEndpoint,
    pub session_manager: Arc<crate::control::SessionManager>,
    pub peer_manager: Arc<PeerManager>,
    pub dispatch: SessionDispatch,
    pub initial_handshake: HandshakeMessage,
    pub reconnect_manager: Arc<ReconnectManager>,
    pub cancel_token: CancellationToken,
}

pub async fn run_peer_connection(
    peer_key: VerifyingKey,
    endpoints: Vec<SocketAddr>,
    context: PeerConnectionContext,
) {
    let PeerConnectionContext {
        quic,
        session_manager,
        peer_manager,
        dispatch,
        initial_handshake,
        reconnect_manager,
        cancel_token,
    } = context;

    'reconnect: loop {
        if !reconnect_manager.should_attempt(&peer_key) {
            warn!(
                "max reconnection attempts reached for {}, stopping",
                format_peer_id(&peer_key)
            );
            break;
        }

        if let Some(backoff) = reconnect_manager.get_backoff(&peer_key)
            && !backoff.is_zero()
        {
            info!("waiting {:?} before reconnect attempt", backoff);
            select! {
                _ = cancel_token.cancelled() => break,
                _ = tokio::time::sleep(backoff) => {}
            }
        }

        if cancel_token.is_cancelled() {
            break;
        }

        for (index, endpoint) in endpoints.iter().copied().enumerate() {
            if cancel_token.is_cancelled() {
                break 'reconnect;
            }

            info!(
                "attempting to connect to peer {} at {} ({}/{})",
                format_peer_id(&peer_key),
                endpoint,
                index + 1,
                endpoints.len()
            );

            match quic.connect(endpoint).await {
                Ok(connection) => {
                    let session = match build_session(&peer_manager, connection.clone(), peer_key) {
                        Ok(session) => session,
                        Err(err) => {
                            warn!("failed to build outbound session via {}: {}", endpoint, err);
                            continue;
                        }
                    };
                    if let Some(old_session) =
                        session_manager.replace_session(peer_key, session.clone())
                    {
                        info!(
                            "closed previous session for {} on reconnect",
                            format_peer_id(&peer_key)
                        );
                        old_session.close().await;
                    }

                    if let Err(err) = initialize_session(&session, &initial_handshake).await {
                        warn!(
                            "failed to initialize outbound session via {}: {}",
                            endpoint, err
                        );
                        session.close().await;
                        continue;
                    }

                    info!(
                        "successfully connected to {} at {}",
                        format_peer_id(&peer_key),
                        endpoint
                    );
                    reconnect_manager.record_success(&peer_key);

                    spawn_heartbeat_loop(session.clone(), cancel_token.clone());

                    let session_for_monitor = session.clone();
                    let session_for_recv = session.clone();
                    let dispatch_clone = dispatch.clone();
                    let cancel_clone = cancel_token.clone();
                    let recv_handle = tokio::spawn(async move {
                        let mut recv_stream = std::pin::pin!(session_for_recv.recv_messages());
                        loop {
                            select! {
                                _ = cancel_clone.cancelled() => break,
                                message = recv_stream.next() => {
                                    match message {
                                        Some(Ok(message)) => {
                                            if let Err(e) = handle_session_message(peer_key, &session_for_recv, &dispatch_clone, message).await {
                                                warn!("failed to handle session message: {}", e);
                                                break;
                                            }
                                        }
                                        Some(Err(e)) => {
                                            warn!("session recv error: {}", e);
                                            break;
                                        }
                                        None => break,
                                    }
                                }
                            }
                        }
                    });

                    let cancel_clone = cancel_token.clone();
                    select! {
                        _ = cancel_clone.cancelled() => {
                            recv_handle.abort();
                            break 'reconnect;
                        }
                        reason = session_for_monitor.wait_for_disconnect() => {
                            info!("{} disconnected: {:?}", format_peer_id(&peer_key), reason);
                            recv_handle.abort();
                            if reason == DisconnectReason::LocalShutdown {
                                break 'reconnect;
                            }
                            reconnect_manager.record_failure(&peer_key);
                            continue 'reconnect;
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "failed to connect to peer {} via {}: {:?}",
                        format_peer_id(&peer_key),
                        endpoint,
                        e
                    );
                }
            }
        }

        if cancel_token.is_cancelled() {
            break;
        }

        warn!(
            "all configured endpoints failed for {}",
            format_peer_id(&peer_key)
        );
        reconnect_manager.record_failure(&peer_key);
    }
}

pub fn extract_peer_key(connection: &quinn::Connection) -> Option<VerifyingKey> {
    let peer_identity = connection.peer_identity()?;
    let certs = peer_identity
        .downcast::<Vec<rustls_pki_types::CertificateDer>>()
        .ok()?;
    let cert = certs.first()?;

    let parsed = x509_parser::parse_x509_certificate(cert).ok()?;
    let public_key_info = parsed.1.public_key();

    let public_key_bytes: [u8; 32] = public_key_info
        .subject_public_key
        .as_ref()
        .try_into()
        .ok()?;

    VerifyingKey::from_bytes(&public_key_bytes).ok()
}
