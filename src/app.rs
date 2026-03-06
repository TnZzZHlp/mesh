use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use tokio::select;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{Config, PeerConfig};
use crate::control::{
    DisconnectReason, GossipHandle, GossipWorker, PeerInfo, PeerManager, ReconnectConfig,
    ReconnectManager, Session, SessionManager,
};
use crate::core::Router;
use crate::crypto::KeyPair;
use crate::proto::WireMessage;
use crate::transport::QuicEndpoint;
use crate::tun::TunDevice;

pub struct App {
    config: Config,
    tun: Arc<TunDevice>,
    quic: QuicEndpoint,
    peer_manager: Arc<PeerManager>,
    session_manager: Arc<SessionManager>,
    router: Router,
    keypair: KeyPair,
    gossip_handle: GossipHandle,
    cancel_token: CancellationToken,
}

#[derive(Clone)]
struct SessionDispatch {
    session_tx: mpsc::Sender<Bytes>,
    gossip_handle: GossipHandle,
}

impl App {
    pub fn new(config: Config) -> Result<Self> {
        let keypair = KeyPair::from_base64(&config.interface.private_key)
            .context("failed to parse private key")?;

        let (ip, prefix) = config.interface.parse_address()?;

        let tun = TunDevice::create(Some(&config.interface.interface_name))
            .context("failed to create TUN device")?;
        tun.set_ip(ip, prefix)
            .context("failed to set TUN IP address")?;

        let tun = Arc::new(tun);

        let peer_public_keys: Vec<VerifyingKey> = config
            .peers
            .iter()
            .filter_map(|p| parse_public_key(&p.public_key).ok())
            .collect();

        let listen_addr: SocketAddr = format!("0.0.0.0:{}", config.interface.listen_port)
            .parse()
            .context("failed to parse listen address")?;

        let quic = QuicEndpoint::bind(listen_addr, keypair.clone(), peer_public_keys.clone())
            .context("failed to create QUIC endpoint")?;

        let peer_manager = Arc::new(PeerManager::new());

        for peer_cfg in &config.peers {
            if let Ok(peer_info) = Self::parse_peer_config(peer_cfg) {
                peer_manager.add_peer(peer_info).with_context(|| {
                    format!(
                        "failed to add peer {} due to route conflict",
                        peer_cfg.public_key
                    )
                })?;
            }
        }

        let session_manager = Arc::new(SessionManager::new(peer_manager.clone()));

        let virtual_ip = config.interface.parse_address()?.0;
        let router = Router::new(peer_manager.clone(), virtual_ip);

        let (gossip_worker, gossip_handle, gossip_rx) =
            GossipWorker::new(std::time::Duration::from_secs(30));

        let cancel_token = CancellationToken::new();

        tokio::spawn(gossip_worker.run(gossip_rx));

        Ok(Self {
            config,
            tun,
            quic,
            peer_manager,
            session_manager,
            router,
            keypair,
            gossip_handle,
            cancel_token,
        })
    }

    fn parse_peer_config(peer_cfg: &PeerConfig) -> Result<PeerInfo> {
        let public_key = parse_public_key(&peer_cfg.public_key)
            .with_context(|| format!("failed to parse public key: {}", peer_cfg.public_key))?;

        let endpoint = peer_cfg
            .endpoint
            .as_ref()
            .map(|e| {
                e.parse::<SocketAddr>()
                    .with_context(|| format!("failed to parse endpoint: {}", e))
            })
            .transpose()?;

        let virtual_ip = peer_cfg
            .virtual_ip
            .parse()
            .with_context(|| format!("failed to parse virtual_ip: {}", peer_cfg.virtual_ip))?;

        let allowed_ips = peer_cfg
            .parse_allowed_ips()
            .context("failed to parse allowed_ips")?;

        Ok(PeerInfo {
            public_key,
            endpoint,
            virtual_ip,
            allowed_ips,
            link_state: crate::transport::LinkState::new(),
        })
    }

    fn build_reconnect_config(interface: &crate::config::InterfaceConfig) -> ReconnectConfig {
        ReconnectConfig {
            initial_interval: Duration::from_millis(interface.reconnect_interval_ms),
            max_interval: Duration::from_millis(interface.max_reconnect_interval_ms),
            backoff_multiplier: interface.reconnect_backoff_multiplier,
            max_attempts: interface.max_reconnect_attempts,
        }
    }

    pub async fn run(self) -> Result<()> {
        let Self {
            tun,
            quic,
            peer_manager,
            session_manager,
            router: _router,
            keypair: _keypair,
            gossip_handle,
            cancel_token,
            config,
        } = self;

        let (tun_tx, mut tun_rx) = mpsc::channel::<Bytes>(256);
        let (session_tx, mut session_rx) = mpsc::channel::<Bytes>(256);

        let cancel_clone = cancel_token.clone();
        let tun_for_read = tun.clone();
        let tun_handle = tokio::spawn(async move {
            let mut tun_stream = std::pin::pin!(tun_for_read.recv());
            loop {
                select! {
                    _ = cancel_clone.cancelled() => break,
                    packet = tun_stream.next() => {
                        match packet {
                            Some(Ok(pkt)) => {
                                if tun_tx.send(pkt).await.is_err() {
                                    break;
                                }
                            }
                            Some(Err(e)) => {
                                error!("TUN read error: {}", e);
                                cancel_clone.cancel();
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let session_manager_clone = session_manager.clone();
        let cancel_clone = cancel_token.clone();
        let router_handle = tokio::spawn(async move {
            loop {
                select! {
                    _ = cancel_clone.cancelled() => break,
                    packet = tun_rx.recv() => {
                        match packet {
                            Some(pkt) => {
                                if let Err(e) = session_manager_clone.route_and_send(pkt).await {
                                    debug!("failed to route packet: {}", e);
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let tun_for_write = tun.clone();
        let cancel_clone = cancel_token.clone();
        let session_writer_handle = tokio::spawn(async move {
            loop {
                select! {
                    _ = cancel_clone.cancelled() => break,
                    packet = session_rx.recv() => {
                        match packet {
                            Some(pkt) => {
                                if let Err(e) = tun_for_write.send(pkt).await {
                                    error!("TUN write error: {}", e);
                                    cancel_clone.cancel();
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let session_manager_clone = session_manager.clone();
        let dispatch = SessionDispatch {
            session_tx: session_tx.clone(),
            gossip_handle: gossip_handle.clone(),
        };
        let cancel_clone = cancel_token.clone();
        let quic_for_accept = quic.clone();
        let quic_accept_handle = tokio::spawn(async move {
            let mut accept_stream = std::pin::pin!(quic_for_accept.accept());
            loop {
                select! {
                    _ = cancel_clone.cancelled() => break,
                    conn_result = accept_stream.next() => {
                        match conn_result {
                            Some(Ok(connection)) => {
                                let peer_key = extract_peer_key(&connection);
                                if let Some(public_key) = peer_key {
                                    let session = Session::new(connection.clone(), public_key);
                                    if let Some(old_session) = session_manager_clone.replace_session(public_key, session.clone()) {
                                        info!("replaced existing session for {}", format_peer_id(&public_key));
                                        old_session.close().await;
                                    }

                                    let dispatch = dispatch.clone();
                                    let cancel_inner = cancel_clone.clone();
                                    let session_for_recv = session.clone();
                                    tokio::spawn(async move {
                                        let mut recv_stream = std::pin::pin!(session_for_recv.recv_messages());
                                        loop {
                                            select! {
                                                _ = cancel_inner.cancelled() => break,
                                                message = recv_stream.next() => {
                                                    match message {
                                                        Some(Ok(message)) => {
                                                            if let Err(e) = handle_session_message(public_key, &dispatch, message).await {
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
                                }
                            }
                            Some(Err(e)) => {
                                warn!("QUIC accept error: {}", e);
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        let reconnect_config = Self::build_reconnect_config(&config.interface);
        let reconnect_manager = Arc::new(ReconnectManager::new(reconnect_config));

        let mut connection_handles = Vec::new();

        for peer_key in peer_manager.list_peers() {
            if let Some(peer_info) = peer_manager.get_peer(&peer_key) {
                let endpoint = match peer_info.endpoint {
                    Some(ep) => ep,
                    None => continue,
                };

                let handle = tokio::spawn(run_peer_connection(
                    peer_key,
                    endpoint,
                    quic.clone(),
                    session_manager.clone(),
                    SessionDispatch {
                        session_tx: session_tx.clone(),
                        gossip_handle: gossip_handle.clone(),
                    },
                    reconnect_manager.clone(),
                    cancel_token.clone(),
                ));
                connection_handles.push(handle);
            }
        }

        let cancel_clone = cancel_token.clone();
        let signal_handle = tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal;
                let mut sigterm = signal::unix::signal(signal::unix::SignalKind::terminate())
                    .expect("failed to install SIGTERM handler");

                select! {
                    _ = signal::ctrl_c() => {
                        info!("received SIGINT");
                    }
                    _ = sigterm.recv() => {
                        info!("received SIGTERM");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                use tokio::signal;
                let _ = signal::ctrl_c().await;
                info!("received interrupt signal");
            }
            cancel_clone.cancel();
        });

        cancel_token.cancelled().await;

        info!("shutting down...");

        let _ = gossip_handle.shutdown().await;
        let _ = tun_handle.await;
        let _ = router_handle.await;
        let _ = session_writer_handle.await;
        let _ = quic_accept_handle.await;
        for handle in connection_handles {
            let _ = handle.await;
        }
        let _ = signal_handle.await;

        info!("shutdown complete");

        Ok(())
    }
}

async fn run_peer_connection(
    peer_key: VerifyingKey,
    endpoint: SocketAddr,
    quic: QuicEndpoint,
    session_manager: Arc<SessionManager>,
    dispatch: SessionDispatch,
    reconnect_manager: Arc<ReconnectManager>,
    cancel_token: CancellationToken,
) {
    loop {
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

        info!("attempting to connect to peer at {}", endpoint);
        match quic.connect(endpoint).await {
            Ok(connection) => {
                info!(
                    "successfully connected to {} at {}",
                    format_peer_id(&peer_key),
                    endpoint
                );
                reconnect_manager.record_success(&peer_key);

                let session = Session::new(connection.clone(), peer_key);
                if let Some(old_session) =
                    session_manager.replace_session(peer_key, session.clone())
                {
                    info!(
                        "closed previous session for {} on reconnect",
                        format_peer_id(&peer_key)
                    );
                    old_session.close().await;
                }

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
                                        if let Err(e) = handle_session_message(peer_key, &dispatch_clone, message).await {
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
                        break;
                    }
                    reason = session_for_monitor.wait_for_disconnect() => {
                        info!("{} disconnected: {:?}", format_peer_id(&peer_key), reason);
                        recv_handle.abort();
                        if reason == DisconnectReason::LocalShutdown {
                            break;
                        }
                        reconnect_manager.record_failure(&peer_key);
                    }
                }
            }
            Err(e) => {
                warn!("failed to connect to peer {}: {:?}", endpoint, e);
                reconnect_manager.record_failure(&peer_key);
            }
        }
    }
}

async fn handle_session_message(
    peer_key: VerifyingKey,
    dispatch: &SessionDispatch,
    message: WireMessage,
) -> Result<()> {
    match message {
        WireMessage::Data(data) => {
            dispatch
                .session_tx
                .send(data.payload)
                .await
                .context("failed to forward packet to TUN writer")?;
        }
        WireMessage::GossipDigest(digest) => {
            dispatch
                .gossip_handle
                .send_digest(peer_key.to_bytes(), digest)
                .await
                .context("failed to enqueue gossip digest")?;
        }
        WireMessage::GossipPull(pull) => {
            dispatch
                .gossip_handle
                .send_pull(peer_key.to_bytes(), pull)
                .await
                .context("failed to enqueue gossip pull")?;
        }
        WireMessage::GossipPush(push) => {
            dispatch
                .gossip_handle
                .send_push(peer_key.to_bytes(), push)
                .await
                .context("failed to enqueue gossip push")?;
        }
        WireMessage::Heartbeat => {}
        WireMessage::Handshake(_handshake) => {}
    }

    Ok(())
}

fn parse_public_key(s: &str) -> Result<VerifyingKey> {
    let bytes = STANDARD
        .decode(s)
        .context("failed to decode base64 public key")?;

    if bytes.len() != 32 {
        anyhow::bail!(
            "invalid public key length: expected 32 bytes, got {}",
            bytes.len()
        );
    }

    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("failed to convert bytes to array"))?;

    VerifyingKey::from_bytes(&array).context("failed to construct VerifyingKey")
}

fn extract_peer_key(connection: &quinn::Connection) -> Option<VerifyingKey> {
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

fn format_peer_id(peer_key: &VerifyingKey) -> String {
    let encoded = STANDARD.encode(peer_key.as_bytes());
    let end = encoded.len().min(8);
    format!("peer[{}]", &encoded[..end])
}
