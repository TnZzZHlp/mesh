use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use tokio::select;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::config::{Config, PeerConfig};
use crate::control::{GossipHandle, GossipWorker, PeerInfo, PeerManager, Session, SessionManager};
use crate::core::Router;
use crate::crypto::KeyPair;
use crate::transport::QuicEndpoint;
use crate::tun::TunDevice;

pub struct App {
    #[allow(dead_code)]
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

impl App {
    pub fn new(config: Config) -> Result<Self> {
        let keypair = KeyPair::from_base64(&config.interface.private_key)
            .context("failed to parse private key")?;

        let (ip, prefix) = config.interface.parse_address()?;

        let tun = TunDevice::create(None).context("failed to create TUN device")?;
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
                peer_manager.add_peer(peer_info);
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
            ..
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
                                    warn!("failed to route packet: {}", e);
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
        let session_tx_clone = session_tx.clone();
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
                                    session_manager_clone.add_session(public_key, session.clone());

                                    let session_tx = session_tx_clone.clone();
                                    let cancel_inner = cancel_clone.clone();
                                    tokio::spawn(async move {
                                        let mut recv_stream = std::pin::pin!(session.recv());
                                        loop {
                                            select! {
                                                _ = cancel_inner.cancelled() => break,
                                                packet = recv_stream.next() => {
                                                    match packet {
                                                        Some(Ok(pkt)) => {
                                                            if session_tx.send(pkt).await.is_err() {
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

        let cancel_clone = cancel_token.clone();
        let quic_clone = quic.clone();
        let session_manager_clone = session_manager.clone();
        let session_tx_clone = session_tx.clone();
        let connect_handle = tokio::spawn(async move {
            for peer_key in peer_manager.list_peers() {
                if let Some(peer_info) = peer_manager.get_peer(&peer_key) {
                    let endpoint = match peer_info.endpoint {
                        Some(ep) => ep,
                        None => continue,
                    };

                    let session_manager_inner = session_manager_clone.clone();
                    let session_tx_inner = session_tx_clone.clone();
                    let cancel_inner = cancel_clone.clone();
                    let peer_key_inner = peer_key;
                    let quic_inner = quic_clone.clone();

                    tokio::spawn(async move {
                        info!("attempting to connect to peer at {}", endpoint);
                        match quic_inner.connect(endpoint).await {
                            Ok(connection) => {
                                info!("successfully connected to peer {}", endpoint);
                                let session = Session::new(connection.clone(), peer_key_inner);
                                session_manager_inner.add_session(peer_key_inner, session.clone());

                                let session_tx = session_tx_inner.clone();
                                let cancel = cancel_inner.clone();
                                tokio::spawn(async move {
                                    let mut recv_stream = std::pin::pin!(session.recv());
                                    loop {
                                        select! {
                                            _ = cancel.cancelled() => break,
                                            packet = recv_stream.next() => {
                                                match packet {
                                                    Some(Ok(pkt)) => {
                                                        if session_tx.send(pkt).await.is_err() {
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
                            Err(e) => {
                                warn!("failed to connect to peer {}: {:?}", endpoint, e);
                            }
                        }
                    });
                }
            }
            Ok::<_, anyhow::Error>(())
        });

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
        let _ = connect_handle.await;
        let _ = signal_handle.await;

        info!("shutdown complete");

        Ok(())
    }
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
