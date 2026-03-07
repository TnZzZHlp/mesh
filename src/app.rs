use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use ipnet::IpNet;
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
use crate::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, NodeRecord, WireMessage};
use crate::transport::{QuicEndpoint, SharedLinkState};
use crate::tun::TunDevice;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const HEARTBEAT_TIMEOUT_GRACE: Duration = Duration::from_secs(10);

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
    system_routes: Vec<IpNet>,
}

#[derive(Clone)]
struct SessionDispatch {
    session_tx: mpsc::Sender<Bytes>,
    gossip_handle: GossipHandle,
}

#[derive(Clone)]
struct PeerConnectionContext {
    quic: QuicEndpoint,
    session_manager: Arc<SessionManager>,
    peer_manager: Arc<PeerManager>,
    dispatch: SessionDispatch,
    initial_handshake: HandshakeMessage,
    reconnect_manager: Arc<ReconnectManager>,
    cancel_token: CancellationToken,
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
        let mut parsed_peers = Vec::with_capacity(config.peers.len());

        for peer_cfg in &config.peers {
            if let Ok(peer_info) = Self::parse_peer_config(peer_cfg) {
                parsed_peers.push((peer_cfg.public_key.clone(), peer_info));
            }
        }

        let system_routes =
            Self::collect_system_routes(parsed_peers.iter().map(|(_, peer_info)| peer_info));

        for (public_key, peer_info) in parsed_peers {
            peer_manager.add_peer(peer_info).with_context(|| {
                format!("failed to add peer {} due to route conflict", public_key)
            })?;
        }

        let session_manager = Arc::new(SessionManager::new(peer_manager.clone()));

        let virtual_ip = config.interface.parse_address()?.0;
        let router = Router::new(peer_manager.clone(), virtual_ip);

        let (gossip_worker, gossip_handle, gossip_rx) =
            GossipWorker::new(std::time::Duration::from_secs(30));

        let cancel_token = CancellationToken::new();

        tokio::spawn(gossip_worker.run(gossip_rx));

        let managed_system_routes = if config.interface.auto_add_routes {
            Self::install_system_routes(&tun, &system_routes)
        } else {
            Vec::new()
        };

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
            system_routes: managed_system_routes,
        })
    }

    fn collect_system_routes<'a>(peers: impl IntoIterator<Item = &'a PeerInfo>) -> Vec<IpNet> {
        peers
            .into_iter()
            .flat_map(|peer| peer.allowed_ips.iter().copied())
            .collect()
    }

    fn filter_installable_system_routes(
        routes: &[IpNet],
        existing_routes: &HashSet<IpNet>,
    ) -> Vec<IpNet> {
        routes
            .iter()
            .copied()
            .filter(|route| !existing_routes.contains(route))
            .collect()
    }

    fn install_system_routes(tun: &TunDevice, routes: &[IpNet]) -> Vec<IpNet> {
        let existing_routes = match tun.existing_routes() {
            Ok(routes) => routes,
            Err(error) => {
                warn!(
                    "failed to inspect existing system routes on {}: {:#}; falling back to add attempts",
                    tun.name(),
                    error
                );
                HashSet::new()
            }
        };

        let mut installed_routes = Vec::new();

        for route in Self::filter_installable_system_routes(routes, &existing_routes) {
            if let Err(error) = tun.add_route(route) {
                warn!(
                    "failed to add system route {} via {}: {:#}",
                    route,
                    tun.name(),
                    error
                );
            } else {
                installed_routes.push(route);
            }
        }

        for route in routes {
            if existing_routes.contains(route) {
                info!(
                    "skipping system route {} via {} because the exact prefix already exists",
                    route,
                    tun.name()
                );
            }
        }

        installed_routes
    }

    fn remove_system_routes(tun: &TunDevice, routes: &[IpNet]) {
        for route in routes {
            if let Err(error) = tun.remove_route(*route) {
                warn!(
                    "failed to remove system route {} via {}: {:#}",
                    route,
                    tun.name(),
                    error
                );
            }
        }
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
            link_state: SharedLinkState::new(),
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
            keypair,
            gossip_handle,
            cancel_token,
            config,
            system_routes,
        } = self;

        let local_virtual_ip = config.interface.parse_address()?.0;
        let initial_handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair, local_virtual_ip),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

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
        let peer_manager_for_accept = peer_manager.clone();
        let initial_handshake_for_accept = initial_handshake.clone();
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
                                    let session = match build_session(&peer_manager_for_accept, connection.clone(), public_key) {
                                        Ok(session) => session,
                                        Err(err) => {
                                            warn!("failed to build accepted session: {}", err);
                                            connection.close(0u32.into(), b"unknown peer");
                                            continue;
                                        }
                                    };
                                    if let Some(old_session) = session_manager_clone.replace_session(public_key, session.clone()) {
                                        info!("replaced existing session for {}", format_peer_id(&public_key));
                                        old_session.close().await;
                                    }

                                    if let Err(err) = initialize_session(
                                        &session,
                                        &initial_handshake_for_accept,
                                    ).await {
                                        warn!("failed to initialize accepted session: {}", err);
                                        session.close().await;
                                        continue;
                                    }

                                    spawn_heartbeat_loop(
                                        session.clone(),
                                        cancel_clone.clone(),
                                    );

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
                                                            if let Err(e) = handle_session_message(public_key, &session_for_recv, &dispatch, message).await {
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
        let peer_manager_for_connect = peer_manager.clone();

        for peer_key in peer_manager.list_peers() {
            if let Some(peer_info) = peer_manager.get_peer(&peer_key) {
                let endpoint = match peer_info.endpoint {
                    Some(ep) => ep,
                    None => continue,
                };

                let handle = tokio::spawn(run_peer_connection(
                    peer_key,
                    endpoint,
                    PeerConnectionContext {
                        quic: quic.clone(),
                        session_manager: session_manager.clone(),
                        peer_manager: peer_manager_for_connect.clone(),
                        dispatch: SessionDispatch {
                            session_tx: session_tx.clone(),
                            gossip_handle: gossip_handle.clone(),
                        },
                        initial_handshake: initial_handshake.clone(),
                        reconnect_manager: reconnect_manager.clone(),
                        cancel_token: cancel_token.clone(),
                    },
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

        if config.interface.auto_add_routes {
            Self::remove_system_routes(tun.as_ref(), &system_routes);
        }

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

                let session = match build_session(&peer_manager, connection.clone(), peer_key) {
                    Ok(session) => session,
                    Err(err) => {
                        warn!("failed to build outbound session: {}", err);
                        reconnect_manager.record_failure(&peer_key);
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
                    warn!("failed to initialize outbound session: {}", err);
                    session.close().await;
                    reconnect_manager.record_failure(&peer_key);
                    continue;
                }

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

async fn initialize_session(session: &Session, handshake: &HandshakeMessage) -> Result<()> {
    session
        .send_handshake(handshake.clone())
        .await
        .context("failed to send initial handshake")?;
    Ok(())
}

fn spawn_heartbeat_loop(session: Session, cancel_token: CancellationToken) {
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

fn build_session(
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::hint::black_box;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::pin::pin;
    use std::str::FromStr;
    use std::time::Instant;

    use futures_util::StreamExt;
    use ipnet::IpNet;

    use super::*;
    use crate::proto::DataMessage;

    async fn create_session_pair() -> (KeyPair, KeyPair, Session, Session) {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();

        let pub1 = keypair1.public;
        let pub2 = keypair2.public;

        let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let endpoint1 = QuicEndpoint::bind(addr1, keypair1.clone(), vec![pub2]).unwrap();
        let endpoint2 = QuicEndpoint::bind(addr2, keypair2.clone(), vec![pub1]).unwrap();

        let server_addr = endpoint2.local_addr().unwrap();

        let connect_future = async {
            tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
                .await
                .expect("connection timeout")
        };

        let accept_future = async {
            let mut stream = pin!(endpoint2.accept());
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("accept timeout")
                .expect("no connection")
        };

        let (conn1, conn2_result) = tokio::join!(connect_future, accept_future);
        let conn2 = conn2_result.expect("accept failed");
        let conn1 = conn1.expect("connect failed");

        (
            keypair1,
            keypair2,
            Session::new(conn1, pub2, SharedLinkState::new()),
            Session::new(conn2, pub1, SharedLinkState::new()),
        )
    }

    fn create_dispatch_with_capacity(capacity: usize) -> (SessionDispatch, mpsc::Receiver<Bytes>) {
        let (worker, handle, gossip_rx) = GossipWorker::new(Duration::from_secs(30));
        tokio::spawn(worker.run(gossip_rx));
        let (session_tx, session_rx) = mpsc::channel(capacity);
        (
            SessionDispatch {
                session_tx,
                gossip_handle: handle,
            },
            session_rx,
        )
    }

    fn create_dispatch() -> SessionDispatch {
        create_dispatch_with_capacity(8).0
    }

    fn print_perf_baseline(
        name: &str,
        scale: &str,
        iterations: usize,
        total_bytes: usize,
        elapsed: Duration,
        queue_backlog: usize,
        errors: usize,
    ) {
        let seconds = elapsed.as_secs_f64();
        let throughput = if seconds == 0.0 {
            0.0
        } else {
            iterations as f64 / seconds
        };
        let mib_per_sec = if seconds == 0.0 {
            0.0
        } else {
            total_bytes as f64 / seconds / (1024.0 * 1024.0)
        };

        println!(
            "PERF_BASELINE name={name} scale={scale} iterations={iterations} total_bytes={total_bytes} elapsed_ms={} throughput_ops_per_sec={throughput:.2} throughput_mib_per_sec={mib_per_sec:.2} queue_backlog={queue_backlog} errors={errors}",
            elapsed.as_millis(),
        );
    }

    fn create_peer_manager(
        public_key: VerifyingKey,
        virtual_ip: IpAddr,
        link_state: SharedLinkState,
    ) -> Arc<PeerManager> {
        let peer_manager = Arc::new(PeerManager::new());
        peer_manager
            .add_peer(PeerInfo {
                public_key,
                endpoint: None,
                virtual_ip,
                allowed_ips: vec![
                    IpNet::new(virtual_ip, if virtual_ip.is_ipv4() { 32 } else { 128 }).unwrap(),
                ],
                link_state,
            })
            .unwrap();
        peer_manager
    }

    #[test]
    fn test_collect_system_routes_flattens_all_allowed_ips() {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();
        let peers = vec![
            PeerInfo {
                public_key: keypair1.public,
                endpoint: None,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                allowed_ips: vec![
                    IpNet::from_str("10.0.0.2/32").unwrap(),
                    IpNet::from_str("10.1.0.0/16").unwrap(),
                ],
                link_state: SharedLinkState::new(),
            },
            PeerInfo {
                public_key: keypair2.public,
                endpoint: None,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
                allowed_ips: vec![IpNet::from_str("fd00::/64").unwrap()],
                link_state: SharedLinkState::new(),
            },
        ];

        let routes = App::collect_system_routes(&peers);

        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0], IpNet::from_str("10.0.0.2/32").unwrap());
        assert_eq!(routes[1], IpNet::from_str("10.1.0.0/16").unwrap());
        assert_eq!(routes[2], IpNet::from_str("fd00::/64").unwrap());
    }

    #[test]
    fn test_filter_installable_system_routes_skips_exact_existing_prefixes() {
        let requested = vec![
            IpNet::from_str("10.0.0.0/24").unwrap(),
            IpNet::from_str("10.0.1.0/24").unwrap(),
        ];
        let existing = HashSet::from([IpNet::from_str("10.0.0.0/24").unwrap()]);

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert_eq!(filtered, vec![IpNet::from_str("10.0.1.0/24").unwrap()]);
    }

    #[test]
    fn test_filter_installable_system_routes_keeps_broader_prefix_when_only_more_specific_exists() {
        let requested = vec![IpNet::from_str("10.0.0.0/16").unwrap()];
        let existing = HashSet::from([IpNet::from_str("10.0.1.0/24").unwrap()]);

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert_eq!(filtered, requested);
    }

    #[tokio::test]
    async fn test_handle_session_message_heartbeat_updates_link_state() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let peer_manager = create_peer_manager(
            keypair2.public,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            session2.shared_link_state(),
        );
        let dispatch = create_dispatch();

        session2.heartbeat_timeout();
        session2.heartbeat_timeout();
        session2.heartbeat_timeout();
        assert!(!session2.is_healthy());

        handle_session_message(
            keypair2.public,
            &session2,
            &dispatch,
            WireMessage::Heartbeat,
        )
        .await
        .unwrap();

        assert!(session2.is_healthy());
        assert!(
            peer_manager
                .get_link_state(&keypair2.public)
                .unwrap()
                .is_healthy()
        );
    }

    #[tokio::test]
    async fn test_handle_session_message_handshake_marks_completion() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let peer_manager = create_peer_manager(
            keypair2.public,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            session2.shared_link_state(),
        );
        let dispatch = create_dispatch();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

        handle_session_message(
            keypair2.public,
            &session2,
            &dispatch,
            WireMessage::Handshake(handshake),
        )
        .await
        .unwrap();

        assert!(session2.handshake_complete());
        assert!(
            peer_manager
                .get_link_state(&keypair2.public)
                .unwrap()
                .is_healthy()
        );
    }

    #[tokio::test]
    async fn test_handle_session_message_rejects_unsupported_handshake_version() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let dispatch = create_dispatch();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION + 1],
        };

        let err = handle_session_message(
            keypair2.public,
            &session2,
            &dispatch,
            WireMessage::Handshake(handshake),
        )
        .await
        .expect_err("unsupported handshake version should fail");

        assert!(err.to_string().contains("wire protocol version"));
        assert!(!session2.handshake_complete());
    }

    #[tokio::test]
    #[ignore = "performance baseline"]
    async fn perf_baseline_handle_session_message() {
        let payload_sizes = [64usize, 512, 1400];

        for &message_count in &[1_000usize, 10_000usize] {
            let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
            let peer_manager = create_peer_manager(
                keypair2.public,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                session2.shared_link_state(),
            );
            let queue_capacity = message_count + 1;
            let (dispatch, mut session_rx) = create_dispatch_with_capacity(queue_capacity);
            let payloads = payload_sizes
                .iter()
                .map(|size| {
                    WireMessage::Data(DataMessage {
                        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                        payload: Bytes::from(vec![0xAB; *size]),
                    })
                })
                .collect::<Vec<_>>();

            let mut total_bytes = 0usize;
            let mut max_backlog = 0usize;
            let mut errors = 0usize;

            let start = Instant::now();
            for idx in 0..message_count {
                let message = payloads[idx % payloads.len()].clone();
                if let WireMessage::Data(data) = &message {
                    total_bytes += data.payload.len();
                }

                if handle_session_message(keypair2.public, &session2, &dispatch, message)
                    .await
                    .is_err()
                {
                    errors += 1;
                }

                let backlog = queue_capacity - dispatch.session_tx.capacity();
                max_backlog = max_backlog.max(backlog);
            }
            let elapsed = start.elapsed();

            let mut drained = 0usize;
            while session_rx.try_recv().is_ok() {
                drained += 1;
            }

            print_perf_baseline(
                "handle_session_message",
                &format!("messages={message_count}"),
                message_count,
                total_bytes,
                elapsed,
                max_backlog,
                errors,
            );

            assert_eq!(errors, 0);
            assert_eq!(drained, message_count);
            assert!(black_box(session2.is_healthy()));
            assert!(
                peer_manager
                    .get_link_state(&keypair2.public)
                    .expect("missing link state after benchmark")
                    .is_healthy()
            );
        }
    }

    #[test]
    fn test_parse_public_key_valid() {
        let keypair = KeyPair::generate();
        let encoded = STANDARD.encode(keypair.public.as_bytes());

        let result = parse_public_key(&encoded);

        assert!(result.is_ok());
        assert_eq!(result.unwrap(), keypair.public);
    }

    #[test]
    fn test_parse_public_key_invalid_base64() {
        let result = parse_public_key("not-valid-base64!!!");

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("base64"));
    }

    #[test]
    fn test_parse_public_key_wrong_length() {
        let short_key = STANDARD.encode([0u8; 16]);

        let result = parse_public_key(&short_key);

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("32 bytes"));
    }

    #[test]
    fn test_format_peer_id() {
        let keypair = KeyPair::generate();
        let encoded = STANDARD.encode(keypair.public.as_bytes());

        let result = format_peer_id(&keypair.public);

        assert!(result.starts_with("peer["));
        assert!(result.ends_with("]"));
        let expected_prefix = &encoded[..8.min(encoded.len())];
        assert!(result.contains(expected_prefix));
    }

    #[test]
    fn test_validate_handshake_valid() {
        let keypair = KeyPair::generate();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

        let result = validate_handshake(keypair.public, &handshake);

        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_handshake_rejects_wrong_peer_identity() {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair1, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

        let result = validate_handshake(keypair2.public, &handshake);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unexpected peer identity")
        );
    }

    #[test]
    fn test_validate_handshake_rejects_unsupported_version() {
        let keypair = KeyPair::generate();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION + 1],
        };

        let result = validate_handshake(keypair.public, &handshake);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("wire protocol version")
        );
    }

    #[test]
    fn test_validate_handshake_supports_multiple_versions() {
        let keypair = KeyPair::generate();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&keypair, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            supported_versions: vec![
                CURRENT_WIRE_PROTOCOL_VERSION - 1,
                CURRENT_WIRE_PROTOCOL_VERSION,
            ],
        };

        let result = validate_handshake(keypair.public, &handshake);

        assert!(result.is_ok());
    }

    #[test]
    fn test_build_reconnect_config_uses_interface_values() {
        use crate::config::InterfaceConfig;

        let interface = InterfaceConfig {
            private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
            address: "10.0.0.1/24".to_string(),
            interface_name: "mesh0".to_string(),
            auto_add_routes: true,
            listen_port: 30003,
            reconnect_interval_ms: 2000,
            max_reconnect_interval_ms: 60000,
            reconnect_backoff_multiplier: 1.5,
            max_reconnect_attempts: 10,
        };

        let config = App::build_reconnect_config(&interface);

        assert_eq!(config.initial_interval, Duration::from_millis(2000));
        assert_eq!(config.max_interval, Duration::from_millis(60000));
        assert_eq!(config.backoff_multiplier, 1.5);
        assert_eq!(config.max_attempts, 10);
    }

    #[test]
    fn test_collect_system_routes_empty_peers() {
        let peers: Vec<PeerInfo> = vec![];

        let routes = App::collect_system_routes(&peers);

        assert!(routes.is_empty());
    }

    #[test]
    fn test_collect_system_routes_single_peer_multiple_allowed_ips() {
        let keypair = KeyPair::generate();
        let peers = vec![PeerInfo {
            public_key: keypair.public,
            endpoint: None,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            allowed_ips: vec![
                IpNet::from_str("10.0.0.0/24").unwrap(),
                IpNet::from_str("192.168.0.0/16").unwrap(),
                IpNet::from_str("172.16.0.0/12").unwrap(),
            ],
            link_state: SharedLinkState::new(),
        }];

        let routes = App::collect_system_routes(&peers);

        assert_eq!(routes.len(), 3);
    }

    #[test]
    fn test_filter_installable_system_routes_empty_requests() {
        let requested: Vec<IpNet> = vec![];
        let existing = HashSet::new();

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert!(filtered.is_empty());
    }

    #[test]
    fn test_filter_installable_system_routes_empty_existing() {
        let requested = vec![
            IpNet::from_str("10.0.0.0/24").unwrap(),
            IpNet::from_str("192.168.0.0/16").unwrap(),
        ];
        let existing = HashSet::new();

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn test_filter_installable_system_routes_all_exist() {
        let requested = vec![
            IpNet::from_str("10.0.0.0/24").unwrap(),
            IpNet::from_str("192.168.0.0/16").unwrap(),
        ];
        let existing: HashSet<IpNet> = requested.iter().copied().collect();

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert!(filtered.is_empty());
    }

    #[test]
    fn test_filter_installable_system_routes_preserves_order() {
        let requested = vec![
            IpNet::from_str("10.0.0.0/24").unwrap(),
            IpNet::from_str("10.0.1.0/24").unwrap(),
            IpNet::from_str("10.0.2.0/24").unwrap(),
        ];
        let existing = HashSet::from([IpNet::from_str("10.0.1.0/24").unwrap()]);

        let filtered = App::filter_installable_system_routes(&requested, &existing);

        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0], IpNet::from_str("10.0.0.0/24").unwrap());
        assert_eq!(filtered[1], IpNet::from_str("10.0.2.0/24").unwrap());
    }

    #[tokio::test]
    async fn test_handle_session_message_data_forwards_to_session_tx() {
        let (_keypair1, _keypair2, _session1, session2) = create_session_pair().await;
        let (dispatch, mut session_rx) = create_dispatch_with_capacity(8);
        let data = WireMessage::Data(DataMessage {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            payload: Bytes::from(vec![1, 2, 3, 4]),
        });

        let result = handle_session_message(
            VerifyingKey::from_bytes(&[0u8; 32]).unwrap(),
            &session2,
            &dispatch,
            data,
        )
        .await;

        assert!(result.is_ok());
        let received = tokio::time::timeout(Duration::from_millis(100), session_rx.recv())
            .await
            .expect("timeout waiting for packet")
            .expect("channel closed");
        assert_eq!(&received[..], &[1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn test_handle_session_message_gossip_digest() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let (dispatch, _session_rx) = create_dispatch_with_capacity(8);
        let digest = WireMessage::GossipDigest(crate::proto::GossipDigest { entries: vec![] });

        let result = handle_session_message(keypair2.public, &session2, &dispatch, digest).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_session_message_gossip_pull() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let (dispatch, _session_rx) = create_dispatch_with_capacity(8);
        let pull = WireMessage::GossipPull(crate::proto::GossipPull {
            requested_keys: vec![],
        });

        let result = handle_session_message(keypair2.public, &session2, &dispatch, pull).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_session_message_gossip_push() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let (dispatch, _session_rx) = create_dispatch_with_capacity(8);
        let push = WireMessage::GossipPush(crate::proto::GossipPush { records: vec![] });

        let result = handle_session_message(keypair2.public, &session2, &dispatch, push).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_session_message_rejects_mismatched_handshake_identity() {
        let (_keypair1, keypair2, _session1, session2) = create_session_pair().await;
        let dispatch = create_dispatch();
        let other_keypair = KeyPair::generate();
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(&other_keypair, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

        let result = handle_session_message(
            keypair2.public,
            &session2,
            &dispatch,
            WireMessage::Handshake(handshake),
        )
        .await;

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unexpected peer identity")
        );
    }

    #[tokio::test]
    async fn test_build_session_creates_session_with_shared_link_state() {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();

        let peer_manager = Arc::new(PeerManager::new());
        let link_state = SharedLinkState::new();
        peer_manager
            .add_peer(PeerInfo {
                public_key: keypair2.public,
                endpoint: None,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                allowed_ips: vec![IpNet::from_str("10.0.0.2/32").unwrap()],
                link_state: link_state.clone(),
            })
            .unwrap();

        let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let endpoint1 = QuicEndpoint::bind(addr1, keypair1.clone(), vec![keypair2.public]).unwrap();
        let endpoint2 = QuicEndpoint::bind(addr2, keypair2.clone(), vec![keypair1.public]).unwrap();

        let server_addr = endpoint2.local_addr().unwrap();

        let connect_future = async {
            tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
                .await
                .expect("connection timeout")
        };

        let accept_future = async {
            let mut stream = pin!(endpoint2.accept());
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("accept timeout")
                .expect("no connection")
        };

        let (conn1, _) = tokio::join!(connect_future, accept_future);
        let conn1 = conn1.expect("connect failed");

        let session = build_session(&peer_manager, conn1, keypair2.public);

        assert!(session.is_ok());
        let session = session.unwrap();
        assert_eq!(session.peer_public_key(), keypair2.public);
    }

    #[tokio::test]
    async fn test_build_session_fails_for_unknown_peer() {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();
        let keypair3 = KeyPair::generate();

        let peer_manager = Arc::new(PeerManager::new());

        let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let addr2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

        let endpoint1 = QuicEndpoint::bind(addr1, keypair1.clone(), vec![keypair2.public]).unwrap();
        let endpoint2 = QuicEndpoint::bind(addr2, keypair2.clone(), vec![keypair1.public]).unwrap();

        let server_addr = endpoint2.local_addr().unwrap();

        let connect_future = async {
            tokio::time::timeout(Duration::from_secs(5), endpoint1.connect(server_addr))
                .await
                .expect("connection timeout")
        };

        let accept_future = async {
            let mut stream = pin!(endpoint2.accept());
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("accept timeout")
                .expect("no connection")
        };

        let (conn1, _conn2_result) = tokio::join!(connect_future, accept_future);
        let conn1 = conn1.expect("connect failed");

        let result = build_session(&peer_manager, conn1, keypair3.public);

        assert!(result.is_err());
        match result {
            Err(err) => assert!(err.to_string().contains("missing peer configuration")),
            Ok(_) => panic!("expected error"),
        }
    }

    #[tokio::test]
    async fn test_initialize_session_sends_handshake() {
        let (_keypair1, _keypair2, session1, _session2) = create_session_pair().await;
        let handshake = HandshakeMessage {
            node_record: NodeRecord::new(
                &KeyPair::generate(),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ),
            supported_versions: vec![CURRENT_WIRE_PROTOCOL_VERSION],
        };

        let result = initialize_session(&session1, &handshake).await;

        assert!(result.is_ok());
    }
}
