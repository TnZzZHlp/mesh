use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use ipnet::IpNet;
use tokio::net::UnixListener;
use tokio::select;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::config::{Config, PeerConfig};
use crate::control::{
    GossipHandle, GossipWorker, PeerInfo, PeerManager, ReconnectConfig, ReconnectManager,
    SessionManager,
};
use crate::core::Router;
use crate::crypto::KeyPair;
use crate::ipc::{
    InterfaceStatus, IpcRequest, PeerStatus, PeersResponse, bind_listener, read_json_line,
    write_json_line,
};
use crate::peer_connection::{PeerConnectionContext, extract_peer_key, run_peer_connection};
use crate::proto::{CURRENT_WIRE_PROTOCOL_VERSION, HandshakeMessage, NodeRecord};
use crate::route;
use crate::session_handler::{
    SessionDispatch, build_session, handle_session_message, initialize_session,
    spawn_heartbeat_loop,
};
use crate::transport::{QuicEndpoint, SharedLinkState};
use crate::tun::TunDevice;
use crate::utils::{encode_public_key, format_peer_id, parse_public_key};

pub struct App {
    config: Config,
    tun: Arc<TunDevice>,
    quic: QuicEndpoint,
    listen_port: u16,
    peer_manager: Arc<PeerManager>,
    session_manager: Arc<SessionManager>,
    router: Router,
    keypair: KeyPair,
    gossip_handle: GossipHandle,
    cancel_token: CancellationToken,
    ipc_socket_path: PathBuf,
    system_routes: Vec<IpNet>,
}

impl App {
    fn parse_peer_endpoints(endpoint: Option<&str>) -> Result<Vec<SocketAddr>> {
        endpoint
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(|entry| {
                        entry
                            .parse::<SocketAddr>()
                            .with_context(|| format!("failed to parse endpoint: {}", entry))
                    })
                    .collect()
            })
            .transpose()
            .map(|endpoints| endpoints.unwrap_or_default())
    }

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

        let listen_addr = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            config.interface.listen_port,
        );

        let quic = QuicEndpoint::bind(listen_addr, keypair.clone(), peer_public_keys.clone())
            .context("failed to create QUIC endpoint")?;
        let listen_port = quic
            .local_addr()
            .context("failed to get QUIC listen address")?
            .port();

        let peer_manager = Arc::new(PeerManager::new());
        let mut parsed_peers = Vec::with_capacity(config.peers.len());

        for peer_cfg in &config.peers {
            if let Ok(peer_info) = Self::parse_peer_config(peer_cfg) {
                parsed_peers.push((peer_cfg.public_key.clone(), peer_info));
            }
        }

        let system_routes =
            route::collect_system_routes(parsed_peers.iter().map(|(_, peer_info)| peer_info));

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
            route::install_system_routes(&tun, &system_routes)
        } else {
            Vec::new()
        };

        Ok(Self {
            ipc_socket_path: PathBuf::from(&config.interface.ipc_socket_path),
            config,
            tun,
            quic,
            listen_port,
            peer_manager,
            session_manager,
            router,
            keypair,
            gossip_handle,
            cancel_token,
            system_routes: managed_system_routes,
        })
    }

    fn parse_peer_config(peer_cfg: &PeerConfig) -> Result<PeerInfo> {
        let public_key = parse_public_key(&peer_cfg.public_key)
            .with_context(|| format!("failed to parse public key: {}", peer_cfg.public_key))?;

        let endpoints = Self::parse_peer_endpoints(peer_cfg.endpoint.as_deref())?;

        let virtual_ip = peer_cfg
            .virtual_ip
            .parse()
            .with_context(|| format!("failed to parse virtual_ip: {}", peer_cfg.virtual_ip))?;

        let allowed_ips = peer_cfg
            .parse_allowed_ips()
            .context("failed to parse allowed_ips")?;

        Ok(PeerInfo {
            public_key,
            endpoints,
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

    fn interface_status(config: &Config, keypair: &KeyPair, listen_port: u16) -> InterfaceStatus {
        InterfaceStatus {
            name: config.interface.interface_name.clone(),
            public_key: encode_public_key(&keypair.public),
            listen_port,
        }
    }

    fn peers_status(
        config: &Config,
        peer_manager: &PeerManager,
        session_manager: &SessionManager,
    ) -> Vec<PeerStatus> {
        let sessions = session_manager.list_sessions();

        let mut peers: Vec<PeerStatus> = config
            .peers
            .iter()
            .filter_map(|peer_cfg| {
                let public_key = parse_public_key(&peer_cfg.public_key).ok()?;
                let peer_info = peer_manager.get_peer(&public_key)?;
                let active_session = sessions.iter().find(|(session_key, session)| {
                    *session_key == public_key && session.handshake_complete()
                });
                let latest_handshake_age_secs =
                    active_session.map(|(_, session)| session.last_seen().elapsed().as_secs());
                let endpoints = active_session
                    .map(|(_, session)| vec![session.remote_addr()])
                    .unwrap_or_else(|| peer_info.endpoints.clone());

                Some(PeerStatus {
                    public_key: peer_cfg.public_key.clone(),
                    endpoints,
                    allowed_ips: peer_info
                        .allowed_ips
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    latest_handshake_age_secs,
                })
            })
            .collect();

        peers.sort_by(|left, right| left.public_key.cmp(&right.public_key));
        peers
    }

    fn peers_response(
        config: &Config,
        keypair: &KeyPair,
        listen_port: u16,
        peer_manager: &PeerManager,
        session_manager: &SessionManager,
    ) -> PeersResponse {
        PeersResponse {
            interface: Self::interface_status(config, keypair, listen_port),
            peers: Self::peers_status(config, peer_manager, session_manager),
        }
    }

    async fn handle_ipc_request(
        config: &Config,
        keypair: &KeyPair,
        listen_port: u16,
        peer_manager: &PeerManager,
        session_manager: &SessionManager,
        mut stream: tokio::net::UnixStream,
    ) -> Result<()> {
        let request: IpcRequest = read_json_line(&mut stream).await?;
        match request {
            IpcRequest::GetPeers => {
                let response = Self::peers_response(
                    config,
                    keypair,
                    listen_port,
                    peer_manager,
                    session_manager,
                );
                write_json_line(&mut stream, &response).await
            }
        }
    }

    async fn run_ipc_server(
        listener: UnixListener,
        config: Arc<Config>,
        keypair: KeyPair,
        listen_port: u16,
        peer_manager: Arc<PeerManager>,
        session_manager: Arc<SessionManager>,
        cancel_token: CancellationToken,
    ) {
        loop {
            select! {
                _ = cancel_token.cancelled() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            if let Err(err) = Self::handle_ipc_request(
                                config.as_ref(),
                                &keypair,
                                listen_port,
                                peer_manager.as_ref(),
                                session_manager.as_ref(),
                                stream,
                            ).await {
                                warn!("failed to serve IPC request: {}", err);
                            }
                        }
                        Err(err) => {
                            warn!("IPC accept error: {}", err);
                        }
                    }
                }
            }
        }
    }

    pub async fn run(self) -> Result<()> {
        let Self {
            tun,
            quic,
            listen_port,
            peer_manager,
            session_manager,
            router: _router,
            keypair,
            gossip_handle,
            cancel_token,
            ipc_socket_path,
            config,
            system_routes,
        } = self;

        let ipc_listener = bind_listener(&ipc_socket_path).await?;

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

        let config = Arc::new(config);

        let ipc_handle = tokio::spawn(Self::run_ipc_server(
            ipc_listener,
            config.clone(),
            keypair.clone(),
            listen_port,
            peer_manager.clone(),
            session_manager.clone(),
            cancel_token.clone(),
        ));

        let mut connection_handles = Vec::new();
        let peer_manager_for_connect = peer_manager.clone();

        for peer_key in peer_manager.list_peers() {
            if let Some(peer_info) = peer_manager.get_peer(&peer_key) {
                if peer_info.endpoints.is_empty() {
                    continue;
                }

                let handle = tokio::spawn(run_peer_connection(
                    peer_key,
                    peer_info.endpoints.clone(),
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
            route::remove_system_routes(tun.as_ref(), &system_routes);
        }

        match std::fs::remove_file(&ipc_socket_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => warn!(
                "failed to remove IPC socket {}: {}",
                ipc_socket_path.display(),
                err
            ),
        }

        let _ = gossip_handle.shutdown().await;
        let _ = tun_handle.await;
        let _ = router_handle.await;
        let _ = session_writer_handle.await;
        let _ = quic_accept_handle.await;
        for handle in connection_handles {
            let _ = handle.await;
        }
        let _ = ipc_handle.await;
        let _ = signal_handle.await;

        info!("shutdown complete");

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::config::InterfaceConfig;
    use crate::control::{PeerManager, Session, SessionManager};
    use crate::transport::QuicEndpoint;
    use base64::Engine;
    use futures_util::StreamExt;

    use super::*;

    fn create_valid_peer_config() -> PeerConfig {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string(), "192.168.0.0/16".to_string()],
        }
    }

    fn create_config_with_peer(peer_cfg: PeerConfig) -> Config {
        Config {
            interface: InterfaceConfig {
                private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
                address: "10.0.0.1/24".to_string(),
                interface_name: "mesh0".to_string(),
                ipc_socket_path: "/tmp/mesh.sock".to_string(),
                auto_add_routes: true,
                listen_port: 0,
                reconnect_interval_ms: 5000,
                max_reconnect_interval_ms: 60000,
                reconnect_backoff_multiplier: 2.0,
                max_reconnect_attempts: 0,
            },
            peers: vec![peer_cfg],
        }
    }

    async fn create_session_pair() -> (Session, Session) {
        let keypair1 = KeyPair::generate();
        let keypair2 = KeyPair::generate();

        let pub1 = keypair1.public;
        let pub2 = keypair2.public;

        let addr1 = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);
        let addr2 = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

        let endpoint1 = QuicEndpoint::bind(addr1, keypair1, vec![pub2]).unwrap();
        let endpoint2 = QuicEndpoint::bind(addr2, keypair2, vec![pub1]).unwrap();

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

        let session1 = Session::new(conn1, pub2, SharedLinkState::new());
        let session2 = Session::new(conn2, pub1, SharedLinkState::new());

        (session1, session2)
    }

    #[test]
    fn test_build_reconnect_config_uses_interface_values() {
        let interface = InterfaceConfig {
            private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
            address: "10.0.0.1/24".to_string(),
            interface_name: "mesh0".to_string(),
            ipc_socket_path: "/tmp/mesh.sock".to_string(),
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
    fn test_build_reconnect_config_default_values() {
        let interface = InterfaceConfig {
            private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
            address: "10.0.0.1/24".to_string(),
            interface_name: "mesh0".to_string(),
            ipc_socket_path: "/tmp/mesh.sock".to_string(),
            auto_add_routes: true,
            listen_port: 30003,
            reconnect_interval_ms: 5000,
            max_reconnect_interval_ms: 60000,
            reconnect_backoff_multiplier: 2.0,
            max_reconnect_attempts: 0,
        };

        let config = App::build_reconnect_config(&interface);

        assert_eq!(config.initial_interval, Duration::from_millis(5000));
        assert_eq!(config.max_interval, Duration::from_millis(60000));
        assert_eq!(config.backoff_multiplier, 2.0);
        assert_eq!(config.max_attempts, 0);
    }

    #[test]
    fn test_parse_peer_config_valid() {
        let peer_cfg = create_valid_peer_config();
        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert_eq!(peer_info.endpoints.len(), 1);
        assert_eq!(peer_info.virtual_ip.to_string(), "10.0.0.2");
        assert_eq!(peer_info.allowed_ips.len(), 2);
    }

    #[test]
    fn test_parse_peer_config_without_endpoint() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: None,
            virtual_ip: "10.0.0.3".to_string(),
            allowed_ips: vec!["10.0.0.3/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert!(peer_info.endpoints.is_empty());
    }

    #[test]
    fn test_parse_peer_config_invalid_public_key() {
        let peer_cfg = PeerConfig {
            public_key: "invalid_base64_key".to_string(),
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("failed to parse public key"));
        }
    }

    #[test]
    fn test_parse_peer_config_invalid_endpoint() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("invalid_endpoint".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("failed to parse endpoint"));
        }
    }

    #[test]
    fn test_parse_peer_config_invalid_virtual_ip() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "invalid_ip".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("failed to parse virtual_ip"));
        }
    }

    #[test]
    fn test_parse_peer_config_invalid_allowed_ips() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["invalid_cidr".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("failed to parse allowed_ips"));
        }
    }

    #[test]
    fn test_parse_peer_config_ipv6_endpoint() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("[::1]:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert_eq!(peer_info.endpoints.len(), 1);
        let endpoint = peer_info.endpoints[0];
        assert!(endpoint.ip().is_ipv6());
    }

    #[test]
    fn test_parse_peer_config_multiple_endpoints() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003, [::1]:30004".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert_eq!(peer_info.endpoints.len(), 2);
        assert!(peer_info.endpoints[1].ip().is_ipv6());
    }

    #[test]
    fn test_parse_peer_config_trims_multiple_endpoints() {
        let parsed = App::parse_peer_endpoints(Some(" 192.168.1.2:30003 , 192.168.1.3:30003 "));

        assert!(parsed.is_ok());
        assert_eq!(parsed.unwrap().len(), 2);
    }

    #[test]
    fn test_parse_peer_config_ipv6_virtual_ip() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "fd00::1".to_string(),
            allowed_ips: vec!["fd00::1/128".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert!(peer_info.virtual_ip.is_ipv6());
    }

    #[test]
    fn test_parse_peer_config_multiple_allowed_ips() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec![
                "10.0.0.0/24".to_string(),
                "192.168.0.0/16".to_string(),
                "172.16.0.0/12".to_string(),
            ],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert_eq!(peer_info.allowed_ips.len(), 3);
    }

    #[test]
    fn test_parse_peer_config_empty_allowed_ips() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec![],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_ok());
        let peer_info = result.unwrap();
        assert!(peer_info.allowed_ips.is_empty());
    }

    #[test]
    fn test_parse_peer_config_public_key_wrong_length() {
        let short_key = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        let peer_cfg = PeerConfig {
            public_key: short_key,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);

        assert!(result.is_err());
        if let Err(e) = result {
            assert!(e.to_string().contains("failed to parse public key"));
        }
    }

    #[test]
    fn test_parse_peer_config_valid_public_key_32_bytes() {
        let keypair = KeyPair::generate();
        let (_, public_b64) = keypair.to_base64();

        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&public_b64)
                .unwrap()
                .len(),
            32
        );

        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };

        let result = App::parse_peer_config(&peer_cfg);
        assert!(result.is_ok());
    }

    #[test]
    fn test_build_reconnect_config_zero_attempts() {
        let interface = InterfaceConfig {
            private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
            address: "10.0.0.1/24".to_string(),
            interface_name: "mesh0".to_string(),
            ipc_socket_path: "/tmp/mesh.sock".to_string(),
            auto_add_routes: true,
            listen_port: 30003,
            reconnect_interval_ms: 1000,
            max_reconnect_interval_ms: 10000,
            reconnect_backoff_multiplier: 1.5,
            max_reconnect_attempts: 0,
        };

        let config = App::build_reconnect_config(&interface);

        assert_eq!(config.max_attempts, 0);
    }

    #[test]
    fn test_build_reconnect_config_large_multiplier() {
        let interface = InterfaceConfig {
            private_key: "K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=".to_string(),
            address: "10.0.0.1/24".to_string(),
            interface_name: "mesh0".to_string(),
            ipc_socket_path: "/tmp/mesh.sock".to_string(),
            auto_add_routes: true,
            listen_port: 30003,
            reconnect_interval_ms: 1000,
            max_reconnect_interval_ms: 100000,
            reconnect_backoff_multiplier: 5.0,
            max_reconnect_attempts: 5,
        };

        let config = App::build_reconnect_config(&interface);

        assert_eq!(config.backoff_multiplier, 5.0);
    }

    #[tokio::test]
    async fn test_peers_status_prefers_session_remote_endpoint() {
        let peer_keypair = KeyPair::generate();
        let (_, public_b64) = peer_keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003, 192.168.1.3:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };
        let peer_info = App::parse_peer_config(&peer_cfg).unwrap();
        let config = create_config_with_peer(peer_cfg);
        let peer_manager = Arc::new(PeerManager::new());
        peer_manager.add_peer(peer_info).unwrap();
        let session_manager = SessionManager::new(peer_manager.clone());
        let (session, other_session) = create_session_pair().await;
        let observed_addr = session.remote_addr();

        session.record_handshake_received();
        session_manager.add_session(peer_keypair.public, session);

        let peers = App::peers_status(&config, peer_manager.as_ref(), &session_manager);

        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoints, vec![observed_addr]);
        assert!(peers[0].latest_handshake_age_secs.is_some());

        other_session.close().await;
    }

    #[test]
    fn test_peers_status_falls_back_to_configured_endpoints() {
        let peer_keypair = KeyPair::generate();
        let (_, public_b64) = peer_keypair.to_base64();
        let peer_cfg = PeerConfig {
            public_key: public_b64,
            endpoint: Some("192.168.1.2:30003, 192.168.1.3:30003".to_string()),
            virtual_ip: "10.0.0.2".to_string(),
            allowed_ips: vec!["10.0.0.2/32".to_string()],
        };
        let peer_info = App::parse_peer_config(&peer_cfg).unwrap();
        let config = create_config_with_peer(peer_cfg);
        let peer_manager = Arc::new(PeerManager::new());
        let expected_endpoints = peer_info.endpoints.clone();
        peer_manager.add_peer(peer_info).unwrap();
        let session_manager = SessionManager::new(peer_manager.clone());

        let peers = App::peers_status(&config, peer_manager.as_ref(), &session_manager);

        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].endpoints, expected_endpoints);
        assert_eq!(peers[0].latest_handshake_age_secs, None);
    }
}
