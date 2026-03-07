use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use async_stream::stream;
use ed25519_dalek::VerifyingKey;
use futures_util::Stream;
use quinn::{Endpoint, EndpointConfig, TransportConfig, default_runtime};
use socket2::{Domain, Protocol, Socket, Type};

use crate::crypto::KeyPair;

use super::crypto::{make_client_config, make_server_config};

#[derive(Clone)]
pub struct QuicEndpoint {
    endpoint: Endpoint,
    peer_keys: Arc<std::sync::Mutex<HashSet<VerifyingKey>>>,
}

impl QuicEndpoint {
    pub fn bind(
        addr: SocketAddr,
        keypair: KeyPair,
        peer_public_keys: Vec<VerifyingKey>,
    ) -> Result<Self> {
        let server_config = make_server_config(&keypair, &peer_public_keys)
            .context("failed to create server config")?;

        let socket = Self::bind_socket(addr).context("failed to bind QUIC UDP socket")?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            runtime,
        )
        .context("failed to bind QUIC endpoint")?;

        let mut transport_config = TransportConfig::default();
        transport_config.keep_alive_interval(Some(Duration::from_secs(5)));
        transport_config.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));

        let client_config = make_client_config(&keypair, &peer_public_keys)
            .context("failed to create client config")?;
        let mut client_config = client_config;
        client_config.transport_config(Arc::new(transport_config));
        endpoint.set_default_client_config(client_config);

        let peer_keys: HashSet<VerifyingKey> = peer_public_keys.into_iter().collect();

        Ok(Self {
            endpoint,
            peer_keys: Arc::new(std::sync::Mutex::new(peer_keys)),
        })
    }

    fn bind_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;

        if addr.is_ipv6() {
            socket.set_only_v6(false)?;
        }

        socket.bind(&addr.into())?;

        Ok(socket.into())
    }

    pub async fn connect(&self, peer_addr: SocketAddr) -> Result<quinn::Connection> {
        let connection = self
            .endpoint
            .connect(peer_addr, "mesh")?
            .await
            .context("failed to establish QUIC connection")?;

        Ok(connection)
    }

    pub fn accept(&self) -> impl Stream<Item = Result<quinn::Connection>> + '_ {
        stream! {
            while let Some(incoming) = self.endpoint.accept().await {
                match incoming.accept() {
                    Ok(conn) => {
                        match conn.await {
                            Ok(connection) => yield Ok(connection),
                            Err(e) => yield Err(e).context("failed to accept connection"),
                        }
                    }
                    Err(e) => {
                        yield Err(e).context("connection attempt failed");
                    }
                }
            }
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint
            .local_addr()
            .context("failed to get local address")
    }

    pub fn add_peer_key(&self, key: VerifyingKey) {
        self.peer_keys.lock().unwrap().insert(key);
    }

    pub fn remove_peer_key(&self, key: &VerifyingKey) {
        self.peer_keys.lock().unwrap().remove(key);
    }
}
