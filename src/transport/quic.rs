use std::collections::HashSet;
use std::net::SocketAddr;

use anyhow::{Context, Result};
use async_stream::stream;
use ed25519_dalek::VerifyingKey;
use futures_util::Stream;
use quinn::Endpoint;

use crate::crypto::KeyPair;

use super::crypto::{make_client_config, make_server_config};

pub struct QuicEndpoint {
    endpoint: Endpoint,
    peer_keys: HashSet<VerifyingKey>,
}

impl QuicEndpoint {
    pub fn bind(
        addr: SocketAddr,
        keypair: KeyPair,
        peer_public_keys: Vec<VerifyingKey>,
    ) -> Result<Self> {
        let server_config =
            make_server_config(&keypair).context("failed to create server config")?;

        let mut endpoint =
            Endpoint::server(server_config, addr).context("failed to bind QUIC endpoint")?;

        let client_config = make_client_config(&keypair, &peer_public_keys)
            .context("failed to create client config")?;
        endpoint.set_default_client_config(client_config);

        let peer_keys: HashSet<VerifyingKey> = peer_public_keys.into_iter().collect();

        Ok(Self {
            endpoint,
            peer_keys,
        })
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

    pub fn add_peer_key(&mut self, key: VerifyingKey) {
        self.peer_keys.insert(key);
    }

    pub fn remove_peer_key(&mut self, key: &VerifyingKey) {
        self.peer_keys.remove(key);
    }
}
