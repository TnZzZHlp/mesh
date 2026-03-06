use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use mesh::crypto::KeyPair;
use mesh::transport::{make_client_config, make_endpoint_config, make_server_config};

#[test]
fn test_make_server_config() {
    let keypair = KeyPair::generate();
    let peer_public_keys: Vec<ed25519_dalek::VerifyingKey> = vec![];
    let result = make_server_config(&keypair, &peer_public_keys);
    assert!(result.is_ok());
}

#[test]
fn test_make_client_config() {
    let keypair = KeyPair::generate();
    let peer_keypair = KeyPair::generate();
    let peer_public_keys = vec![peer_keypair.public];

    let result = make_client_config(&keypair, &peer_public_keys);
    assert!(result.is_ok());
}

#[test]
fn test_make_endpoint_config() {
    let keypair = KeyPair::generate();
    let peer_public_keys: Vec<ed25519_dalek::VerifyingKey> = vec![];
    let result = make_endpoint_config(&keypair, &peer_public_keys);
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_cert_verification_valid() {
    let server_keypair = KeyPair::generate();
    let client_keypair = KeyPair::generate();

    let server_config = make_server_config(&server_keypair, &[client_keypair.public]).unwrap();
    let client_config = make_client_config(&client_keypair, &[server_keypair.public]).unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let server_endpoint =
        quinn::Endpoint::server(server_config, server_addr).expect("failed to create server");

    let server_addr = server_endpoint.local_addr().unwrap();

    let mut client_endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to create client endpoint");
    client_endpoint.set_default_client_config(client_config);

    let connect_future = async { client_endpoint.connect(server_addr, "test").unwrap().await };

    let accept_future = async { server_endpoint.accept().await.unwrap().await };

    let (connection_result, accept_result) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), connect_future),
        accept_future
    );

    assert!(connection_result.is_ok());
    assert!(accept_result.is_ok());
}

#[tokio::test]
async fn test_cert_verification_unknown_key() {
    let server_keypair = KeyPair::generate();
    let client_keypair = KeyPair::generate();
    let unknown_keypair = KeyPair::generate();

    let server_config = make_server_config(&server_keypair, &[client_keypair.public]).unwrap();
    let client_config = make_client_config(&client_keypair, &[unknown_keypair.public]).unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let server_endpoint =
        quinn::Endpoint::server(server_config, server_addr).expect("failed to create server");

    let server_addr = server_endpoint.local_addr().unwrap();

    let mut client_endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to create client endpoint");
    client_endpoint.set_default_client_config(client_config);

    let connect_result = tokio::time::timeout(
        Duration::from_secs(5),
        client_endpoint.connect(server_addr, "test").unwrap(),
    )
    .await;

    assert!(connect_result.is_err() || connect_result.unwrap().is_err());
}

#[tokio::test]
async fn test_mutual_tls_handshake() {
    let server_keypair = KeyPair::generate();
    let client_keypair = KeyPair::generate();

    let server_config = make_server_config(&server_keypair, &[client_keypair.public]).unwrap();
    let client_config = make_client_config(&client_keypair, &[server_keypair.public]).unwrap();

    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    let server_endpoint =
        quinn::Endpoint::server(server_config, server_addr).expect("failed to create server");

    let server_addr = server_endpoint.local_addr().unwrap();

    let mut client_endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("failed to create client endpoint");
    client_endpoint.set_default_client_config(client_config);

    let connect_future = async { client_endpoint.connect(server_addr, "test").unwrap().await };

    let accept_future = async { server_endpoint.accept().await.unwrap().await };

    let (connection_result, accept_result) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), connect_future),
        accept_future
    );

    let connection = connection_result
        .expect("connection timeout")
        .expect("connection failed");
    let _accepted = accept_result.expect("accept failed");

    drop(connection);
    drop(client_endpoint);
    drop(server_endpoint);
}
