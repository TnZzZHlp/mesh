use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use mesh::crypto::KeyPair;
use mesh::transport::crypto::{PublicKeyClientCertVerifier, PublicKeyServerCertVerifier};
use mesh::transport::{make_client_config, make_endpoint_config, make_server_config};
use rcgen::{CertificateParams, DistinguishedName, KeyPair as RcgenKeyPair};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::{CertificateError, Error as RustlsError};

fn self_signed_cert_for(keypair: &KeyPair) -> CertificateDer<'static> {
    let (cert_der, _) = mesh::crypto::generate_self_signed_cert(keypair).unwrap();
    CertificateDer::from(cert_der)
}

fn non_ed25519_cert() -> CertificateDer<'static> {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    let signing_key = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&signing_key).unwrap();
    CertificateDer::from(cert.der().to_vec())
}

fn invalid_cert_der() -> CertificateDer<'static> {
    CertificateDer::from(b"definitely not a certificate".to_vec())
}

fn assert_bad_encoding(error: RustlsError) {
    assert!(matches!(
        error,
        RustlsError::InvalidCertificate(CertificateError::BadEncoding)
    ));
}

fn assert_unknown_issuer(error: RustlsError) {
    assert!(matches!(
        error,
        RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)
    ));
}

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

#[test]
fn test_server_cert_verifier_rejects_invalid_der() {
    let allowed = KeyPair::generate();
    let verifier = PublicKeyServerCertVerifier::new(&[allowed.public]);
    let server_name = ServerName::try_from("mesh.test").unwrap();

    let result = ServerCertVerifier::verify_server_cert(
        &verifier,
        &invalid_cert_der(),
        &[],
        &server_name,
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_bad_encoding(result.unwrap_err());
}

#[test]
fn test_server_cert_verifier_rejects_non_ed25519_cert() {
    let allowed = KeyPair::generate();
    let verifier = PublicKeyServerCertVerifier::new(&[allowed.public]);
    let server_name = ServerName::try_from("mesh.test").unwrap();

    let result = ServerCertVerifier::verify_server_cert(
        &verifier,
        &non_ed25519_cert(),
        &[],
        &server_name,
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_bad_encoding(result.unwrap_err());
}

#[test]
fn test_server_cert_verifier_rejects_unknown_key() {
    let server_keypair = KeyPair::generate();
    let allowed_keypair = KeyPair::generate();
    let verifier = PublicKeyServerCertVerifier::new(&[allowed_keypair.public]);
    let server_name = ServerName::try_from("mesh.test").unwrap();

    let result = ServerCertVerifier::verify_server_cert(
        &verifier,
        &self_signed_cert_for(&server_keypair),
        &[],
        &server_name,
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_unknown_issuer(result.unwrap_err());
}

#[test]
fn test_client_cert_verifier_rejects_invalid_der() {
    let allowed = KeyPair::generate();
    let verifier = PublicKeyClientCertVerifier::new(&[allowed.public]);

    let result = ClientCertVerifier::verify_client_cert(
        &verifier,
        &invalid_cert_der(),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_bad_encoding(result.unwrap_err());
}

#[test]
fn test_client_cert_verifier_rejects_non_ed25519_cert() {
    let allowed = KeyPair::generate();
    let verifier = PublicKeyClientCertVerifier::new(&[allowed.public]);

    let result = ClientCertVerifier::verify_client_cert(
        &verifier,
        &non_ed25519_cert(),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_bad_encoding(result.unwrap_err());
}

#[test]
fn test_client_cert_verifier_rejects_unknown_key() {
    let client_keypair = KeyPair::generate();
    let allowed_keypair = KeyPair::generate();
    let verifier = PublicKeyClientCertVerifier::new(&[allowed_keypair.public]);

    let result = ClientCertVerifier::verify_client_cert(
        &verifier,
        &self_signed_cert_for(&client_keypair),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(0)),
    );

    assert_unknown_issuer(result.unwrap_err());
}
