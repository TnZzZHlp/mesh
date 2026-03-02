use std::io::BufReader;
use std::sync::Arc;
use std::sync::Once;

use anyhow::{Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const ALPN_MESH: &[u8] = b"mesh/1";
pub const SHARED_SERVER_NAME: &str = "localhost";

const EMBEDDED_CA_PEM: &[u8] = include_bytes!("../../certs/mesh_ca.crt.pem");
const EMBEDDED_CERT_PEM: &[u8] = include_bytes!("../../certs/mesh_shared.crt.pem");
const EMBEDDED_KEY_PEM: &[u8] = include_bytes!("../../certs/mesh_shared.key.pem");
static INSTALL_CRYPTO_PROVIDER: Once = Once::new();

fn ensure_crypto_provider() {
    INSTALL_CRYPTO_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn load_embedded_identity() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut cert_reader = BufReader::new(EMBEDDED_CERT_PEM);
    let cert_chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_reader_iter(&mut cert_reader)
            .collect::<Result<Vec<_>, _>>()
            .context("failed to parse embedded certificate chain")?;

    if cert_chain.is_empty() {
        anyhow::bail!("embedded certificate chain is empty");
    }

    let mut key_reader = BufReader::new(EMBEDDED_KEY_PEM);
    let private_key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_reader(&mut key_reader)
        .context("failed to parse embedded private key")?;

    Ok((cert_chain, private_key))
}

fn load_embedded_roots() -> Result<RootCertStore> {
    let mut ca_reader = BufReader::new(EMBEDDED_CA_PEM);
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse embedded CA certificate")?;
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .context("failed to load embedded root certificate")?;
    }
    Ok(roots)
}

pub fn shared_server_name() -> Result<ServerName<'static>> {
    let name = ServerName::try_from(SHARED_SERVER_NAME).context("invalid embedded server name")?;
    Ok(name.to_owned())
}

pub fn shared_rustls_server_config() -> Result<Arc<ServerConfig>> {
    ensure_crypto_provider();
    let (cert_chain, private_key) = load_embedded_identity()?;
    let roots = load_embedded_roots()?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("failed to build mTLS client verifier")?;

    let mut config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, private_key)
        .context("failed to build rustls server config")?;
    config.alpn_protocols = vec![ALPN_MESH.to_vec()];
    Ok(Arc::new(config))
}

pub fn shared_rustls_client_config() -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let (cert_chain, private_key) = load_embedded_identity()?;
    let roots = load_embedded_roots()?;

    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, private_key)
        .context("failed to build rustls client config")?;
    config.alpn_protocols = vec![ALPN_MESH.to_vec()];
    Ok(Arc::new(config))
}

pub fn shared_quic_server_config() -> Result<quinn::ServerConfig> {
    let rustls_server = shared_rustls_server_config()?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from((*rustls_server).clone())
            .context("failed to convert rustls server config for quic")?,
    ));
    let transport = Arc::get_mut(&mut server_config.transport)
        .context("failed to access mutable quic transport config")?;
    transport.max_concurrent_uni_streams(0_u8.into());
    Ok(server_config)
}

pub fn shared_quic_client_config() -> Result<quinn::ClientConfig> {
    let rustls_client = shared_rustls_client_config()?;
    let config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from((*rustls_client).clone())
            .context("failed to convert rustls client config for quic")?,
    ));
    Ok(config)
}

pub fn shared_tcp_acceptor() -> Result<TlsAcceptor> {
    let server = shared_rustls_server_config()?;
    Ok(TlsAcceptor::from(server))
}

pub fn shared_tcp_connector() -> Result<TlsConnector> {
    let client = shared_rustls_client_config()?;
    Ok(TlsConnector::from(client))
}
