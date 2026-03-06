use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use ed25519_dalek::VerifyingKey;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ServerConfig, SignatureScheme,
};
use rustls_pki_types::ServerName;

use crate::crypto::{self, KeyPair};

const ED25519_OID: &str = "1.3.101.112";

pub fn make_server_config(
    keypair: &KeyPair,
    peer_public_keys: &[VerifyingKey],
) -> Result<quinn::ServerConfig> {
    let (cert_der, key_der) = crypto::generate_self_signed_cert(keypair)
        .context("failed to generate self-signed certificate")?;

    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::try_from(key_der)
        .map_err(|e| anyhow::anyhow!("failed to parse private key: {}", e))?;

    let verifier = Arc::new(PublicKeyClientCertVerifier::new(peer_public_keys));

    let server_config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("failed to set protocol versions")?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)
        .context("failed to create server config")?;

    let quic_config = QuicServerConfig::try_from(Arc::new(server_config))
        .context("failed to create QUIC server config")?;

    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_config)))
}

pub fn make_client_config(
    keypair: &KeyPair,
    peer_public_keys: &[VerifyingKey],
) -> Result<quinn::ClientConfig> {
    let (cert_der, key_der) = crypto::generate_self_signed_cert(keypair)
        .context("failed to generate self-signed certificate")?;

    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::try_from(key_der)
        .map_err(|e| anyhow::anyhow!("failed to parse private key: {}", e))?;

    let verifier = Arc::new(PublicKeyServerCertVerifier::new(peer_public_keys));

    let client_config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("failed to set protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)
        .context("failed to set client auth cert")?;

    let quic_config = QuicClientConfig::try_from(Arc::new(client_config))
        .context("failed to create QUIC client config")?;

    Ok(quinn::ClientConfig::new(Arc::new(quic_config)))
}

pub fn make_endpoint_config(
    keypair: &KeyPair,
    peer_public_keys: &[VerifyingKey],
) -> Result<Arc<quinn::ServerConfig>> {
    let config = make_server_config(keypair, peer_public_keys)?;
    Ok(Arc::new(config))
}

#[derive(Debug)]
pub struct PublicKeyServerCertVerifier {
    allowed_keys: HashSet<[u8; 32]>,
}

impl PublicKeyServerCertVerifier {
    pub fn new(peer_public_keys: &[VerifyingKey]) -> Self {
        Self {
            allowed_keys: peer_public_keys.iter().map(|k| k.to_bytes()).collect(),
        }
    }
}

impl ServerCertVerifier for PublicKeyServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let cert = match x509_parser::parse_x509_certificate(end_entity) {
            Ok((_, c)) => c,
            Err(_) => {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::BadEncoding,
                ));
            }
        };

        let public_key_info = cert.public_key();
        let algorithm_oid = public_key_info.algorithm.algorithm.to_string();
        if algorithm_oid != ED25519_OID {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        let public_key_bytes = public_key_info.subject_public_key.as_ref();
        if public_key_bytes.len() != 32 {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        let key_array: [u8; 32] = public_key_bytes
            .try_into()
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        if self.allowed_keys.contains(&key_array) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        let provider = default_provider();
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        let provider = default_provider();
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
        ]
    }
}

#[derive(Debug)]
pub struct PublicKeyClientCertVerifier {
    allowed_keys: HashSet<[u8; 32]>,
}

impl PublicKeyClientCertVerifier {
    pub fn new(peer_public_keys: &[VerifyingKey]) -> Self {
        Self {
            allowed_keys: peer_public_keys.iter().map(|k| k.to_bytes()).collect(),
        }
    }
}

impl ClientCertVerifier for PublicKeyClientCertVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, RustlsError> {
        let cert = match x509_parser::parse_x509_certificate(end_entity) {
            Ok((_, c)) => c,
            Err(_) => {
                return Err(RustlsError::InvalidCertificate(
                    rustls::CertificateError::BadEncoding,
                ));
            }
        };

        let public_key_info = cert.public_key();
        let algorithm_oid = public_key_info.algorithm.algorithm.to_string();
        if algorithm_oid != ED25519_OID {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        let public_key_bytes = public_key_info.subject_public_key.as_ref();
        if public_key_bytes.len() != 32 {
            return Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }

        let key_array: [u8; 32] = public_key_bytes
            .try_into()
            .map_err(|_| RustlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        if self.allowed_keys.contains(&key_array) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(RustlsError::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        let provider = default_provider();
        verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        let provider = default_provider();
        verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
        ]
    }
}
