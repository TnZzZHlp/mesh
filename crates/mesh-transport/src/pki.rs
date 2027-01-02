use std::sync::Arc;

use ed25519_dalek::SigningKey;
use mesh_protocol::{DeviceIdentity, NodeId};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType,
};
use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use x509_parser::oid_registry::OID_SIG_ED25519;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroize;

use crate::error::TransportError;

pub const ALPN_MESH_DATA: &[u8] = b"mesh-data/1";
pub const ALPN_MESH_CONTROL: &[u8] = b"mesh-control/1";

/// Build the strict v0.1 CryptoProvider: TLS 1.3 + X25519MLKEM768 ONLY.
/// Pure X25519 / classic-only key exchange is disabled with no silent downgrade.
pub fn hybrid_pq_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider
        .cipher_suites
        .sort_by_key(|s| s.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Test-only classic X25519-only CryptoProvider used to verify rejection of classic-only peers.
pub fn classic_only_crypto_provider_for_test() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    Arc::new(provider)
}

/// Internal per-network operational CA (Ed25519).
pub struct NetworkCa {
    ca_cert_der: CertificateDer<'static>,
    ca_cert_pem: String,
    ca_key_pem: String,
}

impl Drop for NetworkCa {
    fn drop(&mut self) {
        self.ca_key_pem.zeroize();
    }
}

impl NetworkCa {
    pub fn generate(network_label: &str) -> Result<Self, TransportError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("mesh-ca-{network_label}"));
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519)
            .map_err(|e| TransportError::Cert(format!("ca keygen: {e}")))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| TransportError::Cert(format!("ca self-sign: {e}")))?;

        Ok(Self {
            ca_cert_der: cert.der().clone(),
            ca_cert_pem: cert.pem(),
            ca_key_pem: key_pair.serialize_pem(),
        })
    }

    pub fn from_pem(ca_cert_pem: &str, ca_key_pem: &str) -> Result<Self, TransportError> {
        let mut reader = std::io::BufReader::new(ca_cert_pem.as_bytes());
        let certs: Vec<CertificateDer<'static>> =
            rustls_pki_types::pem::PemObject::pem_reader_iter(&mut reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TransportError::Cert(format!("parse ca cert pem: {e}")))?;
        let ca_cert_der = certs
            .into_iter()
            .next()
            .ok_or_else(|| TransportError::Cert("empty ca cert pem".into()))?;
        Ok(Self {
            ca_cert_der,
            ca_cert_pem: ca_cert_pem.to_string(),
            ca_key_pem: ca_key_pem.to_string(),
        })
    }

    pub fn cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    pub fn cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    /// Issue a mutual-TLS member leaf certificate bound to the member's long-term Ed25519 identity.
    pub fn issue_member_cert(
        &self,
        member_identity: &DeviceIdentity,
    ) -> Result<MemberCertBundle, TransportError> {
        let member_key_pem = member_identity
            .to_pkcs8_pem()
            .map_err(|e| TransportError::Cert(e.to_string()))?;
        let member_key_pair = KeyPair::from_pem(&member_key_pem)
            .map_err(|e| TransportError::Cert(format!("member keypair from pem: {e}")))?;
        let ca_key_pair = KeyPair::from_pem(&self.ca_key_pem)
            .map_err(|e| TransportError::Cert(format!("ca keypair from pem: {e}")))?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key_pair)
            .map_err(|e| TransportError::Cert(format!("issuer from ca cert: {e}")))?;

        let node_id = member_identity.node_id();
        let dns_name = node_dns_name(&node_id);

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, node_id.to_hex());
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            SanType::DnsName(
                dns_name
                    .try_into()
                    .map_err(|e| TransportError::Cert(format!("san dns: {e}")))?,
            ),
            SanType::DnsName(
                "mesh.local"
                    .try_into()
                    .map_err(|e| TransportError::Cert(format!("san mesh.local: {e}")))?,
            ),
        ];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];

        let leaf_cert = params
            .signed_by(&member_key_pair, &issuer)
            .map_err(|e| TransportError::Cert(format!("sign member cert: {e}")))?;

        Ok(MemberCertBundle {
            node_id,
            ca_cert_der: self.ca_cert_der.clone(),
            leaf_cert_der: leaf_cert.der().clone(),
            leaf_key_der: member_key_pair.serialize_der(),
        })
    }

    /// Sign a member's PKCS#10 CSR without ever seeing the member's private key.
    /// Verifies that the CSR's Ed25519 public key matches `expected_pubkey` and issues a leaf cert
    /// with the deterministic `<node_id>.node.mesh.local` SAN.
    pub fn sign_member_csr(
        &self,
        csr_pem: &str,
        expected_pubkey: &[u8; 32],
    ) -> Result<(CertificateDer<'static>, CertificateDer<'static>), TransportError> {
        let mut csr_params = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| TransportError::Cert(format!("invalid CSR pem: {e}")))?;
        let csr_pub = csr_params.public_key.der_bytes();
        if csr_pub != expected_pubkey {
            return Err(TransportError::Cert(
                "CSR public key does not match approved member Ed25519 public key".into(),
            ));
        }

        let node_id = NodeId::from_ed25519_pubkey_bytes(expected_pubkey);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, node_id.to_hex());
        csr_params.params.distinguished_name = dn;
        csr_params.params.subject_alt_names = vec![
            SanType::DnsName(
                node_dns_name(&node_id)
                    .try_into()
                    .map_err(|e| TransportError::Cert(format!("san dns: {e}")))?,
            ),
            SanType::DnsName(
                "mesh.local"
                    .try_into()
                    .map_err(|e| TransportError::Cert(format!("san mesh.local: {e}")))?,
            ),
        ];
        csr_params.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr_params.params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];

        let ca_key_pair = KeyPair::from_pem(&self.ca_key_pem)
            .map_err(|e| TransportError::Cert(format!("ca keypair: {e}")))?;
        let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key_pair)
            .map_err(|e| TransportError::Cert(format!("issuer: {e}")))?;
        let leaf = csr_params
            .signed_by(&issuer)
            .map_err(|e| TransportError::Cert(format!("sign csr: {e}")))?;
        Ok((leaf.der().clone(), self.ca_cert_der.clone()))
    }

    /// Issue a certificate for an arbitrary Ed25519 SigningKey (e.g., HTTPS control server).
    pub fn issue_cert_for_key(
        &self,
        signing_key: &SigningKey,
        dns_names: &[&str],
    ) -> Result<MemberCertBundle, TransportError> {
        let id = DeviceIdentity::from_secret_bytes(signing_key.to_bytes());
        let mut bundle = self.issue_member_cert(&id)?;
        if !dns_names.is_empty() {
            let member_key_pem = id
                .to_pkcs8_pem()
                .map_err(|e| TransportError::Cert(e.to_string()))?;
            let member_key_pair = KeyPair::from_pem(&member_key_pem)
                .map_err(|e| TransportError::Cert(format!("keypair: {e}")))?;
            let ca_key_pair = KeyPair::from_pem(&self.ca_key_pem)
                .map_err(|e| TransportError::Cert(format!("ca keypair: {e}")))?;
            let issuer = Issuer::from_ca_cert_pem(&self.ca_cert_pem, ca_key_pair)
                .map_err(|e| TransportError::Cert(format!("issuer: {e}")))?;

            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, id.node_id().to_hex());
            params.distinguished_name = dn;
            let mut sans = vec![SanType::DnsName(
                node_dns_name(&id.node_id())
                    .try_into()
                    .map_err(|e| TransportError::Cert(format!("san: {e}")))?,
            )];
            for &name in dns_names {
                sans.push(SanType::DnsName(
                    name.try_into()
                        .map_err(|e| TransportError::Cert(format!("san {name}: {e}")))?,
                ));
            }
            params.subject_alt_names = sans;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![
                ExtendedKeyUsagePurpose::ClientAuth,
                ExtendedKeyUsagePurpose::ServerAuth,
            ];
            let leaf = params
                .signed_by(&member_key_pair, &issuer)
                .map_err(|e| TransportError::Cert(format!("sign cert: {e}")))?;
            bundle.leaf_cert_der = leaf.der().clone();
        }
        Ok(bundle)
    }
}

#[derive(Clone)]
pub struct MemberCertBundle {
    pub node_id: NodeId,
    pub ca_cert_der: CertificateDer<'static>,
    pub leaf_cert_der: CertificateDer<'static>,
    pub leaf_key_der: Vec<u8>,
}

impl Drop for MemberCertBundle {
    fn drop(&mut self) {
        self.leaf_key_der.zeroize();
    }
}

impl std::fmt::Debug for MemberCertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberCertBundle")
            .field("node_id", &self.node_id)
            .field("leaf_key_der", &"[REDACTED]")
            .finish()
    }
}

/// Extract the PKCS#8 DER private key bytes directly from a `DeviceIdentity` without signing a CSR.
pub fn extract_pkcs8_der(identity: &DeviceIdentity) -> Result<Vec<u8>, TransportError> {
    let mut key_pem = identity
        .to_pkcs8_pem()
        .map_err(|e| TransportError::Cert(e.to_string()))?;
    let kp = KeyPair::from_pem(&key_pem)
        .map_err(|e| TransportError::Cert(format!("keypair from pem: {e}")))?;
    key_pem.zeroize();
    Ok(kp.serialize_der())
}

/// Create a PKCS#10 CSR PEM locally from the device's Ed25519 identity.
/// The private key stays strictly on the device.
pub fn create_member_csr_pem(
    identity: &DeviceIdentity,
) -> Result<(String, Vec<u8>), TransportError> {
    let mut key_pem = identity
        .to_pkcs8_pem()
        .map_err(|e| TransportError::Cert(e.to_string()))?;
    let kp = KeyPair::from_pem(&key_pem)
        .map_err(|e| TransportError::Cert(format!("keypair from pem: {e}")))?;
    key_pem.zeroize();
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, identity.node_id().to_hex());
    params.distinguished_name = dn;
    let csr = params
        .serialize_request(&kp)
        .map_err(|e| TransportError::Cert(format!("create csr: {e}")))?;
    let pem = csr
        .pem()
        .map_err(|e| TransportError::Cert(format!("csr pem: {e}")))?;
    Ok((pem, kp.serialize_der()))
}

/// Deterministic DNS SAN for a NodeId: `<first-32-hex>.<last-32-hex>.node.mesh.local`
/// (split into two 32-char labels to comply with RFC 1035's 63-char DNS label limit while preserving full 256-bit ID).
pub fn node_dns_name(node_id: &NodeId) -> String {
    let h = node_id.to_hex();
    format!("{}.{}.node.mesh.local", &h[..32], &h[32..])
}

pub fn server_name_for_node(node_id: &NodeId) -> Result<ServerName<'static>, TransportError> {
    ServerName::try_from(node_dns_name(node_id))
        .map_err(|e| TransportError::Tls(format!("invalid server name: {e}")))
}

/// Re-derive the peer's NodeId strictly from its verified X.509 leaf certificate's Ed25519 public key.
/// Never trust a peer-claimed NodeId or certificate CN without deriving from the public key.
pub fn extract_node_id_from_cert_der(cert_der: &[u8]) -> Result<NodeId, TransportError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| TransportError::Cert(format!("x509 parse failed: {e}")))?;
    let spki = cert.public_key();
    if spki.algorithm.algorithm != OID_SIG_ED25519 {
        return Err(TransportError::Cert(format!(
            "expected Ed25519 SPKI algorithm OID (1.3.101.112), got {}",
            spki.algorithm.algorithm
        )));
    }
    let raw_key = spki.subject_public_key.data.as_ref();
    if raw_key.len() != 32 {
        return Err(TransportError::Cert(format!(
            "expected 32-byte Ed25519 public key in leaf cert, got {} bytes",
            raw_key.len()
        )));
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(raw_key);
    Ok(NodeId::from_ed25519_pubkey_bytes(&pubkey))
}

/// Build a mutual-TLS 1.3 ServerConfig enforcing X25519MLKEM768 and no 0-RTT/resumption.
pub fn build_server_config(
    bundle: &MemberCertBundle,
    alpn: &[u8],
) -> Result<Arc<ServerConfig>, TransportError> {
    build_server_config_with_provider(bundle, alpn, hybrid_pq_crypto_provider())
}

pub fn build_server_config_with_provider(
    bundle: &MemberCertBundle,
    alpn: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ServerConfig>, TransportError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(bundle.ca_cert_der.clone())
        .map_err(|e| TransportError::Cert(format!("add ca root: {e}")))?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| TransportError::Tls(format!("client verifier: {e}")))?;

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bundle.leaf_key_der.clone()));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("tls13: {e}")))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![bundle.leaf_cert_der.clone()], key)
        .map_err(|e| TransportError::Tls(format!("server cert: {e}")))?;

    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.max_early_data_size = 0;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    if alpn == ALPN_MESH_DATA {
        cfg.enable_secret_extraction = true;
    }
    Ok(Arc::new(cfg))
}

/// Build a mutual-TLS 1.3 ClientConfig enforcing X25519MLKEM768 and no 0-RTT/resumption.
pub fn build_client_config(
    bundle: &MemberCertBundle,
    alpn: &[u8],
) -> Result<Arc<ClientConfig>, TransportError> {
    build_client_config_with_provider(bundle, alpn, hybrid_pq_crypto_provider())
}

pub fn build_client_config_with_provider(
    bundle: &MemberCertBundle,
    alpn: &[u8],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>, TransportError> {
    let mut roots = RootCertStore::empty();
    roots
        .add(bundle.ca_cert_der.clone())
        .map_err(|e| TransportError::Cert(format!("add ca root: {e}")))?;

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bundle.leaf_key_der.clone()));
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("tls13: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![bundle.leaf_cert_der.clone()], key)
        .map_err(|e| TransportError::Tls(format!("client cert: {e}")))?;

    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = Resumption::disabled();
    if alpn == ALPN_MESH_DATA {
        cfg.enable_secret_extraction = true;
    }
    Ok(Arc::new(cfg))
}

/// Compute SHA-256 over the raw DER-encoded SubjectPublicKeyInfo of an X.509 certificate.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], TransportError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| TransportError::Cert(format!("x509 parse failed: {e}")))?;
    let mut h = Sha256::new();
    h.update(cert.public_key().raw);
    Ok(h.finalize().into())
}

/// Build a control-plane TLS 1.3 ServerConfig enforcing X25519MLKEM768 (ALPN `mesh-control/1`,
/// no 0-RTT/resumption). Client auth is performed via Ed25519 signatures inside the binary RPC.
pub fn build_control_server_config(
    leaf_cert_der: CertificateDer<'static>,
    leaf_key_der: Vec<u8>,
) -> Result<Arc<ServerConfig>, TransportError> {
    let provider = hybrid_pq_crypto_provider();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key_der));
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("control tls13: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert_der], key)
        .map_err(|e| TransportError::Tls(format!("control server cert: {e}")))?;
    cfg.alpn_protocols = vec![ALPN_MESH_CONTROL.to_vec()];
    cfg.max_early_data_size = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedSpkiVerifier {
    expected_spki_sha256: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedSpkiVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = cert_spki_sha256(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if actual != self.expected_spki_sha256 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a control-plane TLS 1.3 ClientConfig enforcing X25519MLKEM768 (ALPN `mesh-control/1`)
/// and pinning the controller's SPKI SHA-256 from the root-signed BootstrapManifest.
pub fn build_control_client_config_pinned(
    expected_spki_sha256: [u8; 32],
) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = hybrid_pq_crypto_provider();
    let verifier = Arc::new(PinnedSpkiVerifier {
        expected_spki_sha256,
        provider: provider.clone(),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("control client tls13: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN_MESH_CONTROL.to_vec()];
    cfg.enable_early_data = false;
    cfg.resumption = Resumption::disabled();
    Ok(Arc::new(cfg))
}
