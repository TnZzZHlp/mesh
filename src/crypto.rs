use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{
    Signature, Signer, SigningKey, Verifier, VerifyingKey, pkcs8::EncodePrivateKey,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair as RcgenKeyPair};

const ED25519_OID: &str = "1.3.101.112";

#[derive(Debug, Clone)]
pub struct KeyPair {
    pub secret: SigningKey,
    pub public: VerifyingKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        use rand::RngExt;
        let mut rng = rand::rng();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        let secret = SigningKey::from_bytes(&bytes);
        let public = secret.verifying_key();
        Self { secret, public }
    }

    pub fn from_base64(secret_b64: &str) -> Result<Self> {
        let bytes = STANDARD
            .decode(secret_b64)
            .context("failed to decode base64 secret key")?;

        if bytes.len() != 32 {
            bail!(
                "invalid secret key length: expected 32 bytes, got {}",
                bytes.len()
            );
        }

        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("failed to convert bytes to array"))?;

        let secret = SigningKey::from_bytes(&array);
        let public = secret.verifying_key();

        Ok(Self { secret, public })
    }

    pub fn to_base64(&self) -> (String, String) {
        let secret_b64 = STANDARD.encode(self.secret.to_bytes());
        let public_b64 = STANDARD.encode(self.public.to_bytes());
        (secret_b64, public_b64)
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.secret.sign(message)
    }
}

pub fn verify(public_key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    public_key.verify(message, signature).is_ok()
}

pub fn generate_self_signed_cert(keypair: &KeyPair) -> Result<(Vec<u8>, Vec<u8>)> {
    let public_key_bytes = keypair.public.to_bytes();

    let mut dn = DistinguishedName::new();
    dn.push(
        rcgen::DnType::CommonName,
        hex::encode(&public_key_bytes[..8]),
    );

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2034, 1, 1);

    let pkcs8_der = keypair
        .secret
        .to_pkcs8_der()
        .context("failed to encode private key to PKCS#8")?;
    let key_pair = RcgenKeyPair::try_from(pkcs8_der.as_bytes())
        .context("failed to create rcgen KeyPair from PKCS#8")?;

    let cert = params
        .self_signed(&key_pair)
        .context("failed to generate self-signed certificate")?;

    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    Ok((cert_der, key_der))
}

pub fn verify_peer_cert(cert_der: &[u8], expected_public_key: &VerifyingKey) -> bool {
    let cert = rustls_pki_types::CertificateDer::from(cert_der);

    let cert = match x509_parser::parse_x509_certificate(&cert) {
        Ok((_, c)) => c,
        Err(_) => return false,
    };

    let public_key_info = cert.public_key();

    let algorithm_oid = public_key_info.algorithm.algorithm.to_string();
    if algorithm_oid != ED25519_OID {
        return false;
    }

    let public_key_bytes = public_key_info.subject_public_key.as_ref();

    let expected_bytes = expected_public_key.to_bytes();
    expected_bytes.as_slice() == public_key_bytes
}
