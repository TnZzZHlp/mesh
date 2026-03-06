use base64::Engine;
use mesh::crypto::{self, KeyPair};
use rcgen::{CertificateParams, DistinguishedName, KeyPair as RcgenKeyPair};

#[test]
fn test_keypair_generate() {
    let keypair = KeyPair::generate();
    let (secret_b64, public_b64) = keypair.to_base64();

    assert!(!secret_b64.is_empty());
    assert!(!public_b64.is_empty());

    let decoded_secret = base64::engine::general_purpose::STANDARD
        .decode(&secret_b64)
        .unwrap();
    assert_eq!(decoded_secret.len(), 32);

    let decoded_public = base64::engine::general_purpose::STANDARD
        .decode(&public_b64)
        .unwrap();
    assert_eq!(decoded_public.len(), 32);
}

#[test]
fn test_keypair_to_from_base64() {
    let original_keypair = KeyPair::generate();
    let (secret_b64, public_b64) = original_keypair.to_base64();

    let restored_keypair = KeyPair::from_base64(&secret_b64).unwrap();
    let (restored_secret_b64, restored_public_b64) = restored_keypair.to_base64();

    assert_eq!(secret_b64, restored_secret_b64);
    assert_eq!(public_b64, restored_public_b64);
}

#[test]
fn test_keypair_from_invalid_base64() {
    let result = KeyPair::from_base64("invalid!@#$");
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("decode base64"));
}

#[test]
fn test_keypair_from_base64_invalid_length() {
    let secret_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 31]);

    let result = KeyPair::from_base64(&secret_b64);

    assert!(result.is_err());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("invalid secret key length")
    );
}

#[test]
fn test_sign_verify_success() {
    let keypair = KeyPair::generate();
    let message = b"test message";

    let signature = keypair.sign(message);
    let is_valid = crypto::verify(&keypair.public, message, &signature);

    assert!(is_valid);
}

#[test]
fn test_sign_verify_wrong_key() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();
    let message = b"test message";

    let signature = keypair1.sign(message);
    let is_valid = crypto::verify(&keypair2.public, message, &signature);

    assert!(!is_valid);
}

#[test]
fn test_sign_verify_tampered_message() {
    let keypair = KeyPair::generate();
    let message = b"original message";
    let tampered_message = b"tampered message";

    let signature = keypair.sign(message);
    let is_valid = crypto::verify(&keypair.public, tampered_message, &signature);

    assert!(!is_valid);
}

#[test]
fn test_generate_self_signed_cert() {
    let keypair = KeyPair::generate();

    let result = crypto::generate_self_signed_cert(&keypair);
    assert!(result.is_ok());

    let (cert_der, key_der) = result.unwrap();
    assert!(!cert_der.is_empty());
    assert!(!key_der.is_empty());
}

#[test]
fn test_verify_peer_cert_success() {
    let keypair = KeyPair::generate();

    let (cert_der, _key_der) = crypto::generate_self_signed_cert(&keypair).unwrap();

    let is_valid = crypto::verify_peer_cert(&cert_der, &keypair.public);
    assert!(is_valid);
}

#[test]
fn test_verify_peer_cert_wrong_key() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let (cert_der, _key_der) = crypto::generate_self_signed_cert(&keypair1).unwrap();

    let is_valid = crypto::verify_peer_cert(&cert_der, &keypair2.public);
    assert!(!is_valid);
}

#[test]
fn test_verify_peer_cert_invalid_der() {
    let keypair = KeyPair::generate();

    let is_valid = crypto::verify_peer_cert(b"definitely not a certificate", &keypair.public);

    assert!(!is_valid);
}

#[test]
fn test_verify_peer_cert_non_ed25519_certificate() {
    let expected_keypair = KeyPair::generate();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    let signing_key = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&signing_key).unwrap();

    let is_valid = crypto::verify_peer_cert(cert.der().as_ref(), &expected_keypair.public);

    assert!(!is_valid);
}
