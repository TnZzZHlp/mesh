use base64::{Engine, engine::general_purpose::STANDARD};
use mesh::crypto::KeyPair;
use mesh::utils::{format_peer_id, parse_public_key};

#[test]
fn test_parse_public_key_valid() {
    let keypair = KeyPair::generate();
    let public_b64 = STANDARD.encode(keypair.public.as_bytes());

    let result = parse_public_key(&public_b64);

    assert!(result.is_ok());
    let parsed_key = result.unwrap();
    assert_eq!(parsed_key.as_bytes(), keypair.public.as_bytes());
}

#[test]
fn test_parse_public_key_invalid_base64() {
    let result = parse_public_key("not valid base64!!!");

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("failed to decode base64"));
}

#[test]
fn test_parse_public_key_wrong_length_too_short() {
    let short_bytes: [u8; 16] = [1u8; 16];
    let short_b64 = STANDARD.encode(short_bytes);

    let result = parse_public_key(&short_b64);

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid public key length"));
    assert!(err.contains("expected 32 bytes"));
    assert!(err.contains("got 16"));
}

#[test]
fn test_parse_public_key_wrong_length_too_long() {
    let long_bytes: [u8; 48] = [2u8; 48];
    let long_b64 = STANDARD.encode(long_bytes);

    let result = parse_public_key(&long_b64);

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid public key length"));
    assert!(err.contains("got 48"));
}

#[test]
fn test_parse_public_key_empty_string() {
    let empty_b64 = STANDARD.encode([]);

    let result = parse_public_key(&empty_b64);

    assert!(result.is_err());
    let err = result.unwrap_err().to_string();
    assert!(err.contains("invalid public key length"));
    assert!(err.contains("got 0"));
}

#[test]
fn test_format_peer_id() {
    let keypair = KeyPair::generate();

    let peer_id = format_peer_id(&keypair.public);

    assert!(peer_id.starts_with("peer["));
    assert!(peer_id.ends_with("]"));
    let expected_prefix = STANDARD.encode(keypair.public.as_bytes());
    let inner = &peer_id[5..peer_id.len() - 1];
    assert_eq!(inner.len(), 8);
    assert!(expected_prefix.starts_with(inner));
}

#[test]
fn test_format_peer_id_consistency() {
    let keypair = KeyPair::generate();

    let peer_id1 = format_peer_id(&keypair.public);
    let peer_id2 = format_peer_id(&keypair.public);

    assert_eq!(peer_id1, peer_id2);
}

#[test]
fn test_format_peer_id_different_keys() {
    let keypair1 = KeyPair::generate();
    let keypair2 = KeyPair::generate();

    let peer_id1 = format_peer_id(&keypair1.public);
    let peer_id2 = format_peer_id(&keypair2.public);

    assert_ne!(peer_id1, peer_id2);
}

#[test]
fn test_parse_and_format_roundtrip() {
    let keypair = KeyPair::generate();
    let public_b64 = STANDARD.encode(keypair.public.as_bytes());

    let parsed_key = parse_public_key(&public_b64).unwrap();
    let peer_id = format_peer_id(&parsed_key);

    let expected_b64 = STANDARD.encode(parsed_key.as_bytes());
    assert!(expected_b64.starts_with(&peer_id[5..peer_id.len() - 1]));
}
