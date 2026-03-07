use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::VerifyingKey;

pub fn parse_public_key(s: &str) -> Result<VerifyingKey> {
    let bytes = STANDARD
        .decode(s)
        .context("failed to decode base64 public key")?;

    if bytes.len() != 32 {
        anyhow::bail!(
            "invalid public key length: expected 32 bytes, got {}",
            bytes.len()
        );
    }

    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("failed to convert bytes to array"))?;

    VerifyingKey::from_bytes(&array).context("failed to construct VerifyingKey")
}

pub fn format_peer_id(peer_key: &VerifyingKey) -> String {
    let encoded = STANDARD.encode(peer_key.as_bytes());
    let end = encoded.len().min(8);
    format!("peer[{}]", &encoded[..end])
}

pub fn encode_public_key(peer_key: &VerifyingKey) -> String {
    STANDARD.encode(peer_key.as_bytes())
}
