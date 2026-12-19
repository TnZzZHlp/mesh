use std::fmt;
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ProtocolError;

const NODE_ID_DOMAIN: &[u8] = b"mesh-node-id-v1";
const ROOT_FP_DOMAIN: &[u8] = b"mesh-root-key-v1";

/// 256-bit Node ID derived deterministically from a long-term Ed25519 public key.
/// Never trusted from peer self-reporting; always re-derived from verified TLS leaf public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        Self::from_ed25519_pubkey_bytes(vk.as_bytes())
    }

    pub fn from_ed25519_pubkey_bytes(pubkey: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(NODE_ID_DOMAIN);
        h.update(pubkey);
        let out: [u8; 32] = h.finalize().into();
        Self(out)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 8-byte compact tag derived from NodeId prefix for ForwardV2 wire headers.
    pub fn tag(&self) -> [u8; 8] {
        self.0[..8].try_into().unwrap()
    }

    /// Short 12-hex-char prefix for human display only. Never use for auth/routing/approval.
    pub fn short_hex(&self) -> String {
        hex::encode(&self.0[..6])
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({}..)", self.short_hex())
    }
}

impl FromStr for NodeId {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = hex::decode(s.trim())
            .map_err(|e| ProtocolError::InvalidNodeId(format!("invalid hex: {e}")))?;
        if bytes.len() != 32 {
            return Err(ProtocolError::InvalidNodeId(format!(
                "expected 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

/// 256-bit fingerprint of a network's root Ed25519 signing public key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RootKeyFingerprint(pub [u8; 32]);

impl RootKeyFingerprint {
    pub fn from_verifying_key(vk: &VerifyingKey) -> Self {
        Self::from_ed25519_pubkey_bytes(vk.as_bytes())
    }

    pub fn from_ed25519_pubkey_bytes(pubkey: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(ROOT_FP_DOMAIN);
        h.update(pubkey);
        Self(h.finalize().into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for RootKeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for RootKeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RootKeyFingerprint({}..)", hex::encode(&self.0[..6]))
    }
}

/// Long-term Ed25519 device identity keypair.
/// Private key material is never printed in Debug or Display.
pub struct DeviceIdentity {
    signing_key: SigningKey,
    node_id: NodeId,
}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("node_id", &self.node_id)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl DeviceIdentity {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Self::from_secret_bytes(secret)
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        Self {
            signing_key,
            node_id,
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn to_pkcs8_pem(&self) -> Result<String, ProtocolError> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|z| z.to_string())
            .map_err(|e| ProtocolError::CryptoError(format!("pkcs8 encode failed: {e}")))
    }

    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, ProtocolError> {
        let signing_key = SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| ProtocolError::CryptoError(format!("pkcs8 decode failed: {e}")))?;
        let node_id = NodeId::from_verifying_key(&signing_key.verifying_key());
        Ok(Self {
            signing_key,
            node_id,
        })
    }

    pub fn sign_domain(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        sign_with_domain(&self.signing_key, domain, payload)
    }
}

pub fn sign_with_domain(key: &SigningKey, domain: &[u8], payload: &[u8]) -> [u8; 64] {
    let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
    msg.extend_from_slice(domain);
    msg.push(0);
    msg.extend_from_slice(payload);
    key.sign(&msg).to_bytes()
}

pub fn verify_with_domain(
    pubkey: &[u8; 32],
    domain: &[u8],
    payload: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), ProtocolError> {
    let vk = VerifyingKey::from_bytes(pubkey)
        .map_err(|e| ProtocolError::CryptoError(format!("invalid ed25519 pubkey: {e}")))?;
    let sig = Signature::from_bytes(sig_bytes);
    let mut msg = Vec::with_capacity(domain.len() + 1 + payload.len());
    msg.extend_from_slice(domain);
    msg.push(0);
    msg.extend_from_slice(payload);
    vk.verify(&msg, &sig)
        .map_err(|e| ProtocolError::CryptoError(format!("signature verification failed: {e}")))
}
