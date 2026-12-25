use crate::{
    NodeId, ProtocolError, RootKeyFingerprint, cbor::*, sign_with_domain, verify_with_domain,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

pub const RELEASE_MANIFEST_DOMAIN: &[u8] = b"mesh-release-manifest-v1";
pub const CHUNK_LIMIT: u32 = 512 * 1024;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifactMeta {
    pub target: String,
    pub sha256: [u8; 32],
    pub size: u64,
    pub filename: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub release_seq: u64,
    pub version: String,
    pub git_commit: String,
    pub published_at: i64,
    pub notes: String,
    pub artifacts: Vec<ReleaseArtifactMeta>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub payload_cbor: Vec<u8>,
    pub signature: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeUpgradeStatus {
    pub node_id: NodeId,
    pub version: String,
    pub git_commit: String,
    pub target: String,
    pub self_update_supported: bool,
    pub phase: UpgradePhase,
    pub active_job_id: Option<i64>,
    pub detail: String,
    pub updated_at: i64,
    pub controller: bool,
    pub relay: bool,
    pub exit_node: Option<NodeId>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeDirective {
    pub job_id: i64,
    pub manifest: SignedReleaseManifest,
    pub drain_wait_secs: u32,
    pub rollback: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePolicy {
    pub enabled: bool,
    pub interval_secs: u32,
    pub source: String,
    pub batch_size: u32,
    pub drain_wait_secs: u32,
}
impl Default for UpgradePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: 3600,
            source: String::new(),
            batch_size: 2,
            drain_wait_secs: 6,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradePhase {
    Idle,
    Downloading,
    Verifying,
    Draining,
    Switching,
    HealthChecking,
    RolledBack,
    Failed,
}
impl ReleaseManifest {
    pub fn sign(&self, key: &SigningKey) -> Result<SignedReleaseManifest, ProtocolError> {
        SignedReleaseManifest::sign(self, key)
    }
}
impl SignedReleaseManifest {
    pub fn sign(manifest: &ReleaseManifest, key: &SigningKey) -> Result<Self, ProtocolError> {
        let payload_cbor = to_deterministic_cbor(manifest)?;
        let signature = sign_with_domain(key, RELEASE_MANIFEST_DOMAIN, &payload_cbor).to_vec();
        Ok(SignedReleaseManifest {
            payload_cbor,
            signature,
        })
    }
    pub fn verify_root(
        &self,
        root: [u8; 32],
        fp: RootKeyFingerprint,
        min_seq: u64,
    ) -> Result<ReleaseManifest, ProtocolError> {
        let key = VerifyingKey::from_bytes(&root)
            .map_err(|e| ProtocolError::CryptoError(e.to_string()))?;
        if RootKeyFingerprint::from_verifying_key(&key) != fp {
            return Err(ProtocolError::CryptoError("root mismatch".into()));
        }
        self.verify(&key, min_seq)
    }
    pub fn verify(
        &self,
        key: &VerifyingKey,
        min_seq: u64,
    ) -> Result<ReleaseManifest, ProtocolError> {
        verify_with_domain(
            key.as_bytes(),
            RELEASE_MANIFEST_DOMAIN,
            &self.payload_cbor,
            self.signature
                .as_slice()
                .try_into()
                .map_err(|_| ProtocolError::CryptoError("signature length".into()))?,
        )?;
        let m: ReleaseManifest = from_cbor(&self.payload_cbor)?;
        if m.release_seq < min_seq {
            return Err(ProtocolError::RevisionRollback {
                got: m.release_seq,
                seen: min_seq,
            });
        }
        Ok(m)
    }
}
#[test]
fn release_authentication() {
    let k = SigningKey::from_bytes(&[4; 32]);
    let m = ReleaseManifest {
        release_seq: 5,
        version: "1".into(),
        git_commit: String::new(),
        published_at: 1,
        notes: String::new(),
        artifacts: vec![],
    };
    let mut s = m.sign(&k).unwrap();
    assert_eq!(s.verify(&k.verifying_key(), 5).unwrap(), m);
    assert!(s.verify(&k.verifying_key(), 6).is_err());
    s.payload_cbor[0] ^= 1;
    assert!(s.verify(&k.verifying_key(), 0).is_err());
}
