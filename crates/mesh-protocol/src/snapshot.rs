use std::net::{Ipv4Addr, SocketAddr};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::cbor::{from_cbor, to_deterministic_cbor};
use crate::error::ProtocolError;
use crate::identity::{
    sign_with_domain, verify_with_domain, NodeId, RootKeyFingerprint,
};
use crate::network_id::NetworkKey;

pub const SNAPSHOT_DOMAIN: &[u8] = b"mesh-snapshot-v1";
pub const SNAPSHOT_DELEGATION_DOMAIN: &[u8] = b"mesh-snapshot-signer-delegation-v1";
pub const BOOTSTRAP_DOMAIN: &[u8] = b"mesh-bootstrap-manifest-v1";
pub const JOIN_REQUEST_DOMAIN: &[u8] = b"mesh-join-request-v1";
pub const RELAY_TICKET_DOMAIN: &[u8] = b"mesh-relay-ticket-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemberRole {
    Member,
    Admin,
    Relay,
    SubnetRouter,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub node_id: NodeId,
    pub ed25519_pubkey: [u8; 32],
    pub virtual_ip: Ipv4Addr,
    pub roles: Vec<MemberRole>,
    pub nickname: Option<String>,
}

/// Admin-approved single-owner subnet route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecord {
    pub cidr: String,
    pub gateway_node_id: NodeId,
    pub snat_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayRecord {
    pub node_id: NodeId,
    pub control_addrs: Vec<SocketAddr>,
    pub data_addrs: Vec<SocketAddr>,
}

/// Network policy snapshot signed by the controller's delegated snapshot signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSnapshot {
    pub version: u8,
    pub network_uuid: [u8; 16],
    pub root_fingerprint: RootKeyFingerprint,
    pub revision: u64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub inner_mtu: u16,
    pub network_cidr: String,
    pub members: Vec<MemberRecord>,
    pub routes: Vec<RouteRecord>,
    pub relays: Vec<RelayRecord>,
}

impl NetworkSnapshot {
    pub fn network_key(&self) -> NetworkKey {
        NetworkKey {
            network_uuid: self.network_uuid,
            root_fingerprint: self.root_fingerprint,
        }
    }

    pub fn member_by_node_id(&self, node_id: &NodeId) -> Option<&MemberRecord> {
        self.members.iter().find(|m| &m.node_id == node_id)
    }

    pub fn member_by_ip(&self, ip: Ipv4Addr) -> Option<&MemberRecord> {
        self.members.iter().find(|m| m.virtual_ip == ip)
    }
}

/// Delegation certificate: Root key signs the operational snapshot signer public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerDelegation {
    pub version: u8,
    pub network_uuid: [u8; 16],
    pub root_pubkey: [u8; 32],
    pub signer_pubkey: [u8; 32],
    pub purpose: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub root_signature: Vec<u8>, // 64 bytes
}

impl SignerDelegation {
    pub fn create(
        root_key: &SigningKey,
        network_uuid: [u8; 16],
        signer_pubkey: [u8; 32],
        purpose: impl Into<String>,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<Self, ProtocolError> {
        let root_pubkey = root_key.verifying_key().to_bytes();
        let purpose = purpose.into();
        let payload = Self::signing_payload(
            1,
            &network_uuid,
            &root_pubkey,
            &signer_pubkey,
            &purpose,
            issued_at,
            expires_at,
        )?;
        let sig = sign_with_domain(root_key, SNAPSHOT_DELEGATION_DOMAIN, &payload);
        Ok(Self {
            version: 1,
            network_uuid,
            root_pubkey,
            signer_pubkey,
            purpose,
            issued_at,
            expires_at,
            root_signature: sig.to_vec(),
        })
    }

    pub fn verify(
        &self,
        expected_key: &NetworkKey,
        expected_purpose: &str,
        now: i64,
    ) -> Result<(), ProtocolError> {
        if self.version != 1 {
            return Err(ProtocolError::UnsupportedVersion(self.version));
        }
        if self.network_uuid != expected_key.network_uuid {
            return Err(ProtocolError::CryptoError(
                "delegation network_uuid mismatch".into(),
            ));
        }
        let fp = RootKeyFingerprint::from_ed25519_pubkey_bytes(&self.root_pubkey);
        if fp != expected_key.root_fingerprint {
            return Err(ProtocolError::CryptoError(
                "delegation root_pubkey does not match pinned root fingerprint".into(),
            ));
        }
        if self.purpose != expected_purpose {
            return Err(ProtocolError::CryptoError(format!(
                "delegation purpose mismatch: expected {expected_purpose}, got {}",
                self.purpose
            )));
        }
        if now > self.expires_at {
            return Err(ProtocolError::Expired {
                expires_at: self.expires_at,
                now,
            });
        }
        let sig: [u8; 64] = self
            .root_signature
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::CryptoError("invalid delegation signature length".into()))?;
        let payload = Self::signing_payload(
            self.version,
            &self.network_uuid,
            &self.root_pubkey,
            &self.signer_pubkey,
            &self.purpose,
            self.issued_at,
            self.expires_at,
        )?;
        verify_with_domain(&self.root_pubkey, SNAPSHOT_DELEGATION_DOMAIN, &payload, &sig)
    }

    fn signing_payload(
        version: u8,
        network_uuid: &[u8; 16],
        root_pubkey: &[u8; 32],
        signer_pubkey: &[u8; 32],
        purpose: &str,
        issued_at: i64,
        expires_at: i64,
    ) -> Result<Vec<u8>, ProtocolError> {
        #[derive(Serialize)]
        struct Body<'a> {
            version: u8,
            network_uuid: &'a [u8; 16],
            root_pubkey: &'a [u8; 32],
            signer_pubkey: &'a [u8; 32],
            purpose: &'a str,
            issued_at: i64,
            expires_at: i64,
        }
        to_deterministic_cbor(&Body {
            version,
            network_uuid,
            root_pubkey,
            signer_pubkey,
            purpose,
            issued_at,
            expires_at,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSnapshot {
    pub payload_cbor: Vec<u8>,
    pub delegation: SignerDelegation,
    pub signature: Vec<u8>, // 64 bytes
}

/// Tracks the highest seen revision and exact bytes for anti-rollback verification.
#[derive(Debug, Clone, Default)]
pub struct SnapshotVerifierState {
    pub max_revision: u64,
    pub last_payload_cbor: Option<Vec<u8>>,
}

impl SignedSnapshot {
    pub fn sign(
        snapshot: &NetworkSnapshot,
        snapshot_signing_key: &SigningKey,
        delegation: SignerDelegation,
    ) -> Result<Self, ProtocolError> {
        let payload_cbor = to_deterministic_cbor(snapshot)?;
        let sig = sign_with_domain(snapshot_signing_key, SNAPSHOT_DOMAIN, &payload_cbor);
        Ok(Self {
            payload_cbor,
            delegation,
            signature: sig.to_vec(),
        })
    }

    pub fn verify(
        &self,
        expected_key: &NetworkKey,
        now: i64,
        state: Option<&mut SnapshotVerifierState>,
    ) -> Result<NetworkSnapshot, ProtocolError> {
        self.delegation.verify(expected_key, "snapshot-signer", now)?;

        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::CryptoError("invalid snapshot signature length".into()))?;
        verify_with_domain(
            &self.delegation.signer_pubkey,
            SNAPSHOT_DOMAIN,
            &self.payload_cbor,
            &sig,
        )?;

        let snapshot: NetworkSnapshot = from_cbor(&self.payload_cbor)?;
        if snapshot.version != 1 {
            return Err(ProtocolError::UnsupportedVersion(snapshot.version));
        }
        if snapshot.network_key() != *expected_key {
            return Err(ProtocolError::CryptoError(
                "snapshot network_key mismatch".into(),
            ));
        }
        if now > snapshot.expires_at {
            return Err(ProtocolError::Expired {
                expires_at: snapshot.expires_at,
                now,
            });
        }

        if let Some(st) = state {
            if snapshot.revision < st.max_revision {
                return Err(ProtocolError::RevisionRollback {
                    got: snapshot.revision,
                    seen: st.max_revision,
                });
            }
            if snapshot.revision == st.max_revision
                && let Some(prev) = &st.last_payload_cbor
                && prev != &self.payload_cbor
            {
                return Err(ProtocolError::ConflictingRevision(snapshot.revision));
            }
            st.max_revision = snapshot.revision;
            st.last_payload_cbor = Some(self.payload_cbor.clone());
        }

        Ok(snapshot)
    }
}

/// Signed bootstrap manifest returned by Iroh bootstrap or manual bootstrap endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapManifest {
    pub version: u8,
    pub network_uuid: [u8; 16],
    pub root_fingerprint: RootKeyFingerprint,
    pub control_urls: Vec<String>,
    pub control_cert_spki_sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBootstrapManifest {
    pub payload_cbor: Vec<u8>,
    pub root_pubkey: [u8; 32],
    pub signature: Vec<u8>, // 64 bytes
}

impl SignedBootstrapManifest {
    pub fn sign(
        manifest: &BootstrapManifest,
        root_key: &SigningKey,
    ) -> Result<Self, ProtocolError> {
        let payload_cbor = to_deterministic_cbor(manifest)?;
        let sig = sign_with_domain(root_key, BOOTSTRAP_DOMAIN, &payload_cbor);
        Ok(Self {
            payload_cbor,
            root_pubkey: root_key.verifying_key().to_bytes(),
            signature: sig.to_vec(),
        })
    }

    pub fn verify(
        &self,
        expected_key: &NetworkKey,
        now: i64,
    ) -> Result<BootstrapManifest, ProtocolError> {
        let fp = RootKeyFingerprint::from_ed25519_pubkey_bytes(&self.root_pubkey);
        if fp != expected_key.root_fingerprint {
            return Err(ProtocolError::CryptoError(
                "bootstrap manifest root_pubkey mismatch".into(),
            ));
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::CryptoError("invalid bootstrap signature length".into()))?;
        verify_with_domain(&self.root_pubkey, BOOTSTRAP_DOMAIN, &self.payload_cbor, &sig)?;

        let manifest: BootstrapManifest = from_cbor(&self.payload_cbor)?;
        if manifest.version != 1 {
            return Err(ProtocolError::UnsupportedVersion(manifest.version));
        }
        if manifest.network_uuid != expected_key.network_uuid
            || manifest.root_fingerprint != expected_key.root_fingerprint
        {
            return Err(ProtocolError::CryptoError(
                "bootstrap manifest network key mismatch".into(),
            ));
        }
        if now > manifest.expires_at {
            return Err(ProtocolError::Expired {
                expires_at: manifest.expires_at,
                now,
            });
        }
        Ok(manifest)
    }
}

/// Short-lived candidate reachability advertised via control plane (stored separately from snapshots).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CandidateTransport {
    Quic,
    Tcp,
    RelayTcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointCandidate {
    pub addr: SocketAddr,
    pub transport: CandidateTransport,
    pub relay_node_id: Option<NodeId>,
    pub ttl_secs: u32,
    pub observed_at: i64,
}

/// Single-use, short-lived, peer-bound relay ticket issued by the controller or relay authorization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    pub version: u8,
    pub network_uuid: [u8; 16],
    pub ticket_id: [u8; 16],
    pub relay_node_id: NodeId,
    pub initiator_node_id: NodeId,
    pub responder_node_id: NodeId,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayTicket {
    pub payload_cbor: Vec<u8>,
    pub signer_pubkey: [u8; 32],
    pub signature: Vec<u8>,
}

impl SignedRelayTicket {
    pub fn sign(ticket: &RelayTicket, signer_key: &SigningKey) -> Result<Self, ProtocolError> {
        let payload_cbor = to_deterministic_cbor(ticket)?;
        let sig = sign_with_domain(signer_key, RELAY_TICKET_DOMAIN, &payload_cbor);
        Ok(Self {
            payload_cbor,
            signer_pubkey: signer_key.verifying_key().to_bytes(),
            signature: sig.to_vec(),
        })
    }

    pub fn verify(
        &self,
        expected_signer_pubkey: &[u8; 32],
        expected_network_uuid: &[u8; 16],
        expected_relay: &NodeId,
        now: i64,
    ) -> Result<RelayTicket, ProtocolError> {
        if &self.signer_pubkey != expected_signer_pubkey {
            return Err(ProtocolError::CryptoError("unexpected relay ticket signer".into()));
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ProtocolError::CryptoError("invalid relay ticket sig len".into()))?;
        verify_with_domain(&self.signer_pubkey, RELAY_TICKET_DOMAIN, &self.payload_cbor, &sig)?;
        let ticket: RelayTicket = from_cbor(&self.payload_cbor)?;
        if ticket.version != 1 {
            return Err(ProtocolError::UnsupportedVersion(ticket.version));
        }
        if &ticket.network_uuid != expected_network_uuid {
            return Err(ProtocolError::CryptoError("cross-network relay ticket rejected".into()));
        }
        if &ticket.relay_node_id != expected_relay {
            return Err(ProtocolError::CryptoError("relay_node_id mismatch".into()));
        }
        if now > ticket.expires_at {
            return Err(ProtocolError::Expired {
                expires_at: ticket.expires_at,
                now,
            });
        }
        Ok(ticket)
    }
}
