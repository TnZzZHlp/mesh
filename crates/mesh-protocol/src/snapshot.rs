use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ed25519_dalek::SigningKey;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::cbor::{from_cbor, to_deterministic_cbor};
use crate::error::ProtocolError;
use crate::identity::{NodeId, RootKeyFingerprint, sign_with_domain, verify_with_domain};
use crate::network_id::NetworkKey;

pub const SNAPSHOT_DOMAIN: &[u8] = b"mesh-snapshot-v1";
pub const SNAPSHOT_DELEGATION_DOMAIN: &[u8] = b"mesh-snapshot-signer-delegation-v1";
pub const BOOTSTRAP_DOMAIN: &[u8] = b"mesh-bootstrap-manifest-v1";
pub const JOIN_REQUEST_DOMAIN: &[u8] = b"mesh-join-request-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemberRole {
    Member,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4Pool {
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv6Pool {
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Ipv6Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<Ipv6Addr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAssignmentConfig {
    pub ipv4_auto_assign: bool,
    #[serde(default)]
    pub ipv4_pools: Vec<Ipv4Pool>,
    pub ipv6_rfc4193: bool,
    pub ipv6_auto_assign: bool,
    #[serde(default)]
    pub ipv6_pools: Vec<Ipv6Pool>,
}

impl IpAssignmentConfig {
    pub fn from_pool_cidrs(ipv4: Vec<String>, ipv6: Vec<String>, ipv6_rfc4193: bool) -> Self {
        Self {
            ipv4_auto_assign: !ipv4.is_empty(),
            ipv4_pools: ipv4
                .into_iter()
                .map(|cidr| Ipv4Pool {
                    cidr,
                    start: None,
                    end: None,
                })
                .collect(),
            ipv6_rfc4193,
            ipv6_auto_assign: !ipv6.is_empty(),
            ipv6_pools: ipv6
                .into_iter()
                .map(|cidr| Ipv6Pool {
                    cidr,
                    start: None,
                    end: None,
                })
                .collect(),
        }
    }

    pub fn from_legacy_cidr(cidr: &str) -> Self {
        if cidr.trim().is_empty() {
            return Self::default();
        }
        Self::from_pool_cidrs(vec![cidr.trim().to_owned()], Vec::new(), false)
    }

    pub fn has_ipv6(&self) -> bool {
        self.ipv6_rfc4193 || !self.ipv6_pools.is_empty()
    }
}

/// Deterministic ZeroTier-style RFC4193 ULA `/88` prefix for a network:
/// `fd<network_uuid[0..8]>:9993::/88`.
pub fn rfc4193_prefix(network_uuid: &[u8; 16]) -> Ipv6Net {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..9].copy_from_slice(&network_uuid[0..8]);
    octets[9] = 0x99;
    octets[10] = 0x93;
    Ipv6Net::new(Ipv6Addr::from(octets), 88).expect("valid /88 prefix")
}

/// Deterministic ZeroTier-style RFC4193 ULA `/88` address for a member:
/// `fd<network_uuid[0..8]>:9993:<node_id[0..5]>/88`.
pub fn rfc4193_address(network_uuid: &[u8; 16], node_id: &NodeId) -> Ipv6Net {
    let mut octets = [0u8; 16];
    octets[0] = 0xfd;
    octets[1..9].copy_from_slice(&network_uuid[0..8]);
    octets[9] = 0x99;
    octets[10] = 0x93;
    octets[11..16].copy_from_slice(&node_id.0[0..5]);
    Ipv6Net::new(Ipv6Addr::from(octets), 88).expect("valid /88 address")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    pub node_id: NodeId,
    pub ed25519_pubkey: [u8; 32],
    pub virtual_ip: Ipv4Addr,
    pub roles: Vec<MemberRole>,
    pub nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_ips: Vec<String>,
}

impl MemberRecord {
    /// Return all effective managed IP/prefix entries for this member.
    /// Falls back to legacy `virtual_ip` + `fallback_v4_prefix` for older snapshots.
    pub fn effective_ips(&self, fallback_v4_prefix: u8) -> Vec<IpNet> {
        if !self.managed_ips.is_empty() {
            let parsed: Vec<IpNet> = self
                .managed_ips
                .iter()
                .filter_map(|s| s.parse::<IpNet>().ok())
                .collect();
            if !parsed.is_empty() {
                return parsed;
            }
        }
        if !self.virtual_ip.is_unspecified() {
            if let Ok(net) = Ipv4Net::new(self.virtual_ip, fallback_v4_prefix) {
                return vec![IpNet::V4(net)];
            }
        }
        Vec::new()
    }

    pub fn primary_ipv4(&self) -> Option<Ipv4Addr> {
        for raw in &self.managed_ips {
            if let Ok(IpNet::V4(v4)) = raw.parse::<IpNet>() {
                return Some(v4.addr());
            }
        }
        (!self.virtual_ip.is_unspecified()).then_some(self.virtual_ip)
    }

    pub fn primary_ipv6(&self) -> Option<Ipv6Addr> {
        for raw in &self.managed_ips {
            if let Ok(IpNet::V6(v6)) = raw.parse::<IpNet>() {
                return Some(v6.addr());
            }
        }
        None
    }

    pub fn has_ip(&self, ip: IpAddr) -> bool {
        if !self.managed_ips.is_empty() {
            return self
                .managed_ips
                .iter()
                .filter_map(|s| s.parse::<IpNet>().ok())
                .any(|net| net.addr() == ip);
        }
        matches!(ip, IpAddr::V4(v4) if !self.virtual_ip.is_unspecified() && self.virtual_ip == v4)
    }
}

/// Admin-approved single-owner subnet route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecord {
    pub cidr: String,
    pub gateway_node_id: NodeId,
    pub snat_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPathOverride {
    pub src_node_id: NodeId,
    pub dst_node_id: NodeId,
    pub relays: Vec<NodeId>,
}

pub fn validate_relay_path(
    src: NodeId,
    dst: NodeId,
    relays: &[NodeId],
) -> Result<(), ProtocolError> {
    if src == dst {
        return Err(ProtocolError::InvalidForward);
    }
    if relays.len() >= crate::frame::MAX_FORWARD_HOPS {
        return Err(ProtocolError::InvalidForward);
    }
    for (idx, relay) in relays.iter().enumerate() {
        if *relay == src || *relay == dst || relays[..idx].contains(relay) {
            return Err(ProtocolError::InvalidForward);
        }
    }
    Ok(())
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_path_overrides: Vec<PeerPathOverride>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_config: Option<IpAssignmentConfig>,
}

impl NetworkSnapshot {
    pub fn network_key(&self) -> NetworkKey {
        NetworkKey {
            network_uuid: self.network_uuid,
            root_fingerprint: self.root_fingerprint,
        }
    }

    pub fn effective_ip_config(&self) -> IpAssignmentConfig {
        self.ip_config
            .clone()
            .unwrap_or_else(|| IpAssignmentConfig::from_legacy_cidr(&self.network_cidr))
    }

    pub fn fallback_v4_prefix(&self) -> u8 {
        if self.ip_config.is_some() {
            return 32;
        }
        self.network_cidr
            .parse::<Ipv4Net>()
            .map(|n| n.prefix_len())
            .unwrap_or(24)
    }

    pub fn overlay_cidrs(&self) -> Vec<IpNet> {
        fn push_unique(out: &mut Vec<IpNet>, net: IpNet) {
            let trunc = net.trunc();
            if !out.contains(&trunc) {
                out.push(trunc);
            }
        }
        let cfg = self.effective_ip_config();
        let mut out = Vec::new();
        for pool in &cfg.ipv4_pools {
            if let Ok(net) = pool.cidr.parse::<Ipv4Net>() {
                push_unique(&mut out, IpNet::V4(net));
            }
        }
        if cfg.ipv6_rfc4193 {
            push_unique(&mut out, IpNet::V6(rfc4193_prefix(&self.network_uuid)));
        }
        for pool in &cfg.ipv6_pools {
            if let Ok(net) = pool.cidr.parse::<Ipv6Net>() {
                push_unique(&mut out, IpNet::V6(net));
            }
        }
        // Protect active members' retained/static prefixes (e.g., from an earlier pool before CIDR change)
        let fallback_pfx = self.fallback_v4_prefix();
        for m in &self.members {
            for net in m.effective_ips(fallback_pfx) {
                push_unique(&mut out, net);
            }
        }
        out
    }

    pub fn member_by_node_id(&self, node_id: &NodeId) -> Option<&MemberRecord> {
        self.members.iter().find(|m| &m.node_id == node_id)
    }

    pub fn member_by_ip(&self, ip: impl Into<IpAddr>) -> Option<&MemberRecord> {
        let ip = ip.into();
        self.members.iter().find(|m| m.has_ip(ip))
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
        let sig: [u8; 64] = self.root_signature.as_slice().try_into().map_err(|_| {
            ProtocolError::CryptoError("invalid delegation signature length".into())
        })?;
        let payload = Self::signing_payload(
            self.version,
            &self.network_uuid,
            &self.root_pubkey,
            &self.signer_pubkey,
            &self.purpose,
            self.issued_at,
            self.expires_at,
        )?;
        verify_with_domain(
            &self.root_pubkey,
            SNAPSHOT_DELEGATION_DOMAIN,
            &payload,
            &sig,
        )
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
        self.delegation
            .verify(expected_key, "snapshot-signer", now)?;

        let sig: [u8; 64] =
            self.signature.as_slice().try_into().map_err(|_| {
                ProtocolError::CryptoError("invalid snapshot signature length".into())
            })?;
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
        let sig: [u8; 64] =
            self.signature.as_slice().try_into().map_err(|_| {
                ProtocolError::CryptoError("invalid bootstrap signature length".into())
            })?;
        verify_with_domain(
            &self.root_pubkey,
            BOOTSTRAP_DOMAIN,
            &self.payload_cbor,
            &sig,
        )?;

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
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointCandidate {
    pub addr: SocketAddr,
    pub transport: CandidateTransport,
    pub ttl_secs: u32,
    pub observed_at: i64,
}
