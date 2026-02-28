use std::fmt;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    pub fn from_pubkey(pubkey: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(pubkey);
        let digest = hasher.finalize();
        let mut out = [0_u8; 32];
        out.copy_from_slice(&digest);
        Self(out)
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0[..6] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransportKind {
    Quic,
    TcpRelayCapable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NatType {
    Unknown,
    Cone,
    Symmetric,
}

impl TransportKind {
    fn canonical_tag(self) -> u8 {
        match self {
            Self::Quic => 0,
            Self::TcpRelayCapable => 1,
        }
    }
}

impl NatType {
    fn canonical_tag(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Cone => 1,
            Self::Symmetric => 2,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub transport: TransportKind,
    pub nat: NatType,
    pub observed_addrs: Vec<SocketAddr>,
    pub private_addrs: Vec<SocketAddr>,
}

impl Endpoint {
    pub fn new_quic(addr: SocketAddr) -> Self {
        Self {
            addr,
            transport: TransportKind::Quic,
            nat: NatType::Unknown,
            observed_addrs: Vec::new(),
            private_addrs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
enum CanonicalIpAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl From<&IpAddr> for CanonicalIpAddr {
    fn from(value: &IpAddr) -> Self {
        match value {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => Self::V6(v6.octets()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
struct CanonicalSocketAddr {
    ip: CanonicalIpAddr,
    port: u16,
}

impl From<&SocketAddr> for CanonicalSocketAddr {
    fn from(value: &SocketAddr) -> Self {
        Self {
            ip: CanonicalIpAddr::from(&value.ip()),
            port: value.port(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
struct CanonicalEndpoint {
    addr: CanonicalSocketAddr,
    transport: u8,
    nat: u8,
    observed_addrs: Vec<CanonicalSocketAddr>,
    private_addrs: Vec<CanonicalSocketAddr>,
}

impl From<&Endpoint> for CanonicalEndpoint {
    fn from(value: &Endpoint) -> Self {
        Self {
            addr: CanonicalSocketAddr::from(&value.addr),
            transport: value.transport.canonical_tag(),
            nat: value.nat.canonical_tag(),
            observed_addrs: value
                .observed_addrs
                .iter()
                .map(CanonicalSocketAddr::from)
                .collect(),
            private_addrs: value
                .private_addrs
                .iter()
                .map(CanonicalSocketAddr::from)
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
struct NodeRecordUnsigned {
    node_id: [u8; 32],
    pubkey: [u8; 32],
    virtual_ip: CanonicalIpAddr,
    endpoints: Vec<CanonicalEndpoint>,
    epoch: u64,
    ts_ms: u64,
    features: u32,
    hostname: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub node_id: NodeId,
    pub pubkey: [u8; 32],
    pub virtual_ip: IpAddr,
    pub endpoints: Vec<Endpoint>,
    pub epoch: u64,
    pub ts_ms: u64,
    pub features: u32,
    pub hostname: Option<String>,
    pub sig: Vec<u8>,
}

impl NodeRecord {
    pub fn new(
        virtual_ip: IpAddr,
        endpoints: Vec<Endpoint>,
        epoch: u64,
        ts_ms: u64,
        features: u32,
        hostname: Option<String>,
    ) -> Self {
        Self {
            node_id: NodeId([0; 32]),
            pubkey: [0; 32],
            virtual_ip,
            endpoints,
            epoch,
            ts_ms,
            features,
            hostname,
            sig: Vec::new(),
        }
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<()> {
        self.pubkey = key.verifying_key().to_bytes();
        self.node_id = NodeId::from_pubkey(&self.pubkey);
        let payload = self.canonical_bytes()?;
        let signature = key.sign(&payload);
        self.sig = signature.to_bytes().to_vec();
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        let expected = NodeId::from_pubkey(&self.pubkey);
        if self.node_id != expected {
            anyhow::bail!(
                "node_id mismatch: record={} expected={}",
                self.node_id,
                expected
            );
        }

        let key = VerifyingKey::from_bytes(&self.pubkey).context("invalid verifying key bytes")?;
        let signature_bytes: [u8; 64] = self
            .sig
            .as_slice()
            .try_into()
            .context("invalid signature length")?;
        let signature = Signature::from_bytes(&signature_bytes);
        let payload = self.canonical_bytes()?;
        key.verify(&payload, &signature)
            .context("node record signature verification failed")
    }

    pub fn is_newer_than(&self, old: &Self) -> bool {
        (self.epoch, self.ts_ms) > (old.epoch, old.ts_ms)
    }

    pub fn digest(&self) -> super::gossip::GossipDigest {
        super::gossip::GossipDigest {
            node_id: self.node_id,
            epoch: self.epoch,
            ts_ms: self.ts_ms,
        }
    }

    pub fn has_endpoint(&self, addr: SocketAddr) -> bool {
        self.endpoints.iter().any(|e| e.addr == addr)
    }

    pub fn add_endpoint(&mut self, endpoint: Endpoint) {
        if !self.has_endpoint(endpoint.addr) {
            self.endpoints.push(endpoint);
        }
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let raw = NodeRecordUnsigned {
            node_id: self.node_id.0,
            pubkey: self.pubkey,
            virtual_ip: CanonicalIpAddr::from(&self.virtual_ip),
            endpoints: self.endpoints.iter().map(CanonicalEndpoint::from).collect(),
            epoch: self.epoch,
            ts_ms: self.ts_ms,
            features: self.features,
            hostname: self.hostname.clone(),
        };
        let encoded = rkyv::to_bytes::<rkyv::rancor::Error>(&raw)
            .context("failed to encode node record payload with rkyv")?;
        Ok(encoded.as_ref().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};

    use super::*;

    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn test_record() -> NodeRecord {
        NodeRecord::new(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            vec![Endpoint {
                addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 2, 3, 4), 4444)),
                transport: TransportKind::Quic,
                nat: NatType::Unknown,
                observed_addrs: vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(203, 0, 113, 10),
                    41000,
                ))],
                private_addrs: vec![SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(192, 168, 1, 20),
                    11000,
                ))],
            }],
            1,
            1000,
            0,
            Some("test-node".to_string()),
        )
    }

    #[test]
    fn record_sign_and_verify() {
        let key = test_key();
        let mut record = test_record();
        record.sign(&key).unwrap();
        record.verify().unwrap();
    }

    #[test]
    fn record_verify_fails_if_tampered() {
        let key = test_key();
        let mut record = test_record();
        record.sign(&key).unwrap();
        record.ts_ms += 1;
        let err = record.verify().unwrap_err();
        assert!(
            err.to_string()
                .contains("node record signature verification failed")
        );
    }

    #[test]
    fn compare_newer_version() {
        let mut old = test_record();
        old.epoch = 2;
        old.ts_ms = 10;

        let mut new = test_record();
        new.epoch = 2;
        new.ts_ms = 11;
        assert!(new.is_newer_than(&old));
    }

    #[test]
    fn supports_ipv6_virtual_address() {
        let mut record = NodeRecord::new(IpAddr::V6(Ipv6Addr::LOCALHOST), vec![], 1, 1000, 0, None);
        record.sign(&test_key()).unwrap();
        record.verify().unwrap();
        assert!(matches!(record.virtual_ip, IpAddr::V6(_)));
    }
}
