use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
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
}

impl TransportKind {
    fn canonical_tag(self) -> u8 {
        match self {
            Self::Quic => 0,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub transport: TransportKind,
}

impl Endpoint {
    pub fn new_quic(addr: SocketAddr) -> Self {
        Self {
            addr,
            transport: TransportKind::Quic,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct AdvertisedRoute {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl AdvertisedRoute {
    pub fn new(network: IpAddr, prefix_len: u8) -> Result<Self> {
        let max_prefix_len = max_prefix_len(network);
        if prefix_len > max_prefix_len {
            anyhow::bail!(
                "invalid prefix length {prefix_len} for {network}; max is {max_prefix_len}"
            );
        }
        Ok(Self {
            network: mask_ip(network, prefix_len),
            prefix_len,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => mask_ipv4(ip, self.prefix_len) == network,
            (IpAddr::V6(network), IpAddr::V6(ip)) => mask_ipv6(ip, self.prefix_len) == network,
            _ => false,
        }
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        match (self.network, other.network) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                if self.prefix_len <= other.prefix_len {
                    self.contains(other.network)
                } else {
                    other.contains(self.network)
                }
            }
            _ => false,
        }
    }

    pub fn is_host_route_for(&self, ip: IpAddr) -> bool {
        self.prefix_len == max_prefix_len(ip) && self.contains(ip)
    }

    pub fn stable_cmp(left: &Self, right: &Self) -> Ordering {
        match (left.network, right.network) {
            (IpAddr::V4(l), IpAddr::V4(r)) => l
                .octets()
                .cmp(&r.octets())
                .then(left.prefix_len.cmp(&right.prefix_len)),
            (IpAddr::V6(l), IpAddr::V6(r)) => l
                .octets()
                .cmp(&r.octets())
                .then(left.prefix_len.cmp(&right.prefix_len)),
            (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
            (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
        }
    }
}

impl fmt::Display for AdvertisedRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl From<&AdvertisedRoute> for ipnet::IpNet {
    fn from(route: &AdvertisedRoute) -> Self {
        match route.network {
            IpAddr::V4(v4) => ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(v4, route.prefix_len).expect("valid ipv4 prefix"),
            ),
            IpAddr::V6(v6) => ipnet::IpNet::V6(
                ipnet::Ipv6Net::new(v6, route.prefix_len).expect("valid ipv6 prefix"),
            ),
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
}

impl From<&Endpoint> for CanonicalEndpoint {
    fn from(value: &Endpoint) -> Self {
        Self {
            addr: CanonicalSocketAddr::from(&value.addr),
            transport: value.transport.canonical_tag(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
struct CanonicalRoutePrefix {
    network: CanonicalIpAddr,
    prefix_len: u8,
}

impl From<&AdvertisedRoute> for CanonicalRoutePrefix {
    fn from(value: &AdvertisedRoute) -> Self {
        Self {
            network: CanonicalIpAddr::from(&value.network),
            prefix_len: value.prefix_len,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Archive, RkyvSerialize, RkyvDeserialize)]
struct NodeRecordUnsigned {
    node_id: [u8; 32],
    pubkey: [u8; 32],
    virtual_ip: CanonicalIpAddr,
    endpoints: Vec<CanonicalEndpoint>,
    advertise_routes: Vec<CanonicalRoutePrefix>,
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
    pub advertise_routes: Vec<AdvertisedRoute>,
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
        advertise_routes: Vec<AdvertisedRoute>,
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
            advertise_routes,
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
        Ok(())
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
            advertise_routes: self
                .advertise_routes
                .iter()
                .map(CanonicalRoutePrefix::from)
                .collect(),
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

fn max_prefix_len(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn mask_ip(ip: IpAddr, prefix_len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(mask_ipv4(v4, prefix_len)),
        IpAddr::V6(v6) => IpAddr::V6(mask_ipv6(v6, prefix_len)),
    }
}

fn mask_ipv4(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let prefix_len = prefix_len.min(32);
    let raw = u32::from(ip);
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(raw & mask)
}

fn mask_ipv6(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let prefix_len = prefix_len.min(128);
    let raw = u128::from(ip);
    let mask = if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - u128::from(prefix_len))
    };
    Ipv6Addr::from(raw & mask)
}

