use std::fmt;
use std::str::FromStr;

use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::ProtocolError;
use crate::identity::RootKeyFingerprint;

pub const NETWORK_ID_VERSION: u8 = 1;
const NETWORK_ID_PREFIX: &str = "mesh1-";
const RAW_LEN: usize = 1 + 16 + 32 + 32; // version + uuid + root_fp + bootstrap_endpoint_id = 81
const CHECKSUM_LEN: usize = 4;
const TOTAL_LEN: usize = RAW_LEN + CHECKSUM_LEN; // 85 bytes -> 136 base32 chars

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Immutable primary key of a network: (128-bit random UUID, controller root key fingerprint).
/// Changing the controller's Iroh bootstrap endpoint ID does NOT change the NetworkKey.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkKey {
    pub network_uuid: [u8; 16],
    pub root_fingerprint: RootKeyFingerprint,
}

impl NetworkKey {
    pub fn uuid_hex(&self) -> String {
        hex::encode(self.network_uuid)
    }
}

impl fmt::Debug for NetworkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NetworkKey(uuid={}, root={:?})",
            hex::encode(&self.network_uuid[..6]),
            self.root_fingerprint
        )
    }
}

/// Shareable Network ID containing version, 128-bit random network UUID,
/// controller root public key fingerprint, and optional Iroh Endpoint ID (32 bytes).
/// Encoded as Crockford Base32 with 4-byte SHA-256 checksum (`mesh1-...`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkId {
    pub version: u8,
    pub network_uuid: [u8; 16],
    pub root_fingerprint: RootKeyFingerprint,
    pub bootstrap_endpoint_id: [u8; 32],
}

impl NetworkId {
    pub fn new_random(
        root_fingerprint: RootKeyFingerprint,
        bootstrap_endpoint_id: [u8; 32],
    ) -> Self {
        let mut uuid = [0u8; 16];
        rand::rng().fill_bytes(&mut uuid);
        Self {
            version: NETWORK_ID_VERSION,
            network_uuid: uuid,
            root_fingerprint,
            bootstrap_endpoint_id,
        }
    }

    pub fn key(&self) -> NetworkKey {
        NetworkKey {
            network_uuid: self.network_uuid,
            root_fingerprint: self.root_fingerprint,
        }
    }

    pub fn has_bootstrap_endpoint(&self) -> bool {
        self.bootstrap_endpoint_id != [0u8; 32]
    }

    pub fn with_bootstrap_endpoint(&self, endpoint_id: [u8; 32]) -> Self {
        let mut next = *self;
        next.bootstrap_endpoint_id = endpoint_id;
        next
    }

    pub fn encode(&self) -> String {
        let mut raw = [0u8; TOTAL_LEN];
        raw[0] = self.version;
        raw[1..17].copy_from_slice(&self.network_uuid);
        raw[17..49].copy_from_slice(&self.root_fingerprint.0);
        raw[49..81].copy_from_slice(&self.bootstrap_endpoint_id);
        let checksum = compute_checksum(&raw[..RAW_LEN]);
        raw[RAW_LEN..].copy_from_slice(&checksum);

        let b32 = crockford_encode(&raw);
        let mut out = String::with_capacity(NETWORK_ID_PREFIX.len() + b32.len() + b32.len() / 8);
        out.push_str(NETWORK_ID_PREFIX);
        for (i, ch) in b32.chars().enumerate() {
            if i > 0 && i % 8 == 0 {
                out.push('-');
            }
            out.push(ch);
        }
        out
    }

    pub fn decode(input: &str) -> Result<Self, ProtocolError> {
        let s = input.trim();
        let rest = s
            .strip_prefix(NETWORK_ID_PREFIX)
            .or_else(|| s.strip_prefix("MESH1-"))
            .ok_or_else(|| {
                ProtocolError::InvalidNetworkId("missing 'mesh1-' prefix".to_string())
            })?;
        let cleaned: String = rest
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .collect();
        let raw = crockford_decode(&cleaned)?;
        if raw.len() != TOTAL_LEN {
            return Err(ProtocolError::InvalidNetworkId(format!(
                "expected {TOTAL_LEN} decoded bytes, got {}",
                raw.len()
            )));
        }
        let expected_checksum = compute_checksum(&raw[..RAW_LEN]);
        if raw[RAW_LEN..] != expected_checksum {
            return Err(ProtocolError::InvalidNetworkId(
                "checksum mismatch".to_string(),
            ));
        }
        let version = raw[0];
        if version != NETWORK_ID_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }
        let mut network_uuid = [0u8; 16];
        network_uuid.copy_from_slice(&raw[1..17]);
        let mut root_fp = [0u8; 32];
        root_fp.copy_from_slice(&raw[17..49]);
        let mut bootstrap_endpoint_id = [0u8; 32];
        bootstrap_endpoint_id.copy_from_slice(&raw[49..81]);
        Ok(Self {
            version,
            network_uuid,
            root_fingerprint: RootKeyFingerprint(root_fp),
            bootstrap_endpoint_id,
        })
    }
}

impl fmt::Display for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for NetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NetworkId({})", self.encode())
    }
}

impl FromStr for NetworkId {
    type Err = ProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode(s)
    }
}

fn compute_checksum(data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut h = Sha256::new();
    h.update(b"mesh-netid-checksum-v1");
    h.update(data);
    let digest = h.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn crockford_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

fn crockford_decode(s: &str) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in s.chars() {
        let val: u8 = match ch.to_ascii_uppercase() {
            '0' | 'O' => 0,
            '1' | 'I' | 'L' => 1,
            '2' => 2,
            '3' => 3,
            '4' => 4,
            '5' => 5,
            '6' => 6,
            '7' => 7,
            '8' => 8,
            '9' => 9,
            'A' => 10,
            'B' => 11,
            'C' => 12,
            'D' => 13,
            'E' => 14,
            'F' => 15,
            'G' => 16,
            'H' => 17,
            'J' => 18,
            'K' => 19,
            'M' => 20,
            'N' => 21,
            'P' => 22,
            'Q' => 23,
            'R' => 24,
            'S' => 25,
            'T' => 26,
            'V' => 27,
            'W' => 28,
            'X' => 29,
            'Y' => 30,
            'Z' => 31,
            other => {
                return Err(ProtocolError::InvalidNetworkId(format!(
                    "invalid Crockford Base32 char: '{other}'"
                )));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    Ok(out)
}
