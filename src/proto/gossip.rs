use std::collections::HashMap;

use ed25519_dalek::VerifyingKey;
use rkyv::{Archive, Deserialize, Serialize};

use crate::proto::NodeRecord;

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipDigest {
    pub entries: Vec<DigestEntry>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct DigestEntry {
    pub public_key_bytes: [u8; 32],
    pub epoch: u64,
    pub ts_ms: u32,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipPull {
    pub requested_keys: Vec<[u8; 32]>,
}

#[derive(Archive, Deserialize, Serialize, Debug, Clone, PartialEq, Eq)]
pub struct GossipPush {
    pub records: Vec<NodeRecord>,
}

impl GossipDigest {
    pub fn from_records(records: &[NodeRecord]) -> Self {
        let entries = records.iter().map(DigestEntry::from_record).collect();
        Self { entries }
    }

    pub fn contains(&self, public_key_bytes: &[u8; 32]) -> bool {
        self.entries
            .iter()
            .any(|entry| &entry.public_key_bytes == public_key_bytes)
    }

    pub fn get(&self, public_key_bytes: &[u8; 32]) -> Option<&DigestEntry> {
        self.entries
            .iter()
            .find(|entry| &entry.public_key_bytes == public_key_bytes)
    }
}

impl DigestEntry {
    pub fn from_record(record: &NodeRecord) -> Self {
        Self {
            public_key_bytes: record.public_key_bytes,
            epoch: record.epoch,
            ts_ms: record.ts_ms,
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(&self.public_key_bytes).expect("invalid public key bytes")
    }

    pub fn is_newer_than(&self, other: &DigestEntry) -> bool {
        match self.epoch.cmp(&other.epoch) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self.ts_ms > other.ts_ms,
        }
    }
}

pub fn diff_digests(local: &GossipDigest, remote: &GossipDigest) -> Vec<[u8; 32]> {
    let mut remote_entries = HashMap::with_capacity(remote.entries.len());
    for entry in &remote.entries {
        remote_entries
            .entry(entry.public_key_bytes)
            .or_insert(entry);
    }

    local
        .entries
        .iter()
        .filter(|entry| match remote_entries.get(&entry.public_key_bytes) {
            None => true,
            Some(remote_entry) => entry.is_newer_than(remote_entry),
        })
        .map(|entry| entry.public_key_bytes)
        .collect()
}
