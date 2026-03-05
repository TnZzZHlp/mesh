use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::KeyPair;
use ed25519_dalek::{Signature, VerifyingKey};
use rkyv::{Archive, Archived, Deserialize, Serialize};

#[derive(Archive, Deserialize, Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRecord {
    pub public_key_bytes: [u8; 32],
    pub virtual_ip: IpAddr,
    pub epoch: u64,
    pub ts_ms: u32,
    pub signature_bytes: [u8; 64],
}

impl NodeRecord {
    pub fn new(keypair: &KeyPair, virtual_ip: IpAddr) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before Unix epoch");
        let epoch = now.as_secs();
        let ts_ms = now.subsec_millis();

        let data = Self::build_sign_data(&keypair.public, virtual_ip, epoch, ts_ms);
        let signature = keypair.sign(&data);

        Self {
            public_key_bytes: keypair.public.to_bytes(),
            virtual_ip,
            epoch,
            ts_ms,
            signature_bytes: signature.to_bytes(),
        }
    }

    pub fn public_key(&self) -> VerifyingKey {
        VerifyingKey::from_bytes(&self.public_key_bytes).expect("invalid public key bytes")
    }

    pub fn signature(&self) -> Signature {
        Signature::from_bytes(&self.signature_bytes)
    }

    pub fn verify(&self) -> bool {
        let public_key = match VerifyingKey::from_bytes(&self.public_key_bytes) {
            Ok(pk) => pk,
            Err(_) => return false,
        };
        let data = Self::build_sign_data(&public_key, self.virtual_ip, self.epoch, self.ts_ms);
        let signature = Signature::from_bytes(&self.signature_bytes);
        crate::crypto::verify(&public_key, &data, &signature)
    }

    pub fn is_newer_than(&self, other: &NodeRecord) -> bool {
        match self.epoch.cmp(&other.epoch) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => self.ts_ms > other.ts_ms,
        }
    }

    fn build_sign_data(
        public_key: &VerifyingKey,
        virtual_ip: IpAddr,
        epoch: u64,
        ts_ms: u32,
    ) -> Vec<u8> {
        let mut data = Vec::with_capacity(32 + 16 + 8 + 4);
        data.extend_from_slice(&public_key.to_bytes());
        match virtual_ip {
            IpAddr::V4(ip) => {
                data.extend_from_slice(&ip.octets());
                data.extend_from_slice(&[0u8; 12]);
            }
            IpAddr::V6(ip) => {
                data.extend_from_slice(&ip.octets());
            }
        }
        data.extend_from_slice(&epoch.to_be_bytes());
        data.extend_from_slice(&ts_ms.to_be_bytes());
        data
    }
}

pub fn serialize(record: &NodeRecord) -> Vec<u8> {
    rkyv::to_bytes::<rkyv::rancor::Error>(record)
        .expect("failed to serialize NodeRecord")
        .into_vec()
}

pub fn deserialize(bytes: &[u8]) -> Result<NodeRecord, rkyv::rancor::Error> {
    let archived = rkyv::access::<Archived<NodeRecord>, rkyv::rancor::Error>(bytes)?;
    rkyv::deserialize::<NodeRecord, rkyv::rancor::Error>(archived)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_sign_data_deterministic() {
        let keypair = KeyPair::generate();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();

        let data1 = NodeRecord::build_sign_data(&keypair.public, ip, 1000, 500);
        let data2 = NodeRecord::build_sign_data(&keypair.public, ip, 1000, 500);

        assert_eq!(data1, data2);
    }

    #[test]
    fn test_build_sign_data_ipv4_vs_ipv6() {
        let keypair = KeyPair::generate();
        let ipv4: IpAddr = "10.0.0.1".parse().unwrap();
        let ipv6: IpAddr = "::1".parse().unwrap();

        let data_v4 = NodeRecord::build_sign_data(&keypair.public, ipv4, 1000, 500);
        let data_v6 = NodeRecord::build_sign_data(&keypair.public, ipv6, 1000, 500);

        assert_ne!(data_v4, data_v6);
    }
}
