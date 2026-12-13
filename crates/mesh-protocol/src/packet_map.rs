use std::hash::{BuildHasher, Hasher, RandomState};

pub type PacketMap<K, V> = std::collections::HashMap<K, V, PacketHash>;

#[derive(Clone)]
pub struct PacketHash(u64);

impl Default for PacketHash {
    fn default() -> Self {
        Self(RandomState::new().build_hasher().finish())
    }
}

impl BuildHasher for PacketHash {
    type Hasher = PacketHasher;

    #[inline]
    fn build_hasher(&self) -> PacketHasher {
        PacketHasher(self.0)
    }
}

pub struct PacketHasher(u64);

impl Hasher for PacketHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0.rotate_left(5) ^ value).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_ne_bytes(word));
        }
    }
}
