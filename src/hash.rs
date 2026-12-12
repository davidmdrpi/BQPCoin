//! Hashing primitives.
//!
//! BQPCoin uses exactly one hash construction everywhere: SHAKE256 with
//! domain separation, truncated to 512 bits. Under the P = BQP assumption
//! we budget for an adversary with Grover-class (quadratic) speed-ups on
//! preimage search and Brassard–Høyer–Tapp (cube-root) speed-ups on
//! collision search, so every collision-sensitive digest is 512 bits wide
//! (≥ 170-bit collision security even against BHT, 256-bit preimage
//! security against Grover).

use shake::Shake256;
use shake::{ExtendableOutput, Update, XofReader};
use std::fmt;

/// Width of every consensus digest, in bytes.
pub const HASH_LEN: usize = 64;

/// A 512-bit SHAKE256 digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash512(pub [u8; HASH_LEN]);

impl Hash512 {
    pub const ZERO: Hash512 = Hash512([0u8; HASH_LEN]);

    pub fn as_bytes(&self) -> &[u8; HASH_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        let v = from_hex(s)?;
        let arr: [u8; HASH_LEN] = v.try_into().ok()?;
        Some(Hash512(arr))
    }

    /// The leading 128 bits as a big-endian integer, used for proof-of-work.
    pub fn leading_u128(&self) -> u128 {
        u128::from_be_bytes(self.0[..16].try_into().unwrap())
    }
}

impl fmt::Debug for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash512({}…)", &self.to_hex()[..16])
    }
}

impl fmt::Display for Hash512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Domain-separated SHAKE256: `SHAKE256(len(tag) || tag || parts...)`.
///
/// Each part is written as given; callers are responsible for making the
/// concatenation unambiguous (the canonical encoder length-prefixes
/// variable-length fields).
pub fn tagged_hash(tag: &str, parts: &[&[u8]]) -> Hash512 {
    let mut out = [0u8; HASH_LEN];
    tagged_xof(tag, parts, &mut out);
    Hash512(out)
}

/// [`tagged_hash`] fed incrementally: the same digest as `tagged_hash(tag,
/// parts)` for parts given to [`Self::update`] in order, without
/// concatenating them first, so a large state (the UTXO set) streams into
/// the sponge with no buffer of its own.
pub struct TaggedHasher(Shake256);

impl TaggedHasher {
    pub fn new(tag: &str) -> Self {
        let mut h = Shake256::default();
        let tag = tag.as_bytes();
        assert!(tag.len() < 256, "domain tag too long");
        h.update(&[tag.len() as u8]);
        h.update(tag);
        TaggedHasher(h)
    }

    pub fn update(&mut self, part: &[u8]) -> &mut Self {
        self.0.update(part);
        self
    }

    pub fn finalize(self) -> Hash512 {
        let mut out = [0u8; HASH_LEN];
        self.0.finalize_xof().read(&mut out);
        Hash512(out)
    }
}

/// Domain-separated SHAKE256 with arbitrary output length.
pub fn tagged_xof(tag: &str, parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    let tag = tag.as_bytes();
    assert!(tag.len() < 256, "domain tag too long");
    h.update(&[tag.len() as u8]);
    h.update(tag);
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {

    /// The streaming hasher is `tagged_hash` however its input is split.
    #[test]
    fn tagged_hasher_matches_tagged_hash() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let whole = tagged_hash("BQPCOIN/test/v1", &[&data]);
        for split in [0, 1, 135, 136, 137, 999, 1000] {
            let mut h = TaggedHasher::new("BQPCOIN/test/v1");
            h.update(&data[..split]).update(&data[split..]);
            assert_eq!(h.finalize(), whole, "split at {split}");
        }
        let mut h = TaggedHasher::new("BQPCOIN/test/v1");
        for b in &data {
            h.update(std::slice::from_ref(b));
        }
        assert_eq!(h.finalize(), whole, "byte by byte");
        assert_eq!(
            TaggedHasher::new("BQPCOIN/empty/v1").finalize(),
            tagged_hash("BQPCOIN/empty/v1", &[])
        );
    }
    use super::*;

    #[test]
    fn domain_separation() {
        assert_ne!(tagged_hash("a", &[b"x"]), tagged_hash("b", &[b"x"]));
        // The tag length prefix prevents tag/data boundary shifting.
        assert_ne!(tagged_hash("ab", &[b"c"]), tagged_hash("a", &[b"bc"]));
    }

    #[test]
    fn hex_roundtrip() {
        let h = tagged_hash("t", &[b"hello"]);
        assert_eq!(Hash512::from_hex(&h.to_hex()), Some(h));
        assert_eq!(from_hex("zz"), None);
    }
}
