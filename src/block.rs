//! Blocks, headers, Merkle commitments and proof-of-work.

use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::tx::Transaction;

/// Proof-of-work target: a header is valid if the leading 128 bits of its
/// PoW digest (see [`crate::pow`]), read big-endian, are `<= target`. 128 bits of target precision is
/// far more range than any realistic network needs.
pub type Target = u128;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub prev: Hash512,
    pub merkle_root: Hash512,
    /// Seconds since the Unix epoch.
    pub time: u64,
    pub target: Target,
    pub nonce: u64,
}

pub const HEADER_LEN: usize = 4 + 64 + 64 + 8 + 16 + 8;

impl BlockHeader {
    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.version)
            .raw(self.prev.as_bytes())
            .raw(self.merkle_root.as_bytes())
            .u64(self.time)
            .u128(self.target)
            .u64(self.nonce);
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        Ok(BlockHeader {
            version: r.u32()?,
            prev: Hash512(r.array()?),
            merkle_root: Hash512(r.array()?),
            time: r.u64()?,
            target: r.u128()?,
            nonce: r.u64()?,
        })
    }

    pub fn hash(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode(&mut w);
        tagged_hash("BQPCOIN/block/v1", &[&w.buf])
    }
}

/// Expected number of PoW evaluations to find a block at `target`.
pub fn work_for_target(target: Target) -> u128 {
    match target.checked_add(1) {
        Some(t) => (u128::MAX / t).saturating_add(1),
        None => 1,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash512 {
        self.header.hash()
    }

    pub fn compute_merkle_root(&self) -> Hash512 {
        merkle_root(&self.txs.iter().map(|t| t.wtxid()).collect::<Vec<_>>())
    }

    pub fn encode(&self, w: &mut Writer) {
        self.header.encode(w);
        w.varint(self.txs.len() as u64);
        for tx in &self.txs {
            tx.encode(w);
        }
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let header = BlockHeader::decode(r)?;
        let n = r.count(10)?;
        let mut txs = Vec::with_capacity(n);
        for _ in 0..n {
            txs.push(Transaction::decode(r)?);
        }
        Ok(Block { header, txs })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let block = Self::decode(&mut r)?;
        r.finish()?;
        Ok(block)
    }
}

/// Merkle root with domain-separated leaves and inner nodes. An unpaired
/// node is promoted unchanged to the next level rather than duplicated,
/// which avoids Bitcoin's CVE-2012-2459 ambiguity.
pub fn merkle_root(leaves: &[Hash512]) -> Hash512 {
    if leaves.is_empty() {
        return tagged_hash("BQPCOIN/merkle-empty/v1", &[]);
    }
    let mut level: Vec<Hash512> = leaves
        .iter()
        .map(|l| tagged_hash("BQPCOIN/merkle-leaf/v1", &[l.as_bytes()]))
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => tagged_hash("BQPCOIN/merkle-node/v1", &[a.as_bytes(), b.as_bytes()]),
                [a] => *a,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

/// Merkle inclusion proof for SPV-style light clients.
pub fn merkle_proof(leaves: &[Hash512], mut index: usize) -> Vec<(bool, Hash512)> {
    let mut proof = vec![];
    let mut level: Vec<Hash512> = leaves
        .iter()
        .map(|l| tagged_hash("BQPCOIN/merkle-leaf/v1", &[l.as_bytes()]))
        .collect();
    while level.len() > 1 {
        let sibling = index ^ 1;
        if sibling < level.len() {
            // (sibling_is_left, sibling)
            proof.push((sibling < index, level[sibling]));
        }
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => tagged_hash("BQPCOIN/merkle-node/v1", &[a.as_bytes(), b.as_bytes()]),
                [a] => *a,
                _ => unreachable!(),
            })
            .collect();
        index /= 2;
    }
    proof
}

pub fn verify_merkle_proof(leaf: &Hash512, proof: &[(bool, Hash512)], root: &Hash512) -> bool {
    let mut acc = tagged_hash("BQPCOIN/merkle-leaf/v1", &[leaf.as_bytes()]);
    for (left, sib) in proof {
        acc = if *left {
            tagged_hash("BQPCOIN/merkle-node/v1", &[sib.as_bytes(), acc.as_bytes()])
        } else {
            tagged_hash("BQPCOIN/merkle-node/v1", &[acc.as_bytes(), sib.as_bytes()])
        };
    }
    &acc == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash512> {
        (0..n)
            .map(|i| tagged_hash("t", &[&(i as u64).to_le_bytes()]))
            .collect()
    }

    #[test]
    fn merkle_proofs_verify_for_all_sizes() {
        for n in 1..20 {
            let l = leaves(n);
            let root = merkle_root(&l);
            for i in 0..n {
                let p = merkle_proof(&l, i);
                assert!(verify_merkle_proof(&l[i], &p, &root), "n={n} i={i}");
                assert!(!verify_merkle_proof(&l[(i + 1) % n], &p, &root) || n == 1);
            }
        }
    }

    #[test]
    fn no_duplication_ambiguity() {
        let l = leaves(3);
        let mut l4 = l.clone();
        l4.push(l[2]);
        assert_ne!(merkle_root(&l), merkle_root(&l4));
    }

    #[test]
    fn work_monotone() {
        assert!(work_for_target(1 << 100) > work_for_target(1 << 120));
        assert_eq!(work_for_target(u128::MAX), 1);
    }
}
