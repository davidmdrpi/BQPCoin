//! BTC snapshot eligibility: which snapshot outputs count as **exposed**
//! (ARCHITECTURE.md §6). Groundwork for the consensus side of claims, which
//! does not exist yet.
//!
//! # Exposure is a property of the key, not the address
//!
//! One private key controls outputs in several formats, and they all derive
//! from the same public key:
//! * P2PKH, which commits to HASH160 of the compressed or the uncompressed
//!   encoding;
//! * native P2WPKH, which commits to HASH160 of the compressed encoding;
//! * P2SH-P2WPKH, which commits to HASH160 of `0x00 0x14 ‖` that key hash.
//!
//! Spending any one of them reveals the public key. Adversary A then
//! computes the private key and could claim every *other* output of that
//! key, even ones whose own address was never used. So an output is
//! unexposed only if its key was never revealed anywhere on chain, in any
//! format. The unexposed-output claims (`stark::claim`,
//! `stark::p2sh_p2wpkh`) must only be offered for such outputs. Outputs of
//! a revealed key fall under the exposed-key policy instead.
//!
//! [`classify`] applies that rule. Given every public key revealed on chain,
//! in either encoding, it derives the output hashes each key determines and
//! flags the matching snapshot outputs.

use crate::stark::{hash160, p2sh_p2wpkh, secp256k1};

/// A single-key output format a BTC snapshot can contain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputKind {
    /// HASH160 of a compressed key.
    P2pkhCompressed,
    /// HASH160 of an uncompressed key.
    P2pkhUncompressed,
    /// HASH160 of a compressed key (witness v0).
    P2wpkh,
    /// HASH160 of the P2WPKH redeem script.
    P2shP2wpkh,
}

/// A snapshot output, as the hash its script commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotOutput {
    pub kind: OutputKind,
    pub hash: [u8; 20],
}

/// Whether a snapshot output's key was revealed on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// The key was never revealed: the unexposed-output claims apply.
    Unexposed,
    /// The key was revealed (in this or another output's format): the
    /// exposed-key policy applies.
    Exposed,
}

/// Every output a public key (in either SEC1 encoding) determines, in each
/// format. `None` if the bytes aren't a valid public key.
pub fn outputs_of_key(public_key: &[u8]) -> Option<Vec<SnapshotOutput>> {
    let pt = secp256k1::parse_public_key(public_key)?;
    let compressed = hash160::hash160(&secp256k1::compress(&pt));
    // HASH160 of the 65-byte encoding: two SHA-256 blocks, so not through
    // the one-block gadget's reference.
    let uncompressed = hash160_any(&secp256k1::uncompress(&pt));
    let script = hash160::hash160(&p2sh_p2wpkh::redeem_script(&compressed));
    Some(vec![
        SnapshotOutput {
            kind: OutputKind::P2pkhCompressed,
            hash: compressed,
        },
        SnapshotOutput {
            kind: OutputKind::P2pkhUncompressed,
            hash: uncompressed,
        },
        SnapshotOutput {
            kind: OutputKind::P2wpkh,
            hash: compressed,
        },
        SnapshotOutput {
            kind: OutputKind::P2shP2wpkh,
            hash: script,
        },
    ])
}

/// HASH160 of a message of any length.
fn hash160_any(msg: &[u8]) -> [u8; 20] {
    use crate::stark::{ripemd160, sha256};
    ripemd160::ripemd160_short(&sha256::sha256(msg))
}

/// Classify snapshot outputs given every public key revealed on chain.
/// Keys that don't parse are ignored: they reveal nothing usable.
pub fn classify(outputs: &[SnapshotOutput], revealed_keys: &[&[u8]]) -> Vec<Exposure> {
    let exposed: std::collections::HashSet<(OutputKind, [u8; 20])> = revealed_keys
        .iter()
        .filter_map(|k| outputs_of_key(k))
        .flatten()
        .map(|o| (o.kind, o.hash))
        .collect();
    outputs
        .iter()
        .map(|o| {
            if exposed.contains(&(o.kind, o.hash)) {
                Exposure::Exposed
            } else {
                Exposure::Unexposed
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The snapshot tree (consensus)
// ---------------------------------------------------------------------------

use crate::block::{merkle_proof, merkle_root, verify_merkle_proof};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::tx::Amount;

impl OutputKind {
    /// The kind's byte in encodings.
    pub fn to_u8(self) -> u8 {
        match self {
            OutputKind::P2pkhCompressed => 0,
            OutputKind::P2pkhUncompressed => 1,
            OutputKind::P2wpkh => 2,
            OutputKind::P2shP2wpkh => 3,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => OutputKind::P2pkhCompressed,
            1 => OutputKind::P2pkhUncompressed,
            2 => OutputKind::P2wpkh,
            3 => OutputKind::P2shP2wpkh,
            _ => return None,
        })
    }
}

/// One claimable snapshot output: a leaf of the tree whose root is
/// `Params::snapshot_root`. The snapshot holds **only unexposed outputs**
/// (built with [`build_snapshot`]), so membership is eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    /// Position in the snapshot. It makes every leaf unique, so a leaf's
    /// hash identifies the entry, and is what a claim spends.
    pub index: u64,
    pub kind: OutputKind,
    /// The hash the output's script commits to (a key hash or script hash).
    pub hash: [u8; 20],
    /// The claimable amount, in base units (1 satoshi = 1 base unit).
    pub value: Amount,
}

impl SnapshotEntry {
    pub fn encode(&self, w: &mut Writer) {
        w.u64(self.index)
            .u8(self.kind.to_u8())
            .raw(&self.hash)
            .u64(self.value);
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let index = r.u64()?;
        let kind = OutputKind::from_u8(r.u8()?).ok_or(DecodeError::Invalid("output kind"))?;
        let hash = r.array()?;
        let value = r.u64()?;
        Ok(SnapshotEntry {
            index,
            kind,
            hash,
            value,
        })
    }

    /// The entry's leaf hash. It is also its **nullifier**: the chain
    /// records it when the entry is claimed, so each entry is claimed once.
    pub fn leaf(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode(&mut w);
        tagged_hash("BQPCOIN/snapshot-leaf/v1", &[&w.buf])
    }
}

/// The snapshot root committed in `Params::snapshot_root`.
pub fn snapshot_root(entries: &[SnapshotEntry]) -> Hash512 {
    merkle_root(&entries.iter().map(|e| e.leaf()).collect::<Vec<_>>())
}

/// The inclusion proof of entry `i`.
pub fn snapshot_proof(entries: &[SnapshotEntry], i: usize) -> Vec<(bool, Hash512)> {
    merkle_proof(&entries.iter().map(|e| e.leaf()).collect::<Vec<_>>(), i)
}

/// Whether `entry` is in the snapshot with root `root`.
pub fn verify_snapshot_proof(
    entry: &SnapshotEntry,
    proof: &[(bool, Hash512)],
    root: &Hash512,
) -> bool {
    verify_merkle_proof(&entry.leaf(), proof, root)
}

/// Build the snapshot from BTC outputs (kind, hash, value) and every public
/// key revealed on chain. Exposed outputs are left out (see [`classify`]).
/// The rest are indexed in the given order.
pub fn build_snapshot(
    outputs: &[(SnapshotOutput, Amount)],
    revealed_keys: &[&[u8]],
) -> Vec<SnapshotEntry> {
    let bare: Vec<SnapshotOutput> = outputs.iter().map(|(o, _)| *o).collect();
    classify(&bare, revealed_keys)
        .into_iter()
        .zip(outputs)
        .filter(|(e, _)| *e == Exposure::Unexposed)
        .enumerate()
        .map(|(i, (_, (o, value)))| SnapshotEntry {
            index: i as u64,
            kind: o.kind,
            hash: o.hash,
            value: *value,
        })
        .collect()
}
