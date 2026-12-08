//! The BTC snapshot: which outputs are claimable, and the tree whose root
//! consensus fixes (ARCHITECTURE.md §6).
//!
//! # What an output shows, and what a claim chooses
//!
//! An unspent output shows only its script template and a hash
//! ([`OutputKind`], parsed from the raw `scriptPubKey` by
//! [`SnapshotOutput::from_script`]):
//! * **P2PKH** commits to HASH160 of a public key, *compressed or
//!   uncompressed*. Which one is unknowable until the output is spent.
//! * **P2WPKH** commits to HASH160 of a public key (compressed, by
//!   standardness since BIP143).
//! * **P2SH** commits to HASH160 of a redeem script, whose form is likewise
//!   unknown until spent.
//!
//! So the snapshot records only the kind and hash, and the claimant picks
//! the [`ClaimVariant`] its proof is for: a compressed or uncompressed key
//! for P2PKH, a compressed key for P2WPKH, and the nested-P2WPKH redeem
//! script for P2SH. The variant is part of the claim's txid, so the proof
//! is bound to it.
//!
//! # Exposure is a property of the key, not the address
//!
//! One private key controls outputs in every format, all derived from the
//! same public key. Spending any one of them reveals the key. Adversary A
//! then computes the private key, and could claim every *other* output of
//! that key, even ones whose own address was never used. So an output is
//! unexposed only if no key it could belong to was revealed anywhere on
//! chain. [`classify`] applies that rule, checking both encodings for P2PKH.
//!
//! # The tree
//!
//! Each [`SnapshotEntry`] commits to its BTC outpoint. Its nullifier (what a
//! claim spends) is a hash of the outpoint alone, so one BTC output is
//! claimable once, even if a faulty snapshot listed it twice.
//! [`build_snapshot`] rejects duplicate outpoints, drops exposed outputs,
//! and orders entries by outpoint.

use crate::block::{merkle_proof, merkle_root, verify_merkle_proof};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::stark::{hash160, p2sh_p2wpkh, secp256k1};
use crate::tx::Amount;

/// A snapshot output's script template: all an unspent output shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OutputKind {
    /// `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`: HASH160 of a
    /// compressed or uncompressed key.
    P2pkh,
    /// `OP_0 <20>`: HASH160 of a key (witness v0).
    P2wpkh,
    /// `OP_HASH160 <20> OP_EQUAL`: HASH160 of a redeem script.
    P2sh,
}

impl OutputKind {
    /// The kind's byte in encodings.
    pub fn to_u8(self) -> u8 {
        match self {
            OutputKind::P2pkh => 0,
            OutputKind::P2wpkh => 1,
            OutputKind::P2sh => 2,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => OutputKind::P2pkh,
            1 => OutputKind::P2wpkh,
            2 => OutputKind::P2sh,
            _ => return None,
        })
    }
}

/// What a claim proves an output's hash commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimVariant {
    /// HASH160 of the compressed key (P2PKH or P2WPKH).
    CompressedKey,
    /// HASH160 of the uncompressed key (P2PKH only).
    UncompressedKey,
    /// HASH160 of the redeem script `0x00 0x14 ‖ HASH160(compressed key)`
    /// (P2SH only).
    NestedP2wpkh,
}

impl ClaimVariant {
    /// Whether this variant can prove an output of `kind`. Uncompressed-key
    /// P2WPKH and other P2SH scripts aren't claimable: the first is
    /// non-standard since BIP143, and the second has no circuit.
    pub fn fits(self, kind: OutputKind) -> bool {
        matches!(
            (kind, self),
            (
                OutputKind::P2pkh,
                ClaimVariant::CompressedKey | ClaimVariant::UncompressedKey
            ) | (OutputKind::P2wpkh, ClaimVariant::CompressedKey)
                | (OutputKind::P2sh, ClaimVariant::NestedP2wpkh)
        )
    }

    pub fn to_u8(self) -> u8 {
        match self {
            ClaimVariant::CompressedKey => 0,
            ClaimVariant::UncompressedKey => 1,
            ClaimVariant::NestedP2wpkh => 2,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => ClaimVariant::CompressedKey,
            1 => ClaimVariant::UncompressedKey,
            2 => ClaimVariant::NestedP2wpkh,
            _ => return None,
        })
    }
}

/// An output as its script commits to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SnapshotOutput {
    pub kind: OutputKind,
    pub hash: [u8; 20],
}

impl SnapshotOutput {
    /// Parse a raw `scriptPubKey` (P2PKH, P2WPKH or P2SH). Anything else is
    /// not a snapshot output.
    pub fn from_script(script: &[u8]) -> Option<Self> {
        let (kind, hash) = match script {
            [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => {
                (OutputKind::P2pkh, hash)
            }
            [0x00, 0x14, hash @ ..] if hash.len() == 20 => (OutputKind::P2wpkh, hash),
            [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => (OutputKind::P2sh, hash),
            _ => return None,
        };
        Some(SnapshotOutput {
            kind,
            hash: hash.try_into().unwrap(),
        })
    }
}

/// Whether a snapshot output's key was revealed on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposure {
    /// No key it could belong to was revealed: the unexposed-output claims
    /// apply.
    Unexposed,
    /// A key it could belong to was revealed (in this or another output's
    /// format): the exposed-key policy applies.
    Exposed,
}

/// Every output a public key (in either SEC1 encoding) determines: P2PKH
/// under both encodings, P2WPKH, and P2SH-P2WPKH. `None` if the bytes aren't
/// a valid public key.
pub fn outputs_of_key(public_key: &[u8]) -> Option<Vec<SnapshotOutput>> {
    let pt = secp256k1::parse_public_key(public_key)?;
    let compressed = hash160::hash160(&secp256k1::compress(&pt));
    // HASH160 of the 65-byte encoding: two SHA-256 blocks.
    let uncompressed = hash160_any(&secp256k1::uncompress(&pt));
    let script = hash160::hash160(&p2sh_p2wpkh::redeem_script(&compressed));
    let out = |kind, hash| SnapshotOutput { kind, hash };
    Some(vec![
        out(OutputKind::P2pkh, compressed),
        out(OutputKind::P2pkh, uncompressed),
        out(OutputKind::P2wpkh, compressed),
        out(OutputKind::P2sh, script),
    ])
}

/// Every output a key revealed on chain **exposes**: the outputs of both
/// points with its x-coordinate, `P` and `−P`. The key may be
/// * a 33- or 65-byte SEC1 key (a P2PKH, P2WPKH or P2SH-P2WPKH spend,
///   P2PK, a bare multisig);
/// * a 32-byte **x-only** key (BIP 340): a Taproot output key, or an
///   internal key revealed by a script-path spend, or a Tapscript key.
///
/// Both parities, whatever the encoding: an x-only key fixes the point
/// only up to sign, and in any case whoever recovers `k` for `P` (the
/// adversary of §6, with a quantum computer) knows `n − k` for `−P`, whose
/// outputs have different hashes. `None` if the bytes aren't a key.
pub fn outputs_exposed_by(revealed_key: &[u8]) -> Option<Vec<SnapshotOutput>> {
    let pt = match revealed_key.len() {
        32 => secp256k1::parse_public_key(&[&[0x02], revealed_key].concat())?,
        _ => secp256k1::parse_public_key(revealed_key)?,
    };
    let neg = secp256k1::Affine {
        y: (secp256k1::field_modulus() - &pt.y) % secp256k1::field_modulus(),
        x: pt.x.clone(),
    };
    let mut out = outputs_of_key(&secp256k1::compress(&pt))?;
    out.extend(outputs_of_key(&secp256k1::compress(&neg))?);
    Some(out)
}

/// HASH160 of a message of any length.
fn hash160_any(msg: &[u8]) -> [u8; 20] {
    use crate::stark::{ripemd160, sha256};
    ripemd160::ripemd160_short(&sha256::sha256(msg))
}

/// Classify outputs given every public key revealed on chain, in any
/// encoding [`outputs_exposed_by`] takes (SEC1 or x-only). Keys that don't
/// parse are ignored: they reveal nothing usable.
pub fn classify(outputs: &[SnapshotOutput], revealed_keys: &[&[u8]]) -> Vec<Exposure> {
    let exposed: std::collections::HashSet<SnapshotOutput> = revealed_keys
        .iter()
        .filter_map(|k| outputs_exposed_by(k))
        .flatten()
        .collect();
    outputs
        .iter()
        .map(|o| {
            if exposed.contains(o) {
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

/// A BTC outpoint: the transaction (txid, internal byte order) and output
/// index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BtcOutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

/// One claimable snapshot output: a leaf of the tree whose root is
/// `Params::snapshot_root`. The snapshot holds **only unexposed outputs**
/// (built with [`build_snapshot`]), so membership is eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub outpoint: BtcOutPoint,
    pub kind: OutputKind,
    /// The hash the output's script commits to.
    pub hash: [u8; 20],
    /// The claimable amount, in base units (1 satoshi = 1 base unit).
    pub value: Amount,
}

impl SnapshotEntry {
    pub fn encode(&self, w: &mut Writer) {
        w.raw(&self.outpoint.txid)
            .u32(self.outpoint.vout)
            .u8(self.kind.to_u8())
            .raw(&self.hash)
            .u64(self.value);
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let txid = r.array()?;
        let vout = r.u32()?;
        let kind = OutputKind::from_u8(r.u8()?).ok_or(DecodeError::Invalid("output kind"))?;
        let hash = r.array()?;
        let value = r.u64()?;
        Ok(SnapshotEntry {
            outpoint: BtcOutPoint { txid, vout },
            kind,
            hash,
            value,
        })
    }

    /// The entry's leaf hash in the tree.
    pub fn leaf(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode(&mut w);
        tagged_hash("BQPCOIN/snapshot-leaf/v1", &[&w.buf])
    }

    /// What a claim of this entry spends: a hash of the BTC outpoint
    /// alone. One BTC output is claimable once, whatever else its leaf
    /// says.
    pub fn nullifier(&self) -> Hash512 {
        tagged_hash(
            "BQPCOIN/snapshot-nullifier/v1",
            &[&self.outpoint.txid, &self.outpoint.vout.to_le_bytes()],
        )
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

/// Why a snapshot can't be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// The same BTC outpoint was supplied twice.
    DuplicateOutpoint(BtcOutPoint),
}

/// Build the snapshot from BTC outputs (outpoint, output, value) and every
/// public key revealed on chain (SEC1 or x-only). Duplicate outpoints are an error. Exposed
/// outputs are left out (see [`classify`]). The rest are ordered by
/// outpoint, so the root depends only on the set of outputs.
pub fn build_snapshot(
    outputs: &[(BtcOutPoint, SnapshotOutput, Amount)],
    revealed_keys: &[&[u8]],
) -> Result<Vec<SnapshotEntry>, SnapshotError> {
    let mut seen = std::collections::HashSet::new();
    for (op, _, _) in outputs {
        if !seen.insert(*op) {
            return Err(SnapshotError::DuplicateOutpoint(*op));
        }
    }
    let bare: Vec<SnapshotOutput> = outputs.iter().map(|(_, o, _)| *o).collect();
    let mut entries: Vec<SnapshotEntry> = classify(&bare, revealed_keys)
        .into_iter()
        .zip(outputs)
        .filter(|(e, _)| *e == Exposure::Unexposed)
        .map(|(_, (op, o, value))| SnapshotEntry {
            outpoint: *op,
            kind: o.kind,
            hash: o.hash,
            value: *value,
        })
        .collect();
    entries.sort_by_key(|e| e.outpoint);
    Ok(entries)
}
