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
