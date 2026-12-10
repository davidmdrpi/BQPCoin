//! Claiming BTC outputs from the snapshot with a Bitcoin private key: the
//! wallet side of claims (docs/ARCHITECTURE.md §6).
//!
//! Given the snapshot's entries (a snapshot file, [`encode_snapshot`]) and a
//! secp256k1 private key (WIF or hex), [`claimable`] finds every entry the
//! key can claim, in each format it determines (compressed and uncompressed
//! P2PKH, P2WPKH, P2SH-P2WPKH), and [`build_claims`] proves one claim
//! transaction per entry, paying the entry's value less a fee to a
//! BQPCoin address. Proving takes seconds per claim.

use crate::claims::build_claim_tx;
use crate::crypto::Address;
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::Hash512;
use crate::snapshot::{ClaimVariant, SnapshotEntry, outputs_of_key, snapshot_proof, snapshot_root};
use crate::stark::{secp256k1, sha256::sha256};
use crate::tx::{Amount, Transaction, TxOut};

const SNAPSHOT_MAGIC: &[u8; 8] = b"BQPSNAP1";

/// The snapshot's entries as a file: a magic, a count, the entries in
/// tree order.
pub fn encode_snapshot(entries: &[SnapshotEntry]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(SNAPSHOT_MAGIC).varint(entries.len() as u64);
    for e in entries {
        e.encode(&mut w);
    }
    w.finish()
}

pub fn decode_snapshot(bytes: &[u8]) -> Result<Vec<SnapshotEntry>, DecodeError> {
    let mut r = Reader::new(bytes);
    if r.take(SNAPSHOT_MAGIC.len())? != SNAPSHOT_MAGIC {
        return Err(DecodeError::Invalid("not a snapshot file"));
    }
    let n = r.count(32 + 4 + 1 + 20 + 8)?;
    let entries = (0..n)
        .map(|_| SnapshotEntry::decode(&mut r))
        .collect::<Result<_, _>>()?;
    r.finish()?;
    Ok(entries)
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut out: Vec<u8> = vec![];
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in out.iter_mut().rev() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            out.insert(0, carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    Some([vec![0; zeros], out].concat())
}

/// A WIF private key (mainnet `0x80` or testnet `0xef`; compressed or
/// not, which doesn't matter here: [`claimable`] tries every format).
pub fn decode_wif(s: &str) -> Option<[u8; 32]> {
    let raw = base58_decode(s)?;
    if raw.len() < 4 {
        return None;
    }
    let (payload, check) = raw.split_at(raw.len() - 4);
    if sha256(&sha256(payload))[..4] != *check {
        return None;
    }
    let key = match payload {
        [0x80 | 0xef, k @ ..] if k.len() == 32 => k,
        [0x80 | 0xef, k @ .., 0x01] if k.len() == 32 => k,
        _ => return None,
    };
    key.try_into().ok()
}

/// A private key as WIF or 64 hex digits; `None` unless it is a valid
/// secp256k1 scalar.
pub fn parse_secret_key(s: &str) -> Option<[u8; 32]> {
    let k: [u8; 32] = match crate::hash::from_hex(s) {
        Some(b) => b.try_into().ok()?,
        None => decode_wif(s)?,
    };
    secp256k1::scalar(&k)?;
    Some(k)
}

/// A snapshot entry a key can claim, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claimable {
    /// Its index in the snapshot (tree order).
    pub index: usize,
    pub entry: SnapshotEntry,
    pub variant: ClaimVariant,
}

/// Every entry `k` can claim: the outputs its public key determines, in
/// each format. `None` if `k` isn't a valid key.
pub fn claimable(entries: &[SnapshotEntry], k: &[u8; 32]) -> Option<Vec<Claimable>> {
    let pk = secp256k1::public_key(k)?;
    // outputs_of_key's order: P2PKH compressed, P2PKH uncompressed,
    // P2WPKH, P2SH-P2WPKH.
    let variants = [
        ClaimVariant::CompressedKey,
        ClaimVariant::UncompressedKey,
        ClaimVariant::CompressedKey,
        ClaimVariant::NestedP2wpkh,
    ];
    let outputs = outputs_of_key(&pk)?;
    Some(
        entries
            .iter()
            .enumerate()
            .filter_map(|(index, e)| {
                let at = outputs
                    .iter()
                    .position(|o| o.kind == e.kind && o.hash == e.hash)?;
                Some(Claimable {
                    index,
                    entry: *e,
                    variant: variants[at],
                })
            })
            .collect(),
    )
}

#[derive(Debug)]
pub enum ClaimToolError {
    /// The key isn't a valid secp256k1 private key.
    BadKey,
    /// The entries' root isn't the chain's snapshot root.
    WrongSnapshot,
    /// An entry worth no more than the fee.
    BelowFee(SnapshotEntry),
    Prove(crate::stark::StarkError),
}

/// Prove the claim transaction for one of `claims`' entries (of
/// `entries`, whose root must be `snapshot_root_expected`), paying its
/// value less `fee` to `to`.
pub fn build_claim(
    chain_id: &Hash512,
    snapshot_root_expected: &Hash512,
    entries: &[SnapshotEntry],
    c: &Claimable,
    k: &[u8; 32],
    to: Address,
    fee: Amount,
) -> Result<Transaction, ClaimToolError> {
    if snapshot_root(entries) != *snapshot_root_expected {
        return Err(ClaimToolError::WrongSnapshot);
    }
    secp256k1::scalar(k).ok_or(ClaimToolError::BadKey)?;
    let value = c
        .entry
        .value
        .checked_sub(fee)
        .filter(|v| *v > 0)
        .ok_or(ClaimToolError::BelowFee(c.entry))?;
    build_claim_tx(
        chain_id,
        snapshot_root_expected,
        c.entry,
        c.variant,
        snapshot_proof(entries, c.index),
        k,
        vec![TxOut { value, address: to }],
        0,
    )
    .map_err(ClaimToolError::Prove)
}

/// Prove a claim transaction for each of `claims` ([`build_claim`]); the
/// first failure fails the batch. Tools that should go on past one entry
/// (one already claimed, one worth less than the fee) call `build_claim`
/// per entry.
pub fn build_claims(
    chain_id: &Hash512,
    snapshot_root_expected: &Hash512,
    entries: &[SnapshotEntry],
    claims: &[Claimable],
    k: &[u8; 32],
    to: Address,
    fee: Amount,
) -> Result<Vec<Transaction>, ClaimToolError> {
    claims
        .iter()
        .map(|c| build_claim(chain_id, snapshot_root_expected, entries, c, k, to, fee))
        .collect()
}
