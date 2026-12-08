//! Claim transactions: which proof statement each snapshot output kind
//! uses, verifying a claim's proof, and building a claim transaction.
//!
//! The consensus rules are in [`crate::chain`]. A claim transaction (version
//! 2) has no inputs and one [`Claim`]. Its proof must verify for the
//! entry's kind and hash, bound to [`Transaction::claim_context`]. That
//! context commits to the chain and the txid, so to the entry, every output
//! and the lock time: changing any of them, including the fee, invalidates
//! the proof.

use crate::hash::Hash512;
use crate::snapshot::{ClaimVariant, SnapshotEntry};
use crate::stark::{StarkError, StarkProof, claim, p2pkh_uncompressed, p2sh_p2wpkh};
use crate::tx::{CLAIM_TX_VERSION, Claim, Transaction, TxOut};

/// Whether `proof` proves knowledge of a private key for an output hash
/// committing to `hash` in the way `variant` says, made for `context`. A
/// proof that doesn't decode canonically is rejected.
pub fn verify_claim_proof(
    variant: ClaimVariant,
    hash: &[u8; 20],
    context: &Hash512,
    proof: &StarkProof,
) -> bool {
    let ctx = context.as_bytes();
    match variant {
        ClaimVariant::CompressedKey => claim::verify(hash, ctx, proof),
        ClaimVariant::NestedP2wpkh => p2sh_p2wpkh::verify(hash, ctx, proof),
        ClaimVariant::UncompressedKey => p2pkh_uncompressed::verify(hash, ctx, proof),
    }
    .is_ok()
}

/// Build a claim transaction for `entry` (with its inclusion `path` in the
/// snapshot with root `snapshot_root`), proving `variant` for the private
/// key `k` and paying `outputs`. The fee is `entry.value` minus the
/// outputs. **Not constant-time** in `k`.
#[allow(clippy::too_many_arguments)]
pub fn build_claim_tx(
    chain_id: &Hash512,
    snapshot_root: &Hash512,
    entry: SnapshotEntry,
    variant: ClaimVariant,
    path: Vec<(bool, Hash512)>,
    k: &[u8; 32],
    outputs: Vec<TxOut>,
    lock_time: u32,
) -> Result<Transaction, StarkError> {
    let mut tx = Transaction {
        version: CLAIM_TX_VERSION,
        inputs: vec![],
        outputs,
        lock_time,
        claim: Some(Claim {
            entry,
            variant,
            path,
            proof: vec![],
        }),
    };
    // The txid excludes the proof, so the context is fixed before proving.
    let context = tx.claim_context(chain_id, snapshot_root);
    let ctx = context.as_bytes();
    let proof = match variant {
        ClaimVariant::CompressedKey => claim::prove(k, ctx),
        ClaimVariant::NestedP2wpkh => p2sh_p2wpkh::prove(k, ctx),
        ClaimVariant::UncompressedKey => p2pkh_uncompressed::prove(k, ctx),
    }?;
    tx.claim.as_mut().expect("set above").proof = proof.to_bytes();
    Ok(tx)
}
