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
use crate::snapshot::{OutputKind, SnapshotEntry};
use crate::stark::{StarkError, StarkProof, claim, p2pkh_uncompressed, p2sh_p2wpkh};
use crate::tx::{CLAIM_TX_VERSION, Claim, Transaction, TxOut};

/// Whether `proof` proves knowledge of a private key for an output of
/// `kind` committing to `hash`, made for `context`. A proof that doesn't
/// decode canonically is rejected.
pub fn verify_claim_proof(
    kind: OutputKind,
    hash: &[u8; 20],
    context: &Hash512,
    proof: &[u8],
) -> bool {
    let Ok(proof) = StarkProof::from_bytes(proof) else {
        return false;
    };
    let ctx = context.as_bytes();
    match kind {
        // Both commit to HASH160 of the compressed key.
        OutputKind::P2pkhCompressed | OutputKind::P2wpkh => claim::verify(hash, ctx, &proof),
        OutputKind::P2shP2wpkh => p2sh_p2wpkh::verify(hash, ctx, &proof),
        OutputKind::P2pkhUncompressed => p2pkh_uncompressed::verify(hash, ctx, &proof),
    }
    .is_ok()
}

/// Build a claim transaction for `entry` (with its inclusion `path`),
/// paying `outputs`, proving knowledge of the private key `k`. The fee is
/// `entry.value` minus the outputs. **Not constant-time** in `k`.
pub fn build_claim_tx(
    chain_id: &Hash512,
    entry: SnapshotEntry,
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
            path,
            proof: vec![],
        }),
    };
    // The txid excludes the proof, so the context is fixed before proving.
    let context = tx.claim_context(chain_id);
    let ctx = context.as_bytes();
    let proof = match entry.kind {
        OutputKind::P2pkhCompressed | OutputKind::P2wpkh => claim::prove(k, ctx),
        OutputKind::P2shP2wpkh => p2sh_p2wpkh::prove(k, ctx),
        OutputKind::P2pkhUncompressed => p2pkh_uncompressed::prove(k, ctx),
    }?;
    tx.claim.as_mut().expect("set above").proof = proof.to_bytes();
    Ok(tx)
}
