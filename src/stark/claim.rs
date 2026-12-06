//! The claim statement for **compressed-key P2PKH and native P2WPKH**
//! outputs: "I know a private key `k` such that HASH160 of the compressed
//! encoding of `k·G` is `h`".
//!
//! One 128-row trace holds two column groups side by side:
//!
//! | columns | content |
//! |---|---|
//! | [`super::hash160`] | HASH160 of a 33-byte input |
//! | [`super::secp256k1`] | `k·G`, its canonical coordinates, and the parity of y |
//!
//! On row 0, SHA-256's first nine message words (the 33 input bytes and
//! the first padding byte) are bound to the compressed encoding of the
//! scalar multiplication's result. So the HASH160 input is a valid
//! compressed public key, and the prover knows its private key.
//!
//! # What this adds under P = BQP
//!
//! For an output whose key never appeared on chain, adversary A knows only
//! `h`. Knowing the public key and knowing `k` are equivalent for A, who can
//! compute one from the other. So this statement is no stronger against A
//! than knowledge of a HASH160 preimage. Both rest on `h`'s preimage being
//! secret. What it adds:
//! * the key is a valid curve point (the relation pins the encoding);
//! * protection, while discrete logarithms are still hard in practice,
//!   against anyone who saw the public key off chain (an xpub on a
//!   watch-only service, a shared PSBT). They can't claim without `k`.
//!
//! The same scalar multiplication is also needed for the exposed-HD claim,
//! which must show that an on-chain key derives from a hardened parent.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::{DEFAULT_PROFILE, FriProfile, Val};
use super::secp256k1::ScalarError;
use super::{
    StarkError, StarkProof, TRACE_HEIGHT, hash160, prove_air, ripemd160, secp256k1, sha256,
    verify_air,
};

/// Column offsets of the composed trace.
pub mod cols {
    use super::{hash160, secp256k1};
    pub const HASH: usize = 0;
    pub const EC: usize = HASH + hash160::WIDTH;
    pub const WIDTH: usize = EC + secp256k1::WIDTH;
}
pub use cols::WIDTH;
use cols::*;

/// HASH160 of the compressed public key of `k`, if `k` is a private key.
pub fn key_hash(k: &[u8; 32]) -> Option<[u8; 20]> {
    secp256k1::public_key(k).map(|pk| hash160::hash160(&pk))
}

/// HASH160 of the compressed encoding of `k·G`.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyHashAir;

impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for KeyHashAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        5
    }

    fn num_periodic_columns(&self) -> usize {
        hash160::NUM_PERIODIC + secp256k1::NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        let mut p = hash160::periodic();
        p.extend(secp256k1::periodic());
        Cow::Owned(p)
    }
}

impl<AB: AirBuilder> Air<AB> for KeyHashAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let periodic: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let hash: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let (hp, ep) = periodic.split_at(hash160::NUM_PERIODIC);
        hash160::eval(builder, &cur[HASH..EC], &nxt[HASH..EC], hp, &hash);
        secp256k1::eval(builder, &cur[EC..], &nxt[EC..], ep);

        // Row 0: SHA-256's message words are the compressed key's bytes
        // (big-endian words), then the 0x80 padding byte.
        let mut bytes = secp256k1::encoding::<AB>(&cur[EC..]);
        bytes.extend([AB::Expr::from_u32(0x80), AB::Expr::ZERO, AB::Expr::ZERO]);
        let w = HASH + hash160::cols::SHA + sha256::cols::W;
        let mut first = builder.when_first_row();
        for j in 0..9 {
            let word = (0..4).fold(AB::Expr::ZERO, |acc, u| {
                acc + bytes[4 * j + u].dup() * AB::Expr::from_u64(1 << (8 * (3 - u)))
            });
            first.assert_eq(cur[w + j].dup(), word);
        }
    }
}

/// The trace proving knowledge of `k`.
pub fn generate_trace(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    trace(k, false)
}

/// For tests: like [`generate_trace`], but an addition of two equal points
/// is filled in as a correct doubling, with no inverse witness (none
/// exists). The AIR must reject it.
#[doc(hidden)]
pub fn trace_with_forced_doublings(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    trace(k, true)
}

fn trace(k: &[u8; 32], force_doublings: bool) -> Result<RowMajorMatrix<Val>, ScalarError> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    let q = secp256k1::fill(&mut v, WIDTH, EC, k, force_doublings)?;
    hash160::fill(&mut v, WIDTH, HASH, &secp256k1::compress(&q));
    Ok(RowMajorMatrix::new(v, WIDTH))
}

const STATEMENT: &str = "keyhash/compressed";

/// Prove knowledge of a private key whose compressed public key has the
/// HASH160 [`key_hash`]`(k)`, revealing only that hash, bound to `context`,
/// under the default profile.
pub fn prove(k: &[u8; 32], context: &[u8]) -> Result<StarkProof, StarkError> {
    prove_with(&DEFAULT_PROFILE, k, context)
}

/// [`prove`] under a given FRI profile.
pub fn prove_with(
    profile: &FriProfile,
    k: &[u8; 32],
    context: &[u8],
) -> Result<StarkProof, StarkError> {
    let trace = generate_trace(k).map_err(|e| match e {
        ScalarError::OutOfRange => StarkError::Witness("not a private key (0 < k < n)"),
        ScalarError::Exceptional => StarkError::Witness("exceptional scalar"),
    })?;
    let hash = key_hash(k).expect("a valid scalar");
    prove_air(
        profile,
        STATEMENT,
        context,
        &KeyHashAir,
        trace,
        &ripemd160::digest_words(&hash),
    )
}

/// Verify a proof that its prover knows a private key whose compressed
/// public key has HASH160 `hash`, made for `context`, under the default
/// profile.
pub fn verify(hash: &[u8; 20], context: &[u8], proof: &StarkProof) -> Result<(), StarkError> {
    verify_with(&DEFAULT_PROFILE, hash, context, proof)
}

/// [`verify`] under a given FRI profile.
pub fn verify_with(
    profile: &FriProfile,
    hash: &[u8; 20],
    context: &[u8],
    proof: &StarkProof,
) -> Result<(), StarkError> {
    verify_air(
        profile,
        STATEMENT,
        context,
        &KeyHashAir,
        proof,
        &ripemd160::digest_words(hash),
    )
}
