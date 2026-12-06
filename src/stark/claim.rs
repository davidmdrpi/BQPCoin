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
//! compressed public key, and the prover knows a scalar for it.
//!
//! # The relation, precisely
//!
//! The AIR proves knowledge of a 256-bit integer `K` with
//! HASH160(compress(K·G)) = `h`. It doesn't check `K < n`, so `n + 1`
//! passes like `1` (see [`super::secp256k1`]). `K mod n` is then a valid
//! private key for the same point, so ownership is what is proven. The
//! prover's own input check requires 0 < k < n.
//!
//! # Compared with the HASH160-preimage relation
//!
//! Both relations rest on HASH160's generic preimage resistance for `h`.
//! They are not equivalent, though:
//! * **The preimage relation** ([`super::hash160`]) accepts any 33 bytes:
//!   invalid prefixes, x-coordinates off the curve. Computing discrete logs
//!   doesn't turn such a preimage into a valid key with the same hash.
//! * **This relation** pins a valid compressed key and a scalar for it.
//!
//! For adversary A (P = BQP), knowing a *valid* public key and knowing its
//! scalar are interchangeable. So against A, this relation adds the key's
//! validity, not secrecy beyond the key's own. While discrete logs remain
//! hard in practice, it also protects against anyone who saw the public key
//! off chain (an xpub on a watch-only service, a shared PSBT): they can't
//! claim without `k`. The same scalar multiplication is needed anyway for
//! the exposed-HD claim.
//!
//! # Side channels
//!
//! Proving is **not constant-time** in the private key (see
//! [`super::secp256k1`]). Side-channel hardening is a prerequisite before
//! real wallet keys are used.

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
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        Cow::Owned(periodic())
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
        eval(builder, &cur, &nxt, &periodic, &hash);
    }
}

/// Periodic columns the composition reads.
pub(crate) const NUM_PERIODIC: usize = hash160::NUM_PERIODIC + secp256k1::NUM_PERIODIC;

/// The composition's periodic columns.
pub(crate) fn periodic<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let mut p = hash160::periodic(hash160::PREIMAGE_LEN);
    p.extend(secp256k1::periodic());
    p
}

/// The composition's constraints, on its own columns (`cur` and `nxt`, each
/// [`WIDTH`] wide) and periodic columns. `hash` is the five little-endian
/// words of the key's HASH160: public values here, or another gadget's
/// columns when composed.
pub(crate) fn eval<AB: AirBuilder>(
    builder: &mut AB,
    cur: &[AB::Expr],
    nxt: &[AB::Expr],
    periodic: &[AB::Expr],
    hash: &[AB::Expr],
) {
    {
        let (hp, ep) = periodic.split_at(hash160::NUM_PERIODIC);
        hash160::eval(builder, &cur[HASH..EC], &nxt[HASH..EC], hp, hash);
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

/// The trace proving knowledge of the private key `k` (0 < k < n).
pub fn generate_trace(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, false).map(|(t, _)| t)
}

/// For tests: like [`generate_trace`], but an addition of two equal points
/// is filled in as a correct doubling, with no inverse witness (none
/// exists). The AIR must reject it.
#[doc(hidden)]
pub fn trace_with_forced_doublings(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, true).map(|(t, _)| t)
}

/// For tests: the trace for any 256-bit integer, without the private-key
/// range check, to show what the AIR itself accepts. Returns it with the
/// HASH160 of the resulting key.
#[doc(hidden)]
pub fn trace_without_range_check(
    k: &[u8; 32],
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    trace(&num_bigint::BigUint::from_bytes_be(k), false)
}

/// The trace and the HASH160 of `k·G`, from a single scalar multiplication.
fn trace(
    k: &num_bigint::BigUint,
    force_doublings: bool,
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    let hash = fill(&mut v, WIDTH, 0, k, force_doublings)?;
    Ok((RowMajorMatrix::new(v, WIDTH), hash))
}

/// Write the composition's trace for the 256-bit integer `k` (not
/// range-checked) into columns `offset..offset + WIDTH` of a row-major
/// matrix of `stride` columns. Returns the HASH160 of the compressed key.
pub(crate) fn fill(
    values: &mut [Val],
    stride: usize,
    offset: usize,
    k: &num_bigint::BigUint,
    force_doublings: bool,
) -> Result<[u8; 20], ScalarError> {
    let q = secp256k1::fill(values, stride, offset + EC, k, force_doublings)?;
    let key = secp256k1::compress(&q);
    hash160::fill(values, stride, offset + HASH, &key);
    Ok(hash160::hash160(&key))
}

const STATEMENT: &str = "keyhash/compressed";

/// Prove knowledge of a private key whose compressed public key has the
/// HASH160 [`key_hash`]`(k)`, revealing only that hash, bound to `context`,
/// under the default profile. **Not constant-time** in `k` (see the module
/// docs).
pub fn prove(k: &[u8; 32], context: &[u8]) -> Result<StarkProof, StarkError> {
    prove_with(&DEFAULT_PROFILE, k, context)
}

/// [`prove`] under a given FRI profile.
pub fn prove_with(
    profile: &FriProfile,
    k: &[u8; 32],
    context: &[u8],
) -> Result<StarkProof, StarkError> {
    let witness_error = |e| match e {
        ScalarError::OutOfRange => StarkError::Witness("not a private key (0 < k < n)"),
        ScalarError::Exceptional => StarkError::Witness("exceptional scalar"),
    };
    let k = secp256k1::scalar(k).ok_or(witness_error(ScalarError::OutOfRange))?;
    // One scalar multiplication gives both the trace and the hash.
    let (trace, hash) = trace(&k, false).map_err(witness_error)?;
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
