//! The claim statement for **P2SH-P2WPKH** outputs: "I know a private key
//! `k` such that HASH160(`0x00 0x14` ‖ HASH160(compress(k·G))) is `h`".
//!
//! A P2SH-P2WPKH output commits to the HASH160 of its redeem script, the
//! 22-byte witness program `0x00 0x14 ‖ key hash` (BIP141). So the claim
//! is the compressed-key claim ([`super::claim`]) with a second HASH160
//! over that script.
//!
//! One 128-row trace holds three column groups side by side:
//!
//! | columns | content |
//! |---|---|
//! | [`super::claim`] | `k·G`, and HASH160 of its compressed encoding (the key hash) |
//! | `link` | the key hash, as 160 bits, the same on every row |
//! | [`super::hash160`] (22-byte input) | HASH160 of the redeem script |
//!
//! The inner hash and the outer message are on different rows: RIPEMD-160
//! produces its output on row 80, and SHA-256 reads its message on row 0.
//! So the key hash crosses over in link bits, constant across rows:
//! * on row 80 they are the inner RIPEMD-160's five output words;
//! * on row 0 they are bytes 2-21 of the outer SHA-256 message, after
//!   `0x00 0x14` and before the 0x80 padding byte.
//!
//! The public values are the script hash's five little-endian words. Like
//! [`super::claim`], the relation is over a 256-bit integer `K` (with
//! `K mod n` the key), and proving is **not constant-time** in `k`.

use std::borrow::Cow;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::{DEFAULT_PROFILE, FriProfile, Val};
use super::secp256k1::ScalarError;
use super::util::put_bits;
use super::{
    StarkError, StarkProof, TRACE_HEIGHT, claim, hash160, prove_air, ripemd160, secp256k1, sha256,
    verify_air,
};

/// The redeem script's length: `0x00 0x14` and a 20-byte key hash.
pub const SCRIPT_LEN: usize = 22;

/// Column offsets of the composed trace.
pub mod cols {
    use super::{claim, hash160};
    pub const KEY: usize = 0;
    /// The key hash, bit `i` of byte `b` at `LINK + 8·b + i`.
    pub const LINK: usize = KEY + claim::WIDTH;
    pub const SCRIPT: usize = LINK + 160;
    pub const WIDTH: usize = SCRIPT + hash160::WIDTH;
}
pub use cols::WIDTH;
use cols::*;

/// The P2SH-P2WPKH redeem script for a key hash.
pub fn redeem_script(key_hash: &[u8; 20]) -> [u8; SCRIPT_LEN] {
    let mut s = [0u8; SCRIPT_LEN];
    s[..2].copy_from_slice(&[0x00, 0x14]);
    s[2..].copy_from_slice(key_hash);
    s
}

/// The script hash a P2SH-P2WPKH output of private key `k` commits to.
pub fn script_hash(k: &[u8; 32]) -> Option<[u8; 20]> {
    claim::key_hash(k).map(|kh| hash160::hash160(&redeem_script(&kh)))
}

/// HASH160 of the redeem script of `k·G`'s key hash.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScriptHashAir;

/// Periodic columns: the key-hash claim's, then the script HASH160's.
fn periodic<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let mut p = claim::periodic();
    p.extend(hash160::periodic(SCRIPT_LEN));
    p
}

impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for ScriptHashAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        5
    }

    fn num_periodic_columns(&self) -> usize {
        claim::NUM_PERIODIC + hash160::NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        Cow::Owned(periodic())
    }
}

impl<AB: AirBuilder> Air<AB> for ScriptHashAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let periodic: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let script_hash: Vec<AB::Expr> =
            builder.public_values().iter().map(|&x| x.into()).collect();

        // The link: 160 bits, the same on every row.
        for bit in &cur[LINK..SCRIPT] {
            builder.assert_bool(bit.dup());
        }
        {
            let mut tr = builder.when_transition();
            for col in LINK..SCRIPT {
                tr.assert_eq(nxt[col].dup(), cur[col].dup());
            }
        }
        let byte = |b: usize| -> AB::Expr {
            (0..8).fold(AB::Expr::ZERO, |acc, i| {
                acc + cur[LINK + 8 * b + i].dup() * AB::Expr::from_u64(1 << i)
            })
        };
        // As the inner hash: five little-endian words (checked on row 80).
        let key_hash: Vec<AB::Expr> = (0..5)
            .map(|k| {
                (0..4).fold(AB::Expr::ZERO, |acc, u| {
                    acc + byte(4 * k + u) * AB::Expr::from_u64(1 << (8 * u))
                })
            })
            .collect();
        let (kp, sp) = periodic.split_at(claim::NUM_PERIODIC);
        claim::eval(builder, &cur[KEY..LINK], &nxt[KEY..LINK], kp, &key_hash);
        hash160::eval(builder, &cur[SCRIPT..], &nxt[SCRIPT..], sp, &script_hash);

        // As the outer message: on row 0, SHA-256's words 0-5 are
        // 0x00 0x14 ‖ key hash ‖ 0x80 0x00, big-endian.
        let mut bytes = vec![AB::Expr::ZERO, AB::Expr::from_u32(0x14)];
        bytes.extend((0..20).map(byte));
        bytes.extend([AB::Expr::from_u32(0x80), AB::Expr::ZERO]);
        let w = SCRIPT + hash160::cols::SHA + sha256::cols::W;
        let mut first = builder.when_first_row();
        for j in 0..6 {
            let word = (0..4).fold(AB::Expr::ZERO, |acc, u| {
                acc + bytes[4 * j + u].dup() * AB::Expr::from_u64(1 << (8 * (3 - u)))
            });
            first.assert_eq(cur[w + j].dup(), word);
        }
    }
}

/// The trace for the 256-bit integer `k` (not range-checked), with the
/// script hash. `key_hash_override` (tests only) replaces the key hash
/// written to the link and the script.
fn trace(
    k: &BigUint,
    key_hash_override: Option<[u8; 20]>,
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    let key_hash = claim::fill(&mut v, WIDTH, KEY, k, false)?;
    let key_hash = key_hash_override.unwrap_or(key_hash);
    let script = redeem_script(&key_hash);
    hash160::fill(&mut v, WIDTH, SCRIPT, &script);
    for t in 0..TRACE_HEIGHT {
        let row = &mut v[t * WIDTH..(t + 1) * WIDTH];
        for (b, &x) in key_hash.iter().enumerate() {
            put_bits(row, LINK + 8 * b, x as u64, 8);
        }
    }
    Ok((RowMajorMatrix::new(v, WIDTH), hash160::hash160(&script)))
}

/// The trace proving knowledge of the private key `k` (0 < k < n).
pub fn generate_trace(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, None).map(|(t, _)| t)
}

/// For tests: a trace whose link and script carry `key_hash` instead of the
/// key's real hash, each part internally consistent. Returns it with the
/// script hash of that substitute.
#[doc(hidden)]
pub fn trace_with_key_hash(
    k: &[u8; 32],
    key_hash: [u8; 20],
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, Some(key_hash))
}

const STATEMENT: &str = "scripthash/p2sh-p2wpkh";

/// Prove knowledge of a private key whose P2SH-P2WPKH script hash is
/// [`script_hash`]`(k)`, revealing only that hash, bound to `context`, under
/// the default profile. **Not constant-time** in `k`.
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
    let (trace, hash) = trace(&k, None).map_err(witness_error)?;
    prove_air(
        profile,
        STATEMENT,
        context,
        &ScriptHashAir,
        trace,
        &ripemd160::digest_words(&hash),
    )
}

/// Verify a proof that its prover knows a private key whose P2SH-P2WPKH
/// script hash is `hash`, made for `context`, under the default profile.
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
        &ScriptHashAir,
        proof,
        &ripemd160::digest_words(hash),
    )
}
