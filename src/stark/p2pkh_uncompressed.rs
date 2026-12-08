//! The claim statement for **uncompressed-key P2PKH** outputs: "I know a
//! private key `k` such that HASH160(`0x04` ‖ x ‖ y) is `h`", where (x, y)
//! is `k·G`.
//!
//! The 65-byte encoding doesn't fit one SHA-256 block, so SHA-256 runs over
//! two chained blocks:
//! * block 1 is bytes 0-63: `0x04`, x, and the first 31 bytes of y;
//! * block 2 is y's last byte, the 0x80 padding byte, zeros, and the
//!   520-bit length.
//!
//! One 128-row trace holds, side by side:
//!
//! | columns | content |
//! |---|---|
//! | SHA-256 gadget, block 1 | from the standard IV, no padding |
//! | SHA-256 gadget, block 2 | from block 1's output, padding fixed for a 65-byte message |
//! | `h1` | block 1's output (the chaining value), as 256 bits, the same on every row |
//! | RIPEMD-160 gadget | of block 2's output |
//! | `link` | the bits of RIPEMD-160's message words 0-7 (as in [`super::hash160`]) |
//! | [`super::secp256k1`] | `k·G`, canonical coordinates |
//!
//! Block 1's output appears on its row 64, but block 2 needs it on its row 0
//! (its starting state) and row 64 (its feed-forward). So it crosses in
//! `h1`: bits held constant across rows. Being bits, they also range-check
//! each chaining-value word, which the next block's arithmetic relies on.
//! On row 0, block 1's sixteen message words and block 2's first word are
//! bound to the uncompressed encoding of the scalar multiplication's
//! result.
//!
//! The public values are the HASH160's five little-endian words. Like the
//! other claims, the relation is over a 256-bit integer `K` (with `K mod n`
//! the key), and proving is **not constant-time** in `k`.

use std::borrow::Cow;

use num_bigint::BigUint;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::{DEFAULT_PROFILE, FriProfile, Val};
use super::secp256k1::ScalarError;
use super::sha256::Padding;
use super::util::{byte_swapped, digit_range, from_digits, put_digits};
use super::{
    StarkError, StarkProof, TRACE_HEIGHT, hash160, prove_air, ripemd160, secp256k1, sha256,
    verify_air,
};

/// The uncompressed encoding's length.
pub const ENCODING_LEN: usize = 65;

/// Column offsets of the composed trace.
pub mod cols {
    use super::{ripemd160, secp256k1, sha256};
    pub const SHA1: usize = 0;
    pub const SHA2: usize = SHA1 + sha256::WIDTH;
    /// Block 1's output: word `j` as the base-16 digits at
    /// `H1 + 8·j .. H1 + 8·j + 8`, least significant first.
    pub const H1: usize = SHA2 + sha256::WIDTH;
    pub const RMD: usize = H1 + 8 * 8;
    /// Digits of RIPEMD-160's message words 0-7 (8 each, base 16).
    pub const LINK: usize = RMD + ripemd160::WIDTH;
    pub const EC: usize = LINK + 8 * 8;
    pub const WIDTH: usize = EC + secp256k1::WIDTH;
}
pub use cols::WIDTH;
use cols::*;

const PAD_1: Padding = Padding::None;
const PAD_2: Padding = Padding::Final {
    bytes: ENCODING_LEN - 64,
    total: ENCODING_LEN,
};

/// HASH160 of the uncompressed public key of `k`, if `k` is a private key.
pub fn key_hash(k: &[u8; 32]) -> Option<[u8; 20]> {
    let q = secp256k1::mul(&secp256k1::scalar(k)?, secp256k1::generator())?;
    Some(ripemd160::ripemd160_short(&sha256::sha256(
        &secp256k1::uncompress(&q),
    )))
}

/// HASH160 of the uncompressed encoding of `k·G`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UncompressedKeyHashAir;

fn periodic<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let mut p = sha256::periodic_padded(PAD_1);
    p.extend(sha256::periodic_padded(PAD_2));
    p.extend(ripemd160::periodic());
    p.extend(secp256k1::periodic());
    p
}

impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for UncompressedKeyHashAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        5
    }

    fn num_periodic_columns(&self) -> usize {
        2 * sha256::NUM_PERIODIC + ripemd160::NUM_PERIODIC + secp256k1::NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        Cow::Owned(periodic())
    }
}

/// Eight words from bits at `at` (32 per word, least significant first).
impl<AB: AirBuilder> Air<AB> for UncompressedKeyHashAir {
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
        let (p1, rest) = periodic.split_at(sha256::NUM_PERIODIC);
        let (p2, rest) = rest.split_at(sha256::NUM_PERIODIC);
        let (pr, pe) = rest.split_at(ripemd160::NUM_PERIODIC);

        // Block 1's output: eight words as range-checked digits, the same
        // on every row. The digits range-check each word to 32 bits: block
        // 1's digest check alone wouldn't, since a wrong carry in its
        // feed-forward could hand block 2 a word that isn't 32-bit.
        for d in &cur[H1..RMD] {
            builder.assert_zero(digit_range(d));
        }
        {
            let mut tr = builder.when_transition();
            for col in H1..RMD {
                tr.assert_eq(nxt[col].dup(), cur[col].dup());
            }
        }
        let h1: Vec<AB::Expr> = (0..8)
            .map(|j| from_digits(&cur[H1 + 8 * j..H1 + 8 * (j + 1)]))
            .collect();

        // The link into RIPEMD-160 (as in HASH160): digits of its message
        // words 0-7, whose byte-swapped words are block 2's digest.
        let m = |i: usize| cur[RMD + ripemd160::cols::M + i].dup();
        for d in &cur[LINK..EC] {
            builder.assert_zero(digit_range(d));
        }
        let link = |i: usize| &cur[LINK + 8 * i..LINK + 8 * (i + 1)];
        for i in 0..8 {
            builder.assert_eq(from_digits(link(i)), m(i));
        }
        let digest: Vec<AB::Expr> = (0..8).map(|i| byte_swapped(link(i))).collect();

        sha256::eval(
            builder,
            &cur[SHA1..SHA2],
            &nxt[SHA1..SHA2],
            p1,
            &sha256::standard_iv::<AB>(),
            &h1,
        );
        sha256::eval(builder, &cur[SHA2..H1], &nxt[SHA2..H1], p2, &h1, &digest);
        ripemd160::eval(builder, &cur[RMD..LINK], &nxt[RMD..LINK], pr, &hash);
        secp256k1::eval(builder, &cur[EC..], &nxt[EC..], pe);

        // Row 0: RIPEMD-160's padding for a 32-byte message, and the
        // uncompressed key as SHA-256's message: block 1's words 0-15, then
        // y's last byte and the 0x80 padding byte in block 2's word 0.
        let mut bytes = secp256k1::uncompressed_encoding::<AB>(&cur[EC..]);
        bytes.extend([AB::Expr::from_u32(0x80), AB::Expr::ZERO, AB::Expr::ZERO]);
        let be_word = |j: usize| {
            (0..4).fold(AB::Expr::ZERO, |acc, u| {
                acc + bytes[4 * j + u].dup() * AB::Expr::from_u64(1 << (8 * (3 - u)))
            })
        };
        let w1 = SHA1 + sha256::cols::W;
        let w2 = SHA2 + sha256::cols::W;
        let mut first = builder.when_first_row();
        for (i, &w) in hash160::RMD_PADDING.iter().enumerate() {
            first.assert_eq(m(8 + i), AB::Expr::from_u32(w));
        }
        for j in 0..16 {
            first.assert_eq(cur[w1 + j].dup(), be_word(j));
        }
        first.assert_eq(cur[w2].dup(), be_word(16));
    }
}

/// The 64-byte block's big-endian words.
fn block_words(bytes: &[u8]) -> [u32; 16] {
    std::array::from_fn(|j| u32::from_be_bytes(bytes[4 * j..4 * j + 4].try_into().unwrap()))
}

/// The trace for the 256-bit integer `k` (not range-checked), with the
/// HASH160. `h1_override` (tests only) replaces the chaining value block 2
/// starts from (and the `h1` columns).
fn trace(
    k: &BigUint,
    h1_override: Option<[u32; 8]>,
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    let q = secp256k1::fill(&mut v, WIDTH, EC, k, false)?;
    let enc = secp256k1::uncompress(&q);
    let mut second = [0u8; 64];
    second[0] = enc[64];
    second[1] = 0x80;
    second[56..].copy_from_slice(&((ENCODING_LEN as u64) * 8).to_be_bytes());
    let h1 = sha256::fill_block(&mut v, WIDTH, SHA1, &block_words(&enc[..64]), &sha256::IV);
    let h1 = h1_override.unwrap_or(h1);
    let h2 = sha256::fill_block(&mut v, WIDTH, SHA2, &block_words(&second), &h1);
    let mut digest = [0u8; 32];
    for (i, w) in h2.iter().enumerate() {
        digest[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    let m = ripemd160::padded_block(&digest);
    ripemd160::fill(&mut v, WIDTH, RMD, &m);
    for t in 0..TRACE_HEIGHT {
        let row = &mut v[t * WIDTH..(t + 1) * WIDTH];
        for (j, &w) in h1.iter().enumerate() {
            put_digits(row, H1 + 8 * j, w as u64, 8);
        }
        for (i, &w) in m.iter().take(8).enumerate() {
            put_digits(row, LINK + 8 * i, w as u64, 8);
        }
    }
    Ok((
        RowMajorMatrix::new(v, WIDTH),
        ripemd160::ripemd160_short(&digest),
    ))
}

/// The trace proving knowledge of the private key `k` (0 < k < n).
pub fn generate_trace(k: &[u8; 32]) -> Result<RowMajorMatrix<Val>, ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, None).map(|(t, _)| t)
}

/// For tests: a trace whose block 2 starts from (and whose `h1` columns
/// hold) `h1` instead of block 1's real output, everything after it
/// consistent. Returns it with the resulting HASH160.
#[doc(hidden)]
pub fn trace_with_chaining_value(
    k: &[u8; 32],
    h1: [u32; 8],
) -> Result<(RowMajorMatrix<Val>, [u8; 20]), ScalarError> {
    let k = secp256k1::scalar(k).ok_or(ScalarError::OutOfRange)?;
    trace(&k, Some(h1))
}

const STATEMENT: &str = "keyhash/uncompressed";

/// Prove knowledge of a private key whose uncompressed public key has the
/// HASH160 [`key_hash`]`(k)`, revealing only that hash, bound to `context`,
/// under the default profile. **Not constant-time** in `k`.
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
        &UncompressedKeyHashAir,
        trace,
        &ripemd160::digest_words(&hash),
    )
}

/// Verify a proof that its prover knows a private key whose uncompressed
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
        &UncompressedKeyHashAir,
        proof,
        &ripemd160::digest_words(hash),
    )
}
