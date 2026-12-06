//! HASH160 — RIPEMD-160(SHA-256(·)) — of a 33-byte compressed public key,
//! and the statement "I know a public key whose HASH160 is `h`".
//!
//! This is the hash half of the unexposed-output claim (§6): a P2PKH or
//! P2WPKH output commits to HASH160 of the public key. A later gadget
//! derives the public key from a private key inside the same proof.
//!
//! # Composition
//!
//! One trace, [`super::TRACE_HEIGHT`] rows, three column groups side by
//! side:
//!
//! | columns | content |
//! |---|---|
//! | the SHA-256 gadget | SHA-256 of the 33-byte key, its padding fixed for that length |
//! | the RIPEMD-160 gadget | RIPEMD-160 of the 32-byte SHA-256 digest |
//! | `link` | the bits of RIPEMD-160's message words 0-7 |
//!
//! SHA-256 produces big-endian words and RIPEMD-160 reads little-endian
//! ones, so the digest crosses over byte-swapped. The link bits decompose
//! RIPEMD-160's message words 0-7 on every row. Their byte-swapped words are
//! what the SHA-256 gadget's row-64 feed-forward must equal. Message words
//! 8-15 are the fixed padding of a 32-byte message. The public values are
//! the five little-endian words of the HASH160.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

use super::config::{DEFAULT_PROFILE, FriProfile, Val};
use super::util::{put_bits, word};
use super::{StarkError, StarkProof, TRACE_HEIGHT, prove_air, ripemd160, sha256, verify_air};

/// A compressed secp256k1 public key.
pub const PUBKEY_LEN: usize = 33;

/// Column offsets of the composed trace.
pub mod cols {
    use super::{ripemd160, sha256};
    pub const SHA: usize = 0;
    pub const RMD: usize = SHA + sha256::WIDTH;
    /// Bits of RIPEMD-160's message words 0-7 (32 each).
    pub const LINK: usize = RMD + ripemd160::WIDTH;
    pub const WIDTH: usize = LINK + 8 * 32;
}
pub use cols::WIDTH;
use cols::*;

/// RIPEMD-160's message words 8-15 for a 32-byte message: the 0x80 byte,
/// zeros, and the length in bits (little-endian).
const RMD_PADDING: [u32; 8] = [0x80, 0, 0, 0, 0, 0, 256, 0];

/// HASH160 of `msg` (at most 55 bytes).
pub fn hash160(msg: &[u8]) -> [u8; 20] {
    ripemd160::ripemd160_short(&sha256::sha256_short(msg))
}

/// HASH160 of a 33-byte public key.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hash160Air;

impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for Hash160Air {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        5
    }

    fn num_periodic_columns(&self) -> usize {
        sha256::NUM_PERIODIC + ripemd160::NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        let mut p = sha256::periodic(PUBKEY_LEN);
        p.extend(ripemd160::periodic());
        Cow::Owned(p)
    }
}

impl<AB: AirBuilder> Air<AB> for Hash160Air {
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
        let m = |i: usize| cur[RMD + ripemd160::cols::M + i].dup();

        // The link: boolean bits decomposing RIPEMD-160's message words 0-7.
        for bit in &cur[LINK..WIDTH] {
            builder.assert_bool(bit.dup());
        }
        for i in 0..8 {
            let at = LINK + 32 * i;
            builder.assert_eq(word(&cur[at..at + 32]), m(i));
        }
        // ...whose byte-swapped words are the SHA-256 digest words.
        let digest: Vec<AB::Expr> = (0..8)
            .map(|i| {
                let bits = &cur[LINK + 32 * i..LINK + 32 * (i + 1)];
                (0..32).fold(AB::Expr::ZERO, |acc, k| {
                    let (byte, bit) = (k / 8, k % 8);
                    let to = 8 * (3 - byte) + bit;
                    acc + bits[k].dup() * AB::Expr::from_u64(1 << to)
                })
            })
            .collect();
        // RIPEMD-160's padding for a 32-byte message (the words are
        // constant across rows, which the gadget checks).
        {
            let mut first = builder.when_first_row();
            for (i, &w) in RMD_PADDING.iter().enumerate() {
                first.assert_eq(m(8 + i), AB::Expr::from_u32(w));
            }
        }
        let (sp, rp) = periodic.split_at(sha256::NUM_PERIODIC);
        sha256::eval(builder, &cur[SHA..RMD], &nxt[SHA..RMD], sp, &digest);
        ripemd160::eval(builder, &cur[RMD..LINK], &nxt[RMD..LINK], rp, &hash);
    }
}

/// The trace proving knowledge of `pubkey`.
pub fn generate_trace(pubkey: &[u8; PUBKEY_LEN]) -> RowMajorMatrix<Val> {
    trace_with_ripemd_input(pubkey, &sha256::sha256_short(pubkey))
}

/// A trace whose SHA-256 half hashes `pubkey` and whose RIPEMD-160 half
/// (and link) hashes `ripemd_input`. Each half is internally consistent;
/// only a mismatched input makes it invalid. For testing that the link is
/// what binds the two.
#[doc(hidden)]
pub fn trace_with_ripemd_input(
    pubkey: &[u8; PUBKEY_LEN],
    ripemd_input: &[u8; 32],
) -> RowMajorMatrix<Val> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    sha256::fill(&mut v, WIDTH, SHA, pubkey);
    let m = ripemd160::padded_block(ripemd_input);
    ripemd160::fill(&mut v, WIDTH, RMD, &m);
    for t in 0..TRACE_HEIGHT {
        let row = &mut v[t * WIDTH..(t + 1) * WIDTH];
        for (i, &w) in m.iter().take(8).enumerate() {
            put_bits(row, LINK + 32 * i, w as u64, 32);
        }
    }
    RowMajorMatrix::new(v, WIDTH)
}

const STATEMENT: &str = "hash160/pubkey33";

/// Prove knowledge of a public key with the given HASH160, revealing only
/// the hash, bound to `context`, under the default profile.
pub fn prove(pubkey: &[u8; PUBKEY_LEN], context: &[u8]) -> Result<StarkProof, StarkError> {
    prove_with(&DEFAULT_PROFILE, pubkey, context)
}

/// [`prove`] under a given FRI profile.
pub fn prove_with(
    profile: &FriProfile,
    pubkey: &[u8; PUBKEY_LEN],
    context: &[u8],
) -> Result<StarkProof, StarkError> {
    prove_air(
        profile,
        STATEMENT,
        context,
        &Hash160Air,
        generate_trace(pubkey),
        &ripemd160::digest_words(&hash160(pubkey)),
    )
}

/// Verify a proof that its prover knows a public key whose HASH160 is
/// `hash`, made for `context`, under the default profile.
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
        &Hash160Air,
        proof,
        &ripemd160::digest_words(hash),
    )
}
