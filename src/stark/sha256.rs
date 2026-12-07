//! An AIR for SHA-256 of a short message (one 64-byte block), and the
//! statement "I know a message of `len` bytes whose SHA-256 is `digest`".
//!
//! This is the first gadget of the claim circuit. HASH160 hashes a 33-byte
//! compressed public key with SHA-256, which fits in one block.
//!
//! # Trace layout
//!
//! One row per round. Row `t` holds the working state *before* round `t`,
//! and the message-schedule window `W[t..t+16]`; row 64 holds the state
//! after the last round. The trace has 128 rows (a power of two). Rows past
//! 64 keep applying the round function with `K = 0`: they are constrained
//! like any other row, but nothing reads them.
//!
//! Columns ([`cols`]), all in the base field:
//!
//! | columns | content |
//! |---|---|
//! | `a b c e f g` | the six state words SHA-256's round functions read bitwise, as 32 bits each |
//! | `d h` | the two state words only ever added, as one 32-bit word each |
//! | `w[0..16]` | the schedule window, as 16 words |
//! | `x0 x1 x14` | the bits of `w[0]`, `w[1]` and `w[14]` |
//! | `ca ce cw` | carry bits of the three additions mod 2^32 (3, 3, 2 bits) |
//! | `oc` | 8 carry bits of the final feed-forward (used on row 64) |
//!
//! Every addition mod 2^32 is checked as `result + 2^32·carry = sum` over
//! the integers. That is exact in the field: no sum reaches 2^36, far below
//! p ≈ 2^64. Every bit and carry column is constrained to be boolean, so
//! words and carries can't take field values outside their range.
//!
//! The window keeps words, not bits; only three positions are decomposed.
//! `x0` range-checks every schedule word as it reaches the front of the
//! window (row `t` checks `W[t]`, for every round), and `x1` and `x14` feed
//! σ0 and σ1. Each decomposition is exact: 32 boolean bits can only sum to
//! the word itself.
//!
//! Periodic columns (public, not committed) supply the round constant
//! `K[t]`, a selector for row 64, and the message padding. The public values
//! are the eight digest words. The message length is a parameter of the
//! AIR: the padding it implies fixes bits of `x0` on rows 0–15 (word `j` of
//! the block is at the front of the window on row `j`), so a proof for one
//! length never verifies as a proof for another.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Dup, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

// Re-exported so existing `sha256::` import paths keep working.
use super::config::{DEFAULT_PROFILE, FriProfile, Val};
use super::util::{put_bits, word};
use super::{StarkError, StarkProof, prove_air, verify_air};
pub use super::{TRACE_HEIGHT, expected_degree_bits};

/// The longest message that fits one block with its padding.
pub const MAX_MSG_LEN: usize = 55;
const ROWS_USED: usize = 64;

/// Column offsets of the trace.
pub mod cols {
    pub const A: usize = 0;
    pub const B: usize = A + 32;
    pub const C: usize = B + 32;
    pub const E: usize = C + 32;
    pub const F: usize = E + 32;
    pub const G: usize = F + 32;
    pub const D: usize = G + 32;
    pub const H: usize = D + 1;
    /// The schedule window, as words.
    pub const W: usize = H + 1;
    /// Bits of `w[0]`, `w[1]`, `w[14]`.
    pub const X0: usize = W + 16;
    pub const X1: usize = X0 + 32;
    pub const X14: usize = X1 + 32;
    pub const CA: usize = X14 + 32;
    pub const CE: usize = CA + 3;
    pub const CW: usize = CE + 3;
    pub const OC: usize = CW + 2;
    /// Trace width.
    pub const WIDTH: usize = OC + 8;
}
pub use cols::WIDTH;
use cols::*;

/// Columns constrained to be bits: everything except the `d`, `h` and
/// window words.
fn bit_columns() -> impl Iterator<Item = usize> {
    (A..D).chain(X0..WIDTH)
}

pub const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

// ---------------------------------------------------------------------------
// Reference SHA-256 (single block), used for witness generation and tests
// ---------------------------------------------------------------------------

fn big_s0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}
fn big_s1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}
fn small_s0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}
fn small_s1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ (!e & g)
}
fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

/// The padded block of a message of at most [`MAX_MSG_LEN`] bytes, as
/// big-endian words.
pub fn padded_block(msg: &[u8]) -> [u32; 16] {
    assert!(msg.len() <= MAX_MSG_LEN);
    let mut block = [0u8; 64];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] = 0x80;
    block[56..].copy_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
    let mut w = [0u32; 16];
    for (j, word) in w.iter_mut().enumerate() {
        *word = u32::from_be_bytes(block[4 * j..4 * j + 4].try_into().unwrap());
    }
    w
}

/// SHA-256 of a message of at most [`MAX_MSG_LEN`] bytes.
pub fn sha256_short(msg: &[u8]) -> [u8; 32] {
    let rows = trace_values(msg);
    let s = rows[ROWS_USED].state;
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&IV[i].wrapping_add(s[i]).to_be_bytes());
    }
    out
}

/// SHA-256 of a message of any length (a plain reference; the gadget
/// proves one block).
pub fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut data = msg.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
    let mut h = IV;
    for block in data.chunks(64) {
        let mut w = [0u32; 64];
        for (j, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes(block[4 * j..4 * j + 4].try_into().unwrap());
        }
        for t in 16..64 {
            w[t] = small_s1(w[t - 2])
                .wrapping_add(w[t - 7])
                .wrapping_add(small_s0(w[t - 15]))
                .wrapping_add(w[t - 16]);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for t in 0..64 {
            let t1 = hh
                .wrapping_add(big_s1(e))
                .wrapping_add(ch(e, f, g))
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let t2 = big_s0(a).wrapping_add(maj(a, b, c));
            (hh, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// The digest as the AIR's public values: eight big-endian words.
pub fn digest_words(digest: &[u8; 32]) -> Vec<Val> {
    (0..8)
        .map(|i| {
            Val::from_u32(u32::from_be_bytes(
                digest[4 * i..4 * i + 4].try_into().unwrap(),
            ))
        })
        .collect()
}

/// What one trace row holds, as integers.
#[derive(Clone, Copy)]
struct RowValues {
    /// a, b, c, d, e, f, g, h.
    state: [u32; 8],
    window: [u32; 16],
    ca: u64,
    ce: u64,
    cw: u64,
}

fn trace_values(msg: &[u8]) -> Vec<RowValues> {
    block_trace_values(&padded_block(msg), &IV)
}

/// The rows of one compression of `block` from chaining value `iv`.
fn block_trace_values(block: &[u32; 16], iv: &[u32; 8]) -> Vec<RowValues> {
    let mut state = *iv;
    let mut window = *block;
    let mut rows = Vec::with_capacity(TRACE_HEIGHT);
    for t in 0..TRACE_HEIGHT {
        let [a, b, c, d, e, f, g, h] = state;
        let k = K.get(t).copied().unwrap_or(0);
        let t1 = h as u64 + big_s1(e) as u64 + ch(e, f, g) as u64 + k as u64 + window[0] as u64;
        let t2 = big_s0(a) as u64 + maj(a, b, c) as u64;
        let sum_a = t1 + t2;
        let sum_e = d as u64 + t1;
        let sum_w = small_s1(window[14]) as u64
            + window[9] as u64
            + small_s0(window[1]) as u64
            + window[0] as u64;
        rows.push(RowValues {
            state,
            window,
            ca: sum_a >> 32,
            ce: sum_e >> 32,
            cw: sum_w >> 32,
        });
        state = [sum_a as u32, a, b, c, sum_e as u32, e, f, g];
        window.copy_within(1.., 0);
        window[15] = sum_w as u32;
    }
    rows
}

/// The compression function: `block` from chaining value `iv`.
pub fn compress_block(block: &[u32; 16], iv: &[u32; 8]) -> [u32; 8] {
    let s = block_trace_values(block, iv)[ROWS_USED].state;
    std::array::from_fn(|i| iv[i].wrapping_add(s[i]))
}

/// Write the gadget's trace for `msg` (one block, standard IV) into
/// columns `offset..offset + WIDTH` of a row-major matrix of `stride`
/// columns and [`TRACE_HEIGHT`] rows.
pub(crate) fn fill(values: &mut [Val], stride: usize, offset: usize, msg: &[u8]) {
    fill_block(values, stride, offset, &padded_block(msg), &IV);
}

/// Write the gadget's trace for compressing `block` from chaining value
/// `iv`. Returns the new chaining value.
pub(crate) fn fill_block(
    values: &mut [Val],
    stride: usize,
    offset: usize,
    block: &[u32; 16],
    iv: &[u32; 8],
) -> [u32; 8] {
    let rows = block_trace_values(block, iv);
    for (t, r) in rows.iter().enumerate() {
        let row = &mut values[t * stride + offset..t * stride + offset + WIDTH];
        let [a, b, c, d, e, f, g, h] = r.state;
        for (col, x) in [(A, a), (B, b), (C, c), (E, e), (F, f), (G, g)] {
            put_bits(row, col, x as u64, 32);
        }
        row[D] = Val::from_u32(d);
        row[H] = Val::from_u32(h);
        for (j, &x) in r.window.iter().enumerate() {
            row[W + j] = Val::from_u32(x);
        }
        put_bits(row, X0, r.window[0] as u64, 32);
        put_bits(row, X1, r.window[1] as u64, 32);
        put_bits(row, X14, r.window[14] as u64, 32);
        put_bits(row, CA, r.ca, 3);
        put_bits(row, CE, r.ce, 3);
        put_bits(row, CW, r.cw, 2);
        if t == ROWS_USED {
            for i in 0..8 {
                row[OC + i] = Val::from_u64((iv[i] as u64 + r.state[i] as u64) >> 32);
            }
        }
    }
    let s = rows[ROWS_USED].state;
    std::array::from_fn(|i| iv[i].wrapping_add(s[i]))
}

/// The trace proving knowledge of `msg`.
pub fn generate_trace(msg: &[u8]) -> RowMajorMatrix<Val> {
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    fill(&mut v, WIDTH, 0, msg);
    RowMajorMatrix::new(v, WIDTH)
}

// ---------------------------------------------------------------------------
// The AIR
// ---------------------------------------------------------------------------

/// Periodic columns the gadget reads.
pub(crate) const NUM_PERIODIC: usize = 2 + 64;

/// How the block a gadget instance compresses is padded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
///
/// Supported messages: those whose final block holds both the 0x80 marker
/// and the 8-byte length, i.e. lengths ≢ 56..=63 (mod 64). For those other
/// lengths the marker falls in the penultimate block and the length in an
/// extra last block; that split padding is not supported (no claim needs
/// it: the inputs are 22, 33, 32 and 65 bytes).
pub(crate) enum Padding {
    /// The last block of a `total`-byte message, holding its final `bytes`
    /// bytes (at most 55), the 0x80 marker and the length. A one-block
    /// message of length `n` is `Final { bytes: n, total: n }`.
    Final { bytes: usize, total: usize },
    /// A block of message bytes only, with no padding.
    None,
}

/// The gadget's periodic columns for a message of `msg_len` bytes in one
/// block. See [`periodic_padded`].
pub(crate) fn periodic<Fld: PrimeCharacteristicRing>(msg_len: usize) -> Vec<Vec<Fld>> {
    periodic_padded(Padding::Final {
        bytes: msg_len,
        total: msg_len,
    })
}

/// The gadget's periodic columns: the round constant, the row-64 selector,
/// and the padding as a mask and a value for each bit of `x0`. Word `j` of
/// the block is `W[j]`, at the front of the window on row `j`; byte `k` is
/// byte `k mod 4` (big-endian) of word `k/4`. Every padding byte is fixed.
pub(crate) fn periodic_padded<Fld: PrimeCharacteristicRing>(padding: Padding) -> Vec<Vec<Fld>> {
    let k = (0..TRACE_HEIGHT)
        .map(|t| Fld::from_u32(K.get(t).copied().unwrap_or(0)))
        .collect();
    let last = (0..TRACE_HEIGHT)
        .map(|t| Fld::from_bool(t == ROWS_USED))
        .collect();
    let mut mask = vec![vec![Fld::ZERO; TRACE_HEIGHT]; 32];
    let mut value = vec![vec![Fld::ZERO; TRACE_HEIGHT]; 32];
    let (first_pad, block) = match padding {
        Padding::None => (64, [0u8; 64]),
        Padding::Final { bytes, total } => {
            assert!(bytes <= MAX_MSG_LEN, "no room for the padding");
            let mut block = [0u8; 64];
            block[bytes] = 0x80;
            block[56..].copy_from_slice(&((total as u64) * 8).to_be_bytes());
            (bytes, block)
        }
    };
    for (k, &byte) in block.iter().enumerate().skip(first_pad) {
        let (row, shift) = (k / 4, 8 * (3 - k % 4));
        for i in 0..8 {
            mask[shift + i][row] = Fld::ONE;
            value[shift + i][row] = Fld::from_u8((byte >> i) & 1);
        }
    }
    let mut columns = vec![k, last];
    columns.extend(mask);
    columns.extend(value);
    columns
}

/// SHA-256 of one block, for a message of `msg_len` bytes, with the digest
/// as the public values.
#[derive(Clone, Debug)]
pub struct Sha256Air {
    msg_len: usize,
}

impl Sha256Air {
    pub fn new(msg_len: usize) -> Self {
        assert!(msg_len <= MAX_MSG_LEN, "message too long for one block");
        Sha256Air { msg_len }
    }
}

impl<Fld: PrimeCharacteristicRing + Sync> BaseAir<Fld> for Sha256Air {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        8
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Fld>]>
    where
        Fld: Clone,
    {
        Cow::Owned(periodic(self.msg_len))
    }
}

/// Bit `i` of `x` rotated right by `n`.
fn rotr<E: PrimeCharacteristicRing>(x: &[E], n: usize, i: usize) -> E {
    x[(i + n) % 32].dup()
}

/// Bit `i` of `x` shifted right by `n`.
fn shr<E: PrimeCharacteristicRing>(x: &[E], n: usize, i: usize) -> E {
    if i + n < 32 { x[i + n].dup() } else { E::ZERO }
}

/// `rotr(x, r1) ^ rotr(x, r2) ^ (rotr or shr)(x, r3)`, as a word.
fn sigma<E: PrimeCharacteristicRing>(x: &[E], r1: usize, r2: usize, r3: usize, shift: bool) -> E {
    word(
        &(0..32)
            .map(|i| {
                let third = if shift { shr(x, r3, i) } else { rotr(x, r3, i) };
                rotr(x, r1, i).xor3(&rotr(x, r2, i), &third)
            })
            .collect::<Vec<_>>(),
    )
}

impl<AB: AirBuilder> Air<AB> for Sha256Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let periodic: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let digest: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        eval(
            builder,
            &cur,
            &nxt,
            &periodic,
            &standard_iv::<AB>(),
            &digest,
        );
    }
}

/// The gadget's constraints, on its own columns (`cur` and `nxt`, each
/// [`WIDTH`] wide) and periodic columns. `iv` is the eight chaining-value
/// words the compression starts from and feeds forward: the standard IV
/// ([`standard_iv`]) for a message's first block, or the previous block's
/// output. They must be 32-bit words. `digest` is the eight big-endian words
/// the feed-forward on row 64 must equal: public values for the preimage
/// statement, or another gadget's columns when composed.
pub(crate) fn eval<AB: AirBuilder>(
    builder: &mut AB,
    cur: &[AB::Expr],
    nxt: &[AB::Expr],
    periodic: &[AB::Expr],
    iv: &[AB::Expr],
    digest: &[AB::Expr],
) {
    {
        let (k, is_last_round) = (periodic[0].dup(), periodic[1].dup());
        let two32 = AB::Expr::from_u64(1 << 32);
        let bits = |row: &[AB::Expr], at: usize| row[at..at + 32].to_vec();

        // Every bit and carry column is boolean.
        for col in bit_columns() {
            builder.assert_bool(cur[col].dup());
        }

        // The window's bit decompositions.
        builder.assert_eq(word(&cur[X0..X0 + 32]), cur[W].dup());
        builder.assert_eq(word(&cur[X1..X1 + 32]), cur[W + 1].dup());
        builder.assert_eq(word(&cur[X14..X14 + 32]), cur[W + 14].dup());

        // The padding the message length implies, on rows 0-15.
        for i in 0..32 {
            let (mask, value) = (periodic[2 + i].dup(), periodic[2 + 32 + i].dup());
            builder.assert_eq(mask * cur[X0 + i].dup(), value);
        }

        // First row: the chaining value. (Boolean bits summing to a
        // 32-bit word are that word's bits.)
        {
            let mut first = builder.when_first_row();
            for (col, i) in [(A, 0), (B, 1), (C, 2), (E, 4), (F, 5), (G, 6)] {
                first.assert_eq(word(&cur[col..col + 32]), iv[i].dup());
            }
            first.assert_eq(cur[D].dup(), iv[3].dup());
            first.assert_eq(cur[H].dup(), iv[7].dup());
        }

        // One round, current row to next.
        let (a, b, c) = (bits(cur, A), bits(cur, B), bits(cur, C));
        let (e, f, g) = (bits(cur, E), bits(cur, F), bits(cur, G));

        let ch = word(
            &(0..32)
                .map(|i| e[i].dup() * f[i].dup() + e[i].andn(&g[i]))
                .collect::<Vec<_>>(),
        );
        let maj = word(
            &(0..32)
                .map(|i| {
                    let (x, y, z) = (&a[i], &b[i], &c[i]);
                    x.dup() * y.dup() + x.dup() * z.dup() + y.dup() * z.dup()
                        - (x.dup() * y.dup() * z.dup()).double()
                })
                .collect::<Vec<_>>(),
        );
        let t1 = cur[H].dup() + sigma(&e, 6, 11, 25, false) + ch + k + cur[W].dup();
        let t2 = sigma(&a, 2, 13, 22, false) + maj;
        let carry = |at: usize, n: usize| word(&cur[at..at + n]);
        let schedule = sigma(&bits(cur, X14), 17, 19, 10, true)
            + cur[W + 9].dup()
            + sigma(&bits(cur, X1), 7, 18, 3, true)
            + cur[W].dup();
        {
            let mut tr = builder.when_transition();
            tr.assert_eq(
                word(&nxt[A..A + 32]) + two32.dup() * carry(CA, 3),
                t1.dup() + t2,
            );
            tr.assert_eq(
                word(&nxt[E..E + 32]) + two32.dup() * carry(CE, 3),
                cur[D].dup() + t1,
            );
            for i in 0..32 {
                tr.assert_eq(nxt[B + i].dup(), cur[A + i].dup());
                tr.assert_eq(nxt[C + i].dup(), cur[B + i].dup());
                tr.assert_eq(nxt[F + i].dup(), cur[E + i].dup());
                tr.assert_eq(nxt[G + i].dup(), cur[F + i].dup());
            }
            tr.assert_eq(nxt[D].dup(), word(&cur[C..C + 32]));
            tr.assert_eq(nxt[H].dup(), word(&cur[G..G + 32]));
            for j in 0..15 {
                tr.assert_eq(nxt[W + j].dup(), cur[W + j + 1].dup());
            }
            // The new word is range-checked when it reaches the front.
            tr.assert_eq(nxt[W + 15].dup() + two32.dup() * carry(CW, 2), schedule);
        }

        // Row 64: the feed-forward equals `digest`.
        let state = [
            word(&a),
            word(&b),
            word(&c),
            cur[D].dup(),
            word(&e),
            word(&f),
            word(&g),
            cur[H].dup(),
        ];
        let mut last = builder.when(is_last_round);
        for i in 0..8 {
            last.assert_eq(
                state[i].dup() + iv[i].dup(),
                digest[i].dup() + two32.dup() * cur[OC + i].dup(),
            );
        }
    }
}

/// The standard SHA-256 IV, as constant expressions.
pub(crate) fn standard_iv<AB: AirBuilder>() -> Vec<AB::Expr> {
    IV.iter().map(|&w| AB::Expr::from_u32(w)).collect()
}

// ---------------------------------------------------------------------------
// The statement
// ---------------------------------------------------------------------------

/// The statement's name in the transcript, which also binds the length.
fn statement(msg_len: usize) -> String {
    format!("sha256-preimage/len={msg_len}")
}

/// Prove knowledge of `msg` (at most [`MAX_MSG_LEN`] bytes), revealing only
/// its SHA-256 and length, bound to `context`, under the default profile.
pub fn prove_preimage(msg: &[u8], context: &[u8]) -> Result<StarkProof, StarkError> {
    prove_preimage_with(&DEFAULT_PROFILE, msg, context)
}

/// [`prove_preimage`] under a given FRI profile.
pub fn prove_preimage_with(
    profile: &FriProfile,
    msg: &[u8],
    context: &[u8],
) -> Result<StarkProof, StarkError> {
    if msg.len() > MAX_MSG_LEN {
        return Err(StarkError::Witness("message longer than one block"));
    }
    prove_air(
        profile,
        &statement(msg.len()),
        context,
        &Sha256Air::new(msg.len()),
        generate_trace(msg),
        &digest_words(&sha256_short(msg)),
    )
}

/// Verify a proof that its prover knows a `msg_len`-byte message with
/// SHA-256 `digest`, made for `context`, under the default profile.
pub fn verify_preimage(
    digest: &[u8; 32],
    msg_len: usize,
    context: &[u8],
    proof: &StarkProof,
) -> Result<(), StarkError> {
    verify_preimage_with(&DEFAULT_PROFILE, digest, msg_len, context, proof)
}

/// [`verify_preimage`] under a given FRI profile.
pub fn verify_preimage_with(
    profile: &FriProfile,
    digest: &[u8; 32],
    msg_len: usize,
    context: &[u8],
    proof: &StarkProof,
) -> Result<(), StarkError> {
    if msg_len > MAX_MSG_LEN {
        return Err(StarkError::Verify("message length out of range".into()));
    }
    verify_air(
        profile,
        &statement(msg_len),
        context,
        &Sha256Air::new(msg_len),
        proof,
        &digest_words(digest),
    )
}
