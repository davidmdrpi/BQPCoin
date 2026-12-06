//! An AIR gadget for RIPEMD-160 of one 64-byte block: the second half of
//! HASH160 (see [`super::hash160`]).
//!
//! # Trace layout
//!
//! RIPEMD-160 runs two independent lines (left and right) of 80 steps over
//! the same message block. One row per step: row `t` holds both lines'
//! state *before* step `t`, and row 80 holds the state after the last step.
//! Rows past 80 repeat the step schedule from step 0 (`t mod 80`). They are
//! constrained like any other row, but nothing reads them.
//!
//! Columns ([`cols`]):
//!
//! | columns | content |
//! |---|---|
//! | `m[0..16]` | the message block, as 16 little-endian words, the same on every row |
//! | per line: `b c d` | the three state words the step's boolean function reads, as 32 bits each |
//! | per line: `a e` | the two state words only ever added, as words |
//! | per line: `v` | `a + f(b, c, d) + X + K` mod 2^32, as 32 bits (it is rotated) |
//! | per line: `cv ct` | carry bits of the step's two additions (2 and 1 bits) |
//! | `oc` | carry bits of the final combination, 2 per output word |
//!
//! A step is `T = rol_s(a + f(b, c, d) + X + K) + e`, then `a ← e`,
//! `e ← d`, `d ← rol10(c)`, `c ← b`, `b ← T`. So `T` is the next row's
//! `b`, whose bits are already there. Additions are checked exactly with
//! carries, as in the SHA-256 gadget (sums stay below 2^35, far below p).
//!
//! Which message word, constant, boolean function and rotation each step
//! uses is a public schedule. It is supplied by periodic one-hot selector
//! columns, so every row runs the same constraint polynomial. The caller
//! constrains the message words (they are only checked to be constant
//! across rows here) and supplies the five output words to check.

use super::TRACE_HEIGHT;
use super::config::Val;
use super::util::{or_not, put_bits, word};
use p3_air::AirBuilder;
use p3_field::{Dup, PrimeCharacteristicRing};

/// The longest message that fits one block with its padding.
pub const MAX_MSG_LEN: usize = 55;
const STEPS: usize = 80;

/// Column offsets of the gadget.
pub mod cols {
    /// Message words.
    pub const M: usize = 0;
    /// Offsets within one line.
    pub const LB: usize = 0;
    pub const LC: usize = LB + 32;
    pub const LD: usize = LC + 32;
    pub const LA: usize = LD + 32;
    pub const LE: usize = LA + 1;
    pub const LV: usize = LE + 1;
    pub const LCV: usize = LV + 32;
    pub const LCT: usize = LCV + 2;
    pub const LINE_WIDTH: usize = LCT + 1;
    /// The two lines.
    pub const LEFT: usize = M + 16;
    pub const RIGHT: usize = LEFT + LINE_WIDTH;
    /// Carries of the final combination.
    pub const OC: usize = RIGHT + LINE_WIDTH;
    /// Gadget width.
    pub const WIDTH: usize = OC + 10;
}
pub use cols::WIDTH;
use cols::*;

pub const IV: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
const K_LEFT: [u32; 5] = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E];
const K_RIGHT: [u32; 5] = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000];
#[rustfmt::skip]
const R_LEFT: [usize; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
#[rustfmt::skip]
const R_RIGHT: [usize; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
#[rustfmt::skip]
const S_LEFT: [usize; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
#[rustfmt::skip]
const S_RIGHT: [usize; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
/// Rotation amounts used by either line.
const MIN_SHIFT: usize = 5;
const NUM_SHIFTS: usize = 11; // 5..=15

/// The schedule of one line at step `j`: (boolean function index 0-4,
/// constant, message word index, rotation).
fn schedule(right: bool, j: usize) -> (usize, u32, usize, usize) {
    let round = j / 16;
    if right {
        (4 - round, K_RIGHT[round], R_RIGHT[j], S_RIGHT[j])
    } else {
        (round, K_LEFT[round], R_LEFT[j], S_LEFT[j])
    }
}

// ---------------------------------------------------------------------------
// Reference RIPEMD-160 (single block), for witness generation and tests
// ---------------------------------------------------------------------------

fn boolean(func: usize, x: u32, y: u32, z: u32) -> u32 {
    match func {
        0 => x ^ y ^ z,
        1 => (x & y) | (!x & z),
        2 => (x | !y) ^ z,
        3 => (x & z) | (y & !z),
        _ => x ^ (y | !z),
    }
}

/// The padded block of a message of at most [`MAX_MSG_LEN`] bytes, as
/// little-endian words.
pub fn padded_block(msg: &[u8]) -> [u32; 16] {
    assert!(msg.len() <= MAX_MSG_LEN);
    let mut block = [0u8; 64];
    block[..msg.len()].copy_from_slice(msg);
    block[msg.len()] = 0x80;
    block[56..].copy_from_slice(&((msg.len() as u64) * 8).to_le_bytes());
    let mut m = [0u32; 16];
    for (j, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes(block[4 * j..4 * j + 4].try_into().unwrap());
    }
    m
}

/// One line's state and the step's intermediate values, as integers.
#[derive(Clone, Copy)]
struct LineRow {
    /// a, b, c, d, e.
    state: [u32; 5],
    v: u32,
    cv: u64,
    ct: u64,
}

fn line_rows(m: &[u32; 16], right: bool) -> Vec<LineRow> {
    let mut state = IV;
    let mut rows = Vec::with_capacity(TRACE_HEIGHT);
    for t in 0..TRACE_HEIGHT {
        let [a, b, c, d, e] = state;
        let (func, k, r, s) = schedule(right, t % STEPS);
        let sum_v = a as u64 + boolean(func, b, c, d) as u64 + m[r] as u64 + k as u64;
        let v = sum_v as u32;
        let sum_t = v.rotate_left(s as u32) as u64 + e as u64;
        rows.push(LineRow {
            state,
            v,
            cv: sum_v >> 32,
            ct: sum_t >> 32,
        });
        state = [e, sum_t as u32, b, c.rotate_left(10), d];
    }
    rows
}

/// The output words of the compression function after 80 steps, with the
/// carries of their three-term sums.
fn combine(left: &[u32; 5], right: &[u32; 5]) -> [(u32, u64); 5] {
    let [al, bl, cl, dl, el] = *left;
    let [ar, br, cr, dr, er] = *right;
    let sums = [
        IV[1] as u64 + cl as u64 + dr as u64,
        IV[2] as u64 + dl as u64 + er as u64,
        IV[3] as u64 + el as u64 + ar as u64,
        IV[4] as u64 + al as u64 + br as u64,
        IV[0] as u64 + bl as u64 + cr as u64,
    ];
    sums.map(|s| (s as u32, s >> 32))
}

/// RIPEMD-160 of a padded block, as five little-endian words.
pub fn compress(m: &[u32; 16]) -> [u32; 5] {
    let l = line_rows(m, false)[STEPS].state;
    let r = line_rows(m, true)[STEPS].state;
    combine(&l, &r).map(|(w, _)| w)
}

/// RIPEMD-160 of a message of at most [`MAX_MSG_LEN`] bytes.
pub fn ripemd160_short(msg: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, w) in compress(&padded_block(msg)).iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// A RIPEMD-160 digest as five little-endian words (the gadget's output).
pub fn digest_words(digest: &[u8; 20]) -> Vec<Val> {
    (0..5)
        .map(|i| {
            Val::from_u32(u32::from_le_bytes(
                digest[4 * i..4 * i + 4].try_into().unwrap(),
            ))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The gadget
// ---------------------------------------------------------------------------

/// Write the gadget's trace for the padded block `m` into columns
/// `offset..offset + WIDTH` of a row-major matrix of `stride` columns and
/// [`TRACE_HEIGHT`] rows.
pub(crate) fn fill(values: &mut [Val], stride: usize, offset: usize, m: &[u32; 16]) {
    let lines = [(LEFT, line_rows(m, false)), (RIGHT, line_rows(m, true))];
    let out = combine(&lines[0].1[STEPS].state, &lines[1].1[STEPS].state);
    for t in 0..TRACE_HEIGHT {
        let row = &mut values[t * stride + offset..t * stride + offset + WIDTH];
        for (i, &w) in m.iter().enumerate() {
            row[M + i] = Val::from_u32(w);
        }
        for (base, rows) in &lines {
            let r = rows[t];
            let [a, b, c, d, e] = r.state;
            put_bits(row, base + LB, b as u64, 32);
            put_bits(row, base + LC, c as u64, 32);
            put_bits(row, base + LD, d as u64, 32);
            row[base + LA] = Val::from_u32(a);
            row[base + LE] = Val::from_u32(e);
            put_bits(row, base + LV, r.v as u64, 32);
            put_bits(row, base + LCV, r.cv, 2);
            put_bits(row, base + LCT, r.ct, 1);
        }
        if t == STEPS {
            for (k, &(_, carry)) in out.iter().enumerate() {
                put_bits(row, OC + 2 * k, carry, 2);
            }
        }
    }
}

/// Periodic columns the gadget reads.
pub(crate) const NUM_PERIODIC: usize = 2 + 5 + 2 * NUM_SHIFTS + 2 * 16 + 1;
const P_K: usize = 0; // left, right
const P_FUNC: usize = 2; // one-hot, by the left line's function index
const P_SHIFT: usize = P_FUNC + 5; // left, then right; one-hot over 5..=15
const P_MSG: usize = P_SHIFT + 2 * NUM_SHIFTS; // left, then right; one-hot over 16 words
const P_LAST: usize = P_MSG + 32;

/// The gadget's periodic columns: the public step schedule.
#[allow(clippy::needless_range_loop)] // several columns per row
pub(crate) fn periodic<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let mut p = vec![vec![F::ZERO; TRACE_HEIGHT]; NUM_PERIODIC];
    for t in 0..TRACE_HEIGHT {
        let j = t % STEPS;
        for (side, right) in [(0, false), (1, true)] {
            let (func, k, r, s) = schedule(right, j);
            p[P_K + side][t] = F::from_u32(k);
            if !right {
                p[P_FUNC + func][t] = F::ONE;
            }
            p[P_SHIFT + side * NUM_SHIFTS + (s - MIN_SHIFT)][t] = F::ONE;
            p[P_MSG + side * 16 + r][t] = F::ONE;
        }
        p[P_LAST][t] = F::from_bool(t == STEPS);
    }
    p
}

/// The five boolean functions, bitwise, as words of `(x, y, z)` bits.
fn boolean_words<E: PrimeCharacteristicRing>(x: &[E], y: &[E], z: &[E]) -> [E; 5] {
    let per_bit = |g: &dyn Fn(&E, &E, &E) -> E| {
        word(&(0..32).map(|i| g(&x[i], &y[i], &z[i])).collect::<Vec<_>>())
    };
    [
        per_bit(&|x, y, z| x.xor3(y, z)),
        per_bit(&|x, y, z| x.dup() * y.dup() + x.andn(z)),
        per_bit(&|x, y, z| or_not(x, y).xor(z)),
        per_bit(&|x, y, z| x.dup() * z.dup() + z.andn(y)),
        per_bit(&|x, y, z| x.xor(&or_not(y, z))),
    ]
}

/// The gadget's constraints, on its own columns (`cur` and `nxt`, each
/// [`WIDTH`] wide) and periodic columns. `out` is the five little-endian
/// output words the compression must produce.
pub(crate) fn eval<AB: AirBuilder>(
    builder: &mut AB,
    cur: &[AB::Expr],
    nxt: &[AB::Expr],
    periodic: &[AB::Expr],
    out: &[AB::Expr],
) {
    let two32 = AB::Expr::from_u64(1 << 32);
    let bits = |row: &[AB::Expr], at: usize| row[at..at + 32].to_vec();

    for base in [LEFT, RIGHT] {
        for col in (LB..LA).chain(LV..LINE_WIDTH) {
            builder.assert_bool(cur[base + col].dup());
        }
    }
    for bit in &cur[OC..WIDTH] {
        builder.assert_bool(bit.dup());
    }

    // First row: both lines start from the IV.
    {
        let mut first = builder.when_first_row();
        for base in [LEFT, RIGHT] {
            first.assert_eq(cur[base + LA].dup(), AB::Expr::from_u32(IV[0]));
            for (col, iv) in [(LB, IV[1]), (LC, IV[2]), (LD, IV[3])] {
                for i in 0..32 {
                    first.assert_eq(cur[base + col + i].dup(), AB::Expr::from_u32((iv >> i) & 1));
                }
            }
            first.assert_eq(cur[base + LE].dup(), AB::Expr::from_u32(IV[4]));
        }
    }

    // One step of each line, current row to next.
    let mut steps = Vec::new();
    for (side, base) in [LEFT, RIGHT].into_iter().enumerate() {
        let (b, c, d) = (
            bits(cur, base + LB),
            bits(cur, base + LC),
            bits(cur, base + LD),
        );
        let funcs = boolean_words(&b, &c, &d);
        // The right line runs the functions in reverse order.
        let f = (0..5).fold(AB::Expr::ZERO, |acc, i| {
            let func = if side == 0 { i } else { 4 - i };
            acc + periodic[P_FUNC + i].dup() * funcs[func].dup()
        });
        let x = (0..16).fold(AB::Expr::ZERO, |acc, i| {
            acc + periodic[P_MSG + side * 16 + i].dup() * cur[M + i].dup()
        });
        let v = bits(cur, base + LV);
        let rotated = (0..NUM_SHIFTS).fold(AB::Expr::ZERO, |acc, k| {
            let s = MIN_SHIFT + k;
            let rol = word(
                &(0..32)
                    .map(|i| v[(i + 32 - s) % 32].dup())
                    .collect::<Vec<_>>(),
            );
            acc + periodic[P_SHIFT + side * NUM_SHIFTS + k].dup() * rol
        });
        let sum_v = cur[base + LA].dup() + f + x + periodic[P_K + side].dup();
        steps.push((base, sum_v, rotated));
    }
    {
        let mut tr = builder.when_transition();
        for i in 0..16 {
            tr.assert_eq(nxt[M + i].dup(), cur[M + i].dup());
        }
        for (base, sum_v, rotated) in steps {
            let carry = |at: usize, n: usize| word(&cur[base + at..base + at + n]);
            tr.assert_eq(
                word(&cur[base + LV..base + LV + 32]) + two32.dup() * carry(LCV, 2),
                sum_v,
            );
            tr.assert_eq(
                word(&nxt[base + LB..base + LB + 32]) + two32.dup() * carry(LCT, 1),
                rotated + cur[base + LE].dup(),
            );
            for i in 0..32 {
                tr.assert_eq(nxt[base + LC + i].dup(), cur[base + LB + i].dup());
                // d ← rol10(c): bit i of the result is bit i − 10 of c.
                tr.assert_eq(
                    nxt[base + LD + i].dup(),
                    cur[base + LC + (i + 22) % 32].dup(),
                );
            }
            tr.assert_eq(nxt[base + LA].dup(), cur[base + LE].dup());
            tr.assert_eq(nxt[base + LE].dup(), word(&cur[base + LD..base + LD + 32]));
        }
    }

    // Row 80: combine the lines into the output words.
    let w = |base: usize, col: usize| -> AB::Expr {
        if col == LA || col == LE {
            cur[base + col].dup()
        } else {
            word(&cur[base + col..base + col + 32])
        }
    };
    let sums = [
        (IV[1], w(LEFT, LC), w(RIGHT, LD)),
        (IV[2], w(LEFT, LD), w(RIGHT, LE)),
        (IV[3], w(LEFT, LE), w(RIGHT, LA)),
        (IV[4], w(LEFT, LA), w(RIGHT, LB)),
        (IV[0], w(LEFT, LB), w(RIGHT, LC)),
    ];
    let mut last = builder.when(periodic[P_LAST].dup());
    for (k, (iv, l, r)) in sums.into_iter().enumerate() {
        last.assert_eq(
            AB::Expr::from_u32(iv) + l + r,
            out[k].dup() + two32.dup() * word(&cur[OC + 2 * k..OC + 2 * k + 2]),
        );
    }
}

// ---------------------------------------------------------------------------
// A stand-alone harness: everything public
// ---------------------------------------------------------------------------

/// RIPEMD-160 of a *public* padded block: the public values are the 16
/// block words and then the 5 output words. It proves nothing secret; it
/// exists to test the gadget on its own. Private uses compose the gadget,
/// as [`super::hash160`] does.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ripemd160BlockAir;

impl<F: PrimeCharacteristicRing + Sync> p3_air::BaseAir<F> for Ripemd160BlockAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        16 + 5
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        std::borrow::Cow::Owned(periodic())
    }
}

impl<AB: AirBuilder> p3_air::Air<AB> for Ripemd160BlockAir {
    fn eval(&self, builder: &mut AB) {
        use p3_air::WindowAccess;
        let main = builder.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let periodic: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        {
            let mut first = builder.when_first_row();
            for i in 0..16 {
                first.assert_eq(cur[M + i].dup(), public[i].dup());
            }
        }
        eval(builder, &cur, &nxt, &periodic, &public[16..]);
    }
}

/// The harness's trace and public values for a message of at most
/// [`MAX_MSG_LEN`] bytes.
pub fn block_trace(msg: &[u8]) -> (p3_matrix::dense::RowMajorMatrix<Val>, Vec<Val>) {
    let m = padded_block(msg);
    let mut v = Val::zero_vec(TRACE_HEIGHT * WIDTH);
    fill(&mut v, WIDTH, 0, &m);
    let mut public: Vec<Val> = m.iter().map(|&w| Val::from_u32(w)).collect();
    public.extend(digest_words(&ripemd160_short(msg)));
    (p3_matrix::dense::RowMajorMatrix::new(v, WIDTH), public)
}
