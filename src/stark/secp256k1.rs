//! An AIR gadget for secp256k1 fixed-base scalar multiplication, k·G, ending
//! in the 33-byte compressed encoding of the result.
//!
//! # Why this is sound against a party that can compute discrete logs
//!
//! Adversary A (P = BQP) computes discrete logarithms, so no step here may
//! rely on ECDLP being hard. That matters for incomplete addition formulas:
//! if a step's two inputs share an x-coordinate (a doubling), the slope λ
//! is unconstrained, and a prover who can steer the accumulator there could
//! forge any result. Every addition therefore also proves
//! `inv · (x₂ − x₁) ≡ 1 (mod p)`, so the x-coordinates differ. With that,
//! each step's output is exactly the group sum, whatever the prover knows.
//!
//! # The computation
//!
//! The scalar is split into 64 4-bit windows `w_i`. Each window adds the
//! public point `T_i[w_i] = (w_i + 1)·16^i·G`; the `+1` keeps every table
//! entry finite. The accumulator starts at `S + C`, where:
//! * `S` is a public offset point with a hash-derived discrete log, so an
//!   honest prover's accumulator never meets a table point by accident;
//! * `C = −(Σ 16^i)·G` cancels the `+1`s.
//!
//! A final step adds `−S`. That is 65 additions, and the result is k·G.
//!
//! The accumulator runs from row 65 up to row 0: row `t` holds
//! `acc_t = acc_{t+1} + P_t`, where `P_0 = −S` and `P_t = T_{t−1}[w_{t−1}]`.
//! So the result is on row 0, the row where the SHA-256 gadget holds its
//! message words. Each row picks its table point from 16 public candidates
//! (periodic columns) with a one-hot.
//!
//! # Non-native arithmetic
//!
//! Field elements mod p (2^256 − 2^32 − 977) are 16 limbs of 16 bits, each
//! held as 4 base-16 digits. Every digit is range-checked by
//! `d(d−1)⋯(d−15) = 0`, the AIR's highest-degree constraint (16): wider
//! digits mean fewer columns, and the proof's size is nearly proportional
//! to its width. A congruence `A·B ≡ C (mod p)` is proven as the
//! integer identity `A·B + K·p − C = q·p`. `K` is a public multiple of p
//! that keeps the left side non-negative; `q` is a range-checked witness.
//! The identity is checked limb by limb, with signed carries that are
//! range-checked too. All intermediate values stay far below the Goldilocks
//! modulus, so the field equations are the integer ones.
//!
//! On row 0, both coordinates are proven canonical (below p), and the
//! parity of y gives the prefix byte (0x02 or 0x03).
//!
//! # What the AIR proves about the scalar
//!
//! The 64 windows define an integer `K` in [0, 2^256). The AIR proves that
//! the result is `K·G`. It does **not** compare `K` with the group order
//! `n`: `K` and `K + n` give the same point, so a trace for `n + 1` passes
//! exactly like one for `1`. Only the prover's input check ([`scalar`])
//! requires 0 < k < n. That is enough for the claim: whenever the result
//! is a point, `K mod n` is a valid private key for it. `K ≡ 0` would need
//! the point at infinity, and fails on row 0. When this scalar later feeds
//! other circuits (BIP-32's HMAC hashes the 32-byte key), the canonical
//! bytes must be constrained there.
//!
//! # Completeness
//!
//! The offset is fixed, so exactly three valid scalars meet an exceptional
//! addition, and the prover refuses them:
//! * `−s`: row 1 would reach infinity;
//! * `4 − s`: row 1 would be a doubling;
//! * `−2s`: row 0 would be a doubling.
//!
//! Here `s` is the offset's discrete log (mod n). Checking every window
//! and both signs leaves no others: a row's high windows would have to be a
//! multiple of 16^t, which fails from row 2 up.
//!
//! # Side channels
//!
//! The prover-side arithmetic here ([`mul`], [`public_key`], and the
//! witness generation behind the claim) is **not constant-time**. It uses
//! variable-time big integers, branches on scalar bits, and indexes tables
//! by secret windows. It leaks timing and cache information about the
//! private key. Hardening it is a prerequisite before real wallet keys go
//! anywhere near it.

use std::sync::OnceLock;

use num_bigint::{BigInt, BigUint};
use p3_air::AirBuilder;
use p3_field::{Dup, PrimeCharacteristicRing};

use super::TRACE_HEIGHT;
use super::config::Val;
use super::util::{digit_range, from_digits};

// ---------------------------------------------------------------------------
// Reference arithmetic (prover side, constants, tests)
// ---------------------------------------------------------------------------

fn big(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.as_bytes(), 16).expect("constant")
}

/// The field modulus.
pub fn field_modulus() -> &'static BigUint {
    static P: OnceLock<BigUint> = OnceLock::new();
    P.get_or_init(|| big("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"))
}

/// The group order.
pub fn group_order() -> &'static BigUint {
    static N: OnceLock<BigUint> = OnceLock::new();
    N.get_or_init(|| big("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"))
}

/// An affine point (never the point at infinity).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Affine {
    pub x: BigUint,
    pub y: BigUint,
}

/// The generator.
pub fn generator() -> &'static Affine {
    static G: OnceLock<Affine> = OnceLock::new();
    G.get_or_init(|| Affine {
        x: big("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        y: big("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
    })
}

fn modp(v: BigInt) -> BigUint {
    let p = BigInt::from(field_modulus().clone());
    let r = ((v % &p) + &p) % &p;
    r.to_biguint().expect("non-negative")
}

fn inverse(a: &BigUint) -> BigUint {
    let p = field_modulus();
    a.modpow(&(p - 2u32), p)
}

fn neg(a: &Affine) -> Affine {
    Affine {
        x: a.x.clone(),
        y: modp(-BigInt::from(a.y.clone())),
    }
}

/// The slope of the line through `a` and `b`: `None` if they share an
/// x-coordinate.
fn chord_slope(a: &Affine, b: &Affine) -> Option<BigUint> {
    if a.x == b.x {
        return None;
    }
    let dy = modp(BigInt::from(b.y.clone()) - BigInt::from(a.y.clone()));
    let dx = modp(BigInt::from(b.x.clone()) - BigInt::from(a.x.clone()));
    Some(dy * inverse(&dx) % field_modulus())
}

/// `a + b` for points with distinct x-coordinates, with the slope.
fn add_distinct(a: &Affine, b: &Affine) -> Option<(Affine, BigUint)> {
    let lam = chord_slope(a, b)?;
    let p = field_modulus();
    let x = modp(BigInt::from(&lam * &lam) - BigInt::from(a.x.clone()) - BigInt::from(b.x.clone()));
    let y = modp(
        BigInt::from(&lam * modp(BigInt::from(a.x.clone()) - BigInt::from(x.clone())))
            - BigInt::from(a.y.clone()),
    );
    debug_assert!(&x < p && &y < p);
    Some((Affine { x, y }, lam))
}

/// `a + b` in the group (`None` is the point at infinity).
fn add(a: Option<&Affine>, b: Option<&Affine>) -> Option<Affine> {
    match (a, b) {
        (None, b) => b.cloned(),
        (a, None) => a.cloned(),
        (Some(a), Some(b)) if a.x == b.x => {
            if a.y != b.y || a.y == BigUint::ZERO {
                return None; // a = −b
            }
            // Doubling: λ = 3x² / 2y.
            let p = field_modulus();
            let lam = (BigUint::from(3u32) * &a.x * &a.x) % p
                * inverse(&((BigUint::from(2u32) * &a.y) % p))
                % p;
            let x = modp(BigInt::from(&lam * &lam) - BigInt::from(2u32 * &a.x));
            let y = modp(
                BigInt::from(&lam * modp(BigInt::from(a.x.clone()) - BigInt::from(x.clone())))
                    - BigInt::from(a.y.clone()),
            );
            Some(Affine { x, y })
        }
        (Some(a), Some(b)) => add_distinct(a, b).map(|(r, _)| r),
    }
}

/// `k·P` by double-and-add (`None` is the point at infinity). Not
/// constant-time: it branches on the bits of `k`.
pub fn mul(k: &BigUint, pt: &Affine) -> Option<Affine> {
    let mut acc: Option<Affine> = None;
    for i in (0..k.bits()).rev() {
        acc = add(acc.as_ref(), acc.as_ref());
        if k.bit(i) {
            acc = add(acc.as_ref(), Some(pt));
        }
    }
    acc
}

/// The 33-byte compressed encoding.
pub fn compress(pt: &Affine) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if pt.y.bit(0) { 0x03 } else { 0x02 };
    let x = pt.x.to_bytes_be();
    out[33 - x.len()..].copy_from_slice(&x);
    out
}

/// The 65-byte uncompressed encoding, `0x04 ‖ x ‖ y`.
pub fn uncompress(pt: &Affine) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    let (x, y) = (pt.x.to_bytes_be(), pt.y.to_bytes_be());
    out[33 - x.len()..33].copy_from_slice(&x);
    out[65 - y.len()..].copy_from_slice(&y);
    out
}

/// Whether `(x, y)` is a point of the curve, with canonical coordinates.
fn on_curve(pt: &Affine) -> bool {
    let p = field_modulus();
    &pt.x < p && &pt.y < p && (&pt.y * &pt.y) % p == (&pt.x * &pt.x * &pt.x + 7u32) % p
}

/// Parse a public key in either SEC1 encoding (33-byte compressed or
/// 65-byte uncompressed), checking that it is a curve point.
pub fn parse_public_key(bytes: &[u8]) -> Option<Affine> {
    let p = field_modulus();
    match (bytes.len(), bytes.first()?) {
        (33, 0x02 | 0x03) => {
            let x = BigUint::from_bytes_be(&bytes[1..]);
            if &x >= p {
                return None;
            }
            // p ≡ 3 (mod 4), so a square root of r is r^((p + 1) / 4).
            let r = (&x * &x * &x + 7u32) % p;
            let mut y = r.modpow(&((p + 1u32) >> 2), p);
            if y.bit(0) != (bytes[0] == 0x03) {
                y = (p - &y) % p;
            }
            let pt = Affine { x, y };
            on_curve(&pt).then_some(pt)
        }
        (65, 0x04) => {
            let pt = Affine {
                x: BigUint::from_bytes_be(&bytes[1..33]),
                y: BigUint::from_bytes_be(&bytes[33..]),
            };
            on_curve(&pt).then_some(pt)
        }
        _ => None,
    }
}

/// The scalar as an integer, if it is a valid private key (1 ≤ k < n).
pub fn scalar(k: &[u8; 32]) -> Option<BigUint> {
    let k = BigUint::from_bytes_be(k);
    (k != BigUint::ZERO && &k < group_order()).then_some(k)
}

/// The compressed public key of a private key. Not constant-time (see the
/// module docs).
pub fn public_key(k: &[u8; 32]) -> Option<[u8; 33]> {
    mul(&scalar(k)?, generator()).map(|q| compress(&q))
}

// ---------------------------------------------------------------------------
// Public tables
// ---------------------------------------------------------------------------

/// Windows of the scalar, and rows of additions.
const WINDOWS: usize = 64;
const ADD_ROWS: usize = WINDOWS + 1;
/// The row holding the starting accumulator `S + C`.
const START_ROW: usize = ADD_ROWS;

struct Tables {
    /// The offset's discrete log (public).
    s: BigUint,
    start: Affine,
    /// For each addition row `t` (0..=64), the 16 candidate points.
    rows: Vec<[Affine; 16]>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let g = generator();
        let n = group_order();
        let mut seed = [0u8; 64];
        crate::hash::tagged_xof("BQPCoin/stark/secp256k1/offset", &[], &mut seed);
        let s = BigUint::from_bytes_be(&seed) % n;
        let s_pt = mul(&s, g).expect("offset is finite");
        let sum = (0..WINDOWS).fold(BigUint::ZERO, |acc, i| {
            (acc + BigUint::from(16u32).pow(i as u32)) % n
        });
        let c_pt = mul(&(n - sum), g).expect("correction is finite");
        let start = add(Some(&s_pt), Some(&c_pt)).expect("start is finite");
        let mut rows = vec![std::array::from_fn(|_| neg(&s_pt))];
        let mut base = g.clone(); // 16^i · G
        for _ in 0..WINDOWS {
            let mut entries = Vec::with_capacity(16);
            let mut e = base.clone();
            for _ in 0..16 {
                entries.push(e.clone());
                e = add(Some(&e), Some(&base)).expect("finite");
            }
            rows.push(entries.try_into().expect("16 entries"));
            for _ in 0..4 {
                base = add(Some(&base), Some(&base)).expect("finite");
            }
        }
        Tables { s, start, rows }
    })
}

/// The offset point's discrete log. Public, and for tests: it makes the
/// rare keys whose additions would meet a table point computable.
#[doc(hidden)]
pub fn offset_scalar() -> BigUint {
    tables().s.clone()
}

// ---------------------------------------------------------------------------
// Limbs, digits and the mulmod witness
// ---------------------------------------------------------------------------

const LIMB_BITS: usize = 16;
const LIMBS: usize = 16;
/// Bits per digit column. A digit is range-checked by the degree-16
/// polynomial `d(d−1)⋯(d−15)`, the AIR's highest-degree constraint.
pub const DIGIT_BITS: usize = super::util::DIGIT_BITS;
/// Values a digit takes: 0 to `DIGIT_BASE − 1`.
pub const DIGIT_BASE: u64 = super::util::DIGIT_BASE;
const DIGIT_MASK: u64 = DIGIT_BASE - 1;
const DIGITS_PER_LIMB: usize = LIMB_BITS / DIGIT_BITS;
/// A value below 2^256, as digits.
pub const VALUE_DIGITS: usize = LIMBS * DIGITS_PER_LIMB;
/// A quotient below 2^272 (17 limbs).
const Q_LIMBS: usize = 17;
pub const Q_DIGITS: usize = Q_LIMBS * DIGITS_PER_LIMB;
/// Coefficients of a mulmod's identity polynomial, and its carries.
const COEFFS: usize = 32;
const CARRIES: usize = COEFFS - 1;
/// A carry `c` is held as `c + CARRY_OFFSET`, in [0, 2^24).
const CARRY_BITS: usize = 24;
pub const CARRY_DIGITS: usize = CARRY_BITS / DIGIT_BITS;
const CARRY_OFFSET: i128 = 1 << (CARRY_BITS - 1);
const _: () =
    assert!(LIMB_BITS.is_multiple_of(DIGIT_BITS) && CARRY_BITS.is_multiple_of(DIGIT_BITS));
const _: () = assert!(8usize.is_multiple_of(DIGIT_BITS), "a byte is whole digits");

fn limbs(v: &BigUint, n: usize) -> Vec<i128> {
    let mut out = vec![0i128; n];
    for (i, d) in v.to_u32_digits().iter().enumerate() {
        for h in 0..2 {
            if 2 * i + h < n {
                out[2 * i + h] = ((d >> (16 * h)) & 0xffff) as i128;
            }
        }
    }
    debug_assert!(v.bits() as usize <= n * LIMB_BITS);
    out
}

fn value_of(limbs: &[i128]) -> BigInt {
    limbs
        .iter()
        .rev()
        .fold(BigInt::ZERO, |acc, &l| (acc << LIMB_BITS) + l)
}

fn add_limbs(a: &[i128], b: &[i128], sub: &[i128]) -> Vec<i128> {
    let n = a.len().max(b.len()).max(sub.len());
    (0..n)
        .map(|i| {
            a.get(i).copied().unwrap_or(0) + b.get(i).copied().unwrap_or(0)
                - sub.get(i).copied().unwrap_or(0)
        })
        .collect()
}

fn conv(a: &[i128], b: &[i128]) -> Vec<i128> {
    let mut out = vec![0i128; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += x * y;
        }
    }
    out
}

fn p_limbs() -> Vec<i128> {
    limbs(field_modulus(), LIMBS)
}

fn kp_limbs(k: u32) -> Vec<i128> {
    limbs(&(field_modulus() * k), Q_LIMBS)
}

/// The witness of `A·B ≡ C (mod p)` via `A·B + K·p − C = q·p`: the
/// quotient's limbs and the carries, from the same limb vectors the
/// constraints use.
fn mulmod_witness(a: &[i128], b: &[i128], c: &[i128], k: u32) -> (Vec<i128>, Vec<i128>) {
    let kp = kp_limbs(k);
    let p = BigInt::from(field_modulus().clone());
    let e = value_of(a) * value_of(b) + value_of(&kp) - value_of(c);
    assert!(e >= BigInt::ZERO, "mulmod: negative identity");
    let (q, r) = (&e / &p, &e % &p);
    assert_eq!(r, BigInt::ZERO, "mulmod: not a congruence");
    let q = limbs(&q.to_biguint().unwrap(), Q_LIMBS);
    let mut coeffs = vec![0i128; COEFFS];
    for (i, v) in conv(a, b).iter().enumerate() {
        coeffs[i] += v;
    }
    for (i, v) in kp.iter().enumerate() {
        coeffs[i] += v;
    }
    for (i, v) in c.iter().enumerate() {
        coeffs[i] -= v;
    }
    for (i, v) in conv(&q, &p_limbs()).iter().enumerate() {
        coeffs[i] -= v;
    }
    let mut carries = Vec::with_capacity(CARRIES);
    let mut carry = 0i128;
    for &e in coeffs.iter().take(CARRIES) {
        let total = e + carry;
        assert_eq!(total % (1 << LIMB_BITS), 0, "mulmod: carry chain");
        carry = total >> LIMB_BITS;
        assert!(carry.abs() < CARRY_OFFSET, "mulmod: carry out of range");
        carries.push(carry);
    }
    assert_eq!(coeffs[COEFFS - 1] + carry, 0, "mulmod: top coefficient");
    (q, carries)
}

// ---------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------

/// Column offsets of the gadget.
pub mod cols {
    use super::{CARRIES, CARRY_DIGITS, Q_DIGITS, VALUE_DIGITS};
    /// The accumulator after this row's addition (digits).
    pub const X: usize = 0;
    pub const Y: usize = X + VALUE_DIGITS;
    /// The addition's slope, and the inverse of its x-difference.
    pub const LAM: usize = Y + VALUE_DIGITS;
    pub const INV: usize = LAM + VALUE_DIGITS;
    /// One-hot choice of this row's table point.
    pub const OH: usize = INV + VALUE_DIGITS;
    /// The four mulmods: quotient digits, then carry digits.
    pub const MM: usize = OH + 16;
    pub const MM_WIDTH: usize = Q_DIGITS + CARRIES * CARRY_DIGITS;
    /// Row 0: the parity of y (a bit).
    pub const PAR: usize = MM + 4 * MM_WIDTH;
    /// Gadget width.
    pub const WIDTH: usize = PAR + 1;

    /// The last row checks row 0's result (its next row, cyclically) in
    /// mulmod columns, which are idle there: `p − 1 − x` and `p − 1 − y`
    /// (digits), the carries of those sums (digits), and the rest of y's
    /// lowest digit after the parity bit (a digit).
    pub mod last_row {
        use super::{MM, MM_WIDTH, VALUE_DIGITS};
        pub const GX: usize = MM;
        pub const GY: usize = GX + VALUE_DIGITS;
        pub const GXC: usize = GY + VALUE_DIGITS;
        pub const GYC: usize = GXC + 15;
        pub const PARH: usize = GYC + 15;
        const _: () = assert!(PARH < MM + 4 * MM_WIDTH);
    }
}
pub use cols::WIDTH;
use cols::*;

/// Digit columns.
fn digit_columns() -> impl Iterator<Item = usize> {
    (X..OH).chain(MM..PAR)
}

/// Boolean columns.
fn bool_columns() -> impl Iterator<Item = usize> {
    (OH..MM).chain(PAR..WIDTH)
}

// ---------------------------------------------------------------------------
// Witness
// ---------------------------------------------------------------------------

fn put_digits(row: &mut [Val], at: usize, v: &BigUint, n: usize) {
    debug_assert!(v.bits() as usize <= n * DIGIT_BITS);
    for i in 0..n {
        let d = (v >> (DIGIT_BITS * i)) & BigUint::from(DIGIT_MASK);
        row[at + i] = Val::from_u32(d.to_u32_digits().first().copied().unwrap_or(0));
    }
}

fn put_limb_digits(row: &mut [Val], at: usize, limbs: &[i128]) {
    for (j, &l) in limbs.iter().enumerate() {
        for m in 0..DIGITS_PER_LIMB {
            row[at + DIGITS_PER_LIMB * j + m] =
                Val::from_u64(((l >> (DIGIT_BITS * m)) as u64) & DIGIT_MASK);
        }
    }
}

/// Why a witness can't be built.
#[derive(Debug, PartialEq, Eq)]
pub enum ScalarError {
    /// Not a private key: zero, or not below the group order.
    OutOfRange,
    /// An addition met a point with the same x-coordinate: exactly three
    /// valid keys do (see the module docs).
    Exceptional,
}

/// Write the gadget's trace for the 256-bit integer `k` into columns
/// `offset..offset + WIDTH` of a row-major matrix of `stride` columns.
/// Returns k·G. `k` is *not* range-checked here (the AIR doesn't check it
/// either): callers that need a private key check it with [`scalar`].
///
/// With `force_doublings` (tests only), an addition whose two points are
/// equal is filled in as a correct doubling (tangent slope) instead of
/// being refused, with no witness for the inverse, since none exists. The
/// constraints must reject such a trace.
pub(crate) fn fill(
    values: &mut [Val],
    stride: usize,
    offset: usize,
    k: &BigUint,
    force_doublings: bool,
) -> Result<Affine, ScalarError> {
    assert!(k.bits() <= 256, "a 256-bit scalar");
    let tb = tables();
    let window = |i: usize| {
        let w = (k >> (4 * i)) & BigUint::from(15u32);
        w.to_u32_digits().first().copied().unwrap_or(0) as usize
    };
    let p = field_modulus();
    let two_p = limbs(&(p * 2u32), Q_LIMBS);
    let row_of = |t: usize| t * stride + offset..t * stride + offset + WIDTH;
    // Idle rows: a valid one-hot.
    for t in START_ROW..TRACE_HEIGHT {
        let r = row_of(t);
        values[r][OH] = Val::ONE;
    }
    let r = row_of(START_ROW);
    put_digits(&mut values[r.clone()], X, &tb.start.x, VALUE_DIGITS);
    put_digits(&mut values[r], Y, &tb.start.y, VALUE_DIGITS);
    let mut acc = tb.start.clone();
    for t in (0..ADD_ROWS).rev() {
        let w = if t == 0 { 0 } else { window(t - 1) };
        let pt = &tb.rows[t][w];
        let (next, lam, doubled) = match add_distinct(&acc, pt) {
            Some((next, lam)) => (next, lam, false),
            None if force_doublings && &acc == pt => {
                let p = field_modulus();
                let lam = (BigUint::from(3u32) * &acc.x * &acc.x) % p
                    * inverse(&((BigUint::from(2u32) * &acc.y) % p))
                    % p;
                (add(Some(&acc), Some(pt)).expect("finite"), lam, true)
            }
            None => return Err(ScalarError::Exceptional),
        };
        // x₂ − x₁ ≡ 0 on a doubling: there is no inverse, so leave it zero.
        let inv = if doubled {
            BigUint::ZERO
        } else {
            inverse(&modp(
                BigInt::from(pt.x.clone()) - BigInt::from(acc.x.clone()),
            ))
        };
        let (x1, y1) = (limbs(&acc.x, LIMBS), limbs(&acc.y, LIMBS));
        let (x2, y2) = (limbs(&pt.x, LIMBS), limbs(&pt.y, LIMBS));
        let (x3, y3) = (limbs(&next.x, LIMBS), limbs(&next.y, LIMBS));
        let (lam_l, inv_l) = (limbs(&lam, LIMBS), limbs(&inv, LIMBS));
        let dx = add_limbs(&x2, &two_p, &x1);
        let no_witness = (vec![0; Q_LIMBS], vec![0; CARRIES]);
        let mms = [
            mulmod_witness(&lam_l, &dx, &add_limbs(&y2, &two_p, &y1), 4),
            if doubled {
                no_witness
            } else {
                mulmod_witness(&inv_l, &dx, &[1], 1)
            },
            mulmod_witness(
                &lam_l,
                &lam_l,
                &add_limbs(&add_limbs(&x3, &x1, &[]), &x2, &[]),
                4,
            ),
            mulmod_witness(
                &lam_l,
                &add_limbs(&x1, &two_p, &x3),
                &add_limbs(&y3, &y1, &[]),
                2,
            ),
        ];
        let r = row_of(t);
        let row = &mut values[r];
        put_digits(row, X, &next.x, VALUE_DIGITS);
        put_digits(row, Y, &next.y, VALUE_DIGITS);
        put_digits(row, LAM, &lam, VALUE_DIGITS);
        put_digits(row, INV, &inv, VALUE_DIGITS);
        row[OH + w] = Val::ONE;
        for (m, (q, carries)) in mms.iter().enumerate() {
            let base = MM + m * MM_WIDTH;
            put_limb_digits(row, base, q);
            for (i, &c) in carries.iter().enumerate() {
                let at = base + Q_DIGITS + i * CARRY_DIGITS;
                let v = (c + CARRY_OFFSET) as u64;
                debug_assert!(v < 1 << CARRY_BITS);
                for d in 0..CARRY_DIGITS {
                    row[at + d] = Val::from_u64((v >> (DIGIT_BITS * d)) & DIGIT_MASK);
                }
            }
        }
        acc = next;
    }
    // Row 0's result: the parity of y there, and its canonical gaps on the
    // last row.
    let low = acc.y.iter_u64_digits().next().unwrap_or(0) & DIGIT_MASK;
    values[row_of(0)][PAR] = Val::from_u64(low & 1);
    let row = &mut values[row_of(TRACE_HEIGHT - 1)];
    row[last_row::PARH] = Val::from_u64(low >> 1);
    let pm1 = p - 1u32;
    for (v, gap, carry) in [
        (&acc.x, last_row::GX, last_row::GXC),
        (&acc.y, last_row::GY, last_row::GYC),
    ] {
        let g = &pm1 - v;
        put_digits(row, gap, &g, VALUE_DIGITS);
        let (vl, gl) = (limbs(v, LIMBS), limbs(&g, LIMBS));
        let mut c = 0i128;
        for j in 0..LIMBS - 1 {
            c = (vl[j] + gl[j] + c) >> LIMB_BITS;
            row[carry + j] = Val::from_u64(c as u64);
        }
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Periodic columns
// ---------------------------------------------------------------------------

const P_ADD: usize = 0;
const P_START: usize = 1;
/// Table limbs: `P_TAB + (2·w + coordinate)·16 + limb`.
const P_TAB: usize = 2;
/// Periodic columns the gadget reads.
pub(crate) const NUM_PERIODIC: usize = P_TAB + 16 * 2 * LIMBS;

/// The gadget's periodic columns: the addition and start selectors, and the
/// candidate table points of each row, as limbs.
#[allow(clippy::needless_range_loop)] // several columns per row
pub(crate) fn periodic<F: PrimeCharacteristicRing>() -> Vec<Vec<F>> {
    let tb = tables();
    let mut p = vec![vec![F::ZERO; TRACE_HEIGHT]; NUM_PERIODIC];
    for t in 0..TRACE_HEIGHT {
        p[P_ADD][t] = F::from_bool(t < ADD_ROWS);
        p[P_START][t] = F::from_bool(t == START_ROW);
        if t < ADD_ROWS {
            for (w, pt) in tb.rows[t].iter().enumerate() {
                for (c, v) in [&pt.x, &pt.y].into_iter().enumerate() {
                    for (j, l) in limbs(v, LIMBS).into_iter().enumerate() {
                        p[P_TAB + (2 * w + c) * LIMBS + j][t] = F::from_u64(l as u64);
                    }
                }
            }
        }
    }
    p
}

// ---------------------------------------------------------------------------
// Constraints
// ---------------------------------------------------------------------------

fn constant<E: PrimeCharacteristicRing>(limbs: &[i128]) -> Vec<E> {
    limbs.iter().map(|&l| E::from_u64(l as u64)).collect()
}

/// Limbs of a value held as digits.
fn limb_exprs<E: PrimeCharacteristicRing>(digits: &[E]) -> Vec<E> {
    digits.chunks(DIGITS_PER_LIMB).map(from_digits).collect()
}

fn sum_exprs<E: PrimeCharacteristicRing>(a: &[E], b: &[E], sub: &[E]) -> Vec<E> {
    let n = a.len().max(b.len()).max(sub.len());
    (0..n)
        .map(|i| {
            let mut v = E::ZERO;
            if let Some(x) = a.get(i) {
                v += x.dup();
            }
            if let Some(x) = b.get(i) {
                v += x.dup();
            }
            if let Some(x) = sub.get(i) {
                v -= x.dup();
            }
            v
        })
        .collect()
}

fn conv_exprs<E: PrimeCharacteristicRing>(a: &[E], b: &[E]) -> Vec<E> {
    let mut out = vec![E::ZERO; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] += x.dup() * y.dup();
        }
    }
    out
}

/// A congruence `A·B ≡ C (mod p)`, proven as `A·B + K·p − C = q·p`.
struct Congruence<'a, E> {
    a: &'a [E],
    b: &'a [E],
    c: &'a [E],
    /// A public multiple of p keeping the left side non-negative.
    k: u32,
}

/// Constrain a congruence on rows where `gate` is 1, with the quotient and
/// carries at `mm`.
fn eval_mulmod<AB: AirBuilder>(
    builder: &mut AB,
    gate: &AB::Expr,
    cur: &[AB::Expr],
    mm: usize,
    Congruence { a, b, c, k }: Congruence<'_, AB::Expr>,
) {
    let q = limb_exprs(&cur[mm..mm + Q_DIGITS]);
    let mut e = vec![AB::Expr::ZERO; COEFFS];
    for (i, v) in conv_exprs(a, b).into_iter().enumerate() {
        e[i] += v;
    }
    for (i, v) in constant::<AB::Expr>(&kp_limbs(k)).into_iter().enumerate() {
        e[i] += v;
    }
    for (i, v) in c.iter().enumerate() {
        e[i] -= v.dup();
    }
    for (i, v) in conv_exprs(&q, &constant(&p_limbs()))
        .into_iter()
        .enumerate()
    {
        e[i] -= v;
    }
    let carry = |i: usize| {
        let at = mm + Q_DIGITS + i * CARRY_DIGITS;
        from_digits(&cur[at..at + CARRY_DIGITS]) - AB::Expr::from_u64(CARRY_OFFSET as u64)
    };
    let radix = AB::Expr::from_u64(1 << LIMB_BITS);
    let mut gated = builder.when(gate.dup());
    for (i, ei) in e.into_iter().enumerate() {
        let incoming = if i == 0 { AB::Expr::ZERO } else { carry(i - 1) };
        let outgoing = if i < CARRIES {
            radix.dup() * carry(i)
        } else {
            AB::Expr::ZERO
        };
        gated.assert_eq(ei + incoming, outgoing);
    }
}

/// The gadget's constraints, on its own columns (`cur` and `nxt`, each
/// [`WIDTH`] wide) and periodic columns.
pub(crate) fn eval<AB: AirBuilder>(
    builder: &mut AB,
    cur: &[AB::Expr],
    nxt: &[AB::Expr],
    periodic: &[AB::Expr],
) {
    for col in digit_columns() {
        builder.assert_zero(digit_range(&cur[col]));
    }
    for col in bool_columns() {
        builder.assert_bool(cur[col].dup());
    }
    let one_hot = (OH..OH + 16).fold(AB::Expr::ZERO, |acc, c| acc + cur[c].dup());
    builder.assert_one(one_hot);

    let value = |row: &[AB::Expr], at: usize| limb_exprs(&row[at..at + VALUE_DIGITS]);
    let (x3, y3) = (value(cur, X), value(cur, Y));
    let (x1, y1) = (value(nxt, X), value(nxt, Y));
    let (lam, inv) = (value(cur, LAM), value(cur, INV));

    // The start of the accumulator.
    {
        let tb = tables();
        let mut start = builder.when(periodic[P_START].dup());
        for (v, target) in [(&x3, &tb.start.x), (&y3, &tb.start.y)] {
            for (l, t) in v.iter().zip(limbs(target, LIMBS)) {
                start.assert_eq(l.dup(), AB::Expr::from_u64(t as u64));
            }
        }
    }

    // One addition: acc_t = acc_{t+1} + P_t, on rows 0..=64.
    let selected = |coord: usize| -> Vec<AB::Expr> {
        (0..LIMBS)
            .map(|j| {
                (0..16).fold(AB::Expr::ZERO, |acc, w| {
                    acc + cur[OH + w].dup() * periodic[P_TAB + (2 * w + coord) * LIMBS + j].dup()
                })
            })
            .collect()
    };
    let (x2, y2) = (selected(0), selected(1));
    let two_p = constant::<AB::Expr>(&limbs(&(field_modulus() * 2u32), Q_LIMBS));
    let dx = sum_exprs(&x2, &two_p, &x1);
    let gate = periodic[P_ADD].dup();
    let mm = |m: usize| MM + m * MM_WIDTH;
    let dy = sum_exprs(&y2, &two_p, &y1);
    let x_sum = sum_exprs(&sum_exprs(&x3, &x1, &[]), &x2, &[]);
    let x_diff = sum_exprs(&x1, &two_p, &x3);
    let y_sum = sum_exprs(&y3, &y1, &[]);
    let one = [AB::Expr::ONE];
    let congruences = [
        // λ·(x₂ − x₁) ≡ y₂ − y₁
        Congruence {
            a: &lam,
            b: &dx,
            c: &dy,
            k: 4,
        },
        // inv·(x₂ − x₁) ≡ 1: the x-coordinates differ, so this is no doubling.
        Congruence {
            a: &inv,
            b: &dx,
            c: &one,
            k: 1,
        },
        // λ² ≡ x₃ + x₁ + x₂
        Congruence {
            a: &lam,
            b: &lam,
            c: &x_sum,
            k: 4,
        },
        // λ·(x₁ − x₃) ≡ y₃ + y₁
        Congruence {
            a: &lam,
            b: &x_diff,
            c: &y_sum,
            k: 2,
        },
    ];
    for (m, congruence) in congruences.into_iter().enumerate() {
        eval_mulmod(builder, &gate, cur, mm(m), congruence);
    }

    // Row 0's result, checked on the last row (whose next row is row 0):
    // it is canonical (x, y ≤ p − 1), and PAR is the parity of y. The
    // per-limb carries cancel when the limb equations are summed, so they
    // prove x + gap = p − 1 as integers whatever (small) values they take,
    // and the gap is non-negative: digits suffice, no bits needed.
    let pm1 = constant::<AB::Expr>(&limbs(&(field_modulus() - 1u32), LIMBS));
    let radix = AB::Expr::from_u64(1 << LIMB_BITS);
    let (x0, y0) = (value(nxt, X), value(nxt, Y));
    let mut last = builder.when_last_row();
    for (v, gap, carry) in [
        (&x0, last_row::GX, last_row::GXC),
        (&y0, last_row::GY, last_row::GYC),
    ] {
        let g = limb_exprs(&cur[gap..gap + VALUE_DIGITS]);
        for j in 0..LIMBS {
            let incoming = if j == 0 {
                AB::Expr::ZERO
            } else {
                cur[carry + j - 1].dup()
            };
            let outgoing = if j < LIMBS - 1 {
                radix.dup() * cur[carry + j].dup()
            } else {
                AB::Expr::ZERO
            };
            last.assert_eq(v[j].dup() + g[j].dup() + incoming, pm1[j].dup() + outgoing);
        }
    }
    // y's lowest digit is parity + 2·rest, with the rest a digit too: if
    // the digit minus the parity bit were odd, no digit would fit.
    last.assert_eq(
        nxt[Y].dup(),
        nxt[PAR].dup() + cur[last_row::PARH].dup() * AB::Expr::TWO,
    );
}

/// The 33-byte compressed encoding of row 0's result, as expressions:
/// the prefix `2 + parity`, then x big-endian.
pub(crate) fn encoding<AB: AirBuilder>(cur: &[AB::Expr]) -> Vec<AB::Expr> {
    let mut out = vec![AB::Expr::TWO + cur[PAR].dup()];
    out.extend(coordinate_bytes::<AB>(cur, X));
    out
}

/// The 65-byte uncompressed encoding of row 0's result, as expressions:
/// `0x04`, then x and y big-endian.
pub(crate) fn uncompressed_encoding<AB: AirBuilder>(cur: &[AB::Expr]) -> Vec<AB::Expr> {
    let mut out = vec![AB::Expr::from_u32(0x04)];
    out.extend(coordinate_bytes::<AB>(cur, X));
    out.extend(coordinate_bytes::<AB>(cur, Y));
    out
}

/// A coordinate's 32 bytes, big-endian, from its digits at `at`.
fn coordinate_bytes<AB: AirBuilder>(cur: &[AB::Expr], at: usize) -> Vec<AB::Expr> {
    const PER_BYTE: usize = 8 / DIGIT_BITS;
    (0..32)
        .rev()
        .map(|byte| from_digits(&cur[at + PER_BYTE * byte..at + PER_BYTE * (byte + 1)]))
        .collect()
}
