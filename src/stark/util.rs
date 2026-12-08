//! Bit, digit and word helpers shared by the gadgets.

use p3_field::PrimeCharacteristicRing;

use super::config::Val;

/// `Σ bits[i]·2^i`.
pub(crate) fn word<E: PrimeCharacteristicRing>(bits: &[E]) -> E {
    bits.iter()
        .enumerate()
        .fold(E::ZERO, |acc, (i, b)| acc + b.dup() * E::from_u64(1 << i))
}

/// Write the low `n` bits of `x` into `row[at..at + n]`, least significant
/// first.
pub(crate) fn put_bits(row: &mut [Val], at: usize, x: u64, n: usize) {
    for i in 0..n {
        row[at + i] = Val::from_u64((x >> i) & 1);
    }
}

/// `x | !y` on bits: `1 − y + x·y`.
pub(crate) fn or_not<E: PrimeCharacteristicRing>(x: &E, y: &E) -> E {
    E::ONE - y.dup() + x.dup() * y.dup()
}

/// Bits per digit in digit columns: base 16. A digit is range-checked by
/// the degree-16 polynomial [`digit_range`]. Digits hold bytes as pairs,
/// so rearranging bytes (a byte swap, a byte string) needs a quarter of
/// the columns bits would.
pub(crate) const DIGIT_BITS: usize = 4;
pub(crate) const DIGIT_BASE: u64 = 1 << DIGIT_BITS;

/// `d(d−1)⋯(d−15)`: zero exactly when `d` is a digit.
pub(crate) fn digit_range<E: PrimeCharacteristicRing>(d: &E) -> E {
    (1..DIGIT_BASE).fold(d.dup(), |acc, i| acc * (d.dup() - E::from_u64(i)))
}

/// `Σ digits[i]·16^i`.
pub(crate) fn from_digits<E: PrimeCharacteristicRing>(digits: &[E]) -> E {
    digits.iter().enumerate().fold(E::ZERO, |acc, (i, x)| {
        acc + x.dup() * E::from_u64(1 << (DIGIT_BITS * i))
    })
}

/// Write the low `n` digits of `x` into `row[at..at + n]`, least
/// significant first.
pub(crate) fn put_digits(row: &mut [Val], at: usize, x: u64, n: usize) {
    for i in 0..n {
        row[at + i] = Val::from_u64((x >> (DIGIT_BITS * i)) & (DIGIT_BASE - 1));
    }
}

/// A 32-bit word from its 8 little-endian digits, byte-swapped: byte `b`
/// (digits `2b`, `2b + 1`) moves to byte `3 − b`.
pub(crate) fn byte_swapped<E: PrimeCharacteristicRing>(digits: &[E]) -> E {
    debug_assert_eq!(digits.len(), 8);
    digits.iter().enumerate().fold(E::ZERO, |acc, (k, x)| {
        let to = 8 * (3 - k / 2) + DIGIT_BITS * (k % 2);
        acc + x.dup() * E::from_u64(1 << to)
    })
}
