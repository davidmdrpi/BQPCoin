//! Bit and word helpers shared by the hash gadgets.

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
