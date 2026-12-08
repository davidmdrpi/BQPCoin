//! The uncompressed-key P2PKH claim: a known-answer vector, references
//! against independent implementations, soundness of the two-block
//! composition (each seam isolated), the statement's bindings, and the
//! security estimates.

use std::sync::OnceLock;

use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, CONJECTURED_128, Challenge, NUM_RANDOM_CODEWORDS, PROVEN_128,
    TARGET_SECURITY_BITS, Val,
};
use bqpcoin::stark::p2pkh_uncompressed::{self, UncompressedKeyHashAir, generate_trace};
use bqpcoin::stark::secp256k1::group_order;
use bqpcoin::stark::{StarkProof, TRACE_HEIGHT, claim, ripemd160, secp256k1};
use num_bigint::BigUint;
use p3_air::{AirLayout, check_all_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use sha2::Digest;

const CONTEXT: &[u8] = b"snapshot outpoint || destination";

fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("test key", &[&[seed]], &mut k);
    k[0] &= 0x7f;
    k
}

fn scalar_bytes(v: &BigUint) -> [u8; 32] {
    let b = v.to_bytes_be();
    let mut k = [0u8; 32];
    k[32 - b.len()..].copy_from_slice(&b);
    k
}

fn violations(trace: &RowMajorMatrix<Val>, hash: &[u8; 20]) -> Vec<p3_air::ConstraintFailure> {
    check_all_constraints(
        &UncompressedKeyHashAir,
        trace,
        &ripemd160::digest_words(hash),
        Some(300),
    )
    .failures
}

fn shared_proof() -> &'static ([u8; 32], [u8; 20], Vec<u8>) {
    static P: OnceLock<([u8; 32], [u8; 20], Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let k = key(31);
        let proof = p2pkh_uncompressed::prove(&k, CONTEXT).unwrap();
        (
            k,
            p2pkh_uncompressed::key_hash(&k).unwrap(),
            proof.to_bytes(),
        )
    })
}

/// Private key 1: its uncompressed P2PKH hash is
/// 91b24bf9f5288532960ac687abb035127b1d28a5 (address
/// 1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm). That was checked from G's published
/// coordinates with Python's hashlib before use.
#[test]
fn key_one_vector() {
    let one = scalar_bytes(&BigUint::from(1u32));
    let expect = bqpcoin::hash::from_hex("91b24bf9f5288532960ac687abb035127b1d28a5").unwrap();
    let hash = p2pkh_uncompressed::key_hash(&one).unwrap();
    assert_eq!(hash.as_slice(), expect.as_slice());
    assert!(violations(&generate_trace(&one).unwrap(), &hash).is_empty());
}

#[test]
fn reference_hashes_match_k256_sha2_and_ripemd() {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    for seed in 0..4 {
        let k = key(seed);
        let pk = k256::SecretKey::from_slice(&k)
            .unwrap()
            .public_key()
            .to_encoded_point(false);
        assert_eq!(pk.as_bytes().len(), 65);
        let expect: [u8; 20] =
            ripemd::Ripemd160::digest(sha2::Sha256::digest(pk.as_bytes())).into();
        assert_eq!(p2pkh_uncompressed::key_hash(&k).unwrap(), expect);
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    println!(
        "uncompressed-key trace width: {}",
        p2pkh_uncompressed::WIDTH
    );
    for k in [key(0), key(1), scalar_bytes(&(group_order() - 1u32))] {
        let hash = p2pkh_uncompressed::key_hash(&k).unwrap();
        let v = violations(&generate_trace(&k).unwrap(), &hash);
        assert!(v.is_empty(), "{:?}", &v[..v.len().min(10)]);
    }
}

/// The chaining value binds the two blocks. Block 2 starts from (and the
/// `h1` columns hold) a different value, and everything after it is
/// consistent. Only block 1's output check on row 64 can fail.
#[test]
fn the_chaining_value_binds_the_two_blocks() {
    let k = key(4);
    // Block 1's real output, then one bit changed.
    let enc = secp256k1::uncompress(
        &secp256k1::mul(&secp256k1::scalar(&k).unwrap(), secp256k1::generator()).unwrap(),
    );
    let block1: [u32; 16] =
        std::array::from_fn(|j| u32::from_be_bytes(enc[4 * j..4 * j + 4].try_into().unwrap()));
    let mut h1 = bqpcoin::stark::sha256::compress_block(&block1, &bqpcoin::stark::sha256::IV);
    h1[3] ^= 1 << 17;
    let (trace, hash) = p2pkh_uncompressed::trace_with_chaining_value(&k, h1).unwrap();
    let v = violations(&trace, &hash);
    assert!(!v.is_empty(), "a substituted chaining value was accepted");
    assert!(v.iter().all(|f| f.row == 64), "{v:?}");
}

/// The chaining value's words are range-checked by their digits alone. A
/// paired edit (d₀ + 16, d₁ − 1) of one byte's digits on every row keeps
/// each word's value, so every other check still holds. Only range checks
/// can fail: d₀ + 16 on every row, plus d₁ − 1 where d₁ was 0.
#[test]
fn chaining_value_digits_must_be_digits() {
    use p2pkh_uncompressed::cols::H1;
    let k = key(5);
    let hash = p2pkh_uncompressed::key_hash(&k).unwrap();
    let mut trace = generate_trace(&k).unwrap();
    let w = p2pkh_uncompressed::WIDTH;
    let at = H1 + 8 * 6 + 2; // word 6, byte 1: its low and high digits
    let d1_was_zero = trace.values[at + 1] == Val::ZERO;
    for row in 0..TRACE_HEIGHT {
        trace.values[row * w + at] += Val::from_u64(16);
        trace.values[row * w + at + 1] -= Val::ONE;
    }
    let failures = violations(&trace, &hash);
    let per_row = 1 + d1_was_zero as usize;
    assert_eq!(
        failures.len(),
        per_row * TRACE_HEIGHT,
        "{:?}",
        &failures[..4.min(failures.len())]
    );
    for row in 0..TRACE_HEIGHT {
        assert_eq!(failures.iter().filter(|f| f.row == row).count(), per_row);
    }
}

/// The last byte of y, which is all of the key that block 2 hashes, is
/// bound on its own (the PR #9 review's vector). Key 1's y ends in 0xb8 and
/// key 32's in 0xb9. Key 32's block 2, started from key 1's chaining value,
/// is a fully consistent second block for a 65-byte message whose first 64
/// bytes are key 1's. Copy only the block-2 and RIPEMD-160 columns of that
/// trace into key 1's, keeping key 1's scalar multiplication, block 1 and
/// chaining value. Exactly one constraint fails, on row 0: block 2's first
/// word must hold y's last byte.
#[test]
fn the_last_byte_of_y_is_bound_on_its_own() {
    use bqpcoin::stark::sha256;
    use p2pkh_uncompressed::cols::{EC, H1, RMD, SHA2};
    let one = scalar_bytes(&BigUint::from(1u32));
    let thirty_two = scalar_bytes(&BigUint::from(32u32));
    let enc = |k: &[u8; 32]| {
        secp256k1::uncompress(
            &secp256k1::mul(&secp256k1::scalar(k).unwrap(), secp256k1::generator()).unwrap(),
        )
    };
    let (e1, e32) = (enc(&one), enc(&thirty_two));
    assert_eq!((e1[64], e32[64]), (0xb8, 0xb9));
    let block1: [u32; 16] =
        std::array::from_fn(|j| u32::from_be_bytes(e1[4 * j..4 * j + 4].try_into().unwrap()));
    let h1 = sha256::compress_block(&block1, &sha256::IV);
    let mut trace = generate_trace(&one).unwrap();
    let (substitute, hash) =
        p2pkh_uncompressed::trace_with_chaining_value(&thirty_two, h1).unwrap();
    assert_eq!(
        hash.as_slice(),
        bqpcoin::hash::from_hex("d52f9fdf2e9a5c8eca27b7e881e56a7482163a5a")
            .unwrap()
            .as_slice(),
        "the substituted HASH160 (the review's independent figure)"
    );
    let w = p2pkh_uncompressed::WIDTH;
    for row in 0..TRACE_HEIGHT {
        let r = row * w;
        for range in [SHA2..H1, RMD..EC] {
            trace.values[r + range.start..r + range.end]
                .copy_from_slice(&substitute.values[r + range.start..r + range.end]);
        }
    }
    let v = violations(&trace, &hash);
    assert_eq!(v.len(), 1, "{v:?}");
    assert_eq!(v[0].row, 0);
}

/// The message link binds the key to the hash. Take the hash columns of
/// another key's trace, consistent for *its* encoding, and keep this key's
/// scalar multiplication. Only the row-0 binding can fail.
#[test]
fn the_encoding_link_binds_the_key_to_the_hash() {
    use p2pkh_uncompressed::cols::EC;
    let (k, other) = (key(6), key(7));
    let mut trace = generate_trace(&k).unwrap();
    let substitute = generate_trace(&other).unwrap();
    let w = p2pkh_uncompressed::WIDTH;
    for row in 0..TRACE_HEIGHT {
        let r = row * w;
        trace.values[r..r + EC].copy_from_slice(&substitute.values[r..r + EC]);
    }
    let v = violations(&trace, &p2pkh_uncompressed::key_hash(&other).unwrap());
    assert!(!v.is_empty(), "another key's hash was accepted");
    assert!(v.iter().all(|f| f.row == 0), "{v:?}");
}

#[test]
fn tampering_violates_constraints() {
    use p2pkh_uncompressed::cols::{H1, SHA2};
    let k = key(8);
    let hash = p2pkh_uncompressed::key_hash(&k).unwrap();
    let honest = generate_trace(&k).unwrap();
    let w = p2pkh_uncompressed::WIDTH;
    let get = |row: usize, col: usize| honest.values[row * w + col].as_canonical_u64();
    let edit = |cells: &[(usize, usize, u64)]| {
        let mut t = honest.clone();
        for &(row, col, v) in cells {
            t.values[row * w + col] = Val::from_u64(v);
        }
        t
    };
    let w2 = SHA2 + bqpcoin::stark::sha256::cols::W;
    let cases = [
        (
            "an h1 digit on one row",
            edit(&[(40, H1 + 21, (get(40, H1 + 21) + 1) % 16)]),
        ),
        (
            "block 2's first word",
            edit(&[(0, w2, get(0, w2) ^ (1 << 24))]),
        ),
    ];
    for (what, trace) in cases {
        assert!(!violations(&trace, &hash).is_empty(), "undetected: {what}");
    }
    // The compressed key's hash is a different value.
    let compressed = claim::key_hash(&k).unwrap();
    assert!(!violations(&honest, &compressed).is_empty());
}

#[test]
fn proves_and_verifies_and_is_bound_to_its_statement() {
    let (k, hash, bytes) = shared_proof();
    let mut proof = StarkProof::from_bytes(bytes).unwrap();
    p2pkh_uncompressed::verify(hash, CONTEXT, &proof).unwrap();
    assert!(!bytes.windows(32).any(|w| w == k));
    let pt = secp256k1::mul(&secp256k1::scalar(k).unwrap(), secp256k1::generator()).unwrap();
    let enc = secp256k1::uncompress(&pt);
    assert!(!bytes.windows(32).any(|w| w == &enc[1..33]), "x appears");
    let mut wrong = *hash;
    wrong[9] ^= 1;
    assert!(
        p2pkh_uncompressed::verify(&wrong, CONTEXT, &proof).is_err(),
        "hash"
    );
    assert!(
        p2pkh_uncompressed::verify(hash, b"another", &proof).is_err(),
        "context"
    );
    assert!(
        p2pkh_uncompressed::verify_with(&PROVEN_128, hash, CONTEXT, &proof).is_err(),
        "profile"
    );
    // The compressed-key claim is a different statement, both ways.
    let compressed_proof = claim::prove(k, CONTEXT).unwrap();
    assert!(p2pkh_uncompressed::verify(hash, CONTEXT, &compressed_proof).is_err());
    assert!(claim::verify(&claim::key_hash(k).unwrap(), CONTEXT, &proof).is_err());
    proof.0.degree_bits += 1;
    let err = p2pkh_uncompressed::verify(hash, CONTEXT, &proof).unwrap_err();
    assert!(format!("{err}").contains("proof height"), "{err}");
}

fn estimate(profile: &bqpcoin::stark::config::FriProfile, degree_bits: usize) -> (usize, usize) {
    let fri = profile.parameters(());
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &UncompressedKeyHashAir,
        AirLayout::from_air::<Val>(&UncompressedKeyHashAir),
        TwoAdicMultiplicativeCoset::new(Val::ONE, TRACE_HEIGHT.trailing_zeros() as usize).unwrap(),
        319,
        COLLISION_RESISTANCE_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        fri.grinding_sites(),
    );
    (
        ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits,
        ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits(),
    )
}

#[test]
fn meets_the_security_targets_under_both_profiles() {
    let k = key(9);
    let hash = p2pkh_uncompressed::key_hash(&k).unwrap();
    for profile in [CONJECTURED_128, PROVEN_128] {
        let t = std::time::Instant::now();
        let proof = p2pkh_uncompressed::prove_with(&profile, &k, CONTEXT).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        p2pkh_uncompressed::verify_with(&profile, &hash, CONTEXT, &proof).unwrap();
        let verify = t.elapsed();
        let (conjectured, proven) = estimate(&profile, proof.0.degree_bits);
        println!(
            "uncompressed P2PKH, {}: Plonky3 estimator: conjectured {conjectured} bits, proven \
             {proven} bits; {} bytes; prove {prove:?}, verify {verify:?}",
            profile.name,
            proof.to_bytes().len()
        );
        assert!(conjectured >= TARGET_SECURITY_BITS);
        if profile == PROVEN_128 {
            assert!(proven >= TARGET_SECURITY_BITS);
        }
    }
}

/// The RIPEMD-160 link's digit range checks on their own, as in HASH160:
/// a value-preserving edit of one byte's two digits on every row (d₀ + 16,
/// d₁ − 1) fails only the range checks.
#[test]
fn link_digits_must_be_digits() {
    use p2pkh_uncompressed::cols::LINK;
    let k = key(6);
    let hash = p2pkh_uncompressed::key_hash(&k).unwrap();
    let mut trace = generate_trace(&k).unwrap();
    let w = p2pkh_uncompressed::WIDTH;
    let at = LINK + 8 * 2 + 4; // word 2, byte 2: its low and high digits
    let d1_was_zero = trace.values[at + 1] == Val::ZERO;
    for row in 0..TRACE_HEIGHT {
        trace.values[row * w + at] += Val::from_u64(16);
        trace.values[row * w + at + 1] -= Val::ONE;
    }
    let failures = violations(&trace, &hash);
    let per_row = 1 + d1_was_zero as usize;
    assert_eq!(
        failures.len(),
        per_row * TRACE_HEIGHT,
        "{:?}",
        &failures[..4.min(failures.len())]
    );
    for row in 0..TRACE_HEIGHT {
        assert_eq!(failures.iter().filter(|f| f.row == row).count(), per_row);
    }
}
