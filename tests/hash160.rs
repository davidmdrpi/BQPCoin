//! The RIPEMD-160 gadget and the HASH160 relation (knowledge of a 33-byte
//! HASH160 preimage): reference hashes, soundness of the AIRs under
//! tampering, the statement's bindings, and the security estimates.

use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, CONJECTURED_128, Challenge, DEFAULT_PROFILE, FriProfile,
    NUM_RANDOM_CODEWORDS, PROVEN_128, TARGET_SECURITY_BITS, Val,
};
use bqpcoin::stark::hash160::{self, Hash160Air, PREIMAGE_LEN, generate_trace};
use bqpcoin::stark::ripemd160::{self, Ripemd160BlockAir, block_trace, ripemd160_short};
use bqpcoin::stark::sha256::sha256_short;
use bqpcoin::stark::{StarkError, StarkProof, TRACE_HEIGHT};
use p3_air::{AirLayout, check_all_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use sha2::Digest;

const CONTEXT: &[u8] = b"snapshot outpoint || destination";

/// A deterministic message of `len` bytes.
fn msg(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

/// A deterministic 33-byte preimage, *shaped* like a compressed key (prefix
/// 0x02 or 0x03) but generally not a valid one: its x-coordinate need not
/// be on secp256k1 (`preimage(1)`'s isn't). The relation doesn't check.
fn preimage(seed: u8) -> [u8; PREIMAGE_LEN] {
    let mut k = [0u8; PREIMAGE_LEN];
    k.copy_from_slice(&msg(PREIMAGE_LEN, seed));
    k[0] = 0x02 | (seed & 1);
    k
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Reference hashes
// ---------------------------------------------------------------------------

#[test]
fn reference_ripemd160_matches_known_vectors_and_the_ripemd_crate() {
    assert_eq!(
        hex(&ripemd160_short(b"")),
        "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    );
    assert_eq!(
        hex(&ripemd160_short(b"abc")),
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
    );
    for len in 0..=ripemd160::MAX_MSG_LEN {
        let m = msg(len, 3);
        assert_eq!(
            ripemd160_short(&m),
            <[u8; 20]>::from(ripemd::Ripemd160::digest(&m)),
            "len {len}"
        );
    }
}

#[test]
fn reference_hash160_matches_sha2_then_ripemd() {
    for seed in 0..8 {
        let k = preimage(seed);
        let sha = sha2::Sha256::digest(k);
        let expect: [u8; 20] = ripemd::Ripemd160::digest(sha).into();
        assert_eq!(hash160::hash160(&k), expect);
    }
}

// ---------------------------------------------------------------------------
// RIPEMD-160 gadget, through its public harness
// ---------------------------------------------------------------------------

fn harness_violations(trace: &RowMajorMatrix<Val>, public: &[Val]) -> usize {
    check_all_constraints(&Ripemd160BlockAir, trace, public, None)
        .failures
        .len()
}

#[test]
fn ripemd160_harness_honest_traces_satisfy_every_constraint() {
    for len in [0, 1, 20, 32, 55] {
        let (trace, public) = block_trace(&msg(len, 4));
        assert_eq!(harness_violations(&trace, &public), 0, "len {len}");
    }
}

#[test]
fn ripemd160_harness_tampering_violates_constraints() {
    use ripemd160::cols::*;
    let (honest, public) = block_trace(&msg(32, 5));
    let w = ripemd160::WIDTH;
    let get = |row: usize, col: usize| honest.values[row * w + col].as_canonical_u64();
    let edit = |cells: &[(usize, usize, u64)]| {
        let mut t = honest.clone();
        for &(row, col, v) in cells {
            t.values[row * w + col] = Val::from_u64(v);
        }
        t
    };
    let flip = |row: usize, col: usize| (row, col, 1 - get(row, col));
    let cases = [
        ("left b bit", edit(&[flip(17, LEFT + LB + 5)])),
        ("right c bit", edit(&[flip(33, RIGHT + LC + 30)])),
        ("left d bit (rol10)", edit(&[flip(41, LEFT + LD + 9)])),
        ("right v bit", edit(&[flip(60, RIGHT + LV)])),
        (
            "left a word",
            edit(&[(70, LEFT + LA, get(70, LEFT + LA) + 1)]),
        ),
        (
            "right e word",
            edit(&[(12, RIGHT + LE, get(12, RIGHT + LE) ^ 4)]),
        ),
        ("a step carry", edit(&[flip(25, LEFT + LCV)])),
        ("a rotation carry", edit(&[flip(26, RIGHT + LCT)])),
        (
            "a message word, mid-way",
            edit(&[(40, M + 3, get(40, M + 3) ^ 1)]),
        ),
        ("a final carry", edit(&[flip(80, OC + 3)])),
        ("a non-boolean bit", edit(&[(9, LEFT + LV + 7, 2)])),
    ];
    for (what, trace) in cases {
        assert!(
            harness_violations(&trace, &public) > 0,
            "undetected: {what}"
        );
    }
    let mut wrong = public.clone();
    wrong[16 + 2] += Val::ONE;
    assert!(
        harness_violations(&honest, &wrong) > 0,
        "a different digest"
    );
    let mut other_block = public.clone();
    other_block[5] += Val::ONE;
    assert!(
        harness_violations(&honest, &other_block) > 0,
        "a different block"
    );
}

// ---------------------------------------------------------------------------
// HASH160
// ---------------------------------------------------------------------------

fn h160_violations(trace: &RowMajorMatrix<Val>, hash: &[u8; 20]) -> usize {
    check_all_constraints(&Hash160Air, trace, &ripemd160::digest_words(hash), None)
        .failures
        .len()
}

#[test]
fn hash160_honest_traces_satisfy_every_constraint() {
    for seed in [0, 1, 7] {
        let k = preimage(seed);
        assert_eq!(
            h160_violations(&generate_trace(&k), &hash160::hash160(&k)),
            0
        );
    }
}

/// The composition is not under-constrained where the gadgets meet: each
/// edit breaks at least one constraint.
#[test]
fn hash160_tampering_violates_constraints() {
    use bqpcoin::stark::hash160::cols::{LINK, RMD, SHA};
    use ripemd160::cols as r;
    let k = preimage(9);
    let hash = hash160::hash160(&k);
    let honest = generate_trace(&k);
    let w = hash160::WIDTH;
    let get = |row: usize, col: usize| honest.values[row * w + col].as_canonical_u64();
    let edit = |f: &dyn Fn(&mut RowMajorMatrix<Val>)| {
        let mut t = honest.clone();
        f(&mut t);
        t
    };
    let set = |t: &mut RowMajorMatrix<Val>, row: usize, col: usize, v: u64| {
        t.values[row * w + col] = Val::from_u64(v);
    };
    let every_row = |t: &mut RowMajorMatrix<Val>, col: usize, v: u64| {
        for row in 0..TRACE_HEIGHT {
            set(t, row, col, v);
        }
    };
    let m0 = get(0, RMD + r::M);
    let cases: Vec<(&str, RowMajorMatrix<Val>)> = vec![
        (
            "a link digit alone",
            edit(&|t| set(t, 10, LINK + 3, (get(10, LINK + 3) + 1) % 16)),
        ),
        (
            // RIPEMD's input changed consistently on every row: the link
            // still decomposes it, but its byte-swap is no longer SHA-256's
            // digest.
            "RIPEMD-160's input, consistently, but not SHA-256's output",
            edit(&|t| {
                every_row(t, RMD + r::M, m0 ^ 1);
                // Bit 0 of word 0 is bit 0 of its lowest digit.
                every_row(t, LINK, get(0, LINK) ^ 1);
            }),
        ),
        (
            "RIPEMD-160's padding word",
            edit(&|t| every_row(t, RMD + r::M + 14, 255)),
        ),
        (
            "a SHA-256 state bit",
            edit(&|t| set(t, 40, SHA + 5, 1 - get(40, SHA + 5))),
        ),
        (
            "a RIPEMD-160 state bit",
            edit(&|t| {
                set(
                    t,
                    50,
                    RMD + r::LEFT + r::LB + 1,
                    1 - get(50, RMD + r::LEFT + r::LB + 1),
                )
            }),
        ),
    ];
    for (what, trace) in cases {
        assert!(h160_violations(&trace, &hash) > 0, "undetected: {what}");
    }
    let mut wrong = hash;
    wrong[19] ^= 1;
    assert!(h160_violations(&honest, &wrong) > 0, "a different hash");
}

/// The link alone binds the two hashes: a trace whose RIPEMD-160 half is
/// fully consistent, but for a 32-byte input other than the key's SHA-256,
/// fails exactly at the SHA-256 digest check on row 64, and nowhere else.
#[test]
fn hash160_link_binds_sha256_output_to_ripemd160_input() {
    let k = preimage(10);
    let mut other = sha256_short(&k);
    other[7] ^= 0x10;
    let trace = hash160::trace_with_ripemd_input(&k, &other);
    let report = check_all_constraints(
        &Hash160Air,
        &trace,
        &ripemd160::digest_words(&ripemd160_short(&other)),
        None,
    );
    assert!(
        !report.failures.is_empty(),
        "a mismatched link was accepted"
    );
    assert!(
        report.failures.iter().all(|f| f.row == 64),
        "expected only the row-64 digest check to fail: {:?}",
        report.failures
    );
    // The same construction with the true digest is the honest trace.
    let honest = hash160::trace_with_ripemd_input(&k, &sha256_short(&k));
    assert_eq!(h160_violations(&honest, &hash160::hash160(&k)), 0);
}

/// The relation is knowledge of *some* 33-byte HASH160 preimage. It
/// doesn't check that the bytes are a compressed key. Two inputs that are
/// not keys prove and verify:
/// * `preimage(1)` has a valid prefix (0x03), but its x-coordinate isn't on
///   secp256k1: x³ + 7 is a non-residue mod p (checked with Euler's
///   criterion while reviewing PR #6);
/// * an input with an impossible prefix byte (0x05).
///
/// Key validity will come from deriving the encoding from the private
/// scalar in-proof.
#[test]
fn the_relation_does_not_check_key_validity() {
    let mut bad_prefix = preimage(6);
    bad_prefix[0] = 0x05;
    for not_a_key in [preimage(1), bad_prefix] {
        let hash = hash160::hash160(&not_a_key);
        let proof = hash160::prove(&not_a_key, CONTEXT).unwrap();
        hash160::verify(&hash, CONTEXT, &proof).unwrap();
    }
}

/// `expected_degree_bits` moved to `stark`, and `sha256` re-exports it so
/// the old import path still works.
#[test]
fn sha256_reexports_expected_degree_bits() {
    use bqpcoin::stark::config::config;
    let cfg = config("any", b"");
    assert_eq!(
        bqpcoin::stark::sha256::expected_degree_bits(&cfg),
        bqpcoin::stark::expected_degree_bits(&cfg)
    );
    assert_eq!(bqpcoin::stark::sha256::TRACE_HEIGHT, TRACE_HEIGHT);
}

#[test]
fn proves_and_verifies_knowledge_of_a_hash160_preimage() {
    let k = preimage(2);
    let hash = hash160::hash160(&k);
    let proof = hash160::prove(&k, CONTEXT).unwrap();
    hash160::verify(&hash, CONTEXT, &proof).unwrap();
    let bytes = proof.to_bytes();
    let decoded = StarkProof::from_bytes(&bytes).unwrap();
    hash160::verify(&hash, CONTEXT, &decoded).unwrap();
    // Neither the key nor its SHA-256 appears in the proof.
    assert!(!bytes.windows(PREIMAGE_LEN).any(|w| w == k));
    assert!(!bytes.windows(32).any(|w| w == sha256_short(&k)));
}

#[test]
fn hash160_proof_is_bound_to_hash_context_profile_and_height() {
    let k = preimage(3);
    let hash = hash160::hash160(&k);
    let mut proof = hash160::prove(&k, CONTEXT).unwrap();
    let mut wrong = hash;
    wrong[0] ^= 0x40;
    assert!(hash160::verify(&wrong, CONTEXT, &proof).is_err(), "hash");
    assert!(
        hash160::verify(&hash, b"another destination", &proof).is_err(),
        "context"
    );
    assert!(
        hash160::verify_with(&PROVEN_128, &hash, CONTEXT, &proof).is_err(),
        "profile"
    );
    // A SHA-256 preimage proof is a different statement.
    let sha = bqpcoin::stark::sha256::prove_preimage(&k, CONTEXT).unwrap();
    assert!(hash160::verify(&hash, CONTEXT, &sha).is_err());
    proof.0.degree_bits += 1;
    let err = hash160::verify(&hash, CONTEXT, &proof).unwrap_err();
    assert!(format!("{err}").contains("proof height"), "{err}");
}

/// Plonky3's estimates for the HASH160 circuit (conjectured, proven), with
/// the hash credited its post-quantum collision resistance.
fn estimate(profile: &FriProfile, degree_bits: usize) -> (usize, usize) {
    let fri = profile.parameters(());
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &Hash160Air,
        AirLayout::from_air::<Val>(&Hash160Air),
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

/// Both profiles reach their targets on this circuit, and a proof is made
/// and checked under each. Sizes and times are printed for the record.
#[test]
fn hash160_meets_the_security_targets_under_both_profiles() {
    assert_eq!(DEFAULT_PROFILE, CONJECTURED_128);
    let k = preimage(4);
    let hash = hash160::hash160(&k);
    for profile in [CONJECTURED_128, PROVEN_128] {
        let t = std::time::Instant::now();
        let proof = hash160::prove_with(&profile, &k, CONTEXT).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        hash160::verify_with(&profile, &hash, CONTEXT, &proof).unwrap();
        let verify = t.elapsed();
        let (conjectured, proven) = estimate(&profile, proof.0.degree_bits);
        println!(
            "HASH160, {}: Plonky3 estimator: conjectured {conjectured} bits, proven {proven} bits; \
             {} bytes; prove {prove:?}, verify {verify:?}",
            profile.name,
            proof.to_bytes().len()
        );
        assert!(conjectured >= TARGET_SECURITY_BITS);
        if profile == PROVEN_128 {
            assert!(proven >= TARGET_SECURITY_BITS);
        }
    }
}

#[test]
fn a_profile_over_the_hiding_budget_is_refused() {
    let over = FriProfile {
        name: "over-budget",
        num_queries: FriProfile::max_queries(TRACE_HEIGHT, 2) + 1,
        ..CONJECTURED_128
    };
    assert!(matches!(
        hash160::prove_with(&over, &preimage(5), CONTEXT),
        Err(StarkError::Profile(_))
    ));
}

/// The link's digit range checks on their own. On every row, the two
/// digits of one byte of a RIPEMD-160 message word become d₀ + 16 and
/// d₁ − 1 (field arithmetic). The byte's value is unchanged, so the word,
/// its byte swap, and so both hashes still agree: only the range checks
/// can reject it, d₀ + 16 on every row and d₁ − 1 where d₁ was 0. Without
/// them, each word's digits would have many field solutions, and the link
/// would no longer bind RIPEMD-160's input to SHA-256's output.
#[test]
fn link_digits_must_be_digits() {
    use hash160::cols::LINK;
    let p = preimage(12);
    let hash = hash160::hash160(&p);
    let mut trace = generate_trace(&p);
    let w = hash160::WIDTH;
    let at = LINK + 8 * 5 + 2; // word 5, byte 1: its low and high digits
    let d1_was_zero = trace.values[at + 1] == Val::ZERO;
    for row in 0..TRACE_HEIGHT {
        trace.values[row * w + at] += Val::from_u64(16);
        trace.values[row * w + at + 1] -= Val::ONE;
    }
    let failures =
        check_all_constraints(&Hash160Air, &trace, &ripemd160::digest_words(&hash), None).failures;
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
