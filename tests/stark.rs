//! The claim proof system: configuration, security budget, and the SHA-256
//! gadget (soundness of the AIR, and the statement's bindings).

use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, Challenge, NUM_RANDOM_CODEWORDS, TARGET_SECURITY_BITS, Val,
    fri_parameters,
};
use bqpcoin::stark::sha256::{
    MAX_MSG_LEN, Sha256Air, TRACE_HEIGHT, WIDTH, cols, digest_words, generate_trace,
    prove_preimage, sha256_short, verify_preimage,
};
use bqpcoin::stark::{StarkError, StarkProof};
use p3_air::{AirLayout, check_all_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use sha2::{Digest, Sha256};

/// A deterministic message of `len` bytes.
fn msg(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn violations(air: &Sha256Air, trace: &RowMajorMatrix<Val>, digest: &[u8; 32]) -> usize {
    check_all_constraints(air, trace, &digest_words(digest), None)
        .failures
        .len()
}

// ---------------------------------------------------------------------------
// The reference hash and the AIR
// ---------------------------------------------------------------------------

#[test]
fn reference_sha256_matches_known_vectors_and_sha2() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(sha256_short(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(sha256_short(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for len in 0..=MAX_MSG_LEN {
        let m = msg(len, 7);
        assert_eq!(
            sha256_short(&m),
            <[u8; 32]>::from(Sha256::digest(&m)),
            "len {len}"
        );
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    for len in [0, 1, 32, 33, 54, 55] {
        let m = msg(len, 1);
        let trace = generate_trace(&m);
        assert_eq!((trace.height(), trace.width()), (TRACE_HEIGHT, WIDTH));
        assert_eq!(
            violations(&Sha256Air::new(len), &trace, &sha256_short(&m)),
            0,
            "len {len}"
        );
    }
}

/// The AIR is not under-constrained in the obvious places: each of these
/// edits to an honest trace, or to what it is checked against, breaks at
/// least one constraint.
#[test]
fn tampered_traces_violate_constraints() {
    let m = msg(33, 2);
    let digest = sha256_short(&m);
    let air = Sha256Air::new(33);
    let honest = generate_trace(&m);
    let get = |row: usize, col: usize| honest.values[row * WIDTH + col].as_canonical_u64();
    // A copy of the honest trace with some cells overwritten.
    let edit = |cells: &[(usize, usize, u64)]| {
        let mut t = honest.clone();
        for &(row, col, v) in cells {
            t.values[row * WIDTH + col] = Val::from_u64(v);
        }
        t
    };
    let flip = |row: usize, col: usize| (row, col, 1 - get(row, col));
    use cols::*;
    let cases: Vec<(&str, RowMajorMatrix<Val>)> = vec![
        (
            "a message word and its bits, not propagated",
            edit(&[(0, W, get(0, W) ^ 1 << 31), flip(0, X0 + 31)]),
        ),
        (
            // Byte 33 is 0x80: byte 1 of word 8, so bit 23 of x0 on row 8.
            "a padding bit, consistently in word and bits",
            edit(&[(8, W, get(8, W) - (1 << 23)), flip(8, X0 + 23)]),
        ),
        ("a non-boolean bit", edit(&[(5, A + 3, 2)])),
        ("the d word, off by one", edit(&[(10, D, get(10, D) + 1)])),
        ("a carry bit", edit(&[flip(20, CA)])),
        ("a state bit mid-way", edit(&[flip(40, A + 17)])),
        (
            "a new schedule word",
            edit(&[(30, W + 15, get(30, W + 15) + 1)]),
        ),
        ("a sigma-0 input bit", edit(&[flip(12, X1 + 9)])),
        ("a sigma-1 input bit", edit(&[flip(12, X14 + 30)])),
        (
            "a window word, out of 32-bit range",
            edit(&[(3, W, get(3, W) + (1 << 32))]),
        ),
    ];
    for (what, trace) in cases {
        assert!(violations(&air, &trace, &digest) > 0, "undetected: {what}");
    }

    // The honest trace, checked against the wrong statement.
    let mut other = digest;
    other[31] ^= 1;
    assert!(violations(&air, &honest, &other) > 0, "a different digest");
    assert!(
        violations(&Sha256Air::new(32), &honest, &digest) > 0,
        "a different length"
    );
    // A preimage of a different length can't pass for this one either.
    let m32 = msg(32, 2);
    assert!(violations(&air, &generate_trace(&m32), &sha256_short(&m32)) > 0);
}

// ---------------------------------------------------------------------------
// Proofs
// ---------------------------------------------------------------------------

const CONTEXT: &[u8] = b"snapshot outpoint || destination";

#[test]
fn proves_and_verifies_knowledge_of_a_preimage() {
    // 33 bytes: a compressed public key, as in HASH160.
    let m = msg(33, 3);
    let digest = sha256_short(&m);
    let proof = prove_preimage(&m, CONTEXT).unwrap();
    verify_preimage(&digest, 33, CONTEXT, &proof).unwrap();

    // Through bytes and back.
    let bytes = proof.to_bytes();
    println!("SHA-256 preimage proof: {} bytes", bytes.len());
    assert!(bytes.len() < 1 << 20, "proof unexpectedly large");
    let decoded = StarkProof::from_bytes(&bytes).unwrap();
    verify_preimage(&digest, 33, CONTEXT, &decoded).unwrap();

    // The witness itself appears nowhere in the proof.
    assert!(!bytes.windows(m.len()).any(|w| w == m.as_slice()));
}

#[test]
fn proof_is_bound_to_digest_length_and_context() {
    let m = msg(33, 4);
    let digest = sha256_short(&m);
    let proof = prove_preimage(&m, CONTEXT).unwrap();
    let mut wrong = digest;
    wrong[0] ^= 0x80;
    assert!(
        verify_preimage(&wrong, 33, CONTEXT, &proof).is_err(),
        "digest"
    );
    assert!(
        verify_preimage(&digest, 32, CONTEXT, &proof).is_err(),
        "length"
    );
    assert!(
        verify_preimage(&digest, 34, CONTEXT, &proof).is_err(),
        "length"
    );
    assert!(
        verify_preimage(&digest, 33, b"another destination", &proof).is_err(),
        "context: a proof can't be replayed for another claim"
    );
    assert!(verify_preimage(&digest, MAX_MSG_LEN + 1, CONTEXT, &proof).is_err());
    assert!(matches!(
        prove_preimage(&msg(MAX_MSG_LEN + 1, 0), CONTEXT),
        Err(StarkError::Witness(_))
    ));
}

#[test]
fn tampered_proof_bytes_are_rejected() {
    let m = msg(20, 5);
    let digest = sha256_short(&m);
    let bytes = prove_preimage(&m, CONTEXT).unwrap().to_bytes();
    let n = bytes.len();
    for at in [n / 7, n / 3, n / 2, 2 * n / 3, n - 9] {
        let mut b = bytes.clone();
        b[at] ^= 0x01;
        let ok = StarkProof::from_bytes(&b)
            .map(|p| verify_preimage(&digest, 20, CONTEXT, &p).is_ok())
            .unwrap_or(false);
        assert!(!ok, "a flipped bit at byte {at} of {n} was accepted");
    }
}

/// Zero knowledge needs fresh randomness in every proof: proving the same
/// witness twice must not give the same proof.
#[test]
fn proofs_are_randomised() {
    let m = msg(10, 6);
    let a = prove_preimage(&m, CONTEXT).unwrap().to_bytes();
    let b = prove_preimage(&m, CONTEXT).unwrap().to_bytes();
    assert_ne!(a, b);
}

/// The configuration reaches the target conjectured security for this
/// circuit, by Plonky3's own estimator, with the commitment hash credited
/// only its post-quantum collision resistance. The proven (list-decoding)
/// figure is reported alongside.
#[test]
fn claim_config_meets_the_security_target() {
    let air = Sha256Air::new(33);
    let fri = fri_parameters(());
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &air,
        AirLayout::from_air::<Val>(&air),
        TwoAdicMultiplicativeCoset::new(Val::ONE, TRACE_HEIGHT.trailing_zeros() as usize).unwrap(),
        319, // log2 |Goldilocks^5|, rounded down
        COLLISION_RESISTANCE_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        fri.grinding_sites(),
    );
    let m = msg(33, 8);
    let proof = prove_preimage(&m, CONTEXT).unwrap();
    let degree_bits = proof.0.degree_bits;
    let conjectured = ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits;
    let proven = ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
    println!("SHA-256 circuit: conjectured {conjectured} bits, proven {proven} bits");
    assert!(
        conjectured >= TARGET_SECURITY_BITS,
        "conjectured security {conjectured} < {TARGET_SECURITY_BITS}"
    );
}

/// Proving and verifying times, for the record (release builds).
#[test]
fn timings() {
    let m = msg(33, 9);
    let digest = sha256_short(&m);
    let t = std::time::Instant::now();
    let proof = prove_preimage(&m, CONTEXT).unwrap();
    let prove = t.elapsed();
    let t = std::time::Instant::now();
    verify_preimage(&digest, 33, CONTEXT, &proof).unwrap();
    println!(
        "SHA-256 preimage: prove {prove:?}, verify {:?}",
        t.elapsed()
    );
}
