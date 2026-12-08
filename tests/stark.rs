//! The claim proof system: configuration, security budget, and the SHA-256
//! gadget (soundness of the AIR, and the statement's bindings).

use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, CONJECTURED_128, Challenge, DEFAULT_PROFILE, FriProfile,
    NUM_RANDOM_CODEWORDS, PROOF_SYSTEM_VERSION, PROVEN_128, TARGET_SECURITY_BITS, Val, config_with,
    config_with_version,
};
use bqpcoin::stark::sha256::{
    MAX_MSG_LEN, Sha256Air, TRACE_HEIGHT, WIDTH, cols, digest_words, generate_trace,
    prove_preimage, prove_preimage_with, sha256_short, verify_preimage, verify_preimage_with,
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

/// What Plonky3's estimator reports for the SHA-256 circuit under
/// `profile`: (conjectured, proven) bits. The commitment hash is credited
/// only its post-quantum (BHT) collision resistance; query grinding is
/// credited in full, as the estimator does (`grinding_credit` halves it, to
/// show what it is worth against Grover). These are estimates for the
/// FRI-based IOP, not an end-to-end bound against a quantum adversary.
fn estimate(profile: &FriProfile, degree_bits: usize, grinding_credit: f64) -> (usize, usize) {
    let air = Sha256Air::new(33);
    let mut fri = profile.parameters(());
    fri.query_proof_of_work_bits = (profile.query_pow_bits as f64 * grinding_credit) as usize;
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
    (
        ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits,
        ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits(),
    )
}

/// The default profile reaches the target by the conjectured estimate.
#[test]
fn default_profile_meets_the_conjectured_target() {
    assert_eq!(DEFAULT_PROFILE, CONJECTURED_128);
    let proof = prove_preimage(&msg(33, 8), CONTEXT).unwrap();
    let (conjectured, proven) = estimate(&DEFAULT_PROFILE, proof.0.degree_bits, 1.0);
    let (grover, _) = estimate(&DEFAULT_PROFILE, proof.0.degree_bits, 0.5);
    println!(
        "{}: Plonky3 estimator: conjectured {conjectured} bits, proven {proven} bits \
         (conjectured {grover} with grinding at half credit)",
        DEFAULT_PROFILE.name
    );
    assert!(
        conjectured >= TARGET_SECURITY_BITS,
        "{conjectured} < {TARGET_SECURITY_BITS}"
    );
    // The target holds even with grinding at half credit (the default
    // has none to discount).
    assert!(
        grover >= TARGET_SECURITY_BITS,
        "{grover} < {TARGET_SECURITY_BITS}"
    );
}

/// The candidate replacement reaches the target by the *proven* estimate,
/// with no grinding to discount, and fits the hiding budget: a proof is
/// generated and verified under it, and it is bound to its profile.
#[test]
fn proven_profile_generates_verifies_and_meets_the_proven_target() {
    assert!(PROVEN_128.fits(TRACE_HEIGHT, 2));
    assert_eq!(PROVEN_128.query_pow_bits, 0);
    let m = msg(33, 10);
    let digest = sha256_short(&m);
    let proof = prove_preimage_with(&PROVEN_128, &m, CONTEXT).unwrap();
    verify_preimage_with(&PROVEN_128, &digest, 33, CONTEXT, &proof).unwrap();
    let (conjectured, proven) = estimate(&PROVEN_128, proof.0.degree_bits, 1.0);
    println!(
        "{}: Plonky3 estimator: conjectured {conjectured} bits, proven {proven} bits; {} bytes",
        PROVEN_128.name,
        proof.to_bytes().len()
    );
    assert!(
        proven >= TARGET_SECURITY_BITS,
        "{proven} < {TARGET_SECURITY_BITS}"
    );
    // A proof only verifies under the profile it was made with.
    assert!(verify_preimage(&digest, 33, CONTEXT, &proof).is_err());
    let default = prove_preimage(&m, CONTEXT).unwrap();
    assert!(verify_preimage_with(&PROVEN_128, &digest, 33, CONTEXT, &default).is_err());
}

/// `FriProfile::max_queries` is exactly the pinned hiding PCS's budget: for
/// this 128-row trace, opened at two points, 54 queries prove and 55 are
/// refused by Plonky3 itself. The default's 22 queries leave room to double
/// them (44).
#[test]
fn max_queries_matches_the_pinned_hiding_budget() {
    assert_eq!(FriProfile::max_queries(TRACE_HEIGHT, 2), 54);
    let m = msg(33, 11);
    let raw_prove = |queries| {
        let profile = FriProfile {
            name: "budget-probe",
            num_queries: queries,
            ..CONJECTURED_128
        };
        p3_uni_stark::prove(
            &config_with(&profile, "budget-probe", CONTEXT),
            &Sha256Air::new(33),
            generate_trace(&m),
            &digest_words(&sha256_short(&m)),
        )
    };
    assert!(raw_prove(54).is_ok());
    let err = format!(
        "{:?}",
        raw_prove(55).err().expect("55 queries must be refused")
    );
    assert!(err.contains("HidingBudgetExceeded"), "{err}");
    // Our own wrapper refuses before trying.
    let doubled = FriProfile {
        num_queries: 2 * CONJECTURED_128.num_queries,
        ..CONJECTURED_128
    };
    assert!(doubled.fits(TRACE_HEIGHT, 2));
    let over = FriProfile {
        name: "over-budget",
        num_queries: FriProfile::max_queries(TRACE_HEIGHT, 2) + 1,
        ..CONJECTURED_128
    };
    assert!(!over.fits(TRACE_HEIGHT, 2));
    assert!(matches!(
        prove_preimage_with(&over, &m, CONTEXT),
        Err(StarkError::Profile(_))
    ));
}

/// The verifier pins the proof's height to this statement's (7 bits of
/// trace, plus 1 for hiding) instead of trusting the proof's own claim.
#[test]
fn unexpected_proof_height_is_rejected() {
    let m = msg(33, 12);
    let digest = sha256_short(&m);
    let mut proof = prove_preimage(&m, CONTEXT).unwrap();
    assert_eq!(proof.0.degree_bits, 8);
    for bits in [7, 9, 0, 30] {
        proof.0.degree_bits = bits;
        let err = verify_preimage(&digest, 33, CONTEXT, &proof).unwrap_err();
        assert!(format!("{err}").contains("proof height"), "{bits}: {err}");
    }
}

/// One proof, one byte string: an integer encoded with more bytes than it
/// needs is refused, though postcard's decoder alone accepts it. The proof
/// ends with `degree_bits` (8, one varint byte) and then the out-of-domain
/// grinding witness; `degree_bits` is re-encoded as the two-byte varint
/// `0x88 0x00`, which also means 8.
#[test]
fn non_minimal_integer_encodings_are_rejected() {
    let m = msg(33, 14);
    let digest = sha256_short(&m);
    let proof = prove_preimage(&m, CONTEXT).unwrap();
    let bytes = proof.to_bytes();
    let witness_len = postcard::to_allocvec(&proof.0.ood_pow_witness)
        .unwrap()
        .len();
    let at = bytes.len() - witness_len - 1;
    assert_eq!((proof.0.degree_bits, bytes[at]), (8, 0x08));
    let mut stretched = bytes[..at].to_vec();
    stretched.extend_from_slice(&[0x88, 0x00]);
    stretched.extend_from_slice(&bytes[at + 1..]);

    // The bare decoder takes it, as the same proof, with nothing left over.
    let (lenient, rest): (p3_uni_stark::Proof<bqpcoin::stark::config::ClaimConfig>, _) =
        postcard::take_from_bytes(&stretched).unwrap();
    assert!(rest.is_empty());
    assert_eq!(lenient.degree_bits, 8);
    assert!(verify_preimage(&digest, 33, CONTEXT, &StarkProof(lenient)).is_ok());

    // The proof decoder doesn't.
    assert!(matches!(
        StarkProof::from_bytes(&stretched),
        Err(StarkError::Encoding(_))
    ));
    assert!(StarkProof::from_bytes(&bytes).is_ok());
}

/// One proof, one byte string: trailing bytes are refused.
#[test]
fn trailing_proof_bytes_are_rejected() {
    let m = msg(33, 13);
    let mut bytes = prove_preimage(&m, CONTEXT).unwrap().to_bytes();
    assert!(StarkProof::from_bytes(&bytes).is_ok());
    bytes.push(0);
    assert!(matches!(
        StarkProof::from_bytes(&bytes),
        Err(StarkError::Encoding(_))
    ));
}

/// Proving and verifying times and proof sizes, for the record (release
/// builds), under both profiles.
#[test]
fn timings() {
    let m = msg(33, 9);
    let digest = sha256_short(&m);
    for profile in [CONJECTURED_128, PROVEN_128] {
        let t = std::time::Instant::now();
        let proof = prove_preimage_with(&profile, &m, CONTEXT).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        verify_preimage_with(&profile, &digest, 33, CONTEXT, &proof).unwrap();
        println!(
            "SHA-256 preimage, {}: prove {prove:?}, verify {:?}, {} bytes",
            profile.name,
            t.elapsed(),
            proof.to_bytes().len()
        );
    }
}

/// The profile's name alone binds a proof: a profile identical to the
/// default but for its name (same rate, queries and grinding, so the same
/// proof shape) neither verifies the default's proofs nor has its own
/// verified under the default.
#[test]
fn the_profile_name_alone_separates_proofs() {
    let m = msg(33, 12);
    let digest = sha256_short(&m);
    let renamed = FriProfile {
        name: "conjectured-128-r64-renamed",
        ..DEFAULT_PROFILE
    };
    let ours = prove_preimage(&m, CONTEXT).unwrap();
    let theirs = prove_preimage_with(&renamed, &m, CONTEXT).unwrap();
    // Each verifies under its own profile...
    verify_preimage(&digest, 33, CONTEXT, &ours).unwrap();
    verify_preimage_with(&renamed, &digest, 33, CONTEXT, &theirs).unwrap();
    // ...and under no other.
    assert!(verify_preimage(&digest, 33, CONTEXT, &theirs).is_err());
    assert!(verify_preimage_with(&renamed, &digest, 33, CONTEXT, &ours).is_err());
}

/// The proof-system version tag alone binds a proof: with the AIR,
/// profile, statement and context unchanged, a proof whose transcript
/// starts from the old `BQPCoin/stark/v1` tag doesn't verify. (A real v1
/// proof would also fail on its shape; this catches a missing tag even
/// where the shape agrees.)
#[test]
fn the_proof_system_version_alone_separates_proofs() {
    let m = msg(33, 13);
    let digest = sha256_short(&m);
    let statement = "sha256-preimage/len=33";
    let prove = |version: &str| {
        p3_uni_stark::prove(
            &config_with_version(version, &DEFAULT_PROFILE, statement, CONTEXT),
            &Sha256Air::new(33),
            generate_trace(&m),
            &digest_words(&digest),
        )
        .map(StarkProof)
        .unwrap()
    };
    assert_eq!(PROOF_SYSTEM_VERSION, "BQPCoin/stark/v2");
    // The same construction under the current tag is the honest proof.
    verify_preimage(&digest, 33, CONTEXT, &prove(PROOF_SYSTEM_VERSION)).unwrap();
    assert!(verify_preimage(&digest, 33, CONTEXT, &prove("BQPCoin/stark/v1")).is_err());
}
