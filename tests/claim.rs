//! The secp256k1 gadget and the compressed-key claim (P2PKH / P2WPKH):
//! reference arithmetic, soundness of the AIR under tampering (including a
//! correct but forbidden doubling), the statement's bindings, and the
//! security estimates.

use std::sync::OnceLock;

use bqpcoin::stark::claim::{self, KeyHashAir, generate_trace};
use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, CONJECTURED_128, Challenge, NUM_RANDOM_CODEWORDS, PROVEN_128,
    TARGET_SECURITY_BITS, Val,
};
use bqpcoin::stark::secp256k1::{self, ScalarError, group_order};
use bqpcoin::stark::{StarkError, StarkProof, TRACE_HEIGHT, hash160, ripemd160};
use num_bigint::BigUint;
use p3_air::{AirLayout, check_all_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};

const CONTEXT: &[u8] = b"snapshot outpoint || destination";

/// A deterministic private key.
fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("test key", &[&[seed]], &mut k);
    k[0] &= 0x7f; // below the group order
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
        &KeyHashAir,
        trace,
        &ripemd160::digest_words(hash),
        Some(200),
    )
    .failures
}

/// One proof, shared by the tests that only read it.
fn shared_proof() -> &'static ([u8; 32], [u8; 20], Vec<u8>) {
    static P: OnceLock<([u8; 32], [u8; 20], Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let k = key(3);
        let proof = claim::prove(&k, CONTEXT).unwrap();
        (k, claim::key_hash(&k).unwrap(), proof.to_bytes())
    })
}

// ---------------------------------------------------------------------------
// Reference arithmetic
// ---------------------------------------------------------------------------

#[test]
fn reference_public_keys_match_k256() {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let mut keys: Vec<[u8; 32]> = (0..6).map(key).collect();
    keys.push(scalar_bytes(&BigUint::from(1u32)));
    keys.push(scalar_bytes(&(group_order() - 1u32)));
    for k in keys {
        let sk = k256::SecretKey::from_slice(&k).unwrap();
        let expect = sk.public_key().to_encoded_point(true);
        assert_eq!(
            secp256k1::public_key(&k).unwrap().as_slice(),
            expect.as_bytes()
        );
    }
}

#[test]
fn scalars_outside_the_key_range_are_refused() {
    let n = group_order();
    for bad in [
        BigUint::ZERO,
        n.clone(),
        n + 1u32,
        BigUint::from_bytes_be(&[0xff; 32]),
    ] {
        let k = scalar_bytes(&bad);
        assert!(secp256k1::public_key(&k).is_none());
        assert!(matches!(generate_trace(&k), Err(ScalarError::OutOfRange)));
        assert!(matches!(
            claim::prove(&k, CONTEXT),
            Err(StarkError::Witness(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// The AIR
// ---------------------------------------------------------------------------

#[test]
fn honest_claim_traces_satisfy_every_constraint() {
    let keys = [
        key(0),
        key(1),
        scalar_bytes(&BigUint::from(1u32)),
        scalar_bytes(&(group_order() - 1u32)),
    ];
    for k in keys {
        let trace = generate_trace(&k).unwrap();
        let hash = claim::key_hash(&k).unwrap();
        assert_eq!(hash, hash160::hash160(&secp256k1::public_key(&k).unwrap()));
        let v = violations(&trace, &hash);
        assert!(v.is_empty(), "{:?}", &v[..v.len().min(10)]);
    }
}

/// Each edit to an honest trace breaks at least one constraint.
#[test]
fn tampered_claim_traces_violate_constraints() {
    use claim::cols::EC;
    use secp256k1::cols as c;
    let k = key(4);
    let hash = claim::key_hash(&k).unwrap();
    let honest = generate_trace(&k).unwrap();
    let w = claim::WIDTH;
    let get = |row: usize, col: usize| honest.values[row * w + col].as_canonical_u64();
    let edit = |cells: &[(usize, usize, u64)]| {
        let mut t = honest.clone();
        for &(row, col, v) in cells {
            t.values[row * w + col] = Val::from_u64(v);
        }
        t
    };
    let bump = |row: usize, col: usize| (row, col, (get(row, col) + 1) % secp256k1::DIGIT_BASE);
    // The one-hot on row 17, moved to another table point.
    let chosen = (0..16).find(|&i| get(17, EC + c::OH + i) == 1).unwrap();
    let moved = edit(&[
        (17, EC + c::OH + chosen, 0),
        (17, EC + c::OH + (chosen + 1) % 16, 1),
    ]);
    let mm = |m: usize| EC + c::MM + m * c::MM_WIDTH;
    let last = TRACE_HEIGHT - 1;
    let cases: Vec<(&str, RowMajorMatrix<Val>)> = vec![
        ("a slope digit", edit(&[bump(10, EC + c::LAM + 37)])),
        ("an accumulator x digit", edit(&[bump(30, EC + c::X + 50)])),
        ("an accumulator y digit", edit(&[bump(31, EC + c::Y + 3)])),
        ("an inverse digit", edit(&[bump(5, EC + c::INV + 40)])),
        ("a quotient digit", edit(&[bump(20, mm(2) + 9)])),
        (
            "a carry digit",
            edit(&[bump(
                40,
                mm(3) + secp256k1::Q_DIGITS + secp256k1::CARRY_DIGITS * 7 + 2,
            )]),
        ),
        ("the table point chosen", moved),
        (
            "a non-digit",
            edit(&[(50, EC + c::LAM + 3, secp256k1::DIGIT_BASE)]),
        ),
        ("the starting accumulator", edit(&[bump(65, EC + c::X + 5)])),
        (
            "a canonical gap digit (last row)",
            edit(&[bump(last, EC + c::last_row::GX + 11)]),
        ),
        (
            "a canonical gap carry (last row)",
            edit(&[bump(last, EC + c::last_row::GYC + 3)]),
        ),
        (
            "the rest of y's lowest digit (last row)",
            edit(&[bump(last, EC + c::last_row::PARH)]),
        ),
        (
            "the parity of y",
            edit(&[(0, EC + c::PAR, 1 - get(0, EC + c::PAR))]),
        ),
    ];
    for (what, trace) in cases {
        assert!(!violations(&trace, &hash).is_empty(), "undetected: {what}");
    }
}

/// The link from the key's encoding to SHA-256's message is what binds the
/// two halves: HASH160 columns that are fully consistent, but for the other
/// prefix byte, fail only on row 0.
#[test]
fn the_encoding_link_binds_the_key_to_the_hash() {
    let k = key(5);
    let mut wrong = secp256k1::public_key(&k).unwrap();
    wrong[0] ^= 1; // 0x02 <-> 0x03
    let mut trace = generate_trace(&k).unwrap();
    let h = hash160::generate_trace(&wrong);
    for row in 0..TRACE_HEIGHT {
        let (dst, src) = (row * claim::WIDTH, row * hash160::WIDTH);
        trace.values[dst..dst + hash160::WIDTH]
            .copy_from_slice(&h.values[src..src + hash160::WIDTH]);
    }
    let v = violations(&trace, &hash160::hash160(&wrong));
    assert!(!v.is_empty(), "a mismatched encoding was accepted");
    assert!(v.iter().all(|f| f.row == 0), "{v:?}");
}

/// `(a − m·s) mod n` as key bytes, where s is the public offset's discrete
/// log.
fn minus_offset(a: u32, m: u32) -> [u8; 32] {
    let n = group_order();
    let ms = (BigUint::from(m) * secp256k1::offset_scalar()) % n;
    scalar_bytes(&((BigUint::from(a) + n - ms) % n))
}

/// Check that a forced, *correct* doubling is rejected at `row` only, within
/// one mulmod's 32 equations: the `inv` identity, since no inverse of
/// x₂ − x₁ ≡ 0 exists.
fn assert_doubling_rejected_at(k: &[u8; 32], row: usize) {
    assert!(matches!(generate_trace(k), Err(ScalarError::Exceptional)));
    assert!(matches!(
        claim::prove(k, CONTEXT),
        Err(StarkError::Witness(_))
    ));
    let forced = claim::trace_with_forced_doublings(k).unwrap();
    let v = violations(&forced, &claim::key_hash(k).unwrap());
    assert!(!v.is_empty(), "a doubling step was accepted");
    assert!(v.iter().all(|f| f.row == row), "{v:?}");
    assert!(v.len() <= 32, "{} failures", v.len());
}

/// The AIR refuses a doubling step even when it is computed *correctly*.
/// That is what stops a prover who can steer the accumulator (anyone who
/// computes discrete logs) from using a free slope to forge a result.
///
/// The offset is fixed, so exactly three valid keys meet an exceptional
/// addition:
/// * `4 − s`: a doubling on row 1;
/// * `−2s`: a doubling on row 0, the final `−S`;
/// * `−s`: the point at infinity on row 1.
///
/// Every window and both signs were checked independently while reviewing
/// PR #7. The prover refuses all three.
#[test]
fn a_correct_doubling_is_still_rejected() {
    // Row 1 adds T_0[w₀] = (w₀ + 1)·G to acc_2 = (s + k − w₀ − 1)·G, so
    // it doubles when k ≡ 2(w₀ + 1) − s with k's low window being w₀. That
    // holds for w₀ = 1.
    let row1 = minus_offset(4, 1);
    assert_eq!(row1[31] & 15, 1);
    assert_doubling_rejected_at(&row1, 1);
    // Row 0 adds −S to acc_1 = k·G + S: a doubling when k·G = −2S.
    assert_doubling_rejected_at(&minus_offset(0, 2), 0);
    // Row 1 reaches infinity when k ≡ −s; there is no trace at all.
    let inf = minus_offset(0, 1);
    assert!(matches!(
        generate_trace(&inf),
        Err(ScalarError::Exceptional)
    ));
    assert!(claim::trace_with_forced_doublings(&inf).is_err());
}

/// The AIR proves knowledge of a 256-bit integer K, and doesn't compare it
/// with n. So `n + 1` and `2^256 − 1` satisfy every constraint, giving the
/// keys of `1` and `(2^256 − 1) mod n`. `K mod n` is a valid key for the
/// same point, so ownership is still what is proven. Only the prover's
/// input check refuses them. `0` and `n` would need the point at infinity,
/// which no trace can reach.
#[test]
fn the_air_accepts_any_integer_congruent_to_a_key() {
    let n = group_order();
    let all_ones = BigUint::from_bytes_be(&[0xff; 32]);
    for (raw, reduced) in [
        (n + 1u32, BigUint::from(1u32)),
        (all_ones.clone(), &all_ones % n),
    ] {
        let (trace, hash) = claim::trace_without_range_check(&scalar_bytes(&raw)).unwrap();
        assert_eq!(hash, claim::key_hash(&scalar_bytes(&reduced)).unwrap());
        assert!(violations(&trace, &hash).is_empty());
        // The prover itself still refuses the unreduced form.
        assert!(matches!(
            claim::prove(&scalar_bytes(&raw), CONTEXT),
            Err(StarkError::Witness(_))
        ));
    }
    for zero in [BigUint::ZERO, n.clone()] {
        assert!(matches!(
            claim::trace_without_range_check(&scalar_bytes(&zero)),
            Err(ScalarError::Exceptional)
        ));
    }
}

// ---------------------------------------------------------------------------
// Proofs
// ---------------------------------------------------------------------------

#[test]
fn proves_and_verifies_knowledge_of_a_key() {
    let (k, hash, bytes) = shared_proof();
    let proof = StarkProof::from_bytes(bytes).unwrap();
    claim::verify(hash, CONTEXT, &proof).unwrap();
    // Neither the private key nor the public key appears in the proof.
    assert!(!bytes.windows(32).any(|w| w == k));
    let pk = secp256k1::public_key(k).unwrap();
    assert!(!bytes.windows(33).any(|w| w == pk));
}

#[test]
fn claim_proof_is_bound_to_hash_context_profile_statement_and_height() {
    let (k, hash, bytes) = shared_proof();
    let mut proof = StarkProof::from_bytes(bytes).unwrap();
    let mut wrong = *hash;
    wrong[3] ^= 1;
    assert!(claim::verify(&wrong, CONTEXT, &proof).is_err(), "hash");
    assert!(claim::verify(hash, b"another", &proof).is_err(), "context");
    assert!(
        claim::verify_with(&PROVEN_128, hash, CONTEXT, &proof).is_err(),
        "profile"
    );
    // Knowing the public key (a HASH160 preimage) is a different statement.
    let pk = secp256k1::public_key(k).unwrap();
    let preimage_proof = hash160::prove(&pk, CONTEXT).unwrap();
    assert!(claim::verify(hash, CONTEXT, &preimage_proof).is_err());
    proof.0.degree_bits += 1;
    let err = claim::verify(hash, CONTEXT, &proof).unwrap_err();
    assert!(format!("{err}").contains("proof height"), "{err}");
}

fn estimate(profile: &bqpcoin::stark::config::FriProfile, degree_bits: usize) -> (usize, usize) {
    let fri = profile.parameters(());
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &KeyHashAir,
        AirLayout::from_air::<Val>(&KeyHashAir),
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

/// Both profiles reach their targets on the claim circuit, and a proof is
/// made and checked under each. Sizes and times are printed for the record.
#[test]
fn claim_meets_the_security_targets_under_both_profiles() {
    let k = key(6);
    let hash = claim::key_hash(&k).unwrap();
    println!("claim trace width: {}", claim::WIDTH);
    for profile in [CONJECTURED_128, PROVEN_128] {
        let t = std::time::Instant::now();
        let proof = claim::prove_with(&profile, &k, CONTEXT).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        claim::verify_with(&profile, &hash, CONTEXT, &proof).unwrap();
        let verify = t.elapsed();
        let (conjectured, proven) = estimate(&profile, proof.0.degree_bits);
        println!(
            "claim, {}: Plonky3 estimator: conjectured {conjectured} bits, proven {proven} bits; \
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
