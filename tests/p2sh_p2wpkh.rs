//! The P2SH-P2WPKH claim: the BIP143 test vector, references against
//! independent implementations, soundness of the composition (the key-hash
//! link isolated at both ends), the statement's bindings, and the security
//! estimates.

use std::sync::OnceLock;

use bqpcoin::stark::config::{
    COLLISION_RESISTANCE_BITS, CONJECTURED_128, Challenge, NUM_RANDOM_CODEWORDS, PROVEN_128,
    TARGET_SECURITY_BITS, Val,
};
use bqpcoin::stark::p2sh_p2wpkh::{self, ScriptHashAir, generate_trace};
use bqpcoin::stark::{StarkProof, TRACE_HEIGHT, claim, ripemd160, secp256k1};
use p3_air::{AirLayout, check_all_constraints};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use sha2::Digest;

const CONTEXT: &[u8] = b"snapshot outpoint || destination";

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let v = bqpcoin::hash::from_hex(s).unwrap();
    v.try_into().unwrap()
}

/// A deterministic private key.
fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("test key", &[&[seed]], &mut k);
    k[0] &= 0x7f;
    k
}

fn violations(trace: &RowMajorMatrix<Val>, hash: &[u8; 20]) -> Vec<p3_air::ConstraintFailure> {
    check_all_constraints(
        &ScriptHashAir,
        trace,
        &ripemd160::digest_words(hash),
        Some(200),
    )
    .failures
}

fn shared_proof() -> &'static ([u8; 32], [u8; 20], Vec<u8>) {
    static P: OnceLock<([u8; 32], [u8; 20], Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let k = key(21);
        let proof = p2sh_p2wpkh::prove(&k, CONTEXT).unwrap();
        (k, p2sh_p2wpkh::script_hash(&k).unwrap(), proof.to_bytes())
    })
}

/// BIP143's P2SH-P2WPKH example (bitcoin/bips, bip-0143.mediawiki): its
/// private key, public key, redeem script and script hash, through this
/// crate's own scalar multiplication and hashes, and through the circuit.
#[test]
fn bip143_p2sh_p2wpkh_vector() {
    let k: [u8; 32] = unhex("eb696a065ef48a2192da5b28b694f87544b30fae8327c4510137a922f32c6dcf");
    let pk: [u8; 33] = unhex("03ad1d8e89212f0b92c74d23bb710c00662ad1470198ac48c43f7d6f93a2a26873");
    let script: [u8; 22] = unhex("001479091972186c449eb1ded22b78e40d009bdf0089");
    let script_hash: [u8; 20] = unhex("4733f37cf4db86fbc2efed2500b4f4e49f312023");
    assert_eq!(secp256k1::public_key(&k).unwrap(), pk);
    let key_hash = claim::key_hash(&k).unwrap();
    assert_eq!(p2sh_p2wpkh::redeem_script(&key_hash), script);
    assert_eq!(p2sh_p2wpkh::script_hash(&k).unwrap(), script_hash);
    assert!(violations(&generate_trace(&k).unwrap(), &script_hash).is_empty());
}

#[test]
fn reference_script_hashes_match_k256_sha2_and_ripemd() {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let h160 = |b: &[u8]| -> [u8; 20] { ripemd::Ripemd160::digest(sha2::Sha256::digest(b)).into() };
    for seed in 0..4 {
        let k = key(seed);
        let pk = k256::SecretKey::from_slice(&k)
            .unwrap()
            .public_key()
            .to_encoded_point(true);
        let mut script = vec![0x00, 0x14];
        script.extend(h160(pk.as_bytes()));
        assert_eq!(p2sh_p2wpkh::script_hash(&k).unwrap(), h160(&script));
    }
}

#[test]
fn honest_traces_satisfy_every_constraint() {
    println!("P2SH-P2WPKH trace width: {}", p2sh_p2wpkh::WIDTH);
    for seed in [0, 1] {
        let k = key(seed);
        let v = violations(
            &generate_trace(&k).unwrap(),
            &p2sh_p2wpkh::script_hash(&k).unwrap(),
        );
        assert!(v.is_empty(), "{:?}", &v[..v.len().min(10)]);
    }
}

/// The link alone binds the two HASH160s. Put a different 20-byte value in
/// the link and the redeem script, with the outer hash consistent for it,
/// and the trace fails only where the link meets the key's own hash: the
/// inner RIPEMD-160 output check on row 80.
#[test]
fn the_link_binds_the_key_hash_to_the_script() {
    let k = key(7);
    let mut other = claim::key_hash(&k).unwrap();
    other[11] ^= 0x01;
    let (trace, script_hash) = p2sh_p2wpkh::trace_with_key_hash(&k, other).unwrap();
    let v = violations(&trace, &script_hash);
    assert!(!v.is_empty(), "a substituted key hash was accepted");
    assert!(v.iter().all(|f| f.row == 80), "{v:?}");
}

#[test]
fn tampering_violates_constraints() {
    use p2sh_p2wpkh::cols::{LINK, SCRIPT};
    let k = key(8);
    let hash = p2sh_p2wpkh::script_hash(&k).unwrap();
    let honest = generate_trace(&k).unwrap();
    let w = p2sh_p2wpkh::WIDTH;
    let get = |row: usize, col: usize| honest.values[row * w + col].as_canonical_u64();
    let edit = |cells: &[(usize, usize, u64)]| {
        let mut t = honest.clone();
        for &(row, col, v) in cells {
            t.values[row * w + col] = Val::from_u64(v);
        }
        t
    };
    let sha_w0 = SCRIPT + bqpcoin::stark::hash160::cols::SHA + bqpcoin::stark::sha256::cols::W;
    let cases = [
        // One row's copy of the link differs from its neighbours'.
        (
            "a link digit on one row",
            edit(&[(30, LINK + 5, (get(30, LINK + 5) + 1) % 16)]),
        ),
        // The script's first word must be 0x00 0x14 ‖ key-hash bytes 0-1.
        // (This also breaks SHA-256's own decompositions; the isolated test
        // of the row-0 binding is `the_link_binds_the_script_message`.)
        (
            "the script's version bytes",
            edit(&[(0, sha_w0, get(0, sha_w0) ^ (1 << 16))]),
        ),
    ];
    for (what, trace) in cases {
        assert!(!violations(&trace, &hash).is_empty(), "undetected: {what}");
    }
    let mut wrong = hash;
    wrong[0] ^= 1;
    assert!(
        !violations(&honest, &wrong).is_empty(),
        "a different script hash"
    );
    // The key hash itself is not the script hash.
    let key_hash = claim::key_hash(&k).unwrap();
    assert!(!violations(&honest, &key_hash).is_empty());
}

/// The other end of the link. Keep the key-hash claim and the link
/// honest, and replace only the script columns, on every row, with a fully
/// consistent HASH160 of a *different* redeem script. Check against that
/// script's hash. Only the row-0 binding (link bytes = outer message) can
/// fail.
#[test]
fn the_link_binds_the_script_message() {
    use p2sh_p2wpkh::cols::SCRIPT;
    let k = key(10);
    let mut trace = generate_trace(&k).unwrap();
    let mut other = claim::key_hash(&k).unwrap();
    other[2] ^= 0x40;
    let (substitute, substitute_hash) = p2sh_p2wpkh::trace_with_key_hash(&k, other).unwrap();
    let w = p2sh_p2wpkh::WIDTH;
    for row in 0..TRACE_HEIGHT {
        let r = row * w;
        trace.values[r + SCRIPT..r + w].copy_from_slice(&substitute.values[r + SCRIPT..r + w]);
    }
    let v = violations(&trace, &substitute_hash);
    assert!(!v.is_empty(), "a substituted redeem script was accepted");
    assert!(v.iter().all(|f| f.row == 0), "{v:?}");
}

/// The digit range check on its own. On every row, the two digits of one
/// link byte become d₀' = d₀ + 16 and d₁' = d₁ − 1 (field arithmetic). The
/// byte's value d₀ + 16·d₁ is unchanged, so both hash links and the
/// row-to-row constancy still hold. Only the range checks can reject it:
/// d₀ + 16 on every row, plus d₁ − 1 where d₁ was 0 (otherwise it is still
/// a digit).
#[test]
fn link_digits_must_be_digits() {
    use p2sh_p2wpkh::cols::LINK;
    let k = key(11);
    let hash = p2sh_p2wpkh::script_hash(&k).unwrap();
    let mut trace = generate_trace(&k).unwrap();
    let w = p2sh_p2wpkh::WIDTH;
    let at = LINK + 2 * 7; // byte 7: its low and high digits
    let d1_was_zero = trace.values[at + 1] == Val::ZERO;
    for row in 0..TRACE_HEIGHT {
        trace.values[row * w + at] += Val::from_u64(16);
        trace.values[row * w + at + 1] -= Val::ONE;
    }
    let failures = check_all_constraints(
        &ScriptHashAir,
        &trace,
        &ripemd160::digest_words(&hash),
        None,
    )
    .failures;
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

#[test]
fn proves_and_verifies_and_is_bound_to_its_statement() {
    let (k, hash, bytes) = shared_proof();
    let mut proof = StarkProof::from_bytes(bytes).unwrap();
    p2sh_p2wpkh::verify(hash, CONTEXT, &proof).unwrap();
    // Neither the private key, the public key nor the key hash appears.
    assert!(!bytes.windows(32).any(|w| w == k));
    let pk = secp256k1::public_key(k).unwrap();
    assert!(!bytes.windows(33).any(|w| w == pk));
    let key_hash = claim::key_hash(k).unwrap();
    assert!(!bytes.windows(20).any(|w| w == key_hash));
    // Bindings.
    let mut wrong = *hash;
    wrong[5] ^= 1;
    assert!(
        p2sh_p2wpkh::verify(&wrong, CONTEXT, &proof).is_err(),
        "hash"
    );
    assert!(
        p2sh_p2wpkh::verify(hash, b"another", &proof).is_err(),
        "context"
    );
    assert!(
        p2sh_p2wpkh::verify_with(&PROVEN_128, hash, CONTEXT, &proof).is_err(),
        "profile"
    );
    // The key-hash claim is a different statement, in both directions.
    let kh_proof = claim::prove(k, CONTEXT).unwrap();
    assert!(p2sh_p2wpkh::verify(hash, CONTEXT, &kh_proof).is_err());
    assert!(claim::verify(&key_hash, CONTEXT, &proof).is_err());
    proof.0.degree_bits += 1;
    let err = p2sh_p2wpkh::verify(hash, CONTEXT, &proof).unwrap_err();
    assert!(format!("{err}").contains("proof height"), "{err}");
}

fn estimate(profile: &bqpcoin::stark::config::FriProfile, degree_bits: usize) -> (usize, usize) {
    let fri = profile.parameters(());
    let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fri.security_regime(),
        &ScriptHashAir,
        AirLayout::from_air::<Val>(&ScriptHashAir),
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
    let hash = p2sh_p2wpkh::script_hash(&k).unwrap();
    for profile in [CONJECTURED_128, PROVEN_128] {
        let t = std::time::Instant::now();
        let proof = p2sh_p2wpkh::prove_with(&profile, &k, CONTEXT).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        p2sh_p2wpkh::verify_with(&profile, &hash, CONTEXT, &proof).unwrap();
        let verify = t.elapsed();
        let (conjectured, proven) = estimate(&profile, proof.0.degree_bits);
        println!(
            "P2SH-P2WPKH, {}: Plonky3 estimator: conjectured {conjectured} bits, proven {proven} \
             bits; {} bytes; prove {prove:?}, verify {verify:?}",
            profile.name,
            proof.to_bytes().len()
        );
        assert!(conjectured >= TARGET_SECURITY_BITS);
        if profile == PROVEN_128 {
            assert!(proven >= TARGET_SECURITY_BITS);
        }
    }
}
