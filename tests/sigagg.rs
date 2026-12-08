//! Signature aggregation, feasibility prototype (docs/ARCHITECTURE.md §3):
//! the reference SLH-DSA verifier and its hash transcript, and the WOTS+
//! chain AIR.

use std::sync::OnceLock;

use bqpcoin::crypto::{KeyPair, SigScheme, TX_SIG_CONTEXT};
use bqpcoin::sigagg::slh::{self, Params, Role};

const MSG: &[u8] = b"a 64-byte sighash stands in here: the length doesn't matter much..";

/// A key, message and signature for each parameter set (signing 256s is
/// slow, so once).
/// A parameter set, a public key and a signature on [`MSG`].
type Signed = (SigScheme, Vec<u8>, Vec<u8>);

fn signed() -> &'static Vec<Signed> {
    static S: OnceLock<Vec<Signed>> = OnceLock::new();
    S.get_or_init(|| {
        SigScheme::ALL
            .into_iter()
            .map(|scheme| {
                let kp = KeyPair::from_seed(scheme, b"sigagg test key");
                (scheme, kp.public_key().bytes.clone(), kp.sign(MSG))
            })
            .collect()
    })
}

#[test]
fn the_reference_verifier_agrees_with_the_crate() {
    for (scheme, pk, sig) in signed() {
        let p = Params::of(*scheme);
        assert_eq!(sig.len(), p.signature_len(), "{}", scheme.name());
        assert_eq!(pk.len(), 2 * p.n);
        let t = slh::verify(*scheme, pk, TX_SIG_CONTEXT, MSG, sig).unwrap();
        assert!(t.valid, "{}: a valid signature was rejected", scheme.name());
        let crate_pk = bqpcoin::crypto::PublicKey {
            scheme: *scheme,
            bytes: pk.clone(),
        };
        assert!(crate_pk.verify(MSG, sig));
        // Tampering anywhere (randomness, FORS, each hypertree layer), and
        // another message or context, is rejected by both.
        let n = p.n;
        let fors_end = n + p.k * (1 + p.a) * n;
        for at in [0, n + 3, fors_end - 1, fors_end + 5, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 0x10;
            assert!(
                !slh::verify(*scheme, pk, TX_SIG_CONTEXT, MSG, &bad)
                    .unwrap()
                    .valid
            );
            assert!(!crate_pk.verify(MSG, &bad), "{} byte {at}", scheme.name());
        }
        assert!(
            !slh::verify(*scheme, pk, TX_SIG_CONTEXT, b"another", sig)
                .unwrap()
                .valid
        );
        assert!(
            !slh::verify(*scheme, pk, b"another context", MSG, sig)
                .unwrap()
                .valid
        );
        // Wrong lengths are refused outright.
        assert!(slh::verify(*scheme, pk, TX_SIG_CONTEXT, MSG, &sig[1..]).is_none());
        assert!(slh::verify(*scheme, &pk[1..], TX_SIG_CONTEXT, MSG, sig).is_none());
    }
}

/// The exact work of one verification: hash calls and Keccak-f
/// permutations by role. The structure is fixed by the parameters, except
/// the WOTS+ chain steps, which depend on the message digits.
#[test]
fn a_verification_costs_a_few_thousand_permutations() {
    for (scheme, pk, sig) in signed() {
        let p = Params::of(*scheme);
        let t = slh::verify(*scheme, pk, TX_SIG_CONTEXT, MSG, sig).unwrap();
        let calls = |r: Role| t.calls.iter().filter(|c| c.role == r).count();
        // Fixed by the parameters.
        assert_eq!(calls(Role::MessageDigest), 1);
        assert_eq!(calls(Role::ForsLeaf), p.k);
        assert_eq!(calls(Role::ForsNode), p.k * p.a);
        assert_eq!(calls(Role::ForsPk), 1);
        assert_eq!(calls(Role::WotsPk), p.d);
        assert_eq!(calls(Role::XmssNode), p.d * p.hp);
        // Chain steps: at most len·(w − 1) per layer. Every F and H call
        // is a single permutation; only the compressions (T_len, T_k) and
        // the message digest (whose input includes the message) absorb
        // more than one block.
        let chain = calls(Role::WotsChain);
        assert!(chain <= p.d * p.wots_len() * 15);
        for c in &t.calls {
            if !matches!(c.role, Role::WotsPk | Role::ForsPk | Role::MessageDigest) {
                assert_eq!(c.permutations(), 1, "{:?}", c.role);
            }
        }
        let total = t.permutations();
        println!(
            "{}: {total} permutations: chains {} ({:.0}%), WOTS+ pk {}, XMSS {}, FORS {} + {} + {}, digest {}",
            scheme.name(),
            t.permutations_for(Role::WotsChain),
            100.0 * t.permutations_for(Role::WotsChain) as f64 / total as f64,
            t.permutations_for(Role::WotsPk),
            t.permutations_for(Role::XmssNode),
            t.permutations_for(Role::ForsLeaf),
            t.permutations_for(Role::ForsNode),
            t.permutations_for(Role::ForsPk),
            t.permutations_for(Role::MessageDigest),
        );
        assert!((1_000..10_000).contains(&total), "{total}");
    }
}

// ---------------------------------------------------------------------------
// WOTS+ chains on the Keccak-f AIR
// ---------------------------------------------------------------------------

use bqpcoin::sigagg::config::{AGG_R2, AGG_R4};
use bqpcoin::sigagg::wots_chain::{
    Chain, WotsChainAir, chains_of, input_limb_col, output_bytes, trace_of,
};
use p3_air::check_all_constraints;
use p3_field::PrimeField64;

const KECCAK_ROWS: usize = 24;

/// The 128s signature's PK.seed and its WOTS+ chains.
fn chains_128s() -> (Vec<u8>, Vec<Chain>, usize) {
    let (scheme, pk, sig) = &signed()[1];
    assert_eq!(*scheme, SigScheme::SlhDsaShake128s);
    let t = slh::verify(*scheme, pk, TX_SIG_CONTEXT, MSG, sig).unwrap();
    let chains = chains_of(&t, 16);
    (
        pk[..16].to_vec(),
        chains,
        t.permutations_for(Role::WotsChain),
    )
}

fn violations(
    air: &WotsChainAir,
    trace: &p3_matrix::dense::RowMajorMatrix<bqpcoin::stark::config::Val>,
) -> Vec<usize> {
    check_all_constraints(air, trace, &[], None)
        .failures
        .iter()
        .map(|f| f.row)
        .collect()
}

/// The trace holds each permutation's input limbs where the AIR reads
/// them, capacity included (whose columns this crate derives itself).
#[test]
fn input_limbs_are_where_the_air_reads_them() {
    let lanes: [u64; 25] = std::array::from_fn(|i| {
        0x0101_0101_0101_0101u64.wrapping_mul(i as u64 + 1) ^ (i as u64) << 48
    });
    let trace = trace_of(vec![lanes]);
    let w = p3_keccak_air::NUM_KECCAK_COLS;
    for row in 0..KECCAK_ROWS {
        for i in 0..100 {
            let want = (lanes[i / 4] >> (16 * (i % 4))) & 0xffff;
            assert_eq!(
                trace.values[row * w + input_limb_col(i)].as_canonical_u64(),
                want,
                "limb {i}"
            );
        }
    }
}

/// The chains of a real verification: grouped correctly, and the trace's
/// outputs are SHAKE256's (the transcript's).
#[test]
fn honest_chains_satisfy_every_constraint() {
    let (seed, chains, steps) = chains_128s();
    assert_eq!(chains.iter().map(|c| c.steps).sum::<usize>(), steps);
    // 35 chains per layer, minus those whose digit is already 15.
    assert!(chains.len() <= 7 * 35);
    let some: Vec<Chain> = chains.into_iter().take(12).collect();
    let air = WotsChainAir::new(16, &seed, some.clone());
    let trace = air.generate_trace().unwrap();
    let mut perm = 0;
    for c in &some {
        perm += c.steps;
        assert_eq!(output_bytes(&trace, perm - 1, 16), c.x_end);
    }
    let v = violations(&air, &trace);
    assert!(v.is_empty(), "{v:?}");
}

/// Each of the AIR's own constraints, isolated: the inputs are edited and
/// the trace rebuilt, so the Keccak AIR still holds everywhere.
#[test]
fn each_link_is_enforced() {
    let (seed, chains, _) = chains_128s();
    // A chain of at least three steps, then another.
    let first = chains.iter().position(|c| c.steps >= 3).unwrap();
    let pair = vec![chains[first].clone(), chains[first + 1].clone()];
    let air = WotsChainAir::new(16, &seed, pair.clone());
    let honest = air.step_inputs();
    let edit = |perm: usize, lane: usize, f: &dyn Fn(u64) -> u64| {
        let mut inputs = honest.clone();
        inputs[perm][lane] = f(inputs[perm][lane]);
        violations(&air, &trace_of(inputs))
    };
    let rows = |perm: usize| perm * KECCAK_ROWS..(perm + 1) * KECCAK_ROWS;
    // Lanes: seed 0-1, address 2-5 (hash address in lane 5's top byte),
    // value 6-7, padding 8 (0x1F) to 16 (0x80), capacity 17-24.
    let v = edit(0, 6, &|x| x ^ 1);
    assert!(v.contains(&0), "the start value: {v:?}");
    let v = edit(1, 7, &|x| x ^ 1);
    assert!(v.contains(&(KECCAK_ROWS - 1)), "the link value: {v:?}");
    let v = edit(1, 5, &|x| x.wrapping_sub(1 << 56));
    assert!(
        v.iter()
            .all(|r| *r == KECCAK_ROWS - 1 || rows(1).contains(r) || *r == 2 * KECCAK_ROWS - 1),
        "{v:?}"
    );
    assert!(v.contains(&(KECCAK_ROWS - 1)), "the hash address: {v:?}");
    let v = edit(1, 3, &|x| x ^ 1);
    assert!(
        v.contains(&(KECCAK_ROWS - 1)),
        "the rest of the address: {v:?}"
    );
    // The fixed limbs hold on every row of a permutation, so they fail on
    // its first row too, where nothing else is checked (a changed output
    // would also fail at its last row, through a link or an end).
    for (lane, what) in [
        (0, "the seed"),
        (8, "the 0x1F pad"),
        (16, "the 0x80 pad"),
        (20, "the capacity"),
    ] {
        let v = edit(2, lane, &|x| x ^ 1);
        assert!(v.contains(&(2 * KECCAK_ROWS)), "{what}: {v:?}");
    }
    // The start address: public, checked on a chain's first row.
    let v = edit(0, 3, &|x| x ^ 1);
    assert!(v.contains(&0), "the start address: {v:?}"); // A claimed end that isn't the chain's: no honest trace, and the
    // computed one fails at that chain's last row only.
    let mut wrong = pair.clone();
    wrong[1].x_end[0] ^= 1;
    let lying = WotsChainAir::new(16, &seed, wrong);
    assert!(lying.generate_trace().is_none());
    let v = violations(&lying, &trace_of(honest.clone()));
    let last = (pair[0].steps + pair[1].steps) * KECCAK_ROWS - 1;
    assert!(!v.is_empty() && v.iter().all(|r| *r == last), "{v:?}");
}

#[test]
fn chains_prove_and_verify() {
    let (seed, chains, _) = chains_128s();
    let some: Vec<Chain> = chains.into_iter().take(8).collect();
    let air = WotsChainAir::new(16, &seed, some.clone());
    let proof = air.prove(&AGG_R4).unwrap();
    assert!(air.verify(&AGG_R4, &proof));
    // Bound to the chains and the profile.
    let mut other = some.clone();
    other[3].x_end[5] ^= 0x40;
    assert!(!WotsChainAir::new(16, &seed, other).verify(&AGG_R4, &proof));
    let mut other_seed = seed.clone();
    other_seed[0] ^= 1;
    assert!(!WotsChainAir::new(16, &other_seed, some).verify(&AGG_R4, &proof));
    assert!(!air.verify(&AGG_R2, &proof));
}

/// The cost of one 128s signature's chains (1,800 permutations, 2^16
/// rows) under each profile. Slow: run with
/// `cargo test --release --test sigagg -- --ignored --nocapture`.
#[test]
#[ignore]
fn bench_one_signatures_chains() {
    let (seed, chains, steps) = chains_128s();
    // Proof size against batch size (rate 1/4): it barely grows.
    for take in [chains.len() / 16, chains.len() / 4] {
        let air = WotsChainAir::new(16, &seed, chains[..take].to_vec());
        let t = std::time::Instant::now();
        let proof = air.prove(&AGG_R4).unwrap();
        println!(
            "{}: {} chain steps ({} rows): prove {:.1} s, {} bytes",
            AGG_R4.name,
            air.permutations(),
            air.height(),
            t.elapsed().as_secs_f64(),
            postcard::to_allocvec(&proof).unwrap().len()
        );
    }
    let air = WotsChainAir::new(16, &seed, chains);
    // Rate 1/16 needs a ~22 GB extension at 2^16 rows: not run here.
    for profile in [AGG_R2, AGG_R4] {
        let t = std::time::Instant::now();
        let proof = air.prove(&profile).unwrap();
        let prove = t.elapsed();
        let t = std::time::Instant::now();
        assert!(air.verify(&profile, &proof));
        let verify = t.elapsed();
        let size = postcard::to_allocvec(&proof).unwrap().len();
        println!(
            "{}: {steps} chain steps ({} rows): prove {:.1} s ({:.0} permutations/s), verify {:.0} ms, {size} bytes",
            profile.name,
            air.height(),
            prove.as_secs_f64(),
            steps as f64 / prove.as_secs_f64(),
            verify.as_secs_f64() * 1e3,
        );
    }
}
