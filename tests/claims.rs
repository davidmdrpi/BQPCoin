//! Claim transactions in consensus: a snapshot built from raw scripts (no
//! key-encoding labels), the claim format, validation (front-running,
//! snapshot binding, double claims, malformed claims, a block of invalid
//! claims), the claimed set across reorgs and restarts, and every claim
//! variant end to end.

use std::sync::OnceLock;

use bqpcoin::block::merkle_root;
use bqpcoin::claims::build_claim_tx;
use bqpcoin::mempool::{Mempool, MempoolError};
use bqpcoin::snapshot::{
    BtcOutPoint, ClaimVariant, OutputKind, SnapshotEntry, SnapshotOutput, build_snapshot,
    snapshot_proof, snapshot_root,
};
use bqpcoin::stark::{claim, p2pkh_uncompressed, p2sh_p2wpkh, secp256k1};
use bqpcoin::tx::{CLAIM_TX_VERSION, Claim, MAX_MONEY};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const VALUE: Amount = 5 * COIN;

fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("claims test key", &[&[seed]], &mut k);
    k[0] &= 0x7f;
    k
}

fn addr(tag: u8) -> Address {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f).primary_address()
}

fn op(b: u8, vout: u32) -> BtcOutPoint {
    BtcOutPoint {
        txid: [b; 32],
        vout,
    }
}

fn p2pkh(h: [u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], &h, &[0x88, 0xac]].concat()
}
fn p2wpkh(h: [u8; 20]) -> Vec<u8> {
    [&[0x00, 0x14][..], &h].concat()
}
fn p2sh(h: [u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], &h, &[0x87]].concat()
}

/// A named claim the fixture supports: (outpoint, key, variant).
#[derive(Clone, Copy)]
struct Case {
    outpoint: BtcOutPoint,
    key: [u8; 32],
    variant: ClaimVariant,
}

/// The snapshot, built from raw `scriptPubKey`s with no key-encoding
/// labels:
/// * P2WPKH, compressed key 1;
/// * P2PKH paying key 2's compressed hash;
/// * P2SH paying key 3's nested-P2WPKH script hash;
/// * P2PKH paying key 4's *uncompressed* hash;
/// * key 6's twin outputs (same script and value, different outpoints);
/// * key 8's output worth `MAX_MONEY`;
/// * key 5's output, whose key was revealed, so the builder leaves it out.
struct Fixture {
    entries: Vec<SnapshotEntry>,
    root: Hash512,
    p2wpkh: Case,
    p2pkh_compressed: Case,
    p2sh: Case,
    p2pkh_uncompressed: Case,
    twin_a: Case,
    twin_b: Case,
    max: Case,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let raw = |b, script: Vec<u8>, value| {
            (
                op(b, 0),
                SnapshotOutput::from_script(&script).unwrap(),
                value,
            )
        };
        let revealed = secp256k1::public_key(&key(5)).unwrap();
        let mut outputs = vec![
            raw(10, p2wpkh(claim::key_hash(&key(1)).unwrap()), VALUE),
            raw(11, p2pkh(claim::key_hash(&key(2)).unwrap()), VALUE),
            raw(12, p2sh(p2sh_p2wpkh::script_hash(&key(3)).unwrap()), VALUE),
            raw(
                13,
                p2pkh(p2pkh_uncompressed::key_hash(&key(4)).unwrap()),
                VALUE,
            ),
            raw(15, p2wpkh(claim::key_hash(&key(5)).unwrap()), VALUE),
            raw(16, p2wpkh(claim::key_hash(&key(6)).unwrap()), VALUE),
            raw(18, p2wpkh(claim::key_hash(&key(8)).unwrap()), MAX_MONEY),
        ];
        // Key 6's twin: the same script and value at another outpoint.
        let mut twin = outputs[5];
        twin.0 = op(16, 1);
        outputs.push(twin);
        let entries = build_snapshot(&outputs, &[&revealed]).unwrap();
        let case = |b, vout, seed, variant| Case {
            outpoint: op(b, vout),
            key: key(seed),
            variant,
        };
        Fixture {
            root: snapshot_root(&entries),
            entries,
            p2wpkh: case(10, 0, 1, ClaimVariant::CompressedKey),
            p2pkh_compressed: case(11, 0, 2, ClaimVariant::CompressedKey),
            p2sh: case(12, 0, 3, ClaimVariant::NestedP2wpkh),
            p2pkh_uncompressed: case(13, 0, 4, ClaimVariant::UncompressedKey),
            twin_a: case(16, 0, 6, ClaimVariant::CompressedKey),
            twin_b: case(16, 1, 6, ClaimVariant::CompressedKey),
            max: case(18, 0, 8, ClaimVariant::CompressedKey),
        }
    })
}

fn params_with(root: Hash512) -> Params {
    let mut p = Params::regtest();
    p.snapshot_root = Some(root);
    p
}

fn params() -> Params {
    params_with(fixture().root)
}

/// A claim of `case` (with an explicit variant) paying `pay` to address 9.
fn claim_as(case: Case, variant: ClaimVariant, pay: Amount) -> Transaction {
    let f = fixture();
    let i = f
        .entries
        .iter()
        .position(|e| e.outpoint == case.outpoint)
        .expect("in the snapshot");
    build_claim_tx(
        &params().chain_id(),
        &f.root,
        f.entries[i],
        variant,
        snapshot_proof(&f.entries, i),
        &case.key,
        vec![TxOut {
            value: pay,
            address: addr(9),
        }],
        0,
    )
    .unwrap()
}

fn claim_tx(case: Case, pay: Amount) -> Transaction {
    claim_as(case, case.variant, pay)
}

/// Claims of each variant, proven once: P2WPKH, compressed P2PKH, P2SH,
/// uncompressed P2PKH.
fn claims() -> &'static Vec<Transaction> {
    static C: OnceLock<Vec<Transaction>> = OnceLock::new();
    C.get_or_init(|| {
        let f = fixture();
        [f.p2wpkh, f.p2pkh_compressed, f.p2sh, f.p2pkh_uncompressed]
            .into_iter()
            .map(|c| claim_tx(c, VALUE - 1000))
            .collect()
    })
}

fn nullifier(tx: &Transaction) -> Hash512 {
    tx.claim.as_ref().unwrap().entry.nullifier()
}

/// Mine the mempool's transactions into a block on the tip.
fn mine_pool(chain: &mut Chain, pool: &Mempool) -> Block {
    let mut b = miner::build_template(chain, pool, addr(7), T0 + 600 * (chain.height() as u64 + 1));
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    let r = chain.submit_block(b.clone(), None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    b
}

/// A block on `prev` with `txs` (fees counted, claims included).
fn block_on(chain: &Chain, prev: Hash512, txs: Vec<Transaction>, tag: u64) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.claim
                .as_ref()
                .map_or(0, |c| c.entry.value)
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: (chain.params().subsidy(height) + fees).min(MAX_MONEY),
            address: addr(7),
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64 + tag,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

// ---------------------------------------------------------------------------
// The snapshot and the format
// ---------------------------------------------------------------------------

#[test]
fn the_snapshot_is_keyed_by_outpoint_and_leaves_out_exposed_outputs() {
    let f = fixture();
    assert_eq!(
        f.entries.len(),
        7,
        "key 5 was revealed, so its output is out"
    );
    assert!(f.entries.iter().all(|e| e.outpoint != op(15, 0)));
    assert!(f.entries.windows(2).all(|w| w[0].outpoint < w[1].outpoint));
    // Both P2PKH entries are plain P2PKH: the snapshot can't know encodings.
    let kinds: Vec<OutputKind> = f.entries.iter().map(|e| e.kind).collect();
    assert_eq!(kinds.iter().filter(|k| **k == OutputKind::P2pkh).count(), 2);
    for (i, e) in f.entries.iter().enumerate() {
        assert!(bqpcoin::snapshot::verify_snapshot_proof(
            e,
            &snapshot_proof(&f.entries, i),
            &f.root
        ));
    }
}

#[test]
fn a_claim_transaction_round_trips_and_its_txid_excludes_the_proof() {
    let tx = &claims()[0];
    let back = Transaction::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(&back, tx);
    let mut no_proof = tx.clone();
    no_proof.claim.as_mut().unwrap().proof.clear();
    no_proof.claim.as_mut().unwrap().path.clear();
    assert_eq!(
        no_proof.txid(),
        tx.txid(),
        "proof and path are witness data"
    );
    assert_ne!(no_proof.wtxid(), tx.wtxid());
    // The variant is part of the txid.
    let mut other_variant = tx.clone();
    other_variant.claim.as_mut().unwrap().variant = ClaimVariant::UncompressedKey;
    assert_ne!(other_variant.txid(), tx.txid());
    assert!(!tx.is_coinbase());
}

// ---------------------------------------------------------------------------
// Claiming
// ---------------------------------------------------------------------------

#[test]
fn a_claim_is_accepted_mined_and_cannot_be_repeated() {
    let mut chain = Chain::new(params());
    let mut pool = Mempool::new();
    let tx = claims()[0].clone();
    assert_eq!(
        chain.check_transaction(&tx),
        Ok(1000),
        "fee = value - outputs"
    );
    pool.add(tx.clone(), &mut chain).unwrap();
    // A second claim of the same entry conflicts in the pool.
    let again = claim_tx(fixture().p2wpkh, VALUE - 2000);
    assert_eq!(
        pool.add(again.clone(), &mut chain),
        Err(MempoolError::ConflictingClaim)
    );
    let b = mine_pool(&mut chain, &pool);
    assert!(b.txs.contains(&tx));
    assert!(chain.is_claimed(&nullifier(&tx)));
    assert_eq!(
        b.txs[0].total_output().unwrap(),
        chain.params().subsidy(1) + 1000,
        "the coinbase collected the claim's fee"
    );
    let out = OutPoint {
        txid: tx.txid(),
        index: 0,
    };
    assert_eq!(chain.utxo(&out).unwrap().output.value, VALUE - 1000);
    pool.sync_with_chain(&chain);
    assert!(pool.is_empty());
    assert_eq!(
        chain.check_transaction(&again),
        Err(ChainError::AlreadyClaimed)
    );
    let blk = block_on(&chain, chain.tip(), vec![again], 0);
    assert_eq!(
        chain.submit_block(blk, None),
        Err(ChainError::AlreadyClaimed)
    );
}

#[test]
fn two_claims_of_one_entry_in_a_block_are_rejected() {
    let mut chain = Chain::new(params());
    let a = claims()[0].clone();
    let b = claim_tx(fixture().p2wpkh, VALUE - 5000);
    let blk = block_on(&chain, chain.tip(), vec![a, b], 0);
    assert_eq!(
        chain.submit_block(blk, None),
        Err(ChainError::DuplicateClaim)
    );
}

/// Two BTC outputs with the same script and value at different outpoints
/// are separate entries, each claimable once.
#[test]
fn twin_outputs_are_claimed_separately() {
    let mut chain = Chain::new(params());
    let f = fixture();
    let a = claim_tx(f.twin_a, VALUE - 1000);
    let b = claim_tx(f.twin_b, VALUE - 1000);
    assert_ne!(nullifier(&a), nullifier(&b));
    let blk = block_on(&chain, chain.tip(), vec![a.clone(), b.clone()], 0);
    chain.submit_block(blk, None).unwrap();
    assert!(chain.is_claimed(&nullifier(&a)) && chain.is_claimed(&nullifier(&b)));
}

/// The proof is bound to the snapshot and the txid, so a relay or miner
/// can't take a claim from the mempool and redirect its outputs, raise its
/// fee, or carry it to another network or another snapshot.
#[test]
fn a_claim_cannot_be_front_run_or_replayed() {
    let mut chain = Chain::new(params());
    let honest = &claims()[0];
    let edit = |f: &dyn Fn(&mut Transaction)| {
        let mut t = honest.clone();
        f(&mut t);
        t
    };
    for (what, t) in [
        (
            "redirected output",
            edit(&|t| t.outputs[0].address = addr(66)),
        ),
        ("raised fee", edit(&|t| t.outputs[0].value -= 100_000)),
        (
            "added output",
            edit(&|t| {
                t.outputs.push(TxOut {
                    value: 1,
                    address: addr(66),
                });
                t.outputs[0].value -= 1;
            }),
        ),
    ] {
        assert!(
            matches!(
                chain.check_transaction(&t),
                Err(ChainError::BadClaimProof { .. })
            ),
            "{what}"
        );
    }
    // Another network name.
    let mut other = params();
    other.network = "bqpcoin-other";
    assert!(matches!(
        Chain::new(other).check_transaction(honest),
        Err(ChainError::BadClaimProof { .. })
    ));
    // Same network name, another snapshot that also contains this entry:
    // the inclusion path is valid there, but the proof's context isn't.
    let f = fixture();
    let entry = honest.claim.as_ref().unwrap().entry;
    let other_entries = vec![
        entry,
        SnapshotEntry {
            outpoint: op(99, 0),
            ..entry
        },
    ];
    let other_root = snapshot_root(&other_entries);
    assert_ne!(other_root, f.root);
    let moved = edit(&|t| t.claim.as_mut().unwrap().path = snapshot_proof(&other_entries, 0));
    assert!(matches!(
        Chain::new(params_with(other_root)).check_transaction(&moved),
        Err(ChainError::BadClaimProof { .. })
    ));
}

#[test]
fn malformed_and_ineligible_claims_are_rejected() {
    let mut chain = Chain::new(params());
    let honest = &claims()[0];
    let with = |f: &dyn Fn(&mut Transaction)| {
        let mut t = honest.clone();
        f(&mut t);
        t
    };
    // The entry's value, kind or path changed: not a leaf of the snapshot.
    let inflated = with(&|t| t.claim.as_mut().unwrap().entry.value += 1);
    let other_kind = with(&|t| t.claim.as_mut().unwrap().entry.kind = OutputKind::P2pkh);
    let bad_path = with(&|t| t.claim.as_mut().unwrap().path[0].0 ^= true);
    for t in [inflated, other_kind, bad_path] {
        assert_eq!(
            chain.check_transaction(&t),
            Err(ChainError::BadSnapshotProof)
        );
    }
    // A variant that can't prove this kind (uncompressed-key P2WPKH).
    let misfit = with(&|t| t.claim.as_mut().unwrap().variant = ClaimVariant::UncompressedKey);
    assert_eq!(
        chain.check_transaction(&misfit),
        Err(ChainError::MalformedClaim)
    );
    // Another entry's proof, and garbage that doesn't even decode.
    let swapped = with(&|t| {
        t.claim.as_mut().unwrap().proof = claims()[1].claim.as_ref().unwrap().proof.clone()
    });
    let garbage = with(&|t| t.claim.as_mut().unwrap().proof = vec![1, 2, 3]);
    for t in [swapped, garbage] {
        assert!(matches!(
            chain.check_transaction(&t),
            Err(ChainError::BadClaimProof { .. })
        ));
    }
    let overpay = with(&|t| t.outputs[0].value = VALUE + 1);
    assert_eq!(
        chain.check_transaction(&overpay),
        Err(ChainError::InsufficientInputs)
    );
    // Version and shape: a claim needs version 2 and no inputs.
    let v1 = with(&|t| t.version = 1);
    let with_input = with(&|t| {
        t.inputs.push(TxIn {
            prev: OutPoint {
                txid: Hash512::ZERO,
                index: 0,
            },
            witness: Witness::Key {
                public_key: KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
                    .public_key()
                    .clone(),
                signature: vec![],
            },
        })
    });
    for t in [v1, with_input] {
        assert_eq!(chain.check_transaction(&t), Err(ChainError::MalformedClaim));
    }
    let no_claim = with(&|t| t.claim = None);
    assert_eq!(
        chain.check_transaction(&no_claim),
        Err(ChainError::MultipleCoinbase)
    );
    let mut small = params();
    small.max_claim_proof_bytes = 1000;
    assert_eq!(
        Chain::new(small).check_transaction(honest),
        Err(ChainError::ClaimProofTooLarge)
    );
    assert_eq!(
        Chain::new(Params::regtest()).check_transaction(honest),
        Err(ChainError::ClaimsDisabled)
    );
}

/// A P2PKH output shows no key encoding, and the claimant picks one. The
/// owner of the uncompressed-key output can't claim it with a
/// compressed-key proof (that proves a different hash).
#[test]
fn a_p2pkh_claim_must_use_the_encoding_the_output_pays() {
    let mut chain = Chain::new(params());
    let wrong = claim_as(
        fixture().p2pkh_uncompressed,
        ClaimVariant::CompressedKey,
        VALUE - 1000,
    );
    assert!(matches!(
        chain.check_transaction(&wrong),
        Err(ChainError::BadClaimProof { .. })
    ));
    assert_eq!(chain.check_transaction(&claims()[3]), Ok(1000));
}

/// A claim of each of `n` synthetic P2WPKH entries, all carrying `proof`.
fn synthetic_claims(n: u32, proof: &[u8]) -> (Hash512, Vec<Transaction>) {
    let entries: Vec<SnapshotEntry> = (0..n)
        .map(|i| SnapshotEntry {
            outpoint: op(0xee, i),
            kind: OutputKind::P2wpkh,
            hash: [i as u8; 20],
            value: COIN,
        })
        .collect();
    let txs = entries
        .iter()
        .enumerate()
        .map(|(i, e)| Transaction {
            version: CLAIM_TX_VERSION,
            inputs: vec![],
            outputs: vec![TxOut {
                value: COIN,
                address: addr(9),
            }],
            lock_time: 0,
            claim: Some(Claim {
                entry: *e,
                variant: ClaimVariant::CompressedKey,
                path: snapshot_proof(&entries, i),
                proof: proof.to_vec(),
            }),
        })
        .collect();
    (snapshot_root(&entries), txs)
}

/// A claim whose proof doesn't decode fails the whole block before any
/// verification work is queued, even the work for valid claims before it,
/// and leaves the chain exactly as it was.
#[test]
fn an_undecodable_claim_proof_fails_before_any_verification() {
    let mut chain = Chain::new(params());
    let (tip, utxos) = (chain.tip(), chain.utxo_count());
    let valid = claims()[0].clone();
    let mut undecodable = claims()[1].clone();
    undecodable.claim.as_mut().unwrap().proof = vec![];
    let blk = block_on(&chain, tip, vec![valid.clone(), undecodable.clone()], 0);
    assert!(matches!(
        chain.submit_block(blk, None),
        Err(ChainError::BadClaimProof { .. })
    ));
    assert_eq!(chain.claim_verification_stats().proofs_verified, 0);
    assert_eq!((chain.tip(), chain.utxo_count()), (tip, utxos));
    assert!(!chain.is_claimed(&nullifier(&valid)) && !chain.is_claimed(&nullifier(&undecodable)));

    // Many of them: rejected quickly, still nothing verified or changed.
    let (root, txs) = synthetic_claims(64, &[]);
    let mut chain = Chain::new(params_with(root));
    let blk = block_on(&chain, chain.tip(), txs.clone(), 0);
    let start = std::time::Instant::now();
    assert!(matches!(
        chain.submit_block(blk, None),
        Err(ChainError::BadClaimProof { .. })
    ));
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(chain.claim_verification_stats().proofs_verified, 0);
    assert_eq!(chain.height(), 0);
    assert!(txs.iter().all(|t| !chain.is_claimed(&nullifier(t))));
}

/// Valid claims connect first (new outputs, claimed entries), then a
/// claim whose proof decodes but doesn't verify fails the block: every
/// change is rolled back, in memory and on disk, and the valid claims can
/// be mined afterwards.
#[test]
fn a_failed_claim_proof_rolls_back_the_claims_before_it() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-rollback-{}", u64::from_le_bytes(rnd)));
    let path = dir.join("chain.redb");
    let valid = claims()[..3].to_vec();
    let mut forged = claims()[3].clone();
    forged.claim.as_mut().unwrap().proof = valid[0].claim.as_ref().unwrap().proof.clone();
    let mut chain = Chain::open(params(), &path).unwrap();
    let (tip, utxos) = (chain.tip(), chain.utxo_count());
    let mut txs = valid.clone();
    txs.push(forged.clone());
    let blk = block_on(&chain, tip, txs, 0);
    let r = chain.submit_block(blk, None);
    assert_eq!(r, Err(ChainError::BadClaimProof { tx: forged.txid() }));
    // The failure came from verification, not from decoding.
    assert!(chain.claim_verification_stats().proofs_verified > 0);
    let unchanged = |chain: &Chain| {
        assert_eq!((chain.tip(), chain.utxo_count()), (tip, utxos));
        for t in valid.iter().chain([&forged]) {
            assert!(!chain.is_claimed(&nullifier(t)));
            let out = OutPoint {
                txid: t.txid(),
                index: 0,
            };
            assert!(chain.utxo(&out).is_none());
        }
    };
    unchanged(&chain);
    drop(chain);
    let mut chain = Chain::open(params(), &path).unwrap();
    unchanged(&chain);
    let blk = block_on(&chain, tip, valid.clone(), 1);
    chain.submit_block(blk, None).unwrap();
    assert!(valid.iter().all(|t| chain.is_claimed(&nullifier(t))));
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block of many claims whose proofs decode but don't verify (a real
/// proof, for another statement) is checked by at most one worker per
/// core, never one thread per claim.
#[test]
fn claim_verification_uses_a_bounded_set_of_workers() {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let n = (2 * cores).max(64) as u32;
    let proof = &claims()[0].claim.as_ref().unwrap().proof;
    let (root, txs) = synthetic_claims(n, proof);
    // Room for that many ~1.3 MB proofs in one block.
    let mut p = params_with(root);
    p.max_block_bytes = n as usize * 2 * 1024 * 1024;
    let mut chain = Chain::new(p);
    let blk = block_on(&chain, chain.tip(), txs, 0);
    let r = chain.submit_block(blk, None);
    assert!(matches!(r, Err(ChainError::BadClaimProof { .. })), "{r:?}");
    let stats = chain.claim_verification_stats();
    assert!(
        (1..=cores).contains(&stats.max_workers),
        "{} workers for {n} claims on {cores} cores",
        stats.max_workers
    );
    // Each worker stops at its first failure.
    assert_eq!(stats.proofs_verified, stats.max_workers as u64);
    assert_eq!(chain.height(), 0);
}

/// A claim worth `MAX_MONEY` paying one base unit gives a fee that, with
/// the subsidy, would exceed the transaction value limit. The miner caps
/// its reward, and the template is a valid block.
#[test]
fn a_maximal_claim_still_gives_a_valid_template() {
    let mut chain = Chain::new(params());
    let mut pool = Mempool::new();
    let tx = claim_tx(fixture().max, 1);
    pool.add(tx.clone(), &mut chain).unwrap();
    let b = mine_pool(&mut chain, &pool);
    assert!(b.txs.contains(&tx));
    assert_eq!(b.txs[0].total_output().unwrap(), MAX_MONEY);
}

#[test]
fn a_reorg_unclaims_and_the_claim_can_be_mined_again() {
    let mut chain = Chain::new(params());
    let tx = claims()[0].clone();
    let fork = chain.tip();
    let b1 = block_on(&chain, fork, vec![tx.clone()], 0);
    chain.submit_block(b1, None).unwrap();
    assert!(chain.is_claimed(&nullifier(&tx)));
    let c1 = block_on(&chain, fork, vec![], 1);
    chain.submit_block(c1.clone(), None).unwrap();
    let c2 = block_on(&chain, c1.hash(), vec![], 1);
    let r = chain.submit_block(c2, None).unwrap();
    assert!(
        matches!(r, Accepted::NewTip { reorg_depth: 1, .. }),
        "{r:?}"
    );
    assert!(
        !chain.is_claimed(&nullifier(&tx)),
        "the reorg un-claimed it"
    );
    let out = OutPoint {
        txid: tx.txid(),
        index: 0,
    };
    assert!(chain.utxo(&out).is_none());
    assert_eq!(chain.check_transaction(&tx), Ok(1000));
    let b = block_on(&chain, chain.tip(), vec![tx.clone()], 0);
    chain.submit_block(b, None).unwrap();
    assert!(chain.is_claimed(&nullifier(&tx)));
}

#[test]
fn the_claimed_set_survives_a_restart() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-claims-{}", u64::from_le_bytes(rnd)));
    let path = dir.join("chain.redb");
    let tx = claims()[0].clone();
    {
        let mut chain = Chain::open(params(), &path).unwrap();
        let b = block_on(&chain, chain.tip(), vec![tx.clone()], 0);
        chain.submit_block(b, None).unwrap();
        assert!(chain.is_claimed(&nullifier(&tx)));
    }
    let mut chain = Chain::open(params(), &path).unwrap();
    assert!(chain.is_claimed(&nullifier(&tx)));
    assert_eq!(
        chain.check_transaction(&tx),
        Err(ChainError::AlreadyClaimed)
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every variant is claimable, from outputs given as raw scripts:
/// P2WPKH, compressed-key P2PKH, P2SH-P2WPKH and uncompressed-key P2PKH,
/// in one block.
#[test]
fn every_variant_is_claimed_in_one_block() {
    let mut chain = Chain::new(params());
    let txs = claims().clone();
    let shapes: Vec<(OutputKind, ClaimVariant)> = txs
        .iter()
        .map(|t| {
            let c = t.claim.as_ref().unwrap();
            (c.entry.kind, c.variant)
        })
        .collect();
    assert_eq!(
        shapes,
        [
            (OutputKind::P2wpkh, ClaimVariant::CompressedKey),
            (OutputKind::P2pkh, ClaimVariant::CompressedKey),
            (OutputKind::P2sh, ClaimVariant::NestedP2wpkh),
            (OutputKind::P2pkh, ClaimVariant::UncompressedKey),
        ]
    );
    let b = block_on(&chain, chain.tip(), txs.clone(), 0);
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    for t in &txs {
        assert!(chain.is_claimed(&nullifier(t)));
    }
}

/// Every default-profile claim proof fits the consensus size limit. The
/// candidate `proven-128` profile's proofs don't: at admission they are
/// refused as too large, before any verification. Raising the limit alone
/// isn't enough either, since consensus verifies under the default profile
/// only. Adopting the candidate needs both changes, in one activation.
#[test]
fn proof_sizes_against_the_consensus_limit() {
    use bqpcoin::params::DEFAULT_MAX_CLAIM_PROOF_BYTES as LIMIT;
    use bqpcoin::stark::config::PROVEN_128;
    let f = fixture();
    let mut chain = Chain::new(params());
    let mut raised = params();
    raised.max_claim_proof_bytes = 2 * LIMIT;
    let mut raised = Chain::new(raised);
    for (i, case) in [(0, f.p2wpkh), (2, f.p2sh), (3, f.p2pkh_uncompressed)] {
        let honest = &claims()[i];
        let len = honest.claim.as_ref().unwrap().proof.len();
        assert!(len <= LIMIT, "{:?}: {len} > {LIMIT}", case.variant);
        assert_eq!(raised.check_transaction(honest), Ok(1000));

        let ctx = honest.claim_context(&params().chain_id(), &f.root);
        let ctx = ctx.as_bytes();
        let proof = match case.variant {
            ClaimVariant::CompressedKey => claim::prove_with(&PROVEN_128, &case.key, ctx),
            ClaimVariant::NestedP2wpkh => p2sh_p2wpkh::prove_with(&PROVEN_128, &case.key, ctx),
            ClaimVariant::UncompressedKey => {
                p2pkh_uncompressed::prove_with(&PROVEN_128, &case.key, ctx)
            }
        }
        .unwrap()
        .to_bytes();
        println!(
            "{:?}: default {len} bytes, proven-128 {} bytes",
            case.variant,
            proof.len()
        );
        assert!(
            proof.len() > LIMIT,
            "{:?}: {} bytes",
            case.variant,
            proof.len()
        );
        let mut candidate = honest.clone();
        candidate.claim.as_mut().unwrap().proof = proof;
        assert_eq!(
            chain.check_transaction(&candidate),
            Err(ChainError::ClaimProofTooLarge)
        );
        assert!(matches!(
            raised.check_transaction(&candidate),
            Err(ChainError::BadClaimProof { .. })
        ));
    }
}

/// The claim cache is only an optimisation: a proof verified in the mempool
/// isn't verified again in its block, and with the cache disabled (or the
/// entry evicted) it is verified again with the same outcome.
#[test]
fn an_uncached_claim_is_verified_again_with_the_same_outcome() {
    let run = |caps: CacheCaps| {
        let mut chain = Chain::new(params());
        chain.set_cache_caps(caps);
        let mut pool = Mempool::new();
        let tx = claims()[0].clone();
        pool.add(tx.clone(), &mut chain).unwrap();
        let in_pool = chain.claim_verification_stats().proofs_verified;
        let b = mine_pool(&mut chain, &pool);
        assert!(chain.is_claimed(&nullifier(&tx)));
        assert!(chain.cache_sizes().1 <= caps.claims);
        (
            b.hash(),
            chain.utxo_digest(),
            in_pool,
            chain.claim_verification_stats().proofs_verified,
        )
    };
    let cached = run(CacheCaps::DEFAULT);
    let uncached = run(CacheCaps {
        claims: 0,
        ..CacheCaps::DEFAULT
    });
    assert_eq!((cached.2, cached.3), (1, 1), "a hit in its block");
    assert_eq!((uncached.2, uncached.3), (1, 2), "verified again");
    assert_eq!(
        (cached.0, cached.1),
        (uncached.0, uncached.1),
        "same block, same UTXO set"
    );
}
