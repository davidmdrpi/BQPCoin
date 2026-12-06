//! Claim transactions in consensus: the snapshot tree, the claim format,
//! validation (front-running, double claims, malformed claims), the
//! claimed set across reorgs and restarts, and all four output kinds end to
//! end.

use std::sync::OnceLock;

use bqpcoin::block::merkle_root;
use bqpcoin::claims::build_claim_tx;
use bqpcoin::mempool::{Mempool, MempoolError};
use bqpcoin::snapshot::{
    OutputKind, SnapshotEntry, SnapshotOutput, build_snapshot, snapshot_proof, snapshot_root,
};
use bqpcoin::stark::{claim, p2pkh_uncompressed, p2sh_p2wpkh, secp256k1};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;

fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("claims test key", &[&[seed]], &mut k);
    k[0] &= 0x7f;
    k
}

fn addr(tag: u8) -> Address {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f).primary_address()
}

/// The test snapshot: one output of each kind (keys 1-4), and one output
/// of a key revealed on chain (key 5), which the builder leaves out.
struct Fixture {
    entries: Vec<SnapshotEntry>,
    root: Hash512,
    /// (key, entry index) for each kind.
    keys: Vec<([u8; 32], usize)>,
}

const VALUE: Amount = 5 * COIN;

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let out = |kind, hash| (SnapshotOutput { kind, hash }, VALUE);
        let revealed = secp256k1::public_key(&key(5)).unwrap();
        let outputs = vec![
            out(OutputKind::P2wpkh, claim::key_hash(&key(1)).unwrap()),
            out(
                OutputKind::P2pkhCompressed,
                claim::key_hash(&key(2)).unwrap(),
            ),
            out(
                OutputKind::P2shP2wpkh,
                p2sh_p2wpkh::script_hash(&key(3)).unwrap(),
            ),
            out(
                OutputKind::P2pkhUncompressed,
                p2pkh_uncompressed::key_hash(&key(4)).unwrap(),
            ),
            out(OutputKind::P2wpkh, claim::key_hash(&key(5)).unwrap()),
        ];
        let entries = build_snapshot(&outputs, &[&revealed]);
        Fixture {
            root: snapshot_root(&entries),
            keys: (1..=4).map(|s| (key(s), (s - 1) as usize)).collect(),
            entries,
        }
    })
}

fn params() -> Params {
    let mut p = Params::regtest();
    p.snapshot_root = Some(fixture().root);
    p
}

/// A claim of entry `i` paying `pay` to address 9 (fee: the rest).
fn claim_tx(i: usize, pay: Amount) -> Transaction {
    let f = fixture();
    let (k, idx) = f.keys[i];
    build_claim_tx(
        &params().chain_id(),
        f.entries[idx],
        snapshot_proof(&f.entries, idx),
        &k,
        vec![TxOut {
            value: pay,
            address: addr(9),
        }],
        0,
    )
    .unwrap()
}

/// Claim transactions for each of the four entries, proven once.
fn claims() -> &'static Vec<Transaction> {
    static C: OnceLock<Vec<Transaction>> = OnceLock::new();
    C.get_or_init(|| (0..4).map(|i| claim_tx(i, VALUE - 1000)).collect())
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
        .map(|t| t.claim.as_ref().map_or(0, |c| c.entry.value) - t.total_output().unwrap())
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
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
fn the_snapshot_leaves_out_exposed_outputs() {
    let f = fixture();
    assert_eq!(
        f.entries.len(),
        4,
        "key 5 was revealed, so its output is out"
    );
    let exposed_hash = claim::key_hash(&key(5)).unwrap();
    assert!(f.entries.iter().all(|e| e.hash != exposed_hash));
    for (i, e) in f.entries.iter().enumerate() {
        assert_eq!(e.index, i as u64);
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
    let nullifier = tx.claim.as_ref().unwrap().entry.leaf();
    assert_eq!(
        chain.check_transaction(&tx),
        Ok(1000),
        "fee = value - outputs"
    );
    pool.add(tx.clone(), &mut chain).unwrap();
    // A second claim of the same entry conflicts in the pool.
    let again = claim_tx(0, VALUE - 2000);
    assert_eq!(
        pool.add(again.clone(), &mut chain),
        Err(MempoolError::ConflictingClaim)
    );
    let b = mine_pool(&mut chain, &pool);
    assert!(b.txs.contains(&tx));
    assert!(chain.is_claimed(&nullifier));
    // The coinbase collected the claim's fee.
    let coinbase_value = b.txs[0].total_output().unwrap();
    assert_eq!(coinbase_value, chain.params().subsidy(1) + 1000);
    // The claimed coins are spendable outputs.
    let out = OutPoint {
        txid: tx.txid(),
        index: 0,
    };
    assert_eq!(chain.utxo(&out).unwrap().output.value, VALUE - 1000);
    pool.sync_with_chain(&chain);
    assert!(pool.is_empty());
    // Claiming again, in the pool or in a block, fails.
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
    let b = claim_tx(0, VALUE - 5000);
    let blk = block_on(&chain, chain.tip(), vec![a, b], 0);
    assert_eq!(
        chain.submit_block(blk, None),
        Err(ChainError::DuplicateClaim)
    );
}

/// The proof is bound to the txid, so a relay or miner can't take a claim
/// from the mempool and redirect its outputs or raise its fee.
#[test]
fn a_claim_cannot_be_front_run() {
    let mut chain = Chain::new(params());
    let honest = &claims()[0];
    let redirected = {
        let mut t = honest.clone();
        t.outputs[0].address = addr(66);
        t
    };
    let bigger_fee = {
        let mut t = honest.clone();
        t.outputs[0].value -= 100_000;
        t
    };
    let extra_output = {
        let mut t = honest.clone();
        t.outputs.push(TxOut {
            value: 1,
            address: addr(66),
        });
        t.outputs[0].value -= 1;
        t
    };
    for (what, t) in [
        ("redirected output", redirected),
        ("raised fee", bigger_fee),
        ("added output", extra_output),
    ] {
        assert!(
            matches!(
                chain.check_transaction(&t),
                Err(ChainError::BadClaimProof { .. })
            ),
            "{what}"
        );
    }
    // Nor replayed on another network.
    let mut other = params();
    other.network = "bqpcoin-other";
    let mut other_chain = Chain::new(other);
    assert!(matches!(
        other_chain.check_transaction(honest),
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
    // The entry's value or kind changed: not a leaf of the snapshot.
    let inflated = with(&|t| t.claim.as_mut().unwrap().entry.value += 1);
    let other_kind = with(&|t| t.claim.as_mut().unwrap().entry.kind = OutputKind::P2shP2wpkh);
    let bad_path = with(&|t| t.claim.as_mut().unwrap().path[0].0 ^= true);
    for t in [inflated, other_kind, bad_path] {
        assert_eq!(
            chain.check_transaction(&t),
            Err(ChainError::BadSnapshotProof)
        );
    }
    // A different entry's proof (key 2) under this entry.
    let swapped = with(&|t| {
        t.claim.as_mut().unwrap().proof = claims()[1].claim.as_ref().unwrap().proof.clone()
    });
    assert!(matches!(
        chain.check_transaction(&swapped),
        Err(ChainError::BadClaimProof { .. })
    ));
    // Garbage proof bytes.
    let garbage = with(&|t| t.claim.as_mut().unwrap().proof = vec![1, 2, 3]);
    assert!(matches!(
        chain.check_transaction(&garbage),
        Err(ChainError::BadClaimProof { .. })
    ));
    // Overpaying.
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
            witness: Witness {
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
    // Version 2 without a claim or inputs is coinbase-shaped, and refused
    // outside a block's first position.
    let no_claim = with(&|t| t.claim = None);
    assert_eq!(
        chain.check_transaction(&no_claim),
        Err(ChainError::MultipleCoinbase)
    );
    // Over the size ceiling.
    let mut small = params();
    small.max_claim_proof_bytes = 1000;
    assert_eq!(
        Chain::new(small).check_transaction(honest),
        Err(ChainError::ClaimProofTooLarge)
    );
    // A network with no snapshot.
    assert_eq!(
        Chain::new(Params::regtest()).check_transaction(honest),
        Err(ChainError::ClaimsDisabled)
    );
}

#[test]
fn a_reorg_unclaims_and_the_claim_can_be_mined_again() {
    let mut chain = Chain::new(params());
    let tx = claims()[0].clone();
    let nullifier = tx.claim.as_ref().unwrap().entry.leaf();
    let fork = chain.tip();
    let b1 = block_on(&chain, fork, vec![tx.clone()], 0);
    chain.submit_block(b1, None).unwrap();
    assert!(chain.is_claimed(&nullifier));
    // A heavier branch without the claim.
    let c1 = block_on(&chain, fork, vec![], 1);
    chain.submit_block(c1.clone(), None).unwrap();
    let c2 = block_on(&chain, c1.hash(), vec![], 1);
    let r = chain.submit_block(c2, None).unwrap();
    assert!(
        matches!(r, Accepted::NewTip { reorg_depth: 1, .. }),
        "{r:?}"
    );
    assert!(!chain.is_claimed(&nullifier), "the reorg un-claimed it");
    let out = OutPoint {
        txid: tx.txid(),
        index: 0,
    };
    assert!(chain.utxo(&out).is_none());
    // The claim is valid again, and can be mined on the new branch.
    assert_eq!(chain.check_transaction(&tx), Ok(1000));
    let b = block_on(&chain, chain.tip(), vec![tx], 0);
    chain.submit_block(b, None).unwrap();
    assert!(chain.is_claimed(&nullifier));
}

#[test]
fn the_claimed_set_survives_a_restart() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-claims-{}", u64::from_le_bytes(rnd)));
    let path = dir.join("chain.redb");
    let tx = claims()[0].clone();
    let nullifier = tx.claim.as_ref().unwrap().entry.leaf();
    {
        let mut chain = Chain::open(params(), &path).unwrap();
        let b = block_on(&chain, chain.tip(), vec![tx.clone()], 0);
        chain.submit_block(b, None).unwrap();
        assert!(chain.is_claimed(&nullifier));
    }
    let mut chain = Chain::open(params(), &path).unwrap();
    assert!(chain.is_claimed(&nullifier));
    assert_eq!(
        chain.check_transaction(&claim_tx(0, VALUE - 3000)),
        Err(ChainError::AlreadyClaimed)
    );
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every kind is claimable: compressed-key P2PKH, P2WPKH, P2SH-P2WPKH and
/// uncompressed-key P2PKH, in one block.
#[test]
fn all_four_kinds_are_claimed_in_one_block() {
    let mut chain = Chain::new(params());
    let txs = claims().clone();
    let kinds: Vec<OutputKind> = txs
        .iter()
        .map(|t| t.claim.as_ref().unwrap().entry.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            OutputKind::P2wpkh,
            OutputKind::P2pkhCompressed,
            OutputKind::P2shP2wpkh,
            OutputKind::P2pkhUncompressed
        ]
    );
    let b = block_on(&chain, chain.tip(), txs.clone(), 0);
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    for t in &txs {
        assert!(chain.is_claimed(&t.claim.as_ref().unwrap().entry.leaf()));
    }
}
