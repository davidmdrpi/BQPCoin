//! The verification caches are bounded and only an optimisation: with a
//! tiny budget, entries are evicted and verified again, and every outcome
//! (tips, reorgs, the UTXO set) matches a chain with the default budget.

use bqpcoin::block::merkle_root;
use bqpcoin::*;

const T0: u64 = 1_764_892_800;

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

/// A block on `prev` with `txs`, deterministic given its arguments.
fn block_on(
    chain: &Chain,
    prev: Hash512,
    txs: Vec<Transaction>,
    reward: Address,
    tag: u64,
) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum::<u64>()
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
            address: reward,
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

fn on_tip(chain: &mut Chain, txs: Vec<Transaction>, reward: Address, tag: u64) -> Block {
    let b = block_on(chain, chain.tip(), txs, reward, tag);
    let r = chain.submit_block(b.clone(), None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    b
}

/// What a run ends with: tip, UTXO digest, and signature verifications.
type Outcome = (Hash512, Hash512, u64);

/// Three payers each fund themselves, three payments enter the mempool and
/// a block, then a heavier empty branch reorgs them out and a heavier
/// branch on the original block reorgs them back in. The caches are
/// checked against their budget throughout.
fn run(caps: CacheCaps) -> Outcome {
    let mut chain = Chain::new(Params::regtest());
    chain.set_cache_caps(caps);
    let payers: Vec<Wallet> = (1..=3).map(wallet).collect();
    let miner = wallet(9).primary_address();
    // A budget rounds up to an even number (two equal generations).
    let even = |n: usize| n.div_ceil(2) * 2;
    let bounded = |c: &Chain| {
        let (s, cl, p) = c.cache_sizes();
        assert!(s <= even(caps.signatures), "{s} signatures");
        assert!(cl <= even(caps.claims) && p <= even(caps.pow));
    };
    for w in &payers {
        on_tip(&mut chain, vec![], w.primary_address(), 0);
    }
    for _ in 0..2 {
        on_tip(&mut chain, vec![], miner, 0);
    }
    let payee = wallet(8).primary_address();
    let mut pool = Mempool::new();
    let txs: Vec<Transaction> = payers
        .iter()
        .map(|w| w.pay(&chain, payee, COIN, 1_000).unwrap())
        .collect();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
        bounded(&chain);
    }
    let fork = chain.tip();
    let with = on_tip(&mut chain, txs.clone(), miner, 0);
    bounded(&chain);
    // An empty branch, one block heavier, reorgs the payments out.
    let e1 = block_on(&chain, fork, vec![], miner, 1);
    chain.submit_block(e1.clone(), None).unwrap();
    let e2 = block_on(&chain, e1.hash(), vec![], miner, 1);
    chain.submit_block(e2.clone(), None).unwrap();
    assert_eq!(chain.tip(), e2.hash());
    assert!(chain.utxo(&txs[0].inputs[0].prev).is_some(), "reverted");
    bounded(&chain);
    // The original block's branch, now heavier, reorgs them back in.
    let w2 = block_on(&chain, with.hash(), vec![], miner, 2);
    chain.submit_block(w2.clone(), None).unwrap();
    let w3 = block_on(&chain, w2.hash(), vec![], miner, 2);
    chain.submit_block(w3.clone(), None).unwrap();
    assert_eq!(chain.tip(), w3.hash());
    assert!(chain.utxo(&txs[0].inputs[0].prev).is_none(), "spent again");
    bounded(&chain);
    (
        chain.tip(),
        chain.utxo_digest(),
        chain.signatures_verified(),
    )
}

/// A signature verified in the mempool isn't verified again in its block.
#[test]
fn a_mempool_signature_is_a_cache_hit_in_its_block() {
    let mut chain = Chain::new(Params::regtest());
    let (alice, bob) = (wallet(1), wallet(2));
    for _ in 0..3 {
        on_tip(&mut chain, vec![], alice.primary_address(), 0);
    }
    let tx = alice
        .pay(&chain, bob.primary_address(), COIN, 1_000)
        .unwrap();
    let mut pool = Mempool::new();
    pool.add(tx.clone(), &mut chain).unwrap();
    let n = chain.signatures_verified();
    assert_eq!(n, 1);
    on_tip(&mut chain, vec![tx], alice.primary_address(), 0);
    assert_eq!(chain.signatures_verified(), n, "a hit");
}

/// With a budget of 2, the first payment's signature is evicted by the
/// next two: it is verified again in the block and on the reorg back, and
/// everything ends exactly as with the default budget.
#[test]
fn tiny_caches_evict_and_verify_again_with_identical_outcomes() {
    let tiny = CacheCaps {
        signatures: 2,
        claims: 2,
        pow: 2,
    };
    let (tip, digest, verified) = run(CacheCaps::DEFAULT);
    let (tip_t, digest_t, verified_t) = run(tiny);
    assert_eq!(
        (tip, digest),
        (tip_t, digest_t),
        "same chain, same UTXO set"
    );
    // Default: three in the mempool, all hits after.
    assert_eq!(verified, 3);
    assert!(
        verified_t > verified,
        "{verified_t} > {verified}: evicted ones verified again"
    );
}

/// A disabled cache still validates everything, verifying each time.
#[test]
fn a_disabled_cache_verifies_every_time() {
    let none = CacheCaps {
        signatures: 0,
        claims: 0,
        pow: 0,
    };
    let (tip, digest, _) = run(CacheCaps::DEFAULT);
    let (tip_n, digest_n, verified_n) = run(none);
    assert_eq!((tip, digest), (tip_n, digest_n));
    // Each payment: in the pool, in its block, and when reconnected.
    assert_eq!(verified_n, 9);
}
