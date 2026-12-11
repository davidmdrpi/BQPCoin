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
    let target = chain.expected_target(&prev);
    block_at(chain, prev, height, target, txs, reward, tag)
}

/// [`block_on`] for a `prev` the chain may not have yet (its height and
/// target given), as header sync sees blocks ahead of their parents.
fn block_at(
    chain: &Chain,
    prev: Hash512,
    height: u32,
    target: u128,
    txs: Vec<Transaction>,
    reward: Address,
    tag: u64,
) -> Block {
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
            target,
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

/// What a run ends with: tip, UTXO digest, signature verifications, and
/// block PoW evaluations.
type Outcome = (Hash512, Hash512, u64, u64);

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
    // Both branches' headers are PoW-checked first, as header sync does
    // ahead of their blocks (and consumed by them).
    // (No retarget falls in these heights, so one target serves them all.)
    let (h, t) = (chain.height(), chain.expected_target(&fork));
    let e1 = block_at(&chain, fork, h, t, vec![], miner, 1);
    let e2 = block_at(&chain, e1.hash(), h + 1, t, vec![], miner, 1);
    let w2 = block_at(&chain, with.hash(), h + 1, t, vec![], miner, 2);
    let w3 = block_at(&chain, w2.hash(), h + 2, t, vec![], miner, 2);
    chain.mark_pow_verified([&e1, &e2, &w2, &w3].map(|b| b.hash()));
    bounded(&chain);
    // An empty branch, one block heavier, reorgs the payments out.
    chain.submit_block(e1.clone(), None).unwrap();
    chain.submit_block(e2.clone(), None).unwrap();
    assert_eq!(chain.tip(), e2.hash());
    assert!(chain.utxo(&txs[0].inputs[0].prev).is_some(), "reverted");
    bounded(&chain);
    // The original block's branch, now heavier, reorgs them back in.
    chain.submit_block(w2.clone(), None).unwrap();
    chain.submit_block(w3.clone(), None).unwrap();
    assert_eq!(chain.tip(), w3.hash());
    assert!(chain.utxo(&txs[0].inputs[0].prev).is_none(), "spent again");
    bounded(&chain);
    assert_eq!(
        chain.cache_sizes().2,
        0,
        "each checked header consumed by its block"
    );
    (
        chain.tip(),
        chain.utxo_digest(),
        chain.signatures_verified(),
        chain.pow_evaluated(),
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
    let (tip, digest, verified, pow) = run(CacheCaps::DEFAULT);
    let (tip_t, digest_t, verified_t, pow_t) = run(tiny);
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
    // Default: the 6 blocks mined on the tip are evaluated, the 4 checked
    // ahead are hits. Budget 2: two of those 4 were evicted.
    assert_eq!(pow, 6);
    assert_eq!(pow_t, 8, "evicted headers evaluated again");
}

/// A disabled cache still validates everything, verifying each time.
#[test]
fn a_disabled_cache_verifies_every_time() {
    let none = CacheCaps {
        signatures: 0,
        claims: 0,
        pow: 0,
    };
    let (tip, digest, _, _) = run(CacheCaps::DEFAULT);
    let (tip_n, digest_n, verified_n, pow_n) = run(none);
    assert_eq!((tip, digest), (tip_n, digest_n));
    // Each payment: in the pool, in its block, and when reconnected.
    assert_eq!(verified_n, 9);
    assert_eq!(pow_n, 10, "every block evaluated");
}

/// A rejected signature is verification work too, and so is the rest of
/// its batch: a block with a valid payment and then a forged one runs both
/// verifications before it is refused.
#[test]
fn rejected_signatures_count_as_verifications() {
    let mut chain = Chain::new(Params::regtest());
    let (alice, bob, carol) = (wallet(1), wallet(2), wallet(3));
    on_tip(&mut chain, vec![], alice.primary_address(), 0);
    on_tip(&mut chain, vec![], bob.primary_address(), 0);
    for _ in 0..2 {
        on_tip(&mut chain, vec![], carol.primary_address(), 0);
    }
    let good = alice
        .pay(&chain, carol.primary_address(), COIN, 1_000)
        .unwrap();
    let mut forged = bob
        .pay(&chain, carol.primary_address(), COIN, 1_000)
        .unwrap();
    forged.inputs[0].witness.signature_mut().unwrap()[500] ^= 0x80;
    // Alone: one verification, failed.
    assert!(matches!(
        chain.check_transaction(&forged),
        Err(ChainError::BadSignature { .. })
    ));
    assert_eq!(chain.signatures_verified(), 1);
    // In a block after a valid one: both verified, the block refused.
    let b = block_on(
        &chain,
        chain.tip(),
        vec![good, forged],
        carol.primary_address(),
        0,
    );
    assert!(chain.submit_block(b, None).is_err());
    assert_eq!(chain.signatures_verified(), 3);
}
