//! The mempool's byte budget, and its file: saving, loading with every
//! transaction checked again, and refusing a bad file whole.

use bqpcoin::block::merkle_root;
use bqpcoin::mempool::{DEFERRED_BLOCKS, Deferred, LoadError, Mempool, MempoolError};
use bqpcoin::*;
use std::path::PathBuf;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-mp-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn payee() -> Address {
    KeyPair::from_seed(FAST, b"payee").address()
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, pay: Address) {
    let prev = chain.tip();
    let height = chain.height() + 1;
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
            address: pay,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// A chain with `n` mature coinbases for `w`, and `n` payments from them
/// (one coin each, fee `fee(i)`), not yet in a pool.
fn setup(n: usize, fee: impl Fn(usize) -> u64) -> (Chain, Vec<Transaction>) {
    let w = Wallet::from_seed([1; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..n {
        extend(&mut chain, vec![], w.primary_address());
    }
    for _ in 0..2 {
        extend(&mut chain, vec![], payee());
    }
    let mut coins = w.spendable(&chain);
    coins.sort_by_key(|(op, _)| *op);
    let txs = (0..n)
        .map(|i| {
            // One coin per payment: exclude every coin but the i-th.
            let mine = coins[i].0;
            w.pay_excluding(&chain, &|op| *op != mine, payee(), COIN, fee(i))
                .unwrap()
        })
        .collect();
    (chain, txs)
}

#[test]
fn a_saved_pool_loads_back_in_order() {
    let d = dir("roundtrip");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(4, |i| 1_000 + i as u64);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    assert_eq!(pool.save(&path, chain.chain_id()).unwrap(), 4);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(m & 0o777, 0o600);
    }
    assert!(!d.join("mempool.dat.tmp").exists());
    let mut back = Mempool::new();
    let report = back.load(&path, &mut chain).unwrap();
    assert_eq!((report.accepted, report.rejected), (4, 0));
    let order = |p: &Mempool| {
        p.in_arrival_order()
            .iter()
            .map(|t| t.wtxid())
            .collect::<Vec<_>>()
    };
    assert_eq!(order(&back), order(&pool));
    assert_eq!(back.bytes(), pool.bytes());
    let _ = std::fs::remove_dir_all(&d);
}

/// Loading checks each transaction as new: one confirmed and one
/// double-spent while the node was down are skipped and counted, the rest
/// come back.
#[test]
fn loading_skips_what_became_invalid_while_down() {
    let d = dir("stale");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(4, |_| 1_000);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    pool.save(&path, chain.chain_id()).unwrap();
    // While "down": txs[0] confirms, and txs[1]'s coin is spent by another
    // payment (a higher fee, the same input).
    let w = Wallet::from_seed([1; 64], FAST);
    let coin = txs[1].inputs[0].prev;
    let rival = w
        .pay_excluding(&chain, &|op| *op != coin, payee(), 2 * COIN, 5_000)
        .unwrap();
    extend(&mut chain, vec![txs[0].clone(), rival], payee());
    let mut back = Mempool::new();
    let report = back.load(&path, &mut chain).unwrap();
    assert_eq!((report.accepted, report.rejected), (2, 2));
    assert!(back.contains(&txs[2].txid()) && back.contains(&txs[3].txid()));
    let _ = std::fs::remove_dir_all(&d);
}

/// A file that isn't this pool's to load is refused whole: nothing added.
#[test]
fn a_bad_file_is_refused_whole() {
    let d = dir("bad");
    let path = d.join("mempool.dat");
    let (mut chain, txs) = setup(2, |_| 1_000);
    let mut pool = Mempool::new();
    for tx in &txs {
        pool.add(tx.clone(), &mut chain).unwrap();
    }
    pool.save(&path, chain.chain_id()).unwrap();
    let good = std::fs::read(&path).unwrap();
    let check = |bytes: &[u8], chain: &mut Chain| {
        std::fs::write(&path, bytes).unwrap();
        let mut p = Mempool::new();
        let r = p.load(&path, chain);
        assert!(p.is_empty());
        r
    };
    // Another chain's file.
    let mut other = Chain::new(Params::mainnet());
    assert_ne!(other.chain_id(), chain.chain_id());
    assert!(matches!(
        check(&good, &mut other),
        Err(LoadError::WrongChain)
    ));
    // Damaged anywhere: the checksum.
    let mut flipped = good.clone();
    flipped[100] ^= 1;
    assert!(matches!(
        check(&flipped, &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    // Truncated, or not a mempool file, or another version.
    assert!(matches!(
        check(&good[..good.len() - 10], &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    assert!(matches!(
        check(&good[..20], &mut chain),
        Err(LoadError::Corrupt(_))
    ));
    let mut magic = good.clone();
    magic[0] = b'X';
    assert!(matches!(
        check(&magic, &mut chain),
        Err(LoadError::Corrupt("not a mempool file"))
    ));
    let mut version = good.clone();
    version[7] = 2;
    assert!(matches!(
        check(&version, &mut chain),
        Err(LoadError::Corrupt("unknown version"))
    ));
    // Larger than the pool's budget allows: not even read.
    std::fs::write(&path, &good).unwrap();
    let mut small = Mempool::with_max_bytes(1_000);
    assert!(matches!(
        small.load(&path, &mut chain),
        Err(LoadError::TooLarge(_))
    ));
    // A missing file is an I/O error, not a panic.
    let mut p = Mempool::new();
    assert!(matches!(
        p.load(&d.join("none"), &mut chain),
        Err(LoadError::Io(_))
    ));
    let _ = std::fs::remove_dir_all(&d);
}

/// At its byte budget the pool takes a transaction only by evicting
/// lower-rate ones; a lower or equal rate, or a transaction larger than the
/// whole budget, is refused.
#[test]
fn the_budget_evicts_the_lowest_fee_rates() {
    let (mut chain, txs) = setup(4, |i| [2_000, 1_000, 3_000, 1_000][i]);
    let size = txs[0].serialized_size();
    assert!(txs.iter().all(|t| t.serialized_size() == size));
    // Room for two.
    let mut pool = Mempool::with_max_bytes(2 * size + size / 2);
    pool.add(txs[0].clone(), &mut chain).unwrap(); // 2,000
    pool.add(txs[1].clone(), &mut chain).unwrap(); // 1,000
    assert_eq!(pool.bytes(), 2 * size);
    // 3,000 evicts the 1,000.
    pool.add(txs[2].clone(), &mut chain).unwrap();
    assert!(!pool.contains(&txs[1].txid()));
    assert!(pool.contains(&txs[0].txid()) && pool.contains(&txs[2].txid()));
    assert_eq!(pool.bytes(), 2 * size);
    // Another 1,000 beats nothing in the pool.
    assert_eq!(
        pool.add(txs[3].clone(), &mut chain),
        Err(MempoolError::Full)
    );
    assert_eq!(pool.len(), 2);
    // The evicted one's input is free again (no stale spent entry).
    assert!(!pool.spends(&txs[1].inputs[0].prev));
    // Larger than the whole budget.
    let mut tiny = Mempool::with_max_bytes(size - 1);
    assert_eq!(
        tiny.add(txs[0].clone(), &mut chain),
        Err(MempoolError::Full)
    );
    // A block confirming a pooled transaction frees its bytes.
    extend(&mut chain, vec![txs[0].clone()], payee());
    pool.sync_with_chain(&chain);
    assert_eq!(pool.bytes(), size);
}

/// Eviction is all or nothing: a transaction that would have to evict a
/// higher-rate entry (here, to clear room for its two inputs) is refused
/// before anything is evicted, even the lower-rate entry it could beat.
#[test]
fn eviction_is_all_or_nothing() {
    let (mut chain, txs) = setup(4, |i| [1_000, 50_000, 0, 0][i]);
    let size = txs[0].serialized_size();
    let mut pool = Mempool::with_max_bytes(2 * size + size / 2);
    pool.add(txs[0].clone(), &mut chain).unwrap(); // low rate
    pool.add(txs[1].clone(), &mut chain).unwrap(); // high rate
    // Two inputs (coins 2 and 3), at a rate between the two.
    let w = Wallet::from_seed([1; 64], FAST);
    let (c0, c1) = (txs[0].inputs[0].prev, txs[1].inputs[0].prev);
    let big = w
        .pay_excluding(
            &chain,
            &|op| *op == c0 || *op == c1,
            payee(),
            60 * COIN,
            30_000,
        )
        .unwrap();
    assert_eq!(big.inputs.len(), 2);
    let rate = |fee: u64, tx: &Transaction| fee as f64 / tx.serialized_size() as f64;
    assert!(
        rate(1_000, &txs[0]) < rate(30_000, &big) && rate(30_000, &big) < rate(50_000, &txs[1])
    );
    assert_eq!(pool.add(big, &mut chain), Err(MempoolError::Full));
    assert!(pool.contains(&txs[0].txid()) && pool.contains(&txs[1].txid()));
    assert_eq!(pool.bytes(), 2 * size);
}

/// An evicted transaction's one-time leaf (an LMS hybrid signature) is
/// freed with it: the same transaction is taken again once there is room,
/// not refused as a conflict with a phantom entry.
#[test]
fn an_evicted_transactions_leaf_is_freed() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = dir("leaf");
    let w =
        Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &d.join("signing-state"))
            .unwrap();
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..2 {
        extend(&mut chain, vec![], w.primary_address());
    }
    for _ in 0..2 {
        extend(&mut chain, vec![], payee());
    }
    let coins = w.spendable(&chain);
    let pay = |i: usize, fee| {
        w.pay_excluding(&chain, &|op| *op != coins[i].0, payee(), COIN, fee)
            .unwrap()
    };
    let (low, high) = (pay(0, 1_000), pay(1, 9_000));
    let leaf = low.one_time_nullifiers();
    assert_eq!(leaf.len(), 1, "a one-time signature");
    let size = low.serialized_size();
    let mut pool = Mempool::with_max_bytes(size + size / 2);
    pool.add(low.clone(), &mut chain).unwrap();
    assert!(pool.holds_nullifier(&leaf[0]));
    pool.add(high.clone(), &mut chain).unwrap();
    assert!(!pool.contains(&low.txid()));
    assert!(!pool.holds_nullifier(&leaf[0]), "the evicted leaf is freed");
    // Once the other confirms, the evicted one is taken again.
    extend(&mut chain, vec![high], payee());
    pool.sync_with_chain(&chain);
    assert!(pool.is_empty());
    pool.add(low, &mut chain).unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// Deferred transactions: refused only for the chain's height, kept and
/// tried at each new tip until they enter, fail otherwise, or expire;
/// bounded in bytes (the oldest go).
#[test]
fn deferred_transactions_enter_when_due_or_expire() {
    let w = Wallet::from_seed([1; 64], FAST);
    let mut chain = Chain::new(Params::regtest());
    extend(&mut chain, vec![], w.primary_address()); // height 1
    // Spends the height-1 coinbase: mature only for block 3.
    let tx = w
        .pay_excluding(
            &{
                let mut c = Chain::new(Params::regtest());
                // A view where it is spendable, to build it.
                let b = chain.block(&chain.tip()).unwrap().clone();
                c.submit_block(b, None).unwrap();
                extend(&mut c, vec![], payee());
                c
            },
            &|_| false,
            payee(),
            COIN,
            1_000,
        )
        .unwrap();
    let mut pool = Mempool::new();
    let mut deferred = Deferred::default();
    let e = pool.add(tx.clone(), &mut chain).unwrap_err();
    assert!(
        matches!(
            e,
            MempoolError::Invalid(ChainError::ImmatureCoinbaseSpend(_))
        ),
        "{e:?}"
    );
    assert!(Deferred::is_height_dependent(&e));
    assert!(!Deferred::is_height_dependent(&MempoolError::Full));
    deferred.defer(tx.clone(), chain.height());
    deferred.defer(tx.clone(), chain.height());
    assert_eq!(deferred.len(), 1, "once");
    // Not yet due: kept.
    assert!(deferred.retry(&mut chain, &mut pool).is_empty());
    assert_eq!(deferred.len(), 1);
    // Due at the next tip: it enters.
    extend(&mut chain, vec![], payee());
    assert_eq!(deferred.retry(&mut chain, &mut pool), vec![tx.txid()]);
    assert!(pool.contains(&tx.txid()) && deferred.is_empty());
    // One that never becomes valid (its input never appears) expires.
    let mut ghost = tx.clone();
    ghost.inputs[0].prev.index = 99;
    deferred.defer(ghost, chain.height());
    for _ in 0..DEFERRED_BLOCKS {
        extend(&mut chain, vec![], payee());
        deferred.retry(&mut chain, &mut pool);
    }
    assert!(deferred.is_empty(), "expired");
    // The byte budget: the oldest go first.
    let size = tx.serialized_size();
    let mut small = Deferred::with_max_bytes(2 * size);
    let mut variants = vec![];
    for i in 0..3u32 {
        let mut t = tx.clone();
        t.inputs[0].prev.index = 100 + i;
        variants.push(t.txid());
        small.defer(t, chain.height());
    }
    assert_eq!(small.len(), 2);
    assert!(!small.contains(&variants[0]) && small.contains(&variants[2]));
}
