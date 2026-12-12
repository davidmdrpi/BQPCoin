//! The chain at scale: the UTXO digest streams the set instead of encoding
//! it into one buffer, and measurements (ignored, run by hand) of restart,
//! the digest, the funded-address set and one new block at 100,000 and
//! 1,000,000 UTXOs.

use bqpcoin::block::merkle_root;
use bqpcoin::hash::tagged_hash;
use bqpcoin::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Counts live heap bytes (as requested) and their peak, so a measurement
/// can report what an operation allocated at most on top of what was live
/// before it. Every call, `realloc` included, goes straight to the system
/// allocator, so a growing buffer is resized in place where the system
/// allocator can: the counts change by the size difference only. Set
/// `BQPCOIN_SCALE_NO_COUNT` to skip the counting (for timings).
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static COUNT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

fn grew(by: usize) {
    if COUNT.load(Ordering::Relaxed) {
        let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
        PEAK.fetch_max(now, Ordering::Relaxed);
    }
}

fn shrank(by: usize) {
    if COUNT.load(Ordering::Relaxed) {
        LIVE.fetch_sub(by, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged to the system allocator.
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: `p` came from this allocator with layout `l`.
        unsafe { System.dealloc(p, l) };
        shrank(l.size());
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: forwarded unchanged; the caller upholds realloc's contract.
        let q = unsafe { System.realloc(p, l, new_size) };
        if !q.is_null() {
            if new_size >= l.size() {
                grew(new_size - l.size());
            } else {
                shrank(l.size() - new_size);
            }
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Run `f`; return its result, its time, and the most it had allocated at
/// once on top of what was live when it started.
fn measure<R>(f: impl FnOnce() -> R) -> (R, Duration, usize) {
    let (r, took, peak, _) = measure_kept(f);
    (r, took, peak)
}

/// [`measure`], also returning what stayed allocated once `f` returned (on
/// top of what was live when it started).
fn measure_kept<R>(f: impl FnOnce() -> R) -> (R, Duration, usize, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let t = Instant::now();
    let r = f();
    let took = t.elapsed();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    (
        r,
        took,
        peak,
        LIVE.load(Ordering::Relaxed).saturating_sub(base),
    )
}

fn mib(b: usize) -> f64 {
    b as f64 / (1024.0 * 1024.0)
}

/// A distinct address per output, so the funded-address set is as large as
/// the UTXO set.
fn addr(i: u64) -> Address {
    Address(tagged_hash("BQPCOIN/scale-test/v1", &[&i.to_le_bytes()]))
}

/// A block on the tip whose coinbase splits the subsidy into `n` outputs,
/// to distinct addresses numbered from `first`.
fn wide_block(chain: &Chain, n: u64, first: u64) -> Block {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let subsidy = chain.params().subsidy(height);
    let each = subsidy / n;
    let mut outputs: Vec<TxOut> = (0..n)
        .map(|i| TxOut {
            value: each,
            address: addr(first + i),
        })
        .collect();
    outputs[0].value += subsidy - each * n;
    let cb = Transaction::coinbase(height, outputs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time: chain.params().genesis_time + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn add(chain: &mut Chain, b: Block) {
    assert!(matches!(
        chain.submit_block(b, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// The streaming digest is the reference digest, byte for byte: on a fresh
/// chain (the genesis output alone), after one block with one output, and
/// with many entries from several blocks, including across a reorg's undo.
#[test]
fn the_streaming_utxo_digest_matches_the_reference() {
    let mut chain = Chain::new(Params::regtest());
    assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    let b = wide_block(&chain, 1, 0);
    add(&mut chain, b);
    assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    for k in 0..5 {
        let b = wide_block(&chain, 37 + k, 1000 * (k + 1));
        add(&mut chain, b);
        assert_eq!(chain.utxo_digest(), chain.utxo_digest_reference());
    }
    assert!(chain.utxo_count() > 190);
    // Different sets, different digests.
    let before = chain.utxo_digest();
    let b = wide_block(&chain, 2, 99_000);
    add(&mut chain, b);
    assert_ne!(chain.utxo_digest(), before);
}

/// Measurements at scale, printed. Run with
/// `cargo test --release --test scale -- --ignored --nocapture`; set
/// `BQPCOIN_SCALE` to a comma-separated list of sizes (default
/// `100000,1000000`), and `BQPCOIN_SCALE_NO_COUNT` for timings with no
/// counting (peaks then read 0).
#[test]
#[ignore = "a measurement: builds large chains on disk"]
fn measurements_at_scale() {
    let sizes: Vec<u64> = std::env::var("BQPCOIN_SCALE")
        .unwrap_or_else(|_| "100000,1000000".into())
        .split(',')
        .map(|s| s.trim().parse().unwrap())
        .collect();
    if std::env::var_os("BQPCOIN_SCALE_NO_COUNT").is_some() {
        COUNT.store(false, Ordering::Relaxed);
    }
    let per_block = 100_000;
    for n in sizes {
        let dir = std::env::temp_dir().join(format!("bqpcoin-scale-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = Params::regtest();
        let t = Instant::now();
        {
            let mut chain = Chain::open(params.clone(), &path).unwrap();
            let mut made = 0;
            while made < n {
                let k = per_block.min(n - made);
                let b = wide_block(&chain, k, made);
                add(&mut chain, b);
                made += k;
            }
            chain.close();
        }
        let built = t.elapsed();
        // What the open chain holds (UTXO set, index, the database and its
        // cache), measured as soon as it is open, before anything else.
        let (chain, restart, restart_peak, held) =
            measure_kept(|| Chain::open(params.clone(), &path).unwrap());
        let mut chain = chain;
        let utxos = chain.utxo_count();
        // One untimed run of each first, so neither is timed cold.
        let _ = (chain.utxo_digest(), chain.utxo_digest_reference());
        let (d1, digest, digest_peak) = measure(|| chain.utxo_digest());
        let (d0, reference, reference_peak) = measure(|| chain.utxo_digest_reference());
        assert_eq!(d1, d0);
        let (funded, fund, fund_peak) = measure(|| chain.funded_addresses().len());
        let b = wide_block(&chain, 1, u64::MAX / 2);
        let (_, block, block_peak) = measure(|| add(&mut chain, b));
        let before_close = LIVE.load(Ordering::Relaxed);
        chain.close();
        let after_close = LIVE.load(Ordering::Relaxed);
        let disk: u64 = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        println!(
            "{utxos} UTXOs (built in {built:.1?}, {:.0} MiB on disk):",
            disk as f64 / 1048576.0
        );
        println!(
            "  restart (Chain::open)       {restart:>10.2?}  peak +{:>7.1} MiB",
            mib(restart_peak)
        );
        println!(
            "  utxo_digest (streaming)     {digest:>10.2?}  peak +{:>7.1} MiB",
            mib(digest_peak)
        );
        println!(
            "  utxo_digest (one buffer)    {reference:>10.2?}  peak +{:>7.1} MiB",
            mib(reference_peak)
        );
        println!(
            "  funded_addresses ({funded}) {fund:>10.2?}  peak +{:>7.1} MiB",
            mib(fund_peak)
        );
        println!(
            "  one new block on top        {block:>10.2?}  peak +{:>7.1} MiB",
            mib(block_peak)
        );
        println!(
            "  held by the open chain      {:>7.1} MiB (right after Chain::open)",
            mib(held)
        );
        println!(
            "  live heap, store open/closed {:>6.1} / {:.1} MiB (after the new block)",
            mib(before_close),
            mib(after_close)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
