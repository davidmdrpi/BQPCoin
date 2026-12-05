//! Sequential-memory proof-of-work ("SeqMem-SHAKE").
//!
//! The PoW is built to give no advantage to either adversary that BQPCoin
//! models:
//!
//! * **The classical P = BQP adversary** gets no speed-up on unstructured
//!   search at all: the classical query lower bound for black-box search is
//!   Ω(N) unconditionally, and P = BQP is silent on exponential-time
//!   search.
//! * **A physical quantum miner** running Grover needs √N *sequential*
//!   evaluations of the PoW function, each run reversibly inside one
//!   coherent computation. This function makes every evaluation:
//!   1. **Sequentially deep:** `memory_blocks + rounds` chained SHAKE256
//!      calls, each depending on the previous one. Circuit depth per Grover
//!      iteration grows linearly with it, and Grover parallelises badly
//!      (P machines give only a √P speed-up).
//!   2. **Memory-hard with data-dependent addressing:** every step reads,
//!      and the mixing phase writes back, a location chosen by the current
//!      state. Doing this in superposition needs a QRAM over the whole
//!      scratchpad (`memory_blocks × 512` bits) for every one of the
//!      `memory_blocks + rounds` steps.
//!
//! Construction (all hashes are domain-separated SHAKE256-512):
//!
//! ```text
//! seed    = H("pow/seed", header)
//! mem[0]  = H("pow/fill", seed)
//! mem[i]  = H("pow/fill", mem[i-1] || mem[idx(mem[i-1]) mod i])   for 1 <= i < M
//! s       = mem[M-1]
//! repeat R times:
//!     j      = idx(s) mod M
//!     s      = H("pow/mix", s || mem[j])
//!     mem[j] = s
//! pow     = H("pow/final", seed || s)
//! ```
//!
//! `idx(x)` is the first 8 bytes of `x` read little-endian. The fill phase
//! is Balloon/Argon2d-style: recomputing a discarded block recursively
//! needs data-dependent earlier blocks, so time–memory trade-offs are
//! expensive. Write-back during mixing means no pre-filled table can be
//! reused for a whole evaluation.
//!
//! This is symmetric: verifying costs one evaluation (M + R hash calls).
//! Header checks are independent of each other, so sync can verify them
//! in parallel.

use crate::block::{BlockHeader, Target};
use crate::encoding::Writer;
use crate::hash::{HASH_LEN, Hash512, tagged_hash};
use std::sync::{Condvar, Mutex, OnceLock};

type Block64 = [u8; HASH_LEN];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowParams {
    /// Scratchpad size in 64-byte blocks (M).
    pub memory_blocks: u32,
    /// Number of sequential read-mix-write rounds (R).
    pub rounds: u32,
}

impl PowParams {
    pub fn memory_bytes(&self) -> usize {
        self.memory_blocks as usize * HASH_LEN
    }

    /// Chained SHAKE256 calls per evaluation: the sequential depth.
    pub fn sequential_hashes(&self) -> u64 {
        self.memory_blocks as u64 + self.rounds as u64 + 2
    }
}

fn idx(b: &Block64) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

/// Reusable scratchpad so that miners don't reallocate per nonce.
#[derive(Default)]
pub struct Scratchpad {
    mem: Vec<Block64>,
}

impl Scratchpad {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate the PoW function on a header.
    pub fn pow_hash(&mut self, header: &BlockHeader, p: &PowParams) -> Hash512 {
        assert!(p.memory_blocks >= 1, "PoW needs at least one memory block");
        let m = p.memory_blocks as usize;
        let mut w = Writer::new();
        header.encode(&mut w);
        let seed = tagged_hash("BQPCOIN/pow/seed/v1", &[&w.buf]);

        self.mem.clear();
        self.mem.reserve(m);
        self.mem
            .push(tagged_hash("BQPCOIN/pow/fill/v1", &[seed.as_bytes()]).0);
        for i in 1..m {
            let prev = &self.mem[i - 1];
            let j = (idx(prev) % i as u64) as usize;
            let next = tagged_hash("BQPCOIN/pow/fill/v1", &[prev, &self.mem[j]]).0;
            self.mem.push(next);
        }

        let mut s = self.mem[m - 1];
        for _ in 0..p.rounds {
            let j = (idx(&s) % m as u64) as usize;
            s = tagged_hash("BQPCOIN/pow/mix/v1", &[&s, &self.mem[j]]).0;
            self.mem[j] = s;
        }
        tagged_hash("BQPCOIN/pow/final/v1", &[seed.as_bytes(), &s])
    }

    pub fn meets_target(&mut self, header: &BlockHeader, p: &PowParams) -> bool {
        self.pow_hash(header, p).leading_u128() <= header.target
    }
}

// ---------------------------------------------------------------------------
// Global scratchpad pool
// ---------------------------------------------------------------------------
//
// Every PoW check triggered by network input borrows a scratchpad from one
// process-wide pool holding at most one per core. Memory for PoW
// verification is therefore bounded by `cores × scratchpad size` (8 MiB on
// mainnet), however many peers are syncing at once, and buffers are reused
// rather than reallocated per header.

struct PoolState {
    free: Vec<Scratchpad>,
    in_use: usize,
    peak: usize,
}

struct Pool {
    state: Mutex<PoolState>,
    cv: Condvar,
    cap: usize,
}

static POOL: OnceLock<Pool> = OnceLock::new();

fn pool() -> &'static Pool {
    POOL.get_or_init(|| Pool {
        state: Mutex::new(PoolState {
            free: vec![],
            in_use: 0,
            peak: 0,
        }),
        cv: Condvar::new(),
        cap: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    })
}

/// Returns the scratchpad to the pool even if the closure panics.
struct Lease(Option<Scratchpad>);

impl Drop for Lease {
    fn drop(&mut self) {
        let p = pool();
        let mut st = p.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = self.0.take() {
            st.free.push(s);
        }
        st.in_use -= 1;
        p.cv.notify_one();
    }
}

/// Run `f` with a pooled scratchpad, waiting if all are in use.
pub fn with_scratchpad<R>(f: impl FnOnce(&mut Scratchpad) -> R) -> R {
    let p = pool();
    let mut lease = {
        let mut st = p.state.lock().unwrap_or_else(|e| e.into_inner());
        while st.in_use >= p.cap {
            st = p.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.in_use += 1;
        st.peak = st.peak.max(st.in_use);
        Lease(Some(st.free.pop().unwrap_or_default()))
    };
    f(lease.0.as_mut().expect("leased"))
}

/// (capacity, peak simultaneous leases) of the scratchpad pool.
#[doc(hidden)]
pub fn pool_stats() -> (usize, usize) {
    let p = pool();
    let st = p.state.lock().unwrap_or_else(|e| e.into_inner());
    (p.cap, st.peak)
}

/// One-shot check using a pooled scratchpad.
pub fn meets_target(header: &BlockHeader, p: &PowParams) -> bool {
    with_scratchpad(|s| s.meets_target(header, p))
}

/// Search nonces until the header meets its target. Returns the number of
/// PoW evaluations tried, or `None` if `max_tries` was exhausted.
pub fn mine_header(header: &mut BlockHeader, p: &PowParams, max_tries: u64) -> Option<u64> {
    let mut scratch = Scratchpad::new();
    for i in 0..max_tries {
        if scratch.meets_target(header, p) {
            return Some(i + 1);
        }
        header.nonce = header.nonce.wrapping_add(1);
    }
    None
}

// ---------------------------------------------------------------------------
// Process-wide verification workers
// ---------------------------------------------------------------------------
//
// Header PoW is verified by a fixed set of worker threads (one per core),
// shared by every caller. Concurrent syncs from many peers queue jobs here
// instead of each spawning its own threads, so the number of verification
// threads (and their stacks) is bounded as well as the scratchpads.

type Job = Box<dyn FnOnce() + Send + 'static>;

struct Workers {
    tx: Mutex<std::sync::mpsc::Sender<Job>>,
    size: usize,
    active: std::sync::atomic::AtomicUsize,
    peak: std::sync::atomic::AtomicUsize,
}

static WORKERS: OnceLock<Workers> = OnceLock::new();

fn workers() -> &'static Workers {
    WORKERS.get_or_init(|| {
        let size = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        let rx = std::sync::Arc::new(Mutex::new(rx));
        for i in 0..size {
            let rx = rx.clone();
            std::thread::Builder::new()
                .name(format!("bqp-pow-{i}"))
                .spawn(move || {
                    loop {
                        let job = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        match job {
                            Ok(job) => job(),
                            Err(_) => break,
                        }
                    }
                })
                .expect("spawn PoW worker");
        }
        Workers {
            tx: Mutex::new(tx),
            size,
            active: Default::default(),
            peak: Default::default(),
        }
    })
}

/// (worker threads, peak simultaneously running verification jobs).
#[doc(hidden)]
pub fn worker_stats() -> (usize, usize) {
    let w = workers();
    (w.size, w.peak.load(std::sync::atomic::Ordering::Relaxed))
}

/// Verify the PoW of many headers on the shared worker set. Work proceeds
/// in batches of one header per worker and stops at the first failure, so
/// a peer sending invalid headers wastes at most one batch of our time.
/// Returns the index of the first invalid header.
pub fn verify_headers(headers: &[BlockHeader], p: &PowParams) -> Result<(), usize> {
    use std::sync::atomic::Ordering::Relaxed;
    let w = workers();
    for (b, batch) in headers.chunks(w.size).enumerate() {
        let (rtx, rrx) = std::sync::mpsc::channel();
        for (i, h) in batch.iter().enumerate() {
            let (h, p, rtx) = (h.clone(), *p, rtx.clone());
            let job: Job = Box::new(move || {
                let w = workers();
                let now = w.active.fetch_add(1, Relaxed) + 1;
                w.peak.fetch_max(now, Relaxed);
                let ok = meets_target(&h, &p);
                w.active.fetch_sub(1, Relaxed);
                let _ = rtx.send((i, ok));
            });
            w.tx.lock()
                .unwrap_or_else(|e| e.into_inner())
                .send(job)
                .expect("PoW workers alive");
        }
        drop(rtx);
        let first_bad = rrx.iter().filter(|(_, ok)| !ok).map(|(i, _)| i).min();
        if let Some(i) = first_bad {
            return Err(b * w.size + i);
        }
    }
    Ok(())
}

/// Expected PoW evaluations to find a block at `target`.
pub fn expected_tries(target: Target) -> u128 {
    crate::block::work_for_target(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: PowParams = PowParams {
        memory_blocks: 64,
        rounds: 64,
    };

    fn header(nonce: u64) -> BlockHeader {
        BlockHeader {
            version: 1,
            prev: Hash512::ZERO,
            merkle_root: Hash512::ZERO,
            time: 0,
            target: u128::MAX >> 2,
            nonce,
        }
    }

    #[test]
    fn deterministic_and_nonce_sensitive() {
        let mut s = Scratchpad::new();
        let a = s.pow_hash(&header(1), &P);
        assert_eq!(a, s.pow_hash(&header(1), &P));
        assert_eq!(a, Scratchpad::new().pow_hash(&header(1), &P));
        assert_ne!(a, s.pow_hash(&header(2), &P));
    }

    #[test]
    fn every_parameter_changes_the_result() {
        let mut s = Scratchpad::new();
        let h = header(7);
        let base = s.pow_hash(&h, &P);
        assert_ne!(
            base,
            s.pow_hash(
                &h,
                &PowParams {
                    memory_blocks: 65,
                    ..P
                }
            )
        );
        assert_ne!(base, s.pow_hash(&h, &PowParams { rounds: 63, ..P }));
        // The PoW digest is distinct from the block identity hash.
        assert_ne!(base, h.hash());
    }

    #[test]
    fn batch_verification_reports_first_failure() {
        let mut hs = vec![];
        for n in 0..10 {
            let mut h = header(n * 1000);
            mine_header(&mut h, &P, 1000).unwrap();
            hs.push(h);
        }
        assert_eq!(verify_headers(&hs, &P), Ok(()));
        while meets_target(&hs[7], &P) {
            hs[7].nonce += 1;
        }
        assert_eq!(verify_headers(&hs, &P), Err(7));
    }

    /// However many threads verify at once (e.g. many syncing peers), at
    /// most one scratchpad per core is ever in use.
    #[test]
    fn pooled_verification_is_bounded() {
        let (cap, _) = pool_stats();
        let mut h = header(0);
        mine_header(&mut h, &P, 1000).unwrap();
        std::thread::scope(|s| {
            for _ in 0..cap * 4 {
                let h = h.clone();
                s.spawn(move || {
                    for _ in 0..20 {
                        assert!(meets_target(&h, &P));
                    }
                });
            }
        });
        let (_, peak) = pool_stats();
        assert!(peak <= cap, "peak {peak} > cap {cap}");
    }

    /// Many concurrent header syncs share the fixed worker set: the number
    /// of verification threads, and of jobs running at once, never exceeds
    /// one per core.
    #[test]
    fn concurrent_header_verification_uses_bounded_workers() {
        let mut hs = vec![];
        for n in 0..6 {
            let mut h = header(n * 1000);
            mine_header(&mut h, &P, 1000).unwrap();
            hs.push(h);
        }
        let (size, _) = worker_stats();
        assert_eq!(
            size,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        );
        std::thread::scope(|s| {
            for _ in 0..size * 4 {
                s.spawn(|| assert_eq!(verify_headers(&hs, &P), Ok(())));
            }
        });
        let (_, peak) = worker_stats();
        assert!(peak <= size, "peak running jobs {peak} > workers {size}");
    }

    #[test]
    fn mining_finds_valid_nonce() {
        let mut h = header(0);
        mine_header(&mut h, &P, 1000).unwrap();
        assert!(meets_target(&h, &P));
    }
}
