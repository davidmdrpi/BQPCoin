//! A minimal transaction pool.
//!
//! Only spends of confirmed outputs are accepted (no unconfirmed chains),
//! and conflicting spends are rejected first-seen, as are two claims of the
//! same snapshot entry and two signatures from one stateful key's one-time
//! leaf. Transactions are
//! prioritised by fee per byte — the right metric when signatures dominate
//! transaction size.
//!
//! The pool holds at most a byte budget of transactions: when full, a new
//! one gets in only by paying a higher fee rate than those it evicts (the
//! lowest-rate ones). Its contents can be saved to a file and loaded back
//! ([`Mempool::save`], [`Mempool::load`]); loading checks every transaction
//! again as if new.

use crate::chain::{Chain, ChainError};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::tx::{Amount, OutPoint, Transaction};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

/// The pool's default byte budget.
pub const DEFAULT_MAX_BYTES: usize = 300 * 1024 * 1024;

/// The mempool file's magic and format version.
const FILE_MAGIC: &[u8; 7] = b"BQPMEM1";
const FILE_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    AlreadyKnown,
    Conflict(OutPoint),
    /// Another pooled transaction claims the same snapshot entry.
    ConflictingClaim,
    /// Another pooled transaction signs with the same one-time leaf.
    ConflictingLeaf,
    /// The node is shutting down: nothing more is admitted.
    ShuttingDown,
    /// The pool is at its byte budget and the transaction's fee rate
    /// doesn't beat those it would have to evict (or it alone is larger).
    Full,
    /// Larger than a block template can hold (local policy,
    /// [`crate::miner::template_budget`]): it could never be mined.
    TooLargeForBlock {
        bytes: usize,
        limit: usize,
    },
    Invalid(ChainError),
}

/// What loading a mempool file did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// Transactions back in the pool.
    pub accepted: usize,
    /// Transactions no longer valid (spent, confirmed, claimed or timed out
    /// while the node was down), or that don't fit: skipped.
    pub rejected: usize,
}

#[derive(Debug)]
pub enum LoadError {
    Io(io::Error),
    /// Bigger than the pool's budget allows: not read.
    TooLarge(u64),
    /// Not a mempool file, another version, truncated or damaged.
    Corrupt(&'static str),
    /// Saved by a node of another chain.
    WrongChain,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "{e}"),
            LoadError::TooLarge(n) => write!(f, "{n} bytes: larger than the pool's budget"),
            LoadError::Corrupt(w) => write!(f, "corrupt: {w}"),
            LoadError::WrongChain => write!(f, "saved by a node of another chain"),
        }
    }
}

struct PoolEntry {
    tx: Transaction,
    fee: Amount,
    size: usize,
    /// When the entry was added: distinguishes it from an earlier entry
    /// with the same txid (whose witness may have differed).
    seq: u64,
}

pub struct Mempool {
    txs: HashMap<Hash512, PoolEntry>,
    spent: HashMap<OutPoint, Hash512>,
    /// One-time nullifiers (claimed entries, one-time leaves) of pooled
    /// transactions, and which transaction holds each.
    nullifiers: HashMap<Hash512, Hash512>,
    next_seq: u64,
    /// Serialized bytes of the pooled transactions, and the most allowed.
    bytes: usize,
    max_bytes: usize,
}

/// Write `txs` (in order) as a mempool file for the chain with ID
/// `chain_id`: the format [`Mempool::save`] describes.
pub fn write_file(path: &Path, chain_id: &Hash512, txs: &[Transaction]) -> io::Result<()> {
    let mut w = Writer::new();
    w.raw(FILE_MAGIC).u8(FILE_VERSION).raw(chain_id.as_bytes());
    w.varint(txs.len() as u64);
    for tx in txs {
        w.bytes(&tx.to_bytes());
    }
    let body = w.finish();
    let check = tagged_hash("BQPCOIN/mempool-file/v1", &[&body]);
    crate::wallet_file::write_private(path, &[body, check.as_bytes().to_vec()].concat())
}

impl Default for Mempool {
    fn default() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_BYTES)
    }
}

/// `a`'s fee rate is below `b`'s (fee per byte, compared exactly).
fn lower_rate(a: (Amount, usize), b: (Amount, usize)) -> bool {
    (a.0 as u128) * (b.1 as u128) < (b.0 as u128) * (a.1 as u128)
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    /// A pool holding at most `max_bytes` of serialized transactions.
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Mempool {
            txs: HashMap::new(),
            spent: HashMap::new(),
            nullifiers: HashMap::new(),
            next_seq: 0,
            bytes: 0,
            max_bytes,
        }
    }

    /// Serialized bytes of the pooled transactions.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// The pooled transactions in the order they arrived. (Every input
    /// spends a confirmed output, so any order loads; arrival order would
    /// also put a parent before its child.)
    pub fn in_arrival_order(&self) -> Vec<&Transaction> {
        let mut v: Vec<&PoolEntry> = self.txs.values().collect();
        v.sort_by_key(|e| e.seq);
        v.into_iter().map(|e| &e.tx).collect()
    }

    fn remove(&mut self, txid: &Hash512) {
        if let Some(e) = self.txs.remove(txid) {
            for i in &e.tx.inputs {
                self.spent.remove(&i.prev);
            }
            for n in e.tx.nullifiers() {
                self.nullifiers.remove(&n);
            }
            self.bytes -= e.size;
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Whether a pooled transaction holds `nullifier` (a claimed snapshot
    /// entry or a one-time leaf).
    pub fn holds_nullifier(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains_key(nullifier)
    }

    /// Whether a pooled transaction spends `op`.
    pub fn spends(&self, op: &OutPoint) -> bool {
        self.spent.contains_key(op)
    }

    pub fn contains(&self, txid: &Hash512) -> bool {
        self.txs.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash512) -> Option<&Transaction> {
        self.txs.get(txid).map(|e| &e.tx)
    }

    /// A pooled transaction with its entry's sequence number, which is
    /// unique to this entry: a cache keyed by `(txid, seq)` never serves a
    /// transaction that has since left the pool.
    pub fn get_entry(&self, txid: &Hash512) -> Option<(&Transaction, u64)> {
        self.txs.get(txid).map(|e| (&e.tx, e.seq))
    }

    pub fn add(&mut self, tx: Transaction, chain: &mut Chain) -> Result<Hash512, MempoolError> {
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::AlreadyKnown);
        }
        if let Some(i) = tx.inputs.iter().find(|i| self.spent.contains_key(&i.prev)) {
            return Err(MempoolError::Conflict(i.prev));
        }
        if let Some(c) = &tx.claim
            && self.nullifiers.contains_key(&c.entry.nullifier())
        {
            return Err(MempoolError::ConflictingClaim);
        }
        if tx
            .one_time_nullifiers()
            .iter()
            .any(|n| self.nullifiers.contains_key(n))
        {
            return Err(MempoolError::ConflictingLeaf);
        }
        let size = tx.serialized_size();
        let limit = crate::miner::template_budget(chain.params());
        if size > limit {
            return Err(MempoolError::TooLargeForBlock { bytes: size, limit });
        }
        if size > self.max_bytes {
            return Err(MempoolError::Full);
        }
        let fee = chain
            .check_transaction(&tx)
            .map_err(MempoolError::Invalid)?;
        // Over budget: evict the lowest-rate entries, but only if each pays
        // less than this one; otherwise this one doesn't get in.
        if self.bytes + size > self.max_bytes {
            let mut by_rate: Vec<(&Hash512, &PoolEntry)> = self.txs.iter().collect();
            by_rate.sort_by(|(_, a), (_, b)| {
                (a.fee as u128 * b.size as u128).cmp(&(b.fee as u128 * a.size as u128))
            });
            let mut freed = 0;
            let mut evict = vec![];
            for (id, e) in by_rate {
                if self.bytes - freed + size <= self.max_bytes {
                    break;
                }
                if !lower_rate((e.fee, e.size), (fee, size)) {
                    return Err(MempoolError::Full);
                }
                freed += e.size;
                evict.push(*id);
            }
            for id in evict {
                self.remove(&id);
            }
        }
        for i in &tx.inputs {
            self.spent.insert(i.prev, txid);
        }
        for n in tx.nullifiers() {
            self.nullifiers.insert(n, txid);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.bytes += size;
        self.txs.insert(txid, PoolEntry { tx, fee, size, seq });
        Ok(txid)
    }

    /// Highest fee-rate transactions fitting in `max_bytes`.
    pub fn select(&self, max_bytes: usize) -> Vec<Transaction> {
        let mut entries: Vec<&PoolEntry> = self.txs.values().collect();
        entries.sort_by(|a, b| {
            // a.fee/a.size > b.fee/b.size  <=>  a.fee*b.size > b.fee*a.size
            (b.fee as u128 * a.size as u128).cmp(&(a.fee as u128 * b.size as u128))
        });
        let mut used = 0;
        let mut out = vec![];
        for e in entries {
            if used + e.size <= max_bytes {
                used += e.size;
                out.push(e.tx.clone());
            }
        }
        out
    }

    /// Drop transactions that were confirmed, whose inputs are gone, one of
    /// whose nullifiers (a claimed entry, a one-time leaf) is now recorded
    /// on chain, or that the next block could no longer include (a policy
    /// timelock a reorg took back out of reach).
    /// Returns the transactions removed, for a caller that can tell which
    /// might become valid again (a child of a parent a reorganisation took
    /// off the chain).
    pub fn sync_with_chain(&mut self, chain: &Chain) -> Vec<Transaction> {
        let stale: HashSet<Hash512> = self
            .txs
            .iter()
            .filter(|(_, e)| {
                e.tx.inputs.iter().any(|i| chain.utxo(&i.prev).is_none())
                    || e.tx.nullifiers().iter().any(|n| chain.is_nullified(n))
                    || !chain.inputs_valid_for_next_block(&e.tx)
            })
            .map(|(h, _)| *h)
            .collect();
        let mut removed = vec![];
        for h in stale {
            if let Some(e) = self.txs.get(&h) {
                removed.push(e.tx.clone());
            }
            self.remove(&h);
        }
        removed
    }

    /// Save the pool to `path` for a chain with ID `chain_id`: a magic and
    /// version, the chain ID, the transactions (with witnesses) in arrival
    /// order, and a checksum; written atomically (a temporary file, flushed,
    /// renamed over), owner-only. Returns how many were saved.
    pub fn save(&self, path: &Path, chain_id: &Hash512) -> io::Result<usize> {
        let txs: Vec<Transaction> = self.in_arrival_order().into_iter().cloned().collect();
        write_file(path, chain_id, &txs)?;
        Ok(txs.len())
    }

    /// Load a file [`Self::save`] wrote into this pool, each transaction
    /// checked against `chain` exactly as a new one ([`Self::add`]): those
    /// no longer valid are skipped and counted. The whole file is refused,
    /// and nothing added, if it is larger than the pool's budget allows,
    /// not a mempool file of this version, saved for another chain, or
    /// truncated or damaged.
    pub fn load(&mut self, path: &Path, chain: &mut Chain) -> Result<LoadReport, LoadError> {
        use std::io::Read;
        // One handle, read through a limit: the size checked is the size
        // read. The transactions, their length prefixes, the header and
        // checksum fit in this.
        let limit = self.max_bytes as u64 + self.max_bytes as u64 / 8 + 1024;
        let file = std::fs::File::open(path).map_err(LoadError::Io)?;
        let len = file.metadata().map_err(LoadError::Io)?.len();
        if len > limit {
            return Err(LoadError::TooLarge(len));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(LoadError::Io)?;
        if bytes.len() as u64 > limit {
            return Err(LoadError::TooLarge(bytes.len() as u64));
        }
        if bytes.len() < FILE_MAGIC.len() + 1 + 64 + 64 {
            return Err(LoadError::Corrupt("truncated"));
        }
        let (body, check) = bytes.split_at(bytes.len() - 64);
        if &body[..FILE_MAGIC.len()] != FILE_MAGIC {
            return Err(LoadError::Corrupt("not a mempool file"));
        }
        if body[FILE_MAGIC.len()] != FILE_VERSION {
            return Err(LoadError::Corrupt("unknown version"));
        }
        if tagged_hash("BQPCOIN/mempool-file/v1", &[body]).as_bytes() != check {
            return Err(LoadError::Corrupt("checksum mismatch"));
        }
        let bad = |_: DecodeError| LoadError::Corrupt("layout");
        let entries = &body[FILE_MAGIC.len() + 1..];
        // The framing first, allocating nothing: every length fits and
        // nothing trails.
        let mut r = Reader::new(entries);
        if Hash512(r.array().map_err(bad)?) != *chain.chain_id() {
            return Err(LoadError::WrongChain);
        }
        let n = r.count(1).map_err(bad)?;
        for _ in 0..n {
            let l = r.varint().map_err(bad)?;
            r.take(usize::try_from(l).map_err(|_| LoadError::Corrupt("layout"))?)
                .map_err(bad)?;
        }
        r.finish().map_err(bad)?;
        // Then every transaction decodes, each one dropped as soon as it
        // has: a bad one refuses the whole file, the pool untouched, and no
        // more than one decoded transaction is held at a time.
        let decode_all = |add: &mut dyn FnMut(Transaction)| -> Result<(), LoadError> {
            let mut r = Reader::new(entries);
            r.array::<64>().map_err(bad)?;
            r.count(1).map_err(bad)?;
            for _ in 0..n {
                let raw = r.bytes().map_err(bad)?;
                add(Transaction::from_bytes(&raw).map_err(|_| LoadError::Corrupt("transaction"))?);
            }
            Ok(())
        };
        decode_all(&mut |_| {})?;
        // Replayed from the same bytes, one at a time, through admission.
        let mut report = LoadReport::default();
        decode_all(&mut |tx| match self.add(tx, chain) {
            Ok(_) => report.accepted += 1,
            Err(_) => report.rejected += 1,
        })?;
        Ok(report)
    }
}

/// Transactions refused only because of where the chain is: an input not
/// there yet (a peer announced its pool before we had its blocks), a
/// coinbase not yet mature, a policy timelock not yet reached. They are
/// kept, not dropped, and tried again at every new tip
/// ([`Deferred::retry`]) until they enter the pool, fail for another
/// reason, or expire. Bounded in bytes (the oldest go first) and in age.
pub struct Deferred {
    /// In arrival order: txid, transaction, size, the height it expires at.
    txs: std::collections::VecDeque<(Hash512, Transaction, usize, u32)>,
    ids: HashSet<Hash512>,
    bytes: usize,
    max_bytes: usize,
}

/// Deferred transactions' byte budget.
pub const DEFERRED_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Blocks a deferred transaction is kept (past a mainnet coinbase's
/// maturity of 100).
pub const DEFERRED_BLOCKS: u32 = 200;

impl Default for Deferred {
    fn default() -> Self {
        Self::with_max_bytes(DEFERRED_MAX_BYTES)
    }
}

impl Deferred {
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Deferred {
            txs: Default::default(),
            ids: HashSet::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// Whether `e` is a refusal that more blocks can lift.
    pub fn is_height_dependent(e: &MempoolError) -> bool {
        matches!(
            e,
            MempoolError::Invalid(
                ChainError::MissingInput(_)
                    | ChainError::ImmatureCoinbaseSpend(_)
                    | ChainError::TimelockNotReached
            )
        )
    }

    pub fn contains(&self, txid: &Hash512) -> bool {
        self.ids.contains(txid)
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Keep `tx` (refused for a height-dependent reason at `height`) for
    /// [`DEFERRED_BLOCKS`] more blocks, evicting the oldest to stay within
    /// budget.
    pub fn defer(&mut self, tx: Transaction, height: u32) {
        let id = tx.txid();
        let size = tx.serialized_size();
        if size > self.max_bytes || self.ids.contains(&id) {
            return;
        }
        while self.bytes + size > self.max_bytes {
            let (old, _, s, _) = self.txs.pop_front().expect("bytes > 0");
            self.ids.remove(&old);
            self.bytes -= s;
        }
        self.ids.insert(id);
        self.bytes += size;
        self.txs
            .push_back((id, tx, size, height.saturating_add(DEFERRED_BLOCKS)));
    }

    /// At a new tip: try each deferred transaction whose inputs the next
    /// block could now take (a state-only check first, then full
    /// admission). Returns those that entered `pool`. Expired ones, and
    /// ones refused now for another reason, are dropped.
    pub fn retry(&mut self, chain: &mut Chain, pool: &mut Mempool) -> Vec<Hash512> {
        let height = chain.height();
        let mut entered = vec![];
        let mut keep = std::collections::VecDeque::new();
        for (id, tx, size, expires) in std::mem::take(&mut self.txs) {
            let gone = |d: &mut Self| {
                d.ids.remove(&id);
                d.bytes -= size;
            };
            if height >= expires || pool.contains(&id) {
                gone(self);
                continue;
            }
            if !chain.inputs_valid_for_next_block(&tx) {
                keep.push_back((id, tx, size, expires));
                continue;
            }
            match pool.add(tx.clone(), chain) {
                Ok(_) => {
                    gone(self);
                    entered.push(id);
                }
                Err(e) if Self::is_height_dependent(&e) => keep.push_back((id, tx, size, expires)),
                Err(_) => gone(self),
            }
        }
        self.txs = keep;
        entered
    }
}
