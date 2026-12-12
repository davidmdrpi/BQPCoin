//! Block-tree storage, full validation, UTXO set and fork choice.
//!
//! Fork choice is "most cumulative work". Side-branch blocks are stored
//! after context-free and header checks, and fully validated only when
//! they become part of the best chain; a failed reorganisation is rolled
//! back and the offending block (and its descendants) marked invalid.
//!
//! Persistence: see [`crate::store`]. In memory the chain holds headers,
//! the active chain and the UTXO set; bodies and undo data live in the
//! store. Each `submit_block` ends with one atomic commit of the final
//! state of everything it changed. If storage ever fails, the chain stops
//! accepting work, because memory may then be ahead of disk; a restart
//! reloads the last committed state.

use crate::block::{Block, BlockHeader, Target, merkle_root, work_for_target};
use crate::bounded::BoundedSet;
use crate::crypto::{Address, PublicKey};
use crate::hash::{Hash512, tagged_hash};
use crate::params::{Params, ParamsError};
use crate::pow;
use crate::store::{
    Batch, ClosedStore, DiskStore, FORMAT_VERSION, IndexEntry, META_CHAIN_ID, META_CONSENSUS,
    META_FORMAT, MemStore, Status, Store, StoreError, Undo, UndoOp,
};
use crate::tx::{
    Amount, CLAIM_TX_VERSION, MAX_MONEY, OutPoint, TX_VERSION, Transaction, TxOut, Witness,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

/// Maximum amount a block's time may be ahead of the local clock.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoEntry {
    pub output: TxOut,
    pub height: u32,
    pub coinbase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The node is shutting down: no more blocks are taken (not a
    /// consensus rule).
    ShuttingDown,
    Orphan,
    ParentInvalid,
    BadProofOfWork,
    BadTarget,
    TimeTooOld,
    TimeTooNew,
    BadMerkleRoot,
    BlockTooLarge,
    NoCoinbase,
    MultipleCoinbase,
    BadCoinbaseHeight,
    CoinbaseOverpays {
        allowed: Amount,
        claimed: Amount,
    },
    DuplicateTx,
    EmptyOutputs,
    ValueOutOfRange,
    DuplicateInput,
    MissingInput(OutPoint),
    ImmatureCoinbaseSpend(OutPoint),
    SchemeNotAllowed,
    AddressMismatch,
    BadSignature {
        tx: Hash512,
        input: usize,
    },
    InsufficientInputs,
    UnknownVersion,
    /// A claim on a network with no snapshot (`Params::snapshot_root`).
    ClaimsDisabled,
    /// A claim transaction with inputs, or a version that doesn't match
    /// whether it carries a claim.
    MalformedClaim,
    /// The claimed entry isn't in the snapshot.
    BadSnapshotProof,
    /// The snapshot entry was already claimed.
    AlreadyClaimed,
    /// A stateful key's one-time leaf already signed on chain.
    LeafReused,
    /// A policy witness is malformed, or its clause is.
    MalformedPolicy,
    /// A policy clause's timelock isn't reached by the spending block.
    TimelockNotReached,
    /// A policy clause's hashlock preimage is wrong.
    BadPreimage,
    /// One one-time leaf signs twice in a transaction or a block.
    DuplicateLeaf,
    /// Two transactions in one block claim the same entry.
    DuplicateClaim,
    /// The claim's proof is larger than `Params::max_claim_proof_bytes`.
    ClaimProofTooLarge,
    /// The claim's proof doesn't verify (for this entry, chain and txid).
    BadClaimProof {
        tx: Hash512,
    },
    /// A run of headers where one does not build on the previous one.
    DisconnectedHeaders,
    /// The block store failed. The chain refuses further work until the
    /// node restarts from the last committed state.
    Storage(String),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ChainError {}

/// Why a chain could not be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    InvalidParams(ParamsError),
    Store(StoreError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::InvalidParams(e) => e.fmt(f),
            OpenError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<StoreError> for OpenError {
    fn from(e: StoreError) -> Self {
        OpenError::Store(e)
    }
}

impl From<ParamsError> for OpenError {
    fn from(e: ParamsError) -> Self {
        OpenError::InvalidParams(e)
    }
}

impl From<StoreError> for ChainError {
    fn from(e: StoreError) -> Self {
        ChainError::Storage(e.0)
    }
}

/// What happened to a submitted block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    AlreadyKnown,
    /// Stored on a side branch with less work than the active chain.
    SideBranch,
    /// Became the new tip (possibly via a reorganisation of `reorg_depth`).
    NewTip {
        height: u32,
        reorg_depth: u32,
    },
}

/// A signature check to perform: (public key, message, signature).
pub(crate) struct SigJob<'a> {
    pk: &'a PublicKey,
    msg: Hash512,
    sig: &'a [u8],
    tx: Hash512,
    input: usize,
}

/// How many bytes of a reorganisation's losing-branch transactions a
/// [`Chain`] holds for the mempool to take back (two full blocks).
pub const DEFAULT_REORG_RECOVERY_BYTES: usize = 32 * 1024 * 1024;

/// Entry budgets of a [`Chain`]'s verification caches. An evicted entry is
/// only verified again, so these bound memory, never correctness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheCaps {
    /// Verified signature digests: ~65k fit several full blocks' inputs,
    /// mempool to block, and a reorg.
    pub signatures: usize,
    /// Verified claim proofs (a full block holds a few dozen).
    pub claims: usize,
    /// Headers whose PoW was verified during sync, ahead of their blocks:
    /// more than the pending headers plus the download window.
    pub pow: usize,
}

impl CacheCaps {
    pub const DEFAULT: CacheCaps = CacheCaps {
        signatures: 65_536,
        claims: 4_096,
        pow: 32_768,
    };
}

impl Default for CacheCaps {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Claim-proof verification work done by a [`Chain`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerificationStats {
    /// STARK verifications run (cache hits and claims rejected before
    /// verification don't count).
    pub proofs_verified: u64,
    /// The most worker threads one batch of claims has used.
    pub max_workers: usize,
}

/// A claim proof to verify.
pub(crate) struct ClaimJob<'a> {
    entry: crate::snapshot::SnapshotEntry,
    variant: crate::snapshot::ClaimVariant,
    context: Hash512,
    /// The proof's bytes (for the cache key) and the decoded proof.
    bytes: &'a [u8],
    proof: crate::stark::StarkProof,
    tx: Hash512,
}

/// What checking a transaction's inputs leaves to do: its fee, and the
/// expensive verifications.
pub(crate) struct InputChecks<'a> {
    fee: Amount,
    sigs: Vec<SigJob<'a>>,
    claim: Option<ClaimJob<'a>>,
}

pub struct Chain {
    params: Params,
    chain_id: Hash512,
    /// Block index: headers and metadata of every stored block.
    entries: HashMap<Hash512, IndexEntry>,
    /// Active chain: `active[h]` is the hash of the block at height `h`.
    active: Vec<Hash512>,
    utxos: HashMap<OutPoint, UtxoEntry>,
    /// One-time nullifiers: claimed snapshot entries and used LMS leaves.
    /// Their tags differ (`BQPCOIN/snapshot-nullifier/v1`,
    /// `BQPCOIN/lms-leaf/v1`), so the two kinds never collide.
    nullifiers: HashSet<Hash512>,
    store: Box<dyn Store>,
    // Changes not yet committed to the store.
    pending_blocks: HashMap<Hash512, Block>,
    pending_undo: HashMap<Hash512, Option<Undo>>,
    dirty_entries: HashSet<Hash512>,
    dirty_utxos: HashSet<OutPoint>,
    dirty_nullifiers: HashSet<Hash512>,
    active_dirty_from: Option<usize>,
    pending_meta: Vec<(&'static str, Vec<u8>)>,
    /// Set on the first storage failure.
    failed: Option<String>,
    /// Verified (pk, msg, sig) digests, so reorgs and mempool->block
    /// promotion don't repeat expensive SLH-DSA verifications. Bounded
    /// ([`CacheCaps`]): an evicted entry is simply verified again.
    sig_cache: BoundedSet<Hash512>,
    /// Signature verifications run (cache hits don't count).
    sigs_verified: u64,
    /// Verified claim proofs (by context and proof), likewise.
    claim_cache: BoundedSet<Hash512>,
    claim_stats: ClaimVerificationStats,
    /// Error from the most recent failed connection during fork choice.
    last_error: Option<ChainError>,
    /// Header hashes whose PoW was already verified (e.g. in parallel
    /// during header sync), so block submission doesn't evaluate it twice.
    pow_verified: BoundedSet<Hash512>,
    /// Block PoW evaluations run at submission (cache hits don't count).
    pow_evaluated: u64,
    /// Transactions of reorganised-out blocks, until taken, and their
    /// encoded size, within `reorg_recovery_bytes`.
    reorged_out: Vec<Transaction>,
    reorged_out_bytes: usize,
    reorg_recovery_bytes: usize,
    /// Headers examined by the header pre-checks (for tests: sync must
    /// check each header once, not re-check buffered runs).
    headers_prechecked: std::sync::atomic::AtomicU64,
}

/// One UTXO's encoding in the digest: outpoint (64-byte txid, 4-byte
/// index), value (8), address (64), height (4), coinbase flag (1), the
/// integers little-endian.
const UTXO_DIGEST_ENTRY: usize = 64 + 4 + 8 + 64 + 4 + 1;

impl Chain {
    /// An in-memory chain (nothing persists).
    ///
    /// # Panics
    /// If `params` fail [`Params::validate`]; use [`Chain::try_new`] to get
    /// an error instead.
    pub fn new(params: Params) -> Self {
        Self::try_new(params).unwrap_or_else(|e| panic!("{e}"))
    }

    /// An in-memory chain, rejecting unsupported parameters.
    pub fn try_new(params: Params) -> Result<Self, OpenError> {
        Self::with_store(params, Box::new(MemStore::default()))
    }

    /// Open (or create) a chain database at `path`. An existing database
    /// is loaded as-is, without re-validation; it must belong to the same
    /// network.
    pub fn open(params: Params, path: &Path) -> Result<Self, OpenError> {
        params.validate()?;
        Self::with_store(params, Box::new(DiskStore::open(path)?))
    }

    /// Construct a chain on any store. Parameters are validated first.
    pub fn with_store(params: Params, mut store: Box<dyn Store>) -> Result<Self, OpenError> {
        params.validate()?;
        let chain_id = params.chain_id();
        let snapshot = store.load(&chain_id)?;
        let mut chain = Chain {
            chain_id,
            params,
            entries: HashMap::new(),
            active: vec![],
            utxos: HashMap::new(),
            nullifiers: HashSet::new(),
            store,
            pending_blocks: HashMap::new(),
            pending_undo: HashMap::new(),
            dirty_entries: HashSet::new(),
            dirty_utxos: HashSet::new(),
            dirty_nullifiers: HashSet::new(),
            active_dirty_from: None,
            pending_meta: vec![],
            failed: None,
            sig_cache: BoundedSet::new(CacheCaps::DEFAULT.signatures),
            sigs_verified: 0,
            claim_cache: BoundedSet::new(CacheCaps::DEFAULT.claims),
            claim_stats: ClaimVerificationStats::default(),
            last_error: None,
            pow_verified: BoundedSet::new(CacheCaps::DEFAULT.pow),
            pow_evaluated: 0,
            reorged_out: vec![],
            reorged_out_bytes: 0,
            reorg_recovery_bytes: DEFAULT_REORG_RECOVERY_BYTES,
            headers_prechecked: std::sync::atomic::AtomicU64::new(0),
        };
        let genesis = genesis_block(&chain.params);
        let ghash = genesis.hash();
        match snapshot {
            Some(snap) => {
                chain.entries = snap.entries.into_iter().collect();
                chain.active = snap.active;
                chain.utxos = snap.utxos;
                chain.nullifiers = snap.nullifiers.into_iter().collect();
                if snap.consensus != chain.params.consensus_digest() {
                    return Err(StoreError(
                        "database was created under different consensus parameters".into(),
                    )
                    .into());
                }
                chain.check_loaded(&ghash)?;
            }
            None => {
                // Network, format and consensus commitment are committed
                // atomically with genesis (one transaction).
                chain.pending_meta = vec![
                    (META_CHAIN_ID, chain.chain_id.as_bytes().to_vec()),
                    (META_FORMAT, FORMAT_VERSION.to_le_bytes().to_vec()),
                    (
                        META_CONSENSUS,
                        chain.params.consensus_digest().as_bytes().to_vec(),
                    ),
                ];
                let work = work_for_target(genesis.header.target);
                chain.put_entry(
                    ghash,
                    IndexEntry {
                        header: genesis.header.clone(),
                        height: 0,
                        chain_work: work,
                        status: Status::Accepted,
                    },
                );
                chain.pending_blocks.insert(ghash, genesis);
                chain
                    .connect(ghash)
                    .map_err(|e| StoreError(format!("genesis: {e}")))?;
                chain.flush().map_err(|e| StoreError(e.to_string()))?;
            }
        }
        Ok(chain)
    }

    /// Consistency checks on a loaded snapshot.
    fn check_loaded(&self, genesis: &Hash512) -> Result<(), StoreError> {
        let bad = |m: &str| Err(StoreError(format!("inconsistent database: {m}")));
        if self.active.first() != Some(genesis) {
            return bad("genesis mismatch");
        }
        for (h, hash) in self.active.iter().enumerate() {
            match self.entries.get(hash) {
                Some(e) if e.height as usize == h && e.status == Status::Valid => {}
                _ => return bad("active chain does not match block index"),
            }
            if h > 0 && self.entries[hash].header.prev != self.active[h - 1] {
                return bad("active chain is not linked");
            }
        }
        Ok(())
    }

    /// Commit outstanding changes and release the store (e.g. on node
    /// shutdown). The chain is unusable afterwards.
    pub fn close(&mut self) {
        let _ = self.flush();
        self.store = Box::new(ClosedStore);
        self.failed = Some("chain closed".into());
    }

    // ------------------------------------------------------------------
    // State mutation helpers: every change is recorded for the next commit.
    // ------------------------------------------------------------------

    fn put_entry(&mut self, hash: Hash512, e: IndexEntry) {
        self.entries.insert(hash, e);
        self.dirty_entries.insert(hash);
    }

    fn set_status(&mut self, hash: &Hash512, status: Status) {
        self.entries.get_mut(hash).unwrap().status = status;
        self.dirty_entries.insert(*hash);
    }

    fn utxo_insert(&mut self, op: OutPoint, e: UtxoEntry) {
        self.utxos.insert(op, e);
        self.dirty_utxos.insert(op);
    }

    fn utxo_remove(&mut self, op: &OutPoint) -> Option<UtxoEntry> {
        self.dirty_utxos.insert(*op);
        self.utxos.remove(op)
    }

    fn nullify(&mut self, nullifier: Hash512) {
        self.nullifiers.insert(nullifier);
        self.dirty_nullifiers.insert(nullifier);
    }

    fn unnullify(&mut self, nullifier: &Hash512) {
        self.nullifiers.remove(nullifier);
        self.dirty_nullifiers.insert(*nullifier);
    }

    fn active_push(&mut self, hash: Hash512) {
        let at = self.active.len();
        self.active_dirty_from = Some(self.active_dirty_from.map_or(at, |f| f.min(at)));
        self.active.push(hash);
    }

    fn active_pop(&mut self) {
        self.active.pop();
        let at = self.active.len();
        self.active_dirty_from = Some(self.active_dirty_from.map_or(at, |f| f.min(at)));
    }

    fn storage_failed(&mut self, e: StoreError) -> ChainError {
        self.failed.get_or_insert_with(|| e.0.clone());
        ChainError::Storage(e.0)
    }

    /// The body of a stored block.
    fn body(&mut self, hash: &Hash512) -> Result<Block, ChainError> {
        if let Some(b) = self.pending_blocks.get(hash) {
            return Ok(b.clone());
        }
        match self.store.block(hash) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(self.storage_failed(StoreError(format!("missing block {hash:?}")))),
            Err(e) => Err(self.storage_failed(e)),
        }
    }

    fn take_undo(&mut self, hash: &Hash512) -> Result<Undo, ChainError> {
        let u = match self.pending_undo.get_mut(hash) {
            Some(slot) => slot.take(),
            None => match self.store.undo(hash) {
                Ok(u) => u,
                Err(e) => return Err(self.storage_failed(e)),
            },
        };
        self.pending_undo.insert(*hash, None);
        u.ok_or_else(|| self.storage_failed(StoreError(format!("missing undo {hash:?}"))))
    }

    /// Atomically commit everything changed since the last commit.
    fn flush(&mut self) -> Result<(), ChainError> {
        if let Some(f) = &self.failed {
            return Err(ChainError::Storage(f.clone()));
        }
        let mut batch = Batch {
            blocks: self.pending_blocks.drain().collect(),
            undo: self.pending_undo.drain().collect(),
            meta: std::mem::take(&mut self.pending_meta),
            ..Batch::default()
        };
        batch.entries = self
            .dirty_entries
            .drain()
            .map(|h| (h, self.entries[&h].clone()))
            .collect();
        batch.utxos = self
            .dirty_utxos
            .drain()
            .map(|op| (op, self.utxos.get(&op).cloned()))
            .collect();
        batch.nullifiers = self
            .dirty_nullifiers
            .drain()
            .map(|n| (n, self.nullifiers.contains(&n)))
            .collect();
        if let Some(from) = self.active_dirty_from.take() {
            batch.active_from = Some(from as u32);
            batch.active_tail = self.active[from..].to_vec();
        }
        self.store.commit(batch).map_err(|e| self.storage_failed(e))
    }

    pub fn params(&self) -> &Params {
        &self.params
    }
    pub fn chain_id(&self) -> &Hash512 {
        &self.chain_id
    }
    pub fn height(&self) -> u32 {
        (self.active.len() - 1) as u32
    }
    pub fn tip(&self) -> Hash512 {
        *self.active.last().unwrap()
    }
    pub fn tip_header(&self) -> &BlockHeader {
        &self.entries[&self.tip()].header
    }
    pub fn tip_work(&self) -> u128 {
        self.entries[&self.tip()].chain_work
    }
    /// Cumulative work of the chain ending at a stored block.
    pub fn work_of(&self, hash: &Hash512) -> Option<u128> {
        self.entries.get(hash).map(|e| e.chain_work)
    }
    /// The active-chain block at `height`, read from the store.
    pub fn block_at(&self, height: u32) -> Option<Block> {
        self.active.get(height as usize).and_then(|h| self.block(h))
    }
    /// Any stored block, read from the store (`None` if unknown or on a
    /// read error).
    pub fn block(&self, hash: &Hash512) -> Option<Block> {
        if !self.entries.contains_key(hash) {
            return None;
        }
        if let Some(b) = self.pending_blocks.get(hash) {
            return Some(b.clone());
        }
        self.store.block(hash).ok().flatten()
    }
    /// Header of any stored block.
    pub fn header(&self, hash: &Hash512) -> Option<&BlockHeader> {
        self.entries.get(hash).map(|e| &e.header)
    }
    pub fn utxo(&self, op: &OutPoint) -> Option<&UtxoEntry> {
        self.utxos.get(op)
    }
    /// Whether the snapshot entry with this nullifier (the hash of its BTC
    /// outpoint) was claimed on the active chain.
    pub fn is_claimed(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Whether `tx`'s inputs would still be valid in the next block, as far
    /// as the chain's state decides: its inputs unspent and mature, its
    /// nullifiers unrecorded, and its policies' timelocks still reached,
    /// which a reorg to a lower height or earlier time can undo. Signatures
    /// and claim proofs don't depend on the chain, so this neither verifies
    /// nor prepares them: it is cheap enough to run on every pooled
    /// transaction at each new tip.
    pub fn inputs_valid_for_next_block(&self, tx: &Transaction) -> bool {
        check_tx_inputs(
            Checks::StateOnly,
            tx,
            self.height() + 1,
            self.median_time_past(&self.tip()),
            &self.params,
            &self.chain_id,
            |op| self.utxos.get(op).cloned(),
            |n| self.nullifiers.contains(n),
        )
        .is_ok()
    }

    /// Whether a one-time nullifier (a claimed entry or a used leaf) is
    /// recorded on the active chain.
    pub fn is_nullified(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Whether one-time key `leaf` of the stateful key `pk` has signed on
    /// the active chain. Such a leaf can never sign again.
    pub fn is_leaf_used(&self, pk: &crate::crypto::PublicKey, leaf: u32) -> bool {
        pk.leaf_nullifier(leaf)
            .is_some_and(|n| self.nullifiers.contains(&n))
    }

    /// Claim-proof verification work done so far (for monitoring and tests).
    /// Replace the verification caches with empty ones of these budgets.
    pub fn set_cache_caps(&mut self, caps: CacheCaps) {
        self.sig_cache = BoundedSet::new(caps.signatures);
        self.claim_cache = BoundedSet::new(caps.claims);
        self.pow_verified = BoundedSet::new(caps.pow);
    }

    /// Entries held by the (signature, claim, PoW) caches.
    pub fn cache_sizes(&self) -> (usize, usize, usize) {
        (
            self.sig_cache.len(),
            self.claim_cache.len(),
            self.pow_verified.len(),
        )
    }

    /// Signature verifications run so far, passed or failed (cache hits
    /// don't count).
    pub fn signatures_verified(&self) -> u64 {
        self.sigs_verified
    }

    /// Block PoW evaluations run at submission so far (a header already
    /// checked during sync is a cache hit, consumed by its block).
    pub fn pow_evaluated(&self) -> u64 {
        self.pow_evaluated
    }

    pub fn claim_verification_stats(&self) -> ClaimVerificationStats {
        self.claim_stats
    }

    pub fn utxo_count(&self) -> usize {
        self.utxos.len()
    }
    /// Order-independent digest of the full UTXO set: SHAKE256 over the
    /// entries sorted by outpoint. Lets two nodes, or one node before and
    /// after a restart, check that they agree on the ledger.
    ///
    /// The entries are sorted by reference (16 bytes each) and their 145
    /// encoded bytes each stream into the sponge through a stack buffer: no
    /// copy of the set's encoding (145 bytes per entry, about 138 MiB at a
    /// million) is ever built. The digest is the same as
    /// [`Self::utxo_digest_reference`]'s, which builds it.
    pub fn utxo_digest(&self) -> Hash512 {
        let mut v: Vec<(&OutPoint, &UtxoEntry)> = self.utxos.iter().collect();
        v.sort_unstable_by_key(|(op, _)| **op);
        let mut h = crate::hash::TaggedHasher::new("BQPCOIN/utxo-digest/v1");
        // A few entries at a time (4,640 bytes on the stack), so the sponge
        // is fed in long runs rather than one call per entry.
        const BATCH: usize = 32;
        let mut buf = [0u8; UTXO_DIGEST_ENTRY * BATCH];
        let mut used = 0;
        for (op, u) in v {
            let e = &mut buf[used..used + UTXO_DIGEST_ENTRY];
            e[..64].copy_from_slice(op.txid.as_bytes());
            e[64..68].copy_from_slice(&op.index.to_le_bytes());
            e[68..76].copy_from_slice(&u.output.value.to_le_bytes());
            e[76..140].copy_from_slice(u.output.address.0.as_bytes());
            e[140..144].copy_from_slice(&u.height.to_le_bytes());
            e[144] = u.coinbase as u8;
            used += UTXO_DIGEST_ENTRY;
            if used == buf.len() {
                h.update(&buf);
                used = 0;
            }
        }
        h.update(&buf[..used]);
        h.finalize()
    }

    /// [`Self::utxo_digest`] as it was first written: the whole set encoded
    /// into one buffer, then hashed. For tests and measurements only,
    /// pinning the streaming version to the same digest.
    #[doc(hidden)]
    pub fn utxo_digest_reference(&self) -> Hash512 {
        let mut v: Vec<_> = self.utxos.iter().collect();
        v.sort_by_key(|(op, _)| **op);
        let mut w = crate::encoding::Writer::new();
        for (op, u) in v {
            w.raw(op.txid.as_bytes())
                .u32(op.index)
                .u64(u.output.value)
                .raw(u.output.address.0.as_bytes())
                .u32(u.height)
                .u8(u.coinbase as u8);
        }
        tagged_hash("BQPCOIN/utxo-digest/v1", &[&w.buf])
    }
    /// Every address holding an unspent output: one pass over the UTXO
    /// set, for checks of many addresses (a wallet's discovery).
    pub fn funded_addresses(&self) -> HashSet<Address> {
        self.utxos.values().map(|u| u.output.address).collect()
    }

    pub fn utxos_for<'a>(
        &'a self,
        addrs: &'a HashSet<Address>,
    ) -> impl Iterator<Item = (&'a OutPoint, &'a UtxoEntry)> + 'a {
        self.utxos
            .iter()
            .filter(|(_, u)| addrs.contains(&u.output.address))
    }

    /// Target required for a block building on the current tip.
    pub fn next_target(&self) -> Target {
        self.expected_target(&self.tip())
    }

    /// Minimum timestamp for a block building on the current tip.
    pub fn next_min_time(&self) -> u64 {
        self.median_time_past(&self.tip()) + 1
    }

    // ------------------------------------------------------------------
    // Sync helpers
    // ------------------------------------------------------------------

    /// Whether a block with this hash is stored (in any branch).
    pub fn contains(&self, hash: &Hash512) -> bool {
        self.entries.contains_key(hash)
    }

    pub fn height_of(&self, hash: &Hash512) -> Option<u32> {
        self.entries.get(hash).map(|e| e.height)
    }

    /// Block locator: the last 10 active-chain hashes, then exponentially
    /// sparser ones back to genesis.
    pub fn locator(&self) -> Vec<Hash512> {
        let mut out = vec![];
        let mut h = self.height() as i64;
        let mut step = 1i64;
        while h > 0 {
            out.push(self.active[h as usize]);
            if out.len() >= 10 {
                step *= 2;
            }
            h -= step;
        }
        out.push(self.active[0]);
        out
    }

    /// Height of the first locator entry on our active chain (0 if none).
    pub fn find_fork(&self, locator: &[Hash512]) -> u32 {
        locator
            .iter()
            .find(|h| self.entries.contains_key(h) && self.is_active(h))
            .map(|h| self.entries[h].height)
            .unwrap_or(0)
    }

    /// Up to `max` active-chain headers after `height`.
    pub fn headers_after(&self, height: u32, max: usize) -> Vec<BlockHeader> {
        self.active
            .iter()
            .skip(height as usize + 1)
            .take(max)
            .map(|h| self.entries[h].header.clone())
            .collect()
    }

    /// Cheap checks on a run of headers extending a stored block, done
    /// before spending any PoW evaluations on them: version, target range,
    /// continuity, and the exact expected target and timestamp rule for the
    /// first header. For later headers, whose ancestors aren't stored yet,
    /// the target must equal its parent's except at retarget boundaries,
    /// where it must lie within the 4× clamp. Full validation still happens
    /// when each block is submitted.
    pub fn precheck_headers(&self, hs: &[BlockHeader]) -> Result<(), ChainError> {
        let Some(first) = hs.first() else {
            return Ok(());
        };
        let parent_height = self.height_of(&first.prev).ok_or(ChainError::Orphan)?;
        if self.has_invalid_ancestry(&first.prev) {
            return Err(ChainError::ParentInvalid);
        }
        self.check_header_basic(first)?;
        self.check_header_context(first, None)?;
        self.count_prechecked(1);
        self.precheck_extension(first, parent_height + 1, &hs[1..])
    }

    /// Pre-check headers `hs` that continue an already pre-checked run
    /// ending in `prev` at height `prev_height`: continuity and target
    /// rules, each header relative to its predecessor. Lets sync check a
    /// buffered branch page by page in linear total work, without
    /// re-checking what came before.
    pub fn precheck_extension(
        &self,
        prev: &BlockHeader,
        prev_height: u32,
        hs: &[BlockHeader],
    ) -> Result<(), ChainError> {
        let mut prev = prev;
        for (i, h) in hs.iter().enumerate() {
            self.count_prechecked(1);
            self.check_header_basic(h)?;
            if h.prev != prev.hash() {
                return Err(ChainError::DisconnectedHeaders);
            }
            let height = prev_height + 1 + i as u32;
            let ok = if height.is_multiple_of(self.params.retarget_interval) {
                // Bounds from the same function full validation uses.
                let (hardest, easiest) = self.params.retarget_bounds(prev.target, height);
                (hardest..=easiest).contains(&h.target)
            } else {
                h.target == prev.target
            };
            if !ok {
                return Err(ChainError::BadTarget);
            }
            prev = h;
        }
        Ok(())
    }

    fn count_prechecked(&self, n: u64) {
        self.headers_prechecked
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Total headers examined by the pre-checks so far.
    #[doc(hidden)]
    pub fn headers_prechecked(&self) -> u64 {
        self.headers_prechecked
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether this header's PoW has already been verified (and not yet
    /// consumed by block submission).
    pub fn is_pow_verified(&self, hash: &Hash512) -> bool {
        self.pow_verified.contains(hash)
    }

    /// Record headers whose PoW the caller has verified.
    pub fn mark_pow_verified(&mut self, hashes: impl IntoIterator<Item = Hash512>) {
        for h in hashes {
            self.pow_verified.insert(h);
        }
    }

    // ------------------------------------------------------------------
    // Block submission
    // ------------------------------------------------------------------

    /// Submit a block. `now` is the local clock (seconds since epoch); pass
    /// `None` to skip the future-time check (e.g. when replaying).
    pub fn submit_block(&mut self, block: Block, now: Option<u64>) -> Result<Accepted, ChainError> {
        if let Some(f) = &self.failed {
            return Err(ChainError::Storage(f.clone()));
        }
        let hash = block.hash();
        if self.entries.contains_key(&hash) {
            return Ok(Accepted::AlreadyKnown);
        }
        // Cheapest checks first: PoW evaluation is deliberately expensive,
        // so a header must pass every context check before we pay for it.
        self.check_header_basic(&block.header)?;
        let parent = self
            .entries
            .get(&block.header.prev)
            .ok_or(ChainError::Orphan)?;
        if self.has_invalid_ancestry(&block.header.prev) {
            return Err(ChainError::ParentInvalid);
        }
        let height = parent.height + 1;
        let parent_work = parent.chain_work;
        self.check_header_context(&block.header, now)?;
        if !self.pow_verified.remove(&hash) {
            self.pow_evaluated += 1;
            if !pow::meets_target(&block.header, &self.params.pow) {
                return Err(ChainError::BadProofOfWork);
            }
        }
        self.check_block_body(&block)?;

        let work = parent_work.saturating_add(work_for_target(block.header.target));
        self.put_entry(
            hash,
            IndexEntry {
                header: block.header.clone(),
                height,
                chain_work: work,
                status: Status::Accepted,
            },
        );
        self.pending_blocks.insert(hash, block);

        let before = self.tip();
        self.last_error = None;
        self.activate_best_chain();
        let result = if self.entries[&hash].status == Status::Invalid {
            Err(self.last_error.take().unwrap_or(ChainError::ParentInvalid))
        } else if self.tip() == before {
            Ok(Accepted::SideBranch)
        } else {
            let reorg_depth = self.entries[&before].height - self.fork_height(&before);
            Ok(Accepted::NewTip {
                height: self.height(),
                reorg_depth,
            })
        };
        // One atomic commit per submitted block, whatever the outcome.
        self.flush()?;
        result
    }

    /// Header checks that need no chain context.
    fn check_header_basic(&self, h: &BlockHeader) -> Result<(), ChainError> {
        if h.version != 1 {
            return Err(ChainError::UnknownVersion);
        }
        if h.target == 0 || h.target > self.params.pow_limit {
            return Err(ChainError::BadTarget);
        }
        Ok(())
    }

    /// Body checks that need no chain context.
    fn check_block_body(&self, block: &Block) -> Result<(), ChainError> {
        let h = &block.header;
        if block.to_bytes().len() > self.params.max_block_bytes {
            return Err(ChainError::BlockTooLarge);
        }
        let first = block.txs.first().ok_or(ChainError::NoCoinbase)?;
        if !first.is_coinbase() {
            return Err(ChainError::NoCoinbase);
        }
        if block.txs[1..].iter().any(|t| t.is_coinbase()) {
            return Err(ChainError::MultipleCoinbase);
        }
        let mut txids = HashSet::new();
        let mut spends = HashSet::new();
        let mut claims = HashSet::new();
        for tx in &block.txs {
            check_tx_sanity(tx)?;
            if !txids.insert(tx.txid()) {
                return Err(ChainError::DuplicateTx);
            }
            for i in &tx.inputs {
                if !spends.insert(i.prev) {
                    return Err(ChainError::DuplicateInput);
                }
            }
            if let Some(c) = &tx.claim
                && !claims.insert(c.entry.nullifier())
            {
                return Err(ChainError::DuplicateClaim);
            }
            for n in tx.one_time_nullifiers() {
                if !claims.insert(n) {
                    return Err(ChainError::DuplicateLeaf);
                }
            }
        }
        let leaves: Vec<_> = block.txs.iter().map(|t| t.wtxid()).collect();
        if merkle_root(&leaves) != h.merkle_root {
            return Err(ChainError::BadMerkleRoot);
        }
        Ok(())
    }

    fn check_header_context(&self, h: &BlockHeader, now: Option<u64>) -> Result<(), ChainError> {
        if h.target != self.expected_target(&h.prev) {
            return Err(ChainError::BadTarget);
        }
        if h.time <= self.median_time_past(&h.prev) {
            return Err(ChainError::TimeTooOld);
        }
        if let Some(now) = now
            && h.time > now + MAX_FUTURE_BLOCK_TIME
        {
            return Err(ChainError::TimeTooNew);
        }
        Ok(())
    }

    /// Target required for a child of `parent`.
    pub fn expected_target(&self, parent: &Hash512) -> Target {
        let p = &self.entries[parent];
        let height = p.height + 1;
        let interval = self.params.retarget_interval;
        if !height.is_multiple_of(interval) {
            return p.header.target;
        }
        // The window never starts at genesis (see Params::retarget_intervals).
        let start = (height - interval).max(1);
        let first = self.ancestor(parent, start);
        let span = p
            .header
            .time
            .saturating_sub(self.entries[&first].header.time);
        let intervals = self.params.retarget_intervals(height);
        debug_assert_eq!(intervals, p.height - start);
        self.params.next_target(p.header.target, span, intervals)
    }

    /// Median of the last `median_time_span` block times ending at `hash`.
    pub fn median_time_past(&self, hash: &Hash512) -> u64 {
        let mut times = vec![];
        let mut h = *hash;
        for _ in 0..self.params.median_time_span {
            let e = &self.entries[&h];
            times.push(e.header.time);
            if e.height == 0 {
                break;
            }
            h = e.header.prev;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn ancestor(&self, hash: &Hash512, height: u32) -> Hash512 {
        let mut h = *hash;
        loop {
            let e = &self.entries[&h];
            if e.height == height {
                return h;
            }
            // Fast path once we're on the active chain.
            if self.active.get(e.height as usize) == Some(&h) {
                return self.active[height as usize];
            }
            h = e.header.prev;
        }
    }

    fn is_active(&self, hash: &Hash512) -> bool {
        let e = &self.entries[hash];
        self.active.get(e.height as usize) == Some(hash)
    }

    fn fork_height(&self, hash: &Hash512) -> u32 {
        let mut h = *hash;
        while !self.is_active(&h) {
            h = self.entries[&h].header.prev;
        }
        self.entries[&h].height
    }

    fn has_invalid_ancestry(&self, hash: &Hash512) -> bool {
        let mut h = *hash;
        loop {
            let e = &self.entries[&h];
            if e.status == Status::Invalid {
                return true;
            }
            if e.status == Status::Valid || e.height == 0 {
                return false;
            }
            h = e.header.prev;
        }
    }

    // ------------------------------------------------------------------
    // Fork choice
    // ------------------------------------------------------------------

    fn activate_best_chain(&mut self) {
        loop {
            let tip_work = self.tip_work();
            let mut candidates: Vec<(u128, Hash512)> = self
                .entries
                .iter()
                .filter(|(_, e)| e.chain_work > tip_work && e.status != Status::Invalid)
                .map(|(h, e)| (e.chain_work, *h))
                .collect();
            candidates.sort_unstable_by(|a, b| b.cmp(a));
            let Some(&(_, best)) = candidates
                .iter()
                .find(|(_, h)| !self.has_invalid_ancestry(h))
            else {
                return;
            };
            // On failure the offending block is marked invalid and the old
            // chain restored; loop to consider the next-best candidate.
            if let Err(ChainError::Storage(_)) = self.reorganize_to(best) {
                return;
            }
        }
    }

    fn reorganize_to(&mut self, new_tip: Hash512) -> Result<(), ChainError> {
        let mut path = vec![];
        let mut h = new_tip;
        while !self.is_active(&h) {
            path.push(h);
            h = self.entries[&h].header.prev;
        }
        let fork_height = self.entries[&h].height as usize;

        let mut disconnected = vec![];
        while self.active.len() - 1 > fork_height {
            let tip = self.tip();
            self.disconnect(tip)?;
            disconnected.push(tip);
        }

        for (connected, hash) in path.iter().rev().enumerate() {
            match self.connect(*hash) {
                Ok(()) => {}
                Err(e @ ChainError::Storage(_)) => return Err(e),
                Err(e) => {
                    self.set_status(hash, Status::Invalid);
                    self.last_error = Some(e.clone());
                    for _ in 0..connected {
                        let tip = self.tip();
                        self.disconnect(tip)?;
                    }
                    for old in disconnected.iter().rev() {
                        if let Err(re) = self.connect(*old) {
                            // A block that connected before must connect
                            // again; anything else means corrupted state.
                            return Err(self.storage_failed(StoreError(format!(
                                "previously valid block failed to reconnect: {re}"
                            ))));
                        }
                    }
                    return Err(e);
                }
            }
        }
        // The disconnected blocks' transactions, oldest block first, for
        // the mempool to take back (those the new branch confirmed or
        // conflicts with are refused there). Within a byte budget: a deep
        // reorg's losing branch is read a block at a time and stops being
        // collected once the budget is spent (oldest first, so parents
        // come before the children that spend them).
        'blocks: for old in disconnected.iter().rev() {
            let Ok(b) = self.body(old) else { continue };
            for t in b.txs.into_iter().filter(|t| !t.is_coinbase()) {
                let size = t.to_bytes().len();
                if self.reorged_out_bytes + size > self.reorg_recovery_bytes {
                    break 'blocks;
                }
                self.reorged_out_bytes += size;
                self.reorged_out.push(t);
            }
        }
        Ok(())
    }

    /// Transactions of blocks a reorganisation took off the active chain
    /// since the last call, oldest first. A node puts them back in its
    /// mempool, so a payment confirmed only on the losing branch isn't
    /// lost.
    pub fn take_reorged_out(&mut self) -> Vec<Transaction> {
        self.reorged_out_bytes = 0;
        std::mem::take(&mut self.reorged_out)
    }

    /// Bytes of a losing branch's transactions held for the mempool, at
    /// most (default [`DEFAULT_REORG_RECOVERY_BYTES`]).
    pub fn set_reorg_recovery_bytes(&mut self, bytes: usize) {
        self.reorg_recovery_bytes = bytes;
    }

    // ------------------------------------------------------------------
    // UTXO connection
    // ------------------------------------------------------------------

    fn connect(&mut self, hash: Hash512) -> Result<(), ChainError> {
        let height = self.entries[&hash].height;
        let block = self.body(&hash)?;
        let mut undo = Undo::default();
        match self.apply_block(&block, height, &mut undo) {
            Ok(()) => {
                self.active_push(hash);
                self.pending_undo.insert(hash, Some(undo));
                if self.entries[&hash].status != Status::Valid {
                    self.set_status(&hash, Status::Valid);
                }
                Ok(())
            }
            Err(e) => {
                self.revert(undo);
                Err(e)
            }
        }
    }

    fn disconnect(&mut self, hash: Hash512) -> Result<(), ChainError> {
        debug_assert_eq!(self.tip(), hash);
        let undo = self.take_undo(&hash)?;
        self.revert(undo);
        self.active_pop();
        Ok(())
    }

    /// Undo a block's UTXO changes, newest first.
    fn revert(&mut self, undo: Undo) {
        for op in undo.ops.into_iter().rev() {
            match op {
                UndoOp::Created(o) => {
                    self.utxo_remove(&o);
                }
                UndoOp::Spent(o, entry) => self.utxo_insert(o, entry),
                UndoOp::Nullified(n) => self.unnullify(&n),
            }
        }
    }

    fn apply_block(
        &mut self,
        block: &Block,
        height: u32,
        undo: &mut Undo,
    ) -> Result<(), ChainError> {
        let coinbase = &block.txs[0];
        if coinbase.lock_time != height {
            return Err(ChainError::BadCoinbaseHeight);
        }
        let mut fees: Amount = 0;
        let mut jobs = vec![];
        let mut claim_jobs = vec![];
        // Time locks compare with the median-time-past before this block
        // (BIP 113), which its miner can't move forward.
        // Genesis has no parent, and no spends to check.
        let median_time = if height == 0 {
            0
        } else {
            self.median_time_past(&block.header.prev)
        };
        for tx in &block.txs[1..] {
            let checks = check_tx_inputs(
                Checks::Full,
                tx,
                height,
                median_time,
                &self.params,
                &self.chain_id,
                |op| self.utxos.get(op).cloned(),
                |n| self.nullifiers.contains(n),
            )?;
            fees = fees
                .checked_add(checks.fee)
                .ok_or(ChainError::ValueOutOfRange)?;
            jobs.extend(checks.sigs);
            claim_jobs.extend(checks.claim);
            let txid = tx.txid();
            for i in &tx.inputs {
                let spent = self.utxo_remove(&i.prev).expect("checked above");
                undo.ops.push(UndoOp::Spent(i.prev, spent));
            }
            for nullifier in tx.nullifiers() {
                self.nullify(nullifier);
                undo.ops.push(UndoOp::Nullified(nullifier));
            }
            self.add_outputs(tx, txid, height, undo);
        }
        let allowed = self.params.subsidy(height).saturating_add(fees);
        let claimed = coinbase.total_output().ok_or(ChainError::ValueOutOfRange)?;
        if claimed > allowed {
            return Err(ChainError::CoinbaseOverpays { allowed, claimed });
        }
        self.add_outputs(coinbase, coinbase.txid(), height, undo);
        verify_signatures(jobs, &mut self.sig_cache, &mut self.sigs_verified)?;
        verify_claims(claim_jobs, &mut self.claim_cache, &mut self.claim_stats)
    }

    fn add_outputs(&mut self, tx: &Transaction, txid: Hash512, height: u32, undo: &mut Undo) {
        for (i, o) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                index: i as u32,
            };
            self.utxo_insert(
                op,
                UtxoEntry {
                    output: o.clone(),
                    height,
                    coinbase: tx.is_coinbase(),
                },
            );
            undo.ops.push(UndoOp::Created(op));
        }
    }

    /// Validate a loose (mempool) transaction against the current UTXO set.
    /// Returns its fee.
    pub fn check_transaction(&mut self, tx: &Transaction) -> Result<Amount, ChainError> {
        if tx.is_coinbase() {
            return Err(ChainError::MultipleCoinbase);
        }
        check_tx_sanity(tx)?;
        let mut seen = HashSet::new();
        if !tx.inputs.iter().all(|i| seen.insert(i.prev)) {
            return Err(ChainError::DuplicateInput);
        }
        let checks = check_tx_inputs(
            Checks::Full,
            tx,
            self.height() + 1,
            self.median_time_past(&self.tip()),
            &self.params,
            &self.chain_id,
            |op| self.utxos.get(op).cloned(),
            |n| self.nullifiers.contains(n),
        )?;
        verify_signatures(checks.sigs, &mut self.sig_cache, &mut self.sigs_verified)?;
        verify_claims(
            checks.claim.into_iter().collect(),
            &mut self.claim_cache,
            &mut self.claim_stats,
        )?;
        Ok(checks.fee)
    }
}

/// Context-free transaction checks.
pub fn check_tx_sanity(tx: &Transaction) -> Result<(), ChainError> {
    match (tx.version, &tx.claim) {
        (TX_VERSION, None) => {}
        (CLAIM_TX_VERSION, Some(c)) if tx.inputs.is_empty() && c.variant.fits(c.entry.kind) => {}
        (TX_VERSION | CLAIM_TX_VERSION, _) => return Err(ChainError::MalformedClaim),
        _ => return Err(ChainError::UnknownVersion),
    }
    if tx.outputs.is_empty() {
        return Err(ChainError::EmptyOutputs);
    }
    let mut total: Amount = 0;
    for o in &tx.outputs {
        if o.value > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
        total = total
            .checked_add(o.value)
            .ok_or(ChainError::ValueOutOfRange)?;
        if total > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
    }
    Ok(())
}

/// Check a transaction's inputs (and claim) against a UTXO view and the
/// nullifier set (claimed entries, used one-time leaves). Does not verify
/// signatures or claim proofs; returns the fee and the verifications still
/// to be done.
/// How much of a transaction [`check_tx_inputs`] checks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checks {
    /// Everything, preparing the signature and claim-proof verifications.
    Full,
    /// Only what depends on the chain's state: inputs, maturity,
    /// nullifiers, timelocks and amounts. No sighashes, signature jobs or
    /// proof decoding.
    StateOnly,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_tx_inputs<'a>(
    mode: Checks,
    tx: &'a Transaction,
    spend_height: u32,
    spend_median_time: u64,
    params: &Params,
    chain_id: &Hash512,
    view: impl Fn(&OutPoint) -> Option<UtxoEntry>,
    nullified: impl Fn(&Hash512) -> bool,
) -> Result<InputChecks<'a>, ChainError> {
    let mut total_in: Amount = 0;
    let mut jobs = vec![];
    let mut claim_job = None;
    let mut leaves = HashSet::new();
    if let Some(c) = &tx.claim {
        let root = params.snapshot_root.ok_or(ChainError::ClaimsDisabled)?;
        if c.proof.len() > params.max_claim_proof_bytes {
            return Err(ChainError::ClaimProofTooLarge);
        }
        if !crate::snapshot::verify_snapshot_proof(&c.entry, &c.path, &root) {
            return Err(ChainError::BadSnapshotProof);
        }
        if nullified(&c.entry.nullifier()) {
            return Err(ChainError::AlreadyClaimed);
        }
        if c.entry.value > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
        total_in = c.entry.value;
        if mode == Checks::Full {
            // Decode now, so a malformed envelope fails before any
            // verification work is queued.
            let proof = crate::stark::StarkProof::from_bytes(&c.proof)
                .map_err(|_| ChainError::BadClaimProof { tx: tx.txid() })?;
            claim_job = Some(ClaimJob {
                entry: c.entry,
                variant: c.variant,
                context: tx.claim_context(chain_id, &root),
                bytes: &c.proof,
                proof,
                tx: tx.txid(),
            });
        }
    }
    for (idx, input) in tx.inputs.iter().enumerate() {
        let utxo = view(&input.prev).ok_or(ChainError::MissingInput(input.prev))?;
        if utxo.coinbase && spend_height - utxo.height < params.coinbase_maturity {
            return Err(ChainError::ImmatureCoinbaseSpend(input.prev));
        }
        let sighash = (mode == Checks::Full).then(|| tx.sighash(chain_id, idx, &utxo.output));
        // The (key, signature) pairs this input presents, and what they
        // sign: a key spend's sighash, or a policy spend's sighash bound to
        // the clause it reveals (unneeded when only checking state).
        let (pairs, msg) = match &input.witness {
            Witness::Key {
                public_key,
                signature,
            } => {
                if !params.allowed_schemes.contains(&public_key.scheme) {
                    return Err(ChainError::SchemeNotAllowed);
                }
                if public_key.address() != utxo.output.address {
                    return Err(ChainError::AddressMismatch);
                }
                (vec![(public_key, signature.as_slice())], sighash)
            }
            Witness::Policy(w) => {
                let ctx = crate::policy::SpendContext {
                    height: spend_height,
                    median_time: spend_median_time,
                    created: utxo.height,
                };
                crate::policy::check_spend(&utxo.output.address, w, &ctx).map_err(|e| {
                    use crate::policy::SpendError;
                    match e {
                        SpendError::Mismatch => ChainError::AddressMismatch,
                        SpendError::Malformed => ChainError::MalformedPolicy,
                        SpendError::Locked => ChainError::TimelockNotReached,
                        SpendError::BadPreimage => ChainError::BadPreimage,
                    }
                })?;
                let pairs = w.signatures().ok_or(ChainError::MalformedPolicy)?;
                let msg = sighash.map(|s| crate::policy::policy_sighash(&s, &w.clause));
                (pairs, msg)
            }
        };
        for (pk, sig) in pairs {
            if !params.allowed_schemes.contains(&pk.scheme) {
                return Err(ChainError::SchemeNotAllowed);
            }
            // A one-time leaf signs once, ever: refuse one used on chain, or
            // twice in this transaction, before any signature is verified.
            if let Some(n) = pk.one_time_nullifier(sig) {
                if nullified(&n) {
                    return Err(ChainError::LeafReused);
                }
                if !leaves.insert(n) {
                    return Err(ChainError::DuplicateLeaf);
                }
            }
            if let Some(msg) = msg {
                jobs.push(SigJob {
                    pk,
                    msg,
                    sig,
                    tx: tx.txid(),
                    input: idx,
                });
            }
        }
        total_in = total_in
            .checked_add(utxo.output.value)
            .ok_or(ChainError::ValueOutOfRange)?;
    }
    let total_out = tx.total_output().ok_or(ChainError::ValueOutOfRange)?;
    if total_in > MAX_MONEY || total_out > total_in {
        return Err(ChainError::InsufficientInputs);
    }
    Ok(InputChecks {
        fee: total_in - total_out,
        sigs: jobs,
        claim: claim_job,
    })
}

/// Verify claim proofs (each takes tens of milliseconds) on a bounded set
/// of workers, one per available core, like signatures. Verified ones are
/// cached by context and proof.
fn verify_claims(
    jobs: Vec<ClaimJob>,
    cache: &mut BoundedSet<Hash512>,
    stats: &mut ClaimVerificationStats,
) -> Result<(), ChainError> {
    let keyed: Vec<(Hash512, ClaimJob)> = jobs
        .into_iter()
        .map(|j| {
            let k = tagged_hash("BQPCOIN/claimcache/v1", &[j.context.as_bytes(), j.bytes]);
            (k, j)
        })
        .filter(|(k, _)| !cache.check(k))
        .collect();
    if keyed.is_empty() {
        return Ok(());
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let chunk = keyed.len().div_ceil(threads);
    let verified = std::sync::atomic::AtomicU64::new(0);
    let failure = std::thread::scope(|s| {
        let handles: Vec<_> = keyed
            .chunks(chunk)
            .map(|c| {
                let verified = &verified;
                s.spawn(move || {
                    c.iter()
                        .find(|(_, j)| {
                            verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            !crate::claims::verify_claim_proof(
                                j.variant,
                                &j.entry.hash,
                                &j.context,
                                &j.proof,
                            )
                        })
                        .map(|(_, j)| ChainError::BadClaimProof { tx: j.tx })
                })
            })
            .collect();
        stats.max_workers = stats.max_workers.max(handles.len());
        handles.into_iter().filter_map(|h| h.join().unwrap()).next()
    });
    stats.proofs_verified += verified.into_inner();
    if let Some(e) = failure {
        return Err(e);
    }
    for (k, _) in keyed {
        cache.insert(k);
    }
    Ok(())
}

/// Verify signature jobs in parallel across available cores.
/// Every verification run is added to `count`, whether it passed or not
/// (cache hits aren't verifications).
fn verify_signatures(
    jobs: Vec<SigJob>,
    cache: &mut BoundedSet<Hash512>,
    count: &mut u64,
) -> Result<(), ChainError> {
    let keyed: Vec<(Hash512, SigJob)> = jobs
        .into_iter()
        .map(|j| {
            let k = tagged_hash(
                "BQPCOIN/sigcache/v1",
                &[&[j.pk.scheme as u8], &j.pk.bytes, j.msg.as_bytes(), j.sig],
            );
            (k, j)
        })
        .filter(|(k, _)| !cache.check(k))
        .collect();
    if keyed.is_empty() {
        return Ok(());
    }
    let verified = std::sync::atomic::AtomicU64::new(0);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let chunk = keyed.len().div_ceil(threads);
    let failure = std::thread::scope(|s| {
        let handles: Vec<_> = keyed
            .chunks(chunk)
            .map(|c| {
                let verified = &verified;
                s.spawn(move || {
                    c.iter()
                        .find(|(_, j)| {
                            verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            !j.pk.verify(j.msg.as_bytes(), j.sig)
                        })
                        .map(|(_, j)| ChainError::BadSignature {
                            tx: j.tx,
                            input: j.input,
                        })
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().unwrap()).next()
    });
    *count += verified.into_inner();
    if let Some(e) = failure {
        return Err(e);
    }
    for (k, _) in keyed {
        cache.insert(k);
    }
    Ok(())
}

/// The genesis block. Its single zero-value output pays to an address
/// that commits to a dated message and has no known public key.
pub fn genesis_block(params: &Params) -> Block {
    let msg = b"2025-12-05 If P = BQP, every elliptic curve is already broken. Hashes remain.";
    let out = TxOut {
        value: 0,
        address: Address(tagged_hash("BQPCOIN/genesis-message", &[msg])),
    };
    let coinbase = Transaction::coinbase(0, vec![out]);
    let merkle_root = merkle_root(&[coinbase.wtxid()]);
    Block {
        header: BlockHeader {
            version: 1,
            prev: Hash512::ZERO,
            merkle_root,
            time: params.genesis_time,
            target: params.genesis_target,
            nonce: 0,
        },
        txs: vec![coinbase],
    }
}
