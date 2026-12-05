//! Block-tree storage, full validation, UTXO set and fork choice.
//!
//! Fork choice is "most cumulative work". Side-branch blocks are stored
//! after context-free and header checks, and fully validated only when
//! they become part of the best chain; a failed reorganisation is rolled
//! back and the offending block (and its descendants) marked invalid.

use crate::block::{Block, BlockHeader, Target, merkle_root, work_for_target};
use crate::crypto::{Address, PublicKey};
use crate::hash::{Hash512, tagged_hash};
use crate::params::Params;
use crate::pow;
use crate::tx::{Amount, MAX_MONEY, OutPoint, Transaction, TxOut};
use std::collections::{HashMap, HashSet};
use std::fmt;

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
    /// A run of headers where one does not build on the previous one.
    DisconnectedHeaders,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ChainError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    /// Passed header and context-free checks; not yet connected.
    Accepted,
    /// Has been connected to the UTXO set successfully at least once.
    Valid,
    Invalid,
}

struct Entry {
    block: Block,
    height: u32,
    chain_work: u128,
    status: Status,
}

#[derive(Default)]
struct Undo {
    spent: Vec<(OutPoint, UtxoEntry)>,
    created: Vec<OutPoint>,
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

pub struct Chain {
    params: Params,
    chain_id: Hash512,
    entries: HashMap<Hash512, Entry>,
    /// Active chain: `active[h]` is the hash of the block at height `h`.
    active: Vec<Hash512>,
    utxos: HashMap<OutPoint, UtxoEntry>,
    undo: HashMap<Hash512, Undo>,
    /// Verified (pk, msg, sig) digests, so reorgs and mempool->block
    /// promotion don't repeat expensive SLH-DSA verifications.
    sig_cache: HashSet<Hash512>,
    /// Error from the most recent failed connection during fork choice.
    last_error: Option<ChainError>,
    /// Header hashes whose PoW was already verified (e.g. in parallel
    /// during header sync), so block submission doesn't evaluate it twice.
    pow_verified: HashSet<Hash512>,
}

impl Chain {
    pub fn new(params: Params) -> Self {
        let genesis = genesis_block(&params);
        let hash = genesis.hash();
        let mut chain = Chain {
            chain_id: params.chain_id(),
            params,
            entries: HashMap::new(),
            active: vec![],
            utxos: HashMap::new(),
            undo: HashMap::new(),
            sig_cache: HashSet::new(),
            last_error: None,
            pow_verified: HashSet::new(),
        };
        let work = work_for_target(genesis.header.target);
        chain.entries.insert(
            hash,
            Entry {
                block: genesis,
                height: 0,
                chain_work: work,
                status: Status::Accepted,
            },
        );
        chain.connect(hash).expect("genesis must connect");
        chain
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
        &self.entries[&self.tip()].block.header
    }
    pub fn tip_work(&self) -> u128 {
        self.entries[&self.tip()].chain_work
    }
    pub fn block_at(&self, height: u32) -> Option<&Block> {
        self.active
            .get(height as usize)
            .map(|h| &self.entries[h].block)
    }
    pub fn block(&self, hash: &Hash512) -> Option<&Block> {
        self.entries.get(hash).map(|e| &e.block)
    }
    pub fn utxo(&self, op: &OutPoint) -> Option<&UtxoEntry> {
        self.utxos.get(op)
    }
    pub fn utxo_count(&self) -> usize {
        self.utxos.len()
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
            .map(|h| self.entries[h].block.header.clone())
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
        for (i, pair) in hs.windows(2).enumerate() {
            let (prev, h) = (&pair[0], &pair[1]);
            self.check_header_basic(h)?;
            if h.prev != prev.hash() {
                return Err(ChainError::DisconnectedHeaders);
            }
            let height = parent_height + 2 + i as u32;
            let ok = if height.is_multiple_of(self.params.retarget_interval) {
                h.target >= (prev.target / 4).max(1) && h.target <= prev.target.saturating_mul(4)
            } else {
                h.target == prev.target
            };
            if !ok {
                return Err(ChainError::BadTarget);
            }
        }
        Ok(())
    }

    /// Record headers whose PoW the caller has verified.
    pub fn mark_pow_verified(&mut self, hashes: impl IntoIterator<Item = Hash512>) {
        if self.pow_verified.len() > 100_000 {
            self.pow_verified.clear();
        }
        self.pow_verified.extend(hashes);
    }

    // ------------------------------------------------------------------
    // Block submission
    // ------------------------------------------------------------------

    /// Submit a block. `now` is the local clock (seconds since epoch); pass
    /// `None` to skip the future-time check (e.g. when replaying).
    pub fn submit_block(&mut self, block: Block, now: Option<u64>) -> Result<Accepted, ChainError> {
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
        if !self.pow_verified.remove(&hash) && !pow::meets_target(&block.header, &self.params.pow) {
            return Err(ChainError::BadProofOfWork);
        }
        self.check_block_body(&block)?;

        let work = parent_work.saturating_add(work_for_target(block.header.target));
        self.entries.insert(
            hash,
            Entry {
                block,
                height,
                chain_work: work,
                status: Status::Accepted,
            },
        );

        let before = self.tip();
        self.last_error = None;
        self.activate_best_chain();
        if self.entries[&hash].status == Status::Invalid {
            return Err(self.last_error.take().unwrap_or(ChainError::ParentInvalid));
        }
        if self.tip() == before {
            return Ok(Accepted::SideBranch);
        }
        let reorg_depth = self.entries[&before].height - self.fork_height(&before);
        Ok(Accepted::NewTip {
            height: self.height(),
            reorg_depth,
        })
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
            return p.block.header.target;
        }
        let first = self.ancestor(parent, height - interval);
        let span = p
            .block
            .header
            .time
            .saturating_sub(self.entries[&first].block.header.time);
        self.params.next_target(p.block.header.target, span)
    }

    /// Median of the last `median_time_span` block times ending at `hash`.
    pub fn median_time_past(&self, hash: &Hash512) -> u64 {
        let mut times = vec![];
        let mut h = *hash;
        for _ in 0..self.params.median_time_span {
            let e = &self.entries[&h];
            times.push(e.block.header.time);
            if e.height == 0 {
                break;
            }
            h = e.block.header.prev;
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
            h = e.block.header.prev;
        }
    }

    fn is_active(&self, hash: &Hash512) -> bool {
        let e = &self.entries[hash];
        self.active.get(e.height as usize) == Some(hash)
    }

    fn fork_height(&self, hash: &Hash512) -> u32 {
        let mut h = *hash;
        while !self.is_active(&h) {
            h = self.entries[&h].block.header.prev;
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
            h = e.block.header.prev;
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
            let _ = self.reorganize_to(best);
        }
    }

    fn reorganize_to(&mut self, new_tip: Hash512) -> Result<(), ChainError> {
        let mut path = vec![];
        let mut h = new_tip;
        while !self.is_active(&h) {
            path.push(h);
            h = self.entries[&h].block.header.prev;
        }
        let fork_height = self.entries[&h].height as usize;

        let mut disconnected = vec![];
        while self.active.len() - 1 > fork_height {
            let tip = self.tip();
            self.disconnect(tip);
            disconnected.push(tip);
        }

        for (connected, hash) in path.iter().rev().enumerate() {
            if let Err(e) = self.connect(*hash) {
                self.entries.get_mut(hash).unwrap().status = Status::Invalid;
                self.last_error = Some(e.clone());
                for _ in 0..connected {
                    let tip = self.tip();
                    self.disconnect(tip);
                }
                for old in disconnected.iter().rev() {
                    self.connect(*old)
                        .expect("previously valid block must reconnect");
                }
                return Err(e);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // UTXO connection
    // ------------------------------------------------------------------

    fn connect(&mut self, hash: Hash512) -> Result<(), ChainError> {
        let entry = &self.entries[&hash];
        let height = entry.height;
        let block = entry.block.clone();
        let mut undo = Undo::default();
        match self.apply_block(&block, height, &mut undo) {
            Ok(()) => {
                self.active.push(hash);
                self.undo.insert(hash, undo);
                self.entries.get_mut(&hash).unwrap().status = Status::Valid;
                Ok(())
            }
            Err(e) => {
                self.revert(undo);
                Err(e)
            }
        }
    }

    fn disconnect(&mut self, hash: Hash512) {
        debug_assert_eq!(self.tip(), hash);
        let undo = self.undo.remove(&hash).expect("undo data for active block");
        self.revert(undo);
        self.active.pop();
    }

    fn revert(&mut self, undo: Undo) {
        for op in undo.created.iter().rev() {
            self.utxos.remove(op);
        }
        for (op, entry) in undo.spent.into_iter().rev() {
            self.utxos.insert(op, entry);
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
        for tx in &block.txs[1..] {
            let (fee, mut tx_jobs) =
                check_tx_inputs(tx, height, &self.params, &self.chain_id, |op| {
                    self.utxos.get(op).cloned()
                })?;
            fees = fees.checked_add(fee).ok_or(ChainError::ValueOutOfRange)?;
            jobs.append(&mut tx_jobs);
            let txid = tx.txid();
            for i in &tx.inputs {
                let spent = self.utxos.remove(&i.prev).expect("checked above");
                undo.spent.push((i.prev, spent));
            }
            self.add_outputs(tx, txid, height, undo);
        }
        let allowed = self.params.subsidy(height).saturating_add(fees);
        let claimed = coinbase.total_output().ok_or(ChainError::ValueOutOfRange)?;
        if claimed > allowed {
            return Err(ChainError::CoinbaseOverpays { allowed, claimed });
        }
        self.add_outputs(coinbase, coinbase.txid(), height, undo);
        verify_signatures(jobs, &mut self.sig_cache)
    }

    fn add_outputs(&mut self, tx: &Transaction, txid: Hash512, height: u32, undo: &mut Undo) {
        for (i, o) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                index: i as u32,
            };
            self.utxos.insert(
                op,
                UtxoEntry {
                    output: o.clone(),
                    height,
                    coinbase: tx.is_coinbase(),
                },
            );
            undo.created.push(op);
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
        let (fee, jobs) =
            check_tx_inputs(tx, self.height() + 1, &self.params, &self.chain_id, |op| {
                self.utxos.get(op).cloned()
            })?;
        verify_signatures(jobs, &mut self.sig_cache)?;
        Ok(fee)
    }
}

/// Context-free transaction checks.
pub fn check_tx_sanity(tx: &Transaction) -> Result<(), ChainError> {
    if tx.version != 1 {
        return Err(ChainError::UnknownVersion);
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

/// Check a transaction's inputs against a UTXO view. Does not verify
/// signatures; returns the fee and the signature checks still to be done.
pub(crate) fn check_tx_inputs<'a>(
    tx: &'a Transaction,
    spend_height: u32,
    params: &Params,
    chain_id: &Hash512,
    view: impl Fn(&OutPoint) -> Option<UtxoEntry>,
) -> Result<(Amount, Vec<SigJob<'a>>), ChainError> {
    let mut total_in: Amount = 0;
    let mut jobs = vec![];
    for (idx, input) in tx.inputs.iter().enumerate() {
        let utxo = view(&input.prev).ok_or(ChainError::MissingInput(input.prev))?;
        if utxo.coinbase && spend_height - utxo.height < params.coinbase_maturity {
            return Err(ChainError::ImmatureCoinbaseSpend(input.prev));
        }
        let pk = &input.witness.public_key;
        if !params.allowed_schemes.contains(&pk.scheme) {
            return Err(ChainError::SchemeNotAllowed);
        }
        if pk.address() != utxo.output.address {
            return Err(ChainError::AddressMismatch);
        }
        total_in = total_in
            .checked_add(utxo.output.value)
            .ok_or(ChainError::ValueOutOfRange)?;
        jobs.push(SigJob {
            pk,
            msg: tx.sighash(chain_id, idx, &utxo.output),
            sig: &input.witness.signature,
            tx: tx.txid(),
            input: idx,
        });
    }
    let total_out = tx.total_output().ok_or(ChainError::ValueOutOfRange)?;
    if total_in > MAX_MONEY || total_out > total_in {
        return Err(ChainError::InsufficientInputs);
    }
    Ok((total_in - total_out, jobs))
}

/// Verify signature jobs in parallel across available cores.
fn verify_signatures(jobs: Vec<SigJob>, cache: &mut HashSet<Hash512>) -> Result<(), ChainError> {
    let keyed: Vec<(Hash512, SigJob)> = jobs
        .into_iter()
        .map(|j| {
            let k = tagged_hash(
                "BQPCOIN/sigcache/v1",
                &[&[j.pk.scheme as u8], &j.pk.bytes, j.msg.as_bytes(), j.sig],
            );
            (k, j)
        })
        .filter(|(k, _)| !cache.contains(k))
        .collect();
    if keyed.is_empty() {
        return Ok(());
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let chunk = keyed.len().div_ceil(threads);
    let failure = std::thread::scope(|s| {
        let handles: Vec<_> = keyed
            .chunks(chunk)
            .map(|c| {
                s.spawn(move || {
                    c.iter()
                        .find(|(_, j)| !j.pk.verify(j.msg.as_bytes(), j.sig))
                        .map(|(_, j)| ChainError::BadSignature {
                            tx: j.tx,
                            input: j.input,
                        })
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().unwrap()).next()
    });
    if let Some(e) = failure {
        return Err(e);
    }
    cache.extend(keyed.into_iter().map(|(k, _)| k));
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
