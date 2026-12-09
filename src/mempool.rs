//! A minimal transaction pool.
//!
//! Only spends of confirmed outputs are accepted (no unconfirmed chains),
//! and conflicting spends are rejected first-seen, as are two claims of the
//! same snapshot entry and two signatures from one stateful key's one-time
//! leaf. Transactions are
//! prioritised by fee per byte — the right metric when signatures dominate
//! transaction size.

use crate::chain::{Chain, ChainError};
use crate::hash::Hash512;
use crate::tx::{Amount, OutPoint, Transaction};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    AlreadyKnown,
    Conflict(OutPoint),
    /// Another pooled transaction claims the same snapshot entry.
    ConflictingClaim,
    /// Another pooled transaction signs with the same one-time leaf.
    ConflictingLeaf,
    Invalid(ChainError),
}

struct PoolEntry {
    tx: Transaction,
    fee: Amount,
    size: usize,
    /// When the entry was added: distinguishes it from an earlier entry
    /// with the same txid (whose witness may have differed).
    seq: u64,
}

#[derive(Default)]
pub struct Mempool {
    txs: HashMap<Hash512, PoolEntry>,
    spent: HashMap<OutPoint, Hash512>,
    /// One-time nullifiers (claimed entries, one-time leaves) of pooled
    /// transactions, and which transaction holds each.
    nullifiers: HashMap<Hash512, Hash512>,
    next_seq: u64,
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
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
        let fee = chain
            .check_transaction(&tx)
            .map_err(MempoolError::Invalid)?;
        for i in &tx.inputs {
            self.spent.insert(i.prev, txid);
        }
        for n in tx.nullifiers() {
            self.nullifiers.insert(n, txid);
        }
        let size = tx.serialized_size();
        let seq = self.next_seq;
        self.next_seq += 1;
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
    pub fn sync_with_chain(&mut self, chain: &Chain) {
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
        for h in stale {
            if let Some(e) = self.txs.remove(&h) {
                for i in &e.tx.inputs {
                    self.spent.remove(&i.prev);
                }
                for n in e.tx.nullifiers() {
                    self.nullifiers.remove(&n);
                }
            }
        }
    }
}
