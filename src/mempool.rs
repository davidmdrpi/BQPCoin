//! A minimal transaction pool.
//!
//! Only spends of confirmed outputs are accepted (no unconfirmed chains),
//! and conflicting spends are rejected first-seen. Transactions are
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
    Invalid(ChainError),
}

struct PoolEntry {
    tx: Transaction,
    fee: Amount,
    size: usize,
}

#[derive(Default)]
pub struct Mempool {
    txs: HashMap<Hash512, PoolEntry>,
    spent: HashMap<OutPoint, Hash512>,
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

    pub fn contains(&self, txid: &Hash512) -> bool {
        self.txs.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash512) -> Option<&Transaction> {
        self.txs.get(txid).map(|e| &e.tx)
    }

    pub fn add(&mut self, tx: Transaction, chain: &mut Chain) -> Result<Hash512, MempoolError> {
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::AlreadyKnown);
        }
        if let Some(i) = tx.inputs.iter().find(|i| self.spent.contains_key(&i.prev)) {
            return Err(MempoolError::Conflict(i.prev));
        }
        let fee = chain
            .check_transaction(&tx)
            .map_err(MempoolError::Invalid)?;
        for i in &tx.inputs {
            self.spent.insert(i.prev, txid);
        }
        let size = tx.serialized_size();
        self.txs.insert(txid, PoolEntry { tx, fee, size });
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

    /// Drop transactions that were confirmed or whose inputs are gone.
    pub fn sync_with_chain(&mut self, chain: &Chain) {
        let stale: HashSet<Hash512> = self
            .txs
            .iter()
            .filter(|(_, e)| e.tx.inputs.iter().any(|i| chain.utxo(&i.prev).is_none()))
            .map(|(h, _)| *h)
            .collect();
        for h in stale {
            if let Some(e) = self.txs.remove(&h) {
                for i in &e.tx.inputs {
                    self.spent.remove(&i.prev);
                }
            }
        }
    }
}
