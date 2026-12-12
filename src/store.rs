//! Persistent chain storage.
//!
//! The chain keeps its working state in memory: the block index (headers
//! only), the active chain and the UTXO set. A [`Store`] holds the durable
//! copy of that state, plus the two things too large to keep in memory:
//! block bodies, and the undo data used to disconnect blocks during
//! reorganisations.
//!
//! After every block submission the chain hands the store one [`Batch`]
//! with the *final* values of everything that changed, and the store
//! writes it in a single atomic transaction. On restart the store's
//! snapshot is loaded without re-validating anything. A crash therefore
//! leaves the database at the last committed block, never half-way
//! through one, and never in the middle of a reorganisation.
//!
//! Two implementations: [`MemStore`] (tests, ephemeral nodes) and
//! [`DiskStore`] (redb, an ACID copy-on-write B-tree).

use crate::block::{Block, BlockHeader};
use crate::chain::UtxoEntry;
use crate::crypto::Address;
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::Hash512;
use crate::tx::{OutPoint, TxOut};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;

/// On-disk format version. Bump on any incompatible change.
pub const FORMAT_VERSION: u32 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "storage error: {}", self.0)
    }
}

impl std::error::Error for StoreError {}

fn se<E: fmt::Display>(e: E) -> StoreError {
    StoreError(e.to_string())
}

impl From<DecodeError> for StoreError {
    fn from(e: DecodeError) -> Self {
        StoreError(format!("corrupt record: {e}"))
    }
}

/// Validation status of a stored block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Passed header and context-free checks; not yet connected.
    Accepted = 0,
    /// Has been connected to the UTXO set successfully at least once.
    Valid = 1,
    Invalid = 2,
}

impl Status {
    fn from_u8(b: u8) -> Result<Self, StoreError> {
        match b {
            0 => Ok(Status::Accepted),
            1 => Ok(Status::Valid),
            2 => Ok(Status::Invalid),
            _ => Err(StoreError(format!("bad status byte {b}"))),
        }
    }
}

/// A block-index entry: everything about a block except its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexEntry {
    pub header: BlockHeader,
    pub height: u32,
    pub chain_work: u128,
    pub status: Status,
}

/// One change a block made to the UTXO set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UndoOp {
    /// An output was added.
    Created(OutPoint),
    /// An output was removed; this was its value.
    Spent(OutPoint, UtxoEntry),
    /// A one-time nullifier was recorded: a claimed snapshot entry, or a
    /// used LMS leaf.
    Nullified(Hash512),
}

/// Data needed to disconnect a block from the UTXO set: every change in
/// the order it was made. Reverting walks the log backwards, so an output
/// that is created and then spent within the same block nets out to
/// nothing (and is not resurrected).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Undo {
    pub ops: Vec<UndoOp>,
}

/// Final values of everything that changed since the last commit.
/// `None` means "delete".
#[derive(Default)]
pub struct Batch {
    pub blocks: Vec<(Hash512, Block)>,
    pub entries: Vec<(Hash512, IndexEntry)>,
    pub utxos: Vec<(OutPoint, Option<UtxoEntry>)>,
    pub undo: Vec<(Hash512, Option<Undo>)>,
    /// One-time nullifiers (claimed snapshot entries, used LMS leaves):
    /// `true` to record, `false` to forget (a reorg undid it).
    pub nullifiers: Vec<(Hash512, bool)>,
    /// The active chain from this height upwards is replaced by `active_tail`.
    pub active_from: Option<u32>,
    pub active_tail: Vec<Hash512>,
    /// Metadata to set. A new database's network, format and consensus
    /// commitment travel in the same commit as its genesis block, so a
    /// crash during creation leaves either nothing or a complete database.
    pub meta: Vec<(&'static str, Vec<u8>)>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
            && self.entries.is_empty()
            && self.utxos.is_empty()
            && self.undo.is_empty()
            && self.nullifiers.is_empty()
            && self.active_from.is_none()
            && self.meta.is_empty()
    }
}

/// Everything loaded at startup (block bodies and undo stay on disk).
pub struct Snapshot {
    pub entries: Vec<(Hash512, IndexEntry)>,
    pub active: Vec<Hash512>,
    /// Built at its final size from the table's row count and handed to
    /// the chain as it is: the set is never held twice, nor grown by
    /// doubling, while a node restarts.
    pub utxos: std::collections::HashMap<OutPoint, UtxoEntry>,
    /// One-time nullifiers: claimed snapshot entries and used LMS leaves.
    pub nullifiers: Vec<Hash512>,
    /// Digest of the consensus parameters the database was created under.
    pub consensus: Hash512,
}

/// Metadata keys.
pub const META_CHAIN_ID: &str = "chain_id";
pub const META_FORMAT: &str = "format";
pub const META_CONSENSUS: &str = "consensus";

pub trait Store: Send {
    /// The persisted state, or `None` for an empty store.
    fn load(&mut self, chain_id: &Hash512) -> Result<Option<Snapshot>, StoreError>;
    fn block(&self, hash: &Hash512) -> Result<Option<Block>, StoreError>;
    fn undo(&self, hash: &Hash512) -> Result<Option<Undo>, StoreError>;
    /// Apply a batch atomically.
    fn commit(&mut self, batch: Batch) -> Result<(), StoreError>;
}

// ---------------------------------------------------------------------------
// Record encodings
// ---------------------------------------------------------------------------

fn encode_outpoint(op: &OutPoint) -> [u8; 68] {
    let mut k = [0u8; 68];
    k[..64].copy_from_slice(op.txid.as_bytes());
    k[64..].copy_from_slice(&op.index.to_le_bytes());
    k
}

fn decode_outpoint(b: &[u8]) -> Result<OutPoint, StoreError> {
    if b.len() != 68 {
        return Err(StoreError("bad outpoint key".into()));
    }
    Ok(OutPoint {
        txid: Hash512(b[..64].try_into().unwrap()),
        index: u32::from_le_bytes(b[64..].try_into().unwrap()),
    })
}

fn put_utxo(w: &mut Writer, u: &UtxoEntry) {
    w.u64(u.output.value)
        .raw(u.output.address.0.as_bytes())
        .u32(u.height)
        .u8(u.coinbase as u8);
}

fn get_utxo(r: &mut Reader) -> Result<UtxoEntry, DecodeError> {
    let value = r.u64()?;
    let address = Address(Hash512(r.array()?));
    let height = r.u32()?;
    let coinbase = match r.u8()? {
        0 => false,
        1 => true,
        _ => return Err(DecodeError::Invalid("coinbase flag")),
    };
    Ok(UtxoEntry {
        output: TxOut { value, address },
        height,
        coinbase,
    })
}

fn encode_utxo(u: &UtxoEntry) -> Vec<u8> {
    let mut w = Writer::new();
    put_utxo(&mut w, u);
    w.finish()
}

fn decode_utxo(b: &[u8]) -> Result<UtxoEntry, StoreError> {
    let mut r = Reader::new(b);
    let u = get_utxo(&mut r)?;
    r.finish()?;
    Ok(u)
}

fn encode_entry(e: &IndexEntry) -> Vec<u8> {
    let mut w = Writer::new();
    e.header.encode(&mut w);
    w.u32(e.height).u128(e.chain_work).u8(e.status as u8);
    w.finish()
}

fn decode_entry(b: &[u8]) -> Result<IndexEntry, StoreError> {
    let mut r = Reader::new(b);
    let header = BlockHeader::decode(&mut r)?;
    let height = r.u32()?;
    let chain_work = r.u128()?;
    let status = Status::from_u8(r.u8()?)?;
    r.finish()?;
    Ok(IndexEntry {
        header,
        height,
        chain_work,
        status,
    })
}

fn encode_undo(u: &Undo) -> Vec<u8> {
    let mut w = Writer::new();
    w.varint(u.ops.len() as u64);
    for op in &u.ops {
        match op {
            UndoOp::Created(o) => {
                w.u8(0).raw(&encode_outpoint(o));
            }
            UndoOp::Spent(o, e) => {
                w.u8(1).raw(&encode_outpoint(o));
                put_utxo(&mut w, e);
            }
            UndoOp::Nullified(n) => {
                w.u8(2).raw(n.as_bytes());
            }
        }
    }
    w.finish()
}

fn decode_undo(b: &[u8]) -> Result<Undo, StoreError> {
    let mut r = Reader::new(b);
    let n = r.count(1 + 64)?;
    let mut ops = Vec::with_capacity(n);
    for _ in 0..n {
        let tag = r.u8()?;
        ops.push(match tag {
            0 => UndoOp::Created(decode_outpoint(r.take(68)?)?),
            1 => UndoOp::Spent(decode_outpoint(r.take(68)?)?, get_utxo(&mut r)?),
            2 => UndoOp::Nullified(Hash512(r.array()?)),
            _ => return Err(StoreError("bad undo op".into())),
        });
    }
    r.finish()?;
    Ok(Undo { ops })
}

fn hash_key(b: &[u8]) -> Result<Hash512, StoreError> {
    Ok(Hash512(
        b.try_into()
            .map_err(|_| StoreError("bad hash key".into()))?,
    ))
}

// ---------------------------------------------------------------------------
// In-memory store
// ---------------------------------------------------------------------------

/// Keeps bodies and undo data in memory; nothing survives a restart.
#[derive(Default)]
pub struct MemStore {
    blocks: HashMap<Hash512, Block>,
    undo: HashMap<Hash512, Undo>,
}

impl Store for MemStore {
    fn load(&mut self, _: &Hash512) -> Result<Option<Snapshot>, StoreError> {
        Ok(None)
    }
    fn block(&self, hash: &Hash512) -> Result<Option<Block>, StoreError> {
        Ok(self.blocks.get(hash).cloned())
    }
    fn undo(&self, hash: &Hash512) -> Result<Option<Undo>, StoreError> {
        Ok(self.undo.get(hash).cloned())
    }
    fn commit(&mut self, batch: Batch) -> Result<(), StoreError> {
        self.blocks.extend(batch.blocks);
        for (h, u) in batch.undo {
            match u {
                Some(u) => self.undo.insert(h, u),
                None => self.undo.remove(&h),
            };
        }
        Ok(())
    }
}

/// A store that refuses everything; installed when a chain is closed.
pub struct ClosedStore;

impl Store for ClosedStore {
    fn load(&mut self, _: &Hash512) -> Result<Option<Snapshot>, StoreError> {
        Err(StoreError("store closed".into()))
    }
    fn block(&self, _: &Hash512) -> Result<Option<Block>, StoreError> {
        Err(StoreError("store closed".into()))
    }
    fn undo(&self, _: &Hash512) -> Result<Option<Undo>, StoreError> {
        Err(StoreError("store closed".into()))
    }
    fn commit(&mut self, _: Batch) -> Result<(), StoreError> {
        Err(StoreError("store closed".into()))
    }
}

// ---------------------------------------------------------------------------
// Disk store (redb)
// ---------------------------------------------------------------------------

const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("index");
const ACTIVE: TableDefinition<u32, &[u8]> = TableDefinition::new("active");
const UTXOS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("utxos");
const UNDO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo");
/// One-time nullifiers (empty values): claimed snapshot entries and used
/// LMS leaves, domain-separated so they never collide.
const NULLIFIERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("nullifiers");

/// redb-backed store. Every commit is durable (fsync) before it returns.
pub struct DiskStore {
    db: Database,
}

impl DiskStore {
    /// Open or create the database file. A file can be open in only one
    /// place at a time.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(se)?;
        }
        let db = Database::create(path).map_err(se)?;
        // Make sure every table exists, so readers never see a missing one.
        let tx = db.begin_write().map_err(se)?;
        tx.open_table(META).map_err(se)?;
        tx.open_table(BLOCKS).map_err(se)?;
        tx.open_table(INDEX).map_err(se)?;
        tx.open_table(ACTIVE).map_err(se)?;
        tx.open_table(UTXOS).map_err(se)?;
        tx.open_table(UNDO).map_err(se)?;
        tx.open_table(NULLIFIERS).map_err(se)?;
        tx.commit().map_err(se)?;
        Ok(DiskStore { db })
    }
}

impl Store for DiskStore {
    fn load(&mut self, chain_id: &Hash512) -> Result<Option<Snapshot>, StoreError> {
        let tx = self.db.begin_read().map_err(se)?;
        let meta = tx.open_table(META).map_err(se)?;
        let Some(stored_id) = meta.get(META_CHAIN_ID).map_err(se)? else {
            return Ok(None);
        };
        if stored_id.value() != chain_id.as_bytes() {
            return Err(StoreError("database belongs to a different network".into()));
        }
        let version = meta
            .get(META_FORMAT)
            .map_err(se)?
            .map(|v| u32::from_le_bytes(v.value().try_into().unwrap_or([0; 4])));
        if version != Some(FORMAT_VERSION) {
            return Err(StoreError(format!(
                "unsupported database format {version:?} (expected {FORMAT_VERSION})"
            )));
        }

        let consensus = match meta.get(META_CONSENSUS).map_err(se)? {
            Some(v) => hash_key(v.value())?,
            None => return Err(StoreError("missing consensus-parameter commitment".into())),
        };

        let mut entries = vec![];
        for row in tx.open_table(INDEX).map_err(se)?.iter().map_err(se)? {
            let (k, v) = row.map_err(se)?;
            entries.push((hash_key(k.value())?, decode_entry(v.value())?));
        }
        let mut active = vec![];
        for (expected, row) in tx
            .open_table(ACTIVE)
            .map_err(se)?
            .iter()
            .map_err(se)?
            .enumerate()
        {
            let (k, v) = row.map_err(se)?;
            if k.value() as usize != expected {
                return Err(StoreError("gap in active chain".into()));
            }
            active.push(hash_key(v.value())?);
        }
        let table = tx.open_table(UTXOS).map_err(se)?;
        let rows = usize::try_from(table.len().map_err(se)?)
            .map_err(|_| StoreError("too many UTXOs".into()))?;
        let mut utxos = std::collections::HashMap::with_capacity(rows);
        for row in table.iter().map_err(se)? {
            let (k, v) = row.map_err(se)?;
            utxos.insert(decode_outpoint(k.value())?, decode_utxo(v.value())?);
        }
        let mut nullifiers = vec![];
        for row in tx.open_table(NULLIFIERS).map_err(se)?.iter().map_err(se)? {
            let (k, _) = row.map_err(se)?;
            nullifiers.push(hash_key(k.value())?);
        }
        Ok(Some(Snapshot {
            entries,
            active,
            utxos,
            nullifiers,
            consensus,
        }))
    }

    fn block(&self, hash: &Hash512) -> Result<Option<Block>, StoreError> {
        let tx = self.db.begin_read().map_err(se)?;
        let t = tx.open_table(BLOCKS).map_err(se)?;
        match t.get(&hash.as_bytes()[..]).map_err(se)? {
            Some(v) => Ok(Some(Block::from_bytes(v.value())?)),
            None => Ok(None),
        }
    }

    fn undo(&self, hash: &Hash512) -> Result<Option<Undo>, StoreError> {
        let tx = self.db.begin_read().map_err(se)?;
        let t = tx.open_table(UNDO).map_err(se)?;
        match t.get(&hash.as_bytes()[..]).map_err(se)? {
            Some(v) => Ok(Some(decode_undo(v.value())?)),
            None => Ok(None),
        }
    }

    fn commit(&mut self, batch: Batch) -> Result<(), StoreError> {
        if batch.is_empty() {
            return Ok(());
        }
        let tx = self.db.begin_write().map_err(se)?;
        {
            let mut t = tx.open_table(META).map_err(se)?;
            for (k, v) in &batch.meta {
                t.insert(*k, &v[..]).map_err(se)?;
            }
            let mut t = tx.open_table(BLOCKS).map_err(se)?;
            for (h, b) in &batch.blocks {
                t.insert(&h.as_bytes()[..], &b.to_bytes()[..]).map_err(se)?;
            }
            let mut t = tx.open_table(INDEX).map_err(se)?;
            for (h, e) in &batch.entries {
                t.insert(&h.as_bytes()[..], &encode_entry(e)[..])
                    .map_err(se)?;
            }
            let mut t = tx.open_table(UTXOS).map_err(se)?;
            for (op, u) in &batch.utxos {
                let k = encode_outpoint(op);
                match u {
                    Some(u) => t.insert(&k[..], &encode_utxo(u)[..]).map_err(se)?,
                    None => t.remove(&k[..]).map_err(se)?,
                };
            }
            let mut t = tx.open_table(NULLIFIERS).map_err(se)?;
            for (n, record) in &batch.nullifiers {
                if *record {
                    t.insert(&n.as_bytes()[..], &[][..]).map_err(se)?;
                } else {
                    t.remove(&n.as_bytes()[..]).map_err(se)?;
                }
            }
            let mut t = tx.open_table(UNDO).map_err(se)?;
            for (h, u) in &batch.undo {
                match u {
                    Some(u) => t
                        .insert(&h.as_bytes()[..], &encode_undo(u)[..])
                        .map_err(se)?,
                    None => t.remove(&h.as_bytes()[..]).map_err(se)?,
                };
            }
            if let Some(from) = batch.active_from {
                let mut t = tx.open_table(ACTIVE).map_err(se)?;
                let stale: Vec<u32> = t
                    .range(from..)
                    .map_err(se)?
                    .map(|r| r.map(|(k, _)| k.value()))
                    .collect::<Result<_, _>>()
                    .map_err(se)?;
                for k in stale {
                    t.remove(k).map_err(se)?;
                }
                for (i, h) in batch.active_tail.iter().enumerate() {
                    t.insert(from + i as u32, &h.as_bytes()[..]).map_err(se)?;
                }
            }
        }
        tx.commit().map_err(se)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrips() {
        let op = OutPoint {
            txid: Hash512([5; 64]),
            index: 9,
        };
        let u = UtxoEntry {
            output: TxOut {
                value: 42,
                address: Address(Hash512([6; 64])),
            },
            height: 7,
            coinbase: true,
        };
        assert_eq!(decode_outpoint(&encode_outpoint(&op)).unwrap(), op);
        assert_eq!(decode_utxo(&encode_utxo(&u)).unwrap(), u);
        let undo = Undo {
            ops: vec![
                UndoOp::Created(op),
                UndoOp::Spent(op, u.clone()),
                UndoOp::Created(op),
            ],
        };
        assert_eq!(decode_undo(&encode_undo(&undo)).unwrap(), undo);
        let g = crate::chain::genesis_block(&crate::params::Params::regtest());
        let e = IndexEntry {
            header: g.header,
            height: 3,
            chain_work: 1 << 100,
            status: Status::Invalid,
        };
        assert_eq!(decode_entry(&encode_entry(&e)).unwrap(), e);
        assert!(decode_utxo(&[0; 3]).is_err());
    }
}
