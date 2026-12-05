//! Transactions (UTXO model, segregated witnesses).

use crate::crypto::{Address, PublicKey, decode_pubkey, encode_pubkey};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};

/// Smallest unit: 1 BQP = 10^8 base units.
pub type Amount = u64;
pub const COIN: Amount = 100_000_000;
pub const MAX_MONEY: Amount = 21_000_000 * COIN;

/// Reference to a previous transaction output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash512,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    pub value: Amount,
    pub address: Address,
}

/// Authorisation for spending an input. Kept out of the txid so that
/// third parties cannot change a transaction's identity (no malleability).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub public_key: PublicKey,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prev: OutPoint,
    pub witness: Witness,
}

/// A transaction. A *coinbase* has no inputs, and its `lock_time` must
/// equal the height of the block it is in (making every coinbase txid
/// unique, cf. BIP 34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty()
    }

    pub fn coinbase(height: u32, outputs: Vec<TxOut>) -> Self {
        Transaction {
            version: 1,
            inputs: vec![],
            outputs,
            lock_time: height,
        }
    }

    fn encode_core(&self, w: &mut Writer) {
        w.u32(self.version).varint(self.inputs.len() as u64);
        for i in &self.inputs {
            w.raw(i.prev.txid.as_bytes()).u32(i.prev.index);
        }
        w.varint(self.outputs.len() as u64);
        for o in &self.outputs {
            w.u64(o.value).raw(o.address.0.as_bytes());
        }
        w.u32(self.lock_time);
    }

    fn encode_witnesses(&self, w: &mut Writer) {
        for i in &self.inputs {
            encode_pubkey(w, &i.witness.public_key);
            w.bytes(&i.witness.signature);
        }
    }

    /// Identity of the transaction: hash of everything except witnesses.
    pub fn txid(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode_core(&mut w);
        tagged_hash("BQPCOIN/txid/v1", &[&w.buf])
    }

    /// Hash including witnesses; committed to by the block Merkle root so
    /// that a block's witness data cannot be swapped out.
    pub fn wtxid(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode_witnesses(&mut w);
        tagged_hash("BQPCOIN/wtxid/v1", &[self.txid().as_bytes(), &w.buf])
    }

    /// The message signed for input `index`. Commits to the chain, the
    /// whole witness-free transaction, which input is being signed, and the
    /// value and address of the output being spent (so an offline signer
    /// cannot be lied to about fees).
    pub fn sighash(&self, chain_id: &Hash512, index: usize, spent: &TxOut) -> Hash512 {
        let mut w = Writer::new();
        w.raw(chain_id.as_bytes())
            .raw(self.txid().as_bytes())
            .u32(index as u32)
            .u64(spent.value)
            .raw(spent.address.0.as_bytes());
        tagged_hash("BQPCOIN/sighash/v1", &[&w.buf])
    }

    pub fn encode(&self, w: &mut Writer) {
        self.encode_core(w);
        self.encode_witnesses(w);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.finish()
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let version = r.u32()?;
        let n_in = r.count(68)?;
        let mut prevs = Vec::with_capacity(n_in);
        for _ in 0..n_in {
            let txid = Hash512(r.array()?);
            let index = r.u32()?;
            prevs.push(OutPoint { txid, index });
        }
        let n_out = r.count(72)?;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            let value = r.u64()?;
            let address = Address(Hash512(r.array()?));
            outputs.push(TxOut { value, address });
        }
        let lock_time = r.u32()?;
        let mut inputs = Vec::with_capacity(n_in);
        for prev in prevs {
            let public_key = decode_pubkey(r)?;
            let signature = r.bytes()?;
            inputs.push(TxIn {
                prev,
                witness: Witness {
                    public_key,
                    signature,
                },
            });
        }
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
        })
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let tx = Self::decode(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    pub fn serialized_size(&self) -> usize {
        self.to_bytes().len()
    }

    pub fn total_output(&self) -> Option<Amount> {
        self.outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
    }
}
