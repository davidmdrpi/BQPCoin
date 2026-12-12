//! Transactions (UTXO model, segregated witnesses).

use crate::crypto::{Address, PublicKey, decode_pubkey, encode_pubkey};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::policy::PolicyWitness;
use crate::snapshot::{ClaimVariant, SnapshotEntry};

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
pub enum Witness {
    /// A key spend: the output's address commits to this key.
    Key {
        public_key: PublicKey,
        signature: Vec<u8>,
    },
    /// A policy spend: the output's address commits to a policy tree
    /// (`policy`), and this reveals the clause used.
    Policy(PolicyWitness),
}

/// In the encoding, where a key witness has its scheme byte.
const POLICY_WITNESS: u8 = 0xff;

impl Witness {
    /// Every (key, signature) pair the witness presents. `None` for a
    /// policy witness naming a key it doesn't list.
    pub fn signatures(&self) -> Option<Vec<(&PublicKey, &[u8])>> {
        match self {
            Witness::Key {
                public_key,
                signature,
            } => Some(vec![(public_key, signature.as_slice())]),
            Witness::Policy(p) => p.signatures(),
        }
    }

    /// A key spend's key and signature; `None` for a policy spend.
    pub fn key(&self) -> Option<(&PublicKey, &[u8])> {
        match self {
            Witness::Key {
                public_key,
                signature,
            } => Some((public_key, signature)),
            Witness::Policy(_) => None,
        }
    }

    /// A key spend's signature, to set it; `None` for a policy spend.
    pub fn signature_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            Witness::Key { signature, .. } => Some(signature),
            Witness::Policy(_) => None,
        }
    }

    /// A key spend's public key, to set it; `None` for a policy spend.
    pub fn public_key_mut(&mut self) -> Option<&mut PublicKey> {
        match self {
            Witness::Key { public_key, .. } => Some(public_key),
            Witness::Policy(_) => None,
        }
    }

    fn encode(&self, w: &mut Writer) {
        match self {
            Witness::Key {
                public_key,
                signature,
            } => {
                encode_pubkey(w, public_key);
                w.bytes(signature);
            }
            Witness::Policy(p) => {
                w.u8(POLICY_WITNESS);
                p.encode(w);
            }
        }
    }

    fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        if r.peek_u8()? == POLICY_WITNESS {
            r.u8()?;
            return Ok(Witness::Policy(PolicyWitness::decode(r)?));
        }
        let public_key = decode_pubkey(r)?;
        let signature = r.bytes()?;
        Ok(Witness::Key {
            public_key,
            signature,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prev: OutPoint,
    pub witness: Witness,
}

/// Ordinary transactions.
pub const TX_VERSION: u32 = 1;
/// Claim transactions: no inputs, one [`Claim`].
pub const CLAIM_TX_VERSION: u32 = 2;

/// A claim of a BTC snapshot output (ARCHITECTURE.md §6). The entry and the
/// variant are part of the txid, and the inclusion proof and the STARK proof
/// are witness data, like signatures. The proof's context is
/// [`Transaction::claim_context`], which commits to the snapshot and the
/// txid: the entry, the variant, every output and the lock time. So a relay
/// or miner can't redirect the outputs or change the fee without
/// invalidating the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub entry: SnapshotEntry,
    /// What the proof shows the entry's hash commits to (it must fit the
    /// entry's kind).
    pub variant: ClaimVariant,
    /// The entry's inclusion proof in the snapshot tree:
    /// (sibling is on the left, sibling).
    pub path: Vec<(bool, Hash512)>,
    /// The zero-knowledge proof, in its canonical encoding.
    pub proof: Vec<u8>,
}

/// A transaction. A *coinbase* has no inputs and no claim, and its
/// `lock_time` must equal the height of the block it is in (making every
/// coinbase txid unique, cf. BIP 34). A *claim* transaction
/// ([`CLAIM_TX_VERSION`]) has no inputs and one claim; its fee is the
/// claimed value minus its outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    pub claim: Option<Claim>,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty() && self.claim.is_none()
    }

    pub fn coinbase(height: u32, outputs: Vec<TxOut>) -> Self {
        Transaction {
            version: TX_VERSION,
            inputs: vec![],
            outputs,
            lock_time: height,
            claim: None,
        }
    }

    /// The context a claim's proof is bound to: the chain, the snapshot
    /// (its root), and the txid. A proof made under one snapshot is useless
    /// under another, even for an entry both contain.
    pub fn claim_context(&self, chain_id: &Hash512, snapshot_root: &Hash512) -> Hash512 {
        tagged_hash(
            "BQPCOIN/claim-context/v1",
            &[
                chain_id.as_bytes(),
                snapshot_root.as_bytes(),
                self.txid().as_bytes(),
            ],
        )
    }

    fn encode_core(&self, w: &mut Writer) {
        w.u32(self.version);
        if let Some(c) = &self.claim {
            c.entry.encode(w);
            w.u8(c.variant.to_u8());
        }
        w.varint(self.inputs.len() as u64);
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
            i.witness.encode(w);
        }
        if let Some(c) = &self.claim {
            w.varint(c.path.len() as u64);
            for (left, h) in &c.path {
                w.u8(*left as u8).raw(h.as_bytes());
            }
            w.bytes(&c.proof);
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
    /// Nullifiers of the stateful keys' one-time leaves this transaction's
    /// signatures use (none for stateless signatures).
    pub fn one_time_nullifiers(&self) -> Vec<Hash512> {
        self.inputs
            .iter()
            .flat_map(|i| i.witness.signatures().unwrap_or_default())
            .filter_map(|(pk, sig)| pk.one_time_nullifier(sig))
            .collect()
    }

    /// Every one-time nullifier this transaction records on chain: its
    /// claimed snapshot entry, if any, and its one-time leaves.
    pub fn nullifiers(&self) -> Vec<Hash512> {
        let mut v: Vec<Hash512> = self.claim.iter().map(|c| c.entry.nullifier()).collect();
        v.extend(self.one_time_nullifiers());
        v
    }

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
        let entry = if version == CLAIM_TX_VERSION {
            let entry = SnapshotEntry::decode(r)?;
            let variant =
                ClaimVariant::from_u8(r.u8()?).ok_or(DecodeError::Invalid("claim variant"))?;
            Some((entry, variant))
        } else {
            None
        };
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
            let witness = Witness::decode(r)?;
            inputs.push(TxIn { prev, witness });
        }
        let claim = match entry {
            None => None,
            Some((entry, variant)) => {
                let n = r.count(1 + 64)?;
                let mut path = Vec::with_capacity(n);
                for _ in 0..n {
                    let left = match r.u8()? {
                        0 => false,
                        1 => true,
                        _ => return Err(DecodeError::Invalid("path direction")),
                    };
                    path.push((left, Hash512(r.array()?)));
                }
                Some(Claim {
                    entry,
                    variant,
                    path,
                    proof: r.bytes()?,
                })
            }
        };
        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            claim,
        })
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let tx = Self::decode(&mut r)?;
        r.finish()?;
        Ok(tx)
    }

    /// The serialized size this transaction would have if each empty
    /// signature in its witnesses were replaced by one of the given length
    /// (`lens`, in witness order: each key witness's signature, then each
    /// policy witness's signatures in order), without building them. A
    /// length-prefixed signature of L bytes adds L and its longer prefix.
    pub fn serialized_size_with(&self, lens: impl IntoIterator<Item = usize>) -> usize {
        let empty = crate::encoding::Writer::varint_len(0);
        self.serialized_size()
            + lens
                .into_iter()
                .map(|l| l + crate::encoding::Writer::varint_len(l as u64) - empty)
                .sum::<usize>()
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
