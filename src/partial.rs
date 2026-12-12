//! Partially signed policy spends: a transaction spending policy outputs,
//! passed between co-signers until every input's clause is satisfied
//! (docs/ARCHITECTURE.md §2b).
//!
//! A [`PartialTx`] carries everything a co-signer needs to sign without
//! trusting its sender: the chain, the transaction, and for each input the
//! output it spends, the clause it uses and the clause's path. Signatures
//! and preimages are checked as they are added, from a wallet or from
//! another copy ([`PartialTx::combine`]) or the wire, so a stored one is
//! always valid and [`PartialTx::finalize`] needs only to pick k of them.
//! What they sign (the chain, the transaction, each input's spent output,
//! clause and path) is fixed when the partial transaction is made and
//! can't be changed after, so no signature outlives its message.

use std::collections::BTreeMap;

use crate::crypto::Address;
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::Hash512;
use crate::policy::{
    Clause, Condition, PolicyWitness, Satisfaction, hashlock, policy_address, policy_sighash,
    root_of,
};
use crate::tx::{Transaction, TxOut, Witness};

const MAGIC: &[u8] = b"BQPCOIN/partial-tx/v1";

/// What an input spends and how: the spent output, the clause, its path.
pub type InputSpend = (TxOut, Clause, Vec<(bool, Hash512)>);

/// One input of a partial transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialInput {
    /// The output this input spends (its value and policy address).
    pub spent: TxOut,
    pub clause: Clause,
    pub path: Vec<(bool, Hash512)>,
    /// Valid signatures so far, by (condition, key) index.
    pub signatures: BTreeMap<(u8, u8), Vec<u8>>,
    /// Opening preimages so far, by condition index.
    pub preimages: BTreeMap<u8, Vec<u8>>,
}

/// Read through [`PartialTx::inputs`]: only `add_signature`,
/// `add_preimage` and `combine` change a partial transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialTx {
    chain_id: Hash512,
    tx: Transaction,
    inputs: Vec<PartialInput>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartialError {
    /// An input count, clause or path that doesn't match, a repeated
    /// input, or a condition or key index out of range.
    Malformed,
    /// A signature or preimage that doesn't verify.
    Invalid,
    /// Outputs worth more than the inputs, inputs worth more than
    /// `MAX_MONEY`, or a total that overflows: consensus would refuse it.
    Amounts,
    /// Two partial transactions for different spends.
    Different,
    /// Input `0` still lacks signatures or a preimage.
    Incomplete(usize),
    Decode(DecodeError),
}

/// A witness placeholder for `clause` that encodes (signatures and
/// preimages empty): partial transactions travel with their transaction.
fn placeholder(clause: &Clause, path: &[(bool, Hash512)]) -> Witness {
    Witness::Policy(PolicyWitness {
        clause: clause.clone(),
        path: path.to_vec(),
        satisfactions: clause
            .0
            .iter()
            .map(|c| match c {
                Condition::Keys { .. } => Satisfaction::Signatures(vec![]),
                Condition::HashLock(_) => Satisfaction::Preimage(vec![]),
                _ => Satisfaction::Nothing,
            })
            .collect(),
    })
}

impl PartialTx {
    /// Start a spend: one entry of `inputs` per input of `tx`, each
    /// `(spent output, clause, path)` with the path leading to the spent
    /// output's address.
    pub fn new(
        chain_id: Hash512,
        mut tx: Transaction,
        inputs: Vec<InputSpend>,
    ) -> Result<Self, PartialError> {
        if inputs.len() != tx.inputs.len() {
            return Err(PartialError::Malformed);
        }
        // Amounts as consensus checks them, with checked arithmetic, before
        // anyone signs (and spends one-time leaves) for it.
        let total_in = inputs
            .iter()
            .try_fold(0u64, |acc, (spent, _, _)| acc.checked_add(spent.value))
            .ok_or(PartialError::Amounts)?;
        let total_out = tx.total_output().ok_or(PartialError::Amounts)?;
        if total_in > crate::tx::MAX_MONEY || total_out > total_in {
            return Err(PartialError::Amounts);
        }
        // A repeated outpoint can't be mined either.
        let mut seen = std::collections::HashSet::new();
        if !tx.inputs.iter().all(|i| seen.insert(i.prev)) {
            return Err(PartialError::Malformed);
        }
        let mut out = Vec::with_capacity(inputs.len());
        for (i, (spent, clause, path)) in inputs.into_iter().enumerate() {
            if clause.validate().is_err()
                || path.len() > crate::policy::MAX_DEPTH
                || policy_address(&root_of(&clause, &path)) != spent.address
            {
                return Err(PartialError::Malformed);
            }
            tx.inputs[i].witness = placeholder(&clause, &path);
            out.push(PartialInput {
                spent,
                clause,
                path,
                signatures: BTreeMap::new(),
                preimages: BTreeMap::new(),
            });
        }
        Ok(PartialTx {
            chain_id,
            tx,
            inputs: out,
        })
    }

    pub fn chain_id(&self) -> &Hash512 {
        &self.chain_id
    }

    /// The transaction, with placeholder witnesses.
    pub fn tx(&self) -> &Transaction {
        &self.tx
    }

    pub fn inputs(&self) -> &[PartialInput] {
        &self.inputs
    }

    /// What input `i`'s signers sign; `None` past the last input.
    pub fn message(&self, i: usize) -> Option<Hash512> {
        let p = self.inputs.get(i)?;
        Some(policy_sighash(
            &self.tx.sighash(&self.chain_id, i, &p.spent),
            &p.clause,
        ))
    }

    /// Add key `key` of condition `cond`'s signature to input `i`, if it
    /// verifies.
    pub fn add_signature(
        &mut self,
        i: usize,
        cond: u8,
        key: u8,
        sig: Vec<u8>,
    ) -> Result<(), PartialError> {
        let msg = self.message(i).ok_or(PartialError::Malformed)?;
        let p = &mut self.inputs[i];
        let Some(Condition::Keys { keys, .. }) = p.clause.0.get(cond as usize) else {
            return Err(PartialError::Malformed);
        };
        let pk = keys.get(key as usize).ok_or(PartialError::Malformed)?;
        if !pk.verify(msg.as_bytes(), &sig) {
            return Err(PartialError::Invalid);
        }
        p.signatures.insert((cond, key), sig);
        Ok(())
    }

    /// Add condition `cond`'s preimage to input `i`, if it opens it.
    pub fn add_preimage(
        &mut self,
        i: usize,
        cond: u8,
        preimage: Vec<u8>,
    ) -> Result<(), PartialError> {
        let p = self.inputs.get_mut(i).ok_or(PartialError::Malformed)?;
        let Some(Condition::HashLock(h)) = p.clause.0.get(cond as usize) else {
            return Err(PartialError::Malformed);
        };
        if preimage.len() != crate::policy::PREIMAGE_LEN || hashlock(&preimage) != *h {
            return Err(PartialError::Invalid);
        }
        p.preimages.insert(cond, preimage);
        Ok(())
    }

    /// Take in another copy's signatures and preimages (each checked), as
    /// when co-signers sign in parallel.
    pub fn combine(&mut self, other: &PartialTx) -> Result<(), PartialError> {
        if other.chain_id != self.chain_id
            || other.tx.txid() != self.tx.txid()
            || other.inputs.len() != self.inputs.len()
            || other
                .inputs
                .iter()
                .zip(&self.inputs)
                .any(|(a, b)| a.spent != b.spent || a.clause != b.clause || a.path != b.path)
        {
            return Err(PartialError::Different);
        }
        for (i, p) in other.inputs.iter().enumerate() {
            for (&(c, k), sig) in &p.signatures {
                self.add_signature(i, c, k, sig.clone())?;
            }
            for (&c, pre) in &p.preimages {
                self.add_preimage(i, c, pre.clone())?;
            }
        }
        Ok(())
    }

    /// Signatures input `i` still needs, over all its key conditions. Panics
    /// past the last input.
    pub fn signatures_missing(&self, i: usize) -> usize {
        let p = &self.inputs[i];
        p.clause
            .0
            .iter()
            .enumerate()
            .map(|(c, cond)| match cond {
                Condition::Keys { k, .. } => {
                    let have = p
                        .signatures
                        .keys()
                        .filter(|(cc, _)| *cc as usize == c)
                        .count();
                    (*k as usize).saturating_sub(have)
                }
                _ => 0,
            })
            .sum()
    }

    /// Hashlocks input `i` still needs opened. Panics past the last input.
    pub fn preimages_missing(&self, i: usize) -> usize {
        let p = &self.inputs[i];
        p.clause
            .0
            .iter()
            .enumerate()
            .filter(|(c, cond)| {
                matches!(cond, Condition::HashLock(_)) && !p.preimages.contains_key(&(*c as u8))
            })
            .count()
    }

    /// An upper bound on the finalized transaction's size, whatever paths
    /// its remaining signers take: each key condition counts the `k` longest
    /// of its signatures, those already present at their length and the
    /// rest at their scheme's longest (a hybrid's fallback, 16,225 bytes,
    /// whether or not a one-time leaf turns out to be available), and each
    /// hashlock a 32-byte preimage. Checked before anyone signs, so an
    /// oversized spend is refused before it uses a one-time leaf.
    pub fn max_final_size(&self) -> usize {
        // Counted, not built: empty signatures in the witnesses, and their
        // lengths added (a 10,000-input consolidation would otherwise
        // allocate hundreds of megabytes before being refused).
        let mut tx = self.tx.clone();
        let mut lens = vec![];
        for (i, p) in self.inputs.iter().enumerate() {
            let satisfactions = p
                .clause
                .0
                .iter()
                .enumerate()
                .map(|(c, cond)| match cond {
                    Condition::Keys { k, keys } => {
                        let mut by_len: Vec<(usize, u8)> = keys
                            .iter()
                            .enumerate()
                            .map(|(j, key)| {
                                let have = p.signatures.get(&(c as u8, j as u8));
                                (have.map_or(key.scheme.signature_len(), Vec::len), j as u8)
                            })
                            .collect();
                        by_len.sort_by(|a, b| b.cmp(a));
                        let mut chosen: Vec<(u8, Vec<u8>)> = by_len
                            .into_iter()
                            .take(*k as usize)
                            .map(|(len, j)| {
                                lens.push(len);
                                (j, vec![])
                            })
                            .collect();
                        chosen.sort_by_key(|(j, _)| *j);
                        Satisfaction::Signatures(chosen)
                    }
                    Condition::HashLock(_) => {
                        Satisfaction::Preimage(vec![0; crate::policy::PREIMAGE_LEN])
                    }
                    _ => Satisfaction::Nothing,
                })
                .collect();
            tx.inputs[i].witness = Witness::Policy(PolicyWitness {
                clause: p.clause.clone(),
                path: p.path.clone(),
                satisfactions,
            });
        }
        tx.serialized_size_with(lens)
    }

    pub fn is_complete(&self) -> bool {
        (0..self.inputs.len())
            .all(|i| self.signatures_missing(i) == 0 && self.preimages_missing(i) == 0)
    }

    /// The signed transaction, once every input is satisfied: each key
    /// condition takes its first k signatures by key index. Timelocks are
    /// left to the chain.
    pub fn finalize(&self) -> Result<Transaction, PartialError> {
        let mut tx = self.tx.clone();
        for (i, p) in self.inputs.iter().enumerate() {
            if self.signatures_missing(i) != 0 || self.preimages_missing(i) != 0 {
                return Err(PartialError::Incomplete(i));
            }
            let satisfactions = p
                .clause
                .0
                .iter()
                .enumerate()
                .map(|(c, cond)| match cond {
                    Condition::Keys { k, .. } => Satisfaction::Signatures(
                        p.signatures
                            .iter()
                            .filter(|((cc, _), _)| *cc as usize == c)
                            .take(*k as usize)
                            .map(|((_, key), sig)| (*key, sig.clone()))
                            .collect(),
                    ),
                    Condition::HashLock(_) => {
                        Satisfaction::Preimage(p.preimages[&(c as u8)].clone())
                    }
                    _ => Satisfaction::Nothing,
                })
                .collect();
            tx.inputs[i].witness = Witness::Policy(PolicyWitness {
                clause: p.clause.clone(),
                path: p.path.clone(),
                satisfactions,
            });
        }
        Ok(tx)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC)
            .raw(self.chain_id.as_bytes())
            .bytes(&self.tx.to_bytes());
        w.varint(self.inputs.len() as u64);
        for p in &self.inputs {
            w.u64(p.spent.value).raw(p.spent.address.0.as_bytes());
            p.clause.encode(&mut w);
            w.u8(p.path.len() as u8);
            for (left, h) in &p.path {
                w.u8(*left as u8).raw(h.as_bytes());
            }
            w.varint(p.signatures.len() as u64);
            for ((c, k), sig) in &p.signatures {
                w.u8(*c).u8(*k).bytes(sig);
            }
            w.varint(p.preimages.len() as u64);
            for (c, pre) in &p.preimages {
                w.u8(*c).bytes(pre);
            }
        }
        w.finish()
    }

    /// Decode a partial transaction from an untrusted source: its inputs'
    /// paths, signatures and preimages are all checked again.
    pub fn from_bytes(b: &[u8]) -> Result<Self, PartialError> {
        let dec = PartialError::Decode;
        let mut r = Reader::new(b);
        if r.take(MAGIC.len()).map_err(dec)? != MAGIC {
            return Err(PartialError::Decode(DecodeError::Invalid(
                "not a partial transaction",
            )));
        }
        let chain_id = Hash512(r.array().map_err(dec)?);
        let tx = Transaction::from_bytes(&r.bytes().map_err(dec)?).map_err(dec)?;
        let n = r.varint().map_err(dec)? as usize;
        if n != tx.inputs.len() {
            return Err(PartialError::Malformed);
        }
        let mut inputs = vec![];
        let mut found = vec![];
        for _ in 0..n {
            let spent = TxOut {
                value: r.u64().map_err(dec)?,
                address: Address(Hash512(r.array().map_err(dec)?)),
            };
            let clause = Clause::decode(&mut r).map_err(dec)?;
            let depth = r.u8().map_err(dec)? as usize;
            if depth > crate::policy::MAX_DEPTH {
                return Err(PartialError::Malformed);
            }
            let mut path = vec![];
            for _ in 0..depth {
                let left = match r.u8().map_err(dec)? {
                    0 => false,
                    1 => true,
                    _ => return Err(PartialError::Malformed),
                };
                path.push((left, Hash512(r.array().map_err(dec)?)));
            }
            let mut sigs = vec![];
            for _ in 0..r.count(3).map_err(dec)? {
                sigs.push((
                    r.u8().map_err(dec)?,
                    r.u8().map_err(dec)?,
                    r.bytes().map_err(dec)?,
                ));
            }
            let mut pres = vec![];
            for _ in 0..r.count(2).map_err(dec)? {
                pres.push((r.u8().map_err(dec)?, r.bytes().map_err(dec)?));
            }
            inputs.push((spent, clause, path));
            found.push((sigs, pres));
        }
        r.finish().map_err(dec)?;
        let mut ptx = PartialTx::new(chain_id, tx, inputs)?;
        for (i, (sigs, pres)) in found.into_iter().enumerate() {
            for (c, k, sig) in sigs {
                ptx.add_signature(i, c, k, sig)?;
            }
            for (c, pre) in pres {
                ptx.add_preimage(i, c, pre)?;
            }
        }
        Ok(ptx)
    }
}
