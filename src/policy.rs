//! Spending policies (docs/ARCHITECTURE.md §2b): hash-based multisig,
//! timelocks and hashlocks, without a script interpreter.
//!
//! A policy is a set of alternative **clauses**, committed as a SHAKE256
//! Merkle tree (MAST): the address commits to the root, and a spend reveals
//! only the clause it uses, with its path. Each clause is **flat and
//! conjunctive**: every condition in it must hold, and none is an OR (the
//! alternatives are the tree's leaves). A condition is one of:
//!
//! * **k-of-n keys**: k distinct keys of the n listed sign. Any scheme the
//!   chain allows, the stateful LMS hybrid included (its one-time leaves are
//!   checked as for single-key spends);
//! * **an absolute height**: the spending block's height is at least h;
//! * **an absolute time**: the spending block's median-time-past (the
//!   median of the 11 blocks before it, as in BIP 113) is at least t, a time
//!   the spending block's miner can't move forward;
//! * **a relative height**: at least n blocks since the spent output was
//!   created (its UTXO's height);
//! * **a hashlock**: a 32-byte preimage whose SHAKE256 (256-bit output) is
//!   the given hash.
//!
//! Timelocks are checked against the spending block and the UTXO, so
//! transactions need no new fields. Every clause must contain at least one
//! key condition, so a revealed preimage can't be front-run by whoever
//! sees it first.
//!
//! Signers sign the input's sighash bound to the clause's hash
//! ([`policy_sighash`]), so a signature for one branch can't be moved to
//! another.

use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::crypto::{Address, PublicKey, decode_pubkey, encode_pubkey};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};

/// Conditions in one clause, at most.
pub const MAX_CONDITIONS: usize = 16;
/// Keys in one key condition, at most.
pub const MAX_KEYS: usize = 16;
/// A clause's path to the root is at most this long, both on the wire and
/// in validation.
pub const MAX_DEPTH: usize = 16;
/// Clauses in one policy, at most (a tree of depth [`MAX_DEPTH`]).
pub const MAX_CLAUSES: usize = 1 << MAX_DEPTH;
/// Hashlock preimages are exactly this long.
pub const PREIMAGE_LEN: usize = 32;

/// One condition of a clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// At least `k` of these distinct keys sign.
    Keys { k: u8, keys: Vec<PublicKey> },
    /// The spending block's height is at least this.
    AfterHeight(u32),
    /// The spending block's median-time-past is at least this (Unix time).
    AfterTime(u64),
    /// At least this many blocks since the spent output was created.
    OlderBlocks(u32),
    /// A preimage whose SHAKE256-256 is this.
    HashLock([u8; 32]),
}

/// A flat conjunction of conditions: one leaf of a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clause(pub Vec<Condition>);

/// Why a clause or policy is malformed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    Empty,
    TooManyConditions,
    NoKeys,
    BadThreshold,
    DuplicateKey,
    TooManyClauses,
}

/// SHAKE256 with a 256-bit output: the hashlock function.
pub fn hashlock(preimage: &[u8]) -> [u8; 32] {
    let mut h = Shake256::default();
    h.update(preimage);
    let mut out = [0u8; 32];
    h.finalize_xof().read(&mut out);
    out
}

impl Clause {
    /// Check the structure: 1 to [`MAX_CONDITIONS`] conditions, at least one
    /// key condition, and each key condition `1 ≤ k ≤ n ≤ MAX_KEYS` over
    /// keys that share no signing key: a hybrid's LMS key or fallback can't
    /// be listed again, alone or in another hybrid, to fill two slots.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.0.is_empty() {
            return Err(PolicyError::Empty);
        }
        if self.0.len() > MAX_CONDITIONS {
            return Err(PolicyError::TooManyConditions);
        }
        let mut has_keys = false;
        for c in &self.0 {
            if let Condition::Keys { k, keys } = c {
                has_keys = true;
                if *k == 0 || keys.len() > MAX_KEYS || *k as usize > keys.len() {
                    return Err(PolicyError::BadThreshold);
                }
                let mut seen = Vec::new();
                for sk in keys.iter().flat_map(PublicKey::signing_keys) {
                    if seen.contains(&sk) {
                        return Err(PolicyError::DuplicateKey);
                    }
                    seen.push(sk);
                }
            }
        }
        if !has_keys {
            return Err(PolicyError::NoKeys);
        }
        Ok(())
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u8(self.0.len() as u8);
        for c in &self.0 {
            match c {
                Condition::Keys { k, keys } => {
                    w.u8(0).u8(*k).u8(keys.len() as u8);
                    for pk in keys {
                        encode_pubkey(w, pk);
                    }
                }
                Condition::AfterHeight(h) => {
                    w.u8(1).u32(*h);
                }
                Condition::AfterTime(t) => {
                    w.u8(2).u64(*t);
                }
                Condition::OlderBlocks(n) => {
                    w.u8(3).u32(*n);
                }
                Condition::HashLock(h) => {
                    w.u8(4).raw(h);
                }
            }
        }
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let n = r.u8()? as usize;
        if n > MAX_CONDITIONS {
            return Err(DecodeError::Invalid("too many conditions"));
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(match r.u8()? {
                0 => {
                    let k = r.u8()?;
                    let count = r.u8()? as usize;
                    if count > MAX_KEYS {
                        return Err(DecodeError::Invalid("too many keys"));
                    }
                    let keys = (0..count)
                        .map(|_| decode_pubkey(r))
                        .collect::<Result<_, _>>()?;
                    Condition::Keys { k, keys }
                }
                1 => Condition::AfterHeight(r.u32()?),
                2 => Condition::AfterTime(r.u64()?),
                3 => Condition::OlderBlocks(r.u32()?),
                4 => Condition::HashLock(r.array()?),
                _ => return Err(DecodeError::Invalid("unknown condition")),
            });
        }
        Ok(Clause(v))
    }

    /// The clause's leaf hash in the policy tree.
    pub fn leaf(&self) -> Hash512 {
        let mut w = Writer::new();
        self.encode(&mut w);
        tagged_hash("BQPCOIN/policy-leaf/v1", &[&w.finish()])
    }
}

fn node(left: &Hash512, right: &Hash512) -> Hash512 {
    tagged_hash(
        "BQPCOIN/policy-node/v1",
        &[left.as_bytes(), right.as_bytes()],
    )
}

/// A policy: alternative clauses, any one of which spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub clauses: Vec<Clause>,
}

impl Policy {
    /// A policy of valid clauses (1 to [`MAX_CLAUSES`]).
    pub fn new(clauses: Vec<Clause>) -> Result<Self, PolicyError> {
        if clauses.is_empty() {
            return Err(PolicyError::Empty);
        }
        if clauses.len() > MAX_CLAUSES {
            return Err(PolicyError::TooManyClauses);
        }
        for c in &clauses {
            c.validate()?;
        }
        Ok(Policy { clauses })
    }

    /// The tree's levels, leaves first. An odd node is carried up
    /// unchanged, so no leaf appears twice and every leaf has one path.
    fn levels(&self) -> Vec<Vec<Hash512>> {
        let mut levels = vec![self.clauses.iter().map(Clause::leaf).collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let cur = levels.last().unwrap();
            let next = cur
                .chunks(2)
                .map(|p| {
                    if p.len() == 2 {
                        node(&p[0], &p[1])
                    } else {
                        p[0]
                    }
                })
                .collect();
            levels.push(next);
        }
        levels
    }

    pub fn root(&self) -> Hash512 {
        self.levels().last().unwrap()[0]
    }

    pub fn address(&self) -> Address {
        policy_address(&self.root())
    }

    /// Clause `i`'s path to the root: at each level with a sibling,
    /// whether the sibling is on the left, and the sibling.
    pub fn path(&self, i: usize) -> Vec<(bool, Hash512)> {
        let levels = self.levels();
        let mut idx = i;
        let mut path = vec![];
        for level in &levels[..levels.len() - 1] {
            let sib = idx ^ 1;
            if sib < level.len() {
                path.push((sib < idx, level[sib]));
            }
            idx /= 2;
        }
        path
    }
}

/// The address committing to a policy tree's root (tagged apart from key
/// addresses, so the two never collide).
pub fn policy_address(root: &Hash512) -> Address {
    Address(tagged_hash("BQPCOIN/policy-address/v1", &[root.as_bytes()]))
}

/// The root a clause and its path lead to.
pub fn root_of(clause: &Clause, path: &[(bool, Hash512)]) -> Hash512 {
    path.iter().fold(clause.leaf(), |acc, (sib_left, sib)| {
        if *sib_left {
            node(sib, &acc)
        } else {
            node(&acc, sib)
        }
    })
}

/// What a clause's signers sign: the input's sighash, bound to the
/// clause's leaf hash.
pub fn policy_sighash(sighash: &Hash512, clause: &Clause) -> Hash512 {
    tagged_hash(
        "BQPCOIN/policy-sighash/v1",
        &[sighash.as_bytes(), clause.leaf().as_bytes()],
    )
}

/// How one condition is satisfied, in the clause's order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Satisfaction {
    /// Exactly k signatures, by key index, indices strictly increasing.
    Signatures(Vec<(u8, Vec<u8>)>),
    /// Timelocks need nothing in the witness.
    Nothing,
    /// The hashlock's preimage.
    Preimage(Vec<u8>),
}

/// A policy spend's witness: the clause, its path, and how each of its
/// conditions is satisfied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyWitness {
    pub clause: Clause,
    pub path: Vec<(bool, Hash512)>,
    pub satisfactions: Vec<Satisfaction>,
}

impl PolicyWitness {
    pub fn encode(&self, w: &mut Writer) {
        self.clause.encode(w);
        w.u8(self.path.len() as u8);
        for (left, h) in &self.path {
            w.u8(*left as u8).raw(h.as_bytes());
        }
        for (s, c) in self.satisfactions.iter().zip(&self.clause.0) {
            match (s, c) {
                (Satisfaction::Signatures(sigs), Condition::Keys { .. }) => {
                    w.u8(sigs.len() as u8);
                    for (i, sig) in sigs {
                        w.u8(*i).bytes(sig);
                    }
                }
                (Satisfaction::Preimage(p), Condition::HashLock(_)) => {
                    w.bytes(p);
                }
                _ => {}
            }
        }
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let clause = Clause::decode(r)?;
        let depth = r.u8()? as usize;
        if depth > MAX_DEPTH {
            return Err(DecodeError::Invalid("policy path too deep"));
        }
        let path = (0..depth)
            .map(|_| {
                let left = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Invalid("bad path flag")),
                };
                Ok((left, Hash512(r.array()?)))
            })
            .collect::<Result<_, _>>()?;
        let mut satisfactions = Vec::with_capacity(clause.0.len());
        for c in &clause.0 {
            satisfactions.push(match c {
                Condition::Keys { .. } => {
                    let n = r.u8()? as usize;
                    if n > MAX_KEYS {
                        return Err(DecodeError::Invalid("too many signatures"));
                    }
                    Satisfaction::Signatures(
                        (0..n)
                            .map(|_| Ok((r.u8()?, r.bytes()?)))
                            .collect::<Result<_, DecodeError>>()?,
                    )
                }
                Condition::HashLock(_) => Satisfaction::Preimage(r.bytes()?),
                _ => Satisfaction::Nothing,
            });
        }
        Ok(PolicyWitness {
            clause,
            path,
            satisfactions,
        })
    }

    /// Every (key, signature) pair the witness presents, in order; `None`
    /// if a key index is out of range.
    pub fn signatures(&self) -> Option<Vec<(&PublicKey, &[u8])>> {
        let mut out = vec![];
        for (s, c) in self.satisfactions.iter().zip(&self.clause.0) {
            if let (Satisfaction::Signatures(sigs), Condition::Keys { keys, .. }) = (s, c) {
                for (i, sig) in sigs {
                    out.push((keys.get(*i as usize)?, sig.as_slice()));
                }
            }
        }
        Some(out)
    }
}

/// The context a policy spend is checked in.
#[derive(Clone, Copy, Debug)]
pub struct SpendContext {
    /// The spending block's height.
    pub height: u32,
    /// The spending block's median-time-past.
    pub median_time: u64,
    /// The height of the block that created the spent output.
    pub created: u32,
}

/// Why a policy spend fails, short of its signatures (which are verified
/// separately).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpendError {
    /// Not the clause and path the address commits to.
    Mismatch,
    /// The clause, or its satisfactions, are malformed.
    Malformed,
    /// A timelock hasn't been reached.
    Locked,
    /// A preimage doesn't open its hashlock.
    BadPreimage,
}

/// Check a policy spend against the address it spends from and its
/// context: the clause is in the tree, valid, every timelock reached and
/// every hashlock opened, and each key condition has exactly k signatures
/// by distinct listed keys (whose signatures the caller still verifies,
/// against [`policy_sighash`]).
pub fn check_spend(
    address: &Address,
    w: &PolicyWitness,
    ctx: &SpendContext,
) -> Result<(), SpendError> {
    // The same bound as the decoder's, so a block valid here is one every
    // peer can decode.
    if w.path.len() > MAX_DEPTH {
        return Err(SpendError::Malformed);
    }
    if policy_address(&root_of(&w.clause, &w.path)) != *address {
        return Err(SpendError::Mismatch);
    }
    w.clause.validate().map_err(|_| SpendError::Malformed)?;
    if w.satisfactions.len() != w.clause.0.len() {
        return Err(SpendError::Malformed);
    }
    for (c, s) in w.clause.0.iter().zip(&w.satisfactions) {
        match (c, s) {
            (Condition::Keys { k, keys }, Satisfaction::Signatures(sigs)) => {
                if sigs.len() != *k as usize
                    || !sigs.windows(2).all(|p| p[0].0 < p[1].0)
                    || sigs.iter().any(|(i, _)| *i as usize >= keys.len())
                {
                    return Err(SpendError::Malformed);
                }
            }
            (Condition::AfterHeight(h), Satisfaction::Nothing) => {
                if ctx.height < *h {
                    return Err(SpendError::Locked);
                }
            }
            (Condition::AfterTime(t), Satisfaction::Nothing) => {
                if ctx.median_time < *t {
                    return Err(SpendError::Locked);
                }
            }
            (Condition::OlderBlocks(n), Satisfaction::Nothing) => {
                if ctx.height.saturating_sub(ctx.created) < *n {
                    return Err(SpendError::Locked);
                }
            }
            (Condition::HashLock(h), Satisfaction::Preimage(p)) => {
                if p.len() != PREIMAGE_LEN || hashlock(p) != *h {
                    return Err(SpendError::BadPreimage);
                }
            }
            _ => return Err(SpendError::Malformed),
        }
    }
    Ok(())
}
