//! A deterministic single-seed wallet.
//!
//! Besides its own addresses, the wallet tracks **spending policies**
//! (docs/ARCHITECTURE.md §2b) imported as descriptors: it reports what each
//! policy output still needs (signatures from others, preimages, timelocks),
//! spends those it can satisfy alone, and co-signs [`PartialTx`]s for those
//! it can't. Back up the seed and every descriptor: from those, a restored
//! wallet re-derives its policy keys from their origins. Hashlock
//! preimages need a backup of their own ([`Wallet::preimages`]); signing
//! never reveals one ([`Wallet::release_preimages`] does, explicitly).

use crate::chain::Chain;
use crate::crypto::{Address, KeyPair, PublicKey, SigScheme};
use crate::descriptor::{Descriptor, KeyOrigin};
use crate::partial::{PartialError, PartialTx};
use crate::policy::{Condition, Policy, hashlock};
use crate::signing_state::SigningState;
use crate::tx::{Amount, OutPoint, Transaction, TxIn, TxOut, Witness};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    InsufficientFunds {
        available: Amount,
        needed: Amount,
    },
    /// A descriptor gives this wallet's fingerprint and an index whose key
    /// isn't the one it lists.
    KeyMismatch {
        index: u32,
    },
    /// Not an unspent output of a policy this wallet tracks.
    UnknownPolicyOutput(OutPoint),
    /// No clause with that index.
    NoSuchClause,
    /// A partial transaction for another chain.
    WrongChain,
    /// A partial transaction's input isn't the chain's unspent output.
    SpentMismatch(OutPoint),
    /// No clause the wallet can satisfy alone at the next block.
    NotSpendableAlone(OutPoint),
    Partial(PartialError),
}

/// What one clause of a policy output still needs from outside the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClauseStatus {
    /// Signatures by keys the wallet doesn't hold, over every key condition.
    pub signatures_missing: usize,
    /// Hashlocks whose preimage the wallet doesn't know.
    pub preimages_missing: usize,
    /// The first block height its height locks (and coinbase maturity) allow.
    pub min_height: u32,
    /// The median-time-past its time locks need.
    pub min_time: u64,
}

impl ClauseStatus {
    /// Whether the wallet holds everything but the timelocks.
    pub fn alone(&self) -> bool {
        self.signatures_missing == 0 && self.preimages_missing == 0
    }

    /// Whether the wallet alone could spend with it in a block at `height`
    /// whose median-time-past is `median_time`.
    pub fn ready(&self, height: u32, median_time: u64) -> bool {
        self.alone() && height >= self.min_height && median_time >= self.min_time
    }
}

/// An unspent output of a tracked policy, with each clause's status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCoin {
    pub outpoint: OutPoint,
    pub output: TxOut,
    /// The height of the block that created it.
    pub height: u32,
    pub clauses: Vec<ClauseStatus>,
}

impl PolicyCoin {
    /// The clause to spend with alone at (`height`, `median_time`): the
    /// ready one needing the fewest signatures, so the smallest witness.
    pub fn best_ready(&self, policy: &Policy, height: u32, median_time: u64) -> Option<usize> {
        (0..self.clauses.len())
            .filter(|&i| self.clauses[i].ready(height, median_time))
            .min_by_key(|&i| {
                policy.clauses[i]
                    .0
                    .iter()
                    .map(|c| match c {
                        Condition::Keys { k, .. } => *k as usize,
                        _ => 0,
                    })
                    .sum::<usize>()
            })
    }
}

/// Tracked policy outputs by what spending them needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyBalance {
    /// The wallet could spend these alone in the next block.
    pub spendable: Amount,
    /// The wallet holds a clause's keys and preimages, but its timelocks
    /// aren't reached yet.
    pub locked: Amount,
    /// Every clause needs another signer or an unknown preimage.
    pub needs_others: Amount,
}

pub struct Wallet {
    seed: [u8; 64],
    scheme: SigScheme,
    /// Derived keys by index (key `i` from the seed and `i` alone, so any
    /// index derives on its own).
    keys: BTreeMap<u32, KeyPair>,
    /// The index `new_address` derives next: past every derived key.
    next_index: u32,
    by_address: HashMap<Address, u32>,
    by_key: HashMap<PublicKey, u32>,
    /// Tracked policies, by address.
    policies: HashMap<Address, Policy>,
    /// Known hashlock preimages, by hash.
    preimages: HashMap<[u8; 32], [u8; 32]>,
    /// Durable one-time signing state for stateful keys. Without it, they
    /// sign with their stateless fallback.
    signing_state: Option<SigningState>,
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.seed.iter_mut().for_each(|b| *b = 0);
    }
}

impl Wallet {
    pub fn from_seed(seed: [u8; 64], scheme: SigScheme) -> Self {
        let mut w = Wallet {
            seed,
            scheme,
            keys: BTreeMap::new(),
            next_index: 0,
            by_address: HashMap::new(),
            by_key: HashMap::new(),
            policies: HashMap::new(),
            preimages: HashMap::new(),
            signing_state: None,
        };
        w.new_address();
        w
    }

    pub fn generate(scheme: SigScheme) -> Self {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        Self::from_seed(seed, scheme)
    }

    /// A new wallet (a fresh random seed) with new signing state at `path`,
    /// attached: the only way to create signing state, since only a new
    /// seed's keys are known never to have signed. Back up the seed
    /// ([`Self::seed`]); never back up or copy the state, which a restore
    /// would make stale (`signing_state`).
    pub fn generate_with_signing_state(
        scheme: SigScheme,
        path: &std::path::Path,
    ) -> std::io::Result<Self> {
        let mut w = Self::generate(scheme);
        let state = SigningState::create(path, w.id())?;
        w.signing_state = Some(state);
        Ok(w)
    }

    /// The wallet's ID: a tagged hash of its seed, which signing state
    /// records so that it is never used by another wallet.
    pub fn id(&self) -> crate::hash::Hash512 {
        crate::hash::tagged_hash("BQPCOIN/wallet-id/v1", &[&self.seed])
    }

    /// The signing-state ID of the primary key, if it is stateful.
    pub fn primary_key_id(&self) -> crate::hash::Hash512 {
        self.keys[&0]
            .public_key()
            .one_time_key_id()
            .expect("a stateful key")
    }

    /// The seed, for the wallet's backup. Secret.
    pub fn seed(&self) -> [u8; 64] {
        self.seed
    }

    /// Derive the next key. SLH-DSA keys are stateless and may be reused
    /// safely, but fresh addresses are still better for privacy.
    pub fn new_address(&mut self) -> Address {
        let index = self.next_index;
        self.derive(index);
        self.keys[&index].address()
    }

    /// Derive key `index` (if it isn't yet), from the seed and `index`.
    fn derive(&mut self, index: u32) {
        self.next_index = self.next_index.max(index.saturating_add(1));
        if self.keys.contains_key(&index) {
            return;
        }
        let mut s = self.seed.to_vec();
        s.extend_from_slice(&(index as u64).to_le_bytes());
        let kp = KeyPair::from_seed(self.scheme, &s);
        s.iter_mut().for_each(|b| *b = 0);
        self.by_address.insert(kp.address(), index);
        self.by_key.insert(kp.public_key().clone(), index);
        self.keys.insert(index, kp);
    }

    /// The wallet's fingerprint in key origins: 4 bytes of a tagged hash of
    /// its seed.
    pub fn fingerprint(&self) -> [u8; 4] {
        let h = crate::hash::tagged_hash("BQPCOIN/wallet-fingerprint/v1", &[&self.seed]);
        h.as_bytes()[..4].try_into().unwrap()
    }

    /// A fresh key to contribute to a policy, with its origin for the
    /// descriptor.
    pub fn new_policy_key(&mut self) -> (PublicKey, KeyOrigin) {
        let index = self.next_index;
        self.derive(index);
        (
            self.keys[&index].public_key().clone(),
            KeyOrigin {
                fingerprint: self.fingerprint(),
                index,
            },
        )
    }

    /// Track a policy. Keys carrying this wallet's fingerprint are derived
    /// from their origins (so a wallet restored from its seed recognises
    /// them) and must match; other keys are this wallet's if it has derived
    /// them already. A policy with none of its keys is tracked watch-only.
    pub fn import_descriptor(&mut self, d: &Descriptor) -> Result<Address, WalletError> {
        let fp = self.fingerprint();
        let mine: Vec<(&PublicKey, u32)> = d
            .origins
            .iter()
            .filter(|(_, o)| o.fingerprint == fp)
            .map(|(pk, o)| (pk, o.index))
            .collect();
        for &(pk, index) in &mine {
            let mut s = self.seed.to_vec();
            s.extend_from_slice(&(index as u64).to_le_bytes());
            let derived = match self.keys.get(&index) {
                Some(kp) => kp.public_key().clone(),
                None => KeyPair::from_seed(self.scheme, &s).public_key().clone(),
            };
            s.iter_mut().for_each(|b| *b = 0);
            if derived != *pk {
                return Err(WalletError::KeyMismatch { index });
            }
        }
        for (_, index) in mine {
            self.derive(index);
        }
        let addr = d.address();
        self.policies.insert(addr, d.policy.clone());
        Ok(addr)
    }

    /// The tracked policy at `addr`.
    pub fn policy(&self, addr: &Address) -> Option<&Policy> {
        self.policies.get(addr)
    }

    pub fn policy_addresses(&self) -> HashSet<Address> {
        self.policies.keys().copied().collect()
    }

    /// Remember a hashlock preimage; returns its hash.
    pub fn add_preimage(&mut self, preimage: [u8; 32]) -> [u8; 32] {
        let h = hashlock(&preimage);
        self.preimages.insert(h, preimage);
        h
    }

    /// The next block's height and median-time-past, which its timelocks
    /// are checked against.
    pub fn next_block(chain: &Chain) -> (u32, u64) {
        (chain.height() + 1, chain.median_time_past(&chain.tip()))
    }

    /// Every unspent output of a tracked policy, with what each clause
    /// still needs.
    pub fn policy_coins(&self, chain: &Chain) -> Vec<PolicyCoin> {
        let addrs = self.policy_addresses();
        let maturity = chain.params().coinbase_maturity;
        let mut v: Vec<PolicyCoin> = chain
            .utxos_for(&addrs)
            .map(|(op, u)| {
                let policy = &self.policies[&u.output.address];
                let clauses = policy
                    .clauses
                    .iter()
                    .map(|clause| {
                        let mut st = ClauseStatus {
                            signatures_missing: 0,
                            preimages_missing: 0,
                            min_height: if u.coinbase {
                                u.height.saturating_add(maturity)
                            } else {
                                0
                            },
                            min_time: 0,
                        };
                        for c in &clause.0 {
                            match c {
                                Condition::Keys { k, keys } => {
                                    let held = keys
                                        .iter()
                                        .filter(|pk| self.by_key.contains_key(pk))
                                        .count();
                                    st.signatures_missing += (*k as usize).saturating_sub(held);
                                }
                                Condition::AfterHeight(h) => st.min_height = st.min_height.max(*h),
                                Condition::AfterTime(t) => st.min_time = st.min_time.max(*t),
                                Condition::OlderBlocks(n) => {
                                    st.min_height = st.min_height.max(u.height.saturating_add(*n))
                                }
                                Condition::HashLock(h) => {
                                    if !self.preimages.contains_key(h) {
                                        st.preimages_missing += 1;
                                    }
                                }
                            }
                        }
                        st
                    })
                    .collect();
                PolicyCoin {
                    outpoint: *op,
                    output: u.output.clone(),
                    height: u.height,
                    clauses,
                }
            })
            .collect();
        v.sort_by_key(|c| c.outpoint);
        v
    }

    /// Tracked policy outputs by what spending them needs, at the next
    /// block.
    pub fn policy_balance(&self, chain: &Chain) -> PolicyBalance {
        let (h, t) = Self::next_block(chain);
        let mut b = PolicyBalance::default();
        for c in self.policy_coins(chain) {
            let v = c.output.value;
            if c.clauses.iter().any(|s| s.ready(h, t)) {
                b.spendable += v;
            } else if c.clauses.iter().any(ClauseStatus::alone) {
                b.locked += v;
            } else {
                b.needs_others += v;
            }
        }
        b
    }

    /// Start spending tracked policy outputs, each `(outpoint, clause
    /// index)`, to `outputs`. Sign with [`Self::sign_partial`] and pass the
    /// result ([`PartialTx::to_bytes`]) to co-signers.
    pub fn start_policy_spend(
        &self,
        chain: &Chain,
        inputs: &[(OutPoint, usize)],
        outputs: Vec<TxOut>,
    ) -> Result<PartialTx, WalletError> {
        let mut spends = vec![];
        let mut total: Amount = 0;
        for &(op, i) in inputs {
            let u = chain
                .utxo(&op)
                .ok_or(WalletError::UnknownPolicyOutput(op))?;
            let policy = self
                .policies
                .get(&u.output.address)
                .ok_or(WalletError::UnknownPolicyOutput(op))?;
            let clause = policy.clauses.get(i).ok_or(WalletError::NoSuchClause)?;
            total = total
                .checked_add(u.output.value)
                .ok_or(WalletError::Partial(PartialError::Amounts))?;
            spends.push((u.output.clone(), clause.clone(), policy.path(i)));
        }
        let needed = outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or(WalletError::Partial(PartialError::Amounts))?;
        if needed > total {
            return Err(WalletError::InsufficientFunds {
                available: total,
                needed,
            });
        }
        let tx = Transaction {
            version: 1,
            claim: None,
            inputs: inputs
                .iter()
                .map(|&(prev, _)| TxIn {
                    prev,
                    witness: Witness::Key {
                        public_key: self.keys[&0].public_key().clone(),
                        signature: vec![],
                    },
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        PartialTx::new(*chain.chain_id(), tx, spends).map_err(WalletError::Partial)
    }

    /// Refuse a partial transaction for another chain, or with an input
    /// that isn't the chain's unspent output it names.
    fn check_partial(&self, chain: &Chain, ptx: &PartialTx) -> Result<(), WalletError> {
        if ptx.chain_id() != chain.chain_id() {
            return Err(WalletError::WrongChain);
        }
        for (i, p) in ptx.inputs().iter().enumerate() {
            let prev = ptx.tx().inputs[i].prev;
            if chain.utxo(&prev).map(|u| &u.output) != Some(&p.spent) {
                return Err(WalletError::SpentMismatch(prev));
            }
        }
        Ok(())
    }

    /// Add this wallet's signatures to the inputs of `ptx` spending
    /// policies it tracks (others are left alone), stopping at each key
    /// condition's threshold, so no one-time leaf is spent on a signature
    /// finalize wouldn't use. Each input must spend the chain's unspent
    /// output it names, whose value and address the caller should show
    /// before signing. Never adds a preimage: see
    /// [`Self::release_preimages`]. Returns how many signatures were added.
    pub fn sign_partial(&self, chain: &Chain, ptx: &mut PartialTx) -> Result<usize, WalletError> {
        self.check_partial(chain, ptx)?;
        let mut added = 0;
        for i in 0..ptx.inputs().len() {
            let p = &ptx.inputs()[i];
            if !self.policies.contains_key(&p.spent.address) {
                continue;
            }
            let msg = ptx.message(i).expect("an input");
            let clause = p.clause.clone();
            for (c, cond) in clause.0.iter().enumerate() {
                let Condition::Keys { k, keys } = cond else {
                    continue;
                };
                for (j, pk) in keys.iter().enumerate() {
                    let sigs = &ptx.inputs()[i].signatures;
                    let have = sigs.keys().filter(|(cc, _)| *cc as usize == c).count();
                    if have >= *k as usize {
                        break;
                    }
                    if sigs.contains_key(&(c as u8, j as u8)) {
                        continue;
                    }
                    let Some(&idx) = self.by_key.get(pk) else {
                        continue;
                    };
                    let sig = self.sign_with(chain, idx, msg.as_bytes());
                    ptx.add_signature(i, c as u8, j as u8, sig)
                        .map_err(WalletError::Partial)?;
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    /// Reveal the preimages this wallet knows for input `input`'s
    /// hashlocks, which must spend a policy it tracks. Signing never
    /// releases a secret: a preimage added here travels with `ptx` to
    /// whoever receives it, broadcast or not, so in a swap release it only
    /// when the spend should happen. Returns how many were added.
    pub fn release_preimages(
        &self,
        chain: &Chain,
        ptx: &mut PartialTx,
        input: usize,
    ) -> Result<usize, WalletError> {
        self.check_partial(chain, ptx)?;
        let p = ptx
            .inputs()
            .get(input)
            .ok_or(WalletError::Partial(PartialError::Malformed))?;
        if !self.policies.contains_key(&p.spent.address) {
            return Err(WalletError::UnknownPolicyOutput(
                ptx.tx().inputs[input].prev,
            ));
        }
        let mut found = vec![];
        for (c, cond) in p.clause.0.iter().enumerate() {
            if let Condition::HashLock(h) = cond
                && !p.preimages.contains_key(&(c as u8))
                && let Some(pre) = self.preimages.get(h)
            {
                found.push((c as u8, pre.to_vec()));
            }
        }
        let n = found.len();
        for (c, pre) in found {
            ptx.add_preimage(input, c, pre)
                .map_err(WalletError::Partial)?;
        }
        Ok(n)
    }

    /// The hashlock preimages the wallet knows, for their own backup: a
    /// descriptor holds only their hashes, and the seed doesn't derive
    /// them.
    pub fn preimages(&self) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = self.preimages.values().copied().collect();
        v.sort();
        v
    }

    /// Spend a tracked policy output alone, to `to` less `fee`, with the
    /// cheapest clause the wallet can satisfy at the next block.
    pub fn sweep_policy(
        &self,
        chain: &Chain,
        outpoint: OutPoint,
        to: Address,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        let coin = self
            .policy_coins(chain)
            .into_iter()
            .find(|c| c.outpoint == outpoint)
            .ok_or(WalletError::UnknownPolicyOutput(outpoint))?;
        let (h, t) = Self::next_block(chain);
        let clause = coin
            .best_ready(&self.policies[&coin.output.address], h, t)
            .ok_or(WalletError::NotSpendableAlone(outpoint))?;
        let value = coin
            .output
            .value
            .checked_sub(fee)
            .ok_or(WalletError::InsufficientFunds {
                available: coin.output.value,
                needed: fee,
            })?;
        let mut ptx = self.start_policy_spend(
            chain,
            &[(outpoint, clause)],
            vec![TxOut { value, address: to }],
        )?;
        self.sign_partial(chain, &mut ptx)?;
        // The wallet's own spend, which it finalizes itself.
        self.release_preimages(chain, &mut ptx, 0)?;
        ptx.finalize().map_err(WalletError::Partial)
    }

    /// Sign `msg` with key `idx`: with a freshly reserved one-time leaf
    /// when the key is stateful and the wallet has signing state, else
    /// statelessly.
    fn sign_with(&self, chain: &Chain, idx: u32, msg: &[u8]) -> Vec<u8> {
        let key = &self.keys[&idx];
        self.reserve_leaf(chain, idx)
            .and_then(|q| key.sign_one_time(q, msg))
            .unwrap_or_else(|| key.sign(msg))
    }

    /// Let stateful keys sign with one-time leaves, each reserved in
    /// `state` before its signature exists (`signing_state`). Refused, and
    /// the wallet keeps signing with its stateless fallback, unless the
    /// state is this wallet's own (and, as `SigningState::open` checks,
    /// its live copy). Without state, as after any seed-only restore,
    /// stateful keys sign with their fallback: the chain can't say which
    /// leaves this wallet released (abandoned payments, spends a reorg
    /// removed), so only its own live state makes a leaf safe to use.
    pub fn attach_signing_state(&mut self, state: SigningState) -> std::io::Result<()> {
        if state.wallet_id()? != self.id() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "signing state belongs to another wallet",
            ));
        }
        self.signing_state = Some(state);
        Ok(())
    }

    /// Sign statelessly from now on.
    pub fn detach_signing_state(&mut self) {
        self.signing_state = None;
    }

    /// A one-time leaf of key `idx`, durably reserved so that it is never
    /// offered again, and not one the chain records. `None` (sign with the
    /// fallback) without signing state, if the state can't be read or
    /// written, once the tree is exhausted, or for a stateless key.
    fn reserve_leaf(&self, chain: &Chain, idx: u32) -> Option<u32> {
        let state = self.signing_state.as_ref()?;
        let key = &self.keys[&idx];
        let id = key.public_key().one_time_key_id()?;
        loop {
            let leaf = state.reserve(&id, key.one_time_keys()).ok()??;
            if !chain.is_leaf_used(key.public_key(), leaf) {
                return Some(leaf);
            }
        }
    }

    pub fn primary_address(&self) -> Address {
        self.keys[&0].address()
    }

    /// The public key behind one of the wallet's addresses.
    pub fn public_key(&self, addr: &Address) -> Option<&PublicKey> {
        self.by_address.get(addr).map(|i| self.keys[i].public_key())
    }

    pub fn addresses(&self) -> HashSet<Address> {
        self.by_address.keys().copied().collect()
    }

    /// Spendable outputs at the next block height (mature only).
    pub fn spendable(&self, chain: &Chain) -> Vec<(OutPoint, TxOut)> {
        let addrs = self.addresses();
        let next = chain.height() + 1;
        let maturity = chain.params().coinbase_maturity;
        let mut v: Vec<_> = chain
            .utxos_for(&addrs)
            .filter(|(_, u)| !u.coinbase || next - u.height >= maturity)
            .map(|(op, u)| (*op, u.output.clone()))
            .collect();
        v.sort_by_key(|(op, _)| *op);
        v
    }

    pub fn balance(&self, chain: &Chain) -> Amount {
        let addrs = self.addresses();
        chain.utxos_for(&addrs).map(|(_, u)| u.output.value).sum()
    }

    /// Build and sign a payment. Change returns to the primary address.
    pub fn pay(
        &self,
        chain: &Chain,
        to: Address,
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        let needed = amount + fee;
        let mut coins = self.spendable(chain);
        coins.sort_by_key(|(_, o)| std::cmp::Reverse(o.value));
        let mut selected = vec![];
        let mut total = 0;
        for c in coins {
            if total >= needed {
                break;
            }
            total += c.1.value;
            selected.push(c);
        }
        if total < needed {
            return Err(WalletError::InsufficientFunds {
                available: total,
                needed,
            });
        }
        let mut outputs = vec![TxOut {
            value: amount,
            address: to,
        }];
        if total > needed {
            outputs.push(TxOut {
                value: total - needed,
                address: self.primary_address(),
            });
        }
        let placeholder = |idx: u32| Witness::Key {
            public_key: self.keys[&idx].public_key().clone(),
            signature: vec![],
        };
        let mut tx = Transaction {
            version: 1,
            claim: None,
            inputs: selected
                .iter()
                .map(|(op, o)| TxIn {
                    prev: *op,
                    witness: placeholder(self.by_address[&o.address]),
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        // The sighash excludes witnesses, so every input can be signed
        // against the same skeleton. With signing state, a stateful key
        // spends one freshly reserved leaf per input while it has any;
        // otherwise, and for stateless keys, the signature is stateless.
        for (i, (_, spent)) in selected.iter().enumerate() {
            let idx = self.by_address[&spent.address];
            let msg = tx.sighash(chain.chain_id(), i, spent);
            tx.inputs[i].witness = Witness::Key {
                public_key: self.keys[&idx].public_key().clone(),
                signature: self.sign_with(chain, idx, msg.as_bytes()),
            };
        }
        Ok(tx)
    }
}
