//! A deterministic single-seed wallet.
//!
//! Besides its own addresses, the wallet tracks **spending policies**
//! (docs/ARCHITECTURE.md §2b) imported as descriptors: it reports what each
//! policy output still needs (signatures from others, preimages, timelocks),
//! spends those it can satisfy alone, and co-signs [`PartialTx`]s for those
//! it can't. A wallet can be **locked**: it then keeps only public data
//! (its public keys, descriptors and the hashes of its preimages), enough
//! to track every output and report balances, and needs its seed again
//! ([`Wallet::unlock`]) to derive keys or sign (`crate::wallet_file` keeps
//! the seed encrypted at rest). Back up the seed and every descriptor: from those, a restored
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
    /// Locked: deriving keys, signing and preimages need the seed.
    Locked,
    /// A seed (or preimage) that isn't this wallet's.
    WrongSeed,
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
    /// A draft signed by a wallet other than the one that made it.
    DraftMismatch,
    /// A partial transaction's input isn't the chain's unspent output.
    SpentMismatch(OutPoint),
    /// No clause the wallet can satisfy alone at the next block.
    NotSpendableAlone(OutPoint),
    /// The signing state couldn't be read or written, or a planned
    /// one-time leaf couldn't sign: nothing was sent.
    SigningState,
    /// The payment would be larger than a block template can hold (local
    /// policy, [`crate::miner::template_budget`]), sized before anything is
    /// signed: consolidate smaller coins first (pay yourself in parts).
    TooLarge {
        /// Upper bound on the signed transaction's size.
        bytes: usize,
        limit: usize,
        inputs: usize,
    },
    Partial(PartialError),
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletError::TooLarge {
                bytes,
                limit,
                inputs,
            } => write!(
                f,
                "a payment from {inputs} inputs would be up to {bytes} bytes, more than a block \
                 template's {limit}: consolidate smaller coins first (pay yourself in parts)"
            ),
            e => write!(f, "{e:?}"),
        }
    }
}

/// Refuse a transaction whose size (or upper bound) exceeds the template
/// budget `limit`.
fn fits_template(limit: usize, bytes: usize, inputs: usize) -> Result<(), WalletError> {
    if bytes > limit {
        return Err(WalletError::TooLarge {
            bytes,
            limit,
            inputs,
        });
    }
    Ok(())
}

/// Each stateful key's next unreserved leaf (by one-time key ID), read
/// from the signing state before the chain lock.
pub(crate) type SigningCursors = BTreeMap<crate::hash::Hash512, u32>;

/// A test hook, run once per signing operation right before its first
/// signature (after any one-time leaf is reserved), so a test can pause
/// signing there and show the chain lock is free.
pub type SigningHook = std::sync::Arc<dyn Fn() + Send + Sync>;

/// What signing needs from the chain, copied while the caller holds the
/// chain (`Wallet::snapshot`), so that the signatures themselves, slow
/// with hash-based keys, are made without it: the chain ID the messages
/// commit to, the block template budget, and, for each stateful key the
/// signing may use, which of the leaves it could take next the chain
/// already records. Bound to the wallet that took it. Mempool admission
/// revalidates the finished transaction against the chain as it is then.
#[derive(Clone)]
pub(crate) struct ChainSnapshot {
    wallet: crate::hash::Hash512,
    chain_id: crate::hash::Hash512,
    budget: usize,
    /// Per stateful key (by one-time key ID): the leaves read, `from..to`,
    /// starting at the signing state's next leaf, just enough to find as
    /// many unrecorded leaves as the signing could use.
    windows: HashMap<crate::hash::Hash512, (u32, u32)>,
    used: HashSet<(crate::hash::Hash512, u32)>,
    hook: Option<SigningHook>,
    hooked: std::cell::Cell<bool>,
}

/// What a snapshot knows about one leaf.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LeafStatus {
    Unused,
    Used,
    /// Outside what was read: never signed with.
    Unknown,
}

impl ChainSnapshot {
    fn leaf(&self, id: &crate::hash::Hash512, leaf: u32) -> LeafStatus {
        match self.windows.get(id) {
            Some(&(from, to)) if (from..to).contains(&leaf) => {
                if self.used.contains(&(*id, leaf)) {
                    LeafStatus::Used
                } else {
                    LeafStatus::Unused
                }
            }
            _ => LeafStatus::Unknown,
        }
    }

    /// Run the test hook, once, before the first signature.
    fn before_signature(&self) {
        if !self.hooked.replace(true)
            && let Some(h) = &self.hook
        {
            h();
        }
    }
}

/// A payment selected and laid out against the chain (with empty
/// signatures), ready to be signed without it: [`Wallet::draft_payment`]
/// then [`Wallet::sign_payment`].
#[derive(Clone)]
pub(crate) struct PaymentDraft {
    tx: Transaction,
    spent: Vec<TxOut>,
    idxs: Vec<u32>,
    snapshot: ChainSnapshot,
}

/// A partial transaction checked against the chain, with what signing it
/// needs: [`Wallet::prepare_partial`] (or [`Wallet::draft_sweep`]) then
/// [`Wallet::sign_partial_draft`]. The transaction travels inside, so the
/// one signed is the one checked.
#[derive(Clone)]
pub(crate) struct PartialDraft {
    ptx: PartialTx,
    snapshot: ChainSnapshot,
}

impl PaymentDraft {
    pub(crate) fn set_hook(&mut self, hook: Option<SigningHook>) {
        self.snapshot.hook = hook;
    }
}

impl PartialDraft {
    pub(crate) fn set_hook(&mut self, hook: Option<SigningHook>) {
        self.snapshot.hook = hook;
    }
}

/// The confirmed balance by what the next block can spend
/// ([`Wallet::balances`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub confirmed: Amount,
    pub spendable: Amount,
    pub immature: Amount,
    pub reserved: Amount,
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

/// What only an unlocked wallet holds.
struct Secrets {
    seed: [u8; 64],
    /// Key pairs by index, for every public key the wallet has.
    keys: BTreeMap<u32, KeyPair>,
    /// Known hashlock preimages, by hash.
    preimages: HashMap<[u8; 32], [u8; 32]>,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.seed.iter_mut().for_each(|b| *b = 0);
        for p in self.preimages.values_mut() {
            p.iter_mut().for_each(|b| *b = 0);
        }
    }
}

/// A wallet's public data, all a locked wallet keeps (and what
/// `crate::wallet_file` stores in the clear).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPublic {
    pub scheme: SigScheme,
    pub id: crate::hash::Hash512,
    pub fingerprint: [u8; 4],
    /// The issuance cursor: the next index `new_address` hands out.
    pub next_index: u32,
    /// Public keys by derivation index (issued ones, and discovery's
    /// lookahead past the cursor).
    pub keys: Vec<(u32, PublicKey)>,
    pub descriptors: Vec<Descriptor>,
    pub preimage_hashes: Vec<[u8; 32]>,
}

pub struct Wallet {
    scheme: SigScheme,
    id: crate::hash::Hash512,
    fingerprint: [u8; 4],
    /// Public keys by index (key `i` derives from the seed and `i` alone,
    /// so any index derives on its own).
    pubs: BTreeMap<u32, PublicKey>,
    /// The issuance cursor: the next index `new_address` (or
    /// `new_policy_key`) hands out. Past every key handed out or seen
    /// funded, but not past discovery's lookahead: those keys are derived to
    /// look for funds, not issued, so a restored wallet's next address is
    /// the first unused one, inside the gap the next restore scans.
    next_index: u32,
    by_address: HashMap<Address, u32>,
    by_key: HashMap<PublicKey, u32>,
    /// Tracked policies, by address.
    descriptors: HashMap<Address, Descriptor>,
    /// Hashes of the preimages the wallet knows (the preimages themselves
    /// are secrets).
    preimage_hashes: HashSet<[u8; 32]>,
    /// `None` while locked.
    secrets: Option<Secrets>,
    /// Durable one-time signing state for stateful keys. Without it, they
    /// sign with their stateless fallback.
    signing_state: Option<SigningState>,
}

fn wallet_id(seed: &[u8; 64]) -> crate::hash::Hash512 {
    crate::hash::tagged_hash("BQPCOIN/wallet-id/v1", &[seed])
}

fn wallet_fingerprint(seed: &[u8; 64]) -> [u8; 4] {
    let h = crate::hash::tagged_hash("BQPCOIN/wallet-fingerprint/v1", &[seed]);
    h.as_bytes()[..4].try_into().unwrap()
}

/// Key `index` of `seed`.
fn derive_key(seed: &[u8; 64], scheme: SigScheme, index: u32) -> KeyPair {
    let mut s = seed.to_vec();
    s.extend_from_slice(&(index as u64).to_le_bytes());
    let kp = KeyPair::from_seed(scheme, &s);
    s.iter_mut().for_each(|b| *b = 0);
    kp
}

impl Wallet {
    pub fn from_seed(seed: [u8; 64], scheme: SigScheme) -> Self {
        let mut w = Wallet {
            scheme,
            id: wallet_id(&seed),
            fingerprint: wallet_fingerprint(&seed),
            pubs: BTreeMap::new(),
            next_index: 0,
            by_address: HashMap::new(),
            by_key: HashMap::new(),
            descriptors: HashMap::new(),
            preimage_hashes: HashSet::new(),
            secrets: Some(Secrets {
                seed,
                keys: BTreeMap::new(),
                preimages: HashMap::new(),
            }),
            signing_state: None,
        };
        w.new_address().expect("unlocked");
        w
    }

    /// A locked wallet from its public data (as stored).
    pub fn from_public(p: WalletPublic) -> Self {
        let mut w = Wallet {
            scheme: p.scheme,
            id: p.id,
            fingerprint: p.fingerprint,
            pubs: BTreeMap::new(),
            next_index: p.next_index,
            by_address: HashMap::new(),
            by_key: HashMap::new(),
            descriptors: p
                .descriptors
                .into_iter()
                .map(|d| (d.address(), d))
                .collect(),
            preimage_hashes: p.preimage_hashes.into_iter().collect(),
            secrets: None,
            signing_state: None,
        };
        for (i, pk) in p.keys {
            w.add_public(i, pk);
        }
        w
    }

    /// The wallet's public data: all a locked wallet keeps.
    pub fn public(&self) -> WalletPublic {
        let mut descriptors: Vec<Descriptor> = self.descriptors.values().cloned().collect();
        descriptors.sort_by_key(|d| d.to_string());
        let mut preimage_hashes: Vec<[u8; 32]> = self.preimage_hashes.iter().copied().collect();
        preimage_hashes.sort();
        WalletPublic {
            scheme: self.scheme,
            id: self.id,
            fingerprint: self.fingerprint,
            next_index: self.next_index,
            keys: self.pubs.iter().map(|(i, k)| (*i, k.clone())).collect(),
            descriptors,
            preimage_hashes,
        }
    }

    fn add_public(&mut self, index: u32, pk: PublicKey) {
        self.by_address.insert(pk.address(), index);
        self.by_key.insert(pk.clone(), index);
        self.pubs.insert(index, pk);
    }

    pub fn is_locked(&self) -> bool {
        self.secrets.is_none()
    }

    /// Forget the seed, key pairs and preimages; keep tracking.
    pub fn lock(&mut self) {
        self.secrets = None;
    }

    /// Unlock with the wallet's seed and its preimages: every stored public
    /// key must derive from the seed again, and every preimage must open
    /// a hash the wallet records.
    pub fn unlock(&mut self, seed: [u8; 64], preimages: &[[u8; 32]]) -> Result<(), WalletError> {
        if wallet_id(&seed) != self.id {
            return Err(WalletError::WrongSeed);
        }
        let mut keys = BTreeMap::new();
        for (&i, pk) in &self.pubs {
            let kp = derive_key(&seed, self.scheme, i);
            if kp.public_key() != pk {
                return Err(WalletError::KeyMismatch { index: i });
            }
            keys.insert(i, kp);
        }
        let mut map = HashMap::new();
        for p in preimages {
            let h = hashlock(p);
            if !self.preimage_hashes.contains(&h) {
                return Err(WalletError::WrongSeed);
            }
            map.insert(h, *p);
        }
        self.secrets = Some(Secrets {
            seed,
            keys,
            preimages: map,
        });
        Ok(())
    }

    fn secrets(&self) -> Result<&Secrets, WalletError> {
        self.secrets.as_ref().ok_or(WalletError::Locked)
    }

    pub fn scheme(&self) -> SigScheme {
        self.scheme
    }

    /// Whether signing state is attached.
    pub fn has_signing_state(&self) -> bool {
        self.signing_state.is_some()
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
        self.id
    }

    /// The signing-state ID of the primary key, if it is stateful.
    pub fn primary_key_id(&self) -> crate::hash::Hash512 {
        self.pubs[&0].one_time_key_id().expect("a stateful key")
    }

    /// The seed, for the wallet's backup. Secret.
    pub fn seed(&self) -> Result<[u8; 64], WalletError> {
        Ok(self.secrets()?.seed)
    }

    /// Derive the next key. SLH-DSA keys are stateless and may be reused
    /// safely, but fresh addresses are still better for privacy.
    pub fn new_address(&mut self) -> Result<Address, WalletError> {
        // Handing out a key needs the wallet unlocked, even one already
        // derived (discovery's lookahead): a locked wallet issues nothing.
        self.secrets()?;
        let index = self.next_index;
        self.derive(index)?;
        self.issued(index);
        Ok(self.pubs[&index].address())
    }

    /// Key `index` is handed out (or known in use): never issue it again.
    fn issued(&mut self, index: u32) {
        self.next_index = self.next_index.max(index.saturating_add(1));
    }

    /// Derive key `index` (if it isn't yet), from the seed and `index`.
    fn derive(&mut self, index: u32) -> Result<(), WalletError> {
        if self.pubs.contains_key(&index) {
            return Ok(());
        }
        let secrets = self.secrets.as_mut().ok_or(WalletError::Locked)?;
        let kp = derive_key(&secrets.seed, self.scheme, index);
        let pk = kp.public_key().clone();
        secrets.keys.insert(index, kp);
        self.add_public(index, pk);
        Ok(())
    }

    /// The wallet's fingerprint in key origins: 4 bytes of a tagged hash of
    /// its seed.
    pub fn fingerprint(&self) -> [u8; 4] {
        self.fingerprint
    }

    /// A fresh key to contribute to a policy, with its origin for the
    /// descriptor.
    pub fn new_policy_key(&mut self) -> Result<(PublicKey, KeyOrigin), WalletError> {
        self.secrets()?;
        let index = self.next_index;
        self.derive(index)?;
        self.issued(index);
        Ok((
            self.pubs[&index].clone(),
            KeyOrigin {
                fingerprint: self.fingerprint,
                index,
            },
        ))
    }

    /// Track a policy. Keys carrying this wallet's fingerprint are derived
    /// from their origins (so a wallet restored from its seed recognises
    /// them) and must match; other keys are this wallet's if it has derived
    /// them already. A policy with none of its keys is tracked watch-only.
    /// A locked wallet imports only if every key the origins name is one it
    /// has already.
    pub fn import_descriptor(&mut self, d: &Descriptor) -> Result<Address, WalletError> {
        let mine: Vec<(&PublicKey, u32)> = d
            .origins
            .iter()
            .filter(|(_, o)| o.fingerprint == self.fingerprint)
            .map(|(pk, o)| (pk, o.index))
            .collect();
        for &(pk, index) in &mine {
            let derived = match self.pubs.get(&index) {
                Some(k) => k.clone(),
                None => derive_key(&self.secrets()?.seed, self.scheme, index)
                    .public_key()
                    .clone(),
            };
            if derived != *pk {
                return Err(WalletError::KeyMismatch { index });
            }
        }
        for (_, index) in mine {
            self.derive(index)?;
            self.issued(index);
        }
        let addr = d.address();
        self.descriptors.insert(addr, d.clone());
        Ok(addr)
    }

    /// The tracked policy at `addr`.
    pub fn policy(&self, addr: &Address) -> Option<&Policy> {
        self.descriptors.get(addr).map(|d| &d.policy)
    }

    /// The tracked policies' descriptors.
    pub fn descriptors(&self) -> Vec<&Descriptor> {
        self.descriptors.values().collect()
    }

    pub fn policy_addresses(&self) -> HashSet<Address> {
        self.descriptors.keys().copied().collect()
    }

    /// Remember a hashlock preimage; returns its hash.
    pub fn add_preimage(&mut self, preimage: [u8; 32]) -> Result<[u8; 32], WalletError> {
        let secrets = self.secrets.as_mut().ok_or(WalletError::Locked)?;
        let h = hashlock(&preimage);
        secrets.preimages.insert(h, preimage);
        self.preimage_hashes.insert(h);
        Ok(h)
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
                let policy = &self.descriptors[&u.output.address].policy;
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
                                    if !self.preimage_hashes.contains(h) {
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
                .policy(&u.output.address)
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
                        public_key: self.pubs[&0].clone(),
                        signature: vec![],
                    },
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        let ptx = PartialTx::new(*chain.chain_id(), tx, spends).map_err(WalletError::Partial)?;
        fits_template(
            crate::miner::template_budget(chain.params()),
            ptx.max_final_size(),
            ptx.inputs().len(),
        )?;
        Ok(ptx)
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
        let cursors = self.signing_cursors();
        let draft = self.prepare_partial(chain, ptx.clone(), cursors.as_ref())?;
        let (signed, added) = self.sign_partial_draft(draft)?;
        *ptx = signed;
        Ok(added)
    }

    /// The part of [`Self::sign_partial`] that needs the chain: check
    /// `ptx` against it (every input an unspent output, the right chain,
    /// a finished size that fits a block) and copy what signing needs. A
    /// caller holding the chain lock releases it before
    /// [`Self::sign_partial_draft`].
    pub(crate) fn prepare_partial(
        &self,
        chain: &Chain,
        ptx: PartialTx,
        cursors: Option<&SigningCursors>,
    ) -> Result<PartialDraft, WalletError> {
        self.secrets()?;
        self.check_partial(chain, &ptx)?;
        // Before any signature (or one-time leaf), whoever started it: the
        // finished spend must fit a block, whichever paths its signers take.
        fits_template(
            crate::miner::template_budget(chain.params()),
            ptx.max_final_size(),
            ptx.inputs().len(),
        )?;
        let mut idxs = vec![];
        for p in ptx.inputs() {
            for cond in &p.clause.0 {
                if let Condition::Keys { keys, .. } = cond {
                    idxs.extend(keys.iter().filter_map(|pk| self.by_key.get(pk).copied()));
                }
            }
        }
        let snapshot = self.snapshot(chain, idxs, cursors)?;
        Ok(PartialDraft { ptx, snapshot })
    }

    /// Sign a [`PartialDraft`] without the chain: the transaction it
    /// checked, by the wallet that checked it. Returns the transaction and
    /// how many signatures were added.
    pub(crate) fn sign_partial_draft(
        &self,
        draft: PartialDraft,
    ) -> Result<(PartialTx, usize), WalletError> {
        self.secrets()?;
        let PartialDraft {
            mut ptx,
            snapshot: snap,
        } = draft;
        if snap.wallet != self.id() || ptx.chain_id() != &snap.chain_id {
            return Err(WalletError::DraftMismatch);
        }
        let snap = &snap;
        let ptx = &mut ptx;
        let mut added = 0;
        for i in 0..ptx.inputs().len() {
            let p = &ptx.inputs()[i];
            if !self.descriptors.contains_key(&p.spent.address) {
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
                    let sig = self.sign_with(snap, idx, msg.as_bytes())?;
                    ptx.add_signature(i, c as u8, j as u8, sig)
                        .map_err(WalletError::Partial)?;
                    added += 1;
                }
            }
        }
        Ok((ptx.clone(), added))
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
        if !self.descriptors.contains_key(&p.spent.address) {
            return Err(WalletError::UnknownPolicyOutput(
                ptx.tx().inputs[input].prev,
            ));
        }
        let mut found = vec![];
        for (c, cond) in p.clause.0.iter().enumerate() {
            if let Condition::HashLock(h) = cond
                && !p.preimages.contains_key(&(c as u8))
                && let Some(pre) = self.secrets()?.preimages.get(h)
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
    pub fn preimages(&self) -> Result<Vec<[u8; 32]>, WalletError> {
        let mut v: Vec<[u8; 32]> = self.secrets()?.preimages.values().copied().collect();
        v.sort();
        Ok(v)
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
        let cursors = self.signing_cursors();
        let draft = self.draft_sweep(chain, outpoint, to, fee, cursors.as_ref())?;
        self.finish_sweep(draft)
    }

    /// The part of [`Self::sweep_policy`] that needs the chain: choose the
    /// clause, lay the spend out with its preimages (the wallet's own
    /// spend, which it finalizes itself) and copy what signing needs. A
    /// caller holding the chain lock releases it before
    /// [`Self::finish_sweep`].
    pub(crate) fn draft_sweep(
        &self,
        chain: &Chain,
        outpoint: OutPoint,
        to: Address,
        fee: Amount,
        cursors: Option<&SigningCursors>,
    ) -> Result<PartialDraft, WalletError> {
        let coin = self
            .policy_coins(chain)
            .into_iter()
            .find(|c| c.outpoint == outpoint)
            .ok_or(WalletError::UnknownPolicyOutput(outpoint))?;
        let (h, t) = Self::next_block(chain);
        let clause = coin
            .best_ready(&self.descriptors[&coin.output.address].policy, h, t)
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
        self.release_preimages(chain, &mut ptx, 0)?;
        self.prepare_partial(chain, ptx, cursors)
    }

    /// Sign and finalize a sweep from [`Self::draft_sweep`], without the
    /// chain.
    pub(crate) fn finish_sweep(&self, draft: PartialDraft) -> Result<Transaction, WalletError> {
        let (ptx, _) = self.sign_partial_draft(draft)?;
        ptx.finalize().map_err(WalletError::Partial)
    }

    /// Each stateful key's next unreserved leaf, from one read of the
    /// signing state, taken *before* the chain lock (a read waits for the
    /// state's file lock and decodes the file). `None` without signing
    /// state or if it can't be read: stateful keys then sign with their
    /// fallback. A cursor may be stale by the time of signing (another
    /// instance reserved meanwhile); the snapshot built on it then simply
    /// doesn't cover the leaf reserved, which is never signed with.
    pub(crate) fn signing_cursors(&self) -> Option<SigningCursors> {
        self.signing_state.as_ref()?.next_leaves().ok()
    }

    /// Copy what signing with keys `idxs` needs from `chain` (see
    /// [`ChainSnapshot`]); a key listed n times may sign n times. Cheap
    /// enough to run under the chain lock, and it never touches the signing
    /// state: `cursors` ([`Self::signing_cursors`]) were read before. With
    /// none, no leaf is read (stateful keys sign with their fallback);
    /// otherwise each stateful key reads from its cursor until it has found
    /// as many unrecorded leaves as it could use, usually one lookup per
    /// signature.
    pub(crate) fn snapshot(
        &self,
        chain: &Chain,
        idxs: impl IntoIterator<Item = u32>,
        cursors: Option<&SigningCursors>,
    ) -> Result<ChainSnapshot, WalletError> {
        let secrets = self.secrets()?;
        let mut snap = ChainSnapshot {
            wallet: self.id(),
            chain_id: *chain.chain_id(),
            budget: crate::miner::template_budget(chain.params()),
            windows: HashMap::new(),
            used: HashSet::new(),
            hook: None,
            hooked: std::cell::Cell::new(false),
        };
        let Some(cursors) = cursors else {
            return Ok(snap);
        };
        let mut need: BTreeMap<crate::hash::Hash512, (u32, usize)> = BTreeMap::new();
        for idx in idxs {
            let Some(key) = secrets.keys.get(&idx) else {
                continue;
            };
            if let Some(id) = key.public_key().one_time_key_id() {
                need.entry(id).or_insert((idx, 0)).1 += 1;
            }
        }
        for (id, (idx, n)) in need {
            let key = &secrets.keys[&idx];
            let from = cursors.get(&id).copied().unwrap_or(0);
            let (mut leaf, mut found) = (from, 0);
            while found < n && leaf < key.one_time_keys() {
                if chain.is_leaf_used(key.public_key(), leaf) {
                    snap.used.insert((id, leaf));
                } else {
                    found += 1;
                }
                leaf += 1;
            }
            snap.windows.insert(id, (from, leaf));
        }
        Ok(snap)
    }

    /// For a payment `tx` (empty signatures) signed by keys `idxs`: plan a
    /// one-time leaf for as many inputs of each stateful key as it has
    /// leaves left, under one hold of the signing state, and reserve them
    /// only if the payment then fits the template budget, with that key's
    /// remaining inputs at their fallback and stateless inputs at their
    /// scheme's longest. A key's first inputs (in input order) take its
    /// leaves. `None` if there is no signing state or it still wouldn't
    /// fit: then nothing is reserved.
    fn plan_one_time(
        &self,
        snap: &ChainSnapshot,
        tx: &Transaction,
        idxs: &[u32],
    ) -> Result<Option<crate::signing_state::LeafPlan>, WalletError> {
        let Some(state) = self.signing_state.as_ref() else {
            return Ok(None);
        };
        let secrets = self.secrets()?;
        let mut wants: Vec<(crate::hash::Hash512, u32, usize)> = vec![];
        for idx in idxs {
            let key = &secrets.keys[idx];
            if let Some(id) = key.public_key().one_time_key_id() {
                match wants.iter_mut().find(|(k, _, _)| *k == id) {
                    Some(w) => w.2 += 1,
                    None => wants.push((id, key.one_time_keys(), 1)),
                }
            }
        }
        if wants.is_empty() {
            return Ok(None);
        }
        let limit = snap.budget;
        let one_time = SigScheme::LmsShake192Hybrid
            .one_time_signature_len()
            .expect("the hybrid's one-time length");
        let ids: Vec<Option<crate::hash::Hash512>> = idxs
            .iter()
            .map(|i| secrets.keys[i].public_key().one_time_key_id())
            .collect();
        // The size with this plan: each key's first inputs one-time, the
        // rest (and stateless inputs) at their scheme's longest.
        let size = |plan: &crate::signing_state::LeafPlan| {
            let mut taken: std::collections::BTreeMap<crate::hash::Hash512, usize> =
                Default::default();
            let lens = idxs.iter().zip(&ids).map(|(i, id)| match id {
                Some(id) => {
                    let k = taken.entry(*id).or_default();
                    *k += 1;
                    if *k <= plan.get(id).map_or(0, Vec::len) {
                        one_time
                    } else {
                        self.pubs[i].scheme.signature_len()
                    }
                }
                None => self.pubs[i].scheme.signature_len(),
            });
            tx.serialized_size_with(lens)
        };
        state
            // Only leaves known to be unrecorded: one outside what the
            // snapshot read counts as used (skipped, never signed with).
            .reserve_plan(
                &wants,
                &|id, leaf| snap.leaf(id, leaf) != LeafStatus::Unused,
                &mut |plan| size(plan) <= limit,
            )
            .map_err(|_| WalletError::SigningState)
    }

    /// Sign `msg` with key `idx`: with a freshly reserved one-time leaf
    /// when the key is stateful and the wallet has signing state, else
    /// statelessly.
    fn sign_with(
        &self,
        snap: &ChainSnapshot,
        idx: u32,
        msg: &[u8],
    ) -> Result<Vec<u8>, WalletError> {
        let key = self
            .secrets()?
            .keys
            .get(&idx)
            .ok_or(WalletError::DraftMismatch)?;
        let leaf = self.reserve_leaf(snap, idx);
        snap.before_signature();
        Ok(leaf
            .and_then(|q| key.sign_one_time(q, msg))
            .unwrap_or_else(|| key.sign(msg)))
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
    fn reserve_leaf(&self, snap: &ChainSnapshot, idx: u32) -> Option<u32> {
        let state = self.signing_state.as_ref()?;
        let key = self.secrets.as_ref()?.keys.get(&idx)?;
        let id = key.public_key().one_time_key_id()?;
        if !snap.windows.contains_key(&id) {
            return None; // no leaves were read: the fallback
        }
        loop {
            let leaf = state.reserve(&id, key.one_time_keys()).ok()??;
            match snap.leaf(&id, leaf) {
                LeafStatus::Unused => return Some(leaf),
                LeafStatus::Used => continue, // the chain has it: skip it
                // Beyond what was read (another instance reserved
                // meanwhile): the leaf stays consumed, unused.
                LeafStatus::Unknown => return None,
            }
        }
    }

    /// Derive receiving keys until `gap` consecutive indices hold no
    /// funds by `funded`, as a restored wallet must (moving the issuance
    /// cursor past funded ones only, so the lookahead stays unissued): the seed alone doesn't
    /// say how many addresses were handed out. At least `keys` keys are
    /// derived regardless. Repeatable: keys the wallet has aren't derived
    /// again, so after more of the chain arrives it continues from where
    /// funds now appear (a rescan). `funded` is usually a snapshot of the
    /// chain's funded addresses ([`Chain::funded_addresses`]), so no chain
    /// lock is held while keys derive. Returns how many keys the wallet has.
    pub fn discover(
        &mut self,
        funded: &dyn Fn(&Address) -> bool,
        gap: u32,
        keys: u32,
    ) -> Result<u32, WalletError> {
        let mut last_used: Option<u32> = None;
        let mut index = 0u32;
        loop {
            let end = match last_used {
                Some(u) => u.saturating_add(gap),
                None => gap.saturating_sub(1),
            }
            .max(keys.saturating_sub(1));
            if index > end {
                break;
            }
            self.derive(index)?;
            if funded(&self.pubs[&index].address()) {
                last_used = Some(index);
                self.issued(index);
            }
            index += 1;
        }
        Ok(self.pubs.len() as u32)
    }

    pub fn primary_address(&self) -> Address {
        self.pubs[&0].address()
    }

    /// The public key behind one of the wallet's addresses.
    pub fn public_key(&self, addr: &Address) -> Option<&PublicKey> {
        self.by_address.get(addr).map(|i| &self.pubs[i])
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

    /// The confirmed balance split by what can be spent in the next block:
    /// `spendable` (mature and not already spent by a pending transaction,
    /// `pending` saying which are), `immature` (coinbases not yet mature
    /// at the next height) and `reserved` (mature, spent by a pending
    /// transaction). They add up to `confirmed`, which is [`Self::balance`].
    pub fn balances(&self, chain: &Chain, pending: &dyn Fn(&OutPoint) -> bool) -> Balances {
        let addrs = self.addresses();
        let next = chain.height() + 1;
        let maturity = chain.params().coinbase_maturity;
        let mut b = Balances::default();
        for (op, u) in chain.utxos_for(&addrs) {
            let v = u.output.value;
            b.confirmed += v;
            if u.coinbase && next - u.height < maturity {
                b.immature += v;
            } else if pending(op) {
                b.reserved += v;
            } else {
                b.spendable += v;
            }
        }
        b
    }

    /// Build and sign a payment. Change returns to the primary address.
    pub fn pay(
        &self,
        chain: &Chain,
        to: Address,
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        self.pay_excluding(chain, &|_| false, to, amount, fee)
    }

    /// [`Self::pay`], never selecting an output `pending` says is already
    /// spent (by a pooled transaction): a second payment before the first
    /// confirms uses other coins, rather than signing (and spending
    /// one-time leaves on) a conflict.
    pub fn pay_excluding(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
        to: Address,
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        let cursors = self.signing_cursors();
        let draft = self.draft_payment(chain, pending, to, amount, fee, cursors.as_ref())?;
        self.sign_payment(draft)
    }

    /// The part of [`Self::pay_excluding`] that needs the chain: select
    /// the coins and lay the payment out, with empty signatures, and copy
    /// what signing needs ([`ChainSnapshot`]). Cheap; a caller holding the
    /// chain lock releases it before [`Self::sign_payment`].
    pub(crate) fn draft_payment(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
        to: Address,
        amount: Amount,
        fee: Amount,
        cursors: Option<&SigningCursors>,
    ) -> Result<PaymentDraft, WalletError> {
        self.secrets()?;
        let needed = amount
            .checked_add(fee)
            .ok_or(WalletError::Partial(PartialError::Amounts))?;
        let mut coins = self.spendable(chain);
        coins.retain(|(op, _)| !pending(op));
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
        // The skeleton, with empty signatures: sizes are counted from it,
        // never by building signatures (a 10,000-input consolidation would
        // otherwise allocate hundreds of megabytes before being refused).
        let tx = Transaction {
            version: 1,
            claim: None,
            inputs: selected
                .iter()
                .map(|(op, o)| TxIn {
                    prev: *op,
                    witness: Witness::Key {
                        public_key: self.pubs[&self.by_address[&o.address]].clone(),
                        signature: vec![],
                    },
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        let idxs: Vec<u32> = selected
            .iter()
            .map(|(_, o)| self.by_address[&o.address])
            .collect();
        let spent = selected.iter().map(|(_, o)| o.clone()).collect();
        let snapshot = self.snapshot(chain, idxs.iter().copied(), cursors)?;
        Ok(PaymentDraft {
            tx,
            spent,
            idxs,
            snapshot,
        })
    }

    /// Sign a [`PaymentDraft`], without the chain: sized against the
    /// template budget first (planning one-time leaves when only those
    /// fit), so a payment too large is refused before any signature or
    /// leaf. The chain may have moved on since the draft; mempool
    /// admission checks the result against it as it is then.
    pub(crate) fn sign_payment(&self, draft: PaymentDraft) -> Result<Transaction, WalletError> {
        self.secrets()?;
        let PaymentDraft {
            mut tx,
            spent,
            idxs,
            snapshot: snap,
        } = draft;
        // The draft's own wallet, before anything is reserved or signed:
        // the same seed, and each input's key the one this wallet would
        // sign with (a wallet restored from the seed under another scheme
        // has the same ID but other keys).
        let own = |(input, idx): (&TxIn, &u32)| {
            input.witness.key().map(|(pk, _)| pk) == self.pubs.get(idx)
        };
        if snap.wallet != self.id()
            || idxs.len() != tx.inputs.len()
            || !tx.inputs.iter().zip(&idxs).all(own)
        {
            return Err(WalletError::DraftMismatch);
        }
        let scheme = |idx: &u32| self.pubs[idx].scheme;
        // The fast path: every signature at its scheme's longest (a hybrid
        // input at its 16,225-byte fallback), a bound that holds whether or
        // not one-time leaves turn out to be available.
        let bound = tx.serialized_size_with(idxs.iter().map(|i| scheme(i).signature_len()));
        if bound <= snap.budget {
            for (i, spent) in spent.iter().enumerate() {
                let msg = tx.sighash(&snap.chain_id, i, spent);
                tx.inputs[i].witness = Witness::Key {
                    public_key: self.pubs[&idxs[i]].clone(),
                    signature: self.sign_with(&snap, idxs[i], msg.as_bytes())?,
                };
            }
        } else {
            // Too large with every hybrid input at its fallback: plan the
            // one-time leaves each key has left under one hold of the
            // signing state, size the payment with them (the inputs left
            // over at their fallback), and reserve them only if it fits.
            // Nothing is reserved otherwise.
            let planned = self.plan_one_time(&snap, &tx, &idxs)?;
            let Some(plan) = planned else {
                return Err(WalletError::TooLarge {
                    bytes: bound,
                    limit: snap.budget,
                    inputs: tx.inputs.len(),
                });
            };
            let mut next: std::collections::BTreeMap<crate::hash::Hash512, usize> =
                Default::default();
            for (i, spent) in spent.iter().enumerate() {
                let idx = idxs[i];
                let msg = tx.sighash(&snap.chain_id, i, spent);
                let key = &self.secrets()?.keys[&idx];
                let signature = match key.public_key().one_time_key_id() {
                    // A planned leaf: it signs, or the payment fails. It
                    // never silently falls back to the longer signature;
                    // only the inputs the plan sized at their fallback use it.
                    Some(id) => {
                        let k = next.entry(id).or_default();
                        let leaf = plan.get(&id).and_then(|v| v.get(*k)).copied();
                        *k += 1;
                        snap.before_signature();
                        match leaf {
                            Some(leaf) => key
                                .sign_one_time(leaf, msg.as_bytes())
                                .ok_or(WalletError::SigningState)?,
                            None => key.sign(msg.as_bytes()),
                        }
                    }
                    None => {
                        snap.before_signature();
                        key.sign(msg.as_bytes())
                    }
                };
                tx.inputs[i].witness = Witness::Key {
                    public_key: self.pubs[&idx].clone(),
                    signature,
                };
            }
        }
        // The signed size, exactly (never above the bound above).
        fits_template(snap.budget, tx.serialized_size(), tx.inputs.len())?;
        Ok(tx)
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::params::Params;

    fn hybrid_with_state(tag: &str) -> (Wallet, std::path::PathBuf) {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "bqpcoin-snapshot-{tag}-{}",
            u64::from_le_bytes(rnd)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state");
        let w = Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &path).unwrap();
        (w, path)
    }

    /// Without signing state no leaf is read: stateful keys fall back. With
    /// it, a key reads from its next leaf just as many as it could sign
    /// with (one per listed use), not its whole tree.
    #[test]
    fn a_snapshot_reads_only_the_leaves_signing_can_use() {
        let chain = Chain::new(Params::regtest());
        let (w, path) = hybrid_with_state("reads");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        let stateless = Wallet::from_seed(w.seed().unwrap(), SigScheme::LmsShake192Hybrid);
        let s = stateless
            .snapshot(&chain, [idx, idx], stateless.signing_cursors().as_ref())
            .unwrap();
        assert!(s.windows.is_empty(), "no signing state: nothing read");
        assert_eq!(s.leaf(&id, 0), LeafStatus::Unknown);
        assert_eq!(
            w.snapshot(&chain, [idx], w.signing_cursors().as_ref())
                .unwrap()
                .windows[&id],
            (0, 1)
        );
        assert_eq!(
            w.snapshot(&chain, [idx; 3], w.signing_cursors().as_ref())
                .unwrap()
                .windows[&id],
            (0, 3)
        );
        // From the state's next leaf, wherever that is.
        let state = SigningState::open(&path).unwrap();
        for _ in 0..5 {
            state.reserve(&id, 1024).unwrap();
        }
        let s = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        assert_eq!(s.windows[&id], (5, 6));
        assert_eq!(s.leaf(&id, 5), LeafStatus::Unused);
        assert_eq!(s.leaf(&id, 4), LeafStatus::Unknown);
        assert_eq!(s.leaf(&id, 6), LeafStatus::Unknown);
    }

    /// The snapshot works from the cursors it is given, read before the
    /// chain lock, and never touches the signing state itself.
    #[test]
    fn a_snapshot_uses_the_cursors_read_before_it() {
        let chain = Chain::new(Params::regtest());
        let (w, _) = hybrid_with_state("cursors");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        assert_eq!(w.signing_cursors(), Some(SigningCursors::new()));
        let given: SigningCursors = [(id, 7)].into_iter().collect();
        let s = w.snapshot(&chain, [idx, idx], Some(&given)).unwrap();
        assert_eq!(
            s.windows[&id],
            (7, 9),
            "from the given cursor, not the state's 0"
        );
        assert!(w.snapshot(&chain, [idx], None).unwrap().windows.is_empty());
    }

    /// A wallet restored from the same seed under another scheme has the
    /// same ID but other keys: it refuses the draft too.
    #[test]
    fn a_draft_is_refused_by_the_same_seed_under_another_scheme() {
        let chain = Chain::new(Params::regtest());
        let a = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128f);
        let b = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128s);
        assert_eq!(a.id(), b.id());
        let idx = a.by_address[&a.primary_address()];
        let draft = PaymentDraft {
            tx: Transaction {
                version: 1,
                claim: None,
                inputs: vec![TxIn {
                    prev: OutPoint {
                        txid: crate::hash::Hash512::ZERO,
                        index: 0,
                    },
                    witness: Witness::Key {
                        public_key: a.pubs[&idx].clone(),
                        signature: vec![],
                    },
                }],
                outputs: vec![],
                lock_time: 0,
            },
            spent: vec![TxOut {
                value: 2,
                address: a.primary_address(),
            }],
            idxs: vec![idx],
            snapshot: a.snapshot(&chain, [idx], None).unwrap(),
        };
        assert!(matches!(
            b.sign_payment(draft.clone()),
            Err(WalletError::DraftMismatch)
        ));
        assert!(a.sign_payment(draft).is_ok());
    }

    /// If another instance takes the leaf the snapshot read, the next one
    /// reserved is beyond what was read: it stays consumed and the
    /// signature is the fallback, never a leaf the chain wasn't asked
    /// about.
    #[test]
    fn a_leaf_beyond_the_snapshot_is_never_signed_with() {
        let chain = Chain::new(Params::regtest());
        let (w, path) = hybrid_with_state("beyond");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        let snap = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        assert_eq!(snap.windows[&id], (0, 1));
        let other = SigningState::open(&path).unwrap();
        assert_eq!(other.reserve(&id, 1024).unwrap(), Some(0));
        let sig = w.sign_with(&snap, idx, b"message").unwrap();
        assert_eq!(sig.len(), SigScheme::LmsShake192Hybrid.signature_len());
        assert_eq!(other.next_leaf(&id).unwrap(), 2, "leaf 1 consumed, unused");
    }

    /// A draft signs only in the wallet that made it: another wallet refuses
    /// it before reserving or signing anything.
    #[test]
    fn a_draft_signs_only_in_its_own_wallet() {
        let chain = Chain::new(Params::regtest());
        let (a, path) = hybrid_with_state("own");
        let idx = a.by_address[&a.primary_address()];
        let draft = PaymentDraft {
            tx: Transaction {
                version: 1,
                claim: None,
                inputs: vec![TxIn {
                    prev: OutPoint {
                        txid: crate::hash::Hash512::ZERO,
                        index: 0,
                    },
                    witness: Witness::Key {
                        public_key: a.pubs[&idx].clone(),
                        signature: vec![],
                    },
                }],
                outputs: vec![TxOut {
                    value: 1,
                    address: a.primary_address(),
                }],
                lock_time: 0,
            },
            spent: vec![TxOut {
                value: 2,
                address: a.primary_address(),
            }],
            idxs: vec![idx],
            snapshot: a
                .snapshot(&chain, [idx], a.signing_cursors().as_ref())
                .unwrap(),
        };
        let b = Wallet::from_seed([9; 64], SigScheme::SlhDsaShake128f);
        assert!(matches!(
            b.sign_payment(draft.clone()),
            Err(WalletError::DraftMismatch)
        ));
        let state = SigningState::open(&path).unwrap();
        assert_eq!(state.next_leaf(&a.primary_key_id()).unwrap(), 0);
        // Its own wallet signs it, with a one-time leaf.
        let tx = a.sign_payment(draft).unwrap();
        assert_eq!(
            tx.inputs[0].witness.key().unwrap().1.len(),
            SigScheme::LmsShake192Hybrid
                .one_time_signature_len()
                .unwrap()
        );
    }

    /// What the snapshot costs under the chain lock for one hybrid key:
    /// reading the whole tree (as before) against one leaf per signature.
    #[test]
    #[ignore = "a measurement: prints the times"]
    fn snapshot_cost() {
        let chain = Chain::new(Params::regtest());
        let (w, _) = hybrid_with_state("cost");
        let idx = w.by_address[&w.primary_address()];
        let pk = w.pubs[&idx].clone();
        let t = std::time::Instant::now();
        for leaf in 0..1024 {
            std::hint::black_box(chain.is_leaf_used(&pk, leaf));
        }
        let whole = t.elapsed();
        let t = std::time::Instant::now();
        let s = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        let one = t.elapsed();
        std::hint::black_box(s);
        println!("one hybrid key: whole tree {whole:?}, one signature's window {one:?}");
    }
}
