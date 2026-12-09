//! A deterministic single-seed wallet.

use crate::chain::Chain;
use crate::crypto::{Address, KeyPair, SigScheme};
use crate::signing_state::SigningState;
use crate::tx::{Amount, OutPoint, Transaction, TxIn, TxOut, Witness};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    InsufficientFunds { available: Amount, needed: Amount },
}

pub struct Wallet {
    seed: [u8; 64],
    scheme: SigScheme,
    keys: Vec<KeyPair>,
    by_address: HashMap<Address, usize>,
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
            keys: vec![],
            by_address: HashMap::new(),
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

    /// Derive the next key. SLH-DSA keys are stateless and may be reused
    /// safely, but fresh addresses are still better for privacy.
    pub fn new_address(&mut self) -> Address {
        let index = self.keys.len() as u64;
        let mut s = self.seed.to_vec();
        s.extend_from_slice(&index.to_le_bytes());
        let kp = KeyPair::from_seed(self.scheme, &s);
        s.iter_mut().for_each(|b| *b = 0);
        let addr = kp.address();
        self.by_address.insert(addr, self.keys.len());
        self.keys.push(kp);
        addr
    }

    /// Let stateful keys sign with one-time leaves, each reserved in
    /// `state` before its signature exists (`signing_state`). Without it,
    /// as after any seed-only restore, they sign with their stateless
    /// fallback: the chain can't say which leaves this wallet's copies
    /// released (abandoned payments, spends a reorg removed), so only
    /// durable state makes a leaf safe to use.
    pub fn attach_signing_state(&mut self, state: SigningState) {
        self.signing_state = Some(state);
    }

    /// Sign statelessly from now on.
    pub fn detach_signing_state(&mut self) {
        self.signing_state = None;
    }

    /// A one-time leaf of key `idx`, durably reserved so that it is never
    /// offered again, and not one the chain records. `None` (sign with the
    /// fallback) without signing state, if the state can't be read or
    /// written, once the tree is exhausted, or for a stateless key.
    fn reserve_leaf(&self, chain: &Chain, idx: usize) -> Option<u32> {
        let state = self.signing_state.as_ref()?;
        let key = &self.keys[idx];
        let id = key.public_key().one_time_key_id()?;
        loop {
            let leaf = state.reserve(&id, key.one_time_keys()).ok()??;
            if !chain.is_leaf_used(key.public_key(), leaf) {
                return Some(leaf);
            }
        }
    }

    pub fn primary_address(&self) -> Address {
        self.keys[0].address()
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
        let placeholder = |idx: usize| Witness {
            public_key: self.keys[idx].public_key().clone(),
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
            let key = &self.keys[idx];
            let msg = tx.sighash(chain.chain_id(), i, spent);
            let one_time = self
                .reserve_leaf(chain, idx)
                .and_then(|q| key.sign_one_time(q, msg.as_bytes()));
            tx.inputs[i].witness.signature = one_time.unwrap_or_else(|| key.sign(msg.as_bytes()));
        }
        Ok(tx)
    }
}
