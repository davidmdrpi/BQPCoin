//! # BQPCoin
//!
//! A proof-of-work, UTXO blockchain whose every cryptographic component
//! rests on the security of a hash function (SHAKE256), designed under
//! the explicit assumption that **P = BQP**: anything a quantum computer
//! can do in polynomial time, a classical one can too. In that world
//! Shor's algorithm runs on laptops, so ECDSA, Schnorr, EdDSA, BLS,
//! pairings, RSA and every discrete-log commitment are broken *today*.
//!
//! See `docs/THREAT_MODEL.md` for the full rationale.

pub mod amount;
pub mod block;
pub mod bounded;
pub mod chain;
pub mod claim_tool;
pub mod claims;
pub mod crypto;
pub mod descriptor;
pub mod encoding;
pub mod hash;
pub mod lms;
pub mod mempool;
pub mod miner;
pub mod net;
pub mod params;
pub mod partial;
pub mod policy;
pub mod pow;
pub mod pow_quantum;
pub mod rpc;
pub mod sigagg;
pub mod signing_state;
pub mod snapshot;
pub mod stark;
pub mod store;
pub mod tx;
pub mod wallet;
pub mod wallet_file;

pub use block::{Block, BlockHeader};
pub use chain::{Accepted, CacheCaps, Chain, ChainError};
pub use crypto::{Address, KeyPair, PublicKey, SigScheme};
pub use hash::Hash512;
pub use mempool::Mempool;
pub use params::Params;
pub use tx::{Amount, COIN, OutPoint, Transaction, TxIn, TxOut, Witness};
pub use wallet::Wallet;
