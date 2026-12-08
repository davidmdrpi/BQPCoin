//! Block-wide aggregation of SLH-DSA signatures (roadmap item 2,
//! docs/ARCHITECTURE.md §3): a feasibility prototype. **Nothing here is
//! consensus.**
//!
//! The question is whether one STARK proving that every signature in a
//! block verifies can replace the signatures themselves. Verifying an
//! SLH-DSA signature is a few thousand Keccak-f permutations, so the cost
//! of the proof is the cost of proving those permutations.
//!
//! * [`slh`] is a reference SLH-DSA-SHAKE verifier, written from the
//!   FIPS 205 algorithms, that records every hash call. It is checked
//!   against the `slh-dsa` crate, and gives the exact permutation count of
//!   a verification: the witness an aggregation proof must prove.
//! * [`wots_chain`] proves WOTS+ hash chains, most of a verification's
//!   permutations, on Plonky3's Keccak-f AIR.

pub mod config;
pub mod slh;
pub mod wots_chain;
