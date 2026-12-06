//! Zero-knowledge STARK proofs, for claiming BTC snapshot value without
//! ECDSA (docs/ARCHITECTURE.md §6).
//!
//! * [`config`] has the single proof configuration: hash-only (Keccak-f
//!   commitments, a SHAKE256 transcript), zero-knowledge, and at least
//!   128 bits of conjectured soundness.
//! * [`sha256`] has the first gadget: SHA-256 of a one-block message, and
//!   the statement "I know a message of this length with this digest".
//!
//! Later gadgets (RIPEMD-160, secp256k1 scalar multiplication, BIP-32
//! hardened derivation) build the claim statement out of these pieces.
//! Nothing here is consensus yet.

pub mod config;
pub mod sha256;

use config::ClaimConfig;
use p3_uni_stark::Proof;

/// A proof under [`config::ClaimConfig`].
pub struct StarkProof(pub Proof<ClaimConfig>);

impl StarkProof {
    /// The proof's canonical byte encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(&self.0).expect("proof serialises")
    }

    /// Decode a proof. Only the canonical encoding is accepted: the bytes
    /// must be exactly what [`Self::to_bytes`] gives for the decoded proof.
    /// That refuses trailing bytes and also non-minimal integer encodings,
    /// which postcard's decoder alone accepts. So one proof has exactly one
    /// accepted byte string. Whether the proof verifies is a separate
    /// question.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StarkError> {
        let (proof, rest) =
            postcard::take_from_bytes(bytes).map_err(|e| StarkError::Encoding(e.to_string()))?;
        if !rest.is_empty() {
            return Err(StarkError::Encoding(format!(
                "{} trailing bytes after the proof",
                rest.len()
            )));
        }
        let proof = StarkProof(proof);
        if proof.to_bytes() != bytes {
            return Err(StarkError::Encoding("non-canonical proof encoding".into()));
        }
        Ok(proof)
    }
}

#[derive(Debug)]
pub enum StarkError {
    /// The prover's witness doesn't fit the statement.
    Witness(&'static str),
    /// Proving failed (a bug, or a witness that doesn't satisfy the AIR).
    Prove(String),
    /// The proof was rejected.
    Verify(String),
    /// The proof bytes don't decode.
    Encoding(String),
    /// The FRI profile can't be used for this statement.
    Profile(&'static str),
}

impl std::fmt::Display for StarkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StarkError {}
