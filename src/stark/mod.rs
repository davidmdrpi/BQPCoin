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
//! Claim proofs are consensus-visible: any change to an AIR, the
//! configuration or a profile is a new [`config::PROOF_SYSTEM_VERSION`].

pub mod claim;
pub mod config;
pub mod hash160;
pub mod p2pkh_uncompressed;
pub mod p2sh_p2wpkh;
pub mod ripemd160;
pub mod secp256k1;
pub mod sha256;
mod util;

use config::{ClaimConfig, FriProfile, Val, config_with};
use p3_uni_stark::{Proof, StarkGenericConfig};

/// Rows in every gadget's trace (one per round or step, padded to a power
/// of two).
pub const TRACE_HEIGHT: usize = 128;

/// Every trace is opened at two points (the current and the next row).
const OPENING_POINTS: usize = 2;

/// The `degree_bits` every proof of a [`TRACE_HEIGHT`]-row statement has
/// under `cfg`: the trace height, doubled by the hiding PCS's
/// randomisation.
pub fn expected_degree_bits(cfg: &ClaimConfig) -> usize {
    TRACE_HEIGHT.trailing_zeros() as usize + cfg.is_zk()
}

/// Prove `statement` (bound to `context`) for `air` and `trace`, under
/// `profile`. Refuses a profile that doesn't fit the hiding budget.
#[allow(clippy::multiple_bound_locations)]
pub(crate) fn prove_air<
    #[cfg(debug_assertions)] A: for<'a> p3_air::Air<p3_air::DebugConstraintBuilder<'a, Val>>,
    #[cfg(not(debug_assertions))] A,
>(
    profile: &FriProfile,
    statement: &str,
    context: &[u8],
    air: &A,
    trace: p3_matrix::dense::RowMajorMatrix<Val>,
    public_values: &[Val],
) -> Result<StarkProof, StarkError>
where
    A: p3_uni_stark::QuotientAir<ClaimConfig>,
{
    if !profile.fits(TRACE_HEIGHT, OPENING_POINTS) {
        return Err(StarkError::Profile(
            "too many queries for the hiding budget",
        ));
    }
    let cfg = config_with(profile, statement, context);
    p3_uni_stark::prove(&cfg, air, trace, public_values)
        .map(StarkProof)
        .map_err(|e| StarkError::Prove(format!("{e:?}")))
}

/// Verify a proof of `statement` (bound to `context`) for `air`, under
/// `profile`. The proof's stated height must be this statement's: the
/// security budget assumes it, so anything else is refused before the
/// backend sees the proof.
pub(crate) fn verify_air<A>(
    profile: &FriProfile,
    statement: &str,
    context: &[u8],
    air: &A,
    proof: &StarkProof,
    public_values: &[Val],
) -> Result<(), StarkError>
where
    A: p3_air::Air<p3_air::symbolic::SymbolicAirBuilder<Val>>
        + for<'a> p3_air::Air<p3_uni_stark::VerifierConstraintFolder<'a, ClaimConfig>>,
{
    let cfg = config_with(profile, statement, context);
    let expected = expected_degree_bits(&cfg);
    if proof.0.degree_bits != expected {
        return Err(StarkError::Verify(format!(
            "proof height 2^{} is not this statement's 2^{expected}",
            proof.0.degree_bits
        )));
    }
    p3_uni_stark::verify(&cfg, air, &proof.0, public_values)
        .map_err(|e| StarkError::Verify(format!("{e:?}")))
}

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
