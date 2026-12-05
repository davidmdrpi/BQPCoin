//! The one proof-system configuration claim proofs use.
//!
//! * **Field:** Goldilocks (p = 2^64 − 2^32 + 1). Challenges are drawn from
//!   its degree-5 extension (about 2^320 elements), so the DEEP and
//!   batching rounds are far from the binding terms at any trace size we
//!   use.
//! * **Hashing (non-algebraic only, ARCHITECTURE.md §6):**
//!   * Merkle commitments use a Keccak-f[1600] sponge with SHAKE256's rate
//!     and capacity (17 and 8 lanes). Digests are 6 lanes (384 bits):
//!     192-bit collision resistance classically, and 128 bits even under
//!     Brassard–Høyer–Tapp.
//!   * The Fiat–Shamir transcript is SHAKE256 with a BQPCoin domain tag. It
//!     starts from the statement's tag and context, so a proof is bound to
//!     both.
//! * **Zero knowledge:** a hiding FRI PCS. Trace and quotient are
//!   randomised, and Merkle leaves are salted. The randomness comes from the
//!   operating system: a prover whose randomness is predictable leaks its
//!   witness.
//! * **Soundness:** the FRI parameters below give at least
//!   [`TARGET_SECURITY_BITS`] of conjectured security, which tests check
//!   against Plonky3's estimator for every circuit.

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::{KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher,
};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

/// The base field.
pub type Val = Goldilocks;
/// The challenge field: the degree-5 extension of [`Val`].
pub type Challenge = BinomialExtensionField<Val, 5>;

/// Merkle digest size, in 64-bit lanes (384 bits).
pub const DIGEST_LANES: usize = 6;
/// Random field elements salting each Merkle leaf (256 bits).
const SALT_ELEMS: usize = 4;
/// Random codewords the hiding PCS adds to each committed matrix: at least
/// the extension degree, one per coordinate of a challenge.
pub const NUM_RANDOM_CODEWORDS: usize = 5;

/// FRI rate 1/16. Constraints may have degree up to 16 under zk.
pub const LOG_BLOWUP: usize = 4;
pub const NUM_QUERIES: usize = 29;
/// Grinding before the FRI queries are sampled.
pub const QUERY_POW_BITS: usize = 16;
/// The conjectured security every claim circuit must reach.
pub const TARGET_SECURITY_BITS: usize = 128;
/// Collision resistance of the commitment hash credited to the estimator:
/// the post-quantum (BHT) figure for 384-bit digests, not the classical
/// 192.
pub const COLLISION_RESISTANCE_BITS: usize = 128;

type LaneSponge = PaddingFreeSponge<KeccakF, 25, 17, DIGEST_LANES>;
type LeafHash = SerializingHasher<LaneSponge>;
type NodeCompress = CompressionFunctionFromHasher<LaneSponge, 2, DIGEST_LANES>;
type ValMmcs = MerkleTreeHidingMmcs<
    [Val; VECTOR_LEN],
    [u64; VECTOR_LEN],
    LeafHash,
    NodeCompress,
    StdRng,
    2,
    DIGEST_LANES,
    SALT_ELEMS,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Dft = Radix2DitParallel<Val>;
pub type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;

/// SHAKE256 output used per Fiat–Shamir squeeze.
const TRANSCRIPT_OUT: usize = 64;
pub type Challenger =
    SerializingChallenger64<Val, HashChallenger<u8, TranscriptHash, TRANSCRIPT_OUT>>;

/// The proof configuration of every claim circuit.
pub type ClaimConfig = StarkConfig<Pcs, Challenge, Challenger>;

// A configuration that isn't zero-knowledge must not compile: claim
// witnesses are wallet secrets.
const _: () = assert!(<Pcs as p3_commit::UnivariateStarkPcs<Challenge, Challenger>>::ZK);

/// Domain-separated SHAKE256, as the Fiat–Shamir hash.
#[derive(Clone, Copy, Debug, Default)]
pub struct TranscriptHash;

impl CryptographicHasher<u8, [u8; TRANSCRIPT_OUT]> for TranscriptHash {
    fn hash_iter<I>(&self, input: I) -> [u8; TRANSCRIPT_OUT]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();
        let mut out = [0u8; TRANSCRIPT_OUT];
        crate::hash::tagged_xof("BQPCoin/stark/transcript", &[&bytes], &mut out);
        out
    }
}

/// The FRI parameters, given the commitment scheme for its layers.
pub fn fri_parameters<M>(mmcs: M) -> FriParameters<M> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: 0,
        max_log_arity: 3,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs,
    }
}

/// A generator seeded from the operating system's entropy.
fn os_rng() -> StdRng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("operating system randomness unavailable");
    StdRng::from_seed(seed)
}

/// The transcript's initial bytes: the domain, the statement and its
/// context, each length-prefixed so the encoding is unambiguous.
pub fn transcript_prefix(statement: &str, context: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for part in [
        b"BQPCoin/stark/v1".as_slice(),
        statement.as_bytes(),
        context,
    ] {
        v.extend_from_slice(&(part.len() as u64).to_le_bytes());
        v.extend_from_slice(part);
    }
    v
}

/// A configuration for one proof (or its verification) of `statement`,
/// bound to `context` (for a claim: the snapshot output and the
/// destination). Prover and verifier must use the same `statement` and
/// `context`, or the proof is rejected.
pub fn config(statement: &str, context: &[u8]) -> ClaimConfig {
    let leaf = LeafHash::new(LaneSponge::new(KeccakF {}));
    let node = NodeCompress::new(LaneSponge::new(KeccakF {}));
    let val_mmcs = ValMmcs::new(leaf, node, 0, os_rng());
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri_parameters(challenge_mmcs),
        NUM_RANDOM_CODEWORDS,
        os_rng(),
    );
    let challenger = Challenger::new(HashChallenger::new(
        transcript_prefix(statement, context),
        TranscriptHash,
    ));
    ClaimConfig::new(pcs, challenger)
}
