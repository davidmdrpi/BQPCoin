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
//! * **Soundness:** FRI parameters come as a [`FriProfile`]. The default,
//!   [`CONJECTURED_128`], reaches [`TARGET_SECURITY_BITS`] by Plonky3's
//!   *conjectured* estimate; [`PROVEN_128`] reaches it by the *proven*
//!   (list-decoding) estimate, with no grinding. Both figures are Plonky3
//!   estimator results for the FRI-based IOP, with the commitment hash
//!   credited its post-quantum collision resistance. They are not an
//!   end-to-end bound against a quantum adversary: the soundness of
//!   multi-round Fiat–Shamir in the quantum random-oracle model is not
//!   established here (ARCHITECTURE.md §6).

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

/// The estimated security every claim circuit must reach, under its
/// profile's regime.
pub const TARGET_SECURITY_BITS: usize = 128;

/// FRI parameters, named. The name is part of the transcript, so a proof
/// only verifies under the profile it was made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FriProfile {
    pub name: &'static str,
    /// log2 of the blowup (the FRI rate is 2^-log_blowup). Constraints may
    /// have degree up to the blowup under zk.
    pub log_blowup: usize,
    pub num_queries: usize,
    /// Grinding before the queries are sampled. The estimator credits all
    /// of it; against Grover it is worth about half.
    pub query_pow_bits: usize,
    /// log2 of the largest FRI folding arity.
    pub max_log_arity: usize,
}

/// 128 bits by the conjectured estimate: rate 1/64, 22 queries, **no
/// grinding**. The default.
///
/// A proof is almost all trace openings (one row per query, plus two
/// out-of-domain rows), so its size is close to `width × (8·queries + 80)`
/// bytes. At rate 1/64 each query is worth 6 bits instead of 4. The lower
/// rate also leaves room for degree-16 constraints, which the secp256k1
/// gadget's base-16 digit range checks need.
///
/// With no grinding, the 128 bits don't depend on how grinding is
/// credited: against Grover it is worth about half, and 19 queries with
/// 16 bits of grinding fall to 121 bits at half credit. 22 queries cost
/// about 11% more bytes than 19 (measured on every claim circuit).
pub const CONJECTURED_128: FriProfile = FriProfile {
    name: "conjectured-128-r64",
    log_blowup: 6,
    num_queries: 22,
    query_pow_bits: 0,
    max_log_arity: 3,
};

/// 128 bits by the proven (list-decoding) estimate, with no grinding
/// credited: rate 1/64, 43 queries. A candidate replacement for the
/// default, tested end to end. It needs 106 hiding mask rows, so it fits a
/// 128-row trace (see [`FriProfile::max_queries`]). Its claim proofs
/// (about 1.1-1.4 MB) exceed the default `max_claim_proof_bytes` (1 MiB):
/// adopting it means raising that limit in the same activation.
pub const PROVEN_128: FriProfile = FriProfile {
    name: "proven-128",
    log_blowup: 6,
    num_queries: 43,
    query_pow_bits: 0,
    max_log_arity: 3,
};

/// The profile claim proofs use unless told otherwise.
pub const DEFAULT_PROFILE: FriProfile = CONJECTURED_128;

impl FriProfile {
    /// The FRI parameters, given the commitment scheme for its layers.
    pub fn parameters<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: 0,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }

    /// The most queries hiding FRI allows for a trace of `trace_height`
    /// rows whose columns are opened at `opening_points` points.
    ///
    /// Each opening discloses evaluations of the randomising mask, so the
    /// pinned PCS requires `2·(queries + extension degree · points)` mask
    /// rows, and the mask has as many rows as the trace (the zk trace is
    /// twice as tall, and the mask is half of it). A trace read at the
    /// current and next row is opened at two points.
    pub const fn max_queries(trace_height: usize, opening_points: usize) -> usize {
        (trace_height / 2).saturating_sub(5 * opening_points)
    }

    /// Whether this profile fits the hiding budget of such a trace.
    pub const fn fits(&self, trace_height: usize, opening_points: usize) -> bool {
        self.num_queries <= Self::max_queries(trace_height, opening_points)
    }
}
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

/// A generator seeded from the operating system's entropy.
fn os_rng() -> StdRng {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("operating system randomness unavailable");
    StdRng::from_seed(seed)
}

/// The proof system's version, the first thing in every transcript. v2:
/// the rate-1/64 default profile and base-16 digit columns (smaller
/// proofs). Bumped whenever an AIR, the configuration or a profile
/// changes, so proofs of different versions never verify for each other.
pub const PROOF_SYSTEM_VERSION: &str = "BQPCoin/stark/v2";

/// The transcript's initial bytes: the proof-system version, the FRI
/// profile, the statement and its context, each length-prefixed so the
/// encoding is unambiguous.
pub fn transcript_prefix(profile: &FriProfile, statement: &str, context: &[u8]) -> Vec<u8> {
    transcript_prefix_with_version(PROOF_SYSTEM_VERSION, profile, statement, context)
}

fn transcript_prefix_with_version(
    version: &str,
    profile: &FriProfile,
    statement: &str,
    context: &[u8],
) -> Vec<u8> {
    let mut v = Vec::new();
    for part in [
        version.as_bytes(),
        profile.name.as_bytes(),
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
/// destination), under the [`DEFAULT_PROFILE`]. Prover and verifier must
/// use the same `statement` and `context`, or the proof is rejected.
pub fn config(statement: &str, context: &[u8]) -> ClaimConfig {
    config_with(&DEFAULT_PROFILE, statement, context)
}

/// [`config`] under a given FRI profile.
pub fn config_with(profile: &FriProfile, statement: &str, context: &[u8]) -> ClaimConfig {
    config_with_version(PROOF_SYSTEM_VERSION, profile, statement, context)
}

/// For tests: [`config_with`] under another proof-system version tag, to
/// show that the tag alone separates proofs.
#[doc(hidden)]
pub fn config_with_version(
    version: &str,
    profile: &FriProfile,
    statement: &str,
    context: &[u8],
) -> ClaimConfig {
    let leaf = LeafHash::new(LaneSponge::new(KeccakF {}));
    let node = NodeCompress::new(LaneSponge::new(KeccakF {}));
    let val_mmcs = ValMmcs::new(leaf, node, 0, os_rng());
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        profile.parameters(challenge_mmcs),
        NUM_RANDOM_CODEWORDS,
        os_rng(),
    );
    let challenger = Challenger::new(HashChallenger::new(
        transcript_prefix_with_version(version, profile, statement, context),
        TranscriptHash,
    ));
    ClaimConfig::new(pcs, challenger)
}
