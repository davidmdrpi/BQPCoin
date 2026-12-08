//! The proof configuration for aggregation prototypes.
//!
//! The same field, commitments (Keccak-f, 384-bit digests) and SHAKE256
//! transcript as the claim proofs (`stark::config`), but **not
//! zero-knowledge**: signatures are public data, so there is nothing to
//! hide, and a non-hiding PCS needs no mask rows and no salts. Its FRI
//! parameters are a [`AggProfile`].

use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_keccak::{KeccakF, VECTOR_LEN};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::StarkConfig;

use crate::stark::config::{Challenge, DIGEST_LANES, TranscriptHash, Val};

type LaneSponge = PaddingFreeSponge<KeccakF, 25, 17, DIGEST_LANES>;
type LeafHash = SerializingHasher<LaneSponge>;
type NodeCompress = CompressionFunctionFromHasher<LaneSponge, 2, DIGEST_LANES>;
type ValMmcs =
    MerkleTreeMmcs<[Val; VECTOR_LEN], [u64; VECTOR_LEN], LeafHash, NodeCompress, 2, DIGEST_LANES>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Pcs = TwoAdicFriPcs<Val, Radix2DitParallel<Val>, ValMmcs, ChallengeMmcs>;
pub type Challenger = SerializingChallenger64<Val, HashChallenger<u8, TranscriptHash, 64>>;
pub type AggConfig = StarkConfig<Pcs, Challenge, Challenger>;

/// FRI parameters for an aggregation proof. The name is part of the
/// transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AggProfile {
    pub name: &'static str,
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
}

/// The profiles' query counts are the fewest that reach 128 bits by
/// Plonky3's full conjectured estimate for the chain AIR (with its
/// random-words correction, so a little over `(128 − 16) / log_blowup`),
/// checked by a test.
///
/// Rate 1/4, 57 queries, 16 bits of grinding: the prototype's default.
pub const AGG_R4: AggProfile = AggProfile {
    name: "agg-conjectured-128-r4",
    log_blowup: 2,
    num_queries: 57,
    query_pow_bits: 16,
};

/// Rate 1/2, 114 queries, 16 bits of grinding: the fastest prover, the
/// largest proof.
pub const AGG_R2: AggProfile = AggProfile {
    name: "agg-conjectured-128-r2",
    log_blowup: 1,
    num_queries: 114,
    query_pow_bits: 16,
};

/// Rate 1/16, 29 queries, 16 bits of grinding: smaller proofs, a slower
/// prover and 16 times the trace in memory.
pub const AGG_R16: AggProfile = AggProfile {
    name: "agg-conjectured-128-r16",
    log_blowup: 4,
    num_queries: 29,
    query_pow_bits: 16,
};

impl AggProfile {
    /// The FRI parameters, given the commitment scheme for its layers.
    pub fn parameters<M>(&self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: 0,
            max_log_arity: 3,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: 0,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }
}

/// The configuration for one proof of `statement` under `profile`. The
/// transcript starts from both and from `context`, so every challenge
/// depends on them: `context` must commit to every public input the AIR
/// itself doesn't hold in its trace (an AIR's constants and periodic
/// columns are evaluated only after the challenges are drawn).
pub fn config(profile: &AggProfile, statement: &str, context: &[u8]) -> AggConfig {
    let sponge = LaneSponge::new(KeccakF {});
    let val_mmcs = ValMmcs::new(LeafHash::new(sponge), NodeCompress::new(sponge), 0);
    let fri = profile.parameters(ChallengeMmcs::new(val_mmcs.clone()));
    let pcs = Pcs::new(Radix2DitParallel::default(), val_mmcs, fri);
    let mut prefix = Vec::new();
    for part in [
        b"BQPCoin/sigagg/v0".as_slice(),
        profile.name.as_bytes(),
        statement.as_bytes(),
        context,
    ] {
        prefix.extend_from_slice(&(part.len() as u64).to_le_bytes());
        prefix.extend_from_slice(part);
    }
    AggConfig::new(
        pcs,
        Challenger::new(HashChallenger::new(prefix, TranscriptHash)),
    )
}
