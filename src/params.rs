//! Consensus parameters.

use crate::block::Target;
use crate::crypto::SigScheme;
use crate::hash::{Hash512, tagged_hash};
use crate::pow::PowParams;
use crate::tx::{Amount, COIN};

/// Version of the consensus *rules* implemented by this code (as opposed
/// to the parameters). Bumped whenever validation logic changes, and
/// committed in [`Params::consensus_digest`].
/// v2: exact retarget arithmetic; retarget windows exclude genesis.
/// v3: claim transactions (BTC snapshot claims, ARCHITECTURE.md §6).
/// v4: smaller claim proofs (proof system v2: rate 1/64, base-16 digits),
///     replacing v3's, which no network ever activated.
/// v5: the LMS/SLH-DSA hybrid scheme, and the used one-time leaf set.
/// v6: spending policies (multisig, timelocks, hashlocks in a MAST).
pub const CONSENSUS_RULES_VERSION: u32 = 7;

/// The default ceiling on a claim's proof. The default-profile claim
/// proofs measure about 0.66-0.85 MB, so this leaves room without letting
/// one transaction take a block. A profile with larger proofs (such as
/// `proven-128`, about 1.1-1.4 MB) needs this raised in the same
/// activation, or every claim under it is refused before verification.
pub const DEFAULT_MAX_CLAIM_PROOF_BYTES: usize = 1024 * 1024;

/// `floor(a * b / c)`, computed exactly with a 192-bit intermediate.
/// Saturates at `u128::MAX`. Panics if `c == 0`.
pub fn mul_div(a: u128, b: u64, c: u64) -> u128 {
    assert!(c != 0, "division by zero");
    let (b, c) = (b as u128, c as u128);
    // a * b as three 64-bit limbs [p2, p1, p0].
    let lo = (a & u64::MAX as u128) * b;
    let mid = (a >> 64) * b + (lo >> 64);
    let limbs = [(mid >> 64) as u64, mid as u64, lo as u64];
    // Schoolbook long division by a single 64-bit limb.
    let mut q = [0u64; 3];
    let mut rem: u128 = 0;
    for (i, limb) in limbs.into_iter().enumerate() {
        let cur = (rem << 64) | limb as u128;
        q[i] = (cur / c) as u64;
        rem = cur % c;
    }
    if q[0] != 0 {
        return u128::MAX;
    }
    ((q[1] as u128) << 64) | q[2] as u128
}

/// Measured cost of one mainnet PoW evaluation on one x86 core
/// (`bqpcoin pow-bench`), in milliseconds. Used to calibrate launch difficulty.
pub const MAINNET_POW_EVAL_MS: u64 = 176;

/// Mainnet launch-difficulty assumption: the genesis target expects
/// 2^12 = 4,096 PoW evaluations per block. At ~176 ms per evaluation that is
/// ~12 core-minutes, i.e. ten-minute blocks from about **1.2 CPU cores**.
///
/// The risk is asymmetric, so this deliberately assumes a small network:
/// * If the real launch network is *larger*, early blocks come faster
///   until retargeting catches up (difficulty can rise 4× per 2,016 blocks).
///   1,000 cores would mine the first 2,016 blocks in ~20 minutes.
/// * If it were *smaller* than assumed, block times stretch out by the same
///   factor until the first retarget. An overestimate of 64× would stall
///   the first period for years.
///
/// Set this to the intended launch hash rate before any real launch.
pub const MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2: u32 = 12;

/// How much easier than genesis the PoW floor is (as a power of two), so a
/// network smaller than the launch assumption can still retarget down.
pub const MAINNET_POW_LIMIT_HEADROOM_LOG2: u32 = 4;

/// Parameters that the chain cannot run under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParamsError(pub String);

impl std::fmt::Display for ParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid parameters: {}", self.0)
    }
}

impl std::error::Error for ParamsError {}

#[derive(Clone, Debug)]
pub struct Params {
    pub network: &'static str,
    /// Signature schemes accepted for spending. Ordered weakest first.
    pub allowed_schemes: Vec<SigScheme>,
    pub initial_subsidy: Amount,
    pub halving_interval: u32,
    pub coinbase_maturity: u32,
    pub target_spacing_secs: u64,
    pub retarget_interval: u32,
    /// Easiest permitted target.
    pub pow_limit: Target,
    pub genesis_target: Target,
    pub genesis_time: u64,
    /// Serialized size limit. Hash-based signatures are large (16–30 KB),
    /// so blocks are larger than Bitcoin's to keep a comparable tx count.
    pub max_block_bytes: usize,
    pub median_time_span: usize,
    /// Sequential-memory PoW cost. See `docs/ARCHITECTURE.md` §4 for how
    /// these are sized against a Grover miner.
    pub pow: PowParams,
    /// The only SLH-DSA parameter set accepted for P2P node identities.
    pub p2p_identity_scheme: SigScheme,
    pub default_port: u16,
    /// Work (leading zero bits) required of each inbound handshake's first
    /// message before the responder spends anything on it. P2P-only, so
    /// not part of the consensus digest.
    pub p2p_puzzle_bits: u32,
    /// Root of the BTC snapshot tree (`snapshot::snapshot_root`), whose
    /// entries are the claimable, never-exposed outputs. `None` disables
    /// claims: no snapshot has been fixed for this network.
    pub snapshot_root: Option<Hash512>,
    /// Largest accepted claim proof, in bytes.
    pub max_claim_proof_bytes: usize,
    /// Default bootstrap peers, each `NODEID@HOST:PORT` (identity-pinned;
    /// see [`crate::net::seeds`]). Used only when the operator gives no
    /// `--seed` and not `--no-default-seeds`. P2P-only, so not part of the
    /// consensus digest: the list can change without forking anything.
    pub default_seeds: &'static [&'static str],
}

impl Params {
    /// Production parameters. Only category-3 and category-5 schemes
    /// are spendable: 128-bit-category keys give ~64-bit security against
    /// a Grover-capable adversary, which this chain does not accept. The
    /// LMS hybrid is category 3 on both paths (192-bit SHAKE256 outputs,
    /// and an SLH-DSA-SHAKE-192s fallback).
    pub fn mainnet() -> Self {
        Params {
            network: "bqpcoin-main",
            allowed_schemes: vec![
                SigScheme::SlhDsaShake192s,
                SigScheme::LmsShake192Hybrid,
                SigScheme::SlhDsaShake256s,
            ],
            initial_subsidy: 50 * COIN,
            halving_interval: 210_000,
            coinbase_maturity: 100,
            target_spacing_secs: 600,
            retarget_interval: 2016,
            pow_limit: u128::MAX
                >> (MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2 - MAINNET_POW_LIMIT_HEADROOM_LOG2),
            genesis_target: u128::MAX >> MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2,
            genesis_time: 1_764_892_800, // 2025-12-05T00:00:00Z
            max_block_bytes: 16 * 1024 * 1024,
            median_time_span: 11,
            // 8 MiB scratchpad, 2^18 + 2 chained SHAKE256 calls per
            // evaluation: ~176 ms on one x86 core (MAINNET_POW_EVAL_MS).
            // Header verification pays this too.
            pow: PowParams {
                memory_blocks: 1 << 17,
                rounds: 1 << 17,
            },
            p2p_identity_scheme: SigScheme::SlhDsaShake192s,
            default_port: 9333,
            // ~2^18 small SHAKE256 calls (~90 ms) per connection attempt,
            // ~10x the responder's ~9.4 ms pre-authentication cost.
            p2p_puzzle_bits: 18,
            // No snapshot is fixed for mainnet yet.
            snapshot_root: None,
            max_claim_proof_bytes: DEFAULT_MAX_CLAIM_PROOF_BYTES,
            // Empty until launch nodes exist. Each entry will be a launch
            // node's identity (its `node id` line), `@`, and a stable DNS
            // name or IP with the port, e.g.
            // "bqp1…@seed-1.example.org:9333"; a unit test checks every
            // entry parses and is pinned.
            default_seeds: &[],
        }
    }

    /// The public test network: mainnet's rules (the same spendable
    /// schemes, the full memory-hard PoW, P2P identities, handshake work
    /// and coinbase maturity), under its own name, genesis and port, so
    /// nothing signed on it is valid on mainnet or after a reset.
    ///
    /// Differences from mainnet, all for a small, changing set of miners:
    /// retargets every 144 blocks (about a day) rather than 2,016, and the
    /// PoW floor sits 2^8 below the launch difficulty rather than 2^4.
    ///
    /// **Reset:** bump the generation in the name (`bqpcoin-testnet-2`) and
    /// set a new `genesis_time`. The chain ID commits to both, so the
    /// signing domain changes either way.
    pub fn testnet() -> Self {
        let main = Params::mainnet();
        Params {
            network: "bqpcoin-testnet-1",
            retarget_interval: 144,
            pow_limit: u128::MAX >> (MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2 - 8),
            genesis_target: u128::MAX >> MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2,
            genesis_time: 1_796_083_200, // 2026-12-01T00:00:00Z
            default_port: 19333,
            // No snapshot: BTC claims stay disabled.
            snapshot_root: None,
            // Empty until hosted testnet nodes exist.
            default_seeds: &[],
            ..main
        }
    }

    /// The testnet's rules with a cheap PoW, to rehearse the hosted testnet
    /// runbook on one machine (`scripts/testnet_rehearsal.sh`, in CI):
    /// 100-block maturity, retargets every 144 blocks, the testnet's
    /// schemes, P2P identities and peer rules. Only the PoW differs:
    /// regtest's 64-block scratchpad and an easy genesis target, so a block
    /// takes milliseconds, and a light handshake puzzle. Its own name (so
    /// its own chain ID, network ID and port): nothing signed for it
    /// verifies on the testnet, and its nodes never peer with testnet
    /// nodes. Not a network anyone joins.
    pub fn testnet_rehearsal() -> Self {
        Params {
            network: "bqpcoin-testnet-rehearsal",
            pow: PowParams {
                memory_blocks: 64,
                rounds: 64,
            },
            pow_limit: u128::MAX >> 1,
            genesis_target: u128::MAX >> 4,
            p2p_puzzle_bits: 8,
            default_port: 19650,
            ..Params::testnet()
        }
    }

    /// Local regression-test parameters: trivial PoW, fast maturity, and
    /// the fast 128f scheme allowed so tests run quickly.
    pub fn regtest() -> Self {
        Params {
            network: "bqpcoin-regtest",
            allowed_schemes: SigScheme::ALL.to_vec(),
            initial_subsidy: 50 * COIN,
            halving_interval: 150,
            coinbase_maturity: 2,
            target_spacing_secs: 600,
            retarget_interval: 10,
            pow_limit: u128::MAX >> 1,
            genesis_target: u128::MAX >> 4,
            genesis_time: 1_764_892_800,
            max_block_bytes: 16 * 1024 * 1024,
            median_time_span: 11,
            pow: PowParams {
                memory_blocks: 64,
                rounds: 64,
            },
            // Fast-signing identities keep local multi-node tests quick.
            p2p_identity_scheme: SigScheme::SlhDsaShake128f,
            default_port: 19444,
            p2p_puzzle_bits: 8,
            // Tests that exercise claims set their own snapshot.
            snapshot_root: None,
            max_claim_proof_bytes: DEFAULT_MAX_CLAIM_PROOF_BYTES,
            // Never dial out on its own: test networks are local.
            default_seeds: &[],
        }
    }

    /// Bound into every signature (and the mempool file, wallets' partial
    /// transactions and the P2P handshake), so a signature can't be
    /// replayed on another chain. It commits to the network's name **and
    /// its genesis block** (time, target and message): a network reset
    /// with a new genesis gets a new signing domain even under the same
    /// name, so a payment signed before the reset can't spend the same
    /// output after it.
    pub fn chain_id(&self) -> Hash512 {
        let genesis = crate::chain::genesis_block(self).hash();
        tagged_hash(
            "BQPCOIN/chain-id/v2",
            &[self.network.as_bytes(), genesis.as_bytes()],
        )
    }

    /// The parameters of a network by its CLI name: `main`, `test` (or
    /// `testnet`) or `regtest`.
    pub fn by_name(name: &str) -> Option<Params> {
        match name {
            "main" | "mainnet" => Some(Params::mainnet()),
            "test" | "testnet" => Some(Params::testnet()),
            "test-rehearsal" | "testnet-rehearsal" => Some(Params::testnet_rehearsal()),
            "regtest" => Some(Params::regtest()),
            _ => None,
        }
    }

    /// What peers must share to talk: the chain and every consensus rule
    /// (the consensus digest, which includes the snapshot root). The P2P
    /// handshake checks it, so nodes with incompatible rules (e.g. the same
    /// network name but another snapshot) never connect. They would
    /// otherwise relay claims the other side rejects, and ban each other.
    pub fn network_id(&self) -> Hash512 {
        tagged_hash(
            "BQPCOIN/network-id/v1",
            &[
                self.chain_id().as_bytes(),
                self.consensus_digest().as_bytes(),
            ],
        )
    }

    /// Versioned commitment to every consensus rule in these parameters.
    /// A database records it at creation and refuses to open under rules
    /// that differ in any way, even if the network name and genesis match.
    /// (P2P-only settings, such as the identity scheme and port, are
    /// excluded.)
    pub fn consensus_digest(&self) -> Hash512 {
        let mut w = crate::encoding::Writer::new();
        w.bytes(self.network.as_bytes());
        w.varint(self.allowed_schemes.len() as u64);
        for s in &self.allowed_schemes {
            w.u8(*s as u8);
        }
        w.u64(self.initial_subsidy)
            .u32(self.halving_interval)
            .u32(self.coinbase_maturity)
            .u64(self.target_spacing_secs)
            .u32(self.retarget_interval)
            .u128(self.pow_limit)
            .u128(self.genesis_target)
            .u64(self.genesis_time)
            .u64(self.max_block_bytes as u64)
            .u64(self.median_time_span as u64)
            .u32(self.pow.memory_blocks)
            .u32(self.pow.rounds);
        match &self.snapshot_root {
            Some(root) => w.u8(1).raw(root.as_bytes()),
            None => w.u8(0),
        };
        w.u64(self.max_claim_proof_bytes as u64);
        w.u32(CONSENSUS_RULES_VERSION);
        tagged_hash("BQPCOIN/consensus-params/v2", &[&w.buf])
    }

    pub fn subsidy(&self, height: u32) -> Amount {
        let halvings = height / self.halving_interval;
        if halvings >= 64 {
            0
        } else {
            self.initial_subsidy >> halvings
        }
    }

    /// Reject parameter sets the consensus code does not support. Checked
    /// when a chain is constructed, so a bad configuration fails up front
    /// instead of panicking (or behaving differently in debug and release)
    /// at the first retarget.
    pub fn validate(&self) -> Result<(), ParamsError> {
        let fail = |m: &str| Err(ParamsError(m.into()));
        if self.retarget_interval < 3 {
            // The window runs from block max(h - interval, 1) to h - 1 and
            // must contain at least one interval.
            return fail("retarget_interval must be at least 3");
        }
        if self.target_spacing_secs == 0 {
            return fail("target_spacing_secs must be positive");
        }
        let max_span = self
            .target_spacing_secs
            .checked_mul(self.retarget_interval as u64)
            .and_then(|v| v.checked_mul(4));
        if max_span.is_none() {
            return fail("target_spacing_secs * retarget_interval * 4 overflows");
        }
        if self.genesis_target == 0 || self.genesis_target > self.pow_limit {
            return fail("genesis_target must be in 1..=pow_limit");
        }
        if self.halving_interval == 0 {
            return fail("halving_interval must be positive");
        }
        if self.median_time_span == 0 {
            return fail("median_time_span must be positive");
        }
        if self.pow.memory_blocks == 0 {
            return fail("pow.memory_blocks must be positive");
        }
        if self.p2p_identity_scheme.is_stateful() {
            return fail("p2p_identity_scheme must be stateless");
        }
        if self.allowed_schemes.is_empty() {
            return fail("allowed_schemes must not be empty");
        }
        if self.max_block_bytes == 0 {
            return fail("max_block_bytes must be positive");
        }
        if self.p2p_puzzle_bits > 32 {
            return fail("p2p_puzzle_bits above 32 would make connecting impractical");
        }
        if self.max_claim_proof_bytes == 0 || self.max_claim_proof_bytes >= self.max_block_bytes {
            return fail("max_claim_proof_bytes must be positive and below max_block_bytes");
        }
        Ok(())
    }

    /// Number of block intervals measured by the retarget at `height` (a
    /// multiple of `retarget_interval`). The window runs from block
    /// `max(height - retarget_interval, 1)` to block `height - 1`: it never
    /// starts at genesis, whose timestamp is fixed long before mining
    /// begins and would otherwise skew the first adjustment.
    pub fn retarget_intervals(&self, height: u32) -> u32 {
        // `validate` guarantees retarget_interval >= 3.
        debug_assert!(height >= self.retarget_interval);
        let start = height.saturating_sub(self.retarget_interval).max(1);
        height - 1 - start
    }

    /// Retarget over a window of `intervals` block intervals that took
    /// `actual_timespan` seconds, clamped to 4× either way. The arithmetic
    /// is exact (see [`mul_div`]); there is no lossy overflow fallback.
    pub fn next_target(&self, old: Target, actual_timespan: u64, intervals: u32) -> Target {
        let expected = self.target_spacing_secs * intervals.max(1) as u64;
        let actual = actual_timespan.clamp(expected / 4, expected * 4);
        mul_div(old, actual, expected).clamp(1, self.pow_limit)
    }

    /// The easiest and hardest targets a retarget at `height` can produce
    /// from `old`. Header pre-checks use these, and they come from the same
    /// [`Params::next_target`] that full validation uses, so the two paths
    /// cannot disagree.
    pub fn retarget_bounds(&self, old: Target, height: u32) -> (Target, Target) {
        let k = self.retarget_intervals(height);
        (
            self.next_target(old, 0, k),
            self.next_target(old, u64::MAX, k),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subsidy_schedule_caps_supply() {
        let p = Params::mainnet();
        let mut total: u128 = 0;
        let mut h = 0u32;
        while p.subsidy(h) > 0 {
            total += p.subsidy(h) as u128 * p.halving_interval as u128;
            h += p.halving_interval;
        }
        assert!(total <= crate::tx::MAX_MONEY as u128);
    }

    #[test]
    fn mainnet_launch_difficulty_is_calibrated() {
        let p = Params::mainnet();
        // Expected evaluations per block at genesis difficulty.
        let evals = crate::block::work_for_target(p.genesis_target);
        let core_secs_per_block = evals * MAINNET_POW_EVAL_MS as u128 / 1000;
        // Ten-minute blocks from roughly one to two cores: not core-years.
        assert!(
            (300..=1_200).contains(&core_secs_per_block),
            "{core_secs_per_block} core-s/block"
        );
        // Difficulty can fall below the launch level (pow_limit is easier),
        // and genesis itself is valid under the limit.
        assert!(p.genesis_target < p.pow_limit);
        assert!(p.pow_limit / p.genesis_target >= 4);
        let k = p.retarget_intervals(p.retarget_interval);
        let easier = p.next_target(p.genesis_target, u64::MAX, k);
        assert!(
            easier > p.genesis_target * 3 && easier <= p.pow_limit,
            "a slow launch network retargets ~4x easier"
        );
    }

    #[test]
    fn retarget_clamps() {
        let p = Params::mainnet();
        let k = p.retarget_interval - 1;
        let exp = p.target_spacing_secs * k as u64;
        let t = 1u128 << 90;
        assert_eq!(p.next_target(t, exp, k), t);
        assert_eq!(p.next_target(t, exp * 100, k), t * 4);
        assert_eq!(p.next_target(t, 1, k), t / 4);
        assert_eq!(p.next_target(p.pow_limit, exp * 4, k), p.pow_limit);
    }

    #[test]
    fn shipped_parameters_are_valid() {
        assert_eq!(Params::mainnet().validate(), Ok(()));
        assert_eq!(Params::regtest().validate(), Ok(()));
    }

    #[test]
    fn unsupported_parameters_are_rejected() {
        for interval in [0, 1, 2] {
            let mut p = Params::regtest();
            p.retarget_interval = interval;
            assert!(p.validate().is_err(), "interval {interval}");
        }
        let mut p = Params::regtest();
        p.genesis_target = p.pow_limit + 1;
        assert!(p.validate().is_err());
        let mut p = Params::regtest();
        p.target_spacing_secs = u64::MAX / 2;
        assert!(p.validate().is_err());
        let mut p = Params::regtest();
        p.allowed_schemes.clear();
        assert!(p.validate().is_err());
    }

    #[test]
    fn mul_div_is_exact() {
        // Against plain u128 arithmetic where it doesn't overflow.
        for (a, b, c) in [
            (0u128, 5u64, 3u64),
            (1, 1, 1),
            (12345, 678, 9),
            (u64::MAX as u128, u64::MAX, 7),
        ] {
            assert_eq!(mul_div(a, b, c), a * b as u128 / c as u128);
        }
        // Where a * b overflows u128: exact identities.
        let a = u128::MAX >> 12;
        assert_eq!(mul_div(a, 4, 4), a);
        assert_eq!(mul_div(a, 1_000_000, 4_000_000), a / 4);
        assert_eq!(mul_div(u128::MAX, 3, 3), u128::MAX);
        assert_eq!(mul_div(u128::MAX, 2, 1), u128::MAX, "saturates");
        // (2^127 * 6) / 4 = 3 * 2^126, exactly.
        assert_eq!(mul_div(1 << 127, 6, 4), 3 << 126);
    }

    /// The reviewer's case: at the mainnet genesis target the fastest
    /// permitted retarget must be exactly floor(old / 4); the previous
    /// lossy fallback landed 241,983 below it.
    #[test]
    fn mainnet_fastest_retarget_is_exact() {
        let p = Params::mainnet();
        for height in [p.retarget_interval, 2 * p.retarget_interval] {
            let k = p.retarget_intervals(height);
            let expected = p.target_spacing_secs * k as u64;
            assert_eq!(expected % 4, 0, "clamp bounds are exact quarters");
            let (hardest, easiest) = p.retarget_bounds(p.genesis_target, height);
            assert_eq!(hardest, p.genesis_target / 4);
            assert_eq!(easiest, (p.genesis_target * 4).min(p.pow_limit));
            assert_eq!(p.next_target(p.genesis_target, 0, k), p.genesis_target / 4);
        }
    }

    #[test]
    fn first_retarget_window_excludes_genesis() {
        let p = Params::mainnet();
        assert_eq!(
            p.retarget_intervals(p.retarget_interval),
            p.retarget_interval - 2
        );
        assert_eq!(
            p.retarget_intervals(2 * p.retarget_interval),
            p.retarget_interval - 1
        );
    }
}
