//! Consensus parameters.

use crate::block::Target;
use crate::crypto::SigScheme;
use crate::hash::{Hash512, tagged_hash};
use crate::pow::PowParams;
use crate::tx::{Amount, COIN};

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
}

impl Params {
    /// Production parameters. Only category-3 and category-5 schemes
    /// are spendable: 128-bit-category keys give ~64-bit security against
    /// a Grover-capable adversary, which this chain does not accept.
    pub fn mainnet() -> Self {
        Params {
            network: "bqpcoin-main",
            allowed_schemes: vec![SigScheme::SlhDsaShake192s, SigScheme::SlhDsaShake256s],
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
        }
    }

    /// Bound into every signature so signatures cannot be replayed across
    /// networks or forks with different parameters.
    pub fn chain_id(&self) -> Hash512 {
        tagged_hash("BQPCOIN/chain-id/v1", &[self.network.as_bytes()])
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
        tagged_hash("BQPCOIN/consensus-params/v1", &[&w.buf])
    }

    pub fn subsidy(&self, height: u32) -> Amount {
        let halvings = height / self.halving_interval;
        if halvings >= 64 {
            0
        } else {
            self.initial_subsidy >> halvings
        }
    }

    /// Bitcoin-style retarget, clamped to a factor of 4 either way.
    pub fn next_target(&self, old: Target, actual_timespan: u64) -> Target {
        let expected = self.target_spacing_secs * self.retarget_interval as u64;
        let actual = actual_timespan.clamp(expected / 4, expected * 4) as u128;
        let expected = expected as u128;
        let new = match old.checked_mul(actual) {
            Some(p) => p / expected,
            None => (old / expected).saturating_mul(actual),
        };
        new.clamp(1, self.pow_limit)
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
        let easier = p.next_target(
            p.genesis_target,
            p.target_spacing_secs * p.retarget_interval as u64 * 4,
        );
        assert!(
            easier > p.genesis_target * 3 && easier <= p.pow_limit,
            "a slow launch network retargets ~4x easier"
        );
    }

    #[test]
    fn retarget_clamps() {
        let p = Params::mainnet();
        let exp = p.target_spacing_secs * p.retarget_interval as u64;
        let t = 1u128 << 90;
        assert_eq!(p.next_target(t, exp), t);
        assert_eq!(p.next_target(t, exp * 100), t * 4);
        assert_eq!(p.next_target(t, 1), t / 4);
        assert_eq!(p.next_target(p.pow_limit, exp * 4), p.pow_limit);
    }
}
