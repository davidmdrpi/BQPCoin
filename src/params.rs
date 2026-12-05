//! Consensus parameters.

use crate::block::Target;
use crate::crypto::SigScheme;
use crate::hash::{Hash512, tagged_hash};
use crate::pow::PowParams;
use crate::tx::{Amount, COIN};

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
            pow_limit: u128::MAX >> 32,
            genesis_target: u128::MAX >> 32,
            genesis_time: 1_764_892_800, // 2025-12-05T00:00:00Z
            max_block_bytes: 16 * 1024 * 1024,
            median_time_span: 11,
            // 8 MiB scratchpad, 2^18 + 2 chained SHAKE256 calls per
            // evaluation: ~176 ms on one x86 core, measured with
            // `bqpcoin pow-bench`. Header verification pays this too.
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
