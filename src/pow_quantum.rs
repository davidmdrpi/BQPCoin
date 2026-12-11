//! A quantum resource model for mining SeqMem-SHAKE with Grover.
//!
//! Every input is an explicit, sourced assumption ([`QuantumAssumptions`]),
//! and every output is computed from them, so the estimate can be re-run
//! when better figures appear. Nothing here is consensus code.
//!
//! # The oracle
//!
//! One PoW evaluation is `M + R` chained hash calls (`pow.rs`). A Grover
//! oracle must run all of them reversibly, then undo them:
//!
//! * **Hashing.** A fill or mix call hashes a domain tag (a length byte and
//!   about 19 bytes) and two 64-byte blocks: 148 bytes, more than SHAKE256's
//!   136-byte rate, so **two Keccak-f\[1600\] permutations per call**.
//!   [`keccak_calls_per_evaluation`] counts them exactly.
//! * **Memory.** Every call reads a block at an address that depends on the
//!   current state, and the mix phase writes the result back. The
//!   scratchpad is therefore *quantum* data (it depends on the superposed
//!   nonce), so a read-only lookup table (QROM) does not apply: each access
//!   is a controlled-swap network over all `M` blocks of 512 qubits, whose
//!   gate count grows with `M · 512` and whose depth grows with `log M`.
//! * **Width.** The scratchpad itself is `M · 512` logical qubits, and the
//!   mix phase's overwrites destroy information, so a reversible circuit
//!   keeps each overwritten block: `R · 512` more.
//!
//! # Sources
//!
//! * Keccak-f T-depth and T-count: derived from Amy, Di Matteo, Gheorghiu,
//!   Mosca, Parent and Schanck, *Estimating the cost of generic quantum
//!   pre-image attacks on SHA-2 and SHA-3* (SAC 2016; arXiv:1603.09383).
//!   Their SHA3-256 Grover circuit has total T-depth 2.31e41 and T-count
//!   2.71e44 over ⌊π/4 · 2^128⌋ iterations: per iteration (one permutation
//!   computed and uncomputed) T-depth 864 and T-count 1.01e6, i.e. **432**
//!   and **5.07e5 per permutation** (432 = 24 rounds × 18).
//! * Table lookups: Babbush et al., *Encoding electronic spectra in quantum
//!   circuits with linear T complexity* (arXiv:1805.03662): a QROM over `L`
//!   classical words costs 4L − 4 T gates. Ours must address quantum data,
//!   which costs at least as much; here a controlled swap is counted as 4 T
//!   (a temporary logical AND), an optimistic floor.
//! * Active QRAM in general: Jaques and Rattew, *QRAM: a survey and
//!   critique* (Quantum 9, 1922, 2025; arXiv:2305.10310): error-corrected
//!   ("active") QRAM costs gates proportional to its size on every access.
//! * Hardware timing: Gidney and Ekerå, *How to factor 2048 bit RSA
//!   integers in 8 hours using 20 million noisy qubits* (2019), assume a
//!   1 µs surface-code cycle and a 10 µs reaction time; a sequence of
//!   dependent T layers runs at about the reaction time.

use crate::pow::PowParams;

/// SHAKE256's rate in bytes.
pub const SHAKE256_RATE: usize = 136;

/// Keccak-f\[1600\] permutations one `tagged_hash(tag, parts)` call runs,
/// absorbing `1 + tag.len() + input` bytes plus padding, for a 64-byte
/// output (which fits one squeeze).
pub fn permutations_per_call(tag: &str, input: usize) -> u64 {
    // SHAKE padding adds at least one byte.
    (1 + tag.len() + input + 1).div_ceil(SHAKE256_RATE) as u64
}

/// Keccak-f permutations in one PoW evaluation, in sequence.
pub fn keccak_calls_per_evaluation(p: &PowParams) -> u64 {
    let (m, r) = (p.memory_blocks as u64, p.rounds as u64);
    // The seed hashes the encoded header.
    let mut w = crate::encoding::Writer::new();
    crate::block::BlockHeader {
        version: 0,
        prev: crate::hash::Hash512::ZERO,
        merkle_root: crate::hash::Hash512::ZERO,
        time: 0,
        target: 0,
        nonce: 0,
    }
    .encode(&mut w);
    // seed, mem[0] (64 bytes), M-1 fills (128 each), R mixes (128 each),
    // final (128).
    permutations_per_call("BQPCOIN/pow/seed/v1", w.buf.len())
        + permutations_per_call("BQPCOIN/pow/fill/v1", 64)
        + (m - 1) * permutations_per_call("BQPCOIN/pow/fill/v1", 128)
        + r * permutations_per_call("BQPCOIN/pow/mix/v1", 128)
        + permutations_per_call("BQPCOIN/pow/final/v1", 128)
}

/// The assumptions behind an estimate. Each field says where it comes from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuantumAssumptions {
    pub name: &'static str,
    /// T-depth of one reversible Keccak-f (Amy et al.: 432).
    pub keccak_t_depth: f64,
    /// T-count of one reversible Keccak-f (Amy et al.: 5.07e5).
    pub keccak_t_count: f64,
    /// T-depth of one scratchpad access beyond the swap tree's `log2 M`
    /// levels (a multiplier on `log2 M`).
    pub access_depth_per_level: f64,
    /// T gates per controlled swap of one qubit (4: a temporary AND).
    pub t_per_cswap: f64,
    /// Seconds per layer of dependent T gates.
    pub t_layer_seconds: f64,
    /// Physical qubits per logical qubit (about 2d² for distance d).
    pub physical_per_logical: f64,
}

impl QuantumAssumptions {
    /// Gidney–Ekerå-style hardware: T layers at the 10 µs reaction time,
    /// distance-27 surface code (about 1,500 physical per logical qubit).
    pub const PROJECTED: QuantumAssumptions = QuantumAssumptions {
        name: "projected (10 µs per T layer)",
        keccak_t_depth: 432.0,
        keccak_t_count: 5.07e5,
        access_depth_per_level: 2.0,
        t_per_cswap: 4.0,
        t_layer_seconds: 10e-6,
        physical_per_logical: 1_500.0,
    };

    /// Far beyond any projection: T layers at 100 ns (a hundred times
    /// faster than the reaction time above), a swap tree of depth
    /// `log2 M`, and distance-17 codes (about 600 physical per logical).
    pub const OPTIMISTIC: QuantumAssumptions = QuantumAssumptions {
        name: "optimistic (100 ns per T layer)",
        keccak_t_depth: 432.0,
        keccak_t_count: 5.07e5,
        access_depth_per_level: 1.0,
        t_per_cswap: 4.0,
        t_layer_seconds: 100e-9,
        physical_per_logical: 600.0,
    };
}

/// What one quantum miner, under some assumptions, does per block.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct QuantumEstimate {
    /// Sequential Keccak-f permutations per evaluation.
    pub keccak_calls: u64,
    /// T-depth of one Grover oracle (computed and uncomputed).
    pub oracle_t_depth: f64,
    /// T-count of one Grover oracle.
    pub oracle_t_count: f64,
    /// Seconds for one Grover iteration.
    pub iteration_seconds: f64,
    /// Grover iterations that fit in one block interval.
    pub iterations_per_block: f64,
    /// Candidates' worth of success probability per block, (2I + 1)².
    pub equivalent_evaluations: f64,
    /// Logical qubits of the oracle's state.
    pub logical_qubits: f64,
    pub physical_qubits: f64,
}

/// Estimate one quantum miner for PoW parameters `p` and a block interval
/// of `block_seconds`.
pub fn estimate(p: &PowParams, a: &QuantumAssumptions, block_seconds: f64) -> QuantumEstimate {
    let m = p.memory_blocks as f64;
    let r = p.rounds as f64;
    let accesses = m + r;
    let keccak_calls = keccak_calls_per_evaluation(p);
    let k = keccak_calls as f64;
    let log_m = m.log2().max(1.0);
    // Computed and uncomputed: twice the forward circuit.
    let oracle_t_depth = 2.0 * (k * a.keccak_t_depth + accesses * a.access_depth_per_level * log_m);
    let oracle_t_count = 2.0 * (k * a.keccak_t_count + accesses * m * 512.0 * a.t_per_cswap);
    let iteration_seconds = oracle_t_depth * a.t_layer_seconds;
    let iterations_per_block = (block_seconds / iteration_seconds).floor();
    let equivalent_evaluations = (2.0 * iterations_per_block + 1.0).powi(2);
    // Scratchpad, kept overwritten blocks, and a working state.
    let logical_qubits = (m + r) * 512.0 + 4.0 * 1600.0;
    QuantumEstimate {
        keccak_calls,
        oracle_t_depth,
        oracle_t_count,
        iteration_seconds,
        iterations_per_block,
        equivalent_evaluations,
        logical_qubits,
        physical_qubits: logical_qubits * a.physical_per_logical,
    }
}

/// Classical evaluations one core runs per block, from a measured
/// evaluation time.
pub fn classical_evaluations_per_core(eval_seconds: f64, block_seconds: f64) -> f64 {
    block_seconds / eval_seconds
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: PowParams = PowParams {
        memory_blocks: 1 << 17,
        rounds: 1 << 17,
    };

    #[test]
    fn a_fill_or_mix_call_is_two_permutations() {
        assert_eq!(permutations_per_call("BQPCOIN/pow/fill/v1", 128), 2);
        assert_eq!(permutations_per_call("BQPCOIN/pow/mix/v1", 128), 2);
        // The boundary: 1 + tag + input + 1 bytes against the rate.
        assert_eq!(permutations_per_call("", 134), 1);
        assert_eq!(permutations_per_call("", 135), 2);
        // Mainnet: 2 · (M + R), plus the seed, mem[0] and the final hash,
        // less the fill mem[0] replaces.
        let k = keccak_calls_per_evaluation(&MAINNET);
        assert_eq!(k, 2 * (2 << 17) + 3);
    }

    #[test]
    fn the_keccak_costs_match_the_published_sha3_totals() {
        // Amy et al.: SHA3-256 Grover, T-depth 2.31e41 and T-count 2.71e44
        // over ⌊π/4 · 2^128⌋ iterations of one permutation and its inverse.
        let iterations = (std::f64::consts::FRAC_PI_4 * 2f64.powi(128)).floor();
        let a = QuantumAssumptions::PROJECTED;
        let depth = 2.0 * a.keccak_t_depth * iterations;
        let count = 2.0 * a.keccak_t_count * iterations;
        assert!((depth / 2.31e41 - 1.0).abs() < 0.01, "{depth:e}");
        assert!((count / 2.71e44 - 1.0).abs() < 0.01, "{count:e}");
    }

    #[test]
    fn mainnet_leaves_a_quantum_miner_behind_one_core() {
        let classical = classical_evaluations_per_core(0.176, 600.0);
        for a in [
            QuantumAssumptions::PROJECTED,
            QuantumAssumptions::OPTIMISTIC,
        ] {
            let e = estimate(&MAINNET, &a, 600.0);
            assert!(
                e.equivalent_evaluations < classical,
                "{}: {} ≥ {classical}",
                a.name,
                e.equivalent_evaluations
            );
        }
        let e = estimate(&MAINNET, &QuantumAssumptions::PROJECTED, 600.0);
        // Projected hardware can't finish one Grover iteration per block.
        assert_eq!(e.iterations_per_block, 0.0);
        assert!(e.logical_qubits > 1e8);
    }

    #[test]
    fn a_shorter_evaluation_helps_the_quantum_miner_relatively() {
        // Classical throughput scales as 1/(M+R), Grover's as 1/(M+R)², so
        // the quantum share grows as the PoW shrinks.
        let a = QuantumAssumptions::OPTIMISTIC;
        let share = |log: u32| {
            let p = PowParams {
                memory_blocks: 1 << log,
                rounds: 1 << log,
            };
            let e = estimate(&p, &a, 600.0);
            let eval = 0.176 * (2u64 << log) as f64 / (2u64 << 17) as f64;
            e.equivalent_evaluations / classical_evaluations_per_core(eval, 600.0)
        };
        assert!(share(13) > share(15) && share(15) > share(17));
    }
}
