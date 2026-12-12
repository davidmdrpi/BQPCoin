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

/// What one quantum miner, under some assumptions, does in a fixed
/// window (by default one target block interval).
///
/// **Timing** comes from the oracle's T-depth, dominated by the Keccak-f
/// permutations; the scratchpad accesses add little depth (`log M` per
/// access). The access network shows up instead in the **T-count** (gate
/// supply) and the **width** (qubits), which this model reports but does
/// not feed back into timing.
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
    /// Complete Grover iterations that fit in the window.
    pub iterations_in_window: f64,
    /// (2I + 1)²: the candidates' worth of probability Grover gathers. Only
    /// a low-success approximation, meaningful while far below 1/p; use
    /// [`grover_success`] for a probability.
    pub equivalent_evaluations: f64,
    /// Logical qubits of the oracle's state.
    pub logical_qubits: f64,
    pub physical_qubits: f64,
}

/// Estimate one quantum miner for PoW parameters `p` over a window of
/// `window_seconds`.
pub fn estimate(p: &PowParams, a: &QuantumAssumptions, window_seconds: f64) -> QuantumEstimate {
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
    let iterations_in_window = (window_seconds / iteration_seconds).floor();
    let equivalent_evaluations = (2.0 * iterations_in_window + 1.0).powi(2);
    // Scratchpad, kept overwritten blocks, and a working state.
    let logical_qubits = (m + r) * 512.0 + 4.0 * 1600.0;
    QuantumEstimate {
        keccak_calls,
        oracle_t_depth,
        oracle_t_count,
        iteration_seconds,
        iterations_in_window,
        equivalent_evaluations,
        logical_qubits,
        physical_qubits: logical_qubits * a.physical_per_logical,
    }
}

/// Classical evaluations one core completes in a window, from a measured
/// evaluation time (whole evaluations only, like the quantum side's
/// iterations).
pub fn classical_evaluations_per_core(eval_seconds: f64, window_seconds: f64) -> f64 {
    (window_seconds / eval_seconds).floor()
}

/// The fraction of nonces meeting `target` (the leading 128 bits of the
/// PoW hash must be ≤ it): (target + 1) / 2^128.
pub fn marked_fraction(target: u128) -> f64 {
    (target as f64 + 1.0) / 2f64.powi(128)
}

/// Probability that one measurement after `iterations` Grover iterations
/// finds a marked nonce, with marked fraction `p`:
/// sin²((2I + 1)·asin √p) (Boyer, Brassard, Høyer and Tapp,
/// arXiv:quant-ph/9605034). It overshoots past the optimum, so it is not
/// clamped from the low-success approximation.
pub fn grover_success(iterations: f64, p: f64) -> f64 {
    ((2.0 * iterations + 1.0) * p.sqrt().asin()).sin().powi(2)
}

/// The best one-measurement probability a miner gets by stopping at any
/// iteration count up to `max_iterations` (so overshoot never hurts it).
///
/// The probability peaks wherever (2I + 1)·θ is near π/2 + jπ, and a later
/// peak can fall closer to an integer than the first, so every reachable
/// peak's neighbouring integers are compared, with both endpoints.
pub fn grover_best_success(max_iterations: f64, p: f64) -> f64 {
    let theta = p.sqrt().asin();
    let max = max_iterations.floor().max(0.0);
    let mut best = grover_success(0.0, p).max(grover_success(max, p));
    let mut j = 0.0;
    loop {
        // The continuous peak: (2I + 1)θ = π/2 + jπ.
        let peak = (std::f64::consts::FRAC_PI_2 + j * std::f64::consts::PI) / (2.0 * theta) - 0.5;
        if peak.floor() > max {
            break;
        }
        for i in [peak.floor(), peak.ceil()] {
            if (0.0..=max).contains(&i) {
                best = best.max(grover_success(i, p));
            }
        }
        j += 1.0;
    }
    best
}

/// Probability that `trials` classical evaluations find at least one
/// marked nonce: 1 − (1 − p)^trials. Only completed evaluations count, so
/// a fractional count is floored.
pub fn classical_success(trials: f64, p: f64) -> f64 {
    -(trials.floor().max(0.0) * (-p).ln_1p()).exp_m1()
}

/// Probability that no competing block arrives for `seconds`, if arrivals
/// are exponential with mean `mean_interval` (a block race, unlike the
/// fixed window the other figures assume).
pub fn uninterrupted(seconds: f64, mean_interval: f64) -> f64 {
    (-seconds / mean_interval).exp()
}

/// One row of a sweep over M = R = 2^k: one quantum machine and one core,
/// each over the same fixed window, one measurement for the quantum
/// machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SweepRow {
    pub log2: u32,
    /// A node's verification time per header, scaled from `base`'s
    /// measured evaluation time by M + R.
    pub verify_seconds: f64,
    pub iterations: f64,
    /// One measurement after all the iterations that fit.
    pub quantum_success: f64,
    /// One measurement at the best stopping point.
    pub quantum_best_success: f64,
    pub classical_success: f64,
    pub logical_qubits: f64,
}

/// Sweep M = R = 2^k for each `k`, scaling `base`'s measured evaluation
/// time `base_eval_seconds` by M + R, over `window_seconds`, with marked
/// fraction `p`.
pub fn sweep(
    base: &PowParams,
    base_eval_seconds: f64,
    window_seconds: f64,
    p: f64,
    a: &QuantumAssumptions,
    ks: impl IntoIterator<Item = u32>,
) -> Vec<SweepRow> {
    let base_steps = base.memory_blocks as f64 + base.rounds as f64;
    ks.into_iter()
        .map(|k| {
            let pp = PowParams {
                memory_blocks: 1 << k,
                rounds: 1 << k,
            };
            let verify_seconds = base_eval_seconds * (2.0 * (1u64 << k) as f64) / base_steps;
            let e = estimate(&pp, a, window_seconds);
            SweepRow {
                log2: k,
                verify_seconds,
                iterations: e.iterations_in_window,
                quantum_success: grover_success(e.iterations_in_window, p),
                quantum_best_success: grover_best_success(e.iterations_in_window, p),
                classical_success: classical_success(
                    classical_evaluations_per_core(verify_seconds, window_seconds),
                    p,
                ),
                logical_qubits: e.logical_qubits,
            }
        })
        .collect()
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
    fn mainnet_leaves_a_quantum_miner_behind_one_core_in_a_fixed_window() {
        // One 600 s window at launch difficulty: a core's chance of a block
        // against one quantum machine's, measuring once.
        let p = 1.0 / 4096.0;
        let classical = classical_success(classical_evaluations_per_core(0.176, 600.0), p);
        for a in [
            QuantumAssumptions::PROJECTED,
            QuantumAssumptions::OPTIMISTIC,
        ] {
            let e = estimate(&MAINNET, &a, 600.0);
            let q = grover_best_success(e.iterations_in_window, p);
            assert!(q < classical, "{}: {q} ≥ {classical}", a.name);
        }
        let e = estimate(&MAINNET, &QuantumAssumptions::PROJECTED, 600.0);
        // Projected hardware completes no iteration in 600 s: one
        // measurement is then no better than one guess.
        assert_eq!(e.iterations_in_window, 0.0);
        assert!((grover_success(0.0, p) - p).abs() < 1e-12);
        assert!(e.logical_qubits > 1e8);
    }

    /// Launch difficulty: 1 in 4,096 nonces.
    const P: f64 = 1.0 / 4096.0;

    #[test]
    fn the_launch_target_marks_one_nonce_in_4096() {
        let p = marked_fraction(crate::params::Params::mainnet().genesis_target);
        assert!((p * 4096.0 - 1.0).abs() < 1e-9, "{p}");
    }

    /// Probabilities for one fixed 600 s window and one measurement, at the
    /// review's reference points: at k = 17 the quantum machine is well
    /// behind a core; at k = 15 it is ahead, where the (2I + 1)² ratio
    /// (0.81) would suggest the opposite.
    #[test]
    fn success_probabilities_in_a_fixed_window() {
        let rows = sweep(
            &MAINNET,
            0.176,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [15, 17],
        );
        let close = |a: f64, b: f64| (a - b).abs() < 5e-4;
        let (r15, r17) = (rows[0], rows[1]);
        assert_eq!((r15.iterations, r17.iterations), (52.0, 12.0));
        assert!(
            close(r15.quantum_success, 0.9951),
            "{}",
            r15.quantum_success
        );
        assert!(
            close(r15.classical_success, 0.9642),
            "{}",
            r15.classical_success
        );
        assert!(
            close(r17.quantum_success, 0.1450),
            "{}",
            r17.quantum_success
        );
        assert!(
            close(r17.classical_success, 0.5650),
            "{}",
            r17.classical_success
        );
        // Stopping at the best iteration only helps, and undoes overshoot.
        assert!(r15.quantum_best_success >= r15.quantum_success);
        assert!(r15.quantum_best_success > 0.9999);
        assert_eq!(r17.quantum_best_success, r17.quantum_success);
    }

    /// Exhaustive reference: the best over every integer count.
    fn exhaustive_best(max: u32, p: f64) -> f64 {
        (0..=max)
            .map(|i| grover_success(i as f64, p))
            .fold(0.0, f64::max)
    }

    /// A later peak can beat the first: at the testnet's PoW floor
    /// (p = 1/16) with 12 iterations, I = 9 (0.99218) beats I = 3 (0.96132);
    /// at launch difficulty with 416, I = 251 beats I = 50.
    #[test]
    fn the_best_stop_considers_every_reachable_peak() {
        let b = grover_best_success(12.0, 1.0 / 16.0);
        assert!((b - 0.99218186).abs() < 1e-7, "{b}");
        assert_eq!(b, exhaustive_best(12, 1.0 / 16.0));
        assert!(grover_success(251.0, P) > grover_success(50.0, P));
        for (max, p) in [
            (416, P),
            (12, 1.0 / 16.0),
            (3, 1.0 / 16.0),
            (0, P),
            (1000, 1.0 / 64.0),
        ] {
            assert_eq!(
                grover_best_success(max as f64, p),
                exhaustive_best(max, p),
                "{max} {p}"
            );
        }
    }

    /// Only completed evaluations count: at M = R = 2^18, 600 / 0.352 =
    /// 1,704.5, so 1,704 (0.340364); a window shorter than one evaluation
    /// gives nothing.
    #[test]
    fn classical_trials_are_whole_evaluations() {
        let n = classical_evaluations_per_core(0.352, 600.0);
        assert_eq!(n, 1704.0);
        assert!((classical_success(n, P) - 0.340364).abs() < 1e-6);
        assert_eq!(classical_evaluations_per_core(0.176, 0.1), 0.0);
        assert_eq!(
            classical_success(classical_evaluations_per_core(0.176, 0.1), P),
            0.0
        );
        assert_eq!(classical_success(0.9, P), 0.0);
    }

    #[test]
    fn grover_overshoots_rather_than_saturating() {
        // Past the optimum the probability falls: a clamp at 1 would hide it.
        let opt = (std::f64::consts::FRAC_PI_4 / P.sqrt().asin() - 0.5).round();
        assert!(grover_success(opt, P) > 0.999);
        assert!(grover_success(2.0 * opt, P) < 0.01);
        assert!(grover_best_success(2.0 * opt, P) > 0.999);
    }

    /// The baseline row reproduces the measured evaluation time, from the
    /// base parameters (not a hard-coded size).
    #[test]
    fn the_sweep_baseline_is_the_measured_evaluation() {
        let rows = sweep(
            &MAINNET,
            0.176,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [17],
        );
        assert!((rows[0].verify_seconds - 0.176).abs() < 1e-12);
        let half = PowParams {
            memory_blocks: 1 << 16,
            rounds: 1 << 16,
        };
        let rows = sweep(
            &half,
            0.088,
            600.0,
            P,
            &QuantumAssumptions::OPTIMISTIC,
            [16, 17],
        );
        assert!((rows[0].verify_seconds - 0.088).abs() < 1e-12);
        assert!((rows[1].verify_seconds - 0.176).abs() < 1e-12);
    }

    /// Timing comes from the Keccak-f depth: without any access depth the
    /// iteration shortens by under 2% (46.19 s to 45.30 s at k = 17), which
    /// happens to fit one more iteration in 600 s (13 rather than 12). The
    /// access network costs gates and qubits instead: the T-count is
    /// unchanged.
    #[test]
    fn timing_is_driven_by_keccak_depth_not_memory_access() {
        let with = estimate(&MAINNET, &QuantumAssumptions::OPTIMISTIC, 600.0);
        let without = estimate(
            &MAINNET,
            &QuantumAssumptions {
                access_depth_per_level: 0.0,
                ..QuantumAssumptions::OPTIMISTIC
            },
            600.0,
        );
        assert!(
            (with.iteration_seconds - 46.19).abs() < 0.01,
            "{}",
            with.iteration_seconds
        );
        assert!(
            (without.iteration_seconds - 45.30).abs() < 0.01,
            "{}",
            without.iteration_seconds
        );
        assert!(1.0 - without.oracle_t_depth / with.oracle_t_depth < 0.02);
        assert_eq!(
            (with.iterations_in_window, without.iterations_in_window),
            (12.0, 13.0)
        );
        assert_eq!(with.oracle_t_count, without.oracle_t_count);
    }

    /// Projected hardware: one iteration takes 4,708 s, and with competing
    /// blocks arriving exponentially every 600 s on average, an
    /// uninterrupted run that long happens about 0.039% of the time.
    #[test]
    fn a_block_race_rarely_leaves_time_for_one_projected_iteration() {
        let e = estimate(&MAINNET, &QuantumAssumptions::PROJECTED, 600.0);
        let q = uninterrupted(e.iteration_seconds, 600.0);
        assert!((q - 3.9e-4).abs() < 0.2e-4, "{q}");
    }
}
