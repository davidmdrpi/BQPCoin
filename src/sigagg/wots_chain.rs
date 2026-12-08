//! WOTS+ hash chains on Plonky3's Keccak-f AIR: a proof that each of a
//! list of chains ends where it should.
//!
//! A chain step is `x ← F(PK.seed, ADRS, x) = SHAKE256(PK.seed ‖ ADRS ‖ x)`
//! truncated to n bytes, with ADRS's hash address counting up. Chain steps
//! are about 87–94% of an SLH-DSA verification's permutations ([`super::slh`]).
//!
//! # Layout
//!
//! The trace is exactly `p3_keccak_air::KeccakAir`'s: one Keccak-f
//! permutation per 24 rows, its input held as 16-bit limbs on every row
//! and its output on the last. Chains follow each other, one permutation
//! per step, and zero permutations pad the trace to a power of two.
//!
//! For n ∈ {16, 24, 32}, `PK.seed ‖ ADRS ‖ x` (2n + 32 bytes) fits one
//! SHAKE256 block, and each part is whole 64-bit lanes. So everything this
//! AIR adds to the Keccak AIR is **linear in the limbs**, and it needs **no
//! extra columns**:
//! * every real permutation's input is `PK.seed`, an address, a value, then
//!   SHAKE256's padding (`0x1F … 0x80`) and a zero capacity;
//! * a chain's first input holds its public address and start value;
//! * between steps of one chain, the next input's value is the previous
//!   output's first n bytes, and its address is the previous one with the
//!   hash address one higher (+256 in one limb: the address is big-endian
//!   and the hash address stays below 16);
//! * a chain's last output's first n bytes are its public end value.
//!
//! Which rows these apply to is public: the verifier derives periodic
//! columns from the chain list (each chain's length is public). Their
//! number is fixed (20 + n), but each is as tall as the trace, so the
//! verifier's work grows with the batch. A production design would
//! connect chains to the rest of the verification with a lookup argument
//! instead.
//!
//! The seed and the chain list are AIR constants and periodic columns,
//! which the verifier evaluates only after drawing its challenges. So the
//! transcript starts from a digest of the whole statement
//! ([`WotsChainAir::statement_digest`]); otherwise the statement could be
//! chosen after the proof, with coordinated edits that cancel at the
//! out-of-domain point.
//!
//! The statement holds every chain's start value, and those are the
//! signature's own WOTS+ elements: this proof replaces no signature
//! bytes. Only a complete verification circuit could.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_keccak_air::{
    KeccakAir, NUM_KECCAK_COLS, NUM_ROUNDS, generate_trace_rows, input_limb, output_limb,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::Proof;
use shake::{ExtendableOutput, Shake256, Update, XofReader};

use super::config::{AggConfig, AggProfile, config};
use super::slh::{RATE, Role, Transcript};
use crate::hash::{Hash512, tagged_hash};
use crate::stark::config::{Challenge, Val};

/// Limbs of the permutation state (25 lanes of four 16-bit limbs).
const STATE_LIMBS: usize = 100;
/// Limbs of the rate (17 lanes).
const RATE_LIMBS: usize = RATE / 2;

/// The column of input limb `i` (0..100). The rate limbs come from
/// `p3_keccak_air::input_limb`; the capacity limbs follow in the same
/// layout (checked by a test).
fn preimage_col(i: usize) -> usize {
    if i < RATE_LIMBS {
        input_limb(i)
    } else {
        input_limb(0) + i
    }
}

/// One chain: `steps` applications of F from `x_start`, the first at
/// `adrs` (whose hash address is the chain's first step), ending at
/// `x_end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    pub adrs: [u8; 32],
    pub x_start: Vec<u8>,
    pub steps: usize,
    pub x_end: Vec<u8>,
}

/// The chains of an SLH-DSA verification, from its transcript: runs of
/// WOTS+ chain calls in which each input is the previous output, at the
/// next hash address.
pub fn chains_of(t: &Transcript, n: usize) -> Vec<Chain> {
    let mut out: Vec<Chain> = Vec::new();
    let mut prev_out: Option<&[u8]> = None;
    for c in t.calls.iter().filter(|c| c.role == Role::WotsChain) {
        let (adrs, x) = (&c.input[n..n + 32], &c.input[n + 32..]);
        let continues = prev_out == Some(x)
            && out.last().is_some_and(|ch| {
                ch.adrs[..31] == adrs[..31] && adrs[31] as usize == ch.adrs[31] as usize + ch.steps
            });
        if continues {
            let ch = out.last_mut().expect("checked");
            ch.steps += 1;
            ch.x_end = c.output.clone();
        } else {
            out.push(Chain {
                adrs: adrs.try_into().unwrap(),
                x_start: x.to_vec(),
                steps: 1,
                x_end: c.output.clone(),
            });
        }
        prev_out = Some(&c.output);
    }
    out
}

/// The statement "each chain ends at its `x_end`", for a public `PK.seed`
/// and public chains.
#[derive(Clone, Debug)]
pub struct WotsChainAir {
    n: usize,
    seed: Vec<u8>,
    chains: Vec<Chain>,
}

// Periodic columns: selectors, then the start addresses (16 limbs), start
// values and end values (n/2 limbs each).
const P_REAL: usize = 0;
const P_START: usize = 1;
const P_LINK: usize = 2;
const P_END: usize = 3;
const P_ADRS: usize = 4;

/// 16-bit little-endian limbs of `bytes`.
fn limbs(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]) as u64)
        .collect()
}

impl WotsChainAir {
    /// Chains of `n`-byte values under `seed`. n must be 16, 24 or 32,
    /// and every chain has 1 to 15 steps, its hash addresses below 15.
    pub fn new(n: usize, seed: &[u8], chains: Vec<Chain>) -> Self {
        assert!(matches!(n, 16 | 24 | 32) && seed.len() == n);
        for c in &chains {
            assert!(c.steps >= 1 && c.x_start.len() == n && c.x_end.len() == n);
            assert!(c.adrs[28..31] == [0, 0, 0], "a hash address below 256");
            assert!(c.adrs[31] as usize + c.steps <= 15, "at most w − 1 steps");
        }
        WotsChainAir {
            n,
            seed: seed.to_vec(),
            chains,
        }
    }

    /// Keccak-f permutations the chains take.
    pub fn permutations(&self) -> usize {
        self.chains.iter().map(|c| c.steps).sum()
    }

    pub fn height(&self) -> usize {
        (self.permutations() * NUM_ROUNDS).next_power_of_two()
    }

    fn p_start_x(&self) -> usize {
        P_ADRS + 16
    }

    fn p_end_x(&self) -> usize {
        self.p_start_x() + self.n / 2
    }

    /// Where the address and the value start, in input limbs.
    fn adrs_limb(&self) -> usize {
        self.n / 2
    }

    fn x_limb(&self) -> usize {
        self.n / 2 + 16
    }

    /// One step's padded SHAKE256 block: `PK.seed ‖ ADRS ‖ x`, `0x1F`,
    /// zeros, `0x80`.
    fn block(&self, adrs: &[u8; 32], x: &[u8]) -> [u8; RATE] {
        let n = self.n;
        let mut b = [0u8; RATE];
        b[..n].copy_from_slice(&self.seed);
        b[n..n + 32].copy_from_slice(adrs);
        b[n + 32..2 * n + 32].copy_from_slice(x);
        b[2 * n + 32] = 0x1f;
        b[RATE - 1] |= 0x80;
        b
    }

    /// The input limbs every step shares (seed, padding, capacity), as
    /// (limb, value).
    fn fixed_limbs(&self) -> Vec<(usize, u64)> {
        let l = limbs(&self.block(&[0; 32], &vec![0; self.n]));
        (0..self.adrs_limb())
            .chain(self.x_limb() + self.n / 2..RATE_LIMBS)
            .map(|i| (i, l[i]))
            .chain((RATE_LIMBS..STATE_LIMBS).map(|i| (i, 0)))
            .collect()
    }

    /// Every step's permutation input (25 lanes), in trace order, and each
    /// chain's computed end.
    fn inputs(&self) -> (Vec<[u64; 25]>, Vec<Vec<u8>>) {
        let mut inputs = Vec::with_capacity(self.permutations());
        let mut ends = Vec::with_capacity(self.chains.len());
        for c in &self.chains {
            let mut adrs = c.adrs;
            let mut x = c.x_start.clone();
            for _ in 0..c.steps {
                let block = self.block(&adrs, &x);
                let mut lanes = [0u64; 25];
                for (i, lane) in lanes.iter_mut().take(17).enumerate() {
                    *lane = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
                }
                inputs.push(lanes);
                let mut h = Shake256::default();
                h.update(&block[..2 * self.n + 32]);
                h.finalize_xof().read(&mut x);
                adrs[31] += 1;
            }
            ends.push(x);
        }
        (inputs, ends)
    }

    /// The trace for the chains. `None` if a chain doesn't end at its
    /// `x_end` (then no valid trace exists).
    pub fn generate_trace(&self) -> Option<RowMajorMatrix<Val>> {
        let (inputs, ends) = self.inputs();
        if ends.iter().zip(&self.chains).any(|(e, c)| *e != c.x_end) {
            return None;
        }
        Some(generate_trace_rows::<Val>(inputs, 0))
    }

    /// For tests: every step's permutation input, in trace order. A trace
    /// built from edited inputs ([`trace_of`]) satisfies the Keccak AIR, so
    /// only this AIR's own constraints can reject it.
    #[doc(hidden)]
    pub fn step_inputs(&self) -> Vec<[u64; 25]> {
        self.inputs().0
    }

    fn statement(&self) -> String {
        format!("wots-chains/n={}", self.n)
    }

    /// A canonical encoding of the whole public statement: n, the seed, the
    /// number of chains, then each chain in order as its address, start
    /// value, step count and end value. Every field has a fixed size given
    /// n, so the encoding is injective.
    pub fn statement_encoding(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&(self.n as u32).to_le_bytes());
        v.extend_from_slice(&self.seed);
        v.extend_from_slice(&(self.chains.len() as u64).to_le_bytes());
        for c in &self.chains {
            v.extend_from_slice(&c.adrs);
            v.extend_from_slice(&c.x_start);
            v.extend_from_slice(&(c.steps as u32).to_le_bytes());
            v.extend_from_slice(&c.x_end);
        }
        v
    }

    /// The digest of [`Self::statement_encoding`] the transcript starts
    /// from. The seed and the chain list reach the constraints only as AIR
    /// constants and periodic columns, which the verifier evaluates after
    /// sampling the out-of-domain point; without this, whoever chose the
    /// statement after seeing a proof could make coordinated edits that
    /// cancel at that point.
    pub fn statement_digest(&self) -> Hash512 {
        tagged_hash(
            "BQPCOIN/sigagg/wots-chains/v1",
            &[&self.statement_encoding()],
        )
    }

    fn config(&self, profile: &AggProfile) -> AggConfig {
        config(
            profile,
            &self.statement(),
            self.statement_digest().as_bytes(),
        )
    }

    /// Prove the chains (`None` if one doesn't end where it claims).
    pub fn prove(&self, profile: &AggProfile) -> Option<Proof<AggConfig>> {
        let trace = self.generate_trace()?;
        p3_uni_stark::prove(&self.config(profile), self, trace, &[]).ok()
    }

    pub fn verify(&self, profile: &AggProfile, proof: &Proof<AggConfig>) -> bool {
        proof.degree_bits == self.height().trailing_zeros() as usize
            && p3_uni_stark::verify(&self.config(profile), self, proof, &[]).is_ok()
    }

    /// For tests: the first challenge this statement's transcript gives,
    /// before anything is observed. It depends on the statement only
    /// through the transcript, so a test of it checks the binding apart
    /// from any constraint.
    #[doc(hidden)]
    pub fn first_challenge(&self, profile: &AggProfile) -> Challenge {
        use p3_challenger::FieldChallenger;
        use p3_uni_stark::StarkGenericConfig;
        self.config(profile)
            .initialise_challenger()
            .sample_algebra_element()
    }

    fn periodic<F: PrimeCharacteristicRing>(&self) -> Vec<Vec<F>> {
        let h = self.height();
        let mut p = vec![vec![F::ZERO; h]; P_ADRS + 16 + self.n];
        let mut perm = 0;
        for c in &self.chains {
            let first = perm * NUM_ROUNDS;
            p[P_START][first] = F::ONE;
            for (i, v) in limbs(&c.adrs).into_iter().enumerate() {
                p[P_ADRS + i][first] = F::from_u64(v);
            }
            for (i, v) in limbs(&c.x_start).into_iter().enumerate() {
                p[self.p_start_x() + i][first] = F::from_u64(v);
            }
            for step in 0..c.steps {
                let base = (perm + step) * NUM_ROUNDS;
                for row in &mut p[P_REAL][base..base + NUM_ROUNDS] {
                    *row = F::ONE;
                }
                if step + 1 < c.steps {
                    p[P_LINK][base + NUM_ROUNDS - 1] = F::ONE;
                }
            }
            perm += c.steps;
            let last = perm * NUM_ROUNDS - 1;
            p[P_END][last] = F::ONE;
            for (i, v) in limbs(&c.x_end).into_iter().enumerate() {
                p[self.p_end_x() + i][last] = F::from_u64(v);
            }
        }
        p
    }
}

impl<F: PrimeCharacteristicRing + Sync> BaseAir<F> for WotsChainAir {
    fn width(&self) -> usize {
        NUM_KECCAK_COLS
    }

    fn num_periodic_columns(&self) -> usize {
        P_ADRS + 16 + self.n
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]>
    where
        F: Clone,
    {
        Cow::Owned(self.periodic())
    }
}

impl<AB: AirBuilder> Air<AB> for WotsChainAir {
    fn eval(&self, builder: &mut AB) {
        KeccakAir {}.eval(builder);
        // Only ~100 cells per row matter here: read those, not whole rows
        // (this runs once per row of the quotient domain).
        let main = builder.main();
        let (cur_row, nxt_row) = (main.current_slice(), main.next_slice());
        let half = self.n / 2;
        let cur_in: Vec<AB::Expr> = (0..STATE_LIMBS)
            .map(|i| cur_row[preimage_col(i)].into())
            .collect();
        let nxt_in: Vec<AB::Expr> = (self.adrs_limb()..self.x_limb() + half)
            .map(|i| nxt_row[preimage_col(i)].into())
            .collect();
        let cur_out: Vec<AB::Expr> = (0..half).map(|i| cur_row[output_limb(i)].into()).collect();
        let p: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let input = |i: usize| cur_in[i].clone();
        let next_input = |i: usize| nxt_in[i - self.adrs_limb()].clone();
        let output = |i: usize| cur_out[i].clone();

        // Every real permutation: the seed, the padding, a zero capacity.
        {
            let mut real = builder.when(p[P_REAL].clone());
            for (i, v) in self.fixed_limbs() {
                real.assert_eq(input(i), AB::Expr::from_u64(v));
            }
        }
        // A chain's first step: its public address and start value.
        {
            let mut start = builder.when(p[P_START].clone());
            for i in 0..16 {
                start.assert_eq(input(self.adrs_limb() + i), p[P_ADRS + i].clone());
            }
            for i in 0..half {
                start.assert_eq(input(self.x_limb() + i), p[self.p_start_x() + i].clone());
            }
        }
        // From one step to the next (a permutation's last row, whose next
        // row is the next permutation's first): the value is the output's
        // first n bytes, and the address is the same but for the hash
        // address, one higher.
        {
            let mut link = builder.when(p[P_LINK].clone());
            for i in 0..half {
                link.assert_eq(next_input(self.x_limb() + i), output(i));
            }
            for i in 0..16 {
                let step = if i == 15 { 256 } else { 0 };
                link.assert_eq(
                    next_input(self.adrs_limb() + i),
                    input(self.adrs_limb() + i) + AB::Expr::from_u64(step),
                );
            }
        }
        // A chain's last step: its public end value.
        {
            let mut end = builder.when(p[P_END].clone());
            for i in 0..half {
                end.assert_eq(output(i), p[self.p_end_x() + i].clone());
            }
        }
    }
}

/// For tests: the trace column of input limb `i` (0..100).
#[doc(hidden)]
pub fn input_limb_col(i: usize) -> usize {
    preimage_col(i)
}

/// For tests: the first `n` output bytes of permutation `perm`.
#[doc(hidden)]
pub fn output_bytes(trace: &RowMajorMatrix<Val>, perm: usize, n: usize) -> Vec<u8> {
    let row = (perm + 1) * NUM_ROUNDS - 1;
    (0..n / 2)
        .flat_map(|i| {
            let v = trace.values[row * NUM_KECCAK_COLS + output_limb(i)].as_canonical_u64();
            (v as u16).to_le_bytes()
        })
        .collect()
}

/// For tests: the Keccak AIR trace of these permutation inputs.
#[doc(hidden)]
pub fn trace_of(inputs: Vec<[u64; 25]>) -> RowMajorMatrix<Val> {
    generate_trace_rows::<Val>(inputs, 0)
}
