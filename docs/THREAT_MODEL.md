# QbitCoin threat model: assume P = BQP

## 1. The assumption

**P = BQP** means every problem a quantum computer solves in polynomial time
can also be solved in polynomial time by a classical computer. Most
complexity theorists believe this is false. We assume it anyway, because it
is the strongest version of "the quantum threat": there is no warning
period, no need to wait for fault-tolerant hardware, and no "harvest now,
decrypt later" window. Shor's algorithm effectively runs on a laptop
**today**.

What the assumption implies:

* **Factoring and discrete logarithms in any finite abelian group are in
  P.** Shor's algorithm and its generalisation to the abelian hidden subgroup
  problem cover multiplicative groups mod *p*, elliptic-curve groups, RSA
  groups, and class groups of imaginary quadratic fields. Hallgren's algorithms
  also cover unit groups and principal ideals.
* Every protocol whose security reduces to these problems is broken
  *classically and immediately*.

What it does **not** imply:

* **P = BQP does not imply P = NP.** One-way functions, and therefore secure
  hash functions, can still exist. This is the floor QbitCoin stands on.
* P = BQP says nothing directly about lattice problems (LWE/SIS), decoding
  random linear codes, or multivariate systems. No polynomial-time quantum
  algorithm is known for any of them, so P = BQP does not break them.
  They are still *structured* assumptions, with a shorter track record than
  hash functions. QbitCoin keeps them out of consensus-critical
  authorisation (see §4).
* Generic speed-ups like Grover (quadratic, for search) and
  Brassard–Høyer–Tapp (cube-root, for collisions) are query-complexity
  results that P = BQP neither grants nor rules out. We **budget for them
  anyway**, as if an adversary may run them (§3).

## 2. What dies

| Primitive | Used in | Consequence if ECDLP/DLP/factoring ∈ P |
|---|---|---|
| ECDSA, Schnorr (secp256k1) | Bitcoin, Ethereum accounts | Anyone can derive the private key for any revealed public key and spend its coins. Unspent P2PKH outputs fall as soon as the key appears in the mempool. |
| EdDSA (Ed25519) | Solana, Cardano, Algorand, … | Same. |
| BLS signatures, pairings | Ethereum consensus, aggregation schemes | Validator keys forgeable, so finality forgeable. |
| KZG polynomial commitments | EIP-4844 blobs, PLONK | Binding broken: an attacker can open a commitment to any value. |
| Groth16, PLONK-KZG, Marlin SNARKs | zk-rollups, Zcash Sapling/Orchard | Soundness broken: proofs of false statements, i.e. unlimited minting on shielded pools and rollups. |
| Pedersen commitments | Confidential Transactions, Monero, Mimblewimble | Binding broken, so inflation goes undetected. (Hiding stays perfect.) |
| ECDH, stealth addresses, ring signatures | Monero, Silent Payments | Privacy lost, and ring signatures forgeable. |
| RSA accumulators, class-group VDFs | Stateless clients, randomness beacons | Group order computable: accumulators forgeable, VDFs shortcut. |
| ECDH / RSA in TLS / Noise | P2P transport | Sessions decrypted and impersonated. |
| SIDH/SIKE | — | Already broken classically (Castryck–Decru, 2022). |
| CSIDH-style group actions | — | Kuperberg's subexponential quantum attack. Excluded on principle. |

For existing chains the important point is this: **a signature from an
ECC key cannot authorise a migration**, because once ECDLP ∈ P the attacker
can produce that signature too. §6 covers what can still be done.

## 3. What survives, and how big it has to be

QbitCoin uses one primitive: **SHAKE256** (Keccak, FIPS 202), always
domain-separated (`tagged_hash(tag, …)`).

| Use | Size | Classical | Grover / BHT budget |
|---|---|---|---|
| txid, wtxid, block hash, Merkle nodes, addresses | 512 bits | 256-bit collision | ≥ 170-bit collision (BHT), 256-bit preimage (Grover) |
| SLH-DSA-SHAKE-256s (mainnet default) | n = 256 bits | NIST category 5 | NIST category 5 |
| SLH-DSA-SHAKE-192s (mainnet allowed) | n = 192 bits | NIST category 3 | NIST category 3 |
| SLH-DSA-SHAKE-128f (regtest only) | n = 128 bits | NIST category 1 | Not accepted on mainnet |

Signatures are **SLH-DSA (FIPS 205, formerly SPHINCS+)**. It is secure if
the hash function is (roughly: preimage resistance, second-preimage
resistance and PRF security of SHAKE256). We chose it over the alternatives
for these reasons:

* **Over ML-DSA / Falcon (lattices):** These are smaller and faster, but they
  add a structured assumption. A break in a blockchain's signature scheme
  cannot be undone: the coins are gone. So the consensus floor should be the
  minimal assumption.
* **Over XMSS / LMS (stateful hash-based):** Reusing a one-time-key index
  leaks the key. Wallet backups, restored VMs and multi-device wallets make
  that likely in practice. SLH-DSA is stateless.

## 4. Protocol decisions driven by the threat model

* **The address commits to the scheme as well as the key.**
  `address = SHAKE256("QBITCOIN/address/v1" ‖ scheme ‖ pk)`. A key can never
  be reinterpreted under a weaker parameter set. New schemes, such as a
  lattice scheme as an *opt-in* fast path, can be added as new scheme IDs
  without affecting existing outputs.
* **Mainnet whitelists schemes.** Category-1 parameters are rejected.
* **The sighash commits to the chain ID, the txid, the input index, and the
  spent output's value and address.** This prevents cross-network replay and
  fee lies to offline signers. A FIPS 205 context string
  (`QBITCOIN/tx-sighash/v1`) separates transaction signatures from any other
  use of the same key.
* **Segregated witnesses.** The txid excludes signatures, so transactions
  are non-malleable. The block Merkle root commits to wtxids, so witnesses
  can't be swapped in a relayed block.
* **The Merkle tree has no duplicate-last-node rule.** This avoids
  CVE-2012-2459. Leaves and inner nodes use separate domain tags.
* **Deterministic signing.** FIPS 205's deterministic variant removes any
  dependence on signing-time randomness.
* **Canonical encoding.** Non-minimal varints and trailing bytes are rejected,
  so every object has one serialisation and one hash.
* **Signature cache and parallel verification.** SLH-DSA verification is a
  few milliseconds, so verified `(pk, msg, sig)` triples are cached across
  mempool acceptance, block connection and reorgs.

## 5. Proof-of-work under Grover

PoW is `SHAKE256(header)` compared against a 128-bit target. A miner who
can run Grover gets at most a **quadratic** speed-up on nonce search, and
it does not parallelise well: Grover needs long serial coherent runs, while
classical mining is embarrassingly parallel. That is a **fairness** problem,
not a **safety** problem:

* Difficulty adjustment absorbs any uniform speed-up.
* Safety (no double-spend) still needs a majority of *effective* work. The
  risk is that one quadratic-speed-up miner becomes that majority.
  Mitigations under research:
  memory-hard PoW (which makes Grover oracles expensive), and PoW whose
  verification is a STARK.

Note: P = BQP does **not** make hash inversion easy. It is a statement about
polynomial-time solvability, while PoW security rests on exponential
search.

## 6. Migrating value from broken chains (research)

Once ECDLP ∈ P, ECC signatures prove nothing. One thing an attacker *cannot*
derive from public data is the **BIP-39 seed** behind an HD wallet. It
reaches the curve only through HMAC-SHA512, which is one-way. A claim
protocol could therefore accept a **STARK** (hash-based, transparent,
post-quantum) proving:

> "I know a seed *s* such that BIP-32 derivation from *s* yields the address
> *A* in snapshot *S*, and I bind this claim to new QbitCoin address *Q*."

This would reveal nothing that front-runners could reuse. Keys not generated
from a seed (raw keys, brain wallets) cannot be rescued this way. This is
not implemented yet.

## 7. Out of scope / known gaps

* **P2P transport.** Confidentiality is not needed for consensus, but
  authenticated peers are useful. Key agreement **cannot be built from
  one-way functions alone** (Impagliazzo–Rudich), so it needs a structured
  assumption. The plan is Classic McEliece (code-based, studied since 1978)
  or ML-KEM, possibly both in a hybrid.
* **Throughput.** A 1-in/2-out transaction with SLH-DSA-256s is about 30 KB,
  so a 16 MiB block holds about 550. The way out is **STARK signature
  aggregation**: one hash-based proof that all signatures in a block verify.
* **If P = NP,** one-way functions do not exist and no cryptocurrency of
  any design survives.
