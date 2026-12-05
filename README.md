# BQPCoin

**A post-quantum blockchain built on cryptographic minimalism: hash
functions only in consensus, designed under the assumption that P = BQP.**

If P = BQP, Shor's algorithm has a classical polynomial-time equivalent.
That breaks ECDSA, Schnorr, EdDSA, BLS, pairings, KZG, Pedersen commitments,
pairing-based SNARKs and RSA *today*, on ordinary computers. Every major
blockchain's authorisation layer goes with them.

P = BQP does not imply P = NP, so one-way functions, and therefore hash
functions, can survive. BQPCoin models two adversaries separately: a
*classical* P = BQP attacker (who gets Shor but no search speed-up), and a
*physical quantum computer* (who also gets Grover). Its consensus layer uses
nothing but SHAKE256:

| Layer | Construction |
|---|---|
| Hashing | SHAKE256, domain-separated, 512-bit digests (Grover/BHT budgeted) |
| Signatures | SLH-DSA (FIPS 205 / SPHINCS+), SHAKE parameter sets, stateless |
| Addresses | `SHAKE256(scheme ‖ public key)`, 512-bit, `bqp1…` encoding |
| Ledger | UTXO, segregated witnesses, non-malleable txids |
| Proof-of-work | SeqMem-SHAKE: 8 MiB data-dependent scratchpad, 2^18 chained hashes per evaluation, to limit Grover miners |
| Consensus | Most-cumulative-work fork choice, retargeting, undo-based reorgs |
| Commitments | Domain-separated Merkle trees (no CVE-2012-2459 duplication) |

* **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)**: the two adversaries,
  and which primitives fall or survive against each.
* **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**: the design (consensus
  signatures, PoW and its Grover cost model, P2P transport, BTC migration
  by seed proof), v0.1 parameters, open decisions and research problems.

## Quick start

```bash
cargo test
```

```bash
cargo run --release -- params
```

```bash
cargo run --release -- demo --scheme 256s
```

```bash
cargo run --release -- keygen
```

```bash
cargo run --release -- pow-bench
```

Example `demo` output (SLH-DSA-SHAKE-256s, release build):

```
alice -> bob 12.3456789 BQP: 1 input(s), 30083 B, signed in 1.08s
mempool accepted 18dd2647d0caa1bd… (verified in 2.0ms)
  block   6 7699abc4ca9d7512…  2 tx   30330 B  ...  validate 230.6µs (signature cache hit)
```

## Layout

| Path | Contents |
|---|---|
| `src/hash.rs` | `Hash512`, tagged SHAKE256 |
| `src/encoding.rs` | Canonical binary encoding (minimal varints, no trailing bytes) |
| `src/crypto.rs` | `SigScheme`, `KeyPair`, `PublicKey`, `Address` (SLH-DSA) |
| `src/tx.rs` | Transactions, txid/wtxid, sighash |
| `src/block.rs` | Headers, target/work, Merkle roots and proofs |
| `src/pow.rs` | SeqMem-SHAKE sequential-memory proof-of-work |
| `src/params.rs` | Mainnet / regtest consensus parameters, subsidy, retarget |
| `src/chain.rs` | Block tree, full validation, UTXO set, undo data, reorgs |
| `src/mempool.rs` | Fee-rate-ordered transaction pool |
| `src/miner.rs` | Block templates and nonce search |
| `src/wallet.rs` | Deterministic single-seed wallet, coin selection, signing |
| `tests/chain.rs` | Tests: payments, double-spends, forgeries, replay, reorgs, invalid branches, bad PoW, retargeting |

## Status

This is a working prototype, **not audited and not for real value**.
What exists: consensus rules, validation, reorgs, wallet, mempool, miner,
and an in-process demo. What does not exist yet: networking and persistence.

## Roadmap

Details and status are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

1. Persistent block and UTXO storage.
2. P2P networking: header-first sync with parallel PoW verification and
   per-peer rate limits. Transport would use a FrodoKEM ⊕ HQC ephemeral KEM
   combiner, with SLH-DSA (or Classic McEliece) peer identity.
3. A zero-knowledge FRI-STARK proof of seed possession for claiming BTC
   snapshot balances without ECDSA.
4. A block-wide STARK aggregating SLH-DSA signatures, for throughput.
5. Hash-based multisig and timelock scripts.
6. Re-tuning PoW parameters from concrete quantum resource estimates.
