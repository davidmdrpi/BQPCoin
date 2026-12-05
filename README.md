# QbitCoin

**A post-quantum blockchain built only on hash functions, designed under the
assumption that P = BQP.**

If P = BQP, Shor's algorithm has a classical polynomial-time equivalent.
That breaks ECDSA, Schnorr, EdDSA, BLS, pairings, KZG, Pedersen commitments,
pairing-based SNARKs and RSA *today*, on ordinary computers. Every major
blockchain's authorisation layer goes with them.

P = BQP does not imply P = NP, so one-way functions, and therefore hash
functions, can survive. QbitCoin uses nothing else:

| Layer | Construction |
|---|---|
| Hashing | SHAKE256, domain-separated, 512-bit digests (Grover/BHT budgeted) |
| Signatures | SLH-DSA (FIPS 205 / SPHINCS+), SHAKE parameter sets, stateless |
| Addresses | `SHAKE256(scheme ‖ public key)`, 512-bit, `qbc1…` encoding |
| Ledger | UTXO, segregated witnesses, non-malleable txids |
| Consensus | SHAKE256 proof-of-work, most-cumulative-work fork choice, retargeting |
| Commitments | Domain-separated Merkle trees (no CVE-2012-2459 duplication) |

See **[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)** for which primitives fall,
which survive, the parameter sizes, and the reasoning behind each design
choice.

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

Example `demo` output (SLH-DSA-SHAKE-256s, release build):

```
alice -> bob 12.3456789 QBC: 1 input(s), 30083 B, signed in 1.10s
mempool accepted 4fff7fcf509374de… (verified in 2.1ms)
  block   6 05dc1e73ce07ee2e…  2 tx   30330 B  ...  validate 149.7µs (signature cache hit)
```

## Layout

| Path | Contents |
|---|---|
| `src/hash.rs` | `Hash512`, tagged SHAKE256 |
| `src/encoding.rs` | Canonical binary encoding (minimal varints, no trailing bytes) |
| `src/crypto.rs` | `SigScheme`, `KeyPair`, `PublicKey`, `Address` (SLH-DSA) |
| `src/tx.rs` | Transactions, txid/wtxid, sighash |
| `src/block.rs` | Headers, PoW target/work, Merkle roots and proofs |
| `src/params.rs` | Mainnet / regtest consensus parameters, subsidy, retarget |
| `src/chain.rs` | Block tree, full validation, UTXO set, undo data, reorgs |
| `src/mempool.rs` | Fee-rate-ordered transaction pool |
| `src/miner.rs` | Block templates and nonce search |
| `src/wallet.rs` | Deterministic single-seed wallet, coin selection, signing |
| `tests/chain.rs` | Tests: payments, double-spends, forgeries, replay, reorgs, invalid branches, retargeting |

## Status

This is a working prototype, **not audited and not for real value**.
What exists: consensus rules, validation, reorgs, wallet, mempool, miner,
and an in-process demo. What does not exist yet: networking and persistence.

## Roadmap

1. Persistent block and UTXO storage.
2. P2P networking: header-first sync and compact blocks. The transport KEM
   would be Classic McEliece and/or ML-KEM (key exchange cannot be built
   from hashes alone).
3. STARK aggregation of a block's SLH-DSA signatures, to fix throughput.
4. Hash-based multisig and timelock scripts.
5. A memory-hard and/or STARK-verified PoW, to limit Grover-mining advantage.
6. A seed-preimage claim protocol (STARK proof of BIP-39 seed knowledge) for
   rescuing value from ECC chains. See threat model §6.
