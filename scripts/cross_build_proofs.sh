#!/usr/bin/env bash
# A proof made by the serial prover verified by the parallel build, and one
# made by the parallel prover verified by the serial build
# (tests/proof_exchange.rs). Each proof uses fresh randomness.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
serial=(cargo test --locked --release --test proof_exchange)
parallel=(cargo test --locked --release --features parallel --test proof_exchange)
echo "== serial proof, parallel verifier"
BQPCOIN_PROOF_FILE="$dir/serial.bin" "${serial[@]}" -- --ignored --exact write_proof
BQPCOIN_PROOF_FILE="$dir/serial.bin" "${parallel[@]}" -- --ignored --exact verify_proof
echo "== parallel proof, serial verifier"
BQPCOIN_PROOF_FILE="$dir/parallel.bin" "${parallel[@]}" -- --ignored --exact write_proof
BQPCOIN_PROOF_FILE="$dir/parallel.bin" "${serial[@]}" -- --ignored --exact verify_proof
if cmp -s "$dir/serial.bin" "$dir/parallel.bin"; then
  echo "the two proofs are byte for byte equal: proofs should be randomised" >&2
  exit 1
fi
echo "== cross-build proofs OK"
