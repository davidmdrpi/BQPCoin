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
# One direction: the first build writes a proof, the second verifies it.
# A test filter that matches nothing still exits 0, so each step must leave
# its file: the proof, then the verifier's completion marker.
exchange() {
  local file=$1 writer=$2 reader=$3
  local -n w=$writer r=$reader
  BQPCOIN_PROOF_FILE="$file" "${w[@]}" -- --ignored --exact write_proof
  [ -s "$file" ] || { echo "no proof written to $file" >&2; exit 1; }
  BQPCOIN_PROOF_FILE="$file" "${r[@]}" -- --ignored --exact verify_proof
  [ -f "$file.verified" ] || { echo "the verifier didn't run for $file" >&2; exit 1; }
}
echo "== serial proof, parallel verifier"
exchange "$dir/serial.bin" serial parallel
echo "== parallel proof, serial verifier"
exchange "$dir/parallel.bin" parallel serial
if cmp -s "$dir/serial.bin" "$dir/parallel.bin"; then
  echo "the two proofs are byte for byte equal: proofs should be randomised" >&2
  exit 1
fi
echo "== cross-build proofs OK"
