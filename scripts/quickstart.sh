#!/usr/bin/env bash
# The README's two-node quick start, run end to end from empty data
# directories. CI runs it; so can you:
#
#   cargo build --release && scripts/quickstart.sh
#
# Node A gets a wallet and mines to it, node B (seeded from A) gets a
# wallet, A pays B 1.5 BQP, a block confirms it, both nodes restart, and
# B's confirmed balance is checked before and after.
set -euo pipefail

BIN=${BQPCOIN:-target/release/bqpcoin}
WORK=$(mktemp -d)
A="$WORK/node-a"
B="$WORK/node-b"
export BQPCOIN_PASSPHRASE=quickstart-only-not-secret
PIDS=()
declare -A PID_OF

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }

# Start a node in the background; its log is DIR.log.
start() {
    local dir=$1; shift
    "$BIN" node --datadir "$dir" "$@" >"$dir.log" 2>&1 &
    PIDS+=($!)
    PID_OF[$dir]=$!
    # Up once it has recorded its RPC address (removed when a node stops)
    # and printed its identity, which comes after.
    for _ in $(seq 100); do
        [ -s "$dir/rpc.addr" ] && grep -q '^node id' "$dir.log" && return 0
        sleep 0.2
    done
    cat "$dir.log" >&2
    fail "node in $dir did not start"
}

# Wait until COMMAND's output equals WANT (up to 60 s).
wait_for() {
    local want=$1; shift
    local got=""
    for _ in $(seq 300); do
        got=$("$@" 2>/dev/null || true)
        [ "$got" = "$want" ] && return 0
        sleep 0.2
    done
    fail "$* gave '$got', expected '$want'"
}

# A clean stop: the RPC closes first and the chain database last, so wait
# for the process itself to exit (status 0: its final mempool save worked).
stop() {
    "$BIN" rpc stop --datadir "$1" >/dev/null
    wait "${PID_OF[$1]}" || fail "node in $1 did not stop cleanly"
}

height() { "$BIN" rpc getblockcount --datadir "$1"; }

say "node A on 127.0.0.1:19444 (RPC 19445)"
start "$A" --listen 127.0.0.1:19444
[ "$(cat "$A/rpc.addr")" = 127.0.0.1:19445 ] || fail "A's RPC is not on the P2P port + 1"
NODE_A=$(grep -m1 '^node id' "$A.log" | awk '{print $3}')
echo "node id $NODE_A"

say "A's wallet, funded by mining 5 blocks to it"
"$BIN" wallet create --datadir "$A" >/dev/null
"$BIN" wallet unlock 600 --datadir "$A" >/dev/null
ADDR_A=$("$BIN" wallet address --datadir "$A")
"$BIN" rpc generatetoaddress 5 "$ADDR_A" --datadir "$A" >/dev/null
echo "A's balance: $("$BIN" wallet balance --datadir "$A")"

say "node B on 127.0.0.1:19446 (RPC 19447), seeded from A"
start "$B" --listen 127.0.0.1:19446 --seed "$NODE_A@127.0.0.1:19444"
[ "$(cat "$B/rpc.addr")" = 127.0.0.1:19447 ] || fail "B's RPC is not on the P2P port + 1"
"$BIN" wallet create --datadir "$B" >/dev/null
"$BIN" wallet unlock 60 --datadir "$B" >/dev/null
ADDR_B=$("$BIN" wallet address --datadir "$B")
wait_for 5 height "$B"

say "A pays B 1.5 BQP, and a block confirms it"
"$BIN" send "$ADDR_B" 1.5 --datadir "$A"
"$BIN" rpc generatetoaddress 1 "$ADDR_A" --datadir "$A" >/dev/null
wait_for 6 height "$B"
wait_for 150000000 "$BIN" wallet balance --datadir "$B"
echo "B's balance: 150000000 (1.5 BQP)"

say "restart both nodes"
stop "$B"
stop "$A"
start "$A" --listen 127.0.0.1:19444
start "$B" --listen 127.0.0.1:19446 --seed "$NODE_A@127.0.0.1:19444"
wait_for 6 height "$A"
wait_for 6 height "$B"
wait_for 150000000 "$BIN" wallet balance --datadir "$B"
echo "B's balance after restart: 150000000 (1.5 BQP)"

say "quick start OK"
