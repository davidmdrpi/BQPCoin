#!/usr/bin/env bash
# A multi-node rehearsal on regtest, from empty data directories: seed
# sync, a late joiner, losing the seed, a partition into two mining sides,
# and rejoining. It checks every node ends on the same tip and UTXO digest
# with no confirmed wallet balance lost, and reports sync time, peak
# memory and verification-cache sizes. CI runs it:
#
#   cargo build --release && scripts/rehearsal.sh
#
# The testnet runbook (docs/ARCHITECTURE.md, "The testnet") is the same
# sequence on hosted `--network test` nodes, mining with --mine-to.
set -euo pipefail

BIN=${BQPCOIN:-target/release/bqpcoin}
WORK=$(mktemp -d)
export BQPCOIN_PASSPHRASE=rehearsal-only-not-secret
# One fee, in base units, for every payment and every funding check.
FEE=10000
declare -A PID PORT ID PEAK
PORT=([S]=19500 [A]=19502 [B]=19504 [C]=19506 [D]=19508)

cleanup() {
    for n in "${!PID[@]}"; do kill "${PID[$n]}" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
dir() { echo "$WORK/$1"; }
cli() { local n=$1; shift; "$BIN" "$@" --datadir "$(dir "$n")"; }
info() { cli "$1" rpc getinfo | python3 -c "import json,sys; print(json.load(sys.stdin)[sys.argv[1]])" "$2"; }
# The UTXO digest with the tip it belongs to (one call).
txout() { cli "$1" rpc gettxoutsetinfo | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['tip'], d['utxo_digest'])"; }

# A node's peak memory (kB) so far, kept across its restarts: sampled
# before every stop and at the end, so initial sync counts too.
sample_peak() {
    local kb
    kb=$(awk '/VmHWM/ {print $2}' "/proc/${PID[$1]}/status" 2>/dev/null || echo 0)
    [ "${kb:-0}" -gt "${PEAK[$1]:-0}" ] && PEAK[$1]=$kb
    return 0
}

# Start node N with extra arguments.
start() {
    local n=$1; shift
    "$BIN" node --listen "127.0.0.1:${PORT[$n]}" --datadir "$(dir "$n")" "$@" \
        >"$(dir "$n").log" 2>&1 &
    PID[$n]=$!
    for _ in $(seq 150); do
        [ -s "$(dir "$n")/rpc.addr" ] && grep -q '^node id' "$(dir "$n").log" && break
        sleep 0.2
    done
    grep -q '^node id' "$(dir "$n").log" || { cat "$(dir "$n").log" >&2; fail "$n did not start"; }
    ID[$n]=$(grep -m1 '^node id' "$(dir "$n").log" | awk '{print $3}')
}

stop() {
    sample_peak "$1"
    cli "$1" rpc stop >/dev/null
    wait "${PID[$1]}" || fail "$1 did not stop cleanly"
    unset "PID[$1]"
}

pin() { echo "${ID[$1]}@127.0.0.1:${PORT[$1]}"; }

# Wait (up to 60 s) until `info NODE KEY` equals WANT on every listed node.
wait_all() {
    local key=$1 want=$2; shift 2
    for n in "$@"; do
        local got=""
        for _ in $(seq 300); do
            got=$(info "$n" "$key" 2>/dev/null || true)
            [ "$got" = "$want" ] && break
            sleep 0.2
        done
        [ "$got" = "$want" ] || fail "$n: $key is '$got', expected '$want'"
    done
}

wait_balance() {
    local n=$1 want=$2 got=""
    for _ in $(seq 300); do
        got=$(cli "$n" wallet balance 2>/dev/null || true)
        [ "$got" = "$want" ] && return 0
        sleep 0.2
    done
    fail "$n's balance is '$got', expected '$want'"
}

wait_peers() {
    local n=$1 at_least=$2 got=0
    for _ in $(seq 300); do
        got=$(info "$n" peers 2>/dev/null || echo 0)
        [ "$got" -ge "$at_least" ] && return 0
        sleep 0.2
    done
    fail "$n has $got peers, expected at least $at_least"
}

# The same tip and UTXO digest on every listed node (each pair from one
# call, so the digest matches its tip).
same_txout() {
    local first; first=$(txout "$1")
    for n in "$@"; do
        [ "$(txout "$n")" = "$first" ] || fail "$n's tip or UTXO digest differs"
    done
    echo "$first"
}

mine() { cli "$1" rpc generatetoaddress "$2" "$ADDR_A" >/dev/null; }

# Wait until node N's wallet can spend at least MIN base units in the next
# block: mature coinbases, not already spent by a pending payment (the
# breakdown in getwalletinfo). On a network with maturity 100, a coinbase
# mined at height 1 first becomes spendable at tip 100.
wait_spendable() {
    local n=$1 min=$2 got=0
    for _ in $(seq 300); do
        got=$(cli "$n" wallet balances | python3 -c "import json,sys; print(json.load(sys.stdin)['spendable'])")
        [ "$got" -ge "$min" ] && return 0
        sleep 0.2
    done
    fail "$n can spend $got, expected at least $min"
}

say "seed S, and A, B, C bootstrapping from it"
start S --no-default-seeds
for n in A B C; do start "$n" --seed "$(pin S)"; done
cli A wallet create >/dev/null && cli A wallet unlock 3600 >/dev/null
cli C wallet create >/dev/null && cli C wallet unlock 3600 >/dev/null
ADDR_A=$(cli A wallet address)
ADDR_C=$(cli C wallet address)
mine A 10
wait_all height 10 S A B C

say "a late joiner, D, syncs from the seed"
t0=$(date +%s.%N)
start D --seed "$(pin S)"
wait_all height 10 D
SYNC=$(python3 -c "print(f'{$(date +%s.%N) - $t0:.2f}')")
echo "D synced 10 blocks in ${SYNC}s"

say "payment 1: A pays C 2 BQP, mined by B"
for n in A B C D; do wait_peers "$n" 2; done
wait_spendable A $((200000000 + FEE))
cli A send "$ADDR_C" 2.0 --fee "${FEE}base" >/dev/null
for _ in $(seq 100); do [ "$(info B mempool)" = 1 ] && break; sleep 0.2; done
mine B 1
wait_all height 11 S A B C D
wait_balance C 200000000

say "the seed goes away; the others keep relaying and mining"
stop S
mine D 1
wait_all height 12 A B C D

say "partition: {A, B} and {C, D}, each side mining"
for n in A B C D; do stop "$n"; done
start B --max-outbound 0
start A --max-outbound 0 --connect "$(pin B)"
start D --max-outbound 0
start C --max-outbound 0 --connect "$(pin D)"
wait_peers A 1; wait_peers C 1
wait_spendable A $((300000000 + FEE))
cli A wallet unlock 3600 >/dev/null
PAY2=$(cli A send "$ADDR_C" 3.0 --fee "${FEE}base")
for _ in $(seq 100); do [ "$(info B mempool)" = 1 ] && break; sleep 0.2; done
mine A 1                       # payment 2, confirmed on {A, B} only
wait_all height 13 A B
mine D 3                       # the heavier side
wait_all height 15 C D
[ "$(info A height)" = 13 ] || fail "the partition leaked"
wait_balance C 200000000

say "rejoin: A connects to both sides"
stop A
start A --max-outbound 0 --connect "$(pin B)" --connect "$(pin C)"
wait_all height 15 A B C D
TIP=$(same_txout A B C D)
echo "converged on ${TIP%% *}"
# Payment 2 was confirmed only on the losing side: the reorg returns it to
# the pool, it is relayed, and mined again.
in_pool() { cli "$1" rpc getrawmempool | grep -q "$2"; }
for _ in $(seq 150); do in_pool D "$PAY2" && break; sleep 0.2; done
in_pool D "$PAY2" || fail "payment 2 ($PAY2) didn't come back to D's pool"
echo "payment 2 ($PAY2) back in D's pool, unresubmitted"
mine D 1
wait_all height 16 A B C D
same_txout A B C D >/dev/null
wait_balance C 500000000
echo "C's balance: 500000000 (both payments confirmed, none lost)"

say "report"
echo "late joiner sync: ${SYNC}s for 10 blocks"
for n in A B C D; do
    sample_peak "$n"
    if [ -n "${PEAK[$n]:-}" ] && [ "${PEAK[$n]}" -gt 0 ]; then
        hwm="${PEAK[$n]} kB (across restarts)"
    else
        hwm="unavailable (no /proc/<pid>/status VmHWM here)"
    fi
    caches=$(cli "$n" rpc getinfo | python3 -c "import json,sys; print(json.load(sys.stdin)['verification_caches'])")
    echo "$n: peak memory $hwm, verification caches $caches"
done

say "rehearsal OK"
