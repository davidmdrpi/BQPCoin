#!/usr/bin/env bash
# The hosted testnet runbook (docs/ARCHITECTURE.md, "The testnet"), on one
# machine under the testnet's rules: `--network test-rehearsal` is the
# testnet with a cheap PoW (100-block maturity, retargets every 144 blocks,
# the testnet's schemes, identities and peer rules), so CI can run it.
#
# Five nodes from empty data directories, mining with --mine-to like hosted
# miners, paused at each convergence checkpoint (`setmining`). The payer's
# wallet stays locked until its balance is spendable (maturity), then
# unlocks to pay. It checks the first retarget, at block 144, on every
# node; a late joiner; losing the seed; a partition into two mining sides
# and rejoining, with every node ending on one tip and UTXO digest and no
# confirmed payment lost. It reports sync time, the targets, peak memory and
# verification-cache sizes:
#
#   cargo build --release && scripts/testnet_rehearsal.sh
set -euo pipefail

BIN=${BQPCOIN:-target/release/bqpcoin}
WORK=$(mktemp -d)
export BQPCOIN_PASSPHRASE=rehearsal-only-not-secret
NET=(--network test-rehearsal)
COIN=100000000
FEE=10000
declare -A PID PORT ID PEAK
PORT=([S]=19700 [A]=19702 [B]=19704 [C]=19706 [D]=19708)

cleanup() {
    for n in "${!PID[@]}"; do kill "${PID[$n]}" 2>/dev/null || true; done
    wait 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

say() { printf '\n== %s\n' "$*"; }
fail() { echo "FAILED: $*" >&2; exit 1; }
dir() { echo "$WORK/$1"; }
cli() { local n=$1; shift; "$BIN" "$@" --datadir "$(dir "$n")" "${NET[@]}"; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
info() { cli "$1" rpc getinfo | json "d['$2']"; }
# Height, tip and UTXO digest, from one call (so they belong together).
txout() { cli "$1" rpc gettxoutsetinfo | json "f\"{d['height']} {d['tip']} {d['utxo_digest']}\""; }
spendable() { cli "$1" wallet balances | json "d['spendable']"; }
locked() { cli "$1" rpc getinfo | json "d['wallet']['locked']"; }

sample_peak() {
    local kb
    kb=$(awk '/VmHWM/ {print $2}' "/proc/${PID[$1]}/status" 2>/dev/null || echo 0)
    [ "${kb:-0}" -gt "${PEAK[$1]:-0}" ] && PEAK[$1]=$kb
    return 0
}

start() {
    local n=$1; shift
    "$BIN" node "${NET[@]}" --local-peers --listen "127.0.0.1:${PORT[$n]}" \
        --datadir "$(dir "$n")" "$@" >"$(dir "$n").log" 2>&1 &
    PID[$n]=$!
    for _ in $(seq 300); do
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

wait_peers() {
    local n=$1 at_least=$2 got=0
    for _ in $(seq 300); do
        got=$(info "$n" peers 2>/dev/null || echo 0)
        [ "$got" -ge "$at_least" ] && return 0
        sleep 0.2
    done
    fail "$n has $got peers, expected at least $at_least"
}

# Node N's own miner finds exactly K more blocks, then pauses itself.
mine() {
    local n=$1 k=$2 h0 got
    h0=$(info "$n" height)
    cli "$n" rpc setmining true "$k" >/dev/null
    for _ in $(seq 600); do
        [ "$(info "$n" mining_paused)" = True ] && break
        sleep 0.1
    done
    [ "$(info "$n" mining_paused)" = True ] || fail "$n's miner didn't finish $k blocks"
    got=$(info "$n" height)
    [ "$got" -ge $((h0 + k)) ] || fail "$n mined to $got, expected at least $((h0 + k))"
}

# A checkpoint: every listed node on the same height, tip and UTXO digest
# (each from one call), miners paused. Prints all three.
checkpoint() {
    local first="" same=""
    for _ in $(seq 300); do
        first=$(txout "$1"); same=1
        for n in "$@"; do [ "$(txout "$n")" = "$first" ] || same=""; done
        [ -n "$same" ] && break
        sleep 0.2
    done
    [ -n "$same" ] || fail "no convergence on $*"
    echo "$first"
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

in_pool() { cli "$1" rpc getrawmempool | grep -q "$2"; }
wait_pool() {
    for _ in $(seq 150); do in_pool "$1" "$2" && return 0; sleep 0.2; done
    fail "$2 isn't in $1's pool"
}

say "seed S; A, B, C bootstrapping from it; A mines (paused until told)"
start S --no-default-seeds
start A --seed "$(pin S)"
# The address comes from the creation itself: a locked wallet hands out
# no new address, and A's stays locked until it can pay.
ADDR_A=$(cli A wallet create 2>/dev/null | json "d['address']")
stop A
start A --seed "$(pin S)" --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start B --seed "$(pin S)"
start C --seed "$(pin S)"
ADDR_C=$(cli C wallet create 2>/dev/null | json "d['address']")
for n in S A B C; do wait_peers "$n" 1; done
[ "$(locked A)" = True ] || fail "A's wallet should be locked"

say "maturity: A's first coinbase is spendable at tip 100, not before"
mine A 99
checkpoint S A B C >/dev/null
[ "$(spendable A)" = 0 ] || fail "spendable at tip 99"
mine A 1
CP=$(checkpoint S A B C); echo "checkpoint: ${CP}"
[ "$(spendable A)" = $((50 * COIN)) ] || fail "A can't spend its first coinbase at tip 100"
echo "A spendable at tip 100: $(spendable A) (wallet still locked: $(locked A))"

say "a late joiner, D, syncs from the seed"
t0=$(date +%s.%N)
start D --seed "$(pin S)"
CP=$(checkpoint S A B C D)
SYNC=$(python3 -c "print(f'{$(date +%s.%N) - $t0:.2f}')")
echo "D synced ${CP%% *} blocks in ${SYNC}s"

say "payment 1: A unlocks, pays C 2 BQP; A mines it"
cli A wallet unlock 600 >/dev/null
PAY1=$(cli A send "$ADDR_C" 2.0 --fee "${FEE}base")
wait_pool B "$PAY1"
mine A 1
CP=$(checkpoint S A B C D); echo "checkpoint: ${CP}"
wait_balance C $((2 * COIN))

say "the first retarget, at block 144"
T0=$(info A target)
H=$(info A height)
[ "$H" -lt 143 ] || fail "already past the retarget"
mine A $((143 - H))
checkpoint S A B C D >/dev/null
[ "$(info A target)" = "$T0" ] || fail "the target changed before block 144"
NEXT=$(info A next_target)
mine A 2
CP=$(checkpoint S A B C D); echo "checkpoint: ${CP}"
# Blocks 1-143 came far faster than 600 s apart, so the retarget makes the
# next period the most it can, 4x harder: T0 / 4.
WANT=$(python3 -c "print(format(int('$T0', 16) // 4, '032x'))")
[ "$NEXT" = "$WANT" ] || fail "next target at tip 143 is $NEXT, expected $WANT"
for n in S A B C D; do
    [ "$(info "$n" target)" = "$WANT" ] || fail "$n's target after block 144 isn't $WANT"
done
echo "target ${T0} -> ${WANT} at block 144, on every node"

say "the seed goes away; the others keep relaying and mining"
stop S
mine A 1
CP=$(checkpoint A B C D); echo "checkpoint: ${CP}"

say "partition: {A, B} and {C, D}, each side mining"
for n in A B C D; do stop "$n"; done
start B --max-outbound 0
start A --max-outbound 0 --connect "$(pin B)" --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start D --max-outbound 0 --mine-to "$ADDR_A" --mine-every 0 --mine-paused
start C --max-outbound 0 --connect "$(pin D)"
wait_peers A 1; wait_peers C 1
[ "$(locked A)" = True ] || fail "A's wallet should be locked after its restart"
cli A wallet unlock 600 >/dev/null
PAY2=$(cli A send "$ADDR_C" 3.0 --fee "${FEE}base")
wait_pool B "$PAY2"
mine A 1                       # payment 2, confirmed on {A, B} only
HA=$(checkpoint A B); HA=${HA%% *}
# Payment 2 really is confirmed there, not merely pending: gone from both
# pools, and its change (output 1) an unspent output of A's wallet.
for n in A B; do in_pool "$n" "$PAY2" && fail "payment 2 still pending on $n"; done
cli A wallet unspent | grep -q "\"$PAY2:1\"" || fail "payment 2's change isn't confirmed on A"
mine D 3                       # the heavier side
CD=$(checkpoint C D); HD=${CD%% *}
[ "$(info A height)" = "$HA" ] || fail "the partition leaked"
[ "$HD" -gt "$HA" ] || fail "{C, D} isn't the heavier side"
wait_balance C $((2 * COIN))

say "rejoin: A connects to both sides"
stop A
start A --max-outbound 0 --connect "$(pin B)" --connect "$(pin C)"
CP=$(checkpoint A B C D); echo "converged on ${CP}"
[ "$CP" = "$CD" ] || fail "converged on ${CP}, not the heavier side's ${CD}"
# Payment 2 was confirmed only on the losing side: the reorg returns it to
# the pool, it is relayed, and mined again.
wait_pool D "$PAY2"
echo "payment 2 ($PAY2) back in D's pool, unresubmitted"
mine D 1
CP=$(checkpoint A B C D); echo "checkpoint: ${CP}"
wait_balance C $((5 * COIN))
echo "C's balance: $((5 * COIN)) (both payments confirmed, none lost)"

say "report"
echo "late joiner sync: ${SYNC}s"
echo "retarget at block 144: ${T0} -> ${WANT}"
for n in A B C D; do
    sample_peak "$n"
    if [ "${PEAK[$n]:-0}" -gt 0 ]; then hwm="${PEAK[$n]} kB (across restarts)"
    else hwm="unavailable (no /proc/<pid>/status VmHWM here)"; fi
    echo "$n: peak memory $hwm, verification caches $(info "$n" verification_caches)"
done

say "testnet rehearsal OK"
