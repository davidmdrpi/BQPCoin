#!/usr/bin/env python3
"""Consensus reference vectors for BQPCoin, computed independently.

Uses only the standard library (hashlib.shake_256) and the encodings in
docs/ARCHITECTURE.md. It reads nothing from the Rust code: every input is a
fixed public parameter written out below. Adapted from the audit's checks
script.

    scripts/reference_vectors.py                        print the values (JSON)
    scripts/reference_vectors.py --check tests/vectors.rs

--check is read-only: it compares these values with the ones written in
tests/vectors.rs and names the network and field of every mismatch. The
expected values stay in tests/vectors.rs, changed only deliberately (a
change is a consensus change), never rewritten by this script.
"""
import argparse
import hashlib
import json
import re
import sys


def le(x, n):
    return x.to_bytes(n, 'little')


def compact(x):
    if x < 253:
        return bytes([x])
    for prefix, size in [(253, 2), (254, 4), (255, 8)]:
        if x < 1 << (8 * size):
            return bytes([prefix]) + le(x, size)
    raise ValueError(x)


def field(b):
    return compact(len(b)) + b


def digest(tag, *parts):
    return hashlib.shake_256(field(('BQPCOIN/' + tag).encode()) + b''.join(parts)).digest(64)


def network(name, time, limit_bits, period):
    """Genesis hash, chain ID, consensus digest and network ID."""
    reg = name == 'bqpcoin-regtest'
    schemes = bytes([1, 4, 2, 3, 5] if reg else [2, 5, 3])
    m = 64 if reg else 2**17
    target = le((2**128 - 1) >> (4 if reg else 12), 16)
    limit = le((2**128 - 1) >> limit_bits, 16)
    msg = b'2025-12-05 If P = BQP, every elliptic curve is already broken. Hashes remain.'
    out = le(0, 8) + digest('genesis-message', msg)
    tx = le(1, 4) + compact(0) + compact(1) + out + le(0, 4)
    root = digest('merkle-leaf/v1', digest('wtxid/v1', digest('txid/v1', tx)))
    header = le(1, 4) + bytes(64) + root + le(time, 8) + target + le(0, 8)
    assert len(header) == 164 and len(tx) == 82
    genesis = digest('block/v1', header)
    cid = digest('chain-id/v2', name.encode(), genesis)
    params = (field(name.encode()) + field(schemes) + le(50 * 10**8, 8)
              + le(150 if reg else 210000, 4) + le(2 if reg else 100, 4)
              + le(600, 8) + le(period, 4) + limit + target + le(time, 8)
              + le(16 * 2**20, 8) + le(11, 8) + le(m, 4) * 2
              + bytes([0]) + le(2**20, 8) + le(7, 4))
    rules = digest('consensus-params/v2', params)
    nid = digest('network-id/v1', cid, rules)
    return {'genesis': genesis.hex(), 'chain_id': cid.hex(),
            'consensus_digest': rules.hex(), 'network_id': nid.hex()}


def pow_digest(m):
    """SeqMem-SHAKE with M = R = m on src/pow.rs's fixed test header."""
    header = le(1, 4) + bytes(136) + le((2**128 - 1) >> 2, 16) + le(1, 8)

    def h(tag, *parts):
        return digest('pow/' + tag + '/v1', *parts)

    def idx(x, mod):
        return int.from_bytes(x[:8], 'little') % mod

    seed = h('seed', header)
    mem = [h('fill', seed)]
    for i in range(1, m):
        prev = mem[-1]
        mem.append(h('fill', prev, mem[idx(prev, i)]))
    state = mem[-1]
    for _ in range(m):
        j = idx(state, m)
        state = h('mix', state, mem[j])
        mem[j] = state
    return h('final', seed, state).hex()


def values():
    return {
        'networks': {
            'mainnet': network('bqpcoin-main', 1764892800, 8, 2016),
            'testnet': network('bqpcoin-testnet-1', 1796083200, 4, 144),
            'regtest': network('bqpcoin-regtest', 1764892800, 1, 10),
        },
        'pow': {'64': pow_digest(64), '131072': pow_digest(2**17)},
    }


FIELDS = ['genesis', 'chain_id', 'consensus_digest', 'network_id']
HEX = re.compile(r'"([0-9a-f]{128})"')


def written(rust):
    """The expected values as tests/vectors.rs writes them."""
    def body(name):
        m = re.search(r'fn ' + name + r'\(\)\s*\{(.*?)\n\}', rust, re.S)
        if not m:
            sys.exit(f'tests/vectors.rs: no fn {name}')
        return m.group(1)

    nets = {}
    for net in ['mainnet', 'testnet', 'regtest']:
        found = HEX.findall(body(net + '_reference_values'))
        if len(found) != len(FIELDS):
            sys.exit(f'tests/vectors.rs: {net}: expected {len(FIELDS)} values, found {len(found)}')
        nets[net] = dict(zip(FIELDS, found))
    def number(name, text, fn):
        # Rust integer literals may carry `_` separators (131_072).
        m = re.search(name + r':\s*([0-9][0-9_]*)\b', text)
        if not m:
            sys.exit(f'tests/vectors.rs: {fn}: no {name}')
        return int(m.group(1).replace('_', ''))

    pows = {}
    for fn in ['pow_reference_regtest_size', 'pow_reference_mainnet_size']:
        b = body(fn)
        blocks, rounds = number('memory_blocks', b, fn), number('rounds', b, fn)
        found = HEX.findall(b)
        if len(found) != 1:
            sys.exit(f'tests/vectors.rs: {fn}: expected one digest, found {len(found)}')
        # Each digest here is for M = R; a size with other rounds is not.
        key = str(blocks) if blocks == rounds else f'{blocks} (rounds {rounds})'
        pows[key] = found[0]
    return {'networks': nets, 'pow': pows}


def check(path):
    mine, theirs = values(), written(open(path).read())
    bad = []
    for net, fields in mine['networks'].items():
        for f, v in fields.items():
            if theirs['networks'][net][f] != v:
                bad.append(f'{net} {f}: tests/vectors.rs has {theirs["networks"][net][f]}, '
                           f'independently computed {v}')
    if set(theirs['pow']) != set(mine['pow']):
        bad.append(f'pow sizes: tests/vectors.rs has {sorted(theirs["pow"])}, '
                   f'expected {sorted(mine["pow"])}')
    for m, v in mine['pow'].items():
        if m in theirs['pow'] and theirs['pow'][m] != v:
            bad.append(f'pow M = R = {m}: tests/vectors.rs has {theirs["pow"][m]}, '
                       f'independently computed {v}')
    for b in bad:
        print('MISMATCH ' + b, file=sys.stderr)
    if bad:
        sys.exit(1)
    n = sum(len(f) for f in mine['networks'].values()) + len(mine['pow'])
    print(f'all {n} reference values in {path} match')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', metavar='VECTORS_RS')
    args = parser.parse_args()
    if args.check:
        check(args.check)
    else:
        print(json.dumps(values(), indent=2))
