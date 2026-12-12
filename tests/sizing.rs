//! Payments sized to what a block can hold (local policy, never
//! consensus): the template budget shared by the miner, the wallet and the
//! mempool; and the wallet's balance by what the next block can spend.

use bqpcoin::block::merkle_root;
use bqpcoin::mempool::{Mempool, MempoolError};
use bqpcoin::miner::{TEMPLATE_RESERVE, template_budget};
use bqpcoin::wallet::{Balances, WalletError};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;

fn other() -> Address {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address()
}

/// Regtest with a block limit of `block` bytes (and a claim-proof limit
/// below it, as the parameters require).
fn small_blocks(block: usize) -> Params {
    let mut p = Params::regtest();
    p.max_block_bytes = block;
    p.max_claim_proof_bytes = 1024;
    p
}

fn block_on(chain: &Chain, prev: Hash512, txs: Vec<Transaction>, pay: Address, tag: u64) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum::<u64>()
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
            address: pay,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64 + tag,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, pay: Address) {
    let b = block_on(chain, chain.tip(), txs, pay, 0);
    assert!(matches!(
        chain.submit_block(b, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// A chain under `params` whose first `n` coinbases pay `addr`, then
/// mature (regtest maturity 2).
fn paying(params: Params, addr: Address, n: usize) -> Chain {
    let mut chain = Chain::new(params);
    for _ in 0..n {
        extend(&mut chain, vec![], addr);
    }
    let m = chain.params().coinbase_maturity;
    for _ in 0..m {
        extend(&mut chain, vec![], other());
    }
    chain
}

/// Mainnet's budget, and the boundaries of a two-output payment against
/// it, from many inputs (the audit's independent figures).
#[test]
fn mainnet_payment_size_boundaries() {
    let budget = template_budget(&Params::mainnet());
    assert_eq!(budget, 16 * 1024 * 1024 - TEMPLATE_RESERVE);
    assert_eq!(budget, 16_773_120);
    for (scheme, n, last, next) in [
        (SigScheme::SlhDsaShake256s, 560, 16_760_396, 16_790_325),
        (SigScheme::SlhDsaShake192s, 1026, 16_770_126, 16_786_471),
    ] {
        let input = |index| TxIn {
            prev: OutPoint {
                txid: Hash512::ZERO,
                index,
            },
            witness: Witness::Key {
                public_key: PublicKey {
                    scheme,
                    bytes: vec![0; scheme.public_key_len()],
                },
                signature: vec![0; scheme.signature_len()],
            },
        };
        let mut tx = Transaction {
            version: 1,
            claim: None,
            lock_time: 0,
            inputs: (0..n).map(input).collect(),
            outputs: vec![
                TxOut {
                    value: 1,
                    address: Address(Hash512::ZERO),
                };
                2
            ],
        };
        assert_eq!(tx.serialized_size(), last, "{scheme:?}");
        // Counted without the signatures: the same.
        let mut skeleton = tx.clone();
        for i in &mut skeleton.inputs {
            if let Witness::Key { signature, .. } = &mut i.witness {
                signature.clear();
            }
        }
        assert_eq!(
            skeleton.serialized_size_with(vec![scheme.signature_len(); n as usize]),
            last
        );
        assert!(last <= budget);
        tx.inputs.push(input(n));
        assert_eq!(tx.serialized_size(), next, "{scheme:?}");
        assert!(next > budget);
    }
    // The hybrid's fallback is a tag byte and a 192s signature; its
    // one-time path, a tag byte and 900 bytes.
    let h = SigScheme::LmsShake192Hybrid;
    assert_eq!(h.signature_len(), 16_225);
    assert_eq!(h.one_time_signature_len(), Some(901));
}

/// On mainnet, a two-output payment from 1,024 hybrid inputs is too large
/// with every input at its fallback, but fits with one of them signed by a
/// one-time leaf (832 bytes to spare): the case where only one leaf is
/// left.
#[test]
fn a_mainnet_hybrid_payment_fits_with_one_leaf_left() {
    let budget = template_budget(&Params::mainnet());
    let scheme = SigScheme::LmsShake192Hybrid;
    let n = 1024;
    let tx = Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: (0..n)
            .map(|index| TxIn {
                prev: OutPoint {
                    txid: Hash512::ZERO,
                    index,
                },
                witness: Witness::Key {
                    public_key: PublicKey {
                        scheme,
                        bytes: vec![0; scheme.public_key_len()],
                    },
                    signature: vec![],
                },
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: 1,
                address: Address(Hash512::ZERO),
            };
            2
        ],
    };
    let fallback = scheme.signature_len();
    let one_time = scheme.one_time_signature_len().unwrap();
    let all_fallback = tx.serialized_size_with(vec![fallback; n as usize]);
    assert!(all_fallback > budget);
    let mut lens = vec![fallback; n as usize];
    lens[0] = one_time;
    let one_leaf = tx.serialized_size_with(lens);
    assert_eq!(budget - one_leaf, 832);
}

/// The mempool admits a transaction exactly the template budget's size,
/// and refuses one byte more.
#[test]
fn the_mempool_admits_exactly_the_template_budget() {
    let alice = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f);
    let probe = paying(Params::regtest(), alice.primary_address(), 2);
    let tx = alice.pay(&probe, other(), COIN, 1_000).unwrap();
    let size = tx.serialized_size();
    for (block, admitted) in [
        (size + TEMPLATE_RESERVE, true),
        (size + TEMPLATE_RESERVE - 1, false),
    ] {
        // The same blocks under a smaller limit: the same outputs, the same
        // chain ID (it commits to the name and genesis, not the limit).
        let mut chain = paying(small_blocks(block), alice.primary_address(), 2);
        assert_eq!(chain.chain_id(), probe.chain_id());
        let r = Mempool::new().add(tx.clone(), &mut chain);
        if admitted {
            assert!(r.is_ok(), "{r:?}");
        } else {
            assert_eq!(
                r,
                Err(MempoolError::TooLargeForBlock {
                    bytes: size,
                    limit: size - 1
                })
            );
        }
    }
}

/// The wallet sizes a payment before signing it: with a budget that fits
/// three inputs exactly, a three-input payment is signed (at exactly that
/// size) and a four-input one refused, saying so.
#[test]
fn the_wallet_refuses_a_payment_too_large_for_a_block() {
    let alice = Wallet::from_seed([2; 64], SigScheme::SlhDsaShake128f);
    let probe = paying(Params::regtest(), alice.primary_address(), 4);
    let three = alice.pay(&probe, other(), 120 * COIN, 1_000).unwrap();
    assert_eq!(three.inputs.len(), 3);
    let budget = three.serialized_size();
    let chain = paying(
        small_blocks(budget + TEMPLATE_RESERVE),
        alice.primary_address(),
        4,
    );
    let again = alice.pay(&chain, other(), 120 * COIN, 1_000).unwrap();
    assert_eq!(again.serialized_size(), budget);
    match alice.pay(&chain, other(), 160 * COIN, 1_000) {
        Err(
            e @ WalletError::TooLarge {
                inputs: 4,
                limit,
                bytes,
            },
        ) => {
            assert_eq!(limit, budget);
            assert!(bytes > budget);
            assert!(e.to_string().contains("consolidate"), "{e}");
        }
        r => panic!("{r:?}"),
    }
}

/// The leaf of a one-time signature, or `None` for the fallback.
fn leaf_of(sig: &[u8]) -> Option<u32> {
    match sig.len() {
        901 => Some(u32::from_be_bytes(sig[1..5].try_into().unwrap())),
        16_225 => None,
        n => panic!("unexpected signature length {n}"),
    }
}

/// A hybrid payment too large at its fallback length is planned with
/// one-time leaves under one hold of the signing state, and goes ahead if
/// that fits. A two-input payment is 2,294 bytes with two one-time
/// signatures, 17,618 with one and a fallback, 32,942 with two fallbacks.
/// - A template of 17,225 bytes: with fresh leaves the payment signs with
///   leaves 0 and 1; with one leaf left it is refused and the leaf kept.
/// - With one leaf left, 17,617 bytes refuses it (nothing reserved) and
///   17,618 signs it with that leaf and a fallback, at exactly 17,618.
/// - Once the leaves are gone, and for a wallet restored without signing
///   state, it is refused.
#[test]
fn hybrid_payments_use_planned_leaves_when_the_fallback_is_too_large() {
    let dir = std::env::temp_dir().join(format!("bqpcoin-sizing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state");
    let w = Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &path).unwrap();
    let state = bqpcoin::signing_state::SigningState::open(&path).unwrap();
    let key = w.primary_key_id();
    // Too small even with one-time signatures (a two-input payment needs
    // 2,294 bytes): refused, and the plan reserves nothing.
    let tiny = paying(
        small_blocks(2_000 + TEMPLATE_RESERVE),
        w.primary_address(),
        3,
    );
    assert!(matches!(
        w.pay(&tiny, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    assert_eq!(state.next_leaf(&key).unwrap(), 0, "nothing reserved");
    let budget = 16_225 + 1_000;
    let chain = paying(
        small_blocks(budget + TEMPLATE_RESERVE),
        w.primary_address(),
        3,
    );
    // Fresh: both inputs one-time, leaves 0 and 1.
    let tx = w.pay(&chain, other(), 80 * COIN, 1_000).unwrap();
    assert_eq!(tx.inputs.len(), 2);
    assert!(tx.serialized_size() <= budget);
    let leaves: Vec<_> = tx
        .inputs
        .iter()
        .map(|i| leaf_of(i.witness.key().unwrap().1))
        .collect();
    assert_eq!(leaves, vec![Some(0), Some(1)]);
    // One leaf left: the plan needs two, so nothing is reserved.
    let total = 1024;
    let taken = state
        .reserve_plan(
            &[(key, total, total as usize - 3)],
            &|_, _| false,
            &mut |_| true,
        )
        .unwrap()
        .unwrap();
    assert_eq!(taken[&key].last(), Some(&(total - 2)));
    assert_eq!(state.next_leaf(&key).unwrap(), total - 1);
    assert!(matches!(
        w.pay(&chain, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    assert_eq!(
        state.next_leaf(&key).unwrap(),
        total - 1,
        "no leaf consumed"
    );
    // One leaf and one fallback: refused one byte short, signed at exactly
    // the size.
    let mixed = 17_618;
    let short = paying(
        small_blocks(mixed - 1 + TEMPLATE_RESERVE),
        w.primary_address(),
        3,
    );
    assert!(matches!(
        w.pay(&short, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    assert_eq!(
        state.next_leaf(&key).unwrap(),
        total - 1,
        "nothing reserved"
    );
    let enough = paying(
        small_blocks(mixed + TEMPLATE_RESERVE),
        w.primary_address(),
        3,
    );
    let tx = w.pay(&enough, other(), 80 * COIN, 1_000).unwrap();
    assert_eq!(tx.serialized_size(), mixed);
    let leaves: Vec<_> = tx
        .inputs
        .iter()
        .map(|i| leaf_of(i.witness.key().unwrap().1))
        .collect();
    assert_eq!(leaves, vec![Some(total - 1), None]);
    assert_eq!(state.next_leaf(&key).unwrap(), total, "the last leaf used");
    // No leaves left: both inputs at their fallback, too large.
    assert!(matches!(
        w.pay(&enough, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    // Restored from the seed, without signing state: only the fallback.
    let restored = Wallet::from_seed(w.seed().unwrap(), SigScheme::LmsShake192Hybrid);
    assert!(matches!(
        restored.pay(&chain, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A saved transaction too large for the node's block template is left out
/// when the pool is loaded again.
#[test]
fn an_oversized_saved_transaction_is_left_out_on_reload() {
    let alice = Wallet::from_seed([3; 64], SigScheme::SlhDsaShake128f);
    let probe = paying(Params::regtest(), alice.primary_address(), 2);
    let tx = alice.pay(&probe, other(), COIN, 1_000).unwrap();
    let path = std::env::temp_dir().join(format!("bqpcoin-sizing-pool-{}", std::process::id()));
    bqpcoin::mempool::write_file(&path, probe.chain_id(), std::slice::from_ref(&tx)).unwrap();
    let mut small = paying(
        small_blocks(tx.serialized_size() + TEMPLATE_RESERVE - 1),
        alice.primary_address(),
        2,
    );
    let mut pool = Mempool::new();
    let r = pool.load(&path, &mut small).unwrap();
    assert_eq!((r.accepted, r.rejected), (0, 1));
    let mut large = paying(Params::regtest(), alice.primary_address(), 2);
    let r = Mempool::new().load(&path, &mut large).unwrap();
    assert_eq!((r.accepted, r.rejected), (1, 0));
    let _ = std::fs::remove_file(&path);
}

/// The balance by what the next block can spend, on a node with testnet's
/// maturity (100): A mines blocks 1-10, others mine after. The pending
/// payment is in the node's real pool throughout (reserved via
/// `mempool.spends`): across a restart, its confirmation, and a reorg that
/// returns it to the pool by the node's own recovery.
#[test]
fn balances_follow_maturity_pending_spends_restarts_and_reorgs() {
    use bqpcoin::net::node::{Node, NodeConfig};
    let mut params = Params::regtest();
    params.coinbase_maturity = 100;
    let a = Wallet::from_seed([4; 64], SigScheme::SlhDsaShake128f);
    let dir = std::env::temp_dir().join(format!("bqpcoin-balances-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = || {
        let id = KeyPair::from_seed(params.p2p_identity_scheme, b"balances");
        let mut c = NodeConfig::new(params.clone(), id);
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        c.data_dir = Some(dir.clone());
        Node::start(c).unwrap()
    };
    let balances = |n: &Node| n.with_state(|s| a.balances(&s.chain, &|op| s.mempool.spends(op)));
    let b = |spendable, immature, reserved, confirmed| Balances {
        spendable,
        immature,
        reserved,
        confirmed,
    };
    // Blocks spaced 600 s apart: mining them back to back would raise
    // regtest's difficulty at every retarget.
    let spaced = |n: &Node, to: Address| {
        let blk = n.with_state(|s| block_on(&s.chain, s.chain.tip(), vec![], to, 0));
        n.submit_block(blk).unwrap();
    };
    let n = start();
    for h in 1..=99 {
        let to = if h <= 10 {
            a.primary_address()
        } else {
            other()
        };
        spaced(&n, to);
    }
    assert_eq!(balances(&n), b(0, 500 * COIN, 0, 500 * COIN), "tip 99");
    spaced(&n, other());
    assert_eq!(
        balances(&n),
        b(50 * COIN, 450 * COIN, 0, 500 * COIN),
        "tip 100"
    );
    let fork = n.tip().1;
    let tx = n
        .with_state(|s| {
            a.pay_excluding(
                &s.chain,
                &|op| s.mempool.spends(op),
                other(),
                10 * COIN,
                1_000,
            )
        })
        .unwrap();
    let spent = tx.inputs[0].prev;
    let txid = n.submit_tx(tx).unwrap();
    assert_eq!(
        balances(&n),
        b(0, 450 * COIN, 50 * COIN, 500 * COIN),
        "pending"
    );
    // Restart: the pool is saved at shutdown and reloaded.
    drop(n);
    let n = start();
    assert!(n.with_state(|s| s.mempool.contains(&txid)));
    assert_eq!(
        balances(&n),
        b(0, 450 * COIN, 50 * COIN, 500 * COIN),
        "after a restart"
    );
    // Confirmed in block 101: out of the pool, its input no longer
    // reserved, its change spendable, coinbase 2 now mature too.
    n.mine_block(other()).unwrap();
    assert!(n.with_state(|s| !s.mempool.contains(&txid) && !s.mempool.spends(&spent)));
    let change = 40 * COIN - 1_000;
    assert_eq!(
        balances(&n),
        b(50 * COIN + change, 400 * COIN, 0, 450 * COIN + change),
        "confirmed"
    );
    // A heavier branch from tip 100 takes block 101 off: the node returns
    // the payment to its pool, which reserves its input again. Tip 102:
    // coinbases 1-3 mature for block 103, coinbase 1 reserved.
    let rival = |prev: Hash512, tag: u64| {
        n.with_state(|s| {
            let chain = &s.chain;
            let height = chain.height_of(&prev).unwrap() + 1;
            let cb = Transaction::coinbase(
                height,
                vec![TxOut {
                    value: chain.params().subsidy(height),
                    address: other(),
                }],
            );
            let mut blk = Block {
                header: BlockHeader {
                    version: 1,
                    prev,
                    merkle_root: merkle_root(&[cb.wtxid()]),
                    time: chain.block(&prev).unwrap().header.time + 1 + tag,
                    target: chain.expected_target(&prev),
                    nonce: 0,
                },
                txs: vec![cb],
            };
            miner::mine(&mut blk, &chain.params().pow, 1 << 20).unwrap();
            blk
        })
    };
    let r1 = rival(fork, 5);
    n.submit_block(r1.clone()).unwrap();
    let r2 = rival(r1.hash(), 5);
    n.submit_block(r2.clone()).unwrap();
    assert_eq!(n.tip(), (102, r2.hash()));
    assert!(n.with_state(|s| s.mempool.contains(&txid) && s.mempool.spends(&spent)));
    assert_eq!(
        balances(&n),
        b(100 * COIN, 350 * COIN, 50 * COIN, 500 * COIN),
        "after a reorg"
    );
    // getbalance's scalar: the confirmed total.
    assert_eq!(n.with_state(|s| a.balance(&s.chain)), 500 * COIN);
    drop(n);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Counting the signatures matches serializing them across the input
/// count's length-prefix change (252 to 253 inputs), for each length.
#[test]
fn counted_sizes_match_serialization() {
    for scheme in [SigScheme::SlhDsaShake128f, SigScheme::LmsShake192Hybrid] {
        for n in [1u32, 252, 253] {
            for len in [0usize, 252, 253, 901, scheme.signature_len()] {
                let tx = |sig: Vec<u8>| Transaction {
                    version: 1,
                    claim: None,
                    lock_time: 0,
                    inputs: (0..n)
                        .map(|index| TxIn {
                            prev: OutPoint {
                                txid: Hash512::ZERO,
                                index,
                            },
                            witness: Witness::Key {
                                public_key: PublicKey {
                                    scheme,
                                    bytes: vec![0; scheme.public_key_len()],
                                },
                                signature: sig.clone(),
                            },
                        })
                        .collect(),
                    outputs: vec![],
                };
                assert_eq!(
                    tx(vec![]).serialized_size_with(vec![len; n as usize]),
                    tx(vec![0; len]).serialized_size(),
                    "{scheme:?} {n} {len}"
                );
            }
        }
    }
}
