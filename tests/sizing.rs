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

/// A hybrid wallet sizes every input at its fallback length, so the bound
/// holds whether or not one-time leaves are available; a refused payment
/// reserves no leaf (the next payment signs with leaf 0).
#[test]
fn a_refused_hybrid_payment_uses_no_one_time_leaf() {
    let dir = std::env::temp_dir().join(format!("bqpcoin-sizing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let w = Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &dir.join("state"))
        .unwrap();
    // Room for one hybrid input at its fallback length, not two.
    let one = 16_225 + 1_000;
    let chain = paying(small_blocks(one + TEMPLATE_RESERVE), w.primary_address(), 3);
    assert!(matches!(
        w.pay(&chain, other(), 80 * COIN, 1_000),
        Err(WalletError::TooLarge { inputs: 2, .. })
    ));
    let tx = w.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    let sig = &tx.inputs[0].witness.key().unwrap().1;
    assert_eq!(sig.len(), 901, "a one-time signature");
    assert_eq!(
        u32::from_be_bytes(sig[1..5].try_into().unwrap()),
        0,
        "leaf 0"
    );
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

/// The balance by what the next block can spend, with testnet's maturity
/// (100): A mines blocks 1-10, others mine after.
#[test]
fn balances_follow_maturity_pending_spends_restarts_and_reorgs() {
    let mut params = Params::regtest();
    params.coinbase_maturity = 100;
    let a = Wallet::from_seed([4; 64], SigScheme::SlhDsaShake128f);
    let dir = std::env::temp_dir().join(format!("bqpcoin-balances-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut chain = Chain::open(params.clone(), &dir.join("chain.redb")).unwrap();
    let mut at_90 = Hash512::ZERO;
    for h in 1..=99 {
        let to = if h <= 10 {
            a.primary_address()
        } else {
            other()
        };
        extend(&mut chain, vec![], to);
        if h == 90 {
            at_90 = chain.tip();
        }
    }
    let bqp = |b: Balances| [b.spendable, b.immature, b.reserved, b.confirmed].map(|v| v / COIN);
    let none = |_: &OutPoint| false;
    assert_eq!(chain.height(), 99);
    assert_eq!(bqp(a.balances(&chain, &none)), [0, 500, 0, 500], "tip 99");
    extend(&mut chain, vec![], other());
    assert_eq!(bqp(a.balances(&chain, &none)), [50, 450, 0, 500], "tip 100");
    // A pending payment reserves the one spendable coin.
    let mut pool = Mempool::new();
    let tx = a.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    pool.add(tx, &mut chain).unwrap();
    let pending = |op: &OutPoint| pool.spends(op);
    assert_eq!(
        bqp(a.balances(&chain, &pending)),
        [0, 450, 50, 500],
        "pending"
    );
    // Across a restart, with the pool saved and reloaded.
    let pool_file = dir.join("mempool.dat");
    pool.save(&pool_file, chain.chain_id()).unwrap();
    drop(chain);
    let mut chain = Chain::open(params, &dir.join("chain.redb")).unwrap();
    let mut pool = Mempool::new();
    assert_eq!(pool.load(&pool_file, &mut chain).unwrap().accepted, 1);
    let pending = |op: &OutPoint| pool.spends(op);
    assert_eq!(
        bqp(a.balances(&chain, &pending)),
        [0, 450, 50, 500],
        "after a restart"
    );
    // The payment removed from the pool.
    assert_eq!(bqp(a.balances(&chain, &none)), [50, 450, 0, 500], "removed");
    // A reorganisation replacing blocks 91-100 with eleven others: the tip
    // is 101, so coinbases 1 and 2 are mature for block 102.
    let mut prev = at_90;
    for _ in 0..11 {
        let b = block_on(&chain, prev, vec![], other(), 7);
        prev = b.hash();
        chain.submit_block(b, None).unwrap();
    }
    assert_eq!(chain.height(), 101);
    assert_eq!(
        bqp(a.balances(&chain, &none)),
        [100, 400, 0, 500],
        "after a reorg"
    );
    // getbalance's scalar is unchanged: the confirmed total.
    assert_eq!(a.balance(&chain), 500 * COIN);
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}
