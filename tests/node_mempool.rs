//! A node's mempool across a restart: saved at shutdown, reloaded (each
//! transaction checked again) at start, and announced to peers that
//! connect, which fetch what they lack.

use bqpcoin::net::node::{MEMPOOL_FILE, Node, NodeConfig};
use bqpcoin::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-nm-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn node(tag: &str, data_dir: Option<&Path>) -> Node {
    node_with(tag, data_dir, |_| {})
}

fn node_with(tag: &str, data_dir: Option<&Path>, f: impl FnOnce(&mut NodeConfig)) -> Node {
    let params = Params::regtest();
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    c.data_dir = data_dir.map(Path::to_path_buf);
    f(&mut c);
    Node::start(c).unwrap()
}

#[test]
fn a_restarted_node_reloads_its_pool_and_announces_it() {
    let d = dir("restart");
    let w = Wallet::from_seed([3; 64], SigScheme::SlhDsaShake128f);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("nm-a", Some(&d));
    let b = node("nm-b", None);
    for _ in 0..4 {
        a.mine_block(w.primary_address()).unwrap();
    }
    // B syncs from A, then leaves.
    let peer = b
        .connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    let h = a.tip().0;
    assert!(b.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    b.disconnect(peer.id);
    assert!(b.wait_until(Duration::from_secs(10), |_| b.peers().is_empty()));
    // A payment B never hears of, then A restarts.
    let tx = a
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    assert!(!b.with_state(|s| s.mempool.contains(&txid)));
    assert_eq!(
        a.mempool_loaded(),
        None,
        "nothing saved before the first start"
    );
    drop(a);
    assert!(d.join(MEMPOOL_FILE).exists());
    let a = node("nm-a", Some(&d));
    let report = a.mempool_loaded().unwrap().unwrap();
    assert_eq!((report.accepted, report.rejected), (1, 0));
    assert!(a.with_state(|s| s.mempool.contains(&txid)));
    // B reconnects: A announces its pool, and B fetches the payment.
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    assert!(b.wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)));
    // A damaged file doesn't stop a start: it is reported and ignored.
    drop(a);
    let mut bytes = std::fs::read(d.join(MEMPOOL_FILE)).unwrap();
    bytes[30] ^= 1;
    std::fs::write(d.join(MEMPOOL_FILE), bytes).unwrap();
    let a = node("nm-a", Some(&d));
    assert!(a.mempool_loaded().unwrap().is_err());
    assert!(a.with_state(|s| s.mempool.is_empty()));
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// A peer that connects while still behind the funding block asks for the
/// announced payment before it can check it (a missing input), and asks
/// again once it has caught up: it gets the payment on the same
/// connection.
#[test]
fn a_peer_still_syncing_gets_the_announced_pool() {
    let d = dir("behind");
    let w = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128f);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("nb-a", Some(&d));
    for _ in 0..6 {
        a.mine_block(w.primary_address()).unwrap();
    }
    let tx = a
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    drop(a);
    let a = node("nb-a", Some(&d));
    assert!(a.with_state(|s| s.mempool.contains(&txid)));
    // A fresh node, at height 0, connects: the announcement arrives before
    // the funding block.
    let b = node("nb-b", None);
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    let h = a.tip().0;
    assert!(b.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    assert!(
        b.wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)),
        "the payment, asked for again after catching up"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// More is announced while syncing than the receiver remembers (here 2 of
/// 3, by configuration; 4,000 by default): once caught up, it fetches what
/// it remembered and asks the peer to announce its pool again (`GetPool`),
/// so it gets the rest on the same connection.
#[test]
fn a_peer_that_couldnt_remember_everything_asks_for_the_pool_again() {
    let ws: Vec<Wallet> = (0..3u8)
        .map(|i| Wallet::from_seed([40 + i; 64], SigScheme::SlhDsaShake128f))
        .collect();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("ng-a", None);
    for w in &ws {
        a.mine_block(w.primary_address()).unwrap();
    }
    for _ in 0..3 {
        a.mine_block(ws[0].primary_address()).unwrap();
    }
    let txids: Vec<_> = ws
        .iter()
        .map(|w| {
            let tx = a
                .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
                .unwrap();
            a.submit_tx(tx).unwrap()
        })
        .collect();
    let b = node_with("ng-b", None, |c| c.max_announced_while_syncing = 2);
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    let h = a.tip().0;
    assert!(b.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    assert!(
        b.wait_until(Duration::from_secs(30), |s| txids
            .iter()
            .all(|t| s.mempool.contains(t))),
        "all three payments, the third after GetPool"
    );
}

/// Shutdown stops admission before its one final save: everything
/// accepted is saved, and nothing is accepted after.
#[test]
fn shutdown_saves_everything_it_accepted_and_accepts_nothing_after() {
    let d = dir("shutdown");
    let w = Wallet::from_seed([6; 64], SigScheme::SlhDsaShake128f);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("ns-a", Some(&d));
    for _ in 0..5 {
        a.mine_block(w.primary_address()).unwrap();
    }
    let coins = a.with_state(|s| w.spendable(&s.chain));
    let pay = |i: usize| {
        a.with_state(|s| w.pay_excluding(&s.chain, &|op| *op != coins[i].0, payee, COIN, 1_000))
            .unwrap()
    };
    let (t1, t2) = (pay(0), pay(1));
    let id1 = a.submit_tx(t1).unwrap();
    a.shutdown().unwrap();
    assert_eq!(
        a.submit_tx(t2),
        Err(bqpcoin::mempool::MempoolError::ShuttingDown)
    );
    assert!(a.shutdown().is_ok(), "a second call does nothing");
    drop(a);
    let a = node("ns-a", Some(&d));
    let report = a.mempool_loaded().unwrap().unwrap();
    assert_eq!((report.accepted, report.rejected), (1, 0));
    assert!(a.with_state(|s| s.mempool.contains(&id1)));
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// The funding block several header pages away (A serves two headers per
/// page): the peer can't check the payment until then, and still gets it
/// (kept, and tried again at each new tip, with no count to run out).
#[test]
fn a_payment_funded_pages_away_still_arrives() {
    let d = dir("pages");
    let w = Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f);
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let small = |c: &mut NodeConfig| c.headers_batch = 2;
    let a = node_with("np-a", Some(&d), small);
    for _ in 0..7 {
        a.mine_block(other).unwrap();
    }
    for _ in 0..3 {
        a.mine_block(w.primary_address()).unwrap(); // heights 8-10
    }
    let tx = a
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    drop(a);
    let a = node_with("np-a", Some(&d), small);
    let b = node("np-b", None);
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    assert!(
        b.wait_until(Duration::from_secs(60), |s| s.mempool.contains(&txid)),
        "the payment, once its funding block arrived"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// The peer has the funding coinbase but is a block short of its
/// maturity: the payment, refused as immature, enters when the next block
/// does.
#[test]
fn a_payment_from_an_immature_coinbase_arrives_when_it_matures() {
    let d = dir("immature");
    let w = Wallet::from_seed([8; 64], SigScheme::SlhDsaShake128f);
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("ni-a", Some(&d));
    let b = node("ni-b", None);
    a.mine_block(w.primary_address()).unwrap(); // height 1: the coinbase
    let peer = b
        .connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    assert!(b.wait_until(Duration::from_secs(30), |s| s.chain.height() == 1));
    b.disconnect(peer.id);
    assert!(b.wait_until(Duration::from_secs(10), |_| b.peers().is_empty()));
    // A moves on a block; the coinbase is mature for A's next block, not
    // for B's.
    a.mine_block(other).unwrap();
    let tx = a
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    assert!(b.wait_until(Duration::from_secs(30), |s| s.chain.height() == 2));
    assert!(
        b.wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)),
        "the payment, once the coinbase matured"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// A receiver more than 200 blocks behind (past the deferred set's age
/// limit) still gets a reloaded payment funded at height 202+, on the
/// original connection: what a peer announces while we are still
/// downloading from it is asked for once we have caught up.
#[test]
fn a_receiver_far_behind_gets_the_payment_after_catching_up() {
    let d = dir("far");
    let w = Wallet::from_seed([9; 64], SigScheme::SlhDsaShake128f);
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let a = node("nf-a", Some(&d));
    // Blocks ten minutes apart (mined back to back, the difficulty would
    // climb at every retarget).
    let mine_timed = |to: Address| {
        let mut b = a.with_state(|s| {
            let t = 1_764_892_800 + 600 * (s.chain.height() as u64 + 1);
            bqpcoin::miner::build_template(&s.chain, &s.mempool, to, t)
        });
        bqpcoin::miner::mine(&mut b, &Params::regtest().pow, u64::MAX);
        a.submit_block(b).unwrap();
    };
    for _ in 0..201 {
        mine_timed(other);
    }
    for _ in 0..4 {
        mine_timed(w.primary_address()); // heights 202-205
    }
    let tx = a
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    drop(a);
    let a = node("nf-a", Some(&d));
    let b = node("nf-b", None);
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    assert!(b.wait_until(Duration::from_secs(120), |s| s.chain.height() == 205));
    assert!(
        b.wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)),
        "the payment, asked for once caught up"
    );
    assert_eq!(b.peers().len(), 1, "on the original connection");
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

/// A block on `prev` (in the node's chain) with only a coinbase.
fn empty_block_on(n: &Node, prev: Hash512, tag: u64) -> Block {
    n.with_state(|s| {
        let chain = &s.chain;
        let height = chain.height_of(&prev).unwrap() + 1;
        let reward = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"rival").address();
        let cb = Transaction::coinbase(
            height,
            vec![TxOut {
                value: chain.params().subsidy(height),
                address: reward,
            }],
        );
        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: bqpcoin::block::merkle_root(&[cb.wtxid()]),
                // After its parent (mined at the clock), never too old.
                time: chain.block(&prev).unwrap().header.time + 1 + tag,
                target: chain.expected_target(&prev),
                nonce: 0,
            },
            txs: vec![cb],
        };
        miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
        b
    })
}

/// A payment confirmed only on a branch that a reorganisation abandons
/// goes back into the pool (and is announced), so it is mined again on the
/// winning branch rather than lost.
#[test]
fn a_reorg_returns_the_losing_branchs_payments_to_the_pool() {
    let n = node("reorg-back", None);
    let w = Wallet::from_seed([11; 64], SigScheme::SlhDsaShake128f);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    for _ in 0..3 {
        n.mine_block(w.primary_address()).unwrap();
    }
    let fork = n.tip().1;
    let tx = n
        .with_state(|s| w.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let txid = n.submit_tx(tx).unwrap();
    n.mine_block(w.primary_address()).unwrap();
    assert!(n.with_state(|s| s.mempool.is_empty()), "confirmed");
    // A heavier branch without it, from the fork point.
    let r1 = empty_block_on(&n, fork, 1);
    n.submit_block(r1.clone()).unwrap();
    let r2 = empty_block_on(&n, r1.hash(), 1);
    n.submit_block(r2.clone()).unwrap();
    assert_eq!(n.tip().1, r2.hash(), "reorganised");
    assert!(
        n.with_state(|s| s.mempool.contains(&txid)),
        "back in the pool"
    );
    // Mined again on the winning branch.
    let h = n.mine_block(w.primary_address()).unwrap();
    let block = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert!(block.txs.iter().any(|t| t.txid() == txid));
}

/// A pending payment whose confirmed parent a reorganisation takes off
/// the chain: the parent goes back to the pool, the child waits (deferred,
/// not dropped), enters once the parent confirms again, and is mined.
#[test]
fn a_reorg_keeps_a_pending_child_until_its_parent_confirms_again() {
    let n = node("reorg-child", None);
    let w = Wallet::from_seed([12; 64], SigScheme::SlhDsaShake128f);
    let w2 = Wallet::from_seed([13; 64], SigScheme::SlhDsaShake128f);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    for _ in 0..3 {
        n.mine_block(w.primary_address()).unwrap();
    }
    let fork = n.tip().1;
    // The parent pays w2, and is confirmed.
    let parent = n
        .with_state(|s| w.pay(&s.chain, w2.primary_address(), 10 * COIN, 1_000))
        .unwrap();
    let parent_id = n.submit_tx(parent).unwrap();
    n.mine_block(w.primary_address()).unwrap();
    // The child spends the parent's output, and is still pending.
    let child = n
        .with_state(|s| w2.pay(&s.chain, payee, COIN, 1_000))
        .unwrap();
    let child_id = n.submit_tx(child).unwrap();
    // A heavier branch from before the parent.
    let r1 = empty_block_on(&n, fork, 2);
    n.submit_block(r1.clone()).unwrap();
    let r2 = empty_block_on(&n, r1.hash(), 2);
    n.submit_block(r2.clone()).unwrap();
    assert_eq!(n.tip().1, r2.hash(), "reorganised");
    assert!(
        n.with_state(|s| s.mempool.contains(&parent_id)),
        "parent back"
    );
    assert!(
        n.with_state(|s| !s.mempool.contains(&child_id) && s.deferred.contains(&child_id)),
        "child waiting, not dropped"
    );
    // The parent confirms again: the child enters, and is mined next.
    n.mine_block(w.primary_address()).unwrap();
    assert!(
        n.with_state(|s| s.mempool.contains(&child_id)),
        "child entered"
    );
    let h = n.mine_block(w.primary_address()).unwrap();
    let block = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert!(block.txs.iter().any(|t| t.txid() == child_id));
}
