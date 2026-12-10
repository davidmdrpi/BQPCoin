//! The local miner gives up, or starts over, during a search: it checks for
//! shutdown, a stop request and a new tip before every PoW evaluation.

use bqpcoin::chain::ChainError;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn node(tag: &str, params: Params) -> Arc<Node> {
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    Arc::new(Node::start(c).unwrap())
}

/// Regtest with a target no nonce will meet in a test's lifetime: every
/// search is still unfinished when it is interrupted.
fn unminable() -> Params {
    let mut p = Params::regtest();
    p.genesis_target = 1;
    p
}

fn to() -> Address {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"miner").address()
}

/// Shutdown during an unfinished search ends it promptly, with nothing
/// submitted.
#[test]
fn shutdown_ends_an_unfinished_search() {
    let n = node("mine-shutdown", unminable());
    let m = n.clone();
    let search = std::thread::spawn(move || m.mine_block(to()));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!search.is_finished(), "still searching");
    let t = Instant::now();
    n.shutdown().unwrap();
    let r = search.join().unwrap();
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert_eq!(n.tip().0, 0);
}

/// A caller's stop request (as `generatetoaddress` passes for an RPC stop)
/// ends an unfinished search too, and the node goes on.
#[test]
fn a_stop_request_ends_an_unfinished_search() {
    let n = node("mine-stop", unminable());
    let stop = Arc::new(AtomicBool::new(false));
    let (m, s) = (n.clone(), stop.clone());
    let search = std::thread::spawn(move || m.mine_block_until(to(), &|| s.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!search.is_finished(), "still searching");
    let t = Instant::now();
    stop.store(true, Ordering::SeqCst);
    let r = search.join().unwrap();
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // The node itself is still up.
    assert_eq!(n.tip().0, 0);
    assert!(n.mine_block_until(to(), &|| true).is_err());
}

/// A competing block arriving during a search moves the miner onto it: the
/// block it then finds extends the new tip, not the parent it started on.
#[test]
fn a_new_tip_during_a_search_moves_the_template() {
    let n = node("mine-tip", Params::regtest());
    let genesis = n.tip().1;
    // A competing block on the same parent, mined but not yet submitted.
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let mut competing =
        n.with_state(|s| miner::build_template(&s.chain, &s.mempool, other, 1_764_892_900));
    miner::mine(&mut competing, &Params::regtest().pow, u64::MAX).unwrap();
    let competing_hash = competing.hash();
    // The stop hook is called once before the template is built and then
    // before every evaluation: the competing block arrives at the first
    // evaluation of the search on genesis.
    let calls = AtomicUsize::new(0);
    let pending = std::sync::Mutex::new(Some(competing));
    let h = n
        .mine_block_until(to(), &|| {
            if calls.fetch_add(1, Ordering::SeqCst) == 1
                && let Some(b) = pending.lock().unwrap().take()
            {
                n.submit_block(b).unwrap();
            }
            false
        })
        .unwrap();
    assert!(pending.lock().unwrap().is_none(), "submitted mid-search");
    assert!(calls.load(Ordering::SeqCst) >= 3, "searched on after it");
    let found = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert_ne!(competing_hash, genesis);
    assert_eq!(found.header.prev, competing_hash, "built on the new tip");
    assert_eq!(n.tip(), (2, h));
}
