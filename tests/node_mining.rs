//! The local miner gives up, or starts over, during a search: it checks for
//! shutdown, a stop request and a new tip before every PoW evaluation.

use bqpcoin::chain::ChainError;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn node(tag: &str, params: Params) -> Arc<Node> {
    node_with(tag, params, |_| {})
}

fn node_with(tag: &str, params: Params, f: impl FnOnce(&mut NodeConfig)) -> Arc<Node> {
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    f(&mut c);
    Arc::new(Node::start(c).unwrap())
}

/// Regtest where every nonce wins: each search ends at its first
/// evaluation, so a test can act at a known point around it. The stop hook
/// is called before the template is built (1), before the evaluation (2),
/// and again once it has won (3).
fn every_nonce_wins() -> Params {
    let mut p = Params::regtest();
    p.pow_limit = u128::MAX;
    p.genesis_target = u128::MAX;
    p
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

/// A stop request that comes during the winning evaluation is honoured:
/// nothing is submitted.
#[test]
fn a_stop_during_the_winning_evaluation_submits_nothing() {
    let n = node("mine-win-stop", every_nonce_wins());
    let calls = AtomicUsize::new(0);
    let r = n.mine_block_until(to(), &|| calls.fetch_add(1, Ordering::SeqCst) + 1 >= 3);
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "asked again after the win");
    assert_eq!(n.tip().0, 0, "nothing submitted");
}

/// A competing block that arrives during the winning evaluation: the found
/// block is not submitted onto the old parent (it would be a side branch);
/// the miner starts over on the new tip and extends it.
#[test]
fn a_tip_moving_during_the_winning_evaluation_moves_the_miner() {
    let n = node("mine-win-tip", every_nonce_wins());
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let competing =
        n.with_state(|s| miner::build_template(&s.chain, &s.mempool, other, 1_764_892_900));
    let competing_hash = competing.hash();
    let calls = AtomicUsize::new(0);
    let pending = std::sync::Mutex::new(Some(competing));
    let h = n
        .mine_block_until(to(), &|| {
            if calls.fetch_add(1, Ordering::SeqCst) + 1 == 3
                && let Some(b) = pending.lock().unwrap().take()
            {
                n.submit_block(b).unwrap();
            }
            false
        })
        .unwrap();
    assert!(pending.lock().unwrap().is_none(), "arrived after the win");
    let found = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert_eq!(found.header.prev, competing_hash, "built on the new tip");
    assert_eq!(n.tip(), (2, h), "the returned block is the tip");
}

/// A refreshed template with the same header (same parent, transactions
/// and timestamp, held fixed here by a minimum timestamp ahead of wall
/// time) resumes at the next untried nonce: across many refreshes, the
/// nonces tried are exactly the evaluations run, none repeated.
#[test]
fn a_refreshed_template_resumes_its_nonce() {
    let mut params = Params::regtest();
    params.genesis_target = 1; // never found
    params.genesis_time = 4_000_000_000; // the template time stays fixed
    let n = node_with("mine-resume", params, |c| {
        c.template_refresh = Duration::from_millis(40)
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (m, s) = (n.clone(), stop.clone());
    let search = std::thread::spawn(move || m.mine_block_until(to(), &|| s.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(500)); // about 12 refreshes
    stop.store(true, Ordering::SeqCst);
    assert!(search.join().unwrap().is_err());
    let (evals, resume) = n.mining_progress(&to());
    let resume = resume.expect("stopped mid-search");
    assert!(evals > 0);
    assert_eq!(resume.time, 4_000_000_001);
    assert_eq!(
        resume.nonce, evals,
        "resumed at each refresh, never restarted"
    );
}

/// Two miners on one node, for different payouts, refreshing on the same
/// fixed timestamp: each resumes its own search, neither restarting the
/// other's at nonce 0.
#[test]
fn concurrent_miners_each_resume_their_own_search() {
    let mut params = Params::regtest();
    params.genesis_target = 1;
    params.genesis_time = 4_000_000_000;
    let n = node_with("mine-two", params, |c| {
        c.template_refresh = Duration::from_millis(20)
    });
    let stop = Arc::new(AtomicBool::new(false));
    let payouts: Vec<Address> = [b"pay-a", b"pay-b"]
        .iter()
        .map(|t| KeyPair::from_seed(SigScheme::SlhDsaShake128f, *t).address())
        .collect();
    let searches: Vec<_> = payouts
        .iter()
        .map(|&a| {
            let (m, s) = (n.clone(), stop.clone());
            std::thread::spawn(move || m.mine_block_until(a, &|| s.load(Ordering::SeqCst)))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500)); // ~25 refreshes each
    stop.store(true, Ordering::SeqCst);
    for s in searches {
        assert!(s.join().unwrap().is_err());
    }
    for a in &payouts {
        let (evals, resume) = n.mining_progress(a);
        let resume = resume.expect("stopped mid-search");
        assert!(evals > 0);
        assert_eq!(resume.nonce, evals, "{a}: its own search, never restarted");
    }
}

/// A zero refresh interval still tries a nonce per template, so mining
/// makes progress (it used to rebuild templates forever).
#[test]
fn a_zero_refresh_interval_still_mines() {
    let n = node_with("mine-zero", Params::regtest(), |c| {
        c.template_refresh = Duration::ZERO
    });
    let m = n.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(m.mine_block(to())).unwrap());
    let r = rx.recv_timeout(Duration::from_secs(30)).expect("mined");
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(n.tip().0, 1);
}

/// The miner's per-address diagnostics stay bounded however many payout
/// addresses it mines to: the least recently updated are dropped.
#[test]
fn mining_diagnostics_are_bounded() {
    use bqpcoin::net::node::MAX_MINER_PROGRESS;
    let n = node("mine-many", unminable());
    let addrs: Vec<Address> = (0..MAX_MINER_PROGRESS as u32 + 5)
        .map(|i| KeyPair::from_seed(SigScheme::SlhDsaShake128f, &i.to_le_bytes()).address())
        .collect();
    for a in &addrs {
        let calls = AtomicUsize::new(0);
        // Stop after a few evaluations.
        let _ = n.mine_block_until(*a, &|| calls.fetch_add(1, Ordering::SeqCst) >= 5);
        assert!(n.mining_progress_len() <= MAX_MINER_PROGRESS);
    }
    assert_eq!(n.mining_progress_len(), MAX_MINER_PROGRESS);
    let last = addrs.last().unwrap();
    assert!(n.mining_progress(last).0 > 0, "the newest is kept");
    assert_eq!(
        n.mining_progress(&addrs[0]),
        (0, None),
        "the oldest dropped"
    );
}
