//! The wallet signs without holding the node's chain lock.
//!
//! `send`, `sweeppolicy` and `partialsign` hold the chain only to draft
//! (select coins, check inputs, copy what signing needs), then sign, which
//! is slow with hash-based keys, with the chain free, so blocks and mining
//! go on meanwhile. Mempool admission revalidates the result. A test hook
//! (`RpcServer::set_signing_hook`) pauses each method inside the wallet's
//! signer, right before its first signature (after any one-time leaf is
//! reserved).

use bqpcoin::hash::from_hex;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::rpc::{self, RpcError, RpcServer, codes};
use bqpcoin::wallet_file::KdfParams;
use bqpcoin::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-sl-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn node(tag: &str) -> Arc<Node> {
    let params = Params::regtest();
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    Arc::new(Node::start(c).unwrap())
}

struct Rpc {
    server: RpcServer,
    dir: PathBuf,
}

impl Rpc {
    fn start(node: &Arc<Node>, dir: &Path) -> Rpc {
        let server = RpcServer::start(
            node.clone(),
            dir,
            "127.0.0.1:0".parse().unwrap(),
            KdfParams::INSECURE_FOR_TESTS,
        )
        .unwrap();
        Rpc {
            server,
            dir: dir.to_path_buf(),
        }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let cookie = rpc::read_cookie(&self.dir).unwrap();
        rpc::call(self.server.local_addr(), &cookie, method, params)
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e:?}"))
    }
}

fn other(tag: &[u8]) -> Address {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag).address()
}

/// A wallet with exactly one mature coin: block 1 pays it, blocks 2 and 3
/// pay someone else (regtest maturity 2: at tip 3, only block 1's coinbase
/// is spendable in block 4).
fn funded(tag: &str) -> (Arc<Node>, Rpc, Address) {
    funded_with(tag, None).0
}

/// [`funded`] with a scheme (`None`: the default), and the data directory.
fn funded_with(tag: &str, scheme: Option<&str>) -> ((Arc<Node>, Rpc, Address), PathBuf) {
    let n = node(tag);
    let d = dir(tag);
    let r = Rpc::start(&n, &d);
    let args = match scheme {
        Some(s) => json!(["pass", s]),
        None => json!(["pass"]),
    };
    let a = r.ok("createwallet", args)["address"]
        .as_str()
        .unwrap()
        .to_string();
    r.ok("walletpassphrase", json!(["pass", 600]));
    let a = Address::decode(&a).unwrap();
    n.mine_block(a).unwrap();
    n.mine_block(other(b"miner")).unwrap();
    n.mine_block(other(b"miner")).unwrap();
    ((n, r, a), d)
}

/// A hook that reports each pause on the returned receiver, then waits for
/// a message on the returned sender before signing goes on.
fn pausing(r: &Rpc) -> (Receiver<()>, Sender<()>) {
    let (paused_tx, paused_rx) = channel();
    let (release_tx, release_rx) = channel::<()>();
    let paused_tx = Mutex::new(paused_tx);
    let release_rx = Mutex::new(release_rx);
    r.server.set_signing_hook(Some(Arc::new(move || {
        paused_tx.lock().unwrap().send(()).unwrap();
        let _ = release_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(60));
    })));
    (paused_rx, release_tx)
}

/// The chain lock, taken from another thread: `Some(wait)` if it came
/// within `limit`.
fn lock_wait(n: &Arc<Node>, limit: Duration) -> Option<Duration> {
    let (tx, rx) = channel();
    let n = n.clone();
    std::thread::spawn(move || {
        let t = Instant::now();
        n.with_state(|_| ());
        let _ = tx.send(t.elapsed());
    });
    rx.recv_timeout(limit).ok()
}

/// While `send` is paused between drafting and signing, the chain lock is
/// free and a block is mined; the payment then signs and is admitted (its
/// input is still unspent).
#[test]
fn send_signs_with_the_chain_free() {
    let (n, r, _) = funded("send-free");
    let (paused, release) = pausing(&r);
    let r = Arc::new(r);
    let rr = r.clone();
    let to = other(b"payee").to_string();
    let send = std::thread::spawn(move || rr.call("send", json!([to, COIN, 2_000])));
    paused.recv_timeout(Duration::from_secs(30)).unwrap();
    let waited = lock_wait(&n, Duration::from_secs(5));
    let mined = waited.map(|_| n.mine_block(other(b"miner")).unwrap());
    release.send(()).unwrap();
    let txid = send.join().unwrap().unwrap();
    assert!(waited.is_some(), "the chain lock was held while signing");
    assert!(mined.is_some());
    assert_eq!(n.tip().0, 4, "a block was mined during signing");
    let pool = r.ok("getrawmempool", json!([]));
    assert!(pool.as_array().unwrap().contains(&txid), "admitted");
}

/// While `send` is paused, the coin it selected is spent by another
/// transaction (the same wallet, restored from its seed elsewhere) and
/// confirmed. The signed payment is then refused on submission: admission
/// checks it against the chain as it is now, not as drafted.
#[test]
fn a_payment_whose_input_was_spent_while_signing_is_refused() {
    let (n, r, _) = funded("send-spent");
    let seed: [u8; 64] = from_hex(r.ok("dumpseed", json!([])).as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let scheme = SigScheme::SlhDsaShake128f;
    let twin = Wallet::from_seed(seed, scheme);
    let (paused, release) = pausing(&r);
    let r = Arc::new(r);
    let rr = r.clone();
    let to = other(b"payee").to_string();
    let send = std::thread::spawn(move || rr.call("send", json!([to, COIN, 2_000])));
    paused.recv_timeout(Duration::from_secs(30)).unwrap();
    let conflict = n
        .with_state(|s| twin.pay(&s.chain, other(b"elsewhere"), 2 * COIN, 2_000))
        .unwrap();
    n.submit_tx(conflict.clone()).unwrap();
    n.mine_block(other(b"miner")).unwrap();
    assert!(n.with_state(|s| s.chain.utxo(&conflict.inputs[0].prev).is_none()));
    release.send(()).unwrap();
    let e = send.join().unwrap().expect_err("refused");
    assert_eq!(e.code, codes::REJECTED, "{e:?}");
    assert!(
        r.ok("getrawmempool", json!([]))
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// A hybrid wallet with signing state: `send` reserves one-time leaf 0
/// and pauses right before signing with it; meanwhile the coin is spent
/// elsewhere and confirmed. The payment is refused on submission, and
/// leaf 0 stays consumed: the next payment signs with leaf 1.
#[test]
fn a_hybrid_payment_refused_after_signing_keeps_its_leaf_consumed() {
    let ((n, r, _), d) = funded_with("hybrid-spent", Some("hybrid"));
    let seed: [u8; 64] = from_hex(r.ok("dumpseed", json!([])).as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    // The same keys without signing state: it signs with the fallback.
    let twin = Wallet::from_seed(seed, SigScheme::LmsShake192Hybrid);
    let key = twin.primary_key_id();
    let state =
        bqpcoin::signing_state::SigningState::open(&d.join(rpc::SIGNING_STATE_FILE)).unwrap();
    assert_eq!(state.next_leaf(&key).unwrap(), 0);
    let (paused, release) = pausing(&r);
    let r = Arc::new(r);
    let rr = r.clone();
    let to = other(b"payee").to_string();
    let send = std::thread::spawn(move || rr.call("send", json!([to, COIN, 2_000])));
    paused.recv_timeout(Duration::from_secs(60)).unwrap();
    assert_eq!(state.next_leaf(&key).unwrap(), 1, "leaf 0 reserved first");
    assert!(
        lock_wait(&n, Duration::from_secs(5)).is_some(),
        "chain free"
    );
    let conflict = n
        .with_state(|s| twin.pay(&s.chain, other(b"elsewhere"), 2 * COIN, 2_000))
        .unwrap();
    n.submit_tx(conflict).unwrap();
    n.mine_block(other(b"miner")).unwrap();
    release.send(()).unwrap();
    let e = send.join().unwrap().expect_err("refused");
    assert_eq!(e.code, codes::REJECTED, "{e:?}");
    assert_eq!(state.next_leaf(&key).unwrap(), 1, "leaf 0 stays consumed");
    // The change from the confirmed conflict went to the twin's own
    // address, the same wallet's: the next payment signs with leaf 1.
    for _ in 0..2 {
        n.mine_block(other(b"miner")).unwrap();
    }
    r.server.set_signing_hook(None);
    let txid = r.ok("send", json!([other(b"payee").to_string(), COIN, 2_000]));
    let tx = n
        .with_state(|s| {
            s.mempool
                .get(&Hash512::from_hex(txid.as_str().unwrap()).unwrap())
                .cloned()
        })
        .expect("in the pool");
    let sig = tx.inputs[0].witness.key().unwrap().1;
    assert_eq!(
        sig.len(),
        SigScheme::LmsShake192Hybrid
            .one_time_signature_len()
            .unwrap()
    );
    assert_eq!(state.next_leaf(&key).unwrap(), 2, "it used leaf 1");
}

/// The signing state is read before the chain lock: while another holder
/// keeps the state's file lock, a hybrid wallet's `send` waits for it with
/// the chain free, and goes ahead once the lock is released.
#[test]
fn a_busy_signing_state_never_holds_up_the_chain() {
    let ((n, r, _), d) = funded_with("state-busy", Some("hybrid"));
    let mut lock_file = d.join(rpc::SIGNING_STATE_FILE).into_os_string();
    lock_file.push(".lock");
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_file)
        .unwrap();
    held.lock().unwrap();
    let r = Arc::new(r);
    let rr = r.clone();
    let to = other(b"payee").to_string();
    let send = std::thread::spawn(move || rr.call("send", json!([to, COIN, 2_000])));
    std::thread::sleep(Duration::from_millis(500));
    let waited = lock_wait(&n, Duration::from_secs(5));
    let still_waiting = !send.is_finished();
    held.unlock().unwrap();
    let txid = send.join().unwrap().unwrap();
    assert!(still_waiting, "send waited for the signing state");
    assert!(
        waited.is_some(),
        "the chain was held while the state was busy"
    );
    assert!(
        r.ok("getrawmempool", json!([]))
            .as_array()
            .unwrap()
            .contains(&txid)
    );
}

/// `sweeppolicy` and `partialsign` also sign with the chain free.
#[test]
fn policy_spends_sign_with_the_chain_free() {
    let (n, r, a) = funded("policy-free");
    let key = r
        .ok("newpolicykey", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    let body = format!("policy(and(keys(1,{key})))");
    let text = format!("{body}#{}", bqpcoin::descriptor::checksum(&body));
    let policy = r.ok("importdescriptor", json!([text]));
    r.ok("send", json!([policy, 5 * COIN, 2_000]));
    n.mine_block(a).unwrap();
    n.mine_block(a).unwrap();
    let coins = r.ok("listpolicycoins", json!([]));
    let coin = coins[0]["outpoint"].as_str().unwrap().to_string();
    let (paused, release) = pausing(&r);
    let r = Arc::new(r);
    // partialsign
    let ptx = r.ok(
        "partialcreate",
        json!([
            [[coin.clone(), 0]],
            [[other(b"payee").to_string(), 5 * COIN - 3_000]]
        ]),
    );
    let rr = r.clone();
    let sign = std::thread::spawn(move || rr.call("partialsign", json!([ptx])));
    paused.recv_timeout(Duration::from_secs(30)).unwrap();
    let waited = lock_wait(&n, Duration::from_secs(5));
    release.send(()).unwrap();
    let signed = sign.join().unwrap().unwrap();
    assert!(waited.is_some(), "partialsign held the chain lock");
    assert_eq!(signed["complete"], json!(true));
    // sweeppolicy
    let rr = r.clone();
    let to = other(b"swept").to_string();
    let sweep = std::thread::spawn(move || rr.call("sweeppolicy", json!([coin, to, 3_000])));
    paused.recv_timeout(Duration::from_secs(30)).unwrap();
    let waited = lock_wait(&n, Duration::from_secs(5));
    release.send(()).unwrap();
    let txid = sweep.join().unwrap().unwrap();
    assert!(waited.is_some(), "sweeppolicy held the chain lock");
    assert!(
        r.ok("getrawmempool", json!([]))
            .as_array()
            .unwrap()
            .contains(&txid)
    );
}

/// The longest wait for the chain lock while `send` signs a payment from
/// one input and from many. Prints the figures; run with
/// `cargo test --release --test signing_lock -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: prints the lock waits"]
fn tip_latency_while_signing() {
    for inputs in [1usize, 40] {
        let tag = format!("latency-{inputs}");
        let n = node(&tag);
        let r = Rpc::start(&n, &dir(&tag));
        let a = r.ok("createwallet", json!(["pass"]))["address"]
            .as_str()
            .unwrap()
            .to_string();
        r.ok("walletpassphrase", json!(["pass", 600]));
        let a = Address::decode(&a).unwrap();
        for _ in 0..inputs {
            n.mine_block(a).unwrap();
        }
        n.mine_block(other(b"miner")).unwrap();
        n.mine_block(other(b"miner")).unwrap();
        let amount = inputs as u64 * 50 * COIN - 10 * COIN;
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = {
            let (n, done) = (n.clone(), done.clone());
            std::thread::spawn(move || {
                let mut worst = Duration::ZERO;
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let t = Instant::now();
                    n.with_state(|_| ());
                    worst = worst.max(t.elapsed());
                    std::thread::sleep(Duration::from_millis(1));
                }
                worst
            })
        };
        let t = Instant::now();
        let fee = 200_000;
        r.ok("send", json!([other(b"payee").to_string(), amount, fee]));
        let took = t.elapsed();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let worst = probe.join().unwrap();
        println!("{inputs} input(s): send took {took:?}, longest chain-lock wait {worst:?}");
    }
}
