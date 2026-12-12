//! The node's JSON-RPC interface: authentication, the wallet's lifecycle
//! (create, lock, unlock, restart), payments, and co-signing a policy spend
//! across three nodes.

use bqpcoin::descriptor::checksum;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::rpc::{self, RpcError, RpcServer, codes};
use bqpcoin::wallet_file::KdfParams;
use bqpcoin::*;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-rpc-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn node(tag: &str) -> Arc<Node> {
    node_on(tag, Params::regtest())
}

fn node_on(tag: &str, params: Params) -> Arc<Node> {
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

    fn addr(&self) -> SocketAddr {
        self.server.local_addr()
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let cookie = rpc::read_cookie(&self.dir).unwrap();
        rpc::call(self.addr(), &cookie, method, params)
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e:?}"))
    }

    fn code(&self, method: &str, params: Value) -> i64 {
        self.call(method, params).expect_err(method).code
    }
}

fn mine(node: &Node, to: &str, n: usize) {
    let to = Address::decode(to).unwrap();
    for _ in 0..n {
        node.mine_block(to).unwrap();
    }
}

#[test]
fn requests_need_the_cookie_and_errors_are_json_rpc() {
    let n = node("rpc-auth");
    let d = dir("auth");
    let r = Rpc::start(&n, &d);
    // No cookie, or a wrong one: HTTP 401.
    let e = rpc::call(r.addr(), "__cookie__:00", "getinfo", json!([])).unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (codes::TRANSPORT, "HTTP 401"));
    // The cookie file is owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(d.join(rpc::COOKIE_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }
    let info = r.ok("getinfo", json!([]));
    assert_eq!(info["network"], "bqpcoin-regtest");
    assert_eq!(info["height"], 0);
    assert_eq!(info["wallet"], Value::Null);
    assert!(r.ok("help", json!([])).as_array().unwrap().len() > 20);
    assert_eq!(r.code("nosuchmethod", json!([])), codes::METHOD_NOT_FOUND);
    assert_eq!(
        r.code("send", json!(["not an address", 1])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.code("getbalance", json!([])), codes::NO_WALLET);
    assert_eq!(
        r.code("sendrawtransaction", json!(["00"])),
        codes::INVALID_PARAMS
    );
    // An unauthenticated request is answered from its head alone: a huge
    // announced body is never read (the reply comes before any is sent),
    // and a header line that never ends is cut off at the header budget.
    {
        use std::io::{Read, Write};
        let raw = |req: &[u8]| {
            let mut s = std::net::TcpStream::connect(r.addr()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let _ = s.write_all(req);
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let big = raw(b"POST / HTTP/1.1\r\nContent-Length: 60000000\r\n\r\n");
        assert!(big.starts_with("HTTP/1.1 401"), "{big}");
        let endless = raw(&[b"POST / HTTP/1.1\r\nX: ".as_slice(), &[b'a'; 40_000]].concat());
        assert!(endless.starts_with("HTTP/1.1 400"), "{endless}");
    }
    // Only loopback.
    assert!(
        RpcServer::start(
            n.clone(),
            &d,
            "0.0.0.0:0".parse().unwrap(),
            KdfParams::INSECURE_FOR_TESTS
        )
        .is_err()
    );
    // The cookie goes with the server.
    let mut r = r;
    r.server.shutdown();
    assert!(!d.join(rpc::COOKIE_FILE).exists());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_wallet_locks_unlocks_relocks_and_survives_a_restart() {
    let n = node("rpc-wallet");
    let d = dir("wallet");
    let r = Rpc::start(&n, &d);
    let created = r.ok("createwallet", json!(["hunter2 hunter2"]));
    assert_eq!(created["scheme"], "128f");
    let seed = created["seed"].as_str().unwrap().to_string();
    let first = created["address"].as_str().unwrap().to_string();
    assert_eq!(r.code("createwallet", json!(["again"])), codes::WALLET);
    // Created locked: tracking works, signing and deriving don't.
    mine(&n, &first, 4);
    let info = r.ok("getwalletinfo", json!([]));
    assert_eq!(info["locked"], true);
    assert!(info["balance"].as_u64().unwrap() > 0);
    assert_eq!(r.code("getnewaddress", json!([])), codes::WALLET_LOCKED);
    assert_eq!(r.code("dumpseed", json!([])), codes::WALLET_LOCKED);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    assert_eq!(r.code("send", json!([payee, COIN])), codes::WALLET_LOCKED);
    // A wrong passphrase, then the right one, for a while.
    assert_eq!(
        r.code("walletpassphrase", json!(["nope", 60])),
        codes::WRONG_PASSPHRASE
    );
    r.ok("walletpassphrase", json!(["hunter2 hunter2", 60]));
    // A wrong passphrase doesn't renew an unlocked session either.
    assert_eq!(
        r.code("walletpassphrase", json!(["nope", 100_000])),
        codes::WRONG_PASSPHRASE
    );
    let left = r.ok("getwalletinfo", json!([]))["unlocked_for_secs"]
        .as_u64()
        .unwrap();
    assert!(left <= 60, "{left}");
    assert_eq!(r.ok("dumpseed", json!([])), json!(seed));
    let second = r
        .ok("getnewaddress", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    let txid = r.ok("send", json!([payee, COIN, 2_000]));
    // A second payment before the first confirms uses another coin
    // rather than conflicting with it.
    let txid2 = r.ok("send", json!([payee, COIN, 2_000]));
    for t in [&txid, &txid2] {
        assert!(n.with_state(|s| {
            s.mempool
                .contains(&Hash512::from_hex(t.as_str().unwrap()).unwrap())
        }));
    }
    // walletlock, then a short unlock that lapses by itself.
    r.ok("walletlock", json!([]));
    assert_eq!(r.code("getnewaddress", json!([])), codes::WALLET_LOCKED);
    r.ok("walletpassphrase", json!(["hunter2 hunter2", 1]));
    r.ok("getnewaddress", json!([]));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(r.ok("getwalletinfo", json!([]))["locked"], true);
    // A restart reloads the wallet locked, with its addresses.
    drop(r);
    let r = Rpc::start(&n, &d);
    let info = r.ok("getwalletinfo", json!([]));
    assert_eq!(
        (info["locked"].clone(), info["addresses"].clone()),
        (json!(true), json!(3))
    );
    let unspent = {
        r.ok("walletpassphrase", json!(["hunter2 hunter2", 60]));
        r.ok("listunspent", json!([]))
    };
    assert!(!unspent.as_array().unwrap().is_empty());
    // The seed restores the same wallet elsewhere.
    let d2 = dir("restore");
    let n2 = node("rpc-restore");
    let r2 = Rpc::start(&n2, &d2);
    let restored = r2.ok("restorewallet", json!([seed, "other pass"]));
    assert_eq!(restored["address"], json!(first));
    assert_eq!(restored["seed"], Value::Null);
    let _ = second;
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

/// Three nodes, each with a wallet, co-sign a 2-of-3 spend over the RPC:
/// keys and the descriptor exchanged as text, the partial as hex.
#[test]
fn three_wallets_co_sign_a_policy_spend() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-cosign-{i}"))).collect();
    for i in 1..3 {
        let a = nodes[0].local_addr().unwrap();
        nodes[i].connect(a, Some(nodes[0].node_id())).unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("cosign-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let mut keys = vec![];
    for r in &rpcs {
        r.ok("createwallet", json!(["pass"]));
        r.ok("walletpassphrase", json!(["pass", 600]));
        keys.push(
            r.ok("newpolicykey", json!([]))
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let body = format!("policy(and(keys(2,{})))", keys.join(","));
    let text = format!("{body}#{}", checksum(&body));
    let addrs: Vec<Value> = rpcs
        .iter()
        .map(|r| r.ok("importdescriptor", json!([text])))
        .collect();
    assert!(addrs.windows(2).all(|w| w[0] == w[1]));
    let policy_addr = addrs[0].as_str().unwrap().to_string();
    // Alice mines, funds the policy, and everyone sees it.
    let alice_addr = rpcs[0]
        .ok("getnewaddress", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    mine(&nodes[0], &alice_addr, 4);
    rpcs[0].ok("send", json!([policy_addr, 5 * COIN]));
    mine(&nodes[0], &alice_addr, 1);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let coins = rpcs[1].ok("listpolicycoins", json!([]));
    let coin = coins[0]["outpoint"].as_str().unwrap().to_string();
    assert_eq!(coins[0]["clauses"][0]["signatures_missing"], 1);
    assert_eq!(
        rpcs[1].ok("getwalletinfo", json!([]))["policy_balance"]["needs_others"],
        5 * COIN
    );
    // Alice starts and signs; Bob signs and broadcasts.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let ptx = rpcs[0].ok(
        "partialcreate",
        json!([[[coin, 0]], [[payee, 5 * COIN - 3_000]]]),
    );
    let signed = rpcs[0].ok("partialsign", json!([ptx]));
    assert_eq!(
        (signed["added"].clone(), signed["complete"].clone()),
        (json!(1), json!(false))
    );
    assert_eq!(
        rpcs[0].code("partialfinalize", json!([signed["hex"]])),
        codes::WALLET
    );
    let decoded = rpcs[1].ok("partialdecode", json!([signed["hex"]]));
    assert_eq!(decoded["fee"], 3_000);
    assert_eq!(decoded["inputs"][0]["signatures_missing"], 1);
    let both = rpcs[1].ok("partialsign", json!([signed["hex"]]));
    assert_eq!(both["complete"], true);
    // Carol signs her own copy in parallel; combining works too.
    let carol = rpcs[2].ok("partialsign", json!([signed["hex"]]));
    let combined = rpcs[0].ok("partialcombine", json!([[signed["hex"], carol["hex"]]]));
    assert_eq!(
        rpcs[0].ok("partialdecode", json!([combined]))["complete"],
        true
    );
    let done = rpcs[1].ok("partialfinalize", json!([both["hex"]]));
    let txid = Hash512::from_hex(done["txid"].as_str().unwrap()).unwrap();
    assert!(nodes[1].with_state(|s| s.mempool.contains(&txid)));
    assert!(nodes[0].wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)));
    mine(&nodes[0], &alice_addr, 1);
    assert!(
        rpcs[0]
            .ok("listpolicycoins", json!([]))
            .as_array()
            .unwrap()
            .is_empty()
    );
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The RPC client never sends credentials off loopback.
#[test]
fn the_client_talks_to_loopback_only() {
    for a in ["10.0.0.1:8332", "192.0.2.1:1", "[2001:db8::1]:1"] {
        let e = rpc::call(a.parse().unwrap(), "__cookie__:00", "getinfo", json!([])).unwrap_err();
        assert_eq!(e.code, codes::TRANSPORT);
        assert!(e.message.contains("loopback"), "{}", e.message);
    }
}

/// A new mainnet wallet defaults to SLH-DSA-SHAKE-256s, and the chain's
/// allowed schemes bound the choice.
#[test]
fn mainnet_wallets_default_to_256s() {
    let n = node_on("rpc-mainnet", Params::mainnet());
    let d = dir("mainnet");
    let r = Rpc::start(&n, &d);
    assert_eq!(
        r.code("createwallet", json!(["pass", "128f"])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.ok("createwallet", json!(["pass"]))["scheme"], "256s");
    let _ = std::fs::remove_dir_all(&d);
}

/// A restore finds funds on later addresses (within the gap of unused
/// ones), and spends them; `keys` reaches beyond the gap.
#[test]
fn a_restore_finds_later_addresses_and_spends_from_them() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-restore-{i}"))).collect();
    for i in 1..3 {
        let a = nodes[0].local_addr().unwrap();
        nodes[i].connect(a, Some(nodes[0].node_id())).unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("restore-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let addrs: Vec<String> = (0..30)
        .map(|_| {
            rpcs[0]
                .ok("getnewaddress", json!([]))
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    // Index 3 (within the gap) and index 30 (past it) receive coinbases.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], &addrs[2], 1);
    mine(&nodes[0], &addrs[29], 1);
    mine(&nodes[0], &payee, 2);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let subsidy = Params::regtest().subsidy(1);
    let full = rpcs[0].ok("getbalance", json!([])).as_u64().unwrap();
    assert_eq!(full, 2 * subsidy);
    // Restored by gap: index 3 is found, index 30 isn't.
    let restored = rpcs[1].ok("restorewallet", json!([seed, "other"]));
    assert_eq!(restored["keys"], 4 + 20);
    assert_eq!(
        rpcs[1].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    // Restored with keys 31: both.
    rpcs[2].ok("restorewallet", json!([seed, "other", null, 31]));
    assert_eq!(rpcs[2].ok("getbalance", json!([])).as_u64().unwrap(), full);
    // The restored wallet spends what it found.
    rpcs[1].ok("walletpassphrase", json!(["other", 60]));
    let txid = rpcs[1].ok("send", json!([payee, COIN]));
    let txid = Hash512::from_hex(txid.as_str().unwrap()).unwrap();
    assert!(nodes[1].with_state(|s| s.mempool.contains(&txid)));
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A wallet restored before its node has synced finds, after a rescan,
/// funds on addresses past the first gap of empty ones (index 22 here),
/// which only became visible with the new blocks.
#[test]
fn a_rescan_after_sync_finds_what_an_early_restore_missed() {
    let nodes: Vec<Arc<Node>> = (0..2).map(|i| node(&format!("rpc-rescan-{i}"))).collect();
    let dirs: Vec<PathBuf> = (0..2).map(|i| dir(&format!("rescan-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..2).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let addrs: Vec<String> = (0..22)
        .map(|_| {
            rpcs[0]
                .ok("getnewaddress", json!([]))
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], &addrs[2], 1); // index 3
    mine(&nodes[0], &addrs[21], 1); // index 22
    mine(&nodes[0], &payee, 2);
    let full = rpcs[0].ok("getbalance", json!([])).as_u64().unwrap();
    // Restored on a node that hasn't synced: keys 0-19, nothing found.
    let r = rpcs[1].ok("restorewallet", json!([seed, "other"]));
    assert_eq!(r["keys"], 20);
    assert_eq!(
        rpcs[1].code("restorewallet", json!([seed, "other"])),
        codes::WALLET
    );
    nodes[1]
        .connect(nodes[0].local_addr().unwrap(), Some(nodes[0].node_id()))
        .unwrap();
    let h = nodes[0].tip().0;
    assert!(nodes[1].wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    // Synced: index 3 shows (its key exists), index 22 doesn't.
    let subsidy = Params::regtest().subsidy(1);
    assert_eq!(
        rpcs[1].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    // A rescan derives new keys, so it needs the wallet unlocked; then it
    // continues the gap from index 3 to 22, and past it.
    assert_eq!(
        rpcs[1].code("rescanwallet", json!([])),
        codes::WALLET_LOCKED
    );
    rpcs[1].ok("walletpassphrase", json!(["other", 60]));
    let r = rpcs[1].ok("rescanwallet", json!([]));
    assert_eq!(r["keys"], 22 + 1 + 20);
    assert_eq!(r["balance"].as_u64().unwrap(), full);
    // Too many keys asked for is refused, not quietly capped.
    assert_eq!(
        rpcs[1].code("rescanwallet", json!([rpc::MAX_DISCOVER_KEYS + 1])),
        codes::INVALID_PARAMS
    );
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Creating a stateful wallet that fails (an empty passphrase, or a wallet
/// file that can't be written) leaves no signing state behind, so a retry
/// works; signing state that was there before is never touched.
#[test]
fn a_failed_stateful_creation_can_be_retried() {
    let n = node("rpc-hybrid");
    let d = dir("hybrid");
    let r = Rpc::start(&n, &d);
    let state = d.join(rpc::SIGNING_STATE_FILE);
    assert_eq!(
        r.code("createwallet", json!(["", "hybrid"])),
        codes::INVALID_PARAMS
    );
    assert!(!state.exists());
    // The wallet file can't be written: the state this call made goes too.
    std::fs::create_dir(d.join(rpc::WALLET_FILE)).unwrap();
    assert_eq!(
        r.code("createwallet", json!(["pass", "hybrid"])),
        codes::WALLET
    );
    assert!(!state.exists());
    std::fs::remove_dir(d.join(rpc::WALLET_FILE)).unwrap();
    // Somebody's existing state is refused, and left as it was.
    std::fs::write(&state, b"not ours").unwrap();
    let e = r
        .call("createwallet", json!(["pass", "hybrid"]))
        .unwrap_err();
    assert_eq!(e.code, codes::WALLET);
    assert!(e.message.contains("move it aside"), "{}", e.message);
    assert_eq!(std::fs::read(&state).unwrap(), b"not ours");
    std::fs::remove_file(&state).unwrap();
    // A stray lock file is somebody's state too.
    let lock = PathBuf::from(format!("{}.lock", state.display()));
    std::fs::write(&lock, b"").unwrap();
    let e = r
        .call("createwallet", json!(["pass", "hybrid"]))
        .unwrap_err();
    assert!(e.message.contains("move it aside"), "{}", e.message);
    std::fs::remove_file(&lock).unwrap();
    let created = r.ok("createwallet", json!(["pass", "hybrid"]));
    assert_eq!(created["one_time_signing"], true);
    assert!(state.exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Discovery's lookahead isn't issued: a wallet restored with nothing to
/// find hands out index 1 next (not 20), and keeps that cursor across a
/// reopen, so the first payment it receives is inside the gap every later
/// restore scans by default.
#[test]
fn a_restored_wallets_next_address_is_inside_the_next_restores_gap() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-cursor-{i}"))).collect();
    for i in 1..3 {
        nodes[i]
            .connect(nodes[0].local_addr().unwrap(), Some(nodes[0].node_id()))
            .unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("cursor-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    // The original wallet, for the addresses its seed derives.
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let index1 = rpcs[0].ok("getnewaddress", json!([]));
    let index2 = rpcs[0].ok("getnewaddress", json!([]));
    // Restored on another node, nothing funded: 20 keys looked at, and the
    // next address is index 1, then (after a reopen) index 2.
    assert_eq!(
        rpcs[1].ok("restorewallet", json!([seed, "pass"]))["keys"],
        20
    );
    // Locked, it issues nothing, not even keys it has already derived.
    for m in ["getnewaddress", "newpolicykey"] {
        for _ in 0..3 {
            assert_eq!(rpcs[1].code(m, json!([])), codes::WALLET_LOCKED, "{m}");
        }
    }
    rpcs[1].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[1].ok("getnewaddress", json!([])), index1);
    let mut rpcs = rpcs;
    drop(rpcs.remove(1));
    rpcs.insert(1, Rpc::start(&nodes[1], &dirs[1]));
    rpcs[1].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[1].ok("getnewaddress", json!([])), index2);
    // Index 1 receives the wallet's only payment.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], index1.as_str().unwrap(), 1);
    mine(&nodes[0], &payee, 2);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let subsidy = Params::regtest().subsidy(1);
    // A default restore elsewhere, and a default rescan, both find it.
    rpcs[2].ok("restorewallet", json!([seed, "pass"]));
    assert_eq!(
        rpcs[2].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    let r = rpcs[1].ok("rescanwallet", json!([]));
    assert_eq!(r["balance"].as_u64().unwrap(), subsidy);
    // And the cursor is past the funded key, never before it.
    rpcs[2].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[2].ok("getnewaddress", json!([])), index2);
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The node records where its RPC listens in the data directory, for as
/// long as it runs, so a client given only the directory finds it; and
/// `getblockcount` reports the tip height.
#[test]
fn the_rpc_address_is_recorded_in_the_data_directory() {
    let n = node("rpc-addr");
    let d = dir("rpc-addr");
    let rpc = Rpc::start(&n, &d);
    assert_eq!(rpc::read_rpc_addr(&d).unwrap(), rpc.addr());
    assert_eq!(rpc.ok("getblockcount", json!([])), json!(0));
    mine(
        &n,
        &KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
            .address()
            .encode(),
        2,
    );
    assert_eq!(rpc.ok("getblockcount", json!([])), json!(2));
    drop(rpc);
    assert!(rpc::read_rpc_addr(&d).is_err(), "removed at shutdown");
}

/// An RPC stop during an unfinished `generatetoaddress` search ends it
/// within one PoW evaluation, not only between blocks: the call returns
/// "shutting down" and the RPC drains promptly.
#[test]
fn rpc_shutdown_ends_an_unfinished_generatetoaddress() {
    let mut params = Params::regtest();
    params.genesis_target = 1; // no nonce meets it in a test's lifetime
    // A short template refresh, so the miner reports progress soon.
    let n = node_with("rpc-gen-stop", params, |c| {
        c.template_refresh = std::time::Duration::from_millis(20)
    });
    let d = dir("rpc-gen-stop");
    let mut rpc = Rpc::start(&n, &d);
    let (addr, cookie) = (rpc.addr(), rpc::read_cookie(&d).unwrap());
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
        .address()
        .encode();
    let payout = Address::decode(&to).unwrap();
    let call =
        std::thread::spawn(move || rpc::call(addr, &cookie, "generatetoaddress", json!([1, to])));
    // Wait until the handler is mining (it has run evaluations), not just
    // until the request was sent.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while n.mining_progress(&payout).0 == 0 {
        assert!(std::time::Instant::now() < deadline, "never started mining");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!call.is_finished(), "still searching");
    let t = std::time::Instant::now();
    rpc.server.shutdown();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        t.elapsed()
    );
    let r = call.join().unwrap();
    assert!(
        r.as_ref()
            .is_err_and(|e| e.message.contains("shutting down")),
        "{r:?}"
    );
    assert_eq!(n.tip().0, 0);
}

/// The UTXO digest is a separate, explicit diagnostic (it hashes the whole
/// set), returned with the tip it belongs to; getinfo doesn't compute it.
#[test]
fn the_utxo_digest_comes_with_its_tip_and_not_from_getinfo() {
    let n = node("txoutset");
    let d = dir("txoutset");
    let rpc = Rpc::start(&n, &d);
    mine(
        &n,
        &KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
            .address()
            .encode(),
        2,
    );
    let info = rpc.ok("getinfo", json!([]));
    assert!(info.get("utxo_digest").is_none());
    let set = rpc.ok("gettxoutsetinfo", json!([]));
    let (height, tip) = n.tip();
    assert_eq!(set["height"], json!(height));
    assert_eq!(set["tip"], json!(tip.to_hex()));
    let (digest, count) = n.with_state(|s| (s.chain.utxo_digest(), s.chain.utxo_count()));
    assert_eq!(set["utxo_digest"], json!(digest.to_hex()));
    assert_eq!(set["utxos"], json!(count));
}

/// getbalance stays the confirmed scalar; getwalletinfo adds the breakdown,
/// and listunspent marks the coins a pending payment already spends.
#[test]
fn balances_and_reserved_coins_over_rpc() {
    let n = node("rpc-balances");
    let d = dir("balances");
    let r = Rpc::start(&n, &d);
    let created = r.ok("createwallet", json!(["pass phrase"]));
    let addr = created["address"].as_str().unwrap().to_string();
    // Two coinbases to the wallet at heights 1 and 2; at tip 2 only the
    // first is mature for block 3 (regtest maturity: 2).
    mine(&n, &addr, 2);
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"o")
        .address()
        .encode();
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["confirmed"], json!(100 * COIN));
    assert_eq!(b["spendable"], json!(50 * COIN), "only the first is mature");
    assert_eq!(b["immature"], json!(50 * COIN));
    assert_eq!(b["reserved"], json!(0));
    r.ok("walletpassphrase", json!(["pass phrase", 60]));
    r.ok("send", json!([other, COIN, 2_000]));
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["spendable"], json!(0));
    assert_eq!(b["reserved"], json!(50 * COIN));
    assert_eq!(
        r.ok("getbalance", json!([])),
        json!(100 * COIN),
        "the scalar is unchanged"
    );
    let coins = r.ok("listunspent", json!([]));
    assert_eq!(coins.as_array().unwrap().len(), 1);
    assert_eq!(coins[0]["reserved"], json!(true));
    // The unreserved coins add up to the spendable balance.
    let unreserved = |coins: &Value| -> u64 {
        coins
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["reserved"] == json!(false))
            .map(|c| c["value"].as_u64().unwrap())
            .sum()
    };
    assert_eq!(unreserved(&coins), b["spendable"].as_u64().unwrap());
    // After a block confirms the payment, nothing is reserved, and the sum
    // still matches.
    mine(&n, &other, 1);
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["reserved"], json!(0));
    assert_eq!(
        unreserved(&r.ok("listunspent", json!([]))),
        b["spendable"].as_u64().unwrap()
    );
}

/// `setmining` pauses and resumes the node's own miner, and resumed for N
/// blocks it pauses itself after the Nth; `getinfo` reports the pause, the
/// budget and the tip's and next block's targets. A node without a miner
/// refuses `setmining`.
#[test]
fn setmining_pauses_resumes_and_counts_blocks() {
    let n = node("rpc-setmining");
    let d = dir("setmining");
    let r = Rpc::start(&n, &d);
    let i = r.ok("getinfo", json!([]));
    assert_eq!(i["mining_paused"], json!(false));
    assert_eq!(i["mining_blocks_left"], Value::Null);
    let t = i["target"].as_str().unwrap();
    assert_eq!(t.len(), 32);
    assert_eq!(
        u128::from_str_radix(t, 16).unwrap(),
        Params::regtest().genesis_target
    );
    assert_eq!(i["next_target"], i["target"]);
    assert_eq!(r.code("setmining", json!([true])), codes::MISC, "no miner");
    let pay = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"miner").address();
    n.start_miner(pay, Duration::ZERO, true);
    assert_eq!(r.ok("getinfo", json!([]))["mining_paused"], json!(true));
    // Resumed for two blocks: exactly two, then paused.
    let s = r.ok("setmining", json!([true, 2]));
    assert_eq!(s["blocks_left"], json!(2));
    let t = std::time::Instant::now();
    while !n.mining_paused() && t.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(n.mining_paused());
    assert_eq!(n.tip().0, 2);
    assert_eq!(r.ok("getinfo", json!([]))["mining_blocks_left"], json!(0));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n.tip().0, 2, "paused after its budget");
    // Resumed without a count, then paused: the height stays put.
    r.ok("setmining", json!([true]));
    assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() >= 4));
    let s = r.ok("setmining", json!([false]));
    assert_eq!(s["mining_paused"], json!(true));
    let h = n.tip().0;
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n.tip().0, h, "nothing after the pause returned");
    // A budget of zero pauses at once; a count only goes with enabling.
    r.ok("setmining", json!([true, 0]));
    assert!(n.mining_paused());
    assert_eq!(
        r.code("setmining", json!([false, 3])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.code("setmining", json!(["yes"])), codes::INVALID_PARAMS);
}
