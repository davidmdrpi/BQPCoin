//! The node process's lifecycle: a clean stop (the `stop` RPC, or SIGTERM)
//! saves the mempool, which the next start reloads; and a node whose
//! standard output is closed keeps running.

use bqpcoin::rpc;
use bqpcoin::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_bqpcoin");

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-life-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Start a node on `dir`; its process and RPC address.
fn spawn(dir: &Path) -> (Child, String) {
    spawn_with(dir, &[])
}

/// [`spawn`] with extra node arguments.
fn spawn_with(dir: &Path, extra: &[&str]) -> (Child, String) {
    let mut child = Command::new(BIN)
        .args([
            "node",
            "--listen",
            "127.0.0.1:0",
            "--rpc",
            "127.0.0.1:0",
            "--max-outbound",
            "0",
        ])
        .args(extra)
        .arg("--datadir")
        .arg(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let rpc = lines
        .by_ref()
        .map(|l| l.unwrap())
        .find_map(|l| l.strip_prefix("rpc").map(|a| a.trim().to_string()))
        .expect("the node printed its RPC address");
    std::thread::spawn(move || for _ in lines {});
    (child, rpc)
}

fn call(dir: &Path, addr: &str, method: &str, params: Value) -> Value {
    let cookie = rpc::read_cookie(dir).unwrap();
    rpc::call(addr.parse().unwrap(), &cookie, method, params)
        .unwrap_or_else(|e| panic!("{method}: {e:?}"))
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s;
        }
        assert!(Instant::now() < deadline, "the node didn't stop");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn pool(dir: &Path, addr: &str) -> Vec<Value> {
    call(dir, addr, "getrawmempool", json!([]))
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn a_clean_stop_saves_the_pool_for_the_next_start() {
    let d = dir("stop");
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let (mut child, addr) = spawn(&d);
    call(&d, &addr, "createwallet", json!(["pass"]));
    call(&d, &addr, "walletpassphrase", json!(["pass", 600]));
    let me = call(&d, &addr, "getnewaddress", json!([]));
    call(&d, &addr, "generatetoaddress", json!([4, me]));
    let tx1 = call(&d, &addr, "send", json!([payee, COIN]));
    // Stopped by the `stop` RPC: the pool is saved, and reloaded.
    assert_eq!(call(&d, &addr, "stop", json!([])), json!("stopping"));
    assert!(wait_exit(&mut child).success());
    assert!(d.join("mempool.dat").exists());
    let (mut child, addr) = spawn(&d);
    assert_eq!(pool(&d, &addr), vec![tx1.clone()]);
    // Stopped by SIGTERM: the same.
    call(&d, &addr, "walletpassphrase", json!(["pass", 600]));
    let tx2 = call(&d, &addr, "send", json!([payee, COIN]));
    let term = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    assert!(wait_exit(&mut child).success());
    let (mut child, addr) = spawn(&d);
    let mut got = pool(&d, &addr);
    got.sort_by_key(|v| v.as_str().unwrap().to_string());
    let mut want = vec![tx1, tx2];
    want.sort_by_key(|v| v.as_str().unwrap().to_string());
    assert_eq!(got, want);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

/// A node run in the background with its output going nowhere (a closed
/// pipe) keeps running: writes to a closed stdout or stderr are ignored,
/// not a panic.
#[test]
fn a_node_whose_output_is_closed_keeps_running() {
    let d = dir("pipe");
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    let mut child = Command::new(BIN)
        .args([
            "node",
            "--listen",
            "127.0.0.1:0",
            "--rpc",
            &addr,
            "--max-outbound",
            "0",
        ])
        .arg("--datadir")
        .arg(&d)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Both pipes closed before the node writes a line.
    drop(child.stdout.take());
    drop(child.stderr.take());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !d.join(rpc::COOKIE_FILE).exists() {
        assert!(Instant::now() < deadline, "the node never served its RPC");
        assert!(child.try_wait().unwrap().is_none(), "the node exited");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Past its startup lines, it still answers.
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "the node exited");
    assert_eq!(call(&d, &addr, "getinfo", json!([]))["height"], 0);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

/// `stop` with an idle RPC connection open: the connection is closed
/// rather than waited out (its read would otherwise block for a minute),
/// and the node exits promptly, its pool saved.
#[test]
fn stop_closes_idle_rpc_connections() {
    use std::io::Write;
    let d = dir("idle");
    let (mut child, addr) = spawn(&d);
    call(&d, &addr, "createwallet", json!(["pass"]));
    call(&d, &addr, "walletpassphrase", json!(["pass", 600]));
    let me = call(&d, &addr, "getnewaddress", json!([]));
    call(&d, &addr, "generatetoaddress", json!([4, me]));
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let tx = call(&d, &addr, "send", json!([payee, COIN]));
    // A connection that started a request and went quiet.
    let mut idle = std::net::TcpStream::connect(&addr).unwrap();
    idle.write_all(b"POST / HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let asked = Instant::now();
    call(&d, &addr, "stop", json!([]));
    assert!(wait_exit(&mut child).success());
    assert!(
        asked.elapsed() < Duration::from_secs(8),
        "{:?}",
        asked.elapsed()
    );
    drop(idle);
    let (mut child, addr) = spawn(&d);
    assert_eq!(pool(&d, &addr), vec![tx]);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

/// A verbose restart (which logs reloading the saved mempool before the
/// RPC is up) with its output closed keeps running too.
#[test]
fn a_verbose_restart_with_output_closed_keeps_running() {
    let d = dir("verbose");
    let (mut child, addr) = spawn(&d);
    call(&d, &addr, "stop", json!([]));
    assert!(wait_exit(&mut child).success());
    assert!(d.join("mempool.dat").exists());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    let mut child = Command::new(BIN)
        .args([
            "node",
            "--verbose",
            "--listen",
            "127.0.0.1:0",
            "--rpc",
            &addr,
            "--max-outbound",
            "0",
        ])
        .arg("--datadir")
        .arg(&d)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    drop(child.stderr.take());
    let deadline = Instant::now() + Duration::from_secs(60);
    while !d.join(rpc::COOKIE_FILE).exists() {
        assert!(Instant::now() < deadline, "the node never served its RPC");
        assert!(child.try_wait().unwrap().is_none(), "the node exited");
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "the node exited");
    assert_eq!(call(&d, &addr, "getinfo", json!([]))["height"], 0);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

/// `stop` while a long `generatetoaddress` is running: the mining stops
/// between blocks, no block is taken once shutdown begins, and the node
/// exits promptly and cleanly; it starts again on a consistent chain short
/// of the request (the RPC's cap is 1,000 blocks).
#[test]
fn stop_cancels_mining_in_progress() {
    let d = dir("mining");
    let (mut child, addr) = spawn(&d);
    let me = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"miner")
        .address()
        .to_string();
    let (d2, a2) = (d.clone(), addr.clone());
    let miner = std::thread::spawn(move || {
        let cookie = rpc::read_cookie(&d2).unwrap();
        rpc::call(
            a2.parse().unwrap(),
            &cookie,
            "generatetoaddress",
            json!([1_000, me]),
        )
    });
    // Mining under way: some blocks, far from all.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let h = call(&d, &addr, "getinfo", json!([]))["height"]
            .as_u64()
            .unwrap();
        if h >= 5 {
            break;
        }
        assert!(Instant::now() < deadline, "no mining progress");
        std::thread::sleep(Duration::from_millis(20));
    }
    let asked = Instant::now();
    call(&d, &addr, "stop", json!([]));
    assert!(wait_exit(&mut child).success());
    assert!(
        asked.elapsed() < Duration::from_secs(8),
        "{:?}",
        asked.elapsed()
    );
    assert!(
        miner.join().unwrap().is_err(),
        "the mining call was cut short"
    );
    let (mut child, addr) = spawn(&d);
    let h = call(&d, &addr, "getinfo", json!([]))["height"]
        .as_u64()
        .unwrap();
    assert!((5..1_000).contains(&h), "stopped part way: {h}");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}

/// Which seeds a node uses is predictable and reported: the network's
/// defaults (none on regtest) unless `--seed` replaces them or
/// `--no-default-seeds` turns them off.
#[test]
fn the_seed_choice_is_reported() {
    let seeds_line = |extra: &[&str]| -> String {
        let mut child = Command::new(BIN)
            .args(["node", "--listen", "127.0.0.1:0", "--max-outbound", "0"])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let line = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map(|l| l.unwrap())
            .find_map(|l| l.strip_prefix("seeds").map(|s| s.trim().to_string()))
            .expect("the node reported its seeds");
        child.kill().unwrap();
        child.wait().unwrap();
        line
    };
    assert_eq!(seeds_line(&[]), "0 default");
    assert_eq!(seeds_line(&["--seed", "127.0.0.1:1"]), "1 given");
    assert_eq!(
        seeds_line(&["--no-default-seeds"]),
        "none (--no-default-seeds)"
    );
}

/// A client command, given a data directory: its exit status and stderr.
fn client(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(BIN)
        .args(args)
        .arg("--datadir")
        .arg(dir)
        .env("BQPCOIN_PASSPHRASE", "x")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The client finds the RPC through `rpc.addr`, but only talks to a node on
/// the network it was asked for: a mainnet data directory, used without
/// `--network main`, is refused before any wallet command is sent.
#[test]
fn the_client_refuses_a_node_on_another_network() {
    let d = dir("net");
    let (mut child, _) = spawn_with(&d, &["--network", "main", "--no-default-seeds"]);
    let (ok, err) = client(&d, &["wallet", "info"]);
    assert!(!ok);
    assert!(
        err.contains("is on \"bqpcoin-main\", not bqpcoin-regtest"),
        "{err}"
    );
    let (ok, err) = client(&d, &["send", "bqp1x", "1", "--network", "regtest"]);
    assert!(!ok && err.contains("pass --network to match"), "{err}");
    let (ok, err) = client(&d, &["rpc", "getblockcount", "--network", "main"]);
    assert!(ok, "{err}");
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// A malformed or missing `rpc.addr` is an error, reported before any
/// connection: the request never falls back to the default port, where
/// another node could receive the cookie.
#[test]
fn a_bad_rpc_address_record_is_an_error_not_a_default() {
    let d = dir("addr");
    let (mut child, _) = spawn(&d);
    // Something listening on the regtest default RPC port, as another node
    // would be (skipped if the port is taken). It notes any connection and
    // closes it at once, so a redirected request fails fast.
    let reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let decoy = std::net::TcpListener::bind("127.0.0.1:19445").ok();
    if let Some(l) = decoy {
        let r = reached.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                r.store(true, std::sync::atomic::Ordering::SeqCst);
                drop(c);
            }
        });
    }
    let real = std::fs::read_to_string(d.join(rpc::RPC_ADDR_FILE)).unwrap();
    for bad in ["not an address", ""] {
        std::fs::write(d.join(rpc::RPC_ADDR_FILE), bad).unwrap();
        let (ok, err) = client(&d, &["wallet", "info"]);
        assert!(
            !ok && err.contains("cannot read the node's RPC address"),
            "{err}"
        );
    }
    std::fs::remove_file(d.join(rpc::RPC_ADDR_FILE)).unwrap();
    let (ok, err) = client(&d, &["wallet", "info"]);
    assert!(!ok && err.contains("is the node running"), "{err}");
    assert!(
        !reached.load(std::sync::atomic::Ordering::SeqCst),
        "a request went to the default port"
    );
    std::fs::write(d.join(rpc::RPC_ADDR_FILE), real).unwrap();
    let (ok, err) = client(&d, &["rpc", "getblockcount"]);
    assert!(ok, "{err}");
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// A node killed outright leaves its `rpc.addr` behind: the client then
/// reports that the node isn't reachable, and the next start overwrites
/// the record.
#[test]
fn a_stale_rpc_address_is_reported_and_replaced() {
    let d = dir("stale");
    let (mut child, _) = spawn(&d);
    child.kill().unwrap(); // SIGKILL: no clean shutdown
    child.wait().unwrap();
    assert!(d.join(rpc::RPC_ADDR_FILE).exists(), "left behind");
    let (ok, err) = client(&d, &["rpc", "getblockcount"]);
    assert!(!ok && err.contains("is the node running?"), "{err}");
    // The next start rewrites the record with its own address (the OS may
    // hand out the same ephemeral port again, so the port isn't compared).
    std::fs::write(d.join(rpc::RPC_ADDR_FILE), "stale").unwrap();
    let (mut child, second) = spawn(&d);
    assert_eq!(
        std::fs::read_to_string(d.join(rpc::RPC_ADDR_FILE)).unwrap(),
        second
    );
    let (ok, err) = client(&d, &["rpc", "getblockcount"]);
    assert!(ok, "{err}");
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// `--mine-to` mines on its own thread: the node mines blocks, still
/// answers its RPC, and a `stop` exits cleanly.
#[test]
fn a_mining_node_answers_and_stops_cleanly() {
    let d = dir("miner");
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"m")
        .address()
        .encode();
    let (mut child, rpc) = spawn_with(&d, &["--mine-to", &to, "--mine-every", "0"]);
    let deadline = Instant::now() + Duration::from_secs(60);
    while call(&d, &rpc, "getblockcount", json!([])).as_u64().unwrap() < 3 {
        assert!(Instant::now() < deadline, "no blocks mined");
        std::thread::sleep(Duration::from_millis(100));
    }
    call(&d, &rpc, "stop", json!([]));
    assert!(wait_exit(&mut child).success());
    let _ = std::fs::remove_dir_all(&d);
}

/// A testnet node: the client reaches it with `--network test` only.
#[test]
fn the_client_talks_to_a_testnet_node_only_as_testnet() {
    let d = dir("testnet");
    let (mut child, rpc) = spawn_with(&d, &["--network", "test", "--no-default-seeds"]);
    let info = call(&d, &rpc, "getinfo", json!([]));
    assert_eq!(info["network"], "bqpcoin-testnet-1");
    assert_eq!(info["chain_id"], Params::testnet().chain_id().to_hex());
    let (ok, err) = client(&d, &["rpc", "getblockcount", "--network", "test"]);
    assert!(ok, "{err}");
    for other in [
        &[][..],
        &["--network", "main"][..],
        &["--network", "regtest"][..],
    ] {
        let args: Vec<&str> = ["wallet", "info"].iter().chain(other).copied().collect();
        let (ok, err) = client(&d, &args);
        assert!(
            !ok && err.contains("is on \"bqpcoin-testnet-1\""),
            "{other:?}: {err}"
        );
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// The client checks the chain ID, not just the network's name: a node of
/// a same-name network with another genesis (before or after a reset) is
/// refused before any command, so an old node's wallet can't be asked to
/// sign on the old chain.
#[test]
fn the_client_refuses_a_node_of_a_reset_network() {
    use bqpcoin::net::node::{Node, NodeConfig};
    let mut reset = Params::regtest();
    reset.genesis_time += 86_400; // same name, new genesis
    let d = dir("reset");
    let id = KeyPair::from_seed(reset.p2p_identity_scheme, b"reset");
    let mut c = NodeConfig::new(reset, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    let node = std::sync::Arc::new(Node::start(c).unwrap());
    let server = rpc::RpcServer::start(
        node,
        &d,
        "127.0.0.1:0".parse().unwrap(),
        bqpcoin::wallet_file::KdfParams::INSECURE_FOR_TESTS,
    )
    .unwrap();
    let (ok, err) = client(&d, &["rpc", "getblockcount"]);
    assert!(!ok && err.contains("with another genesis"), "{err}");
    let (ok, err) = client(&d, &["wallet", "info"]);
    assert!(!ok && err.contains("with another genesis"), "{err}");
    drop(server);
    let _ = std::fs::remove_dir_all(&d);
}

/// A bare whole number is refused as an amount or fee, naming both
/// spellings, and nothing is sent: `send ADDR 2` can't silently send 2
/// base units, and `--fee 2000` can't be read as 2,000 BQP.
#[test]
fn the_client_refuses_amounts_without_a_unit() {
    let d = dir("units");
    let (mut child, rpc) = spawn(&d);
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"u")
        .address()
        .encode();
    let (ok, err) = client(&d, &["send", &to, "2"]);
    assert!(
        !ok && err.contains("write 2.0 (or 2bqp) for BQP, or 2base"),
        "{err}"
    );
    let (ok, err) = client(&d, &["send", &to, "2.0", "--fee", "2000"]);
    assert!(!ok && err.contains("2000base"), "{err}");
    // A unit typed apart from its number is an extra argument, refused,
    // not ignored: `1.0 base` must not send or pay 1 BQP.
    for args in [
        &["send", &to, "1.0", "base"][..],
        &["send", &to, "2000base", "--fee", "1.0", "base"][..],
        &["send", &to, "1.0", "--fee", "1000base", "extra"][..],
    ] {
        let (ok, err) = client(&d, args);
        assert!(
            !ok && err.contains("unexpected argument"),
            "{args:?}: {err}"
        );
    }
    let (ok, err) = client(&d, &["wallet", "balance", "now"]);
    assert!(!ok && err.contains("unexpected argument \"now\""), "{err}");
    let (ok, err) = client(&d, &["descriptor", "sweep", "x:0", &to, "1000base"]);
    assert!(!ok && err.contains("unexpected argument"), "{err}");
    assert_eq!(pool(&d, &rpc).len(), 0, "nothing sent");
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

/// Options a command doesn't take, and options given twice, are refused
/// before anything connects: against a data directory with no node at all,
/// the error is about the option, not the missing RPC.
#[test]
fn bad_option_combinations_fail_before_any_connection() {
    let d = dir("options");
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(args)
            .env("BQPCOIN_PASSPHRASE", "x")
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let datadir = d.to_str().unwrap();
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"o")
        .address()
        .encode();
    for (args, expect) in [
        // A restore-only option on create would make a fresh wallet.
        (
            vec!["wallet", "create", "--seed-file", "seed.hex"],
            "wallet create doesn't take --seed-file",
        ),
        (
            vec!["wallet", "balance", "--keys", "3"],
            "wallet balance doesn't take --keys",
        ),
        (
            vec!["partial", "sign", "00", "--no-broadcast"],
            "partial sign doesn't take --no-broadcast",
        ),
        (
            vec!["descriptor", "list", "--fee", "1000base"],
            "descriptor list doesn't take --fee",
        ),
        (
            vec!["send", &to, "1.0", "--fee", "1000base", "--fee", "2000base"],
            "--fee given twice",
        ),
        (
            vec![
                "partial",
                "finalize",
                "00",
                "--no-broadcast",
                "--no-broadcast",
            ],
            "--no-broadcast given twice",
        ),
    ] {
        let mut full = args.clone();
        full.extend(["--datadir", datadir]);
        let (ok, err) = run(&full);
        assert!(!ok && err.contains(expect), "{args:?}: {err}");
        assert!(
            !err.contains("cookie"),
            "{args:?} reached the connection step: {err}"
        );
    }
    // The standalone commands take only their own options, once.
    for (args, expect) in [
        (
            vec!["keygen", "--blocks", "3"],
            "keygen doesn't take \"--blocks\"",
        ),
        (
            vec!["params", "--scheme", "128f"],
            "params doesn't take \"--scheme\"",
        ),
        (
            vec!["pow-quantum", "--evals", "2"],
            "pow-quantum doesn't take \"--evals\"",
        ),
        (
            vec!["demo", "--scheme", "128f", "--scheme", "192s"],
            "--scheme given twice",
        ),
    ] {
        let (ok, err) = run(&args);
        assert!(!ok && err.contains(expect), "{args:?}: {err}");
    }
    // The node refuses a repeated single-value option before starting
    // (repeatable --connect and --seed are fine).
    let (ok, err) = run(&["node", "--listen", "127.0.0.1:0", "--listen", "127.0.0.1:1"]);
    assert!(!ok && err.contains("--listen given twice"), "{err}");
    assert!(
        std::fs::read_dir(&d).unwrap().next().is_none(),
        "nothing written"
    );
    let _ = std::fs::remove_dir_all(&d);
}
