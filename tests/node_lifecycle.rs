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
