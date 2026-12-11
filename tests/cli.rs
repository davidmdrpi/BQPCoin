//! The command line end to end: a node with its RPC and a regtest
//! snapshot, driven by the wallet, send, rpc and claim subcommands.

use bqpcoin::claim_tool::encode_snapshot;
use bqpcoin::snapshot::{BtcOutPoint, SnapshotOutput, build_snapshot, outputs_of_key};
use bqpcoin::stark::secp256k1;
use bqpcoin::*;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_bqpcoin");
/// The Bitcoin wiki's WIF example.
const WIF: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";
const KEY: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";

struct NodeProc {
    child: Child,
    dir: PathBuf,
    rpc: String,
    p2p: String,
}

impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(dir: &Path, snapshot: &Path, extra: &[&str]) -> NodeProc {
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
        .arg("--snapshot")
        .arg(snapshot)
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let (mut rpc, mut p2p) = (None, None);
    for line in out.by_ref() {
        let line = line.unwrap();
        if let Some(a) = line.strip_prefix("rpc") {
            rpc = Some(a.trim().to_string());
        }
        if let Some(a) = line.strip_prefix("listening") {
            p2p = Some(a.trim().to_string());
        }
        if rpc.is_some() && p2p.is_some() {
            break;
        }
    }
    // Keep reading the node's status lines, so its writes never fail.
    std::thread::spawn(move || for _ in out {});
    NodeProc {
        child,
        dir: dir.to_path_buf(),
        rpc: rpc.expect("the node printed its RPC address"),
        p2p: p2p.expect("the node printed its P2P address"),
    }
}

impl NodeProc {
    /// Run a client subcommand with `input` on its standard input.
    fn run(&self, args: &[&str], input: &str) -> std::process::Output {
        use std::io::Write;
        let mut child = Command::new(BIN)
            .args(args)
            .arg("--datadir")
            .arg(&self.dir)
            .args(["--rpc", &self.rpc])
            .env("BQPCOIN_PASSPHRASE", "a long passphrase")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Run a client subcommand; its standard output, or panic.
    fn cli(&self, args: &[&str]) -> String {
        self.cli_in(args, "")
    }

    fn cli_in(&self, args: &[&str], input: &str) -> String {
        let out = self.run(args, input);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.cli(args)).unwrap()
    }
}

#[test]
fn the_cli_drives_a_wallet_payments_and_claims() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-cli-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    // A regtest snapshot holding the key's outputs in all four formats.
    let k: [u8; 32] = bqpcoin::hash::from_hex(KEY).unwrap().try_into().unwrap();
    let outs = outputs_of_key(&secp256k1::public_key(&k).unwrap()).unwrap();
    let mut outputs: Vec<(BtcOutPoint, SnapshotOutput, Amount)> = outs
        .iter()
        .enumerate()
        .map(|(i, o)| {
            // A txid that reads differently in each byte order, so that
            // selecting by the order Bitcoin prints is tested.
            let mut txid = [i as u8 + 1; 32];
            txid[0] = 0xa0 + i as u8;
            (BtcOutPoint { txid, vout: 0 }, *o, COIN)
        })
        .collect();
    // A fifth output of the key, worth less than the fee.
    outputs.push((
        BtcOutPoint {
            txid: [9; 32],
            vout: 0,
        },
        outs[2],
        500,
    ));
    let entries = build_snapshot(&outputs, &[]).unwrap();
    let snapshot =
        std::env::temp_dir().join(format!("bqpcoin-cli-{}.snap", u64::from_le_bytes(rnd)));
    std::fs::write(&snapshot, encode_snapshot(&entries)).unwrap();
    let node = start(&dir.join("node"), &snapshot, &[]);

    let created = node.json(&["wallet", "create"]);
    assert_eq!(created["seed"].as_str().unwrap().len(), 128);
    node.cli(&["wallet", "unlock", "600"]);
    // Raw RPC: secret parameters only as `-`, read from standard input.
    let literal = node.run(&["rpc", "walletpassphrase", "a long passphrase", "60"], "");
    assert!(!literal.status.success());
    assert!(String::from_utf8_lossy(&literal.stderr).contains("standard input"));
    node.cli_in(
        &["rpc", "walletpassphrase", "-", "600"],
        "a long passphrase\n",
    );
    // A hashlock preimage likewise: from standard input, never an argument.
    let pre = "07".repeat(32);
    let given = node.run(&["descriptor", "preimage", &pre], &format!("{pre}\n"));
    assert!(!given.status.success());
    assert!(String::from_utf8_lossy(&given.stderr).contains("never as an argument"));
    let hash = node.cli_in(&["descriptor", "preimage"], &format!("{pre}\n"));
    assert_eq!(
        hash,
        bqpcoin::hash::to_hex(&bqpcoin::policy::hashlock(&[7; 32]))
    );
    let addr = node.cli(&["wallet", "address"]);
    assert!(Address::decode(&addr).is_some());
    node.cli(&["rpc", "generatetoaddress", "4", &addr]);
    let before: u64 = node.cli(&["wallet", "balance"]).parse().unwrap();
    assert!(before > 0);
    // A payment, in coins with a decimal point.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let txid = node.cli(&["send", &payee, "1.5", "--fee", "2000base"]);
    let pool = node.json(&["rpc", "getrawmempool"]);
    assert!(pool.as_array().unwrap().contains(&Value::String(txid)));
    // Claim all four outputs of the Bitcoin key to the wallet.
    // The key on standard input: never an argument, which `--key` is
    // refused as.
    let snap = snapshot.to_str().unwrap();
    let refused = node.run(
        &["claim", "--snapshot", snap, "--key", WIF, "--to", &addr],
        "",
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("never as an argument"));
    // Another snapshot, whose only output of the key is below the fee
    // (so it would only be skipped), is refused before anything else.
    let wrong = dir.join("wrong.snap");
    std::fs::write(
        &wrong,
        encode_snapshot(&build_snapshot(&outputs[4..], &[]).unwrap()),
    )
    .unwrap();
    let mismatch = node.run(
        &[
            "claim",
            "--snapshot",
            wrong.to_str().unwrap(),
            "--to",
            &addr,
            "--fee",
            "1000base",
        ],
        &format!("{WIF}\n"),
    );
    assert!(!mismatch.status.success());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("not this network's snapshot"),
        "{}",
        String::from_utf8_lossy(&mismatch.stderr)
    );
    // One selected output first, as an interrupted run would leave it.
    // The first output's txid as a Bitcoin wallet prints it (reversed),
    // in upper case as some do.
    let mut shown = [1u8; 32];
    shown[0] = 0xa0;
    shown.reverse();
    let first = format!("{}:0", bqpcoin::hash::to_hex(&shown));
    assert_ne!(shown[0], 0xa0);
    let claimed = node.cli_in(
        &[
            "claim",
            "--snapshot",
            snap,
            "--to",
            &addr,
            "--fee",
            "1000base",
            "--outpoint",
            &first.to_uppercase(),
        ],
        &format!("{WIF}\n"),
    );
    assert_eq!(claimed.lines().count(), 1, "{claimed}");
    node.cli(&["rpc", "generatetoaddress", "1", &payee]);
    // Run again over everything: the claimed one and the one below the fee
    // are skipped, and the other three are claimed.
    let rerun = node.run(
        &[
            "claim",
            "--snapshot",
            snap,
            "--to",
            &addr,
            "--fee",
            "1000base",
        ],
        &format!("{WIF}\n"),
    );
    assert!(
        rerun.status.success(),
        "{}",
        String::from_utf8_lossy(&rerun.stderr)
    );
    let report = String::from_utf8_lossy(&rerun.stderr).to_string();
    assert_eq!(
        String::from_utf8_lossy(&rerun.stdout).lines().count(),
        3,
        "{report}"
    );
    assert!(
        report.contains(&format!("{first}: already claimed")),
        "{report}"
    );
    assert!(report.contains("no more than the fee"), "{report}");
    assert_eq!(
        node.json(&["rpc", "getrawmempool"])
            .as_array()
            .unwrap()
            .len(),
        3,
        "the three new claims (the payment confirmed with the first)"
    );
    node.cli(&["rpc", "generatetoaddress", "1", &payee]);
    let after: u64 = node.cli(&["wallet", "balance"]).parse().unwrap();
    // Paid out 1.5 coins and 2,000 in fees; claimed 4 coins less 4,000.
    assert_eq!(after, before - 150_000_000 - 2_000 + 4 * COIN - 4_000);
    // Claiming again (the key from a file): everything is claimed, so
    // nothing is submitted.
    let key_file = dir.join("key");
    std::fs::write(&key_file, KEY).unwrap();
    let again = node.run(
        &[
            "claim",
            "--snapshot",
            snap,
            "--key-file",
            key_file.to_str().unwrap(),
            "--to",
            &addr,
        ],
        "",
    );
    assert!(again.status.success());
    assert!(again.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&again.stderr)
            .matches("already claimed")
            .count(),
        4
    );
    // A second node, synced from the first, restores the wallet from its
    // seed on standard input (never an argument), funds on its second
    // address included.
    let seed = created["seed"].as_str().unwrap().to_string();
    let other = start(&dir.join("node2"), &snapshot, &["--connect", &node.p2p]);
    let height = node.json(&["rpc", "getinfo"])["height"].clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while other.json(&["rpc", "getinfo"])["height"] != height {
        assert!(std::time::Instant::now() < deadline, "sync");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert!(
        !other
            .run(&["wallet", "restore", &seed], "")
            .status
            .success()
    );
    other.cli_in(&["wallet", "restore"], &format!("{seed}\n"));
    let restored: u64 = other.cli(&["wallet", "balance"]).parse().unwrap();
    assert_eq!(restored, after);
    // Without the node's datadir there is no cookie.
    let lost = Command::new(BIN)
        .args([
            "wallet",
            "info",
            "--datadir",
            "/nonexistent",
            "--rpc",
            &node.rpc,
        ])
        .output()
        .unwrap();
    assert!(!lost.status.success());
    let _ = std::fs::remove_file(&snapshot);
}
