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
}

impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(dir: &Path, snapshot: &Path) -> NodeProc {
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
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut rpc = None;
    for line in out.by_ref() {
        let line = line.unwrap();
        if let Some(a) = line.strip_prefix("rpc") {
            rpc = Some(a.trim().to_string());
            break;
        }
    }
    // Keep reading the node's status lines, so its writes never fail.
    std::thread::spawn(move || for _ in out {});
    NodeProc {
        child,
        dir: dir.to_path_buf(),
        rpc: rpc.expect("the node printed its RPC address"),
    }
}

impl NodeProc {
    /// Run a client subcommand; its standard output, or panic.
    fn cli(&self, args: &[&str]) -> String {
        let out = Command::new(BIN)
            .args(args)
            .arg("--datadir")
            .arg(&self.dir)
            .args(["--rpc", &self.rpc])
            .env("BQPCOIN_PASSPHRASE", "a long passphrase")
            .stdin(Stdio::null())
            .output()
            .unwrap();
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
    let entries = build_snapshot(
        &outs
            .iter()
            .enumerate()
            .map(|(i, o)| {
                (
                    BtcOutPoint {
                        txid: [i as u8 + 1; 32],
                        vout: 0,
                    },
                    *o,
                    COIN,
                )
            })
            .collect::<Vec<(BtcOutPoint, SnapshotOutput, Amount)>>(),
        &[],
    )
    .unwrap();
    let snapshot =
        std::env::temp_dir().join(format!("bqpcoin-cli-{}.snap", u64::from_le_bytes(rnd)));
    std::fs::write(&snapshot, encode_snapshot(&entries)).unwrap();
    let node = start(&dir.join("node"), &snapshot);

    let created = node.json(&["wallet", "create"]);
    assert_eq!(created["seed"].as_str().unwrap().len(), 128);
    node.cli(&["wallet", "unlock", "600"]);
    let addr = node.cli(&["wallet", "address"]);
    assert!(Address::decode(&addr).is_some());
    node.cli(&["rpc", "generatetoaddress", "4", &addr]);
    let before: u64 = node.cli(&["wallet", "balance"]).parse().unwrap();
    assert!(before > 0);
    // A payment, in coins with a decimal point.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let txid = node.cli(&["send", &payee, "1.5", "--fee", "2000"]);
    let pool = node.json(&["rpc", "getrawmempool"]);
    assert!(pool.as_array().unwrap().contains(&Value::String(txid)));
    // Claim all four outputs of the Bitcoin key to the wallet.
    let claimed = node.cli(&[
        "claim",
        "--snapshot",
        snapshot.to_str().unwrap(),
        "--key",
        WIF,
        "--to",
        &addr,
        "--fee",
        "1000",
    ]);
    assert_eq!(claimed.lines().count(), 4, "{claimed}");
    assert_eq!(
        node.json(&["rpc", "getrawmempool"])
            .as_array()
            .unwrap()
            .len(),
        5
    );
    node.cli(&["rpc", "generatetoaddress", "1", &payee]);
    let after: u64 = node.cli(&["wallet", "balance"]).parse().unwrap();
    // Paid out 1.5 coins and 2,000 in fees; claimed 4 coins less 4,000.
    assert_eq!(after, before - 150_000_000 - 2_000 + 4 * COIN - 4_000);
    // Claiming again is refused: the entries are claimed.
    let again = Command::new(BIN)
        .args([
            "claim",
            "--snapshot",
            snapshot.to_str().unwrap(),
            "--key",
            KEY,
            "--to",
            &addr,
        ])
        .arg("--datadir")
        .arg(&node.dir)
        .args(["--rpc", &node.rpc])
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("rejected"));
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
