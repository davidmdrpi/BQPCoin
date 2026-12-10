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
    let params = Params::regtest();
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    c.data_dir = data_dir.map(Path::to_path_buf);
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
