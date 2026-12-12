//! End-to-end networking tests over localhost TCP.

use bqpcoin::block::{BlockHeader, merkle_root};
use bqpcoin::chain::genesis_block;
use bqpcoin::net::handshake::{self, HandshakeConfig};
use bqpcoin::net::message::Message;
use bqpcoin::net::node::{Node, NodeConfig, NodeError};
use bqpcoin::*;
use std::net::TcpStream;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(60);
const SHORT_WAIT: Duration = Duration::from_secs(10);

fn identity(tag: &str) -> KeyPair {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes())
}

fn node(tag: &str) -> Node {
    node_with(tag, |_| {})
}

fn node_with(tag: &str, f: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut c = NodeConfig::new(Params::regtest(), identity(tag));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.verbose = std::env::var("BQP_VERBOSE").is_ok();
    // Automatic outbound connections are off unless a test turns them on,
    // so that peer sets in the other tests stay deterministic.
    c.set_max_outbound(0);
    f(&mut c);
    Node::start(c).unwrap()
}

fn connect(a: &Node, b: &Node) {
    a.connect(b.local_addr().unwrap(), Some(b.node_id()))
        .unwrap();
}

fn same_tip(n: &Node, tip: (u32, Hash512)) -> bool {
    n.wait_until(WAIT, |s| (s.chain.height(), s.chain.tip()) == tip)
}

fn mine(n: &Node, blocks: u32, to: Address) {
    for _ in 0..blocks {
        n.mine_block(to).unwrap();
    }
}

fn reward() -> Address {
    identity("reward").address()
}

#[test]
fn new_peer_syncs_existing_chain() {
    let a = node("a");
    mine(&a, 6, reward());
    let b = node("b");
    connect(&b, &a);
    assert!(same_tip(&b, a.tip()));
    assert_eq!(b.peers()[0].identity, a.node_id());
    assert_eq!(a.peers()[0].identity, b.node_id());
    assert!(a.peers()[0].inbound && !b.peers()[0].inbound);
}

#[test]
fn header_sync_continues_across_batches() {
    // Serve only 3 headers per request so a 20-block sync needs 7+ rounds.
    let a = node_with("a2", |c| c.headers_batch = 3);
    mine(&a, 20, reward());
    let b = node("b2");
    connect(&b, &a);
    assert!(same_tip(&b, a.tip()));
}

#[test]
fn transactions_and_blocks_relay() {
    let a = node("a3");
    let b = node("b3");
    connect(&b, &a);
    let alice = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f);
    let bob = Wallet::from_seed([2; 64], SigScheme::SlhDsaShake128f);
    mine(&a, 3, alice.primary_address());
    assert!(same_tip(&b, a.tip()));

    let tx = a
        .with_state(|s| alice.pay(&s.chain, bob.primary_address(), 7 * COIN, 1_000))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    assert!(
        b.wait_until(WAIT, |s| s.mempool.contains(&txid)),
        "tx relayed to b"
    );

    // b mines the transaction; a learns of the block and clears its pool.
    let blk = b.mine_block(bob.primary_address()).unwrap();
    assert!(same_tip(&a, (4, blk)));
    assert!(a.wait_until(WAIT, |s| s.mempool.is_empty()));
    let bal = a.with_state(|s| bob.balance(&s.chain));
    assert_eq!(bal, 7 * COIN + 50 * COIN + 1_000);
}

#[test]
fn blocks_propagate_over_multiple_hops() {
    let a = node("a4");
    let b = node("b4");
    let c = node("c4");
    connect(&b, &a);
    connect(&c, &b);
    mine(&a, 4, reward());
    assert!(same_tip(&c, a.tip()));
    mine(&c, 2, reward());
    assert!(same_tip(&a, c.tip()));
}

#[test]
fn isolated_nodes_converge_on_most_work() {
    let a = node("a5");
    let b = node("b5");
    // Different reward addresses, so the two chains share no blocks.
    mine(&a, 3, identity("reward-a").address());
    mine(&b, 5, identity("reward-b").address());
    let (b_tip, a_tip) = (b.tip(), a.tip());
    let a_first = a.with_state(|s| s.chain.block_at(1).unwrap().hash());
    let b_first = b.with_state(|s| s.chain.block_at(1).unwrap().hash());
    assert_ne!(a_first, b_first);
    connect(&a, &b);
    assert!(same_tip(&a, b_tip), "a reorganises onto b's heavier chain");
    assert_eq!(b.tip(), b_tip);
    // a's three original blocks were disconnected, not extended.
    assert_eq!(
        a.with_state(|s| s.chain.block_at(1).unwrap().hash()),
        b_first
    );
    assert!(
        a.with_state(|s| s.chain.block(&a_tip.1).is_some()),
        "old tip kept as side branch"
    );
}

#[test]
fn identity_pinning_and_duplicates() {
    let a = node("a6");
    let b = node("b6");
    let wrong = identity("not-a").address();
    match b.connect(a.local_addr().unwrap(), Some(wrong)) {
        Err(NodeError::Handshake(handshake::HandshakeError::UnexpectedPeer { got, .. })) => {
            assert_eq!(*got, a.node_id())
        }
        other => panic!("expected UnexpectedPeer, got {other:?}"),
    }
    connect(&b, &a);
    assert!(matches!(
        b.connect(a.local_addr().unwrap(), Some(a.node_id())),
        Err(NodeError::AlreadyConnected(_))
    ));
}

/// A raw client completes the handshake, then sends a header that passes
/// every cheap check but fails proof-of-work. The node must ban it.
#[test]
fn peer_sending_bad_pow_is_banned() {
    let a = node("a7");
    let params = Params::regtest();
    let mut s = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let me = identity("mallory");
    let cfg = HandshakeConfig {
        identity: &me,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut est = handshake::initiate(&mut s, &cfg, Some(&a.node_id())).unwrap();
    est.send
        .write_record(&mut s, &raw_version(false).encode())
        .unwrap();

    let g = genesis_block(&params);
    let cb = Transaction::coinbase(
        1,
        vec![TxOut {
            value: 0,
            address: reward(),
        }],
    );
    let mut h = BlockHeader {
        version: 1,
        prev: g.hash(),
        merkle_root: merkle_root(&[cb.wtxid()]),
        time: params.genesis_time + 600,
        target: params.genesis_target,
        nonce: 0,
    };
    while bqpcoin::pow::meets_target(&h, &params.pow) {
        h.nonce += 1;
    }
    est.send
        .write_record(&mut s, &Message::Headers(vec![h]).encode())
        .unwrap();

    // The node drops us...
    let mut closed = false;
    for _ in 0..200 {
        match est.recv.read_record(&mut s) {
            Ok(_) => continue, // version / getheaders sent before the ban
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    assert!(closed);
    assert!(a.wait_until(WAIT, |_| true));
    assert!(a.peers().is_empty());

    // ...and refuses to talk to our IP again.
    let mut s2 = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(handshake::initiate(&mut s2, &cfg, None).is_err());
}

#[test]
fn node_restarts_with_its_chain_and_identity() {
    use bqpcoin::net::node::load_or_create_identity;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-node-{}", u64::from_le_bytes(rnd)));
    let params = Params::regtest();
    let start = || {
        let mut c = NodeConfig::new(
            params.clone(),
            load_or_create_identity(&dir, &params).unwrap(),
        );
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.data_dir = Some(dir.clone());
        Node::start(c).unwrap()
    };

    let (id, tip) = {
        let a = start();
        mine(&a, 5, reward());
        (a.node_id(), a.tip())
    }; // dropped: shut down and database released

    let a = start();
    assert_eq!(a.node_id(), id, "identity persisted");
    assert_eq!(a.tip(), tip, "chain persisted");
    mine(&a, 1, reward());
    let b = node("b-restart");
    connect(&b, &a);
    assert!(same_tip(&b, a.tip()));
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The heavier fork is longer than one header page. The first page only
/// lands as a side branch; sync must continue from the last header the
/// peer sent, not restart from our own (unchanged) tip.
#[test]
fn heavier_fork_spanning_several_header_pages_is_found() {
    // (ours, theirs): one page of side branch, then two consecutive pages.
    for (i, (ours, theirs)) in [(4, 5), (7, 9)].into_iter().enumerate() {
        let a = node(&format!("a-pages-{i}"));
        let b = node_with(&format!("b-pages-{i}"), |c| c.headers_batch = 3);
        mine(&a, ours, identity("ra").address());
        mine(&b, theirs, identity("rb").address());
        let b_tip = b.tip();
        connect(&a, &b);
        assert!(
            a.wait_until(SHORT_WAIT, |s| s.chain.tip() == b_tip.1),
            "a ({ours} blocks) must reorganise onto b's {theirs}-block branch"
        );
    }
}

/// A retarget at the fastest permitted adjustment, falling inside one
/// header page, must not get an honest peer banned.
#[test]
fn retarget_inside_header_page_syncs_without_ban() {
    let a = node("a-retarget");
    let params = Params::regtest();
    let interval = params.retarget_interval;
    // Blocks one second apart (far faster than target spacing), built with
    // explicit timestamps so the first retarget is the hardest permitted.
    for h in 1..=interval + 3 {
        let mut b = a.with_state(|s| {
            let c = &s.chain;
            let height = c.height() + 1;
            let cb = Transaction::coinbase(
                height,
                vec![TxOut {
                    value: params.subsidy(height),
                    address: reward(),
                }],
            );
            Block {
                header: BlockHeader {
                    version: 1,
                    prev: c.tip(),
                    merkle_root: merkle_root(&[cb.wtxid()]),
                    time: params.genesis_time + h as u64,
                    target: c.next_target(),
                    nonce: 0,
                },
                txs: vec![cb],
            }
        });
        bqpcoin::miner::mine(&mut b, &params.pow, u64::MAX).unwrap();
        a.submit_block(b).unwrap();
    }
    let g = params.genesis_target;
    assert!(a.with_state(|s| s.chain.block_at(interval).unwrap().header.target) < g);

    let b = node("b-retarget");
    connect(&b, &a);
    assert!(same_tip(&b, a.tip()), "b syncs across the retarget");
    assert_eq!(b.peers().len(), 1, "a was not banned");
    assert_eq!(a.peers().len(), 1);
}

#[test]
fn node_rejects_unsupported_parameters() {
    let mut params = Params::regtest();
    params.retarget_interval = 1;
    let c = NodeConfig::new(params, identity("bad-params"));
    let err = Node::start(c).err().expect("must refuse");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err.to_string().contains("retarget_interval"), "{err}");
}

// ---------------------------------------------------------------------------
// Peer discovery
// ---------------------------------------------------------------------------

fn has_peer(n: &Node, id: Address) -> bool {
    n.peers().iter().any(|p| p.identity == id)
}

fn eventually(mut f: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + SHORT_WAIT;
    while std::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// c only knows a. It asks a for addresses, learns b (with b's node ID),
/// and dials b on its own. b, meanwhile, hears c's self-announcement
/// relayed by a.
#[test]
fn discovers_and_dials_peers_through_gossip() {
    let a = node("a-disc");
    let b = node("b-disc");
    connect(&b, &a);
    let c = node_with("c-disc", |cfg| cfg.target_outbound = 2);
    connect(&c, &a);
    assert!(
        eventually(|| has_peer(&c, b.node_id())),
        "c discovered and dialled b"
    );
    let to_b = c
        .peers()
        .into_iter()
        .find(|p| p.identity == b.node_id())
        .unwrap();
    assert!(!to_b.inbound, "c's connection to b is outbound");
    // b learned c's listening address and identity from a's relay.
    assert!(eventually(|| b
        .known_address(&c.local_addr().unwrap())
        .is_some_and(|pa| pa.node_id == Some(c.node_id()))));
}

#[test]
fn bootstraps_from_seed() {
    let a = node("a-seed");
    let b = node_with("b-seed", |cfg| {
        cfg.target_outbound = 1;
        cfg.seeds = vec![(a.local_addr().unwrap(), Some(a.node_id()))];
    });
    assert!(eventually(|| has_peer(&b, a.node_id())));
}

/// Seeds are a fallback: a node that starts knowing peers (here one
/// unreachable address-book entry) leaves them alone for
/// `seed_fallback_delay`, then uses them.
#[test]
fn seeds_wait_while_the_node_knows_peers() {
    use bqpcoin::net::addrman::PeerAddr;
    let seed = node("seed-late");
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let entry = PeerAddr {
        addr: dead,
        node_id: Some(identity("seed-dead").address()),
        last_seen: now_secs(),
    };
    let start = std::time::Instant::now();
    let (a, dir) = node_with_book("seed-wait", vec![entry], |c| {
        c.target_outbound = 1;
        c.seeds = vec![(seed.local_addr().unwrap(), Some(seed.node_id()))];
        c.seed_fallback_delay = Duration::from_secs(4);
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        !has_peer(&a, seed.node_id()),
        "the seed left alone at first"
    );
    assert!(eventually(|| has_peer(&a, seed.node_id())), "then used");
    assert!(start.elapsed() >= Duration::from_secs(4));
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A node that starts knowing no peers (a new data directory) uses its
/// seeds at once, however long the fallback delay.
#[test]
fn a_node_knowing_no_peers_uses_seeds_at_once() {
    let seed = node("seed-now");
    let (a, dir) = node_with_book("seed-fresh", vec![], |c| {
        c.target_outbound = 1;
        c.seeds = vec![(seed.local_addr().unwrap(), Some(seed.node_id()))];
        c.seed_fallback_delay = Duration::from_secs(3600);
    });
    assert!(eventually(|| has_peer(&a, seed.node_id())));
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A seed given by name, with its resolver replaced: `answers` is what each
/// call returns in turn (the last repeats).
fn named_seed(
    c: &mut NodeConfig,
    id: Address,
    answers: Vec<std::io::Result<Vec<std::net::SocketAddr>>>,
) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    use bqpcoin::net::seeds::SeedSpec;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let answers: Vec<_> = answers
        .into_iter()
        .map(|r| r.map_err(|e| e.to_string()))
        .collect();
    c.seed_names = vec![SeedSpec {
        node_id: Some(id),
        host: "seed.test".into(),
        port: 1,
    }];
    c.seed_resolver = std::sync::Arc::new(move |_: &SeedSpec| {
        let i = n.fetch_add(1, Ordering::SeqCst).min(answers.len() - 1);
        answers[i].clone().map_err(std::io::Error::other)
    });
    calls
}

/// DNS down when the node starts: the seed name is resolved again later,
/// and the node connects without a restart.
#[test]
fn a_seed_name_unresolved_at_start_is_resolved_later() {
    let seed = node("seed-dns-late");
    let ep = seed.local_addr().unwrap();
    let mut calls = None;
    let a = node_with("seed-dns-a", |c| {
        c.target_outbound = 1;
        c.seed_retry = Duration::from_millis(500);
        calls = Some(named_seed(
            c,
            seed.node_id(),
            vec![Err(std::io::Error::other("no DNS yet")), Ok(vec![ep])],
        ));
    });
    assert!(eventually(|| has_peer(&a, seed.node_id())));
    assert!(calls.unwrap().load(std::sync::atomic::Ordering::SeqCst) >= 2);
}

/// A name with several addresses: the first is dead, the second reached.
#[test]
fn every_address_a_seed_name_resolves_to_is_tried() {
    let seed = node("seed-multi");
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let a = node_with("seed-multi-a", |c| {
        c.target_outbound = 1;
        c.seed_retry = Duration::from_secs(3600);
        named_seed(
            c,
            seed.node_id(),
            vec![Ok(vec![dead, seed.local_addr().unwrap()])],
        );
    });
    assert!(eventually(|| has_peer(&a, seed.node_id())));
}

/// One seed at two addresses (as a dual-stack name resolves to an IPv6 and
/// an IPv4 one): connected once, and not dropped.
#[test]
fn a_seed_at_two_addresses_is_connected_once() {
    let seed = node_with("seed-two", |c| {
        c.listen = Some("0.0.0.0:0".parse().unwrap())
    });
    let port = seed.local_addr().unwrap().port();
    let addrs = vec![
        format!("127.0.0.1:{port}").parse().unwrap(),
        format!("127.0.0.2:{port}").parse().unwrap(),
    ];
    let a = node_with("seed-two-a", |c| {
        c.target_outbound = 2;
        c.seed_retry = Duration::from_millis(300);
        named_seed(c, seed.node_id(), vec![Ok(addrs)]);
    });
    assert!(eventually(|| has_peer(&a, seed.node_id())));
    std::thread::sleep(Duration::from_secs(2));
    // Still exactly one link: no duplicate, and no ban (which would have
    // dropped it).
    assert_eq!(a.peers().len(), 1);
    assert_eq!(seed.peers().len(), 1);
}

/// A seed name, its identity, and its resolver's answers in turn.
type NamedSeed<'a> = (&'a str, Address, Vec<Option<Vec<std::net::SocketAddr>>>);

/// Several seed names, each with its own answers in turn (the last
/// repeats). A host's answers are `None` for a failed lookup.
fn seed_names(c: &mut NodeConfig, names: Vec<NamedSeed>) {
    use bqpcoin::net::seeds::SeedSpec;
    use std::collections::HashMap;
    use std::sync::Mutex;
    let mut table = HashMap::new();
    c.seed_names = names
        .into_iter()
        .map(|(host, id, answers)| {
            table.insert(host.to_string(), (Mutex::new(0usize), answers));
            SeedSpec {
                node_id: Some(id),
                host: host.into(),
                port: 1,
            }
        })
        .collect();
    c.seed_resolver = std::sync::Arc::new(move |s: &SeedSpec| {
        let (n, answers) = &table[&s.host];
        let mut n = n.lock().unwrap();
        let i = (*n).min(answers.len() - 1);
        *n += 1;
        answers[i]
            .clone()
            .ok_or_else(|| std::io::Error::other("no answer"))
    });
}

/// DNS moves seed A off endpoint X and seed B onto it: the pin X → A
/// leaves with the answer that produced it, and the node reaches both.
#[test]
fn a_seed_endpoint_handed_to_another_seed_follows_the_answers() {
    let sa = node("seed-hand-a");
    let sb = node("seed-hand-b");
    let x = sb.local_addr().unwrap();
    let n = node_with("seed-hand-n", |c| {
        c.target_outbound = 2;
        c.seed_retry = Duration::from_millis(300);
        seed_names(
            c,
            vec![
                (
                    "a.test",
                    sa.node_id(),
                    vec![Some(vec![x]), Some(vec![sa.local_addr().unwrap()])],
                ),
                ("b.test", sb.node_id(), vec![None, Some(vec![x])]),
            ],
        );
    });
    assert!(
        eventually(|| has_peer(&n, sa.node_id())),
        "A at its new address"
    );
    assert!(
        eventually(|| has_peer(&n, sb.node_id())),
        "B at X, once A's old pin is gone"
    );
}

/// A configured (literal) pin wins over a seed name on a real conflict:
/// the name's answer for that endpoint is skipped.
#[test]
fn a_configured_pin_wins_over_a_seed_name() {
    let sb = node("seed-pin-b");
    let x = sb.local_addr().unwrap();
    let other = identity("seed-pin-other").address();
    let n = node_with("seed-pin-n", |c| {
        c.target_outbound = 1;
        c.seed_retry = Duration::from_millis(300);
        c.seeds = vec![(x, Some(sb.node_id()))];
        seed_names(c, vec![("a.test", other, vec![Some(vec![x])])]);
    });
    assert!(eventually(|| has_peer(&n, sb.node_id())));
    std::thread::sleep(Duration::from_secs(1));
    assert!(matches!(
        n.connect(x, Some(other)),
        Err(NodeError::PinConflict { .. })
    ));
}

/// A restarted node reconnects to its previous outbound peers (anchors)
/// and remembers verified addresses, without seeds or manual connects.
#[test]
fn reconnects_to_anchors_after_restart() {
    use bqpcoin::net::node::load_or_create_identity;
    let a = node("a-anchor");
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-anchor-{}", u64::from_le_bytes(rnd)));
    let params = Params::regtest();
    let start = |seeds: Vec<(std::net::SocketAddr, Option<Address>)>| {
        let mut c = NodeConfig::new(
            params.clone(),
            load_or_create_identity(&dir, &params).unwrap(),
        );
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.data_dir = Some(dir.clone());
        c.target_outbound = 1;
        c.seeds = seeds;
        Node::start(c).unwrap()
    };
    {
        let b = start(vec![(a.local_addr().unwrap(), Some(a.node_id()))]);
        assert!(eventually(|| has_peer(&b, a.node_id())));
    } // shutdown writes peers.dat and anchors.dat
    assert!(dir.join("peers.dat").exists() && dir.join("anchors.dat").exists());

    let b = start(vec![]);
    let pa = b
        .known_address(&a.local_addr().unwrap())
        .expect("address book persisted");
    assert_eq!(pa.node_id, Some(a.node_id()));
    assert!(
        eventually(|| has_peer(&b, a.node_id())),
        "reconnected without seeds"
    );
    assert!(!dir.join("anchors.dat").exists(), "anchors are used once");
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A raw client, after completing the handshake with `n` and sending the
/// `Version` that must open every link.
fn raw_client(n: &Node, tag: &str) -> (TcpStream, bqpcoin::net::handshake::Established) {
    raw_client_mode(n, tag, Some(false))
}

/// A raw `Version` message. `listen_port: 0` means "not listening".
fn raw_version(block_relay_only: bool) -> Message {
    Message::Version {
        best_height: 0,
        best_hash: genesis_block(&Params::regtest()).hash(),
        user_agent: "raw".into(),
        listen_port: 0,
        block_relay_only,
    }
}

/// A raw client after the handshake, then a `Version` declaring the given
/// relay mode (`None`: no `Version` yet).
fn raw_client_mode(
    n: &Node,
    tag: &str,
    version: Option<bool>,
) -> (TcpStream, bqpcoin::net::handshake::Established) {
    raw_client_with(n, tag, version, &Params::regtest())
}

/// [`raw_client_mode`] under the given consensus parameters (the handshake
/// checks they match the node's).
fn raw_client_with(
    n: &Node,
    tag: &str,
    version: Option<bool>,
    params: &Params,
) -> (TcpStream, bqpcoin::net::handshake::Established) {
    let mut s = TcpStream::connect(n.local_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let me = identity(tag);
    let cfg = HandshakeConfig {
        identity: &me,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut est = handshake::initiate(&mut s, &cfg, Some(&n.node_id())).unwrap();
    if let Some(block_relay_only) = version {
        est.send
            .write_record(&mut s, &raw_version(block_relay_only).encode())
            .unwrap();
    }
    (s, est)
}

/// Flooding addresses can't grow the book past one source group's share,
/// and doesn't get the sender banned (gossip isn't misbehaviour).
#[test]
fn address_flood_is_bounded() {
    use bqpcoin::net::addrman::{BUCKET_SIZE, NEW_BUCKETS_PER_SOURCE_GROUP, PeerAddr};
    let a = node("a-flood");
    let (mut s, mut est) = raw_client(&a, "flooder");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for round in 0..3u32 {
        let list: Vec<PeerAddr> = (0..1000u32)
            .map(|i| PeerAddr {
                addr: format!("10.{}.{}.{}:9333", round, i / 250, i % 250 + 1)
                    .parse()
                    .unwrap(),
                node_id: Some(Address(Hash512([7; 64]))),
                last_seen: now,
            })
            .collect();
        est.send
            .write_record(&mut s, &Message::Addr(list).encode())
            .unwrap();
    }
    est.send
        .write_record(&mut s, &Message::Ping(7).encode())
        .unwrap();
    // Wait for the pong: every Addr before it has been processed.
    loop {
        let m = Message::decode(&est.recv.read_record(&mut s).unwrap()).unwrap();
        if m == Message::Pong(7) {
            break;
        }
    }
    // Rate limit: the burst allowance (1,000) is spent on round 0, so not a
    // single address from rounds 1 and 2 was even processed.
    for round in 1..3u32 {
        for i in 0..1000u32 {
            let addr = format!("10.{}.{}.{}:9333", round, i / 250, i % 250 + 1)
                .parse()
                .unwrap();
            assert!(
                a.known_address(&addr).is_none(),
                "{addr} got past the rate limit"
            );
        }
    }
    let cap = NEW_BUCKETS_PER_SOURCE_GROUP as usize * BUCKET_SIZE;
    assert!(
        a.known_addresses() <= cap,
        "{} > {cap}",
        a.known_addresses()
    );
    assert_eq!(
        a.peers().len(),
        1,
        "flooding addresses is not a bannable offence"
    );
}

/// GetAddr is answered once per connection, so a peer can't enumerate the
/// whole book by asking repeatedly.
#[test]
fn getaddr_answered_once_per_connection() {
    let a = node("a-getaddr");
    let b = node("b-getaddr");
    connect(&b, &a); // gives a one address to share
    let (mut s, mut est) = raw_client(&a, "asker");
    let mut addrs = 0;
    for nonce in [1u64, 2] {
        est.send
            .write_record(&mut s, &Message::GetAddr.encode())
            .unwrap();
        est.send
            .write_record(&mut s, &Message::Ping(nonce).encode())
            .unwrap();
        loop {
            match Message::decode(&est.recv.read_record(&mut s).unwrap()).unwrap() {
                Message::Addr(_) => addrs += 1,
                Message::Pong(n) if n == nonce => break,
                _ => {}
            }
        }
    }
    assert_eq!(addrs, 1);
}

/// `GetPool` is answered on full-relay links only, and at most once per
/// half `GETPOOL_INTERVAL`: a repeat is ignored, not punished.
#[test]
fn getpool_is_rationed_and_full_relay_only() {
    let a = node("a-getpool");
    let w = Wallet::from_seed([21; 64], SigScheme::SlhDsaShake128f);
    mine(&a, 3, w.primary_address());
    let tx = a
        .with_state(|s| w.pay(&s.chain, reward(), COIN, 1_000))
        .unwrap();
    a.submit_tx(tx).unwrap();
    // Counts the `InvTx` up to the `Pong` for `nonce`, after an optional
    // `GetPool`.
    fn invs(
        s: &mut TcpStream,
        est: &mut bqpcoin::net::handshake::Established,
        getpool: bool,
        nonce: u64,
    ) -> usize {
        if getpool {
            est.send
                .write_record(s, &Message::GetPool.encode())
                .unwrap();
        }
        est.send
            .write_record(s, &Message::Ping(nonce).encode())
            .unwrap();
        let mut n = 0;
        loop {
            match Message::decode(&est.recv.read_record(s).unwrap()).unwrap() {
                Message::InvTx(_) => n += 1,
                Message::Pong(p) if p == nonce => return n,
                _ => {}
            }
        }
    }
    let (mut s, mut est) = raw_client(&a, "pool-asker");
    assert_eq!(
        invs(&mut s, &mut est, false, 1),
        1,
        "the handshake announcement"
    );
    assert_eq!(
        invs(&mut s, &mut est, true, 2),
        1,
        "announced again on request"
    );
    assert_eq!(
        invs(&mut s, &mut est, true, 3),
        0,
        "a repeat too soon is ignored"
    );
    let (mut s, mut est) = raw_client_mode(&a, "pool-relay-only", Some(true));
    assert_eq!(
        invs(&mut s, &mut est, true, 4),
        0,
        "no pool on a block-relay-only link"
    );
    assert_eq!(a.peers().len(), 2, "neither is punished");
}

// ---------------------------------------------------------------------------
// Discovery review regressions (PR #2)
// ---------------------------------------------------------------------------

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The operator pinned endpoint X to an honest identity, but X actually
/// hosts an impostor, and the address book (from gossip) names the
/// impostor's identity for X, or none at all. The configured pin must win
/// on every dial, so the node never connects to the impostor.
#[test]
fn configured_pin_beats_gossiped_identity() {
    use bqpcoin::net::addrman::{AddrBook, PeerAddr};
    use bqpcoin::net::node::load_or_create_identity;
    let honest = identity("honest").address();
    let impostor = node("impostor");
    let x = impostor.local_addr().unwrap();
    for gossiped in [Some(impostor.node_id()), None] {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("bqpcoin-pin-{}", u64::from_le_bytes(rnd)));
        let params = Params::regtest();
        let id = load_or_create_identity(&dir, &params).unwrap();
        // Pre-seed the book as if gossip had told us about X.
        let mut book = AddrBook::new(true);
        book.add(
            PeerAddr {
                addr: x,
                node_id: gossiped,
                last_seen: now_secs(),
            },
            "127.0.0.1".parse().unwrap(),
            now_secs(),
        );
        std::fs::write(dir.join("peers.dat"), book.encode()).unwrap();

        let mut c = NodeConfig::new(params.clone(), id);
        c.data_dir = Some(dir.clone());
        c.target_outbound = 1;
        c.seeds = vec![(x, Some(honest))];
        let b = Node::start(c).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        assert!(
            !has_peer(&b, impostor.node_id()) && !has_peer(&impostor, b.node_id()),
            "connected to the impostor (book said {gossiped:?})"
        );
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A node speaking the previous protocol version is turned away in the
/// handshake, before any message is decoded, and its IP is not banned.
#[test]
fn mixed_protocol_versions_part_without_ban() {
    let a = node("a-mixed");
    let params = Params::regtest();
    let mut s = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let old = identity("old-node");
    let cfg = HandshakeConfig {
        identity: &old,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let old_version = handshake::PROTOCOL_VERSION - 1;
    assert!(handshake::initiate_with_version(&mut s, &cfg, None, old_version).is_err());
    assert!(a.peers().is_empty());
    // Same IP, current version: accepted, so nothing was banned.
    let b = node("b-mixed");
    connect(&b, &a);
    assert!(eventually(|| has_peer(&a, b.node_id())));
}

/// A gossiped timestamp at u64::MAX must not panic (debug overflow
/// checks) or poison the address book; the node stays fully usable.
#[test]
fn hostile_addr_timestamp_leaves_node_usable() {
    use bqpcoin::net::addrman::PeerAddr;
    let a = node("a-ts");
    let (mut s, mut est) = raw_client(&a, "ts-attacker");
    let evil = PeerAddr {
        addr: "10.9.9.9:9333".parse().unwrap(),
        node_id: Some(identity("x").address()),
        last_seen: u64::MAX,
    };
    let good = PeerAddr {
        addr: "10.8.8.8:9333".parse().unwrap(),
        node_id: Some(identity("y").address()),
        last_seen: now_secs(),
    };
    for m in [
        Message::Addr(vec![evil.clone()]),
        Message::Addr(vec![good.clone()]),
        Message::Ping(3),
    ] {
        est.send.write_record(&mut s, &m.encode()).unwrap();
    }
    loop {
        if Message::decode(&est.recv.read_record(&mut s).unwrap()).unwrap() == Message::Pong(3) {
            break;
        }
    }
    assert!(a.known_address(&evil.addr).is_none(), "rejected");
    assert!(
        a.known_address(&good.addr).is_some(),
        "book still works afterwards"
    );
    assert_eq!(a.peers().len(), 1);
}

/// The operator pins an endpoint to an honest identity, written in one
/// address form; an impostor listens there. Every dial path (address
/// book, seed list, manual connect) through the *other* form (IPv4 vs
/// IPv4-mapped IPv6) must still enforce the pin. Conflicting configured
/// pins are refused at startup.
#[test]
fn configured_pin_applies_to_every_dial_path_and_address_form() {
    use bqpcoin::net::addrman::{AddrBook, PeerAddr};
    use bqpcoin::net::node::load_or_create_identity;
    let honest = identity("honest-2").address();
    let impostor = node("impostor-2");
    let plain = impostor.local_addr().unwrap();
    let mapped: std::net::SocketAddr = format!("[::ffff:127.0.0.1]:{}", plain.port())
        .parse()
        .unwrap();
    let params = Params::regtest();

    // Conflicting pins for one endpoint, in different forms, are refused.
    let mut c = NodeConfig::new(params.clone(), identity("conflict"));
    c.seeds = vec![(plain, Some(honest)), (mapped, Some(impostor.node_id()))];
    assert_eq!(
        Node::start(c).err().unwrap().kind(),
        std::io::ErrorKind::InvalidInput
    );

    for (pinned_form, other_form) in [(plain, mapped), (mapped, plain)] {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!("bqpcoin-pin2-{}", u64::from_le_bytes(rnd)));
        let id = load_or_create_identity(&dir, &params).unwrap();
        // Address book: gossip named the impostor's ID under the other form.
        let mut book = AddrBook::new(true);
        book.add(
            PeerAddr {
                addr: other_form,
                node_id: Some(impostor.node_id()),
                last_seen: now_secs(),
            },
            "127.0.0.1".parse().unwrap(),
            now_secs(),
        );
        std::fs::write(dir.join("peers.dat"), book.encode()).unwrap();

        let mut c = NodeConfig::new(params.clone(), id);
        c.data_dir = Some(dir.clone());
        c.target_outbound = 1;
        // Seed list: the pin in one form, and the other form unpinned.
        c.seeds = vec![(pinned_form, Some(honest)), (other_form, None)];
        let b = Node::start(c).unwrap();
        std::thread::sleep(Duration::from_secs(3));
        assert!(
            !has_peer(&b, impostor.node_id()),
            "book/seed dial reached the impostor (pin written as {pinned_form})"
        );

        // Manual connect through the other form.
        assert!(matches!(
            b.connect(other_form, Some(impostor.node_id())),
            Err(NodeError::PinConflict { .. })
        ));
        match b.connect(other_form, None) {
            Err(NodeError::Handshake(handshake::HandshakeError::UnexpectedPeer {
                expected,
                got,
            })) => {
                assert_eq!(*expected, honest);
                assert_eq!(*got, impostor.node_id());
            }
            other => panic!("manual unpinned dial via {other_form}: {other:?}"),
        }
        assert!(!has_peer(&b, impostor.node_id()));
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Complement of the impostor test: the pinned endpoint serves the
/// *correct* identity while the address book holds a stale one from
/// gossip. Discovery must still connect, and the book ends up verified
/// with the correct identity.
#[test]
fn stale_gossiped_identity_does_not_block_pinned_peer() {
    use bqpcoin::net::addrman::{AddrBook, PeerAddr};
    use bqpcoin::net::node::load_or_create_identity;
    let honest = node("honest-stale");
    let ep = honest.local_addr().unwrap();
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-stale-{}", u64::from_le_bytes(rnd)));
    let params = Params::regtest();
    let id = load_or_create_identity(&dir, &params).unwrap();
    let mut book = AddrBook::new(true);
    book.add(
        PeerAddr {
            addr: ep,
            node_id: Some(identity("stale-claim").address()),
            last_seen: now_secs(),
        },
        "127.0.0.1".parse().unwrap(),
        now_secs(),
    );
    std::fs::write(dir.join("peers.dat"), book.encode()).unwrap();
    let mut c = NodeConfig::new(params, id);
    c.data_dir = Some(dir.clone());
    c.target_outbound = 1;
    c.seeds = vec![(ep, Some(honest.node_id()))];
    let b = Node::start(c).unwrap();
    assert!(eventually(|| has_peer(&b, honest.node_id())));
    assert!(eventually(|| b
        .known_address(&ep)
        .is_some_and(|pa| pa.node_id == Some(honest.node_id()))));
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Pins for the same link-local IPv6 address on two interfaces are two
/// endpoints, not a conflict (the scope ID is preserved).
#[test]
fn link_local_pins_on_different_interfaces_coexist() {
    use std::net::{SocketAddr, SocketAddrV6};
    let ll: std::net::Ipv6Addr = "fe80::1".parse().unwrap();
    let mut c = NodeConfig::new(Params::regtest(), identity("scoped"));
    c.target_outbound = 0;
    c.seeds = vec![
        (
            SocketAddr::V6(SocketAddrV6::new(ll, 9333, 0, 2)),
            Some(identity("if2").address()),
        ),
        (
            SocketAddr::V6(SocketAddrV6::new(ll, 9333, 0, 3)),
            Some(identity("if3").address()),
        ),
    ];
    assert!(
        Node::start(c).is_ok(),
        "distinct interfaces must not collapse into one pin"
    );
}

// ---------------------------------------------------------------------------
// Low-work header gate
// ---------------------------------------------------------------------------

/// A branch with less work than ours costs only cheap header checks: its
/// PoW is never evaluated and its blocks are never fetched or stored.
#[test]
fn lower_work_branch_is_not_downloaded() {
    let a = node("a-lowwork");
    let b = node("b-lowwork");
    mine(&a, 5, identity("ra-lw").address());
    mine(&b, 3, identity("rb-lw").address());
    let b_first = b.with_state(|s| s.chain.block_at(1).unwrap().hash());
    connect(&a, &b);
    // b reorganises onto a's heavier chain (so sync has run both ways)...
    assert!(same_tip(&b, a.tip()));
    std::thread::sleep(Duration::from_millis(500));
    // ...but a never fetched b's lighter branch, and kept the peer.
    assert!(
        a.with_state(|s| !s.chain.contains(&b_first)),
        "lower-work block was stored"
    );
    assert_eq!(a.peers().len(), 1);
}

/// A lower-work branch longer than the buffer gets the peer disconnected,
/// not banned. Headers come from a raw client, one page at a time, taken
/// from another node's (lighter) chain.
#[test]
fn oversized_lower_work_branch_disconnects_without_ban() {
    let a = node_with("a-cap", |c| c.max_pending_headers = 2);
    let other = node("other-cap");
    mine(&a, 6, identity("ra-cap").address());
    mine(&other, 4, identity("rb-cap").address());
    let headers: Vec<BlockHeader> = other.with_state(|s| {
        (1..=4)
            .map(|h| s.chain.block_at(h).unwrap().header)
            .collect()
    });

    let (mut s, mut est) = raw_client(&a, "low-work-feeder");
    let mut dropped = false;
    for h in &headers {
        if est
            .send
            .write_record(&mut s, &Message::Headers(vec![h.clone()]).encode())
            .is_err()
        {
            dropped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        dropped || eventually(|| a.peers().is_empty()),
        "a dropped the feeder"
    );
    assert!(
        a.with_state(|s| !s.chain.contains(&headers[0].hash())),
        "nothing stored"
    );
    // Not banned: the same IP can complete a handshake again.
    let _ = raw_client(&a, "low-work-feeder-2");
}

/// Send messages on a raw connection, then wait for the node to answer a
/// ping (so everything before it has been processed).
fn send_and_sync(
    s: &mut TcpStream,
    est: &mut bqpcoin::net::handshake::Established,
    msgs: Vec<Message>,
    nonce: u64,
) {
    for m in msgs {
        est.send.write_record(s, &m.encode()).unwrap();
    }
    est.send
        .write_record(s, &Message::Ping(nonce).encode())
        .unwrap();
    loop {
        if Message::decode(&est.recv.read_record(s).unwrap()).unwrap() == Message::Pong(nonce) {
            break;
        }
    }
}

/// A block body nobody asked for (here: valid PoW, on a lower-work branch)
/// is ignored: it would otherwise bypass the header gate and cost PoW
/// evaluation and storage.
#[test]
fn unrequested_block_body_is_ignored() {
    let a = node("a-unreq");
    let other = node("other-unreq");
    mine(&a, 5, identity("ra-unreq").address());
    mine(&other, 2, identity("rb-unreq").address());
    let lighter = other.with_state(|s| s.chain.block_at(1).unwrap());
    let tip = a.tip();
    let (mut s, mut est) = raw_client(&a, "unreq-feeder");
    send_and_sync(&mut s, &mut est, vec![Message::Block(lighter.clone())], 1);
    assert!(
        a.with_state(|s| !s.chain.contains(&lighter.hash())),
        "block index unchanged"
    );
    assert_eq!(a.tip(), tip);
    assert_eq!(a.peers().len(), 1, "not a bannable offence");
}

/// Pages continuing a buffered lower-work branch are checked on their own:
/// the number of header checks equals the number of headers, whatever the
/// page size (re-checking the whole buffer per page would be quadratic).
#[test]
fn buffered_branch_is_checked_in_linear_work() {
    let other = node("other-linear");
    mine(&other, 6, identity("rb-linear").address());
    let headers: Vec<BlockHeader> = other.with_state(|s| {
        (1..=6)
            .map(|h| s.chain.block_at(h).unwrap().header)
            .collect()
    });
    for page in [1usize, 2, 3] {
        let a = node(&format!("a-linear-{page}"));
        mine(&a, 10, identity("ra-linear").address());
        let before = a.with_state(|s| s.chain.headers_prechecked());
        let (mut s, mut est) = raw_client(&a, &format!("linear-feeder-{page}"));
        let msgs = headers
            .chunks(page)
            .map(|c| Message::Headers(c.to_vec()))
            .collect();
        send_and_sync(&mut s, &mut est, msgs, 9);
        let checked = a.with_state(|s| s.chain.headers_prechecked()) - before;
        assert_eq!(checked, headers.len() as u64, "page size {page}");
        assert!(a.with_state(|s| !s.chain.contains(&headers[0].hash())));
    }
}

/// Like `send_and_sync`, but returns every message the node sent meanwhile.
fn send_and_collect(
    s: &mut TcpStream,
    est: &mut bqpcoin::net::handshake::Established,
    msgs: Vec<Message>,
    nonce: u64,
) -> Vec<Message> {
    for m in msgs {
        est.send.write_record(s, &m.encode()).unwrap();
    }
    est.send
        .write_record(s, &Message::Ping(nonce).encode())
        .unwrap();
    let mut seen = vec![];
    loop {
        let m = Message::decode(&est.recv.read_record(s).unwrap()).unwrap();
        if m == Message::Pong(nonce) {
            return seen;
        }
        seen.push(m);
    }
}

fn block_requests(msgs: &[Message], hash: &Hash512) -> usize {
    msgs.iter()
        .filter(|m| matches!(m, Message::GetBlocks(hs) if hs.contains(hash)))
        .count()
}

/// If a verification job fails internally (no result), the batch is not
/// verified: nothing is cached as PoW-verified, nothing is downloaded, and
/// the peer isn't blamed. Once verification works again, it recovers.
#[test]
fn internal_verification_failure_caches_nothing_and_blames_no_one() {
    let a = node("a-fault");
    let other = node("other-fault");
    mine(&other, 1, identity("rb-fault").address());
    let b1 = other.with_state(|s| s.chain.block_at(1).unwrap().header);
    let h = b1.hash();
    let (mut s, mut est) = raw_client(&a, "fault-feeder");

    bqpcoin::pow::inject_verification_fault(h, true);
    let seen = send_and_collect(
        &mut s,
        &mut est,
        vec![Message::Headers(vec![b1.clone()])],
        1,
    );
    bqpcoin::pow::inject_verification_fault(h, false);
    assert!(
        a.with_state(|st| !st.chain.is_pow_verified(&h)),
        "not marked verified"
    );
    assert_eq!(block_requests(&seen, &h), 0, "nothing scheduled");
    assert_eq!(a.peers().len(), 1, "peer not blamed");

    let seen = send_and_collect(&mut s, &mut est, vec![Message::Headers(vec![b1])], 2);
    assert!(a.with_state(|st| st.chain.is_pow_verified(&h)));
    assert_eq!(
        block_requests(&seen, &h),
        1,
        "recovers once verification works"
    );
}

/// Announcing the same valid header twice before its body arrives costs one
/// PoW verification and one body request.
#[test]
fn repeated_announcement_is_verified_and_requested_once() {
    let a = node("a-dup");
    let other = node("other-dup");
    mine(&other, 1, identity("rb-dup").address());
    let block = other.with_state(|s| s.chain.block_at(1).unwrap());
    let h = block.hash();
    let (mut s, mut est) = raw_client(&a, "dup-feeder");
    let before = a.pow_headers_verified();
    let seen = send_and_collect(
        &mut s,
        &mut est,
        vec![
            Message::Headers(vec![block.header.clone()]),
            Message::Headers(vec![block.header.clone()]),
        ],
        1,
    );
    assert_eq!(a.pow_headers_verified() - before, 1, "one PoW verification");
    assert_eq!(block_requests(&seen, &h), 1, "one body request");
    // Delivering the body completes it.
    send_and_collect(&mut s, &mut est, vec![Message::Block(block)], 2);
    assert!(a.with_state(|st| st.chain.contains(&h)));
}

/// The reviewer's scenario, scaled down through `download_window`: our
/// branch has 4 blocks after the fork, the peer's has 5 at the same
/// difficulty, served in pages of 2, 2 and 1. The first two pages only tie
/// our work and are buffered; the fifth header overtakes it, one block
/// beyond the window. The node must not drop the peer: it schedules the
/// whole verified branch, fetches through the window, then the backlog,
/// and reorganises.
#[test]
fn heavier_fork_longer_than_download_window_drains() {
    let a = node_with("a-window", |c| c.download_window = 4);
    let other = node("other-window");
    mine(&a, 4, identity("ra-window").address());
    mine(&other, 5, identity("rb-window").address());
    let blocks: Vec<Block> =
        other.with_state(|s| (1..=5).map(|h| s.chain.block_at(h).unwrap()).collect());
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
    let by_hash: std::collections::HashMap<Hash512, Block> =
        blocks.iter().map(|b| (b.hash(), b.clone())).collect();

    let (mut s, mut est) = raw_client(&a, "window-feeder");
    let pages = vec![
        Message::Headers(headers[0..2].to_vec()),
        Message::Headers(headers[2..4].to_vec()),
        Message::Headers(headers[4..5].to_vec()),
    ];
    let mut requested = send_and_collect(&mut s, &mut est, pages, 1);
    let mut max_batch = 0;
    let mut nonce = 2;
    // Serve every requested body until the node has nothing outstanding.
    loop {
        let wanted: Vec<Hash512> = requested
            .iter()
            .filter_map(|m| match m {
                Message::GetBlocks(hs) => Some(hs.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        if wanted.is_empty() {
            break;
        }
        max_batch = max_batch.max(wanted.len());
        let bodies = wanted
            .iter()
            .map(|h| Message::Block(by_hash[h].clone()))
            .collect();
        requested = send_and_collect(&mut s, &mut est, bodies, nonce);
        nonce += 1;
    }
    assert!(
        max_batch <= 4,
        "never more than the window outstanding ({max_batch})"
    );
    assert_eq!(
        a.tip(),
        (5, headers[4].hash()),
        "reorganised onto the heavier fork"
    );
    assert_eq!(a.peers().len(), 1, "peer kept");
}

// ---------------------------------------------------------------------------
// Eclipse resistance: claim correction, block-relay-only, feelers, eviction
// ---------------------------------------------------------------------------

/// Connect fresh nodes to `target` until one's announced address is stored
/// (and therefore relayed). On loopback every address shares one
/// address-book bucket, so a later newcomer can land on an occupied slot
/// and be dropped. That is correct behaviour, but a test must not depend
/// on it. A newcomer that wasn't stored is disconnected before the next
/// try, so `target`'s peer set (and so its relay choices) ends up as if the
/// first one had been stored. Returns that node (keep it alive) and its
/// address.
fn announce_newcomer(target: &Node, tag: &str) -> (Node, std::net::SocketAddr) {
    for i in 0..16 {
        let n = node(&format!("{tag}-{i}"));
        connect(&n, target);
        let at = n.local_addr().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if target.known_address(&at).is_some() {
                return (n, at);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let id = n.node_id();
        drop(n);
        assert!(eventually(|| !has_peer(target, id)));
    }
    panic!("no newcomer address was stored");
}

/// Start a node with a data dir whose address book is pre-seeded with
/// `entries` (as if learned from gossip).
fn node_with_book(
    tag: &str,
    entries: Vec<bqpcoin::net::addrman::PeerAddr>,
    f: impl FnOnce(&mut NodeConfig),
) -> (Node, std::path::PathBuf) {
    use bqpcoin::net::addrman::AddrBook;
    use bqpcoin::net::node::load_or_create_identity;
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-{tag}-{}", u64::from_le_bytes(rnd)));
    let params = Params::regtest();
    let id = load_or_create_identity(&dir, &params).unwrap();
    let mut book = AddrBook::new(true);
    for pa in entries {
        book.add(pa, "10.99.0.1".parse().unwrap(), now_secs());
    }
    std::fs::write(dir.join("peers.dat"), book.encode()).unwrap();
    let mut c = NodeConfig::new(params, id);
    c.data_dir = Some(dir.clone());
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.target_outbound = 0;
    c.target_block_relay = 0;
    c.feeler_interval = None;
    f(&mut c);
    (Node::start(c).unwrap(), dir)
}

/// Gossip named a synthetic identity for an honest, never-verified
/// address. The first dial meets the real (authenticated) identity: the
/// false claim is corrected without charging the address, and the next dial
/// connects right away instead of waiting out a retry backoff.
#[test]
fn false_gossip_claim_is_corrected_and_peer_reached() {
    use bqpcoin::net::addrman::PeerAddr;
    let honest = node("honest-claim");
    let ep = honest.local_addr().unwrap();
    let lie = PeerAddr {
        addr: ep,
        node_id: Some(identity("synthetic").address()),
        last_seen: now_secs(),
    };
    let (b, dir) = node_with_book("claim", vec![lie], |c| c.target_outbound = 1);
    assert!(
        eventually(|| has_peer(&b, honest.node_id())),
        "reached despite the false claim"
    );
    let (pa, verified, _) = b.address_status(&ep).unwrap();
    assert_eq!(pa.node_id, Some(honest.node_id()));
    assert!(verified);
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A real block-relay-only outbound connection: flagged on both sides,
/// carries blocks, not transactions. A full-relay peer is the control.
#[test]
fn block_relay_only_links_carry_blocks_not_transactions() {
    let a = node("a-br");
    let full = node("full-br");
    connect(&full, &a);
    let b = node_with("b-br", |c| {
        c.target_block_relay = 1;
        c.seeds = vec![(a.local_addr().unwrap(), Some(a.node_id()))];
    });
    assert!(eventually(|| has_peer(&b, a.node_id())));
    assert!(b.peers()[0].block_relay_only && !b.peers()[0].inbound);
    assert!(eventually(|| a
        .peers()
        .iter()
        .any(|p| p.identity == b.node_id() && p.block_relay_only)));

    let alice = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f);
    mine(&a, 3, alice.primary_address());
    assert!(same_tip(&b, a.tip()), "blocks flow");
    assert!(same_tip(&full, a.tip()));

    let tx = a
        .with_state(|s| alice.pay(&s.chain, identity("payee").address(), COIN, 0))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    assert!(
        full.wait_until(WAIT, |s| s.mempool.contains(&txid)),
        "control peer gets the tx"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        b.with_state(|s| !s.mempool.contains(&txid)),
        "block-relay peer doesn't"
    );
}

/// Address and transaction gossip skip a peer that declared its link
/// block-relay-only, including gossip that happens *before* its `Version`
/// arrives: an inbound peer isn't registered for any broadcast until it has
/// declared its relay mode. Raw clients advertise no listening address, so
/// the node's address book is empty when `d` arrives and `d` is always
/// stored fresh: the relay decision is deterministic.
#[test]
fn block_relay_only_peer_gets_no_address_or_tx_gossip() {
    let a = node("a-br2");
    // Handshake done, relay mode not yet declared.
    let (mut sb, mut eb) = raw_client_mode(&a, "raw-block-relay", None);
    let (mut sf, mut ef) = raw_client(&a, "raw-full-relay");
    assert!(
        eventually(|| a.peers().len() == 1),
        "only the declared peer is registered"
    );

    // Both broadcast paths run before the block-relay peer declares itself:
    // a newcomer announces its address, and a transaction is announced.
    let d = node("d-br2");
    connect(&d, &a);
    let d_addr = d.local_addr().unwrap();
    assert!(eventually(|| a.known_address(&d_addr).is_some()));
    let alice = Wallet::from_seed([3; 64], SigScheme::SlhDsaShake128f);
    let bob = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128f);
    mine(&a, 1, bob.primary_address());
    mine(&a, 3, alice.primary_address());
    let tx = a
        .with_state(|s| alice.pay(&s.chain, identity("payee2").address(), COIN, 0))
        .unwrap();
    let txid = a.submit_tx(tx).unwrap();
    let full_seen = send_and_collect(&mut sf, &mut ef, vec![], 2);

    // Now it declares block-relay-only, and more gossip follows.
    let before = send_and_collect(&mut sb, &mut eb, vec![raw_version(true)], 1);
    assert!(
        matches!(before.first(), Some(Message::Version { .. })),
        "our Version comes first"
    );
    assert!(eventually(|| a
        .peers()
        .iter()
        .filter(|p| p.block_relay_only)
        .count()
        == 1));
    let (_es, e_addr) = announce_newcomer(&a, "e-br2");
    let tx2 = a
        .with_state(|s| bob.pay(&s.chain, identity("payee3").address(), COIN, 0))
        .unwrap();
    let txid2 = a.submit_tx(tx2).unwrap();
    let full_seen: Vec<Message> = full_seen
        .into_iter()
        .chain(send_and_collect(&mut sf, &mut ef, vec![], 3))
        .collect();
    let block_seen: Vec<Message> = before
        .into_iter()
        .chain(send_and_collect(&mut sb, &mut eb, vec![], 2))
        .collect();

    let got_addr = |msgs: &[Message], at| {
        msgs.iter()
            .any(|m| matches!(m, Message::Addr(l) if l.iter().any(|p| p.addr == at)))
    };
    let got_inv = |msgs: &[Message], id| {
        msgs.iter()
            .any(|m| matches!(m, Message::InvTx(ids) if ids.contains(&id)))
    };
    assert!(
        got_addr(&full_seen, d_addr) && got_inv(&full_seen, txid),
        "full-relay peer gets gossip"
    );
    assert!(
        got_addr(&full_seen, e_addr) && got_inv(&full_seen, txid2),
        "full-relay peer gets later gossip too"
    );
    assert!(
        !block_seen
            .iter()
            .any(|m| matches!(m, Message::Addr(_) | Message::InvTx(_))),
        "block-relay peer gets no gossip, before or after declaring"
    );
}

/// We dial a full-relay outbound connection to a raw responder that
/// declares `wants_no_gossip` in its `Version`, after both kinds of gossip
/// have been triggered while its `Version` is still pending, then once
/// more after it. Returns (messages before its `Version`, after it).
fn outbound_gossip_with_responder(
    tag: &str,
    wants_no_gossip: bool,
) -> (Vec<Message>, Vec<Message>) {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let raw_addr = listener.local_addr().unwrap();
    let raw_id = identity(&format!("raw-responder-{tag}"));
    let c = node(&format!("c-{tag}"));
    let b = node_with(&format!("b-{tag}"), |cfg| {
        cfg.target_outbound = 1;
        cfg.seeds = vec![
            (raw_addr, Some(raw_id.address())),
            (c.local_addr().unwrap(), Some(c.node_id())),
        ];
    });
    let alice = Wallet::from_seed([4; 64], SigScheme::SlhDsaShake128f);
    let bob = Wallet::from_seed([6; 64], SigScheme::SlhDsaShake128f);
    mine(&b, 1, bob.primary_address());
    mine(&b, 3, alice.primary_address());

    let (mut s, _) = listener.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let params = Params::regtest();
    let cfg = HandshakeConfig {
        identity: &raw_id,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut est = handshake::respond(&mut s, &cfg).unwrap();
    assert!(eventually(|| has_peer(&b, raw_id.address())));

    // Our Version is still pending: an inbound newcomer's address is
    // relayed, and a transaction is announced.
    let d = node(&format!("d-{tag}"));
    connect(&d, &b);
    let d_addr = d.local_addr().unwrap();
    assert!(eventually(|| b.known_address(&d_addr).is_some()));
    let tx = b
        .with_state(|st| alice.pay(&st.chain, identity("payee4").address(), COIN, 0))
        .unwrap();
    b.submit_tx(tx).unwrap();
    std::thread::sleep(Duration::from_millis(300));

    // Now declare our preference (Version must come first, so this is also
    // our first message). Everything b queued for us before processing it
    // arrives before the Pong.
    let before = send_and_collect(&mut s, &mut est, vec![raw_version(wants_no_gossip)], 1);
    assert!(
        matches!(
            before.first(),
            Some(Message::Version {
                block_relay_only: false,
                ..
            })
        ),
        "b opened a full-relay link"
    );

    // Both kinds of gossip again, after the declaration.
    let _es = announce_newcomer(&b, &format!("e-{tag}"));
    let tx2 = b
        .with_state(|st| bob.pay(&st.chain, identity("payee5").address(), COIN, 0))
        .unwrap();
    b.submit_tx(tx2).unwrap();
    let after = send_and_collect(&mut s, &mut est, vec![], 3);

    // Either way the slot stays our full-relay one: no extra dial.
    std::thread::sleep(Duration::from_millis(1000));
    let out: Vec<_> = b.peers().into_iter().filter(|p| !p.inbound).collect();
    assert_eq!(out.len(), 1, "no extra full-relay dial: {out:?}");
    assert_eq!(out[0].identity, raw_id.address());
    assert!(!out[0].block_relay_only, "still our full-relay slot");
    assert!(!has_peer(&b, c.node_id()));
    (before, after)
}

fn has_gossip(msgs: &[Message]) -> (bool, bool) {
    (
        msgs.iter().any(|m| matches!(m, Message::Addr(_))),
        msgs.iter().any(|m| matches!(m, Message::InvTx(_))),
    )
}

/// The slot an outbound connection fills is ours: a responder that
/// declares block-relay-only doesn't turn our full-relay slot into a
/// block-relay one (which would make us dial another full-relay peer). Its
/// preference is honoured: it gets no address or transaction gossip,
/// neither while its `Version` is pending nor after it.
#[test]
fn responder_cannot_change_outbound_slot_type() {
    let (before, after) = outbound_gossip_with_responder("slot-nogossip", true);
    assert_eq!(
        has_gossip(&before),
        (false, false),
        "nothing before its Version"
    );
    assert_eq!(
        has_gossip(&after),
        (false, false),
        "nor after it asked for none"
    );
}

/// Control: outbound gossip waits for the responder's `Version`, and then
/// starts if the responder wants it.
#[test]
fn outbound_gossip_starts_after_responder_version() {
    let (before, after) = outbound_gossip_with_responder("slot-gossip", false);
    // b answers our Version with its locator (`GetHeaders`): what it sent
    // before that, it queued before processing our Version.
    let answered = before
        .iter()
        .position(|m| matches!(m, Message::GetHeaders { .. }))
        .expect("b answered our Version");
    assert_eq!(
        has_gossip(&before[..answered]),
        (false, false),
        "nothing before its Version"
    );
    // Processing it, b announced its pool (the transaction queued while
    // gossip was off), so it isn't lost to us.
    assert!(
        before[answered..]
            .iter()
            .any(|m| matches!(m, Message::InvTx(_))),
        "the pool announced once gossip started"
    );
    assert_eq!(has_gossip(&after), (true, true), "both kinds once it asked");
}

/// A feeler tests an unverified address, promotes it to the tried table,
/// and disconnects.
#[test]
fn feeler_verifies_and_promotes_then_disconnects() {
    use bqpcoin::net::addrman::PeerAddr;
    let h = node("feeler-target");
    let ep = h.local_addr().unwrap();
    let entry = PeerAddr {
        addr: ep,
        node_id: Some(h.node_id()),
        last_seen: now_secs(),
    };
    let (a, dir) = node_with_book("feeler", vec![entry], |c| {
        c.feeler_interval = Some(Duration::from_millis(100));
    });
    assert!(!a.address_status(&ep).unwrap().2, "starts in the new table");
    assert!(
        eventually(|| a.address_status(&ep).is_some_and(|(_, v, t)| v && t)),
        "verified and tried"
    );
    assert!(
        eventually(|| a.peers().is_empty() && h.peers().is_empty()),
        "feeler disconnected"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

fn connect_in_order(a: &Node, tags: &[&str]) -> Vec<Node> {
    tags.iter()
        .map(|t| {
            let p = node(t);
            connect(&p, a);
            assert!(eventually(|| has_peer(a, p.node_id())));
            std::thread::sleep(Duration::from_millis(20)); // distinct ages
            p
        })
        .collect()
}

/// With inbound slots full, a newcomer (after its handshake) evicts the
/// youngest unprotected inbound peer.
#[test]
fn full_node_evicts_for_newcomer() {
    let a = node_with("a-evict", |c| c.max_inbound = 4);
    let ps = connect_in_order(&a, &["p1-ev", "p2-ev", "p3-ev", "p4-ev"]);
    let p5 = node("p5-ev");
    connect(&p5, &a);
    assert!(eventually(
        || has_peer(&a, p5.node_id()) && !has_peer(&a, ps[3].node_id())
    ));
    assert_eq!(a.peers().len(), 4);
}

/// A feeler (or any client that hangs up after the handshake, or never
/// sends `Version`) never takes an inbound slot, so it can't evict an
/// established peer from a full node.
#[test]
fn feeler_never_evicts_established_inbound_peers() {
    use bqpcoin::net::addrman::PeerAddr;
    let a = node_with("a-feel-evict", |c| c.max_inbound = 2);
    let ps = connect_in_order(&a, &["r1-fe", "r2-fe"]);
    let ep = a.local_addr().unwrap();
    let entry = PeerAddr {
        addr: ep,
        node_id: Some(a.node_id()),
        last_seen: now_secs(),
    };
    let (f, dir) = node_with_book("feeler-evict", vec![entry], |c| {
        c.feeler_interval = Some(Duration::from_millis(100));
    });
    assert!(
        eventually(|| f.address_status(&ep).is_some_and(|(_, v, t)| v && t)),
        "the feeler completed its handshake"
    );
    // Also a client that completes the handshake and then says nothing.
    let silent = raw_client_mode(&a, "silent-fe", None);
    std::thread::sleep(Duration::from_millis(500));
    let ids: Vec<_> = a.peers().iter().map(|p| p.identity).collect();
    assert_eq!(ids.len(), 2, "{ids:?}");
    for p in &ps {
        assert!(has_peer(&a, p.node_id()), "established peer kept");
    }
    drop(silent);
    drop(f);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--max-outbound 0` means no automatic connections at all: not from the
/// address book, seeds, block-relay-only slots or feelers.
#[test]
fn max_outbound_zero_dials_nothing() {
    use bqpcoin::net::addrman::PeerAddr;
    let h = node("h-zero");
    let ep = h.local_addr().unwrap();
    let entry = PeerAddr {
        addr: ep,
        node_id: Some(h.node_id()),
        last_seen: now_secs(),
    };
    let (a, dir) = node_with_book("zero", vec![entry], |c| {
        // Everything on, as by default, then the operator's limit.
        c.target_outbound = 8;
        c.target_block_relay = 2;
        c.feeler_interval = Some(Duration::from_millis(100));
        c.seeds = vec![(ep, Some(h.node_id()))];
        c.set_max_outbound(0);
    });
    std::thread::sleep(Duration::from_millis(1500));
    assert!(a.peers().is_empty() && h.peers().is_empty());
    assert!(!a.address_status(&ep).unwrap().1, "never dialled");
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A peer that recently gave us a new block is protected from eviction.
#[test]
fn recent_block_relayer_survives_eviction() {
    let a = node_with("a-evict2", |c| c.max_inbound = 4);
    let ps = connect_in_order(&a, &["q1-ev", "q2-ev", "q3-ev", "q4-ev"]);
    // q4, the youngest, delivers a new tip.
    ps[3].mine_block(identity("q4-reward").address()).unwrap();
    assert!(same_tip(&a, ps[3].tip()));
    let q5 = node("q5-ev");
    connect(&q5, &a);
    assert!(eventually(
        || has_peer(&a, q5.node_id()) && !has_peer(&a, ps[2].node_id())
    ));
    assert!(has_peer(&a, ps[3].node_id()), "block relayer kept");
    assert_eq!(a.peers().len(), 4);
}

/// Relaying a claim whose proof doesn't verify is misbehaviour, like a
/// forged signature: the proof is bound to the txid and the snapshot is
/// fixed, so no race explains it, and each one costs the node a
/// verification. The peer is dropped and its IP refused.
#[test]
fn relaying_an_invalid_claim_gets_the_peer_banned() {
    use bqpcoin::snapshot::{
        BtcOutPoint, ClaimVariant, OutputKind, SnapshotEntry, snapshot_proof, snapshot_root,
    };
    use bqpcoin::tx::{CLAIM_TX_VERSION, Claim};
    let entry = SnapshotEntry {
        outpoint: BtcOutPoint {
            txid: [3; 32],
            vout: 0,
        },
        kind: OutputKind::P2wpkh,
        hash: [7; 20],
        value: COIN,
    };
    let mut params = Params::regtest();
    params.snapshot_root = Some(snapshot_root(&[entry]));
    let node_params = params.clone();
    let a = node_with("a-claim", move |c| c.params = node_params);
    // The client shares the node's rules, so only the ban can refuse it.
    let (mut s, mut est) = raw_client_with(&a, "claim-spammer", Some(false), &params);
    let tx = Transaction {
        version: CLAIM_TX_VERSION,
        inputs: vec![],
        outputs: vec![TxOut {
            value: COIN - 1000,
            address: identity("x").address(),
        }],
        lock_time: 0,
        claim: Some(Claim {
            entry,
            variant: ClaimVariant::CompressedKey,
            path: snapshot_proof(&[entry], 0),
            proof: vec![1, 2, 3],
        }),
    };
    est.send
        .write_record(&mut s, &Message::Tx(tx).encode())
        .unwrap();
    let mut closed = false;
    for _ in 0..200 {
        if est.recv.read_record(&mut s).is_err() {
            closed = true;
            break;
        }
    }
    assert!(closed, "the peer was not dropped");
    assert!(eventually(|| a.peers().is_empty()));
    let me = identity("claim-spammer-2");
    let cfg = HandshakeConfig {
        identity: &me,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut s2 = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(
        handshake::initiate(&mut s2, &cfg, None).is_err(),
        "the IP is banned"
    );
}

/// Nodes with the same network name but different snapshots (so different
/// consensus rules) can't connect: the handshake commits to the network ID,
/// which includes the consensus digest. They would otherwise relay claims
/// the other side rejects, and ban each other for it.
#[test]
fn nodes_on_different_snapshots_dont_connect() {
    let a = node_with("a-snap", |c| {
        c.params.snapshot_root = Some(Hash512([1; 64]))
    });
    let b = node_with("b-snap", |c| {
        c.params.snapshot_root = Some(Hash512([2; 64]))
    });
    assert!(
        a.connect(b.local_addr().unwrap(), Some(b.node_id()))
            .is_err()
    );
    let c = node_with("c-snap", |c| {
        c.params.snapshot_root = Some(Hash512([1; 64]))
    });
    a.connect(c.local_addr().unwrap(), Some(c.node_id()))
        .unwrap();
    assert!(eventually(|| has_peer(&a, c.node_id())));
}

// ---------------------------------------------------------------------------
// Relay is bounded by bytes (PR #10 review)
// ---------------------------------------------------------------------------

/// Put a transaction in `n`'s pool; returns its id.
fn pool_a_tx(n: &Node) -> Hash512 {
    let alice = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f);
    mine(n, 3, alice.primary_address());
    let tx = n
        .with_state(|s| alice.pay(&s.chain, reward(), COIN, 1_000))
        .unwrap();
    n.submit_tx(tx).unwrap()
}

/// Send `msgs` and then `Ping(nonce)`; return what arrives before the pong.
fn exchange(
    s: &mut TcpStream,
    est: &mut bqpcoin::net::handshake::Established,
    msgs: &[Message],
    nonce: u64,
) -> Vec<Message> {
    for m in msgs.iter().chain([&Message::Ping(nonce)]) {
        est.send.write_record(s, &m.encode()).unwrap();
    }
    let mut got = vec![];
    loop {
        match Message::decode(&est.recv.read_record(s).unwrap()).unwrap() {
            Message::Pong(n) if n == nonce => return got,
            m => got.push(m),
        }
    }
}

/// A `GetTxs` naming one transaction many times gets it once.
#[test]
fn repeated_tx_requests_are_answered_once() {
    use bqpcoin::net::message::MAX_INV;
    let a = node("a-dedupe");
    let txid = pool_a_tx(&a);
    let (mut s, mut est) = raw_client(&a, "repeater");
    let missing = Hash512([9; 64]);
    let mut ids = vec![txid; MAX_INV - 2];
    ids.extend([missing, missing]);
    let got = exchange(&mut s, &mut est, &[Message::GetTxs(ids)], 1);
    let txs: Vec<Hash512> = got
        .iter()
        .filter_map(|m| match m {
            Message::Tx(t) => Some(t.txid()),
            _ => None,
        })
        .collect();
    assert_eq!(txs, [txid]);
    assert!(got.contains(&Message::NotFound(vec![missing])), "{got:?}");
}

/// A peer that keeps asking for a transaction and never reads holds at
/// most its byte budget in our memory, and is dropped once stalled.
#[test]
fn a_stalled_reader_holds_at_most_its_send_budget() {
    const BUDGET: usize = 256 * 1024;
    let a = node_with("a-stall", |c| {
        c.send_budget = BUDGET;
        c.send_stall_timeout = Duration::from_secs(2);
    });
    let txid = pool_a_tx(&a);
    let tx_len = a.with_state(|s| {
        Message::Tx(s.mempool.get(&txid).unwrap().clone())
            .encode()
            .len()
    });
    let (mut s, mut est) = raw_client(&a, "staller");
    assert!(eventually(|| a.peers().len() == 1));
    let id = a.peers()[0].id;
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    // Never read; ask for ~70 MB of replies, one request at a time (each
    // request is deduplicated on its own, so they all count).
    let req = Message::GetTxs(vec![txid]).encode();
    let mut peak = 0;
    for _ in 0..4000 {
        if est.send.write_record(&mut s, &req).is_err() {
            break;
        }
        if let Some((bytes, _)) = a.send_queue(id) {
            peak = peak.max(bytes);
        }
    }
    assert!(
        eventually(|| match a.send_queue(id) {
            Some((bytes, _)) => {
                peak = peak.max(bytes);
                false
            }
            None => true,
        }),
        "the stalled peer was dropped"
    );
    assert!(peak <= BUDGET, "{peak} queued bytes");
    assert!(peak + tx_len > BUDGET, "the queue filled up ({peak})");
    // Dropped, not banned.
    let (mut s, mut est) = raw_client(&a, "staller");
    exchange(&mut s, &mut est, &[], 2);
}

/// Backpressure, not a disconnect, for a peer that reads its answers: with
/// a one-byte budget every message goes alone, and all of them arrive.
#[test]
fn a_reading_peer_is_served_beyond_its_send_budget() {
    let a = node_with("a-tiny-budget", |c| c.send_budget = 1);
    let hashes: Vec<Hash512> = (0..16).map(|_| a.mine_block(reward()).unwrap()).collect();
    let (mut s, mut est) = raw_client(&a, "reader");
    let got = exchange(&mut s, &mut est, &[Message::GetBlocks(hashes.clone())], 3);
    let blocks: Vec<Hash512> = got
        .iter()
        .filter_map(|m| match m {
            Message::Block(b) => Some(b.hash()),
            _ => None,
        })
        .collect();
    assert_eq!(blocks, hashes);
    assert_eq!(a.peers().len(), 1);
}

/// A public network's peer rules, and `--local-peers` relaxing them. A
/// peer gossips a's loopback address straight to c (a raw `Addr`, so no
/// relay can drop it first). Under the testnet's rules c refuses it,
/// neither keeping nor dialling it; with local peers allowed it keeps it
/// and dials a.
#[test]
fn local_peers_relax_a_public_networks_peer_rules() {
    use bqpcoin::net::addrman::PeerAddr;
    // The testnet's rules, with fast identities and handshake work so the
    // test needn't pay for 192s signing (the peer rules are the node's).
    let mut params = Params::testnet();
    params.p2p_identity_scheme = SigScheme::SlhDsaShake128f;
    params.p2p_puzzle_bits = 4;
    let start = |tag: &str, local: bool| {
        let mut c = NodeConfig::new(params.clone(), identity(tag));
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        c.target_outbound = 2;
        c.feeler_interval = None;
        if local {
            c.allow_local_peers();
        }
        Node::start(c).unwrap()
    };
    for local in [false, true] {
        let tag = |t: &str| format!("lp-{t}-{local}");
        let a = start(&tag("a"), local);
        let c = start(&tag("c"), local);
        let a_addr = a.local_addr().unwrap();
        let (mut s, mut est) = raw_client_with(&c, &tag("gossip"), Some(false), &params);
        let gossip = Message::Addr(vec![PeerAddr {
            addr: a_addr,
            node_id: Some(a.node_id()),
            last_seen: now_secs(),
        }]);
        est.send.write_record(&mut s, &gossip.encode()).unwrap();
        // The Pong to this Ping comes after c has processed the Addr.
        est.send
            .write_record(&mut s, &Message::Ping(1).encode())
            .unwrap();
        while Message::decode(&est.recv.read_record(&mut s).unwrap()).unwrap() != Message::Pong(1) {
        }
        if local {
            assert!(c.known_address(&a_addr).is_some(), "kept");
            assert!(eventually(|| has_peer(&c, a.node_id())), "and dialled");
        } else {
            assert!(
                c.known_address(&a_addr).is_none(),
                "a loopback address refused"
            );
            std::thread::sleep(Duration::from_secs(2));
            assert!(!has_peer(&c, a.node_id()), "and never dialled");
        }
    }
}

/// `--local-peers` also lifts the one-outbound-peer-per-network-group rule:
/// told of two loopback peers (both in 127.0/16), a node keeps outbound
/// connections to both at once. With only loopback addresses accepted, it
/// would stop at one.
///
/// The two are gossiped one at a time. Both fall in one bucket of the
/// address book's new table, where they share a slot 1 time in 16 (the
/// bucket's size, under c's random key) and the second is dropped. Once c
/// has connected to a, a moves to the tried table, so b always finds room.
#[test]
fn local_peers_allow_two_outbound_loopback_peers() {
    use bqpcoin::net::addrman::PeerAddr;
    let mut params = Params::testnet();
    params.p2p_identity_scheme = SigScheme::SlhDsaShake128f;
    params.p2p_puzzle_bits = 4;
    let start = |tag: &str, outbound: usize| {
        let mut c = NodeConfig::new(params.clone(), identity(tag));
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        c.target_outbound = outbound;
        c.feeler_interval = None;
        c.allow_local_peers();
        Node::start(c).unwrap()
    };
    let a = start("lp2-a", 0);
    let b = start("lp2-b", 0);
    let c = start("lp2-c", 2);
    let (mut s, mut est) = raw_client_with(&c, "lp2-gossip", Some(false), &params);
    let outbound_to = |n: &Node| {
        c.peers()
            .iter()
            .any(|p| p.identity == n.node_id() && !p.inbound)
    };
    // Gossip one address and wait until c has processed it (a ping sent
    // after it is answered in order).
    let mut gossip = |n: &Node, nonce: u64| {
        let msg = Message::Addr(vec![PeerAddr {
            addr: n.local_addr().unwrap(),
            node_id: Some(n.node_id()),
            last_seen: now_secs(),
        }]);
        est.send.write_record(&mut s, &msg.encode()).unwrap();
        est.send
            .write_record(&mut s, &Message::Ping(nonce).encode())
            .unwrap();
        while Message::decode(&est.recv.read_record(&mut s).unwrap()).unwrap()
            != Message::Pong(nonce)
        {}
    };
    gossip(&a, 1);
    assert!(eventually(|| outbound_to(&a)), "c dials a");
    gossip(&b, 2);
    assert!(
        eventually(|| outbound_to(&a) && outbound_to(&b)),
        "two outbound peers in one network group"
    );
}
