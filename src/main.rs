use bqpcoin::miner::{build_template, mine};
use bqpcoin::*;
use std::time::Instant;

fn parse_scheme(s: &str) -> Option<SigScheme> {
    match s {
        "128f" => Some(SigScheme::SlhDsaShake128f),
        "128s" => Some(SigScheme::SlhDsaShake128s),
        "192s" => Some(SigScheme::SlhDsaShake192s),
        "256s" => Some(SigScheme::SlhDsaShake256s),
        _ => None,
    }
}

fn usage() -> ! {
    eprintln!(
        "bqpcoin — a hash-based post-quantum blockchain (assumes P = BQP)

USAGE:
    bqpcoin demo   [--scheme 128f|128s|192s|256s] [--blocks N]
    bqpcoin keygen [--scheme 128f|128s|192s|256s]
    bqpcoin params
    bqpcoin pow-bench [--evals N]
    bqpcoin node   [--network regtest|main] [--listen HOST:PORT]
                   [--connect [NODEID@]HOST:PORT]... [--seed [NODEID@]HOST:PORT]...
                   [--max-outbound N] [--datadir DIR] [--identity-seed TEXT]
                   [--mine-to ADDRESS [--mine-every SECS]] [--verbose]

    NODEID is a peer's bqp1… identity address. When given, the peer must
    prove it holds that identity (defeats man-in-the-middle); without it
    the identity is learned on first use. With --datadir the chain and the
    node identity persist across restarts; without it everything is in memory.

    Peer discovery keeps up to --max-outbound (default 10) outbound peers:
    8 full-relay and 2 block-relay-only (block-relay-only peers are at most
    half of N). It also makes a short feeler connection every 2 minutes.
    --max-outbound 0 disables all automatic connections, feelers included.
    Peers are dialled from the address book with their identities pinned.
    --seed adds bootstrap peers; --connect dials a peer immediately. With
    --datadir the address book and last outbound peers also persist."
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("node") {
        return run_node(&args[1..]);
    }
    let mut scheme = SigScheme::SlhDsaShake256s;
    let mut blocks = 5u32;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--scheme" => {
                scheme = it
                    .next()
                    .and_then(|s| parse_scheme(s))
                    .unwrap_or_else(|| usage())
            }
            "--blocks" | "--evals" => {
                blocks = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage())
            }
            _ => usage(),
        }
    }
    match args.first().map(String::as_str) {
        Some("demo") => demo(scheme, blocks.max(3)),
        Some("keygen") => keygen(scheme),
        Some("params") => params(),
        Some("pow-bench") => pow_bench(blocks.max(1)),
        _ => usage(),
    }
}

fn keygen(scheme: SigScheme) {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).expect("OS randomness unavailable");
    let w = Wallet::from_seed(seed, scheme);
    println!("scheme:  {}", scheme.name());
    println!("seed:    {}", bqpcoin::hash::to_hex(&seed));
    println!("address: {}", w.primary_address());
    println!("\nKeep the seed secret. It is the only thing needed to restore the wallet.");
}

fn params() {
    for p in [Params::mainnet(), Params::regtest()] {
        println!("{}", p.network);
        println!("  chain id:          {}", &p.chain_id().to_hex()[..32]);
        println!(
            "  spendable schemes: {:?}",
            p.allowed_schemes
                .iter()
                .map(|s| s.name())
                .collect::<Vec<_>>()
        );
        println!(
            "  max block size:    {} MiB",
            p.max_block_bytes / (1024 * 1024)
        );
        println!(
            "  block spacing:     {} s, retarget every {}",
            p.target_spacing_secs, p.retarget_interval
        );
        println!(
            "  PoW:               {} MiB scratchpad, {} sequential SHAKE256 calls",
            p.pow.memory_bytes() / (1024 * 1024),
            p.pow.sequential_hashes()
        );
        println!(
            "  launch difficulty: ~{} PoW evaluations per block (floor ~{})",
            bqpcoin::block::work_for_target(p.genesis_target),
            bqpcoin::block::work_for_target(p.pow_limit)
        );
        println!(
            "  subsidy:           {} BQP, halving every {}",
            p.initial_subsidy / COIN,
            p.halving_interval
        );
    }
    println!("\nsignature schemes:");
    for s in SigScheme::ALL {
        let sig = match s.one_time_signature_len() {
            Some(one_time) => format!("{one_time:>6} B one-time, {} B fallback", s.signature_len()),
            None => format!("{:>6} B", s.signature_len()),
        };
        println!(
            "  {:36} pk {:>3} B   sig {sig}",
            s.name(),
            s.public_key_len()
        );
    }
}

fn demo(scheme: SigScheme, blocks: u32) {
    let params = Params::regtest();
    let t0 = params.genesis_time;
    let mut chain = Chain::new(params);
    let mut pool = Mempool::new();
    println!(
        "network {} | genesis {}",
        chain.params().network,
        &chain.tip().to_hex()[..24]
    );

    let t = Instant::now();
    let alice = Wallet::from_seed([0xA1; 64], scheme);
    let bob = Wallet::from_seed([0xB0; 64], scheme);
    println!("{} keygen x2: {:?}", scheme.name(), t.elapsed());
    println!("alice {}", alice.primary_address());
    println!("bob   {}", bob.primary_address());

    let mine_one = |chain: &mut Chain, pool: &mut Mempool, to: Address| {
        let time = t0 + 600 * (chain.height() as u64 + 1);
        let mut b = build_template(chain, pool, to, time);
        let tries = mine(&mut b, &chain.params().pow, u64::MAX).unwrap();
        let n = b.txs.len();
        let size = b.to_bytes().len();
        let t = Instant::now();
        let r = chain.submit_block(b, None).expect("valid block");
        pool.sync_with_chain(chain);
        println!(
            "  block {:>3} {}… {:>2} tx {:>7} B  pow {:>3} evals  validate {:?}  {:?}",
            chain.height(),
            &chain.tip().to_hex()[..16],
            n,
            size,
            tries,
            t.elapsed(),
            r
        );
    };

    println!("\nmining {blocks} blocks to alice…");
    for _ in 0..blocks {
        mine_one(&mut chain, &mut pool, alice.primary_address());
    }
    println!(
        "alice balance {} BQP",
        alice.balance(&chain) as f64 / COIN as f64
    );

    let t = Instant::now();
    let tx = alice
        .pay(
            &chain,
            bob.primary_address(),
            12 * COIN + 34_567_890,
            20_000,
        )
        .unwrap();
    println!(
        "\nalice -> bob 12.3456789 BQP: {} input(s), {} B, signed in {:?}",
        tx.inputs.len(),
        tx.serialized_size(),
        t.elapsed()
    );
    let t = Instant::now();
    let txid = pool.add(tx, &mut chain).expect("valid tx");
    println!(
        "mempool accepted {}… (verified in {:?})",
        &txid.to_hex()[..16],
        t.elapsed()
    );

    mine_one(&mut chain, &mut pool, alice.primary_address());
    println!(
        "\nalice balance {} BQP",
        alice.balance(&chain) as f64 / COIN as f64
    );
    println!(
        "bob   balance {} BQP",
        bob.balance(&chain) as f64 / COIN as f64
    );
    println!("height {} | utxos {}", chain.height(), chain.utxo_count());
}

fn pow_bench(evals: u32) {
    let p = Params::mainnet().pow;
    let mut header = bqpcoin::chain::genesis_block(&Params::mainnet()).header;
    let mut scratch = bqpcoin::pow::Scratchpad::new();
    scratch.pow_hash(&header, &p); // warm up allocation
    let t = Instant::now();
    for i in 0..evals {
        header.nonce = i as u64;
        scratch.pow_hash(&header, &p);
    }
    let per = t.elapsed() / evals;
    println!(
        "mainnet PoW: {} MiB, {} chained SHAKE256 calls -> {:?} per evaluation (one core)",
        p.memory_bytes() / (1024 * 1024),
        p.sequential_hashes(),
        per
    );
}

fn run_node(args: &[String]) {
    use bqpcoin::net::node::{Node, NodeConfig};
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::time::Duration;

    let mut params = Params::regtest();
    let mut listen: Option<String> = None;
    let mut connects: Vec<String> = vec![];
    let mut seeds: Vec<String> = vec![];
    let mut max_outbound: Option<usize> = None;
    let mut seed: Option<String> = None;
    let mut datadir: Option<std::path::PathBuf> = None;
    let mut mine_to: Option<Address> = None;
    let mut mine_every = 10u64;
    let mut verbose = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().unwrap_or_else(|| usage());
        match a.as_str() {
            "--network" => {
                params = match val().as_str() {
                    "regtest" => Params::regtest(),
                    "main" => Params::mainnet(),
                    _ => usage(),
                }
            }
            "--listen" => listen = Some(val()),
            "--connect" => connects.push(val()),
            "--seed" => seeds.push(val()),
            "--max-outbound" => max_outbound = Some(val().parse().unwrap_or_else(|_| usage())),
            "--identity-seed" => seed = Some(val()),
            "--datadir" => datadir = Some(val().into()),
            "--mine-to" => mine_to = Some(Address::decode(&val()).unwrap_or_else(|| usage())),
            "--mine-every" => mine_every = val().parse().unwrap_or_else(|_| usage()),
            "--verbose" => verbose = true,
            _ => usage(),
        }
    }
    let resolve = |s: &str| -> SocketAddr {
        s.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .unwrap_or_else(|| panic!("cannot resolve {s}"))
    };

    let scheme = params.p2p_identity_scheme;
    let identity = match (&seed, &datadir) {
        (Some(s), _) => KeyPair::from_seed(scheme, s.as_bytes()),
        (None, Some(d)) => bqpcoin::net::node::load_or_create_identity(d, &params)
            .unwrap_or_else(|e| panic!("cannot load identity from {}: {e}", d.display())),
        (None, None) => KeyPair::generate(scheme),
    };
    let mut cfg = NodeConfig::new(params.clone(), identity);
    cfg.listen = Some(resolve(
        listen
            .as_deref()
            .unwrap_or(&format!("127.0.0.1:{}", params.default_port)),
    ));
    cfg.verbose = verbose;
    cfg.data_dir = datadir.clone();
    let peer_spec = |c: &str| -> (Option<Address>, SocketAddr) {
        match c.split_once('@') {
            Some((id, hp)) => (
                Some(Address::decode(id).unwrap_or_else(|| usage())),
                resolve(hp),
            ),
            None => (None, resolve(c)),
        }
    };
    cfg.seeds = seeds
        .iter()
        .map(|c| {
            let (id, addr) = peer_spec(c);
            (addr, id)
        })
        .collect();
    if let Some(n) = max_outbound {
        cfg.set_max_outbound(n);
    }
    let node = Node::start(cfg).expect("failed to start node");
    println!("network   {}", params.network);
    println!("node id   {}", node.node_id());
    println!("listening {}", node.local_addr().unwrap());
    match &datadir {
        Some(d) => println!("datadir   {}", d.display()),
        None if seed.is_none() => {
            println!("(in-memory node with a random identity; pass --datadir to persist both)")
        }
        None => println!("(in-memory node; pass --datadir to persist the chain)"),
    }

    for c in &connects {
        let (expected, addr) = peer_spec(c);
        match node.connect(addr, expected) {
            Ok(p) => println!("connected to {} as {}", p.addr, p.identity),
            Err(e) => eprintln!("connect {c} failed: {e}"),
        }
    }

    let mut last_status = Instant::now() - Duration::from_secs(3600);
    let mut last_mine = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(200));
        if let Some(to) = mine_to
            && last_mine.elapsed() >= Duration::from_secs(mine_every)
        {
            last_mine = Instant::now();
            if let Err(e) = node.mine_block(to) {
                eprintln!("mining failed: {e}");
            }
        }
        if last_status.elapsed() >= Duration::from_secs(10) {
            last_status = Instant::now();
            let (h, tip) = node.tip();
            let pool = node.with_state(|s| s.mempool.len());
            let peers = node.peers();
            let outbound = peers.iter().filter(|p| !p.inbound).count();
            println!(
                "height {h:>6}  tip {}…  peers {} out / {} in  known {}  mempool {pool}",
                &tip.to_hex()[..16],
                outbound,
                peers.len() - outbound,
                node.known_addresses()
            );
        }
    }
}
