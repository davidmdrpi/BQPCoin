use bqpcoin::miner::{build_template, mine};
use bqpcoin::*;
use std::time::Instant;

fn parse_scheme(s: &str) -> Option<SigScheme> {
    SigScheme::from_short_name(s)
}

fn usage() -> ! {
    eprintln!(
        "bqpcoin — a hash-based post-quantum blockchain (assumes P = BQP)

USAGE:
    bqpcoin demo   [--scheme 128f|128s|192s|256s|hybrid] [--blocks N]
    bqpcoin keygen [--scheme 128f|128s|192s|256s|hybrid]
    bqpcoin params
    bqpcoin pow-bench [--evals N]
    bqpcoin pow-quantum   (a Grover mining cost model for the PoW)
    bqpcoin node   [--network regtest|test|test-rehearsal|main] [--listen HOST:PORT]
                   [--connect [NODEID@]HOST:PORT]... [--seed [NODEID@]HOST:PORT]...
                   [--no-default-seeds] [--local-peers]
                   [--max-outbound N] [--datadir DIR] [--identity-seed TEXT]
                   [--mine-to ADDRESS [--mine-every SECS] [--mine-paused]] [--verbose]
                   [--rpc HOST:PORT] [--snapshot FILE]

    Wallet and co-signing (talk to a running node over its RPC; give the
    node's --datadir, which holds the cookie, and --network if not regtest):
    bqpcoin wallet create [--scheme S] | restore [--seed-file F] [--keys N] [--scheme S]
                   | unlock [SECONDS] | lock | rescan [--keys N] | info | address | balance | balances
                   | unspent | seed
    bqpcoin send ADDRESS AMOUNT [--fee N]
    bqpcoin descriptor newkey | import DESCRIPTOR | list | coins
                   | preimage [--preimage-file F] | preimages | sweep OUTPOINT ADDRESS [--fee N]
    bqpcoin partial create INPUTS OUTPUTS | sign P | release P INPUT
                   | combine P P... | decode P | finalize P [--no-broadcast]
    bqpcoin claim  --snapshot FILE [--key-file F] --to ADDRESS [--fee N]
                   [--outpoint TXID:VOUT[,...]] [--dry-run]
    bqpcoin rpc    METHOD [ARG...]          (any method; `rpc help` lists them;
                                             `-` reads an argument from stdin)
      common:      [--datadir DIR] [--rpc HOST:PORT] [--network regtest|test|main]

    AMOUNT and --fee N say their unit: coins as a decimal or with bqp (1.5,
    2.0, 2bqp), or base units with base (2000base; 1 coin = 100000000).
    A bare whole number such as 2 is refused as ambiguous. P is a partial
    transaction: hex, @FILE, or - for stdin. INPUTS is JSON
    [[\"TXID:INDEX\", CLAUSE], ...]; OUTPUTS is JSON [[\"ADDRESS\", N], ...]
    with N in base units. Secrets are never arguments: a restored
    seed, a claim's Bitcoin key (WIF or hex) and a hashlock preimage come
    from the file option or standard input, and passphrases from
    BQPCOIN_PASSPHRASE or standard input (after the seed or key). With
    `rpc`, secret parameters must be `-` and are read from standard input.
    After restoring before the node has synced, `wallet rescan` finds
    addresses funded in the blocks that arrived since.
    With --datadir the node serves its RPC (default port: P2P port + 1) and
    keeps its wallet there, encrypted under the passphrase.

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
    --datadir the address book and last outbound peers also persist.

    Seeds are the last resort: the last run's outbound peers and the address
    book are dialled first, and a node that starts knowing peers waits 30 s
    before using a seed. Without --seed, the network's default seeds are
    used (identity-pinned; none on regtest, none on main until launch);
    any --seed replaces them, and --no-default-seeds turns them off. For a
    private network, pass --no-default-seeds and --connect, with
    --max-outbound 0 to dial nothing else.

    Networks: regtest (local, trivial PoW), test (the public testnet:
    mainnet's rules under its own name, genesis and port 19333; BTC claims
    disabled) and main. Signatures are bound to the network and its
    genesis, so nothing signed on one is valid on another, or after a
    testnet reset. --local-peers lets several nodes of a public network run
    on one machine (loopback addresses allowed, no one-peer-per-network-
    group rule)."
    );
    std::process::exit(2)
}

/// A command-line mistake: say what, and exit before doing anything.
fn arg_error(m: impl std::fmt::Display) -> ! {
    eprintln!("error: {m} (bqpcoin with no arguments shows the usage)");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("node") => return run_node(&args[1..]),
        Some(c @ ("rpc" | "wallet" | "send" | "descriptor" | "partial" | "claim")) => {
            return client::run(c, &args[1..]);
        }
        _ => {}
    }
    let mut scheme = SigScheme::SlhDsaShake256s;
    let mut blocks = 5u32;
    // Each command takes only its own options, each once.
    let command = args.first().map(String::as_str).unwrap_or("");
    let allowed: &[&str] = match command {
        "demo" => &["--scheme", "--blocks"],
        "keygen" => &["--scheme"],
        "pow-bench" => &["--evals"],
        _ => &[],
    };
    let mut seen = std::collections::HashSet::new();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if !allowed.contains(&a.as_str()) {
            arg_error(format!("{command} doesn't take {a:?}"));
        }
        if !seen.insert(a.clone()) {
            arg_error(format!("{a} given twice"));
        }
        match a.as_str() {
            "--scheme" => {
                scheme = it
                    .next()
                    .and_then(|s| parse_scheme(s))
                    .unwrap_or_else(|| usage())
            }
            _ => {
                blocks = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| usage())
            }
        }
    }
    match args.first().map(String::as_str) {
        Some("demo") => demo(scheme, blocks.max(3)),
        Some("keygen") => keygen(scheme),
        Some("params") => params(),
        Some("pow-bench") => pow_bench(blocks.max(1)),
        Some("pow-quantum") => pow_quantum(),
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
    for p in [Params::mainnet(), Params::testnet(), Params::regtest()] {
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

/// The quantum resource model (`pow_quantum`) for mainnet's PoW, and the
/// trade-off as the PoW shrinks or grows. Everything is read from the
/// configured parameters: the PoW size, the target spacing (the window)
/// and the launch target (the marked fraction).
fn pow_quantum() {
    use bqpcoin::pow_quantum::*;
    let params = Params::mainnet();
    let main = params.pow;
    let window = params.target_spacing_secs as f64;
    let eval = bqpcoin::params::MAINNET_POW_EVAL_MS as f64 / 1000.0;
    let p = marked_fraction(params.genesis_target);
    let trials = classical_evaluations_per_core(eval, window);
    println!(
        "mainnet PoW: M = {}, R = {}, {} sequential Keccak-f per evaluation, {eval} s on one core",
        main.memory_blocks,
        main.rounds,
        keccak_calls_per_evaluation(&main)
    );
    println!(
        "launch target: 1 nonce in {:.0}; window: one {window} s block interval",
        1.0 / p
    );
    println!(
        "one core: {trials:.0} evaluations in the window, P(at least one block) = {:.4}\n",
        classical_success(trials, p)
    );
    println!("Fixed window, one measurement (not a block race):");
    for a in [
        QuantumAssumptions::PROJECTED,
        QuantumAssumptions::OPTIMISTIC,
    ] {
        let e = estimate(&main, &a, window);
        println!("{}:", a.name);
        println!(
            "  one Grover iteration {:.1} s (T-depth {:.2e}, Keccak-dominated); {} complete in {window} s",
            e.iteration_seconds, e.oracle_t_depth, e.iterations_in_window
        );
        println!(
            "  P(block) = {:.4} after all of them, {:.4} at the best stopping point",
            grover_success(e.iterations_in_window, p),
            grover_best_success(e.iterations_in_window, p)
        );
        println!(
            "  in a block race (exponential arrivals, mean {window} s): P(one iteration uninterrupted) = {:.2e}",
            uninterrupted(e.iteration_seconds, window)
        );
        println!(
            "  gate supply and width: T-count {:.2e} per oracle; {:.2e} logical qubits, {:.2e} physical\n",
            e.oracle_t_count, e.logical_qubits, e.physical_qubits
        );
    }
    let base = (main.memory_blocks.max(1) as f64).log2().round() as u32;
    println!("M = R = 2^k, optimistic hardware, same window and target, one measurement:");
    println!(
        "   k   verify (s)   iterations   P(quantum)   P(quantum, best stop)   P(one core)   logical qubits"
    );
    for r in sweep(
        &main,
        eval,
        window,
        p,
        &QuantumAssumptions::OPTIMISTIC,
        base.saturating_sub(4)..=base + 3,
    ) {
        println!(
            "  {:>2}   {:>10.4}   {:>10}   {:>10.4}   {:>21.4}   {:>11.4}   {:>14.2e}",
            r.log2,
            r.verify_seconds,
            r.iterations,
            r.quantum_success,
            r.quantum_best_success,
            r.classical_success,
            r.logical_qubits
        );
    }
}

/// Write a line to standard output, ignoring a closed one: a node run in
/// the background, its output piped to something that exits, must keep
/// running (`println!` panics on a broken pipe).
macro_rules! say {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

/// The same, for standard error.
macro_rules! warn {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

/// Set by SIGINT or SIGTERM: the node stops cleanly at its next tick.
static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(target_os = "linux")]
fn install_stop_signals() {
    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic, which is
    // async-signal-safe, and it is a valid `extern "C"` function for the
    // whole program.
    unsafe {
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

/// Elsewhere, only the `stop` RPC stops a node cleanly.
#[cfg(not(target_os = "linux"))]
fn install_stop_signals() {}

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
    let mut mine_paused = false;
    let mut verbose = false;
    let mut rpc_listen: Option<String> = None;
    let mut snapshot: Option<std::path::PathBuf> = None;
    let mut default_seeds = true;
    let mut local_peers = false;
    let mut it = args.iter();
    // Every option but the repeatable --connect and --seed may be given
    // once: a second value would silently replace the first.
    let mut seen = std::collections::HashSet::new();
    while let Some(a) = it.next() {
        if !matches!(a.as_str(), "--connect" | "--seed") && !seen.insert(a.clone()) {
            arg_error(format!("node: {a} given twice"));
        }
        let mut val = || it.next().cloned().unwrap_or_else(|| usage());
        match a.as_str() {
            "--network" => params = Params::by_name(&val()).unwrap_or_else(|| usage()),
            "--local-peers" => local_peers = true,
            "--listen" => listen = Some(val()),
            "--connect" => connects.push(val()),
            "--seed" => seeds.push(val()),
            "--no-default-seeds" => default_seeds = false,
            "--max-outbound" => max_outbound = Some(val().parse().unwrap_or_else(|_| usage())),
            "--identity-seed" => seed = Some(val()),
            "--datadir" => datadir = Some(val().into()),
            "--mine-to" => mine_to = Some(Address::decode(&val()).unwrap_or_else(|| usage())),
            "--mine-every" => mine_every = val().parse().unwrap_or_else(|_| usage()),
            "--mine-paused" => mine_paused = true,
            "--verbose" => verbose = true,
            "--rpc" => rpc_listen = Some(val()),
            "--snapshot" => snapshot = Some(val().into()),
            _ => usage(),
        }
    }
    let resolve = |s: &str| -> SocketAddr {
        s.to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .unwrap_or_else(|| panic!("cannot resolve {s}"))
    };

    if let Some(f) = &snapshot {
        if !params.network.ends_with("regtest") {
            warn!(
                "--snapshot is for regtest only: a network's snapshot root is a consensus parameter"
            );
            std::process::exit(2);
        }
        let bytes = std::fs::read(f).unwrap_or_else(|e| panic!("cannot read {}: {e}", f.display()));
        let entries = bqpcoin::claim_tool::decode_snapshot(&bytes)
            .unwrap_or_else(|e| panic!("bad snapshot file: {e:?}"));
        params.snapshot_root = Some(bqpcoin::snapshot::snapshot_root(&entries));
    }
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
    let requested_port = cfg.listen.map(|a| a.port()).unwrap_or(0);
    cfg.verbose = verbose;
    cfg.data_dir = datadir.clone();
    // Several nodes of a public network on one machine (a rehearsal):
    // accept loopback and private addresses, and drop the one-outbound-
    // per-network-group rule, which would otherwise allow one loopback peer.
    if local_peers {
        cfg.allow_local_peers();
    }
    let peer_spec = |c: &str| -> (Option<Address>, SocketAddr) {
        match c.split_once('@') {
            Some((id, hp)) => (
                Some(Address::decode(id).unwrap_or_else(|| usage())),
                resolve(hp),
            ),
            None => (None, resolve(c)),
        }
    };
    // The operator's --seed entries replace the network's defaults;
    // --no-default-seeds leaves none. IP literals are pinned now; names are
    // resolved by the node when it needs seeds (and again later), so DNS
    // that is down at start doesn't leave it isolated.
    let chosen = bqpcoin::net::seeds::choose(params.default_seeds, &seeds, default_seeds)
        .unwrap_or_else(|e| {
            warn!("bad seed: {e}");
            std::process::exit(2)
        });
    for spec in &chosen {
        match spec.literal() {
            Some(addr) => cfg.seeds.push((addr, spec.node_id)),
            None => cfg.seed_names.push(spec.clone()),
        }
    }
    if let Some(n) = max_outbound {
        cfg.set_max_outbound(n);
    }
    let node_seeds = match (seeds.is_empty(), default_seeds) {
        (false, _) => format!("{} given", chosen.len()),
        (true, true) => format!("{} default", chosen.len()),
        (true, false) => "none (--no-default-seeds)".to_string(),
    };
    let node = std::sync::Arc::new(Node::start(cfg).expect("failed to start node"));
    install_stop_signals();
    let mut rpc = datadir.as_ref().map(|d| {
        // By default the RPC takes the port after the P2P one, so nodes
        // given distinct --listen ports get distinct RPC ports too (an
        // ephemeral P2P port gets an ephemeral RPC port). The address is
        // recorded in the data directory, where the client finds it.
        let p2p_port = node.local_addr().map(|a| a.port()).unwrap_or(0);
        let rpc_port = match requested_port {
            0 => 0,
            _ => p2p_port.checked_add(1).unwrap_or(0),
        };
        let listen = resolve(
            rpc_listen
                .as_deref()
                .unwrap_or(&format!("127.0.0.1:{rpc_port}")),
        );
        let server = bqpcoin::rpc::RpcServer::start(
            node.clone(),
            d,
            listen,
            bqpcoin::wallet_file::KdfParams::DEFAULT,
        )
        .unwrap_or_else(|e| panic!("cannot start the RPC on {listen}: {e}"));
        say!("rpc       {}", server.local_addr());
        server
    });
    say!("network   {}", params.network);
    say!("seeds     {}", node_seeds);
    say!("node id   {}", node.node_id());
    say!("listening {}", node.local_addr().unwrap());
    match &datadir {
        Some(d) => say!("datadir   {}", d.display()),
        None if seed.is_none() => {
            say!("(in-memory node with a random identity; pass --datadir to persist both)")
        }
        None => say!("(in-memory node; pass --datadir to persist the chain)"),
    }

    for c in &connects {
        let (expected, addr) = peer_spec(c);
        match node.connect(addr, expected) {
            Ok(p) => say!("connected to {} as {}", p.addr, p.identity),
            Err(e) => warn!("connect {c} failed: {e}"),
        }
    }

    // --mine-to mines on its own thread, so the control loop below keeps
    // answering a stop request during a search. The search itself checks
    // for shutdown, and for a new tip, before every PoW evaluation.
    let miner_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // It can be paused and resumed (`setmining`, `--mine-paused`): paused,
    // it waits without searching, and a search under way stops at its next
    // evaluation, submitting nothing.
    let mut miner = None;
    if mine_paused {
        if mine_to.is_none() {
            arg_error("node: --mine-paused needs --mine-to".to_string());
        }
        node.set_mining(false);
    }
    if let Some(to) = mine_to {
        let node = node.clone();
        let stop = miner_stop.clone();
        miner = Some(std::thread::spawn(move || {
            let stopped = || stop.load(std::sync::atomic::Ordering::SeqCst);
            let halted = || stopped() || node.mining_paused();
            while !stopped() {
                let t = Instant::now();
                while !halted() && t.elapsed() < Duration::from_secs(mine_every) {
                    std::thread::sleep(Duration::from_millis(100));
                }
                if node.mining_paused() {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                match node.mine_block_until(to, &halted) {
                    Ok(_) => node.note_mined(),
                    // Paused mid-search: wait to be resumed.
                    Err(bqpcoin::chain::ChainError::ShuttingDown)
                        if !stopped() && node.mining_paused() => {}
                    Err(bqpcoin::chain::ChainError::ShuttingDown) => break,
                    Err(e) => warn!("mining failed: {e}"),
                }
            }
        }));
    }

    let mut last_status = Instant::now() - Duration::from_secs(3600);
    loop {
        std::thread::sleep(Duration::from_millis(200));
        // A clean stop (Ctrl-C, SIGTERM, or the `stop` RPC): the RPC stops
        // first (its open connections closed and drained), then the node
        // (admission stopped, peers and threads gone, one final mempool
        // save, the database closed). A failed final save is an error exit.
        if STOP.load(std::sync::atomic::Ordering::SeqCst)
            || rpc.as_ref().is_some_and(|r| r.stop_requested())
        {
            say!("stopping");
            // The miner gives up within one PoW evaluation (or 100 ms of
            // its wait between blocks); it is joined before the node stops,
            // so nothing of it outlives the database.
            miner_stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(m) = miner.take() {
                let _ = m.join();
            }
            if let Some(mut r) = rpc.take() {
                r.shutdown();
            }
            match node.shutdown() {
                Ok(()) => {
                    say!("stopped");
                    std::process::exit(0);
                }
                Err(e) => {
                    warn!("saving the mempool failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        if last_status.elapsed() >= Duration::from_secs(10) {
            last_status = Instant::now();
            let (h, tip) = node.tip();
            let pool = node.with_state(|s| s.mempool.len());
            let peers = node.peers();
            let outbound = peers.iter().filter(|p| !p.inbound).count();
            say!(
                "height {h:>6}  tip {}…  peers {} out / {} in  known {}  mempool {pool}",
                &tip.to_hex()[..16],
                outbound,
                peers.len() - outbound,
                node.known_addresses()
            );
        }
    }
}

/// The wallet, co-signing and claim commands: clients of a running node's
/// RPC.
mod client {
    use bqpcoin::rpc::{self, RpcError};
    use bqpcoin::*;
    use serde_json::{Value, json};
    use std::io::Read;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::path::PathBuf;

    fn die(msg: impl std::fmt::Display) -> ! {
        eprintln!("error: {msg}");
        std::process::exit(1)
    }

    struct Conn {
        addr: SocketAddr,
        cookie: String,
    }

    impl Conn {
        fn call(&self, method: &str, params: Value) -> Value {
            rpc::call(self.addr, &self.cookie, method, params)
                .unwrap_or_else(|e: RpcError| die(format!("{} (code {})", e.message, e.code)))
        }
    }

    /// Take the common options (--datadir, --rpc, --network) and the
    /// command's own flags with values; the rest are positional.
    struct Args {
        positional: Vec<String>,
        flags: std::collections::HashMap<String, String>,
        switches: std::collections::HashSet<String>,
    }

    fn parse(args: &[String], with_value: &[&str], switches: &[&str]) -> Args {
        let mut a = Args {
            positional: vec![],
            flags: Default::default(),
            switches: Default::default(),
        };
        let mut it = args.iter();
        while let Some(x) = it.next() {
            let name = x.as_str();
            if ["--datadir", "--rpc", "--network"].contains(&name) || with_value.contains(&name) {
                let v = it
                    .next()
                    .unwrap_or_else(|| die(format!("{name} needs a value")));
                // A second value would silently replace the first.
                if a.flags.insert(name.to_string(), v.clone()).is_some() {
                    die(format!("{name} given twice"));
                }
            } else if switches.contains(&name) {
                if !a.switches.insert(name.to_string()) {
                    die(format!("{name} given twice"));
                }
            } else if name.starts_with("--") {
                die(format!("unknown option {name}"))
            } else {
                a.positional.push(x.clone());
            }
        }
        a
    }

    /// Every positional argument must be one the command takes: an extra
    /// one is an error, never ignored (`send ADDR 1.0 base` must not send
    /// 1 BQP, nor `--fee 1.0 base` pay 1 BQP). `min` and `max` bound the
    /// command's positionals (its subcommand included; `max` `None` for no
    /// limit). Checked before anything is sent.
    fn arity(a: &Args, min: usize, max: Option<usize>, usage: &str) {
        let n = a.positional.len();
        if let Some(m) = max
            && n > m
        {
            die(format!(
                "unexpected argument {:?} (a unit goes with its number, like 1.0bqp or 2000base); usage: {usage}",
                a.positional[m]
            ));
        }
        if n < min {
            die(format!("missing arguments; usage: {usage}"));
        }
    }

    /// Refuse an option the command (or subcommand) doesn't take, before
    /// anything connects: a command family parses all its members'
    /// options, so `wallet create --seed-file F` would otherwise create a
    /// fresh wallet, ignoring the seed. `--datadir`, `--rpc` and
    /// `--network` go with every command.
    fn options(a: &Args, allowed: &[&str], what: &str) {
        for name in a.flags.keys().chain(a.switches.iter()) {
            if !["--datadir", "--rpc", "--network"].contains(&name.as_str())
                && !allowed.contains(&name.as_str())
            {
                die(format!("{what} doesn't take {name}"));
            }
        }
    }

    /// The options and positional counts of a subcommand of `wallet`,
    /// `descriptor` or `partial` (its own name included), with its usage.
    fn sub_arity(command: &str, a: &Args) {
        let Some(sub) = a.positional.first() else {
            return;
        };
        let allowed: &[&str] = match (command, sub.as_str()) {
            ("wallet", "create") => &["--scheme"],
            ("wallet", "restore") => &["--seed-file", "--keys", "--scheme"],
            ("wallet", "rescan") => &["--keys"],
            ("descriptor", "sweep") => &["--fee"],
            ("descriptor", "preimage") => &["--preimage-file"],
            ("partial", "finalize") => &["--no-broadcast"],
            _ => &[],
        };
        options(a, allowed, &format!("{command} {sub}"));
        let (min, max, usage): (usize, Option<usize>, &str) = match (command, sub.as_str()) {
            ("wallet", "unlock") => (1, Some(2), "wallet unlock [SECONDS]"),
            ("wallet", "restore") | ("descriptor", "preimage") => return, // own message
            ("wallet", _) => (1, Some(1), "wallet COMMAND (no further arguments)"),
            ("descriptor", "import") => (2, Some(2), "descriptor import DESCRIPTOR"),
            ("descriptor", "sweep") => (3, Some(3), "descriptor sweep OUTPOINT ADDRESS [--fee N]"),
            ("descriptor", _) => (1, Some(1), "descriptor COMMAND (no further arguments)"),
            ("partial", "create") => (3, Some(3), "partial create INPUTS OUTPUTS"),
            ("partial", "release") => (3, Some(3), "partial release P INPUT"),
            ("partial", "combine") => (2, None, "partial combine P P..."),
            ("partial", _) => (2, Some(2), "partial COMMAND P"),
            _ => return,
        };
        arity(a, min, max, usage);
    }

    fn connect(a: &Args) -> Conn {
        let params = match a.flags.get("--network") {
            None => Params::regtest(),
            Some(n) => Params::by_name(n).unwrap_or_else(|| die(format!("unknown network {n}"))),
        };
        let datadir: PathBuf = a
            .flags
            .get("--datadir")
            .map(PathBuf::from)
            .unwrap_or_else(|| die("--datadir is needed to find the node's RPC cookie"));
        let cookie = rpc::read_cookie(&datadir).unwrap_or_else(|e| {
            die(format!(
                "no RPC cookie in {} (is the node running with this --datadir?): {e}",
                datadir.display()
            ))
        });
        // --rpc if given, else where the node recorded its RPC in the data
        // directory. A missing, unreadable or malformed record is an error,
        // never a guess at a default port: another node's listener there
        // would receive this cookie and the request.
        let addr = match a.flags.get("--rpc") {
            Some(spec) => spec
                .to_socket_addrs()
                .ok()
                .and_then(|mut x| x.next())
                .unwrap_or_else(|| die(format!("cannot resolve {spec}"))),
            None => rpc::read_rpc_addr(&datadir).unwrap_or_else(|e| {
                die(format!(
                    "cannot read the node's RPC address from {} ({e}); is the node running \
                     with this --datadir? (--rpc HOST:PORT overrides)",
                    datadir.join(rpc::RPC_ADDR_FILE).display()
                ))
            }),
        };
        let conn = Conn { addr, cookie };
        // The node must be on the network asked for (regtest unless
        // --network says otherwise) before anything is sent to it.
        let info = rpc::call(addr, &conn.cookie, "getinfo", json!([])).unwrap_or_else(|e| {
            die(format!(
                "cannot reach the node's RPC at {addr} (is the node running?): {} (code {})",
                e.message, e.code
            ))
        });
        if info["network"].as_str() != Some(params.network) {
            die(format!(
                "the node at {addr} is on {}, not {}: pass --network to match",
                info["network"], params.network
            ));
        }
        // The same name isn't enough: after a reset (a new genesis under
        // the same name) an old node's wallet would sign on the old chain.
        // The chain ID commits to the genesis.
        let want = params.chain_id().to_hex();
        if info["chain_id"].as_str() != Some(want.as_str()) {
            die(format!(
                "the node at {addr} runs {} with another genesis (chain ID {}, expected {}): \
                 it predates or postdates a reset of that network",
                params.network, info["chain_id"], want
            ));
        }
        conn
    }

    fn pos(a: &Args, i: usize, what: &str) -> String {
        a.positional
            .get(i)
            .cloned()
            .unwrap_or_else(|| die(format!("missing {what}")))
    }

    fn amount(s: &str) -> u64 {
        bqpcoin::amount::parse_amount(s).unwrap_or_else(|e| die(e))
    }

    /// A partial transaction argument: hex, @FILE, or - for stdin.
    fn partial_arg(s: &str) -> String {
        let text = if s == "-" {
            let mut t = String::new();
            std::io::stdin()
                .read_to_string(&mut t)
                .unwrap_or_else(|e| die(e));
            t
        } else if let Some(f) = s.strip_prefix('@') {
            std::fs::read_to_string(f).unwrap_or_else(|e| die(format!("{f}: {e}")))
        } else {
            s.to_string()
        };
        text.trim().to_string()
    }

    /// The next line of standard input, for a secret: never an argument,
    /// which shell history and the process list would keep. (Typed at a
    /// terminal it is echoed; pipe it in, or use the file options.)
    fn secret_line(prompt: &str) -> String {
        eprint!("{prompt}: ");
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .unwrap_or_else(|e| die(e));
        eprintln!();
        line.trim_end_matches(['\r', '\n']).to_string()
    }

    /// A secret from `--<name>-file FILE` if given, else standard input.
    fn secret(a: &Args, file_flag: &str, prompt: &str) -> String {
        match a.flags.get(file_flag) {
            Some(f) => std::fs::read_to_string(f)
                .unwrap_or_else(|e| die(format!("{f}: {e}")))
                .trim()
                .to_string(),
            None => secret_line(prompt),
        }
    }

    fn passphrase() -> String {
        if let Ok(p) = std::env::var("BQPCOIN_PASSPHRASE") {
            return p;
        }
        secret_line("passphrase")
    }

    fn json_arg(s: &str, what: &str) -> Value {
        serde_json::from_str(s).unwrap_or_else(|e| die(format!("{what}: bad JSON: {e}")))
    }

    fn print(v: &Value) {
        match v {
            Value::String(s) => println!("{s}"),
            Value::Null => {}
            v => println!("{}", serde_json::to_string_pretty(v).unwrap()),
        }
    }

    pub fn run(command: &str, args: &[String]) {
        match command {
            "rpc" => {
                let a = parse(args, &[], &[]);
                let method = pos(&a, 0, "METHOD");
                // Secret parameters never as arguments: these must be `-`,
                // read (one per line, in order) from standard input.
                let secret_at: &[usize] = match method.as_str() {
                    "createwallet" | "walletpassphrase" | "addpreimage" => &[0],
                    "restorewallet" => &[0, 1],
                    _ => &[],
                };
                for &i in secret_at {
                    if a.positional.get(i + 1).is_some_and(|x| x != "-") {
                        die(format!(
                            "{method}: give parameter {} as - and its value on standard input",
                            i + 1
                        ));
                    }
                }
                // Each argument as JSON if it parses, else as a string; `-`
                // reads a string from standard input.
                let params: Vec<Value> = a.positional[1..]
                    .iter()
                    .map(|x| {
                        if x == "-" {
                            json!(secret_line("value"))
                        } else {
                            serde_json::from_str(x).unwrap_or_else(|_| json!(x))
                        }
                    })
                    .collect();
                print(&connect(&a).call(&method, json!(params)));
            }
            "wallet" => {
                let a = parse(args, &["--scheme", "--seed-file", "--keys"], &[]);
                sub_arity("wallet", &a);
                let c = connect(&a);
                let scheme = a.flags.get("--scheme").cloned();
                let v = match pos(&a, 0, "a wallet command").as_str() {
                    "create" => {
                        let v = c.call("createwallet", json!([passphrase(), scheme]));
                        eprintln!(
                            "Back up the seed now: with the passphrase-protected wallet file lost, \
                             it is the only way to restore the wallet."
                        );
                        v
                    }
                    "restore" => {
                        if a.positional.len() > 1 {
                            die(
                                "give the seed on standard input or with --seed-file, never as an argument",
                            );
                        }
                        let seed = secret(&a, "--seed-file", "seed (hex)");
                        let keys: Option<u64> = a
                            .flags
                            .get("--keys")
                            .map(|k| k.parse().unwrap_or_else(|_| die("bad --keys")));
                        c.call("restorewallet", json!([seed, passphrase(), scheme, keys]))
                    }
                    "unlock" => {
                        let secs: u64 = a
                            .positional
                            .get(1)
                            .map(|s| s.parse().unwrap_or_else(|_| die("bad SECONDS")))
                            .unwrap_or(300);
                        c.call("walletpassphrase", json!([passphrase(), secs]))
                    }
                    "lock" => c.call("walletlock", json!([])),
                    "rescan" => {
                        let keys: Option<u64> = a
                            .flags
                            .get("--keys")
                            .map(|k| k.parse().unwrap_or_else(|_| die("bad --keys")));
                        c.call("rescanwallet", json!([keys]))
                    }
                    "info" => c.call("getwalletinfo", json!([])),
                    "address" => c.call("getnewaddress", json!([])),
                    "balance" => c.call("getbalance", json!([])),
                    "balances" => c.call("getwalletinfo", json!([]))["balances"].clone(),
                    "unspent" => c.call("listunspent", json!([])),
                    "seed" => c.call("dumpseed", json!([])),
                    x => die(format!("unknown wallet command {x}")),
                };
                print(&v);
            }
            "send" => {
                let a = parse(args, &["--fee"], &[]);
                options(&a, &["--fee"], "send");
                arity(&a, 2, Some(2), "send ADDRESS AMOUNT [--fee N]");
                let fee = a.flags.get("--fee").map(|f| amount(f));
                print(&connect(&a).call(
                    "send",
                    json!([pos(&a, 0, "ADDRESS"), amount(&pos(&a, 1, "AMOUNT")), fee]),
                ));
            }
            "descriptor" => {
                let a = parse(args, &["--fee", "--preimage-file"], &[]);
                sub_arity("descriptor", &a);
                let c = connect(&a);
                let fee = a.flags.get("--fee").map(|f| amount(f));
                let v = match pos(&a, 0, "a descriptor command").as_str() {
                    "newkey" => c.call("newpolicykey", json!([])),
                    "import" => c.call("importdescriptor", json!([pos(&a, 1, "DESCRIPTOR")])),
                    "list" => c.call("listdescriptors", json!([])),
                    "coins" => c.call("listpolicycoins", json!([])),
                    "preimage" => {
                        if a.positional.len() > 1 {
                            die(
                                "give the preimage on standard input or with --preimage-file, never as an argument",
                            );
                        }
                        c.call(
                            "addpreimage",
                            json!([secret(&a, "--preimage-file", "preimage (hex)")]),
                        )
                    }
                    "preimages" => c.call("dumppreimages", json!([])),
                    "sweep" => c.call(
                        "sweeppolicy",
                        json!([pos(&a, 1, "OUTPOINT"), pos(&a, 2, "ADDRESS"), fee]),
                    ),
                    x => die(format!("unknown descriptor command {x}")),
                };
                print(&v);
            }
            "partial" => {
                let a = parse(args, &[], &["--no-broadcast"]);
                sub_arity("partial", &a);
                let c = connect(&a);
                let p = |i| partial_arg(&pos(&a, i, "P"));
                let v = match pos(&a, 0, "a partial command").as_str() {
                    "create" => c.call(
                        "partialcreate",
                        json!([
                            json_arg(&pos(&a, 1, "INPUTS"), "INPUTS"),
                            json_arg(&pos(&a, 2, "OUTPUTS"), "OUTPUTS")
                        ]),
                    ),
                    "sign" => c.call("partialsign", json!([p(1)]))["hex"].clone(),
                    "release" => {
                        let input: u64 = pos(&a, 2, "INPUT")
                            .parse()
                            .unwrap_or_else(|_| die("bad INPUT"));
                        c.call("partialrelease", json!([p(1), input]))["hex"].clone()
                    }
                    "combine" => {
                        let all: Vec<String> =
                            a.positional[1..].iter().map(|x| partial_arg(x)).collect();
                        c.call("partialcombine", json!([all]))
                    }
                    "decode" => c.call("partialdecode", json!([p(1)])),
                    "finalize" => c.call(
                        "partialfinalize",
                        json!([p(1), !a.switches.contains("--no-broadcast")]),
                    ),
                    x => die(format!("unknown partial command {x}")),
                };
                print(&v);
            }
            "claim" => claim(args),
            _ => unreachable!(),
        }
    }

    /// Find the key's snapshot entries, prove a claim for each, and submit
    /// them (or print them with --dry-run).
    fn claim(args: &[String]) {
        use bqpcoin::claim_tool::*;
        let a = parse(
            args,
            &[
                "--snapshot",
                "--key-file",
                "--to",
                "--fee",
                "--key",
                "--outpoint",
            ],
            &["--dry-run"],
        );
        arity(
            &a,
            0,
            Some(0),
            "claim --snapshot FILE --to ADDRESS [--fee N] ...",
        );
        let need = |f: &str| {
            a.flags
                .get(f)
                .cloned()
                .unwrap_or_else(|| die(format!("{f} is required")))
        };
        let c = connect(&a);
        let info = c.call("getinfo", json!([]));
        let root = info["snapshot_root"]
            .as_str()
            .and_then(Hash512::from_hex)
            .unwrap_or_else(|| die("claims are disabled on this node's network"));
        let chain_id = info["chain_id"]
            .as_str()
            .and_then(Hash512::from_hex)
            .unwrap_or_else(|| die("bad getinfo reply"));
        let file = need("--snapshot");
        let entries =
            decode_snapshot(&std::fs::read(&file).unwrap_or_else(|e| die(format!("{file}: {e}"))))
                .unwrap_or_else(|e| die(format!("{file}: {e:?}")));
        if a.flags.contains_key("--key") {
            die("give the key on standard input or with --key-file, never as an argument");
        }
        let k = parse_secret_key(&secret(
            &a,
            "--key-file",
            "Bitcoin private key (WIF or hex)",
        ))
        .unwrap_or_else(|| die("not a WIF or hex secp256k1 private key"));
        let to = Address::decode(&need("--to")).unwrap_or_else(|| die("--to: not an address"));
        let fee = a
            .flags
            .get("--fee")
            .map(|f| amount(f))
            .unwrap_or(rpc::DEFAULT_FEE);
        // The file must be the node's snapshot before anything is
        // interpreted: skipping an entry as claimed or below the fee means
        // nothing for a different snapshot.
        if bqpcoin::snapshot::snapshot_root(&entries) != root {
            die(format!(
                "{file} is not this network's snapshot (its root differs from the node's snapshot root)"
            ));
        }
        let mut claims = claimable(&entries, &k).unwrap_or_else(|| die("bad key"));
        // Outpoints as Bitcoin shows them: the txid in the conventional
        // (reversed) byte order, as block explorers and wallets print it,
        // while the snapshot stores the internal order.
        let label = |e: &bqpcoin::snapshot::SnapshotEntry| {
            let mut txid = e.outpoint.txid;
            txid.reverse();
            format!("{}:{}", bqpcoin::hash::to_hex(&txid), e.outpoint.vout)
        };
        // --outpoint TXID:VOUT[,TXID:VOUT...]: only these entries (the
        // txid as Bitcoin prints it).
        if let Some(sel) = a.flags.get("--outpoint") {
            let wanted: Vec<String> = sel
                .split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .collect();
            claims.retain(|c| wanted.contains(&label(&c.entry)));
        }
        if claims.is_empty() {
            die("the snapshot holds no (selected) output of this key");
        }
        // Each entry on its own: one already claimed (an interrupted earlier
        // run), pending, or worth no more than the fee is reported and
        // skipped, and the rest are still claimed.
        let nullifiers: Vec<String> = claims
            .iter()
            .map(|c| c.entry.nullifier().to_hex())
            .collect();
        let status = c.call("claimstatus", json!([nullifiers]));
        let mut failed = 0;
        for (i, cl) in claims.iter().enumerate() {
            let name = label(&cl.entry);
            if status[i]["claimed"] == true {
                eprintln!("{name}: already claimed, skipped");
                continue;
            }
            if status[i]["pending"] == true {
                eprintln!("{name}: a pending transaction claims it, skipped");
                continue;
            }
            if cl.entry.value <= fee {
                eprintln!(
                    "{name}: worth {} base units, no more than the fee: skipped",
                    cl.entry.value
                );
                continue;
            }
            eprintln!("{name}: proving ({} base units)...", cl.entry.value);
            let tx = match build_claim(&chain_id, &root, &entries, cl, &k, to, fee) {
                Ok(tx) => tx,
                Err(e) => {
                    eprintln!("{name}: {e:?}");
                    failed += 1;
                    continue;
                }
            };
            let hex = bqpcoin::hash::to_hex(&tx.to_bytes());
            if a.switches.contains("--dry-run") {
                println!("{hex}");
                continue;
            }
            match rpc::call(c.addr, &c.cookie, "sendrawtransaction", json!([hex])) {
                Ok(v) => print(&v),
                Err(e) => {
                    eprintln!("{name}: {} (code {})", e.message, e.code);
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            die(format!("{failed} claim(s) failed"));
        }
    }
}
