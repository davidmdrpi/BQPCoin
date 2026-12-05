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
    bqpcoin pow-bench [--evals N]"
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
            "  subsidy:           {} BQP, halving every {}",
            p.initial_subsidy / COIN,
            p.halving_interval
        );
    }
    println!("\nsignature schemes:");
    for s in SigScheme::ALL {
        println!(
            "  {:20} pk {:>3} B   sig {:>6} B",
            s.name(),
            s.public_key_len(),
            s.signature_len()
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
