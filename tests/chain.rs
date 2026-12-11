use bqpcoin::block::merkle_root;
use bqpcoin::*;

const T0: u64 = 1_764_892_800;

fn block_on(
    chain: &Chain,
    prev: Hash512,
    txs: Vec<Transaction>,
    reward: Address,
    tag: u64,
) -> Block {
    let parent = chain.block(&prev).unwrap();
    let height = parent.txs[0].lock_time + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum::<u64>()
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
            address: reward,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64 + tag,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, reward: Address) -> Block {
    let b = block_on(chain, chain.tip(), txs, reward, 0);
    let r = chain.submit_block(b.clone(), None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    b
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

/// Chain where `alice` has mature coinbase funds.
fn funded() -> (Chain, Wallet, Wallet) {
    let mut chain = Chain::new(Params::regtest());
    let alice = wallet(1);
    let bob = wallet(2);
    for _ in 0..3 {
        extend(&mut chain, vec![], alice.primary_address());
    }
    (chain, alice, bob)
}

#[test]
fn mine_and_pay() {
    let (mut chain, alice, bob) = funded();
    assert_eq!(chain.height(), 3);
    assert_eq!(alice.balance(&chain), 150 * COIN);
    // Heights 1 and 2 are mature for a block at height 4 (maturity 2).
    assert_eq!(alice.spendable(&chain).len(), 2);

    let tx = alice
        .pay(&chain, bob.primary_address(), 70 * COIN, 1000)
        .unwrap();
    let mut pool = Mempool::new();
    pool.add(tx.clone(), &mut chain).unwrap();
    let b = bqpcoin::miner::build_template(&chain, &pool, alice.primary_address(), T0 + 600 * 4);
    let mut b = b;
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    chain.submit_block(b, None).unwrap();
    pool.sync_with_chain(&chain);
    assert!(pool.is_empty());

    assert_eq!(bob.balance(&chain), 70 * COIN);
    // alice: 150 + 50 (new coinbase) + 1000 fee back to herself - 70 - 1000
    assert_eq!(alice.balance(&chain), 130 * COIN);
}

#[test]
fn rejects_double_spend_in_mempool_and_block() {
    let (mut chain, alice, bob) = funded();
    let carol = wallet(3);
    let tx1 = alice
        .pay(&chain, bob.primary_address(), 50 * COIN, 0)
        .unwrap();
    let tx2 = alice
        .pay(&chain, carol.primary_address(), 50 * COIN, 0)
        .unwrap();
    assert_eq!(tx1.inputs[0].prev, tx2.inputs[0].prev);

    let mut pool = Mempool::new();
    pool.add(tx1.clone(), &mut chain).unwrap();
    assert!(matches!(
        pool.add(tx2.clone(), &mut chain),
        Err(mempool::MempoolError::Conflict(_))
    ));

    let b = block_on(
        &chain,
        chain.tip(),
        vec![tx1.clone(), tx2.clone()],
        alice.primary_address(),
        0,
    );
    assert_eq!(chain.submit_block(b, None), Err(ChainError::DuplicateInput));

    extend(&mut chain, vec![tx1], alice.primary_address());
    let b = block_on(&chain, chain.tip(), vec![tx2], alice.primary_address(), 0);
    assert!(matches!(
        chain.submit_block(b, None),
        Err(ChainError::MissingInput(_))
    ));
}

#[test]
fn rejects_forged_and_mismatched_witnesses() {
    let (mut chain, alice, bob) = funded();
    let mallory = wallet(9);
    let honest = alice
        .pay(&chain, bob.primary_address(), 10 * COIN, 0)
        .unwrap();

    // Mallory redirects the payment and re-signs with her own key.
    let mut stolen = honest.clone();
    stolen.outputs[0].address = mallory.primary_address();
    assert!(matches!(
        chain.check_transaction(&stolen),
        Err(ChainError::BadSignature { .. })
    ));

    let spent = chain.utxo(&honest.inputs[0].prev).unwrap().output.clone();
    let mk = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"mallory");
    *stolen.inputs[0].witness.public_key_mut().unwrap() = mk.public_key().clone();
    *stolen.inputs[0].witness.signature_mut().unwrap() =
        mk.sign(stolen.sighash(chain.chain_id(), 0, &spent).as_bytes());
    assert_eq!(
        chain.check_transaction(&stolen),
        Err(ChainError::AddressMismatch)
    );

    // Tampered signature bytes.
    let mut tampered = honest.clone();
    tampered.inputs[0].witness.signature_mut().unwrap()[500] ^= 0x80;
    assert!(matches!(
        chain.check_transaction(&tampered),
        Err(ChainError::BadSignature { .. })
    ));

    assert!(chain.check_transaction(&honest).is_ok());
}

#[test]
fn signatures_do_not_replay_across_networks() {
    let (chain, alice, bob) = funded();
    let tx = alice
        .pay(&chain, bob.primary_address(), 10 * COIN, 0)
        .unwrap();
    let spent = chain.utxo(&tx.inputs[0].prev).unwrap().output.clone();
    let pk = &tx.inputs[0].witness.key().unwrap().0;
    let sig = &tx.inputs[0].witness.key().unwrap().1;
    let here = tx.sighash(chain.chain_id(), 0, &spent);
    let other = tx.sighash(&Params::mainnet().chain_id(), 0, &spent);
    assert!(pk.verify(here.as_bytes(), sig));
    assert!(!pk.verify(other.as_bytes(), sig));
}

#[test]
fn disallowed_scheme_is_rejected() {
    let mut params = Params::regtest();
    params.allowed_schemes = vec![SigScheme::SlhDsaShake256s];
    let mut chain = Chain::new(params);
    let alice = wallet(1);
    for _ in 0..3 {
        extend(&mut chain, vec![], alice.primary_address());
    }
    let tx = alice
        .pay(&chain, wallet(2).primary_address(), COIN, 0)
        .unwrap();
    assert_eq!(
        chain.check_transaction(&tx),
        Err(ChainError::SchemeNotAllowed)
    );
}

#[test]
fn coinbase_rules() {
    let (mut chain, alice, _) = funded();
    // Overpaying coinbase.
    let mut b = block_on(&chain, chain.tip(), vec![], alice.primary_address(), 0);
    b.txs[0].outputs[0].value += 1;
    b.header.merkle_root = b.compute_merkle_root();
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    assert!(matches!(
        chain.submit_block(b, None),
        Err(ChainError::CoinbaseOverpays { .. })
    ));

    // Immature spend: the coinbase at the tip.
    let tip_cb = chain.block_at(chain.height()).unwrap().txs[0].txid();
    let kp = KeyPair::from_seed(SigScheme::SlhDsaShake128f, &{
        let mut s = [1u8; 64].to_vec();
        s.extend_from_slice(&0u64.to_le_bytes());
        s
    });
    let mut tx = Transaction {
        version: 1,
        claim: None,
        inputs: vec![TxIn {
            prev: OutPoint {
                txid: tip_cb,
                index: 0,
            },
            witness: Witness::Key {
                public_key: kp.public_key().clone(),
                signature: vec![],
            },
        }],
        outputs: vec![TxOut {
            value: COIN,
            address: alice.primary_address(),
        }],
        lock_time: 0,
    };
    let spent = chain.utxo(&tx.inputs[0].prev).unwrap().output.clone();
    *tx.inputs[0].witness.signature_mut().unwrap() =
        kp.sign(tx.sighash(chain.chain_id(), 0, &spent).as_bytes());
    assert!(matches!(
        chain.check_transaction(&tx),
        Err(ChainError::ImmatureCoinbaseSpend(_))
    ));
}

#[test]
fn reorg_to_heavier_branch_reverts_spends() {
    let (mut chain, alice, bob) = funded();
    let fork_point = chain.tip();
    let pay = alice
        .pay(&chain, bob.primary_address(), 20 * COIN, 0)
        .unwrap();

    // Branch A (active): includes the payment.
    extend(&mut chain, vec![pay.clone()], alice.primary_address());
    assert_eq!(bob.balance(&chain), 20 * COIN);

    // Branch B: two empty blocks from the fork point, mined by bob.
    let b1 = block_on(&chain, fork_point, vec![], bob.primary_address(), 1);
    assert_eq!(
        chain.submit_block(b1.clone(), None),
        Ok(Accepted::SideBranch)
    );
    let b2 = block_on(&chain, b1.hash(), vec![], bob.primary_address(), 1);
    assert_eq!(
        chain.submit_block(b2.clone(), None),
        Ok(Accepted::NewTip {
            height: 5,
            reorg_depth: 1
        })
    );
    assert_eq!(chain.tip(), b2.hash());
    // Payment reverted; bob now holds two coinbases instead.
    assert_eq!(bob.balance(&chain), 100 * COIN);
    assert_eq!(alice.balance(&chain), 150 * COIN);
    assert!(chain.utxo(&pay.inputs[0].prev).is_some());

    // The reverted payment is valid again on the new chain.
    assert!(chain.check_transaction(&pay).is_ok());
}

#[test]
fn invalid_heavier_branch_is_rejected_and_chain_restored() {
    let (mut chain, alice, bob) = funded();
    let fork_point = chain.tip();
    extend(&mut chain, vec![], alice.primary_address());
    let tip = chain.tip();

    let b1 = block_on(&chain, fork_point, vec![], bob.primary_address(), 1);
    chain.submit_block(b1.clone(), None).unwrap();
    // b2 has a coinbase that overpays; PoW and merkle are fine, so it is
    // only caught during connection.
    let mut b2 = block_on(&chain, b1.hash(), vec![], bob.primary_address(), 1);
    b2.txs[0].outputs[0].value += 1;
    b2.header.merkle_root = b2.compute_merkle_root();
    bqpcoin::miner::mine(&mut b2, &chain.params().pow, 1 << 20).unwrap();
    assert!(matches!(
        chain.submit_block(b2.clone(), None),
        Err(ChainError::CoinbaseOverpays { .. })
    ));
    assert_eq!(chain.tip(), tip);
    assert_eq!(alice.balance(&chain), 200 * COIN);

    // Descendants of the invalid block are rejected outright.
    let b3 = block_on(&chain, b2.hash(), vec![], bob.primary_address(), 1);
    assert_eq!(chain.submit_block(b3, None), Err(ChainError::ParentInvalid));
}

#[test]
fn header_rules() {
    let (mut chain, alice, _) = funded();
    let mut b = block_on(&chain, chain.tip(), vec![], alice.primary_address(), 0);
    b.header.time = chain.median_time_past(&chain.tip());
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    assert_eq!(chain.submit_block(b, None), Err(ChainError::TimeTooOld));

    let b = block_on(&chain, chain.tip(), vec![], alice.primary_address(), 0);
    let now = b.header.time - bqpcoin::chain::MAX_FUTURE_BLOCK_TIME - 1;
    assert_eq!(
        chain.submit_block(b.clone(), Some(now)),
        Err(ChainError::TimeTooNew)
    );

    let mut bad = b.clone();
    bad.header.target /= 2;
    bqpcoin::miner::mine(&mut bad, &chain.params().pow, 1 << 20).unwrap();
    assert_eq!(chain.submit_block(bad, None), Err(ChainError::BadTarget));

    let mut bad = b.clone();
    bad.txs[0].outputs[0].value -= 1;
    assert_eq!(
        chain.submit_block(bad, None),
        Err(ChainError::BadMerkleRoot)
    );

    let mut weak = b.clone();
    while bqpcoin::pow::meets_target(&weak.header, &chain.params().pow) {
        weak.header.nonce += 1;
    }
    assert_eq!(
        chain.submit_block(weak, None),
        Err(ChainError::BadProofOfWork)
    );

    let mut orphan = b.clone();
    orphan.header.prev = Hash512([7; 64]);
    bqpcoin::miner::mine(&mut orphan, &chain.params().pow, 1 << 20).unwrap();
    assert_eq!(chain.submit_block(orphan, None), Err(ChainError::Orphan));

    assert!(matches!(
        chain.submit_block(b.clone(), None),
        Ok(Accepted::NewTip { .. })
    ));
    assert_eq!(chain.submit_block(b, None), Ok(Accepted::AlreadyKnown));
}

#[test]
fn block_serialization_roundtrip() {
    let (mut chain, alice, bob) = funded();
    let tx = alice.pay(&chain, bob.primary_address(), COIN, 10).unwrap();
    let b = extend(&mut chain, vec![tx], alice.primary_address());
    let bytes = b.to_bytes();
    assert_eq!(Block::from_bytes(&bytes).unwrap(), b);
    assert!(Block::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(Block::from_bytes(&extra).is_err());
}

#[test]
fn difficulty_retargets() {
    let mut chain = Chain::new(Params::regtest());
    let addr = wallet(1).primary_address();
    let start = chain.next_target();
    // Mine one interval at 4x the target spacing -> easier target.
    for h in 1..=10u64 {
        let mut b = block_on(&chain, chain.tip(), vec![], addr, 0);
        b.header.time = T0 + 2400 * h;
        bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
        chain.submit_block(b, None).unwrap();
    }
    assert!(chain.next_target() > start);
}

#[test]
fn locator_fork_and_header_prechecks() {
    let mut chain = Chain::new(Params::regtest());
    let addr = wallet(1).primary_address();
    for _ in 0..30 {
        extend(&mut chain, vec![], addr);
    }
    let loc = chain.locator();
    assert_eq!(loc[0], chain.tip());
    assert_eq!(*loc.last().unwrap(), chain.block_at(0).unwrap().hash());
    assert!(loc.len() < 20, "exponential spacing");
    assert_eq!(chain.find_fork(&loc), 30);
    assert_eq!(chain.find_fork(&[Hash512([9; 64])]), 0);
    let hs = chain.headers_after(25, 100);
    assert_eq!(hs.len(), 5);
    assert_eq!(hs[0].prev, chain.block_at(25).unwrap().hash());

    // Headers extending the tip: valid run, then broken variants.
    let b1 = block_on(&chain, chain.tip(), vec![], addr, 0);
    let mut c2 = Chain::new(Params::regtest());
    for h in 1..=30 {
        c2.submit_block(chain.block_at(h).unwrap().clone(), None)
            .unwrap();
    }
    c2.submit_block(b1.clone(), None).unwrap();
    let b2 = block_on(&c2, b1.hash(), vec![], addr, 0);
    let run = vec![b1.header.clone(), b2.header.clone()];
    assert_eq!(chain.precheck_headers(&run), Ok(()));

    let mut gap = run.clone();
    gap[1].prev = Hash512([1; 64]);
    assert_eq!(
        chain.precheck_headers(&gap),
        Err(ChainError::DisconnectedHeaders)
    );
    let mut tgt = run.clone();
    tgt[1].target /= 2;
    assert_eq!(chain.precheck_headers(&tgt), Err(ChainError::BadTarget));
    let mut orphan = run;
    orphan[0].prev = Hash512([1; 64]);
    assert_eq!(chain.precheck_headers(&orphan), Err(ChainError::Orphan));
}

/// Wallet `tag`'s first key (wallets derive key i from seed ‖ i).
fn first_key(tag: u8) -> KeyPair {
    let mut s = [tag; 64].to_vec();
    s.extend_from_slice(&0u64.to_le_bytes());
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, &s)
}

/// tx1: alice → bob; tx2: bob spends tx1's first output (in the same block) → carol.
fn chained_pair(chain: &Chain, alice: &Wallet) -> (Transaction, Transaction) {
    let bob_key = first_key(2);
    let tx1 = alice.pay(chain, bob_key.address(), 10 * COIN, 0).unwrap();
    let spent = tx1.outputs[0].clone();
    let mut tx2 = Transaction {
        version: 1,
        claim: None,
        inputs: vec![TxIn {
            prev: OutPoint {
                txid: tx1.txid(),
                index: 0,
            },
            witness: Witness::Key {
                public_key: bob_key.public_key().clone(),
                signature: vec![],
            },
        }],
        outputs: vec![TxOut {
            value: 10 * COIN,
            address: wallet(3).primary_address(),
        }],
        lock_time: 0,
    };
    *tx2.inputs[0].witness.signature_mut().unwrap() =
        bob_key.sign(tx2.sighash(chain.chain_id(), 0, &spent).as_bytes());
    (tx1, tx2)
}

#[test]
fn failed_block_with_intra_block_spend_restores_utxo_set_exactly() {
    let (mut chain, alice, _) = funded();
    let before = chain.utxo_digest();
    let (tx1, tx2) = chained_pair(&chain, &alice);
    let mid = OutPoint {
        txid: tx1.txid(),
        index: 0,
    };

    // Valid except for an overpaying coinbase, which is only detected after
    // both transactions have been applied, so the rollback must undo them.
    let mut b = block_on(
        &chain,
        chain.tip(),
        vec![tx1.clone(), tx2.clone()],
        alice.primary_address(),
        0,
    );
    b.txs[0].outputs[0].value += 1;
    b.header.merkle_root = b.compute_merkle_root();
    pow_mine(&chain, &mut b);
    assert!(matches!(
        chain.submit_block(b, None),
        Err(ChainError::CoinbaseOverpays { .. })
    ));
    assert_eq!(chain.utxo_digest(), before);
    assert!(
        chain.utxo(&mid).is_none(),
        "intermediate output must not be resurrected"
    );

    // The same transactions in a valid block connect fine.
    extend(&mut chain, vec![tx1, tx2], alice.primary_address());
    assert!(chain.utxo(&mid).is_none(), "spent within the block");
}

#[test]
fn reorg_away_from_intra_block_spend_matches_fresh_chain() {
    let (mut chain, alice, bob) = funded();
    let fork = chain.tip();
    let (tx1, tx2) = chained_pair(&chain, &alice);
    let mid = OutPoint {
        txid: tx1.txid(),
        index: 0,
    };
    extend(&mut chain, vec![tx1, tx2], alice.primary_address());

    let c1 = block_on(&chain, fork, vec![], bob.primary_address(), 1);
    chain.submit_block(c1.clone(), None).unwrap();
    let c2 = block_on(&chain, c1.hash(), vec![], bob.primary_address(), 1);
    assert!(matches!(
        chain.submit_block(c2.clone(), None),
        Ok(Accepted::NewTip { reorg_depth: 1, .. })
    ));
    assert!(
        chain.utxo(&mid).is_none(),
        "intermediate output must not be resurrected"
    );

    // A chain that only ever saw the winning branch has the same ledger.
    let mut fresh = Chain::new(Params::regtest());
    for h in 1..=3 {
        fresh
            .submit_block(chain.block_at(h).unwrap(), None)
            .unwrap();
    }
    fresh.submit_block(c1, None).unwrap();
    fresh.submit_block(c2, None).unwrap();
    assert_eq!(chain.utxo_digest(), fresh.utxo_digest());
}

fn pow_mine(chain: &Chain, b: &mut Block) {
    bqpcoin::miner::mine(b, &chain.params().pow, 1 << 20).unwrap();
}

/// A coinbase-only block on `prev` with an explicit timestamp.
fn block_with_time(chain: &Chain, prev: Hash512, time: u64, reward: Address) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
    let cb = Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height),
            address: reward,
        }],
    );
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    pow_mine(chain, &mut b);
    b
}

/// The reviewer's merge blocker: with mainnet parameters, a retarget that
/// falls *inside* a header page at the fastest permitted adjustment must
/// pass the pre-check with exactly the value full validation computes.
/// Pre-checks don't evaluate PoW, so the page can be built without mining.
#[test]
fn mainnet_retarget_inside_header_page_passes_precheck() {
    let p = Params::mainnet();
    let chain = Chain::new(p.clone());
    let g = p.genesis_target;
    let interval = p.retarget_interval;
    let mut page: Vec<BlockHeader> = vec![];
    let mut prev = chain.tip();
    for h in 1..=interval {
        let target = if h == interval {
            // Window: block 1 .. block interval-1, mined one second apart:
            // far faster than ten minutes, so the hardest permitted target.
            let span = page[(interval - 2) as usize].time - page[0].time;
            p.next_target(g, span, p.retarget_intervals(h))
        } else {
            g
        };
        let hdr = BlockHeader {
            version: 1,
            prev,
            merkle_root: Hash512::ZERO,
            time: p.genesis_time + h as u64,
            target,
            nonce: 0,
        };
        prev = hdr.hash();
        page.push(hdr);
    }
    let boundary = page.last().unwrap().target;
    assert_eq!(boundary, g / 4, "fastest adjustment is exactly a quarter");
    assert_eq!(chain.precheck_headers(&page), Ok(()));

    // Just outside the permitted range on either side is rejected.
    let (hardest, easiest) = p.retarget_bounds(g, interval);
    for bad in [hardest - 1, easiest + 1] {
        let mut tampered = page.clone();
        tampered.last_mut().unwrap().target = bad;
        assert_eq!(
            chain.precheck_headers(&tampered),
            Err(ChainError::BadTarget)
        );
    }
}

/// The same real blocks, crossing a retarget at the fastest adjustment,
/// go through full validation on one chain and pre-check-then-validate on
/// another. Both paths must accept them.
#[test]
fn retarget_header_accepted_by_both_validation_paths() {
    let addr = wallet(1).primary_address();
    let mut full = Chain::new(Params::regtest());
    let interval = full.params().retarget_interval;
    let mut blocks = vec![];
    for h in 1..=interval + 2 {
        let b = block_with_time(&full, full.tip(), T0 + h as u64, addr);
        assert!(
            matches!(
                full.submit_block(b.clone(), None),
                Ok(Accepted::NewTip { .. })
            ),
            "full validation, height {h}"
        );
        blocks.push(b);
    }
    let g = full.params().genesis_target;
    let boundary = &blocks[(interval - 1) as usize].header;
    assert!(
        boundary.target < g,
        "fast first period must make mining harder"
    );

    let mut synced = Chain::new(Params::regtest());
    let headers: Vec<_> = blocks.iter().map(|b| b.header.clone()).collect();
    assert_eq!(
        synced.precheck_headers(&headers),
        Ok(()),
        "pre-check with the retarget inside the page"
    );
    for b in blocks {
        synced.submit_block(b, None).unwrap();
    }
    assert_eq!(synced.tip(), full.tip());
}

/// Launching long after the hard-coded genesis timestamp must not make the
/// first retarget easier. The first window starts at block 1, not genesis.
#[test]
fn delayed_launch_first_retarget_goes_the_right_way() {
    let addr = wallet(1).primary_address();
    let year = 365 * 24 * 3600;
    // A fast first period, one year after genesis: difficulty must rise.
    let mut fast = Chain::new(Params::regtest());
    let interval = fast.params().retarget_interval;
    for h in 1..interval {
        let b = block_with_time(&fast, fast.tip(), T0 + year + h as u64, addr);
        fast.submit_block(b, None).unwrap();
    }
    let g = fast.params().genesis_target;
    assert_eq!(fast.next_target(), g / 4, "fast first period → 4x harder");

    // A slow first period (40 minutes per block), also a year late:
    // difficulty must fall, by the measured ratio rather than because of
    // the year-long gap since genesis.
    let mut slow = Chain::new(Params::regtest());
    for h in 1..interval {
        let b = block_with_time(&slow, slow.tip(), T0 + year + 2400 * h as u64, addr);
        slow.submit_block(b, None).unwrap();
    }
    assert!(slow.next_target() > g * 3, "slow first period → ~4x easier");

    // On-schedule blocks keep difficulty unchanged, however late the launch.
    let mut steady = Chain::new(Params::regtest());
    for h in 1..interval {
        let b = block_with_time(&steady, steady.tip(), T0 + year + 600 * h as u64, addr);
        steady.submit_block(b, None).unwrap();
    }
    assert_eq!(steady.next_target(), g);
}

/// A reorganisation's losing branch is collected for the mempool within a
/// byte budget, oldest block first: with room for one payment, only the
/// older block's comes back.
#[test]
fn a_losing_branch_is_recovered_within_a_byte_budget() {
    let run = |budget: Option<usize>| {
        let mut chain = Chain::new(Params::regtest());
        if let Some(b) = budget {
            chain.set_reorg_recovery_bytes(b);
        }
        let (a, b) = (wallet(1), wallet(2));
        extend(&mut chain, vec![], a.primary_address());
        extend(&mut chain, vec![], b.primary_address());
        for _ in 0..2 {
            extend(&mut chain, vec![], wallet(9).primary_address());
        }
        let fork = chain.tip();
        let pa = a.pay(&chain, wallet(8).primary_address(), COIN, 0).unwrap();
        let pb = b.pay(&chain, wallet(8).primary_address(), COIN, 0).unwrap();
        extend(&mut chain, vec![pa.clone()], wallet(9).primary_address());
        extend(&mut chain, vec![pb.clone()], wallet(9).primary_address());
        assert!(chain.take_reorged_out().is_empty());
        // Three empty blocks from the fork point take both off.
        let mut prev = fork;
        for _ in 0..3 {
            let blk = block_on(&chain, prev, vec![], wallet(7).primary_address(), 1);
            prev = blk.hash();
            let _ = chain.submit_block(blk, None).unwrap();
        }
        assert_eq!(chain.tip(), prev);
        (pa, pb, chain.take_reorged_out())
    };
    let (pa, pb, all) = run(None);
    assert_eq!(all, vec![pa.clone(), pb], "oldest first");
    let (pa2, _, one) = run(Some(pa.to_bytes().len()));
    assert_eq!(pa2, pa);
    assert_eq!(one, vec![pa], "only what fits");
}
