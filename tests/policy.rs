//! Spending policies: a MAST of flat conjunctive clauses (k-of-n keys,
//! timelocks, hashlocks), and consensus checking them.

use bqpcoin::block::merkle_root;
use bqpcoin::mempool::Mempool;
use bqpcoin::policy::{
    Clause, Condition, MAX_DEPTH, Policy, PolicyError, PolicyWitness, Satisfaction, hashlock,
    policy_address, policy_sighash, root_of,
};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;

fn kp(tag: &str) -> KeyPair {
    KeyPair::from_seed(FAST, tag.as_bytes())
}

fn other() -> Address {
    kp("payee").address()
}

fn keys(k: u8, kps: &[&KeyPair]) -> Condition {
    Condition::Keys {
        k,
        keys: kps.iter().map(|p| p.public_key().clone()).collect(),
    }
}

fn block_on(chain: &Chain, prev: Hash512, txs: Vec<Transaction>, pay: Address, tag: u64) -> Block {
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
            address: pay,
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
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, pay: Address) -> Block {
    let b = block_on(chain, chain.tip(), txs, pay, 0);
    let r = chain.submit_block(b.clone(), None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    b
}

/// A chain whose coinbases at heights 1..=n pay `addr`; mature ones are
/// spendable at the next height.
fn paying(addr: Address, n: usize) -> Chain {
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..n {
        extend(&mut chain, vec![], addr);
    }
    chain
}

/// The coinbase output of block `height`.
fn coinbase_at(chain: &Chain, height: u32) -> OutPoint {
    let mut h = chain.tip();
    while chain.block(&h).unwrap().txs[0].lock_time != height {
        h = chain.block(&h).unwrap().header.prev;
    }
    OutPoint {
        txid: chain.block(&h).unwrap().txs[0].txid(),
        index: 0,
    }
}

/// Spend `prev` (a policy output) to `other()` with clause `i` of
/// `policy`, satisfied by `satisfy(clause, message)`.
fn spend(
    chain: &Chain,
    prev: OutPoint,
    policy: &Policy,
    i: usize,
    satisfy: &dyn Fn(&Clause, &[u8]) -> Vec<Satisfaction>,
) -> Transaction {
    let spent = chain.utxo(&prev).unwrap().output.clone();
    spend_clause(
        chain,
        prev,
        &spent,
        &policy.clauses[i],
        policy.path(i),
        satisfy,
    )
}

/// Spend `prev`, the output `spent` (on chain or not), to `other()` with
/// `clause` on `path`.
fn spend_clause(
    chain: &Chain,
    prev: OutPoint,
    spent: &TxOut,
    clause: &Clause,
    path: Vec<(bool, Hash512)>,
    satisfy: &dyn Fn(&Clause, &[u8]) -> Vec<Satisfaction>,
) -> Transaction {
    let mut tx = Transaction {
        version: 1,
        claim: None,
        inputs: vec![TxIn {
            prev,
            witness: Witness::Key {
                public_key: kp("placeholder").public_key().clone(),
                signature: vec![],
            },
        }],
        outputs: vec![TxOut {
            value: spent.value - 1_000,
            address: other(),
        }],
        lock_time: 0,
    };
    let msg = policy_sighash(&tx.sighash(chain.chain_id(), 0, spent), clause);
    let satisfactions = satisfy(clause, msg.as_bytes());
    tx.inputs[0].witness = Witness::Policy(PolicyWitness {
        path,
        clause: clause.clone(),
        satisfactions,
    });
    tx
}

/// Signatures by these keys (index, signer) over `msg`.
fn sigs(signers: &[(u8, &KeyPair)], msg: &[u8]) -> Satisfaction {
    Satisfaction::Signatures(signers.iter().map(|(i, k)| (*i, k.sign(msg))).collect())
}

// ---------------------------------------------------------------------------
// The tree and the encoding
// ---------------------------------------------------------------------------

#[test]
fn every_clause_has_one_path_to_the_root() {
    let a = kp("a");
    for n in [1usize, 2, 3, 5, 8, 13] {
        let clauses = (0..n)
            .map(|i| Clause(vec![keys(1, &[&a]), Condition::AfterHeight(i as u32)]))
            .collect();
        let p = Policy::new(clauses).unwrap();
        let root = p.root();
        for i in 0..n {
            assert_eq!(
                root_of(&p.clauses[i], &p.path(i)),
                root,
                "{n} clauses, clause {i}"
            );
            // Another clause on this path doesn't reach the root.
            let j = (i + 1) % n;
            if j != i {
                assert_ne!(root_of(&p.clauses[j], &p.path(i)), root);
            }
        }
        assert!(p.path(0).len() <= (n as f64).log2().ceil() as usize);
    }
    // A policy address is never the address of a key.
    let single = Policy::new(vec![Clause(vec![keys(1, &[&a])])]).unwrap();
    assert_ne!(single.address(), a.address());
    assert_eq!(single.address(), policy_address(&single.root()));
}

#[test]
fn malformed_policies_are_refused() {
    let (a, b) = (kp("a"), kp("b"));
    assert_eq!(Policy::new(vec![]), Err(PolicyError::Empty));
    assert_eq!(Policy::new(vec![Clause(vec![])]), Err(PolicyError::Empty));
    // Every clause needs a key: a preimage alone could be front-run.
    assert_eq!(
        Policy::new(vec![Clause(vec![Condition::HashLock([1; 32])])]),
        Err(PolicyError::NoKeys)
    );
    for (k, ks) in [(0u8, vec![&a]), (2, vec![&a])] {
        assert_eq!(
            Policy::new(vec![Clause(vec![keys(k, &ks)])]),
            Err(PolicyError::BadThreshold)
        );
    }
    assert_eq!(
        Policy::new(vec![Clause(vec![keys(1, &[&a, &b, &a])])]),
        Err(PolicyError::DuplicateKey)
    );
    let many: Vec<Condition> = (0..17).map(|_| keys(1, &[&a])).collect();
    assert_eq!(
        Policy::new(vec![Clause(many)]),
        Err(PolicyError::TooManyConditions)
    );
}

#[test]
fn policy_witnesses_round_trip_and_key_witnesses_are_unchanged() {
    let (a, b) = (kp("a"), kp("b"));
    let policy = Policy::new(vec![
        Clause(vec![
            keys(1, &[&a, &b]),
            Condition::HashLock(hashlock(&[7; 32])),
        ]),
        Clause(vec![
            keys(2, &[&a, &b]),
            Condition::OlderBlocks(3),
            Condition::AfterTime(T0),
        ]),
    ])
    .unwrap();
    let chain = paying(policy.address(), 3);
    let tx = spend(&chain, coinbase_at(&chain, 1), &policy, 1, &|_, m| {
        vec![
            sigs(&[(0, &a), (1, &b)], m),
            Satisfaction::Nothing,
            Satisfaction::Nothing,
        ]
    });
    let back = Transaction::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(back, tx);
    // A key witness encodes as before: scheme byte, key, signature.
    let key_tx = Transaction {
        inputs: vec![TxIn {
            prev: tx.inputs[0].prev,
            witness: Witness::Key {
                public_key: a.public_key().clone(),
                signature: vec![9; 3],
            },
        }],
        ..tx.clone()
    };
    let bytes = key_tx.to_bytes();
    let w = &bytes[bytes.len() - (1 + 1 + 32 + 1 + 3)..];
    assert_eq!(w[0], FAST as u8);
    assert_eq!(Transaction::from_bytes(&bytes).unwrap(), key_tx);
}

// ---------------------------------------------------------------------------
// Consensus
// ---------------------------------------------------------------------------

#[test]
fn two_of_three_multisig() {
    let (a, b, c) = (kp("a"), kp("b"), kp("c"));
    let policy = Policy::new(vec![Clause(vec![keys(2, &[&a, &b, &c])])]).unwrap();
    let mut chain = paying(policy.address(), 3);
    let prev = coinbase_at(&chain, 1);
    let ok = spend(&chain, prev, &policy, 0, &|_, m| {
        vec![sigs(&[(0, &a), (2, &c)], m)]
    });
    assert_eq!(chain.check_transaction(&ok), Ok(1_000));
    for (what, signers) in [
        ("one signature", vec![(0u8, &a)]),
        ("three signatures", vec![(0, &a), (1, &b), (2, &c)]),
        ("indices out of order", vec![(2, &c), (0, &a)]),
        ("one key twice", vec![(1, &b), (1, &b)]),
        ("an index past the keys", vec![(0, &a), (3, &c)]),
    ] {
        let tx = spend(&chain, prev, &policy, 0, &|_, m| vec![sigs(&signers, m)]);
        assert_eq!(
            chain.check_transaction(&tx),
            Err(ChainError::MalformedPolicy),
            "{what}"
        );
    }
    // A signature by the wrong key for its index.
    let wrong = spend(&chain, prev, &policy, 0, &|_, m| {
        vec![sigs(&[(0, &a), (1, &c)], m)]
    });
    assert!(matches!(
        chain.check_transaction(&wrong),
        Err(ChainError::BadSignature { .. })
    ));
    extend(&mut chain, vec![ok], other());
}

/// Signatures commit to the clause: plain sighash signatures, or ones made
/// for another clause with the same keys, don't verify.
#[test]
fn signatures_are_bound_to_their_clause() {
    let (a, b) = (kp("a"), kp("b"));
    let policy = Policy::new(vec![
        Clause(vec![keys(1, &[&a, &b]), Condition::AfterHeight(100)]),
        Clause(vec![keys(1, &[&a, &b])]),
    ])
    .unwrap();
    let mut chain = paying(policy.address(), 3);
    let prev = coinbase_at(&chain, 1);
    let honest = spend(&chain, prev, &policy, 1, &|_, m| vec![sigs(&[(0, &a)], m)]);
    assert_eq!(chain.check_transaction(&honest), Ok(1_000));
    // Signed over the plain sighash.
    let spent = chain.utxo(&prev).unwrap().output.clone();
    let plain = spend(&chain, prev, &policy, 1, &|_, _| {
        let tx = &honest;
        vec![sigs(
            &[(0, &a)],
            tx.sighash(chain.chain_id(), 0, &spent).as_bytes(),
        )]
    });
    assert!(matches!(
        chain.check_transaction(&plain),
        Err(ChainError::BadSignature { .. })
    ));
    // Clause 0's signature moved to clause 1.
    let for_zero = policy_sighash(
        &honest.sighash(chain.chain_id(), 0, &spent),
        &policy.clauses[0],
    );
    let moved = spend(&chain, prev, &policy, 1, &|_, _| {
        vec![sigs(&[(0, &a)], for_zero.as_bytes())]
    });
    assert!(matches!(
        chain.check_transaction(&moved),
        Err(ChainError::BadSignature { .. })
    ));
}

#[test]
fn a_clause_outside_the_tree_is_refused() {
    let a = kp("a");
    let policy = Policy::new(vec![
        Clause(vec![keys(1, &[&a]), Condition::AfterHeight(1_000)]),
        Clause(vec![keys(1, &[&a]), Condition::AfterHeight(2_000)]),
    ])
    .unwrap();
    let mut chain = paying(policy.address(), 3);
    let prev = coinbase_at(&chain, 1);
    // A clause the policy doesn't contain (no timelock), on a real path.
    let fake = Policy::new(vec![
        Clause(vec![keys(1, &[&a])]),
        policy.clauses[1].clone(),
    ])
    .unwrap();
    let tx = spend(&chain, prev, &fake, 0, &|_, m| vec![sigs(&[(0, &a)], m)]);
    assert_eq!(
        chain.check_transaction(&tx),
        Err(ChainError::AddressMismatch)
    );
    // A keyless clause can't be committed by Policy::new, and isn't
    // accepted if an address commits to one anyway.
    let keyless = Clause(vec![Condition::HashLock(hashlock(&[5; 32]))]);
    let addr = policy_address(&keyless.leaf());
    let mut chain2 = paying(addr, 3);
    let prev2 = coinbase_at(&chain2, 1);
    let spent = chain2.utxo(&prev2).unwrap().output.clone();
    let mut tx2 = spend(&chain2, prev2, &policy, 0, &|_, m| {
        vec![sigs(&[(0, &a)], m), Satisfaction::Nothing]
    });
    tx2.outputs[0].value = spent.value - 1_000;
    tx2.inputs[0].witness = Witness::Policy(PolicyWitness {
        clause: keyless,
        path: vec![],
        satisfactions: vec![Satisfaction::Preimage(vec![5; 32])],
    });
    assert_eq!(
        chain2.check_transaction(&tx2),
        Err(ChainError::MalformedPolicy)
    );
    let _ = &mut chain;
}

#[test]
fn absolute_height_and_time_locks() {
    let a = kp("a");
    // Spendable from height 6, and from a median-time-past of block 5's
    // time (the median of the 11 blocks before the spending block).
    let policy = Policy::new(vec![
        Clause(vec![keys(1, &[&a]), Condition::AfterHeight(6)]),
        Clause(vec![keys(1, &[&a]), Condition::AfterTime(T0 + 600 * 3)]),
    ])
    .unwrap();
    let mut chain = paying(policy.address(), 3);
    let prev = coinbase_at(&chain, 1);
    let by_height = |chain: &Chain| {
        spend(chain, prev, &policy, 0, &|_, m| {
            vec![sigs(&[(0, &a)], m), Satisfaction::Nothing]
        })
    };
    let by_time = |chain: &Chain| {
        spend(chain, prev, &policy, 1, &|_, m| {
            vec![sigs(&[(0, &a)], m), Satisfaction::Nothing]
        })
    };
    // Next block is height 4; its median-time-past is block 2's time.
    assert_eq!(
        chain.check_transaction(&by_height(&chain)),
        Err(ChainError::TimelockNotReached)
    );
    assert_eq!(
        chain.check_transaction(&by_time(&chain)),
        Err(ChainError::TimelockNotReached)
    );
    extend(&mut chain, vec![], other()); // height 4
    // A block at height 5 spending by height is refused, like the pool.
    let too_early = block_on(&chain, chain.tip(), vec![by_height(&chain)], other(), 1);
    assert_eq!(
        chain.submit_block(too_early, None),
        Err(ChainError::TimelockNotReached)
    );
    extend(&mut chain, vec![], other()); // height 5
    // Next block is height 6; its median-time-past is block 3's time.
    assert_eq!(chain.check_transaction(&by_height(&chain)), Ok(1_000));
    assert_eq!(chain.check_transaction(&by_time(&chain)), Ok(1_000));
    let tx = by_height(&chain);
    extend(&mut chain, vec![tx], other());
}

#[test]
fn a_relative_lock_counts_from_the_outputs_block() {
    let a = kp("a");
    let policy = Policy::new(vec![Clause(vec![
        keys(1, &[&a]),
        Condition::OlderBlocks(4),
    ])])
    .unwrap();
    let mut chain = paying(policy.address(), 3);
    // Coinbases at heights 1 and 3; the next block is height 4.
    let old = coinbase_at(&chain, 1);
    let young = coinbase_at(&chain, 3);
    let tx = |chain: &Chain, prev| {
        spend(chain, prev, &policy, 0, &|_, m| {
            vec![sigs(&[(0, &a)], m), Satisfaction::Nothing]
        })
    };
    assert_eq!(
        chain.check_transaction(&tx(&chain, old)),
        Err(ChainError::TimelockNotReached)
    );
    extend(&mut chain, vec![], other()); // next is height 5: 5 - 1 = 4
    assert_eq!(chain.check_transaction(&tx(&chain, old)), Ok(1_000));
    assert_eq!(
        chain.check_transaction(&tx(&chain, young)),
        Err(ChainError::TimelockNotReached)
    );
}

/// A hashed timelock contract: Alice takes the coins with the preimage, or
/// Bob takes them back after height 10.
#[test]
fn a_hashed_timelock_contract() {
    let (alice, bob) = (kp("alice"), kp("bob"));
    let secret = [42u8; 32];
    let policy = Policy::new(vec![
        Clause(vec![
            keys(1, &[&alice]),
            Condition::HashLock(hashlock(&secret)),
        ]),
        Clause(vec![keys(1, &[&bob]), Condition::AfterHeight(10)]),
    ])
    .unwrap();
    let mut chain = paying(policy.address(), 3);
    let prev = coinbase_at(&chain, 1);
    let claim = |chain: &Chain, preimage: Vec<u8>| {
        spend(chain, prev, &policy, 0, &|_, m| {
            vec![
                sigs(&[(0, &alice)], m),
                Satisfaction::Preimage(preimage.clone()),
            ]
        })
    };
    assert_eq!(
        chain.check_transaction(&claim(&chain, vec![41; 32])),
        Err(ChainError::BadPreimage)
    );
    assert_eq!(
        chain.check_transaction(&claim(&chain, vec![42; 31])),
        Err(ChainError::BadPreimage)
    );
    let refund = spend(&chain, prev, &policy, 1, &|_, m| {
        vec![sigs(&[(0, &bob)], m), Satisfaction::Nothing]
    });
    assert_eq!(
        chain.check_transaction(&refund),
        Err(ChainError::TimelockNotReached)
    );
    // The preimage without Alice's signature isn't enough.
    let thief = spend(&chain, prev, &policy, 0, &|_, m| {
        vec![
            sigs(&[(0, &bob)], m),
            Satisfaction::Preimage(secret.to_vec()),
        ]
    });
    assert!(matches!(
        chain.check_transaction(&thief),
        Err(ChainError::BadSignature { .. })
    ));
    let ok = claim(&chain, secret.to_vec());
    assert_eq!(chain.check_transaction(&ok), Ok(1_000));
    extend(&mut chain, vec![ok], other());
}

/// A stateful key in a policy: its one-time leaves are recorded and never
/// reused, as for a single-key spend.
#[test]
fn lms_keys_in_policies_keep_their_leaf_rules() {
    let lms = KeyPair::from_seed(SigScheme::LmsShake192Hybrid, b"policy lms");
    let a = kp("a");
    let policy = Policy::new(vec![Clause(vec![Condition::Keys {
        k: 2,
        keys: vec![lms.public_key().clone(), a.public_key().clone()],
    }])])
    .unwrap();
    let mut chain = paying(policy.address(), 4);
    let (p1, p2) = (coinbase_at(&chain, 1), coinbase_at(&chain, 2));
    let with_leaf = |chain: &Chain, prev, leaf| {
        spend(chain, prev, &policy, 0, &|_, m| {
            vec![Satisfaction::Signatures(vec![
                (0, lms.sign_one_time(leaf, m).unwrap()),
                (1, a.sign(m)),
            ])]
        })
    };
    let first = with_leaf(&chain, p1, 3);
    assert_eq!(first.one_time_nullifiers().len(), 1);
    extend(&mut chain, vec![first], other());
    assert!(chain.is_leaf_used(lms.public_key(), 3));
    assert_eq!(
        chain.check_transaction(&with_leaf(&chain, p2, 3)),
        Err(ChainError::LeafReused)
    );
    assert_eq!(
        chain.check_transaction(&with_leaf(&chain, p2, 4)),
        Ok(1_000)
    );
    // The fallback path is stateless.
    let fallback = spend(&chain, p2, &policy, 0, &|_, m| {
        vec![Satisfaction::Signatures(vec![
            (0, lms.sign(m)),
            (1, a.sign(m)),
        ])]
    });
    assert_eq!(chain.check_transaction(&fallback), Ok(1_000));
}

/// Every policy key must be a scheme the chain allows.
#[test]
fn policy_keys_must_use_allowed_schemes() {
    let a = kp("a");
    let policy = Policy::new(vec![Clause(vec![keys(1, &[&a])])]).unwrap();
    let mut params = Params::regtest();
    params.allowed_schemes = vec![SigScheme::SlhDsaShake192s];
    let mut chain = Chain::new(params);
    for _ in 0..3 {
        extend(&mut chain, vec![], policy.address());
    }
    let prev = coinbase_at(&chain, 1);
    let tx = spend(&chain, prev, &policy, 0, &|_, m| vec![sigs(&[(0, &a)], m)]);
    assert_eq!(
        chain.check_transaction(&tx),
        Err(ChainError::SchemeNotAllowed)
    );
}

/// A reorg that moves the spent output to a later block takes a relative
/// timelock back out of reach: the pooled spend is dropped.
#[test]
fn a_reorg_that_undoes_a_timelock_evicts_the_spend() {
    let funder = kp("funder");
    let a = kp("a");
    let policy = Policy::new(vec![Clause(vec![
        keys(1, &[&a]),
        Condition::OlderBlocks(3),
    ])])
    .unwrap();
    let mut chain = paying(funder.address(), 3);
    // Pay the policy at height 4, from the funder's height-1 coinbase.
    let prev = coinbase_at(&chain, 1);
    let spent = chain.utxo(&prev).unwrap().output.clone();
    let mut fund = Transaction {
        version: 1,
        claim: None,
        inputs: vec![TxIn {
            prev,
            witness: Witness::Key {
                public_key: funder.public_key().clone(),
                signature: vec![],
            },
        }],
        outputs: vec![TxOut {
            value: spent.value - 1_000,
            address: policy.address(),
        }],
        lock_time: 0,
    };
    let msg = fund.sighash(chain.chain_id(), 0, &spent);
    *fund.inputs[0].witness.signature_mut().unwrap() = funder.sign(msg.as_bytes());
    let fork = chain.tip(); // height 3
    extend(&mut chain, vec![fund.clone()], other()); // height 4
    extend(&mut chain, vec![], other()); // 5
    extend(&mut chain, vec![], other()); // 6; next is 7 = 4 + 3
    let out = OutPoint {
        txid: fund.txid(),
        index: 0,
    };
    let s = spend(&chain, out, &policy, 0, &|_, m| {
        vec![sigs(&[(0, &a)], m), Satisfaction::Nothing]
    });
    let mut pool = Mempool::new();
    pool.add(s.clone(), &mut chain).unwrap();
    // A heavier branch from height 3 that funds the policy at height 6.
    let b4 = block_on(&chain, fork, vec![], other(), 7);
    chain.submit_block(b4.clone(), None).unwrap();
    let b5 = block_on(&chain, b4.hash(), vec![], other(), 7);
    chain.submit_block(b5.clone(), None).unwrap();
    let b6 = block_on(&chain, b5.hash(), vec![fund], other(), 7);
    chain.submit_block(b6.clone(), None).unwrap();
    let b7 = block_on(&chain, b6.hash(), vec![], other(), 7);
    let r = chain.submit_block(b7, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    // The output now dates from height 6, and the next block is 8.
    assert_eq!(chain.utxo(&out).unwrap().height, 6);
    pool.sync_with_chain(&chain);
    assert!(!pool.contains(&s.txid()), "the spend is no longer valid");
    assert_eq!(
        chain.check_transaction(&s),
        Err(ChainError::TimelockNotReached)
    );
}

// ---------------------------------------------------------------------------
// Review follow-ups
// ---------------------------------------------------------------------------

/// A hybrid key record with the given LMS bytes and fallback key.
fn hybrid(lms: u8, fallback: &PublicKey) -> PublicKey {
    PublicKey {
        scheme: SigScheme::LmsShake192Hybrid,
        bytes: [vec![lms; 48], fallback.bytes.clone()].concat(),
    }
}

/// A key condition's threshold counts distinct *signing* keys: a hybrid's
/// LMS key or fallback listed again, alone or in another hybrid, would let
/// one signer fill two slots.
#[test]
fn keys_sharing_a_signing_key_are_refused() {
    let slh = |b: u8| PublicKey {
        scheme: SigScheme::SlhDsaShake192s,
        bytes: vec![b; 48],
    };
    let (f1, f2, f3) = (slh(1), slh(2), slh(3));
    let cond =
        |ks: Vec<PublicKey>| Policy::new(vec![Clause(vec![Condition::Keys { k: 2, keys: ks }])]);
    for (what, ks) in [
        ("shared fallback", vec![hybrid(1, &f1), hybrid(2, &f1)]),
        ("fallback alone", vec![hybrid(1, &f1), f1.clone()]),
        ("alone, then fallback", vec![f1.clone(), hybrid(1, &f1)]),
        ("shared LMS key", vec![hybrid(1, &f1), hybrid(1, &f2)]),
        ("identical records", vec![hybrid(1, &f1), hybrid(1, &f1)]),
    ] {
        assert_eq!(cond(ks), Err(PolicyError::DuplicateKey), "{what}");
    }
    assert!(cond(vec![hybrid(1, &f1), hybrid(2, &f2), f3.clone()]).is_ok());
    // Separate conditions may name the same key: "2 of {a, b, c}, and a"
    // is a policy, not a double count.
    assert!(
        Policy::new(vec![Clause(vec![
            Condition::Keys {
                k: 2,
                keys: vec![hybrid(1, &f1), f2.clone(), f3.clone()],
            },
            Condition::Keys {
                k: 1,
                keys: vec![f1.clone()],
            },
        ])])
        .is_ok()
    );
}

/// Consensus refuses the overlap even when every signature is valid: a
/// hybrid and its own fallback key, both signed by the fallback, don't make
/// a 2-of-2.
#[test]
fn a_shared_signing_key_cannot_fill_two_threshold_slots() {
    let f = KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"fallback");
    let h = hybrid(7, f.public_key());
    let clause = Clause(vec![Condition::Keys {
        k: 2,
        keys: vec![h.clone(), f.public_key().clone()],
    }]);
    assert_eq!(clause.validate(), Err(PolicyError::DuplicateKey));
    let addr = policy_address(&root_of(&clause, &[]));
    let chain = paying(addr, 3);
    let prev = coinbase_at(&chain, 1);
    let spent = chain.utxo(&prev).unwrap().output.clone();
    let tx = spend_clause(&chain, prev, &spent, &clause, vec![], &|_, m| {
        // The fallback's signature is valid for both records.
        let s = f.sign(m);
        assert!(h.verify(m, &[&[1u8][..], &s].concat()));
        assert!(f.public_key().verify(m, &s));
        vec![Satisfaction::Signatures(vec![
            (0, [&[1u8][..], &s].concat()),
            (1, s),
        ])]
    });
    let mut chain = chain;
    assert_eq!(
        chain.check_transaction(&tx),
        Err(ChainError::MalformedPolicy)
    );
}

/// Validation and the wire decoder bound a clause's path at the same
/// depth: a block valid locally is one every peer can decode.
#[test]
fn validation_and_decoding_agree_on_path_depth() {
    let a = kp("a");
    let clause = Clause(vec![keys(1, &[&a])]);
    for depth in [MAX_DEPTH, MAX_DEPTH + 1] {
        let path: Vec<(bool, Hash512)> = (0..depth)
            .map(|i| (i % 2 == 0, Hash512([i as u8; 64])))
            .collect();
        let mut chain = paying(policy_address(&root_of(&clause, &path)), 3);
        let prev = coinbase_at(&chain, 1);
        let spent = chain.utxo(&prev).unwrap().output.clone();
        let tx = spend_clause(&chain, prev, &spent, &clause, path, &|_, m| {
            vec![sigs(&[(0, &a)], m)]
        });
        let decoded = Transaction::from_bytes(&tx.to_bytes());
        if depth <= MAX_DEPTH {
            assert_eq!(decoded.unwrap(), tx);
            assert_eq!(chain.check_transaction(&tx), Ok(1_000));
            extend(&mut chain, vec![tx], other());
        } else {
            assert!(decoded.is_err());
            assert_eq!(
                chain.check_transaction(&tx),
                Err(ChainError::MalformedPolicy)
            );
            let b = block_on(&chain, chain.tip(), vec![tx], other(), 0);
            assert_eq!(
                chain.submit_block(b, None),
                Err(ChainError::MalformedPolicy)
            );
        }
    }
}

/// An output spent in the block that creates it has a relative age of 0:
/// `OlderBlocks(0)` holds there, `OlderBlocks(1)` doesn't, and the pool
/// (confirmed outputs only) refuses the child until its parent is mined.
#[test]
fn a_relative_lock_counts_from_the_parents_own_block() {
    let a = kp("a");
    let with_delay = |d| {
        Policy::new(vec![Clause(vec![
            keys(1, &[&a]),
            Condition::OlderBlocks(d),
        ])])
        .unwrap()
    };
    let mut chain = paying(a.address(), 4);
    // A pays `a`'s coinbase into `policy`; B spends A's output with it.
    let pair = |chain: &Chain, prev: OutPoint, policy: &Policy| {
        let spent = chain.utxo(&prev).unwrap().output.clone();
        let mut parent = Transaction {
            version: 1,
            claim: None,
            inputs: vec![TxIn {
                prev,
                witness: Witness::Key {
                    public_key: a.public_key().clone(),
                    signature: vec![],
                },
            }],
            outputs: vec![TxOut {
                value: spent.value - 1_000,
                address: policy.address(),
            }],
            lock_time: 0,
        };
        let sig = a.sign(parent.sighash(chain.chain_id(), 0, &spent).as_bytes());
        *parent.inputs[0].witness.signature_mut().unwrap() = sig;
        let out = OutPoint {
            txid: parent.txid(),
            index: 0,
        };
        let child = spend_clause(
            chain,
            out,
            &parent.outputs[0],
            &policy.clauses[0],
            policy.path(0),
            &|_, m| vec![sigs(&[(0, &a)], m), Satisfaction::Nothing],
        );
        (parent, child)
    };
    // In one block: a delay of 1 fails, a delay of 0 holds.
    let (p, c) = pair(&chain, coinbase_at(&chain, 1), &with_delay(1));
    let b = block_on(&chain, chain.tip(), vec![p, c], other(), 0);
    assert_eq!(
        chain.submit_block(b, None),
        Err(ChainError::TimelockNotReached)
    );
    let (p, c) = pair(&chain, coinbase_at(&chain, 1), &with_delay(0));
    extend(&mut chain, vec![p, c], other());
    // Across blocks: the pool refuses the child of an unconfirmed parent,
    // which is spendable one block after the parent's.
    let (p, c) = pair(&chain, coinbase_at(&chain, 2), &with_delay(1));
    let mut pool = Mempool::new();
    pool.add(p.clone(), &mut chain).unwrap();
    assert!(matches!(
        pool.add(c.clone(), &mut chain),
        Err(mempool::MempoolError::Invalid(ChainError::MissingInput(_)))
    ));
    extend(&mut chain, vec![p], other());
    assert_eq!(chain.check_transaction(&c), Ok(1_000));
    extend(&mut chain, vec![c], other());
}
