//! The wallet's side of spending policies: descriptors, tracking policy
//! outputs, spending alone, and co-signing partial transactions.

use bqpcoin::block::merkle_root;
use bqpcoin::descriptor::{Descriptor, DescriptorError, KeyOrigin, checksum};
use bqpcoin::partial::{PartialError, PartialTx};
use bqpcoin::policy::{Clause, Condition, Policy, PolicyError, hashlock};
use bqpcoin::wallet::{PolicyBalance, WalletError};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], FAST)
}

fn payee() -> Address {
    KeyPair::from_seed(FAST, b"payee").address()
}

fn block_on(chain: &Chain, txs: Vec<Transaction>, pay: Address) -> Block {
    let prev = chain.tip();
    let height = chain.height() + 1;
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
            time: T0 + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    b
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>) {
    let b = block_on(chain, txs, payee());
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// A chain whose first `n` coinbases pay `addr`, then mature.
fn paying(addr: Address, n: usize) -> Chain {
    paying_with(Params::regtest(), addr, n)
}

/// [`paying`] under other parameters (a smaller block, say).
fn paying_with(params: Params, addr: Address, n: usize) -> Chain {
    let mut chain = Chain::new(params);
    for _ in 0..n {
        let b = block_on(&chain, vec![], addr);
        chain.submit_block(b, None).unwrap();
    }
    for _ in 0..2 {
        extend(&mut chain, vec![]);
    }
    chain
}

/// Pay `amount` from `w` to `addr` and mine it; returns the new output.
fn fund(chain: &mut Chain, w: &Wallet, addr: Address, amount: Amount) -> OutPoint {
    let tx = w.pay(chain, addr, amount, 1_000).unwrap();
    let out = OutPoint {
        txid: tx.txid(),
        index: 0,
    };
    extend(chain, vec![tx]);
    out
}

fn keys(k: u8, pks: &[&PublicKey]) -> Condition {
    Condition::Keys {
        k,
        keys: pks.iter().map(|p| (*p).clone()).collect(),
    }
}

/// A descriptor carrying each key's origin.
fn described(policy: Policy, origins: &[(PublicKey, KeyOrigin)]) -> Descriptor {
    Descriptor {
        policy,
        origins: origins.iter().cloned().collect(),
    }
}

// ---------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------

#[test]
fn descriptors_round_trip_exactly() {
    let (mut a, mut b) = (wallet(1), wallet(2));
    let (ka, oa) = a.new_policy_key().unwrap();
    let (kb, ob) = b.new_policy_key().unwrap();
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"x");
    let policy = Policy::new(vec![
        Clause(vec![keys(2, &[&ka, &kb, other.public_key()])]),
        Clause(vec![
            keys(1, &[&ka]),
            Condition::OlderBlocks(1008),
            Condition::AfterHeight(7),
            Condition::AfterTime(T0),
            Condition::HashLock(hashlock(&[3; 32])),
        ]),
    ])
    .unwrap();
    let d = described(policy.clone(), &[(ka.clone(), oa), (kb.clone(), ob)]);
    let text = d.to_string();
    assert!(text.starts_with("policy(and(keys(2,["), "{text}");
    assert!(text.contains(",192s:"), "{text}");
    let back = Descriptor::parse(&text).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.to_string(), text);
    assert_eq!(back.address(), policy.address());
    // Without origins, too.
    let bare = Descriptor::new(policy);
    assert_eq!(Descriptor::parse(&bare.to_string()).unwrap(), bare);
}

#[test]
fn malformed_descriptors_are_refused() {
    let mut a = wallet(1);
    let (ka, oa) = a.new_policy_key().unwrap();
    let d = described(
        Policy::new(vec![Clause(vec![
            keys(1, &[&ka]),
            Condition::OlderBlocks(10),
        ])])
        .unwrap(),
        &[(ka.clone(), oa)],
    );
    let text = d.to_string();
    let (body, _) = text.rsplit_once('#').unwrap();
    // The checksum: missing, wrong, or over another body.
    assert_eq!(Descriptor::parse(body), Err(DescriptorError::Checksum));
    let mut wrong = text.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == '0' { '1' } else { '0' });
    assert_eq!(Descriptor::parse(&wrong), Err(DescriptorError::Checksum));
    let older = body.replace("older(10)", "older(11)");
    assert_eq!(
        Descriptor::parse(&format!("{older}#{}", checksum(body))),
        Err(DescriptorError::Checksum)
    );
    // Bodies with valid checksums that aren't canonical or valid.
    let with = |b: String| Descriptor::parse(&format!("{b}#{}", checksum(&b)));
    let key_hex = bqpcoin::hash::to_hex(&ka.bytes);
    let syntax =
        |r: Result<Descriptor, DescriptorError>| matches!(r, Err(DescriptorError::Syntax(_)));
    assert!(syntax(with(body.replace("older(10)", "older(010)"))));
    assert!(syntax(with(body.replace("older(10)", "older( 10)"))));
    assert!(syntax(with(body.replace("older(10)", "older(-1)"))));
    assert!(syntax(with(body.replace("older(10)", "sooner(10)"))));
    assert!(syntax(with(
        body.replace(&key_hex, &key_hex.to_uppercase())
    )));
    assert!(syntax(with(body.replace("128f:", "129f:"))));
    assert!(syntax(with(format!("{body})"))));
    assert!(syntax(with(body.replace("policy(and(", "policy(("))));
    assert_eq!(
        with(body.replace(&key_hex, &key_hex[2..])),
        Err(DescriptorError::BadKey)
    );
    assert_eq!(
        with(body.replace("keys(1,", "keys(0,")),
        Err(DescriptorError::Policy(PolicyError::BadThreshold))
    );
    // A keyless clause.
    let keyless = format!("policy(and(keys(1,128f:{key_hex})),and(older(10)))");
    assert_eq!(
        with(keyless),
        Err(DescriptorError::Policy(PolicyError::NoKeys))
    );
    // One key with two origins, or with and without one.
    let tagged = format!(
        "[{}/{}]128f:{key_hex}",
        bqpcoin::hash::to_hex(&oa.fingerprint),
        oa.index
    );
    let retagged = format!(
        "[{}/{}]128f:{key_hex}",
        bqpcoin::hash::to_hex(&oa.fingerprint),
        oa.index + 1
    );
    assert_eq!(
        with(format!(
            "policy(and(keys(1,{tagged})),and(keys(1,{retagged})))"
        )),
        Err(DescriptorError::ConflictingOrigin)
    );
    assert_eq!(
        with(format!(
            "policy(and(keys(1,{tagged})),and(keys(1,128f:{key_hex})))"
        )),
        Err(DescriptorError::ConflictingOrigin)
    );
}

// ---------------------------------------------------------------------------
// Importing and tracking
// ---------------------------------------------------------------------------

#[test]
fn a_restored_wallet_recognises_its_policy_keys() {
    let mut alice = wallet(1);
    let mut bob = wallet(2);
    alice.new_policy_key().unwrap(); // index 1, unused
    let (ka, oa) = alice.new_policy_key().unwrap(); // index 2
    let (kb, ob) = bob.new_policy_key().unwrap();
    assert_eq!(oa.index, 2);
    let policy = Policy::new(vec![Clause(vec![keys(2, &[&ka, &kb])])]).unwrap();
    let d = described(policy.clone(), &[(ka.clone(), oa), (kb.clone(), ob)]);
    let addr = alice.import_descriptor(&d).unwrap();
    let funder = wallet(9);
    let mut chain = paying(funder.primary_address(), 2);
    fund(&mut chain, &funder, addr, 10 * COIN);
    let missing =
        |w: &Wallet, chain: &Chain| w.policy_coins(chain)[0].clauses[0].signatures_missing;
    assert_eq!(missing(&alice, &chain), 1);

    // From the seed and the descriptor alone, the same view.
    let mut restored = Wallet::from_seed(alice.seed().unwrap(), FAST);
    restored
        .import_descriptor(&Descriptor::parse(&d.to_string()).unwrap())
        .unwrap();
    assert_eq!(missing(&restored, &chain), 1);
    // Without origins it can't tell key 2 is its own.
    let mut blind = Wallet::from_seed(alice.seed().unwrap(), FAST);
    blind
        .import_descriptor(&Descriptor::new(policy.clone()))
        .unwrap();
    assert_eq!(missing(&blind, &chain), 2);
    // New keys come after the imported index, never at it.
    assert_eq!(restored.new_policy_key().unwrap().1.index, 3);

    // An origin claiming this wallet for a key it doesn't derive there.
    let mut lying = d.clone();
    lying
        .origins
        .insert(ka.clone(), KeyOrigin { index: 5, ..oa });
    let mut fresh = Wallet::from_seed(alice.seed().unwrap(), FAST);
    assert_eq!(
        fresh.import_descriptor(&lying),
        Err(WalletError::KeyMismatch { index: 5 })
    );
    assert!(fresh.policy_addresses().is_empty());
}

/// A vault: 2-of-2 with a cold key, or the hot key alone after 3 blocks,
/// or the hot key with a preimage.
#[test]
fn policy_coins_report_what_each_clause_needs() {
    let mut w = wallet(1);
    let (hot, _) = w.new_policy_key().unwrap();
    let cold = KeyPair::from_seed(FAST, b"cold");
    let secret = [5u8; 32];
    let policy = Policy::new(vec![
        Clause(vec![keys(2, &[&hot, cold.public_key()])]),
        Clause(vec![keys(1, &[&hot]), Condition::OlderBlocks(3)]),
        Clause(vec![
            keys(1, &[&hot]),
            Condition::HashLock(hashlock(&secret)),
        ]),
    ])
    .unwrap();
    let addr = w.import_descriptor(&Descriptor::new(policy)).unwrap();
    let mut chain = paying(w.primary_address(), 2);
    let out = fund(&mut chain, &w, addr, 10 * COIN);
    let coin = &w.policy_coins(&chain)[0];
    assert_eq!(coin.outpoint, out);
    let created = coin.height;
    let s = &coin.clauses;
    assert_eq!((s[0].signatures_missing, s[0].preimages_missing), (1, 0));
    assert!(s[1].alone() && s[1].min_height == created + 3);
    assert_eq!((s[2].signatures_missing, s[2].preimages_missing), (0, 1));
    assert_eq!(
        w.policy_balance(&chain),
        PolicyBalance {
            locked: 10 * COIN,
            ..Default::default()
        }
    );
    assert_eq!(
        w.sweep_policy(&chain, out, payee(), 1_000),
        Err(WalletError::NotSpendableAlone(out))
    );
    // The preimage makes clause 2 ready at once.
    w.add_preimage(secret).unwrap();
    assert_eq!(w.policy_balance(&chain).spendable, 10 * COIN);
    let tx = w.sweep_policy(&chain, out, payee(), 1_000).unwrap();
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
    // Without it, the timelock: ready once the next block is created + 3.
    let mut w2 = Wallet::from_seed(w.seed().unwrap(), FAST);
    w2.import_descriptor(&described(
        w.policy(&addr).unwrap().clone(),
        &[(
            hot.clone(),
            KeyOrigin {
                fingerprint: w.fingerprint(),
                index: 1,
            },
        )],
    ))
    .unwrap();
    while Wallet::next_block(&chain).0 < created + 3 {
        assert_eq!(w2.policy_balance(&chain).locked, 10 * COIN);
        extend(&mut chain, vec![]);
    }
    assert_eq!(w2.policy_balance(&chain).spendable, 10 * COIN);
    let tx = w2.sweep_policy(&chain, out, payee(), 1_000).unwrap();
    extend(&mut chain, vec![tx]);
    assert!(w2.policy_coins(&chain).is_empty());
}

#[test]
fn coinbase_policy_outputs_wait_for_maturity() {
    let mut w = wallet(1);
    let (k, _) = w.new_policy_key().unwrap();
    let policy = Policy::new(vec![Clause(vec![keys(1, &[&k])])]).unwrap();
    let addr = policy.address();
    w.import_descriptor(&Descriptor::new(policy)).unwrap();
    let mut chain = Chain::new(Params::regtest());
    let b = block_on(&chain, vec![], addr);
    chain.submit_block(b, None).unwrap();
    let maturity = chain.params().coinbase_maturity;
    assert_eq!(
        w.policy_coins(&chain)[0].clauses[0].min_height,
        1 + maturity
    );
    assert_eq!(w.policy_balance(&chain).locked, chain.params().subsidy(1));
    for _ in 0..maturity {
        extend(&mut chain, vec![]);
    }
    let out = w.policy_coins(&chain)[0].outpoint;
    let tx = w.sweep_policy(&chain, out, payee(), 1_000).unwrap();
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
}

// ---------------------------------------------------------------------------
// Co-signing
// ---------------------------------------------------------------------------

struct Escrow {
    chain: Chain,
    wallets: Vec<Wallet>,
    out: OutPoint,
}

/// A 2-of-3 between three wallets, each tracking it, funded with 10 coins.
fn escrow() -> Escrow {
    let mut wallets: Vec<Wallet> = (1..=3).map(wallet).collect();
    let (pks, origins): (Vec<_>, Vec<_>) = wallets
        .iter_mut()
        .map(|w| w.new_policy_key().unwrap())
        .unzip();
    let policy = Policy::new(vec![Clause(vec![Condition::Keys {
        k: 2,
        keys: pks.clone(),
    }])])
    .unwrap();
    let text = described(policy, &pks.into_iter().zip(origins).collect::<Vec<_>>()).to_string();
    for w in &mut wallets {
        w.import_descriptor(&Descriptor::parse(&text).unwrap())
            .unwrap();
    }
    let funder = wallet(9);
    let mut chain = paying(funder.primary_address(), 2);
    let addr = Descriptor::parse(&text).unwrap().address();
    let out = fund(&mut chain, &funder, addr, 10 * COIN);
    Escrow {
        chain,
        wallets,
        out,
    }
}

#[test]
fn co_signers_complete_a_two_of_three_spend() {
    let Escrow {
        mut chain,
        wallets,
        out,
    } = escrow();
    let (alice, bob, carol) = (&wallets[0], &wallets[1], &wallets[2]);
    assert_eq!(alice.policy_balance(&chain).needs_others, 10 * COIN);
    let pay = vec![TxOut {
        value: 10 * COIN - 1_000,
        address: payee(),
    }];
    let mut ptx = alice.start_policy_spend(&chain, &[(out, 0)], pay).unwrap();
    assert_eq!(alice.sign_partial(&chain, &mut ptx), Ok(1));
    assert_eq!(alice.sign_partial(&chain, &mut ptx), Ok(0));
    assert_eq!(ptx.signatures_missing(0), 1);
    assert_eq!(ptx.finalize(), Err(PartialError::Incomplete(0)));

    // Bob signs a copy off the wire; Carol signs another in parallel.
    let wire = ptx.to_bytes();
    let mut for_bob = PartialTx::from_bytes(&wire).unwrap();
    assert_eq!(for_bob, ptx);
    let mut for_carol = PartialTx::from_bytes(&wire).unwrap();
    assert_eq!(bob.sign_partial(&chain, &mut for_bob), Ok(1));
    assert_eq!(carol.sign_partial(&chain, &mut for_carol), Ok(1));
    // At the threshold, nobody signs more.
    assert_eq!(carol.sign_partial(&chain, &mut for_bob), Ok(0));
    let tx = PartialTx::from_bytes(&for_bob.to_bytes())
        .unwrap()
        .finalize()
        .unwrap();
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
    // Combining Carol's copy into Alice's completes it too.
    ptx.combine(&for_carol).unwrap();
    assert!(ptx.is_complete());
    assert_eq!(chain.check_transaction(&ptx.finalize().unwrap()), Ok(1_000));
    extend(&mut chain, vec![tx]);
    assert!(alice.policy_coins(&chain).is_empty());
}

#[test]
fn partial_transactions_check_what_they_carry() {
    let Escrow {
        mut chain,
        wallets,
        out,
    } = escrow();
    let (alice, bob) = (&wallets[0], &wallets[1]);
    let pay = |v| {
        vec![TxOut {
            value: v,
            address: payee(),
        }]
    };
    assert_eq!(
        alice.start_policy_spend(&chain, &[(out, 0)], pay(11 * COIN)),
        Err(WalletError::InsufficientFunds {
            available: 10 * COIN,
            needed: 11 * COIN
        })
    );
    assert_eq!(
        alice.start_policy_spend(&chain, &[(out, 1)], pay(COIN)),
        Err(WalletError::NoSuchClause)
    );
    let mut ptx = alice
        .start_policy_spend(&chain, &[(out, 0)], pay(COIN))
        .unwrap();
    alice.sign_partial(&chain, &mut ptx).unwrap();

    // Signatures are checked on the way in, from any source.
    let (&(c, k), sig) = ptx.inputs()[0].signatures.iter().next().unwrap();
    let mut bad = sig.clone();
    bad[100] ^= 1;
    let mut copy = ptx.clone();
    assert_eq!(
        copy.add_signature(0, c, k, bad.clone()),
        Err(PartialError::Invalid)
    );
    assert_eq!(
        copy.add_signature(0, c, (k + 1) % 3, sig.clone()),
        Err(PartialError::Invalid)
    );
    assert_eq!(
        copy.add_signature(0, c, 3, sig.clone()),
        Err(PartialError::Malformed)
    );
    // Past the last input: refused, not a panic.
    assert_eq!(
        copy.add_signature(1, c, k, sig.clone()),
        Err(PartialError::Malformed)
    );
    assert_eq!(copy.message(1), None);
    // A signature altered on the wire.
    let mut wire = ptx.to_bytes();
    let at = wire
        .windows(sig.len())
        .position(|w| w == sig.as_slice())
        .unwrap();
    wire[at + 100] ^= 1;
    assert_eq!(PartialTx::from_bytes(&wire), Err(PartialError::Invalid));
    // Inputs as the partial carries them, to rebuild it with changes.
    let spends = |p: &PartialTx| {
        p.inputs()
            .iter()
            .map(|i| (i.spent.clone(), i.clause.clone(), i.path.clone()))
            .collect::<Vec<_>>()
    };
    let mut wrong_path = spends(&ptx);
    wrong_path[0].2.push((false, Hash512([0; 64])));
    assert_eq!(
        PartialTx::new(*ptx.chain_id(), ptx.tx().clone(), wrong_path),
        Err(PartialError::Malformed)
    );
    // A repeated input can't be mined: no partial is made for it, so no
    // one signs (or spends a one-time leaf) on it.
    assert_eq!(
        alice.start_policy_spend(&chain, &[(out, 0), (out, 0)], pay(COIN)),
        Err(WalletError::Partial(PartialError::Malformed))
    );
    let mut twice = ptx.tx().clone();
    twice.inputs.push(twice.inputs[0].clone());
    let mut doubled = spends(&ptx);
    doubled.push(doubled[0].clone());
    assert_eq!(
        PartialTx::new(*ptx.chain_id(), twice, doubled),
        Err(PartialError::Malformed)
    );
    // Amounts as consensus checks them, with checked arithmetic: a
    // partial paying out more than its inputs, from the wire or built
    // locally, is refused before anyone can sign it.
    let mut wire = ptx.to_bytes();
    let at = wire
        .windows(8)
        .position(|w| w == COIN.to_le_bytes())
        .unwrap();
    wire[at..at + 8].copy_from_slice(&(11 * COIN).to_le_bytes());
    assert_eq!(PartialTx::from_bytes(&wire), Err(PartialError::Amounts));
    let mut over = ptx.tx().clone();
    over.outputs[0].value = 10 * COIN + 1;
    assert_eq!(
        PartialTx::new(*ptx.chain_id(), over, spends(&ptx)),
        Err(PartialError::Amounts)
    );
    let mut overflow = ptx.tx().clone();
    overflow.outputs = vec![
        TxOut {
            value: u64::MAX,
            address: payee(),
        },
        TxOut {
            value: 2,
            address: payee(),
        },
    ];
    assert_eq!(
        PartialTx::new(*ptx.chain_id(), overflow.clone(), spends(&ptx)),
        Err(PartialError::Amounts)
    );
    assert_eq!(
        alice.start_policy_spend(&chain, &[(out, 0)], overflow.outputs),
        Err(WalletError::Partial(PartialError::Amounts))
    );
    // Inputs whose total overflows, or exceeds MAX_MONEY.
    let mut two = ptx.tx().clone();
    two.inputs.push(TxIn {
        prev: OutPoint {
            txid: Hash512([9; 64]),
            index: 0,
        },
        ..two.inputs[0].clone()
    });
    for (value, what) in [
        (u64::MAX / 2 + 1, "overflow"),
        (tx::MAX_MONEY / 2 + 1, "over MAX_MONEY"),
    ] {
        let mut big = spends(&ptx);
        big[0].0.value = value;
        big.push(big[0].clone());
        assert_eq!(
            PartialTx::new(*ptx.chain_id(), two.clone(), big),
            Err(PartialError::Amounts),
            "{what}"
        );
    }
    // Another spend doesn't combine.
    let other = alice
        .start_policy_spend(&chain, &[(out, 0)], pay(2 * COIN))
        .unwrap();
    assert_eq!(ptx.clone().combine(&other), Err(PartialError::Different));

    // A co-signer checks the chain and the spent output before signing.
    let mut elsewhere = PartialTx::new(Hash512([7; 64]), ptx.tx().clone(), spends(&ptx)).unwrap();
    assert_eq!(
        bob.sign_partial(&chain, &mut elsewhere),
        Err(WalletError::WrongChain)
    );
    let mut more = spends(&ptx);
    more[0].0.value += COIN;
    let mut inflated = PartialTx::new(*ptx.chain_id(), ptx.tx().clone(), more).unwrap();
    assert_eq!(
        bob.sign_partial(&chain, &mut inflated),
        Err(WalletError::SpentMismatch(out))
    );
    // Once the output is spent, there is nothing to sign.
    let mut done = ptx.clone();
    bob.sign_partial(&chain, &mut done).unwrap();
    extend(&mut chain, vec![done.finalize().unwrap()]);
    assert_eq!(
        bob.sign_partial(&chain, &mut ptx),
        Err(WalletError::SpentMismatch(out))
    );
}

#[test]
fn hashlocks_take_preimages_from_the_wallet() {
    let mut w = wallet(1);
    let (k, _) = w.new_policy_key().unwrap();
    let secret = [9u8; 32];
    let policy = Policy::new(vec![Clause(vec![
        keys(1, &[&k]),
        Condition::HashLock(hashlock(&secret)),
    ])])
    .unwrap();
    let addr = w.import_descriptor(&Descriptor::new(policy)).unwrap();
    let mut chain = paying(w.primary_address(), 2);
    let out = fund(&mut chain, &w, addr, COIN);
    let pay = vec![TxOut {
        value: COIN - 1_000,
        address: payee(),
    }];
    let mut ptx = w.start_policy_spend(&chain, &[(out, 0)], pay).unwrap();
    assert_eq!(
        ptx.add_preimage(0, 1, vec![8; 32]),
        Err(PartialError::Invalid)
    );
    assert_eq!(
        ptx.add_preimage(0, 0, secret.to_vec()),
        Err(PartialError::Malformed)
    );
    assert_eq!(w.sign_partial(&chain, &mut ptx), Ok(1));
    assert_eq!(ptx.preimages_missing(0), 1);
    assert_eq!(ptx.finalize(), Err(PartialError::Incomplete(0)));
    // Knowing the secret, signing still doesn't reveal it: only an explicit
    // release for this input does.
    w.add_preimage(secret).unwrap();
    assert_eq!(w.sign_partial(&chain, &mut ptx), Ok(0));
    assert_eq!(ptx.preimages_missing(0), 1);
    assert_eq!(
        w.release_preimages(&chain, &mut ptx, 1),
        Err(WalletError::Partial(PartialError::Malformed))
    );
    assert_eq!(w.release_preimages(&chain, &mut ptx, 0), Ok(1));
    assert_eq!(chain.check_transaction(&ptx.finalize().unwrap()), Ok(1_000));
}

/// A wallet asked to sign a partial for a policy it doesn't track signs
/// nothing and keeps its secrets, even when it holds the key and knows the
/// preimage: someone else's transaction can't extract a swap secret.
#[test]
fn signing_an_unrelated_partial_keeps_preimages_private() {
    let mut w = wallet(1);
    let (k, _) = w.new_policy_key().unwrap();
    let secret = [4u8; 32];
    w.add_preimage(secret).unwrap();
    // A policy using w's key and w's secret, which w never imported.
    let policy = Policy::new(vec![Clause(vec![
        keys(1, &[&k]),
        Condition::HashLock(hashlock(&secret)),
    ])])
    .unwrap();
    let mut other = wallet(2);
    let addr = other.import_descriptor(&Descriptor::new(policy)).unwrap();
    let mut chain = paying(other.primary_address(), 2);
    let out = fund(&mut chain, &other, addr, COIN);
    let pay = vec![TxOut {
        value: COIN - 1_000,
        address: payee(),
    }];
    let mut ptx = other.start_policy_spend(&chain, &[(out, 0)], pay).unwrap();
    assert_eq!(w.sign_partial(&chain, &mut ptx), Ok(0));
    assert_eq!(
        w.release_preimages(&chain, &mut ptx, 0),
        Err(WalletError::UnknownPolicyOutput(out))
    );
    assert!(ptx.inputs()[0].preimages.is_empty());
    assert!(ptx.inputs()[0].signatures.is_empty());
    assert!(
        !PartialTx::from_bytes(&ptx.to_bytes())
            .unwrap()
            .to_bytes()
            .windows(32)
            .any(|win| win == secret)
    );
}

/// The seed and descriptors restore keys, not hashlock secrets: those are
/// backed up separately ([`Wallet::preimages`]). A restore without them
/// can't use a branch that needs one; with them, it can.
#[test]
fn preimages_are_restored_from_their_own_backup() {
    let mut w = wallet(1);
    let (k, o) = w.new_policy_key().unwrap();
    let secret = [6u8; 32];
    w.add_preimage(secret).unwrap();
    let d = described(
        Policy::new(vec![Clause(vec![
            keys(1, &[&k]),
            Condition::HashLock(hashlock(&secret)),
        ])])
        .unwrap(),
        &[(k.clone(), o)],
    );
    let addr = w.import_descriptor(&d).unwrap();
    let mut chain = paying(w.primary_address(), 2);
    let out = fund(&mut chain, &w, addr, COIN);
    let backup = w.preimages().unwrap();
    assert_eq!(backup, vec![secret]);

    let mut restored = Wallet::from_seed(w.seed().unwrap(), FAST);
    restored
        .import_descriptor(&Descriptor::parse(&d.to_string()).unwrap())
        .unwrap();
    assert_eq!(restored.policy_balance(&chain).needs_others, COIN);
    assert_eq!(
        restored.sweep_policy(&chain, out, payee(), 1_000),
        Err(WalletError::NotSpendableAlone(out))
    );
    for p in backup {
        restored.add_preimage(p).unwrap();
    }
    assert_eq!(restored.policy_balance(&chain).spendable, COIN);
    let tx = restored.sweep_policy(&chain, out, payee(), 1_000).unwrap();
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
}

/// A stateful key in a policy signs with a one-time leaf when the wallet
/// has signing state, which consensus then records.
#[test]
fn stateful_policy_keys_use_one_time_leaves() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-wpolicy-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    let mut w =
        Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &dir.join("state"))
            .unwrap();
    // The wallet's primary key in a 1-of-1 policy.
    let pk = w.public_key(&w.primary_address()).unwrap().clone();
    let policy = Policy::new(vec![Clause(vec![keys(1, &[&pk])])]).unwrap();
    let addr = w
        .import_descriptor(&described(
            policy,
            &[(
                pk.clone(),
                KeyOrigin {
                    fingerprint: w.fingerprint(),
                    index: 0,
                },
            )],
        ))
        .unwrap();
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..4 {
        let b = block_on(&chain, vec![], addr);
        chain.submit_block(b, None).unwrap();
    }
    for _ in 0..2 {
        extend(&mut chain, vec![]);
    }
    let coins = w.policy_coins(&chain);
    let tag = |tx: &Transaction| match &tx.inputs[0].witness {
        Witness::Policy(p) => match &p.satisfactions[0] {
            policy::Satisfaction::Signatures(s) => s[0].1[0],
            _ => panic!(),
        },
        _ => panic!(),
    };
    let leaf = |tx: &Transaction| match &tx.inputs[0].witness {
        Witness::Policy(p) => match &p.satisfactions[0] {
            policy::Satisfaction::Signatures(s) => {
                u32::from_be_bytes(s[0].1[1..5].try_into().unwrap())
            }
            _ => panic!(),
        },
        _ => panic!(),
    };
    let tx = w
        .sweep_policy(&chain, coins[0].outpoint, payee(), 1_000)
        .unwrap();
    assert_eq!(tag(&tx), 0, "a one-time signature");
    assert_eq!(leaf(&tx), 0);
    extend(&mut chain, vec![tx]);
    assert!(chain.is_leaf_used(&pk, 0));
    // A partial signed and abandoned (say, for a higher fee) keeps its
    // leaf: the replacement signs with the next one, and either is valid.
    let spend = |fee| {
        let value = coins[1].output.value - fee;
        let mut p = w
            .start_policy_spend(
                &chain,
                &[(coins[1].outpoint, 0)],
                vec![TxOut {
                    value,
                    address: payee(),
                }],
            )
            .unwrap();
        w.sign_partial(&chain, &mut p).unwrap();
        p.finalize().unwrap()
    };
    let abandoned = spend(1_000);
    let replacement = spend(5_000);
    assert_eq!((leaf(&abandoned), leaf(&replacement)), (1, 2));
    assert_eq!(chain.check_transaction(&abandoned), Ok(1_000));
    assert_eq!(chain.check_transaction(&replacement), Ok(5_000));
    extend(&mut chain, vec![replacement]);
    // An overspending partial is refused before signing, so it reserves no
    // leaf: the next spend signs with leaf 3.
    let too_much = vec![TxOut {
        value: coins[2].output.value + 1,
        address: payee(),
    }];
    assert_eq!(
        w.start_policy_spend(&chain, &[(coins[2].outpoint, 0)], too_much),
        Err(WalletError::InsufficientFunds {
            available: coins[2].output.value,
            needed: coins[2].output.value + 1
        })
    );
    let tx = w
        .sweep_policy(&chain, coins[2].outpoint, payee(), 1_000)
        .unwrap();
    assert_eq!(leaf(&tx), 3);
    // Without state, the fallback.
    w.detach_signing_state();
    let tx = w
        .sweep_policy(&chain, coins[3].outpoint, payee(), 1_000)
        .unwrap();
    assert_eq!(tag(&tx), 1, "the fallback");
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
    std::fs::remove_dir_all(dir).ok();
}

// ---------------------------------------------------------------------------
// Sizing (local policy: what a block template can hold)
// ---------------------------------------------------------------------------

/// A 2-of-3 whose keys use three schemes (128f, 192s, 256s), each wallet
/// tracking it, funded with 10 coins, on a chain under `params`.
fn mixed_escrow(params: Params) -> Escrow {
    let mut wallets: Vec<Wallet> = [
        (21u8, SigScheme::SlhDsaShake128f),
        (22, SigScheme::SlhDsaShake192s),
        (23, SigScheme::SlhDsaShake256s),
    ]
    .into_iter()
    .map(|(t, s)| Wallet::from_seed([t; 64], s))
    .collect();
    let (pks, origins): (Vec<_>, Vec<_>) = wallets
        .iter_mut()
        .map(|w| w.new_policy_key().unwrap())
        .unzip();
    let policy = Policy::new(vec![Clause(vec![Condition::Keys {
        k: 2,
        keys: pks.clone(),
    }])])
    .unwrap();
    let text = described(policy, &pks.into_iter().zip(origins).collect::<Vec<_>>()).to_string();
    for w in &mut wallets {
        w.import_descriptor(&Descriptor::parse(&text).unwrap())
            .unwrap();
    }
    let funder = wallet(9);
    let mut chain = paying_with(params, funder.primary_address(), 2);
    let addr = Descriptor::parse(&text).unwrap().address();
    let out = fund(&mut chain, &funder, addr, 10 * COIN);
    Escrow {
        chain,
        wallets,
        out,
    }
}

/// A policy spend's size bound counts each remaining signer at its
/// scheme's longest (the two largest of three before anyone signs, then
/// the signature present plus the largest remaining), and the finished
/// transaction is never larger.
#[test]
fn a_policy_spends_size_bound_covers_any_signers() {
    let Escrow {
        mut chain,
        wallets,
        out,
    } = mixed_escrow(Params::regtest());
    let (a, b) = (&wallets[0], &wallets[1]);
    let pay = vec![TxOut {
        value: 10 * COIN - 1_000,
        address: payee(),
    }];
    let mut ptx = a.start_policy_spend(&chain, &[(out, 0)], pay).unwrap();
    // Before anyone signs: the two longest of 128f (17,088), 192s
    // (16,224) and 256s (29,792), i.e. 256s and 128f.
    let before = ptx.max_final_size();
    a.sign_partial(&chain, &mut ptx).unwrap();
    // a's actual 128f signature and, still, the 256s.
    let after_a = ptx.max_final_size();
    assert_eq!(after_a, before);
    b.sign_partial(&chain, &mut ptx).unwrap();
    let tx = ptx.finalize().unwrap();
    // Finished with 128f and 192s: the bound less the 256s it allowed for,
    // plus the 192s it didn't.
    assert_eq!(tx.serialized_size(), after_a - 29_792 + 16_224);
    assert!(tx.serialized_size() <= ptx.max_final_size());
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
}

/// Too large for the block template: refused when the spend starts, and
/// a partial transaction received from elsewhere is refused before this
/// wallet signs it.
#[test]
fn an_oversized_policy_spend_is_refused_before_signing() {
    // Build the spend under the default limit to learn its bound.
    let Escrow {
        chain,
        wallets,
        out,
    } = mixed_escrow(Params::regtest());
    let pay = vec![TxOut {
        value: 10 * COIN - 1_000,
        address: payee(),
    }];
    let ptx = wallets[0]
        .start_policy_spend(&chain, &[(out, 0)], pay.clone())
        .unwrap();
    let bound = ptx.max_final_size();
    // The same chain with a template one byte too small for it.
    let mut small = Params::regtest();
    small.max_block_bytes = bound - 1 + bqpcoin::miner::TEMPLATE_RESERVE;
    small.max_claim_proof_bytes = 1024;
    let Escrow {
        chain: tight,
        wallets: tight_wallets,
        out: tight_out,
    } = mixed_escrow(small);
    assert!(matches!(
        tight_wallets[0].start_policy_spend(&tight, &[(tight_out, 0)], pay),
        Err(WalletError::TooLarge { .. })
    ));
    let mut received = PartialTx::from_bytes(&ptx.to_bytes()).unwrap();
    assert!(matches!(
        tight_wallets[1].sign_partial(&tight, &mut received),
        Err(WalletError::TooLarge { .. })
    ));
    assert_eq!(received.signatures_missing(0), 2, "nothing signed");
}
