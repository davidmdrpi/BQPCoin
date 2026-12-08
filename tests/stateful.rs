//! The LMS/SLH-DSA hybrid (docs/ARCHITECTURE.md §2): its signatures, and
//! consensus refusing any one-time leaf that has already signed.

use std::sync::OnceLock;

use bqpcoin::block::merkle_root;
use bqpcoin::crypto::{P2P_AUTH_CONTEXT, TX_SIG_CONTEXT};
use bqpcoin::mempool::{Mempool, MempoolError};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const HYBRID: SigScheme = SigScheme::LmsShake192Hybrid;

/// One hybrid key for the whole file (its LMS tree is ~6.8 million hashes).
fn key() -> &'static KeyPair {
    static K: OnceLock<KeyPair> = OnceLock::new();
    K.get_or_init(|| KeyPair::from_seed(HYBRID, b"stateful test key"))
}

fn other() -> Address {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"someone else").address()
}

fn block_on(chain: &Chain, prev: Hash512, txs: Vec<Transaction>, tag: u64) -> Block {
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
            address: key().address(),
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

fn extend(chain: &mut Chain, txs: Vec<Transaction>) -> Block {
    let b = block_on(chain, chain.tip(), txs, 0);
    let r = chain.submit_block(b.clone(), None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    b
}

/// A regtest chain whose coinbases pay the hybrid key; `n` are mature.
fn funded(n: usize) -> Chain {
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..n + 2 {
        extend(&mut chain, vec![]);
    }
    chain
}

/// The key's spendable outputs, oldest first.
fn coins(chain: &Chain) -> Vec<OutPoint> {
    let addrs = [key().address()].into_iter().collect();
    let next = chain.height() + 1;
    let mut v: Vec<(u32, OutPoint)> = chain
        .utxos_for(&addrs)
        .filter(|(_, u)| !u.coinbase || next - u.height >= chain.params().coinbase_maturity)
        .map(|(op, u)| (u.height, *op))
        .collect();
    v.sort();
    v.into_iter().map(|(_, op)| op).collect()
}

/// Spend `prevs` to someone else, each input signed with the given leaf
/// (`None`: the stateless fallback).
fn spend(chain: &Chain, prevs: &[OutPoint], leaves: &[Option<u32>]) -> Transaction {
    let total: u64 = prevs
        .iter()
        .map(|p| chain.utxo(p).unwrap().output.value)
        .sum();
    let mut tx = Transaction {
        version: 1,
        claim: None,
        inputs: prevs
            .iter()
            .map(|p| TxIn {
                prev: *p,
                witness: Witness {
                    public_key: key().public_key().clone(),
                    signature: vec![],
                },
            })
            .collect(),
        outputs: vec![TxOut {
            value: total - 1_000,
            address: other(),
        }],
        lock_time: 0,
    };
    for (i, p) in prevs.iter().enumerate() {
        let spent = chain.utxo(p).unwrap().output.clone();
        let msg = tx.sighash(chain.chain_id(), i, &spent);
        tx.inputs[i].witness.signature = match leaves[i] {
            Some(q) => key().sign_one_time(q, msg.as_bytes()).unwrap(),
            None => key().sign(msg.as_bytes()),
        };
    }
    tx
}

#[test]
fn the_hybrid_signs_one_time_or_with_its_fallback() {
    let k = key();
    let pk = k.public_key();
    assert_eq!(pk.bytes.len(), 96);
    assert_eq!(HYBRID.public_key_len(), 96);
    assert_eq!(k.one_time_keys(), 1024);
    let one_time = k.sign_one_time(5, b"m").unwrap();
    let fallback = k.sign(b"m");
    assert_eq!(one_time.len(), 1 + 900);
    assert_eq!(Some(one_time.len()), HYBRID.one_time_signature_len());
    assert_eq!(fallback.len(), 1 + 16_224);
    assert_eq!(fallback.len(), HYBRID.signature_len());
    for sig in [&one_time, &fallback] {
        assert!(pk.verify(b"m", sig));
        assert!(!pk.verify(b"n", sig));
        // The transaction context isn't the P2P one, on either path.
        assert!(!pk.verify_with_context(P2P_AUTH_CONTEXT, b"m", sig));
        assert!(pk.verify_with_context(TX_SIG_CONTEXT, b"m", sig));
    }
    // The tag byte selects the path; another tag, or a signature under the
    // other path's tag, is refused.
    for (sig, tag) in [(&one_time, 1u8), (&fallback, 0), (&one_time, 2)] {
        let mut bad = sig.clone();
        bad[0] = tag;
        assert!(!pk.verify(b"m", &bad));
    }
    // Only a one-time signature has a leaf nullifier: its leaf's.
    assert_eq!(pk.one_time_nullifier(&one_time), pk.leaf_nullifier(5));
    assert_ne!(pk.leaf_nullifier(5), pk.leaf_nullifier(6));
    assert_eq!(pk.one_time_nullifier(&fallback), None);
    assert!(k.sign_one_time(1024, b"m").is_none());
    // Stateless keys have no leaves.
    let slh = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x");
    assert_eq!(slh.one_time_keys(), 0);
    assert!(slh.sign_one_time(0, b"m").is_none());
    assert_eq!(slh.public_key().leaf_nullifier(0), None);
}

#[test]
fn a_one_time_spend_is_accepted_and_its_leaf_recorded() {
    let mut chain = funded(1);
    let c = coins(&chain);
    let tx = spend(&chain, &c[..1], &[Some(0)]);
    assert_eq!(tx.inputs[0].witness.signature.len(), 901);
    assert!(!chain.is_leaf_used(key().public_key(), 0));
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
    extend(&mut chain, vec![tx]);
    assert!(chain.is_leaf_used(key().public_key(), 0));
    assert!(!chain.is_leaf_used(key().public_key(), 1));
}

/// Once a leaf has signed on chain, it never signs again: not in the pool,
/// not in a block, whatever it signs.
#[test]
fn a_used_leaf_is_refused_forever() {
    let mut chain = funded(2);
    let c = coins(&chain);
    let first = spend(&chain, &c[..1], &[Some(7)]);
    extend(&mut chain, vec![first]);
    let again = spend(&chain, &c[1..2], &[Some(7)]);
    assert_eq!(chain.check_transaction(&again), Err(ChainError::LeafReused));
    let mut pool = Mempool::new();
    assert_eq!(
        pool.add(again.clone(), &mut chain),
        Err(MempoolError::Invalid(ChainError::LeafReused))
    );
    let b = block_on(&chain, chain.tip(), vec![again], 0);
    assert_eq!(chain.submit_block(b, None), Err(ChainError::LeafReused));
    // Another leaf, or the fallback, spends that coin fine.
    assert_eq!(
        chain.check_transaction(&spend(&chain, &c[1..2], &[Some(8)])),
        Ok(1_000)
    );
    assert_eq!(
        chain.check_transaction(&spend(&chain, &c[1..2], &[None])),
        Ok(1_000)
    );
}

#[test]
fn one_leaf_twice_in_a_transaction_or_a_block_is_refused() {
    let mut chain = funded(2);
    let c = coins(&chain);
    let twice = spend(&chain, &c[..2], &[Some(3), Some(3)]);
    assert_eq!(
        chain.check_transaction(&twice),
        Err(ChainError::DuplicateLeaf)
    );
    let fine = spend(&chain, &c[..2], &[Some(3), Some(4)]);
    assert_eq!(chain.check_transaction(&fine), Ok(1_000));
    let (a, b) = (
        spend(&chain, &c[..1], &[Some(9)]),
        spend(&chain, &c[1..2], &[Some(9)]),
    );
    let blk = block_on(&chain, chain.tip(), vec![a, b], 0);
    assert_eq!(
        chain.submit_block(blk, None),
        Err(ChainError::DuplicateLeaf)
    );
}

/// Two pending transactions signed by one leaf conflict, first seen; once
/// one is mined, the other leaves the pool.
#[test]
fn pending_transactions_with_one_leaf_conflict() {
    let mut chain = funded(2);
    let c = coins(&chain);
    let mut pool = Mempool::new();
    let first = spend(&chain, &c[..1], &[Some(11)]);
    let second = spend(&chain, &c[1..2], &[Some(11)]);
    pool.add(first.clone(), &mut chain).unwrap();
    assert_eq!(
        pool.add(second.clone(), &mut chain),
        Err(MempoolError::ConflictingLeaf)
    );
    // Without the first in the pool, the second is accepted; mining the
    // first then evicts it.
    let mut pool = Mempool::new();
    pool.add(second.clone(), &mut chain).unwrap();
    extend(&mut chain, vec![first]);
    pool.sync_with_chain(&chain);
    assert!(!pool.contains(&second.txid()));
}

#[test]
fn a_reorg_frees_the_leaf_and_a_restart_keeps_it() {
    let mut chain = funded(1);
    let c = coins(&chain);
    let tx = spend(&chain, &c[..1], &[Some(2)]);
    let fork = chain.tip();
    let b1 = block_on(&chain, fork, vec![tx.clone()], 0);
    chain.submit_block(b1, None).unwrap();
    assert!(chain.is_leaf_used(key().public_key(), 2));
    let c1 = block_on(&chain, fork, vec![], 1);
    chain.submit_block(c1.clone(), None).unwrap();
    let c2 = block_on(&chain, c1.hash(), vec![], 1);
    chain.submit_block(c2, None).unwrap();
    assert!(
        !chain.is_leaf_used(key().public_key(), 2),
        "the reorg freed it"
    );
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));

    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-stateful-{}", u64::from_le_bytes(rnd)));
    let path = dir.join("chain.redb");
    {
        let mut chain = Chain::open(Params::regtest(), &path).unwrap();
        for _ in 0..3 {
            extend(&mut chain, vec![]);
        }
        let c = coins(&chain);
        let tx = spend(&chain, &c[..1], &[Some(6)]);
        extend(&mut chain, vec![tx]);
        assert!(chain.is_leaf_used(key().public_key(), 6));
    }
    let chain = Chain::open(Params::regtest(), &path).unwrap();
    assert!(chain.is_leaf_used(key().public_key(), 6));
    drop(chain);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The wallet spends a fresh leaf per input, never one it or the chain has
/// used; a copy restored from the seed skips the chain's used leaves, and
/// can sign statelessly instead.
#[test]
fn the_wallet_never_reuses_a_leaf() {
    let mut chain = Chain::new(Params::regtest());
    let alice = Wallet::from_seed([3; 64], HYBRID);
    let addr = alice.primary_address();
    for _ in 0..6 {
        let b = {
            let mut b = block_on(&chain, chain.tip(), vec![], 0);
            b.txs[0].outputs[0].address = addr;
            b.header.merkle_root =
                merkle_root(&b.txs.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
            miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
            b
        };
        chain.submit_block(b, None).unwrap();
    }
    let pk = |tx: &Transaction| tx.inputs[0].witness.public_key.clone();
    let leaf = |tx: &Transaction| {
        let sig = &tx.inputs[0].witness.signature;
        assert_eq!(sig.len(), 901, "a one-time signature");
        u32::from_be_bytes(sig[1..5].try_into().unwrap())
    };
    let t1 = alice.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    let t2 = alice.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    assert_eq!((leaf(&t1), leaf(&t2)), (0, 1), "a fresh leaf each time");
    extend(&mut chain, vec![t1.clone()]);
    assert!(chain.is_leaf_used(&pk(&t1), 0));
    // A copy from the same seed starts afresh, but skips what the chain
    // records: leaf 0 is used, so it takes leaf 1 (which only the other
    // copy's pending t2 used; set_one_time_signing(false) avoids that).
    let restored = Wallet::from_seed([3; 64], HYBRID);
    let t3 = restored.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    assert_eq!(leaf(&t3), 1);
    let mut careful = Wallet::from_seed([3; 64], HYBRID);
    careful.set_one_time_signing(false);
    let t4 = careful.pay(&chain, other(), 10 * COIN, 1_000).unwrap();
    assert_eq!(t4.inputs[0].witness.signature.len(), 1 + 16_224);
    assert_eq!(chain.check_transaction(&t4), Ok(1_000));
}

#[test]
fn mainnet_allows_the_hybrid_but_not_as_a_p2p_identity() {
    let main = Params::mainnet();
    assert!(main.allowed_schemes.contains(&HYBRID));
    assert!(main.validate().is_ok());
    let mut bad = Params::regtest();
    bad.p2p_identity_scheme = HYBRID;
    assert!(bad.validate().is_err());
}
