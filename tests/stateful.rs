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
                witness: Witness::Key {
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
        *tx.inputs[i].witness.signature_mut().unwrap() = match leaves[i] {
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
    assert_eq!(tx.inputs[0].witness.key().unwrap().1.len(), 901);
    assert!(!chain.is_leaf_used(key().public_key(), 0));
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
    extend(&mut chain, vec![tx]);
    assert!(chain.is_leaf_used(key().public_key(), 0));
    assert!(!chain.is_leaf_used(key().public_key(), 1));
}

/// While a leaf's spend is on the active chain, the leaf signs nothing
/// else: not in the pool, not in a block, whatever it signs.
#[test]
fn a_leaf_on_the_active_chain_is_refused() {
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

// ---------------------------------------------------------------------------
// The wallet's signing state (PR #13 reviews)
// ---------------------------------------------------------------------------

use bqpcoin::signing_state::SigningState;
use std::path::{Path, PathBuf};

/// A fresh directory for one test's state files.
fn state_dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A regtest chain with `n` mature coinbases paying `addr`.
fn chain_paying(addr: Address, n: usize) -> Chain {
    let mut chain = Chain::new(Params::regtest());
    for _ in 0..n + 2 {
        let mut b = block_on(&chain, chain.tip(), vec![], 0);
        b.txs[0].outputs[0].address = addr;
        b.header.merkle_root = merkle_root(&b.txs.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
        miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
        chain.submit_block(b, None).unwrap();
    }
    chain
}

/// The leaf of a payment's (single) input, or `None` for the fallback.
fn leaf_of(tx: &Transaction) -> Option<u32> {
    let sig = &tx.inputs[0].witness.key().unwrap().1;
    match sig.len() {
        901 => Some(u32::from_be_bytes(sig[1..5].try_into().unwrap())),
        16_225 => None,
        n => panic!("unexpected signature length {n}"),
    }
}

fn pay(w: &Wallet, chain: &Chain) -> Transaction {
    w.pay(chain, other(), 10 * COIN, 1_000).unwrap()
}

/// The same wallet, restarted from its seed with the state at `path`
/// (attached if it opens and is the wallet's own).
fn restart(seed: [u8; 64], path: &Path) -> (Wallet, std::io::Result<()>) {
    let mut w = Wallet::from_seed(seed, HYBRID);
    let attached = SigningState::open(path).and_then(|s| w.attach_signing_state(s));
    (w, attached)
}

/// Copy the state and its lock file from `from` to `to` (paths of the
/// state file).
fn copy_state(from: &Path, to: &Path) {
    let lock = |p: &Path| PathBuf::from(format!("{}.lock", p.display()));
    std::fs::copy(from, to).unwrap();
    std::fs::copy(lock(from), lock(to)).unwrap();
}

/// A wallet with no signing state, as after any seed-only restore, never
/// signs with a leaf: it can't know which leaves its other copies
/// released.
#[test]
fn a_wallet_without_signing_state_signs_statelessly() {
    let w = Wallet::from_seed([3; 64], HYBRID);
    let mut chain = chain_paying(w.primary_address(), 1);
    let tx = pay(&w, &chain);
    assert_eq!(leaf_of(&tx), None);
    assert_eq!(chain.check_transaction(&tx), Ok(1_000));
}

/// With its live state, each payment reserves a fresh leaf before signing.
/// A signature released and abandoned, or a restart before anything was
/// broadcast, still counts: the restarted wallet never offers that leaf
/// again.
#[test]
fn abandoned_payments_and_restarts_never_reuse_a_leaf() {
    let dir = state_dir("abandon");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let seed = w.seed().unwrap();
    let mut chain = chain_paying(w.primary_address(), 1);
    let t1 = pay(&w, &chain);
    let t2 = pay(&w, &chain); // abandoned: never broadcast
    assert_eq!((leaf_of(&t1), leaf_of(&t2)), (Some(0), Some(1)));
    assert_eq!(chain.check_transaction(&t1), Ok(1_000));
    drop(w);
    let (w, attached) = restart(seed, &path);
    attached.unwrap();
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reorg frees a leaf in consensus, but never in the wallet: after the
/// spend that used it is reorganised out, and a restart, the wallet still
/// skips it.
#[test]
fn a_reorg_and_restart_never_free_a_leaf_in_the_wallet() {
    let dir = state_dir("reorg");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let seed = w.seed().unwrap();
    let mut chain = chain_paying(w.primary_address(), 1);
    let t1 = pay(&w, &chain);
    assert_eq!(leaf_of(&t1), Some(0));
    let pk = t1.inputs[0].witness.key().unwrap().0.clone();
    let fork = chain.tip();
    let b1 = block_on(&chain, fork, vec![t1], 0);
    chain.submit_block(b1, None).unwrap();
    assert!(chain.is_leaf_used(&pk, 0));
    let c1 = block_on(&chain, fork, vec![], 1);
    chain.submit_block(c1.clone(), None).unwrap();
    let c2 = block_on(&chain, c1.hash(), vec![], 1);
    chain.submit_block(c2, None).unwrap();
    assert!(!chain.is_leaf_used(&pk, 0), "consensus freed the leaf");
    drop(w);
    let (w, attached) = restart(seed, &path);
    attached.unwrap();
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(1), "the wallet did not");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A valid older backup of the state is never trusted: restored to a new
/// place, over the live files, or as the state file alone, it no longer
/// matches the live record, and the wallet signs with its fallback
/// instead of re-signing leaf 1, which it released after the backup.
#[test]
fn a_restored_older_backup_means_the_fallback() {
    let dir = state_dir("backup");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let seed = w.seed().unwrap();
    let chain = chain_paying(w.primary_address(), 1);
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(0));
    // A backup, valid in every byte, taken now...
    let backup = dir.join("backup");
    copy_state(&path, &backup);
    assert!(
        SigningState::open(&backup).is_err(),
        "a copy elsewhere is not live"
    );
    // ...then leaf 1 released and abandoned.
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(1));
    drop(w);
    // Restored to a new place.
    let elsewhere = state_dir("restored").join("signing-state");
    copy_state(&backup, &elsewhere);
    let (w, attached) = restart(seed, &elsewhere);
    assert!(attached.is_err());
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
    // Restored over the live files.
    let live = dir.join("live");
    copy_state(&path, &live);
    copy_state(&backup, &path);
    let (w, attached) = restart(seed, &path);
    assert!(attached.is_err());
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
    // Only the state file restored, over the live one.
    copy_state(&live, &path);
    std::fs::copy(&backup, &path).unwrap();
    let (w, attached) = restart(seed, &path);
    assert!(attached.is_err());
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(elsewhere.parent().unwrap());
}

/// Another wallet's valid, live state is refused: a wallet signs with a
/// leaf only from its own history.
#[test]
fn another_wallets_state_is_refused() {
    let dir = state_dir("other");
    let path = dir.join("signing-state");
    let theirs = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let chain = chain_paying(theirs.primary_address(), 1);
    assert_eq!(leaf_of(&pay(&theirs, &chain)), Some(0));
    let mut mine = Wallet::generate(HYBRID);
    let err = mine
        .attach_signing_state(SigningState::open(&path).unwrap())
        .unwrap_err();
    assert!(err.to_string().contains("another wallet"), "{err}");
    let chain = chain_paying(mine.primary_address(), 1);
    assert_eq!(leaf_of(&pay(&mine, &chain)), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// State is created only with a new wallet, never over an existing file.
#[test]
fn state_is_only_ever_created_fresh() {
    let dir = state_dir("fresh");
    let path = dir.join("signing-state");
    Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    assert!(Wallet::generate_with_signing_state(HYBRID, &path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wallet instances sharing one live state never get the same leaf, even
/// reserving at once from several threads.
#[test]
fn instances_sharing_state_never_share_a_leaf() {
    let dir = state_dir("shared");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let id = w.primary_key_id();
    let mut leaves: Vec<u32> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let path = &path;
                s.spawn(move || {
                    let state = SigningState::open(path).unwrap();
                    (0..25)
                        .map(|_| state.reserve(&id, 1024).unwrap().unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    leaves.sort();
    assert_eq!(leaves, (0..100).collect::<Vec<u32>>());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Past leaf 1,023 the wallet signs with the fallback by itself.
#[test]
fn an_exhausted_tree_falls_back() {
    let dir = state_dir("exhaust");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let chain = chain_paying(w.primary_address(), 1);
    let state = SigningState::open(&path).unwrap();
    for q in 0..1023 {
        assert_eq!(state.reserve(&w.primary_key_id(), 1024).unwrap(), Some(q));
    }
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(1023));
    assert_eq!(leaf_of(&pay(&w, &chain)), None, "exhausted: the fallback");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A state one reservation ahead of its lock can't come from a crash (the
/// lock is written first), only from a restore or tampering, so it means
/// the fallback. (The previous design accepted it as a crash and adopted the state,
/// which let a backup taken between the writes roll reservations back.)
#[test]
fn a_state_ahead_of_its_lock_means_the_fallback() {
    let dir = state_dir("crash");
    let path = dir.join("signing-state");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let seed = w.seed().unwrap();
    let chain = chain_paying(w.primary_address(), 1);
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(0));
    // Keep the lock file as it was, reserve once more, then put the old
    // lock file back: the state is now one reservation ahead of it.
    let lock = PathBuf::from(format!("{}.lock", path.display()));
    let old_lock = std::fs::read(&lock).unwrap();
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(1));
    drop(w);
    std::fs::write(&lock, old_lock).unwrap();
    let (w, attached) = restart(seed, &path);
    assert!(attached.is_err());
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Missing, corrupt or unwritable state means the fallback.
#[test]
fn missing_corrupt_or_unwritable_state_means_the_fallback() {
    let dir = state_dir("broken");
    let path = dir.join("signing-state");
    assert!(SigningState::open(&path).is_err(), "missing");
    let w = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let seed = w.seed().unwrap();
    let chain = chain_paying(w.primary_address(), 1);
    assert_eq!(leaf_of(&pay(&w, &chain)), Some(0));
    drop(w);
    // A stored counter altered: the lengths stay valid, so only the
    // checksum can tell.
    let live = std::fs::read(&path).unwrap();
    let mut bad = live.clone();
    bad[8 + 64 + 32 + 8 + 4 + 64] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    assert!(SigningState::open(&path).is_err(), "corrupt");
    // The lock file missing.
    std::fs::write(&path, &live).unwrap();
    let lock = PathBuf::from(format!("{}.lock", path.display()));
    let lock_bytes = std::fs::read(&lock).unwrap();
    std::fs::remove_file(&lock).unwrap();
    assert!(SigningState::open(&path).is_err(), "no lock file");
    std::fs::write(&lock, &lock_bytes).unwrap();
    // Attached, then its directory removed: reservations fail, so the
    // payment is signed with the fallback.
    let (mut w, attached) = restart(seed, &path);
    let _ = attached;
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
    w.detach_signing_state();
    assert_eq!(leaf_of(&pay(&w, &chain)), None);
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

/// A one-input, two-output payment's size on the wire under each
/// signature path (PR #13 review): what throughput depends on.
#[test]
fn payment_sizes_by_signature_path() {
    let slh = KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"size");
    let size = |pk: &bqpcoin::crypto::PublicKey, sig: Vec<u8>| {
        Transaction {
            version: 1,
            claim: None,
            inputs: vec![TxIn {
                prev: OutPoint {
                    txid: Hash512([1; 64]),
                    index: 0,
                },
                witness: Witness::Key {
                    public_key: pk.clone(),
                    signature: sig,
                },
            }],
            outputs: vec![
                TxOut {
                    value: COIN,
                    address: other(),
                };
                2
            ],
            lock_time: 0,
        }
        .to_bytes()
        .len()
    };
    let s192 = size(slh.public_key(), slh.sign(b"m"));
    let lms = size(key().public_key(), key().sign_one_time(0, b"m").unwrap());
    let fallback = size(key().public_key(), key().sign(b"m"));
    println!(
        "1-in/2-out payment: 192s {s192} B, hybrid one-time {lms} B, hybrid fallback {fallback} B; \
         {:.2}x the payments per block",
        s192 as f64 / lms as f64
    );
    assert_eq!(fallback - s192, 48 + 1, "the LMS key and the tag byte");
    assert!(s192 as f64 / lms as f64 > 13.0);
}

/// A file system reuses a freed inode number at once, so the inode alone
/// doesn't make a state file's identity unique over time: a backup of an
/// earlier generation, restored to a new place, can land on that
/// generation's freed inode. The inode's generation number tells them
/// apart. Many backup/reserve/restore rounds, every restore refused.
#[test]
fn a_restored_backup_on_a_reused_inode_is_refused() {
    let dir = state_dir("reuse");
    let path = dir.join("signing-state");
    let _w = Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &path).unwrap();
    let state = SigningState::open(&path).unwrap();
    let key = Hash512([2; 64]);
    let restored_dir = state_dir("reuse-restored");
    let restored = restored_dir.join("signing-state");
    let lock = |p: &Path| PathBuf::from(format!("{}.lock", p.display()));
    for round in 0..200 {
        state.reserve(&key, 1 << 20).unwrap();
        let backup = dir.join("backup");
        copy_state(&path, &backup);
        // The next reservation frees the backed-up generation's inode...
        state.reserve(&key, 1 << 20).unwrap();
        // ...which a restore elsewhere may be given.
        let _ = std::fs::remove_file(&restored);
        let _ = std::fs::remove_file(lock(&restored));
        copy_state(&backup, &restored);
        assert!(
            SigningState::open(&restored).is_err(),
            "round {round}: a restored backup was taken for the live state"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&restored_dir);
}

/// A backup taken between a reservation's two writes holds a state file
/// and a lock file one reservation apart. Restored elsewhere, neither
/// pairing is taken for the live state: recovery from a crash between the
/// writes goes by the identities the lock records, never by counts alone.
#[test]
fn a_backup_taken_between_the_two_writes_is_refused() {
    let dir = state_dir("mid-write");
    let path = dir.join("signing-state");
    let _w = Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &path).unwrap();
    let state = SigningState::open(&path).unwrap();
    let key = Hash512([2; 64]);
    let lock = |p: &Path| PathBuf::from(format!("{}.lock", p.display()));
    for round in 0..50 {
        state.reserve(&key, 1 << 20).unwrap();
        let old_state = dir.join("old-state");
        let old_lock = dir.join("old-lock");
        std::fs::copy(&path, &old_state).unwrap();
        std::fs::copy(lock(&path), &old_lock).unwrap();
        state.reserve(&key, 1 << 20).unwrap();
        for (what, st, lk) in [
            ("state ahead", &path, &old_lock),
            ("lock ahead", &old_state, &lock(&path)),
        ] {
            let to = state_dir("mid-write-restored").join("signing-state");
            std::fs::copy(st, &to).unwrap();
            std::fs::copy(lk, lock(&to)).unwrap();
            assert!(
                SigningState::open(&to).is_err(),
                "round {round}, {what}: a mixed backup was taken for the live state"
            );
            let _ = std::fs::remove_dir_all(to.parent().unwrap());
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The previous state file back in place, one reservation behind the lock
/// that names it: a crash after a reservation was recorded but before its
/// file was renamed into place, or a hard-link backup (`cp -al`,
/// rsnapshot) of that file put back after a reservation that returned,
/// and may have signed. They can't be told apart, so recovery completes
/// the pending reservation the lock records: its leaf stays consumed, and
/// is never offered again. (Simulated with a hard link kept to the
/// previous file and renamed back.)
#[test]
fn recovery_keeps_the_pending_leaf_consumed() {
    let dir = state_dir("crash");
    let path = dir.join("signing-state");
    let _w = Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &path).unwrap();
    let state = SigningState::open(&path).unwrap();
    let key = Hash512([2; 64]);
    let other = Hash512([3; 64]);
    assert_eq!(state.reserve(&key, 100).unwrap(), Some(0));
    assert_eq!(state.reserve(&other, 100).unwrap(), Some(0));
    let keep = dir.join("keep");
    std::fs::hard_link(&path, &keep).unwrap();
    // A reservation that returned: leaf 1 may have signed.
    assert_eq!(state.reserve(&key, 100).unwrap(), Some(1));
    std::fs::rename(&keep, &path).unwrap();
    drop(state);
    let state = SigningState::open(&path).unwrap();
    assert_eq!(state.next_leaf(&key).unwrap(), 2);
    assert_eq!(state.reserve(&key, 100).unwrap(), Some(2));
    assert_eq!(state.reserve(&other, 100).unwrap(), Some(1));
    drop(state);
    // And it stays so across another open.
    let state = SigningState::open(&path).unwrap();
    assert_eq!(state.reserve(&key, 100).unwrap(), Some(3));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Signing state needs inode generations. tmpfs (like NFS, FUSE and vfat)
/// doesn't give them, so state can't be created there, and the wallet has
/// no way to sign with a leaf: it fails closed.
#[test]
fn signing_state_needs_inode_generations() {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let tmpfs = mounts.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        f.get(1) == Some(&"/dev/shm") && f.get(2) == Some(&"tmpfs")
    });
    if !tmpfs {
        eprintln!("no tmpfs at /dev/shm: skipped");
        return;
    }
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = PathBuf::from(format!("/dev/shm/bqpcoin-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    let r = Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &dir.join("state"));
    assert_eq!(
        r.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::Unsupported)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Creating signing state that fails partway (here the pending state file
/// can't be written) leaves nothing behind: not the lock it had already
/// made, nor the state. A retry then succeeds.
#[test]
fn a_failed_state_write_leaves_nothing_behind() {
    let dir = state_dir("partial");
    let path = dir.join("signing-state");
    let lock = PathBuf::from(format!("{}.lock", path.display()));
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::create_dir(&tmp).unwrap();
    assert!(Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &path).is_err());
    assert!(!lock.exists(), "the lock it made is removed");
    assert!(!path.exists());
    assert!(tmp.is_dir(), "what wasn't its own is left alone");
    std::fs::remove_dir(&tmp).unwrap();
    let w = Wallet::generate_with_signing_state(SigScheme::SlhDsaShake128f, &path).unwrap();
    assert!(w.has_signing_state());
    let _ = std::fs::remove_dir_all(&dir);
}
