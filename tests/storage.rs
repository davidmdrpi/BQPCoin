//! Persistence: restart, reorg-after-restart, invalid-status survival,
//! network separation and exclusive access.

use bqpcoin::block::merkle_root;
use bqpcoin::*;
use std::path::PathBuf;

const T0: u64 = 1_764_892_800;

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "bqpcoin-{name}-{}-{}",
            std::process::id(),
            u64::from_le_bytes(rnd)
        ));
        TempDb(dir.join("chain.redb"))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

fn open(db: &TempDb) -> Chain {
    Chain::open(Params::regtest(), &db.0).unwrap()
}

fn block_on(
    chain: &Chain,
    prev: Hash512,
    txs: Vec<Transaction>,
    reward: Address,
    tag: u64,
) -> Block {
    let height = chain.height_of(&prev).unwrap() + 1;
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
    assert!(matches!(
        chain.submit_block(b.clone(), None),
        Ok(Accepted::NewTip { .. })
    ));
    b
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

/// (height, tip, utxo digest): everything that must survive a restart.
fn state(c: &Chain) -> (u32, Hash512, Hash512) {
    (c.height(), c.tip(), c.utxo_digest())
}

#[test]
fn chain_survives_restart() {
    let db = TempDb::new("restart");
    let (alice, bob) = (wallet(1), wallet(2));
    let (before, blocks) = {
        let mut c = open(&db);
        let mut blocks = vec![];
        for _ in 0..3 {
            blocks.push(extend(&mut c, vec![], alice.primary_address()));
        }
        let tx = alice.pay(&c, bob.primary_address(), 9 * COIN, 500).unwrap();
        blocks.push(extend(&mut c, vec![tx], alice.primary_address()));
        (state(&c), blocks)
    };

    let mut c = open(&db);
    assert_eq!(state(&c), before);
    assert_eq!(bob.balance(&c), 9 * COIN);
    for (i, b) in blocks.iter().enumerate() {
        assert_eq!(c.block_at(i as u32 + 1).as_ref(), Some(b));
    }
    // The reloaded chain keeps working, and the new block persists too.
    extend(&mut c, vec![], bob.primary_address());
    let after = state(&c);
    drop(c);
    assert_eq!(state(&open(&db)), after);
}

#[test]
fn persistent_and_memory_chains_agree() {
    let db = TempDb::new("agree");
    let mut disk = open(&db);
    let mut mem = Chain::new(Params::regtest());
    let alice = wallet(1);
    for _ in 0..4 {
        let b = extend(&mut disk, vec![], alice.primary_address());
        mem.submit_block(b, None).unwrap();
    }
    let tx = alice
        .pay(&disk, wallet(3).primary_address(), COIN, 0)
        .unwrap();
    let b = extend(&mut disk, vec![tx], alice.primary_address());
    mem.submit_block(b, None).unwrap();
    assert_eq!(state(&disk), state(&mem));
}

/// The reorg happens *after* a restart, so disconnecting the old tip must
/// read its undo data back from disk.
#[test]
fn reorg_after_restart_uses_stored_undo() {
    let db = TempDb::new("reorg");
    let (alice, bob) = (wallet(1), wallet(2));
    let (fork, pay, old_tip) = {
        let mut c = open(&db);
        for _ in 0..3 {
            extend(&mut c, vec![], alice.primary_address());
        }
        let fork = c.tip();
        let pay = alice.pay(&c, bob.primary_address(), 20 * COIN, 0).unwrap();
        let old = extend(&mut c, vec![pay.clone()], alice.primary_address());
        assert_eq!(bob.balance(&c), 20 * COIN);
        (fork, pay, old)
    };

    let mut c = open(&db);
    let b1 = block_on(&c, fork, vec![], bob.primary_address(), 1);
    assert_eq!(c.submit_block(b1.clone(), None), Ok(Accepted::SideBranch));
    let b2 = block_on(&c, b1.hash(), vec![], bob.primary_address(), 1);
    assert_eq!(
        c.submit_block(b2.clone(), None),
        Ok(Accepted::NewTip {
            height: 5,
            reorg_depth: 1
        })
    );
    assert_eq!(bob.balance(&c), 100 * COIN);
    assert!(
        c.utxo(&pay.inputs[0].prev).is_some(),
        "spent coin restored from undo"
    );
    let after = state(&c);
    drop(c);

    let c = open(&db);
    assert_eq!(state(&c), after);
    assert_eq!(c.tip(), b2.hash());
    // The replaced block is still stored, on the losing branch.
    assert_eq!(c.block(&old_tip.hash()), Some(old_tip.clone()));
    assert_ne!(c.block_at(4).unwrap().hash(), old_tip.hash());
}

#[test]
fn invalid_status_survives_restart() {
    let db = TempDb::new("invalid");
    let alice = wallet(1);
    let (tip, bad) = {
        let mut c = open(&db);
        for _ in 0..3 {
            extend(&mut c, vec![], alice.primary_address());
        }
        let fork = c.tip();
        extend(&mut c, vec![], alice.primary_address());
        let b1 = block_on(&c, fork, vec![], wallet(2).primary_address(), 1);
        c.submit_block(b1.clone(), None).unwrap();
        let mut b2 = block_on(&c, b1.hash(), vec![], wallet(2).primary_address(), 1);
        b2.txs[0].outputs[0].value += 1;
        b2.header.merkle_root = b2.compute_merkle_root();
        bqpcoin::miner::mine(&mut b2, &c.params().pow, 1 << 20).unwrap();
        assert!(matches!(
            c.submit_block(b2.clone(), None),
            Err(ChainError::CoinbaseOverpays { .. })
        ));
        (c.tip(), b2)
    };
    let mut c = open(&db);
    assert_eq!(c.tip(), tip);
    let b3 = block_on(&c, bad.hash(), vec![], wallet(2).primary_address(), 1);
    assert_eq!(c.submit_block(b3, None), Err(ChainError::ParentInvalid));
}

#[test]
fn database_is_bound_to_its_network() {
    let db = TempDb::new("network");
    drop(open(&db));
    let err = Chain::open(Params::mainnet(), &db.0)
        .err()
        .expect("must refuse");
    assert!(err.0.contains("different network"), "{err}");
}

#[test]
fn database_cannot_be_opened_twice() {
    let db = TempDb::new("twice");
    let _a = open(&db);
    assert!(Chain::open(Params::regtest(), &db.0).is_err());
}

/// A store whose commits start failing after `ok_commits` successes, as if
/// the disk filled up or the process was killed mid-write.
struct Flaky {
    inner: bqpcoin::store::DiskStore,
    ok_commits: usize,
}

impl bqpcoin::store::Store for Flaky {
    fn init(&mut self, id: &Hash512) -> Result<(), bqpcoin::store::StoreError> {
        self.inner.init(id)
    }
    fn load(
        &mut self,
        id: &Hash512,
    ) -> Result<Option<bqpcoin::store::Snapshot>, bqpcoin::store::StoreError> {
        self.inner.load(id)
    }
    fn block(&self, h: &Hash512) -> Result<Option<Block>, bqpcoin::store::StoreError> {
        self.inner.block(h)
    }
    fn undo(
        &self,
        h: &Hash512,
    ) -> Result<Option<bqpcoin::store::Undo>, bqpcoin::store::StoreError> {
        self.inner.undo(h)
    }
    fn commit(&mut self, b: bqpcoin::store::Batch) -> Result<(), bqpcoin::store::StoreError> {
        if self.ok_commits == 0 {
            return Err(bqpcoin::store::StoreError("injected failure".into()));
        }
        self.ok_commits -= 1;
        self.inner.commit(b)
    }
}

#[test]
fn storage_failure_stops_the_chain_and_restart_recovers_last_commit() {
    use bqpcoin::store::{DiskStore, Store};
    let db = TempDb::new("flaky");
    let alice = wallet(1);
    // Genesis + 3 blocks commit; the 4th block's commit fails.
    let store: Box<dyn Store> = Box::new(Flaky {
        inner: DiskStore::open(&db.0).unwrap(),
        ok_commits: 4,
    });
    let committed = {
        let mut c = Chain::with_store(Params::regtest(), store).unwrap();
        for _ in 0..3 {
            extend(&mut c, vec![], alice.primary_address());
        }
        let committed = state(&c);
        let b = block_on(&c, c.tip(), vec![], alice.primary_address(), 0);
        assert!(matches!(
            c.submit_block(b, None),
            Err(ChainError::Storage(_))
        ));
        // Memory may now be ahead of disk, so the chain refuses more work.
        let b = block_on(&c, c.tip(), vec![], alice.primary_address(), 0);
        assert!(matches!(
            c.submit_block(b, None),
            Err(ChainError::Storage(_))
        ));
        committed
    };
    let c = open(&db);
    assert_eq!(state(&c), committed);
}
