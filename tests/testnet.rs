//! The public testnet: mainnet's rules under its own name, genesis and
//! port; and signing domains that change with a network reset.

use bqpcoin::block::merkle_root;
use bqpcoin::net::node::NodeConfig;
use bqpcoin::*;

const T0: u64 = 1_764_892_800;

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

fn extend(chain: &mut Chain, reward: Address) {
    let prev = chain.tip();
    let height = chain.height() + 1;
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
            time: chain.params().genesis_time.max(T0) + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: vec![cb],
    };
    miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    assert!(matches!(
        chain.submit_block(b, None),
        Ok(Accepted::NewTip { .. })
    ));
}

/// A chain where `alice` owns mature coinbases at heights 1 and 2.
fn funded(params: Params) -> (Chain, Wallet) {
    let mut chain = Chain::new(params);
    let alice = wallet(1);
    for _ in 0..3 {
        extend(&mut chain, alice.primary_address());
    }
    (chain, alice)
}

#[test]
fn the_testnet_runs_mainnet_rules_under_its_own_identity() {
    let (test, main, reg) = (Params::testnet(), Params::mainnet(), Params::regtest());
    test.validate().unwrap();
    assert_ne!(test.network, main.network);
    // Mainnet's spendable schemes (no 128-bit-category keys), PoW, P2P
    // identities, handshake work and maturity.
    assert_eq!(test.allowed_schemes, main.allowed_schemes);
    assert_eq!(test.pow, main.pow);
    assert_eq!(test.p2p_identity_scheme, main.p2p_identity_scheme);
    assert_eq!(test.p2p_puzzle_bits, main.p2p_puzzle_bits);
    assert_eq!(test.coinbase_maturity, main.coinbase_maturity);
    // BTC claims disabled, as on mainnet.
    assert_eq!(test.snapshot_root, None);
    assert_eq!(main.snapshot_root, None);
    // Its own signing domain, network ID and ports (P2P and RPC at + 1).
    let ids = [test.chain_id(), main.chain_id(), reg.chain_id()];
    assert!(ids[0] != ids[1] && ids[0] != ids[2] && ids[1] != ids[2]);
    assert_ne!(test.network_id(), main.network_id());
    let ports = [test.default_port, main.default_port, reg.default_port];
    for p in ports {
        assert_eq!(
            ports
                .iter()
                .filter(|q| **q == p || **q == p + 1 || **q + 1 == p)
                .count(),
            1
        );
    }
    // A public network: no loopback or private peers, one outbound peer
    // per network group.
    let id = KeyPair::from_seed(test.p2p_identity_scheme, b"t");
    let c = NodeConfig::new(test.clone(), id);
    assert!(!c.accept_private_addrs && c.outbound_netgroup_diversity);
    // The CLI names.
    assert_eq!(Params::by_name("test").unwrap().network, test.network);
    assert_eq!(Params::by_name("testnet").unwrap().network, test.network);
    assert!(Params::by_name("nope").is_none());
}

/// A reset gives a new genesis, and with it a new signing domain, even
/// under the same network name: a payment signed before the reset can't
/// spend the same output after it. (Regtest stands in for the testnet, for
/// its fast PoW: the rule is the same, the chain ID committing to the
/// genesis block.)
#[test]
fn a_payment_signed_before_a_reset_cant_spend_after_it() {
    let before = Params::regtest();
    let mut after = Params::regtest();
    after.genesis_time += 86_400; // the reset: same name, new genesis
    assert_eq!(before.network, after.network);
    assert_ne!(before.chain_id(), after.chain_id());
    let (mut old, alice) = funded(before);
    let (mut new, _) = funded(after);
    let bob = wallet(2).primary_address();
    let tx = alice.pay(&old, bob, 10 * COIN, 1_000).unwrap();
    // The same output exists after the reset (coinbase txids don't depend
    // on the genesis), so only the signature can refuse it.
    assert!(new.utxo(&tx.inputs[0].prev).is_some());
    assert!(old.check_transaction(&tx).is_ok());
    assert!(matches!(
        new.check_transaction(&tx),
        Err(ChainError::BadSignature { .. })
    ));
    // Signed afresh after the reset, it is valid there.
    let again = alice.pay(&new, bob, 10 * COIN, 1_000).unwrap();
    assert!(new.check_transaction(&again).is_ok());
    assert!(old.check_transaction(&again).is_err());
}

/// A new generation name is a new domain too.
#[test]
fn a_renamed_network_is_a_new_signing_domain() {
    let mut renamed = Params::testnet();
    renamed.network = "bqpcoin-testnet-2";
    assert_ne!(renamed.chain_id(), Params::testnet().chain_id());
}

/// A testnet signature is valid on no other network.
#[test]
fn testnet_signatures_dont_verify_elsewhere() {
    let (chain, alice) = funded(Params::regtest());
    let tx = alice
        .pay(&chain, wallet(2).primary_address(), COIN, 0)
        .unwrap();
    let spent = chain.utxo(&tx.inputs[0].prev).unwrap().output.clone();
    let kp = KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"testnet signer");
    let on = |p: &Params| tx.sighash(&p.chain_id(), 0, &spent);
    let sig = kp.sign(on(&Params::testnet()).as_bytes());
    let pk = kp.public_key();
    assert!(pk.verify(on(&Params::testnet()).as_bytes(), &sig));
    assert!(!pk.verify(on(&Params::mainnet()).as_bytes(), &sig));
    assert!(!pk.verify(on(&Params::regtest()).as_bytes(), &sig));
}

/// The rehearsal network: the testnet's rules but for the PoW (and a
/// lighter handshake puzzle), under its own name, so nothing crosses over
/// to the testnet.
#[test]
fn the_rehearsal_network_is_the_testnet_but_for_its_pow() {
    let t = Params::testnet();
    let r = Params::testnet_rehearsal();
    r.validate().unwrap();
    assert_eq!(
        Params::by_name("test-rehearsal").unwrap().network,
        r.network
    );
    assert_eq!(r.coinbase_maturity, 100);
    assert_eq!(r.retarget_interval, 144);
    assert_eq!(r.allowed_schemes, t.allowed_schemes);
    assert_eq!(r.p2p_identity_scheme, t.p2p_identity_scheme);
    assert_eq!(r.target_spacing_secs, t.target_spacing_secs);
    assert_eq!(r.max_block_bytes, t.max_block_bytes);
    assert_eq!(r.snapshot_root, None);
    assert_eq!(r.pow, Params::regtest().pow, "a cheap PoW");
    assert_ne!(r.chain_id(), t.chain_id());
    assert_ne!(r.network_id(), t.network_id());
    assert_ne!(r.default_port, t.default_port);
    // A public network's peer rules, as on the testnet.
    let c = NodeConfig::new(r.clone(), KeyPair::from_seed(r.p2p_identity_scheme, b"r"));
    assert!(!c.accept_private_addrs);
    assert!(c.outbound_netgroup_diversity);
}

/// Its first retarget, at block 144: blocks 1-143 far faster than 600 s
/// apart make the next period the most it can, 4x harder.
#[test]
fn the_rehearsal_network_retargets_at_block_144() {
    let mut chain = Chain::new(Params::testnet_rehearsal());
    let fast = |chain: &mut Chain| {
        let prev = chain.tip();
        let height = chain.height() + 1;
        let cb = Transaction::coinbase(
            height,
            vec![TxOut {
                value: chain.params().subsidy(height),
                address: wallet(1).primary_address(),
            }],
        );
        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: merkle_root(&[cb.wtxid()]),
                time: chain.params().genesis_time + height as u64,
                target: chain.expected_target(&prev),
                nonce: 0,
            },
            txs: vec![cb],
        };
        miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
        assert!(matches!(
            chain.submit_block(b, None),
            Ok(Accepted::NewTip { .. })
        ));
    };
    let t0 = chain.params().genesis_target;
    for _ in 0..143 {
        fast(&mut chain);
    }
    assert_eq!(chain.tip_header().target, t0);
    assert_eq!(chain.expected_target(&chain.tip()), t0 / 4);
    fast(&mut chain);
    assert_eq!(chain.height(), 144);
    assert_eq!(chain.tip_header().target, t0 / 4);
}
