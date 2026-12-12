//! Consensus reference vectors: values a reimplementation must reproduce.
//!
//! Each network's genesis hash, chain ID (genesis-bound signing domain),
//! consensus-parameter digest and P2P network ID, and the SeqMem-SHAKE PoW
//! digest of a fixed header at regtest's and mainnet's memory sizes. The
//! values were computed independently of this crate, by a Python script
//! using only the standard library's SHAKE256 (`hashlib.shake_256`), from
//! the encodings in docs/ARCHITECTURE.md. A change to any of them is a
//! consensus change: it needs a new rules version (or, for testnet, a
//! reset), and these vectors updated deliberately, never to make CI pass.

use bqpcoin::chain::genesis_block;
use bqpcoin::pow::{PowParams, Scratchpad};
use bqpcoin::{BlockHeader, Hash512, Params};

/// (genesis hash, chain ID, consensus digest, network ID), in hex.
fn check(p: &Params, genesis: &str, chain_id: &str, consensus: &str, network: &str) {
    let name = &p.network;
    assert_eq!(
        genesis_block(p).hash().to_hex(),
        genesis,
        "{name}: genesis hash"
    );
    assert_eq!(p.chain_id().to_hex(), chain_id, "{name}: chain ID");
    assert_eq!(
        p.consensus_digest().to_hex(),
        consensus,
        "{name}: consensus digest"
    );
    assert_eq!(p.network_id().to_hex(), network, "{name}: network ID");
}

#[test]
fn mainnet_reference_values() {
    check(
        &Params::mainnet(),
        "fc614a9c6c0d8cce2bd0a87a16b4c847a1930a1c12de65230178de6d3f51a997c6d05db05bd39ee66b212699d836e1cbc48636d577f71b48ebbc665505c7c6fc",
        "b77f83e54cfa37c22ef429dac4e8048ffe88c434af2ab72b0f7efa8ac883f7ac2731dc2f2529f22cfc4a9edb5ececf83d9a40ed7d419bfeb3d3e2933ca97749f",
        "a2744dd96b29c655a0708b317d866512395abd569ca55c88c91177c9f34d46ca8abe508bc9b090aa166938568f60596aefd73fef6692a9db35d3e71a3daaddb3",
        "7f043983379d7af4ead1eb95b2c47e98a241b0c51169071e4ff6b70e186ceeb25cc7fd385d0d09153a219826870722c60280811ec6705c4b2357d4d3da5bc52d",
    );
}

#[test]
fn testnet_reference_values() {
    check(
        &Params::testnet(),
        "0e287af64fae7aec5eb217a5e36411b685b2fabb1d5b0c34c3a57dbca6aa0284ca5f4cbb7f87deba6c25f43591a9d08f8351e4bc462156cf3e39349b9e3b7181",
        "d00cc63c139e9c2e291553ad9f4af0f45013f4039ff61e79ffa157e612ed61def570855d8a042e726be654f5939382ef6106e502113c2ddc77f4c68b502c7518",
        "79aa673722f9033f19cbaa6595cc1071754ea6e6eda90f4692979e9fcee16e63faa6180cab5fa80844a649f3176e22a21a11ddd5e545631e560c4ff342137c8c",
        "92e3b8956c9bcc892301a60332afbd1be4aa5aefb60a9cbda11a635118c49bb0f1014c373110b76c7d17d9035be3fafb6b9b4afab449835d7ddf36bcafeaa8e9",
    );
}

#[test]
fn regtest_reference_values() {
    check(
        &Params::regtest(),
        "29e6ad836dc1797b5cb530631596625f0e130895f4c2152fa99921d1dd28215838099f0b5bf3dc3eceb6381a7e9ab466ff1cf00dab6e92069063c44df7b025c2",
        "0dd3b2ce4c2236384a13f92865afad3ec210bd24411f794b300689a3543a7fdd3264757e48253df66b85351abcace1bdbfe400f8b2304e23ad6734dfb45759b2",
        "17285603fef66760972e0e4181bf4d493953db2e3376426f56e158e23da0e33e6dd6ad778f6baabb10a9a915f97d59d754cf86a0e69131e75b89f0c0756afb88",
        "19698648cea636b9450dadbce94f0b270639e375758f650c7184228065e6301770f882d9ad085fcb268012b08e3beab1252b5dac558be7f66c9417798ccf2eea",
    );
}

/// The fixed header of src/pow.rs's own tests (version 1, zero parent and
/// Merkle root, time 0, target u128::MAX >> 2, nonce 1).
fn fixture() -> BlockHeader {
    BlockHeader {
        version: 1,
        prev: Hash512::ZERO,
        merkle_root: Hash512::ZERO,
        time: 0,
        target: u128::MAX >> 2,
        nonce: 1,
    }
}

/// SeqMem-SHAKE at regtest's size (M = R = 64).
#[test]
fn pow_reference_regtest_size() {
    let p = PowParams {
        memory_blocks: 64,
        rounds: 64,
    };
    assert_eq!(Params::regtest().pow, p);
    assert_eq!(
        Scratchpad::new().pow_hash(&fixture(), &p).to_hex(),
        "c855092a75c40ef6e5cbc72f6e2ac6bff67a3923a1b11381f602c8d0773f7f974555dd22632a1b07314acaf036ac7d3b3abf829207e812ff7897fa626d661baf"
    );
}

/// SeqMem-SHAKE at mainnet's and testnet's size (M = R = 2^17, 8 MiB).
#[test]
fn pow_reference_mainnet_size() {
    let p = PowParams {
        memory_blocks: 131072,
        rounds: 131072,
    };
    assert_eq!(Params::mainnet().pow, p);
    assert_eq!(Params::testnet().pow, p);
    assert_eq!(
        Scratchpad::new().pow_hash(&fixture(), &p).to_hex(),
        "87feefaf009ee42214f390a3e19bd95297f9c6a96b4b9ac93aa0ead94e48a2eff5a5628c12eccf04e29e5d4df3402888baef2111710adfdf332757e1c1de6fb2"
    );
}
