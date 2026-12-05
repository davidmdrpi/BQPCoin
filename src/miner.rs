//! Block template construction and proof-of-work search.
//!
//! The PoW function is SHAKE256 over the header. A Grover-capable miner
//! gets at most a quadratic speed-up, which affects *fairness* (and is
//! absorbed by difficulty adjustment), not *safety*. See THREAT_MODEL.md.

use crate::block::{Block, BlockHeader, merkle_root};
use crate::chain::Chain;
use crate::crypto::Address;
use crate::mempool::Mempool;
use crate::tx::{Transaction, TxOut};

/// Header + coinbase overhead reserved when filling a block.
const TEMPLATE_RESERVE: usize = 4096;

pub fn build_template(chain: &Chain, mempool: &Mempool, reward_to: Address, time: u64) -> Block {
    let height = chain.height() + 1;
    let params = chain.params();
    let txs = mempool.select(params.max_block_bytes.saturating_sub(TEMPLATE_RESERVE));
    // Fees are recomputed from the UTXO set so the template can't overpay.
    let fees: u64 = txs
        .iter()
        .map(|tx| {
            let input: u64 = tx
                .inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum();
            input.saturating_sub(tx.total_output().unwrap_or(0))
        })
        .sum();
    let coinbase = Transaction::coinbase(
        height,
        vec![TxOut {
            value: params.subsidy(height) + fees,
            address: reward_to,
        }],
    );
    let mut all = vec![coinbase];
    all.extend(txs);
    let root = merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
    Block {
        header: BlockHeader {
            version: 1,
            prev: chain.tip(),
            merkle_root: root,
            time: time.max(chain.next_min_time()),
            target: chain.next_target(),
            nonce: 0,
        },
        txs: all,
    }
}

/// Search nonces until the header meets its target. Returns the number of
/// hashes tried, or `None` if `max_tries` was exhausted.
pub fn mine(block: &mut Block, max_tries: u64) -> Option<u64> {
    for i in 0..max_tries {
        if block.header.meets_target() {
            return Some(i + 1);
        }
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    None
}
