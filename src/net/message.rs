//! Wire protocol messages, carried one per encrypted record.

use super::addrman::PeerAddr;
use crate::block::{Block, BlockHeader, HEADER_LEN};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::Hash512;
use crate::tx::Transaction;

/// Most headers in one `Headers` message.
pub const MAX_HEADERS: usize = 2000;
/// Most hashes in a locator.
pub const MAX_LOCATOR: usize = 101;
/// Most hashes in an inventory / request message.
pub const MAX_INV: usize = 1000;
/// Most blocks requested at once.
pub const MAX_BLOCK_REQUEST: usize = 16;
const MAX_USER_AGENT: usize = 256;
/// Most addresses in one `Addr` message.
pub const MAX_ADDR: usize = 1000;
/// Smallest encoded `PeerAddr` (IPv4, no node ID).
const MIN_PEER_ADDR_LEN: usize = 1 + 4 + 2 + 1 + 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// First message on an established channel, in both directions.
    Version {
        best_height: u32,
        best_hash: Hash512,
        user_agent: String,
        /// Port the sender accepts connections on (0: not listening). The
        /// receiver pairs it with the sender's IP address as it sees it.
        listen_port: u16,
        /// The sender opened this as a block-relay-only connection: neither
        /// side relays transactions or addresses on it.
        block_relay_only: bool,
    },
    Ping(u64),
    Pong(u64),
    /// Ask for headers following the first locator hash we share.
    GetHeaders {
        locator: Vec<Hash512>,
    },
    /// Headers in chain order. Also used, with one header, to announce a
    /// new tip.
    Headers(Vec<BlockHeader>),
    GetBlocks(Vec<Hash512>),
    Block(Block),
    /// Announce transaction ids.
    InvTx(Vec<Hash512>),
    GetTxs(Vec<Hash512>),
    Tx(Transaction),
    NotFound(Vec<Hash512>),
    /// Ask for a sample of known peer addresses (answered once per connection).
    GetAddr,
    /// Peer addresses, each with the node ID it is expected to prove.
    Addr(Vec<PeerAddr>),
    /// Ask a full-relay peer to announce its whole pool again (`InvTx`).
    /// Sent by a node that had to drop part of what the peer announced
    /// while it was still syncing; answered at most once per
    /// `GETPOOL_INTERVAL / 2` per connection.
    GetPool,
}

mod tag {
    pub const VERSION: u8 = 0;
    pub const PING: u8 = 1;
    pub const PONG: u8 = 2;
    pub const GET_HEADERS: u8 = 3;
    pub const HEADERS: u8 = 4;
    pub const GET_BLOCKS: u8 = 5;
    pub const BLOCK: u8 = 6;
    pub const INV_TX: u8 = 7;
    pub const GET_TXS: u8 = 8;
    pub const TX: u8 = 9;
    pub const NOT_FOUND: u8 = 10;
    pub const GET_ADDR: u8 = 11;
    pub const ADDR: u8 = 12;
    pub const GET_POOL: u8 = 13;
}

fn put_hashes(w: &mut Writer, hs: &[Hash512]) {
    w.varint(hs.len() as u64);
    for h in hs {
        w.raw(h.as_bytes());
    }
}

fn get_hashes(r: &mut Reader, max: usize) -> Result<Vec<Hash512>, DecodeError> {
    let n = r.count(64)?;
    if n > max {
        return Err(DecodeError::TooLarge);
    }
    (0..n).map(|_| Ok(Hash512(r.array()?))).collect()
}

impl Message {
    pub fn name(&self) -> &'static str {
        match self {
            Message::Version { .. } => "version",
            Message::Ping(_) => "ping",
            Message::Pong(_) => "pong",
            Message::GetHeaders { .. } => "getheaders",
            Message::Headers(_) => "headers",
            Message::GetBlocks(_) => "getblocks",
            Message::Block(_) => "block",
            Message::InvTx(_) => "invtx",
            Message::GetTxs(_) => "gettxs",
            Message::Tx(_) => "tx",
            Message::NotFound(_) => "notfound",
            Message::GetAddr => "getaddr",
            Message::Addr(_) => "addr",
            Message::GetPool => "getpool",
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Message::Version {
                best_height,
                best_hash,
                user_agent,
                listen_port,
                block_relay_only,
            } => {
                w.u8(tag::VERSION)
                    .u32(*best_height)
                    .raw(best_hash.as_bytes())
                    .bytes(user_agent.as_bytes())
                    .raw(&listen_port.to_le_bytes())
                    .u8(*block_relay_only as u8);
            }
            Message::Ping(n) => {
                w.u8(tag::PING).u64(*n);
            }
            Message::Pong(n) => {
                w.u8(tag::PONG).u64(*n);
            }
            Message::GetHeaders { locator } => {
                w.u8(tag::GET_HEADERS);
                put_hashes(&mut w, locator);
            }
            Message::Headers(hs) => {
                w.u8(tag::HEADERS).varint(hs.len() as u64);
                for h in hs {
                    h.encode(&mut w);
                }
            }
            Message::GetBlocks(hs) => {
                w.u8(tag::GET_BLOCKS);
                put_hashes(&mut w, hs);
            }
            Message::Block(b) => {
                w.u8(tag::BLOCK);
                b.encode(&mut w);
            }
            Message::InvTx(hs) => {
                w.u8(tag::INV_TX);
                put_hashes(&mut w, hs);
            }
            Message::GetTxs(hs) => {
                w.u8(tag::GET_TXS);
                put_hashes(&mut w, hs);
            }
            Message::Tx(tx) => {
                w.u8(tag::TX);
                tx.encode(&mut w);
            }
            Message::NotFound(hs) => {
                w.u8(tag::NOT_FOUND);
                put_hashes(&mut w, hs);
            }
            Message::GetAddr => {
                w.u8(tag::GET_ADDR);
            }
            Message::GetPool => {
                w.u8(tag::GET_POOL);
            }
            Message::Addr(addrs) => {
                w.u8(tag::ADDR).varint(addrs.len() as u64);
                for a in addrs {
                    a.encode(&mut w);
                }
            }
        }
        w.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        let m = match r.u8()? {
            tag::VERSION => {
                let best_height = r.u32()?;
                let best_hash = Hash512(r.array()?);
                let ua = r.bytes()?;
                if ua.len() > MAX_USER_AGENT {
                    return Err(DecodeError::TooLarge);
                }
                let user_agent =
                    String::from_utf8(ua).map_err(|_| DecodeError::Invalid("user agent"))?;
                let listen_port = u16::from_le_bytes(r.array()?);
                let block_relay_only = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError::Invalid("block-relay flag")),
                };
                Message::Version {
                    best_height,
                    best_hash,
                    user_agent,
                    listen_port,
                    block_relay_only,
                }
            }
            tag::PING => Message::Ping(r.u64()?),
            tag::PONG => Message::Pong(r.u64()?),
            tag::GET_HEADERS => Message::GetHeaders {
                locator: get_hashes(&mut r, MAX_LOCATOR)?,
            },
            tag::HEADERS => {
                let n = r.count(HEADER_LEN)?;
                if n > MAX_HEADERS {
                    return Err(DecodeError::TooLarge);
                }
                Message::Headers(
                    (0..n)
                        .map(|_| BlockHeader::decode(&mut r))
                        .collect::<Result<_, _>>()?,
                )
            }
            tag::GET_BLOCKS => Message::GetBlocks(get_hashes(&mut r, MAX_BLOCK_REQUEST)?),
            tag::BLOCK => Message::Block(Block::decode(&mut r)?),
            tag::INV_TX => Message::InvTx(get_hashes(&mut r, MAX_INV)?),
            tag::GET_TXS => Message::GetTxs(get_hashes(&mut r, MAX_INV)?),
            tag::TX => Message::Tx(Transaction::decode(&mut r)?),
            tag::NOT_FOUND => Message::NotFound(get_hashes(&mut r, MAX_INV)?),
            tag::GET_ADDR => Message::GetAddr,
            tag::GET_POOL => Message::GetPool,
            tag::ADDR => {
                let n = r.count(MIN_PEER_ADDR_LEN)?;
                if n > MAX_ADDR {
                    return Err(DecodeError::TooLarge);
                }
                let mut addrs = Vec::with_capacity(n);
                for _ in 0..n {
                    let pa = PeerAddr::decode(&mut r)?;
                    // Gossip must name the identity to pin when dialling.
                    if pa.node_id.is_none() {
                        return Err(DecodeError::Invalid("addr entry without node id"));
                    }
                    addrs.push(pa);
                }
                Message::Addr(addrs)
            }
            _ => return Err(DecodeError::Invalid("unknown message type")),
        };
        r.finish()?;
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::genesis_block;
    use crate::params::Params;

    #[test]
    fn roundtrip_all() {
        let g = genesis_block(&Params::regtest());
        let h = Hash512([3; 64]);
        let msgs = vec![
            Message::Version {
                best_height: 7,
                best_hash: h,
                user_agent: "t".into(),
                listen_port: 9333,
                block_relay_only: true,
            },
            Message::GetAddr,
            Message::GetPool,
            Message::Addr(vec![
                PeerAddr {
                    addr: "1.2.3.4:9333".parse().unwrap(),
                    node_id: Some(crate::crypto::Address(h)),
                    last_seen: 5,
                },
                PeerAddr {
                    addr: "[2001:db8::1]:1".parse().unwrap(),
                    node_id: Some(crate::crypto::Address(Hash512([9; 64]))),
                    last_seen: 6,
                },
            ]),
            Message::Ping(1),
            Message::Pong(2),
            Message::GetHeaders {
                locator: vec![h, g.hash()],
            },
            Message::Headers(vec![g.header.clone(), g.header.clone()]),
            Message::GetBlocks(vec![h]),
            Message::Block(g.clone()),
            Message::InvTx(vec![h]),
            Message::GetTxs(vec![h]),
            Message::Tx(g.txs[0].clone()),
            Message::NotFound(vec![]),
        ];
        for m in msgs {
            assert_eq!(Message::decode(&m.encode()).unwrap(), m, "{}", m.name());
        }
    }

    #[test]
    fn limits_and_garbage() {
        let pa = PeerAddr {
            addr: "1.2.3.4:1".parse().unwrap(),
            node_id: None,
            last_seen: 0,
        };
        let no_id = Message::Addr(vec![pa.clone()]);
        assert_eq!(
            Message::decode(&no_id.encode()),
            Err(DecodeError::Invalid("addr entry without node id"))
        );
        let too_many_addrs = Message::Addr(vec![pa; MAX_ADDR + 1]);
        assert_eq!(
            Message::decode(&too_many_addrs.encode()),
            Err(DecodeError::TooLarge)
        );
        let too_many = Message::GetBlocks(vec![Hash512::ZERO; MAX_BLOCK_REQUEST + 1]);
        assert_eq!(
            Message::decode(&too_many.encode()),
            Err(DecodeError::TooLarge)
        );
        assert!(Message::decode(&[99]).is_err());
        assert!(Message::decode(&[]).is_err());
        let mut trailing = Message::Ping(1).encode();
        trailing.push(0);
        assert_eq!(Message::decode(&trailing), Err(DecodeError::TrailingBytes));
        // A huge claimed header count is rejected without allocating.
        assert!(Message::decode(&[tag::HEADERS, 0xfe, 0xff, 0xff, 0xff, 0x7f]).is_err());
    }
}
