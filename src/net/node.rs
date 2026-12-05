//! A full node: listener, outbound connections, header-first sync, block
//! and transaction relay, and misbehaviour handling.
//!
//! Threading model (std only, no async runtime):
//! * one accept thread;
//! * per peer, a reader thread (which runs the handshake, then handles
//!   messages) and a writer thread fed by a bounded queue;
//! * one maintenance thread that pings peers, keeps the outbound
//!   connection count up (peer discovery) and saves the address book.
//!
//! Chain and mempool share one mutex (`State`), always locked briefly.
//! The two expensive operations, PoW for header batches and the
//! handshake's signatures, run without it.
//!
//! Sync runs in rounds. Ask for headers; pre-check them cheaply; verify
//! their PoW in parallel; download the blocks in batches of
//! [`MAX_BLOCK_REQUEST`]; once the queue drains, ask for headers again until
//! the peer has nothing new.
//!
//! Peer discovery: see [`super::addrman`] for the address book. Peers
//! advertise their listening port in `Version`; nodes exchange samples with
//! `GetAddr`/`Addr`, rate-limited per peer; and the connection manager dials
//! book entries with their node ID pinned, at most one outbound connection
//! per network group. The book and the current outbound peers ("anchors")
//! persist in the data directory, so a restarted node reconnects to the
//! peers it trusted before rather than to whatever it hears first.

use super::addrman::{
    AddrBook, Exclusions, PeerAddr, canonical_endpoint, canonical_ip, is_fresh, netgroup,
    random_u64,
};
use super::handshake::{self, Established, HandshakeConfig, HandshakeError};
use super::message::{MAX_ADDR, MAX_BLOCK_REQUEST, MAX_HEADERS, MAX_LOCATOR, Message};
use super::transport::CipherState;
use crate::block::Block;
use crate::chain::{Accepted, Chain, ChainError};
use crate::crypto::{Address, KeyPair};
use crate::hash::Hash512;
use crate::mempool::{Mempool, MempoolError};
use crate::params::Params;
use crate::pow;
use crate::tx::Transaction;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Chain database file inside a node's data directory.
pub const CHAIN_DB_FILE: &str = "chain.redb";
/// Node identity seed file inside a node's data directory.
pub const IDENTITY_FILE: &str = "identity.key";
/// Address book file inside a node's data directory.
pub const PEERS_FILE: &str = "peers.dat";
/// Outbound peers at last shutdown, reconnected first on start.
pub const ANCHORS_FILE: &str = "anchors.dat";

/// Load the node identity from `dir`, creating a random one on first use.
/// The file holds a 64-byte seed and is readable only by its owner.
pub fn load_or_create_identity(dir: &Path, params: &Params) -> io::Result<KeyPair> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(IDENTITY_FILE);
    let seed = match std::fs::read(&path) {
        Ok(s) if s.len() == 64 => s,
        Ok(_) => return Err(io::Error::other(format!("{} is corrupt", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut s = vec![0u8; 64];
            getrandom::fill(&mut s).map_err(|e| io::Error::other(e.to_string()))?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            std::io::Write::write_all(&mut opts.open(&path)?, &s)?;
            s
        }
        Err(e) => return Err(e),
    };
    Ok(KeyPair::from_seed(params.p2p_identity_scheme, &seed))
}

/// Default for [`NodeConfig::max_pending_headers`]: lower-work headers
/// buffered per peer while waiting to see whether its branch overtakes ours
/// (~1.6 MiB). A branch that hasn't claimed more work than ours within this
/// many headers is abandoned.
pub const MAX_PENDING_HEADERS: usize = 10_000;

/// Default for [`NodeConfig::download_window`]: block hashes queued or in
/// flight per peer. Further verified headers wait in a backlog and are moved
/// into the window as bodies arrive (requests go out 16 at a time).
pub const DOWNLOAD_WINDOW: usize = 1024;

/// Outbound queue depth per peer. A peer that can't keep up is dropped.
const SEND_QUEUE: usize = 1024;
const BAN_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const PING_INTERVAL: Duration = Duration::from_secs(60);
/// A peer silent for this long (no reply to several pings) is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Addresses a peer may send in a burst, then [`ADDR_RATE_PER_SEC`].
const ADDR_BURST: f64 = MAX_ADDR as f64;
const ADDR_RATE_PER_SEC: f64 = 0.1;
/// Only small `Addr` batches with fresh entries are relayed onward…
const ADDR_RELAY_MAX_BATCH: usize = 10;
const ADDR_RELAY_FRESH_SECS: u64 = 10 * 60;
/// …and only to this many random peers.
const ADDR_RELAY_FANOUT: usize = 2;
const MAX_CONCURRENT_DIALS: usize = 2;
const MAX_ANCHORS: usize = 2;
const PEERS_SAVE_INTERVAL: Duration = Duration::from_secs(10 * 60);
const SEED_RETRY: Duration = Duration::from_secs(60);

pub struct NodeConfig {
    pub params: Params,
    pub identity: KeyPair,
    pub listen: Option<SocketAddr>,
    pub max_inbound: usize,
    pub max_concurrent_handshakes: usize,
    pub handshake_timeout: Duration,
    /// Headers served per `GetHeaders` (at most [`MAX_HEADERS`]).
    pub headers_batch: usize,
    pub user_agent: String,
    pub verbose: bool,
    /// Where the chain database lives. `None` keeps everything in memory.
    pub data_dir: Option<PathBuf>,
    /// Outbound connections the discovery manager maintains (0 disables
    /// automatic connections; manual `connect` still works).
    pub target_outbound: usize,
    /// Bootstrap peers, dialled when the address book has nothing better.
    pub seeds: Vec<(SocketAddr, Option<Address>)>,
    /// Keep non-routable addresses (loopback, private ranges) in the book.
    pub accept_private_addrs: bool,
    /// At most one outbound connection per network group (IPv4 /16).
    pub outbound_netgroup_diversity: bool,
    /// Lower-work headers buffered per peer before giving up on its branch.
    pub max_pending_headers: usize,
    /// Block hashes queued or in flight per peer; the rest of a verified
    /// branch waits in a backlog until the window has room.
    pub download_window: usize,
}

impl NodeConfig {
    pub fn new(params: Params, identity: KeyPair) -> Self {
        let local = params.network.ends_with("regtest");
        NodeConfig {
            params,
            identity,
            listen: None,
            max_inbound: 32,
            max_concurrent_handshakes: 8,
            handshake_timeout: Duration::from_secs(30),
            headers_batch: MAX_HEADERS,
            user_agent: format!("bqpcoin/{}", env!("CARGO_PKG_VERSION")),
            verbose: false,
            data_dir: None,
            target_outbound: 8,
            seeds: vec![],
            // Local test networks run on loopback/private addresses, all in
            // one network group; public networks reject both.
            accept_private_addrs: local,
            outbound_netgroup_diversity: !local,
            max_pending_headers: MAX_PENDING_HEADERS,
            download_window: DOWNLOAD_WINDOW,
        }
    }
}

#[derive(Debug)]
pub enum NodeError {
    Io(io::Error),
    Handshake(HandshakeError),
    Banned,
    AlreadyConnected(Address),
    /// A dial asked for a different identity than the one the operator
    /// configured for that endpoint.
    PinConflict {
        endpoint: SocketAddr,
        configured: Box<Address>,
        requested: Box<Address>,
    },
    TooManyPeers,
    ShuttingDown,
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}

impl From<io::Error> for NodeError {
    fn from(e: io::Error) -> Self {
        NodeError::Io(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: u64,
    pub addr: SocketAddr,
    pub identity: Address,
    pub inbound: bool,
    /// Where the peer accepts connections, once its `Version` arrives.
    pub listen_addr: Option<SocketAddr>,
}

struct PeerHandle {
    info: PeerInfo,
    tx: SyncSender<Message>,
    stream: TcpStream,
}

pub struct State {
    pub chain: Chain,
    pub mempool: Mempool,
}

struct Shared {
    config: NodeConfig,
    node_id: Address,
    state: Mutex<State>,
    changed: Condvar,
    peers: Mutex<HashMap<u64, PeerHandle>>,
    banned: Mutex<HashMap<IpAddr, Instant>>,
    next_id: AtomicU64,
    handshakes: AtomicUsize,
    shutdown: AtomicBool,
    /// Headers submitted for PoW verification (for tests).
    pow_headers: AtomicU64,
    addrs: Mutex<AddrBook>,
    /// Outbound dials in progress.
    dialing: Mutex<HashSet<SocketAddr>>,
    /// Anchors from the last run, tried before the address book.
    anchors: Mutex<Vec<PeerAddr>>,
    seed_tries: Mutex<HashMap<SocketAddr, Instant>>,
    /// Operator-configured identity pins, keyed by canonical endpoint.
    pins: HashMap<SocketAddr, Address>,
    /// Handshake challenges and admitted first messages (anti-DoS).
    admission: handshake::Admission,
    local_addr: Option<SocketAddr>,
}

macro_rules! log {
    ($sh:expr, $($arg:tt)*) => {
        if $sh.config.verbose {
            eprintln!("[{}] {}", &$sh.node_id.encode()[4..12], format!($($arg)*));
        }
    };
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Write via a temporary file and rename, so a crash never leaves a
/// truncated file.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn load_anchors(path: &Path) -> Vec<PeerAddr> {
    let Ok(bytes) = std::fs::read(path) else {
        return vec![];
    };
    // Anchors are used once: a node that crashes while connected to bad
    // anchors should not be stuck with them.
    let _ = std::fs::remove_file(path);
    let mut r = crate::encoding::Reader::new(&bytes);
    let Ok(n) = r.count(16) else { return vec![] };
    (0..n.min(MAX_ANCHORS))
        .filter_map(|_| PeerAddr::decode(&mut r).ok())
        .collect()
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn handshake_config(&self) -> HandshakeConfig<'_> {
        HandshakeConfig {
            identity: &self.config.identity,
            chain_id: self.config.params.chain_id(),
            identity_scheme: self.config.params.p2p_identity_scheme,
            puzzle_bits: self.config.params.p2p_puzzle_bits,
            admission: Some(&self.admission),
        }
    }

    fn is_banned(&self, ip: &IpAddr) -> bool {
        let ip = canonical_ip(*ip);
        let mut b = self.banned.lock().unwrap();
        match b.get(&ip) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                b.remove(&ip);
                false
            }
            None => false,
        }
    }

    fn ban(&self, peer: &PeerInfo, why: &str) {
        log!(
            self,
            "banning {} ({}): {why}",
            peer.addr,
            &peer.identity.encode()[4..12]
        );
        self.banned
            .lock()
            .unwrap()
            .insert(canonical_ip(peer.addr.ip()), Instant::now() + BAN_DURATION);
        self.disconnect(peer.id);
    }

    fn disconnect(&self, id: u64) {
        if let Some(p) = self.peers.lock().unwrap().remove(&id) {
            let _ = p.stream.shutdown(Shutdown::Both);
        }
    }

    fn send(&self, id: u64, msg: Message) {
        let full = {
            let peers = self.peers.lock().unwrap();
            match peers.get(&id) {
                Some(p) => matches!(p.tx.try_send(msg), Err(TrySendError::Full(_))),
                None => false,
            }
        };
        if full {
            log!(self, "peer {id} send queue full; disconnecting");
            self.disconnect(id);
        }
    }

    fn broadcast(&self, msg: &Message, except: Option<u64>) {
        let ids: Vec<u64> = self
            .peers
            .lock()
            .unwrap()
            .keys()
            .copied()
            .filter(|id| Some(*id) != except)
            .collect();
        for id in ids {
            self.send(id, msg.clone());
        }
    }

    fn version_message(&self) -> Message {
        let st = self.lock();
        Message::Version {
            best_height: st.chain.height(),
            best_hash: st.chain.tip(),
            user_agent: self.config.user_agent.clone(),
            listen_port: self.local_addr.map_or(0, |a| a.port()),
        }
    }

    /// Send `msg` to up to `n` random peers other than `except`.
    fn send_to_random(&self, msg: &Message, n: usize, except: u64) {
        let mut ids: Vec<u64> = self
            .peers
            .lock()
            .unwrap()
            .keys()
            .copied()
            .filter(|i| *i != except)
            .collect();
        for i in 0..ids.len().min(n) {
            let j = i + (random_u64() % (ids.len() - i) as u64) as usize;
            ids.swap(i, j);
            self.send(ids[i], msg.clone());
        }
    }

    /// Persist the address book and the current outbound peers.
    fn save_peers(&self) {
        let Some(dir) = &self.config.data_dir else {
            return;
        };
        let book = self.addrs.lock().unwrap().encode();
        let anchors: Vec<PeerAddr> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| !p.info.inbound)
            .take(MAX_ANCHORS)
            .map(|p| PeerAddr {
                addr: p.info.addr,
                node_id: Some(p.info.identity),
                last_seen: now_secs(),
            })
            .collect();
        let mut w = crate::encoding::Writer::new();
        w.varint(anchors.len() as u64);
        for a in &anchors {
            a.encode(&mut w);
        }
        for (name, bytes) in [(PEERS_FILE, book), (ANCHORS_FILE, w.finish())] {
            if let Err(e) = write_atomically(&dir.join(name), &bytes) {
                log!(self, "could not save {name}: {e}");
            }
        }
    }

    fn locator_message(&self) -> Message {
        let mut locator = self.lock().chain.locator();
        locator.truncate(MAX_LOCATOR);
        Message::GetHeaders { locator }
    }
}

/// Per-peer block download state, owned by the peer's reader thread.
#[derive(Default)]
struct SyncState {
    queue: VecDeque<Hash512>,
    in_flight: HashSet<Hash512>,
    more_headers: bool,
    /// Last header of the most recent page this peer sent. The next
    /// request continues from here, along the peer's branch, rather than
    /// from our own tip, which a side-branch page leaves unchanged.
    continue_from: Option<Hash512>,
    /// Pre-checked headers of a branch from this peer whose claimed work
    /// does not (yet) exceed our tip's. Neither their PoW nor their blocks
    /// are fetched until it does: a lower-work fork costs us only cheap
    /// checks and bounded memory, never PoW evaluations or disk.
    pending: Vec<crate::block::BlockHeader>,
    /// Height of the last pending header, and the cumulative work the
    /// pending branch claims up to it. Kept so each new page is checked and
    /// summed on its own, not together with everything already buffered.
    pending_tip_height: u32,
    pending_work: u128,
    /// Every header whose body is queued or in flight from this peer, with
    /// its height and claimed cumulative work. A header in here is neither
    /// new nor re-verified when announced again, and later pages may extend
    /// it before its body arrives.
    scheduled: HashMap<Hash512, Scheduled>,
    /// Verified, scheduled hashes not yet in the download window, in order.
    backlog: VecDeque<Hash512>,
}

struct Scheduled {
    header: crate::block::BlockHeader,
    height: u32,
    work: u128,
}

enum Verdict {
    Ok,
    Misbehaved(String),
    /// Drop the connection without a ban (unhelpful, not malicious).
    Disconnect(String),
}

struct PeerCtx {
    shared: Arc<Shared>,
    info: PeerInfo,
    sync: SyncState,
    /// Token bucket limiting how many gossiped addresses we process.
    addr_tokens: f64,
    addr_refill: Instant,
    getaddr_answered: bool,
}

impl PeerCtx {
    fn send(&self, m: Message) {
        self.shared.send(self.info.id, m);
    }

    /// Request the next batch of queued blocks, or the next round of
    /// headers once the queue has drained.
    fn pump(&mut self) {
        let window = self.shared.config.download_window.max(1);
        loop {
            // Refill the download window from the backlog.
            while self.sync.queue.len() + self.sync.in_flight.len() < window {
                let Some(h) = self.sync.backlog.pop_front() else {
                    break;
                };
                self.sync.queue.push_back(h);
            }
            if !self.sync.in_flight.is_empty() {
                return;
            }
            let mut want = vec![];
            {
                let st = self.shared.lock();
                while want.len() < MAX_BLOCK_REQUEST {
                    let Some(h) = self.sync.queue.pop_front() else {
                        break;
                    };
                    if st.chain.contains(&h) {
                        self.sync.scheduled.remove(&h); // arrived via another peer
                    } else {
                        want.push(h);
                    }
                }
            }
            if !want.is_empty() {
                self.sync.in_flight.extend(want.iter().copied());
                self.send(Message::GetBlocks(want));
                return;
            }
            // Nothing to fetch in the window (all already stored): continue
            // with the backlog, if any.
            if self.sync.queue.is_empty() && self.sync.backlog.is_empty() {
                break;
            }
        }
        if self.sync.more_headers {
            self.sync.more_headers = false;
            let mut locator: Vec<Hash512> = self.sync.continue_from.into_iter().collect();
            locator.extend(self.shared.lock().chain.locator());
            locator.truncate(MAX_LOCATOR);
            self.send(Message::GetHeaders { locator });
        }
    }

    fn handle(&mut self, msg: Message) -> Verdict {
        let sh = self.shared.clone();
        match msg {
            Message::Version {
                best_height,
                user_agent,
                listen_port,
                ..
            } => {
                log!(
                    sh,
                    "peer {} is {user_agent:?} at height {best_height}",
                    self.info.id
                );
                let m = sh.locator_message();
                self.send(m);
                self.on_version_listen(listen_port);
            }
            Message::GetAddr => {
                // Once per connection, so a peer can't map our whole book.
                if !self.getaddr_answered {
                    self.getaddr_answered = true;
                    let sample = sh.addrs.lock().unwrap().sample(MAX_ADDR, now_secs());
                    self.send(Message::Addr(sample));
                }
            }
            Message::Addr(list) => self.on_addr(list),
            Message::Ping(n) => self.send(Message::Pong(n)),
            Message::Pong(_) => {}
            Message::GetHeaders { locator } => {
                let hs = {
                    let st = sh.lock();
                    let fork = st.chain.find_fork(&locator);
                    st.chain
                        .headers_after(fork, sh.config.headers_batch.min(MAX_HEADERS))
                };
                self.send(Message::Headers(hs));
            }
            Message::Headers(hs) => return self.on_headers(hs),
            Message::GetBlocks(hashes) => {
                let mut missing = vec![];
                for h in hashes {
                    let b = sh.lock().chain.block(&h);
                    match b {
                        Some(b) => self.send(Message::Block(b)),
                        None => missing.push(h),
                    }
                }
                if !missing.is_empty() {
                    self.send(Message::NotFound(missing));
                }
            }
            Message::Block(b) => return self.on_block(b),
            Message::NotFound(hs) => {
                for h in hs {
                    if self.sync.in_flight.remove(&h) {
                        self.sync.scheduled.remove(&h);
                    }
                }
                self.pump();
            }
            Message::InvTx(ids) => {
                let st = sh.lock();
                let want: Vec<_> = ids
                    .into_iter()
                    .filter(|id| !st.mempool.contains(id))
                    .collect();
                drop(st);
                if !want.is_empty() {
                    self.send(Message::GetTxs(want));
                }
            }
            Message::GetTxs(ids) => {
                let mut missing = vec![];
                for id in ids {
                    let tx = sh.lock().mempool.get(&id).cloned();
                    match tx {
                        Some(tx) => self.send(Message::Tx(tx)),
                        None => missing.push(id),
                    }
                }
                if !missing.is_empty() {
                    self.send(Message::NotFound(missing));
                }
            }
            Message::Tx(tx) => {
                let res = {
                    let mut guard = sh.lock();
                    let st = &mut *guard;
                    let r = st.mempool.add(tx, &mut st.chain);
                    if r.is_ok() {
                        sh.changed.notify_all();
                    }
                    r
                };
                match res {
                    Ok(txid) => {
                        log!(
                            sh,
                            "accepted tx {}… from peer {}",
                            &txid.to_hex()[..12],
                            self.info.id
                        );
                        sh.broadcast(&Message::InvTx(vec![txid]), Some(self.info.id));
                    }
                    // A forged signature can't be explained by a race or a
                    // reorg: the peer relayed something it never checked.
                    Err(MempoolError::Invalid(ChainError::BadSignature { .. })) => {
                        return Verdict::Misbehaved("relayed tx with invalid signature".into());
                    }
                    Err(_) => {}
                }
            }
        }
        Verdict::Ok
    }

    /// The peer told us where it listens. For an outbound peer we already
    /// know (we dialled it); ask it for addresses. For an inbound peer this
    /// is a self-announcement: record it and relay it to a couple of peers.
    fn on_version_listen(&mut self, listen_port: u16) {
        let sh = self.shared.clone();
        if listen_port != 0 {
            let la = SocketAddr::new(self.info.addr.ip(), listen_port);
            self.info.listen_addr = Some(la);
            if let Some(p) = sh.peers.lock().unwrap().get_mut(&self.info.id) {
                p.info.listen_addr = Some(la);
            }
            if self.info.inbound {
                let pa = PeerAddr {
                    addr: la,
                    node_id: Some(self.info.identity),
                    last_seen: now_secs(),
                };
                let fresh =
                    sh.addrs
                        .lock()
                        .unwrap()
                        .add(pa.clone(), self.info.addr.ip(), now_secs());
                if fresh {
                    sh.send_to_random(&Message::Addr(vec![pa]), ADDR_RELAY_FANOUT, self.info.id);
                }
            }
        }
        if !self.info.inbound {
            self.send(Message::GetAddr);
        }
    }

    fn on_addr(&mut self, list: Vec<PeerAddr>) {
        let sh = self.shared.clone();
        let now = now_secs();
        let elapsed = self.addr_refill.elapsed().as_secs_f64();
        self.addr_refill = Instant::now();
        self.addr_tokens = (self.addr_tokens + elapsed * ADDR_RATE_PER_SEC).min(ADDR_BURST);
        let relayable = list.len() <= ADDR_RELAY_MAX_BATCH;
        let mut relay = vec![];
        let mut book = sh.addrs.lock().unwrap();
        for pa in list {
            if self.addr_tokens < 1.0 {
                break; // over the rate limit: the rest is dropped
            }
            self.addr_tokens -= 1.0;
            if Some(pa.addr) == sh.local_addr || pa.node_id == Some(sh.node_id) {
                continue;
            }
            // `add` validates the timestamp; freshness is checked only for
            // accepted entries, with overflow-safe arithmetic.
            if book.add(pa.clone(), self.info.addr.ip(), now)
                && relayable
                && is_fresh(pa.last_seen, now, ADDR_RELAY_FRESH_SECS)
            {
                relay.push(pa);
            }
        }
        drop(book);
        if !relay.is_empty() {
            sh.send_to_random(&Message::Addr(relay), ADDR_RELAY_FANOUT, self.info.id);
        }
    }

    fn on_headers(&mut self, hs: Vec<crate::block::BlockHeader>) -> Verdict {
        let sh = self.shared.clone();
        let Some(last) = hs.last().map(|h| h.hash()) else {
            // Empty page: the peer has nothing beyond our locator. Whatever
            // is still pending never overtook our chain; drop it.
            self.sync.more_headers = false;
            self.sync.continue_from = None;
            self.sync.pending.clear();
            self.pump();
            return Verdict::Ok;
        };
        let new: Vec<_> = {
            let st = sh.lock();
            // New = neither stored nor already scheduled for download.
            let first_new = hs.iter().position(|h| {
                let hash = h.hash();
                !st.chain.contains(&hash) && !self.sync.scheduled.contains_key(&hash)
            });
            match first_new {
                Some(i) => hs[i..].to_vec(),
                None => vec![],
            }
        };
        if new.is_empty() {
            // Every header is already known, but the peer's branch may
            // continue past this page (e.g. it was stored as a side branch).
            // Ask from its last header, unless that is exactly where we
            // asked from last time (no progress).
            let progressed = self.sync.continue_from != Some(last);
            self.sync.continue_from = Some(last);
            self.sync.more_headers = progressed;
            self.pump();
            return Verdict::Ok;
        }
        // Either this page continues this peer's pending lower-work branch
        // (then only the page is checked, against the branch's last header),
        // or it starts afresh from a stored block.
        let continues_pending = self
            .sync
            .pending
            .last()
            .is_some_and(|p| p.hash() == new[0].prev);
        if !continues_pending {
            self.sync.pending.clear();
        }
        let page_work = new.iter().fold(0u128, |w, h| {
            w.saturating_add(crate::block::work_for_target(h.target))
        });
        let (pre, base_height, base_work, tip_work) = {
            let st = sh.lock();
            if continues_pending {
                let prev = self.sync.pending.last().expect("non-empty");
                (
                    st.chain
                        .precheck_extension(prev, self.sync.pending_tip_height, &new),
                    self.sync.pending_tip_height,
                    self.sync.pending_work,
                    st.chain.tip_work(),
                )
            } else if let Some(sc) = self.sync.scheduled.get(&new[0].prev) {
                // Extends a header whose body is still on its way: check
                // against it rather than treating the page as an orphan
                // (which would re-fetch, and re-verify, what's scheduled).
                (
                    st.chain.precheck_extension(&sc.header, sc.height, &new),
                    sc.height,
                    sc.work,
                    st.chain.tip_work(),
                )
            } else {
                (
                    st.chain.precheck_headers(&new),
                    st.chain.height_of(&new[0].prev).unwrap_or(0),
                    st.chain.work_of(&new[0].prev).unwrap_or(0),
                    st.chain.tip_work(),
                )
            }
        };
        match pre {
            Ok(()) => {}
            Err(ChainError::Orphan) => {
                // An announcement for a block whose parent we lack: find
                // the fork point with a locator.
                if hs.len() == 1 {
                    let m = sh.locator_message();
                    self.send(m);
                }
                return Verdict::Ok;
            }
            Err(e) => return Verdict::Misbehaved(format!("bad headers: {e}")),
        }
        // Work the branch claims, from its (pre-checked) targets. PoW is not
        // evaluated until this exceeds our tip's work.
        let claimed = base_work.saturating_add(page_work);
        let run_len = self.sync.pending.len() + new.len();
        if claimed <= tip_work {
            if run_len > sh.config.max_pending_headers {
                self.sync.pending.clear();
                return Verdict::Disconnect(format!(
                    "{run_len} headers without overtaking our chain's work"
                ));
            }
            log!(
                sh,
                "peer {}: {run_len} header(s) on a branch with less work than ours; not fetching yet",
                self.info.id
            );
            // base_height is the height just before this page.
            self.sync.pending_tip_height = base_height + new.len() as u32;
            self.sync.pending.extend(new);
            self.sync.pending_work = claimed;
            self.sync.continue_from = Some(last);
            self.sync.more_headers = true;
            self.pump();
            return Verdict::Ok;
        }
        let new_len = new.len();
        let mut run = std::mem::take(&mut self.sync.pending);
        run.extend(new);
        // Memory cap on verified-but-unfetched headers. The largest run the
        // work gate can hand us is `max_pending_headers` buffered headers
        // plus one page, so an honest heavier fork always fits; one more
        // page of slack covers new-tip announcements during a long
        // download. Only a peer pushing beyond that is dropped.
        let cap = sh.config.max_pending_headers + 2 * MAX_HEADERS;
        if self.sync.scheduled.len() + run.len() > cap {
            return Verdict::Disconnect(format!(
                "{} verified headers awaiting download",
                self.sync.scheduled.len() + run.len()
            ));
        }
        // Heights and cumulative claimed work of each header in the run:
        // the run ends at base_height + new_len with total `claimed`.
        let end_height = base_height + new_len as u32;
        let start_height = end_height + 1 - run.len() as u32;
        let mut works = vec![0u128; run.len()];
        let mut w = claimed;
        for (k, h) in run.iter().enumerate().rev() {
            works[k] = w;
            w = w.saturating_sub(crate::block::work_for_target(h.target));
        }
        // PoW only for headers not already verified (e.g. by another peer's
        // sync). Expensive part, done without holding the state lock.
        let need: Vec<crate::block::BlockHeader> = {
            let st = sh.lock();
            run.iter()
                .filter(|h| !st.chain.is_pow_verified(&h.hash()))
                .cloned()
                .collect()
        };
        sh.pow_headers
            .fetch_add(need.len() as u64, Ordering::Relaxed);
        match pow::verify_headers(&need, &sh.config.params.pow) {
            Ok(()) => {}
            Err(pow::VerifyError::Invalid(i)) => {
                return Verdict::Misbehaved(format!("header {i} fails proof-of-work"));
            }
            Err(pow::VerifyError::Internal) => {
                // Our verifier failed, not the peer: cache and schedule
                // nothing, keep the connection, and ask again later.
                eprintln!(
                    "PoW verification failed internally; dropping {} header(s) from peer {}",
                    run.len(),
                    self.info.id
                );
                self.sync.continue_from = None;
                self.sync.more_headers = true;
                self.pump();
                return Verdict::Ok;
            }
        }
        let hashes: Vec<_> = run.iter().map(|h| h.hash()).collect();
        sh.lock().chain.mark_pow_verified(hashes.iter().copied());
        log!(sh, "peer {}: {} new header(s)", self.info.id, hashes.len());
        for (k, h) in run.into_iter().enumerate() {
            let hash = hashes[k];
            self.sync.scheduled.insert(
                hash,
                Scheduled {
                    header: h,
                    height: start_height + k as u32,
                    work: works[k],
                },
            );
            self.sync.backlog.push_back(hash);
        }
        self.sync.continue_from = Some(last);
        self.sync.more_headers = true;
        self.pump();
        Verdict::Ok
    }

    fn on_block(&mut self, block: Block) -> Verdict {
        let sh = self.shared.clone();
        let hash = block.hash();
        // Only bodies we asked for are processed. Blocks are fetched solely
        // through the header-first path, which has already applied the
        // claimed-work gate and verified the PoW; an unsolicited body would
        // bypass both (PoW evaluation under the chain lock, then storage).
        if self.sync.in_flight.remove(&hash) {
            self.sync.scheduled.remove(&hash);
        } else {
            log!(
                sh,
                "peer {}: ignoring unrequested block {}…",
                self.info.id,
                &hash.to_hex()[..12]
            );
            self.pump();
            return Verdict::Ok;
        }
        let header = block.header.clone();
        let res = {
            let mut guard = sh.lock();
            let st = &mut *guard;
            let r = st.chain.submit_block(block, Some(now_secs()));
            if let Ok(Accepted::NewTip { .. }) = r {
                st.mempool.sync_with_chain(&st.chain);
                sh.changed.notify_all();
            }
            r
        };
        let verdict = match res {
            Ok(Accepted::NewTip {
                height,
                reorg_depth,
            }) => {
                log!(
                    sh,
                    "tip {height} {}… (reorg {reorg_depth}) from peer {}",
                    &hash.to_hex()[..12],
                    self.info.id
                );
                sh.broadcast(&Message::Headers(vec![header]), Some(self.info.id));
                Verdict::Ok
            }
            Ok(_) => Verdict::Ok,
            Err(ChainError::Orphan) => {
                let m = sh.locator_message();
                self.send(m);
                Verdict::Ok
            }
            // Clock skew is not misbehaviour.
            Err(ChainError::TimeTooNew) => Verdict::Ok,
            // Our disk failed; the peer did nothing wrong. The chain now
            // refuses further work until the node is restarted.
            Err(ChainError::Storage(e)) => {
                eprintln!("FATAL: chain storage failed: {e}. Restart the node to recover.");
                Verdict::Ok
            }
            Err(e) => Verdict::Misbehaved(format!("invalid block {}…: {e}", &hash.to_hex()[..12])),
        };
        self.pump();
        verdict
    }
}

fn writer_loop(
    shared: Arc<Shared>,
    id: u64,
    mut stream: TcpStream,
    mut cs: CipherState,
    rx: Receiver<Message>,
) {
    while let Ok(msg) = rx.recv() {
        if cs.write_record(&mut stream, &msg.encode()).is_err() {
            break;
        }
    }
    shared.disconnect(id);
}

/// Register an established connection and run its reader loop.
fn run_peer(
    shared: Arc<Shared>,
    stream: TcpStream,
    est: Established,
    inbound: bool,
) -> Result<PeerInfo, NodeError> {
    let addr = canonical_endpoint(stream.peer_addr()?);
    let identity = est.peer_address();
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let info = PeerInfo {
        id,
        addr,
        identity,
        inbound,
        listen_addr: None,
    };
    let (tx, rx) = sync_channel(SEND_QUEUE);
    {
        let mut peers = shared.peers.lock().unwrap();
        if shared.shutdown.load(Ordering::Relaxed) {
            return Err(NodeError::ShuttingDown);
        }
        if peers.values().any(|p| p.info.identity == identity) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(NodeError::AlreadyConnected(identity));
        }
        peers.insert(
            id,
            PeerHandle {
                info: info.clone(),
                tx,
                stream: stream.try_clone()?,
            },
        );
    }
    log!(
        shared,
        "connected peer {id} {addr} id {} ({})",
        &identity.encode()[4..12],
        if inbound { "in" } else { "out" }
    );

    let Established { send, mut recv, .. } = est;
    let wstream = stream.try_clone()?;
    let sh = shared.clone();
    thread::spawn(move || writer_loop(sh, id, wstream, send, rx));
    shared.send(id, shared.version_message());

    let sh = shared.clone();
    let info2 = info.clone();
    let mut rstream = stream;
    let _ = rstream.set_read_timeout(Some(IDLE_TIMEOUT));
    thread::spawn(move || {
        let mut ctx = PeerCtx {
            shared: sh.clone(),
            info: info2.clone(),
            sync: SyncState::default(),
            addr_tokens: ADDR_BURST,
            addr_refill: Instant::now(),
            getaddr_answered: false,
        };
        loop {
            let rec = match recv.read_record(&mut rstream) {
                Ok(r) => r,
                Err(e) => {
                    log!(sh, "peer {} closed: {e}", info2.id);
                    break;
                }
            };
            let msg = match Message::decode(&rec) {
                Ok(m) => m,
                Err(e) => {
                    sh.ban(&info2, &format!("undecodable message: {e}"));
                    break;
                }
            };
            match ctx.handle(msg) {
                Verdict::Ok => {}
                Verdict::Misbehaved(why) => {
                    sh.ban(&info2, &why);
                    break;
                }
                Verdict::Disconnect(why) => {
                    log!(sh, "disconnecting peer {}: {why}", info2.id);
                    break;
                }
            }
        }
        sh.disconnect(info2.id);
    });
    Ok(info)
}

fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, addr)) => {
                let inbound = shared
                    .peers
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|p| p.info.inbound)
                    .count();
                if shared.is_banned(&addr.ip())
                    || inbound >= shared.config.max_inbound
                    || shared.handshakes.load(Ordering::Relaxed)
                        >= shared.config.max_concurrent_handshakes
                {
                    continue; // dropped
                }
                shared.handshakes.fetch_add(1, Ordering::Relaxed);
                let sh = shared.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let hs = (|| -> Result<Established, NodeError> {
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(sh.config.handshake_timeout))?;
                        stream.set_write_timeout(Some(sh.config.handshake_timeout))?;
                        handshake::respond(&mut stream, &sh.handshake_config())
                            .map_err(NodeError::Handshake)
                    })();
                    sh.handshakes.fetch_sub(1, Ordering::Relaxed);
                    let res = hs.and_then(|est| run_peer(sh.clone(), stream, est, true));
                    if let Err(e) = res {
                        log!(sh, "inbound {addr} failed: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Where the identity for an outbound dial came from.
#[derive(Clone, Copy, Debug)]
enum Requested {
    /// The operator asked for it (manual `connect`); conflicting with a
    /// configured pin is an error.
    Explicit(Option<Address>),
    /// Discovery learned it (address book, anchors, seed entry); a
    /// configured pin for the endpoint silently takes precedence.
    Learned(Option<Address>),
}

/// Dial `addr`, run the handshake (pinning `expected` if given) and start
/// the peer. Successful outbound connections are recorded as tried.
///
/// This is the single place every outbound dial (address book, anchors,
/// seeds, manual `connect`) goes through, so it is where the identity pin
/// is resolved: the endpoint is canonicalised (an IPv4-mapped IPv6 address
/// becomes plain IPv4, and is dialled in that form), and an
/// operator-configured pin for it overrides a learned identity (gossip,
/// anchors). Only an *explicit* request (manual connect) for a different
/// identity than the configured one is refused.
fn connect_outbound(
    shared: &Arc<Shared>,
    addr: SocketAddr,
    requested: Requested,
) -> Result<PeerInfo, NodeError> {
    if shared.shutdown.load(Ordering::Relaxed) {
        return Err(NodeError::ShuttingDown);
    }
    let addr = canonical_endpoint(addr);
    let expected = match (shared.pins.get(&addr), requested) {
        // The operator asked for one identity and configured another.
        (Some(pin), Requested::Explicit(Some(req))) if *pin != req => {
            return Err(NodeError::PinConflict {
                endpoint: addr,
                configured: Box::new(*pin),
                requested: Box::new(req),
            });
        }
        // A configured pin wins over anything learned (gossip, anchors):
        // a stale learned ID must not stop us dialling a peer that can
        // prove the pinned identity.
        (Some(pin), _) => Some(*pin),
        (None, Requested::Explicit(id) | Requested::Learned(id)) => id,
    };
    if shared.is_banned(&addr.ip()) {
        return Err(NodeError::Banned);
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    let t = Some(shared.config.handshake_timeout);
    stream.set_read_timeout(t)?;
    stream.set_write_timeout(t)?;
    let est = handshake::initiate(&mut stream, &shared.handshake_config(), expected.as_ref())
        .map_err(NodeError::Handshake)?;
    // The handshake has proven this identity at this address: record it
    // before the peer becomes visible, so nothing that observes the
    // connection (e.g. a shutdown saving peers.dat) can miss it.
    shared
        .addrs
        .lock()
        .unwrap()
        .mark_good(&addr, est.peer_address(), now_secs());
    run_peer(shared.clone(), stream, est, false)
}

/// Pick the next address to dial, if the outbound count is below target.
fn next_dial(shared: &Shared) -> Option<(SocketAddr, Option<Address>)> {
    let target = shared.config.target_outbound;
    if target == 0 {
        return None;
    }
    let dialing = shared.dialing.lock().unwrap().clone();
    let mut ex = Exclusions::default();
    let mut outbound = 0;
    for p in shared.peers.lock().unwrap().values() {
        ex.addrs.insert(p.info.addr);
        ex.addrs.extend(p.info.listen_addr);
        ex.node_ids.insert(p.info.identity);
        if !p.info.inbound {
            outbound += 1;
            if shared.config.outbound_netgroup_diversity {
                ex.groups.insert(netgroup(&p.info.addr.ip()));
            }
        }
    }
    if outbound + dialing.len() >= target || dialing.len() >= MAX_CONCURRENT_DIALS {
        return None;
    }
    for a in &dialing {
        ex.addrs.insert(*a);
        if shared.config.outbound_netgroup_diversity {
            ex.groups.insert(netgroup(&a.ip()));
        }
    }
    ex.addrs.extend(shared.local_addr);
    ex.node_ids.insert(shared.node_id);
    let usable = |a: &SocketAddr, id: &Option<Address>| {
        !ex.addrs.contains(a)
            && !id.is_some_and(|i| ex.node_ids.contains(&i))
            && !ex.groups.contains(&netgroup(&a.ip()))
    };
    // Identities returned here are what was *learned*; connect_outbound
    // replaces them with any configured pin for the endpoint.
    // 1. Anchors from the previous run.
    {
        let mut anchors = shared.anchors.lock().unwrap();
        while let Some(a) = anchors.pop() {
            let ep = canonical_endpoint(a.addr);
            if a.node_id.is_some() && usable(&ep, &a.node_id) {
                return Some((ep, a.node_id));
            }
        }
    }
    // 2. The address book (entries always carry an ID).
    let now = now_secs();
    if let Some(pa) = shared.addrs.lock().unwrap().select(now, &ex) {
        return Some((pa.addr, pa.node_id));
    }
    // 3. Seeds, with a retry delay.
    let mut tries = shared.seed_tries.lock().unwrap();
    for (addr, id) in &shared.config.seeds {
        let ep = canonical_endpoint(*addr);
        let due = tries.get(&ep).is_none_or(|t| t.elapsed() >= SEED_RETRY);
        if due && usable(&ep, id) {
            tries.insert(ep, Instant::now());
            return Some((ep, *id));
        }
    }
    None
}

fn maintenance_loop(shared: Arc<Shared>) {
    let mut last_ping = Instant::now();
    let mut last_save = Instant::now();
    let mut nonce = 0u64;
    while !shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if last_ping.elapsed() >= PING_INTERVAL {
            last_ping = Instant::now();
            nonce += 1;
            shared.broadcast(&Message::Ping(nonce), None);
        }
        if last_save.elapsed() >= PEERS_SAVE_INTERVAL {
            last_save = Instant::now();
            shared.save_peers();
        }
        if let Some((addr, expected)) = next_dial(&shared) {
            shared.addrs.lock().unwrap().mark_attempt(&addr, now_secs());
            shared.dialing.lock().unwrap().insert(addr);
            let sh = shared.clone();
            thread::spawn(move || {
                match connect_outbound(&sh, addr, Requested::Learned(expected)) {
                    Ok(p) => log!(
                        sh,
                        "discovery: connected to {addr} ({})",
                        &p.identity.encode()[4..12]
                    ),
                    Err(e) => log!(sh, "discovery: {addr} failed: {e}"),
                }
                sh.dialing.lock().unwrap().remove(&addr);
            });
        }
    }
}

/// A running node. Dropping it shuts it down.
pub struct Node {
    shared: Arc<Shared>,
    local_addr: Option<SocketAddr>,
    threads: Vec<JoinHandle<()>>,
}

impl Node {
    pub fn start(config: NodeConfig) -> io::Result<Node> {
        // Configuration errors are reported before anything starts.
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
        config
            .params
            .validate()
            .map_err(|e| invalid(e.to_string()))?;
        if config.identity.public_key().scheme != config.params.p2p_identity_scheme {
            return Err(invalid(
                "node identity must use the network's P2P identity scheme".into(),
            ));
        }
        if config.params.max_block_bytes + 1024 * 1024 > super::transport::MAX_RECORD_PLAINTEXT {
            return Err(invalid(
                "transport records must fit a maximum-size block".into(),
            ));
        }
        let node_id = config.identity.address();
        let chain = match &config.data_dir {
            Some(dir) => Chain::open(config.params.clone(), &dir.join(CHAIN_DB_FILE))
                .map_err(|e| io::Error::other(e.to_string()))?,
            None => Chain::new(config.params.clone()),
        };
        let listener = match config.listen {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                l.set_nonblocking(true)?;
                Some(l)
            }
            None => None,
        };
        let local_addr = match &listener {
            Some(l) => Some(l.local_addr()?),
            None => None,
        };
        let now = now_secs();
        // Identity pins from configuration, by canonical endpoint. Two
        // pins for the same endpoint (in any address form) must agree.
        let mut pins: HashMap<SocketAddr, Address> = HashMap::new();
        for (addr, id) in &config.seeds {
            if let Some(id) = id {
                let ep = canonical_endpoint(*addr);
                if pins.insert(ep, *id).is_some_and(|prev| prev != *id) {
                    return Err(invalid(format!(
                        "conflicting identity pins configured for {ep}"
                    )));
                }
            }
        }
        let accept_private = config.accept_private_addrs;
        let (book, anchors) = match &config.data_dir {
            Some(dir) => {
                let book = std::fs::read(dir.join(PEERS_FILE))
                    .ok()
                    .and_then(|b| AddrBook::decode(&b, accept_private, now).ok())
                    .unwrap_or_else(|| AddrBook::new(accept_private));
                (book, load_anchors(&dir.join(ANCHORS_FILE)))
            }
            None => (AddrBook::new(accept_private), vec![]),
        };
        let shared = Arc::new(Shared {
            config,
            node_id,
            state: Mutex::new(State {
                chain,
                mempool: Mempool::new(),
            }),
            changed: Condvar::new(),
            peers: Mutex::new(HashMap::new()),
            banned: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            handshakes: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            pow_headers: AtomicU64::new(0),
            addrs: Mutex::new(book),
            dialing: Mutex::new(HashSet::new()),
            anchors: Mutex::new(anchors),
            seed_tries: Mutex::new(HashMap::new()),
            pins,
            admission: handshake::Admission::new(),
            local_addr,
        });
        let mut threads = vec![];
        if let Some(listener) = listener {
            let sh = shared.clone();
            threads.push(thread::spawn(move || accept_loop(sh, listener)));
        }
        let sh = shared.clone();
        threads.push(thread::spawn(move || maintenance_loop(sh)));
        log!(shared, "started, listening on {local_addr:?}");
        Ok(Node {
            shared,
            local_addr,
            threads,
        })
    }

    /// This node's identity: the address of its SLH-DSA public key.
    pub fn node_id(&self) -> Address {
        self.shared.node_id
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Connect to a peer. With `expected`, the peer must prove it holds
    /// that identity, which defeats man-in-the-middle attacks. Without it
    /// the identity is learned on first use, unless the endpoint has a
    /// configured pin (`NodeConfig::seeds`), which is then enforced. An
    /// `expected` identity that contradicts a configured pin is refused
    /// with [`NodeError::PinConflict`].
    pub fn connect(
        &self,
        addr: SocketAddr,
        expected: Option<Address>,
    ) -> Result<PeerInfo, NodeError> {
        connect_outbound(&self.shared, addr, Requested::Explicit(expected))
    }

    /// Headers this node has submitted for PoW verification.
    #[doc(hidden)]
    pub fn pow_headers_verified(&self) -> u64 {
        self.shared.pow_headers.load(Ordering::Relaxed)
    }

    /// Number of addresses in the address book.
    pub fn known_addresses(&self) -> usize {
        self.shared.addrs.lock().unwrap().len()
    }

    /// The address-book entry for `addr`, if any.
    pub fn known_address(&self, addr: &SocketAddr) -> Option<PeerAddr> {
        self.shared.addrs.lock().unwrap().get(addr).cloned()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let mut v: Vec<_> = self
            .shared
            .peers
            .lock()
            .unwrap()
            .values()
            .map(|p| p.info.clone())
            .collect();
        v.sort_by_key(|p| p.id);
        v
    }

    pub fn disconnect(&self, id: u64) {
        self.shared.disconnect(id);
    }

    /// (height, hash) of the active tip.
    pub fn tip(&self) -> (u32, Hash512) {
        let st = self.shared.lock();
        (st.chain.height(), st.chain.tip())
    }

    /// Run a closure with read access to the chain and mempool.
    pub fn with_state<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.shared.lock())
    }

    /// Add a transaction to the local mempool and announce it.
    pub fn submit_tx(&self, tx: Transaction) -> Result<Hash512, MempoolError> {
        let txid = {
            let mut guard = self.shared.lock();
            let st = &mut *guard;
            let id = st.mempool.add(tx, &mut st.chain)?;
            self.shared.changed.notify_all();
            id
        };
        self.shared.broadcast(&Message::InvTx(vec![txid]), None);
        Ok(txid)
    }

    /// Mine one block on the current tip, paying `reward_to`, and
    /// announce it. Intended for regtest: it searches nonces until it
    /// succeeds.
    pub fn mine_block(&self, reward_to: Address) -> Result<Hash512, ChainError> {
        let mut block = {
            let st = self.shared.lock();
            crate::miner::build_template(&st.chain, &st.mempool, reward_to, now_secs())
        };
        crate::miner::mine(&mut block, &self.shared.config.params.pow, u64::MAX);
        self.submit_block(block)
    }

    /// Submit a block from outside the network (e.g. a local miner).
    pub fn submit_block(&self, block: Block) -> Result<Hash512, ChainError> {
        let hash = block.hash();
        let header = block.header.clone();
        let res = {
            let mut guard = self.shared.lock();
            let st = &mut *guard;
            let r = st.chain.submit_block(block, Some(now_secs()))?;
            if let Accepted::NewTip { .. } = r {
                st.mempool.sync_with_chain(&st.chain);
                self.shared.changed.notify_all();
            }
            r
        };
        if let Accepted::NewTip { height, .. } = res {
            log!(self.shared, "mined tip {height} {}…", &hash.to_hex()[..12]);
            self.shared.broadcast(&Message::Headers(vec![header]), None);
        }
        Ok(hash)
    }

    /// Block until `pred` holds or `timeout` passes. Re-evaluated whenever
    /// the chain or mempool changes.
    pub fn wait_until(&self, timeout: Duration, mut pred: impl FnMut(&State) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.shared.lock();
        loop {
            if pred(&st) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            st = self
                .shared
                .changed
                .wait_timeout(st, deadline - now)
                .unwrap()
                .0;
        }
    }

    pub fn shutdown(&mut self) {
        if self.shared.shutdown.swap(true, Ordering::Relaxed) {
            return;
        }
        // Record the outbound peers as anchors before disconnecting.
        self.shared.save_peers();
        let ids: Vec<u64> = self.shared.peers.lock().unwrap().keys().copied().collect();
        for id in ids {
            self.shared.disconnect(id);
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // Commit and release the database now, even if a peer thread still
        // holds a reference to the shared state for a moment longer.
        self.shared.lock().chain.close();
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigScheme;

    fn node(tag: &str, seeds: Vec<(SocketAddr, Option<Address>)>) -> Node {
        let params = Params::regtest();
        let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes());
        let mut c = NodeConfig::new(params, id);
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.target_outbound = 0;
        c.seeds = seeds;
        Node::start(c).unwrap()
    }

    fn stale() -> Address {
        KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"stale").address()
    }

    /// A stale *learned* identity (gossip, an old anchor) must not stop a
    /// dial to a pinned endpoint that can prove the configured identity;
    /// only an *explicit* contradicting request is a PinConflict.
    #[test]
    fn learned_identity_yields_to_pin_explicit_conflicts() {
        let honest = node("honest-pin", vec![]);
        let ep = honest.local_addr().unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", ep.port()).parse().unwrap();
        for dial in [ep, mapped] {
            let b = node("dialer-pin", vec![(ep, Some(honest.node_id()))]);
            let p = connect_outbound(&b.shared, dial, Requested::Learned(Some(stale())))
                .expect("learned stale ID yields to the pin");
            assert_eq!(p.identity, honest.node_id());
            b.disconnect(p.id);
            assert!(matches!(
                connect_outbound(&b.shared, dial, Requested::Explicit(Some(stale()))),
                Err(NodeError::PinConflict { .. })
            ));
        }
    }

    /// The pin still protects: an impostor at the pinned endpoint is
    /// refused whatever identity discovery learned.
    #[test]
    fn pin_still_refuses_impostor_on_learned_dial() {
        let impostor = node("impostor-pin", vec![]);
        let ep = impostor.local_addr().unwrap();
        let honest_id =
            KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"honest-elsewhere").address();
        let b = node("dialer-pin2", vec![(ep, Some(honest_id))]);
        for learned in [Some(impostor.node_id()), None] {
            assert!(matches!(
                connect_outbound(&b.shared, ep, Requested::Learned(learned)),
                Err(NodeError::Handshake(HandshakeError::UnexpectedPeer { .. }))
            ));
        }
    }
}
