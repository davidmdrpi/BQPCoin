//! A full node: listener, outbound connections, header-first sync, block
//! and transaction relay, and misbehaviour handling.
//!
//! Threading model (std only, no async runtime):
//! * one accept thread;
//! * per peer, a reader thread (which runs the handshake, then handles
//!   messages) and a writer thread fed by a bounded queue;
//! * one maintenance thread that pings peers.
//!
//! Chain and mempool share one mutex (`State`), always locked briefly.
//! The two expensive operations, PoW for header batches and the
//! handshake's signatures, run without it.
//!
//! Sync runs in rounds. Ask for headers; pre-check them cheaply; verify
//! their PoW in parallel; download the blocks in batches of
//! [`MAX_BLOCK_REQUEST`]; once the queue drains, ask for headers again until
//! the peer has nothing new.

use super::handshake::{self, Established, HandshakeConfig, HandshakeError};
use super::message::{MAX_BLOCK_REQUEST, MAX_HEADERS, MAX_LOCATOR, Message};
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

/// Outbound queue depth per peer. A peer that can't keep up is dropped.
const SEND_QUEUE: usize = 1024;
const BAN_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const PING_INTERVAL: Duration = Duration::from_secs(60);
/// A peer silent for this long (no reply to several pings) is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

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
}

impl NodeConfig {
    pub fn new(params: Params, identity: KeyPair) -> Self {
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
        }
    }
}

#[derive(Debug)]
pub enum NodeError {
    Io(io::Error),
    Handshake(HandshakeError),
    Banned,
    AlreadyConnected(Address),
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

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn handshake_config(&self) -> HandshakeConfig<'_> {
        HandshakeConfig {
            identity: &self.config.identity,
            chain_id: self.config.params.chain_id(),
            identity_scheme: self.config.params.p2p_identity_scheme,
        }
    }

    fn is_banned(&self, ip: &IpAddr) -> bool {
        let mut b = self.banned.lock().unwrap();
        match b.get(ip) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                b.remove(ip);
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
            .insert(peer.addr.ip(), Instant::now() + BAN_DURATION);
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
}

enum Verdict {
    Ok,
    Misbehaved(String),
}

struct PeerCtx {
    shared: Arc<Shared>,
    info: PeerInfo,
    sync: SyncState,
}

impl PeerCtx {
    fn send(&self, m: Message) {
        self.shared.send(self.info.id, m);
    }

    /// Request the next batch of queued blocks, or the next round of
    /// headers once the queue has drained.
    fn pump(&mut self) {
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
                if !st.chain.contains(&h) {
                    want.push(h);
                }
            }
        }
        if !want.is_empty() {
            self.sync.in_flight.extend(want.iter().copied());
            self.send(Message::GetBlocks(want));
        } else if self.sync.more_headers {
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
                ..
            } => {
                log!(
                    sh,
                    "peer {} is {user_agent:?} at height {best_height}",
                    self.info.id
                );
                let m = sh.locator_message();
                self.send(m);
            }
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
                    self.sync.in_flight.remove(&h);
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

    fn on_headers(&mut self, hs: Vec<crate::block::BlockHeader>) -> Verdict {
        let sh = self.shared.clone();
        let new: Vec<_> = {
            let st = sh.lock();
            let first_new = hs.iter().position(|h| !st.chain.contains(&h.hash()));
            match first_new {
                Some(i) => hs[i..].to_vec(),
                None => vec![],
            }
        };
        let Some(last) = hs.last().map(|h| h.hash()) else {
            // Empty page: the peer has nothing beyond our locator.
            self.sync.more_headers = false;
            self.sync.continue_from = None;
            self.pump();
            return Verdict::Ok;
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
        let pre = sh.lock().chain.precheck_headers(&new);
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
        // Expensive part, done without holding the state lock.
        if let Err(i) = pow::verify_headers(&new, &sh.config.params.pow) {
            return Verdict::Misbehaved(format!("header {i} fails proof-of-work"));
        }
        let hashes: Vec<_> = new.iter().map(|h| h.hash()).collect();
        sh.lock().chain.mark_pow_verified(hashes.iter().copied());
        log!(sh, "peer {}: {} new header(s)", self.info.id, hashes.len());
        self.sync.queue.extend(hashes);
        self.sync.continue_from = Some(last);
        self.sync.more_headers = true;
        self.pump();
        Verdict::Ok
    }

    fn on_block(&mut self, block: Block) -> Verdict {
        let sh = self.shared.clone();
        let hash = block.hash();
        self.sync.in_flight.remove(&hash);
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
    let addr = stream.peer_addr()?;
    let identity = est.peer_address();
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let info = PeerInfo {
        id,
        addr,
        identity,
        inbound,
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
            if let Verdict::Misbehaved(why) = ctx.handle(msg) {
                sh.ban(&info2, &why);
                break;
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

fn maintenance_loop(shared: Arc<Shared>) {
    let mut last_ping = Instant::now();
    let mut nonce = 0u64;
    while !shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if last_ping.elapsed() >= PING_INTERVAL {
            last_ping = Instant::now();
            nonce += 1;
            shared.broadcast(&Message::Ping(nonce), None);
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
        let listen = config.listen;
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
        });
        let mut threads = vec![];
        let mut local_addr = None;
        if let Some(addr) = listen {
            let listener = TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            local_addr = Some(listener.local_addr()?);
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
    /// the identity is learned on first use.
    pub fn connect(
        &self,
        addr: SocketAddr,
        expected: Option<Address>,
    ) -> Result<PeerInfo, NodeError> {
        if self.shared.shutdown.load(Ordering::Relaxed) {
            return Err(NodeError::ShuttingDown);
        }
        if self.shared.is_banned(&addr.ip()) {
            return Err(NodeError::Banned);
        }
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
        let t = Some(self.shared.config.handshake_timeout);
        stream.set_read_timeout(t)?;
        stream.set_write_timeout(t)?;
        let est = handshake::initiate(
            &mut stream,
            &self.shared.handshake_config(),
            expected.as_ref(),
        )
        .map_err(NodeError::Handshake)?;
        run_peer(self.shared.clone(), stream, est, false)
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
