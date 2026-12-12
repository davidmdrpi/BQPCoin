//! The node's JSON-RPC interface: chain and mempool queries, the wallet,
//! policy descriptors and co-signing (docs/ARCHITECTURE.md §2c).
//!
//! * **Transport:** JSON-RPC 1.0-style requests (`{"method", "params",
//!   "id"}`, positional params) over HTTP/1.1 `POST`, on a **loopback**
//!   address only. Each connection carries one request.
//! * **Authentication:** HTTP Basic with a random cookie the node writes
//!   to `<datadir>/rpc.cookie` (owner-only) at start and removes at
//!   shutdown: whoever can read the data directory can drive the node.
//! * **The wallet** lives in `<datadir>/wallet.dat` ([`WalletFile`]): its
//!   public data in the clear, its seed and preimages sealed under a
//!   passphrase. The node tracks balances while it is locked;
//!   `walletpassphrase` unlocks it for a number of seconds, after which it
//!   locks itself again. A stateful (LMS hybrid) wallet's one-time signing
//!   state is `<datadir>/wallet.signing-state`.
//!
//! Amounts are integers in base units (`COIN` = 10^8). Transactions and
//! partial transactions travel as hex.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::crypto::{Address, SigScheme};
use crate::descriptor::Descriptor;
use crate::hash::{Hash512, from_hex, to_hex};
use crate::net::node::Node;
use crate::partial::PartialTx;
use crate::signing_state::SigningState;
use crate::tx::{Amount, OutPoint, Transaction, TxOut};
use crate::wallet::{Wallet, WalletError};
use crate::wallet_file::{KdfParams, WalletFile, WalletFileError};

/// The fee `send` pays when none is given.
pub const DEFAULT_FEE: Amount = 10_000;
/// Unused receiving keys a restore derives past the last one holding
/// funds before it stops looking.
pub const RESTORE_GAP: u32 = 20;
/// The most keys a restore or rescan derives on request.
pub const MAX_DISCOVER_KEYS: u64 = 100_000;

/// The scheme of a new wallet when none is given: SLH-DSA-SHAKE-256s
/// (category 5, the documented main-network default), or the fast
/// 128f on regtest.
pub fn default_wallet_scheme(params: &crate::params::Params) -> SigScheme {
    if params.network.ends_with("regtest") {
        SigScheme::SlhDsaShake128f
    } else {
        SigScheme::SlhDsaShake256s
    }
}
/// Request bodies at most (claim proofs and partial transactions are
/// large, hex doubles them).
const MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_CONNECTIONS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const COOKIE_USER: &str = "__cookie__";

/// Wallet files and the cookie in a data directory.
pub const WALLET_FILE: &str = "wallet.dat";
pub const SIGNING_STATE_FILE: &str = "wallet.signing-state";
pub const COOKIE_FILE: &str = "rpc.cookie";
/// Where the running node's RPC listens, so a client given only the data
/// directory finds it whatever port it was given.
pub const RPC_ADDR_FILE: &str = "rpc.addr";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// A JSON-RPC error: a code and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

pub mod codes {
    pub const PARSE: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const MISC: i64 = -1;
    pub const WALLET: i64 = -4;
    pub const WALLET_LOCKED: i64 = -13;
    pub const WRONG_PASSPHRASE: i64 = -14;
    pub const NO_WALLET: i64 = -18;
    pub const REJECTED: i64 = -25;
    /// Client side: the request didn't get a JSON-RPC answer.
    pub const TRANSPORT: i64 = -1000;
}

fn err(code: i64, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
    }
}

fn params_err(m: impl Into<String>) -> RpcError {
    err(codes::INVALID_PARAMS, m)
}

impl From<WalletError> for RpcError {
    fn from(e: WalletError) -> Self {
        match e {
            WalletError::Locked => err(
                codes::WALLET_LOCKED,
                "wallet locked: unlock it with walletpassphrase",
            ),
            e @ WalletError::TooLarge { .. } => err(codes::WALLET, e.to_string()),
            e => err(codes::WALLET, format!("{e:?}")),
        }
    }
}

impl From<WalletFileError> for RpcError {
    fn from(e: WalletFileError) -> Self {
        match e {
            WalletFileError::WrongPassphrase => err(codes::WRONG_PASSPHRASE, "wrong passphrase"),
            WalletFileError::Wallet(w) => w.into(),
            e => err(codes::WALLET, e.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// The wallet as the node holds it
// ---------------------------------------------------------------------------

/// The node's wallet: none yet, or loaded from its file (locked until a
/// passphrase unlocks it, for a while).
struct WalletHandle {
    dir: PathBuf,
    kdf: KdfParams,
    loaded: Option<(WalletFile, Wallet)>,
    relock_at: Option<Instant>,
}

impl WalletHandle {
    fn open(dir: &Path, kdf: KdfParams) -> Result<Self, RpcError> {
        let mut h = WalletHandle {
            dir: dir.to_path_buf(),
            kdf,
            loaded: None,
            relock_at: None,
        };
        let path = dir.join(WALLET_FILE);
        if path.exists() {
            let (file, mut wallet) = WalletFile::open(&path)?;
            h.attach_state(&mut wallet);
            h.loaded = Some((file, wallet));
        }
        Ok(h)
    }

    /// Attach the wallet's signing state if it has one that is live and its
    /// own; otherwise its stateful keys sign with their fallback.
    fn attach_state(&self, wallet: &mut Wallet) {
        let p = self.dir.join(SIGNING_STATE_FILE);
        if p.exists()
            && let Ok(state) = SigningState::open(&p)
        {
            let _ = wallet.attach_signing_state(state);
        }
    }

    fn get(&self) -> Result<&Wallet, RpcError> {
        self.loaded
            .as_ref()
            .map(|(_, w)| w)
            .ok_or_else(|| err(codes::NO_WALLET, "no wallet: create or restore one"))
    }

    fn get_mut(&mut self) -> Result<&mut Wallet, RpcError> {
        self.loaded
            .as_mut()
            .map(|(_, w)| w)
            .ok_or_else(|| err(codes::NO_WALLET, "no wallet: create or restore one"))
    }

    fn save(&mut self) -> Result<(), RpcError> {
        let (file, wallet) = self
            .loaded
            .as_mut()
            .ok_or_else(|| err(codes::NO_WALLET, "no wallet"))?;
        file.save(wallet)?;
        Ok(())
    }

    fn lock(&mut self) {
        if let Some((file, wallet)) = self.loaded.as_mut() {
            wallet.lock();
            file.lock();
        }
        self.relock_at = None;
    }

    /// Write a new wallet's file and keep it, locked.
    fn install(&mut self, wallet: Wallet, passphrase: &str) -> Result<(), RpcError> {
        if self.loaded.is_some() {
            return Err(err(codes::WALLET, "a wallet exists"));
        }
        if passphrase.is_empty() {
            return Err(params_err("the passphrase must not be empty"));
        }
        let file = WalletFile::create(
            &self.dir.join(WALLET_FILE),
            &wallet,
            passphrase.as_bytes(),
            self.kdf,
        )?;
        self.loaded = Some((file, wallet));
        self.lock();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

struct Ctx {
    node: Arc<Node>,
    wallet: Mutex<WalletHandle>,
    auth: String,
    shutdown: AtomicBool,
    connections: AtomicUsize,
    /// Set by the `stop` method: the node's owner should shut down.
    stop: AtomicBool,
    /// Open connections, so shutdown can close them (ending reads that
    /// would otherwise wait for their timeout).
    streams: Mutex<std::collections::HashMap<u64, TcpStream>>,
    next_stream: std::sync::atomic::AtomicU64,
    /// Tests only: run by each signing method right before its first
    /// signature ([`RpcServer::set_signing_hook`]).
    signing_hook: Mutex<Option<SigningHook>>,
}

pub use crate::wallet::SigningHook;

/// A running JSON-RPC server; stops when shut down or dropped.
pub struct RpcServer {
    ctx: Arc<Ctx>,
    addr: SocketAddr,
    cookie: PathBuf,
    addr_file: PathBuf,
    threads: Vec<thread::JoinHandle<()>>,
}

impl RpcServer {
    /// For tests: run `hook` in each signing method (`send`, `sweeppolicy`,
    /// `partialsign`) inside the wallet's signer, right before its first
    /// signature (after any one-time leaf is reserved), so a test can pause
    /// signing there and show the chain is free meanwhile.
    #[doc(hidden)]
    pub fn set_signing_hook(&self, hook: Option<SigningHook>) {
        *self.ctx.signing_hook.lock().unwrap() = hook;
    }

    /// Serve `node` on `listen` (a loopback address), with the wallet and
    /// cookie in `data_dir`. `kdf` is the cost of new wallets' passphrase
    /// key derivation.
    pub fn start(
        node: Arc<Node>,
        data_dir: &Path,
        listen: SocketAddr,
        kdf: KdfParams,
    ) -> io::Result<RpcServer> {
        if !listen.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the RPC listens on loopback addresses only",
            ));
        }
        std::fs::create_dir_all(data_dir)?;
        let wallet = WalletHandle::open(data_dir, kdf)
            .map_err(|e| io::Error::other(format!("wallet: {}", e.message)))?;
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|e| io::Error::other(e.to_string()))?;
        let cookie = format!("{COOKIE_USER}:{}", to_hex(&secret));
        let cookie_path = data_dir.join(COOKIE_FILE);
        write_private(&cookie_path, cookie.as_bytes())?;
        let listener = TcpListener::bind(listen)?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        write_private(&data_dir.join(RPC_ADDR_FILE), addr.to_string().as_bytes())?;
        let ctx = Arc::new(Ctx {
            node,
            wallet: Mutex::new(wallet),
            auth: format!("Basic {}", base64(cookie.as_bytes())),
            shutdown: AtomicBool::new(false),
            connections: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            streams: Mutex::new(std::collections::HashMap::new()),
            next_stream: std::sync::atomic::AtomicU64::new(0),
            signing_hook: Mutex::new(None),
        });
        let mut threads = vec![];
        let c = ctx.clone();
        threads.push(thread::spawn(move || accept_loop(c, listener)));
        let c = ctx.clone();
        threads.push(thread::spawn(move || relock_loop(c)));
        Ok(RpcServer {
            ctx,
            addr,
            cookie: cookie_path,
            addr_file: data_dir.join(RPC_ADDR_FILE),
            threads,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Whether a client called `stop`: the node's owner should shut down
    /// (saving the mempool, closing the chain database).
    pub fn stop_requested(&self) -> bool {
        self.ctx.stop.load(Ordering::SeqCst)
    }

    /// Stop serving: no new connections; open ones have their read half
    /// closed, so one waiting for a request ends while one being handled
    /// finishes and can still write its answer (a `generatetoaddress`
    /// ending with "shutting down", say); their threads are waited for, up
    /// to ten seconds. Then the wallet is locked and the cookie removed.
    pub fn shutdown(&mut self) {
        self.ctx.shutdown.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        for s in self
            .ctx
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            // The read half only: a connection waiting for its request
            // sees the end and closes, while one whose request is being
            // answered (a generatetoaddress ending with "shutting down",
            // say) can still write that answer.
            let _ = s.shutdown(std::net::Shutdown::Read);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.ctx.connections.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        self.ctx
            .wallet
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lock();
        let _ = std::fs::remove_file(&self.cookie);
        let _ = std::fs::remove_file(&self.addr_file);
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn accept_loop(ctx: Arc<Ctx>, listener: TcpListener) {
    while !ctx.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if ctx.connections.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    ctx.connections.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let id = ctx.next_stream.fetch_add(1, Ordering::SeqCst);
                if let Ok(clone) = stream.try_clone() {
                    ctx.streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(id, clone);
                }
                let c = ctx.clone();
                thread::spawn(move || {
                    let _ = serve(&c, stream);
                    c.streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                    c.connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn relock_loop(ctx: Arc<Ctx>) {
    while !ctx.shutdown.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(100));
        let mut w = ctx.wallet.lock().unwrap_or_else(|e| e.into_inner());
        if w.relock_at.is_some_and(|t| Instant::now() >= t) {
            w.lock();
        }
    }
}

/// One HTTP request's head: method and the headers we use.
struct Request {
    method: String,
    authorization: Option<String>,
    length: usize,
}

/// Read a request's head, leaving the body unread (it is read only once
/// the request is authenticated).
fn read_head<R: Read>(r: &mut BufReader<R>) -> io::Result<Request> {
    let mut line = String::new();
    let mut header_bytes = 0;
    // Each line is read through a limit of what remains of the header
    // budget, so a line without an end can't grow without bound.
    let mut read_line = |r: &mut BufReader<R>, line: &mut String| -> io::Result<()> {
        line.clear();
        let left = (MAX_HEADERS - header_bytes) as u64;
        let n = r.by_ref().take(left).read_line(line)?;
        header_bytes += n;
        if n == 0 || !line.ends_with('\n') {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request"));
        }
        Ok(())
    };
    read_line(r, &mut line)?;
    let method = line.split(' ').next().unwrap_or("").to_string();
    let mut length = 0usize;
    let mut authorization = None;
    loop {
        read_line(r, &mut line)?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => {
                    length = v.parse().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "bad content-length")
                    })?
                }
                "authorization" => authorization = Some(v.to_string()),
                _ => {}
            }
        }
    }
    Ok(Request {
        method,
        authorization,
        length,
    })
}

fn respond(mut stream: &TcpStream, status: &str, extra: &str, body: &[u8]) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn serve(ctx: &Ctx, stream: TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut reader = BufReader::new(&stream);
    let req = match read_head(&mut reader) {
        Ok(r) => r,
        Err(_) => return respond(&stream, "400 Bad Request", "", b""),
    };
    let authorized = req
        .authorization
        .as_deref()
        .is_some_and(|a| constant_time_eq(a.as_bytes(), ctx.auth.as_bytes()));
    if !authorized {
        return respond(
            &stream,
            "401 Unauthorized",
            "WWW-Authenticate: Basic realm=\"bqpcoin\"\r\n",
            b"",
        );
    }
    if req.method != "POST" {
        return respond(&stream, "405 Method Not Allowed", "", b"");
    }
    if req.length > MAX_BODY {
        return respond(&stream, "413 Payload Too Large", "", b"");
    }
    let mut body = vec![0; req.length];
    if reader.read_exact(&mut body).is_err() {
        return respond(&stream, "400 Bad Request", "", b"");
    }
    let (id, result) = match serde_json::from_slice::<Value>(&body) {
        Err(_) => (Value::Null, Err(err(codes::PARSE, "invalid JSON"))),
        Ok(v) => {
            let id = v.get("id").cloned().unwrap_or(Value::Null);
            let method = v.get("method").and_then(Value::as_str);
            let params = match v.get("params") {
                None | Some(Value::Null) => Ok(vec![]),
                Some(Value::Array(a)) => Ok(a.clone()),
                Some(_) => Err(err(codes::INVALID_REQUEST, "params must be an array")),
            };
            let result = match (method, params) {
                (Some(m), Ok(p)) => dispatch(ctx, m, &p),
                (None, _) => Err(err(codes::INVALID_REQUEST, "no method")),
                (_, Err(e)) => Err(e),
            };
            (id, result)
        }
    };
    let body = match result {
        Ok(r) => json!({"result": r, "error": null, "id": id}),
        Err(e) => {
            json!({"result": null, "error": {"code": e.code, "message": e.message}, "id": id})
        }
    };
    respond(&stream, "200 OK", "", body.to_string().as_bytes())
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

struct Params<'a>(&'a [Value]);

impl Params<'_> {
    fn get(&self, i: usize) -> Option<&Value> {
        self.0.get(i).filter(|v| !v.is_null())
    }

    fn str(&self, i: usize, name: &str) -> Result<&str, RpcError> {
        self.get(i)
            .and_then(Value::as_str)
            .ok_or_else(|| params_err(format!("{name}: a string is required")))
    }

    fn opt_str(&self, i: usize, name: &str) -> Result<Option<&str>, RpcError> {
        match self.get(i) {
            None => Ok(None),
            Some(v) => v
                .as_str()
                .map(Some)
                .ok_or_else(|| params_err(format!("{name}: a string is required"))),
        }
    }

    fn u64(&self, i: usize, name: &str) -> Result<u64, RpcError> {
        self.get(i)
            .and_then(Value::as_u64)
            .ok_or_else(|| params_err(format!("{name}: a non-negative integer is required")))
    }

    fn opt_u64(&self, i: usize, name: &str) -> Result<Option<u64>, RpcError> {
        match self.get(i) {
            None => Ok(None),
            Some(_) => self.u64(i, name).map(Some),
        }
    }

    fn bool_or(&self, i: usize, name: &str, default: bool) -> Result<bool, RpcError> {
        match self.get(i) {
            None => Ok(default),
            Some(v) => v
                .as_bool()
                .ok_or_else(|| params_err(format!("{name}: true or false"))),
        }
    }

    fn array(&self, i: usize, name: &str) -> Result<&Vec<Value>, RpcError> {
        self.get(i)
            .and_then(Value::as_array)
            .ok_or_else(|| params_err(format!("{name}: an array is required")))
    }
}

fn address(s: &str) -> Result<Address, RpcError> {
    Address::decode(s).ok_or_else(|| params_err(format!("not an address: {s}")))
}

fn outpoint(s: &str) -> Result<OutPoint, RpcError> {
    let (txid, index) = s
        .split_once(':')
        .ok_or_else(|| params_err(format!("outpoint `txid:index` expected: {s}")))?;
    Ok(OutPoint {
        txid: Hash512::from_hex(txid).ok_or_else(|| params_err(format!("bad txid: {txid}")))?,
        index: index
            .parse()
            .map_err(|_| params_err(format!("bad index: {index}")))?,
    })
}

fn outpoint_str(op: &OutPoint) -> String {
    format!("{}:{}", op.txid.to_hex(), op.index)
}

fn hex_bytes(s: &str, name: &str) -> Result<Vec<u8>, RpcError> {
    from_hex(s).ok_or_else(|| params_err(format!("{name}: hex expected")))
}

fn partial(s: &str) -> Result<PartialTx, RpcError> {
    PartialTx::from_bytes(&hex_bytes(s, "partial transaction")?)
        .map_err(|e| params_err(format!("partial transaction: {e:?}")))
}

fn scheme(s: &str) -> Result<SigScheme, RpcError> {
    SigScheme::from_short_name(s).ok_or_else(|| params_err(format!("unknown scheme: {s}")))
}

fn seed(s: &str) -> Result<[u8; 64], RpcError> {
    hex_bytes(s, "seed")?
        .try_into()
        .map_err(|_| params_err("seed: 64 bytes of hex expected"))
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

/// The method names, for `help`.
pub const METHODS: &[(&str, &str)] = &[
    ("help", ""),
    ("getinfo", ""),
    ("getblockcount", ""),
    (
        "gettxoutsetinfo",
        "(the UTXO set's digest, with its tip; costly)",
    ),
    ("stop", ""),
    ("sendrawtransaction", "hex"),
    ("getrawmempool", ""),
    ("generatetoaddress", "count address (regtest only)"),
    ("setmining", "enabled [blocks]"),
    ("createwallet", "passphrase [scheme]"),
    ("restorewallet", "seed_hex passphrase [scheme] [keys]"),
    ("rescanwallet", "[keys]"),
    ("claimstatus", "[nullifier_hex, ...]"),
    ("walletpassphrase", "passphrase seconds"),
    ("walletlock", ""),
    ("getwalletinfo", ""),
    ("getnewaddress", ""),
    ("getbalance", ""),
    ("listunspent", ""),
    ("send", "address amount [fee]"),
    ("dumpseed", ""),
    ("newpolicykey", ""),
    ("importdescriptor", "descriptor"),
    ("listdescriptors", ""),
    ("listpolicycoins", ""),
    ("addpreimage", "preimage_hex"),
    ("dumppreimages", ""),
    ("sweeppolicy", "outpoint address [fee]"),
    (
        "partialcreate",
        "[[outpoint, clause], ...] [[address, amount], ...]",
    ),
    ("partialsign", "partial_hex"),
    ("partialrelease", "partial_hex input"),
    ("partialcombine", "[partial_hex, ...]"),
    ("partialdecode", "partial_hex"),
    ("partialfinalize", "partial_hex [broadcast]"),
];

fn dispatch(ctx: &Ctx, method: &str, p: &[Value]) -> Result<Value, RpcError> {
    let p = Params(p);
    let node = &ctx.node;
    let wallet = || ctx.wallet.lock().unwrap_or_else(|e| e.into_inner());
    match method {
        "help" => Ok(json!(
            METHODS
                .iter()
                .map(|(m, a)| format!("{m} {a}").trim().to_string())
                .collect::<Vec<_>>()
        )),
        "stop" => {
            ctx.stop.store(true, Ordering::SeqCst);
            Ok(json!("stopping"))
        }
        "getblockcount" => Ok(json!(node.tip().0)),
        // A diagnostic, not part of getinfo: it sorts and hashes the whole
        // UTXO set. The digest is taken with the tip it belongs to.
        "gettxoutsetinfo" => Ok(node.with_state(|s| {
            json!({
                "height": s.chain.height(),
                "tip": s.chain.tip().to_hex(),
                "utxos": s.chain.utxo_count(),
                "utxo_digest": s.chain.utxo_digest().to_hex(),
            })
        })),
        "getinfo" => {
            // Height, tip and targets from one hold of the chain, so they
            // belong together across a retarget.
            let (chain_id, network, snapshot, mempool, mempool_bytes, caches, targets, height, tip) =
                node.with_state(|s| {
                    let tip = s.chain.tip();
                    (
                        *s.chain.chain_id(),
                        s.chain.params().network,
                        s.chain.params().snapshot_root,
                        s.mempool.len(),
                        s.mempool.bytes(),
                        s.chain.cache_sizes(),
                        (s.chain.tip_header().target, s.chain.expected_target(&tip)),
                        s.chain.height(),
                        tip,
                    )
                });
            let (mining_paused, mining_blocks_left) = node.mining_status();
            let w = wallet();
            Ok(json!({
                "network": network,
                "chain_id": chain_id.to_hex(),
                "snapshot_root": snapshot.map(|r| r.to_hex()),
                "height": height,
                "tip": tip.to_hex(),
                "peers": node.peers().len(),
                "mempool": mempool,
                "mempool_bytes": mempool_bytes,
                "verification_caches": {
                    "signatures": caches.0,
                    "claims": caches.1,
                    "pow": caches.2,
                },
                "node_id": node.node_id().to_string(),
                // The tip's PoW target and the next block's (they differ
                // only across a retarget), as 32 hex digits.
                "target": format!("{:032x}", targets.0),
                "next_target": format!("{:032x}", targets.1),
                "mining_paused": mining_paused,
                "mining_blocks_left": mining_blocks_left,
                "wallet": w.loaded.as_ref().map(|(_, w)| json!({"locked": w.is_locked()})),
            }))
        }
        "sendrawtransaction" => {
            let tx = Transaction::from_bytes(&hex_bytes(p.str(0, "hex")?, "transaction")?)
                .map_err(|e| params_err(format!("transaction: {e:?}")))?;
            submit(node, tx)
        }
        "getrawmempool" => Ok(json!(node.with_state(|s| {
            let mut ids: Vec<String> = s
                .mempool
                .select(usize::MAX)
                .iter()
                .map(|t| t.txid().to_hex())
                .collect();
            ids.sort();
            ids
        }))),
        "generatetoaddress" => {
            if !node.with_state(|s| s.chain.params().network.ends_with("regtest")) {
                return Err(err(codes::MISC, "generatetoaddress is for regtest only"));
            }
            let n = p.u64(0, "count")?.min(1_000);
            let to = address(p.str(1, "address")?)?;
            let mut hashes = vec![];
            for _ in 0..n {
                // Cancelled by shutdown between blocks, and within one PoW
                // evaluation during a search.
                if ctx.shutdown.load(Ordering::SeqCst) {
                    return Err(err(codes::MISC, "shutting down"));
                }
                let h = node
                    .mine_block_until(to, &|| ctx.shutdown.load(Ordering::SeqCst))
                    .map_err(|e| match e {
                        crate::chain::ChainError::ShuttingDown => err(codes::MISC, "shutting down"),
                        e => err(codes::MISC, format!("mining failed: {e}")),
                    })?;
                hashes.push(h.to_hex());
            }
            Ok(json!(hashes))
        }
        "setmining" => {
            // Pause or resume the node's own miner (`--mine-to`), e.g. at a
            // rehearsal's convergence checkpoints; resumed for `blocks`, it
            // pauses itself after finding that many.
            let on = p
                .get(0)
                .and_then(Value::as_bool)
                .ok_or_else(|| params_err("enabled: true or false is required"))?;
            if !node.has_miner() {
                return Err(err(
                    codes::MISC,
                    "this node has no miner: start it with --mine-to",
                ));
            }
            // The acknowledgement is the state the change set, read under
            // its own lock: the miner may count a block right after.
            let (paused, left) = match (on, p.opt_u64(1, "blocks")?) {
                (true, Some(n)) => node.set_mining_blocks(n),
                (_, Some(_)) => return Err(params_err("blocks: only when enabling")),
                (_, None) => node.set_mining(on),
            };
            Ok(json!({"mining_paused": paused, "blocks_left": left}))
        }
        "createwallet" | "restorewallet" => {
            let (pass, s, sch, at_least) = if method == "createwallet" {
                (p.str(0, "passphrase")?, None, p.opt_str(1, "scheme")?, 0)
            } else {
                (
                    p.str(1, "passphrase")?,
                    Some(seed(p.str(0, "seed")?)?),
                    p.opt_str(2, "scheme")?,
                    keys_param(&p, 3)?,
                )
            };
            if pass.is_empty() {
                return Err(params_err("the passphrase must not be empty"));
            }
            let (allowed, default) = node.with_state(|s| {
                (
                    s.chain.params().allowed_schemes.clone(),
                    default_wallet_scheme(s.chain.params()),
                )
            });
            let sch = match sch {
                Some(x) => scheme(x)?,
                None => default,
            };
            if !allowed.contains(&sch) {
                return Err(params_err(format!(
                    "{} isn't allowed on this network",
                    sch.short_name()
                )));
            }
            let mut w = wallet();
            if w.loaded.is_some() {
                return Err(err(codes::WALLET, "a wallet exists"));
            }
            let state_path = w.dir.join(SIGNING_STATE_FILE);
            let mut created_state = false;
            let new = match s {
                // The seed doesn't say how many addresses were handed out:
                // derive until RESTORE_GAP in a row hold nothing (and
                // `rescanwallet` continues once more of the chain arrives).
                Some(seed) => {
                    let mut w = Wallet::from_seed(seed, sch);
                    discover(node, &mut w, at_least)?;
                    w
                }
                // Only a new seed can have signing state: its keys have
                // never signed. Existing state is never touched.
                None if sch.is_stateful() => {
                    let lock = PathBuf::from(format!("{}.lock", state_path.display()));
                    if state_path.exists() || lock.exists() {
                        return Err(err(
                            codes::WALLET,
                            format!(
                                "{} exists without a wallet: move it aside to create a new stateful wallet",
                                state_path.display()
                            ),
                        ));
                    }
                    created_state = true;
                    Wallet::generate_with_signing_state(sch, &state_path)
                        .map_err(|e| err(codes::WALLET, format!("signing state: {e}")))?
                }
                None => Wallet::generate(sch),
            };
            let out = json!({
                "fingerprint": to_hex(&new.fingerprint()),
                "address": new.primary_address().to_string(),
                "scheme": sch.short_name(),
                "one_time_signing": new.has_signing_state(),
                "seed": if method == "createwallet" { Some(to_hex(&new.seed()?)) } else { None },
                "keys": new.addresses().len(),
            });
            if let Err(e) = w.install(new, pass) {
                // The new seed is gone with the failed wallet, so the state
                // this call created belongs to no one: remove it, so a
                // retry can create its own.
                if created_state {
                    let lock = format!("{}.lock", state_path.display());
                    let _ = std::fs::remove_file(&state_path);
                    let _ = std::fs::remove_file(lock);
                }
                return Err(e);
            }
            Ok(out)
        }
        "rescanwallet" => {
            let keys = keys_param(&p, 0)?;
            let mut w = wallet();
            let n = discover(node, w.get_mut()?, keys)?;
            w.save()?;
            let wallet = w.get()?;
            Ok(json!({
                "keys": n,
                "balance": node.with_state(|s| wallet.balance(&s.chain)),
            }))
        }
        "claimstatus" => {
            // Each snapshot nullifier (hex): claimed on chain, pending in the
            // pool, or neither.
            let all = p.array(0, "nullifiers")?;
            let mut out = vec![];
            for v in all {
                let n = v
                    .as_str()
                    .and_then(Hash512::from_hex)
                    .ok_or_else(|| params_err("nullifiers: hex strings"))?;
                out.push(node.with_state(|s| {
                    json!({
                        "claimed": s.chain.is_nullified(&n),
                        "pending": s.mempool.holds_nullifier(&n),
                    })
                }));
            }
            Ok(json!(out))
        }
        "walletpassphrase" => {
            let pass = p.str(0, "passphrase")?;
            let secs = p.u64(1, "seconds")?.min(100_000_000);
            let mut w = wallet();
            let (file, wallet) = w
                .loaded
                .as_mut()
                .ok_or_else(|| err(codes::NO_WALLET, "no wallet"))?;
            // Always check the passphrase: a wrong one must not extend an
            // unlocked session either.
            if wallet.is_locked() {
                file.unlock(wallet, pass.as_bytes())?;
            } else {
                file.verify(&wallet.id(), pass.as_bytes())?;
            }
            w.relock_at = Some(Instant::now() + Duration::from_secs(secs));
            Ok(Value::Null)
        }
        "walletlock" => {
            wallet().lock();
            Ok(Value::Null)
        }
        "getwalletinfo" => {
            let w = wallet();
            let wallet = w.get()?;
            let (balance, pb, b) = node.with_state(|s| {
                (
                    wallet.balance(&s.chain),
                    wallet.policy_balance(&s.chain),
                    wallet.balances(&s.chain, &|op| s.mempool.spends(op)),
                )
            });
            Ok(json!({
                "locked": wallet.is_locked(),
                "unlocked_for_secs": w.relock_at.map(|t| t.saturating_duration_since(Instant::now()).as_secs()),
                "scheme": wallet.scheme().short_name(),
                "fingerprint": to_hex(&wallet.fingerprint()),
                "one_time_signing": wallet.has_signing_state(),
                "balance": balance,
                "balances": {
                    "confirmed": b.confirmed,
                    "spendable": b.spendable,
                    "immature": b.immature,
                    "reserved": b.reserved,
                },
                "policy_balance": {
                    "spendable": pb.spendable,
                    "locked": pb.locked,
                    "needs_others": pb.needs_others,
                },
                "addresses": wallet.addresses().len(),
                "descriptors": wallet.descriptors().len(),
            }))
        }
        "getnewaddress" => {
            let mut w = wallet();
            let a = w.get_mut()?.new_address()?;
            w.save()?;
            Ok(json!(a.to_string()))
        }
        "getbalance" => {
            let w = wallet();
            let wallet = w.get()?;
            Ok(json!(node.with_state(|s| wallet.balance(&s.chain))))
        }
        "listunspent" => {
            let w = wallet();
            let wallet = w.get()?;
            // Mature outputs, each marked if a pending transaction already
            // spends it (send won't select those).
            let coins = node.with_state(|s| {
                wallet
                    .spendable(&s.chain)
                    .into_iter()
                    .map(|(op, o)| (op, o, s.mempool.spends(&op)))
                    .collect::<Vec<_>>()
            });
            Ok(json!(
                coins
                    .iter()
                    .map(|(op, o, reserved)| json!({
                        "outpoint": outpoint_str(op),
                        "value": o.value,
                        "address": o.address.to_string(),
                        "reserved": reserved,
                    }))
                    .collect::<Vec<_>>()
            ))
        }
        "send" => {
            let to = address(p.str(0, "address")?)?;
            let amount = p.u64(1, "amount")?;
            let fee = p.opt_u64(2, "fee")?.unwrap_or(DEFAULT_FEE);
            // The wallet stays locked (as a mutex) through submission, so
            // concurrent sends select coins one after the other, each seeing
            // the pool's pending spends. The chain is held only to draft:
            // signing (slow with hash-based keys) runs without it, so blocks
            // and mining go on meanwhile, and admission revalidates.
            let w = wallet();
            let wallet = w.get()?;
            // The signing state is read before the chain lock: its read
            // waits for the state's file lock.
            let cursors = wallet.signing_cursors();
            let mut draft = node.with_state(|s| {
                wallet.draft_payment(
                    &s.chain,
                    &|op| s.mempool.spends(op),
                    to,
                    amount,
                    fee,
                    cursors.as_ref(),
                )
            })?;
            draft.set_hook(signing_hook(ctx));
            let tx = wallet.sign_payment(draft)?;
            submit(node, tx)
        }
        "dumpseed" => Ok(json!(to_hex(&wallet().get()?.seed()?))),
        "newpolicykey" => {
            let mut w = wallet();
            let (pk, origin) = w.get_mut()?.new_policy_key()?;
            w.save()?;
            Ok(json!(format!(
                "[{}/{}]{}:{}",
                to_hex(&origin.fingerprint),
                origin.index,
                pk.scheme.short_name(),
                to_hex(&pk.bytes)
            )))
        }
        "importdescriptor" => {
            let d = Descriptor::parse(p.str(0, "descriptor")?)
                .map_err(|e| params_err(format!("descriptor: {e:?}")))?;
            let mut w = wallet();
            let a = w.get_mut()?.import_descriptor(&d)?;
            w.save()?;
            Ok(json!(a.to_string()))
        }
        "listdescriptors" => {
            let w = wallet();
            let mut v: Vec<Value> = w
                .get()?
                .descriptors()
                .iter()
                .map(|d| json!({"descriptor": d.to_string(), "address": d.address().to_string()}))
                .collect();
            v.sort_by_key(|x| x["address"].as_str().unwrap_or("").to_string());
            Ok(json!(v))
        }
        "listpolicycoins" => {
            let w = wallet();
            let wallet = w.get()?;
            let (coins, (h, t)) =
                node.with_state(|s| (wallet.policy_coins(&s.chain), Wallet::next_block(&s.chain)));
            Ok(json!(
                coins
                    .iter()
                    .map(|c| json!({
                        "outpoint": outpoint_str(&c.outpoint),
                        "address": c.output.address.to_string(),
                        "value": c.output.value,
                        "height": c.height,
                        "clauses": c.clauses.iter().map(|s| json!({
                            "signatures_missing": s.signatures_missing,
                            "preimages_missing": s.preimages_missing,
                            "min_height": s.min_height,
                            "min_time": s.min_time,
                            "ready": s.ready(h, t),
                        })).collect::<Vec<_>>(),
                    }))
                    .collect::<Vec<_>>()
            ))
        }
        "addpreimage" => {
            let pre: [u8; 32] = hex_bytes(p.str(0, "preimage")?, "preimage")?
                .try_into()
                .map_err(|_| params_err("preimage: 32 bytes of hex expected"))?;
            let mut w = wallet();
            let h = w.get_mut()?.add_preimage(pre)?;
            w.save()?;
            Ok(json!(to_hex(&h)))
        }
        "dumppreimages" => Ok(json!(
            wallet()
                .get()?
                .preimages()?
                .iter()
                .map(|p| to_hex(p))
                .collect::<Vec<_>>()
        )),
        "sweeppolicy" => {
            let op = outpoint(p.str(0, "outpoint")?)?;
            let to = address(p.str(1, "address")?)?;
            let fee = p.opt_u64(2, "fee")?.unwrap_or(DEFAULT_FEE);
            let w = wallet();
            let wallet = w.get()?;
            if node.with_state(|s| s.mempool.spends(&op)) {
                return Err(err(
                    codes::WALLET,
                    "a pending transaction already spends it",
                ));
            }
            let cursors = wallet.signing_cursors();
            let mut draft =
                node.with_state(|s| wallet.draft_sweep(&s.chain, op, to, fee, cursors.as_ref()))?;
            draft.set_hook(signing_hook(ctx));
            let tx = wallet.finish_sweep(draft)?;
            submit(node, tx)
        }
        "partialcreate" => {
            let mut inputs = vec![];
            for i in p.array(0, "inputs")? {
                let pair = i.as_array().filter(|a| a.len() == 2);
                let (op, clause) = pair
                    .and_then(|a| Some((a[0].as_str()?, a[1].as_u64()?)))
                    .ok_or_else(|| params_err("inputs: [outpoint, clause] pairs"))?;
                inputs.push((outpoint(op)?, clause as usize));
            }
            let mut outputs = vec![];
            for o in p.array(1, "outputs")? {
                let pair = o.as_array().filter(|a| a.len() == 2);
                let (a, v) = pair
                    .and_then(|x| Some((x[0].as_str()?, x[1].as_u64()?)))
                    .ok_or_else(|| params_err("outputs: [address, amount] pairs"))?;
                outputs.push(TxOut {
                    value: v,
                    address: address(a)?,
                });
            }
            let w = wallet();
            let wallet = w.get()?;
            let ptx = node.with_state(|s| wallet.start_policy_spend(&s.chain, &inputs, outputs))?;
            Ok(json!(to_hex(&ptx.to_bytes())))
        }
        "partialsign" => {
            let ptx = partial(p.str(0, "partial")?)?;
            let w = wallet();
            let wallet = w.get()?;
            let cursors = wallet.signing_cursors();
            let mut draft =
                node.with_state(|s| wallet.prepare_partial(&s.chain, ptx, cursors.as_ref()))?;
            draft.set_hook(signing_hook(ctx));
            let (ptx, added) = wallet.sign_partial_draft(draft)?;
            Ok(
                json!({"hex": to_hex(&ptx.to_bytes()), "added": added, "complete": ptx.is_complete()}),
            )
        }
        "partialrelease" => {
            let mut ptx = partial(p.str(0, "partial")?)?;
            let input = p.u64(1, "input")? as usize;
            let w = wallet();
            let wallet = w.get()?;
            let added = node.with_state(|s| wallet.release_preimages(&s.chain, &mut ptx, input))?;
            Ok(
                json!({"hex": to_hex(&ptx.to_bytes()), "added": added, "complete": ptx.is_complete()}),
            )
        }
        "partialcombine" => {
            let all = p.array(0, "partials")?;
            let mut it = all.iter().map(|v| {
                v.as_str()
                    .ok_or_else(|| params_err("partials: hex strings"))
                    .and_then(partial)
            });
            let mut ptx = it
                .next()
                .ok_or_else(|| params_err("partials: at least one"))??;
            for other in it {
                ptx.combine(&other?)
                    .map_err(|e| params_err(format!("combine: {e:?}")))?;
            }
            Ok(json!(to_hex(&ptx.to_bytes())))
        }
        "partialdecode" => {
            let ptx = partial(p.str(0, "partial")?)?;
            let total_in: Amount = ptx.inputs().iter().map(|i| i.spent.value).sum();
            let total_out = ptx.tx().total_output().unwrap_or(0);
            Ok(json!({
                "txid": ptx.tx().txid().to_hex(),
                "chain_id": ptx.chain_id().to_hex(),
                "inputs": ptx.inputs().iter().enumerate().map(|(i, input)| json!({
                    "outpoint": outpoint_str(&ptx.tx().inputs[i].prev),
                    "address": input.spent.address.to_string(),
                    "value": input.spent.value,
                    "signatures": input.signatures.len(),
                    "signatures_missing": ptx.signatures_missing(i),
                    "preimages_missing": ptx.preimages_missing(i),
                })).collect::<Vec<_>>(),
                "outputs": ptx.tx().outputs.iter().map(|o| json!({
                    "address": o.address.to_string(),
                    "value": o.value,
                })).collect::<Vec<_>>(),
                "fee": total_in - total_out,
                "complete": ptx.is_complete(),
            }))
        }
        "partialfinalize" => {
            let ptx = partial(p.str(0, "partial")?)?;
            let broadcast = p.bool_or(1, "broadcast", true)?;
            let tx = ptx
                .finalize()
                .map_err(|e| err(codes::WALLET, format!("finalize: {e:?}")))?;
            // The exact size, against the template budget, before it is
            // returned or broadcast.
            let (bytes, limit) = node.with_state(|s| {
                (
                    tx.serialized_size(),
                    crate::miner::template_budget(s.chain.params()),
                )
            });
            if bytes > limit {
                return Err(err(
                    codes::REJECTED,
                    format!("{bytes} bytes, more than a block template's {limit}"),
                ));
            }
            let hex = to_hex(&tx.to_bytes());
            let txid = if broadcast {
                submit(node, tx)?
            } else {
                json!(tx.txid().to_hex())
            };
            Ok(json!({"txid": txid, "hex": hex}))
        }
        _ => Err(err(
            codes::METHOD_NOT_FOUND,
            format!("unknown method `{method}` (try `help`)"),
        )),
    }
}

/// The optional `keys` parameter at `i`: how many keys to derive at least.
fn keys_param(p: &Params, i: usize) -> Result<u32, RpcError> {
    match p.opt_u64(i, "keys")? {
        None => Ok(0),
        Some(k) if k <= MAX_DISCOVER_KEYS => Ok(k as u32),
        Some(_) => Err(params_err(format!("keys: at most {MAX_DISCOVER_KEYS}"))),
    }
}

/// Run discovery for `wallet` against one snapshot of the chain's funded
/// addresses: the node's lock is held only to take the snapshot, not while
/// keys derive.
fn discover(node: &Node, wallet: &mut Wallet, keys: u32) -> Result<u32, RpcError> {
    let funded = node.with_state(|s| s.chain.funded_addresses());
    Ok(wallet.discover(&|a| funded.contains(a), RESTORE_GAP, keys)?)
}

/// The tests' signing hook, if one is set.
fn signing_hook(ctx: &Ctx) -> Option<SigningHook> {
    ctx.signing_hook.lock().unwrap().clone()
}

fn submit(node: &Node, tx: Transaction) -> Result<Value, RpcError> {
    node.submit_tx(tx)
        .map(|id| json!(id.to_hex()))
        .map_err(|e| err(codes::REJECTED, format!("rejected: {e:?}")))
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// Read the cookie a node wrote to `data_dir`.
pub fn read_cookie(data_dir: &Path) -> io::Result<String> {
    Ok(std::fs::read_to_string(data_dir.join(COOKIE_FILE))?
        .trim()
        .to_string())
}

/// Read where a node's RPC listens, as it recorded in `data_dir`.
pub fn read_rpc_addr(data_dir: &Path) -> io::Result<SocketAddr> {
    std::fs::read_to_string(data_dir.join(RPC_ADDR_FILE))?
        .trim()
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e}")))
}

/// Call `method` with `params` on the node at `addr`, authenticating with
/// `cookie` (`user:password`).
pub fn call(
    addr: SocketAddr,
    cookie: &str,
    method: &str,
    params: Value,
) -> Result<Value, RpcError> {
    // The cookie and the request (passphrases, seeds) travel in the clear:
    // never off this machine.
    if !addr.ip().is_loopback() {
        return Err(err(
            codes::TRANSPORT,
            format!("refusing to send RPC credentials to {addr}: loopback addresses only"),
        ));
    }
    let transport = |e: io::Error| err(codes::TRANSPORT, format!("RPC connection failed: {e}"));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(transport)?;
    s.set_read_timeout(Some(Duration::from_secs(600)))
        .map_err(transport)?;
    let body = json!({"method": method, "params": params, "id": 1}).to_string();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        base64(cookie.as_bytes()),
        body.len()
    )
    .map_err(transport)?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).map_err(transport)?;
    let text = String::from_utf8_lossy(&resp);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| err(codes::TRANSPORT, "malformed HTTP response"))?;
    let status = head.split(' ').nth(1).unwrap_or("");
    if status != "200" {
        return Err(err(codes::TRANSPORT, format!("HTTP {status}")));
    }
    let v: Value =
        serde_json::from_str(body).map_err(|_| err(codes::TRANSPORT, "bad JSON reply"))?;
    match v.get("error") {
        Some(e) if !e.is_null() => Err(err(
            e.get("code").and_then(Value::as_i64).unwrap_or(codes::MISC),
            e.get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        )),
        _ => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}
