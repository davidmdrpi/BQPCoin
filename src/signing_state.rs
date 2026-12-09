//! Durable one-time signing state for stateful keys (NIST SP 800-208
//! §9.1): which LMS leaves a wallet has released signatures from.
//!
//! The chain can't reconstruct this. It records the leaves of *confirmed*
//! spends, but a signature the wallet released and then abandoned, or one
//! a reorg took off the chain, was still released, and signing anything
//! else with that leaf would hand out two signatures from one one-time
//! key. So the state lives with the wallet and never rolls back:
//!
//! * a leaf is **reserved and persisted before** the signature using it
//!   exists: written to a temporary file, flushed, renamed over the state
//!   and the directory flushed, so a crash can lose a reserved leaf (which
//!   is merely wasted) but never hand one out twice;
//! * every reservation runs under an **exclusive lock** on a lock file
//!   beside the state and rereads the state inside it, so wallet
//!   instances (threads or processes) sharing one state never get the
//!   same leaf;
//! * creating state **refuses an existing file**, and opening fails on a
//!   missing or corrupt one: lost history must never look like a fresh
//!   start.
//!
//! A wallet with no state, or whose state fails, signs with the stateless
//! fallback instead (`wallet::Wallet::attach_signing_state`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::hash::{Hash512, tagged_hash};

const MAGIC: &[u8; 8] = b"BQPLEAF1";

/// Durable per-key leaf reservations, shared through a file.
pub struct SigningState {
    path: PathBuf,
    lock_path: PathBuf,
    /// Serialises this instance's own threads; the file lock serialises
    /// instances.
    local: Mutex<()>,
}

fn corrupt(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("signing state: {why}"))
}

impl SigningState {
    fn at(path: &Path) -> Self {
        let mut lock = path.as_os_str().to_owned();
        lock.push(".lock");
        SigningState {
            path: path.to_path_buf(),
            lock_path: lock.into(),
            local: Mutex::new(()),
        }
    }

    /// Create empty state for a wallet whose stateful keys have never
    /// signed. Refuses to replace an existing state file.
    pub fn create(path: &Path) -> io::Result<Self> {
        let s = Self::at(path);
        {
            let _guard = s.lock()?;
            if path.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "signing state exists: open it, never recreate it",
                ));
            }
            s.write(&BTreeMap::new())?;
        }
        Ok(s)
    }

    /// Open existing state. Fails if it is missing or corrupt: a wallet
    /// must then sign statelessly, not start counting again.
    pub fn open(path: &Path) -> io::Result<Self> {
        let s = Self::at(path);
        {
            let _guard = s.lock()?;
            s.read()?;
        }
        Ok(s)
    }

    fn lock(&self) -> io::Result<(std::sync::MutexGuard<'_, ()>, File)> {
        let local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        let f = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock_path)?;
        f.lock()?;
        Ok((local, f))
    }

    fn read(&self) -> io::Result<BTreeMap<Hash512, u32>> {
        let mut bytes = Vec::new();
        File::open(&self.path)?.read_to_end(&mut bytes)?;
        if bytes.len() < MAGIC.len() + 4 + 64 || &bytes[..8] != MAGIC {
            return Err(corrupt("bad header"));
        }
        let (body, check) = bytes.split_at(bytes.len() - 64);
        if tagged_hash("BQPCOIN/signing-state/v1", &[body]).as_bytes() != check {
            return Err(corrupt("checksum mismatch"));
        }
        let count = u32::from_le_bytes(body[8..12].try_into().unwrap()) as usize;
        let entries = &body[12..];
        if entries.len() != count * 68 {
            return Err(corrupt("bad length"));
        }
        Ok(entries
            .chunks(68)
            .map(|e| {
                (
                    Hash512(e[..64].try_into().unwrap()),
                    u32::from_le_bytes(e[64..].try_into().unwrap()),
                )
            })
            .collect())
    }

    fn write(&self, state: &BTreeMap<Hash512, u32>) -> io::Result<()> {
        let mut body = MAGIC.to_vec();
        body.extend_from_slice(&(state.len() as u32).to_le_bytes());
        for (k, next) in state {
            body.extend_from_slice(k.as_bytes());
            body.extend_from_slice(&next.to_le_bytes());
        }
        let check = tagged_hash("BQPCOIN/signing-state/v1", &[&body]);
        body.extend_from_slice(check.as_bytes());
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
    }

    /// The lowest leaf of `key` not yet reserved.
    pub fn next_leaf(&self, key: &Hash512) -> io::Result<u32> {
        let _guard = self.lock()?;
        Ok(self.read()?.get(key).copied().unwrap_or(0))
    }

    /// Reserve the lowest unreserved leaf of `key` (of `leaves`), durably:
    /// when this returns, the reservation is on disk, and no instance
    /// sharing this state will ever be given that leaf again. `None` once
    /// all are reserved. On an error nothing was reserved, and the caller
    /// must not sign with a leaf.
    pub fn reserve(&self, key: &Hash512, leaves: u32) -> io::Result<Option<u32>> {
        let _guard = self.lock()?;
        let mut state = self.read()?;
        let next = state.get(key).copied().unwrap_or(0);
        if next >= leaves {
            return Ok(None);
        }
        state.insert(*key, next + 1);
        self.write(&state)?;
        Ok(Some(next))
    }
}
