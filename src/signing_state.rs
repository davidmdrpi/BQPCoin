//! Durable one-time signing state for stateful keys (NIST SP 800-208
//! §9.1): which LMS leaves a wallet has released signatures from.
//!
//! The chain can't reconstruct this. It records the leaves of *confirmed*
//! spends, but a signature the wallet released and then abandoned, or one
//! a reorg took off the chain, was still released, and signing anything
//! else with that leaf would hand out two signatures from one one-time
//! key. So the state lives with the wallet, and a wallet signs with a leaf
//! only when it can establish that its state is the **current, live**
//! record of its own history:
//!
//! * **Bound to one wallet.** The state records its wallet's ID, and is
//!   created only together with a new wallet (from a fresh random seed):
//!   it has seen every leaf that wallet's keys ever used, so a key it
//!   doesn't list has never signed. A wallet refuses another's state.
//! * **Reserved before signing.** A leaf is reserved and persisted before
//!   the signature using it exists (a temporary file, flushed, renamed
//!   over the state, the directory flushed): a crash can waste a reserved
//!   leaf, never hand it out twice.
//! * **One writer at a time.** Every reservation runs under an exclusive
//!   lock on the lock file beside the state and rereads both, so wallet
//!   instances (threads or processes) sharing one state never get the
//!   same leaf.
//! * **Bound to its live copy.** The lock file records a random token, the
//!   number of reservations, and the identity of the current state file:
//!   its device, inode and the inode's **generation number**. File systems
//!   reuse a freed inode number at once, often for the very next file, so
//!   the number alone doesn't identify a file over time; the generation,
//!   which ext4, XFS, Btrfs and tmpfs change whenever they reuse an inode,
//!   does. Every reservation writes a *new* state file (renamed into place,
//!   so a new identity), then updates the lock file. A copy of either file
//!   restored from a backup therefore no longer matches: copied to a new
//!   place, the identities differ, even on a reused inode; copied over the
//!   live files, the live inode stays but the lock's record of it, or the
//!   count, is older. Either way the state is refused, and the wallet
//!   signs with its stateless fallback. (The one tolerated mismatch is a
//!   crash between the two writes: the state exactly one reservation
//!   ahead, which is repaired.)
//!
//! What this can't detect is a rollback of the whole file system with its
//! inodes (restoring a VM snapshot or a disk image): stateful keys must
//! not be run from snapshots or clones (SP 800-208 §9.1). After any
//! recovery, a wallet signs with its fallback; one-time signing resumes
//! only on fresh trees, in a new wallet.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::hash::{Hash512, tagged_hash};

const STATE_MAGIC: &[u8; 8] = b"BQPLEAF2";
/// Version 3 adds the inode generation; older lock files are refused (the
/// wallet signs with its fallback).
const LOCK_MAGIC: &[u8; 8] = b"BQPLOCK3";

/// A file's identity over time: device, inode and inode generation.
type FileId = (u64, u64, u32);

/// Durable per-key leaf reservations of one wallet, shared through a file.
pub struct SigningState {
    path: PathBuf,
    lock_path: PathBuf,
    /// Serialises this instance's own threads; the file lock serialises
    /// instances.
    local: Mutex<()>,
}

/// The state file's contents.
struct State {
    wallet: Hash512,
    token: [u8; 32],
    count: u64,
    next: BTreeMap<Hash512, u32>,
}

/// The lock file's contents: what the live state must match.
struct Lock {
    token: [u8; 32],
    count: u64,
    /// The current state file's identity.
    file: FileId,
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("signing state: {why}"))
}

/// A body followed by its tagged checksum.
fn sealed(body: Vec<u8>) -> Vec<u8> {
    let check = tagged_hash("BQPCOIN/signing-state/v2", &[&body]);
    [body, check.as_bytes().to_vec()].concat()
}

fn unseal(bytes: &[u8], magic: &[u8; 8]) -> io::Result<Vec<u8>> {
    if bytes.len() < 8 + 64 || &bytes[..8] != magic {
        return Err(invalid("bad header"));
    }
    let (body, check) = bytes.split_at(bytes.len() - 64);
    if tagged_hash("BQPCOIN/signing-state/v2", &[body]).as_bytes() != check {
        return Err(invalid("checksum mismatch"));
    }
    Ok(body[8..].to_vec())
}

/// The identity of the file at `path`. Fails (so stateful keys sign with
/// their fallback) where the file system can't give an inode generation.
#[cfg(target_os = "linux")]
fn file_id(path: &Path) -> io::Result<FileId> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let f = File::open(path)?;
    let meta = f.metadata()?;
    let mut generation: libc::c_long = 0;
    // SAFETY: `f` is an open file for the whole call, and FS_IOC_GETVERSION
    // writes one `long` through the pointer, which points at one.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETVERSION, &mut generation) };
    if r != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "signing state needs inode generations: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    Ok((meta.dev(), meta.ino(), generation as u32))
}

#[cfg(not(target_os = "linux"))]
fn file_id(_: &Path) -> io::Result<FileId> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "signing state needs inode generations (Linux)",
    ))
}

impl State {
    fn encode(&self) -> Vec<u8> {
        let mut v = STATE_MAGIC.to_vec();
        v.extend_from_slice(self.wallet.as_bytes());
        v.extend_from_slice(&self.token);
        v.extend_from_slice(&self.count.to_le_bytes());
        v.extend_from_slice(&(self.next.len() as u32).to_le_bytes());
        for (k, n) in &self.next {
            v.extend_from_slice(k.as_bytes());
            v.extend_from_slice(&n.to_le_bytes());
        }
        sealed(v)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let b = unseal(bytes, STATE_MAGIC)?;
        if b.len() < 64 + 32 + 8 + 4 {
            return Err(invalid("short state"));
        }
        let count_keys = u32::from_le_bytes(b[104..108].try_into().unwrap()) as usize;
        let entries = &b[108..];
        if entries.len() != count_keys * 68 {
            return Err(invalid("bad length"));
        }
        Ok(State {
            wallet: Hash512(b[..64].try_into().unwrap()),
            token: b[64..96].try_into().unwrap(),
            count: u64::from_le_bytes(b[96..104].try_into().unwrap()),
            next: entries
                .chunks(68)
                .map(|e| {
                    (
                        Hash512(e[..64].try_into().unwrap()),
                        u32::from_le_bytes(e[64..].try_into().unwrap()),
                    )
                })
                .collect(),
        })
    }
}

impl Lock {
    fn encode(&self) -> Vec<u8> {
        let mut v = LOCK_MAGIC.to_vec();
        v.extend_from_slice(&self.token);
        v.extend_from_slice(&self.count.to_le_bytes());
        v.extend_from_slice(&self.file.0.to_le_bytes());
        v.extend_from_slice(&self.file.1.to_le_bytes());
        v.extend_from_slice(&self.file.2.to_le_bytes());
        sealed(v)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let b = unseal(bytes, LOCK_MAGIC)?;
        if b.len() != 32 + 8 + 16 + 4 {
            return Err(invalid("bad lock file"));
        }
        Ok(Lock {
            token: b[..32].try_into().unwrap(),
            count: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            file: (
                u64::from_le_bytes(b[40..48].try_into().unwrap()),
                u64::from_le_bytes(b[48..56].try_into().unwrap()),
                u32::from_le_bytes(b[56..60].try_into().unwrap()),
            ),
        })
    }
}

/// The lock file, held exclusively.
struct Held<'a> {
    _local: std::sync::MutexGuard<'a, ()>,
    file: File,
}

impl Held<'_> {
    fn read(&mut self) -> io::Result<Lock> {
        let mut bytes = Vec::new();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.read_to_end(&mut bytes)?;
        Lock::decode(&bytes)
    }

    fn write(&mut self, lock: &Lock) -> io::Result<()> {
        let bytes = lock.encode();
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&bytes)?;
        self.file.set_len(bytes.len() as u64)?;
        self.file.sync_all()
    }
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

    /// Create the state of a **new** wallet, whose keys have never signed
    /// (`wallet::Wallet::generate_with_signing_state`). Refuses if a state
    /// or lock file already exists.
    pub(crate) fn create(path: &Path, wallet: Hash512) -> io::Result<Self> {
        let s = Self::at(path);
        {
            let local = s.local.lock().unwrap_or_else(|e| e.into_inner());
            if path.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "signing state exists: open it, never recreate it",
                ));
            }
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&s.lock_path)?;
            file.lock()?;
            let mut held = Held {
                _local: local,
                file,
            };
            let mut token = [0u8; 32];
            getrandom::fill(&mut token).map_err(|e| io::Error::other(e.to_string()))?;
            let state = State {
                wallet,
                token,
                count: 0,
                next: BTreeMap::new(),
            };
            let id = s.write_state(&state)?;
            held.write(&Lock {
                token,
                count: 0,
                file: id,
            })?;
        }
        Ok(s)
    }

    /// Open a wallet's existing state. Fails if either file is missing,
    /// corrupt, or not the live copy (see the module docs): the wallet
    /// must then sign with its fallback, never start counting again.
    pub fn open(path: &Path) -> io::Result<Self> {
        let s = Self::at(path);
        {
            let mut held = s.hold()?;
            s.current(&mut held)?;
        }
        Ok(s)
    }

    /// The ID of the wallet this state belongs to.
    pub fn wallet_id(&self) -> io::Result<Hash512> {
        let mut held = self.hold()?;
        Ok(self.current(&mut held)?.wallet)
    }

    fn hold(&self) -> io::Result<Held<'_>> {
        let local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        // Never create the lock file here: a missing one means the state
        // was moved or restored.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.lock_path)?;
        file.lock()?;
        Ok(Held {
            _local: local,
            file,
        })
    }

    /// The state, if it is the live copy the lock file describes. A state
    /// exactly one reservation ahead (a crash between writing it and the
    /// lock file) is accepted, and the lock file repaired.
    fn current(&self, held: &mut Held<'_>) -> io::Result<State> {
        let lock = held.read()?;
        let mut bytes = Vec::new();
        File::open(&self.path)?.read_to_end(&mut bytes)?;
        let state = State::decode(&bytes)?;
        let id = file_id(&self.path)?;
        if state.token != lock.token {
            return Err(invalid("the state and lock file don't belong together"));
        }
        if state.count == lock.count && id == lock.file {
            return Ok(state);
        }
        if state.count == lock.count + 1 {
            held.write(&Lock {
                token: lock.token,
                count: state.count,
                file: id,
            })?;
            return Ok(state);
        }
        Err(invalid(
            "not the live copy (restored, moved or rolled back): sign with the fallback",
        ))
    }

    /// Write `state` to a new file renamed over the old one; its identity.
    fn write_state(&self, state: &State) -> io::Result<FileId> {
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&state.encode())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
        file_id(&self.path)
    }

    /// The lowest leaf of `key` not yet reserved.
    pub fn next_leaf(&self, key: &Hash512) -> io::Result<u32> {
        let mut held = self.hold()?;
        Ok(self.current(&mut held)?.next.get(key).copied().unwrap_or(0))
    }

    /// Reserve the lowest unreserved leaf of `key` (of `leaves`), durably:
    /// when this returns, the reservation is on disk, and no instance
    /// sharing this state will ever be given that leaf again. `None` once
    /// all are reserved. On an error nothing usable was reserved, and the
    /// caller must not sign with a leaf.
    pub fn reserve(&self, key: &Hash512, leaves: u32) -> io::Result<Option<u32>> {
        let mut held = self.hold()?;
        let mut state = self.current(&mut held)?;
        let next = state.next.get(key).copied().unwrap_or(0);
        if next >= leaves {
            return Ok(None);
        }
        state.next.insert(*key, next + 1);
        state.count += 1;
        let id = self.write_state(&state)?;
        held.write(&Lock {
            token: state.token,
            count: state.count,
            file: id,
        })?;
        Ok(Some(next))
    }
}
