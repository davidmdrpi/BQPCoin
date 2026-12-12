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
//!   which ext4, XFS and Btrfs change whenever they reuse an inode, does.
//!   (tmpfs, NFS, FUSE and vfat don't report one, so there state can't be
//!   created or opened, and stateful keys sign with their fallback.) Every reservation writes a *new* state file, records its
//!   identity in the lock file, and only then renames it into place. A
//!   copy of either file restored from a backup therefore no longer
//!   matches: copied to a new place, the identities differ, even on a
//!   reused inode; copied over the
//!   live files, the live inode stays but the lock's record of it, or the
//!   count, is older. Either way the state is refused, and the wallet
//!   signs with its stateless fallback. The one tolerated mismatch is a
//!   crash between the two writes, and it is recognised by identity, never
//!   by count alone: the lock names the pending file and the one before
//!   it, so a state one reservation behind is accepted only if it is that
//!   previous file. The lock also records the pending reservation itself
//!   (the key and leaf), and recovery **completes** it rather than undoing
//!   it: the leaf stays consumed. The same files arise when a hard-link
//!   backup (`cp -al`, rsnapshot) of the previous file is put back after a
//!   reservation that *did* return and may have signed, and the two can't
//!   be told apart.
//!
//! What this can't detect is a rollback of the whole file system with its
//! inodes (restoring a VM snapshot, a disk image, or a Btrfs or ZFS
//! snapshot), which restores the same identities: stateful keys must
//! not be run from snapshots or clones (SP 800-208 §9.1). After any
//! recovery, a wallet signs with its fallback; one-time signing resumes
//! only on fresh trees, in a new wallet.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::hash::{Hash512, tagged_hash};

/// The one-time leaves planned for a payment, per hybrid key id, in the
/// order its inputs will use them.
pub type LeafPlan = BTreeMap<Hash512, Vec<u32>>;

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
    /// The identity of the state file with `count` reservations, written
    /// before it is renamed into place.
    file: FileId,
    /// The identity of the state file it replaces, which is still in place
    /// if the rename didn't happen; [`NO_FILE`] if there's none.
    prev: FileId,
    /// The reservation that took `prev` to `file`: the key and its leaf.
    /// Recovery applies it, so the leaf stays consumed.
    pending: (Hash512, u32),
}

const NO_PENDING: (Hash512, u32) = (Hash512([0; 64]), 0);

const NO_FILE: FileId = (0, 0, 0);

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

/// The identity of an open file. Fails (so stateful keys sign with their
/// fallback) where the file system can't give an inode generation: tmpfs,
/// NFS, FUSE and vfat don't implement the ioctl.
#[cfg(target_os = "linux")]
fn file_id(f: &File) -> io::Result<FileId> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let meta = f.metadata()?;
    // FS_IOC_GETVERSION is declared with a `long` argument, but ext4, XFS
    // and Btrfs write an `int` (the 32-bit generation) at the start of the
    // buffer. Give it a zeroed `long`-sized, `long`-aligned buffer and read
    // the `int` from its first bytes, in native byte order, so the value is
    // right on big-endian machines too.
    let mut buf: libc::c_long = 0;
    // SAFETY: `f` stays open for the call, and the pointer is to a live,
    // writable `long`, at least as large as the `int` the kernel writes.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), libc::FS_IOC_GETVERSION, &mut buf) };
    if r != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "signing state needs inode generations: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    let bytes = buf.to_ne_bytes();
    let generation = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
    Ok((meta.dev(), meta.ino(), generation))
}

#[cfg(not(target_os = "linux"))]
fn file_id(_: &File) -> io::Result<FileId> {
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
        v.extend_from_slice(&self.prev.0.to_le_bytes());
        v.extend_from_slice(&self.prev.1.to_le_bytes());
        v.extend_from_slice(&self.prev.2.to_le_bytes());
        v.extend_from_slice(self.pending.0.as_bytes());
        v.extend_from_slice(&self.pending.1.to_le_bytes());
        sealed(v)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let b = unseal(bytes, LOCK_MAGIC)?;
        if b.len() != 32 + 8 + 2 * 20 + 64 + 4 {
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
            prev: (
                u64::from_le_bytes(b[60..68].try_into().unwrap()),
                u64::from_le_bytes(b[68..76].try_into().unwrap()),
                u32::from_le_bytes(b[76..80].try_into().unwrap()),
            ),
            pending: (
                Hash512(b[80..144].try_into().unwrap()),
                u32::from_le_bytes(b[144..148].try_into().unwrap()),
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
            // From here every file this creates is its own (the lock was
            // created exclusively, and the state didn't exist): on any
            // failure they are removed, so a retry can start afresh.
            let result = (|| {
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
                let (tmp, id) = s.write_pending(&state)?;
                held.write(&Lock {
                    token,
                    count: 0,
                    file: id,
                    prev: NO_FILE,
                    pending: NO_PENDING,
                })?;
                s.install(&tmp)
            })();
            if let Err(e) = result {
                let mut tmp = s.path.as_os_str().to_owned();
                tmp.push(".tmp");
                // `remove_file` never removes a directory, so a path that
                // was never ours is left alone.
                let _ = std::fs::remove_file(PathBuf::from(tmp));
                let _ = std::fs::remove_file(&s.path);
                let _ = std::fs::remove_file(&s.lock_path);
                return Err(e);
            }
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

    /// The state, if it is the live copy the lock file describes: the file
    /// the lock names, with the count it names. The one other state
    /// accepted is the file the lock names as previous, one reservation
    /// behind: a crash between recording a reservation and renaming its
    /// file into place, or a hard-link backup of that file put back. In
    /// the second case the reservation returned and its leaf may have
    /// signed, so either way the pending reservation the lock records is
    /// completed, never undone: its leaf stays consumed.
    fn current(&self, held: &mut Held<'_>) -> io::Result<State> {
        let lock = held.read()?;
        let mut f = File::open(&self.path)?;
        let id = file_id(&f)?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        let state = State::decode(&bytes)?;
        if state.token != lock.token {
            return Err(invalid("the state and lock file don't belong together"));
        }
        if state.count == lock.count && id == lock.file {
            return Ok(state);
        }
        if lock.prev != NO_FILE && id == lock.prev && state.count + 1 == lock.count {
            let (key, leaf) = lock.pending;
            let mut state = state;
            let next = state.next.entry(key).or_insert(0);
            *next = (*next).max(leaf.saturating_add(1));
            state.count += 1;
            let (tmp, new) = self.write_pending(&state)?;
            held.write(&Lock {
                token: lock.token,
                count: state.count,
                file: new,
                prev: id,
                pending: lock.pending,
            })?;
            self.install(&tmp)?;
            return Ok(state);
        }
        Err(invalid(
            "not the live copy (restored, moved or rolled back): sign with the fallback",
        ))
    }

    /// Write `state` to a new file beside the state, durably; its path and
    /// identity. A leftover from a crash is removed first, so the file is
    /// always a fresh inode.
    fn write_pending(&self, state: &State) -> io::Result<(PathBuf, FileId)> {
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        match std::fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(&state.encode())?;
        f.sync_all()?;
        let id = file_id(&f)?;
        Ok((tmp, id))
    }

    /// Rename the pending file into place, durably.
    fn install(&self, tmp: &Path) -> io::Result<()> {
        std::fs::rename(tmp, &self.path)?;
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
    }

    /// Every key's lowest leaf not yet reserved (a key never reserved is
    /// absent: its next leaf is 0), from one read of the state.
    pub fn next_leaves(&self) -> io::Result<BTreeMap<Hash512, u32>> {
        let mut held = self.hold()?;
        Ok(self.current(&mut held)?.next)
    }

    /// The lowest leaf of `key` not yet reserved.
    pub fn next_leaf(&self, key: &Hash512) -> io::Result<u32> {
        let mut held = self.hold()?;
        Ok(self.current(&mut held)?.next.get(key).copied().unwrap_or(0))
    }

    /// Plan and reserve leaves for a whole payment under **one** hold of
    /// the lock, so no other signer can take them between the plan and the
    /// reservation. `wants` lists, per key, its tree size and how many
    /// leaves it could use; each key is given as many as it has left, up to
    /// that (possibly fewer, possibly none), and leaves `used` says the
    /// chain already records are skipped (and consumed). `fits` sees the
    /// complete plan before anything is written: if it refuses (the payment
    /// would be too large with the inputs left over signing at their
    /// fallback), nothing is reserved and `None` returned.
    /// Otherwise each key's leaves are reserved by one durable write per
    /// key, recording its highest leaf as the pending reservation, so
    /// recovery after a crash (or a backup put back) keeps every leaf of
    /// that key consumed, as for [`Self::reserve`].
    pub fn reserve_plan(
        &self,
        wants: &[(Hash512, u32, usize)],
        used: &dyn Fn(&Hash512, u32) -> bool,
        fits: &mut dyn FnMut(&LeafPlan) -> bool,
    ) -> io::Result<Option<LeafPlan>> {
        let mut held = self.hold()?;
        let mut state = self.current(&mut held)?;
        let mut plan = LeafPlan::new();
        for &(key, leaves, n) in wants {
            let mut leaf = state.next.get(&key).copied().unwrap_or(0);
            let mut got = Vec::with_capacity(n);
            while got.len() < n && leaf < leaves {
                if !used(&key, leaf) {
                    got.push(leaf);
                }
                leaf += 1;
            }
            plan.insert(key, got);
        }
        if !fits(&plan) {
            return Ok(None);
        }
        for (key, got) in &plan {
            let Some(&last) = got.last() else { continue };
            let prev = held.read()?.file;
            state.next.insert(*key, last + 1);
            state.count += 1;
            let (tmp, id) = self.write_pending(&state)?;
            held.write(&Lock {
                token: state.token,
                count: state.count,
                file: id,
                prev,
                pending: (*key, last),
            })?;
            self.install(&tmp)?;
        }
        Ok(Some(plan))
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
        let prev = held.read()?.file;
        state.next.insert(*key, next + 1);
        state.count += 1;
        // The new file, then the lock naming it (and the file it replaces),
        // then the rename: the lock always describes what may be in place.
        let (tmp, id) = self.write_pending(&state)?;
        held.write(&Lock {
            token: state.token,
            count: state.count,
            file: id,
            prev,
            pending: (*key, next),
        })?;
        self.install(&tmp)?;
        Ok(Some(next))
    }
}
