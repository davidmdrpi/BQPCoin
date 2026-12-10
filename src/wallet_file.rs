//! The wallet file: a wallet's public data in the clear, and its secrets
//! (the seed and the hashlock preimages) encrypted under a passphrase.
//!
//! * **Public section:** the scheme, wallet ID and fingerprint, the derived
//!   public keys, the tracked descriptors and the preimages' hashes: what
//!   a locked [`Wallet`] keeps, so a node tracks balances without the
//!   passphrase.
//! * **Secret section:** `ChaCha20-Poly1305(key, nonce, seed ‖ preimages)`,
//!   with the key derived from the passphrase by **Argon2id** (memory-hard;
//!   by default 64 MiB, 3 passes) and a random salt, and a fresh random
//!   nonce each time it is written. The associated data binds the section
//!   to this wallet's ID and KDF parameters. A wrong passphrase, or any
//!   change to the section, fails authentication.
//! * A checksum over the whole file catches corruption of the public
//!   section; on unlock every stored public key is derived from the seed
//!   again and must match.
//!
//! The file is written atomically (a temporary file, flushed, renamed over)
//! and, on Unix, readable by its owner only.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

use crate::crypto::{SigScheme, decode_pubkey, encode_pubkey};
use crate::descriptor::Descriptor;
use crate::encoding::{Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::wallet::{Wallet, WalletError, WalletPublic};

const MAGIC: &[u8; 8] = b"BQPWALT1";

/// Argon2id parameters: memory in KiB, passes, lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passes, 1 lane.
    pub const DEFAULT: KdfParams = KdfParams {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };
    /// Cheap parameters, for tests only.
    pub const INSECURE_FOR_TESTS: KdfParams = KdfParams {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    };
}

#[derive(Debug)]
pub enum WalletFileError {
    Io(io::Error),
    /// Not a wallet file, or damaged.
    Corrupt(&'static str),
    /// The passphrase doesn't open the secret section.
    WrongPassphrase,
    /// The secrets don't match the public section.
    Wallet(WalletError),
}

impl std::fmt::Display for WalletFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletFileError::Io(e) => write!(f, "{e}"),
            WalletFileError::Corrupt(w) => write!(f, "wallet file corrupt: {w}"),
            WalletFileError::WrongPassphrase => write!(f, "wrong passphrase"),
            WalletFileError::Wallet(e) => write!(f, "{e:?}"),
        }
    }
}

impl From<io::Error> for WalletFileError {
    fn from(e: io::Error) -> Self {
        WalletFileError::Io(e)
    }
}

/// An open wallet file. While its wallet is unlocked it also holds the key
/// that seals the secrets, so changes can be saved; [`Self::lock`] wipes it.
pub struct WalletFile {
    path: PathBuf,
    kdf: KdfParams,
    salt: [u8; 32],
    /// Nonce and ciphertext of the secret section, as last written.
    sealed: Vec<u8>,
    key: Option<[u8; 32]>,
}

impl Drop for WalletFile {
    fn drop(&mut self) {
        self.lock();
    }
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    kdf: KdfParams,
) -> Result<[u8; 32], WalletFileError> {
    let params = argon2::Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| WalletFileError::Corrupt("bad KDF parameters"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|_| WalletFileError::Corrupt("bad KDF parameters"))?;
    Ok(key)
}

fn encode_public(p: &WalletPublic, w: &mut Writer) {
    w.u8(p.scheme as u8)
        .raw(p.id.as_bytes())
        .raw(&p.fingerprint)
        .u32(p.next_index);
    w.varint(p.keys.len() as u64);
    for (i, pk) in &p.keys {
        w.u32(*i);
        encode_pubkey(w, pk);
    }
    w.varint(p.descriptors.len() as u64);
    for d in &p.descriptors {
        w.bytes(d.to_string().as_bytes());
    }
    w.varint(p.preimage_hashes.len() as u64);
    for h in &p.preimage_hashes {
        w.raw(h);
    }
}

fn decode_public(r: &mut Reader) -> Result<WalletPublic, WalletFileError> {
    let bad = |_| WalletFileError::Corrupt("public section");
    let scheme = SigScheme::from_u8(r.u8().map_err(bad)?)
        .ok_or(WalletFileError::Corrupt("unknown scheme"))?;
    let id = Hash512(r.array().map_err(bad)?);
    let fingerprint = r.array().map_err(bad)?;
    let next_index = r.u32().map_err(bad)?;
    let mut keys = vec![];
    for _ in 0..r.count(5).map_err(bad)? {
        keys.push((r.u32().map_err(bad)?, decode_pubkey(r).map_err(bad)?));
    }
    let mut descriptors = vec![];
    for _ in 0..r.count(1).map_err(bad)? {
        let text = String::from_utf8(r.bytes().map_err(bad)?)
            .map_err(|_| WalletFileError::Corrupt("descriptor"))?;
        descriptors
            .push(Descriptor::parse(&text).map_err(|_| WalletFileError::Corrupt("descriptor"))?);
    }
    let mut preimage_hashes = vec![];
    for _ in 0..r.count(32).map_err(bad)? {
        preimage_hashes.push(r.array().map_err(bad)?);
    }
    Ok(WalletPublic {
        scheme,
        id,
        fingerprint,
        next_index,
        keys,
        descriptors,
        preimage_hashes,
    })
}

/// The associated data binding the secret section to its wallet and KDF.
fn aad(id: &Hash512, kdf: KdfParams, salt: &[u8; 32]) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(MAGIC)
        .raw(id.as_bytes())
        .u32(kdf.m_cost)
        .u32(kdf.t_cost)
        .u32(kdf.p_cost)
        .raw(salt);
    w.finish()
}

impl WalletFile {
    /// Write a new wallet file for `wallet` (unlocked), sealed under
    /// `passphrase`. Refuses to overwrite an existing file.
    pub fn create(
        path: &Path,
        wallet: &Wallet,
        passphrase: &[u8],
        kdf: KdfParams,
    ) -> Result<WalletFile, WalletFileError> {
        if path.exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "wallet file exists").into());
        }
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        let key = derive_key(passphrase, &salt, kdf)?;
        let mut f = WalletFile {
            path: path.to_path_buf(),
            kdf,
            salt,
            sealed: vec![],
            key: Some(key),
        };
        f.save(wallet)?;
        Ok(f)
    }

    /// Open a wallet file: the wallet, locked.
    pub fn open(path: &Path) -> Result<(WalletFile, Wallet), WalletFileError> {
        let bytes = std::fs::read(path)?;
        if bytes.len() < MAGIC.len() + 64 || &bytes[..MAGIC.len()] != MAGIC {
            return Err(WalletFileError::Corrupt("not a wallet file"));
        }
        let (body, check) = bytes.split_at(bytes.len() - 64);
        if tagged_hash("BQPCOIN/wallet-file/v1", &[body]).as_bytes() != check {
            return Err(WalletFileError::Corrupt("checksum mismatch"));
        }
        let bad = |_| WalletFileError::Corrupt("layout");
        let mut r = Reader::new(&body[MAGIC.len()..]);
        let public = decode_public(&mut Reader::new(&r.bytes().map_err(bad)?))?;
        let kdf = KdfParams {
            m_cost: r.u32().map_err(bad)?,
            t_cost: r.u32().map_err(bad)?,
            p_cost: r.u32().map_err(bad)?,
        };
        let salt = r.array().map_err(bad)?;
        let sealed = r.bytes().map_err(bad)?;
        r.finish().map_err(bad)?;
        Ok((
            WalletFile {
                path: path.to_path_buf(),
                kdf,
                salt,
                sealed,
                key: None,
            },
            Wallet::from_public(public),
        ))
    }

    /// The key `passphrase` derives and the secret section it opens, for
    /// the wallet with ID `id`; `WrongPassphrase` if it doesn't open.
    fn open_secrets(
        &self,
        id: &Hash512,
        passphrase: &[u8],
    ) -> Result<([u8; 32], Vec<u8>), WalletFileError> {
        let mut key = derive_key(passphrase, &self.salt, self.kdf)?;
        if self.sealed.len() < 12 {
            return Err(WalletFileError::Corrupt("secret section"));
        }
        let (nonce, ct) = self.sealed.split_at(12);
        let aead = ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
        match aead.decrypt(
            &Nonce::from(<[u8; 12]>::try_from(nonce).unwrap()),
            Payload {
                msg: ct,
                aad: &aad(id, self.kdf, &self.salt),
            },
        ) {
            Ok(plain) => Ok((key, plain)),
            Err(_) => {
                key.iter_mut().for_each(|b| *b = 0);
                Err(WalletFileError::WrongPassphrase)
            }
        }
    }

    /// Check `passphrase` without changing anything: whether it opens the
    /// secret section of the wallet with ID `id`.
    pub fn verify(&self, id: &Hash512, passphrase: &[u8]) -> Result<(), WalletFileError> {
        let (mut key, mut plain) = self.open_secrets(id, passphrase)?;
        key.iter_mut().for_each(|b| *b = 0);
        plain.iter_mut().for_each(|b| *b = 0);
        Ok(())
    }

    /// Unlock `wallet` (opened from this file) with `passphrase`.
    pub fn unlock(
        &mut self,
        wallet: &mut Wallet,
        passphrase: &[u8],
    ) -> Result<(), WalletFileError> {
        let (key, mut plain) = self.open_secrets(&wallet.id(), passphrase)?;
        let result = (|| {
            if plain.len() < 64 || !(plain.len() - 64).is_multiple_of(32) {
                return Err(WalletFileError::Corrupt("secret section"));
            }
            let seed: [u8; 64] = plain[..64].try_into().unwrap();
            let preimages: Vec<[u8; 32]> = plain[64..]
                .chunks(32)
                .map(|c| c.try_into().unwrap())
                .collect();
            wallet
                .unlock(seed, &preimages)
                .map_err(WalletFileError::Wallet)
        })();
        plain.iter_mut().for_each(|b| *b = 0);
        if let Err(e) = result {
            let mut key = key;
            key.iter_mut().for_each(|b| *b = 0);
            return Err(e);
        }
        self.key = Some(key);
        Ok(())
    }

    /// Forget the sealing key (call with the wallet's own `lock`).
    pub fn lock(&mut self) {
        if let Some(k) = self.key.as_mut() {
            k.iter_mut().for_each(|b| *b = 0);
        }
        self.key = None;
    }

    /// Write `wallet` to the file. Its secrets are sealed again when it is
    /// unlocked (with a fresh nonce); a locked wallet's are kept as they
    /// were, so public changes (a descriptor) save while locked.
    pub fn save(&mut self, wallet: &Wallet) -> Result<(), WalletFileError> {
        if !wallet.is_locked() {
            let key = self
                .key
                .ok_or(WalletFileError::Wallet(WalletError::Locked))?;
            let mut plain = wallet.seed().map_err(WalletFileError::Wallet)?.to_vec();
            for p in wallet.preimages().map_err(WalletFileError::Wallet)? {
                plain.extend_from_slice(&p);
            }
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
            let aead = ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
            let ct = aead
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &plain,
                        aad: &aad(&wallet.id(), self.kdf, &self.salt),
                    },
                )
                .map_err(|_| io::Error::other("encryption failed"))?;
            plain.iter_mut().for_each(|b| *b = 0);
            self.sealed = [nonce.to_vec(), ct].concat();
        }
        let mut public = Writer::new();
        encode_public(&wallet.public(), &mut public);
        let mut w = Writer::new();
        w.raw(MAGIC).bytes(&public.finish());
        w.u32(self.kdf.m_cost)
            .u32(self.kdf.t_cost)
            .u32(self.kdf.p_cost)
            .raw(&self.salt)
            .bytes(&self.sealed);
        let body = w.finish();
        let check = tagged_hash("BQPCOIN/wallet-file/v1", &[&body]);
        write_private(&self.path, &[body, check.as_bytes().to_vec()].concat())?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Write `bytes` to `path` atomically, readable by the owner only.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
}
