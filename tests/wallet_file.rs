//! The encrypted wallet file, and locked wallets.

use bqpcoin::descriptor::{Descriptor, KeyOrigin};
use bqpcoin::policy::{Clause, Condition, Policy, hashlock};
use bqpcoin::wallet::WalletError;
use bqpcoin::wallet_file::{KdfParams, WalletFile, WalletFileError};
use bqpcoin::*;
use std::path::PathBuf;

const FAST: SigScheme = SigScheme::SlhDsaShake128f;
const KDF: KdfParams = KdfParams::INSECURE_FOR_TESTS;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-wf-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A wallet with a second key, a 1-of-1 policy on it and a preimage.
fn sample() -> (Wallet, Descriptor, [u8; 32]) {
    let mut w = Wallet::from_seed([7; 64], FAST);
    let (k, o) = w.new_policy_key().unwrap();
    let secret = [5u8; 32];
    w.add_preimage(secret).unwrap();
    let d = Descriptor {
        policy: Policy::new(vec![Clause(vec![
            Condition::Keys {
                k: 1,
                keys: vec![k.clone()],
            },
            Condition::HashLock(hashlock(&secret)),
        ])])
        .unwrap(),
        origins: [(k, o)].into_iter().collect(),
    };
    w.import_descriptor(&d).unwrap();
    (w, d, secret)
}

#[test]
fn a_wallet_file_round_trips_and_stays_locked_until_unlocked() {
    let d = dir("round");
    let path = d.join("wallet.dat");
    let (w, desc, secret) = sample();
    WalletFile::create(&path, &w, b"correct horse", KDF).unwrap();
    let (mut file, mut locked) = WalletFile::open(&path).unwrap();
    assert!(locked.is_locked());
    // Public data survives: addresses, keys, policies, preimage hashes.
    assert_eq!(locked.public(), w.public());
    assert_eq!(locked.addresses(), w.addresses());
    assert_eq!(locked.policy(&desc.address()), Some(&desc.policy));
    // Locked, nothing secret works.
    assert_eq!(locked.seed(), Err(WalletError::Locked));
    assert_eq!(locked.preimages(), Err(WalletError::Locked));
    assert_eq!(locked.new_address(), Err(WalletError::Locked));
    assert_eq!(locked.add_preimage([1; 32]), Err(WalletError::Locked));
    let chain = Chain::new(Params::regtest());
    assert_eq!(
        locked.pay(&chain, locked.primary_address(), 1, 1),
        Err(WalletError::Locked)
    );
    // A wrong passphrase is refused; the right one unlocks.
    assert!(matches!(
        file.unlock(&mut locked, b"wrong horse"),
        Err(WalletFileError::WrongPassphrase)
    ));
    assert!(locked.is_locked());
    file.unlock(&mut locked, b"correct horse").unwrap();
    assert_eq!(locked.seed().unwrap(), [7; 64]);
    assert_eq!(locked.preimages().unwrap(), vec![secret]);
    // Locking forgets the secrets again.
    locked.lock();
    file.lock();
    assert_eq!(locked.seed(), Err(WalletError::Locked));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn secrets_are_not_stored_in_the_clear_and_tampering_is_refused() {
    let d = dir("tamper");
    let path = d.join("wallet.dat");
    let (w, _, secret) = sample();
    WalletFile::create(&path, &w, b"pass", KDF).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(64).any(|x| x == [7u8; 64]), "the seed");
    assert!(!bytes.windows(32).any(|x| x == secret), "the preimage");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Any byte changed: the checksum fails.
    let mut flipped = bytes.clone();
    flipped[20] ^= 1;
    std::fs::write(&path, &flipped).unwrap();
    assert!(matches!(
        WalletFile::open(&path),
        Err(WalletFileError::Corrupt(_))
    ));
    // The ciphertext changed and the checksum recomputed: authentication
    // fails, as for a wrong passphrase.
    let mut forged = bytes.clone();
    let n = forged.len();
    forged[n - 64 - 5] ^= 1;
    let body = forged[..n - 64].to_vec();
    let check = bqpcoin::hash::tagged_hash("BQPCOIN/wallet-file/v1", &[&body]);
    forged[n - 64..].copy_from_slice(check.as_bytes());
    std::fs::write(&path, &forged).unwrap();
    let (mut file, mut wallet) = WalletFile::open(&path).unwrap();
    assert!(matches!(
        file.unlock(&mut wallet, b"pass"),
        Err(WalletFileError::WrongPassphrase)
    ));
    // An existing file is never overwritten by create.
    assert!(WalletFile::create(&path, &w, b"pass", KDF).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// The secret section belongs to one wallet: moved under another wallet's
/// public section, it doesn't open (the associated data binds the ID).
#[test]
fn a_secret_section_opens_only_under_its_own_wallet() {
    let d = dir("swap");
    let (a, b) = (
        Wallet::from_seed([1; 64], FAST),
        Wallet::from_seed([2; 64], FAST),
    );
    let (pa, pb) = (d.join("a.dat"), d.join("b.dat"));
    WalletFile::create(&pa, &a, b"same", KDF).unwrap();
    WalletFile::create(&pb, &b, b"same", KDF).unwrap();
    // Give b's file a's public section (and a valid checksum).
    let (_, wa) = WalletFile::open(&pa).unwrap();
    let (mut fb, mut wb) = WalletFile::open(&pb).unwrap();
    assert_ne!(wa.public(), wb.public());
    let mut swapped = Wallet::from_public(wa.public());
    assert!(matches!(
        fb.unlock(&mut swapped, b"same"),
        Err(WalletFileError::WrongPassphrase)
    ));
    fb.unlock(&mut wb, b"same").unwrap();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn changes_save_locked_or_unlocked() {
    let d = dir("save");
    let path = d.join("wallet.dat");
    let (w, _, _) = sample();
    let (k1, o1) = {
        let p = w.public();
        let (i, k) = p.keys[1].clone();
        (
            k,
            KeyOrigin {
                fingerprint: w.fingerprint(),
                index: i,
            },
        )
    };
    WalletFile::create(&path, &w, b"pass", KDF).unwrap();
    // Locked: a descriptor naming a key it has imports and saves...
    let (mut file, mut locked) = WalletFile::open(&path).unwrap();
    let watch = Descriptor {
        policy: Policy::new(vec![Clause(vec![
            Condition::Keys {
                k: 1,
                keys: vec![k1.clone()],
            },
            Condition::OlderBlocks(5),
        ])])
        .unwrap(),
        origins: [(k1.clone(), o1)].into_iter().collect(),
    };
    locked.import_descriptor(&watch).unwrap();
    // ...one naming a key it hasn't derived can't, without the seed.
    let unknown = Descriptor {
        origins: [(k1, KeyOrigin { index: 9, ..o1 })].into_iter().collect(),
        ..watch.clone()
    };
    assert_eq!(locked.import_descriptor(&unknown), Err(WalletError::Locked));
    file.save(&locked).unwrap();
    // Unlocked: new keys and preimages are sealed again.
    let (mut file, mut w2) = WalletFile::open(&path).unwrap();
    assert!(w2.policy(&watch.address()).is_some());
    file.unlock(&mut w2, b"pass").unwrap();
    let addr = w2.new_address().unwrap();
    w2.add_preimage([9; 32]).unwrap();
    file.save(&w2).unwrap();
    let (mut file, mut w3) = WalletFile::open(&path).unwrap();
    assert!(w3.addresses().contains(&addr));
    file.unlock(&mut w3, b"pass").unwrap();
    assert!(w3.preimages().unwrap().contains(&[9; 32]));
    let _ = std::fs::remove_dir_all(&d);
}

/// Unlocking checks the seed against every stored public key.
#[test]
fn unlock_checks_the_seed_against_the_stored_keys() {
    let (w, _, secret) = sample();
    let mut locked = Wallet::from_public(w.public());
    assert_eq!(locked.unlock([8; 64], &[]), Err(WalletError::WrongSeed));
    // A stored key that doesn't derive from the seed.
    let mut p = w.public();
    p.keys[1].1 = Wallet::from_seed([3; 64], FAST).public().keys[0].1.clone();
    let mut forged = Wallet::from_public(p);
    assert_eq!(
        forged.unlock([7; 64], &[]),
        Err(WalletError::KeyMismatch { index: 1 })
    );
    // A preimage whose hash the wallet doesn't record.
    assert_eq!(
        locked.unlock([7; 64], &[[4; 32]]),
        Err(WalletError::WrongSeed)
    );
    locked.unlock([7; 64], &[secret]).unwrap();
}
