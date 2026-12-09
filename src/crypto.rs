//! Signatures and addresses.
//!
//! Consensus accepts hash-based signatures only, with SHAKE256: SLH-DSA
//! (FIPS 205, formerly SPHINCS+), and an opt-in hybrid of LMS (SP 800-208)
//! with an SLH-DSA fallback key. Their security reduces to properties of
//! the hash function alone — no factoring, discrete logs, elliptic curves,
//! pairings or lattices — which is the minimal assumption that survives a
//! world where P = BQP (see `docs/THREAT_MODEL.md`).
//!
//! SLH-DSA is *stateless*: reusing a key never leaks it, so wallets cannot
//! be broken by a restored backup signing twice. LMS is *stateful*: each
//! one-time key (leaf) must sign once only. The hybrid's address also
//! commits to a stateless fallback key, wallets sign with a leaf only
//! when durable signing state reserves it first (`signing_state`), and
//! consensus refuses a leaf already recorded on the active chain.

use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash, tagged_xof, to_hex};
use slh_dsa::{
    ParameterSet, Shake128f, Shake128s, Shake192s, Shake256s, Signature, SigningKey, VerifyingKey,
};
use std::fmt;

/// FIPS 205 context string bound into every transaction signature.
pub const TX_SIG_CONTEXT: &[u8] = b"BQPCOIN/tx-sighash/v1";

/// FIPS 205 context string for peer-authentication signatures in the P2P
/// handshake. Distinct from [`TX_SIG_CONTEXT`], so a handshake signature
/// can never be replayed as a transaction signature, or vice versa.
pub const P2P_AUTH_CONTEXT: &[u8] = b"BQPCOIN/p2p-auth/v1";

/// A consensus-recognised signature scheme. The byte value is committed to
/// in every address, so a key can never be reinterpreted under a different
/// (possibly weaker) parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SigScheme {
    /// NIST category 1, fast signing. 17 088-byte signatures.
    /// Intended for test networks and low-value outputs.
    SlhDsaShake128f = 0x01,
    /// NIST category 3, small signatures. 16 224-byte signatures.
    SlhDsaShake192s = 0x02,
    /// NIST category 5, small signatures. 29 792-byte signatures.
    /// The default for main-network wallets.
    SlhDsaShake256s = 0x03,
    /// NIST category 1, small signatures. 7 856-byte signatures. Not
    /// spendable on mainnet yet: see docs/ARCHITECTURE.md §2.
    SlhDsaShake128s = 0x04,
    /// A stateful/stateless hybrid (docs/ARCHITECTURE.md §2): an LMS key
    /// (SP 800-208 `LMS_SHAKE_M24_H10` / `LMOTS_SHAKE_N24_W8`, 1,024
    /// one-time signatures of 900 bytes) and an SLH-DSA-SHAKE-192s
    /// fallback key, both committed in the address. Each signature says
    /// which it uses. Consensus refuses an LMS leaf already used on chain.
    LmsShake192Hybrid = 0x05,
}

/// The hybrid's public key: the LMS key, then the fallback's.
const HYBRID_LMS_PK: usize = 48;
/// The hybrid's signature tags.
const HYBRID_ONE_TIME: u8 = 0;
const HYBRID_FALLBACK: u8 = 1;

impl SigScheme {
    pub const ALL: [SigScheme; 5] = [
        SigScheme::SlhDsaShake128f,
        SigScheme::SlhDsaShake128s,
        SigScheme::SlhDsaShake192s,
        SigScheme::SlhDsaShake256s,
        SigScheme::LmsShake192Hybrid,
    ];

    /// The stateless SLH-DSA schemes.
    pub const SLH_DSA: [SigScheme; 4] = [
        SigScheme::SlhDsaShake128f,
        SigScheme::SlhDsaShake128s,
        SigScheme::SlhDsaShake192s,
        SigScheme::SlhDsaShake256s,
    ];

    pub fn from_u8(b: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|s| *s as u8 == b)
    }

    pub fn name(self) -> &'static str {
        match self {
            SigScheme::SlhDsaShake128f => "SLH-DSA-SHAKE-128f",
            SigScheme::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
            SigScheme::SlhDsaShake192s => "SLH-DSA-SHAKE-192s",
            SigScheme::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            SigScheme::LmsShake192Hybrid => "LMS-SHAKE-192 + SLH-DSA-SHAKE-192s",
        }
    }

    /// The scheme's short name in descriptors and on the command line.
    pub fn short_name(self) -> &'static str {
        match self {
            SigScheme::SlhDsaShake128f => "128f",
            SigScheme::SlhDsaShake128s => "128s",
            SigScheme::SlhDsaShake192s => "192s",
            SigScheme::SlhDsaShake256s => "256s",
            SigScheme::LmsShake192Hybrid => "hybrid",
        }
    }

    pub fn from_short_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|x| x.short_name() == s)
    }

    /// Security parameter n in bytes (seed / hash-chain width).
    pub fn n(self) -> usize {
        match self {
            SigScheme::SlhDsaShake128f | SigScheme::SlhDsaShake128s => 16,
            SigScheme::SlhDsaShake192s | SigScheme::LmsShake192Hybrid => 24,
            SigScheme::SlhDsaShake256s => 32,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            SigScheme::LmsShake192Hybrid => {
                HYBRID_LMS_PK + SigScheme::SlhDsaShake192s.public_key_len()
            }
            _ => 2 * self.n(),
        }
    }

    /// Whether signatures may be stateful (one-time leaves).
    pub fn is_stateful(self) -> bool {
        self == SigScheme::LmsShake192Hybrid
    }

    pub fn signature_len(self) -> usize {
        match self {
            SigScheme::SlhDsaShake128f => 17_088,
            SigScheme::SlhDsaShake128s => 7_856,
            SigScheme::SlhDsaShake192s => 16_224,
            SigScheme::SlhDsaShake256s => 29_792,
            // The fallback path, the longer: a tag byte and a 192s
            // signature. The one-time path is a tag byte and 900 bytes.
            SigScheme::LmsShake192Hybrid => 1 + 16_224,
        }
    }

    /// The hybrid's one-time signature length: a tag byte and an LMS
    /// signature.
    pub fn one_time_signature_len(self) -> Option<usize> {
        self.is_stateful()
            .then(|| 1 + crate::lms::SHAKE_N24_H10_W8.signature_len())
    }
}

/// A public key together with the scheme it belongs to.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    pub scheme: SigScheme,
    pub bytes: Vec<u8>,
}

/// A key that can authorize a signature on its own: a stand-alone SLH-DSA
/// key, or either half of a hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signer<'a> {
    Lms(&'a [u8]),
    SlhDsa(SigScheme, &'a [u8]),
}

impl PublicKey {
    pub fn address(&self) -> Address {
        Address::from_public_key(self)
    }

    /// The keys that can each sign for this one: itself, or for the hybrid
    /// its LMS key and its SLH-DSA-SHAKE-192s fallback (the same key as a
    /// stand-alone 192s key with those bytes).
    pub fn signing_keys(&self) -> Vec<Signer<'_>> {
        if self.scheme.is_stateful() && self.bytes.len() == self.scheme.public_key_len() {
            let (lms, fallback) = self.bytes.split_at(HYBRID_LMS_PK);
            vec![
                Signer::Lms(lms),
                Signer::SlhDsa(SigScheme::SlhDsaShake192s, fallback),
            ]
        } else {
            vec![Signer::SlhDsa(self.scheme, &self.bytes)]
        }
    }

    /// Verify a transaction signature (FIPS 205 with [`TX_SIG_CONTEXT`]).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_with_context(TX_SIG_CONTEXT, msg, sig)
    }

    /// For a hybrid key's one-time signature, the nullifier of the leaf it
    /// uses: consensus records it and refuses the leaf ever after. Computed
    /// from the signature's leaf number without verifying it; `None` for any
    /// other signature.
    pub fn one_time_nullifier(&self, sig: &[u8]) -> Option<Hash512> {
        if !self.scheme.is_stateful()
            || self.bytes.len() != self.scheme.public_key_len()
            || sig.first() != Some(&HYBRID_ONE_TIME)
        {
            return None;
        }
        self.leaf_nullifier(crate::lms::signature_leaf(&sig[1..])?)
    }

    /// A stateful key's identity in signing state: a tagged hash of its
    /// LMS public key. `None` for a stateless key.
    pub fn one_time_key_id(&self) -> Option<Hash512> {
        if !self.scheme.is_stateful() || self.bytes.len() != self.scheme.public_key_len() {
            return None;
        }
        Some(tagged_hash(
            "BQPCOIN/lms-key/v1",
            &[&self.bytes[..HYBRID_LMS_PK]],
        ))
    }

    /// The nullifier of one-time leaf `q` of a stateful key, as consensus
    /// records it: a tagged hash of the LMS public key and `q`.
    pub fn leaf_nullifier(&self, q: u32) -> Option<Hash512> {
        if !self.scheme.is_stateful() || self.bytes.len() != self.scheme.public_key_len() {
            return None;
        }
        Some(tagged_hash(
            "BQPCOIN/lms-leaf/v1",
            &[&self.bytes[..HYBRID_LMS_PK], &q.to_be_bytes()],
        ))
    }

    /// Verify a signature under an explicit context string: FIPS 205's for
    /// SLH-DSA. LMS has no context parameter, so a hybrid's one-time
    /// signature signs FIPS 205's pure-mode encoding `0 ‖ |ctx| ‖ ctx ‖ msg`
    /// instead.
    pub fn verify_with_context(&self, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if self.scheme.is_stateful() {
            if self.bytes.len() != self.scheme.public_key_len() || ctx.len() > 255 {
                return false;
            }
            let (lms_pk, fallback_pk) = self.bytes.split_at(HYBRID_LMS_PK);
            return match sig.split_first() {
                Some((&HYBRID_ONE_TIME, rest)) => {
                    crate::lms::verify(lms_pk, &one_time_message(ctx, msg), rest)
                }
                Some((&HYBRID_FALLBACK, rest)) => PublicKey {
                    scheme: SigScheme::SlhDsaShake192s,
                    bytes: fallback_pk.to_vec(),
                }
                .verify_with_context(ctx, msg, rest),
                _ => false,
            };
        }
        fn go<P: ParameterSet>(ctx: &[u8], pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let Ok(vk) = VerifyingKey::<P>::try_from(pk) else {
                return false;
            };
            let Ok(sig) = Signature::<P>::try_from(sig) else {
                return false;
            };
            vk.try_verify_with_context(msg, ctx, &sig).is_ok()
        }
        if self.bytes.len() != self.scheme.public_key_len()
            || sig.len() != self.scheme.signature_len()
        {
            return false;
        }
        match self.scheme {
            SigScheme::SlhDsaShake128f => go::<Shake128f>(ctx, &self.bytes, msg, sig),
            SigScheme::SlhDsaShake128s => go::<Shake128s>(ctx, &self.bytes, msg, sig),
            SigScheme::SlhDsaShake192s => go::<Shake192s>(ctx, &self.bytes, msg, sig),
            SigScheme::SlhDsaShake256s => go::<Shake256s>(ctx, &self.bytes, msg, sig),
            SigScheme::LmsShake192Hybrid => unreachable!("handled above"),
        }
    }
}

/// What a hybrid's one-time signature signs: FIPS 205's pure-mode
/// `0 ‖ |ctx| ‖ ctx ‖ msg`, so contexts stay separated as for SLH-DSA.
fn one_time_message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    [&[0u8, ctx.len() as u8][..], ctx, msg].concat()
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({}, {})",
            self.scheme.name(),
            to_hex(&self.bytes)
        )
    }
}

enum SecretInner {
    S128f(SigningKey<Shake128f>),
    S128s(SigningKey<Shake128s>),
    S192s(SigningKey<Shake192s>),
    S256s(SigningKey<Shake256s>),
    Hybrid {
        lms: Box<crate::lms::SigningKey<crate::lms::Shake256_192>>,
        fallback: SigningKey<Shake192s>,
    },
}

/// An SLH-DSA signing key. Zeroised on drop by the underlying crate.
pub struct KeyPair {
    inner: SecretInner,
    public: PublicKey,
}

impl KeyPair {
    /// Deterministically derive a key pair from seed material.
    ///
    /// The three FIPS 205 seeds (SK.seed, SK.prf, PK.seed) are expanded from
    /// `seed` with domain-separated SHAKE256, so a wallet only needs to
    /// back up a single master secret.
    pub fn from_seed(scheme: SigScheme, seed: &[u8]) -> Self {
        if scheme.is_stateful() {
            return Self::hybrid_from_seed(seed);
        }
        let n = scheme.n();
        let mut material = vec![0u8; 3 * n];
        tagged_xof("BQPCOIN/keygen/v1", &[&[scheme as u8], seed], &mut material);
        let (sk_seed, rest) = material.split_at(n);
        let (sk_prf, pk_seed) = rest.split_at(n);
        let (inner, pk) = match scheme {
            SigScheme::SlhDsaShake128f => {
                let k = SigningKey::<Shake128f>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let pk = k.as_ref().to_vec();
                (SecretInner::S128f(k), pk)
            }
            SigScheme::SlhDsaShake128s => {
                let k = SigningKey::<Shake128s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let pk = k.as_ref().to_vec();
                (SecretInner::S128s(k), pk)
            }
            SigScheme::SlhDsaShake192s => {
                let k = SigningKey::<Shake192s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let pk = k.as_ref().to_vec();
                (SecretInner::S192s(k), pk)
            }
            SigScheme::SlhDsaShake256s => {
                let k = SigningKey::<Shake256s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let pk = k.as_ref().to_vec();
                (SecretInner::S256s(k), pk)
            }
            SigScheme::LmsShake192Hybrid => unreachable!("handled above"),
        };
        material.iter_mut().for_each(|b| *b = 0);
        KeyPair {
            inner,
            public: PublicKey { scheme, bytes: pk },
        }
    }

    /// The hybrid: an LMS key (its identifier and seed) and a 192s fallback
    /// key, each from its own domain-separated expansion of `seed`.
    /// Computing the LMS tree takes about 6.8 million hashes (a few
    /// seconds, on every core).
    fn hybrid_from_seed(seed: &[u8]) -> Self {
        let scheme = SigScheme::LmsShake192Hybrid;
        let mut material = [0u8; crate::lms::ID_LEN + 24];
        tagged_xof("BQPCOIN/keygen/v1", &[&[scheme as u8], seed], &mut material);
        let (id, lms_seed) = material.split_at(crate::lms::ID_LEN);
        let lms = crate::lms::SigningKey::<crate::lms::Shake256_192>::new(
            crate::lms::SHAKE_N24_H10_W8,
            id.try_into().unwrap(),
            lms_seed,
        );
        material.iter_mut().for_each(|b| *b = 0);
        let mut fb = vec![0u8; 3 * 24];
        tagged_xof(
            "BQPCOIN/keygen-fallback/v1",
            &[&[scheme as u8], seed],
            &mut fb,
        );
        let fallback =
            SigningKey::<Shake192s>::slh_keygen_internal(&fb[..24], &fb[24..48], &fb[48..]);
        fb.iter_mut().for_each(|b| *b = 0);
        let mut pk = lms.public_key();
        pk.extend(fallback.as_ref().to_vec());
        KeyPair {
            inner: SecretInner::Hybrid {
                lms: Box::new(lms),
                fallback,
            },
            public: PublicKey { scheme, bytes: pk },
        }
    }

    /// One-time keys of a stateful key (1,024 for the hybrid), else 0.
    pub fn one_time_keys(&self) -> u32 {
        match &self.inner {
            SecretInner::Hybrid { lms, .. } => lms.params().leaves(),
            _ => 0,
        }
    }

    /// Sign with one-time key `leaf` of a stateful key, under the BQPCoin
    /// context string. `None` for a stateless key or a leaf past the tree.
    ///
    /// **A leaf must never sign twice**: two signatures from one leaf let
    /// anyone forge a third. Consensus refuses a leaf already used on
    /// chain, but not two pending transactions; the wallet must never
    /// reuse one. When unsure (a restored backup, a second device), use
    /// [`Self::sign`], which takes the stateless fallback.
    pub fn sign_one_time(&self, leaf: u32, msg: &[u8]) -> Option<Vec<u8>> {
        let SecretInner::Hybrid { lms, .. } = &self.inner else {
            return None;
        };
        let sig = lms.sign(leaf, &one_time_message(TX_SIG_CONTEXT, msg))?;
        Some([&[HYBRID_ONE_TIME][..], &sig].concat())
    }

    /// Generate a fresh key pair from the operating system's CSPRNG.
    pub fn generate(scheme: SigScheme) -> Self {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        let kp = Self::from_seed(scheme, &seed);
        seed.iter_mut().for_each(|b| *b = 0);
        kp
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn address(&self) -> Address {
        self.public.address()
    }

    /// Sign with the BQPCoin context string. Signing is deterministic
    /// (FIPS 205 "deterministic variant"), which removes any dependence on
    /// signing-time randomness quality. Always stateless: a hybrid key
    /// signs with its SLH-DSA fallback ([`Self::sign_one_time`] uses a
    /// leaf).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sign_with_context(TX_SIG_CONTEXT, msg)
    }

    /// Sign under an explicit FIPS 205 context string (at most 255 bytes).
    pub fn sign_with_context(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        match &self.inner {
            SecretInner::S128f(k) => k.try_sign_with_context(msg, ctx, None).unwrap().to_vec(),
            SecretInner::S128s(k) => k.try_sign_with_context(msg, ctx, None).unwrap().to_vec(),
            SecretInner::S192s(k) => k.try_sign_with_context(msg, ctx, None).unwrap().to_vec(),
            SecretInner::S256s(k) => k.try_sign_with_context(msg, ctx, None).unwrap().to_vec(),
            SecretInner::Hybrid { fallback, .. } => {
                let sig = fallback.try_sign_with_context(msg, ctx, None).unwrap();
                [&[HYBRID_FALLBACK][..], &sig.to_vec()].concat()
            }
        }
    }
}

/// A 512-bit commitment to `(scheme, public key)`.
///
/// Public keys are not revealed until an output is spent. With hash-based
/// signatures this is defence in depth rather than a necessity — revealing
/// an SLH-DSA key does not help an attacker even if P = BQP.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(pub Hash512);

impl Address {
    pub const HRP: &'static str = "bqp";

    pub fn from_public_key(pk: &PublicKey) -> Self {
        Address(tagged_hash(
            "BQPCOIN/address/v1",
            &[&[pk.scheme as u8], &pk.bytes],
        ))
    }

    /// `bqp1` + hex(hash) + hex(4-byte checksum).
    pub fn encode(&self) -> String {
        let check = tagged_hash("BQPCOIN/address-checksum/v1", &[self.0.as_bytes()]);
        format!("{}1{}{}", Self::HRP, self.0.to_hex(), to_hex(&check.0[..4]))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let body = s.strip_prefix(Self::HRP)?.strip_prefix('1')?;
        let raw = crate::hash::from_hex(body)?;
        if raw.len() != 68 {
            return None;
        }
        let addr = Address(Hash512(raw[..64].try_into().ok()?));
        (addr.encode() == s).then_some(addr)
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = self.encode();
        write!(f, "Address({}…{})", &e[..12], &e[e.len() - 8..])
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

pub(crate) fn encode_pubkey(w: &mut Writer, pk: &PublicKey) {
    w.u8(pk.scheme as u8).bytes(&pk.bytes);
}

pub(crate) fn decode_pubkey(r: &mut Reader) -> Result<PublicKey, DecodeError> {
    let scheme = SigScheme::from_u8(r.u8()?).ok_or(DecodeError::Invalid("unknown sig scheme"))?;
    let bytes = r.bytes()?;
    Ok(PublicKey { scheme, bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_128f() {
        let kp = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"test seed");
        let sig = kp.sign(b"msg");
        assert_eq!(sig.len(), SigScheme::SlhDsaShake128f.signature_len());
        assert!(kp.public_key().verify(b"msg", &sig));
        assert!(!kp.public_key().verify(b"msh", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!kp.public_key().verify(b"msg", &bad));
    }

    #[test]
    fn all_schemes_sizes_and_roundtrip() {
        for scheme in SigScheme::ALL {
            let kp = KeyPair::from_seed(scheme, b"sizes");
            assert_eq!(kp.public_key().bytes.len(), scheme.public_key_len());
            let sig = kp.sign(b"m");
            assert_eq!(sig.len(), scheme.signature_len(), "{}", scheme.name());
            assert!(kp.public_key().verify(b"m", &sig));
        }
    }

    #[test]
    fn contexts_are_separated() {
        let kp = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"ctx");
        let sig = kp.sign_with_context(P2P_AUTH_CONTEXT, b"m");
        assert!(
            kp.public_key()
                .verify_with_context(P2P_AUTH_CONTEXT, b"m", &sig)
        );
        assert!(!kp.public_key().verify(b"m", &sig));
    }

    #[test]
    fn deterministic_keygen() {
        let a = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"s");
        let b = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"s");
        let c = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"t");
        assert_eq!(a.public_key(), b.public_key());
        assert_ne!(a.public_key(), c.public_key());
    }

    #[test]
    fn scheme_is_bound_into_address() {
        let kp = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"s");
        let mut pk = kp.public_key().clone();
        let a1 = pk.address();
        pk.scheme = SigScheme::SlhDsaShake192s;
        assert_ne!(a1, pk.address());
    }

    #[test]
    fn address_encoding() {
        let kp = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"s");
        let a = kp.address();
        let s = a.encode();
        assert_eq!(Address::decode(&s), Some(a));
        let mut corrupted = s.clone().into_bytes();
        let i = corrupted.len() - 20;
        corrupted[i] = if corrupted[i] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            Address::decode(std::str::from_utf8(&corrupted).unwrap()),
            None
        );
    }
}
