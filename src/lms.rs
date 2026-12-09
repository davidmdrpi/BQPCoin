//! Leighton–Micali signatures (RFC 8554), with the SHAKE256/192 parameter
//! sets of NIST SP 800-208: a **stateful** hash-based signature.
//!
//! An LMS key is a Merkle tree of 2^h one-time keys (LM-OTS, a Winternitz
//! scheme). Each signature uses one leaf, `q`, and a leaf must never sign
//! twice: two signatures from one leaf reveal enough chain values to forge
//! a third. Keeping track of used leaves is the signer's job; consensus
//! also refuses any leaf already used on chain (docs/ARCHITECTURE.md §2).
//!
//! The parameter set BQPCoin uses is [`SHAKE_N24_H10_W8`]:
//! `LMS_SHAKE_M24_H10` (0x15) with `LMOTS_SHAKE_N24_W8` (0x10), i.e.
//! SHAKE256 truncated to 192 bits, 1,024 one-time keys, and a 900-byte
//! signature. Its hash output matches SLH-DSA-SHAKE-192s's n, the
//! mainnet security category.
//!
//! The algorithms are generic over the hash ([`LmsHash`]), so the RFC 8554
//! SHA-256 test vectors check the same code.
//!
//! Private keys are derived as in RFC 8554 Appendix A,
//! `x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ 0xff ‖ SEED)`, and the per-signature
//! randomizer as in the reference implementation,
//! `C = H(I ‖ u32(q) ‖ u16(0xfffd) ‖ 0xff ‖ SEED)`: signing is
//! deterministic, so it doesn't depend on signing-time randomness.

use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// A hash function for LMS, truncated to its `N` bytes.
pub trait LmsHash {
    const N: usize;
    fn digest(parts: &[&[u8]]) -> Vec<u8>;
}

/// SHAKE256 with a 192-bit output (SP 800-208 §5).
pub struct Shake256_192;

impl LmsHash for Shake256_192 {
    const N: usize = 24;
    fn digest(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = Shake256::default();
        for p in parts {
            h.update(p);
        }
        let mut out = vec![0u8; Self::N];
        h.finalize_xof().read(&mut out);
        out
    }
}

/// An LMS / LM-OTS parameter pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub lms_type: u32,
    pub ots_type: u32,
    /// Tree height: 2^h one-time keys.
    pub h: u32,
    /// Winternitz parameter, in bits per digit (1, 2, 4 or 8).
    pub w: u32,
    /// Hash output length in bytes.
    pub n: usize,
}

/// `LMS_SHAKE_M24_H10` / `LMOTS_SHAKE_N24_W8` (SP 800-208).
pub const SHAKE_N24_H10_W8: Params = Params {
    lms_type: 0x15,
    ots_type: 0x10,
    h: 10,
    w: 8,
    n: 24,
};

// Domain separators (RFC 8554 §3.2).
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];
/// The identifier `I` is 16 bytes.
pub const ID_LEN: usize = 16;

impl Params {
    /// Message digits: u = ⌈8n / w⌉ (RFC 8554 Appendix B).
    fn u(&self) -> usize {
        (8 * self.n).div_ceil(self.w as usize)
    }

    /// Checksum digits v, and the checksum's left shift ls.
    fn v_ls(&self) -> (usize, u32) {
        let max = ((1u64 << self.w) - 1) * self.u() as u64;
        let bits = 64 - max.leading_zeros() as usize; // ⌊lg max⌋ + 1
        let v = bits.div_ceil(self.w as usize);
        (v, 16 - (v as u32) * self.w)
    }

    /// Winternitz chains: p = u + v.
    pub fn p(&self) -> usize {
        self.u() + self.v_ls().0
    }

    pub fn leaves(&self) -> u32 {
        1 << self.h
    }

    pub fn public_key_len(&self) -> usize {
        8 + ID_LEN + self.n
    }

    pub fn ots_signature_len(&self) -> usize {
        4 + self.n * (self.p() + 1)
    }

    pub fn signature_len(&self) -> usize {
        4 + self.ots_signature_len() + 4 + self.h as usize * self.n
    }
}

/// Digit `i` of `s`, `w` bits each, most significant first.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    let byte = s[i * w / 8] as u32;
    let shift = 8 - (w * (i % (8 / w)) + w);
    (byte >> shift) & ((1 << w) - 1)
}

/// `Q ‖ Cksm(Q)`, the digits a one-time signature commits to.
fn digits(p: &Params, q_hash: &[u8]) -> Vec<u32> {
    let (u, (_, ls)) = (p.u(), p.v_ls());
    let max = (1u32 << p.w) - 1;
    let sum: u32 = (0..u).map(|i| max - coef(q_hash, i, p.w)).sum();
    let cksm = ((sum << ls) as u16).to_be_bytes();
    let v = [q_hash, &cksm].concat();
    (0..p.p()).map(|i| coef(&v, i, p.w)).collect()
}

/// Walk chain `i` of leaf `q` from `x`, steps `from .. to`.
fn chain<H: LmsHash>(id: &[u8], q: u32, i: usize, x: &[u8], from: u32, to: u32) -> Vec<u8> {
    let mut tmp = x.to_vec();
    let (qb, ib) = (q.to_be_bytes(), (i as u16).to_be_bytes());
    for j in from..to {
        tmp = H::digest(&[id, &qb, &ib, &[j as u8], &tmp]);
    }
    tmp
}

/// The message hash `Q = H(I ‖ u32(q) ‖ D_MESG ‖ C ‖ message)`.
fn message_hash<H: LmsHash>(id: &[u8], q: u32, c: &[u8], msg: &[u8]) -> Vec<u8> {
    H::digest(&[id, &q.to_be_bytes(), &D_MESG, c, msg])
}

/// A leaf (one-time public key) or interior node of the tree.
fn leaf<H: LmsHash>(id: &[u8], node: u32, ots_pk: &[u8]) -> Vec<u8> {
    H::digest(&[id, &node.to_be_bytes(), &D_LEAF, ots_pk])
}

fn interior<H: LmsHash>(id: &[u8], node: u32, left: &[u8], right: &[u8]) -> Vec<u8> {
    H::digest(&[id, &node.to_be_bytes(), &D_INTR, left, right])
}

/// An LMS private key: its seed and identifier, and the whole tree, kept so
/// signing needs no recomputation of authentication paths.
pub struct SigningKey<H: LmsHash> {
    params: Params,
    id: [u8; ID_LEN],
    seed: Vec<u8>,
    /// Tree nodes by heap index (1 is the root, 2^h + q is leaf q); index 0
    /// is unused.
    tree: Vec<Vec<u8>>,
    _h: std::marker::PhantomData<H>,
}

impl<H: LmsHash> Drop for SigningKey<H> {
    fn drop(&mut self) {
        self.seed.iter_mut().for_each(|b| *b = 0);
    }
}

impl<H: LmsHash> SigningKey<H> {
    /// Derive a key from its identifier and n-byte seed (RFC 8554
    /// Appendix A), computing all 2^h one-time public keys, in parallel.
    pub fn new(params: Params, id: [u8; ID_LEN], seed: &[u8]) -> Self
    where
        H: Sync,
    {
        assert_eq!(params.n, H::N, "the hash's output length is n");
        assert_eq!(seed.len(), params.n);
        let leaves = params.leaves() as usize;
        let mut ots_pks = vec![Vec::new(); leaves];
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let per = leaves.div_ceil(threads);
        std::thread::scope(|s| {
            for (t, out) in ots_pks.chunks_mut(per).enumerate() {
                let (id, seed) = (&id, seed);
                s.spawn(move || {
                    for (k, slot) in out.iter_mut().enumerate() {
                        let q = (t * per + k) as u32;
                        *slot = ots_public_key::<H>(&params, id, q, seed);
                    }
                });
            }
        });
        let mut tree = vec![Vec::new(); 2 * leaves];
        for (q, pk) in ots_pks.iter().enumerate() {
            let r = (leaves + q) as u32;
            tree[r as usize] = leaf::<H>(&id, r, pk);
        }
        for r in (1..leaves).rev() {
            tree[r] = interior::<H>(&id, r as u32, &tree[2 * r], &tree[2 * r + 1]);
        }
        SigningKey {
            params,
            id,
            seed: seed.to_vec(),
            tree,
            _h: std::marker::PhantomData,
        }
    }

    pub fn params(&self) -> Params {
        self.params
    }

    /// `u32(lms_type) ‖ u32(ots_type) ‖ I ‖ T[1]`.
    pub fn public_key(&self) -> Vec<u8> {
        [
            &self.params.lms_type.to_be_bytes()[..],
            &self.params.ots_type.to_be_bytes(),
            &self.id,
            &self.tree[1],
        ]
        .concat()
    }

    /// Sign `msg` with one-time key `q`, the randomizer derived from the
    /// seed. `None` if `q` is past the tree. **The caller must never sign
    /// twice with one `q`.**
    pub fn sign(&self, q: u32, msg: &[u8]) -> Option<Vec<u8>> {
        let c = H::digest(&[
            &self.id,
            &q.to_be_bytes(),
            &[0xff, 0xfd],
            &[0xff],
            &self.seed,
        ]);
        self.sign_with_randomizer(q, msg, &c)
    }

    /// [`Self::sign`] with an explicit randomizer `C` (for test vectors).
    pub fn sign_with_randomizer(&self, q: u32, msg: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        let p = &self.params;
        if q >= p.leaves() || c.len() != p.n {
            return None;
        }
        let max = (1u32 << p.w) - 1;
        let mut sig = q.to_be_bytes().to_vec();
        sig.extend_from_slice(&p.ots_type.to_be_bytes());
        sig.extend_from_slice(c);
        let a = digits(p, &message_hash::<H>(&self.id, q, c, msg));
        for (i, &ai) in a.iter().enumerate() {
            let x = ots_secret::<H>(&self.id, q, i, &self.seed);
            sig.extend(chain::<H>(&self.id, q, i, &x, 0, ai.min(max)));
        }
        sig.extend_from_slice(&p.lms_type.to_be_bytes());
        let mut node = p.leaves() + q;
        for _ in 0..p.h {
            sig.extend_from_slice(&self.tree[(node ^ 1) as usize]);
            node >>= 1;
        }
        debug_assert_eq!(sig.len(), p.signature_len());
        Some(sig)
    }
}

/// `x_q[i] = H(I ‖ u32(q) ‖ u16(i) ‖ 0xff ‖ SEED)` (RFC 8554 Appendix A).
fn ots_secret<H: LmsHash>(id: &[u8], q: u32, i: usize, seed: &[u8]) -> Vec<u8> {
    H::digest(&[
        id,
        &q.to_be_bytes(),
        &(i as u16).to_be_bytes(),
        &[0xff],
        seed,
    ])
}

/// Leaf `q`'s one-time public key `K`.
fn ots_public_key<H: LmsHash>(p: &Params, id: &[u8], q: u32, seed: &[u8]) -> Vec<u8> {
    let max = (1u32 << p.w) - 1;
    let ends: Vec<Vec<u8>> = (0..p.p())
        .map(|i| chain::<H>(id, q, i, &ots_secret::<H>(id, q, i, seed), 0, max))
        .collect();
    let mut parts: Vec<&[u8]> = vec![id];
    let qb = q.to_be_bytes();
    parts.push(&qb);
    parts.push(&D_PBLC);
    parts.extend(ends.iter().map(Vec::as_slice));
    H::digest(&parts)
}

/// The leaf a signature claims to use, without verifying it. `None` if the
/// signature is too short to say.
pub fn signature_leaf(sig: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(sig.get(..4)?.try_into().ok()?))
}

/// Verify an LMS signature (RFC 8554 Algorithm 6a) under `params`: the
/// public key, the signature's typecodes and every length must be
/// exactly that parameter set's.
pub fn verify_with<H: LmsHash>(params: &Params, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let p = params;
    let n = p.n;
    if pk.len() != p.public_key_len() || sig.len() != p.signature_len() || n != H::N {
        return false;
    }
    let u32_at = |b: &[u8], at: usize| u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
    if u32_at(pk, 0) != p.lms_type || u32_at(pk, 4) != p.ots_type {
        return false;
    }
    let (id, root) = (&pk[8..8 + ID_LEN], &pk[8 + ID_LEN..]);
    let q = u32_at(sig, 0);
    if q >= p.leaves() || u32_at(sig, 4) != p.ots_type {
        return false;
    }
    let c = &sig[8..8 + n];
    let ys = &sig[8 + n..4 + p.ots_signature_len()];
    let rest = &sig[4 + p.ots_signature_len()..];
    if u32_at(rest, 0) != p.lms_type {
        return false;
    }
    let path = &rest[4..];
    // Algorithm 4b: the candidate one-time public key.
    let max = (1u32 << p.w) - 1;
    let a = digits(p, &message_hash::<H>(id, q, c, msg));
    let ends: Vec<Vec<u8>> = a
        .iter()
        .enumerate()
        .map(|(i, &ai)| chain::<H>(id, q, i, &ys[i * n..(i + 1) * n], ai, max))
        .collect();
    let qb = q.to_be_bytes();
    let mut parts: Vec<&[u8]> = vec![id, &qb, &D_PBLC];
    parts.extend(ends.iter().map(Vec::as_slice));
    let kc = H::digest(&parts);
    // Up the tree.
    let mut node = p.leaves() + q;
    let mut tmp = leaf::<H>(id, node, &kc);
    for i in 0..p.h as usize {
        let sib = &path[i * n..(i + 1) * n];
        tmp = if node & 1 == 1 {
            interior::<H>(id, node / 2, sib, &tmp)
        } else {
            interior::<H>(id, node / 2, &tmp, sib)
        };
        node /= 2;
    }
    tmp == root
}

/// Verify under BQPCoin's parameter set, [`SHAKE_N24_H10_W8`].
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with::<Shake256_192>(&SHAKE_N24_H10_W8, pk, msg, sig)
}
