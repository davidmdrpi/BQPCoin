//! A reference SLH-DSA-SHAKE verifier (FIPS 205) that records every hash
//! call it makes.
//!
//! It follows the standard's algorithms directly: `slh_verify` in pure
//! mode with a context string (Algorithms 20 and 24), the hypertree
//! (Algorithm 13), XMSS (Algorithm 11), WOTS+ (Algorithms 5 and 8) and FORS
//! (Algorithm 17), with the SHAKE256 instantiation of the hash functions
//! (FIPS 205 §11.1). It is not used to accept signatures: consensus uses
//! the `slh-dsa` crate, and tests check that the two agree.
//!
//! Its output is a [`Transcript`]: every SHAKE256 call, its role, input
//! and output. That is exactly what a proof that the signature verifies
//! must establish, and its permutation count is the proof's work.

use shake::{ExtendableOutput, Shake256, Update, XofReader};

use crate::crypto::SigScheme;

/// SHAKE256's rate: input bytes absorbed per Keccak-f permutation.
pub const RATE: usize = 136;
/// WOTS+ uses base-16 digits (lg_w = 4) in every standard parameter set.
const LG_W: usize = 4;
const W: u32 = 1 << LG_W;

/// A parameter set (FIPS 205 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Hash output length in bytes.
    pub n: usize,
    /// Hypertree height, and its layers.
    pub h: usize,
    pub d: usize,
    /// One XMSS tree's height (h / d).
    pub hp: usize,
    /// FORS: tree height and number of trees.
    pub a: usize,
    pub k: usize,
    /// Message digest length in bytes.
    pub m: usize,
}

impl Params {
    /// An SLH-DSA scheme's parameters; `None` for any other scheme.
    pub fn of(scheme: SigScheme) -> Option<Self> {
        let (n, h, d, hp, a, k, m) = match scheme {
            SigScheme::SlhDsaShake128s => (16, 63, 7, 9, 12, 14, 30),
            SigScheme::SlhDsaShake128f => (16, 66, 22, 3, 6, 33, 34),
            SigScheme::SlhDsaShake192s => (24, 63, 7, 9, 14, 17, 39),
            SigScheme::SlhDsaShake256s => (32, 64, 8, 8, 14, 22, 47),
            SigScheme::LmsShake192Hybrid => return None,
        };
        Some(Params {
            n,
            h,
            d,
            hp,
            a,
            k,
            m,
        })
    }

    /// WOTS+ message digits (8n / lg_w).
    pub fn len1(&self) -> usize {
        8 * self.n / LG_W
    }

    /// WOTS+ checksum digits: 3 for every standard n.
    pub fn len2(&self) -> usize {
        3
    }

    pub fn wots_len(&self) -> usize {
        self.len1() + self.len2()
    }

    pub fn signature_len(&self) -> usize {
        self.n * (1 + self.k * (1 + self.a) + self.d * (self.wots_len() + self.hp))
    }
}

/// What a hash call computes, in the verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// `H_msg`: the message digest.
    MessageDigest,
    /// `F` on a FORS secret value: a FORS leaf.
    ForsLeaf,
    /// `H` inside a FORS tree.
    ForsNode,
    /// `T_k`: the FORS public key from its roots.
    ForsPk,
    /// `F` one step along a WOTS+ chain.
    WotsChain,
    /// `T_len`: a WOTS+ public key from its chain ends.
    WotsPk,
    /// `H` inside an XMSS tree.
    XmssNode,
}

/// One SHAKE256 call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashCall {
    pub role: Role,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
}

impl HashCall {
    /// Keccak-f permutations it takes: one per rate-sized block of padded
    /// input (the padding needs at least one byte). No output here
    /// exceeds the rate, so squeezing adds none.
    pub fn permutations(&self) -> usize {
        debug_assert!(self.output.len() <= RATE);
        self.input.len() / RATE + 1
    }
}

/// Every hash call of one verification, and its result.
#[derive(Clone, Debug, Default)]
pub struct Transcript {
    pub calls: Vec<HashCall>,
    /// Whether the recomputed root equals the public key's.
    pub valid: bool,
}

impl Transcript {
    pub fn permutations(&self) -> usize {
        self.calls.iter().map(HashCall::permutations).sum()
    }

    /// Permutations spent on calls with this role.
    pub fn permutations_for(&self, role: Role) -> usize {
        self.calls
            .iter()
            .filter(|c| c.role == role)
            .map(HashCall::permutations)
            .sum()
    }

    fn hash(&mut self, role: Role, parts: &[&[u8]], out_len: usize) -> Vec<u8> {
        let input = parts.concat();
        let mut h = Shake256::default();
        h.update(&input);
        let mut output = vec![0u8; out_len];
        h.finalize_xof().read(&mut output);
        self.calls.push(HashCall {
            role,
            input,
            output: output.clone(),
        });
        output
    }
}

// ADRS types (FIPS 205 Table 1).
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// A 32-byte hash address (FIPS 205 §4.2): layer, tree, type, then three
/// words whose meaning depends on the type. Big-endian throughout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adrs(pub [u8; 32]);

impl Adrs {
    fn word(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_be_bytes());
    }
    fn get(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.0[at..at + 4].try_into().unwrap())
    }
    fn set_layer(&mut self, l: u32) {
        self.word(0, l);
    }
    fn set_tree(&mut self, t: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&t.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, ty: u32) {
        self.word(16, ty);
        self.0[20..32].fill(0);
    }
    fn set_keypair(&mut self, i: u32) {
        self.word(20, i);
    }
    fn keypair(&self) -> u32 {
        self.get(20)
    }
    fn set_chain(&mut self, i: u32) {
        self.word(24, i);
    }
    fn set_tree_height(&mut self, i: u32) {
        self.word(24, i);
    }
    fn set_hash(&mut self, i: u32) {
        self.word(28, i);
    }
    fn set_tree_index(&mut self, i: u32) {
        self.word(28, i);
    }
    fn tree_index(&self) -> u32 {
        self.get(28)
    }
}

/// `base_2b` (FIPS 205 Algorithm 4): `out_len` big-endian b-bit digits.
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let (mut i, mut bits, mut total) = (0usize, 0usize, 0u64);
    (0..out_len)
        .map(|_| {
            while bits < b {
                total = (total << 8) | x[i] as u64;
                i += 1;
                bits += 8;
            }
            bits -= b;
            ((total >> bits) & ((1 << b) - 1)) as u32
        })
        .collect()
}

fn to_int(x: &[u8]) -> u64 {
    x.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64)
}

struct Verifier<'a> {
    p: Params,
    seed: &'a [u8],
    t: Transcript,
}

impl Verifier<'_> {
    fn f(&mut self, role: Role, adrs: &Adrs, x: &[u8]) -> Vec<u8> {
        let (seed, n) = (self.seed, self.p.n);
        self.t.hash(role, &[seed, &adrs.0, x], n)
    }

    /// One step up a Merkle tree from `node`, given its sibling (FORS and
    /// XMSS alike): the parent's index and the hash.
    fn climb(
        &mut self,
        role: Role,
        adrs: &mut Adrs,
        height: u32,
        node: &[u8],
        sib: &[u8],
    ) -> Vec<u8> {
        adrs.set_tree_height(height);
        let i = adrs.tree_index();
        if i.is_multiple_of(2) {
            adrs.set_tree_index(i / 2);
            self.f(role, adrs, &[node, sib].concat())
        } else {
            adrs.set_tree_index((i - 1) / 2);
            self.f(role, adrs, &[sib, node].concat())
        }
    }

    /// Algorithm 8: the WOTS+ public key a signature implies for `msg`.
    fn wots_pk(&mut self, sig: &[u8], msg: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let (n, len1, len2) = (self.p.n, self.p.len1(), self.p.len2());
        let mut digits = base_2b(msg, LG_W, len1);
        let csum: u32 = digits.iter().map(|&d| W - 1 - d).sum();
        let shift = (8 - (len2 * LG_W) % 8) % 8;
        let csum_bytes = ((csum << shift) as u16).to_be_bytes();
        digits.extend(base_2b(&csum_bytes, LG_W, len2));
        let mut ends = Vec::with_capacity(self.p.wots_len() * n);
        for (i, &d) in digits.iter().enumerate() {
            adrs.set_chain(i as u32);
            // Algorithm 5: steps d .. w − 1.
            let mut x = sig[i * n..(i + 1) * n].to_vec();
            for j in d..W - 1 {
                adrs.set_hash(j);
                x = self.f(Role::WotsChain, adrs, &x);
            }
            ends.extend(x);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(WOTS_PK);
        pk_adrs.set_keypair(adrs.keypair());
        self.f(Role::WotsPk, &pk_adrs, &ends)
    }

    /// Algorithm 11: the XMSS root a signature implies for `msg`.
    fn xmss_root(&mut self, idx: u32, sig: &[u8], msg: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let (n, len) = (self.p.n, self.p.wots_len());
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_keypair(idx);
        let mut node = self.wots_pk(&sig[..len * n], msg, adrs);
        adrs.set_type_and_clear(TREE);
        adrs.set_tree_index(idx);
        let auth = &sig[len * n..];
        for k in 0..self.p.hp {
            node = self.climb(
                Role::XmssNode,
                adrs,
                k as u32 + 1,
                &node,
                &auth[k * n..(k + 1) * n],
            );
        }
        node
    }

    /// Algorithm 17: the FORS public key a signature implies for `md`.
    fn fors_pk(&mut self, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> Vec<u8> {
        let (n, a, k) = (self.p.n, self.p.a, self.p.k);
        let indices = base_2b(md, a, k);
        let mut roots = Vec::with_capacity(k * n);
        for (i, &idx) in indices.iter().enumerate() {
            let part = &sig[i * (a + 1) * n..(i + 1) * (a + 1) * n];
            adrs.set_tree_height(0);
            adrs.set_tree_index(((i as u32) << a) + idx);
            let mut node = self.f(Role::ForsLeaf, adrs, &part[..n]);
            let auth = &part[n..];
            for j in 0..a {
                node = self.climb(
                    Role::ForsNode,
                    adrs,
                    j as u32 + 1,
                    &node,
                    &auth[j * n..(j + 1) * n],
                );
            }
            roots.extend(node);
        }
        let mut pk_adrs = *adrs;
        pk_adrs.set_type_and_clear(FORS_ROOTS);
        pk_adrs.set_keypair(adrs.keypair());
        self.f(Role::ForsPk, &pk_adrs, &roots)
    }
}

/// Verify an SLH-DSA-SHAKE signature on `msg` under the FIPS 205 context
/// string `ctx` (pure mode), recording every hash call. `None` if the
/// public key, signature or context has the wrong length; otherwise the
/// transcript, whose `valid` says whether the signature verifies.
pub fn verify(
    scheme: SigScheme,
    pk: &[u8],
    ctx: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Option<Transcript> {
    let p = Params::of(scheme)?;
    let n = p.n;
    if pk.len() != 2 * n || sig.len() != p.signature_len() || ctx.len() > 255 {
        return None;
    }
    let (seed, root) = pk.split_at(n);
    let mut v = Verifier {
        p,
        seed,
        t: Transcript::default(),
    };
    // Algorithm 24: M' = 0 ‖ |ctx| ‖ ctx ‖ M.
    let m_prime = [&[0u8, ctx.len() as u8][..], ctx, msg].concat();
    let r = &sig[..n];
    let digest =
        v.t.hash(Role::MessageDigest, &[r, seed, root, &m_prime], p.m);

    // Algorithm 20: split the digest.
    let md_len = (p.k * p.a).div_ceil(8);
    let tree_bits = p.h - p.hp;
    let tree_len = tree_bits.div_ceil(8);
    let leaf_len = p.hp.div_ceil(8);
    let md = &digest[..md_len];
    let mut idx_tree = to_int(&digest[md_len..md_len + tree_len]);
    if tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }
    let mut idx_leaf = (to_int(&digest[md_len + tree_len..md_len + tree_len + leaf_len])
        & ((1 << p.hp) - 1)) as u32;

    let fors_len = p.k * (1 + p.a) * n;
    let mut adrs = Adrs::default();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    let mut node = v.fors_pk(&sig[n..n + fors_len], md, &mut adrs);

    // Algorithm 13: up the hypertree.
    let xmss_len = (p.wots_len() + p.hp) * n;
    let ht = &sig[n + fors_len..];
    let mut adrs = Adrs::default();
    for j in 0..p.d {
        if j > 0 {
            idx_leaf = (idx_tree & ((1 << p.hp) - 1)) as u32;
            idx_tree >>= p.hp;
        }
        adrs.set_layer(j as u32);
        adrs.set_tree(idx_tree);
        node = v.xmss_root(
            idx_leaf,
            &ht[j * xmss_len..(j + 1) * xmss_len],
            &node,
            &mut adrs,
        );
    }
    v.t.valid = node == root;
    Some(v.t)
}
