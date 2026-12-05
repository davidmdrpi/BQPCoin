//! Hybrid key encapsulation for the P2P transport:
//! FrodoKEM-976-SHAKE (plain LWE) combined with HQC-192 (quasi-cyclic codes).
//!
//! The session secret stays secure as long as **either** KEM holds. The
//! two rest on unrelated problems: unstructured LWE, and syndrome decoding
//! of quasi-cyclic codes. Only the transport uses these KEMs; consensus
//! never depends on them.
//!
//! Combiner:
//!
//! ```text
//! K = SHAKE256("BQPCOIN/p2p-kem/v1", ss_frodo ‖ ss_hqc ‖ ct_frodo ‖ ct_hqc ‖ pk_frodo ‖ pk_hqc)
//! ```
//!
//! Binding both ciphertexts and both public keys makes the combined KEM
//! IND-CCA secure whenever one component is: an attacker who breaks one
//! KEM still can't maul its ciphertext without changing `K`.

use crate::hash::{Hash512, tagged_hash};
use frodo_kem_rs::Algorithm;
use hqc_kem::{Hqc192, Hqc192Params, HqcParams};

const FRODO: Algorithm = Algorithm::FrodoKem976Shake;
type HqcEk = hqc_kem::EncapsulationKey<Hqc192Params>;
type HqcDk = hqc_kem::DecapsulationKey<Hqc192Params>;
type HqcCt = hqc_kem::Ciphertext<Hqc192Params>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KemError {
    BadLength,
    Frodo,
    Hqc,
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for KemError {}

/// Serialized hybrid public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub frodo: Vec<u8>,
    pub hqc: Vec<u8>,
}

/// Serialized hybrid ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridCiphertext {
    pub frodo: Vec<u8>,
    pub hqc: Vec<u8>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

fn random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

/// An ephemeral hybrid key pair, used for exactly one handshake. The
/// secret halves are zeroised on drop by the underlying crates.
pub struct EphemeralKeyPair {
    frodo_dk: frodo_kem_rs::DecryptionKey,
    hqc_dk: HqcDk,
    public: HybridPublicKey,
}

impl EphemeralKeyPair {
    pub fn generate() -> Self {
        let seed = random_vec(FRODO.params().key_seed_length);
        let (frodo_ek, frodo_dk) = FRODO
            .generate_keypair_from_seed(&seed)
            .expect("seed length from params");
        let (hqc_ek, hqc_dk) = Hqc192::generate_key_deterministic(&random::<32>());
        EphemeralKeyPair {
            frodo_dk,
            hqc_dk,
            public: HybridPublicKey {
                frodo: frodo_ek.as_ref().to_vec(),
                hqc: hqc_ek.as_ref().to_vec(),
            },
        }
    }

    pub fn public(&self) -> &HybridPublicKey {
        &self.public
    }

    /// Recover the combined secret. Both component KEMs use implicit
    /// rejection, so a malformed-but-well-sized ciphertext yields an
    /// unrelated secret rather than an error. The mismatch then surfaces
    /// as an AEAD failure, with no decryption-failure oracle.
    pub fn decapsulate(&self, ct: &HybridCiphertext) -> Result<Hash512, KemError> {
        let fct = FRODO
            .ciphertext_from_bytes(&ct.frodo)
            .map_err(|_| KemError::BadLength)?;
        let hct = HqcCt::try_from(&ct.hqc[..]).map_err(|_| KemError::BadLength)?;
        let (fss, _msg) = self
            .frodo_dk
            .decapsulate(&fct)
            .map_err(|_| KemError::Frodo)?;
        let hss = self.hqc_dk.decapsulate(&hct);
        Ok(combine(fss.as_ref(), hss.as_ref(), ct, &self.public))
    }
}

/// Encapsulate to a peer's ephemeral hybrid public key.
pub fn encapsulate(pk: &HybridPublicKey) -> Result<(HybridCiphertext, Hash512), KemError> {
    let fek = FRODO
        .encryption_key_from_bytes(&pk.frodo)
        .map_err(|_| KemError::BadLength)?;
    let hek = HqcEk::try_from(&pk.hqc[..]).map_err(|_| KemError::BadLength)?;
    let p = FRODO.params();
    let (fct, fss) = FRODO
        .encapsulate(
            &fek,
            random_vec(p.message_length),
            random_vec(p.salt_length),
        )
        .map_err(|_| KemError::Frodo)?;
    let (hct, hss) = hek
        .encapsulate_deterministic(&random_vec(Hqc192Params::params().k), &random::<16>())
        .map_err(|_| KemError::Hqc)?;
    let ct = HybridCiphertext {
        frodo: fct.as_ref().to_vec(),
        hqc: hct.as_ref().to_vec(),
    };
    let k = combine(fss.as_ref(), hss.as_ref(), &ct, pk);
    Ok((ct, k))
}

fn combine(fss: &[u8], hss: &[u8], ct: &HybridCiphertext, pk: &HybridPublicKey) -> Hash512 {
    let lens: Vec<u8> = [
        fss.len(),
        hss.len(),
        ct.frodo.len(),
        ct.hqc.len(),
        pk.frodo.len(),
        pk.hqc.len(),
    ]
    .iter()
    .flat_map(|l| (*l as u32).to_le_bytes())
    .collect();
    tagged_hash(
        "BQPCOIN/p2p-kem/v1",
        &[&lens, fss, hss, &ct.frodo, &ct.hqc, &pk.frodo, &pk.hqc],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_sizes() {
        let kp = EphemeralKeyPair::generate();
        let (ct, k1) = encapsulate(kp.public()).unwrap();
        assert_eq!(kp.decapsulate(&ct).unwrap(), k1);
        assert_eq!(kp.public().frodo.len(), 15_632);
        // FrodoKEM-976 (salted variant): 15,744 B + 48 B salt.
        assert_eq!(ct.frodo.len(), 15_792);
        assert_eq!(kp.public().hqc.len(), 4_514);
        assert_eq!(ct.hqc.len(), 8_978);
    }

    #[test]
    fn tampering_either_component_changes_the_secret() {
        let kp = EphemeralKeyPair::generate();
        let (ct, k) = encapsulate(kp.public()).unwrap();
        let mut a = ct.clone();
        a.frodo[100] ^= 1;
        assert_ne!(kp.decapsulate(&a).unwrap(), k);
        let mut b = ct.clone();
        b.hqc[100] ^= 1;
        assert_ne!(kp.decapsulate(&b).unwrap(), k);
        let mut c = ct;
        c.hqc.pop();
        assert_eq!(kp.decapsulate(&c), Err(KemError::BadLength));
    }

    #[test]
    fn wrong_keypair_gets_different_secret() {
        let a = EphemeralKeyPair::generate();
        let b = EphemeralKeyPair::generate();
        let (ct, k) = encapsulate(a.public()).unwrap();
        assert_ne!(b.decapsulate(&ct).unwrap(), k);
    }
}
