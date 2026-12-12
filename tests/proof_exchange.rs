//! Proofs made by one build, verified by another.
//!
//! Serial and parallel provers (`--features parallel`) must use the same
//! proof format and verification rules. Proofs are randomised (zero
//! knowledge needs fresh randomness each time), so the two builds never
//! produce the same bytes, and a round trip inside one build can't show
//! they agree. These tests are ignored in ordinary runs:
//! `scripts/cross_build_proofs.sh` runs `write_proof` in one build and
//! `verify_proof` in the other, both ways round.

use bqpcoin::stark::StarkProof;
use bqpcoin::stark::sha256::{prove_preimage, sha256_short, verify_preimage};

/// The public fixture: a 33-byte message (a compressed key's length, as in
/// HASH160) and a claim context.
fn fixture() -> (Vec<u8>, &'static [u8]) {
    let m = (0..33u8)
        .map(|i| i.wrapping_mul(31).wrapping_add(3))
        .collect();
    (m, b"snapshot outpoint || destination")
}

fn path() -> std::path::PathBuf {
    std::env::var_os("BQPCOIN_PROOF_FILE")
        .expect("set BQPCOIN_PROOF_FILE to the proof file's path")
        .into()
}

/// Written by `verify_proof` once every check has passed, so the script can
/// tell a verification that ran from a filter that matched no test.
fn marker() -> std::path::PathBuf {
    let mut p = path().into_os_string();
    p.push(".verified");
    p.into()
}

/// Prove the fixture with this build and write the proof's bytes.
#[test]
#[ignore = "run by scripts/cross_build_proofs.sh"]
fn write_proof() {
    let (m, context) = fixture();
    let proof = prove_preimage(&m, context).unwrap();
    std::fs::write(path(), proof.to_bytes()).unwrap();
}

/// Read a proof another build wrote, and verify it with this one. It must
/// also be refused for another context, and with any one of several bytes
/// flipped, so the other build's verifier rejects as well as accepts.
#[test]
#[ignore = "run by scripts/cross_build_proofs.sh"]
fn verify_proof() {
    let (m, context) = fixture();
    let bytes = std::fs::read(path()).unwrap();
    let proof = StarkProof::from_bytes(&bytes).unwrap();
    let digest = sha256_short(&m);
    verify_preimage(&digest, m.len(), context, &proof).unwrap();
    assert!(verify_preimage(&digest, m.len(), b"another destination", &proof).is_err());
    let n = bytes.len();
    for at in [n / 7, n / 3, n / 2, 2 * n / 3, n - 9] {
        let mut b = bytes.clone();
        b[at] ^= 0x01;
        let ok = StarkProof::from_bytes(&b)
            .map(|p| verify_preimage(&digest, m.len(), context, &p).is_ok())
            .unwrap_or(false);
        assert!(!ok, "a flipped bit at byte {at} of {n} was accepted");
    }
    std::fs::write(marker(), b"verified\n").unwrap();
}
