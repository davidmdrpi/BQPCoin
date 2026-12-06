//! Snapshot eligibility: a revealed public key exposes its outputs in every
//! format, not just the one that was spent.

use bqpcoin::snapshot::{Exposure, OutputKind, SnapshotOutput, classify, outputs_of_key};
use bqpcoin::stark::{secp256k1, sha256};
use sha2::Digest;

fn key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    bqpcoin::hash::tagged_xof("test key", &[&[seed]], &mut k);
    k[0] &= 0x7f;
    k
}

fn h160(b: &[u8]) -> [u8; 20] {
    ripemd::Ripemd160::digest(sha2::Sha256::digest(b)).into()
}

/// Both SEC1 encodings of k·G, from k256 (independent of this crate).
fn encodings(k: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    let pk = k256::SecretKey::from_slice(k).unwrap().public_key();
    (
        pk.to_encoded_point(true).as_bytes().to_vec(),
        pk.to_encoded_point(false).as_bytes().to_vec(),
    )
}

#[test]
fn multi_block_sha256_matches_sha2() {
    for len in (0..200).step_by(7).chain([55, 56, 63, 64, 65, 119, 120]) {
        let m: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
        assert_eq!(
            sha256::sha256(&m),
            <[u8; 32]>::from(sha2::Sha256::digest(&m)),
            "len {len}"
        );
    }
}

#[test]
fn public_keys_parse_in_both_encodings() {
    for seed in 0..4 {
        let k = key(seed);
        let (c, u) = encodings(&k);
        let from_c = secp256k1::parse_public_key(&c).unwrap();
        let from_u = secp256k1::parse_public_key(&u).unwrap();
        assert_eq!(from_c, from_u);
        assert_eq!(secp256k1::compress(&from_c).as_slice(), c);
        assert_eq!(secp256k1::uncompress(&from_c).as_slice(), u);
    }
    let (c, u) = encodings(&key(9));
    // An x-coordinate off the curve (x³ + 7 a non-residue), a bad prefix, a
    // y that doesn't match x, and a wrong length are all refused.
    let mut off = [0u8; 33];
    off[0] = 0x03;
    for (i, b) in off[1..].iter_mut().enumerate() {
        *b = (i as u8 + 1).wrapping_mul(29).wrapping_add(1);
    }
    assert!(secp256k1::parse_public_key(&off).is_none());
    let mut bad_prefix = c.clone();
    bad_prefix[0] = 0x05;
    assert!(secp256k1::parse_public_key(&bad_prefix).is_none());
    let mut bad_y = u.clone();
    bad_y[64] ^= 1;
    assert!(secp256k1::parse_public_key(&bad_y).is_none());
    assert!(secp256k1::parse_public_key(&c[..32]).is_none());
}

#[test]
fn a_key_determines_its_output_in_every_format() {
    let k = key(3);
    let (c, u) = encodings(&k);
    let mut script = vec![0x00, 0x14];
    script.extend(h160(&c));
    let expect = [
        (OutputKind::P2pkhCompressed, h160(&c)),
        (OutputKind::P2pkhUncompressed, h160(&u)),
        (OutputKind::P2wpkh, h160(&c)),
        (OutputKind::P2shP2wpkh, h160(&script)),
    ];
    for encoding in [&c, &u] {
        let got: Vec<(OutputKind, [u8; 20])> = outputs_of_key(encoding)
            .unwrap()
            .into_iter()
            .map(|o| (o.kind, o.hash))
            .collect();
        assert_eq!(got, expect);
    }
}

/// The PR #8 review's case: one key controls a legacy P2PKH output, which
/// was spent (revealing the key), and native P2WPKH and P2SH-P2WPKH outputs
/// that were never touched. All three are exposed, since anyone who saw the
/// spend can compute the private key. Another key's outputs are not.
#[test]
fn one_spent_output_exposes_the_keys_untouched_outputs() {
    let k = key(5);
    let (c, _) = encodings(&k);
    let kh = h160(&c);
    let mut script = vec![0x00, 0x14];
    script.extend(kh);
    let other = h160(&encodings(&key(6)).0);
    let outputs = [
        SnapshotOutput {
            kind: OutputKind::P2pkhCompressed,
            hash: kh,
        },
        SnapshotOutput {
            kind: OutputKind::P2wpkh,
            hash: kh,
        },
        SnapshotOutput {
            kind: OutputKind::P2shP2wpkh,
            hash: h160(&script),
        },
        SnapshotOutput {
            kind: OutputKind::P2wpkh,
            hash: other,
        },
    ];
    use Exposure::*;
    // The P2PKH spend revealed the compressed key.
    assert_eq!(
        classify(&outputs, &[&c]),
        [Exposed, Exposed, Exposed, Unexposed]
    );
    // Nothing revealed: all are claimable as unexposed.
    assert_eq!(classify(&outputs, &[]), [Unexposed; 4]);
    // A spend of an *uncompressed*-key P2PKH reveals the same point, and so
    // exposes the compressed-key formats too.
    let (_, u) = encodings(&k);
    assert_eq!(
        classify(&outputs, &[&u]),
        [Exposed, Exposed, Exposed, Unexposed]
    );
    // Malformed revealed bytes expose nothing.
    assert_eq!(classify(&outputs, &[&c[..20]]), [Unexposed; 4]);
}
