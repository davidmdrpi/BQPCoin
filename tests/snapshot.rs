//! The BTC snapshot: outputs from raw scripts, exposure (a revealed public
//! key exposes its outputs in every format, under either encoding), and
//! entries keyed by outpoint.

use bqpcoin::COIN;
use bqpcoin::snapshot::{
    BtcOutPoint, Exposure, OutputKind, SnapshotError, SnapshotOutput, build_snapshot, classify,
    outputs_exposed_by, outputs_of_key, snapshot_root,
};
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

/// Raw scripts.
fn p2pkh_script(h: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat()
}
fn p2wpkh_script(h: &[u8; 20]) -> Vec<u8> {
    [&[0x00, 0x14][..], h].concat()
}
fn p2sh_script(h: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], h, &[0x87]].concat()
}
fn output(script: &[u8]) -> SnapshotOutput {
    SnapshotOutput::from_script(script).unwrap()
}

#[test]
fn outputs_parse_from_raw_scripts() {
    let h = [9u8; 20];
    assert_eq!(
        output(&p2pkh_script(&h)),
        SnapshotOutput {
            kind: OutputKind::P2pkh,
            hash: h
        }
    );
    assert_eq!(
        output(&p2wpkh_script(&h)),
        SnapshotOutput {
            kind: OutputKind::P2wpkh,
            hash: h
        }
    );
    assert_eq!(
        output(&p2sh_script(&h)),
        SnapshotOutput {
            kind: OutputKind::P2sh,
            hash: h
        }
    );
    // Not snapshot outputs: P2TR, P2WSH, a truncated P2PKH, a bare key.
    for bad in [
        [&[0x51, 0x20][..], &[1; 32]].concat(),
        [&[0x00, 0x20][..], &[1; 32]].concat(),
        p2pkh_script(&h)[..24].to_vec(),
        encodings(&key(1)).0,
    ] {
        assert_eq!(SnapshotOutput::from_script(&bad), None);
    }
}

#[test]
fn a_key_determines_its_output_in_every_format() {
    let k = key(3);
    let (c, u) = encodings(&k);
    let mut script = vec![0x00, 0x14];
    script.extend(h160(&c));
    // P2PKH under both encodings: the script can't tell them apart.
    let expect = [
        (OutputKind::P2pkh, h160(&c)),
        (OutputKind::P2pkh, h160(&u)),
        (OutputKind::P2wpkh, h160(&c)),
        (OutputKind::P2sh, h160(&script)),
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

/// The PR #8 review's case, from raw scripts with no encoding labels: one
/// key controls a legacy P2PKH output, which was spent (revealing the key),
/// and P2WPKH and P2SH-P2WPKH outputs never touched. A second P2PKH output
/// pays the *uncompressed* key's hash. All four are exposed by either
/// encoding; another key's output is not.
#[test]
fn one_spent_output_exposes_the_keys_untouched_outputs() {
    let k = key(5);
    let (c, u) = encodings(&k);
    let kh = h160(&c);
    let mut script = vec![0x00, 0x14];
    script.extend(kh);
    let other = h160(&encodings(&key(6)).0);
    let outputs = [
        output(&p2pkh_script(&kh)),
        output(&p2wpkh_script(&kh)),
        output(&p2sh_script(&h160(&script))),
        output(&p2pkh_script(&h160(&u))),
        output(&p2wpkh_script(&other)),
    ];
    use Exposure::*;
    let exposed = [Exposed, Exposed, Exposed, Exposed, Unexposed];
    assert_eq!(classify(&outputs, &[&c]), exposed);
    assert_eq!(classify(&outputs, &[&u]), exposed);
    assert_eq!(classify(&outputs, &[]), [Unexposed; 5]);
    // Malformed revealed bytes expose nothing.
    assert_eq!(classify(&outputs, &[&c[..20]]), [Unexposed; 5]);
}

fn op(b: u8, vout: u32) -> BtcOutPoint {
    BtcOutPoint {
        txid: [b; 32],
        vout,
    }
}

/// One BTC output, one entry: a duplicated outpoint is refused. Two
/// distinct outputs paying the same script and amount are two entries,
/// with different nullifiers. The order of the input doesn't change the
/// root.
#[test]
fn snapshot_entries_are_keyed_by_outpoint() {
    let o = output(&p2wpkh_script(&[4; 20]));
    let dup = [(op(1, 0), o, COIN), (op(1, 0), o, COIN)];
    assert_eq!(
        build_snapshot(&dup, &[]),
        Err(SnapshotError::DuplicateOutpoint(op(1, 0)))
    );
    let twins = [
        (op(2, 1), o, COIN),
        (op(2, 0), o, COIN),
        (op(1, 7), o, COIN),
    ];
    let entries = build_snapshot(&twins, &[]).unwrap();
    assert_eq!(entries.len(), 3);
    let nullifiers: std::collections::HashSet<_> = entries.iter().map(|e| e.nullifier()).collect();
    assert_eq!(nullifiers.len(), 3);
    // Ordered by outpoint, so any input order gives the same root.
    assert_eq!(
        entries.iter().map(|e| e.outpoint).collect::<Vec<_>>(),
        [op(1, 7), op(2, 0), op(2, 1)]
    );
    let mut shuffled = twins;
    shuffled.reverse();
    assert_eq!(
        snapshot_root(&build_snapshot(&shuffled, &[]).unwrap()),
        snapshot_root(&entries)
    );
    // The nullifier depends on the outpoint alone.
    let mut other = entries[0];
    other.value += 1;
    other.hash = [5; 20];
    assert_eq!(other.nullifier(), entries[0].nullifier());
    assert_ne!(other.leaf(), entries[0].leaf());
}

/// n − k, from k256 (independent of this crate).
fn negated(k: &[u8; 32]) -> [u8; 32] {
    use k256::elliptic_curve::PrimeField;
    let s = k256::Scalar::from_repr((*k).into()).unwrap();
    (-s).to_repr().into()
}

/// The script of each format for the key k·G, from k256, sha2 and ripemd.
fn scripts_of(k: &[u8; 32]) -> Vec<Vec<u8>> {
    let (c, u) = encodings(k);
    let redeem = [&[0x00, 0x14][..], &h160(&c)].concat();
    vec![
        [&[0x76, 0xa9, 0x14][..], &h160(&c), &[0x88, 0xac]].concat(),
        [&[0x76, 0xa9, 0x14][..], &h160(&u), &[0x88, 0xac]].concat(),
        [&[0x00, 0x14][..], &h160(&c)].concat(),
        [&[0xa9, 0x14][..], &h160(&redeem), &[0x87]].concat(),
    ]
}

/// A key revealed x-only (a Taproot output key, or an internal key from a
/// script-path spend) exposes the outputs of both points with that x:
/// k·G and (n − k)·G, whose encodings, and so whose hashes, differ. So
/// does a key revealed in SEC1 form, since recovering k gives n − k.
#[test]
fn a_revealed_key_exposes_both_parities_in_every_encoding() {
    let k = key(21);
    let neg = negated(&k);
    let (c, u) = encodings(&k);
    let (nc, _) = encodings(&neg);
    let x_only: [u8; 32] = c[1..].try_into().unwrap();
    assert_eq!(&nc[1..], &x_only[..], "same x");
    assert_ne!(c[0], nc[0], "opposite parity");
    // Eight outputs (four formats, two points). Compressed-key P2PKH and
    // P2WPKH share a hash, so each point has three hashes, and the two
    // points' hashes are disjoint: the negation is a different key.
    let outputs: Vec<SnapshotOutput> = scripts_of(&k)
        .into_iter()
        .chain(scripts_of(&neg))
        .map(|s| output(&s))
        .collect();
    let hashes = |os: &[SnapshotOutput]| -> std::collections::HashSet<[u8; 20]> {
        os.iter().map(|o| o.hash).collect()
    };
    assert_eq!(hashes(&outputs[..4]).len(), 3);
    assert!(hashes(&outputs[..4]).is_disjoint(&hashes(&outputs[4..])));
    // Another key's outputs stay unexposed throughout.
    let bystander: Vec<SnapshotOutput> = scripts_of(&key(22)).iter().map(|s| output(s)).collect();
    let all: Vec<SnapshotOutput> = outputs.iter().chain(&bystander).copied().collect();
    for revealed in [&x_only[..], &c, &u, &nc] {
        let got = classify(&all, &[revealed]);
        assert!(
            got[..8].iter().all(|e| *e == Exposure::Exposed),
            "{} bytes",
            revealed.len()
        );
        assert!(got[8..].iter().all(|e| *e == Exposure::Unexposed));
        assert_eq!(
            outputs_exposed_by(revealed)
                .unwrap()
                .into_iter()
                .collect::<std::collections::HashSet<_>>(),
            outputs.iter().copied().collect()
        );
    }
    // The snapshot builder leaves all eight out.
    let triples: Vec<_> = all
        .iter()
        .enumerate()
        .map(|(i, o)| {
            (
                BtcOutPoint {
                    txid: [3; 32],
                    vout: i as u32,
                },
                *o,
                COIN,
            )
        })
        .collect();
    let entries = build_snapshot(&triples, &[&x_only]).unwrap();
    assert_eq!(entries.len(), bystander.len());
    assert!(entries.iter().all(|e| e.outpoint.vout >= 8));
    // An x-only value that isn't a curve x-coordinate reveals nothing.
    let mut off = [0u8; 32];
    off[31] = 5; // 5³ + 7 = 132 is not a square mod p
    assert!(secp256k1::parse_public_key(&[&[0x02], &off[..]].concat()).is_none());
    assert_eq!(outputs_exposed_by(&off), None);
    assert!(
        classify(&all, &[&off])
            .iter()
            .all(|e| *e == Exposure::Unexposed)
    );
}
