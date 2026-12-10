//! The claim tool: Bitcoin keys (WIF and hex), snapshot files, finding a
//! key's snapshot entries in every format, and building claims consensus
//! accepts.

use bqpcoin::claim_tool::*;
use bqpcoin::snapshot::{
    BtcOutPoint, ClaimVariant, OutputKind, SnapshotOutput, build_snapshot, outputs_of_key,
    snapshot_root,
};
use bqpcoin::stark::secp256k1;
use bqpcoin::*;

/// The key and WIF encodings from the Bitcoin wiki's "Wallet import
/// format" page.
const WIKI_KEY: &str = "0c28fca386c7a227600b2fe50b7cae11ec86d3bf1fbe471be89827e19d72aa1d";
const WIKI_WIF: &str = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
const WIKI_WIF_COMPRESSED: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";

fn wiki_key() -> [u8; 32] {
    bqpcoin::hash::from_hex(WIKI_KEY)
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn keys_parse_from_wif_or_hex() {
    assert_eq!(decode_wif(WIKI_WIF), Some(wiki_key()));
    assert_eq!(decode_wif(WIKI_WIF_COMPRESSED), Some(wiki_key()));
    assert_eq!(parse_secret_key(WIKI_WIF), Some(wiki_key()));
    assert_eq!(parse_secret_key(WIKI_KEY), Some(wiki_key()));
    // A changed character breaks the checksum.
    let mut bad = WIKI_WIF.to_string();
    bad.replace_range(10..11, if &bad[10..11] == "a" { "b" } else { "a" });
    assert_eq!(decode_wif(&bad), None);
    assert_eq!(decode_wif("0OIl"), None, "not base58");
    // Scalars must be in [1, n).
    assert_eq!(parse_secret_key(&"00".repeat(32)), None);
    assert_eq!(parse_secret_key(&"ff".repeat(32)), None);
    assert_eq!(parse_secret_key("abcd"), None);
}

fn op(b: u8) -> BtcOutPoint {
    BtcOutPoint {
        txid: [b; 32],
        vout: b as u32,
    }
}

/// Every format of `k`'s outputs, plus another key's.
fn snapshot_for(k: &[u8; 32]) -> Vec<bqpcoin::snapshot::SnapshotEntry> {
    let mine = outputs_of_key(&secp256k1::public_key(k).unwrap()).unwrap();
    let other = outputs_of_key(&secp256k1::public_key(&[9; 32]).unwrap()).unwrap();
    let outputs: Vec<(BtcOutPoint, SnapshotOutput, Amount)> = mine
        .iter()
        .chain(&other)
        .enumerate()
        .map(|(i, o)| (op(i as u8 + 1), *o, (i as u64 + 1) * COIN))
        .collect();
    build_snapshot(&outputs, &[]).unwrap()
}

#[test]
fn a_key_finds_its_entries_in_every_format() {
    let k = wiki_key();
    let entries = snapshot_for(&k);
    assert_eq!(entries.len(), 8);
    let found = claimable(&entries, &k).unwrap();
    assert_eq!(found.len(), 4);
    let pk = secp256k1::public_key(&k).unwrap();
    let outs = outputs_of_key(&pk).unwrap();
    for c in &found {
        assert_eq!(entries[c.index], c.entry);
        assert!(c.variant.fits(c.entry.kind));
        let at = outs
            .iter()
            .position(|o| o.kind == c.entry.kind && o.hash == c.entry.hash)
            .unwrap();
        let expected = match at {
            0 | 2 => ClaimVariant::CompressedKey,
            1 => ClaimVariant::UncompressedKey,
            _ => ClaimVariant::NestedP2wpkh,
        };
        assert_eq!(c.variant, expected);
    }
    let kinds: Vec<OutputKind> = found.iter().map(|c| c.entry.kind).collect();
    for k in [OutputKind::P2pkh, OutputKind::P2wpkh, OutputKind::P2sh] {
        assert!(kinds.contains(&k));
    }
    // Another key finds only its own.
    assert_eq!(claimable(&entries, &[9; 32]).unwrap().len(), 4);
    assert_eq!(claimable(&entries, &[3; 32]).unwrap().len(), 0);
}

#[test]
fn snapshot_files_round_trip() {
    let entries = snapshot_for(&wiki_key());
    let bytes = encode_snapshot(&entries);
    assert_eq!(decode_snapshot(&bytes).unwrap(), entries);
    assert!(decode_snapshot(&bytes[1..]).is_err());
    assert!(decode_snapshot(&[bytes.clone(), vec![0]].concat()).is_err());
}

#[test]
fn claims_are_built_for_the_right_snapshot_and_accepted() {
    let k = wiki_key();
    let entries = snapshot_for(&k);
    let root = snapshot_root(&entries);
    let mut params = Params::regtest();
    params.snapshot_root = Some(root);
    let mut chain = Chain::new(params);
    let to = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f).primary_address();
    let found = claimable(&entries, &k).unwrap();
    let p2wpkh: Vec<Claimable> = found
        .iter()
        .copied()
        .filter(|c| c.entry.kind == OutputKind::P2wpkh)
        .collect();
    assert!(matches!(
        build_claims(
            chain.chain_id(),
            &Hash512([0; 64]),
            &entries,
            &p2wpkh,
            &k,
            to,
            1_000
        ),
        Err(ClaimToolError::WrongSnapshot)
    ));
    let value = p2wpkh[0].entry.value;
    assert!(matches!(
        build_claims(chain.chain_id(), &root, &entries, &p2wpkh, &k, to, value),
        Err(ClaimToolError::BelowFee(_))
    ));
    let txs = build_claims(chain.chain_id(), &root, &entries, &p2wpkh, &k, to, 1_000).unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].outputs[0].value, value - 1_000);
    assert_eq!(chain.check_transaction(&txs[0]), Ok(1_000));
    // Another key's proof doesn't claim this entry.
    let stolen = build_claims(
        chain.chain_id(),
        &root,
        &entries,
        &p2wpkh,
        &[9; 32],
        to,
        1_000,
    )
    .unwrap();
    assert!(chain.check_transaction(&stolen[0]).is_err());
}
