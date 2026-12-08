//! LMS (RFC 8554, SP 800-208): the generic algorithms against RFC 8554's
//! test vectors (SHA-256), and the SHAKE256/192 parameter set BQPCoin
//! uses against an independent implementation (`hbs-lms`), both ways.

use bqpcoin::lms::{self, LmsHash, Params, SHAKE_N24_H10_W8, Shake256_192, SigningKey};
use sha2::Digest;
use std::sync::OnceLock;

struct Sha256;

impl LmsHash for Sha256 {
    const N: usize = 32;
    fn digest(parts: &[&[u8]]) -> Vec<u8> {
        let mut h = sha2::Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().to_vec()
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// RFC 8554's typecodes for SHA-256 (n = 32).
fn sha256_params(h: u32, w: u32) -> Params {
    let lms_type = match h {
        5 => 5,
        10 => 6,
        _ => unreachable!(),
    };
    let ots_type = match w {
        1 => 1,
        2 => 2,
        4 => 3,
        8 => 4,
        _ => unreachable!(),
    };
    Params {
        lms_type,
        ots_type,
        h,
        w,
        n: 32,
    }
}

/// The chain counts p of RFC 8554 Table 1 and SP 800-208 Table 1.
#[test]
fn chain_counts_match_the_standards() {
    for (w, p32, p24) in [(1, 265, 200), (2, 133, 101), (4, 67, 51), (8, 34, 26)] {
        let base = Params {
            lms_type: 0,
            ots_type: 0,
            h: 5,
            w,
            n: 32,
        };
        assert_eq!(base.p(), p32, "n = 32, w = {w}");
        assert_eq!(Params { n: 24, ..base }.p(), p24, "n = 24, w = {w}");
    }
    let p = SHAKE_N24_H10_W8;
    assert_eq!((p.lms_type, p.ots_type), (0x15, 0x10));
    assert_eq!(p.public_key_len(), 48);
    assert_eq!(p.ots_signature_len(), 4 + 24 * 27);
    assert_eq!(p.signature_len(), 900);
}

/// RFC 8554 Appendix F, Test Case 2: both trees' public keys from their
/// seeds (Appendix A key derivation), and the leaf-level signature, byte
/// for byte.
#[test]
fn rfc8554_test_case_2() {
    // Top level: LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4.
    let top = SigningKey::<Sha256>::new(
        sha256_params(10, 4),
        hex("d08fabd4a2091ff0a8cb4ed834e74534").try_into().unwrap(),
        &hex("558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439"),
    );
    assert_eq!(
        top.public_key()[24..],
        hex("32a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e")[..]
    );
    // Leaf level: LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8, signing at q = 4.
    let params = sha256_params(5, 8);
    let key = SigningKey::<Sha256>::new(
        params,
        hex("215f83b7ccb9acbcd08db97b0d04dc2b").try_into().unwrap(),
        &hex("a1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547"),
    );
    let pk = key.public_key();
    assert_eq!(
        pk[24..],
        hex("a1cd035833e0e90059603f26e07ad2aad152338e7a5e5984bcd5f7bb4eba40b7")[..]
    );
    let msg = b"The enumeration in the Constitution, of certain rights, shall not be construed to deny or disparage others retained by the people.\n";
    let c = hex("0eb1ed54a2460d512388cad533138d240534e97b1e82d33bd927d201dfc24ebb");
    let expected = hex(
        "00000004000000040eb1ed54a2460d512388cad533138d240534e97b1e82d33bd927d201dfc24ebb11b3649023696f85150b189e50c00e98850ac343a77b3638319c347d7310269d3b7714fa406b8c35b021d54d4fdada7b9ce5d4ba5b06719e72aaf58c5aae7aca057aa0e2e74e7dcfd17a0823429db62965b7d563c57b4cec942cc865e29c1dad83cac8b4d61aacc457f336e6a10b66323f5887bf3523dfcadee158503bfaa89dc6bf59daa82afd2b5ebb2a9ca6572a6067cee7c327e9039b3b6ea6a1edc7fdc3df927aade10c1c9f2d5ff446450d2a3998d0f9f6202b5e07c3f97d2458c69d3c8190643978d7a7f4d64e97e3f1c4a08a7c5bc03fd55682c017e2907eab07e5bb2f190143475a6043d5e6d5263471f4eecf6e2575fbc6ff37edfa249d6cda1a09f797fd5a3cd53a066700f45863f04b6c8a58cfd341241e002d0d2c0217472bf18b636ae547c1771368d9f317835c9b0ef430b3df4034f6af00d0da44f4af7800bc7a5cf8a5abdb12dc718b559b74cab9090e33cc58a955300981c420c4da8ffd67df540890a062fe40dba8b2c1c548ced22473219c534911d48ccaabfb71bc71862f4a24ebd376d288fd4e6fb06ed8705787c5fedc813cd2697e5b1aac1ced45767b14ce88409eaebb601a93559aae893e143d1c395bc326da821d79a9ed41dcfbe549147f71c092f4f3ac522b5cc57290706650487bae9bb5671ecc9ccc2ce51ead87ac01985268521222fb9057df7ed41810b5ef0d4f7cc67368c90f573b1ac2ce956c365ed38e893ce7b2fae15d3685a3df2fa3d4cc098fa57dd60d2c9754a8ade980ad0f93f6787075c3f680a2ba1936a8c61d1af52ab7e21f416be09d2a8d64c3d3d8582968c2839902229f85aee297e717c094c8df4a23bb5db658dd377bf0f4ff3ffd8fba5e383a48574802ed545bbe7a6b4753533353d73706067640135a7ce517279cd683039747d218647c86e097b0daa2872d54b8f3e5085987629547b830d8118161b65079fe7bc59a99e9c3c7380e3e70b7138fe5d9be2551502b698d09ae193972f27d40f38dea264a0126e637d74ae4c92a6249fa103436d3eb0d4029ac712bfc7a5eacbdd7518d6d4fe903a5ae65527cd65bb0d4e9925ca24fd7214dc617c150544e423f450c99ce51ac8005d33acd74f1bed3b17b7266a4a3bb86da7eba80b101e15cb79de9a207852cf91249ef480619ff2af8cabca83125d1faa94cbb0a03a906f683b3f47a97c871fd513e510a7a25f283b196075778496152a91c2bf9da76ebe089f4654877f2d586ae7149c406e663eadeb2b5c7e82429b9e8cb4834c83464f079995332e4b3c8f5a72bb4b8c6f74b0d45dc6c1f79952c0b7420df525e37c15377b5f0984319c3993921e5ccd97e097592064530d33de3afad5733cbe7703c5296263f77342efbf5a04755b0b3c997c4328463e84caa2de3ffdcd297baaaacd7ae646e44b5c0f16044df38fabd296a47b3a838a913982fb2e370c078edb042c84db34ce36b46ccb76460a690cc86c302457dd1cde197ec8075e82b393d542075134e2a17ee70a5e187075d03ae3c853cff60729ba4000000054de1f6965bdabc676c5a4dc7c35f97f82cb0e31c68d04f1dad96314ff09e6b3de96aeee300d1f68bf1bca9fc58e4032336cd819aaf578744e50d1357a0e4286704d341aa0a337b19fe4bc43c2e79964d4f351089f2e0e41c7c43ae0d49e7f404b0f75be80ea3af098c9752420a8ac0ea2bbb1f4eeba05238aef0d8ce63f0c6e5e4041d95398a6f7f3e0ee97cc1591849d4ed236338b147abde9f51ef9fd4e1c1",
    );
    let sig = key.sign_with_randomizer(4, msg, &c).unwrap();
    assert_eq!(sig, expected);
    assert!(lms::verify_with::<Sha256>(&params, &pk, msg, &expected));
    assert!(!lms::verify_with::<Sha256>(
        &params,
        &pk,
        b"another message",
        &expected
    ));
}

/// BQPCoin's parameter set, one key for the tests that follow.
fn shake_key() -> &'static SigningKey<Shake256_192> {
    static K: OnceLock<SigningKey<Shake256_192>> = OnceLock::new();
    K.get_or_init(|| SigningKey::new(SHAKE_N24_H10_W8, [7; 16], &[9; 24]))
}

/// hbs-lms uses RFC 8554's typecodes for every hash (H10 = 6, W8 = 4); LMS
/// never hashes a typecode, so only the encodings differ. Wrap ours as a
/// one-level HSS key and signature, in its typecodes.
fn to_hbs(pk: &[u8], sig: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let swap = |b: &mut [u8], at: usize, from: u32, to: u32| {
        assert_eq!(b[at..at + 4], from.to_be_bytes());
        b[at..at + 4].copy_from_slice(&to.to_be_bytes());
    };
    let mut pk = pk.to_vec();
    swap(&mut pk, 0, 0x15, 6);
    swap(&mut pk, 4, 0x10, 4);
    let mut sig = sig.to_vec();
    swap(&mut sig, 4, 0x10, 4);
    let at = 4 + SHAKE_N24_H10_W8.ots_signature_len();
    swap(&mut sig, at, 0x15, 6);
    (
        [&1u32.to_be_bytes()[..], &pk].concat(),
        [&0u32.to_be_bytes()[..], &sig].concat(),
    )
}

#[test]
fn shake_signatures_verify_under_an_independent_implementation() {
    let key = shake_key();
    let pk = key.public_key();
    for q in [0, 1, 513, 1023] {
        let msg = format!("message {q}");
        let sig = key.sign(q, msg.as_bytes()).unwrap();
        assert_eq!(lms::signature_leaf(&sig), Some(q));
        assert!(lms::verify(&pk, msg.as_bytes(), &sig), "ours, q = {q}");
        let (hpk, hsig) = to_hbs(&pk, &sig);
        assert!(
            hbs_lms::verify::<hbs_lms::Shake256_192>(msg.as_bytes(), &hsig, &hpk).is_ok(),
            "hbs-lms, q = {q}"
        );
        assert!(hbs_lms::verify::<hbs_lms::Shake256_192>(b"other", &hsig, &hpk).is_err());
    }
    assert!(key.sign(1024, b"m").is_none());
}

#[test]
fn an_independent_implementations_signature_verifies_here() {
    use hbs_lms::signature::SignerMut;
    let params = [hbs_lms::HssParameter::<hbs_lms::Shake256_192>::new(
        hbs_lms::LmotsAlgorithm::LmotsW8,
        hbs_lms::LmsAlgorithm::LmsH10,
    )];
    let seed = hbs_lms::Seed::from([5u8; 32]);
    let (mut sk, vk) = hbs_lms::keygen::<hbs_lms::Shake256_192>(&params, &seed, None).unwrap();
    let msg = b"signed elsewhere";
    let hsig = sk.try_sign(msg).unwrap();
    let (hpk, hsig) = (vk.as_slice().to_vec(), hsig.as_ref().to_vec());
    // Unwrap the one-level HSS encoding and restore SP 800-208's typecodes.
    let mut pk = hpk[4..].to_vec();
    pk[..8].copy_from_slice(&[0, 0, 0, 0x15, 0, 0, 0, 0x10]);
    let mut sig = hsig[4..].to_vec();
    sig[4..8].copy_from_slice(&0x10u32.to_be_bytes());
    let at = 4 + SHAKE_N24_H10_W8.ots_signature_len();
    sig[at..at + 4].copy_from_slice(&0x15u32.to_be_bytes());
    assert!(lms::verify(&pk, msg, &sig));
    assert!(!lms::verify(&pk, b"not signed", &sig));
}

/// Any change to the public key, the message or any field of the signature
/// is rejected, as are wrong lengths.
#[test]
fn tampering_is_rejected() {
    let key = shake_key();
    let pk = key.public_key();
    let msg = b"pay 5 to bob";
    let sig = key.sign(77, msg).unwrap();
    assert!(lms::verify(&pk, msg, &sig));
    let ots_end = 4 + SHAKE_N24_H10_W8.ots_signature_len();
    for (what, at) in [
        ("q", 3),
        ("OTS typecode", 7),
        ("C", 9),
        ("first chain value", 4 + 4 + 24 + 1),
        ("last chain value", ots_end - 1),
        ("LMS typecode", ots_end + 3),
        ("first path node", ots_end + 4),
        ("last path node", sig.len() - 1),
    ] {
        let mut bad = sig.clone();
        bad[at] ^= 1;
        assert!(!lms::verify(&pk, msg, &bad), "{what}");
    }
    for at in [3, 7, 10, 30, 47] {
        let mut bad = pk.clone();
        bad[at] ^= 1;
        assert!(!lms::verify(&bad, msg, &sig), "public key byte {at}");
    }
    assert!(!lms::verify(&pk, b"pay 6 to bob", &sig));
    assert!(!lms::verify(&pk, msg, &sig[..sig.len() - 1]));
    assert!(!lms::verify(&pk, msg, &[&sig[..], &[0]].concat()));
    assert!(!lms::verify(&pk[..47], msg, &sig));
    // A leaf number past the tree.
    let mut past = sig.clone();
    past[..4].copy_from_slice(&1024u32.to_be_bytes());
    assert!(!lms::verify(&pk, msg, &past));
    // Signing is deterministic per leaf; different leaves differ.
    assert_eq!(key.sign(77, msg).unwrap(), sig);
    assert_ne!(key.sign(78, msg).unwrap()[4..], sig[4..]);
}
