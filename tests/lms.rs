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

// NIST ACVP LMS-sigVer-1.0, test group 41: LMS_SHAKE_M24_H5 /
// LMOTS_SHAKE_N24_W1 (SHAKE256/192), test cases 164 (accept) and 163
// (reject: "modify message"). From NIST's ACVP-Server
// gen-val/json-files/LMS-sigVer-1.0/internalProjection.json, as vendored
// in the oxicrypt-lms crate's kat.rs.
const ACVP_PK: &[&str] = &[
    "000000140000000d8028bc4b8f025dced0a9ebd827920dcd7b91895f267ef13b4efdfc3859f43211f54eec2fd9eb1e0f",
];
const ACVP_ACCEPT_MSG: &[&str] = &[
    "3b25d934a7c22b6b68a99f2d23117c7a0c5cfc451f6a378679f1ab4864ea4df220ad7142de0defe6b4e2cac745fa83e7",
    "6471fb78835447ad68b74197a9e04e3370e428a6f8e1ec07d580996617a03eba895428b21dbdd649546924ca15c4674e",
    "49e16783b50c3b8d2419355a9d9c178d82565c102e9714d867deb3336e10210a",
];
const ACVP_ACCEPT_SIG: &[&str] = &[
    "000000060000000de707a752ca36c9f9ade7e5ef6b68656d9c617eba2875a9425e1e65d613c13e61d84ff8f32d1049bc",
    "55676ceaba4a7a482fb415146c30479e599877676638ae9c8b340baab022f82881d294fa044115ae5d82d914dd0fc643",
    "c7788ebb8e19c8b9f78b649c7b3ddabe42dc54cbb7137fba72036a44c2e22ab608ee92f37285b989bb4151d14c03c4fe",
    "92518107144c4fd230cf2ebec2b8d19d6604b53f110cd79a811448ab9c8e49e0050203e8e3a67e891bf745e1e24f0009",
    "05c49ae58b2ab4cea6fb53785a9c6cdf99a85d6be61b892ea63e1432d07abe1e09b9077fe307826bed2f6e8d69c4231d",
    "b27b90cfc68e92bf9b09ef66ae52017092ce1a3ba9baaac5a750127c96f887e33fe4c057add0d006379b58b0823c215b",
    "fe88c265a66d5bfa63d88b6c0a529e68f1fd260a2044c8b1ab16873edf8caf6b7a745e90c0682d2c14ac13ddd339b681",
    "7efae0d9c8128fa1a09b51364755ce25d8adf9ac91e2c24c8ab183351b06ee02944186876f23e534e2e1e5ebed8ac2ad",
    "8e7481d010a31db4f8366cb61a26a466e153b1640dbe23a2ad14eacd520c3fec803a0b571861ccfae28ee97fbc9267a1",
    "c81aa31d2522be49728b332977e2e6b307bb7b64b7cf7c3c3cf724729f386869b85713395828fd7b9ba6b73830b52647",
    "ac6dbd838e53301adf2a1705708b2c1d0239ca221274bd8d4499c15079d875051b6a62ba59c60c8655d591249651ab7f",
    "e88812691a3d0d80d4e962e6dea64cdb3c8b1873a2fb0b790c67745105e4f20fd3bbb45dfe10fec6a2ff56862a821b10",
    "a4c065dc6d2fb108a10d18527ef8b7b77eef9d3452502945c002b55777d0f1c2ebb7bcbb867dc6691a415294fe142758",
    "ec9c5416f2a96dae913c4c826960350ab487b3e3ca2c2a3c0a1e11c1cd46155fd04138c7273df07ee96bafe8403457bb",
    "a13b5dc3e2738abc32f562f8632516fae6053f23bf85f9199a97e28cecbb094e48c0896e83fbd951c75848e50931bb49",
    "438069d069ef10ad861964022c0839d22ba5e1266fff84cf2ef814b32b6fd6b72079661ff094ef9fcb2466c24fbaa5b3",
    "8a9a19053653881cdc444cc8d19d25c03a8e17139b2e7799708e66a830ed5bdcf05d6ee5aee1020c37e0406f65986377",
    "6acc0995335e720d3fd1081a8550496839a8ab7ccf8e22c70ea6859cebf21c4b64546b1f83a556bd9933a62d6a049427",
    "01889dde0a82107d4f1ad212fe7e9fcf6a63d67ec2e6ad89aa3534587e8cd5f876feb6f8064a5c9958de99f3feca5863",
    "71822c698030067eef326e059229dea9db78b1911f45775dc5d1bda29b1f06ea06f07aef3db0a81fba0c1b5c96cdc4b1",
    "b0ee0747ce2d43585903629041f8399195ade6bcc005dd54a65fd0f4aefecef170cff81925bc92a8917a5c6c9234cc7a",
    "18340ff73e80c7036003a00476843fe8e6f2a9b6535205a36c280e4ee0b92b11cb451b88b1d3329307599ab3f0930aa4",
    "8d7e9ba2c6aa2967fe53e325ab0208c8afec4c754a645b3d9f954db36d2d19d820c9bdd3c673cb2f173f8b37d0f6c987",
    "64917fd0804b124a09c39f3176b7a87dd451f93e29936b1b6e808a04797b4fb0b30c94c733b9c080c5aef7a77530c84d",
    "c31ea9a8560050039152e42ea5060c73399e2ee3e2b66043500327f39eb00e95c161343a34428ea654050001e1f84d66",
    "1d9dfee300fe44e1b5ff39e5e6fdd98ba5107df30d13426ffea6cda0524c14940ed465a250b3f254e2fa80a0b0ca61b6",
    "64cbc2146b520c75d458c2a59d3c7a2b6e6b9c2ec6ae23ec9a77cd9497cb7d2577c47fb065b4f034de7be1857b13150b",
    "6700d57fc945580aa970f5cbde3b4981c01bd3e8d3ba392f3fef98d6614993acf6786263ed1e7ab3b7ac92580ee6242e",
    "5b5d1f3f6cf186710b9bd7a0aa2f5e347ae9fbe18b5ceb466cfd7e8b290a307b850ef19d72a8d4e52acf3d72817e212f",
    "31e72dc96e4cd49948746e65f424ee1027c1bb536e56feda63d9f3caf8728eccc0a25af6e4ef348ef16a0eadb12cabd3",
    "e32dc29dd7867fed3f1570a5d3b45ff56dc72218331be8bc90b5af4f6b925e0bbeb7d5bd6dbc1f3421416b11144be42b",
    "6203ee0bddeed1b4f21a8854a72044139aa82bbdd3eb3fb209fd2efc863664fa70dc13da0ad259e695c21a8c45a8f3c0",
    "9eb903a80a641a3d9ca1500e94c212c3bdf8e635eb806e42c7bcab58d1e6945ceb034e092e2e135a48d4e0bc25f24051",
    "52cf124557e947de4a851c03c7cd12e91ee07516b83be05b97fe8ba42927235a86c3a052faecc0d3139d88a178712d04",
    "dbb6287f68dcc782086d4e937eada63085f720e8c16c56c88858b2c3bc1df93fc56c159bcf9512603cda3db29b4aa2b2",
    "79d814b6c4189f52e8c44260a6ab190e1d611203e7cc631ca6ce845e2c42306ec222abccd9b7e19db0aa0402e4514a17",
    "d2d5fb16e987935570173a848ae60e16456d18af25ff600b5b12d77234f288938e04867f6d4b22ee8d0d09e753340db1",
    "ea382bee4d6c97774993ba9f0c778a66bce8a4b1caef7da66008795c60f51fa1e298dc3d6c540b491d8179431b03546e",
    "a2e964e74cb1e9774ee8c24e4f7890e06800e20f1fed26215263b15dccdebb914a3d0802105dcf50482cf6a511c68934",
    "4e831f9ef5272f0a61dd0d30674689ad6c3384cc7886d16abc4c927f82e6b8354242bc41436897d768073b39f527edb0",
    "54cfa5310dc1a88b205ee37c6347753198c8efa493d5c51891b2184f8292317c556f6b4a12f0d7bfe120baf4792b64b5",
    "c57893a0e3939b0c30bb5bde135fe464fd0ed15c972446d9581af99aea581e4d41937e9534897a1653452ff2f92c474e",
    "adab3b999452de85499ad8e459f0757f319d8efaf41ec6dfd74715c277435f245fa162e250baf6737ffee21e369f1230",
    "149fe0b8f3e4c424b36e99506bfea7ed455332b1e17ca43a86209072f3a8f3a6877613fb99d5babe311a61b9ba3e6ff3",
    "f327875fe42bff807c28897c7deaf81675a9356cdc1f87fa867c75a172db5e732ff54975d36b6b7c789353ca1e1bd39b",
    "06f33b7c931be8cc2ba850c27bc431cb999ea8d7ad872dbeff35d0bf3983660b25da48d3d78f6373ba03c27a15bf4b31",
    "4ebbf5dd5472cd77597ebefca233ea4645e1e7f6df0a6bc0dc80a2fb5778b127ae33786f8da2b81fa4dfab7d84f2d770",
    "9228b7d54fc96e6aceb22c0e45d61984267a22107e32380838281b14cdd4b700f4b4194cd3662ad17fc4dde4cf39e642",
    "f4a3b624f435133830f7129ce7450403554e43356c148e739b73a4fc005e74e6fbabc266856955c5c252562a4d1127a2",
    "13e46f63459d89f7da2bd904119db191761b26d6b3bec36f25a6d8c9c3ab8a863b0586f8c5cec599875bbd12a4ce7fb6",
    "fd1943a3d030b39049883f8808af655d91f7826911b70118ba986225b4fc8e65b8833881e3fc0e47c574931a408756a4",
    "cfa4fa7730056db59488ad80c193238e20db447aa73125089796d94619efe1572af62db554aace638b8b6d39c9fc352f",
    "2b43f580b48bf3c9524b755e9a350ec35bee4812a5ecee68a7fd1af31b0db4f6065fb31bf341b609d08cc27ead499b89",
    "ddd106873a9448730ceb778bd97703a64ac1e9eb41a8ef044dbbad1d223bcbf2e40bb2c4a1c43b553498da87d7d62ea2",
    "fb3adbfae80fc2bcadfb9214a4fb54858ecaa1cdb56bd339f7ddd97bed6f7abec76961fb493937f9b61b82651603f505",
    "deb04f2b20ce51c0656954ac97544117153faf620ab585c691aa44b81c5c0cc96279a004e581d350a132e89856584c48",
    "0258f4466230073e8b9ad3ff0e41d7526b4459367b966935ebdc44844fba3ab4c4864e23749e3898bdd4db2ad820ed6a",
    "b3dda1465a6ed4ee21481ea784b2cf96a94064c72f99af0b4bc2bb806fff31927cf5a0e29cdabe129e6691894967ea38",
    "2c1fb623aba78b212eeb785e3578d0bb6e3198bce27e66e5f82480a8fede17accdddaea6b33a228b0632ec74dae9b364",
    "9606f6c3e081231250c496797fe22a0bd124726ba042ed739ec7502d6992f1b2dfa503c31e58012c5f6aefd02567a49d",
    "63f3b7422d1dbfcce63ecbc1468254e404223cfac9c9cbec9c566ed19281a0e2623b3e399fa4ca2199ede9674b13e77b",
    "2e35bc565fe8690f50aebaadca712005abf7d8481b2f6e50bb9a9f2a74bb3ee7636269a402998784d33d5d5109f86b2c",
    "7849d16d1e465a9c995dac24c74fc1a45f80e341188b7f5cd4ae9b47c480d734886285e9731ae071cbbca5d43988abfe",
    "92e112b0588bc004af67149906ae2ad9013c1faac0b327eb5bf2784a2ddd06e43503a50ffbf05bb6ad61b80e8dcbc967",
    "3ab4369bd8d7189405bce24924c80890a55a4ee0af78759e2a34ea543f8f1cd87cb71e4bb4a0cedd5ba8be2b15ae2ce2",
    "b49111ffcfc175e5563bb6d15c572be6f126015c5c0d85e82d1a836510dabaf2d9f4001ebfaeca673614033594346de3",
    "90de65c9779c49f549f1646dccfeb434b91a035e7e2432a7dae8555714bfc93c6d5d0feea34072fa544ca110cfcca62b",
    "178b2961cb14238901dfcd8be9bdb589f6dfab861a6321bb9510fb1db0e4f6f94cbe0b80f63ea06c21e59f18b2562231",
    "9881653476e75326b623667746b4928c2709eb3cdaddec0c13efe11254eac445497f03a4750d1af4c5993467194e4b07",
    "b73b3bce83483ff44ca176f949bf7fb358a18220015cb71ec1e0d136b4fe8077b63e78dff58dd273153edb665efc91d5",
    "51fedfb7bb538f14176d38611a95b43cd4ef86244cf78bc00ef1eb4cba2fbb13d4e4db63ad50b3917d104035653765d0",
    "ab096a50e223ab59a71e330ad2584109a03682b0e27d5f77b56c6179ce5dcf976fc03adc8e21c679ef56f8348f44b26a",
    "ea6969e1d5f2f54d791277c4b23b6c58be0c7663483dd4d6cba27bad30edbf14936a774d2765780dac21267258a9cd18",
    "ec6c76433e310b965ede58e4df93f7e4a03ff68741d89cffef0c2e3e487801f71a6df2141c50af746c7c7d5cc19bd47f",
    "2527fde145711d0f36a108a2986a40acb3d412f2cb9b6bc9d2631d8e6b90f1196b9144030772ea2aa4cb2246d227cefd",
    "b3c1fc3d2551e37be788ea572a1d1fbab4b17bbcedae41c0041298b6147c57b4b321ab77ab77de4784fedb8783b3ba2a",
    "32851880da75ff97219a33ad8cae29336750f905d4cad7e6d7d51ce054f96914a13a348184778cb7e5e41b6c5bfd4831",
    "db46eedab74e8ff78c71fa9cd4630864cd2bc5bd9887465150db865ea4fda9dd7825df38cf8c355b2fd214f46a4745f5",
    "8aff696911fc0ad8076154b2f3b27de6e09c98ad5f5be89ea260fe0deed5f645df97f86cf87fcaacca77a726e6028834",
    "45e54ee7517a6154d0b1e735c847ad122a8a3e6c657e43162db9386e24998a48fb1d419bf6c5e52eb43771cbfbbb922d",
    "f384b92797939327e4bbef9279d12e1addc71e7c2103df563a025c3d1e9ce42667d085e37d5b70c9c7fc9aacf920d26d",
    "646ba64aa98e9132458046ab3707d5bf4b9e59a0446ee5e3a9a13aaff803beb54c9c0e85f41aa17c3a82c5a7732061ec",
    "0a61826171c30368de845634c44331bd20b055ceaf99297359774844af41ae1588fd9e5af864167b0c76b855fe4c4968",
    "827bef43b8b2915f26b5a1961179b4bc8f69ee9199c5298297c314715a2b477c4a8b0394a4a96a13289667024d0d2c39",
    "365a9a55ef62fc20bcb6f618f5eb7b51b91a1b6e07b941e9ad7f5fb99096a23aa1a922e67173ddf1536cf8a572ea6bd9",
    "e1504b40532724beae9e0bc9d2d6e39bd0fc2f629caa95009483ff98a8a985894879718e5b5f3b4f1e7d8dea5db31ece",
    "5947407aa470fea1e0f3a73eb7d18c3f134f4e12308f133682d0274eb71f4f27333f02833e5207facca488151b52d32f",
    "6d67c947e31a1fa55336396082bcb9a0b519f7703b4a363e638397a8dfaed1c95e7633d77e9650f7eff9ccf5e1d59dd0",
    "ab7796067f65abbd0d710a9d9551917966df7c60c6ae511c503784e9b7ab0aff86e0455a095d8ca89c0318191b58c4ea",
    "62d968ccef9d555cb9e957715e00d3e650d7ec3ac10f26a22769f6ee42e9a7f2c4e68d6ef9f0dee9fce681e1b5ab2410",
    "cdcf92aece47edf4ba00b9f5d08004e0895859404e422c831b3af49afe25d7b96cec328217bec0babafcd8fc447cd21b",
    "b2189ce5d71758f48c6990ce399b6de7d52b7f77ac6da6110fe269dd45c750182b6a6a234065be1d2bfb996956bf3af4",
    "e31cd24748971518e6b35d4e51c60bb7846bdc3c93215d3ef8296e9524e6cd246d2b72025b27a7fc2f13b1cee19b07db",
    "56ecf4376b15a387d7484a4c306e9eb8c28d1e5b8c5aff5a4b40b8aa91c839ccdf4ab623f99653bd06a0fa4e9bcb9d8e",
    "559bc4edf2de58de9375ab40b0b9f028548a7c0d93cc4699bc216c8db4a478cec2ff480d7e551121ab970694dbf3b851",
    "0f1dce865e16b80af6b4ac905d056ce18a63023ce0157be84475b011db094866f6588d13b8e202f222b94c12c85c8356",
    "c9ceef48818714f19fbaf8a19f08c2e704449d53366cc911068904daf83369c8ac0b1285522a3ba118775699de40ac89",
    "024178a78dc83a17deef25266bebd4bd4f8431bba0c159bbeb1a20596ed65b6f9be7396995a9042c362f87fbca80ccca",
    "8d93832b0b23ea3e52aa2331f57a31fba6c4fd040ab80bdd17e972185e1ee3126e810c66335979a6089742892ea4450a",
    "c3079b6961ee37a394bbf9f07667ed9f39193f6f927c12ba79bf2b6b7307fe2598b50c887f42bae922bd1dad31030761",
    "22661371439d4ca052940630dbc418bf13d83f67aa496d9fa78bf545d1666c1600000014d592dab06d25e3ee5455911c",
    "32f4ed1e129b9995d2863cb9249b17f4035fa725b77cfad64dfd91eaed22e204d37963fc720c782d192d6de6f37cb3e2",
    "2fd16deff32d2d7ce825ac1a0a533dc8adb6bd6cb1924c03a7dc69736510bde186da0d84ff6eb8bdca889daf56ad450a",
    "89909514a0451cfc2f2c709f",
];
const ACVP_REJECT_MSG: &[&str] = &[
    "a9c91e0d40100ce88f9810118259df93d4161957576ab501711a4d42020cdd6c96cef47294eb7cb3d05ef4161e3522c1",
    "d3fca5b327b5e59d3bb2f9bdc4dd4684ae2e47a51ab39079c9410c3c08f1b46ad8111f49918c9bdd740f25246546f4dd",
    "9afd07d39ffbd2f345363fc39359ad61d75f04b9bae181b602e7a0eda6d5b008",
];
const ACVP_REJECT_SIG: &[&str] = &[
    "000000080000000deeaf52457b9367a193e0bda36a0d3a92bd950775378dfda5c5bf2ed616d808fa94522bf7b976be76",
    "51f7430735565543d65b93d5f4ac2bcac3bcc9be4226209f501e8df9e462350275d9d5672afc149c9f32249047213536",
    "211f772897f7c5d277fad9f888b715209e1371f515921e64266893e76de0a1591ddc0cf54d6084b363444701780f1223",
    "f0b7e03a8374e65d4f97b9bcc16c7e62db0c0aff881da3ebced0377f55bcb78df94180e9790dcfca83b9aa4dbf03d8c4",
    "d2b6688aec6363e14df6a7c690a5c0ec82e01aad8d3c0f6787c395df5cff6479484432ff6fb62687b97adcd70c1c50f1",
    "455a58f52c186344f226137f1f54b940cee45de36b35d74c47fd9ef595e939998ecdfe76e2690b7fe2aa8cc3e2399640",
    "7041499b3b9e54cedbe9b5dc548bd72c664ba51de15064016425af889851334f67c7c36de752e856dfa0add01bb8ff00",
    "d9a52b1d13a77de82131bd5ff7f94486dc54657d004bc582b8339f80d3f489893db5c4882e5d96a641da8df3e9e38d1a",
    "67c99ba8d489bb1282dcd7de518b90a9b8b7f6c494b73e2452662015a5372321e6136f929ee91e5c5f6e6bbbb92cd455",
    "eb48f545be21aa7f166e287a79ef7894d45a4c5d14e8e62a04567c0edb78823948085a9406e04b2757716dbbc09905b0",
    "e50d7c198635433cb870df78f95608bcc80474ddf66d1f94dca0bde73090fcc661bd27279c95edcdfb4ca8fbc401350d",
    "e93fefd6fe0585b02cc7ad8d358beb341c00e3bc18627d178d9b99a7b74d568b145951b6e9b9f44d0cf62371bc4c94d4",
    "6009e9c1850cc7759393d438289ee713f52d5b51b342ba03082a7e9fd8af5062e16854073b8a3b8a9f460d3d27bad0cd",
    "634690dc2f672a20625f2c8852aac17c64b5d86d4222209eddc41113ee928eb495de6b4dc843c3c5c99846c846733eca",
    "bae3a65a9d8c00d51981ab53d8d20bb9e18cb69456fef56c81decf74e4856b14c19478405df4fb5e87629c1808ac35a6",
    "77225b015160fdcf06ccd3f5e883522ecdaa3853468f62917f6b14b91c2f0c61f0202364bbc159410c32cd797192d655",
    "e8838fc29bed6dd0f5aed4943b24f8bef6c49dc67d17cde8437229ab4b0ae40da4ff4cb3f59b37d5950737495bf446ed",
    "74658aad71d6846771d7fb3332c10305fcfdc33ca9ea1d5fea7ba532bf1ee8209e9040f443aaec89995c0eb723524c13",
    "cdc2179b19e3342bed7d10c075690687d577fc5b6fecda23f534a9271459df85f6f4c8de7334668ad8f5876da19f367f",
    "8d76543ee2a9e3bce6d18f5ceffafbdfbd231924b98707d67113e562f216c9c4ebc1577d195211f8ed2a80d04555a244",
    "d9f8d01b1d9730ec0f5f7ac2e3038203d04229a9acbf21f57e7d5f63523f53ed3d79de48023ccc2c36aa99807cb08a66",
    "9b707e6349a17d4fe7520f084d26b7735b35ea8bd210372c1fe54eca7b1b161ef7a18c63b289552f07613aa4e132aafd",
    "7388ac93e4f8d7df671e3ff52a25e929d3f760e5a340ed33fde6b95223a206a03219bc3d79641ecdb48ccf1b84e2789c",
    "5deb934c497998b32c6b5deb13440f9f7b1cb46e33ff7c29a7cd485c8ab37c6c37cd94f661fe2cde4dfe129e6d650350",
    "442d5de8a44c006b66c8681ef89ae6fd9a5eaba6e5709619db279a664f7ae9d57b0b741aeeb546e4c15974559fd8a2ba",
    "403277fcfa4922703817655fac5243f77b32f98530300981507b115f03742f42b747b55ba7240a2814999b3e620b6022",
    "74cb43a8d3ebffb51cd29f97511ed2141eedb7546025d178aa76339993d02c8269b3df10bcc285dd1f9e4ba982440fb9",
    "93151d56101badc5341d5ed3dca57d0beea2acedf02c142f71002aace3b62d8aff1b85f8b2a91c5626b72df726663933",
    "77ffd918d87c711379deb4ac49165f00b6d4d2fda05d749e9f82e5ff7e1dc592e5fbb2e74c1e42295bd9337b098ba00f",
    "a8f3ab768a2b1f989690280bbff99f5b830784f672fa8a9d2ef600ad4d45a005b9a334df43406c9261d7eb1dce5e19f2",
    "829395ff807f783097cb3806ecff7e4edbc4bf78e3b962afabd87f17ef0cefa04c3e20f754bb937b7a5c49c254c259c4",
    "d0fd977b43bee4432c91af28e919a26f3c346f9d5ddf28680ed568bd7de1cbb0c183d5aef91f8ef86b2ca944896c0d47",
    "303f22ad064c1ecca8c8c86e38ed1c2a76b84b71927f661d4793ea3c49fed27dcd1297aa281dc8cc2fd6be429e0379c3",
    "66b02abc9f4352d6eda06b2018cbbf0dc6a30ef71d3f4613e687a03b4e309a602836bcf78ef9c7ccebb2bac58ce3554e",
    "048d08cfbce8d031bbdfc1394c6aea0e3e4ec192fec17605855f897ca45bfe6700d64c6273540508138d842f564f3ff8",
    "a948d16a47d2adc2b3de107bd4f63ea1819d338683e9e5c3be7e5c0edd2af4b48d9e1299616892dcf05111b25ef016be",
    "9f5782a2317ef0a36dee8aef9962346982b4797d8e1059b3ac315e893f5dc1f61cb139971df47674e22c9cb77b3dcbca",
    "e7792afc6123fc3c3e2b8db2e7978ab67ea0fa6c00e77485171575c321b236c1870bddb651b217c2c6de9cfdf41378cb",
    "3e1956e467bdac1cc812f73f0f9af7056470038a6fd7d0cb83e1720e2334a25c1a5b3900edf4c655a8af056ba5bb61c2",
    "4331e2ccd8cd21db0d2ca0f36f36946b37f3b7be45ad14d888b9153947dd45da6a1a084a2363dd3bec07b34dcc5bae97",
    "614ac10e6fddbe61bff7d3d64c76fca3469f01ab3ba369a7c5bd9f27aab23ec763e04c909a03ef799d710ff11460ca6e",
    "24ab642d3dc415cc0af7bbe9642a98c208facaf3bc1e66f1289f4730c9823972a18385cf3a09f996e4b98293d8753065",
    "60a75adfe4de9c4be0ef580d7ca7685ca52f29de7d32721e41a7202a1a2fbc1240d9711a9d854760fbd4b12b2a4bbd89",
    "58d1bf3b42bd6e4457c84c8c0da178b405687c46e25ef06d8de31ad0ddfe59913b8b3fb23424fb854900a4abc6f36d07",
    "95ebf69e28364e2081b258e9c4645c0a27d2df226580b361ce6643a792ec7342ebb2512fb22986a01b67eb9f09151b4b",
    "b3e2c0f8aa74ef67770d31c7ea9c77e67481091b832c602706ba90df5cf0f2077f7704688502b42acd074376bd40c0ac",
    "0e2a7e3dc7ebbc0264044449bc5465ab258babb170ceb4e10a7449bee90f5b1a0aa9cef8633a542b6d52f18143645f5a",
    "0cefb0ea3cbfc31a7f28a8882a86ccc43d4036f98e8c0670034f51edec77938ea5eadf819760b93cfa35f3d0ad578d2b",
    "d9e937b29841f2745edd518e3f7071861d82e9d1533aa730e3f7dec396eae7424db2cc4c23702b9ee590af0ee643eb01",
    "99517282376a9bb5b78b7cf4d40f4a5770b141ef92f2f3fe925c0d64edac78c6a902698ddfa0f5bc4a7fbfa642f5e941",
    "e2cbae2717f6c8c51f1840f6ed41fd833f1b9d4404996d7e0b853952b9648042c47487f273266614ac2a83dfbe778fee",
    "4f6375c1e5053a1930bd8a6ffc47f5bcbdd4dd2a4dab336146b2ba1aa0298b83f32b1aa93d7517857ea87b27cfa481d5",
    "39e101192cb7e6c86659456cb70780af398fbd4aed94bb5b83563ddbd9c6f5a581a3581ad4ddb24d18f7d6608ec5c383",
    "23447c79a74d80dca9e921275099ff02ac8c5cfc9a664369d847b50db5e0124d15052ac0c712aeb2c1bca1c9548de19e",
    "86198c471b88f5f3fc3343dec3fcc146ae290d6b0ca3b55dc1313df2dabdd9d34f4ff238b38e96e3e61d3e313b8c3068",
    "ea46e20d3c41393ef90b50ca95b816cf43ed29a33377f8df438f016a9e86341fec247291146e767aee1120c191f460fc",
    "f79f25f646463d9ac681f6632fbd93e988a1d7a6a99a41fe9624202060a6108968490a75dcf77cb45f5b6458572e0160",
    "24f30aad01e41684ec73d2ab9b87fffb58110084386f923286dffca37105000b2b7452cd8c885704fa1fcb8905d94aa8",
    "ce037cf299138d7e0089ebab277e127d65845f84deda49325a109f9b003337090e896dcdf3fb09d56a5d0cbba58948a3",
    "a00f5e392460a39bd6ec63f52ca7e1ad64ebb822c25cca16cfb3a3c0b1831b98357508abe8da27e12fbc400e0e07c97b",
    "b7f631fc0f791edf0a667aaa13fef056c5c0395ebcecf01e78740bb9820c1c4a0fe1f2f1a4584e05069cd82d135c06cb",
    "fffd50612a9d18c934cf23d12c47ccb00dc2a080f8bf289e2cf8f6d96b400e207675de21e73607e595345e416f9c71a7",
    "b473a34438eac312926630bd711a6ff15fa41eec55570a078cf84fb71d180128b66f76c9bafcdd85ce339c0fe86d22d2",
    "97a03cc6f66a22b24afdd45e2efe92b1e761a70e1645c3458dbaa094aa3a49094dff8a3e98a079d43aa513406e36a08a",
    "bbe4c89f63cf8d19bda9a2cf5cbdb5017198fde45b11bdd66874a381f7bfa73a75ea345e2689773ae7102607922eddb6",
    "8b64827c4c83f7da4d6de260e2a6978e06b56207438967e68e5c5e0bc2e19398f4baafb4722849fea0a51b21d047c952",
    "cbdc91ff4f3dcae5efafcb0fa268d6783783ba15e403e5639948169e130b3911a07c882087043e0ed28fcf5ac248d61c",
    "018de6097b26cfa9615c698d336de9b45a41b7eb4a6593ecab06c4e9679f334523d7f9c7cca31807f6108e63295ac282",
    "cbc1250959f045d9d92337bc9c7d824eec4266875407e9ad73e4b5d2bb4e3debb8aeb37e7a4647050c9eacaa95b189b8",
    "b08ba54a7ecce601348db4460e103217fec37fdbe4d6bbcbb56cbb17a1180b9c854d50415f1e9ef7867257c247273e8f",
    "78d4a7ad554414b98fd1ed5e98e156363db0a96dcab45a8b52a6f694f00f593286a380f03d8a869a3574f2d1f5099591",
    "355f69a96a7677317a1c8cf61476611277e9660d506388c91d12c07e29c90c2b0806b6a168cd3520cdf4d13505a087dc",
    "954123efa83c929bad1150627551488a4391bc2415a60bead2380a975092d2d831569d0e55e362a6f621c93dfe1a327d",
    "9b14756aad379cfe25485138b1021ae6d89a84b2c56493c5f9d991a9cc9cfd6476685af46a0d4476aea7148680382539",
    "9168a107055a3572e2e91d4c0c4fad8baae5fcf8d7288ca1a7ad6761244ac2d623d9aa0b3f5b8254c8b5b1da02e12da0",
    "f9cc6c076c464bc77a97e24fa4f8ae5814a9d762f35257e26f50fc481bb69faf39c04bd118f971e1daa9a7f68c93cc44",
    "e8355522c6130802c6f7c55447b17cccb1a797f35954e4d4ff6fca4d31ddbcf55c564a3e0aa8cedea2b9f7b0a5cb0f34",
    "d1621f77f972479b5353f1aaa772464fc59876523a3416b2fffcc3e6eff9518a8cf53cf81cd63cf0a8019d532e1b0eab",
    "2076698a2da4b9829055e6c9e6c04f6558b863cc927221e5ed5393f22ed854d7e9c65bbe3af6730d7b1eab38b6fc832a",
    "53b1be89d86ec1537e66f884dced5684f5a16dd1ba92db25f5288fb1d51b12ab86cd0553c7112dd91df85144b456068f",
    "9464a3ddad75d720d20d7bdcde3b8318a17f44b6e20492bd23aeb08f24878b27312ed69ccb7a4a3e96f51d23531953f1",
    "126123c6cd85c24ab731fedcd202adaa7d40600291c7f1a8fa07ff92244f7bc8a33f44e8ea69c1be980501821afd5b27",
    "abd7bdd2e6126db3d22df5b6764ebada810cfa1939611212767ce056fc86a856455fb6b2aef080cd8167687058870cc1",
    "f468d2dd258108e7abe4ba35b019f1efe08999dfdee44ba64d22f3a4559a38cd9b2cf2d5be04371fed541b72477695ef",
    "cf5757d57c97d013abafd6c52c434796539d78ebc4d08b07bfa932bfe6212fc2f43cff0e0de14d7ea101a0de4af69a2a",
    "0cf8c96eaba783cf9a0ad711d4b32d7573ba38a62329e087ccfc1567cd31f3d41957f728dfae40be5b8807dcdc952c79",
    "c4f417f182bc36095e6835d93257e352dc197d4a57d703736c9474c0019215953314cf80e09d69888a778f416ead86c0",
    "4a8774a9f35ec407bb82129803dd9fd659565b14f10d1d8a3772803e1a3970d533d4d95d759c6ef7589bad2627125642",
    "96a36128420463d4429e0b0fbfa02ffe5e007753ab175bba62923caf677fc098d0a1a71bbd9502f32dca410935e25391",
    "04031779de866fc6520bf1e5f96545774623c371a2ed5e0365032a29be0029e5e00cbd15b31b2963eb1bb20c9c56768f",
    "74588aeb73a598bbaeeaf52c637a87de270cbd3dc029881dfa9a4fa0d91ac1f9131f5d2245b417fec235ad507636c4bd",
    "2cb4458aa7c77d3244222eded0b28b2f5331e2bcc6d54a0d88c46268fd4eb484f921f4f1f53084449436f54e6a44a33a",
    "252e26589e0b3913fd3eeeae455ad45c0e813aec2b1587639ddce2a20a5dbbd58539e083806cc625661da422a5188993",
    "268c6b4b671c0f81bff81dc3fb1e8d31b0f0920b6a12ebb3a6ce9bf952e144d69a12e77981b40f454c40644d1c31437e",
    "1a5f7533a4abe4137b025fb76c792c6765648b9cf04e08d497e233aa6a408bcc8cc4e28620b7c3da66d35f5114cba470",
    "6de45eb25c799d816a96dc7d673d327d14454e5490ac601d2c598570746c66d20c9ba03850c97f07bf87185fc6e7cc7f",
    "c6b610cb1354fb9b15a3eb1b8feac9be6cb6d09a72c4e9b03927c1e97fa71c74ab92b26b3524821447880c514ea23f0f",
    "095c15697d61da704868510b0dbd662ed7255c66aa0f53f3e6a1190c444c41b975089ca5643377885687bb640ad339d1",
    "5a93fd62f3974f8ba07c258012a1c8c144e668ba8d72ca23f15037fa09508491ded3b8fd3fc56d425e7c5892fcef5fcf",
    "77a015aef9451ab220291c707469fe91775b2cb878318d527ece8787bd592b39a30740088badd3310c32f3a21604567a",
    "2c92c719d1463e4aad70f88f3679c51c8d7dcf507836ca07d0555517eef3f04e000000141b1e77aa753180b863522b90",
    "99ed55e4b37f4b0ef19d3d7f278ba916f2a86d21e2bd9528ee38c87e2bd1587105263531677dfaa7ffc84fa8b96da796",
    "eb4ed56b3494635b6aaf031ca6742252edcfdd9fbf24be8fe8a76bfd2cf44ffbbe105c2bff6eb8bdca889daf56ad450a",
    "89909514a0451cfc2f2c709f",
];

/// NIST's own SHAKE256/192 verification vectors: the same SHAKE256/192
/// code BQPCoin's parameter set uses, at height 5 with w = 1 (SP 800-208
/// typecodes 0x14 / 0x0d).
#[test]
fn nist_acvp_shake256_192_vectors() {
    let joined = |parts: &[&str]| hex(&parts.concat());
    let params = Params {
        lms_type: 0x14,
        ots_type: 0x0d,
        h: 5,
        w: 1,
        n: 24,
    };
    assert_eq!(params.p(), 200);
    let pk = joined(ACVP_PK);
    let sig = joined(ACVP_ACCEPT_SIG);
    assert_eq!(sig.len(), params.signature_len());
    assert!(lms::verify_with::<Shake256_192>(
        &params,
        &pk,
        &joined(ACVP_ACCEPT_MSG),
        &sig
    ));
    // NIST's rejected case: a well-formed signature on another message.
    assert!(!lms::verify_with::<Shake256_192>(
        &params,
        &pk,
        &joined(ACVP_REJECT_MSG),
        &joined(ACVP_REJECT_SIG)
    ));
    // And the accepted signature fails for the rejected case's message.
    assert!(!lms::verify_with::<Shake256_192>(
        &params,
        &pk,
        &joined(ACVP_REJECT_MSG),
        &sig
    ));
}
