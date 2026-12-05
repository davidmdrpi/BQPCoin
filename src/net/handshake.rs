//! Mutually authenticated, forward-secret handshake.
//!
//! Confidentiality rests on a hybrid FrodoKEM-976 ⊕ HQC-192 ephemeral KEM
//! ([`super::kem`]). Authentication uses SLH-DSA node identities, so it
//! rests on SHAKE256 alone: the same assumption as consensus.
//!
//! ```text
//! I → R  M1: magic, version, chain_id, nonce_i, ephemeral hybrid KEM public key
//! R → I  M2: nonce_r, hybrid ciphertext                       (R: encapsulate, ~ms)
//!            K = hybrid shared secret; handshake keys = XOF(K, H(M1‖M2))
//! I → R  M3: AEAD{ id_I, SLH-DSA_I(H(M1‖M2)) }               (I: signs first)
//! R → I  M4: AEAD{ id_R, SLH-DSA_R(H(M1‖M2‖M3)) }            (R: verifies, then signs)
//!            traffic keys = XOF(K, H(M1‖M2‖M3‖M4))
//! ```
//!
//! Properties:
//! * **Forward secrecy:** the KEM key pair is ephemeral and is dropped
//!   (and zeroised) when the handshake ends.
//! * **Mutual authentication:** each signature covers the whole transcript
//!   so far, including both nonces, the ephemeral key and the ciphertext,
//!   so a man in the middle cannot splice sessions. The responder's
//!   signature also covers the initiator's identity.
//! * **Identity hiding from passive observers:** identities and signatures
//!   travel encrypted under handshake keys.
//! * **DoS ordering:** the responder's only work before the initiator has
//!   paid for an SLH-DSA signature is one hybrid encapsulation (milliseconds).
//! * **Network separation:** the chain ID is in M1 and in every signature.

use super::kem::{self, EphemeralKeyPair, HybridCiphertext, HybridPublicKey, KemError};
use super::transport::{CipherState, TransportError};
use crate::crypto::{
    Address, KeyPair, P2P_AUTH_CONTEXT, PublicKey, SigScheme, decode_pubkey, encode_pubkey,
};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash, tagged_xof};
use std::io::{self, Read, Write};

/// Wire protocol version, checked in the first handshake message. Bump on
/// any incompatible message change, so mismatched nodes part ways in the
/// handshake (no ban) rather than failing to decode each other's traffic.
/// v2: `Version` carries a listening port; `GetAddr`/`Addr` added.
pub const PROTOCOL_VERSION: u32 = 2;
const MAGIC: &[u8; 4] = b"BQP\x01";
/// Handshake messages are at most ~45 KB (signatures up to 30 KB).
const MAX_HANDSHAKE_MSG: usize = 128 * 1024;

#[derive(Debug)]
pub enum HandshakeError {
    Io(io::Error),
    TooLarge(usize),
    BadMagic,
    VersionMismatch(u32),
    WrongNetwork,
    Kem(KemError),
    Decode(DecodeError),
    Decrypt,
    SchemeNotAllowed(SigScheme),
    BadSignature,
    /// Boxed to keep the error type small.
    UnexpectedPeer {
        expected: Box<Address>,
        got: Box<Address>,
    },
    SelfConnection,
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HandshakeError {}

impl From<io::Error> for HandshakeError {
    fn from(e: io::Error) -> Self {
        HandshakeError::Io(e)
    }
}
impl From<DecodeError> for HandshakeError {
    fn from(e: DecodeError) -> Self {
        HandshakeError::Decode(e)
    }
}
impl From<KemError> for HandshakeError {
    fn from(e: KemError) -> Self {
        HandshakeError::Kem(e)
    }
}
impl From<TransportError> for HandshakeError {
    fn from(e: TransportError) -> Self {
        match e {
            TransportError::Io(e) => HandshakeError::Io(e),
            TransportError::TooLarge(n) => HandshakeError::TooLarge(n),
            _ => HandshakeError::Decrypt,
        }
    }
}

/// What both sides hold once the handshake succeeds.
pub struct Established {
    pub send: CipherState,
    pub recv: CipherState,
    pub peer_identity: PublicKey,
    /// Hash of the full transcript; identical on both ends.
    pub session_id: Hash512,
}

impl Established {
    pub fn peer_address(&self) -> Address {
        self.peer_identity.address()
    }
}

/// Settings shared by both roles.
pub struct HandshakeConfig<'a> {
    pub identity: &'a KeyPair,
    pub chain_id: Hash512,
    /// The only identity scheme accepted from peers (no downgrades).
    pub identity_scheme: SigScheme,
}

#[derive(Default)]
struct Transcript(Vec<u8>);

impl Transcript {
    fn add(&mut self, msg: &[u8]) {
        self.0.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        self.0.extend_from_slice(msg);
    }
    fn hash(&self) -> Hash512 {
        tagged_hash("BQPCOIN/p2p-transcript/v1", &[&self.0])
    }
}

fn write_frame<W: Write>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    w.write_all(&(msg.len() as u32).to_le_bytes())?;
    w.write_all(msg)?;
    w.flush()
}

fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>, HandshakeError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_HANDSHAKE_MSG {
        return Err(HandshakeError::TooLarge(n));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn split_keys(tag: &str, k: &Hash512, th: &Hash512) -> (CipherState, CipherState) {
    let mut out = [0u8; 64];
    tagged_xof(tag, &[k.as_bytes(), th.as_bytes()], &mut out);
    let i2r: [u8; 32] = out[..32].try_into().unwrap();
    let r2i: [u8; 32] = out[32..].try_into().unwrap();
    out.iter_mut().for_each(|b| *b = 0);
    (CipherState::new(&i2r), CipherState::new(&r2i))
}

fn auth_message(role: &str, th: &Hash512) -> Hash512 {
    tagged_hash(role, &[th.as_bytes()])
}

fn encode_auth(cfg: &HandshakeConfig, role: &str, th: &Hash512) -> Vec<u8> {
    let sig = cfg
        .identity
        .sign_with_context(P2P_AUTH_CONTEXT, auth_message(role, th).as_bytes());
    let mut w = Writer::new();
    encode_pubkey(&mut w, cfg.identity.public_key());
    w.bytes(&sig);
    w.finish()
}

fn check_auth(
    cfg: &HandshakeConfig,
    role: &str,
    th: &Hash512,
    plaintext: &[u8],
) -> Result<PublicKey, HandshakeError> {
    let mut r = Reader::new(plaintext);
    let pk = decode_pubkey(&mut r)?;
    let sig = r.bytes()?;
    r.finish()?;
    if pk.scheme != cfg.identity_scheme {
        return Err(HandshakeError::SchemeNotAllowed(pk.scheme));
    }
    if !pk.verify_with_context(P2P_AUTH_CONTEXT, auth_message(role, th).as_bytes(), &sig) {
        return Err(HandshakeError::BadSignature);
    }
    if &pk == cfg.identity.public_key() {
        return Err(HandshakeError::SelfConnection);
    }
    Ok(pk)
}

const ROLE_I: &str = "BQPCOIN/p2p-auth-initiator/v1";
const ROLE_R: &str = "BQPCOIN/p2p-auth-responder/v1";

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    b
}

/// Run the initiator side. If `expected_peer` is given, the responder must
/// prove possession of that identity, which defeats a man in the middle.
pub fn initiate<S: Read + Write>(
    stream: &mut S,
    cfg: &HandshakeConfig,
    expected_peer: Option<&Address>,
) -> Result<Established, HandshakeError> {
    initiate_with_version(stream, cfg, expected_peer, PROTOCOL_VERSION)
}

/// [`initiate`] claiming an arbitrary protocol version (for testing
/// mixed-version behaviour).
#[doc(hidden)]
pub fn initiate_with_version<S: Read + Write>(
    stream: &mut S,
    cfg: &HandshakeConfig,
    expected_peer: Option<&Address>,
    version: u32,
) -> Result<Established, HandshakeError> {
    let mut t = Transcript::default();
    let eph = EphemeralKeyPair::generate();

    let mut w = Writer::new();
    w.raw(MAGIC)
        .u32(version)
        .raw(cfg.chain_id.as_bytes())
        .raw(&random32())
        .bytes(&eph.public().frodo)
        .bytes(&eph.public().hqc);
    let m1 = w.finish();
    write_frame(stream, &m1)?;
    t.add(&m1);

    let m2 = read_frame(stream)?;
    t.add(&m2);
    let mut r = Reader::new(&m2);
    let _nonce_r: [u8; 32] = r.array()?;
    let ct = HybridCiphertext {
        frodo: r.bytes()?,
        hqc: r.bytes()?,
    };
    r.finish()?;
    let k = eph.decapsulate(&ct)?;
    drop(eph);
    let th2 = t.hash();
    let (mut hs_send, mut hs_recv) = split_keys("BQPCOIN/p2p-hs-keys/v1", &k, &th2);

    let m3 = hs_send.seal(&encode_auth(cfg, ROLE_I, &th2))?;
    stream.write_all(&m3)?;
    stream.flush()?;
    t.add(&m3);
    let th3 = t.hash();

    let m4 = hs_recv.read_record(stream)?;
    let peer = check_auth(cfg, ROLE_R, &th3, &m4)?;
    if let Some(exp) = expected_peer
        && peer.address() != *exp
    {
        return Err(HandshakeError::UnexpectedPeer {
            expected: Box::new(*exp),
            got: Box::new(peer.address()),
        });
    }
    // Both sides add M4 in the same canonical form: length prefix and plaintext.
    let mut canon_m4 = vec![];
    canon_m4.extend_from_slice(&((m4.len() + 16) as u32).to_le_bytes());
    canon_m4.extend_from_slice(&m4);
    t.add(&canon_m4);
    let th4 = t.hash();
    let (send, recv) = split_keys("BQPCOIN/p2p-traffic/v1", &k, &th4);
    Ok(Established {
        send,
        recv,
        peer_identity: peer,
        session_id: th4,
    })
}

/// Run the responder side.
pub fn respond<S: Read + Write>(
    stream: &mut S,
    cfg: &HandshakeConfig,
) -> Result<Established, HandshakeError> {
    let mut t = Transcript::default();
    let m1 = read_frame(stream)?;
    t.add(&m1);
    let mut r = Reader::new(&m1);
    if &r.array::<4>()? != MAGIC {
        return Err(HandshakeError::BadMagic);
    }
    let version = r.u32()?;
    if version != PROTOCOL_VERSION {
        return Err(HandshakeError::VersionMismatch(version));
    }
    if Hash512(r.array()?) != cfg.chain_id {
        return Err(HandshakeError::WrongNetwork);
    }
    let _nonce_i: [u8; 32] = r.array()?;
    let epk = HybridPublicKey {
        frodo: r.bytes()?,
        hqc: r.bytes()?,
    };
    r.finish()?;

    let (ct, k) = kem::encapsulate(&epk)?;
    let mut w = Writer::new();
    w.raw(&random32()).bytes(&ct.frodo).bytes(&ct.hqc);
    let m2 = w.finish();
    write_frame(stream, &m2)?;
    t.add(&m2);
    let th2 = t.hash();
    let (mut hs_recv, mut hs_send) = split_keys("BQPCOIN/p2p-hs-keys/v1", &k, &th2);

    // M3 is read as a raw record so that its exact bytes enter the
    // transcript, then opened.
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_HANDSHAKE_MSG {
        return Err(HandshakeError::TooLarge(n));
    }
    let mut body = vec![0u8; n];
    stream.read_exact(&mut body)?;
    let m3_plain = hs_recv.open(len, &body)?;
    let peer = check_auth(cfg, ROLE_I, &th2, &m3_plain)?;
    let mut m3 = len.to_vec();
    m3.extend_from_slice(&body);
    t.add(&m3);
    let th3 = t.hash();

    let m4_plain = encode_auth(cfg, ROLE_R, &th3);
    let m4 = hs_send.seal(&m4_plain)?;
    stream.write_all(&m4)?;
    stream.flush()?;
    // Both sides add M4 in the same canonical form: length prefix and plaintext.
    let mut canon_m4 = vec![];
    canon_m4.extend_from_slice(&((m4_plain.len() + 16) as u32).to_le_bytes());
    canon_m4.extend_from_slice(&m4_plain);
    t.add(&canon_m4);
    let th4 = t.hash();
    let (recv, send) = split_keys("BQPCOIN/p2p-traffic/v1", &k, &th4);
    Ok(Established {
        send,
        recv,
        peer_identity: peer,
        session_id: th4,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Params;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    const T: Option<Duration> = Some(Duration::from_secs(20));

    fn key(tag: &[u8]) -> KeyPair {
        KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag)
    }

    fn cfg<'a>(k: &'a KeyPair, chain_id: Hash512) -> HandshakeConfig<'a> {
        HandshakeConfig {
            identity: k,
            chain_id,
            identity_scheme: SigScheme::SlhDsaShake128f,
        }
    }

    fn run(
        ki: KeyPair,
        kr: KeyPair,
        chain_i: Hash512,
        chain_r: Hash512,
        expected: Option<Address>,
    ) -> (
        Result<Established, HandshakeError>,
        Result<Established, HandshakeError>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(T).unwrap();
            respond(&mut s, &cfg(&kr, chain_r))
        });
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(T).unwrap();
        let ri = initiate(&mut s, &cfg(&ki, chain_i), expected.as_ref());
        drop(s);
        (ri, h.join().unwrap())
    }

    #[test]
    fn mutual_auth_and_matching_keys() {
        let chain = Params::regtest().chain_id();
        let (ai, ar) = (key(b"i").address(), key(b"r").address());
        let (ri, rr) = run(key(b"i"), key(b"r"), chain, chain, Some(ar));
        let (mut ei, mut er) = (ri.unwrap(), rr.unwrap());
        assert_eq!(ei.peer_address(), ar);
        assert_eq!(er.peer_address(), ai);
        assert_eq!(ei.session_id, er.session_id);
        let rec = ei.send.seal(b"ping").unwrap();
        assert_eq!(er.recv.read_record(&mut &rec[..]).unwrap(), b"ping");
        let rec = er.send.seal(b"pong").unwrap();
        assert_eq!(ei.recv.read_record(&mut &rec[..]).unwrap(), b"pong");
    }

    #[test]
    fn wrong_expected_identity_is_rejected() {
        let chain = Params::regtest().chain_id();
        let (ri, _) = run(
            key(b"i"),
            key(b"r"),
            chain,
            chain,
            Some(key(b"other").address()),
        );
        assert!(matches!(ri, Err(HandshakeError::UnexpectedPeer { .. })));
    }

    #[test]
    fn wrong_network_is_rejected() {
        let (_, rr) = run(
            key(b"i"),
            key(b"r"),
            Params::mainnet().chain_id(),
            Params::regtest().chain_id(),
            None,
        );
        assert!(matches!(rr, Err(HandshakeError::WrongNetwork)));
    }

    #[test]
    fn self_connection_is_rejected() {
        let chain = Params::regtest().chain_id();
        let (_, rr) = run(key(b"same"), key(b"same"), chain, chain, None);
        assert!(matches!(rr, Err(HandshakeError::SelfConnection)));
    }

    #[test]
    fn downgraded_identity_scheme_is_rejected() {
        let chain = Params::regtest().chain_id();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(T).unwrap();
            let kr = key(b"r");
            let c = HandshakeConfig {
                identity: &kr,
                chain_id: chain,
                identity_scheme: SigScheme::SlhDsaShake192s,
            };
            respond(&mut s, &c)
        });
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(T).unwrap();
        let ki = key(b"i");
        let _ = initiate(&mut s, &cfg(&ki, chain), None);
        drop(s);
        assert!(matches!(
            h.join().unwrap(),
            Err(HandshakeError::SchemeNotAllowed(SigScheme::SlhDsaShake128f))
        ));
    }

    /// A proxy flips one byte of the responder's KEM ciphertext in
    /// transit. Implicit rejection gives the initiator an unrelated secret,
    /// so its M3 fails authentication at the responder.
    #[test]
    fn tampered_ciphertext_in_transit_fails() {
        let chain = Params::regtest().chain_id();
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy.local_addr().unwrap();

        let resp = thread::spawn(move || {
            let (mut s, _) = server.accept().unwrap();
            s.set_read_timeout(T).unwrap();
            respond(&mut s, &cfg(&key(b"r"), chain))
        });
        thread::spawn(move || {
            let (client, _) = proxy.accept().unwrap();
            let upstream = TcpStream::connect(server_addr).unwrap();
            let (mut c_r, mut u_w) = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
            thread::spawn(move || {
                let _ = io::copy(&mut c_r, &mut u_w);
            });
            let (mut u_r, mut c_w) = (upstream, client);
            let mut pos = 0usize;
            let mut buf = [0u8; 4096];
            while let Ok(n) = u_r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                for (k, b) in buf[..n].iter_mut().enumerate() {
                    if pos + k == 200 {
                        *b ^= 0x01; // inside the FrodoKEM ciphertext of M2
                    }
                }
                pos += n;
                if c_w.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            // Dropping one handle of a cloned socket doesn't close it.
            let _ = c_w.shutdown(Shutdown::Both);
        });

        let mut s = TcpStream::connect(proxy_addr).unwrap();
        s.set_read_timeout(T).unwrap();
        let ri = initiate(&mut s, &cfg(&key(b"i"), chain), None);
        assert!(ri.is_err());
        assert!(matches!(resp.join().unwrap(), Err(HandshakeError::Decrypt)));
    }
}
