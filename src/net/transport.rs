//! Encrypted, authenticated record layer.
//!
//! Each direction has its own ChaCha20-Poly1305 key and a 64-bit message
//! counter used as the nonce. A record is:
//!
//! ```text
//! len: u32 LE (ciphertext length, tag included)  ‖  ChaCha20-Poly1305(key, nonce = 0^4 ‖ counter LE, aad = len, plaintext)
//! ```
//!
//! Reordering, replay, truncation or modification of any record makes
//! decryption fail, and the connection is dropped. 256-bit keys leave
//! 128-bit security even against Grover.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::io::{self, Read, Write};

/// Largest plaintext record: a maximum-size block plus 1 MiB of headroom.
pub const MAX_RECORD_PLAINTEXT: usize = 17 * 1024 * 1024;
const TAG_LEN: usize = 16;

#[derive(Debug)]
pub enum TransportError {
    Io(io::Error),
    TooLarge(usize),
    Decrypt,
    CounterExhausted,
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TransportError {}

impl From<io::Error> for TransportError {
    fn from(e: io::Error) -> Self {
        TransportError::Io(e)
    }
}

/// One direction of an encrypted channel.
pub struct CipherState {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl CipherState {
    pub fn new(key: &[u8; 32]) -> Self {
        CipherState {
            aead: ChaCha20Poly1305::new_from_slice(key).unwrap(),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<Nonce, TransportError> {
        let c = self.counter;
        self.counter = c.checked_add(1).ok_or(TransportError::CounterExhausted)?;
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&c.to_le_bytes());
        Ok(Nonce::from(n))
    }

    /// Encrypt one record (length prefix included).
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        if plaintext.len() > MAX_RECORD_PLAINTEXT {
            return Err(TransportError::TooLarge(plaintext.len()));
        }
        let len = ((plaintext.len() + TAG_LEN) as u32).to_le_bytes();
        let nonce = self.next_nonce()?;
        let ct = self
            .aead
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &len,
                },
            )
            .map_err(|_| TransportError::Decrypt)?;
        let mut out = Vec::with_capacity(4 + ct.len());
        out.extend_from_slice(&len);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt one record body, given its length prefix.
    pub fn open(&mut self, len: [u8; 4], ct: &[u8]) -> Result<Vec<u8>, TransportError> {
        let nonce = self.next_nonce()?;
        self.aead
            .decrypt(&nonce, Payload { msg: ct, aad: &len })
            .map_err(|_| TransportError::Decrypt)
    }

    /// Read and decrypt one record from a stream.
    pub fn read_record<R: Read>(&mut self, r: &mut R) -> Result<Vec<u8>, TransportError> {
        let mut len = [0u8; 4];
        r.read_exact(&mut len)?;
        let n = u32::from_le_bytes(len) as usize;
        if !(TAG_LEN..=MAX_RECORD_PLAINTEXT + TAG_LEN).contains(&n) {
            return Err(TransportError::TooLarge(n));
        }
        let mut ct = vec![0u8; n];
        r.read_exact(&mut ct)?;
        self.open(len, &ct)
    }

    pub fn write_record<W: Write>(
        &mut self,
        w: &mut W,
        plaintext: &[u8],
    ) -> Result<(), TransportError> {
        let rec = self.seal(plaintext)?;
        w.write_all(&rec)?;
        w.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (CipherState, CipherState) {
        (CipherState::new(&[7; 32]), CipherState::new(&[7; 32]))
    }

    #[test]
    fn roundtrip() {
        let (mut a, mut b) = pair();
        let mut wire = vec![];
        a.write_record(&mut wire, b"hello").unwrap();
        a.write_record(&mut wire, b"").unwrap();
        let mut r = &wire[..];
        assert_eq!(b.read_record(&mut r).unwrap(), b"hello");
        assert_eq!(b.read_record(&mut r).unwrap(), b"");
    }

    #[test]
    fn tamper_replay_and_reorder_fail() {
        let (mut a, mut b) = pair();
        let r1 = a.seal(b"one").unwrap();
        let r2 = a.seal(b"two").unwrap();

        let mut bad = r1.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(
            b.read_record(&mut &bad[..]),
            Err(TransportError::Decrypt)
        ));

        // Reordered: r2 delivered where r1 was expected.
        let (_, mut b) = pair();
        assert!(matches!(
            b.read_record(&mut &r2[..]),
            Err(TransportError::Decrypt)
        ));

        // Replayed: r1 twice.
        let (_, mut b) = pair();
        b.read_record(&mut &r1[..]).unwrap();
        assert!(matches!(
            b.read_record(&mut &r1[..]),
            Err(TransportError::Decrypt)
        ));
    }

    #[test]
    fn oversized_length_rejected_before_allocation() {
        let (_, mut b) = pair();
        let wire = u32::MAX.to_le_bytes();
        assert!(matches!(
            b.read_record(&mut &wire[..]),
            Err(TransportError::TooLarge(_))
        ));
    }

    #[test]
    fn different_keys_fail() {
        let mut a = CipherState::new(&[1; 32]);
        let mut b = CipherState::new(&[2; 32]);
        let r = a.seal(b"x").unwrap();
        assert!(b.read_record(&mut &r[..]).is_err());
    }
}
