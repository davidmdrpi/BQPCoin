//! Peer-to-peer networking.
//!
//! * [`kem`]: hybrid FrodoKEM ⊕ HQC key encapsulation.
//! * [`handshake`]: mutually authenticated key exchange with SLH-DSA
//!   node identities.
//! * [`transport`]: ChaCha20-Poly1305 framed records.
//! * [`message`]: the wire protocol.
//! * [`node`]: peer management, header-first sync and relay.

pub mod addrman;
pub mod handshake;
pub mod kem;
pub mod message;
pub mod node;
pub mod transport;
