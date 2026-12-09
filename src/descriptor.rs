//! Policy descriptors: the canonical text form of a spending policy
//! (docs/ARCHITECTURE.md §2b), for sharing it between co-signers and
//! backing it up next to the seed.
//!
//! ```text
//! policy(and(keys(2,[1a2b3c4d/7]192s:<hex>,192s:<hex>,192s:<hex>)),and(keys(1,192s:<hex>),older(1008)))#0f1e2d3c
//! ```
//!
//! * `policy(...)` lists the clauses, in tree order; each is `and(...)` of
//!   its conditions, in order. The text fixes the address exactly.
//! * Conditions: `keys(k,KEY,...)`, `after(HEIGHT)`, `after_time(UNIX)`,
//!   `older(BLOCKS)` and `hashlock(HEX)` (the 32-byte SHAKE256-256 digest).
//! * A key is `SCHEME:HEX` (scheme short names `128f`, `128s`, `192s`,
//!   `256s`, `hybrid`), optionally prefixed by its **origin**
//!   `[FINGERPRINT/INDEX]`: the deriving wallet's 4-byte fingerprint and the
//!   key's index. A wallet restored from its seed alone re-derives its keys
//!   from their origins when it imports the descriptor.
//! * `#` and 8 hex digits: a checksum of everything before it, so a
//!   mistyped or truncated descriptor is refused rather than tracked.
//!
//! Only one spelling is accepted (lower-case hex, no spaces, no leading
//! zeros, every clause in `and(...)`), so a descriptor round-trips exactly.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::crypto::{PublicKey, SigScheme};
use crate::hash::{tagged_hash, to_hex};
use crate::policy::{Clause, Condition, Policy, PolicyError};

/// Where a key came from: the deriving wallet's fingerprint and the key's
/// index in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyOrigin {
    pub fingerprint: [u8; 4],
    pub index: u32,
}

/// A policy with the origins of those of its keys that have one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub policy: Policy,
    pub origins: HashMap<PublicKey, KeyOrigin>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// Malformed text, at this byte offset.
    Syntax(usize),
    /// No checksum, or the wrong one.
    Checksum,
    /// A key whose bytes don't fit its scheme.
    BadKey,
    /// One key given two different origins, or an origin in one place and
    /// none in another.
    ConflictingOrigin,
    /// A well-formed text describing an invalid policy.
    Policy(PolicyError),
}

/// The checksum of a descriptor's body: 4 bytes of a tagged hash.
pub fn checksum(body: &str) -> String {
    to_hex(&tagged_hash("BQPCOIN/descriptor/v1", &[body.as_bytes()]).as_bytes()[..4])
}

impl Descriptor {
    /// A descriptor with no origins.
    pub fn new(policy: Policy) -> Self {
        Descriptor {
            policy,
            origins: HashMap::new(),
        }
    }

    pub fn address(&self) -> crate::crypto::Address {
        self.policy.address()
    }

    fn body(&self) -> String {
        let key = |pk: &PublicKey| {
            let origin = self.origins.get(pk).map_or(String::new(), |o| {
                format!("[{}/{}]", to_hex(&o.fingerprint), o.index)
            });
            format!("{origin}{}:{}", pk.scheme.short_name(), to_hex(&pk.bytes))
        };
        let cond = |c: &Condition| match c {
            Condition::Keys { k, keys } => {
                let ks: Vec<String> = keys.iter().map(key).collect();
                format!("keys({k},{})", ks.join(","))
            }
            Condition::AfterHeight(h) => format!("after({h})"),
            Condition::AfterTime(t) => format!("after_time({t})"),
            Condition::OlderBlocks(n) => format!("older({n})"),
            Condition::HashLock(h) => format!("hashlock({})", to_hex(h)),
        };
        let clauses: Vec<String> = self
            .policy
            .clauses
            .iter()
            .map(|c| {
                let cs: Vec<String> = c.0.iter().map(cond).collect();
                format!("and({})", cs.join(","))
            })
            .collect();
        format!("policy({})", clauses.join(","))
    }

    pub fn parse(text: &str) -> Result<Self, DescriptorError> {
        let (body, sum) = text.rsplit_once('#').ok_or(DescriptorError::Checksum)?;
        if sum != checksum(body) {
            return Err(DescriptorError::Checksum);
        }
        let mut p = Parser {
            s: body.as_bytes(),
            i: 0,
            origins: HashMap::new(),
            bare: HashSet::new(),
        };
        p.lit("policy(")?;
        let clauses = p.list(Parser::clause)?;
        p.lit(")")?;
        if p.i != p.s.len() {
            return Err(DescriptorError::Syntax(p.i));
        }
        if p.bare.iter().any(|k| p.origins.contains_key(k)) {
            return Err(DescriptorError::ConflictingOrigin);
        }
        let policy = Policy::new(clauses).map_err(DescriptorError::Policy)?;
        Ok(Descriptor {
            policy,
            origins: p.origins,
        })
    }
}

impl fmt::Display for Descriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let body = self.body();
        write!(f, "{body}#{}", checksum(&body))
    }
}

impl std::str::FromStr for Descriptor {
    type Err = DescriptorError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    origins: HashMap<PublicKey, KeyOrigin>,
    /// Keys written without an origin somewhere.
    bare: HashSet<PublicKey>,
}

impl Parser<'_> {
    fn err<T>(&self) -> Result<T, DescriptorError> {
        Err(DescriptorError::Syntax(self.i))
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn lit(&mut self, l: &str) -> Result<(), DescriptorError> {
        if self.s[self.i..].starts_with(l.as_bytes()) {
            self.i += l.len();
            Ok(())
        } else {
            self.err()
        }
    }

    /// One or more items separated by commas.
    fn list<T>(
        &mut self,
        item: fn(&mut Self) -> Result<T, DescriptorError>,
    ) -> Result<Vec<T>, DescriptorError> {
        let mut v = vec![item(self)?];
        while self.peek() == Some(b',') {
            self.i += 1;
            v.push(item(self)?);
        }
        Ok(v)
    }

    fn take_while(&mut self, f: impl Fn(u8) -> bool) -> &str {
        let start = self.i;
        while self.peek().is_some_and(&f) {
            self.i += 1;
        }
        // Only ASCII bytes are taken.
        std::str::from_utf8(&self.s[start..self.i]).unwrap()
    }

    /// A decimal number with no sign or leading zeros.
    fn number<T: std::str::FromStr>(&mut self) -> Result<T, DescriptorError> {
        let at = self.i;
        let d = self.take_while(|b| b.is_ascii_digit());
        if d.is_empty() || (d.len() > 1 && d.starts_with('0')) {
            return Err(DescriptorError::Syntax(at));
        }
        d.parse().map_err(|_| DescriptorError::Syntax(at))
    }

    /// Lower-case hex of exactly `len` bytes.
    fn hex(&mut self, len: usize) -> Result<Vec<u8>, DescriptorError> {
        let at = self.i;
        let h = self.take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if h.len() != 2 * len {
            return Err(DescriptorError::Syntax(at));
        }
        crate::hash::from_hex(h).ok_or(DescriptorError::Syntax(at))
    }

    fn clause(&mut self) -> Result<Clause, DescriptorError> {
        self.lit("and(")?;
        let conds = self.list(Parser::condition)?;
        self.lit(")")?;
        Ok(Clause(conds))
    }

    fn condition(&mut self) -> Result<Condition, DescriptorError> {
        let at = self.i;
        let name = self.take_while(|b| b.is_ascii_lowercase() || b == b'_');
        let c = match name {
            "keys" => {
                self.lit("(")?;
                let k = self.number()?;
                self.lit(",")?;
                let keys = self.list(Parser::key)?;
                Condition::Keys { k, keys }
            }
            "after" => {
                self.lit("(")?;
                Condition::AfterHeight(self.number()?)
            }
            "after_time" => {
                self.lit("(")?;
                Condition::AfterTime(self.number()?)
            }
            "older" => {
                self.lit("(")?;
                Condition::OlderBlocks(self.number()?)
            }
            "hashlock" => {
                self.lit("(")?;
                Condition::HashLock(self.hex(32)?.try_into().unwrap())
            }
            _ => return Err(DescriptorError::Syntax(at)),
        };
        self.lit(")")?;
        Ok(c)
    }

    fn key(&mut self) -> Result<PublicKey, DescriptorError> {
        let origin = if self.peek() == Some(b'[') {
            self.i += 1;
            let fingerprint = self.hex(4)?.try_into().unwrap();
            self.lit("/")?;
            let index = self.number()?;
            self.lit("]")?;
            Some(KeyOrigin { fingerprint, index })
        } else {
            None
        };
        let at = self.i;
        let name = self.take_while(|b| b.is_ascii_alphanumeric());
        let scheme = SigScheme::from_short_name(name).ok_or(DescriptorError::Syntax(at))?;
        self.lit(":")?;
        let at = self.i;
        let bytes = self.take_while(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if bytes.len() != 2 * scheme.public_key_len() {
            return Err(if bytes.is_empty() {
                DescriptorError::Syntax(at)
            } else {
                DescriptorError::BadKey
            });
        }
        let pk = PublicKey {
            scheme,
            bytes: crate::hash::from_hex(bytes).ok_or(DescriptorError::Syntax(at))?,
        };
        match origin {
            Some(o) => {
                if *self.origins.entry(pk.clone()).or_insert(o) != o {
                    return Err(DescriptorError::ConflictingOrigin);
                }
            }
            None => {
                self.bare.insert(pk.clone());
            }
        }
        Ok(pk)
    }
}
