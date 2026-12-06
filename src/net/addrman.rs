//! Address book for peer discovery, with eclipse-attack resistance.
//!
//! An eclipse attacker tries to fill a node's address book with addresses
//! it controls, so that every outbound connection goes to the attacker.
//! The defences here follow Bitcoin Core's `addrman`, scaled down:
//!
//! * **Two tables.** *New* holds addresses we have only heard about; *tried*
//!   holds addresses we have successfully connected to (and whose node
//!   identity we have verified with an SLH-DSA handshake).
//! * **Keyed bucketing.** An address's bucket is a keyed hash (secret,
//!   per-node key) of its network group and of the group of the peer that
//!   told us about it. One source group can reach at most
//!   [`NEW_BUCKETS_PER_SOURCE_GROUP`] of the [`NEW_BUCKETS`] new buckets,
//!   and one address group at most [`TRIED_BUCKETS_PER_GROUP`] tried
//!   buckets. Flooding from a few sources therefore can't displace
//!   addresses learned from everyone else, and the attacker can't predict
//!   where its addresses land.
//! * **No eviction of live entries.** A new address only replaces a slot's
//!   occupant if that occupant is "terrible" (stale, or repeatedly failing).
//! * **Network groups.** IPv4 /16 and IPv6 /32. The connection manager
//!   keeps at most one outbound connection per group.

use crate::crypto::Address;
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const NEW_BUCKETS: usize = 64;
pub const TRIED_BUCKETS: usize = 32;
pub const BUCKET_SIZE: usize = 16;
/// How many of the new buckets one source network group can reach.
pub const NEW_BUCKETS_PER_SOURCE_GROUP: u64 = 16;
/// How many of the tried buckets one address network group can reach.
pub const TRIED_BUCKETS_PER_GROUP: u64 = 4;
/// Addresses not seen for this long are dropped.
pub const HORIZON_SECS: u64 = 30 * 24 * 60 * 60;
/// Never-successful addresses are given up after this many attempts.
const MAX_FRESH_FAILURES: u32 = 3;
/// Any address is given up after this many consecutive failures.
const MAX_FAILURES: u32 = 10;
/// Base retry delay; doubles with each consecutive failure (up to 64×).
const RETRY_BASE_SECS: u64 = 60;
/// Reject timestamps further than this in the future.
const MAX_FUTURE_SECS: u64 = 10 * 60;

/// A peer's listening address, as gossiped between nodes. The node ID (the
/// address of its SLH-DSA identity key) lets the dialler pin the identity in
/// the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PeerAddr {
    pub addr: SocketAddr,
    pub node_id: Option<Address>,
    /// Unix time the address was last known to be live.
    pub last_seen: u64,
}

impl PeerAddr {
    pub fn encode(&self, w: &mut Writer) {
        encode_socket_addr(w, &self.addr);
        match &self.node_id {
            Some(id) => w.u8(1).raw(id.0.as_bytes()),
            None => w.u8(0),
        };
        w.u64(self.last_seen);
    }

    pub fn decode(r: &mut Reader) -> Result<Self, DecodeError> {
        let addr = decode_socket_addr(r)?;
        let node_id = match r.u8()? {
            0 => None,
            1 => Some(Address(Hash512(r.array()?))),
            _ => return Err(DecodeError::Invalid("node id flag")),
        };
        Ok(PeerAddr {
            addr,
            node_id,
            last_seen: r.u64()?,
        })
    }
}

pub fn encode_socket_addr(w: &mut Writer, a: &SocketAddr) {
    match a.ip() {
        IpAddr::V4(ip) => w.u8(4).raw(&ip.octets()),
        IpAddr::V6(ip) => w.u8(6).raw(&ip.octets()),
    };
    w.raw(&a.port().to_le_bytes());
}

pub fn decode_socket_addr(r: &mut Reader) -> Result<SocketAddr, DecodeError> {
    let ip: IpAddr = match r.u8()? {
        4 => Ipv4Addr::from(r.array::<4>()?).into(),
        6 => Ipv6Addr::from(r.array::<16>()?).into(),
        _ => return Err(DecodeError::Invalid("address family")),
    };
    let port = u16::from_le_bytes(r.array()?);
    Ok(SocketAddr::new(ip, port))
}

/// The canonical form of an endpoint: an IPv4-mapped IPv6 address
/// (`[::ffff:a.b.c.d]:p`) becomes plain IPv4 (`a.b.c.d:p`). Both forms
/// reach the same listener, so everything keyed by endpoint (the address
/// book, identity pins, bans) uses this form.
///
/// Native IPv6 addresses keep their scope ID: a link-local address such as
/// `fe80::1%2` names a different endpoint on each interface, and Linux uses
/// the scope ID to pick the interface. Only the flow label is cleared, as
/// it is per-packet metadata rather than part of the endpoint.
pub fn canonical_endpoint(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V4(_) => a,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(std::net::SocketAddrV6::new(
                *v6.ip(),
                v6.port(),
                0,
                v6.scope_id(),
            )),
        },
    }
}

/// Canonical form of an IP address (see [`canonical_endpoint`]).
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    canonical(ip)
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Network group: IPv4 /16, IPv6 /32. All non-routable addresses (loopback,
/// private, link-local, …) share one group.
pub fn netgroup(ip: &IpAddr) -> Vec<u8> {
    let ip = canonical(*ip);
    if !is_routable(&ip) {
        return vec![0];
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![4, o[0], o[1]]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            vec![6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Publicly routable unicast address.
pub fn is_routable(ip: &IpAddr) -> bool {
    match canonical(*ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64/10
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

#[derive(Clone, Debug)]
struct Entry {
    pa: PeerAddr,
    last_try: u64,
    last_success: u64,
    attempts: u32,
    /// In the tried table (otherwise new).
    tried: bool,
    slot: usize,
    /// Network group of the peer we first learned this address from. Part
    /// of the new-table bucket, and persisted so placement survives
    /// restarts.
    source_group: Vec<u8>,
    /// `pa.node_id` was proven by a handshake. Independent of table
    /// membership: an entry can be verified yet sit in the new table (if
    /// its tried slot is held by a healthy incumbent).
    verified: bool,
    /// A false ID claim on this (unverified) entry has already been
    /// corrected once from a handshake. Not persisted.
    corrected: bool,
}

impl Entry {
    fn is_terrible(&self, now: u64) -> bool {
        self.pa.last_seen.saturating_add(HORIZON_SECS) < now
            || (self.last_success == 0 && self.attempts >= MAX_FRESH_FAILURES)
            || self.attempts >= MAX_FAILURES
    }

    fn in_backoff(&self, now: u64) -> bool {
        self.attempts > 0
            && self
                .last_try
                .saturating_add(RETRY_BASE_SECS << self.attempts.min(6))
                > now
    }
}

/// Things the connection manager does not want offered.
#[derive(Default)]
pub struct Exclusions {
    pub addrs: HashSet<SocketAddr>,
    pub groups: HashSet<Vec<u8>>,
    pub node_ids: HashSet<Address>,
}

pub struct AddrBook {
    key: [u8; 32],
    accept_private: bool,
    entries: HashMap<SocketAddr, Entry>,
    new_slots: Vec<Option<SocketAddr>>,
    tried_slots: Vec<Option<SocketAddr>>,
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS randomness unavailable");
    u64::from_le_bytes(b)
}

fn key_hash(key: &[u8; 32], tag: &str, parts: &[&[u8]]) -> u64 {
    let mut all: Vec<&[u8]> = vec![key];
    all.extend_from_slice(parts);
    u64::from_le_bytes(tagged_hash(tag, &all).0[..8].try_into().unwrap())
}

fn addr_bytes(a: &SocketAddr) -> Vec<u8> {
    let mut w = Writer::new();
    encode_socket_addr(&mut w, a);
    w.finish()
}

/// A timestamp is usable if it is not too far in the future and not older
/// than the horizon. All arithmetic saturates, so hostile values (e.g.
/// `u64::MAX`) are simply rejected.
pub fn timestamp_ok(last_seen: u64, now: u64) -> bool {
    last_seen <= now.saturating_add(MAX_FUTURE_SECS)
        && last_seen.saturating_add(HORIZON_SECS) >= now
}

/// Seen within `secs` of `now` (and not from the future beyond the
/// tolerated skew). Overflow-safe.
pub fn is_fresh(last_seen: u64, now: u64, secs: u64) -> bool {
    timestamp_ok(last_seen, now) && now.saturating_sub(last_seen) <= secs
}

impl AddrBook {
    /// `accept_private`: also keep non-routable addresses (local test
    /// networks). Off for public networks.
    pub fn new(accept_private: bool) -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("OS randomness unavailable");
        AddrBook {
            key,
            accept_private,
            entries: HashMap::new(),
            new_slots: vec![None; NEW_BUCKETS * BUCKET_SIZE],
            tried_slots: vec![None; TRIED_BUCKETS * BUCKET_SIZE],
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn tried_len(&self) -> usize {
        self.entries.values().filter(|e| e.tried).count()
    }

    pub fn get(&self, addr: &SocketAddr) -> Option<&PeerAddr> {
        self.entries.get(&canonical_endpoint(*addr)).map(|e| &e.pa)
    }

    /// Whether the entry's node ID has been proven by a handshake.
    pub fn is_verified(&self, addr: &SocketAddr) -> bool {
        self.entries
            .get(&canonical_endpoint(*addr))
            .is_some_and(|e| e.verified)
    }

    /// Whether the entry is in the tried table.
    pub fn is_tried(&self, addr: &SocketAddr) -> bool {
        self.entries
            .get(&canonical_endpoint(*addr))
            .is_some_and(|e| e.tried)
    }

    /// Bucket indices (new or tried) currently occupied.
    pub fn occupied_buckets(&self, tried: bool) -> HashSet<usize> {
        let slots = if tried {
            &self.tried_slots
        } else {
            &self.new_slots
        };
        slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_some())
            .map(|(i, _)| i / BUCKET_SIZE)
            .collect()
    }

    fn acceptable(&self, a: &SocketAddr) -> bool {
        a.port() != 0 && !a.ip().is_unspecified() && (self.accept_private || is_routable(&a.ip()))
    }

    fn new_slot(&self, a: &SocketAddr, source_group: &[u8]) -> usize {
        let g = netgroup(&a.ip());
        let i = key_hash(&self.key, "BQPCOIN/addrman/new-i", &[&g, source_group])
            % NEW_BUCKETS_PER_SOURCE_GROUP;
        let bucket = key_hash(
            &self.key,
            "BQPCOIN/addrman/new-b",
            &[source_group, &i.to_le_bytes()],
        ) as usize
            % NEW_BUCKETS;
        let pos = key_hash(
            &self.key,
            "BQPCOIN/addrman/new-p",
            &[&bucket.to_le_bytes(), &addr_bytes(a)],
        ) as usize
            % BUCKET_SIZE;
        bucket * BUCKET_SIZE + pos
    }

    fn tried_slot(&self, a: &SocketAddr) -> usize {
        let g = netgroup(&a.ip());
        let i = key_hash(&self.key, "BQPCOIN/addrman/tried-i", &[&addr_bytes(a)])
            % TRIED_BUCKETS_PER_GROUP;
        let bucket = key_hash(
            &self.key,
            "BQPCOIN/addrman/tried-b",
            &[&g, &i.to_le_bytes()],
        ) as usize
            % TRIED_BUCKETS;
        let pos = key_hash(
            &self.key,
            "BQPCOIN/addrman/tried-p",
            &[&bucket.to_le_bytes(), &addr_bytes(a)],
        ) as usize
            % BUCKET_SIZE;
        bucket * BUCKET_SIZE + pos
    }

    fn remove(&mut self, a: &SocketAddr) {
        if let Some(e) = self.entries.remove(a) {
            let slots = if e.tried {
                &mut self.tried_slots
            } else {
                &mut self.new_slots
            };
            if slots[e.slot] == Some(*a) {
                slots[e.slot] = None;
            }
        }
    }

    /// Put an entry into the new table at its (source-group) slot. Returns
    /// false, leaving the book unchanged, if the slot holds a healthy entry.
    fn place_new(&mut self, mut e: Entry, now: u64) -> bool {
        let slot = self.new_slot(&e.pa.addr, &e.source_group);
        if let Some(occ) = self.new_slots[slot] {
            if self.entries.get(&occ).is_some_and(|o| !o.is_terrible(now)) {
                return false;
            }
            self.remove(&occ);
        }
        e.tried = false;
        e.slot = slot;
        self.new_slots[slot] = Some(e.pa.addr);
        self.entries.insert(e.pa.addr, e);
        true
    }

    /// Learn about an address from `source`. Returns true if it was new.
    ///
    /// An existing entry's node ID is never changed by gossip: the first
    /// claim stands until a handshake verifies an identity. Otherwise a
    /// peer could re-point an honest address at an identity that will
    /// never answer there, burning its retries.
    pub fn add(&mut self, mut pa: PeerAddr, source: IpAddr, now: u64) -> bool {
        pa.addr = canonical_endpoint(pa.addr);
        if !self.acceptable(&pa.addr) || !timestamp_ok(pa.last_seen, now) {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&pa.addr) {
            e.pa.last_seen = e.pa.last_seen.max(pa.last_seen);
            if e.pa.node_id.is_none() && !e.verified {
                e.pa.node_id = pa.node_id;
            }
            return false;
        }
        let e = Entry {
            pa,
            last_try: 0,
            last_success: 0,
            attempts: 0,
            tried: false,
            slot: 0,
            source_group: netgroup(&source),
            verified: false,
            corrected: false,
        };
        self.place_new(e, now)
    }

    /// Record a connection attempt (call before dialling).
    pub fn mark_attempt(&mut self, addr: &SocketAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(&canonical_endpoint(*addr)) {
            e.attempts = e.attempts.saturating_add(1);
            e.last_try = now;
        }
    }

    /// Record a successful outbound handshake proving `node_id` at `addr`.
    ///
    /// The entry becomes *verified* (its ID can no longer be changed) and
    /// moves to the tried table, unless its tried slot holds a healthy
    /// incumbent. Then the incumbent keeps its slot, its verified ID, and
    /// its place, and the newcomer stays verified in the new table. Only a
    /// terrible incumbent is replaced.
    ///
    /// An endpoint the book didn't know yet (a seed or manual connection)
    /// goes straight to the tried table when its tried slot is free; it is
    /// only placed in the new table if the tried slot is held by a healthy
    /// incumbent. It is left out only if both slots hold healthy entries.
    pub fn mark_good(&mut self, addr: &SocketAddr, node_id: Address, now: u64) {
        let addr = canonical_endpoint(*addr);
        if !self.acceptable(&addr) {
            return;
        }
        let tslot = self.tried_slot(&addr);
        let tried_free = |b: &AddrBook| match b.tried_slots[tslot] {
            None => true,
            Some(occ) => occ == addr || b.entries.get(&occ).is_none_or(|o| o.is_terrible(now)),
        };
        if !self.entries.contains_key(&addr) {
            let e = Entry {
                pa: PeerAddr {
                    addr,
                    node_id: Some(node_id),
                    last_seen: now,
                },
                last_try: now,
                last_success: now,
                attempts: 0,
                tried: false,
                slot: 0,
                source_group: netgroup(&addr.ip()),
                verified: true,
                corrected: false,
            };
            if tried_free(self) {
                if let Some(occ) = self.tried_slots[tslot] {
                    self.remove(&occ); // terrible incumbent
                }
                self.tried_slots[tslot] = Some(addr);
                self.entries.insert(
                    addr,
                    Entry {
                        tried: true,
                        slot: tslot,
                        ..e
                    },
                );
            } else {
                // Healthy tried incumbent: fall back to the new table, and
                // give up only if that slot is healthy too.
                self.place_new(e, now);
            }
            return;
        }
        {
            let e = self.entries.get_mut(&addr).expect("present");
            e.pa.node_id = Some(node_id);
            e.verified = true;
            e.pa.last_seen = now;
            e.last_success = now;
            e.last_try = now;
            e.attempts = 0;
            if e.tried {
                return;
            }
        }
        if !tried_free(self) {
            return; // healthy incumbent wins; newcomer stays (verified) in new
        }
        if let Some(occ) = self.tried_slots[tslot] {
            self.remove(&occ);
        }
        let mut e = self.entries.remove(&addr).expect("present");
        if self.new_slots[e.slot] == Some(addr) {
            self.new_slots[e.slot] = None;
        }
        e.tried = true;
        e.slot = tslot;
        self.tried_slots[tslot] = Some(addr);
        self.entries.insert(addr, e);
    }

    fn eligible(&self, tried: bool, now: u64, ex: &Exclusions) -> Vec<&Entry> {
        self.entries
            .values()
            .filter(|e| {
                e.tried == tried
                    && e.pa.node_id.is_some()
                    && !e.is_terrible(now)
                    && !e.in_backoff(now)
                    && !ex.addrs.contains(&e.pa.addr)
                    && !ex.groups.contains(&netgroup(&e.pa.addr.ip()))
                    && !e.pa.node_id.is_some_and(|id| ex.node_ids.contains(&id))
            })
            .collect()
    }

    /// Pick an address to dial: tried and new tables with equal chance,
    /// skipping exclusions, entries without a node ID to pin, terrible
    /// entries and entries in retry backoff.
    pub fn select(&self, now: u64, ex: &Exclusions) -> Option<PeerAddr> {
        let (tried, new) = (self.eligible(true, now, ex), self.eligible(false, now, ex));
        let pool = match (tried.is_empty(), new.is_empty()) {
            (true, true) => return None,
            (false, true) => tried,
            (true, false) => new,
            (false, false) => {
                if random_u64().is_multiple_of(2) {
                    tried
                } else {
                    new
                }
            }
        };
        Some(pool[(random_u64() % pool.len() as u64) as usize].pa.clone())
    }

    /// Pick an entry from the *new* table only (for feeler connections,
    /// which test unverified addresses and promote the live ones).
    pub fn select_new(&self, now: u64, ex: &Exclusions) -> Option<PeerAddr> {
        let new = self.eligible(false, now, ex);
        if new.is_empty() {
            return None;
        }
        Some(new[(random_u64() % new.len() as u64) as usize].pa.clone())
    }

    /// A dial to `addr` reached a peer that authenticated as `observed`,
    /// not the identity the entry claimed. For an *unverified* entry the
    /// claim was only gossip, possibly a deliberately false one aimed at an
    /// honest address. So replace it with the identity the handshake just
    /// proved, and don't charge this attempt to the address. Done at most
    /// once per entry (no dial loops), and never for verified entries,
    /// whose identity a mismatch must not overturn. Returns whether the
    /// entry changed.
    pub fn correct_claim(&mut self, addr: &SocketAddr, observed: Address) -> bool {
        let Some(e) = self.entries.get_mut(&canonical_endpoint(*addr)) else {
            return false;
        };
        if e.verified || e.corrected || e.pa.node_id == Some(observed) {
            return false;
        }
        e.pa.node_id = Some(observed);
        e.corrected = true;
        e.attempts = e.attempts.saturating_sub(1);
        if e.attempts == 0 {
            e.last_try = 0;
        }
        true
    }

    /// A random sample to share with a peer: about a quarter of the healthy
    /// entries that have a node ID (at least 23 when available), capped at
    /// `max`. Never the whole table, so peers can't fingerprint us by it.
    pub fn sample(&self, max: usize, now: u64) -> Vec<PeerAddr> {
        let mut healthy: Vec<&Entry> = self
            .entries
            .values()
            .filter(|e| !e.is_terrible(now) && e.pa.node_id.is_some())
            .collect();
        let n = healthy.len();
        let k = (n * 23 / 100).max(n.min(23)).min(max);
        // Partial Fisher–Yates shuffle.
        for i in 0..k {
            let j = i + (random_u64() % (n - i) as u64) as usize;
            healthy.swap(i, j);
        }
        healthy.into_iter().take(k).map(|e| e.pa.clone()).collect()
    }

    // ------------------------------------------------------------------
    // Persistence (peers.dat)
    // ------------------------------------------------------------------

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u32(PEERS_FORMAT)
            .raw(&self.key)
            .varint(self.entries.len() as u64);
        for e in self.entries.values() {
            e.pa.encode(&mut w);
            w.u64(e.last_try)
                .u64(e.last_success)
                .u32(e.attempts)
                .u8(e.tried as u8)
                .u8(e.verified as u8)
                .bytes(&e.source_group);
        }
        w.finish()
    }

    /// Restore a saved book. With the saved key and each entry's saved
    /// source group, every entry maps to exactly the slot it held before,
    /// so restoring cannot create collisions or move entries outside their
    /// source's bucket share.
    pub fn decode(b: &[u8], accept_private: bool, now: u64) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        if r.u32()? != PEERS_FORMAT {
            return Err(DecodeError::Invalid("peers.dat version"));
        }
        let mut book = AddrBook::new(accept_private);
        book.key = r.array()?;
        let n = r.count(1 + 4 + 2 + 1 + 8 + 8 + 8 + 4 + 1 + 1 + 1)?;
        let mut tried = vec![];
        for _ in 0..n {
            let mut pa = PeerAddr::decode(&mut r)?;
            pa.addr = canonical_endpoint(pa.addr);
            let (last_try, last_success, attempts) = (r.u64()?, r.u64()?, r.u32()?);
            let in_tried = r.u8()? == 1;
            let verified = r.u8()? == 1;
            let source_group = r.bytes()?;
            if source_group.len() > 17 {
                return Err(DecodeError::Invalid("source group"));
            }
            let e = Entry {
                pa,
                last_try,
                last_success,
                attempts,
                tried: false,
                slot: 0,
                source_group,
                verified,
                corrected: false,
            };
            if !book.acceptable(&e.pa.addr)
                || book.entries.contains_key(&e.pa.addr)
                || !timestamp_ok(e.pa.last_seen, now)
                || e.is_terrible(now)
            {
                continue;
            }
            if in_tried {
                tried.push(e);
            } else {
                book.place_new(e, now);
            }
        }
        r.finish()?;
        for mut e in tried {
            let slot = book.tried_slot(&e.pa.addr);
            if book.tried_slots[slot].is_none() {
                e.tried = true;
                e.slot = slot;
                book.tried_slots[slot] = Some(e.pa.addr);
                book.entries.insert(e.pa.addr, e);
            } else {
                book.place_new(e, now);
            }
        }
        Ok(book)
    }
}

/// peers.dat format. v2 adds source groups and verification flags.
const PEERS_FORMAT: u32 = 2;

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn id(n: u8) -> Address {
        Address(Hash512([n; 64]))
    }

    fn pa(s: &str) -> PeerAddr {
        PeerAddr {
            addr: s.parse().unwrap(),
            node_id: Some(id(1)),
            last_seen: NOW,
        }
    }

    #[test]
    fn netgroups_and_routability() {
        let g = |s: &str| netgroup(&s.parse().unwrap());
        assert_eq!(g("8.8.4.4"), g("8.8.200.1"));
        assert_ne!(g("8.8.4.4"), g("8.9.4.4"));
        assert_eq!(g("2001:4860:1::1"), g("2001:4860:ffff::2"), "IPv6 /32");
        assert_ne!(g("2001:4860::1"), g("2001:4861::1"));
        assert_eq!(g("::ffff:8.8.4.4"), g("8.8.1.1"), "v4-mapped v6 is v4");
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.1.2.3",
            "::1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_routable(&s.parse().unwrap()), "{s}");
        }
        assert!(is_routable(&"8.8.8.8".parse().unwrap()));
        assert!(is_routable(&"2001:4860::8888".parse().unwrap()));
    }

    #[test]
    fn private_addresses_only_when_allowed() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut public = AddrBook::new(false);
        assert!(!public.add(pa("127.0.0.1:9333"), src, NOW));
        assert!(!public.add(pa("8.8.8.8:0"), src, NOW), "port 0");
        assert!(public.add(pa("1.2.3.4:9333"), src, NOW));
        let mut local = AddrBook::new(true);
        assert!(local.add(pa("127.0.0.1:9333"), src, NOW));
    }

    #[test]
    fn stale_and_future_timestamps_rejected() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        let mut old = pa("1.2.3.4:1");
        old.last_seen = NOW - HORIZON_SECS - 1;
        assert!(!b.add(old, src, NOW));
        let mut future = pa("1.2.3.5:1");
        future.last_seen = NOW + 3600;
        assert!(!b.add(future, src, NOW));
    }

    /// The eclipse property: one source group, however many addresses it
    /// sends, reaches at most NEW_BUCKETS_PER_SOURCE_GROUP buckets and can't
    /// evict healthy entries learned from others.
    #[test]
    fn one_source_cannot_take_over_the_new_table() {
        let mut b = AddrBook::new(false);
        // Honest addresses from many sources.
        let mut honest = vec![];
        for i in 0..200u32 {
            let a = format!("{}.{}.1.1:9333", 11 + i / 200, i % 200 + 1);
            let src: IpAddr = format!("{}.{}.0.1", 50 + i % 100, i % 7).parse().unwrap();
            if b.add(pa(&a), src, NOW) {
                honest.push(a);
            }
        }
        assert!(honest.len() > 100);
        // An attacker floods 50,000 addresses from one /16.
        let attacker: IpAddr = "66.66.1.1".parse().unwrap();
        for i in 0..50_000u32 {
            let a = format!(
                "{}.{}.{}.{}:9333",
                100 + (i >> 16) % 100,
                (i >> 8) & 255,
                i & 255,
                7
            );
            b.add(pa(&a), attacker, NOW);
        }
        // Honest entries survive.
        for a in &honest {
            assert!(b.get(&a.parse().unwrap()).is_some(), "{a} evicted");
        }
        // The attacker occupies at most its share of buckets.
        let attacker_buckets: HashSet<usize> = b
            .entries
            .values()
            .filter(|e| e.pa.addr.ip().to_string().split('.').next_back() == Some("7"))
            .map(|e| e.slot / BUCKET_SIZE)
            .collect();
        assert!(attacker_buckets.len() as u64 <= NEW_BUCKETS_PER_SOURCE_GROUP);
        assert!(b.len() <= honest.len() + NEW_BUCKETS_PER_SOURCE_GROUP as usize * BUCKET_SIZE);

        // Through save and reload: exactly the same entries survive, in
        // exactly the same slots, so the attacker stays within its share.
        let c = AddrBook::decode(&b.encode(), false, NOW).unwrap();
        let before: HashMap<SocketAddr, usize> =
            b.entries.iter().map(|(a, e)| (*a, e.slot)).collect();
        let after: HashMap<SocketAddr, usize> =
            c.entries.iter().map(|(a, e)| (*a, e.slot)).collect();
        assert_eq!(before, after);
        let reloaded_attacker_buckets: HashSet<usize> = c
            .entries
            .values()
            .filter(|e| e.pa.addr.ip().to_string().split('.').next_back() == Some("7"))
            .map(|e| e.slot / BUCKET_SIZE)
            .collect();
        assert_eq!(reloaded_attacker_buckets, attacker_buckets);
    }

    #[test]
    fn mark_good_moves_to_tried_and_pins_identity() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        let a: SocketAddr = "1.2.3.4:9333".parse().unwrap();
        b.add(pa("1.2.3.4:9333"), src, NOW);
        assert_eq!(b.tried_len(), 0);
        b.mark_good(&a, id(9), NOW);
        assert_eq!(b.tried_len(), 1);
        assert_eq!(b.get(&a).unwrap().node_id, Some(id(9)));
        assert!(b.is_verified(&a));
        // Gossip can't overwrite a verified identity.
        let mut forged = pa("1.2.3.4:9333");
        forged.node_id = Some(id(66));
        b.add(forged, src, NOW);
        assert_eq!(b.get(&a).unwrap().node_id, Some(id(9)));
        // Nor an unverified one: the first claim stands until verified.
        b.add(pa("5.5.5.5:1"), src, NOW);
        let mut other = pa("5.5.5.5:1");
        other.node_id = Some(id(77));
        b.add(other, src, NOW);
        assert_eq!(
            b.get(&"5.5.5.5:1".parse().unwrap()).unwrap().node_id,
            Some(id(1))
        );
        // Manual connections to unknown addresses are recorded too.
        let m: SocketAddr = "9.9.9.9:1".parse().unwrap();
        b.mark_good(&m, id(3), NOW);
        assert_eq!(b.get(&m).unwrap().node_id, Some(id(3)));
    }

    /// Find an address in 44.44.0.0/16 whose tried slot equals `target`'s.
    fn tried_collider(b: &AddrBook, target: &SocketAddr, skip: &[SocketAddr]) -> SocketAddr {
        let want = b.tried_slot(target);
        (0..65_536u32)
            .map(|i| SocketAddr::new(Ipv4Addr::new(44, 44, (i >> 8) as u8, i as u8).into(), 9333))
            .find(|a| a != target && !skip.contains(a) && b.tried_slot(a) == want)
            .expect("collision exists")
    }

    fn verify_at(b: &mut AddrBook, a: &SocketAddr, n: u8) {
        b.add(
            PeerAddr {
                addr: *a,
                node_id: Some(id(n)),
                last_seen: NOW,
            },
            "8.8.8.8".parse().unwrap(),
            NOW,
        );
        b.mark_good(a, id(n), NOW);
    }

    /// Tried-slot collision with a healthy incumbent: the incumbent keeps
    /// its slot and verified pin; the newcomer is verified but stays in the
    /// new table. Neither pin can be changed by later gossip.
    #[test]
    fn tried_collision_keeps_healthy_incumbent() {
        let mut b = AddrBook::new(false);
        let x: SocketAddr = "44.44.0.1:9333".parse().unwrap();
        verify_at(&mut b, &x, 1);
        assert!(b.is_tried(&x));
        let y = tried_collider(&b, &x, &[]);
        verify_at(&mut b, &y, 2);
        assert!(b.is_tried(&x) && b.is_verified(&x));
        assert!(
            !b.is_tried(&y) && b.is_verified(&y),
            "newcomer verified, in new table"
        );
        for (a, n) in [(x, 1), (y, 2)] {
            b.add(
                PeerAddr {
                    addr: a,
                    node_id: Some(id(99)),
                    last_seen: NOW,
                },
                "9.9.9.9".parse().unwrap(),
                NOW,
            );
            assert_eq!(
                b.get(&a).unwrap().node_id,
                Some(id(n)),
                "pin on {a} survives gossip"
            );
        }
    }

    /// Collision where the newcomer has no room in the new table either
    /// (its slot holds a healthy entry): nothing healthy is evicted.
    #[test]
    fn tried_collision_without_room_evicts_nothing() {
        let mut b = AddrBook::new(false);
        let x: SocketAddr = "44.44.0.1:9333".parse().unwrap();
        verify_at(&mut b, &x, 1);
        let y = tried_collider(&b, &x, &[]);
        // Occupy y's new-table slot (bucketed by y's own group, as
        // mark_good uses for unknown addresses) with a healthy entry z.
        let ys = b.new_slot(&y, &netgroup(&y.ip()));
        // Same /16 as y, so the same new bucket; only the position varies.
        let z = (0..65_536u32)
            .map(|i| SocketAddr::new(Ipv4Addr::new(44, 44, (i >> 8) as u8, i as u8).into(), 9333))
            .find(|a| *a != x && *a != y && b.new_slot(a, &netgroup(&y.ip())) == ys)
            .expect("slot collision exists");
        assert!(b.add(
            PeerAddr {
                addr: z,
                node_id: Some(id(3)),
                last_seen: NOW
            },
            y.ip(),
            NOW
        ));
        b.mark_good(&y, id(2), NOW);
        assert!(b.get(&y).is_none(), "newcomer not stored");
        assert!(b.is_tried(&x) && b.get(&x).unwrap().node_id == Some(id(1)));
        assert_eq!(b.get(&z).unwrap().node_id, Some(id(3)));
    }

    /// A seed or manual connection to an endpoint the book didn't know,
    /// whose new-table slot is taken but whose tried slot is free, is
    /// recorded in tried (it was previously dropped).
    #[test]
    fn unknown_verified_endpoint_uses_free_tried_slot() {
        let mut b = AddrBook::new(false);
        let y: SocketAddr = "44.44.0.1:9333".parse().unwrap();
        let ys = b.new_slot(&y, &netgroup(&y.ip()));
        let z = (0..65_536u32)
            .map(|i| SocketAddr::new(Ipv4Addr::new(44, 44, (i >> 8) as u8, i as u8).into(), 9333))
            .find(|a| *a != y && b.new_slot(a, &netgroup(&y.ip())) == ys)
            .expect("slot collision exists");
        assert!(b.add(
            PeerAddr {
                addr: z,
                node_id: Some(id(3)),
                last_seen: NOW
            },
            y.ip(),
            NOW
        ));
        assert!(b.tried_slots[b.tried_slot(&y)].is_none());
        b.mark_good(&y, id(2), NOW);
        assert!(b.is_tried(&y) && b.is_verified(&y));
        assert_eq!(b.get(&y).unwrap().node_id, Some(id(2)));
        assert_eq!(
            b.get(&z).unwrap().node_id,
            Some(id(3)),
            "new-table occupant untouched"
        );
    }

    /// Link-local IPv6 endpoints on different interfaces stay distinct; the
    /// scope ID survives normalisation, the flow label does not.
    #[test]
    fn ipv6_scope_ids_are_preserved() {
        use std::net::SocketAddrV6;
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let if2 = SocketAddr::V6(SocketAddrV6::new(ll, 9333, 0, 2));
        let if3 = SocketAddr::V6(SocketAddrV6::new(ll, 9333, 0, 3));
        assert_eq!(canonical_endpoint(if2), if2);
        assert_ne!(canonical_endpoint(if2), canonical_endpoint(if3));
        let SocketAddr::V6(c) = canonical_endpoint(if2) else {
            panic!()
        };
        assert_eq!(c.scope_id(), 2);
        let flow = SocketAddr::V6(SocketAddrV6::new(ll, 9333, 77, 2));
        assert_eq!(canonical_endpoint(flow), if2, "flow label cleared");
        let global: SocketAddr = "[2001:4860::8888]:1".parse().unwrap();
        assert_eq!(canonical_endpoint(global), global);
    }

    /// Both forms of an IPv4 endpoint are one entry.
    #[test]
    fn mapped_and_plain_ipv4_are_one_entry() {
        let mut b = AddrBook::new(false);
        let plain: SocketAddr = "8.8.4.4:9333".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:8.8.4.4]:9333".parse().unwrap();
        assert_eq!(canonical_endpoint(mapped), plain);
        assert!(b.add(
            PeerAddr {
                addr: mapped,
                node_id: Some(id(1)),
                last_seen: NOW
            },
            "9.9.9.9".parse().unwrap(),
            NOW
        ));
        assert!(!b.add(
            PeerAddr {
                addr: plain,
                node_id: Some(id(2)),
                last_seen: NOW
            },
            "9.9.9.9".parse().unwrap(),
            NOW
        ));
        assert_eq!(b.len(), 1);
        assert_eq!(b.get(&plain).unwrap().node_id, Some(id(1)));
        b.mark_good(&mapped, id(1), NOW);
        assert!(b.is_verified(&plain) && b.is_tried(&plain));
    }

    /// A false gossip claim on an unverified entry is corrected once from the
    /// handshake, without penalising the address; verified entries and
    /// repeat corrections are left alone.
    #[test]
    fn false_claim_corrected_once_without_penalty() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        let a: SocketAddr = "1.2.3.4:9333".parse().unwrap();
        b.add(
            PeerAddr {
                addr: a,
                node_id: Some(id(66)),
                last_seen: NOW,
            },
            src,
            NOW,
        );
        b.mark_attempt(&a, NOW); // the dial that hit the real identity
        assert!(
            b.select(NOW + 1, &Exclusions::default()).is_none(),
            "in backoff"
        );
        assert!(b.correct_claim(&a, id(7)));
        assert_eq!(b.get(&a).unwrap().node_id, Some(id(7)));
        assert!(
            b.select(NOW + 1, &Exclusions::default()).is_some(),
            "attempt not charged"
        );
        assert!(!b.correct_claim(&a, id(8)), "only once");
        let v: SocketAddr = "5.6.7.8:1".parse().unwrap();
        b.mark_good(&v, id(1), NOW);
        assert!(
            !b.correct_claim(&v, id(2)),
            "verified identity is never overturned"
        );
        assert_eq!(b.get(&v).unwrap().node_id, Some(id(1)));
    }

    #[test]
    fn select_new_only_offers_new_table() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        let t: SocketAddr = "1.2.3.4:1".parse().unwrap();
        b.mark_good(&t, id(1), NOW);
        assert!(b.select_new(NOW, &Exclusions::default()).is_none());
        b.add(pa("5.6.7.8:1"), src, NOW);
        assert_eq!(
            b.select_new(NOW, &Exclusions::default()).unwrap().addr,
            "5.6.7.8:1".parse().unwrap()
        );
    }

    /// A terrible incumbent is replaced.
    #[test]
    fn tried_collision_replaces_terrible_incumbent() {
        let mut b = AddrBook::new(false);
        let x: SocketAddr = "44.44.0.1:9333".parse().unwrap();
        verify_at(&mut b, &x, 1);
        for _ in 0..MAX_FAILURES {
            b.mark_attempt(&x, NOW);
        }
        let y = tried_collider(&b, &x, &[]);
        verify_at(&mut b, &y, 2);
        assert!(b.is_tried(&y));
        assert!(b.get(&x).is_none());
    }

    #[test]
    fn hostile_timestamps_are_rejected_without_panicking() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        for t in [u64::MAX, u64::MAX - 1, NOW + MAX_FUTURE_SECS + 1, 0] {
            let mut p = pa("1.2.3.4:1");
            p.last_seen = t;
            assert!(!b.add(p, src, NOW), "timestamp {t}");
            assert!(!is_fresh(t, NOW, 600));
        }
        assert!(is_fresh(NOW - 5, NOW, 600));
        // Saved entries with extreme values decode without overflow.
        b.add(pa("1.2.3.4:1"), src, NOW);
        let e = b.entries.get_mut(&"1.2.3.4:1".parse().unwrap()).unwrap();
        e.last_try = u64::MAX;
        e.attempts = u32::MAX;
        let c = AddrBook::decode(&b.encode(), false, NOW).unwrap();
        assert!(c.select(NOW, &Exclusions::default()).is_none());
        assert!(c.sample(10, NOW).is_empty());
    }

    #[test]
    fn select_respects_exclusions_and_backoff() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        assert!(b.add(pa("1.2.3.4:1"), src, NOW));
        // Both entries share a source, so with the book's random key the
        // second can land on the first's new-table slot (and, correctly,
        // not be stored). Take the first candidate that is stored.
        let other: SocketAddr = (1..=64)
            .map(|i| format!("5.6.7.{i}:1").parse().unwrap())
            .find(|a: &SocketAddr| b.add(pa(&a.to_string()), src, NOW))
            .expect("a free slot");
        let mut ex = Exclusions::default();
        ex.groups.insert(netgroup(&"1.2.0.0".parse().unwrap()));
        for _ in 0..20 {
            assert_eq!(b.select(NOW, &ex).unwrap().addr, other);
        }
        // After a failed attempt, it is in backoff.
        b.mark_attempt(&other, NOW);
        assert!(b.select(NOW + 1, &ex).is_none());
        assert!(b.select(NOW + 2 * RETRY_BASE_SECS + 1, &ex).is_some());
        // Repeated failures without success make an entry terrible.
        for _ in 0..MAX_FRESH_FAILURES {
            b.mark_attempt(&other, NOW);
        }
        assert!(b.select(NOW + 1_000_000, &ex).is_none());
        ex.addrs.insert("1.2.3.4:1".parse().unwrap());
        ex.groups.clear();
        assert!(b.select(NOW, &ex).is_none());
    }

    #[test]
    fn sample_is_partial() {
        let mut b = AddrBook::new(false);
        for i in 0..400u32 {
            let a = format!("{}.{}.3.4:9333", 20 + i / 200, i % 200);
            b.add(
                pa(&a),
                format!("{}.1.1.1", 30 + i % 150).parse().unwrap(),
                NOW,
            );
        }
        let n = b.len();
        let s = b.sample(1000, NOW);
        assert!(s.len() < n && s.len() >= n * 23 / 100, "{} of {n}", s.len());
        assert_eq!(
            s.iter().collect::<HashSet<_>>().len(),
            s.len(),
            "no duplicates"
        );
        assert!(b.sample(10, NOW).len() <= 10);
    }

    #[test]
    fn persistence_roundtrip() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        for i in 1..50u8 {
            b.add(pa(&format!("{i}.2.3.4:9333")), src, NOW);
        }
        b.mark_good(&"7.2.3.4:9333".parse().unwrap(), id(7), NOW);
        let bytes = b.encode();
        let c = AddrBook::decode(&bytes, false, NOW).unwrap();
        assert_eq!(c.key, b.key);
        assert_eq!(c.tried_len(), 1);
        assert_eq!(
            c.get(&"7.2.3.4:9333".parse().unwrap()).unwrap().node_id,
            Some(id(7))
        );
        assert!(c.len() >= b.len() - 5, "nearly all entries restored");
        assert!(AddrBook::decode(&bytes[..bytes.len() - 1], false, NOW).is_err());
    }
}
