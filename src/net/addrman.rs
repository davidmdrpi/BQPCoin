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
    tried: bool,
    slot: usize,
}

impl Entry {
    fn is_terrible(&self, now: u64) -> bool {
        self.pa.last_seen + HORIZON_SECS < now
            || (self.last_success == 0 && self.attempts >= MAX_FRESH_FAILURES)
            || self.attempts >= MAX_FAILURES
    }

    fn in_backoff(&self, now: u64) -> bool {
        self.attempts > 0 && self.last_try + (RETRY_BASE_SECS << self.attempts.min(6)) > now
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
        self.entries.get(addr).map(|e| &e.pa)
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

    fn new_slot(&self, a: &SocketAddr, source: &IpAddr) -> usize {
        let g = netgroup(&a.ip());
        let sg = netgroup(source);
        let i =
            key_hash(&self.key, "BQPCOIN/addrman/new-i", &[&g, &sg]) % NEW_BUCKETS_PER_SOURCE_GROUP;
        let bucket = key_hash(&self.key, "BQPCOIN/addrman/new-b", &[&sg, &i.to_le_bytes()])
            as usize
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

    /// Put an entry into the new table. Returns false (and drops it) if
    /// its slot holds a healthy entry.
    fn place_new(&mut self, mut e: Entry, source: &IpAddr, now: u64) -> bool {
        let slot = self.new_slot(&e.pa.addr, source);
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
    pub fn add(&mut self, pa: PeerAddr, source: IpAddr, now: u64) -> bool {
        if !self.acceptable(&pa.addr) || pa.last_seen > now + MAX_FUTURE_SECS {
            return false;
        }
        if pa.last_seen + HORIZON_SECS < now {
            return false;
        }
        if let Some(e) = self.entries.get_mut(&pa.addr) {
            e.pa.last_seen = e.pa.last_seen.max(pa.last_seen);
            // A verified (tried) identity is never overwritten by gossip.
            if !e.tried && pa.node_id.is_some() {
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
        };
        self.place_new(e, &source, now)
    }

    /// Record a connection attempt (call before dialling).
    pub fn mark_attempt(&mut self, addr: &SocketAddr, now: u64) {
        if let Some(e) = self.entries.get_mut(addr) {
            e.attempts += 1;
            e.last_try = now;
        }
    }

    /// Record a successful outbound handshake with `node_id` at `addr`, and
    /// move the address to the tried table. If the tried slot is taken, the
    /// occupant is moved back to the new table rather than discarded.
    pub fn mark_good(&mut self, addr: &SocketAddr, node_id: Address, now: u64) {
        if !self.acceptable(addr) {
            return;
        }
        if !self.entries.contains_key(addr) {
            let pa = PeerAddr {
                addr: *addr,
                node_id: Some(node_id),
                last_seen: now,
            };
            if !self.add(pa, addr.ip(), now) {
                // Its new slot is held by a healthy entry; still record it
                // in tried, which is where a verified address belongs.
                let e = Entry {
                    pa: PeerAddr {
                        addr: *addr,
                        node_id: Some(node_id),
                        last_seen: now,
                    },
                    last_try: 0,
                    last_success: 0,
                    attempts: 0,
                    tried: false,
                    slot: usize::MAX,
                };
                self.entries.insert(*addr, e);
            }
        }
        let mut e = self.entries.remove(addr).expect("inserted above");
        if !e.tried && e.slot != usize::MAX && self.new_slots[e.slot] == Some(*addr) {
            self.new_slots[e.slot] = None;
        }
        if e.tried && self.tried_slots[e.slot] == Some(*addr) {
            self.tried_slots[e.slot] = None;
        }
        e.pa.node_id = Some(node_id);
        e.pa.last_seen = now;
        e.last_success = now;
        e.last_try = now;
        e.attempts = 0;
        let slot = self.tried_slot(addr);
        if let Some(occ) = self.tried_slots[slot].take()
            && let Some(o) = self.entries.remove(&occ)
        {
            let src = o.pa.addr.ip();
            self.place_new(o, &src, now);
        }
        e.tried = true;
        e.slot = slot;
        self.tried_slots[slot] = Some(*addr);
        self.entries.insert(*addr, e);
    }

    /// Pick an address to dial: tried and new tables with equal chance,
    /// skipping exclusions, terrible entries and entries in retry backoff.
    pub fn select(&self, now: u64, ex: &Exclusions) -> Option<PeerAddr> {
        let eligible = |tried: bool| -> Vec<&Entry> {
            self.entries
                .values()
                .filter(|e| {
                    e.tried == tried
                        && !e.is_terrible(now)
                        && !e.in_backoff(now)
                        && !ex.addrs.contains(&e.pa.addr)
                        && !ex.groups.contains(&netgroup(&e.pa.addr.ip()))
                        && !e.pa.node_id.is_some_and(|id| ex.node_ids.contains(&id))
                })
                .collect()
        };
        let (tried, new) = (eligible(true), eligible(false));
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

    /// A random sample to share with a peer: about a quarter of the healthy
    /// entries (at least 23 when available), capped at `max`. Never the
    /// whole table, so peers can't fingerprint us by it.
    pub fn sample(&self, max: usize, now: u64) -> Vec<PeerAddr> {
        let mut healthy: Vec<&Entry> = self
            .entries
            .values()
            .filter(|e| !e.is_terrible(now))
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
        w.u32(1).raw(&self.key).varint(self.entries.len() as u64);
        for e in self.entries.values() {
            e.pa.encode(&mut w);
            w.u64(e.last_try)
                .u64(e.last_success)
                .u32(e.attempts)
                .u8(e.tried as u8);
        }
        w.finish()
    }

    /// Restore a saved book. Entries are re-bucketed with the saved key.
    /// Source groups aren't stored, so restored new entries are bucketed by
    /// their own group.
    pub fn decode(b: &[u8], accept_private: bool, now: u64) -> Result<Self, DecodeError> {
        let mut r = Reader::new(b);
        if r.u32()? != 1 {
            return Err(DecodeError::Invalid("peers.dat version"));
        }
        let mut book = AddrBook::new(accept_private);
        book.key = r.array()?;
        let n = r.count(1 + 4 + 2 + 1 + 8 + 8 + 8 + 4 + 1)?;
        for _ in 0..n {
            let pa = PeerAddr::decode(&mut r)?;
            let (last_try, last_success, attempts) = (r.u64()?, r.u64()?, r.u32()?);
            let tried = r.u8()? == 1;
            if !book.acceptable(&pa.addr) || book.entries.contains_key(&pa.addr) {
                continue;
            }
            let src = pa.addr.ip();
            let e = Entry {
                pa,
                last_try,
                last_success,
                attempts,
                tried: false,
                slot: 0,
            };
            if e.is_terrible(now) {
                continue;
            }
            if tried {
                let slot = book.tried_slot(&e.pa.addr);
                if book.tried_slots[slot].is_none() {
                    let addr = e.pa.addr;
                    book.tried_slots[slot] = Some(addr);
                    book.entries.insert(
                        addr,
                        Entry {
                            tried: true,
                            slot,
                            ..e
                        },
                    );
                    continue;
                }
            }
            book.place_new(e, &src, now);
        }
        r.finish()?;
        Ok(book)
    }
}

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
        assert_eq!(g("2001:4860:1::1"), g("2001:4860:ffff::2"));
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
        // Gossip can't overwrite a verified identity.
        let mut forged = pa("1.2.3.4:9333");
        forged.node_id = Some(id(66));
        b.add(forged, src, NOW);
        assert_eq!(b.get(&a).unwrap().node_id, Some(id(9)));
        // Manual connections to unknown addresses are recorded too.
        let m: SocketAddr = "9.9.9.9:1".parse().unwrap();
        b.mark_good(&m, id(3), NOW);
        assert_eq!(b.get(&m).unwrap().node_id, Some(id(3)));
    }

    #[test]
    fn select_respects_exclusions_and_backoff() {
        let src: IpAddr = "8.8.8.8".parse().unwrap();
        let mut b = AddrBook::new(false);
        b.add(pa("1.2.3.4:1"), src, NOW);
        b.add(pa("5.6.7.8:1"), src, NOW);
        let mut ex = Exclusions::default();
        ex.groups.insert(netgroup(&"1.2.0.0".parse().unwrap()));
        for _ in 0..20 {
            assert_eq!(
                b.select(NOW, &ex).unwrap().addr,
                "5.6.7.8:1".parse().unwrap()
            );
        }
        // After a failed attempt, 5.6.7.8 is in backoff.
        b.mark_attempt(&"5.6.7.8:1".parse().unwrap(), NOW);
        assert!(b.select(NOW + 1, &ex).is_none());
        assert!(b.select(NOW + 2 * RETRY_BASE_SECS + 1, &ex).is_some());
        // Repeated failures without success make an entry terrible.
        for _ in 0..MAX_FRESH_FAILURES {
            b.mark_attempt(&"5.6.7.8:1".parse().unwrap(), NOW);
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
