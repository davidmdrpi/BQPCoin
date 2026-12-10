//! Default bootstrap peers ("seeds").
//!
//! Every default seed is identity-pinned: an entry is
//! `NODEID@HOST:PORT`, the same form as `--seed`, and the node dials it
//! only if the peer proves that SLH-DSA identity in the handshake. So a
//! seed's DNS name, or a network path to it, can't substitute a peer of
//! its own. For the same reason there are no DNS seeds (a DNS answer
//! carries addresses, not identities).
//!
//! The lists live in [`Params::default_seeds`](crate::params::Params);
//! regtest's is empty, and so is mainnet's until launch nodes exist.
//! Seeds are the last resort: anchors from the previous run and the
//! address book are dialled first, and a node that already knows peers
//! waits [`NodeConfig::seed_fallback_delay`](super::node::NodeConfig)
//! before using a seed at all.

use crate::crypto::Address;
use std::net::{SocketAddr, ToSocketAddrs};

/// One default seed: an identity and where to reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedSpec {
    pub node_id: Address,
    /// A DNS name or an IP address (IPv6 in brackets).
    pub host: String,
    pub port: u16,
}

impl SeedSpec {
    /// Parse `NODEID@HOST:PORT`. The identity is required.
    pub fn parse(s: &str) -> Result<SeedSpec, String> {
        let (id, hp) = s
            .split_once('@')
            .ok_or_else(|| format!("{s:?}: a seed must be pinned (NODEID@HOST:PORT)"))?;
        let node_id = Address::decode(id).ok_or_else(|| format!("{s:?}: bad node ID"))?;
        let (host, port) = hp
            .rsplit_once(':')
            .ok_or_else(|| format!("{s:?}: missing :PORT"))?;
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{s:?}: bad port"))?;
        let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        let valid = match bare {
            Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
            None => {
                !host.is_empty()
                    && !host.contains(':')
                    && host
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            }
        };
        if !valid {
            return Err(format!("{s:?}: bad host"));
        }
        Ok(SeedSpec {
            node_id,
            host: host.to_string(),
            port,
        })
    }

    /// The seed's first resolved address.
    pub fn resolve(&self) -> std::io::Result<SocketAddr> {
        (self.host.as_str(), self.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("no address"))
    }
}

/// Parse a network's default seed list. A bad entry is a bug in the
/// parameters, so it is an error, not skipped.
pub fn parse_all(list: &[&str]) -> Result<Vec<SeedSpec>, String> {
    list.iter().map(|s| SeedSpec::parse(s)).collect()
}

/// Resolve seeds for `NodeConfig::seeds`. One that doesn't resolve (no
/// DNS, a name gone) is reported and left out; the others still serve.
pub fn resolve_all(specs: &[SeedSpec]) -> (Vec<(SocketAddr, Option<Address>)>, Vec<String>) {
    let mut ok = vec![];
    let mut failed = vec![];
    for s in specs {
        match s.resolve() {
            Ok(a) => ok.push((a, Some(s.node_id))),
            Err(e) => failed.push(format!("{}:{}: {e}", s.host, s.port)),
        }
    }
    (ok, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, SigScheme};
    use crate::params::Params;

    fn id() -> Address {
        KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"seed").address()
    }

    #[test]
    fn every_networks_default_seeds_are_pinned_and_parse() {
        for p in [Params::mainnet(), Params::regtest()] {
            let specs = parse_all(p.default_seeds).unwrap();
            assert_eq!(specs.len(), p.default_seeds.len());
        }
        // Local test networks never dial out on their own.
        assert!(Params::regtest().default_seeds.is_empty());
    }

    #[test]
    fn seed_entries_parse_strictly() {
        let id = id();
        let ok = |s: &str| SeedSpec::parse(&format!("{}@{s}", id.encode())).unwrap();
        assert_eq!(ok("seed-1.example.org:9333").host, "seed-1.example.org");
        assert_eq!(ok("203.0.113.7:9333").port, 9333);
        assert_eq!(ok("[2001:db8::1]:9333").host, "[2001:db8::1]");
        for bad in [
            "seed.example.org:9333".to_string(), // not pinned
            format!("{}x@seed.example.org:9333", id.encode()),
            format!("{}@seed.example.org", id.encode()),
            format!("{}@seed.example.org:0", id.encode()),
            format!("{}@seed.example.org:65536", id.encode()),
            format!("{}@:9333", id.encode()),
            format!("{}@2001:db8::1:9333", id.encode()), // v6 without brackets
            format!("{}@[not-v6]:9333", id.encode()),
            format!("{}@seed/x:9333", id.encode()),
        ] {
            assert!(SeedSpec::parse(&bad).is_err(), "{bad} accepted");
        }
        assert!(parse_all(&["nope"]).is_err());
    }

    #[test]
    fn unresolvable_seeds_are_reported_and_skipped() {
        let id = id();
        let specs = parse_all(&[
            &format!("{}@127.0.0.1:9333", id.encode()),
            &format!("{}@nonexistent.invalid:9333", id.encode()),
        ])
        .unwrap();
        let (ok, failed) = resolve_all(&specs);
        assert_eq!(ok, vec![("127.0.0.1:9333".parse().unwrap(), Some(id))]);
        assert_eq!(failed.len(), 1);
        assert!(failed[0].starts_with("nonexistent.invalid:9333"));
    }
}
