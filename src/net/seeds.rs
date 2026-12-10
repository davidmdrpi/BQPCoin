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
//! regtest's is empty, and so is mainnet's until launch nodes exist. A seed
//! given by name is resolved by the node when it needs seeds, and again
//! every `NodeConfig::seed_retry`, so DNS that is down at start or
//! addresses that change don't leave it isolated; every address a name
//! resolves to is a candidate, pinned to the seed's identity.
//! Seeds are the last resort: anchors from the previous run and the
//! address book are dialled first, and a node that already knows peers
//! waits [`NodeConfig::seed_fallback_delay`](super::node::NodeConfig)
//! before using a seed at all.

use crate::crypto::Address;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// One seed: where to reach it and, for a default seed always, the
/// identity it must prove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedSpec {
    pub node_id: Option<Address>,
    /// A DNS name or an IP address, without brackets (`::1`, not `[::1]`).
    pub host: String,
    pub port: u16,
}

impl SeedSpec {
    /// Parse `[NODEID@]HOST:PORT` (an operator's `--seed`). IPv6 goes in
    /// brackets.
    pub fn parse(s: &str) -> Result<SeedSpec, String> {
        let (node_id, hp) = match s.split_once('@') {
            Some((id, hp)) => (
                Some(Address::decode(id).ok_or_else(|| format!("{s:?}: bad node ID"))?),
                hp,
            ),
            None => (None, s),
        };
        let (host, port) = hp
            .rsplit_once(':')
            .ok_or_else(|| format!("{s:?}: missing :PORT"))?;
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{s:?}: bad port"))?;
        let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) if v6.parse::<std::net::Ipv6Addr>().is_ok() => v6.to_string(),
            Some(_) => return Err(format!("{s:?}: bad IPv6 address")),
            None if !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') =>
            {
                host.to_string()
            }
            None => return Err(format!("{s:?}: bad host")),
        };
        Ok(SeedSpec {
            node_id,
            host,
            port,
        })
    }

    /// Parse a default seed: as [`parse`](Self::parse), but the identity is
    /// required.
    pub fn parse_pinned(s: &str) -> Result<SeedSpec, String> {
        let spec = Self::parse(s)?;
        if spec.node_id.is_none() {
            return Err(format!(
                "{s:?}: a default seed must be pinned (NODEID@HOST:PORT)"
            ));
        }
        Ok(spec)
    }

    /// The address itself, if the host is an IP literal (no DNS needed).
    pub fn literal(&self) -> Option<SocketAddr> {
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Every address the host resolves to, in the resolver's order,
    /// without repeats. All of them are dial candidates for this seed (a
    /// name may have several, or both IPv6 and IPv4).
    pub fn resolve(&self) -> std::io::Result<Vec<SocketAddr>> {
        let mut out: Vec<SocketAddr> = vec![];
        for a in (self.host.as_str(), self.port).to_socket_addrs()? {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        if out.is_empty() {
            return Err(std::io::Error::other("no address"));
        }
        Ok(out)
    }
}

/// Parse a network's default seed list. A bad entry is a bug in the
/// parameters, so it is an error, not skipped.
pub fn parse_all(list: &[&str]) -> Result<Vec<SeedSpec>, String> {
    list.iter().map(|s| SeedSpec::parse_pinned(s)).collect()
}

/// The seeds a node uses: the operator's `--seed` entries if any (they
/// replace the defaults), otherwise the network's defaults unless
/// `--no-default-seeds`.
pub fn choose(
    defaults: &[&str],
    given: &[String],
    use_defaults: bool,
) -> Result<Vec<SeedSpec>, String> {
    if !given.is_empty() {
        given.iter().map(|s| SeedSpec::parse(s)).collect()
    } else if use_defaults {
        parse_all(defaults)
    } else {
        Ok(vec![])
    }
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
        let ok = |s: &str| SeedSpec::parse_pinned(&format!("{}@{s}", id.encode())).unwrap();
        assert_eq!(ok("seed-1.example.org:9333").host, "seed-1.example.org");
        assert_eq!(ok("203.0.113.7:9333").port, 9333);
        // IPv6 is stored bare, as resolvers want it.
        let v6 = ok("[2001:db8::1]:9333");
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.literal(), Some("[2001:db8::1]:9333".parse().unwrap()));
        assert_eq!(ok("seed.example.org:9333").literal(), None);
        for bad in [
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
        // An operator's --seed may be unpinned; a default seed may not.
        assert_eq!(
            SeedSpec::parse("seed.example.org:9333").unwrap().node_id,
            None
        );
        assert!(SeedSpec::parse_pinned("seed.example.org:9333").is_err());
        assert!(parse_all(&["seed.example.org:9333"]).is_err());
    }

    /// Bracketed IPv6 resolves (the brackets aren't passed to the resolver).
    #[test]
    fn ipv6_seeds_resolve() {
        let s = SeedSpec::parse(&format!("{}@[::1]:9333", id().encode())).unwrap();
        assert_eq!(s.resolve().unwrap(), vec!["[::1]:9333".parse().unwrap()]);
        assert!(
            SeedSpec::parse("nonexistent.invalid:9333")
                .unwrap()
                .resolve()
                .is_err()
        );
    }

    /// `--seed` replaces the defaults rather than adding to them, and
    /// `--no-default-seeds` leaves none.
    #[test]
    fn given_seeds_replace_the_defaults() {
        let d = format!("{}@seed.example.org:9333", id().encode());
        let defaults = [d.as_str()];
        let given = vec!["127.0.0.1:9333".to_string()];
        let host = |v: Vec<SeedSpec>| v.into_iter().map(|s| s.host).collect::<Vec<_>>();
        assert_eq!(
            host(choose(&defaults, &[], true).unwrap()),
            ["seed.example.org"]
        );
        assert_eq!(
            host(choose(&defaults, &given, true).unwrap()),
            ["127.0.0.1"]
        );
        assert_eq!(
            host(choose(&defaults, &given, false).unwrap()),
            ["127.0.0.1"]
        );
        assert!(choose(&defaults, &[], false).unwrap().is_empty());
        // A bad default is an error, not skipped.
        assert!(choose(&["seed.example.org:9333"], &[], true).is_err());
    }
}
