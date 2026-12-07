//! A node's address as config, announces, invitations and stored peers
//! carry it (spec/net.md, Announce; spec/enroll.md §6): an IP address or a
//! DNS name, with a port.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use anyhow::{Result, bail, ensure};

/// Longest DNS name (bytes).
pub const MAX_NAME_LEN: usize = 253;

/// One host's address: an IP socket address, or a DNS name and a port.
/// A name is looked up by whoever dials it, before every attempt.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Host {
    Ip(SocketAddr),
    /// Holds only names that pass [`valid_name`], with a port that isn't 0
    /// ([`Host::name`]).
    Name {
        name: String,
        port: u16,
    },
}

/// A name as spec/net.md allows it: 1 to [`MAX_NAME_LEN`] bytes of
/// dot-separated labels, each 1 to 63 bytes of `a`-`z`, `0`-`9` and `-`,
/// not starting or ending with `-`. A name whose last label is all digits
/// is refused, so the usual IP address forms (`10.0.0.1`, or `127.1` to a
/// resolver) aren't names. A resolver may still read some names as
/// addresses (`0x7f000001`): the dialer checks what a name looks up to.
pub fn valid_name(name: &[u8]) -> bool {
    let label = |l: &[u8]| {
        (1..=63).contains(&l.len())
            && l[0] != b'-'
            && l[l.len() - 1] != b'-'
            && l.iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    };
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name.split(|b| *b == b'.').all(label)
        && !name
            .rsplit(|b| *b == b'.')
            .next()
            .is_some_and(|l| l.iter().all(u8::is_ascii_digit))
}

impl Host {
    /// A name and its port, refusing a name [`valid_name`] refuses and
    /// port 0.
    pub fn name(name: &str, port: u16) -> Result<Self> {
        ensure!(
            valid_name(name.as_bytes()),
            "{name:?} isn't a host name: lowercase labels of a-z, 0-9 and -, dot-separated"
        );
        ensure!(port != 0, "host {name} with port 0");
        Ok(Self::Name {
            name: name.to_owned(),
            port,
        })
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(a) => a.port(),
            Self::Name { port, .. } => *port,
        }
    }

    /// The same host at `port`.
    pub fn with_port(&self, port: u16) -> Self {
        match self {
            Self::Ip(a) => Self::Ip(SocketAddr::new(a.ip(), port)),
            Self::Name { name, .. } => Self::Name {
                name: name.clone(),
                port,
            },
        }
    }

    /// Its IP address, if it is one.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(a) => Some(a.ip()),
            Self::Name { .. } => None,
        }
    }

    /// Append `host`'s wire form (spec/net.md, Announce): family 0 for
    /// none; 4 or 6, the address bytes and a 2-byte port; or 1, the name's
    /// length, the name and a 2-byte port.
    pub fn put(host: Option<&Host>, v: &mut Vec<u8>) -> Result<()> {
        match host {
            None => v.push(0),
            Some(Self::Ip(SocketAddr::V4(a))) => {
                v.push(4);
                v.extend_from_slice(&a.ip().octets());
                v.extend_from_slice(&a.port().to_be_bytes());
            }
            Some(Self::Ip(SocketAddr::V6(a))) => {
                v.push(6);
                v.extend_from_slice(&a.ip().octets());
                v.extend_from_slice(&a.port().to_be_bytes());
            }
            Some(Self::Name { name, port }) => {
                ensure!(
                    valid_name(name.as_bytes()) && *port != 0,
                    "bad host {name}:{port}"
                );
                v.push(1);
                v.push(name.len() as u8);
                v.extend_from_slice(name.as_bytes());
                v.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }

    /// Read a wire form [`Host::put`] writes from the front of `b`: the
    /// host, and how many bytes it took. Refuses another family, a short
    /// field and a name [`Host::name`] refuses.
    pub fn get(b: &[u8]) -> Result<(Option<Host>, usize)> {
        ensure!(!b.is_empty(), "short address");
        let port = |at: usize| -> Result<u16> {
            ensure!(b.len() >= at + 2, "short address");
            Ok(u16::from_be_bytes([b[at], b[at + 1]]))
        };
        Ok(match b[0] {
            0 => (None, 1),
            4 => {
                ensure!(b.len() >= 5, "short address");
                let ip: [u8; 4] = b[1..5].try_into()?;
                (Some(Self::Ip(SocketAddr::from((ip, port(5)?)))), 7)
            }
            6 => {
                ensure!(b.len() >= 17, "short address");
                let ip: [u8; 16] = b[1..17].try_into()?;
                (Some(Self::Ip(SocketAddr::from((ip, port(17)?)))), 19)
            }
            1 => {
                ensure!(b.len() >= 2, "short address");
                let n = usize::from(b[1]);
                ensure!(b.len() >= 2 + n, "short address");
                let name = std::str::from_utf8(&b[2..2 + n])?;
                (Some(Self::name(name, port(2 + n)?)?), 4 + n)
            }
            f => bail!("address family {f}"),
        })
    }
}

impl FromStr for Host {
    type Err = anyhow::Error;

    /// An IP socket address as [`SocketAddr`] writes it, or `name:port`.
    fn from_str(s: &str) -> Result<Self> {
        if let Ok(a) = s.parse::<SocketAddr>() {
            return Ok(Self::Ip(a));
        }
        let Some((name, port)) = s.rsplit_once(':') else {
            bail!("{s:?} isn't an address with a port");
        };
        let port: u16 = port
            .parse()
            .map_err(|_| anyhow::anyhow!("{s:?} isn't an address with a port"))?;
        Self::name(name, port)
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(a) => a.fmt(f),
            Self::Name { name, port } => write!(f, "{name}:{port}"),
        }
    }
}

impl From<SocketAddr> for Host {
    fn from(a: SocketAddr) -> Self {
        Self::Ip(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(h: Option<&Host>) -> Vec<u8> {
        let mut v = Vec::new();
        Host::put(h, &mut v).unwrap();
        v
    }

    #[test]
    fn text_and_wire_roundtrip() {
        for s in [
            "203.0.113.5:7002",
            "[2001:db8::1]:4433",
            "example.com:47321",
            "localhost:1",
            "a-1.b2:65535",
            "1a.example:80",
        ] {
            let h: Host = s.parse().unwrap();
            assert_eq!(h.to_string(), s);
            let b = wire(Some(&h));
            assert_eq!(Host::get(&b).unwrap(), (Some(h.clone()), b.len()));
            // Trailing bytes are the caller's.
            let mut more = b.clone();
            more.push(9);
            assert_eq!(Host::get(&more).unwrap(), (Some(h), b.len()));
        }
        assert!(matches!(
            "10.0.0.1:7".parse().unwrap(),
            Host::Ip(a) if a.port() == 7
        ));
        assert_eq!(wire(None), [0]);
        assert_eq!(Host::get(&[0]).unwrap(), (None, 1));
        let h: Host = "ab.cd:258".parse().unwrap();
        assert_eq!(wire(Some(&h)), [1, 5, b'a', b'b', b'.', b'c', b'd', 1, 2]);
        assert_eq!(h.port(), 258);
        assert_eq!(h.with_port(7).to_string(), "ab.cd:7");
        let longest = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(longest.len(), MAX_NAME_LEN);
        let h = Host::name(&longest, 1).unwrap();
        assert_eq!(Host::get(&wire(Some(&h))).unwrap().0, Some(h));
    }

    #[test]
    fn refusals() {
        for s in [
            "example.com",
            "example.com:0",
            "example.com:65536",
            "Example.com:80",
            "-a.com:80",
            "a-.com:80",
            "a..com:80",
            "a.com.:80",
            ".a.com:80",
            "a_b.com:80",
            ":80",
            "10.0.0.300:80",
            "127.1:80",
            "123:80",
            "::1:80",
        ] {
            assert!(s.parse::<Host>().is_err(), "{s} parsed");
        }
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert!(Host::name(&long, 1).is_err(), "254 bytes");
        assert!(Host::name(&"a".repeat(64), 1).is_err(), "a 64-byte label");
        // On the wire: another family, a bad name, port 0, short fields.
        let good = wire(Some(&"ab.cd:80".parse().unwrap()));
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            Host::get(&b)
        };
        assert!(with(&|_| ()).is_ok());
        assert!(with(&|b| b[0] = 2).is_err(), "family 2");
        assert!(with(&|b| b[0] = 5).is_err(), "family 5");
        assert!(with(&|b| b[2] = b'A').is_err(), "uppercase");
        assert!(with(&|b| b[3] = b'-').is_err(), "a label ending in -");
        assert!(with(&|b| b[1] = 0).is_err(), "length 0");
        assert!(with(&|b| b[1] = 200).is_err(), "short name");
        assert!(with(&|b| b.truncate(b.len() - 1)).is_err(), "short port");
        assert!(
            with(&|b| b[7..].copy_from_slice(&[0, 0])).is_err(),
            "port 0"
        );
        assert!(Host::get(&[]).is_err());
        assert!(Host::get(&[4, 1, 2, 3, 4, 0]).is_err());
        // The encoder refuses a name built around [`Host::name`].
        let bad = Host::Name {
            name: "A".into(),
            port: 1,
        };
        assert!(Host::put(Some(&bad), &mut Vec::new()).is_err());
    }
}
