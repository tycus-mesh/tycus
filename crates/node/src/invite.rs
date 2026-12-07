//! Network invitations and the enrollment exchange (spec/enroll.md §3–§4),
//! as their byte layouts.
//!
//! The token names the issuer by its public key (the enrollee accepts only
//! that key on the enrollment port), the enrollment host, a single-use
//! secret and its expiry, the flags the new node's credential will carry,
//! and optionally an application's offer. The offer is opaque here: the
//! whole `chat2:…` text, handed to the chat app on the joining side.

use anyhow::{Result, anyhow, bail, ensure};
use hmac::{Hmac, Mac};
use mesh_core::Host;
use mesh_core::cred::{CRED_LEN, Credential, MAX_CHAIN};
use sha2::Sha256;

const VERSION: u8 = 1;
const PREFIX: &str = "msg1:";

/// Reads a byte layout front to back; every decoder ends with [`Rd::end`].
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "truncated");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("N bytes"))
    }
    /// A string with a 1-byte length.
    fn str8(&mut self) -> Result<String> {
        let n = self.u8()?;
        Ok(std::str::from_utf8(self.take(n.into())?)?.to_owned())
    }
    /// A host as spec/net.md's Announce writes it: family 0 (none), 1
    /// (a name), 4 or 6, then the host and port.
    fn addr(&mut self) -> Result<Option<Host>> {
        let (h, n) = Host::get(self.0)?;
        self.0 = &self.0[n..];
        Ok(h)
    }
    fn end(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "{} trailing bytes", self.0.len());
        Ok(())
    }
}

fn put_str8(b: &mut Vec<u8>, s: &str) -> Result<()> {
    let n = u8::try_from(s.len()).map_err(|_| anyhow!("{s:?} is over 255 bytes"))?;
    b.push(n);
    b.extend_from_slice(s.as_bytes());
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// The issuer's public key; its node id is `node_id_of(issuer)`.
    pub issuer: [u8; 32],
    /// The enrollment host: an IP address or a DNS name, and the port.
    pub enroll: Host,
    pub secret: [u8; 16],
    /// Seconds by the issuer's own clock; only the issuer reads it.
    pub expires: u32,
    /// The flags the new node's credential will carry.
    pub flags: u8,
    /// An application's offer to embed (the whole `chat2:…` text).
    pub offer: Option<String>,
}

impl Token {
    pub fn issuer_id(&self) -> [u8; 16] {
        identity::node_id_of(&self.issuer)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut b = vec![VERSION];
        b.extend_from_slice(&self.issuer);
        Host::put(Some(&self.enroll), &mut b)?;
        b.extend_from_slice(&self.secret);
        b.extend_from_slice(&self.expires.to_be_bytes());
        b.push(self.flags);
        let offer = self.offer.as_deref().unwrap_or("");
        let n = u16::try_from(offer.len()).map_err(|_| anyhow!("offer over 65535 bytes"))?;
        b.extend_from_slice(&n.to_be_bytes());
        b.extend_from_slice(offer.as_bytes());
        Ok(b)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut r = Rd(b);
        let v = r.u8()?;
        ensure!(v == VERSION, "invitation version {v}");
        let issuer = r.arr()?;
        let enroll = r
            .addr()?
            .ok_or_else(|| anyhow!("invitation without an enrollment address"))?;
        let secret = r.arr()?;
        let expires = u32::from_be_bytes(r.arr()?);
        let flags = r.u8()?;
        let n = u16::from_be_bytes(r.arr()?);
        let offer = std::str::from_utf8(r.take(n.into())?)?;
        r.end()?;
        Ok(Self {
            issuer,
            enroll,
            secret,
            expires,
            flags,
            offer: (!offer.is_empty()).then(|| offer.to_owned()),
        })
    }

    pub fn encode(&self) -> Result<String> {
        Ok(format!(
            "{PREFIX}{}",
            data_encoding::BASE32_NOPAD.encode(&self.to_bytes()?)
        ))
    }

    pub fn decode(s: &str) -> Result<Self> {
        let Some(b) = s.trim().strip_prefix(PREFIX) else {
            bail!("not an invitation");
        };
        Self::from_bytes(&data_encoding::BASE32_NOPAD.decode(b.as_bytes())?)
    }
}

/// The enrollee's proof that it holds the invitation, bound to the exact
/// key it presented in TLS and to the issuer it meant.
pub fn proof(secret: &[u8; 16], client_pub: &[u8; 32], issuer: &[u8; 16]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("any key length");
    mac.update(b"enroll");
    mac.update(client_pub);
    mac.update(issuer);
    mac.finalize().into_bytes().into()
}

/// Constant-time comparison of two proofs.
pub fn proof_matches(
    secret: &[u8; 16],
    client_pub: &[u8; 32],
    issuer: &[u8; 16],
    got: &[u8; 32],
) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("any key length");
    mac.update(b"enroll");
    mac.update(client_pub);
    mac.update(issuer);
    mac.verify_slice(got).is_ok()
}

/// Largest enrollment request accepted.
pub const MAX_REQUEST: usize = 1024;

/// Largest enrollment reply: every length field at its maximum.
pub const MAX_REPLY: usize =
    1 + 32 + 1 + MAX_CHAIN * CRED_LEN + 1 + 255 + 2 + 1 + 255 * (1 + 255 + 32 + RADIO_LEN);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollRequest {
    pub proof: [u8; 32],
    pub name: String,
    /// Where the enrollee accepts connections, if it does.
    pub listen: Option<Host>,
}

impl EnrollRequest {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = self.proof.to_vec();
        put_str8(&mut b, &self.name)?;
        Host::put(self.listen.as_ref(), &mut b)?;
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() <= MAX_REQUEST, "request of {} bytes", b.len());
        let mut r = Rd(b);
        let req = Self {
            proof: r.arr()?,
            name: r.str8()?,
            listen: r.addr()?,
        };
        r.end()?;
        Ok(req)
    }
}

/// A radio medium: its name, its shared link key (spec/link.md) and its
/// radio parameters, handed out on enrollment (spec/enroll.md §4, Radio
/// media). Zeroizes `key` on drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Medium {
    pub name: String,
    pub key: [u8; 32],
    pub radio: RadioParams,
}

impl Drop for Medium {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key.zeroize();
    }
}

/// The size of a medium's radio parameters in the enrollment reply.
pub const RADIO_LEN: usize = 12;

/// The duty cycle's unit: 1/10,000 (0.01%); a duty of this many is no
/// limit.
pub const DUTY_UNIT: u16 = 10_000;

/// A radio medium's parameters (spec/enroll.md §4, Radio parameters):
/// what every node on the medium must agree on to hear the others, and
/// the place's duty cycle for that frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RadioParams {
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    /// 5 to 12.
    pub spreading_factor: u8,
    /// 5 to 8, meaning 4/5 to 4/8.
    pub coding_rate: u8,
    /// In units of 1/10,000 ([`DUTY_UNIT`]): 1 to 10,000, which is no
    /// limit.
    pub duty: u16,
}

impl RadioParams {
    /// Within the spec's ranges: the RNode's own
    /// ([`rnode::RadioConfig::validate`]), and a duty cycle of 1 to
    /// [`DUTY_UNIT`].
    pub fn validate(&self) -> Result<()> {
        self.rnode(0).validate()?;
        ensure!(
            (1..=DUTY_UNIT).contains(&self.duty),
            "duty cycle {}/{DUTY_UNIT} outside 1..={DUTY_UNIT}",
            self.duty
        );
        Ok(())
    }

    /// The RNode settings for these parameters at transmit power
    /// `tx_power_dbm` (an interface's own setting).
    pub fn rnode(&self, tx_power_dbm: u8) -> rnode::RadioConfig {
        rnode::RadioConfig {
            frequency_hz: self.frequency_hz,
            bandwidth_hz: self.bandwidth_hz,
            tx_power_dbm,
            spreading_factor: self.spreading_factor,
            coding_rate: self.coding_rate,
        }
    }

    /// The duty cycle as a fraction, above 0 and at most 1.
    pub fn duty_fraction(&self) -> f64 {
        f64::from(self.duty) / f64::from(DUTY_UNIT)
    }

    pub fn to_bytes(&self) -> [u8; RADIO_LEN] {
        let mut b = [0; RADIO_LEN];
        b[0..4].copy_from_slice(&self.frequency_hz.to_be_bytes());
        b[4..8].copy_from_slice(&self.bandwidth_hz.to_be_bytes());
        b[8] = self.spreading_factor;
        b[9] = self.coding_rate;
        b[10..12].copy_from_slice(&self.duty.to_be_bytes());
        b
    }

    /// Decoded and checked ([`RadioParams::validate`]): parameters out of
    /// range are malformed.
    pub fn from_bytes(b: &[u8; RADIO_LEN]) -> Result<Self> {
        let p = Self {
            frequency_hz: u32::from_be_bytes(b[0..4].try_into().expect("4 bytes")),
            bandwidth_hz: u32::from_be_bytes(b[4..8].try_into().expect("4 bytes")),
            spreading_factor: b[8],
            coding_rate: b[9],
            duty: u16::from_be_bytes([b[10], b[11]]),
        };
        p.validate()?;
        Ok(p)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollResponse {
    Accepted {
        origination: [u8; 32],
        /// The new node's chain, its own credential first.
        chain: Vec<Credential>,
        issuer_name: String,
        /// The issuer's port for links. The new node dials it at the
        /// token's enrollment host (spec/enroll.md §4).
        issuer_port: u16,
        media: Vec<Medium>,
    },
    Refused(String),
}

impl EnrollResponse {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            EnrollResponse::Accepted {
                origination,
                chain,
                issuer_name,
                issuer_port,
                media,
            } => {
                ensure!(chain.len() <= MAX_CHAIN, "chain of {}", chain.len());
                b.push(0);
                b.extend_from_slice(origination);
                b.push(chain.len() as u8);
                b.extend_from_slice(&mesh_core::cred::encode_chain(chain));
                put_str8(&mut b, issuer_name)?;
                b.extend_from_slice(&issuer_port.to_be_bytes());
                let n = u8::try_from(media.len()).map_err(|_| anyhow!("over 255 media"))?;
                b.push(n);
                for m in media {
                    put_str8(&mut b, &m.name)?;
                    b.extend_from_slice(&m.key);
                    b.extend_from_slice(&m.radio.to_bytes());
                }
            }
            EnrollResponse::Refused(why) => {
                b.push(1);
                // A reason is ours to word: cut it to fit, on a char
                // boundary.
                let mut end = why.len().min(255);
                while !why.is_char_boundary(end) {
                    end -= 1;
                }
                put_str8(&mut b, &why[..end])?;
            }
        }
        Ok(b)
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Rd(b);
        let resp = match r.u8()? {
            0 => {
                let origination = r.arr()?;
                let n = r.u8()?;
                ensure!(usize::from(n) <= MAX_CHAIN, "chain of {n} credentials");
                let chain = mesh_core::cred::decode_chain(r.take(usize::from(n) * CRED_LEN)?)?;
                let issuer_name = r.str8()?;
                let issuer_port = u16::from_be_bytes(r.arr()?);
                let media: Vec<Medium> = (0..r.u8()?)
                    .map(|_| {
                        let name = r.str8()?;
                        crate::config::check_medium_name(&name)?;
                        let key = r.arr()?;
                        let radio = RadioParams::from_bytes(&r.arr()?)
                            .map_err(|e| anyhow!("medium {name:?}: {e}"))?;
                        Ok(Medium { name, key, radio })
                    })
                    .collect::<Result<_>>()?;
                // Medium names are unique within a network
                // (spec/enroll.md §4).
                for (i, m) in media.iter().enumerate() {
                    ensure!(
                        !media[..i].iter().any(|o| o.name == m.name),
                        "medium {:?} twice",
                        m.name
                    );
                }
                EnrollResponse::Accepted {
                    origination,
                    chain,
                    issuer_name,
                    issuer_port,
                    media,
                }
            }
            1 => EnrollResponse::Refused(r.str8()?),
            s => bail!("enrollment status {s}"),
        };
        r.end()?;
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use identity::NodeKey;

    use crate::crypto::KeySigner;

    use super::*;

    fn token(offer: Option<String>) -> Token {
        Token {
            issuer: [7; 32],
            enroll: "192.168.1.20:7101".parse().unwrap(),
            secret: [1; 16],
            expires: 1_800_000_000,
            flags: 1,
            offer,
        }
    }

    #[test]
    fn token_layout_roundtrips_and_is_qr_sized() {
        let t = token(None);
        let b = t.to_bytes().unwrap();
        // version, key, family 4 + address + port, secret, expiry, flags,
        // offer length.
        assert_eq!(b.len(), 1 + 32 + 1 + 4 + 2 + 16 + 4 + 1 + 2);
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..33], &[7; 32]);
        assert_eq!(&b[33..40], &[4, 192, 168, 1, 20, 0x1b, 0xbd]);
        assert_eq!(&b[56..60], &1_800_000_000u32.to_be_bytes());
        assert_eq!(&b[60..], &[1, 0, 0]);
        let s = t.encode().unwrap();
        assert!(s.len() < 120, "{} chars", s.len());
        assert_eq!(Token::decode(&s).unwrap(), t);
        // IPv6 and an offer, carried as opaque text.
        let mut t6 = token(Some("chat2:ABCDEFG".into()));
        t6.enroll = "[fd00::1]:7101".parse().unwrap();
        assert_eq!(Token::decode(&t6.encode().unwrap()).unwrap(), t6);
        // A DNS name: family 1, its length, the name, the port.
        let mut tn = token(None);
        tn.enroll = "example.com:7101".parse().unwrap();
        let bn = tn.to_bytes().unwrap();
        assert_eq!(&bn[33..36], &[1, 11, b'e']);
        assert_eq!(&bn[46..48], &[0x1b, 0xbd]);
        assert_eq!(Token::decode(&tn.encode().unwrap()).unwrap(), tn);
        let mut upper = bn.clone();
        upper[35] = b'E';
        assert!(
            Token::from_bytes(&upper).is_err(),
            "a name outside the rule"
        );
        let mut none = b.clone();
        none.splice(33..40, [0]);
        assert!(Token::from_bytes(&none).is_err(), "no enrollment host");
        // Malformed: trailing bytes, a short offer, another version.
        let mut long = b.clone();
        long.push(0);
        assert!(Token::from_bytes(&long).is_err());
        let mut short = token(Some("chat2:x".into())).to_bytes().unwrap();
        short.pop();
        assert!(Token::from_bytes(&short).is_err());
        let mut v2 = b;
        v2[0] = 2;
        assert!(Token::from_bytes(&v2).is_err());
    }

    #[test]
    fn proof_is_bound_to_key_and_issuer() {
        let t = token(None);
        let p = proof(&t.secret, &[2; 32], &t.issuer_id());
        assert!(proof_matches(&t.secret, &[2; 32], &t.issuer_id(), &p));
        assert!(
            !proof_matches(&t.secret, &[3; 32], &t.issuer_id(), &p),
            "bound to the key"
        );
        assert!(
            !proof_matches(&t.secret, &[2; 32], &[0; 16], &p),
            "bound to the issuer"
        );
    }

    #[test]
    fn exchange_layouts_roundtrip() {
        let req = EnrollRequest {
            proof: [5; 32],
            name: "bob".into(),
            listen: Some("10.0.0.2:7001".parse().unwrap()),
        };
        let b = req.encode().unwrap();
        assert_eq!(b.len(), 32 + 1 + 3 + 7);
        assert_eq!(EnrollRequest::decode(&b).unwrap(), req);
        let named = EnrollRequest {
            listen: Some("bob.example:7001".parse().unwrap()),
            ..req.clone()
        };
        let b = named.encode().unwrap();
        assert_eq!(b.len(), 32 + 1 + 3 + 1 + 1 + 11 + 2);
        assert_eq!(EnrollRequest::decode(&b).unwrap(), named);
        let none = EnrollRequest {
            listen: None,
            ..req.clone()
        };
        assert_eq!(*none.encode().unwrap().last().unwrap(), 0);
        assert_eq!(
            EnrollRequest::decode(&none.encode().unwrap()).unwrap(),
            none
        );

        let origin = NodeKey::generate();
        let admin = NodeKey::generate();
        let node = NodeKey::generate();
        let chain = vec![
            Credential::issue(&KeySigner(&admin), node.public(), 0, 2),
            Credential::issue(&KeySigner(&origin), admin.public(), 1, 1),
        ];
        let ok = EnrollResponse::Accepted {
            origination: origin.public(),
            chain,
            issuer_name: "r".into(),
            issuer_port: 7001,
            media: vec![Medium {
                name: "lora0".into(),
                key: [9; 32],
                radio: radio(),
            }],
        };
        let b = ok.encode().unwrap();
        assert_eq!(b.len(), 1 + 32 + 1 + 268 + 2 + 2 + 1 + 6 + 32 + 12);
        assert!(b.len() <= MAX_REPLY);
        // The radio parameters, big-endian, after the link key.
        assert_eq!(
            &b[b.len() - 12..],
            &[
                0x33, 0xd3, 0xe6, 0x08, 0x00, 0x01, 0xe8, 0x48, 9, 5, 0x00, 0x64
            ]
        );
        assert_eq!(EnrollResponse::decode(&b).unwrap(), ok);
        let no = EnrollResponse::Refused("nope".into());
        assert_eq!(no.encode().unwrap(), b"\x01\x04nope");
        assert_eq!(EnrollResponse::decode(&no.encode().unwrap()).unwrap(), no);
        let mut bad = b;
        bad[33] = 3;
        assert!(EnrollResponse::decode(&bad).is_err(), "three credentials");
    }

    /// 869.525 MHz, 125 kHz, SF9, 4/5, 1%.
    fn radio() -> RadioParams {
        RadioParams {
            frequency_hz: 869_525_000,
            bandwidth_hz: 125_000,
            spreading_factor: 9,
            coding_rate: 5,
            duty: 100,
        }
    }

    fn reply(media: Vec<Medium>) -> Vec<u8> {
        EnrollResponse::Accepted {
            origination: [1; 32],
            chain: Vec::new(),
            issuer_name: "r".into(),
            issuer_port: 7001,
            media,
        }
        .encode()
        .unwrap()
    }

    /// A reply carrying a medium outside the spec's ranges, or two media
    /// under one name, is malformed: the enrollee refuses it whole
    /// (spec/enroll.md §4, Radio parameters).
    #[test]
    fn a_reply_with_a_bad_medium_is_refused() {
        let m = |name: &str, radio| Medium {
            name: name.into(),
            key: [9; 32],
            radio,
        };
        let edges = [
            RadioParams {
                frequency_hz: 137_000_000,
                bandwidth_hz: 7_800,
                spreading_factor: 5,
                duty: 1,
                ..radio()
            },
            RadioParams {
                frequency_hz: 3_000_000_000,
                bandwidth_hz: 1_625_000,
                spreading_factor: 12,
                coding_rate: 8,
                duty: DUTY_UNIT,
            },
        ];
        for r in edges {
            let EnrollResponse::Accepted { media, .. } =
                EnrollResponse::decode(&reply(vec![m("eu", r)])).unwrap()
            else {
                panic!("refused")
            };
            assert_eq!(media, [m("eu", r)]);
        }
        let bad = [
            RadioParams {
                frequency_hz: 136_999_999,
                ..radio()
            },
            RadioParams {
                frequency_hz: 3_000_000_001,
                ..radio()
            },
            RadioParams {
                bandwidth_hz: 7_799,
                ..radio()
            },
            RadioParams {
                bandwidth_hz: 1_625_001,
                ..radio()
            },
            RadioParams {
                spreading_factor: 4,
                ..radio()
            },
            RadioParams {
                spreading_factor: 13,
                ..radio()
            },
            RadioParams {
                coding_rate: 4,
                ..radio()
            },
            RadioParams {
                coding_rate: 9,
                ..radio()
            },
            RadioParams { duty: 0, ..radio() },
            RadioParams {
                duty: DUTY_UNIT + 1,
                ..radio()
            },
        ];
        for r in bad {
            assert!(r.validate().is_err(), "{r:?}");
            let e = EnrollResponse::decode(&reply(vec![m("us", radio()), m("eu", r)]))
                .unwrap_err()
                .to_string();
            assert!(e.contains("medium \"eu\""), "{r:?}: {e}");
        }
        let two = reply(vec![m("eu", radio()), m("eu", radio())]);
        let e = EnrollResponse::decode(&two).unwrap_err().to_string();
        assert!(e.contains("twice"), "{e}");
        // A name no lora line could name is refused too.
        for name in ["", "e u", "e#u"] {
            assert!(
                EnrollResponse::decode(&reply(vec![m(name, radio())])).is_err(),
                "{name:?}"
            );
        }
    }
}
