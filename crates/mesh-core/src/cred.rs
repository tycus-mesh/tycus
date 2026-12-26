//! Network credentials and chains (spec/enroll.md §1–§2).
//!
//! A credential is 134 bytes: version, subject key, flags, issuer key,
//! serial, and the issuer's signature (domain `cred`) over the first 70.
//! A chain lists a node's credentials from its own to the one nearest the
//! network's origination key: at most two, since only the origination
//! node creates network admins. The daemon checks a neighbor's chain at
//! the link's credential exchange, against the network revocations the
//! core holds (rule 5).

use anyhow::{Result, bail, ensure};

use crate::ids::NodeId;
use crate::msg::{Crypto, PUB_LEN, SIG_LEN, Signer};

/// Encoded size of a credential.
pub const CRED_LEN: usize = 134;
/// Encoded size of a compact credential inside a `LinkHello` or gateway
/// `Announce` (format 1, flags 1, serial 4, signature 64: `subject` and
/// `issuer` are implied by the sender's key, the previous link or the
/// network origination key).
pub const COMPACT_CRED_LEN: usize = 1 + 1 + 4 + SIG_LEN;
/// The bytes the issuer signs (after the domain).
const SIGNED_LEN: usize = 70;
/// The format byte, byte 0 of the signed bytes (spec/net.md, Format
/// versions): only 0x01 exists.
const FORMAT_V1: u8 = 1;
const DOMAIN: &[u8] = b"cred";

/// Flag: the subject may add standard nodes (a network admin).
pub const MAY_ADD: u8 = 1;
/// Flag: the subject may announce a public gateway address
/// (spec/enroll.md §2; spec/net.md, Announce).
pub const MAY_GATEWAY: u8 = 1 << 1;
/// Every flag defined; the other bits are 0.
pub const FLAGS_KNOWN: u8 = MAY_ADD | MAY_GATEWAY;

/// Longest valid chain.
pub const MAX_CHAIN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Credential {
    pub subject: [u8; PUB_LEN],
    pub flags: u8,
    pub issuer: [u8; PUB_LEN],
    /// Chosen by the issuer, unique among its credentials; no check reads
    /// it.
    pub serial: u32,
    #[cfg_attr(feature = "serde", serde(with = "crate::bytes64"))]
    pub sig: [u8; SIG_LEN],
}

impl Credential {
    /// `issuer` signs a credential for `subject`.
    pub fn issue(issuer: &dyn Signer, subject: [u8; PUB_LEN], flags: u8, serial: u32) -> Self {
        let mut c = Self {
            subject,
            flags,
            issuer: issuer.public(),
            serial,
            sig: [0; SIG_LEN],
        };
        c.sig = issuer.sign(DOMAIN, &c.signed());
        c
    }

    fn signed(&self) -> [u8; SIGNED_LEN] {
        let mut b = [0; SIGNED_LEN];
        b[0] = FORMAT_V1;
        b[1..33].copy_from_slice(&self.subject);
        b[33] = self.flags;
        b[34..66].copy_from_slice(&self.issuer);
        b[66..70].copy_from_slice(&self.serial.to_be_bytes());
        b
    }

    pub fn encode(&self) -> [u8; CRED_LEN] {
        let mut b = [0; CRED_LEN];
        b[..SIGNED_LEN].copy_from_slice(&self.signed());
        b[SIGNED_LEN..].copy_from_slice(&self.sig);
        b
    }

    /// Decode exactly [`CRED_LEN`] bytes. The signature is not checked
    /// here ([`Credential::verifies`], [`check_chain`]).
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == CRED_LEN, "credential of {} bytes", b.len());
        ensure!(b[0] == FORMAT_V1, "credential format {}", b[0]);
        let flags = b[33];
        ensure!(
            flags & !FLAGS_KNOWN == 0,
            "unknown credential flags {flags:#x}"
        );
        Ok(Self {
            subject: b[1..33].try_into().expect("32 bytes"),
            flags,
            issuer: b[34..66].try_into().expect("32 bytes"),
            serial: u32::from_be_bytes(b[66..70].try_into().expect("4 bytes")),
            sig: b[70..].try_into().expect("64 bytes"),
        })
    }

    /// The issuer's signature verifies (strictly, with a production
    /// `crypto`).
    pub fn verifies(&self, crypto: &dyn Crypto) -> bool {
        crypto.verify(&self.issuer, DOMAIN, &self.signed(), &self.sig)
    }
}

/// A node's network: its anchor, and the node's own credentials back to it
/// (empty for the origination node).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub origination: [u8; PUB_LEN],
    pub chain: Vec<Credential>,
}

impl Network {
    /// Whether the node with key `subject` and credentials `chain` belongs
    /// to this network, none of its keys revoked ([`check_chain`]).
    pub fn admits(
        &self,
        crypto: &dyn Crypto,
        subject: &[u8; PUB_LEN],
        chain: &[Credential],
        revoked: &dyn Fn(NodeId) -> bool,
    ) -> Result<()> {
        check_chain(crypto, subject, chain, &self.origination, revoked)
    }
}

/// Encode a chain: its credentials back to back, its own first.
pub fn encode_chain(chain: &[Credential]) -> Vec<u8> {
    chain.iter().flat_map(|c| c.encode()).collect()
}

/// Decode a chain written by [`encode_chain`] (no checks beyond each
/// credential's encoding and the length bound).
pub fn decode_chain(b: &[u8]) -> Result<Vec<Credential>> {
    ensure!(
        b.len().is_multiple_of(CRED_LEN) && b.len() / CRED_LEN <= MAX_CHAIN,
        "chain of {} bytes",
        b.len()
    );
    b.chunks(CRED_LEN).map(Credential::decode).collect()
}

/// Encoded byte length of a compact credential chain of `count` credentials
/// (`0..=MAX_CHAIN`): 0, 70, or 172 bytes.
pub fn compact_chain_len(count: usize) -> Option<usize> {
    match count {
        0 => Some(0),
        1 => Some(COMPACT_CRED_LEN),
        2 => Some(2 * COMPACT_CRED_LEN + PUB_LEN),
        _ => None,
    }
}

/// Compactly encode a single credential (`[format 1][flags 1][serial 4][sig 64]`,
/// [`COMPACT_CRED_LEN`] bytes), omitting `subject` and `issuer`.
pub fn encode_compact(c: &Credential) -> [u8; COMPACT_CRED_LEN] {
    let mut out = [0u8; COMPACT_CRED_LEN];
    out[0] = FORMAT_V1;
    out[1] = c.flags;
    out[2..6].copy_from_slice(&c.serial.to_be_bytes());
    out[6..].copy_from_slice(&c.sig);
    out
}

fn write_compact(c: &Credential, out: &mut Vec<u8>) {
    out.extend_from_slice(&encode_compact(c));
}

fn read_compact(b: &[u8], subject: [u8; PUB_LEN], issuer: [u8; PUB_LEN]) -> Result<Credential> {
    ensure!(
        b.len() == COMPACT_CRED_LEN,
        "compact credential of {} bytes",
        b.len()
    );
    ensure!(b[0] == FORMAT_V1, "credential format {}", b[0]);
    let flags = b[1];
    ensure!(
        flags & !FLAGS_KNOWN == 0,
        "unknown credential flags {flags:#x}"
    );
    Ok(Credential {
        subject,
        flags,
        issuer,
        serial: u32::from_be_bytes(b[2..6].try_into().expect("4 bytes")),
        sig: b[6..].try_into().expect("64 bytes"),
    })
}

/// Compactly encode a chain for `LinkHello`: omits `chain[0].subject`
/// (carried in `auth.public`), `chain[last].issuer` (the network's
/// origination key), and for a 2-credential chain writes the intermediate
/// network admin key once instead of twice.
pub fn encode_chain_compact(chain: &[Credential]) -> Vec<u8> {
    let mut out = Vec::with_capacity(compact_chain_len(chain.len()).unwrap_or(0));
    match chain {
        [] => {}
        [own] => write_compact(own, &mut out),
        [own, admin, ..] => {
            write_compact(own, &mut out);
            out.extend_from_slice(&admin.subject);
            write_compact(admin, &mut out);
        }
    }
    out
}

/// Decode a compact chain written by [`encode_chain_compact`], restoring
/// the implied `subject` and `origination` keys (and linking `own.issuer`
/// to `admin.subject` for a 2-credential chain). Any key mismatch makes
/// signature verification in [`check_chain`] fail.
pub fn decode_chain_compact(
    b: &[u8],
    count: usize,
    subject: &[u8; PUB_LEN],
    origination: &[u8; PUB_LEN],
) -> Result<Vec<Credential>> {
    let want =
        compact_chain_len(count).ok_or_else(|| anyhow::anyhow!("chain of {count} credentials"))?;
    ensure!(
        b.len() == want,
        "compact chain of {} bytes for {count} credentials",
        b.len()
    );
    match count {
        0 => Ok(Vec::new()),
        1 => Ok(vec![read_compact(b, *subject, *origination)?]),
        2 => {
            let admin_pub: [u8; PUB_LEN] = b[COMPACT_CRED_LEN..COMPACT_CRED_LEN + PUB_LEN]
                .try_into()
                .expect("32 bytes");
            let own = read_compact(&b[..COMPACT_CRED_LEN], *subject, admin_pub)?;
            let admin = read_compact(&b[COMPACT_CRED_LEN + PUB_LEN..], admin_pub, *origination)?;
            Ok(vec![own, admin])
        }
        _ => unreachable!(),
    }
}

/// Verify a compact depth-1 [`MAY_GATEWAY`] credential carried in a gateway
/// `Announce` (spec/net.md, Announce): expands via [`decode_chain_compact`]
/// with implied `subject` and `origination`, checks the 1-credential chain via
/// [`check_chain`] (including strict Ed25519 verification under `origination`
/// and network revocations), and requires [`MAY_GATEWAY`] in `flags`.
pub fn check_gateway_compact(
    crypto: &dyn Crypto,
    compact: &[u8; COMPACT_CRED_LEN],
    subject: &[u8; PUB_LEN],
    origination: &[u8; PUB_LEN],
    revoked: &dyn Fn(NodeId) -> bool,
) -> Result<Credential> {
    let chain = decode_chain_compact(compact, 1, subject, origination)?;
    check_chain(crypto, subject, &chain, origination, revoked)?;
    let cred = chain[0];
    ensure!(
        cred.flags & MAY_GATEWAY != 0,
        "credential lacks *may gateway*"
    );
    Ok(cred)
}

/// The node ids of every key in the chain of the node with key `subject`:
/// that key, and each credential's subject and issuer (rule 5 reads these).
pub fn chain_ids(
    crypto: &dyn Crypto,
    subject: &[u8; PUB_LEN],
    chain: &[Credential],
) -> Vec<NodeId> {
    let mut ids = vec![crypto.node_id_of(subject)];
    for c in chain {
        ids.push(crypto.node_id_of(&c.subject));
        ids.push(crypto.node_id_of(&c.issuer));
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Check `chain` as the credentials of the node with key `subject`, in the
/// network anchored at `origination` (spec/enroll.md §2, rules 1–5).
/// An empty chain is valid only for the origination node itself.
/// `revoked` says whether a node id is revoked from the network (rule 5):
/// the subject's own key, and every subject and issuer key in the chain.
pub fn check_chain(
    crypto: &dyn Crypto,
    subject: &[u8; PUB_LEN],
    chain: &[Credential],
    origination: &[u8; PUB_LEN],
    revoked: &dyn Fn(NodeId) -> bool,
) -> Result<()> {
    ensure!(
        chain.len() <= MAX_CHAIN,
        "a chain of {} credentials (at most {MAX_CHAIN})",
        chain.len()
    );
    if let Some(id) = chain_ids(crypto, subject, chain)
        .into_iter()
        .find(|id| revoked(*id))
    {
        bail!("a key in the chain is revoked from the network ({id:?})");
    }
    let Some(own) = chain.first() else {
        ensure!(
            subject == origination,
            "no credentials, and not the origination node"
        );
        return Ok(());
    };
    ensure!(own.subject == *subject, "the chain is for another key");
    for (i, c) in chain.iter().enumerate() {
        ensure!(
            c.flags & !FLAGS_KNOWN == 0,
            "credential {i}: unknown flags {:#x}",
            c.flags
        );
        ensure!(c.verifies(crypto), "credential {i}: bad signature");
        let next = chain.get(i + 1).map_or(origination, |n| &n.subject);
        ensure!(
            c.issuer == *next,
            "credential {i}: issuer is not the next link toward the origination key"
        );
    }
    if let [own, admin] = chain {
        // Issued by a network admin: no flags; the admin's credential
        // has *may add* and comes from the origination node (checked
        // above: the last issuer is the origination key).
        if own.flags != 0 {
            bail!(
                "a network admin issued a credential with flags {:#x}",
                own.flags
            );
        }
        ensure!(
            admin.flags & MAY_ADD != 0,
            "the issuer's credential lacks *may add*"
        );
    }
    Ok(())
}

/// Real Ed25519 (strict), for the tests.
#[cfg(test)]
pub(crate) mod test_keys {
    use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
    use sha2::{Digest, Sha256};

    use crate::ids::NodeId;
    use crate::msg::{Crypto, PUB_LEN, SIG_LEN, Signer};

    pub struct Key(pub SigningKey);

    impl Key {
        pub fn new(b: u8) -> Self {
            Key(SigningKey::from_bytes(&[b; 32]))
        }
    }

    impl Signer for Key {
        fn public(&self) -> [u8; PUB_LEN] {
            self.0.verifying_key().to_bytes()
        }
        fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; SIG_LEN] {
            self.0.sign(&[domain, fields].concat()).to_bytes()
        }
    }

    pub struct Real;

    impl Crypto for Real {
        fn verify(
            &self,
            public: &[u8; PUB_LEN],
            domain: &[u8],
            fields: &[u8],
            sig: &[u8; SIG_LEN],
        ) -> bool {
            VerifyingKey::from_bytes(public).is_ok_and(|k| {
                k.verify_strict(
                    &[domain, fields].concat(),
                    &ed25519_dalek::Signature::from_bytes(sig),
                )
                .is_ok()
            })
        }
        fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
            let d = Sha256::new()
                .chain_update(b"node-id")
                .chain_update(public)
                .finalize();
            NodeId(d[..16].try_into().unwrap())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::{Key, Real};
    use super::*;

    struct Net {
        origin: Key,
        admin: Key,
        node: Key,
    }

    fn net() -> Net {
        Net {
            origin: Key::new(1),
            admin: Key::new(2),
            node: Key::new(3),
        }
    }

    const NONE: &dyn Fn(NodeId) -> bool = &|_| false;

    fn check(subject: &Key, chain: &[Credential], o: &[u8; 32]) -> Result<()> {
        check_chain(&Real, &subject.public(), chain, o, NONE)
    }

    #[test]
    fn layout_and_roundtrip() {
        let n = net();
        let c = Credential::issue(&n.origin, n.admin.public(), MAY_ADD, 0x0102_0304);
        let b = c.encode();
        assert_eq!(b.len(), 134);
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..33], &n.admin.public());
        assert_eq!(b[33], 1);
        assert_eq!(&b[34..66], &n.origin.public());
        assert_eq!(&b[66..70], &[1, 2, 3, 4]);
        assert!(Real.verify(
            &n.origin.public(),
            b"cred",
            &b[..70],
            &b[70..].try_into().unwrap()
        ));
        assert_eq!(Credential::decode(&b).unwrap(), c);
        assert!(c.verifies(&Real));
        let chain = [Credential::issue(&n.admin, n.node.public(), 0, 7), c];
        assert_eq!(decode_chain(&encode_chain(&chain)).unwrap(), chain);
        assert!(decode_chain(&[]).unwrap().is_empty());
    }

    #[test]
    fn malformed_encodings_are_refused() {
        let n = net();
        let b = Credential::issue(&n.origin, n.node.public(), 0, 1).encode();
        assert!(Credential::decode(&b[..133]).is_err());
        let mut v = b;
        v[0] = 2;
        assert!(Credential::decode(&v).is_err(), "version");
        for flag in [4, 8] {
            let mut f = b;
            f[33] = flag;
            assert!(Credential::decode(&f).is_err(), "unknown flag {flag}");
        }
        assert!(decode_chain(&[b, b, b].concat()).is_err(), "three");
        assert!(decode_chain(&b[..100]).is_err());
    }

    #[test]
    fn valid_chains() {
        let n = net();
        let o = n.origin.public();
        // The origination node: no credentials.
        check(&n.origin, &[], &o).unwrap();
        // Standard node, network admin, gateway, or both, issued by the origination node.
        for flags in [0, MAY_ADD, MAY_GATEWAY, MAY_ADD | MAY_GATEWAY] {
            let c = Credential::issue(&n.origin, n.node.public(), flags, 1);
            check(&n.node, &[c], &o).unwrap();
        }
        // Standard node, through a network admin (with or without MAY_GATEWAY).
        for admin_flags in [MAY_ADD, MAY_ADD | MAY_GATEWAY] {
            let admin = Credential::issue(&n.origin, n.admin.public(), admin_flags, 1);
            let own = Credential::issue(&n.admin, n.node.public(), 0, 1);
            check(&n.node, &[own, admin], &o).unwrap();
        }
    }

    #[test]
    fn refused_chains() {
        let n = net();
        let o = n.origin.public();
        let other = Key::new(4);
        let admin = Credential::issue(&n.origin, n.admin.public(), MAY_ADD, 1);
        let own = Credential::issue(&n.admin, n.node.public(), 0, 1);
        let refuse = |subject: &Key, chain: &[Credential], why: &str| {
            let e = check(subject, chain, &o).unwrap_err();
            assert!(e.to_string().contains(why), "{why}: {e}");
        };
        // No credentials, and not the origination node.
        refuse(&n.node, &[], "not the origination node");
        // Someone else's chain.
        refuse(&other, &[own, admin], "another key");
        // A forged or altered signature.
        let mut forged = own;
        forged.serial = 2;
        refuse(&n.node, &[forged, admin], "bad signature");
        // Another network's anchor.
        let elsewhere = Credential::issue(&other, n.node.public(), 0, 1);
        refuse(&n.node, &[elsewhere], "issuer is not the next link");
        // The chain doesn't link up.
        let stray = Credential::issue(&other, n.node.public(), 0, 1);
        refuse(&n.node, &[stray, admin], "issuer is not the next link");
        // A network admin may only issue flags 0 (neither MAY_ADD nor MAY_GATEWAY).
        for bad_flags in [MAY_ADD, MAY_GATEWAY, MAY_ADD | MAY_GATEWAY] {
            let bad = Credential::issue(&n.admin, n.node.public(), bad_flags, 1);
            refuse(&n.node, &[bad, admin], "issued a credential with flags");
        }
        // The issuer's credential lacks *may add* (a standard node or gateway-only node).
        for non_admin_flags in [0, MAY_GATEWAY] {
            let not_admin = Credential::issue(&n.origin, n.admin.public(), non_admin_flags, 1);
            refuse(&n.node, &[own, not_admin], "lacks *may add*");
        }
        // Three credentials: a network admin's node acting as one.
        let deep = Key::new(5);
        let third = Credential::issue(&n.node, deep.public(), 0, 1);
        refuse(&deep, &[third, own, admin], "at most 2");
    }

    #[test]
    fn no_key_in_a_chain_may_be_revoked() {
        // Rule 5: the node itself, its network admin, or the anchor.
        let n = net();
        let o = n.origin.public();
        let admin = Credential::issue(&n.origin, n.admin.public(), MAY_ADD, 1);
        let own = Credential::issue(&n.admin, n.node.public(), 0, 1);
        for gone in [&n.node, &n.admin, &n.origin] {
            let id = Real.node_id_of(&gone.public());
            let e =
                check_chain(&Real, &n.node.public(), &[own, admin], &o, &|x| x == id).unwrap_err();
            assert!(e.to_string().contains("revoked"), "{e}");
        }
        // Someone else's revocation touches nothing.
        let id = Real.node_id_of(&Key::new(9).public());
        check_chain(&Real, &n.node.public(), &[own, admin], &o, &|x| x == id).unwrap();
        // The origination node's own empty chain: its key.
        let me = Real.node_id_of(&o);
        assert!(check_chain(&Real, &o, &[], &o, &|x| x == me).is_err());
    }

    #[test]
    fn compact_chains_roundtrip_and_refuse_forgeries() {
        let n = net();
        let o = n.origin.public();
        let other = Key::new(4);

        // 0-cred (origination node)
        let c0 = encode_chain_compact(&[]);
        assert!(c0.is_empty());
        assert!(decode_chain_compact(&c0, 0, &o, &o).unwrap().is_empty());

        // 1-cred (direct from origination)
        let direct = Credential::issue(&n.origin, n.node.public(), 0, 5);
        let c1 = encode_chain_compact(&[direct]);
        assert_eq!(c1.len(), COMPACT_CRED_LEN);
        let dec1 = decode_chain_compact(&c1, 1, &n.node.public(), &o).unwrap();
        assert_eq!(dec1, vec![direct]);
        check(&n.node, &dec1, &o).unwrap();

        // 2-cred (through network admin)
        let admin = Credential::issue(&n.origin, n.admin.public(), MAY_ADD, 1);
        let own = Credential::issue(&n.admin, n.node.public(), 0, 2);
        let c2 = encode_chain_compact(&[own, admin]);
        assert_eq!(c2.len(), 2 * COMPACT_CRED_LEN + PUB_LEN);
        let dec2 = decode_chain_compact(&c2, 2, &n.node.public(), &o).unwrap();
        assert_eq!(dec2, vec![own, admin]);
        check(&n.node, &dec2, &o).unwrap();

        // Forged subject: decoding restores `other` as subject, so signature fails.
        let wrong_subj = decode_chain_compact(&c1, 1, &other.public(), &o).unwrap();
        assert!(check(&other, &wrong_subj, &o).is_err());
        let wrong_subj2 = decode_chain_compact(&c2, 2, &other.public(), &o).unwrap();
        assert!(check(&other, &wrong_subj2, &o).is_err());

        // Wrong origination anchor: signature fails.
        let wrong_anchor = decode_chain_compact(&c1, 1, &n.node.public(), &other.public()).unwrap();
        assert!(check(&n.node, &wrong_anchor, &other.public()).is_err());

        // Tampered intermediate admin key breaks linking / signature.
        let mut bad_admin = c2.clone();
        bad_admin[COMPACT_CRED_LEN] ^= 0xff;
        let dec_bad = decode_chain_compact(&bad_admin, 2, &n.node.public(), &o).unwrap();
        assert!(check(&n.node, &dec_bad, &o).is_err());

        // Bad format, unknown flags, bad count, and wrong lengths are refused on decode.
        let mut bad_fmt = c1.clone();
        bad_fmt[0] = FORMAT_V1 + 1;
        assert!(decode_chain_compact(&bad_fmt, 1, &n.node.public(), &o).is_err());
        let mut bad_flags = c1.clone();
        bad_flags[1] = 0x04;
        assert!(decode_chain_compact(&bad_flags, 1, &n.node.public(), &o).is_err());
        assert!(decode_chain_compact(&c1[..c1.len() - 1], 1, &n.node.public(), &o).is_err());
        assert!(decode_chain_compact(&[0u8; 1], 0, &o, &o).is_err());
        assert!(decode_chain_compact(&c2, 3, &n.node.public(), &o).is_err());

        // Compact gateway credential verification.
        for flags in [MAY_GATEWAY, MAY_ADD | MAY_GATEWAY] {
            let gw = Credential::issue(&n.origin, n.node.public(), flags, 9);
            let compact = encode_compact(&gw);
            assert_eq!(
                check_gateway_compact(&Real, &compact, &n.node.public(), &o, NONE).unwrap(),
                gw
            );
        }
        // Lacking MAY_GATEWAY (flags 0 or MAY_ADD only) is refused.
        for flags in [0, MAY_ADD] {
            let non_gw = Credential::issue(&n.origin, n.node.public(), flags, 10);
            let compact = encode_compact(&non_gw);
            assert!(check_gateway_compact(&Real, &compact, &n.node.public(), &o, NONE).is_err());
        }
        // Signed by a network admin (not origination) is refused.
        let by_admin = Credential::issue(&n.admin, n.node.public(), MAY_GATEWAY, 11);
        assert!(
            check_gateway_compact(
                &Real,
                &encode_compact(&by_admin),
                &n.node.public(),
                &o,
                NONE
            )
            .is_err()
        );
        // Revoked subject is refused.
        let gw = Credential::issue(&n.origin, n.node.public(), MAY_GATEWAY, 12);
        let node_id = Real.node_id_of(&n.node.public());
        assert!(
            check_gateway_compact(&Real, &encode_compact(&gw), &n.node.public(), &o, &|id| id
                == node_id)
            .is_err()
        );
    }
}
