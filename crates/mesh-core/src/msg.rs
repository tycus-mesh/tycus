//! Network-layer message: the unit routers forward, store and deduplicate.
//! Link adapters carry its serialized bytes; they never look inside.

use anyhow::{Result, bail, ensure};

use crate::addr::Host;
use crate::config::Time;
use crate::cred::{
    COMPACT_CRED_LEN, Credential, FLAGS_KNOWN, MAX_CHAIN, compact_chain_len, decode_chain_compact,
    encode_chain_compact,
};
#[cfg(feature = "modelled")]
use crate::ids::public_key;
use crate::ids::{GroupTag, MsgId, NodeId, hash};

/// The message format version (spec/net.md); decoders refuse every other.
/// Version 5 signs it (the source fields start with the message's first
/// byte), packs `dest_mode`, `cap_mode`, auth/router-join flags and 2-bit
/// `priority` into one `flags` byte, drops the redundant 2-byte payload
/// length, omits `src` on every signed message, and allows `CompactRef`
/// (omitting `src`, `dest`, and `auth.public`) on steady-state non-router-join
/// `cap_ref` group messages, alongside compact `LinkHello` credential chains.
pub const VERSION: u8 = 5;
/// Offset of the age field (4 bytes, ms): fixed, so whoever holds encoded
/// bytes can restamp it without decoding the rest ([`restamp`]).
pub const AGE_AT: usize = 4;
/// Offset of the lifetime field (4 bytes, s): fixed, like the age.
pub const LIFETIME_AT: usize = 8;

pub const SIG_LEN: usize = 64;
pub const PUB_LEN: usize = 32;

/// Signature verification and key-to-id mapping. The simulator uses
/// `Modelled` (keyed hashes, sized like Ed25519; only with the `modelled`
/// feature); real nodes use Ed25519 (`identity` crate).
pub trait Crypto {
    /// Verify `sig` by `public` over `domain || fields`.
    fn verify(
        &self,
        public: &[u8; PUB_LEN],
        domain: &[u8],
        fields: &[u8],
        sig: &[u8; SIG_LEN],
    ) -> bool;
    /// The node id a public key stands for.
    fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId;
}

/// Signing with this node's own key.
pub trait Signer {
    fn public(&self) -> [u8; PUB_LEN];
    /// Sign `domain || fields`.
    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; SIG_LEN];
}

/// The simulator's modelled signatures: a hash of the domain, the public
/// key and the signed fields (verification is modelled; sizes and the wire
/// format are real). Simulator only: compiled with the `modelled` feature,
/// which the production daemon never enables.
#[cfg(feature = "modelled")]
pub struct Modelled;

/// A simulated node's modelled key: its public key is
/// [`public_key`]`(node)`, and it signs as [`Modelled`] verifies.
#[cfg(feature = "modelled")]
pub struct ModelledKey(pub NodeId);

#[cfg(feature = "modelled")]
impl Signer for ModelledKey {
    fn public(&self) -> [u8; PUB_LEN] {
        public_key(self.0)
    }

    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; SIG_LEN] {
        hash(&[domain, &self.public(), fields])
    }
}

#[cfg(feature = "modelled")]
impl Crypto for Modelled {
    fn verify(
        &self,
        public: &[u8; PUB_LEN],
        domain: &[u8],
        fields: &[u8],
        sig: &[u8; SIG_LEN],
    ) -> bool {
        *sig == hash::<SIG_LEN>(&[domain, public, fields])
    }

    /// The modelled key starts with the node id ([`public_key`]).
    fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
        NodeId(public[..16].try_into().expect("16 of 32 bytes"))
    }
}

/// A source signature: the publisher's public key and its signature over
/// [`NetMessage::source_fields`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SourceAuth {
    pub public: [u8; PUB_LEN],
    #[cfg_attr(feature = "serde", serde(with = "crate::bytes64"))]
    pub sig: [u8; SIG_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Kind {
    Data = 1,
    Subscribe = 2,
    /// A node's signed announce ([`Announce`]): floods the network to build
    /// routes (spec/net.md, Announce and Routing). Sent with
    /// [`Dest::Neighbors`]; its metric, the last 4 payload bytes, is outside
    /// the source signature.
    Announce = 3,
    /// Leave a tree branch (sent to the old upstream after a reroute).
    Prune = 4,
    /// A request for a newer announce from the destination node
    /// ([`SeqnoRequest`]; spec/net.md, Seqno request).
    SeqnoRequest = 5,
    /// Admin-signed capability revocation, disseminated on the group tree.
    Revoke = 6,
    /// A network revocation record ([`NetRevocation`]), signed by the
    /// origination node: hop-local ([`Dest::Neighbors`],
    /// hop limit 1). A node that takes a record it didn't hold sends it on
    /// to its other neighbors as new messages of its own.
    NetRevoke = 8,
    /// The radio hop handshake ([`LinkHello`]): a node proves to its
    /// neighbors on a datagram medium which address is its own, with its
    /// credentials. Hop-local ([`Dest::Neighbors`], hop limit 1), always
    /// signed, only on datagram links, never answered with a hop reply.
    LinkHello = 9,
    /// Batched hop-local route withdrawals ([`WithdrawBatch`]): retracts
    /// this neighbor's offers for up to [`MAX_WITHDRAW_ENTRIES`] origins in
    /// one frame. Hop-local ([`Dest::Neighbors`], hop limit 1), signed by
    /// the withdrawing neighbor.
    Withdraw = 10,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Dest {
    Node(NodeId),
    Group(GroupTag),
    /// Link-local only (to the neighbor it is sent to); never forwarded.
    Neighbors,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "cbor",
    derive(minicbor::Encode, minicbor::Decode),
    cbor(index_only)
)]
pub enum Right {
    #[cfg_attr(feature = "cbor", n(1))]
    Subscribe = 1,
    #[cfg_attr(feature = "cbor", n(2))]
    Publish = 2,
}

/// The format byte every signed object starts with, inside its signed
/// bytes (spec/net.md, Format versions). A decoder dispatches on it and
/// refuses one it doesn't know; a new layout gets a new value.
pub const FORMAT_V1: u8 = 0x01;

/// The format byte at the start of a signed object (`what`, for
/// messages): only [`FORMAT_V1`] exists.
fn format_of(b: &[u8], what: &str) -> Result<()> {
    match b.first() {
        Some(&FORMAT_V1) => Ok(()),
        Some(f) => bail!("{what} format {f}"),
        None => bail!("empty {what}"),
    }
}

/// Admin-issued capability: `node` may `right` on the group whose tag is
/// H(admin_pub || nonce). Routers can check it without any MLS state, and
/// they do learn which node holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Capability {
    pub node: NodeId,
    pub admin_pub: [u8; 32],
    pub nonce: u32,
    pub right: Right,
    /// Policy version: a revocation at version v voids this capability
    /// when `version <= v`; the admin re-issues with a higher version.
    pub version: u32,
    #[cfg_attr(feature = "serde", serde(with = "crate::bytes64"))]
    pub sig: [u8; SIG_LEN],
}

/// Format 0x01: 1 + 16 + 32 + 4 + 1 + 4 + 64.
pub const CAP_LEN: usize = 122;

impl Capability {
    fn signed_fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(58);
        v.push(FORMAT_V1);
        v.extend_from_slice(&self.node.0);
        v.extend_from_slice(&self.admin_pub);
        v.extend_from_slice(&self.nonce.to_be_bytes());
        v.push(self.right as u8);
        v.extend_from_slice(&self.version.to_be_bytes());
        v
    }

    /// Issue a capability (policy version 1) signed by `admin`'s modelled
    /// key ([`ModelledKey`]).
    #[cfg(feature = "modelled")]
    pub fn issue(admin: NodeId, nonce: u32, node: NodeId, right: Right) -> Self {
        Self::issue_with(&ModelledKey(admin), nonce, node, right, 1)
    }

    /// Compact reference a router can cache the verified capability under.
    pub fn reference(&self) -> [u8; 8] {
        hash(&[b"capref", &self.signed_fields(), &self.sig])
    }

    pub fn tag(&self) -> GroupTag {
        GroupTag::derive(&self.admin_pub, self.nonce)
    }

    /// Whether this is a valid capability for `holder` to `right` on
    /// `tag`: [`Self::binds`] it and [`Self::signed`].
    pub fn valid_with(
        &self,
        crypto: &dyn Crypto,
        tag: GroupTag,
        holder: NodeId,
        right: Right,
    ) -> bool {
        self.binds(tag, holder, right) && self.signed(crypto)
    }

    /// Whether this capability names `tag`, `holder` and `right` (its
    /// signature is not checked: [`Self::signed`]).
    pub fn binds(&self, tag: GroupTag, holder: NodeId, right: Right) -> bool {
        self.tag() == tag && self.node == holder && self.right == right
    }

    /// Whether the admin it names signed it.
    pub fn signed(&self, crypto: &dyn Crypto) -> bool {
        crypto.verify(&self.admin_pub, b"sig", &self.signed_fields(), &self.sig)
    }

    /// Issue with a real signer (the group admin's key).
    pub fn issue_with(
        admin: &dyn Signer,
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    ) -> Self {
        let mut c = Self {
            node,
            admin_pub: admin.public(),
            nonce,
            right,
            version,
            sig: [0; SIG_LEN],
        };
        c.sig = admin.sign(b"sig", &c.signed_fields());
        c
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.signed_fields());
        out.extend_from_slice(&self.sig);
    }

    /// The capability as spec/net.md encodes it inside a message
    /// ([`CAP_LEN`] bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(CAP_LEN);
        self.write(&mut v);
        v
    }

    /// Exactly one capability as [`Capability::encode`] writes it.
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == CAP_LEN, "bad capability length");
        Self::read(b)
    }

    fn read(b: &[u8]) -> Result<Self> {
        format_of(b, "capability")?;
        ensure!(b.len() >= CAP_LEN, "short capability");
        let right = match b[53] {
            1 => Right::Subscribe,
            2 => Right::Publish,
            r => bail!("bad right {r}"),
        };
        Ok(Self {
            node: NodeId(b[1..17].try_into()?),
            admin_pub: b[17..49].try_into()?,
            nonce: u32::from_be_bytes(b[49..53].try_into()?),
            right,
            version: u32::from_be_bytes(b[54..58].try_into()?),
            sig: b[58..122].try_into()?,
        })
    }
}

/// Admin-signed revocation: voids `subject`'s capabilities for `rights`
/// (bitmask of `Right`) with policy version `<= version` on the group
/// H(admin_pub || nonce). A newer revocation (higher version) supersedes
/// an older one; an older one never overrides a newer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Revocation {
    pub subject: NodeId,
    pub admin_pub: [u8; 32],
    pub nonce: u32,
    pub rights: u8,
    pub version: u32,
    #[cfg_attr(feature = "serde", serde(with = "crate::bytes64"))]
    pub sig: [u8; SIG_LEN],
}

/// Format 0x01: 1 + 16 + 32 + 4 + 1 + 4 + 64.
pub const REVOCATION_LEN: usize = 122;

/// Every right bit a revocation may name.
const RIGHTS_KNOWN: u8 = Right::Subscribe as u8 | Right::Publish as u8;

impl Revocation {
    fn signed_fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(58);
        v.push(FORMAT_V1);
        v.extend_from_slice(&self.subject.0);
        v.extend_from_slice(&self.admin_pub);
        v.extend_from_slice(&self.nonce.to_be_bytes());
        v.push(self.rights);
        v.extend_from_slice(&self.version.to_be_bytes());
        v
    }

    pub fn tag(&self) -> GroupTag {
        GroupTag::derive(&self.admin_pub, self.nonce)
    }

    pub fn valid_with(&self, crypto: &dyn Crypto, tag: GroupTag) -> bool {
        self.tag() == tag
            && crypto.verify(&self.admin_pub, b"revoke", &self.signed_fields(), &self.sig)
    }

    /// Issue with a real signer (the group admin's key).
    pub fn issue_with(
        admin: &dyn Signer,
        nonce: u32,
        subject: NodeId,
        rights: &[Right],
        version: u32,
    ) -> Self {
        let mut r = Self {
            subject,
            admin_pub: admin.public(),
            nonce,
            rights: rights.iter().fold(0, |a, r| a | *r as u8),
            version,
            sig: [0; SIG_LEN],
        };
        r.sig = admin.sign(b"revoke", &r.signed_fields());
        r
    }

    pub fn covers(&self, right: Right) -> bool {
        self.rights & right as u8 != 0
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = self.signed_fields();
        v.extend_from_slice(&self.sig);
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self> {
        format_of(b, "revocation")?;
        ensure!(b.len() == REVOCATION_LEN, "bad revocation length");
        let rights = b[53];
        ensure!(
            rights != 0 && rights & !RIGHTS_KNOWN == 0,
            "bad revocation rights {rights}"
        );
        Ok(Self {
            subject: NodeId(b[1..17].try_into()?),
            admin_pub: b[17..49].try_into()?,
            nonce: u32::from_be_bytes(b[49..53].try_into()?),
            rights,
            version: u32::from_be_bytes(b[54..58].try_into()?),
            sig: b[58..122].try_into()?,
        })
    }
}

/// A network revocation record (spec/net.md, Network revocation): removes
/// node `subject` from the network for good, signed by the origination
/// node. Its only signer and Ed25519's determinism make it the one record
/// for `subject`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NetRevocation {
    pub subject: NodeId,
    #[cfg_attr(feature = "serde", serde(with = "crate::bytes64"))]
    pub sig: [u8; SIG_LEN],
}

/// Encoded size of a network revocation record, format 0x01.
pub const NET_REVOCATION_LEN: usize = 1 + 16 + SIG_LEN;

/// Most network revocation records a node holds: a protocol constant.
/// Reaching it calls for re-rooting the network (spec/enroll.md §5).
pub const MAX_NET_REVOCATIONS: usize = 256;

impl NetRevocation {
    /// The origination node, `origination`, revokes `subject`.
    pub fn issue(origination: &dyn Signer, subject: NodeId) -> Self {
        Self {
            subject,
            sig: origination.sign(b"netrev", &Self::signed_fields(subject)),
        }
    }

    /// What the origination node signs: the format byte and the node id.
    fn signed_fields(subject: NodeId) -> [u8; 17] {
        let mut v = [FORMAT_V1; 17];
        v[1..].copy_from_slice(&subject.0);
        v
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = Self::signed_fields(self.subject).to_vec();
        v.extend_from_slice(&self.sig);
        v
    }

    /// Exactly one record ([`NET_REVOCATION_LEN`] bytes). The signature is
    /// not checked here ([`NetRevocation::valid_with`]).
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(
            b.len() == NET_REVOCATION_LEN,
            "network revocation of {} bytes",
            b.len()
        );
        format_of(b, "network revocation")?;
        Ok(Self {
            subject: NodeId(b[1..17].try_into()?),
            sig: b[17..].try_into()?,
        })
    }

    /// Valid in the network anchored at `origination`: signed by that key,
    /// and not revoking the origination node itself.
    pub fn valid_with(&self, crypto: &dyn Crypto, origination: &[u8; PUB_LEN]) -> bool {
        self.subject != crypto.node_id_of(origination)
            && crypto.verify(
                origination,
                b"netrev",
                &Self::signed_fields(self.subject),
                &self.sig,
            )
    }
}

/// A LinkHello's payload (spec/net.md, LinkHello): the sender's address on
/// the medium and that interface's boot epoch, its credential chain (its
/// own first; empty for the origination node) and its network revocation
/// digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkHello {
    pub addr: u16,
    pub boot: u16,
    pub chain: Vec<Credential>,
    pub digest: [u8; 4],
}

impl LinkHello {
    pub fn encode(&self) -> Vec<u8> {
        let chain_bytes = encode_chain_compact(&self.chain);
        let mut v = Vec::with_capacity(9 + chain_bytes.len());
        v.extend_from_slice(&self.addr.to_be_bytes());
        v.extend_from_slice(&self.boot.to_be_bytes());
        v.push(self.chain.len() as u8);
        v.extend_from_slice(&chain_bytes);
        v.extend_from_slice(&self.digest);
        v
    }

    /// Decode a LinkHello payload with compact credential chain, restoring
    /// `subject` (from `auth.public`) and `origination` (the network anchor).
    /// A payload of 9, 79 (1 cred), or 181 (2 creds) bytes with valid format
    /// and flags (`Malformed` otherwise). The chain signatures are checked
    /// by `cred::check_chain`.
    pub fn decode(b: &[u8], subject: &[u8; PUB_LEN], origination: &[u8; PUB_LEN]) -> Result<Self> {
        ensure!(b.len() >= 9, "LinkHello of {} bytes", b.len());
        let n = usize::from(b[4]);
        ensure!(n <= MAX_CHAIN, "LinkHello with {n} credentials");
        let clen = compact_chain_len(n).expect("n <= MAX_CHAIN");
        ensure!(
            b.len() == 9 + clen,
            "LinkHello of {} bytes for {n} credentials",
            b.len()
        );
        Ok(Self {
            addr: u16::from_be_bytes([b[0], b[1]]),
            boot: u16::from_be_bytes([b[2], b[3]]),
            chain: decode_chain_compact(&b[5..5 + clen], n, subject, origination)?,
            digest: b[5 + clen..].try_into()?,
        })
    }
}

/// Size of an announce's metric, the last field of its payload.
pub const METRIC_LEN: usize = 4;
/// An announce's metric that withdraws the route (spec/net.md, Routing).
pub const WITHDRAWN: u32 = u32::MAX;
/// Largest whole announce message (bytes), so that it always fits one
/// LoRa broadcast frame (spec/net.md, Announce).
pub const MAX_ANNOUNCE_LEN: usize = 233;
/// Longest service name (bytes).
pub const MAX_SERVICE_LEN: usize = 16;

/// An announce's payload (spec/net.md, Announce): the origin's sequence
/// number, its public QUIC address if it is a gateway, the services it
/// offers, an optional 70-byte compact `MAY_GATEWAY` credential (present
/// iff `addr` is set on a non-origination gateway), and the metric of the
/// route the sender advertises (0 at the origin, [`WITHDRAWN`] to withdraw).
/// The metric is outside the source signature ([`NetMessage::set_announce_metric`]);
/// the gateway credential precedes it and is covered by the source signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announce {
    pub seq: u64,
    pub addr: Option<Host>,
    /// Each 1 to [`MAX_SERVICE_LEN`] bytes of `a`-`z`, `0`-`9` and `-`, no
    /// name twice ([`valid_service`]).
    pub services: Vec<String>,
    /// Compact format-0x01 `MAY_GATEWAY` credential (`[format 1][flags 1][serial 4][sig 64]`)
    /// issued by the network's origination node. Must be `None` when `addr` is
    /// `None` or the origin is the origination node; must be `Some` when `addr`
    /// is `Some` and the origin is a non-origination node.
    pub gateway_cred: Option<[u8; COMPACT_CRED_LEN]>,
    pub metric: u32,
}

/// A service name as spec/net.md allows it: 1 to [`MAX_SERVICE_LEN`]
/// bytes, each from `a`-`z`, `0`-`9` and `-`.
pub fn valid_service(name: &[u8]) -> bool {
    (1..=MAX_SERVICE_LEN).contains(&name.len())
        && name
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

impl Announce {
    /// The payload, refusing what [`Announce::decode`] would refuse. The
    /// whole message's size is the originator's to check
    /// ([`Announce::from_message`]).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = Vec::with_capacity(
            14 + 18
                + self.services.len() * 17
                + if self.gateway_cred.is_some() {
                    COMPACT_CRED_LEN
                } else {
                    0
                },
        );
        v.extend_from_slice(&self.seq.to_be_bytes());
        Host::put(self.addr.as_ref(), &mut v)?;
        v.push(u8::try_from(self.services.len())?);
        for (i, name) in self.services.iter().enumerate() {
            ensure!(valid_service(name.as_bytes()), "bad service name {name:?}");
            ensure!(
                !self.services[..i].contains(name),
                "service {name:?} listed twice"
            );
            v.push(name.len() as u8);
            v.extend_from_slice(name.as_bytes());
        }
        if let Some(cred) = &self.gateway_cred {
            ensure!(
                self.addr.is_some(),
                "gateway credential without public address"
            );
            ensure!(
                cred[0] == FORMAT_V1,
                "gateway credential format {}",
                cred[0]
            );
            ensure!(
                cred[1] & !FLAGS_KNOWN == 0,
                "unknown gateway credential flags {:#x}",
                cred[1]
            );
            v.extend_from_slice(cred);
        }
        v.extend_from_slice(&self.metric.to_be_bytes());
        Ok(v)
    }

    /// A payload with an address family of 0, 1, 4 or 6, valid distinct
    /// service names, optional 70-byte compact format-0x01 gateway credential
    /// (only when `addr` is `Some`), and ending exactly at the 4-byte metric
    /// (`Malformed` otherwise). The whole message's size is checked by
    /// [`Announce::from_message`].
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() > 8, "short announce");
        let seq = u64::from_be_bytes(b[..8].try_into()?);
        let (addr, n) = Host::get(&b[8..])?;
        let mut i = 8 + n;
        ensure!(b.len() > i, "short announce");
        let count = usize::from(b[i]);
        i += 1;
        let mut services: Vec<String> = Vec::with_capacity(count);
        for _ in 0..count {
            ensure!(b.len() > i, "short service");
            let n = usize::from(b[i]);
            i += 1;
            ensure!(b.len() >= i + n, "short service");
            let name = &b[i..i + n];
            ensure!(valid_service(name), "bad service name");
            let name = String::from_utf8(name.to_vec())?;
            ensure!(!services.contains(&name), "service listed twice");
            services.push(name);
            i += n;
        }
        let rest = &b[i..];
        let (gateway_cred, metric_bytes) = match (addr.is_some(), rest.len()) {
            (_, METRIC_LEN) => (None, rest),
            (true, n) if n == COMPACT_CRED_LEN + METRIC_LEN => {
                let cred: [u8; COMPACT_CRED_LEN] = rest[..COMPACT_CRED_LEN].try_into()?;
                ensure!(
                    cred[0] == FORMAT_V1,
                    "gateway credential format {}",
                    cred[0]
                );
                ensure!(
                    cred[1] & !FLAGS_KNOWN == 0,
                    "unknown gateway credential flags {:#x}",
                    cred[1]
                );
                (Some(cred), &rest[COMPACT_CRED_LEN..])
            }
            _ => bail!("announce not ending at its metric"),
        };
        Ok(Self {
            seq,
            addr,
            services,
            gateway_cred,
            metric: u32::from_be_bytes(metric_bytes.try_into()?),
        })
    }

    /// The announce `m` carries, checked as step 9 of spec/net.md's
    /// Receiving checks it (`Malformed` otherwise): its payload decodes,
    /// and the whole message is at most [`MAX_ANNOUNCE_LEN`] bytes.
    pub fn from_message(m: &NetMessage) -> Result<Self> {
        ensure!(m.kind == Kind::Announce, "not an announce");
        let len = m.header_len() + m.payload.len();
        ensure!(len <= MAX_ANNOUNCE_LEN, "announce of {len} bytes");
        Self::decode(&m.payload)
    }
}

impl Announce {
    /// The whole message an origin sends with this payload: a signed
    /// neighbors message (`F_AUTH | F_PUB`, so `src` is omitted;
    /// spec/net.md, Announce, "At the origin").
    pub fn message_len(&self) -> Result<usize> {
        Ok(BASE_HEADER_NO_SRC + PUB_LEN + SIG_LEN + self.encode()?.len())
    }
}

/// Most `(origin, seq)` entries carried in one [`WithdrawBatch`], so the
/// signed message always fits one LoRa broadcast frame.
pub const MAX_WITHDRAW_ENTRIES: usize = 4;

/// A batched route withdrawal's payload (`Kind::Withdraw`): `count` (1..=4)
/// followed by `count` `(origin 16 B, seq 8 B)` pairs. Each retracts the
/// sender's own route offer for `origin` up to sequence number `seq`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawBatch {
    pub entries: Vec<(NodeId, u64)>,
}

impl WithdrawBatch {
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            (1..=MAX_WITHDRAW_ENTRIES).contains(&self.entries.len()),
            "withdraw batch of {} entries",
            self.entries.len()
        );
        let mut out = Vec::with_capacity(1 + 24 * self.entries.len());
        out.push(self.entries.len() as u8);
        for (i, (origin, seq)) in self.entries.iter().enumerate() {
            ensure!(
                !self.entries[..i].iter().any(|(o, _)| o == origin),
                "origin listed twice in withdraw batch"
            );
            out.extend_from_slice(&origin.0);
            out.extend_from_slice(&seq.to_be_bytes());
        }
        Ok(out)
    }

    /// 1..=[`MAX_WITHDRAW_ENTRIES`] distinct `(origin, seq)` entries, exact
    /// length (`Malformed` otherwise).
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(!b.is_empty(), "empty withdraw batch");
        let n = usize::from(b[0]);
        ensure!(
            (1..=MAX_WITHDRAW_ENTRIES).contains(&n),
            "withdraw batch of {n} entries"
        );
        ensure!(
            b.len() == 1 + 24 * n,
            "withdraw batch of {} bytes for {n} entries",
            b.len()
        );
        let mut entries = Vec::with_capacity(n);
        for i in 0..n {
            let at = 1 + 24 * i;
            let origin = NodeId(b[at..at + 16].try_into()?);
            let seq = u64::from_be_bytes(b[at + 16..at + 24].try_into()?);
            ensure!(
                !entries.iter().any(|(o, _)| *o == origin),
                "origin listed twice in withdraw batch"
            );
            entries.push((origin, seq));
        }
        Ok(Self { entries })
    }
}

/// A seqno request's payload (spec/net.md, Seqno request): the sequence
/// number the requester wants from the target, 8 bytes, nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqnoRequest {
    pub seq: u64,
}

impl SeqnoRequest {
    pub fn encode(&self) -> Vec<u8> {
        self.seq.to_be_bytes().to_vec()
    }

    /// Exactly 8 bytes (`Malformed` otherwise).
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(b.len() == 8, "seqno request of {} bytes", b.len());
        Ok(Self {
            seq: u64::from_be_bytes(b.try_into()?),
        })
    }
}

/// Most candidate roots a join carries: a protocol constant, so a list no
/// one signs stays small where it is persisted and re-sent upstream
/// (spec/net.md, Subscribe).
pub const MAX_ROOTS: usize = 4;

/// A Subscribe (join) payload (spec/net.md, Subscribe): 1 to [`MAX_ROOTS`]
/// 16-byte candidate root node IDs followed by a 4-byte revocation digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscribe {
    pub roots: Vec<NodeId>,
    pub digest: [u8; 4],
}

impl Subscribe {
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(
            (1..=MAX_ROOTS).contains(&self.roots.len()),
            "subscribe payload with {} candidate roots",
            self.roots.len()
        );
        let mut out = Vec::with_capacity(16 * self.roots.len() + 4);
        for r in &self.roots {
            out.extend_from_slice(&r.0);
        }
        out.extend_from_slice(&self.digest);
        Ok(out)
    }

    /// 1..=[`MAX_ROOTS`] 16-byte candidate roots followed by a 4-byte
    /// revocation digest (`Malformed` otherwise).
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(
            b.len() >= 20 && (b.len() - 4).is_multiple_of(16) && (b.len() - 4) / 16 <= MAX_ROOTS,
            "subscribe payload of {} bytes",
            b.len()
        );
        let (roots_b, digest_b) = b.split_at(b.len() - 4);
        let roots = roots_b
            .chunks_exact(16)
            .map(|c| NodeId(c.try_into().expect("16-byte chunk")))
            .collect();
        let digest: [u8; 4] = digest_b.try_into().expect("4-byte digest");
        Ok(Self { roots, digest })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NetMessage {
    pub id: MsgId,
    pub kind: Kind,
    pub src: NodeId,
    pub dest: Dest,
    pub hop_limit: u8,
    pub hops: u8,
    /// A router join: this join stands for the branches below its sender,
    /// and its capability is that of one member below, not necessarily
    /// the source's. Only ever set on a [`Kind::Subscribe`] (the codec
    /// refuses anything else). Not signed: a join is hop-local, so only
    /// the neighbor that sent it can have set it (spec/net.md, "Source
    /// signature").
    pub router_join: bool,
    /// How long it has existed, summed over every node that held it (ms;
    /// each hop adds its own holding time, from its own monotonic clock).
    /// Not signed: it changes at every hop.
    pub age_ms: u32,
    /// How long it may exist (s), set by the source and signed. Expired
    /// once `age_ms` reaches it ([`NetMessage::expired`]).
    pub lifetime_s: u32,
    pub priority: u8,
    /// Present only while some router still has to check it.
    pub cap: Option<Capability>,
    /// Reference to a capability the next router has already verified and
    /// cached (CachedRef policy). Like `cap`, it brings a source signature.
    pub cap_ref: Option<[u8; 8]>,
    pub payload: Vec<u8>,
    /// Source signature with the publisher's public key. A message
    /// carrying a capability or a reference neither encodes nor decodes
    /// without one.
    pub auth: Option<SourceAuth>,
}

/// version/kind, flags (with 2-bit priority), hop_limit, hops, age 4,
/// lifetime 4, id 8 (20 B) when `F_AUTH` omits `src`.
pub const BASE_HEADER_NO_SRC: usize = 1 + 1 + 1 + 1 + 4 + 4 + 8;
/// Base header including the 16-byte `src` field (36 B), used only on
/// unsigned messages (`!F_AUTH`).
pub const BASE_HEADER: usize = BASE_HEADER_NO_SRC + 16;

/// The age (ms) of a message with lifetime `lifetime_s` that expires here
/// at `expires`, at `now` (same clock): its lifetime minus what remains,
/// with the remainder rounded down to whole ms (age never under-counts).
pub fn age_at(lifetime_s: u32, expires: Time, now: Time) -> u32 {
    let left_ms = expires.saturating_sub(now) / 1000;
    let age = (u64::from(lifetime_s) * 1000).saturating_sub(left_ms);
    u32::try_from(age).unwrap_or(u32::MAX)
}

/// Set the age field of an encoded message to what it is at `now`, given
/// that it expires here at `expires` (same clock). Reads only the fixed
/// version and lifetime fields: whoever queued the bytes calls this right
/// before they leave the node, so the time they waited counts.
pub fn restamp(bytes: &mut [u8], expires: Time, now: Time) -> Result<()> {
    ensure!(bytes.len() >= LIFETIME_AT + 4, "short message");
    ensure!(bytes[0] >> 4 == VERSION, "unknown version");
    let lifetime_s = u32::from_be_bytes(bytes[LIFETIME_AT..LIFETIME_AT + 4].try_into()?);
    bytes[AGE_AT..AGE_AT + 4].copy_from_slice(&age_at(lifetime_s, expires, now).to_be_bytes());
    Ok(())
}

const DEST_MASK: u8 = 0x03;
const DEST_NODE: u8 = 0x00;
const DEST_GROUP: u8 = 0x01;
const DEST_NEIGHBORS: u8 = 0x02;

const CAP_MASK: u8 = 0x0c;
const CAP_NONE: u8 = 0x00;
const CAP_FULL: u8 = 0x04;
/// Capability reference with `auth.public` and `dest` on the wire (used for
/// `router_join` or explicit key carriage).
const CAP_REF_PUB: u8 = 0x08;
/// Steady-state non-router-join group capability reference: omits `src`,
/// `dest`, and `auth.public` (resolved from `verified` + `verified_pubs`).
const CAP_REF_COMPACT: u8 = 0x0c;

const F_AUTH: u8 = 0x10;
const F_ROUTER_JOIN: u8 = 0x20;
const PRIO_SHIFT: u8 = 6;
pub const CAP_REF_LEN: usize = 8;

impl NetMessage {
    /// Its age has reached its lifetime: nobody forwards, stores or
    /// accepts it any more.
    pub fn expired(&self) -> bool {
        u64::from(self.age_ms) >= u64::from(self.lifetime_s) * 1000
    }

    /// When it expires on the clock that reads `now` here: `now` plus what
    /// is left of its lifetime. Only meaningful while `age_ms` is current
    /// at `now` (just received, just originated, or just restamped).
    pub fn expires_at(&self, now: Time) -> Time {
        let left_ms = (u64::from(self.lifetime_s) * 1000).saturating_sub(u64::from(self.age_ms));
        now.saturating_add(left_ms * 1000)
    }

    /// Set `age_ms` to what it is at `now` for a message expiring here at
    /// `expires` (see [`age_at`]).
    pub fn stamp(&mut self, expires: Time, now: Time) {
        self.age_ms = age_at(self.lifetime_s, expires, now);
    }

    /// Encoded header length of [`NetMessage::encode`] (which sets `F_PUB`
    /// and omits `src` whenever `auth` is present).
    pub fn header_len(&self) -> usize {
        (if self.auth.is_some() {
            BASE_HEADER_NO_SRC
        } else {
            BASE_HEADER
        }) + if matches!(self.dest, Dest::Neighbors) {
            0
        } else {
            16
        } + if self.cap.is_some() { CAP_LEN } else { 0 }
            + if self.cap_ref.is_some() {
                CAP_REF_LEN
            } else {
                0
            }
            + if self.auth.is_some() {
                PUB_LEN + SIG_LEN
            } else {
                0
            }
    }

    /// Sign it as its source, with `signer` (the source's key).
    pub fn sign(&mut self, signer: &dyn Signer) {
        self.auth = Some(SourceAuth {
            public: signer.public(),
            sig: signer.sign(b"msg", &self.source_fields()),
        });
    }

    /// What a publisher signs: fields no router changes in transit,
    /// starting with the message's first byte, so the version is signed.
    pub fn source_fields(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + 16 + 18 + 5 + self.payload.len());
        v.push(VERSION << 4 | self.kind as u8);
        v.extend_from_slice(&self.id.0);
        v.extend_from_slice(&self.src.0);
        match self.dest {
            Dest::Node(n) => {
                v.push(0);
                v.extend_from_slice(&n.0)
            }
            Dest::Group(g) => {
                v.push(1);
                v.extend_from_slice(&g.0)
            }
            Dest::Neighbors => v.push(2),
        }
        v.push(self.hop_limit);
        v.extend_from_slice(&self.lifetime_s.to_be_bytes());
        v.extend_from_slice(self.signed_payload());
        v
    }

    /// The part of the payload the source signs: all of it, except an
    /// announce's metric, its last 4 bytes, which each node that passes
    /// the announce on rewrites (spec/net.md, Source signature). A payload
    /// too short to hold a metric is signed without what it has (it is
    /// refused as malformed anyway).
    fn signed_payload(&self) -> &[u8] {
        match self.kind {
            Kind::Announce => &self.payload[..self.payload.len().saturating_sub(METRIC_LEN)],
            _ => &self.payload,
        }
    }

    /// An announce's metric: its last 4 payload bytes, unsigned.
    /// `None` for another kind or a payload too short to hold one.
    pub fn announce_metric(&self) -> Option<u32> {
        let n = self.payload.len();
        (self.kind == Kind::Announce && n >= METRIC_LEN).then(|| {
            u32::from_be_bytes(self.payload[n - METRIC_LEN..].try_into().expect("4 bytes"))
        })
    }

    /// Write `metric` into an announce's last 4 payload bytes, under the
    /// same signature. Fails on another kind or a payload too short to
    /// hold a metric.
    pub fn set_announce_metric(&mut self, metric: u32) -> Result<()> {
        let n = self.payload.len();
        ensure!(
            self.kind == Kind::Announce && n >= METRIC_LEN,
            "not an announce"
        );
        self.payload[n - METRIC_LEN..].copy_from_slice(&metric.to_be_bytes());
        Ok(())
    }

    /// Check the source signature: present, its key standing for `src`,
    /// and covering the source fields (spec/net.md, "Source signature").
    /// Every message is signed: on a datagram link nothing else proves who
    /// sent it, and a source can't know which links its message crosses.
    pub fn verify_source(&self, crypto: &dyn Crypto) -> bool {
        self.auth.as_ref().is_some_and(|a| {
            crypto.node_id_of(&a.public) == self.src
                && crypto.verify(&a.public, b"msg", &self.source_fields(), &a.sig)
        })
    }

    /// A capability or reference binds the message to its source, so the
    /// message carries the source's signature.
    fn signed(&self) -> bool {
        self.cap.is_some() || self.cap_ref.is_some()
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_inner(true)
    }

    /// Encode a signed non-router-join group `cap_ref` message in compact
    /// form (`CAP_REF_COMPACT`), omitting `src` (16 B), `dest` (16 B), and
    /// `auth.public` (32 B): the receiver resolves all three from its
    /// `verified` + `verified_pubs` cache or replies `UnknownCapRef`.
    pub fn encode_without_pub(&self) -> Result<Vec<u8>> {
        ensure!(
            self.auth.is_some()
                && self.cap_ref.is_some()
                && !self.router_join
                && matches!(self.dest, Dest::Group(_)),
            "compact cap_ref requires signed non-router-join group cap_ref"
        );
        self.encode_inner(false)
    }

    fn encode_inner(&self, include_pub: bool) -> Result<Vec<u8>> {
        ensure!(self.payload.len() <= u16::MAX as usize, "payload too large");
        ensure!(self.priority <= 3, "priority {} exceeds 3", self.priority);
        ensure!(
            self.cap.is_none() || self.cap_ref.is_none(),
            "a capability and a reference to one"
        );
        ensure!(
            !self.router_join || self.kind == Kind::Subscribe,
            "a router join on a kind other than Subscribe"
        );
        ensure!(
            self.kind != Kind::Subscribe || self.signed(),
            "a join without a capability"
        );
        let has_auth = self.auth.is_some();
        let compact_ref = has_auth && !include_pub;
        let dest_bits = match self.dest {
            Dest::Node(_) => DEST_NODE,
            Dest::Group(_) => DEST_GROUP,
            Dest::Neighbors => DEST_NEIGHBORS,
        };
        let cap_bits = if self.cap.is_some() {
            CAP_FULL
        } else if self.cap_ref.is_some() {
            if compact_ref {
                CAP_REF_COMPACT
            } else {
                CAP_REF_PUB
            }
        } else {
            CAP_NONE
        };
        let mut flags = dest_bits | cap_bits | (self.priority << PRIO_SHIFT);
        if has_auth {
            flags |= F_AUTH;
        }
        if self.router_join {
            flags |= F_ROUTER_JOIN;
        }
        let mut out = Vec::with_capacity(self.header_len() + self.payload.len());
        out.push(VERSION << 4 | self.kind as u8);
        out.push(flags);
        out.push(self.hop_limit);
        out.push(self.hops);
        out.extend_from_slice(&self.age_ms.to_be_bytes());
        out.extend_from_slice(&self.lifetime_s.to_be_bytes());
        out.extend_from_slice(&self.id.0);
        if !has_auth {
            out.extend_from_slice(&self.src.0);
        }
        if !compact_ref {
            match self.dest {
                Dest::Node(n) => out.extend_from_slice(&n.0),
                Dest::Group(g) => out.extend_from_slice(&g.0),
                Dest::Neighbors => {}
            }
        }
        if let Some(c) = &self.cap {
            c.write(&mut out);
        }
        if let Some(r) = &self.cap_ref {
            out.extend_from_slice(r);
        }
        if has_auth
            && !compact_ref
            && let Some(a) = &self.auth
        {
            out.extend_from_slice(&a.public);
        }
        out.extend_from_slice(&self.payload);
        match &self.auth {
            Some(a) => out.extend_from_slice(&a.sig),
            None if self.signed() => bail!("capability without a source signature"),
            None => {}
        }
        Ok(out)
    }

    /// Whether encoded bytes `b` carry `CAP_REF_COMPACT` (omitting `src`,
    /// `dest`, and `auth.public` to be resolved from the `cap_ref` cache).
    pub fn pub_omitted(b: &[u8]) -> bool {
        b.get(1).is_some_and(|f| f & CAP_MASK == CAP_REF_COMPACT)
    }

    /// If encoded bytes `b` carry `CAP_REF_COMPACT`, return the 8-byte
    /// capability reference directly from its fixed header slot.
    pub fn compact_cap_ref(b: &[u8]) -> Option<[u8; 8]> {
        if !Self::pub_omitted(b) || b.first().is_none_or(|f| f >> 4 != VERSION) {
            return None;
        }
        b.get(BASE_HEADER_NO_SRC..BASE_HEADER_NO_SRC + CAP_REF_LEN)?
            .try_into()
            .ok()
    }

    /// The kind of encoded message `b`, read from its first byte alone.
    pub fn kind_of(b: &[u8]) -> Option<Kind> {
        let &first = b.first()?;
        if first >> 4 != VERSION {
            return None;
        }
        match first & 0x0f {
            1 => Some(Kind::Data),
            2 => Some(Kind::Subscribe),
            3 => Some(Kind::Announce),
            4 => Some(Kind::Prune),
            5 => Some(Kind::SeqnoRequest),
            6 => Some(Kind::Revoke),
            8 => Some(Kind::NetRevoke),
            9 => Some(Kind::LinkHello),
            10 => Some(Kind::Withdraw),
            _ => None,
        }
    }

    /// The destination of encoded message `b`, read from its header
    /// alone, without checking the rest ([`NetMessage::decode`] does).
    /// Returns `None` for `CompactRef` group messages (whose group tag is
    /// implied by `cap_ref`).
    pub fn dest_of(b: &[u8]) -> Option<Dest> {
        if b.len() < BASE_HEADER_NO_SRC || b[0] >> 4 != VERSION {
            return None;
        }
        let flags = b[1];
        let dest_mode = flags & DEST_MASK;
        if dest_mode == DEST_NEIGHBORS {
            return Some(Dest::Neighbors);
        }
        if dest_mode != DEST_NODE && dest_mode != DEST_GROUP {
            return None;
        }
        if flags & CAP_MASK == CAP_REF_COMPACT {
            return None;
        }
        let at = LIFETIME_AT + 4 + 8 + if flags & F_AUTH != 0 { 0 } else { 16 };
        let d: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
        Some(if dest_mode == DEST_GROUP {
            Dest::Group(GroupTag(d))
        } else {
            Dest::Node(NodeId(d))
        })
    }

    pub fn decode(b: &[u8], crypto: &dyn Crypto) -> Result<Self> {
        ensure!(b.len() >= BASE_HEADER_NO_SRC, "short message");
        ensure!(b[0] >> 4 == VERSION, "unknown version");
        let kind = match b[0] & 0x0f {
            1 => Kind::Data,
            2 => Kind::Subscribe,
            3 => Kind::Announce,
            4 => Kind::Prune,
            5 => Kind::SeqnoRequest,
            6 => Kind::Revoke,
            8 => Kind::NetRevoke,
            9 => Kind::LinkHello,
            10 => Kind::Withdraw,
            k => bail!("bad kind {k}"),
        };
        let flags = b[1];
        let dest_mode = flags & DEST_MASK;
        ensure!(dest_mode <= DEST_NEIGHBORS, "reserved destination mode");
        let cap_mode = flags & CAP_MASK;
        let has_auth = flags & F_AUTH != 0;
        let router_join = flags & F_ROUTER_JOIN != 0;
        let priority = flags >> PRIO_SHIFT;
        let compact_ref = cap_mode == CAP_REF_COMPACT;
        ensure!(
            !router_join || kind == Kind::Subscribe,
            "a router join on a kind other than Subscribe"
        );
        ensure!(
            kind != Kind::Subscribe || cap_mode != CAP_NONE,
            "a join without a capability"
        );
        ensure!(
            !compact_ref || (has_auth && !router_join && dest_mode == DEST_GROUP),
            "compact cap_ref requires signed non-router-join group message"
        );
        ensure!(
            has_auth || (cap_mode == CAP_NONE && !router_join),
            "unsigned message cannot carry capability or router_join"
        );
        let age_ms = u32::from_be_bytes(b[AGE_AT..AGE_AT + 4].try_into()?);
        let lifetime_s = u32::from_be_bytes(b[LIFETIME_AT..LIFETIME_AT + 4].try_into()?);
        let mut i = LIFETIME_AT + 4;
        let id = MsgId(b[i..i + 8].try_into()?);
        i += 8;
        let mut src = if has_auth {
            NodeId([0; 16])
        } else {
            ensure!(b.len() >= i + 16, "short source");
            let s = NodeId(b[i..i + 16].try_into()?);
            i += 16;
            s
        };
        let dest = if dest_mode == DEST_NEIGHBORS {
            Dest::Neighbors
        } else if compact_ref {
            Dest::Group(GroupTag([0; 16]))
        } else {
            ensure!(b.len() >= i + 16, "short destination");
            let d: [u8; 16] = b[i..i + 16].try_into()?;
            i += 16;
            if dest_mode == DEST_GROUP {
                Dest::Group(GroupTag(d))
            } else {
                Dest::Node(NodeId(d))
            }
        };
        let cap = if cap_mode == CAP_FULL {
            let c = Capability::read(&b[i..])?;
            i += CAP_LEN;
            Some(c)
        } else {
            None
        };
        let cap_ref = if cap_mode == CAP_REF_PUB || compact_ref {
            ensure!(b.len() >= i + CAP_REF_LEN, "short capability reference");
            let r: [u8; 8] = b[i..i + CAP_REF_LEN].try_into()?;
            i += CAP_REF_LEN;
            Some(r)
        } else {
            None
        };
        let auth_pub = if has_auth && !compact_ref {
            ensure!(b.len() >= i + PUB_LEN, "short source key");
            let p: [u8; PUB_LEN] = b[i..i + PUB_LEN].try_into()?;
            i += PUB_LEN;
            src = crypto.node_id_of(&p);
            Some(p)
        } else {
            None
        };
        let (payload, auth) = if has_auth {
            ensure!(b.len() >= i + SIG_LEN, "missing source signature");
            let sig_at = b.len() - SIG_LEN;
            let payload = b[i..sig_at].to_vec();
            ensure!(payload.len() <= u16::MAX as usize, "payload too large");
            let sig: [u8; SIG_LEN] = b[sig_at..].try_into()?;
            (
                payload,
                Some(SourceAuth {
                    public: auth_pub.unwrap_or([0; PUB_LEN]),
                    sig,
                }),
            )
        } else {
            let payload = b[i..].to_vec();
            ensure!(payload.len() <= u16::MAX as usize, "payload too large");
            (payload, None)
        };
        // Only a sync request may carry no record: it only asks.
        ensure!(
            kind != Kind::Revoke || !payload.is_empty() || priority == crate::node::SYNC,
            "an empty revocation that isn't a sync request"
        );
        Ok(Self {
            id,
            kind,
            src,
            dest,
            hop_limit: b[2],
            hops: b[3],
            router_join,
            age_ms,
            lifetime_s,
            priority,
            cap,
            cap_ref,
            payload,
            auth,
        })
    }
}

/// The codec: the same in every build.
#[cfg(test)]
mod codec_tests {
    use super::*;

    fn signed_by_ref() -> NetMessage {
        NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Data,
            src: NodeId::from_name("alice"),
            dest: Dest::Group(GroupTag([2; 16])),
            hop_limit: 8,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 3600,
            priority: 0,
            cap: None,
            cap_ref: Some([3; 8]),
            payload: vec![9; 20],
            auth: Some(SourceAuth {
                public: [4; PUB_LEN],
                sig: [5; SIG_LEN],
            }),
        }
    }

    #[test]
    fn header_len_counts_the_signature_without_a_capability() {
        // Found by fuzz/net_message: a signed data message with no
        // capability was 64 bytes longer than its header_len said.
        let mut m = signed_by_ref();
        m.cap_ref = None;
        assert_eq!(m.encode().unwrap().len(), m.header_len() + m.payload.len());
    }

    #[test]
    fn capability_needs_a_real_source_signature() {
        let mut m = signed_by_ref();
        assert_eq!(NetMessage::decode(&m.encode().unwrap(), &Real).unwrap(), m);
        // The compact `cap_ref` encoding omits `src` (16 B), `dest` (16 B),
        // and `auth.public` (32 B) — 48 B smaller than `encode()` (which
        // omits `src` only) and 67 B smaller than v3.
        let compact = m.encode_without_pub().unwrap();
        assert_eq!(compact.len(), m.encode().unwrap().len() - 48);
        assert!(NetMessage::pub_omitted(&compact));
        assert!(!NetMessage::pub_omitted(&m.encode().unwrap()));
        assert_eq!(NetMessage::dest_of(&compact), None);
        let dec = NetMessage::decode(&compact, &Real).unwrap();
        assert_eq!(dec.cap_ref, m.cap_ref);
        assert_eq!(dec.auth.unwrap().sig, m.auth.as_ref().unwrap().sig);
        // The same message without its real signature: refused both ways.
        let mut b = m.encode().unwrap();
        b[1] &= !F_AUTH;
        assert!(NetMessage::decode(&b, &Real).is_err());
        m.auth = None;
        assert!(m.encode().is_err());
    }

    struct Real;

    impl Crypto for Real {
        fn verify(&self, _: &[u8; PUB_LEN], _: &[u8], _: &[u8], _: &[u8; SIG_LEN]) -> bool {
            true
        }
        fn node_id_of(&self, _: &[u8; PUB_LEN]) -> NodeId {
            NodeId::from_name("alice")
        }
    }

    #[test]
    fn kind_7_is_unassigned_and_every_kind_needs_a_real_source_signature() {
        let mut m = NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::SeqnoRequest,
            src: NodeId::from_name("alice"),
            dest: Dest::Node(NodeId::from_name("bob")),
            hop_limit: 16,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: SeqnoRequest { seq: 3 }.encode(),
            auth: Some(SourceAuth {
                public: [4; PUB_LEN],
                sig: [5; SIG_LEN],
            }),
        };
        let mut b = m.encode().unwrap();
        assert_eq!(b[0], 0x55, "version 5, kind 5");
        assert_eq!(NetMessage::decode(&b, &Real).unwrap(), m);
        assert!(m.verify_source(&Real));
        b[0] = 0x57;
        assert!(
            NetMessage::decode(&b, &Real).is_err(),
            "kind 7 is unassigned"
        );
        // Never on the link's word alone, and neither is any other kind.
        m.auth = None;
        let unsigned = NetMessage::decode(&m.encode().unwrap(), &Real).unwrap();
        assert!(!unsigned.verify_source(&Real));
        let mut prune = unsigned;
        prune.kind = Kind::Prune;
        assert!(!prune.verify_source(&Real));
    }

    fn announce(services: &[&str], addr: Option<Host>) -> Announce {
        Announce {
            seq: 5,
            addr,
            services: services.iter().map(|s| s.to_string()).collect(),
            gateway_cred: None,
            metric: 0,
        }
    }

    fn fake_compact_cred() -> [u8; COMPACT_CRED_LEN] {
        let mut c = [0u8; COMPACT_CRED_LEN];
        c[0] = FORMAT_V1;
        c[1] = crate::cred::MAY_GATEWAY;
        c[2..6].copy_from_slice(&7u32.to_be_bytes());
        c[6..].fill(0xab);
        c
    }

    fn announce_msg(a: &Announce) -> NetMessage {
        NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Announce,
            src: NodeId::from_name("alice"),
            dest: Dest::Neighbors,
            hop_limit: 16,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 27_000,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: a.encode().unwrap(),
            auth: Some(SourceAuth {
                public: [4; PUB_LEN],
                sig: [5; SIG_LEN],
            }),
        }
    }

    #[test]
    fn announce_payload_roundtrips_and_sizes() {
        let v6: Host = "[2001:db8::1]:4433".parse().unwrap();
        for a in [
            announce(&[], None),
            announce(&["gateway", "a-1"], Some("192.0.2.1:4433".parse().unwrap())),
            announce(&["x"], Some(v6.clone())),
            announce(&["gateway"], Some("example.com:47321".parse().unwrap())),
        ] {
            assert_eq!(Announce::decode(&a.encode().unwrap()).unwrap(), a);
            assert_eq!(Announce::from_message(&announce_msg(&a)).unwrap(), a);
        }
        // The smallest whole announce is 130 bytes in v5 (spec/net.md, Announce).
        let m = announce_msg(&announce(&[], None));
        assert_eq!(m.encode().unwrap().len(), 130);
        // 103 bytes of room: an IPv6 address (18) and 85 bytes of services
        // fit exactly; one more byte doesn't.
        let names = [
            "a".repeat(16),
            "b".repeat(16),
            "c".repeat(16),
            "d".repeat(16),
            "e".repeat(12),
            "f".repeat(3),
        ];
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let full = announce(&names, Some(v6));
        assert_eq!(
            announce_msg(&full).encode().unwrap().len(),
            MAX_ANNOUNCE_LEN
        );
        assert!(Announce::from_message(&announce_msg(&full)).is_ok());
        let mut over = full.clone();
        over.services[5].push('g');
        assert!(Announce::from_message(&announce_msg(&over)).is_err());
        // A name takes 3 bytes beyond its own (length and port): one of 100
        // bytes and no service fill the 103 exactly; one of 101 doesn't.
        let name = |n: usize| format!("{}.{}", "a".repeat(63), "b".repeat(n - 64));
        let named = announce(&[], Some(Host::name(&name(100), 7).unwrap()));
        assert_eq!(
            announce_msg(&named).encode().unwrap().len(),
            MAX_ANNOUNCE_LEN
        );
        assert!(Announce::from_message(&announce_msg(&named)).is_ok());
        let over = announce(&[], Some(Host::name(&name(101), 7).unwrap()));
        assert!(Announce::from_message(&announce_msg(&over)).is_err());

        // Non-origination gateway announce with 70-byte compact credential fits
        // one LoRa broadcast frame for IPv4 (206 B), IPv6 (218 B), and 30-char
        // DNS names (233 B); 31-char DNS name exceeds MAX_ANNOUNCE_LEN.
        let cred = fake_compact_cred();
        let mut gw4 = announce(&[], Some("192.0.2.1:4433".parse().unwrap()));
        gw4.gateway_cred = Some(cred);
        assert_eq!(announce_msg(&gw4).encode().unwrap().len(), 206);
        assert_eq!(Announce::decode(&gw4.encode().unwrap()).unwrap(), gw4);
        assert!(Announce::from_message(&announce_msg(&gw4)).is_ok());

        let mut gw6 = announce(&[], Some("[2001:db8::1]:4433".parse().unwrap()));
        gw6.gateway_cred = Some(cred);
        assert_eq!(announce_msg(&gw6).encode().unwrap().len(), 218);
        assert_eq!(Announce::decode(&gw6.encode().unwrap()).unwrap(), gw6);
        assert!(Announce::from_message(&announce_msg(&gw6)).is_ok());

        let mut gw_dns30 = announce(&[], Some(Host::name(&"a".repeat(30), 4433).unwrap()));
        gw_dns30.gateway_cred = Some(cred);
        assert_eq!(
            announce_msg(&gw_dns30).encode().unwrap().len(),
            MAX_ANNOUNCE_LEN
        );
        assert!(Announce::from_message(&announce_msg(&gw_dns30)).is_ok());

        let mut gw_dns31 = announce(&[], Some(Host::name(&"a".repeat(31), 4433).unwrap()));
        gw_dns31.gateway_cred = Some(cred);
        assert!(Announce::from_message(&announce_msg(&gw_dns31)).is_err());
    }

    #[test]
    fn announce_payload_refusals() {
        let good = announce(&["chat"], None).encode().unwrap();
        assert!(Announce::decode(&good).is_ok());
        let with = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            Announce::decode(&b)
        };
        assert!(with(&|b| b[8] = 5).is_err(), "family 5");
        assert!(with(&|b| b[8] = 1).is_err(), "family 1 without a name");
        let named = announce(&["chat"], Some("ab.cd:80".parse().unwrap()))
            .encode()
            .unwrap();
        assert_eq!(&named[8..11], &[1, 5, b'a']);
        assert!(Announce::decode(&named).is_ok());
        let mut bad = named.clone();
        bad[10] = b'A';
        assert!(Announce::decode(&bad).is_err(), "a name outside the rule");
        assert!(with(&|b| b.push(0)).is_err(), "a byte after the metric");
        assert!(with(&|b| b.truncate(b.len() - 1)).is_err(), "short metric");
        assert!(with(&|b| b[11] = b'C').is_err(), "a byte outside the set");
        assert!(with(&|b| b[10] = 0).is_err(), "a name of length 0");
        let refused = |names: &[&str]| {
            let mut b = Vec::from(5u64.to_be_bytes());
            b.extend([0, names.len() as u8]);
            for n in names {
                b.push(n.len() as u8);
                b.extend_from_slice(n.as_bytes());
            }
            b.extend([0; 4]);
            Announce::decode(&b).is_err()
        };
        assert!(!refused(&["chat", "gateway"]));
        assert!(refused(&["chat", "chat"]), "a name listed twice");
        assert!(refused(&[&"a".repeat(17)]), "a name above 16 bytes");
        assert!(refused(&["a_b"]));
        // The encoder refuses the same.
        assert!(announce(&["chat", "chat"], None).encode().is_err());
        assert!(announce(&[""], None).encode().is_err());
        assert!(announce(&["Chat"], None).encode().is_err());

        // Gateway credential decoder & encoder refusals.
        let cred = fake_compact_cred();
        let mut cred_no_addr = announce(&["chat"], None);
        cred_no_addr.gateway_cred = Some(cred);
        assert!(cred_no_addr.encode().is_err(), "cred without addr");
        let mut raw_no_addr = announce(&["chat"], None).encode().unwrap();
        let tail = raw_no_addr.split_off(raw_no_addr.len() - METRIC_LEN);
        raw_no_addr.extend_from_slice(&cred);
        raw_no_addr.extend_from_slice(&tail);
        assert!(
            Announce::decode(&raw_no_addr).is_err(),
            "74 trailing bytes when addr is None"
        );

        let mut gw = announce(&["chat"], Some("192.0.2.1:4433".parse().unwrap()));
        gw.gateway_cred = Some(cred);
        let gw_bytes = gw.encode().unwrap();
        assert!(Announce::decode(&gw_bytes).is_ok());
        // Bad format byte in compact credential.
        let cred_at = gw_bytes.len() - METRIC_LEN - COMPACT_CRED_LEN;
        let mut bad_fmt = gw_bytes.clone();
        bad_fmt[cred_at] = 2;
        assert!(Announce::decode(&bad_fmt).is_err(), "cred format 2");
        // Unknown flag bit in compact credential.
        let mut bad_flags = gw_bytes.clone();
        bad_flags[cred_at + 1] = 0x04;
        assert!(Announce::decode(&bad_flags).is_err(), "cred unknown flags");
        // Wrong trailing length (69 + 4 = 73 bytes, 71 + 4 = 75 bytes).
        let mut short_cred = gw_bytes.clone();
        short_cred.remove(cred_at + 10);
        assert!(Announce::decode(&short_cred).is_err(), "73 trailing bytes");
        let mut long_cred = gw_bytes;
        long_cred.insert(cred_at + 10, 0);
        assert!(Announce::decode(&long_cred).is_err(), "75 trailing bytes");
    }

    #[test]
    fn an_announce_metric_is_outside_the_signature() {
        let mut m = announce_msg(&announce(&["chat"], None));
        let fields = m.source_fields();
        assert_eq!(m.announce_metric(), Some(0));
        m.set_announce_metric(WITHDRAWN).unwrap();
        assert_eq!(m.announce_metric(), Some(WITHDRAWN));
        assert_eq!(m.source_fields(), fields, "the metric isn't signed");
        m.payload[0] ^= 1;
        assert_ne!(m.source_fields(), fields, "the sequence number is");
        // Every other kind signs its whole payload.
        let mut d = announce_msg(&announce(&[], None));
        d.kind = Kind::Data;
        d.dest = Dest::Node(NodeId::from_name("bob"));
        let fields = d.source_fields();
        assert!(d.set_announce_metric(1).is_err());
        assert_eq!(d.announce_metric(), None);
        d.payload[13] ^= 1;
        assert_ne!(d.source_fields(), fields);
    }

    #[test]
    fn withdraw_batch_roundtrips_and_refuses_bad_payloads() {
        let a = NodeId::from_name("a");
        let b = NodeId::from_name("b");
        let c = NodeId::from_name("c");
        let d = NodeId::from_name("d");
        let e = NodeId::from_name("e");
        let batch = WithdrawBatch {
            entries: vec![(a, 1), (b, 42), (c, 99), (d, u64::MAX)],
        };
        let bytes = batch.encode().unwrap();
        assert_eq!(bytes.len(), 1 + 4 * 24);
        assert_eq!(WithdrawBatch::decode(&bytes).unwrap(), batch);
        // Full signed message fits one LoRa broadcast frame (<= MAX_ANNOUNCE_LEN).
        let msg = NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Withdraw,
            src: NodeId::from_name("alice"),
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: bytes.clone(),
            auth: Some(SourceAuth {
                public: [4; PUB_LEN],
                sig: [5; SIG_LEN],
            }),
        };
        assert!(msg.encode().unwrap().len() <= MAX_ANNOUNCE_LEN);
        assert_eq!(
            NetMessage::decode(&msg.encode().unwrap(), &Real).unwrap(),
            msg
        );
        // Refusals: empty, >4, duplicate origin, short/long.
        assert!(WithdrawBatch { entries: vec![] }.encode().is_err());
        assert!(
            WithdrawBatch {
                entries: vec![(a, 1), (b, 1), (c, 1), (d, 1), (e, 1)]
            }
            .encode()
            .is_err()
        );
        assert!(
            WithdrawBatch {
                entries: vec![(a, 1), (a, 2)]
            }
            .encode()
            .is_err()
        );
        assert!(WithdrawBatch::decode(&[]).is_err());
        assert!(WithdrawBatch::decode(&[0]).is_err());
        assert!(WithdrawBatch::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes;
        extra.push(0);
        assert!(WithdrawBatch::decode(&extra).is_err());
    }

    #[test]
    fn seqno_request_payload_is_exactly_eight_bytes() {
        let r = SeqnoRequest {
            seq: 0x0102_0304_0506_0708,
        };
        assert_eq!(r.encode(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(SeqnoRequest::decode(&r.encode()).unwrap(), r);
        assert!(SeqnoRequest::decode(&[0; 7]).is_err());
        assert!(SeqnoRequest::decode(&[0; 9]).is_err());
    }

    #[test]
    fn subscribe_payload_roundtrips_and_refuses_bad_lengths() {
        let r1 = NodeId::from_name("r1");
        let r2 = NodeId::from_name("r2");
        let r3 = NodeId::from_name("r3");
        let r4 = NodeId::from_name("r4");
        let r5 = NodeId::from_name("r5");
        for roots in [
            vec![r1],
            vec![r1, r2],
            vec![r1, r2, r3],
            vec![r1, r2, r3, r4],
        ] {
            let sub = Subscribe {
                roots,
                digest: [1, 2, 3, 4],
            };
            let bytes = sub.encode().unwrap();
            assert_eq!(bytes.len(), 16 * sub.roots.len() + 4);
            assert_eq!(Subscribe::decode(&bytes).unwrap(), sub);
        }
        assert!(
            Subscribe {
                roots: vec![],
                digest: [0; 4],
            }
            .encode()
            .is_err()
        );
        assert!(
            Subscribe {
                roots: vec![r1, r2, r3, r4, r5],
                digest: [0; 4],
            }
            .encode()
            .is_err()
        );
        for bad_len in [0, 4, 16, 19, 21, 35, 37, 67, 69, 84] {
            assert!(
                Subscribe::decode(&vec![0u8; bad_len]).is_err(),
                "len {bad_len}"
            );
        }
    }

    #[test]
    fn the_header_alone_gives_the_destination() {
        let mut d = announce_msg(&announce(&[], None));
        assert_eq!(
            NetMessage::dest_of(&d.encode().unwrap()),
            Some(Dest::Neighbors)
        );
        for dest in [
            Dest::Node(NodeId::from_name("bob")),
            Dest::Group(GroupTag([3; 16])),
        ] {
            d.kind = Kind::Data;
            d.dest = dest;
            assert_eq!(NetMessage::dest_of(&d.encode().unwrap()), Some(dest));
        }
        assert_eq!(NetMessage::dest_of(&[0x21]), None);
    }
}

#[cfg(all(test, feature = "modelled"))]
mod tests {
    use super::*;

    fn sample(cap: bool) -> NetMessage {
        let admin = NodeId::from_name("alice");
        let c = Capability::issue(admin, 7, admin, Right::Publish);
        NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Data,
            src: admin,
            dest: Dest::Group(c.tag()),
            hop_limit: 8,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 3600,
            priority: 0,
            cap: cap.then_some(c),
            cap_ref: None,
            payload: vec![9; 169],
            auth: None,
        }
    }

    fn signed(mut m: NetMessage) -> NetMessage {
        m.sign(&ModelledKey(m.src));
        m
    }

    #[test]
    fn roundtrip_and_sizes() {
        for m in [sample(false), signed(sample(false)), signed(sample(true))] {
            let b = m.encode().unwrap();
            assert_eq!(b.len(), m.header_len() + 169);
            assert_eq!(NetMessage::decode(&b, &Modelled).unwrap(), m);
            assert!(m.auth.is_none() || m.verify_source(&Modelled));
        }
        let mut r = sample(false);
        r.cap_ref = Some([3; 8]);
        let r = signed(r);
        let b = r.encode().unwrap();
        // Signed with pub: 20 (base) + 16 (dest) + 8 (ref) + 32 (pub) + 64 (sig) = 140 B header.
        assert_eq!(b.len(), 20 + 16 + 8 + 32 + 64 + 169);
        assert_eq!(NetMessage::decode(&b, &Modelled).unwrap(), r);
        // CompactRef (`encode_without_pub`): 20 (base) + 8 (ref) + 64 (sig) = 92 B header!
        let compact = r.encode_without_pub().unwrap();
        assert_eq!(compact.len(), 20 + 8 + 64 + 169);
        assert_eq!(sample(false).header_len(), 52);
    }

    #[test]
    fn capability_checks() {
        let admin = NodeId::from_name("alice");
        let bob = NodeId::from_name("bob");
        let c = Capability::issue(admin, 7, bob, Right::Subscribe);
        let tag = c.tag();
        let valid = |c: &Capability, holder, right| c.valid_with(&Modelled, tag, holder, right);
        assert!(valid(&c, bob, Right::Subscribe));
        assert!(!valid(&c, bob, Right::Publish));
        assert!(!valid(&c, admin, Right::Subscribe));
        let mut forged = c.clone();
        forged.version = 2;
        assert!(!valid(&forged, bob, Right::Subscribe), "version is signed");
        let r = Revocation::issue_with(&ModelledKey(admin), 7, bob, &[Right::Publish], 3);
        assert!(
            r.valid_with(&Modelled, tag) && r.covers(Right::Publish) && !r.covers(Right::Subscribe)
        );
        assert_eq!(Revocation::decode(&r.encode()).unwrap(), r);
        let mut bad = r.clone();
        bad.version = 4;
        assert!(!bad.valid_with(&Modelled, tag), "version is signed");
    }

    #[test]
    fn every_join_carries_a_capability_and_only_a_join_is_a_router_join() {
        // A router join with a capability or a reference: both ways.
        let mut join = signed(sample(true));
        join.kind = Kind::Subscribe;
        join.router_join = true;
        let b = join.encode().unwrap();
        assert_eq!(b[1] & F_ROUTER_JOIN, F_ROUTER_JOIN);
        assert_eq!(NetMessage::decode(&b, &Modelled).unwrap(), join);
        let mut by_ref = join.clone();
        by_ref.cap = None;
        by_ref.cap_ref = Some([1; 8]);
        let by_ref = signed(by_ref);
        assert_eq!(
            NetMessage::decode(&by_ref.encode().unwrap(), &Modelled).unwrap(),
            by_ref
        );
        // The router-join flag on any other kind: neither encoded nor
        // decoded.
        let mut data = signed(sample(true));
        let mut bytes = data.encode().unwrap();
        bytes[1] |= F_ROUTER_JOIN;
        assert!(NetMessage::decode(&bytes, &Modelled).is_err());
        data.router_join = true;
        assert!(data.encode().is_err());
        // A join with neither, member or router: the same.
        for router_join in [false, true] {
            let mut bare = sample(false);
            bare.kind = Kind::Subscribe;
            bare.router_join = router_join;
            assert!(bare.encode().is_err());
            let mut bytes = sample(false).encode().unwrap();
            bytes[0] = VERSION << 4 | Kind::Subscribe as u8;
            if router_join {
                bytes[1] |= F_ROUTER_JOIN;
            }
            assert!(NetMessage::decode(&bytes, &Modelled).is_err());
        }
    }

    #[test]
    fn tampered_payload_fails_the_source_signature() {
        let mut b = signed(sample(true)).encode().unwrap();
        let n = b.len();
        b[n - SIG_LEN - 1] ^= 1;
        assert!(
            !NetMessage::decode(&b, &Modelled)
                .unwrap()
                .verify_source(&Modelled)
        );
    }

    #[test]
    fn the_modelled_key_stands_for_its_node() {
        let n = NodeId::from_name("alice");
        assert_eq!(Modelled.node_id_of(&ModelledKey(n).public()), n);
    }
}

#[cfg(test)]
mod age_tests {
    use super::*;
    use crate::config::SEC;

    fn prune(age_ms: u32, lifetime_s: u32) -> NetMessage {
        NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Prune,
            src: NodeId::from_name("alice"),
            dest: Dest::Group(GroupTag([2; 16])),
            hop_limit: 2,
            hops: 1,
            router_join: false,
            age_ms,
            lifetime_s,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Vec::new(),
            auth: None,
        }
    }

    #[test]
    fn expiry_is_age_against_lifetime() {
        assert!(!prune(59_999, 60).expired());
        assert!(prune(60_000, 60).expired());
        assert!(
            prune(0, 0).expired(),
            "a zero lifetime is expired on arrival"
        );
        // Received 20 s old with 60 s to live: expires 40 s after now.
        let now = 1_000 * SEC;
        assert_eq!(prune(20_000, 60).expires_at(now), now + 40 * SEC);
        assert_eq!(prune(90_000, 60).expires_at(now), now, "overdue: now");
    }

    #[test]
    fn stamping_counts_the_time_held_and_rounds_age_up() {
        let now = 1_000 * SEC;
        let mut m = prune(20_000, 60);
        let expires = m.expires_at(now);
        m.stamp(expires, now);
        assert_eq!(m.age_ms, 20_000, "nothing held: the age it came with");
        m.stamp(expires, now + 5 * SEC + 1);
        assert_eq!(m.age_ms, 25_001, "a partial ms counts as one");
        m.stamp(expires, now + 3_600 * SEC);
        assert_eq!(m.age_ms, 60_000, "held past expiry: the whole lifetime");
    }

    #[test]
    fn restamp_rewrites_only_the_age_of_encoded_bytes() {
        let m = prune(20_000, 60);
        let now = 1_000 * SEC;
        let mut b = m.encode().unwrap();
        restamp(&mut b, m.expires_at(now), now + 7 * SEC).unwrap();
        let mut want = m.clone();
        want.age_ms = 27_000;
        assert_eq!(b, want.encode().unwrap());
        // Version 1 bytes, and bytes too short for the fixed fields, are
        // refused.
        let mut v1 = b.clone();
        v1[0] = 0x14;
        assert!(restamp(&mut v1, now, now).is_err());
        assert!(restamp(&mut b[..11], now, now).is_err());
    }

    #[test]
    fn age_is_not_signed_and_lifetime_is() {
        assert_eq!(
            prune(0, 60).source_fields(),
            prune(30_000, 60).source_fields()
        );
        assert_ne!(prune(0, 60).source_fields(), prune(0, 61).source_fields());
    }
}
