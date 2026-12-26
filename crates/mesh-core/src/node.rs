//! One node's network-layer state machine and the driver interface it
//! runs against.

use crate::addr::Host;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use rand::{Rng, RngCore};

use crate::change::{Change, ChangeLog, RowKey, Rows};
use crate::config::{
    CapPolicy, Class, Config, MAX_ANNOUNCE_LIFETIME_S, Metrics, SEC, SEQNO_LIFETIME_S, Time, us,
};
use crate::cred::{self, COMPACT_CRED_LEN, Credential};
use crate::ids::{GroupTag, MsgId, MsgKey, NodeId, hash};
use crate::msg::{
    Announce, Capability, Crypto, Dest, Kind, LinkHello, MAX_ANNOUNCE_LEN, MAX_NET_REVOCATIONS,
    MAX_WITHDRAW_ENTRIES, NetMessage, NetRevocation, PUB_LEN, Revocation, Right, SIG_LEN,
    SeqnoRequest, Signer, SourceAuth, Subscribe, WithdrawBatch,
};
use crate::outcome::{Defer, IngressOutcome, Refusal, SendRefused};
use crate::retain::{Branch, Release, Retention};
use crate::route::{AnnounceOut, PASS_GAP_S, RouteChange, RouteTable, SeqnoAsk, Why};
use crate::{Addr, Path};

/// Revoke `priority` marking a revocation-sync batch (answer with yours).
pub const SYNC: u8 = 3;

/// A revocation sync is answered at most this often per branch.
const SYNC_REPLY_EVERY: Time = 60 * SEC;

/// Revoked subjects a node stores per group: a protocol constant (the same
/// on every node), so an admin can never issue what a router refuses.
pub const MAX_REVOCATIONS_PER_GROUP: usize = 256;

/// The admin cannot revoke another distinct subject in this group.
#[derive(Debug)]
pub struct RevocationLimit;

impl std::fmt::Display for RevocationLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "revocation limit reached ({MAX_REVOCATIONS_PER_GROUP} subjects per group)"
        )
    }
}

impl std::error::Error for RevocationLimit {}

/// Most candidate roots a join carries: a protocol constant, so a list no
/// one signs stays small where it is persisted and re-sent upstream
/// (spec/net.md, Subscribe).
pub use crate::msg::MAX_ROOTS;

/// Most capabilities a router caches by reference (see
/// [`NetNode::verified`]). Revoked ones go at every sweep; past this the
/// one with the lowest reference makes room.
pub const MAX_VERIFIED: usize = 4_096;

/// Most (neighbor, reference) pairs remembered as acknowledged
/// (see [`NetNode::cap_sent`]). Forgetting one only costs sending that
/// capability in full once more.
pub const MAX_CAP_SENT: usize = 16_384;

/// The capability check's verdict.
enum Authz {
    Ok,
    Denied,
    Revoked,
    /// Names a capability by reference that this node doesn't hold.
    UnknownRef,
}

/// Count a permanent refusal and return it.
fn refuse(env: &mut impl Env, r: Refusal) -> IngressOutcome {
    let m = env.metrics();
    match r {
        Refusal::Malformed => m.malformed += 1,
        Refusal::Unauthorized => m.unauthorized += 1,
        Refusal::Revoked => {
            m.unauthorized += 1;
            m.revoked_rejections += 1;
        }
        Refusal::UnknownCapRef => {
            m.unauthorized += 1;
            m.unknown_ref += 1;
        }
        Refusal::Expired => m.expired += 1,
        Refusal::LifetimeTooLong => m.bad_lifetime += 1,
        Refusal::Conflict => m.conflicts += 1,
        Refusal::HopLimit => m.hop_limit += 1,
        Refusal::RevocationLimit => m.revocation_limited += 1,
        // A kind sent to the wrong destination type, like `Malformed`. The
        // daemon refuses it before the core sees it; the simulator doesn't.
        Refusal::NotUnicast => m.malformed += 1,
        // Decided by drivers, before the core sees the message.
        Refusal::TooLarge | Refusal::Unsupported => {}
    }
    IngressOutcome::Rejected(r)
}

/// Count a deferral and return it.
fn defer(env: &mut impl Env, d: Defer) -> IngressOutcome {
    let m = env.metrics();
    match d {
        Defer::NotOnTree => m.off_tree += 1,
        Defer::StateFull => m.state_limited += 1,
        Defer::NoRoute => m.no_route += 1,
        Defer::NextHopFull => m.next_hop_full += 1,
        // Counted where decided (the driver's inbox, budgets).
        Defer::InboxFull | Defer::RateLimited | Defer::ControlBudget | Defer::StorageLow => {}
    }
    IngressOutcome::Deferred(d)
}

/// Timers the network layer asks its driver to fire later (by calling the
/// matching [`NetNode`] method).
///
/// Stored as a minicbor map (`cbor` feature): a field may be added with a
/// default and an index never reused; a variant this build doesn't know is
/// an error, never skipped (results/migrations.md §4).
#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "cbor",
    derive(minicbor::Encode, minicbor::Decode),
    cbor(map)
)]
pub enum Timer {
    /// [`NetNode::sub_refresh`].
    #[cfg_attr(feature = "cbor", n(0))]
    SubRefresh,
    /// Retry a join whose hop transfer failed: [`NetNode::rejoin`].
    #[cfg_attr(feature = "cbor", n(1))]
    Rejoin(#[cfg_attr(feature = "cbor", n(0))] GroupTag),
    /// This node's periodic announce: [`NetNode::announce_due`].
    #[cfg_attr(feature = "cbor", n(2))]
    Announce,
    /// A pass-on of `origin`'s announce with sequence number `seq`, held
    /// on datagram link `link`, is due: [`NetNode::pass_on_due`]
    /// (spec/net.md, Routing, Carriage). One left from before a restart
    /// sends nothing: the route table is volatile.
    #[cfg_attr(feature = "cbor", n(3))]
    PassOn {
        #[cfg_attr(feature = "cbor", n(0))]
        origin: NodeId,
        #[cfg_attr(feature = "cbor", n(1))]
        link: usize,
        #[cfg_attr(feature = "cbor", n(2))]
        seq: u64,
    },
}

/// Why a link refused to queue a transmission for one receiver
/// ([`Env::transmit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TxRefusal {
    /// That receiver's queue has no room now. The driver tells the core
    /// when room is freed: [`NetNode::room`] for data, a rejoin
    /// ([`NetNode::rejoin`]) for a join refused over a control cap.
    Full,
    /// Larger than that link ever takes: permanent.
    TooLarge,
    /// The link takes nothing now (no path to the neighbor, or the driver
    /// refuses all work); its coming back is its own event.
    Down,
}

/// Why a tree branch did not get a message this node took custody of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BranchFailed {
    /// The branch's queue had no room ([`TxRefusal::Full`]).
    Full,
    /// Larger than any of the branch's links takes
    /// ([`TxRefusal::TooLarge`]). Nothing is remembered: a later replay
    /// asks the links again.
    TooLarge,
}

impl BranchFailed {
    pub fn name(self) -> &'static str {
        match self {
            BranchFailed::Full => "full",
            BranchFailed::TooLarge => "too_large",
        }
    }
}

/// An explicit failure of one branch of a group's tree for one message,
/// under the custody rule: the message's obligation to that branch ended
/// by a defined failure, not by delivery. Counted in [`Metrics`]
/// (`branch_failed_*`) and reported to the driver
/// ([`Env::branch_failed`]). A full branch catches up
/// from the replay window: when its queue has room again
/// ([`NetNode::room`]) or the neighbor is heard again
/// ([`NetNode::neighbor_heard`]). See [`NetNode::deliver_net`] for when a
/// relay takes a message at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchFailure {
    pub peer: NodeId,
    /// The path it was tried on (for logs), if the neighbor had one.
    pub path: Option<Path>,
    pub tag: GroupTag,
    pub key: MsgKey,
    pub why: BranchFailed,
}

/// Whether some branch can take a group message (see
/// [`NetNode::branch_room`]).
enum Onward {
    Takes,
    /// Every branch's queue refused it, at least one for room.
    Full,
    /// Every branch's queue refused it as too large.
    TooLarge,
}

/// A binding a valid LinkHello makes ([`Env::bound`]): address `addr` on a
/// datagram link is neighbor `node`'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    pub addr: Addr,
    /// The boot epoch the hello named: a hello from the same node at
    /// another epoch means it restarted.
    pub boot: u16,
    /// Sequence of the transfer whose LinkHello the core checked.
    pub seq: u16,
    /// Signed network message id of the LinkHello (used for link-layer replay
    /// tracking independent of unauthenticated transfer sequence numbers).
    pub hello_id: MsgId,
    pub node: NodeId,
    /// Its Ed25519 key, which the pair key for its hop replies is computed
    /// from (spec/link.md, Pair key).
    pub public: [u8; PUB_LEN],
    /// The node ids of every key in its checked chain, its own included
    /// (`cred::chain_ids`): a network revocation of any closes the link.
    pub chain: Vec<NodeId>,
    /// Its network revocation digest.
    pub digest: [u8; 4],
}

/// Where a complete message on a datagram link came from
/// ([`NetNode::deliver_datagram`]): the transfer that carried it, sent
/// from address `addr` at boot epoch `boot` on link `link`, and the
/// neighbor that address is bound to (`None`: unbound, which only a
/// LinkHello may be).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub link: usize,
    pub addr: Addr,
    pub boot: u16,
    pub seq: u16,
    pub from: Option<NodeId>,
}

/// How a message reached the core.
#[derive(Clone, Copy)]
enum Via {
    /// A stream link: the neighbor its handshake proved.
    Stream(NodeId),
    Datagram(Datagram),
}

/// Effects and context a [`NetNode`] needs from its driver. A link is the
/// driver's handle for one interface or connection; neighbors on it are
/// [`Addr`]s. Neighbors are known by node id; which (link, address) pairs
/// reach each one the driver tells the node ([`NetNode::path_up`]).
pub trait Env {
    /// The node's clock (µs): monotonic, and continuing across restarts
    /// without counting the time the node was off (spec/net.md, "Age"). Every
    /// lifetime, timer and soft-state expiry here is measured on it, never
    /// on wall-clock time. Its origin is arbitrary: only differences mean
    /// anything.
    fn now(&self) -> Time;
    fn config(&self) -> &Config;
    fn rng(&mut self) -> &mut dyn RngCore;
    fn metrics(&mut self) -> &mut Metrics;
    /// Next value of the message-id counter (ids are `msg_id(node, n)`).
    fn next_msg(&mut self) -> u64;
    /// Ask `link` to carry `bytes` to each of `rx` (never empty): queue
    /// admission, per receiver. Returns the receivers that refused it, and
    /// why; every other one took it (queued, or already queued or accepted
    /// for that neighbor). What is queued is owed to the neighbor, not to
    /// `link`: the driver sends it over the neighbor's path when it goes
    /// out ([`NetNode::paths_in_order`]), which may be another link by
    /// then.
    fn transmit(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        class: Class,
    ) -> Vec<(Addr, TxRefusal)>;
    /// Like [`Env::transmit`], carrying the logical `(src, tag)` for a
    /// `CompactRef` encoding (which omits `src` and `dest` on the wire) so
    /// scheduler drivers key the outbox entry and per-group stream accurately.
    fn transmit_compact(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        class: Class,
        _compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        self.transmit(link, rx, bytes, class)
    }
    /// What [`Env::transmit`] would refuse now, changing nothing: a relay
    /// decides before it commits anything whether any branch has room.
    fn would_refuse(&self, link: usize, rx: &[Addr], bytes: &[u8]) -> Vec<(Addr, TxRefusal)>;
    /// Like [`Env::would_refuse`], carrying the logical `(src, tag)` for a
    /// `CompactRef` encoding.
    fn would_refuse_compact(
        &self,
        link: usize,
        rx: &[Addr],
        bytes: &[u8],
        _compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        self.would_refuse(link, rx, bytes)
    }
    /// A stream link (QUIC, TCP), whose hop replies say what the neighbor
    /// accepted; otherwise a datagram link, whose replies come in Reply
    /// frames (spec/link.md, Replies).
    fn is_stream(&self, link: usize) -> bool;
    /// The airtime of one unacknowledged broadcast of a `len`-byte message
    /// on datagram link `link`, its link framing included: what a pass-on
    /// is held for on that link (spec/net.md, Routing, Carriage). 0 holds
    /// nothing: a stream link, or a link with no airtime model.
    fn airtime(&self, _link: usize, _len: usize) -> Time {
        0
    }
    /// Ids of messages in an active or queued hop transfer to neighbor
    /// `peer`, over any link.
    fn in_flight_to(&self, peer: NodeId) -> BTreeSet<MsgKey>;
    fn schedule(&mut self, at: Time, timer: Timer);
    /// A message for a local member (`dest` is its group) or addressed to
    /// this node (`dest` is this node). `expires` is when the message
    /// expires here ([`Env::now`]'s clock): dedup lasts at least until then.
    fn deliver(&mut self, id: MsgId, src: NodeId, dest: Dest, payload: Vec<u8>, expires: Time);
    /// Broadcast announce `bytes` once on datagram link `link`,
    /// unacknowledged and outside custody, unless it expires first at
    /// `expires` (spec/net.md, Routing, Carriage). It replaces one from the
    /// same origin still queued unsent there.
    fn broadcast(&mut self, _link: usize, _bytes: Vec<u8>, _expires: Time) {}
    /// Send announce `bytes` from `origin` to stream neighbor `peer` as a
    /// hop request outside custody, unless it expires first at `expires`
    /// (spec/net.md, Routing, Carriage): at most one unsent per (`peer`,
    /// `origin`), which this replaces, and one in flight; the unsent one
    /// is dropped when no stream link to `peer` is up.
    fn announce_to(&mut self, _peer: NodeId, _origin: NodeId, _bytes: Vec<u8>, _expires: Time) {}
    /// This node has a route to `origin` now, and had none before.
    fn route_gained(&mut self, _origin: NodeId) {}
    /// This node has no route to `origin` now, and had one before.
    fn route_lost(&mut self, _origin: NodeId) {}
    /// The destinations of the unicast data this node owes a neighbor,
    /// over any link (spec/net.md, Routing, Seqno requests, When).
    fn owed_unicast(&self) -> BTreeSet<NodeId> {
        BTreeSet::new()
    }
    /// This node applied a revocation it did not know.
    fn revocation_applied(&mut self, subject: NodeId, version: u32);
    /// The branch to `peer` left `tag`'s tree (pruned, or its soft state
    /// expired): data for it is no longer owed, over any link.
    fn branch_closed(&mut self, _peer: NodeId, _tag: GroupTag) {}
    /// This node dropped its revocation state for `tag` (it left the
    /// group's tree and doesn't administer it): revocations for it queued
    /// to neighbors are no longer owed.
    fn revocations_evicted(&mut self, _tag: GroupTag) {}
    /// A retained copy of a message went (or was not admitted): every
    /// removal yields exactly one of these.
    fn released(&mut self, _r: Release) {}
    /// A branch explicitly failed to get a message (see
    /// [`BranchFailure`]); already counted in [`Metrics`].
    fn branch_failed(&mut self, _f: BranchFailure) {}
    /// This node took a network revocation record it didn't hold (or
    /// issued one): `subject` is revoked from the network. A driver closes
    /// its links to neighbors whose chain names it (spec/net.md, Network
    /// revocation).
    fn net_revoked(&mut self, _subject: NodeId) {}
    /// A LinkHello passed every check on datagram link `link`
    /// ([`NetNode::deliver_datagram`]): bind `b.addr` there to `b.node`
    /// (spec/net.md, LinkHello, "Binding"), replacing any earlier binding
    /// of that address. Once the step is durable the driver binds it in
    /// its link layer (`radio-link`'s `Link::bind`), brings the path up
    /// ([`NetNode::path_up`]), and, if `b.digest` differs from
    /// [`NetNode::net_revocation_digest`], sends the neighbor its network
    /// revocations ([`NetNode::send_net_revocations`]), as on a stream
    /// link's credential exchange. Only drivers with datagram links get
    /// it.
    fn bound(&mut self, _link: usize, _b: Bound) {}
    /// The origination key of this node's network (spec/enroll.md), which
    /// network revocation records are checked against; `None` while it
    /// belongs to none (it then takes no record). The simulator's nodes
    /// belong to none.
    fn origination(&self) -> Option<[u8; PUB_LEN]>;
    /// How signatures are verified (the simulator's is `Modelled`).
    fn crypto(&self) -> &dyn Crypto;
    /// This node's key (the simulator's is a `ModelledKey`).
    fn signer(&self) -> &dyn Signer;
    /// Simulator-only test hook: this node admits anything and forwards it
    /// as if authorized (a compromised router). Absent from real builds.
    #[cfg(feature = "modelled")]
    fn admit_unauthorized(&self) -> bool {
        false
    }
}

/// Sign a message this node originates. Every one is signed, whatever its
/// kind: on a datagram link every message must be (spec/net.md, "Source
/// signature"), and a source can't know which links a message will cross
/// (a group revocation is forwarded under the admin's signature).
fn authenticate(env: &impl Env, m: &mut NetMessage) {
    m.sign(env.signer());
}

/// `m` as this node will send it, to measure before it takes an id (and
/// so before it can be signed): with this node's key and a stand-in
/// signature. A source signature has a fixed length, so this encodes to
/// the signed message's length.
fn measurable(env: &impl Env, m: &NetMessage) -> NetMessage {
    let mut out = m.clone();
    out.auth = Some(SourceAuth {
        public: env.signer().public(),
        sig: [0; SIG_LEN],
    });
    out
}

/// Whether `c`, carried by `m` (or named by its reference), is for it:
/// for `m`'s group, the right its kind needs (publish for data, subscribe
/// for a join), held by the signed source, or on a router join by any
/// member below (spec/net.md, Subscribe). Neither the admin's signature
/// ([`NetNode::cap_valid`]) nor revocation ([`NetNode::is_revoked`]) is
/// checked here.
fn cap_binds(m: &NetMessage, c: &Capability) -> bool {
    let (right, tag) = match (m.kind, m.dest) {
        (Kind::Subscribe, Dest::Group(t)) => (Right::Subscribe, t),
        (Kind::Data, Dest::Group(t)) => (Right::Publish, t),
        _ => return false,
    };
    let holder = if m.router_join { c.node } else { m.src };
    c.binds(tag, holder, right)
}

/// Dedup record of a message: when it expires here (the latest of the
/// copies seen, on [`Env::now`]'s clock; it is forgotten
/// `expiry_slack_s` later), and a digest of its signed contents to tell a
/// duplicate from a conflicting reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Seen {
    pub expires: Time,
    pub digest: [u8; 8],
}

/// Dedup identity of the group revocation record `r`, as [`msg_key`] gives
/// the message that carries it.
fn record_key(crypto: &dyn Crypto, r: &Revocation) -> MsgKey {
    MsgKey {
        src: crypto.node_id_of(&r.admin_pub),
        id: MsgId(hash(&[b"revmsg", &r.encode()])),
    }
}

/// Dedup identity of `m`. A revocation record is identified by its
/// (admin-signed) content, so every router's resend of it is the same
/// message; so is a network revocation record, under the node id of the
/// network's `origination` key (spec/net.md, "Message key"). Anything else
/// by its source and id; so is a network revocation at a node in no
/// network (`origination` `None`), which takes none and sends none.
pub fn msg_key(crypto: &dyn Crypto, origination: Option<NodeId>, m: &NetMessage) -> MsgKey {
    if m.kind == Kind::NetRevoke
        && let Some(src) = origination
    {
        return MsgKey {
            src,
            id: net_revocation_id(&m.payload),
        };
    }
    if m.kind == Kind::Revoke
        && m.priority != SYNC
        && let Ok(r) = Revocation::decode(&m.payload)
    {
        return MsgKey {
            src: crypto.node_id_of(&r.admin_pub),
            id: MsgId(hash(&[b"revmsg", &m.payload])),
        };
    }
    MsgKey {
        src: m.src,
        id: m.id,
    }
}

/// The node id of this node's network's origination key, if it belongs to
/// one ([`Env::origination`]).
fn origin_id(env: &impl Env) -> Option<NodeId> {
    env.origination().map(|k| env.crypto().node_id_of(&k))
}

/// Maximum dedup (`seen`) records retained across all sources (`Kind::Data`
/// ingress defers with [`Defer::StateFull`] once reached; short-lived control
/// and revocations stay exempt).
pub const MAX_SEEN: usize = 262_144;
/// Maximum dedup (`seen`) records retained per source identity (`m.src`) for
/// `Kind::Data` ingress.
pub const MAX_SEEN_PER_SRC: usize = 16_384;
/// Maximum `Kind::Data` dedup records admitted from any single authenticated
/// ingress neighbor (`from`), preventing one admitted peer from exhausting
/// global `MAX_SEEN` via synthetic `m.src` keypairs.
pub const MAX_SEEN_PER_PEER: usize = 32_768;
/// Maximum dropped-tree `sought_roots` entries attributable to any single
/// originating neighbor (prevents one neighbor from evicting honest dropped
/// trees via Subscribe/Prune churn).
pub const MAX_SOUGHT_PER_PEER: usize = 4;

/// `m`'s dedup identity at this node ([`msg_key`]).
fn key_of(env: &impl Env, m: &NetMessage) -> MsgKey {
    msg_key(env.crypto(), origin_id(env), m)
}

/// The message id of every send of network revocation record `record`
/// (its encoding): H_8(`netrevmsg`, record).
pub fn net_revocation_id(record: &[u8]) -> MsgId {
    MsgId(hash(&[b"netrevmsg", record]))
}

/// Digest of the network revocation records a node holds, by their revoked
/// node ids (spec/net.md, Network revocation, "Digest"): H_4(`netrevdigest`,
/// the ids in ascending order), or all zero when there are none.
pub fn net_revocation_digest<'a>(ids: impl IntoIterator<Item = &'a NodeId>) -> [u8; 4] {
    let mut ids: Vec<&NodeId> = ids.into_iter().collect();
    if ids.is_empty() {
        return [0; 4];
    }
    ids.sort();
    let parts: Vec<u8> = ids.iter().flat_map(|n| n.0).collect();
    hash(&[b"netrevdigest", &parts])
}

/// The lifetime is the source's claim and decides how long dedup state is
/// kept: never beyond the protocol's bound, nor beyond the fixed lifetime
/// of kinds that have one (spec/net.md, Receiving, step 4; spec/delivery.md
/// §2).
fn lifetime_within_bound(env: &impl Env, m: &NetMessage) -> bool {
    let kind_max = match m.kind {
        Kind::Announce => MAX_ANNOUNCE_LIFETIME_S,
        Kind::SeqnoRequest => SEQNO_LIFETIME_S,
        Kind::Subscribe | Kind::Prune | Kind::LinkHello | Kind::Withdraw => HOP_LOCAL_LIFETIME_S,
        Kind::Revoke if m.priority == SYNC => HOP_LOCAL_LIFETIME_S,
        _ => u32::MAX,
    };
    f64::from(m.lifetime_s) <= env.config().max_lifetime_s && m.lifetime_s <= kind_max
}

/// Digest of `m`'s dedup-relevant content (matches [`Seen::digest`]).
pub fn seen_digest(m: &NetMessage) -> [u8; 8] {
    if (m.kind == Kind::Revoke && m.priority != SYNC) || m.kind == Kind::NetRevoke {
        hash(&[&[m.kind as u8], &m.payload])
    } else {
        hash(&[&m.source_fields()])
    }
}

/// `m`'s dedup record, its age current at `now`. A record's digest takes
/// its kind as well, so it never equals another message's digest of its
/// source fields under the same key.
fn seen_of(m: &NetMessage, now: Time) -> Seen {
    Seen {
        expires: m.expires_at(now),
        digest: seen_digest(m),
    }
}

/// Digest of one group's revocation records, carried in joins (spec/net.md,
/// "Revocation digest"): one `(subject, right bit, version)` entry per
/// revoked right, in ascending (subject, right) order. All zero when there
/// are none.
pub fn revocation_digest(entries: impl IntoIterator<Item = (NodeId, u8, u32)>) -> [u8; 4] {
    let mut parts: Vec<u8> = Vec::new();
    for (subject, right, version) in entries {
        parts.extend_from_slice(&subject.0);
        parts.push(right);
        parts.extend_from_slice(&version.to_be_bytes());
    }
    if parts.is_empty() {
        return [0; 4];
    }
    hash(&[b"revdigest", &parts])
}

/// A local subscription as the application asked for it: enough to join
/// the group's tree again from nothing (see
/// [`NetNode::restore_subscriptions`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Sub {
    /// Candidate roots, as given to [`NetNode::subscribe`].
    pub roots: Vec<NodeId>,
    /// The subscribe capability its joins carry. Without one this node
    /// joins only as a router, with a capability a branch brought
    /// ([`NetNode::send_join`]).
    pub cap: Option<Capability>,
}

/// Message id: the originating node and a counter.
pub fn msg_id(node: NodeId, n: u64) -> MsgId {
    MsgId(hash(&[&node.0, &n.to_be_bytes()]))
}

/// Per-group state of a bidirectional shared tree rooted at `rp` (the
/// group admin's node). Upstream is this node's unicast route toward `rp`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Tree {
    /// Candidate roots in order of preference, at most [`MAX_ROOTS`]:
    /// those of whichever made the tree first, a local subscription or a
    /// join (unsigned: spec/net.md, Known gaps). The first one reachable
    /// is the root.
    pub roots: Vec<NodeId>,
    /// A local member is subscribed here.
    pub local: bool,
    /// Neighbors that joined through us, with their soft-state expiry.
    pub down: BTreeMap<Branch, Time>,
    /// When we last sent our own join upstream.
    pub joined_at: Option<Time>,
    /// The upstream neighbor we last joined through.
    pub up: Option<Branch>,
    /// The subscribe capability each branch's last join brought. Bounded:
    /// its keys are always `down`'s.
    pub caps: BTreeMap<Branch, BranchCap>,
}

/// The capability a branch's last join brought (spec/net.md, Subscribe).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BranchCap {
    pub cap: Capability,
    /// A member join: the branch is that member's own, so revoking its
    /// subscribe right removes the branch. A router join's branch stands
    /// for others too and stays until it lapses.
    pub member: bool,
}

impl Tree {
    /// Remove a branch (and its capability).
    fn remove_branch(&mut self, b: &Branch) -> Option<Time> {
        self.caps.remove(b);
        self.down.remove(b)
    }
}

#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NetNode {
    pub name: String,
    pub id: NodeId,
    pub up: bool,
    pub up_since: Time,
    pub subs: BTreeMap<GroupTag, Sub>,
    pub publish: BTreeMap<GroupTag, Capability>,
    pub seen: BTreeMap<MsgKey, Seen>,
    pub trees: BTreeMap<GroupTag, Tree>,
    pub refresh_scheduled: bool,
    /// Retained copies (the replay cache) and catch-up cursors (see
    /// [`crate::retain`]).
    pub retention: Retention,
    /// Capabilities this router verified, by reference (CachedRef).
    /// Bounded: expired or revoked ones are swept, at most
    /// [`MAX_VERIFIED`]; one a retained copy still names stays (see
    /// [`NetNode::pinned_refs`]).
    pub verified: BTreeMap<[u8; 8], Capability>,
    /// Publisher public keys cached alongside [`NetNode::verified`] so
    /// steady-state `cap_ref` messages can omit the 32-byte `auth.public`
    /// on the wire. Volatile: a miss returns `UnknownCapRef` and the sender
    /// resends full `cap` + `F_PUB`.
    #[cfg_attr(feature = "serde", serde(skip))]
    pub verified_pubs: BTreeMap<[u8; 8], [u8; PUB_LEN]>,
    /// This node's own public key, learned from `env.signer()` on first use
    /// (for repairing `pub_omitted` messages we originated after a restart).
    #[cfg_attr(feature = "serde", serde(skip))]
    own_pub: Option<[u8; PUB_LEN]>,
    /// Newest revocation known per (group, subject).
    /// Newest revocation per (group, subject, right).
    pub revoked: BTreeMap<(GroupTag, NodeId, u8), Revocation>,
    /// Network revocation records, by revoked node id: permanent, at most
    /// [`MAX_NET_REVOCATIONS`] (spec/net.md, Network revocation).
    pub net_revoked: BTreeMap<NodeId, NetRevocation>,
    /// Last time we answered a revocation sync on a branch (rate limit).
    /// Bounded: entries older than the rate-limit window are swept.
    pub sync_replied: BTreeMap<(GroupTag, Branch), Time>,
    /// Unicast next-hop neighbor per destination: the route table's
    /// selected next hops ([`NetNode::route_table`]). Volatile.
    pub routes: BTreeMap<NodeId, NodeId>,
    /// (neighbor, capability reference) pairs the neighbor has received in
    /// full and acknowledged (CachedRef), over any link. Bounded: only for
    /// capabilities this node still holds (verified or its own), at most
    /// [`MAX_CAP_SENT`].
    pub cap_sent: BTreeSet<(Branch, [u8; 8])>,
    /// When each neighbor was last heard (any frame, any link).
    pub last_heard: BTreeMap<Branch, Time>,
    /// The route table (spec/net.md, Routing), made from the
    /// configuration on first use. Volatile, never a row.
    #[cfg_attr(feature = "serde", serde(skip))]
    routing: Option<RouteTable>,
    /// This node's own announce. Volatile.
    #[cfg_attr(feature = "serde", serde(skip))]
    own: Option<Own>,
    /// What this node's announce offers: its public QUIC address, if it
    /// is a gateway, its services, and its compact gateway credential when
    /// it is a non-origination gateway ([`NetNode::set_announce`]).
    /// Configuration, not state.
    #[cfg_attr(feature = "serde", serde(skip))]
    offer: Offer,
    /// The paths known to reach each neighbor, with their cost and whether
    /// they are up. The driver's view, kept here so that every driver
    /// chooses paths alike ([`NetNode::path_to`]); volatile, never a row.
    pub paths: BTreeMap<NodeId, BTreeMap<Path, PathState>>,
    /// Changes to persisted state since the driver last drained them
    /// (off unless [`NetNode::record_changes`]).
    #[cfg_attr(feature = "serde", serde(skip))]
    changes: ChangeLog,
    /// While recording: what the step changed in `sync_replied` (volatile,
    /// never a row), with the value it replaced, for [`NetNode::revert`].
    #[cfg_attr(feature = "serde", serde(skip))]
    sync_undo: Vec<((GroupTag, Branch), Option<Time>)>,
    /// Ingress neighbor (`from`) that admitted each live `Kind::Data` `seen`
    /// entry, plus per-neighbor counts and step undo log so one admitted peer
    /// cannot exhaust global `MAX_SEEN` via synthetic `m.src` keys. Volatile.
    #[cfg_attr(feature = "serde", serde(skip))]
    seen_data_from: BTreeMap<MsgKey, NodeId>,
    #[cfg_attr(feature = "serde", serde(skip))]
    seen_from_counts: BTreeMap<NodeId, usize>,
    #[cfg_attr(feature = "serde", serde(skip))]
    seen_from_undo: Vec<(MsgKey, Option<NodeId>)>,
    /// Neighbor that created a non-local tree (for per-peer `sought_roots`
    /// accounting when the tree drops). Volatile.
    #[cfg_attr(feature = "serde", serde(skip))]
    tree_origin: BTreeMap<GroupTag, NodeId>,
    /// The candidate roots of each tree dropped while no route led to any
    /// of them, with expiry timestamp (`now + announce_s`) and originating
    /// neighbor (`None` for local subscriptions), asked for at each link-up
    /// until a route arrives, the tree is held again, or the entry expires.
    /// Capped per originator (`MAX_SOUGHT_PER_PEER`) and globally (`max_trees`).
    #[cfg_attr(feature = "serde", serde(skip))]
    sought_roots: BTreeMap<GroupTag, (Vec<NodeId>, Time, Option<NodeId>)>,
    /// The candidate roots lost with a restarted neighbor's offers, each
    /// asked for again at the sweep until a route to it arrives or its
    /// mark lapses (spec/net.md, Routing, Seqno requests, When). Volatile.
    #[cfg_attr(feature = "serde", serde(skip))]
    restart_lost: BTreeMap<NodeId, RootRetry>,
    /// When this node last answered a seqno request locally from its cached
    /// announce on `(origin, datagram_link)` (spec/net.md, Routing, Seqno
    /// requests, Answer). Volatile.
    #[cfg_attr(feature = "serde", serde(skip))]
    local_seqno_reply: BTreeMap<(NodeId, usize), Time>,
}

/// A candidate root lost because a neighbor restarted
/// ([`NetNode::neighbor_restarted`]).
#[derive(Clone, Debug)]
struct RootRetry {
    /// When the mark lapses: one announce period after it was made.
    lapses: Time,
    /// When the root is next asked for.
    next: Time,
    /// The gap that wait was drawn from.
    gap: Time,
}

/// The gap before a restart-lost root is first asked for again, and the
/// most it doubles to (spec/net.md, Routing, Seqno requests, When).
const ROOT_RETRY_FIRST: Time = 120 * SEC;
const ROOT_RETRY_MAX: Time = 1920 * SEC;

/// A wait drawn uniformly from 0.5 to 1.5 times `gap`.
fn jittered(env: &mut impl Env, gap: Time) -> Time {
    env.rng().random_range(gap / 2..gap * 3 / 2)
}

/// What this node's announce offers (configuration, not persisted state).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Offer {
    addr: Option<Host>,
    services: Vec<String>,
    gateway_cred: Option<[u8; COMPACT_CRED_LEN]>,
}

/// This node's own announce (spec/net.md, Routing, Timing).
#[derive(Clone, Debug)]
struct Own {
    /// Its sequence number: never lower than any it had before, across
    /// restarts too, since it starts from the message-id counter, which is
    /// persisted and passes it at each origination.
    seq: u64,
    /// The stored own announce, and its local expiry.
    msg: NetMessage,
    expires: Time,
    /// When the next periodic one is due ([`Timer::Announce`]).
    next: Time,
    /// When this node last answered a seqno request.
    answered: Option<Time>,
}

/// Neighbors grouped by the link of their path: (address, node id), in
/// address order.
type ByLink = BTreeMap<usize, Vec<(Addr, NodeId)>>;

/// One known path to a neighbor ([`NetNode::paths`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PathState {
    /// Its cost (estimated ms to carry one full 255 B frame): lower is
    /// preferred.
    pub cost: u32,
    /// Whether the driver has it up.
    pub up: bool,
}

fn put_row<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: Option<V>) {
    match v {
        Some(v) => {
            m.insert(k, v);
        }
        None => {
            m.remove(&k);
        }
    }
}

/// Lifetime (s) of hop-local control (joins, prunes and revocation sync
/// requests), whatever the data lifetime is
/// (spec/delivery.md §2).
pub const HOP_LOCAL_LIFETIME_S: u32 = 60;

/// Lifetime (s) of the messages this node originates, other than unicast
/// data and hop-local control.
fn lifetime(env: &impl Env) -> u32 {
    env.config().msg_ttl_s as u32
}

/// Lifetime (s) of originated unicast data.
fn unicast_lifetime(env: &impl Env) -> u32 {
    env.config().unicast_ttl_s.unwrap_or(env.config().msg_ttl_s) as u32
}

impl NetNode {
    pub fn new(name: String, id: NodeId) -> Self {
        Self {
            name,
            id,
            up: true,
            up_since: 0,
            subs: BTreeMap::new(),
            publish: BTreeMap::new(),
            seen: BTreeMap::new(),
            trees: BTreeMap::new(),
            refresh_scheduled: false,
            retention: Retention::default(),
            verified: BTreeMap::new(),
            verified_pubs: BTreeMap::new(),
            own_pub: None,
            revoked: BTreeMap::new(),
            net_revoked: BTreeMap::new(),
            sync_replied: BTreeMap::new(),
            routes: BTreeMap::new(),
            cap_sent: BTreeSet::new(),
            last_heard: BTreeMap::new(),
            routing: None,
            own: None,
            offer: Offer::default(),
            paths: BTreeMap::new(),
            changes: ChangeLog::default(),
            sync_undo: Vec::new(),
            seen_data_from: BTreeMap::new(),
            seen_from_counts: BTreeMap::new(),
            seen_from_undo: Vec::new(),
            tree_origin: BTreeMap::new(),
            sought_roots: BTreeMap::new(),
            restart_lost: BTreeMap::new(),
            local_seqno_reply: BTreeMap::new(),
        }
    }

    /// Start recording changes to persisted state (see [`crate::change`]).
    pub fn record_changes(&mut self) {
        self.changes.start();
    }

    /// Drain the changes recorded since the last call (empty unless
    /// [`NetNode::record_changes`]).
    ///
    /// Draining marks the step committed: [`NetNode::revert`] can no longer
    /// undo it.
    pub fn take_changes(&mut self) -> Vec<Change> {
        self.sync_undo.clear();
        self.seen_from_undo.clear();
        self.changes.take()
    }

    /// Whether changes are recorded and not yet drained (a step neither
    /// committed nor rolled back).
    pub fn has_changes(&self) -> bool {
        !self.changes.pending().is_empty() || !self.sync_undo.is_empty()
    }

    /// The rows changed since the last drain: what [`NetNode::revert`]
    /// needs the committed values of.
    pub fn touched(&self) -> BTreeSet<RowKey> {
        self.changes.pending().iter().map(Change::key).collect()
    }

    /// Roll back the step recorded since the last drain: `before` holds
    /// the committed value of every row it changed (exactly the rows of
    /// [`NetNode::touched`], one change each, as [`Rows::get`] gives them),
    /// which are put back without being logged, with the retention index.
    /// The volatile `sync_replied` goes back too. Everything else that is
    /// not a row (`last_heard`, `refresh_scheduled`) is the driver's to
    /// restore or derive. Costs what the step touched.
    ///
    /// The route table, this node's own announce and `routes` don't go
    /// back, while the driver's timers do: a step that changed them must
    /// never be rolled back, or the node could keep an announce due
    /// (`Own::next`) whose [`Timer::Announce`] is gone, and stop
    /// announcing. Today a refused or deferred message, the rollback that
    /// isn't a failure, is decided before an announce reaches the table;
    /// only a step that fails rolls back after touching it.
    ///
    /// An error (a value missing or extra, or one for a row twice) leaves
    /// the node as it was, and the driver must not use it again (a restart
    /// loads it from its rows).
    pub fn revert(&mut self, before: Vec<Change>) -> Result<()> {
        let touched = self.touched();
        let mut got = BTreeSet::new();
        for c in &before {
            let k = c.key();
            ensure!(got.insert(k), "two values for row {k:?}");
        }
        ensure!(
            got == touched,
            "committed values for {} rows, the step touched {}",
            got.len(),
            touched.len()
        );
        self.changes.take();
        let mut msgs = BTreeMap::new();
        let mut owed = BTreeMap::new();
        for c in before {
            match c {
                Change::Seen(k, v) => put_row(&mut self.seen, k, v),
                Change::Retained(k, v) => {
                    msgs.insert(k, v.map(|r| *r));
                }
                Change::Owed(o, v) => {
                    owed.insert(o, v);
                }
                Change::Tree(k, v) => put_row(&mut self.trees, k, v),
                Change::Sub(k, v) => put_row(&mut self.subs, k, v),
                Change::Publish(k, v) => put_row(&mut self.publish, k, v),
                Change::Revoked(k, v) => put_row(&mut self.revoked, k, v),
                Change::NetRevoked(k, v) => put_row(&mut self.net_revoked, k, v),
                Change::Verified(k, Some((c, pub_key))) => {
                    self.verified.insert(k, c);
                    put_row(&mut self.verified_pubs, k, pub_key);
                }
                Change::Verified(k, None) => {
                    self.verified.remove(&k);
                    self.verified_pubs.remove(&k);
                }
                Change::CapSent(k, true) => {
                    self.cap_sent.insert(k);
                }
                Change::CapSent(k, false) => {
                    self.cap_sent.remove(&k);
                }
            }
        }
        self.retention.revert(msgs, owed);
        for (k, v) in std::mem::take(&mut self.sync_undo).into_iter().rev() {
            put_row(&mut self.sync_replied, k, v);
        }
        for (k, v) in std::mem::take(&mut self.seen_from_undo).into_iter().rev() {
            self.set_seen_from_raw(k, v);
        }
        debug_assert!(
            self.retention.check().is_ok(),
            "retention after a rollback: {:?}",
            self.retention.check()
        );
        Ok(())
    }

    /// Roll back the step recorded since the last drain from the
    /// pre-images the core took in memory (see [`crate::change`]): what
    /// [`NetNode::revert`] does with values read from the driver's rows,
    /// without reading them. An error (a row changed with no pre-image
    /// taken) leaves the node as it was.
    pub fn roll_back(&mut self) -> Result<()> {
        let before = self.pre_images()?;
        self.revert(before)
    }

    /// The pre-images of the rows the open step changed, one per row of
    /// [`NetNode::touched`] (for tests comparing them with the rows).
    pub fn pre_images(&self) -> Result<Vec<Change>> {
        self.changes
            .pre_images()
            .map_err(|rows| anyhow::anyhow!("rows changed with no pre-image: {rows:?}"))
    }

    /// Row `k` as it stands in memory, as a change.
    fn row_now(&self, k: &RowKey) -> Change {
        match *k {
            RowKey::Seen(k) => Change::Seen(k, self.seen.get(&k).copied()),
            RowKey::Retained(k) => {
                Change::Retained(k, self.retention.msgs().get(&k).cloned().map(Box::new))
            }
            RowKey::Owed(o) => Change::Owed(o, self.retention.owed().get(&o).copied()),
            RowKey::Tree(t) => Change::Tree(t, self.trees.get(&t).cloned()),
            RowKey::Sub(t) => Change::Sub(t, self.subs.get(&t).cloned()),
            RowKey::Publish(t) => Change::Publish(t, self.publish.get(&t).cloned()),
            RowKey::Revoked(k) => Change::Revoked(k, self.revoked.get(&k).cloned()),
            RowKey::NetRevoked(k) => Change::NetRevoked(k, self.net_revoked.get(&k).cloned()),
            RowKey::Verified(r) => Change::Verified(
                r,
                self.verified
                    .get(&r)
                    .map(|c| (c.clone(), self.verified_pubs.get(&r).copied())),
            ),
            RowKey::CapSent(k) => Change::CapSent(k, self.cap_sent.contains(&k)),
        }
    }

    /// Take row `k`'s pre-image from memory before the step first changes
    /// it (a no-op unless recording, or if the step already took it).
    fn pre(&mut self, k: RowKey) {
        if self.changes.recording() {
            let old = self.row_now(&k);
            self.changes.before(k, || old);
        }
    }

    /// [`NetNode::pre`] for every tree (before a pass that may change any
    /// of them).
    fn pre_trees(&mut self) {
        if self.changes.recording() {
            let tags: Vec<GroupTag> = self.trees.keys().copied().collect();
            for t in tags {
                self.pre(RowKey::Tree(t));
            }
        }
    }

    /// Note a change to `sync_replied` (volatile) for [`NetNode::revert`].
    fn sync_replied_set(&mut self, k: (GroupTag, Branch), v: Option<Time>) {
        let old = match v {
            Some(v) => self.sync_replied.insert(k, v),
            None => self.sync_replied.remove(&k),
        };
        if self.changes.recording() && old != v {
            self.sync_undo.push((k, old));
        }
    }

    /// This node's persisted state, as the rows the change log writes.
    pub fn rows(&self) -> Rows {
        Rows {
            seen: self.seen.clone(),
            retained: self.retention.msgs().clone(),
            owed: self.retention.owed().clone(),
            trees: self.trees.clone(),
            subs: self.subs.clone(),
            publish: self.publish.clone(),
            revoked: self.revoked.clone(),
            net_revoked: self.net_revoked.clone(),
            verified: self.verified.clone(),
            verified_pubs: self.verified_pubs.clone(),
            cap_sent: self.cap_sent.clone(),
        }
    }

    fn put_seen(&mut self, key: MsgKey, s: Seen) {
        self.pre(RowKey::Seen(key));
        self.seen.insert(key, s);
        self.changes.push(|| Change::Seen(key, Some(s)));
    }

    /// Forget the dedup entry of a revocation record this node no longer
    /// holds, so a resend of it is judged afresh.
    fn forget_record_seen(&mut self, crypto: &dyn Crypto, r: &Revocation) {
        let key = record_key(crypto, r);
        if self.seen.contains_key(&key) {
            self.pre(RowKey::Seen(key));
            self.seen.remove(&key);
            self.changes.push(|| Change::Seen(key, None));
        }
    }

    /// Whether this node holds exactly `r` for `tag`, under either right.
    fn holds_revocation(&self, tag: GroupTag, r: &Revocation) -> bool {
        [Right::Subscribe, Right::Publish]
            .into_iter()
            .any(|right| self.revoked.get(&(tag, r.subject, right as u8)) == Some(r))
    }

    fn set_seen_from_raw(&mut self, key: MsgKey, peer: Option<NodeId>) -> Option<NodeId> {
        let old = match peer {
            Some(p) => self.seen_data_from.insert(key, p),
            None => self.seen_data_from.remove(&key),
        };
        if old != peer {
            if let Some(prev) = old
                && let Some(c) = self.seen_from_counts.get_mut(&prev)
            {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    self.seen_from_counts.remove(&prev);
                }
            }
            if let Some(p) = peer {
                *self.seen_from_counts.entry(p).or_default() += 1;
            }
        }
        old
    }

    fn record_seen_from(&mut self, key: MsgKey, peer: NodeId) {
        let old = self.set_seen_from_raw(key, Some(peer));
        if self.changes.recording() && old != Some(peer) {
            self.seen_from_undo.push((key, old));
        }
    }

    fn clear_seen_from(&mut self, key: MsgKey) {
        let old = self.set_seen_from_raw(key, None);
        if self.changes.recording() && old.is_some() {
            self.seen_from_undo.push((key, old));
        }
    }

    /// Count dedup records currently held for `src`.
    fn seen_count_for(&self, src: NodeId) -> usize {
        self.seen
            .range(
                MsgKey {
                    src,
                    id: MsgId([0; 8]),
                }..=MsgKey {
                    src,
                    id: MsgId([0xff; 8]),
                },
            )
            .count()
    }

    /// Log `tag`'s tree row as it now stands.
    fn log_tree(&mut self, tag: GroupTag) {
        let t = self.trees.get(&tag);
        self.changes.push(|| Change::Tree(tag, t.cloned()));
    }

    /// Cache `c` by reference (and `pub_key` when learned from a
    /// non-router-join message). At [`MAX_VERIFIED`] the cached capability
    /// with the lowest reference goes to make room, never one a retained
    /// copy still names; if every one is, `c` isn't cached (its messages
    /// then keep arriving in full after a rejected reference).
    fn put_verified(&mut self, c: &Capability, pub_key: Option<[u8; PUB_LEN]>) {
        let r = c.reference();
        let merged_pub = pub_key.or_else(|| self.verified_pubs.get(&r).copied());
        if self.verified.get(&r) == Some(c) && self.verified_pubs.get(&r).copied() == merged_pub {
            return;
        }
        if !self.verified.contains_key(&r) && self.verified.len() >= MAX_VERIFIED {
            let pinned = self.pinned_refs();
            let Some(old) = self.verified.keys().copied().find(|k| !pinned.contains(k)) else {
                return;
            };
            self.drop_verified(old);
        }
        self.pre(RowKey::Verified(r));
        self.verified.insert(r, c.clone());
        if let Some(p) = merged_pub {
            self.verified_pubs.insert(r, p);
        }
        self.changes
            .push(|| Change::Verified(r, Some((c.clone(), merged_pub))));
    }

    /// Extract `m`'s verified publisher public key for caching under `c`
    /// when `!m.router_join && c.node == m.src`.
    fn verified_pub_for(c: &Capability, m: &NetMessage) -> Option<[u8; PUB_LEN]> {
        if !m.router_join
            && c.node == m.src
            && let Some(a) = &m.auth
            && a.public != [0; PUB_LEN]
        {
            Some(a.public)
        } else {
            None
        }
    }

    /// Forget cached capability `r`, and which neighbors were sent it
    /// (unless it is one of this node's own).
    fn drop_verified(&mut self, r: [u8; 8]) {
        self.pre(RowKey::Verified(r));
        if self.verified.remove(&r).is_none() {
            return;
        }
        self.verified_pubs.remove(&r);
        self.changes.push(|| Change::Verified(r, None));
        if self.own_caps().any(|c| c.reference() == r) {
            return;
        }
        let gone: Vec<_> = self
            .cap_sent
            .iter()
            .filter(|(_, x)| *x == r)
            .copied()
            .collect();
        for k in gone {
            self.pre(RowKey::CapSent(k));
            self.cap_sent.remove(&k);
            self.changes.push(|| Change::CapSent(k, false));
        }
    }

    /// Capability references some retained copy still names: forwarding it
    /// ([`NetNode::encode_for`]) or repairing a rejected reference
    /// ([`NetNode::ref_rejected`]) needs the capability, so it stays cached
    /// until the copy goes.
    fn pinned_refs(&self) -> BTreeSet<[u8; 8]> {
        let mut out = BTreeSet::new();
        for r in self.retention.msgs().values() {
            out.extend(r.fwd.as_ref().and_then(|m| m.cap_ref));
        }
        out
    }

    /// At [`MAX_CAP_SENT`] the entry for the neighbor heard least recently
    /// goes to make room: at worst it is sent that capability in full again.
    fn put_cap_sent(&mut self, k: (Branch, [u8; 8])) {
        if self.cap_sent.contains(&k) {
            return;
        }
        if self.cap_sent.len() >= MAX_CAP_SENT {
            let old = *self
                .cap_sent
                .iter()
                .min_by_key(|e| (self.last_heard.get(&e.0).copied().unwrap_or(0), **e))
                .expect("full, so not empty");
            self.pre(RowKey::CapSent(old));
            self.cap_sent.remove(&old);
            self.changes.push(|| Change::CapSent(old, false));
        }
        self.pre(RowKey::CapSent(k));
        self.cap_sent.insert(k);
        self.changes.push(|| Change::CapSent(k, true));
    }

    /// Neighbor `peer` may have lost the capabilities it held: send them
    /// in full again.
    pub fn forget_caps(&mut self, peer: NodeId) {
        let gone: Vec<_> = self
            .cap_sent
            .iter()
            .filter(|(p, _)| *p == peer)
            .copied()
            .collect();
        for k in gone {
            self.pre(RowKey::CapSent(k));
            self.cap_sent.remove(&k);
            self.changes.push(|| Change::CapSent(k, false));
        }
    }

    /// Give this node the capability to publish to its group.
    pub fn grant_publish(&mut self, cap: Capability) {
        let tag = cap.tag();
        self.pre(RowKey::Publish(tag));
        self.changes
            .push(|| Change::Publish(tag, Some(cap.clone())));
        self.publish.insert(tag, cap);
    }

    /// Record `m` (sent or accepted by this node, its age current at
    /// `now`) for dedup. Not for a network revocation, whose key needs the
    /// network ([`msg_key`]).
    pub fn mark_seen(&mut self, crypto: &dyn Crypto, m: &NetMessage, now: Time) {
        self.put_seen(msg_key(crypto, None, m), seen_of(m, now));
    }

    /// Dedup must outlive every retained copy of a message: make sure
    /// `key`'s entry lasts at least until `m` (its age current at `now`)
    /// expires.
    fn cover_seen(&mut self, key: MsgKey, m: &NetMessage, now: Time) {
        let s = seen_of(m, now);
        match self.seen.get(&key) {
            None => self.put_seen(key, s),
            Some(e) if e.digest == s.digest && e.expires < s.expires => self.put_seen(key, s),
            Some(_) => {}
        }
    }

    pub fn new_id(&self, env: &mut impl Env) -> MsgId {
        msg_id(self.id, env.next_msg())
    }

    /// The paths to `peer` in the order transmissions try them: live ones
    /// first, then by (cost, link, address). A path that is down still
    /// counts when nothing better is up: what is sent to the neighbor
    /// queues for when a path returns. A driver sends each queued
    /// transmission over the first of these that it has up and whose link
    /// takes the message's size, chosen when the transmission goes out.
    pub fn paths_in_order(&self, peer: NodeId) -> Vec<Path> {
        let mut v: Vec<(bool, u32, Path)> = self
            .paths
            .get(&peer)
            .into_iter()
            .flatten()
            .map(|(p, s)| (!s.up, s.cost, *p))
            .collect();
        v.sort_unstable();
        v.into_iter().map(|(_, _, p)| p).collect()
    }

    /// The path transmissions to `peer` use: the cheapest live one, by
    /// (cost, link, address), else the cheapest known one; `None` if no
    /// path to it is known. A message its link never takes goes over the
    /// next one ([`TxRefusal::TooLarge`]).
    pub fn path_to(&self, peer: NodeId) -> Option<Path> {
        self.paths_in_order(peer).first().copied()
    }

    /// The cost of the cheapest live path to `peer` (`None`: none is up):
    /// what reaching it costs, for the driver's route metrics.
    pub fn path_cost(&self, peer: NodeId) -> Option<u32> {
        self.paths
            .get(&peer)?
            .values()
            .filter(|s| s.up)
            .map(|s| s.cost)
            .min()
    }

    /// Whether some path to `peer` is up.
    pub fn reachable(&self, peer: NodeId) -> bool {
        self.paths
            .get(&peer)
            .is_some_and(|ps| ps.values().any(|s| s.up))
    }

    /// The driver has `path` to `peer` up, at `cost`. If that changes the
    /// path transmissions to `peer` take, the neighbor's catch-up is
    /// resent ([`NetNode::room`]); what the driver has
    /// queued for the neighbor goes over the new path by itself (see
    /// [`NetNode::paths_in_order`]). Reachability effects (rejoins,
    /// routes) are the driver's, as for a link coming up.
    pub fn path_up(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        path: Path,
        cost: u32,
    ) -> Result<()> {
        let before = self.path_to(peer);
        self.paths
            .entry(peer)
            .or_default()
            .insert(path, PathState { cost, up: true });
        self.path_moved(env, peer, before)
    }

    /// `path` reaches `peer` at `cost`, up or not: known (down) if it was
    /// not, its cost updated if it was. A driver registers the paths it
    /// has before any is up, so that transmissions queue for the neighbor
    /// while it is away.
    pub fn path_known(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        path: Path,
        cost: u32,
    ) -> Result<()> {
        let before = self.path_to(peer);
        self.paths
            .entry(peer)
            .or_default()
            .entry(path)
            .and_modify(|s| s.cost = cost)
            .or_insert(PathState { cost, up: false });
        self.path_moved(env, peer, before)
    }

    /// The driver has `path` to `peer` down. It stays known: with none
    /// up, transmissions still queue for the neighbor.
    pub fn path_down(&mut self, env: &mut impl Env, peer: NodeId, path: Path) -> Result<()> {
        let before = self.path_to(peer);
        if let Some(s) = self.paths.get_mut(&peer).and_then(|ps| ps.get_mut(&path)) {
            s.up = false;
        }
        self.path_moved(env, peer, before)
    }

    /// `path` no longer reaches `peer` at all (an address bound to another
    /// neighbor, a link removed).
    pub fn path_forget(&mut self, env: &mut impl Env, peer: NodeId, path: Path) -> Result<()> {
        let before = self.path_to(peer);
        if let Some(ps) = self.paths.get_mut(&peer) {
            ps.remove(&path);
            if ps.is_empty() {
                self.paths.remove(&peer);
            }
        }
        self.path_moved(env, peer, before)
    }

    /// After a path change: if the path transmissions to `peer` take
    /// moved from `before` to another, count it and resend what the
    /// neighbor is owed. What the driver has queued for the neighbor is
    /// not touched: it is the neighbor's, whatever link carries it.
    fn path_moved(&mut self, env: &mut impl Env, peer: NodeId, before: Option<Path>) -> Result<()> {
        let after = self.path_to(peer);
        if before.is_none() || after.is_none() || before == after {
            return Ok(());
        }
        env.metrics().path_switches += 1;
        if self.reachable(peer) {
            self.room(env, peer)?;
        }
        Ok(())
    }

    /// Transmit `bytes` on `link` to the neighbors `rx` (address, node id)
    /// through the driver; returns those whose queue refused it
    /// ([`Env::transmit`]). A neighbor that refused this message for good
    /// never gets it again: the driver's scheduler remembers the refusal
    /// and takes the message without sending it.
    fn transmit_on(
        &mut self,
        env: &mut impl Env,
        link: usize,
        rx: Vec<(Addr, NodeId)>,
        bytes: Vec<u8>,
        class: Class,
    ) -> Vec<(NodeId, TxRefusal)> {
        if rx.is_empty() {
            return Vec::new();
        }
        let addrs: Vec<Addr> = rx.iter().map(|(a, _)| *a).collect();
        let compact = self.compact_meta(&bytes);
        let refused = env.transmit_compact(link, addrs, bytes, class, compact);
        let peer_at = |a: Addr| rx.iter().find(|(x, _)| *x == a).map(|(_, p)| *p);
        refused
            .iter()
            .filter_map(|(a, w)| Some((peer_at(*a)?, *w)))
            .collect()
    }

    /// Logical `(src, tag)` for a `CompactRef` wire encoding whose capability
    /// this node holds (`None` for non-compact encodings or unknown refs).
    fn compact_meta(&self, bytes: &[u8]) -> Option<(NodeId, GroupTag)> {
        let r = NetMessage::compact_cap_ref(bytes)?;
        let cap = self.held_cap(r)?;
        Some((cap.node, cap.tag()))
    }

    /// Hydrate `m.src` and `m.dest` for a `CompactRef` message decoded from
    /// `bytes` using this node's held/verified capability cache.
    pub fn hydrate_compact(&self, bytes: &[u8], m: &mut NetMessage) {
        if NetMessage::pub_omitted(bytes)
            && let Some(r) = m.cap_ref
            && let Some(cap) = self.held_cap(r)
        {
            m.src = cap.node;
            m.dest = Dest::Group(cap.tag());
        }
    }

    fn decode_own(&self, crypto: &dyn Crypto, bytes: &[u8]) -> Result<NetMessage> {
        let mut m = NetMessage::decode(bytes, crypto)?;
        self.hydrate_compact(bytes, &mut m);
        Ok(m)
    }

    /// The capability reference `r` names: cached, or one of this node's
    /// own.
    fn held_cap(&self, r: [u8; 8]) -> Option<Capability> {
        self.verified
            .get(&r)
            .or_else(|| self.own_caps().find(|c| c.reference() == r))
            .cloned()
    }

    /// This node's own capabilities: to publish, and its subscriptions'.
    fn own_caps(&self) -> impl Iterator<Item = &Capability> {
        self.publish
            .values()
            .chain(self.subs.values().filter_map(|s| s.cap.as_ref()))
    }

    /// Send `bytes` to neighbor `peer` over its paths in order, starting at
    /// the `from`th: the first that takes it, or that refuses it for
    /// anything but size. `None`: taken.
    /// With no path at all, [`TxRefusal::Down`].
    fn send_from(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        bytes: Vec<u8>,
        class: Class,
        from: usize,
    ) -> Option<TxRefusal> {
        let paths = self.paths_in_order(peer);
        if paths.len() <= from {
            return Some(if paths.is_empty() {
                TxRefusal::Down
            } else {
                TxRefusal::TooLarge
            });
        }
        let mut last = None;
        for (link, addr) in paths.into_iter().skip(from) {
            match self
                .transmit_on(env, link, vec![(addr, peer)], bytes.clone(), class)
                .first()
            {
                None => return None,
                Some((_, TxRefusal::TooLarge)) => last = Some(TxRefusal::TooLarge),
                Some((_, w)) => return Some(*w),
            }
        }
        last
    }

    /// Send `bytes` to neighbor `peer` over its path (see
    /// [`NetNode::send_from`]).
    fn send_one(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        bytes: Vec<u8>,
        class: Class,
    ) -> Option<TxRefusal> {
        self.send_from(env, peer, bytes, class, 0)
    }

    /// What sending `bytes` to `peer` would meet now, changing nothing
    /// (see [`NetNode::send_from`]).
    fn would_refuse_peer(
        &self,
        env: &impl Env,
        peer: NodeId,
        bytes: &[u8],
        from: usize,
    ) -> Option<TxRefusal> {
        let paths = self.paths_in_order(peer);
        if paths.len() <= from {
            return Some(if paths.is_empty() {
                TxRefusal::Down
            } else {
                TxRefusal::TooLarge
            });
        }
        let compact = self.compact_meta(bytes);
        let mut last = None;
        for (link, addr) in paths.into_iter().skip(from) {
            match env
                .would_refuse_compact(link, &[addr], bytes, compact)
                .first()
            {
                None => return None,
                Some((_, TxRefusal::TooLarge)) => last = Some(TxRefusal::TooLarge),
                Some((_, w)) => return Some(*w),
            }
        }
        last
    }

    /// The neighbors in `peers` grouped by the link of their path, each
    /// link's in address order (one transmission per link reaches them
    /// all), and those with no path.
    fn by_link(&self, peers: impl IntoIterator<Item = NodeId>) -> (ByLink, Vec<NodeId>) {
        let mut out: ByLink = BTreeMap::new();
        let mut none = Vec::new();
        for p in peers {
            match self.path_to(p) {
                Some((link, addr)) => out.entry(link).or_default().push((addr, p)),
                None => none.push(p),
            }
        }
        for v in out.values_mut() {
            v.sort_unstable();
        }
        (out, none)
    }

    /// Subscribe a local member to `tag`, whose tree is rooted at the
    /// first reachable of `roots`. See `World::subscribe` in `mesh`.
    pub fn subscribe(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Option<Capability>,
    ) -> Result<()> {
        anyhow::ensure!(
            (1..=MAX_ROOTS).contains(&roots.len()),
            "a group takes 1 to {MAX_ROOTS} candidate roots, not {}",
            roots.len()
        );
        let sub = Sub {
            roots: roots.clone(),
            cap,
        };
        self.pre(RowKey::Sub(tag));
        self.changes.push(|| Change::Sub(tag, Some(sub.clone())));
        self.subs.insert(tag, sub);
        self.tree_origin.remove(&tag);
        self.pre(RowKey::Tree(tag));
        let (old_up, roots_changed) = match self.trees.get_mut(&tag) {
            Some(t) => {
                let changed = t.roots != roots;
                t.roots = roots;
                t.local = true;
                (t.up, changed)
            }
            None => {
                self.trees.insert(
                    tag,
                    Tree {
                        roots,
                        local: true,
                        down: BTreeMap::new(),
                        joined_at: None,
                        up: None,
                        caps: BTreeMap::new(),
                    },
                );
                (None, false)
            }
        };
        self.log_tree(tag);
        if roots_changed {
            let new_up = self.upstream(tag);
            if new_up != old_up {
                self.trees.get_mut(&tag).expect("tree").up = new_up;
                self.log_tree(tag);
                if let Some(old) = old_up
                    && self.reachable(old)
                {
                    self.send_prune(env, tag, old)?;
                }
            }
        }
        self.send_join(env, tag, Class::Control)?;
        self.ensure_refresh(env);
        Ok(())
    }

    /// Drop the local subscription to `tag`. A node left with no branch
    /// leaves the tree ([`NetNode::drop_tree`]); one that still relays for
    /// others stays on it, and its next join is a router join. A no-op if
    /// there is no subscription.
    pub fn unsubscribe(&mut self, env: &mut impl Env, tag: GroupTag) -> Result<()> {
        if !self.subs.contains_key(&tag) {
            return Ok(());
        }
        self.pre(RowKey::Sub(tag));
        self.subs.remove(&tag);
        self.changes.push(|| Change::Sub(tag, None));
        if self.trees.contains_key(&tag) {
            self.pre(RowKey::Tree(tag));
            self.trees.get_mut(&tag).expect("tree").local = false;
            self.log_tree(tag);
            self.drop_tree_if_empty(env, tag)?;
        }
        Ok(())
    }

    /// Give every local subscription without a tree its tree again, from
    /// the roots it was asked with (after a state reset, which keeps
    /// subscriptions but not trees). Each joins when a route to its root
    /// is up ([`NetNode::routes_changed`]) and is refreshed as usual. A
    /// no-op when every subscription has its tree.
    pub fn restore_subscriptions(&mut self, env: &mut impl Env) -> Result<()> {
        // A tree a neighbor's join created meanwhile is ours too: replace any
        // untrusted neighbor-supplied roots with our authoritative subscription
        // roots and reconcile upstream (M9).
        let relayed: Vec<GroupTag> = self
            .subs
            .keys()
            .filter(|t| self.trees.get(t).is_some_and(|t| !t.local))
            .copied()
            .collect();
        for tag in &relayed {
            let roots = self.subs[tag].roots.clone();
            self.tree_origin.remove(tag);
            self.pre(RowKey::Tree(*tag));
            let old_up = {
                let t = self.trees.get_mut(tag).expect("tree");
                t.local = true;
                t.roots = roots;
                t.up
            };
            let new_up = self.upstream(*tag);
            if old_up != new_up {
                self.trees.get_mut(tag).expect("tree").up = new_up;
                if let Some(prev) = old_up
                    && self.up
                    && self.reachable(prev)
                {
                    self.send_prune(env, *tag, prev)?;
                }
            }
            self.log_tree(*tag);
        }
        let lost: Vec<(GroupTag, Vec<NodeId>)> = self
            .subs
            .iter()
            .filter(|(t, _)| !self.trees.contains_key(t))
            .map(|(t, s)| (*t, s.roots.clone()))
            .collect();
        if lost.is_empty() {
            if !relayed.is_empty() {
                self.ensure_refresh(env);
            }
            return Ok(());
        }
        for (tag, roots) in lost {
            self.pre(RowKey::Tree(tag));
            self.trees.insert(
                tag,
                Tree {
                    roots,
                    local: true,
                    down: BTreeMap::new(),
                    joined_at: None,
                    up: None,
                    caps: BTreeMap::new(),
                },
            );
            self.log_tree(tag);
            self.send_join(env, tag, Class::Control)?;
        }
        self.ensure_refresh(env);
        Ok(())
    }

    fn ensure_refresh(&mut self, env: &mut impl Env) {
        if !self.refresh_scheduled {
            self.refresh_scheduled = true;
            let j = env.rng().random_range(0.9..1.1);
            let t = env.now() + us(env.config().sub_refresh_s * 1000.0 * j);
            env.schedule(t, Timer::SubRefresh);
        }
    }

    /// [`Timer::SubRefresh`] fired.
    pub fn sub_refresh(&mut self, env: &mut impl Env) -> Result<()> {
        self.refresh_scheduled = false;
        let now = env.now();
        let mut closed = Vec::new();
        self.pre_trees();
        for (tag, t) in &mut self.trees {
            t.down.retain(|b, exp| {
                let keep = *exp >= now;
                if !keep {
                    closed.push((*tag, *b));
                }
                keep
            });
            t.caps.retain(|b, _| t.down.contains_key(b));
        }
        for &(tag, peer) in &closed {
            // A neighbor that is also our upstream still gets our data.
            if self.upstream(tag) != Some(peer) {
                env.branch_closed(peer, tag);
            }
        }
        let touched: BTreeSet<GroupTag> = closed.iter().map(|(t, _)| *t).collect();
        for &tag in &touched {
            self.log_tree(tag);
        }
        let empty: Vec<GroupTag> = self
            .trees
            .iter()
            .filter(|(_, t)| !t.local && t.down.is_empty())
            .map(|(tag, _)| *tag)
            .collect();
        for tag in empty {
            self.drop_tree(env, tag)?;
        }
        let tags: Vec<GroupTag> = self.trees.keys().copied().collect();
        if tags.is_empty() {
            return Ok(());
        }
        if self.up {
            for tag in tags {
                self.send_join(env, tag, Class::Control)?;
            }
        }
        self.ensure_refresh(env);
        Ok(())
    }

    /// [`Timer::Rejoin`] fired.
    pub fn rejoin(&mut self, env: &mut impl Env, tag: GroupTag) -> Result<()> {
        let live = self
            .trees
            .get(&tag)
            .is_some_and(|t| t.local || !t.down.is_empty());
        // A node that is down rejoins when it comes back (route
        // repair) or at its next refresh; don't keep the event alive.
        if live && self.up {
            self.send_join(env, tag, Class::Recovery)?;
        }
        Ok(())
    }

    /// Our upstream (iface, neighbor) on `tag`'s tree, if we are not the root.
    /// The first candidate root this node can reach (itself included).
    /// If a partition can reach none of them, it falls back to its lowest
    /// node id, which every node in the partition agrees on (they share
    /// routes), so the group keeps working inside the partition and moves
    /// back to the preferred root when it heals.
    pub fn current_root(&self, tag: GroupTag) -> Option<NodeId> {
        let t = self.trees.get(&tag)?;
        t.roots
            .iter()
            .copied()
            .find(|r| *r == self.id || self.route(*r).is_some())
            .or_else(|| {
                self.routes
                    .keys()
                    .copied()
                    .chain(std::iter::once(self.id))
                    .min()
            })
    }

    pub fn upstream(&self, tag: GroupTag) -> Option<NodeId> {
        let root = self.current_root(tag)?;
        if root == self.id {
            return None;
        }
        self.route(root)
    }

    /// Whether `peer` is currently a relay upstream of any group tree this
    /// node carries: our upstream toward a candidate root other than `peer`
    /// itself (spec/net.md, LinkHello, Reset 2). Direct candidate roots and
    /// partition fallback upstreams return false.
    pub fn is_relay_upstream(&self, peer: NodeId) -> bool {
        self.trees.iter().any(|(&tag, t)| {
            t.up == Some(peer)
                && self
                    .current_root(tag)
                    .is_some_and(|r| r != peer && t.roots.contains(&r))
        })
    }

    /// Next-hop neighbor toward `dest`, if this node has a route to it.
    /// There is no default route (spec/net.md, Forwarding).
    pub fn route(&self, dest: NodeId) -> Option<NodeId> {
        self.routes.get(&dest).copied()
    }

    /// Join `tag`'s tree through the upstream (spec/net.md, Subscribe). A
    /// leaf member sends a member join with its own capability; a node
    /// that relays for others sends a router join with the capability of
    /// one member below (its own, else one a live branch brought). Only a
    /// capability that isn't revoked here goes: with none, it doesn't
    /// join, and its branch upstream lapses at soft-state expiry.
    pub fn send_join(&mut self, env: &mut impl Env, tag: GroupTag, class: Class) -> Result<()> {
        let Some(up) = self.upstream(tag) else {
            return Ok(());
        };
        let now = env.now();
        let t = &self.trees[&tag];
        let leaf = t.local && !t.down.values().any(|e| *e >= now);
        let own = t
            .local
            .then(|| self.subs.get(&tag).and_then(|s| s.cap.as_ref()))
            .flatten();
        let below = t
            .caps
            .iter()
            .filter(|(b, _)| !leaf && t.down.get(b).is_some_and(|e| *e >= now))
            .map(|(_, c)| &c.cap);
        let Some(cap) = own
            .into_iter()
            .chain(below)
            .find(|c| !self.is_revoked(tag, c, Right::Subscribe))
            .cloned()
        else {
            return Ok(());
        };
        let payload = Subscribe {
            roots: t.roots.clone(),
            digest: self.revocation_digest(tag),
        }
        .encode()?;
        let id = self.new_id(env);
        let mut m = NetMessage {
            id,
            kind: Kind::Subscribe,
            src: self.id,
            dest: Dest::Group(tag),
            hop_limit: 2,
            hops: 0,
            router_join: !leaf,
            age_ms: 0,
            lifetime_s: HOP_LOCAL_LIFETIME_S,
            priority: 1,
            cap: Some(cap),
            cap_ref: None,
            payload,
            auth: None,
        };
        authenticate(env, &mut m);
        self.own_pub = Some(env.signer().public());
        let bytes = self.encode_for(env, &[up], &m)?;
        let refused = self.send_one(env, up, bytes, class);
        if refused.is_none() {
            self.pre(RowKey::Tree(tag));
            let t = self.trees.get_mut(&tag).expect("tree");
            t.joined_at = Some(env.now());
            t.up = Some(up);
            self.log_tree(tag);
        } else if refused == Some(TxRefusal::Full) {
            // Over the link's control cap: room comes only when a queued
            // join or prune leaves, and the driver rejoins the group then.
            // A timer would only be refused again.
        } else {
            let delay = us(env.rng().random_range(30_000.0..90_000.0));
            let at = env.now() + delay;
            env.schedule(at, Timer::Rejoin(tag));
        }
        Ok(())
    }

    fn send_prune(&mut self, env: &mut impl Env, tag: GroupTag, peer: NodeId) -> Result<()> {
        let id = self.new_id(env);
        let mut m = NetMessage {
            id,
            kind: Kind::Prune,
            src: self.id,
            dest: Dest::Group(tag),
            hop_limit: 2,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: HOP_LOCAL_LIFETIME_S,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Vec::new(),
            auth: None,
        };
        authenticate(env, &mut m);
        env.metrics().prunes += 1;
        self.send_one(env, peer, m.encode()?, Class::Recovery);
        Ok(())
    }

    /// The driver's queue toward `peer` has room for data again after
    /// refusing some ([`TxRefusal::Full`]), or its path moved: resend what
    /// the neighbor is owed. That is the branch's catch-up from the
    /// replay window (what it missed, explicit branch failures and a
    /// refused upward replay included). What is still queued or in flight there is skipped. A join refused
    /// over a control cap is the driver's to retry ([`NetNode::rejoin`])
    /// when that room is freed.
    pub fn room(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        self.catch_up(env, peer)
    }

    /// Rejoin every tree whose upstream is `peer`.
    pub fn rejoin_over(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let now = env.now();
        let tags: Vec<GroupTag> = self
            .trees
            .keys()
            .copied()
            .filter(|t| self.upstream(*t) == Some(peer) && self.trees[t].joined_at != Some(now))
            .collect();
        for tag in tags {
            self.send_join(env, tag, Class::Recovery)?;
        }
        Ok(())
    }

    /// Neighbor `peer` is unreachable (no path up): its tree branches are
    /// gone at this end (the downstream side rejoins through its new
    /// upstream).
    pub fn drop_branches(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let mut empty = Vec::new();
        let mut dropped = Vec::new();
        let affected: Vec<GroupTag> = self
            .trees
            .iter()
            .filter(|(_, t)| t.down.contains_key(&peer))
            .map(|(tag, _)| *tag)
            .collect();
        for tag in affected {
            self.pre(RowKey::Tree(tag));
        }
        for (tag, t) in &mut self.trees {
            if t.remove_branch(&peer).is_some() {
                dropped.push(*tag);
                if !t.local && t.down.is_empty() {
                    empty.push(*tag);
                }
            }
        }
        // No `branch_closed` here: a link going down is not an
        // authoritative tree event (a prune, soft-state expiry or a
        // subscribe revocation is). Data this node accepted for the branch
        // stays owed and goes out when the link returns; failing it here
        // would drop custody on every flap.
        for &tag in &dropped {
            self.log_tree(tag);
        }
        for tag in empty {
            // Nothing left below us: leave the tree upstream too.
            self.drop_tree(env, tag)?;
        }
        Ok(())
    }

    /// After routes change, every tree node rejoins through its new
    /// upstream, prunes the old one, and replays its cache for the group up
    /// to the new upstream, as a new branch is replayed downward.
    pub fn routes_changed(&mut self, env: &mut impl Env) -> Result<()> {
        let tags: Vec<GroupTag> = self.trees.keys().copied().collect();
        for tag in tags {
            let new_up = self.upstream(tag);
            let old_up = self.trees[&tag].up;
            let changed = new_up != old_up;
            if changed {
                env.metrics().reroutes += 1;
                self.pre(RowKey::Tree(tag));
                self.trees.get_mut(&tag).expect("tree").up = new_up;
                self.log_tree(tag);
                if new_up.is_some() {
                    self.send_join(env, tag, Class::Recovery)?;
                }
                // An unreachable old upstream already dropped our branch.
                if let Some(old) = old_up
                    && self.reachable(old)
                {
                    self.send_prune(env, tag, old)?;
                }
                // The whole window goes up to the new upstream, after the
                // join (both are recovery traffic, and a stream keeps its
                // order, so the upstream is on the tree when they arrive):
                // what this node forwarded off the preferred root's tree (a
                // backup root's side, or a partition's fallback) reaches it
                // when the partition heals. Not what came from it (it has
                // those), nor what is already on its way there; what it
                // accepted before is left out by the link. Revocations go
                // first, as on a catch-up: the cut-off side may have learned
                // one the upstream hasn't, and the replayed data from that
                // publisher must meet it there.
                if let Some(up) = new_up {
                    self.send_revocations(env, tag, up, false)?;
                    let pending = env.in_flight_to(up);
                    self.replay_to(env, tag, up, 0, &pending)?;
                }
            }
        }
        Ok(())
    }

    /// Originate a group message.
    pub fn send_group(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        payload: Vec<u8>,
    ) -> Result<MsgId> {
        let cap = match env.config().caps {
            CapPolicy::None => None,
            _ => self.publish.get(&tag).cloned(),
        };
        // A real node can't publish without a capability: refuse before
        // anything is recorded, or the message would sit in the replay
        // buffer and fail every later attempt to send it.
        #[cfg(not(feature = "modelled"))]
        ensure!(
            cap.is_some() || env.config().caps == CapPolicy::None,
            "no publish capability for this group"
        );
        let mut m = NetMessage {
            id: MsgId([0; 8]),
            kind: Kind::Data,
            src: self.id,
            dest: Dest::Group(tag),
            hop_limit: env.config().hop_limit,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: lifetime(env),
            priority: 0,
            cap,
            cap_ref: None,
            payload,
            auth: None,
        };
        // Whether any branch has room is checked before anything is
        // recorded (measured as it will go out: signed; the id is a
        // fixed-size field, so the length doesn't depend on it).
        let measured = measurable(env, &m);
        match self.branch_room(env, &measured, None)? {
            Onward::Takes => {}
            Onward::Full => {
                env.metrics().next_hop_full += 1;
                return Err(SendRefused(Defer::NextHopFull).into());
            }
            Onward::TooLarge => anyhow::bail!("message larger than its links take"),
        }
        m.id = self.new_id(env);
        authenticate(env, &mut m);
        self.own_pub = Some(env.signer().public());
        self.mark_seen(env.crypto(), &m, env.now());
        let m_id = m.id;
        self.forward_group(env, m, None)?;
        // Originating a message into a cut-off group (no route to any candidate
        // root) asks for each candidate root within RouteTable's existing rate
        // limits, so a lost post-withdrawal request doesn't stall until the
        // next periodic announce (spec/net.md, Routing, Seqno requests).
        if let Some(roots) = self
            .trees
            .get(&tag)
            .filter(|t| {
                t.local
                    && !t.roots.contains(&self.id)
                    && !t.roots.iter().any(|r| self.route(*r).is_some())
            })
            .map(|t| t.roots.clone())
        {
            for r in roots {
                self.ask_route(env, r)?;
                self.ask_first_contact(env, r)?;
            }
        }
        Ok(m_id)
    }

    /// Originate a unicast message to `dest`. Refused ([`SendRefused`])
    /// with no route to it, or with the next hop's queue full; a refusal
    /// for no route may have sent a seqno request, which the caller keeps
    /// by committing the step.
    pub fn send_unicast(
        &mut self,
        env: &mut impl Env,
        dest: NodeId,
        payload: Vec<u8>,
    ) -> Result<MsgId> {
        let mut m = NetMessage {
            id: MsgId([0; 8]),
            kind: Kind::Data,
            src: self.id,
            dest: Dest::Node(dest),
            hop_limit: env.config().hop_limit,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: unicast_lifetime(env),
            priority: 0,
            cap: None,
            cap_ref: None,
            payload,
            auth: None,
        };
        let measured = measurable(env, &m);
        // Refused for no route, before the message takes an id or a dedup
        // entry: the refusal asks for one (spec/net.md, Routing, Seqno
        // requests), and the step holds only that request.
        if self.route(dest).is_none() {
            if dest != self.id {
                self.ask_route(env, dest)?;
                self.ask_first_contact(env, dest)?;
            }
            env.metrics().hop_failures += 1;
            defer(env, Defer::NoRoute);
            return Err(SendRefused(Defer::NoRoute).into());
        }
        // At the origin there is no previous hop to keep it: refused here,
        // before anything is recorded, if the next hop's queue has no room.
        if let Some(next) = self.route(dest) {
            let bytes = measured.encode()?;
            match self.would_refuse_peer(env, next, &bytes, 0) {
                Some(TxRefusal::Full) => {
                    env.metrics().next_hop_full += 1;
                    return Err(SendRefused(Defer::NextHopFull).into());
                }
                Some(TxRefusal::TooLarge) => {
                    anyhow::bail!("message larger than its link takes")
                }
                Some(TxRefusal::Down) | None => {}
            }
        }
        m.id = self.new_id(env);
        authenticate(env, &mut m);
        self.own_pub = Some(env.signer().public());
        self.mark_seen(env.crypto(), &m, env.now());
        let m_id = m.id;
        self.forward_unicast(env, m, None)?;
        Ok(m_id)
    }

    // ---- routing (spec/net.md, Routing) ---------------------------------

    /// The route table, made from `env`'s configuration on first use.
    fn table(&mut self, env: &impl Env) -> &mut RouteTable {
        let me = self.id;
        self.routing
            .get_or_insert_with(|| RouteTable::new(me, env.config()))
    }

    /// The route table, once this node has used one.
    pub fn route_table(&self) -> Option<&RouteTable> {
        self.routing.as_ref()
    }

    /// Set what this node's announce offers: its public QUIC address
    /// (a gateway's, spec/enroll.md §6), its services (spec/app.md §4),
    /// and — when `addr` is set on a non-origination node — its depth-1
    /// `MAY_GATEWAY` credential issued by the network's origination node.
    /// Refused if a name is invalid or listed twice, if `addr` is set
    /// without valid gateway authority, or if the announce would pass
    /// [`MAX_ANNOUNCE_LEN`]. Once this node has announced, a change is
    /// announced at once, with the same sequence number (spec/net.md,
    /// Routing, Timing).
    pub fn set_announce(
        &mut self,
        env: &mut impl Env,
        addr: Option<Host>,
        services: Vec<String>,
        gateway_cred: Option<&Credential>,
    ) -> Result<()> {
        let compact = match (&addr, gateway_cred) {
            (None, None) => None,
            (None, Some(_)) => {
                anyhow::bail!("gateway credential provided without a public address")
            }
            (Some(_), cred) => {
                let origination = env.origination().ok_or_else(|| {
                    anyhow::anyhow!("cannot announce a public address before joining a network")
                })?;
                let public = env.signer().public();
                if public == origination {
                    ensure!(
                        cred.is_none(),
                        "origination node does not carry a gateway credential"
                    );
                    None
                } else {
                    let c = cred.ok_or_else(|| {
                        anyhow::anyhow!(
                            "non-origination node needs a MAY_GATEWAY credential to announce a public address"
                        )
                    })?;
                    let compact = cred::encode_compact(c);
                    cred::check_gateway_compact(
                        env.crypto(),
                        &compact,
                        &public,
                        &origination,
                        &|id| self.net_revoked.contains_key(&id),
                    )?;
                    Some(compact)
                }
            }
        };
        let a = Announce {
            seq: 0,
            addr,
            services,
            gateway_cred: compact,
            metric: 0,
        };
        let len = a.message_len()?;
        ensure!(
            len <= MAX_ANNOUNCE_LEN,
            "the announce would be {len} bytes, above {MAX_ANNOUNCE_LEN}: offer fewer or shorter services"
        );
        let offer = Offer {
            addr: a.addr,
            services: a.services,
            gateway_cred: a.gateway_cred,
        };
        if offer == self.offer {
            return Ok(());
        }
        self.offer = offer;
        match &self.own {
            Some(o) => {
                let seq = o.seq;
                self.announce_with(env, seq)
            }
            None => Ok(()),
        }
    }

    /// Whether this node's own announce currently advertises a public gateway
    /// address (spec/enroll.md §6; spec/net.md, Announce).
    pub fn announces_addr(&self) -> bool {
        self.offer.addr.is_some()
    }

    /// The nearest node offering `service` (spec/app.md §4, `Resolve`):
    /// this node if it does, else the origin with the lowest route metric
    /// among those whose announce lists it, ties to the lower node id.
    pub fn resolve(&self, service: &str) -> Option<NodeId> {
        if self.offer.services.iter().any(|s| s == service) {
            return Some(self.id);
        }
        self.routing.as_ref()?.resolve(service)
    }

    /// Originate this node's announce now, and schedule the next one a
    /// delay drawn from [0.75*P*, *P*] later (spec/net.md, Routing,
    /// Timing). The driver calls it when the node starts.
    pub fn announce(&mut self, env: &mut impl Env) -> Result<()> {
        let seq = self.own_seq(env);
        self.announce_with(env, seq)
    }

    /// [`Timer::Announce`] fired: the periodic announce, unless an
    /// origination since (a restart, a seqno request's answer) moved it
    /// later. A timer left from before a restart is such a one.
    pub fn announce_due(&mut self, env: &mut impl Env) -> Result<()> {
        if self.own.as_ref().is_some_and(|o| env.now() < o.next) {
            return Ok(());
        }
        self.announce(env)
    }

    /// This node's sequence number: its own announce's, or, before its
    /// first since starting, the next value of the message-id counter.
    fn own_seq(&mut self, env: &mut impl Env) -> u64 {
        match &self.own {
            Some(o) => o.seq,
            None => env.next_msg(),
        }
    }

    /// Originate an announce with sequence number `seq`: a fresh message
    /// with lifetime 3*P*, stored as this node's own and sent to every
    /// neighbor; the next periodic one is scheduled from now.
    fn announce_with(&mut self, env: &mut impl Env, seq: u64) -> Result<()> {
        let now = env.now();
        let payload = Announce {
            seq,
            addr: self.offer.addr.clone(),
            services: self.offer.services.clone(),
            gateway_cred: self.offer.gateway_cred,
            metric: 0,
        }
        .encode()?;
        let mut m = NetMessage {
            id: self.new_id(env),
            kind: Kind::Announce,
            src: self.id,
            dest: Dest::Neighbors,
            hop_limit: env.config().hop_limit,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: env.config().announce_lifetime_s(),
            priority: 1,
            cap: None,
            cap_ref: None,
            payload,
            auth: None,
        };
        authenticate(env, &mut m);
        let expires = m.expires_at(now);
        let p = us(env.config().announce_s * 1000.0);
        let next = now + env.rng().random_range(p * 3 / 4..=p);
        env.schedule(next, Timer::Announce);
        let answered = self.own.as_ref().and_then(|o| o.answered);
        self.own = Some(Own {
            seq,
            msg: m.clone(),
            expires,
            next,
            answered,
        });
        self.carry(env, &m, expires, None)
    }

    /// Send announce `m`, which expires here at `expires`, as spec/net.md
    /// (Routing, Carriage) says: one broadcast on each datagram link with a
    /// bound neighbor, and a hop request to each neighbor with a stream
    /// link up, but `except` (split horizon).
    fn carry(
        &mut self,
        env: &mut impl Env,
        m: &NetMessage,
        expires: Time,
        except: Option<NodeId>,
    ) -> Result<()> {
        self.carry_held(env, m, expires, except, None)
    }

    /// Pass announce `out` on (spec/net.md, Routing, Carriage): at once on
    /// stream links, and on each datagram link held for a delay drawn
    /// uniformly from [0, 8*A*], *A* its airtime there ([`Env::airtime`]).
    /// When the hold ends, [`NetNode::pass_on_due`] sends what the route
    /// table holds then.
    fn pass_on(&mut self, env: &mut impl Env, out: &AnnounceOut) -> Result<()> {
        let a = Announce::decode(&out.msg.payload)?;
        self.carry_held(
            env,
            &out.msg,
            out.expires,
            out.except,
            Some((out.msg.id, a.seq, a.metric)),
        )
    }

    /// [`NetNode::carry`], holding the broadcasts of a pass-on of
    /// `(msg_id, seq, metric)` ([`NetNode::pass_on`]).
    fn carry_held(
        &mut self,
        env: &mut impl Env,
        m: &NetMessage,
        expires: Time,
        except: Option<NodeId>,
        held: Option<(MsgId, u64, u32)>,
    ) -> Result<()> {
        let now = env.now();
        if expires <= now {
            return Ok(());
        }
        let mut m = m.clone();
        m.stamp(expires, now);
        let bytes = m.encode()?;
        self.send_announce_streams(env, m.src, &bytes, expires, except);
        for link in self.datagram_links_for(env, Some(m.src), except, held, now) {
            let air = env.airtime(link, bytes.len());
            match held {
                Some((_, seq, _)) if air > 0 => {
                    let at = now + env.rng().random_range(0..=8 * air);
                    let origin = m.src;
                    env.schedule(at, Timer::PassOn { origin, link, seq });
                }
                _ => env.broadcast(link, bytes.clone(), expires),
            }
        }
        Ok(())
    }

    /// Send encoded announce `bytes` from `origin` to every neighbor with a
    /// stream link up except `except`.
    fn send_announce_streams(
        &self,
        env: &mut impl Env,
        origin: NodeId,
        bytes: &[u8],
        expires: Time,
        except: Option<NodeId>,
    ) {
        let mut stream = BTreeSet::new();
        for (peer, ps) in &self.paths {
            for ((link, _), s) in ps {
                if env.is_stream(*link) && s.up && Some(*peer) != except {
                    stream.insert(*peer);
                }
            }
        }
        for peer in stream {
            env.announce_to(peer, origin, bytes.to_vec(), expires);
        }
    }

    /// The datagram links with at least one bound neighbor that still needs
    /// the transmission.
    ///
    /// When `pass_on` is `Some((seq, metric))`, if a datagram link has at
    /// least one bound neighbor other than `except` and `origin`, and EVERY
    /// such neighbor has already sent an unexpired non-withdrawn offer at
    /// least as fresh and no worse than going through this node, that link
    /// is suppressed (overhearing suppression in dense radio cliques). Links
    /// with only `except`/`origin` bound so far are NOT suppressed, because
    /// another neighbor on the broadcast medium may already have bound us
    /// before we bind it.
    fn datagram_links_for(
        &self,
        env: &impl Env,
        origin: Option<NodeId>,
        except: Option<NodeId>,
        pass_on: Option<(MsgId, u64, u32)>,
        now: Time,
    ) -> BTreeSet<usize> {
        let mut by_link: BTreeMap<usize, Vec<(NodeId, u32)>> = BTreeMap::new();
        for (peer, ps) in &self.paths {
            for ((link, _), state) in ps {
                if !env.is_stream(*link) {
                    by_link
                        .entry(*link)
                        .or_default()
                        .push((*peer, state.cost.max(1)));
                }
            }
        }
        let mut out = BTreeSet::new();
        for (link, peers) in by_link {
            let Some((orig, (msg_id, seq, metric), table)) = origin
                .zip(pass_on)
                .and_then(|(o, p)| Some((o, p, self.routing.as_ref()?)))
            else {
                out.insert(link);
                continue;
            };
            let others: Vec<(NodeId, u32)> = peers
                .into_iter()
                .filter(|(p, _)| Some(*p) != except && *p != orig)
                .collect();
            if others.is_empty()
                || others.iter().any(|&(p, cost)| {
                    table.neighbor_needs_announce(orig, msg_id, seq, metric, p, cost, now)
                })
            {
                out.insert(link);
            }
        }
        out
    }

    /// [`Timer::PassOn`] fired: a pass-on of `origin`'s announce with
    /// sequence number `seq`, held on datagram link `link`, is due
    /// (spec/net.md, Routing, Carriage). The node broadcasts the stored
    /// announce there with the metric of its route selected now, only if
    /// it still has a selected route for the origin with that sequence
    /// number and the link still has a bound neighbor that needs it.
    pub fn pass_on_due(
        &mut self,
        env: &mut impl Env,
        origin: NodeId,
        link: usize,
        seq: u64,
    ) -> Result<()> {
        let now = env.now();
        let Some(out) = self.routing.as_mut().and_then(|t| t.held(origin, seq, now)) else {
            return Ok(());
        };
        let metric = out.msg.announce_metric().unwrap_or(0);
        if !self
            .datagram_links_for(
                env,
                Some(origin),
                out.except,
                Some((out.msg.id, seq, metric)),
                now,
            )
            .contains(&link)
        {
            return Ok(());
        }
        let mut m = out.msg;
        m.stamp(out.expires, now);
        env.broadcast(link, m.encode()?, out.expires);
        Ok(())
    }

    /// Carry out what the route table asks: next hops into
    /// [`NetNode::routes`] (and the trees' upstreams after them), and
    /// announces (or batched withdrawals on datagram links) to send.
    fn route_changes(&mut self, env: &mut impl Env, changes: Vec<RouteChange>) -> Result<()> {
        let (lost, linked) = self.apply_route_changes(env, changes)?;
        self.seek_routes(env, &lost, false, &linked)
    }

    /// [`NetNode::route_changes`] but asking for nothing: the routes lost,
    /// and the neighbors a route to which (to the neighbor itself) was
    /// gained, a link to them having come up.
    fn apply_route_changes(
        &mut self,
        env: &mut impl Env,
        changes: Vec<RouteChange>,
    ) -> Result<(BTreeSet<NodeId>, BTreeSet<NodeId>)> {
        let mut moved = false;
        let mut linked = BTreeSet::new();
        let mut lost = BTreeSet::new();
        let mut withdraws: BTreeMap<NodeId, u64> = BTreeMap::new();
        for c in changes {
            match c {
                RouteChange::NextHop { origin, next_hop } => {
                    moved = true;
                    let old = match next_hop {
                        Some(n) => self.routes.insert(origin, n),
                        None => self.routes.remove(&origin),
                    };
                    if old.is_none() && next_hop.is_some() {
                        self.sought_roots
                            .retain(|_, (roots, _, _)| !roots.contains(&origin));
                        self.restart_lost.remove(&origin);
                        env.route_gained(origin);
                        if next_hop == Some(origin) {
                            linked.insert(origin);
                        }
                    }
                    if old.is_some() && next_hop.is_none() {
                        env.route_lost(origin);
                        lost.insert(origin);
                    }
                }
                RouteChange::Send(out) if out.why == Why::PassOn => self.pass_on(env, &out)?,
                RouteChange::Send(out) if out.why == Why::Withdraw => {
                    let now = env.now();
                    if out.expires > now {
                        // Stream links keep per-origin announce coalescing.
                        let mut m = out.msg.clone();
                        m.stamp(out.expires, now);
                        let bytes = m.encode()?;
                        self.send_announce_streams(env, m.src, &bytes, out.expires, out.except);
                        // Datagram links batch up to MAX_WITHDRAW_ENTRIES per frame.
                        if let Ok(a) = Announce::decode(&out.msg.payload) {
                            withdraws
                                .entry(out.origin)
                                .and_modify(|s| *s = (*s).max(a.seq))
                                .or_insert(a.seq);
                        }
                    }
                }
                RouteChange::Send(out) => self.carry(env, &out.msg, out.expires, out.except)?,
            }
        }
        if !withdraws.is_empty() {
            self.broadcast_withdraws(env, withdraws)?;
        }
        if moved {
            self.routes_changed(env)?;
        }
        Ok((lost, linked))
    }

    /// Whether neighbor `peer` currently has at least one up stream link.
    fn has_stream_up(&self, env: &impl Env, peer: NodeId) -> bool {
        self.paths
            .get(&peer)
            .is_some_and(|ps| ps.iter().any(|((link, _), s)| env.is_stream(*link) && s.up))
    }

    /// Broadcast compact [`Kind::Withdraw`] batches on every datagram link
    /// with at least one up bound neighbor that has no up stream link (up to
    /// [`MAX_WITHDRAW_ENTRIES`] origins per frame, spec/net.md, Withdrawal).
    fn broadcast_withdraws(
        &mut self,
        env: &mut impl Env,
        withdraws: BTreeMap<NodeId, u64>,
    ) -> Result<()> {
        let links: BTreeSet<usize> = self
            .paths
            .iter()
            .filter(|(peer, _)| !self.has_stream_up(env, **peer))
            .flat_map(|(_, ps)| {
                ps.iter()
                    .filter(|((link, _), s)| !env.is_stream(*link) && s.up)
                    .map(|((link, _), _)| *link)
            })
            .collect();
        if links.is_empty() {
            return Ok(());
        }
        let now = env.now();
        let all: Vec<(NodeId, u64)> = withdraws.into_iter().collect();
        for chunk in all.chunks(MAX_WITHDRAW_ENTRIES) {
            let mut m = NetMessage {
                id: self.new_id(env),
                kind: Kind::Withdraw,
                src: self.id,
                dest: Dest::Neighbors,
                hop_limit: 1,
                hops: 0,
                router_join: false,
                age_ms: 0,
                lifetime_s: HOP_LOCAL_LIFETIME_S,
                priority: 1,
                cap: None,
                cap_ref: None,
                payload: WithdrawBatch {
                    entries: chunk.to_vec(),
                }
                .encode()?,
                auth: None,
            };
            authenticate(env, &mut m);
            let expires = m.expires_at(now);
            let bytes = m.encode()?;
            for &link in &links {
                env.broadcast(link, bytes.clone(), expires);
            }
        }
        Ok(())
    }

    /// Ask for the routes this node needs and has none to (spec/net.md,
    /// Routing, Seqno requests, When). Of the routes just `lost`: the
    /// destinations of unicast data it owes a neighbor, and the candidate
    /// roots now ahead of a tree's current root, asked for once per loss.
    /// With `owed`, every destination of owed data too (the sweep's
    /// asking again). For each neighbor in `linked` (its link came up),
    /// on a tree with no route to any candidate root (as after a restart,
    /// its own or its upstream's), its candidate roots, and those of the
    /// trees dropped while so cut off ([`NetNode::drop_tree`]), asked over
    /// that link only. The route table keeps the limits.
    fn seek_routes(
        &mut self,
        env: &mut impl Env,
        lost: &BTreeSet<NodeId>,
        owed: bool,
        linked: &BTreeSet<NodeId>,
    ) -> Result<()> {
        if self.routing.is_none() || (lost.is_empty() && !owed && linked.is_empty()) {
            return Ok(());
        }
        if !linked.is_empty() {
            let now = env.now();
            let trees = &self.trees;
            self.sought_roots
                .retain(|tag, (_, exp, _)| !trees.contains_key(tag) && now < *exp);
            // Priority order for the per-period seqno-request budget:
            // 1. Locally subscribed cut-off trees (`t.local`),
            // 2. Relayed active cut-off trees (`!t.local`),
            // 3. Dropped-tree `sought_roots`, round-robin across originators so
            //    one peer with lexicographically small fake NodeIds cannot
            //    starve honest dropped trees.
            let mut asked = BTreeSet::new();
            let mut local_wanted = BTreeSet::new();
            let mut relay_wanted = BTreeSet::new();
            for tag in self.trees.keys().copied().collect::<Vec<_>>() {
                let Some(root) = self.current_root(tag) else {
                    continue;
                };
                let t = &self.trees[&tag];
                if !t.roots.contains(&root) {
                    if t.local {
                        local_wanted.extend(&t.roots);
                    } else {
                        relay_wanted.extend(&t.roots);
                    }
                }
            }
            for r in local_wanted {
                if asked.insert(r) {
                    for n in linked {
                        self.ask_root(env, r, *n)?;
                    }
                }
            }
            for r in relay_wanted {
                if asked.insert(r) {
                    for n in linked {
                        self.ask_root(env, r, *n)?;
                    }
                }
            }
            let mut by_origin: BTreeMap<Option<NodeId>, Vec<NodeId>> = BTreeMap::new();
            for (roots, _, origin) in self.sought_roots.values() {
                by_origin
                    .entry(*origin)
                    .or_default()
                    .extend(roots.iter().copied());
            }
            let max_len = by_origin.values().map(Vec::len).max().unwrap_or(0);
            for idx in 0..max_len {
                for roots in by_origin.values() {
                    if let Some(&r) = roots.get(idx)
                        && asked.insert(r)
                    {
                        for n in linked {
                            self.ask_root(env, r, *n)?;
                        }
                    }
                }
            }
        }
        let mut want: BTreeSet<NodeId> = env.owed_unicast();
        if !owed {
            want.retain(|d| lost.contains(d));
        }
        for tag in self.trees.keys().copied().collect::<Vec<_>>() {
            let Some(root) = self.current_root(tag) else {
                continue;
            };
            let roots = &self.trees[&tag].roots;
            want.extend(
                roots
                    .iter()
                    .copied()
                    .take_while(|r| *r != root)
                    .filter(|r| lost.contains(r)),
            );
        }
        for target in want {
            if target != self.id && self.route(target).is_none() {
                self.ask_route(env, target)?;
            }
        }
        Ok(())
    }

    /// Send a seqno request for `target` if the route table allows one now
    /// (spec/net.md, Seqno request): to the neighbors it names, each owed
    /// it as control. The caller knows this node needs the route.
    fn ask_route(&mut self, env: &mut impl Env, target: NodeId) -> Result<()> {
        let now = env.now();
        let Some(ask) = self
            .routing
            .as_mut()
            .and_then(|t| t.seqno_request(target, now))
        else {
            return Ok(());
        };
        self.send_seqno(env, target, ask)
    }

    /// Ask for `target`, which the table holds no entry for, after a send
    /// to it was refused for no route, if the table allows it (spec/net.md,
    /// Seqno requests, When). A no-op when the table holds an entry.
    fn ask_first_contact(&mut self, env: &mut impl Env, target: NodeId) -> Result<()> {
        let now = env.now();
        let Some(ask) = self
            .routing
            .as_mut()
            .and_then(|t| t.first_contact_request(target, now))
        else {
            return Ok(());
        };
        self.send_seqno(env, target, ask)
    }

    /// Ask candidate root `target`, which this node has no route to, over
    /// the link to `neighbor` that just came up, if the table allows it
    /// (spec/net.md, Seqno requests, When).
    fn ask_root(&mut self, env: &mut impl Env, target: NodeId, neighbor: NodeId) -> Result<()> {
        let now = env.now();
        let Some(ask) = self
            .routing
            .as_mut()
            .and_then(|t| t.root_request(target, neighbor, now))
        else {
            return Ok(());
        };
        self.send_seqno(env, target, ask)
    }

    /// Send seqno request `ask` for `target`: to the neighbors it names,
    /// each owed it as control.
    fn send_seqno(&mut self, env: &mut impl Env, target: NodeId, ask: SeqnoAsk) -> Result<()> {
        let now = env.now();
        let mut m = NetMessage {
            id: self.new_id(env),
            kind: Kind::SeqnoRequest,
            src: self.id,
            dest: Dest::Node(target),
            hop_limit: env.config().hop_limit,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: SEQNO_LIFETIME_S,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: SeqnoRequest { seq: ask.seq }.encode(),
            auth: None,
        };
        authenticate(env, &mut m);
        self.mark_seen(env.crypto(), &m, now);
        let bytes = m.encode()?;
        for peer in ask.to {
            self.send_one(env, peer, bytes.clone(), Class::Control);
        }
        Ok(())
    }

    /// The paths to neighbor `peer` changed: the driver calls this after
    /// [`NetNode::path_up`], [`NetNode::path_down`] or
    /// [`NetNode::path_forget`]. The table takes the cost of its cheapest
    /// path that is up, or, with none up, no route through it
    /// (spec/net.md, Routing, Metric).
    pub fn neighbor_changed(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let cost = self.path_cost(peer);
        let now = env.now();
        let changes = self.table(env).neighbor(peer, cost, now);
        self.route_changes(env, changes)
    }

    /// Neighbor `peer` may have restarted: its stream link closed with no
    /// other link to it up, or a LinkHello bound it anew. Its offers go
    /// (spec/net.md, Routing, A restarted neighbor), and the candidate
    /// roots lost with them are marked, to be asked for again at the
    /// sweep (Seqno requests, When).
    pub fn neighbor_restarted(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let now = env.now();
        let changes = self.table(env).drop_neighbor_offers(peer, now);
        let (lost, linked) = self.apply_route_changes(env, changes)?;
        for r in &lost {
            if self.trees.values().any(|t| t.roots.contains(r)) {
                let retry = RootRetry {
                    lapses: now + us(env.config().announce_s * 1000.0),
                    next: now + jittered(env, ROOT_RETRY_FIRST),
                    gap: ROOT_RETRY_FIRST,
                };
                self.restart_lost.insert(*r, retry);
            }
        }
        self.seek_routes(env, &lost, false, &linked)
    }

    /// A stream link to `peer` came up (at every connection): it gets
    /// this node's own announce and the stored announce of every route not
    /// selected through it (spec/net.md, Routing, Link-up).
    pub fn stream_link_up(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let now = env.now();
        let mut out: Vec<(NetMessage, Time)> = Vec::new();
        if let Some(o) = &self.own
            && o.expires > now
        {
            out.push((o.msg.clone(), o.expires));
        }
        let table = self.table(env).link_up(peer, now);
        out.extend(table.into_iter().map(|a| (a.msg, a.expires)));
        for (mut m, expires) in out {
            m.stamp(expires, now);
            env.announce_to(peer, m.src, m.encode()?, expires);
        }
        Ok(())
    }

    /// This node's LinkHello went out on datagram link `link`: its own
    /// announce follows it there, and nothing else (spec/net.md, Routing,
    /// Link-up), so a neighbor that binds this node on the hello takes it.
    pub fn after_hello(&mut self, env: &mut impl Env, link: usize) -> Result<()> {
        let now = env.now();
        if let Some(o) = &self.own
            && o.expires > now
        {
            let mut m = o.msg.clone();
            m.stamp(o.expires, now);
            env.broadcast(link, m.encode()?, o.expires);
        }
        Ok(())
    }

    /// Expire what is due in the route table (spec/net.md, Routing,
    /// Expiry); the driver calls it at its periodic sweep.
    pub fn sweep_routes(&mut self, env: &mut impl Env) -> Result<()> {
        let now = env.now();
        let Some(t) = &mut self.routing else {
            return Ok(());
        };
        let changes = t.sweep(now);
        let (lost, _) = self.apply_route_changes(env, changes)?;
        // Owed data still without a route: ask again, within the limits.
        // Expiry brings no link up.
        self.seek_routes(env, &lost, true, &BTreeSet::new())?;
        // Prune expired local-reply cooldowns and dropped-tree sought roots.
        let pass_gap = Time::from(PASS_GAP_S) * SEC;
        self.local_seqno_reply
            .retain(|_, t| t.saturating_add(pass_gap) > now);
        self.sought_roots.retain(|_, (_, exp, _)| now < *exp);
        // The roots lost at a neighbor's restart, each when its wait is
        // over: asked for again within the limits, and the gap doubles.
        self.restart_lost.retain(|_, m| now < m.lapses);
        let due = self.restart_lost.iter().filter(|(_, m)| now >= m.next);
        for r in due.map(|(r, _)| *r).collect::<Vec<_>>() {
            self.ask_route(env, r)?;
            if let Some(m) = self.restart_lost.get_mut(&r) {
                m.gap = (m.gap * 2).min(ROOT_RETRY_MAX);
                m.next = now + jittered(env, m.gap);
            }
        }
        Ok(())
    }

    /// A seqno request `m` from neighbor `from` arriving over `via`, newly
    /// taken, for `target` with the wanted number `wanted` (spec/net.md,
    /// Routing, Seqno requests). The target answers with a fresh announce,
    /// its sequence number raised by one if `wanted` is above it, at most
    /// once a minute. Another node that holds a selected route to `target`
    /// not via `from` with an unexpired stored announce satisfying
    /// `seq >= wanted` answers locally from cache; otherwise it passes the
    /// request on toward the target, within the hop limit.
    fn seqno_request(
        &mut self,
        env: &mut impl Env,
        mut m: NetMessage,
        target: NodeId,
        wanted: u64,
        via: Via,
        from: NodeId,
    ) -> Result<()> {
        let now = env.now();
        if target == self.id {
            let gap = Time::from(PASS_GAP_S) * SEC;
            if self
                .own
                .as_ref()
                .and_then(|o| o.answered)
                .is_some_and(|t| t.saturating_add(gap) > now)
            {
                return Ok(());
            }
            let seq = self.own_seq(env);
            let seq = if wanted > seq { seq + 1 } else { seq };
            self.announce_with(env, seq)?;
            if let Some(o) = &mut self.own {
                o.answered = Some(now);
            }
            return Ok(());
        }
        if let Some(out) = self.table(env).seqno_answer(target, wanted, from, now) {
            match via {
                Via::Stream(_) => {
                    let mut msg = out.msg;
                    msg.stamp(out.expires, now);
                    env.announce_to(from, target, msg.encode()?, out.expires);
                }
                Via::Datagram(d) => {
                    let gap = Time::from(PASS_GAP_S) * SEC;
                    let key = (target, d.link);
                    if self
                        .local_seqno_reply
                        .get(&key)
                        .is_none_or(|t| t.saturating_add(gap) <= now)
                    {
                        self.local_seqno_reply.insert(key, now);
                        let mut msg = out.msg;
                        msg.stamp(out.expires, now);
                        let bytes = msg.encode()?;
                        let air = env.airtime(d.link, bytes.len());
                        if air > 0 {
                            let seq = Announce::decode(&msg.payload)?.seq;
                            let at = now + env.rng().random_range(0..=8 * air);
                            env.schedule(
                                at,
                                Timer::PassOn {
                                    origin: target,
                                    link: d.link,
                                    seq,
                                },
                            );
                        } else {
                            env.broadcast(d.link, bytes, out.expires);
                        }
                    }
                }
            }
            return Ok(());
        }
        // The source's hop limit, but never above this node's own.
        let limit = m.hop_limit.min(env.config().hop_limit);
        if u16::from(m.hops) + 1 >= u16::from(limit) {
            return Ok(());
        }
        let to = self.table(env).seqno_forward(target, from);
        m.hops += 1;
        let bytes = m.encode()?;
        for peer in to {
            self.send_one(env, peer, bytes.clone(), Class::Control);
        }
        Ok(())
    }

    /// `m` as passed on after arriving from `from` (`None`: this node
    /// originates it): one hop more, the capability stripped under
    /// FirstHop. `None` at the hop limit (not passed on).
    fn onward(
        &self,
        env: &impl Env,
        mut m: NetMessage,
        from: Option<NodeId>,
    ) -> Option<NetMessage> {
        if from.is_some() {
            if m.hops.saturating_add(1) >= m.hop_limit {
                return None;
            }
            m.hops += 1;
            if env.config().caps == CapPolicy::FirstHop {
                m.cap = None;
            }
        }
        Some(m)
    }

    /// The neighbors on `tag`'s tree a message from `from` goes to: live
    /// downstream branches and the upstream, never back to the neighbor it
    /// came from (over any link).
    fn group_targets(
        &self,
        env: &impl Env,
        tag: GroupTag,
        from: Option<NodeId>,
    ) -> BTreeSet<NodeId> {
        let now = env.now();
        let mut targets = BTreeSet::new();
        let Some(tree) = self.trees.get(&tag) else {
            return targets;
        };
        for (&b, &exp) in &tree.down {
            if exp >= now && Some(b) != from {
                targets.insert(b);
            }
        }
        if let Some(up) = self.upstream(tag)
            && Some(up) != from
        {
            targets.insert(up);
        }
        targets
    }

    /// Whether this node can take custody of group data `m` arriving from
    /// `from` (`None`: originated here) as far as its branches go, decided
    /// before anything is committed. It can if any of these takes it: a
    /// local member (a relay delivers to it), or the queue of any branch
    /// the message goes to. A
    /// message that goes nowhere (no branch, the hop limit, every branch
    /// down) is taken too: what it is owed is recovered as before
    /// (catch-up, rejoin). Only when every branch's queue refuses it is it
    /// not taken: `Full` if any refused for room (the sender keeps custody
    /// and retries), else `TooLarge`.
    ///
    /// Taken, a branch whose queue refuses it fails explicitly
    /// ([`BranchFailure`]) in [`NetNode::forward_group`].
    fn branch_room(&self, env: &impl Env, m: &NetMessage, from: Option<NodeId>) -> Result<Onward> {
        let Dest::Group(tag) = m.dest else {
            return Ok(Onward::Takes);
        };
        // Revocations are security traffic: never refused for room.
        if m.kind != Kind::Data || !self.trees.contains_key(&tag) {
            return Ok(Onward::Takes);
        }
        if from.is_some() && self.subs.contains_key(&tag) {
            return Ok(Onward::Takes);
        }
        let Some(m) = self.onward(env, m.clone(), from) else {
            return Ok(Onward::Takes);
        };
        let (mut full, mut too_large) = (false, false);
        let (by_link, _) = self.by_link(self.group_targets(env, tag, from));
        for (iface, rx) in by_link {
            let peers: Vec<NodeId> = rx.iter().map(|(_, p)| *p).collect();
            let addrs: Vec<Addr> = rx.iter().map(|(a, _)| *a).collect();
            let bytes = self.encode_for(env, &peers, &m)?;
            let compact = self.compact_meta(&bytes);
            let mut refused: BTreeMap<Addr, TxRefusal> = env
                .would_refuse_compact(iface, &addrs, &bytes, compact)
                .into_iter()
                .collect();
            // Too large for this link: the neighbor's next paths may take it.
            for (a, p) in &rx {
                if refused.get(a) == Some(&TxRefusal::TooLarge) {
                    let alone = self.encode_for(env, &[*p], &m)?;
                    match self.would_refuse_peer(env, *p, &alone, 1) {
                        None => {
                            refused.remove(a);
                        }
                        Some(w) => {
                            refused.insert(*a, w);
                        }
                    }
                }
            }
            if addrs.iter().any(|a| !refused.contains_key(a)) {
                return Ok(Onward::Takes);
            }
            for w in refused.values() {
                match w {
                    TxRefusal::Full => full = true,
                    TxRefusal::TooLarge => too_large = true,
                    TxRefusal::Down => {}
                }
            }
        }
        Ok(if full {
            Onward::Full
        } else if too_large {
            Onward::TooLarge
        } else {
            Onward::Takes
        })
    }

    /// Pass group message `m` (arrived from `from`; `None`: originated
    /// here) on to its branches. A branch whose queue refuses it fails
    /// explicitly ([`BranchFailure`]); whether this node takes the message
    /// at all was decided before ([`NetNode::branch_room`]).
    fn forward_group(
        &mut self,
        env: &mut impl Env,
        m: NetMessage,
        from: Option<NodeId>,
    ) -> Result<()> {
        let Dest::Group(tag) = m.dest else {
            unreachable!()
        };
        let Some(m) = self.onward(env, m, from) else {
            return Ok(());
        };
        if !self.trees.contains_key(&tag) {
            // Not on the tree: nothing to forward (publishers are members).
            return Ok(());
        }
        self.cache_for_replay(env, tag, &m, from)?;
        let targets = self.group_targets(env, tag, from);
        let class = if m.kind == Kind::Revoke {
            Class::Security
        } else {
            Class::Data
        };
        let (by_link, pathless) = self.by_link(targets);
        for (iface, rx) in by_link {
            let peers: Vec<NodeId> = rx.iter().map(|(_, p)| *p).collect();
            let bytes = self.encode_for(env, &peers, &m)?;
            for (p, why) in self.transmit_on(env, iface, rx, bytes.clone(), class) {
                if why == TxRefusal::TooLarge {
                    // Too large for this link: try the neighbor's next paths.
                    let alone = self.encode_for(env, &[p], &m)?;
                    if let Some(w) = self.send_from(env, p, alone.clone(), class, 1) {
                        self.tx_refused(env, p, &alone, w, true);
                    }
                } else {
                    self.tx_refused(env, p, &bytes, why, true);
                }
            }
        }
        for p in pathless {
            let bytes = self.encode_for(env, &[p], &m)?;
            self.tx_refused(env, p, &bytes, TxRefusal::Down, true);
        }
        Ok(())
    }

    /// The path to `peer` refused `bytes`. `fresh`: a first
    /// forwarding, so a branch refusing it fails explicitly
    /// ([`BranchFailure`]); a resend (a replay) is recovery of an
    /// obligation already recorded. Either way the branch is marked behind
    /// (catch-up, [`NetNode::hop_failed`]), except for a message too large for every
    /// path to the neighbor: nothing is recorded for it, and a later resend
    /// asks the links again.
    fn tx_refused(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        bytes: &[u8],
        why: TxRefusal,
        fresh: bool,
    ) {
        match why {
            TxRefusal::Full => {
                if fresh {
                    self.branch_failed(env, peer, bytes, BranchFailed::Full);
                }
                self.hop_failed(env, peer, bytes);
            }
            TxRefusal::TooLarge => {
                if fresh {
                    self.branch_failed(env, peer, bytes, BranchFailed::TooLarge);
                }
            }
            TxRefusal::Down => self.hop_failed(env, peer, bytes),
        }
    }

    /// Count and report an explicit branch failure (group data and
    /// revocations only: other messages have no branch).
    fn branch_failed(&mut self, env: &mut impl Env, peer: NodeId, bytes: &[u8], why: BranchFailed) {
        let Ok(m) = self.decode_own(env.crypto(), bytes) else {
            return;
        };
        let Dest::Group(tag) = m.dest else {
            return;
        };
        if !matches!(m.kind, Kind::Data | Kind::Revoke) {
            return;
        }
        let key = key_of(env, &m);
        let metrics = env.metrics();
        match why {
            BranchFailed::Full => metrics.branch_failed_full += 1,
            BranchFailed::TooLarge => metrics.branch_failed_too_large += 1,
        }
        let path = self.path_to(peer);
        env.branch_failed(BranchFailure {
            peer,
            path,
            tag,
            key,
            why,
        });
    }

    /// Serialize `m` for the next hop. Under CachedRef the full capability
    /// goes to any neighbor that hasn't acknowledged it (replied `Accepted`
    /// to a message carrying it in full, [`NetNode::hop_accepted`]); if
    /// all of `rx` have, the reference, on any link (spec/net.md,
    /// Capabilities on the way). A malicious router with no valid
    /// capability can only forge a reference.
    fn encode_for(&self, env: &impl Env, rx: &[NodeId], m: &NetMessage) -> Result<Vec<u8>> {
        if env.config().caps != CapPolicy::CachedRef
            || !matches!(m.kind, Kind::Data | Kind::Subscribe)
        {
            return m.encode();
        }
        let cap = m
            .cap
            .clone()
            .or_else(|| m.cap_ref.and_then(|r| self.verified.get(&r).cloned()));
        let mut out = m.clone();
        match cap {
            Some(c) => {
                let r = c.reference();
                let all_have = rx.iter().all(|p| self.cap_sent.contains(&(*p, r)));
                if all_have {
                    out.cap = None;
                    out.cap_ref = Some(r);
                    if !out.router_join && out.auth.is_some() {
                        return out.encode_without_pub();
                    }
                } else {
                    out.cap = Some(c);
                    out.cap_ref = None;
                }
            }
            // No capability to name: a real node has nothing to send (an
            // app publishing without a capability, or a message whose
            // capability this router no longer holds).
            #[cfg(not(feature = "modelled"))]
            None => anyhow::bail!("no capability to reference for this data"),
            // The simulator's attack scenarios send unauthorized data on
            // purpose: name a capability nobody holds.
            #[cfg(feature = "modelled")]
            None => {
                out.cap = None;
                out.cap_ref = Some([0xEE; 8]);
            }
        }
        out.encode()
    }

    fn cache_for_replay(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        m: &NetMessage,
        from: Option<NodeId>,
    ) -> Result<()> {
        if m.kind != Kind::Data {
            // Revocations are retained and resent separately.
            return Ok(());
        }
        let len = m.encode()?.len();
        let key = key_of(env, m);
        self.retention
            .cache_replay(env, &mut self.changes, key, tag, from, m, len)?;
        if self.retention.replay_at(&key).is_some() {
            self.cover_seen(key, m, env.now());
        }
        Ok(())
    }

    /// Replay cached `tag` messages (those cached at or after `since`),
    /// oldest first, to one branch. Messages that came from that branch are
    /// not sent back. A full queue ends the replay: the branch is marked
    /// behind from the earliest of that message and the rest, and its
    /// room event resumes there ([`NetNode::room`]).
    fn replay_to(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        branch: Branch,
        since: Time,
        skip: &BTreeSet<MsgKey>,
    ) -> Result<()> {
        self.retention.sweep_replay(env, &mut self.changes);
        let keys = self.retention.replay_for(tag, branch, since, skip);
        for (i, k) in keys.iter().enumerate() {
            let m = self.retention.fwd_at(k, env.now());
            if self.copy_revoked(&m) {
                continue;
            }
            let bytes = self.encode_for(env, &[branch], &m)?;
            env.metrics().replayed += 1;
            if let Some(why) = self.send_one(env, branch, bytes.clone(), Class::Recovery) {
                self.tx_refused(env, branch, &bytes, why, false);
                if why == TxRefusal::Full {
                    // Cached in order, but a restart's clock can step
                    // back: the cursor goes to the earliest left.
                    let missed = keys[i..].iter().filter_map(|k| self.retention.replay_at(k));
                    if let Some(at) = missed.min() {
                        self.retention.catch_up_from(&mut self.changes, branch, at);
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// This node, the group admin, revokes `subject`'s `rights` up to
    /// policy `version`. Applied locally, then disseminated on the group
    /// tree as security traffic; every router keeps it and hands it to
    /// branches that join later.
    /// `nonce` is the group's: its tag is `GroupTag::derive(admin key, nonce)`.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        nonce: u32,
        subject: NodeId,
        rights: &[Right],
        version: u32,
    ) -> Result<MsgId> {
        ensure!(!rights.is_empty(), "a revocation names at least one right");
        let r = Revocation::issue_with(env.signer(), nonce, subject, rights, version);
        ensure!(
            r.valid_with(env.crypto(), tag),
            "only the group's admin can revoke"
        );
        // Never claim a revocation the network would refuse to store.
        ensure!(self.revocation_fits(tag, subject), RevocationLimit);
        self.apply_revocation(env, tag, r.clone())?;
        let id = self.new_id(env);
        let mut m = NetMessage {
            id,
            kind: Kind::Revoke,
            src: self.id,
            dest: Dest::Group(tag),
            hop_limit: env.config().hop_limit,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: lifetime(env),
            priority: 2,
            cap: None,
            cap_ref: None,
            payload: r.encode(),
            auth: None,
        };
        authenticate(env, &mut m);
        self.mark_seen(env.crypto(), &m, env.now());
        self.forward_group(env, m, None)?;
        self.drop_tree_if_empty(env, tag)?;
        Ok(id)
    }

    /// Store `r` if newer than what this node knows; returns whether it
    /// was. A subscribe revocation also removes the subject's own branch
    /// here; if that leaves no branch and no local member, the caller drops
    /// the tree after passing the record on ([`NetNode::drop_tree`]).
    fn apply_revocation(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        r: Revocation,
    ) -> Result<bool> {
        // Each right is tracked separately: revoking one right never lifts
        // another, and an older record never overrides a newer one.
        let mut newer = false;
        let mut replaced = Vec::new();
        for right in [Right::Subscribe, Right::Publish] {
            if !r.covers(right) {
                continue;
            }
            let key = (tag, r.subject, right as u8);
            if self
                .revoked
                .get(&key)
                .is_none_or(|old| old.version < r.version)
            {
                self.pre(RowKey::Revoked(key));
                self.changes.push(|| Change::Revoked(key, Some(r.clone())));
                replaced.extend(self.revoked.insert(key, r.clone()));
                newer = true;
            }
        }
        if !newer {
            return Ok(false);
        }
        // A record's dedup key stands for holding it: one replaced under
        // every right it was held for is forgotten with it, so the entries
        // kept for records taken from neighbors never outnumber the
        // records held.
        for old in replaced {
            if !self.holds_revocation(tag, &old) {
                self.forget_record_seen(env.crypto(), &old);
            }
        }
        env.metrics().revocations_applied += 1;
        env.revocation_applied(r.subject, r.version);
        // Capabilities it voids are no longer worth caching.
        self.sweep_caps();
        let up = self.upstream(tag);
        self.pre(RowKey::Tree(tag));
        if r.covers(Right::Subscribe)
            && let Some(t) = self.trees.get_mut(&tag)
        {
            let gone: Vec<Branch> = t
                .caps
                .iter()
                // Not a member re-authorized with a newer capability.
                .filter(|(_, c)| c.member && c.cap.node == r.subject && c.cap.version <= r.version)
                .map(|(k, _)| *k)
                .collect();
            for b in &gone {
                t.remove_branch(b);
            }
            if !gone.is_empty() {
                self.log_tree(tag);
            }
            for b in gone {
                if up != Some(b) {
                    env.branch_closed(b, tag);
                }
            }
        }
        Ok(true)
    }

    /// The revocations this node holds for `tag`, in key order (subject,
    /// then right).
    fn group_revoked(
        &self,
        tag: GroupTag,
    ) -> impl Iterator<Item = (&(GroupTag, NodeId, u8), &Revocation)> {
        self.revoked
            .range((tag, NodeId([0; 16]), 0)..=(tag, NodeId([0xff; 16]), u8::MAX))
    }

    /// Short digest of the revocations this node holds for `tag` (sent in
    /// joins so an upstream can tell a branch is missing some).
    fn revocation_digest(&self, tag: GroupTag) -> [u8; 4] {
        revocation_digest(
            self.group_revoked(tag)
                .map(|((_, subject, right), r)| (*subject, *right, r.version)),
        )
    }

    /// Send every revocation this node holds for `tag` down one branch.
    /// `sync`: ask the receiver to answer with its own set (it may hold
    /// revocations we missed); answers don't ask back. Holding none, a
    /// sync request goes with an empty payload: it only asks.
    fn send_revocations(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        peer: NodeId,
        sync: bool,
    ) -> Result<()> {
        // A record covering both rights is held under both, next to each
        // other: sent once.
        let mut revs: Vec<&Revocation> = self.group_revoked(tag).map(|(_, r)| r).collect();
        revs.dedup();
        let mut revs: Vec<Option<Revocation>> = revs.into_iter().cloned().map(Some).collect();
        if sync && revs.is_empty() {
            revs.push(None);
        }
        for r in revs {
            if self
                .send_record(env, tag, peer, r.as_ref(), sync)?
                .is_some()
            {
                // Retried when the neighbor is heard again.
                let now = env.now();
                self.retention.catch_up_from(&mut self.changes, peer, now);
            }
        }
        Ok(())
    }

    /// Send one revocation record (`r`, none only in a sync request) to
    /// neighbor `peer` as a resend (spec/net.md, Revoke, "Resends"); `sync`
    /// asks for the receiver's records back. What the link refused, if it
    /// did.
    fn send_record(
        &mut self,
        env: &mut impl Env,
        tag: GroupTag,
        peer: NodeId,
        r: Option<&Revocation>,
        sync: bool,
    ) -> Result<Option<TxRefusal>> {
        let id = MsgId(hash(&[
            b"revmsg",
            &r.map(Revocation::encode).unwrap_or_default(),
        ]));
        let m = NetMessage {
            id,
            kind: Kind::Revoke,
            src: self.id,
            dest: Dest::Group(tag),
            hop_limit: env.config().hop_limit,
            hops: 1,
            router_join: false,
            age_ms: 0,
            // A sync request is hop-local; a plain resend carries the
            // record across the tree.
            lifetime_s: if sync {
                HOP_LOCAL_LIFETIME_S
            } else {
                lifetime(env)
            },
            priority: if sync { SYNC } else { 2 },
            cap: None,
            cap_ref: None,
            payload: r.map(Revocation::encode).unwrap_or_default(),
            auth: None,
        };
        // A sync request must never be mistaken for one seen before
        // (it asks for an answer): fresh id. Plain resends keep the
        // record's id, so a node that already applied it drops it.
        let id = if sync { self.new_id(env) } else { id };
        let mut m = NetMessage { id, ..m };
        authenticate(env, &mut m);
        Ok(self.send_one(env, peer, m.encode()?, Class::Security))
    }

    /// A join from neighbor `from` (`bytes`) was refused as revoked
    /// ([`Refusal::Revoked`]): send it the record that covers the join's
    /// capability, as a sync request (spec/net.md, Subscribe, "Refused as
    /// revoked"): its fresh id gets it past the link's memory of having
    /// delivered the record before, so a relay that dropped the group's
    /// revocations learns it again. The refusal itself changes
    /// nothing, so a driver calls this after it, as a step of its own. A
    /// no-op for anything else; a record the link refuses isn't retried
    /// (the joiner's next join is answered again).
    pub fn answer_revoked_join(
        &mut self,
        env: &mut impl Env,
        from: NodeId,
        bytes: &[u8],
    ) -> Result<()> {
        let Ok(m) = self.decode_own(env.crypto(), bytes) else {
            return Ok(());
        };
        let (Kind::Subscribe, Dest::Group(tag)) = (m.kind, m.dest) else {
            return Ok(());
        };
        let Some(c) = m.cap.or_else(|| m.cap_ref.and_then(|r| self.held_cap(r))) else {
            return Ok(());
        };
        let Some(r) = self
            .revoked
            .get(&(tag, c.node, Right::Subscribe as u8))
            .filter(|_| m.src == from && self.is_revoked(tag, &c, Right::Subscribe))
        else {
            return Ok(());
        };
        let r = r.clone();
        self.send_record(env, tag, from, Some(&r), true)?;
        Ok(())
    }

    /// As the origination node, revoke `r.subject` from the network
    /// (spec/net.md, Network revocation): keep the record and send it to
    /// every neighbor. Refused unless the record is valid in this node's
    /// network, new, and fits ([`MAX_NET_REVOCATIONS`]).
    pub fn revoke_node(&mut self, env: &mut impl Env, r: NetRevocation) -> Result<()> {
        let origination = env
            .origination()
            .ok_or_else(|| anyhow::anyhow!("this node belongs to no network"))?;
        ensure!(
            !self.net_revoked.contains_key(&r.subject),
            "{:?} is already revoked from the network",
            r.subject
        );
        ensure!(
            r.valid_with(env.crypto(), &origination),
            "only the origination node may revoke a node from the network, and not itself"
        );
        ensure!(
            self.net_revoked.len() < MAX_NET_REVOCATIONS,
            "network revocation limit reached ({MAX_NET_REVOCATIONS} records): the network \
             needs re-rooting"
        );
        // A neighbor's copy coming back is a duplicate.
        let m = self.net_record_msg(env, &r);
        self.put_seen(key_of(env, &m), seen_of(&m, env.now()));
        self.apply_net_revocation(env, r, None)
    }

    /// Keep network revocation record `r` (new to this node) and send it to
    /// every neighbor that is up but `from`, which it came from. A
    /// neighbor that isn't up, or whose queue refuses it, gets it when its
    /// link comes up next: the digests then differ
    /// ([`NetNode::send_net_revocations`]).
    fn apply_net_revocation(
        &mut self,
        env: &mut impl Env,
        r: NetRevocation,
        from: Option<NodeId>,
    ) -> Result<()> {
        let subject = r.subject;
        let record = r.clone();
        self.pre(RowKey::NetRevoked(subject));
        self.changes
            .push(|| Change::NetRevoked(subject, Some(r.clone())));
        self.net_revoked.insert(subject, r);
        env.net_revoked(subject);
        // Routes to or through it go (spec/net.md, Routing, Revocation).
        if let Some(t) = &mut self.routing {
            let changes = t.drop_node(subject, env.now());
            self.route_changes(env, changes)?;
        }
        let peers: Vec<NodeId> = self
            .paths
            .keys()
            .copied()
            .filter(|p| Some(*p) != from && self.reachable(*p))
            .collect();
        for p in peers {
            self.send_net_record(env, p, &record)?;
        }
        Ok(())
    }

    /// The message that carries network revocation `record` from this
    /// node to a neighbor (spec/net.md, Network revocation, "Spread").
    fn net_record_msg(&self, env: &impl Env, record: &NetRevocation) -> NetMessage {
        let mut m = NetMessage {
            id: net_revocation_id(&record.encode()),
            kind: Kind::NetRevoke,
            src: self.id,
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: lifetime(env),
            priority: 2,
            cap: None,
            cap_ref: None,
            payload: record.encode(),
            auth: None,
        };
        authenticate(env, &mut m);
        m
    }

    /// Send network revocation `record` to neighbor `peer`. A refusal by
    /// its queue is repaired at the next link-up's digest comparison.
    fn send_net_record(
        &mut self,
        env: &mut impl Env,
        peer: NodeId,
        record: &NetRevocation,
    ) -> Result<()> {
        let m = self.net_record_msg(env, record);
        self.send_one(env, peer, m.encode()?, Class::Security);
        Ok(())
    }

    /// The digest of the network revocation records this node holds
    /// ([`net_revocation_digest`]), sent in a link's credential exchange.
    pub fn net_revocation_digest(&self) -> [u8; 4] {
        net_revocation_digest(self.net_revoked.keys())
    }

    /// Send every network revocation record this node holds to neighbor
    /// `peer`: its link came up with a digest other than ours (spec/net.md,
    /// Connection).
    pub fn send_net_revocations(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let records: Vec<NetRevocation> = self.net_revoked.values().cloned().collect();
        for r in &records {
            self.send_net_record(env, peer, r)?;
        }
        Ok(())
    }

    /// The next-hop neighbor for unicast `m` arriving from neighbor `from`
    /// (`None`: this node originates it), or why it can't be passed on.
    /// Decides without changing anything but counters, so a relay can
    /// refuse before it commits.
    fn unicast_next_hop(
        &self,
        env: &mut impl Env,
        m: &NetMessage,
        from: Option<NodeId>,
    ) -> Result<NodeId, IngressOutcome> {
        let Dest::Node(dest) = m.dest else {
            unreachable!()
        };
        if from.is_some() && m.hops.saturating_add(1) >= m.hop_limit {
            return Err(refuse(env, Refusal::HopLimit));
        }
        let Some(next) = self.route(dest) else {
            env.metrics().hop_failures += 1;
            return Err(defer(env, Defer::NoRoute));
        };
        if from == Some(next) {
            // Split horizon: never back to the neighbor it came from, over
            // any link. The routes disagree, which is transient: the
            // sender keeps it.
            env.metrics().split_horizon += 1;
            return Err(defer(env, Defer::NoRoute));
        }
        Ok(next)
    }

    /// Pass unicast `m` on. A relay (`from` set) whose next hop refuses it
    /// answers [`Defer::NextHopFull`] ([`Refusal::TooLarge`] if it never
    /// would take it): the previous hop keeps custody, and the caller
    /// undoes what it recorded. At the origin (where room was checked
    /// before anything was recorded) the hop failure is handled here.
    fn forward_unicast(
        &mut self,
        env: &mut impl Env,
        mut m: NetMessage,
        from: Option<NodeId>,
    ) -> Result<IngressOutcome> {
        let next = match self.unicast_next_hop(env, &m, from) {
            Ok(h) => h,
            Err(o) => return Ok(o),
        };
        if from.is_some() {
            m.hops += 1;
        }
        let bytes = m.encode()?;
        let Some(why) = self.send_one(env, next, bytes.clone(), Class::Data) else {
            return Ok(IngressOutcome::Accepted);
        };
        if from.is_none() {
            self.tx_refused(env, next, &bytes, why, false);
        }
        Ok(match why {
            TxRefusal::TooLarge => refuse(env, Refusal::TooLarge),
            TxRefusal::Full | TxRefusal::Down => defer(env, Defer::NextHopFull),
        })
    }

    /// The capability check (spec/net.md, "Capabilities on the way"):
    /// group data needs the publisher's publish capability; every join a
    /// subscribe capability, held by its source on a member join and by
    /// any member below on a router join. Joins are hop-local, so every
    /// policy but `None` checks them.
    fn authorized(&self, env: &impl Env, m: &NetMessage) -> Authz {
        #[cfg(feature = "modelled")]
        if env.admit_unauthorized() {
            return Authz::Ok;
        }
        let (right, tag) = match (m.kind, m.dest) {
            (Kind::Subscribe, Dest::Group(t)) => (Right::Subscribe, t),
            (Kind::Data, Dest::Group(t)) => (Right::Publish, t),
            _ => return Authz::Ok,
        };
        let judge = |c: &Capability| {
            if !self.cap_valid(env.crypto(), m, c) {
                Authz::Denied
            } else if self.is_revoked(tag, c, right) {
                Authz::Revoked
            } else {
                Authz::Ok
            }
        };
        let by_cap_or_ref = || match (&m.cap, &m.cap_ref) {
            (Some(c), _) => judge(c),
            (None, Some(r)) => self.verified.get(r).map_or(Authz::UnknownRef, judge),
            (None, None) => Authz::Denied,
        };
        let check = match env.config().caps {
            CapPolicy::None => return Authz::Ok,
            CapPolicy::CachedRef => return by_cap_or_ref(),
            _ if right == Right::Subscribe => return by_cap_or_ref(),
            CapPolicy::EveryHop => true,
            // Hops > 0 without a cap: stripped by an upstream router that
            // already checked it (trusted, authenticated hop link).
            CapPolicy::FirstHop => m.cap.is_some() || m.hops == 0,
        };
        if !check {
            return Authz::Ok;
        }
        m.cap.as_ref().map_or(Authz::Denied, judge)
    }

    /// Whether a revocation for `subject` in `tag` can be stored: at most
    /// [`MAX_REVOCATIONS_PER_GROUP`] subjects per group (a protocol
    /// constant, the same on every node). A newer record for a subject
    /// already revoked always fits (it replaces it). Which groups hold
    /// revocations at all is decided at ingress: only those this node
    /// carries (spec/net.md, Revoke, "Storage").
    fn revocation_fits(&self, tag: GroupTag, subject: NodeId) -> bool {
        let subjects: BTreeSet<NodeId> = self.group_revoked(tag).map(|((_, s, _), _)| *s).collect();
        subjects.contains(&subject) || subjects.len() < MAX_REVOCATIONS_PER_GROUP
    }

    /// Whether this node administers `tag`: the revocations it holds for
    /// the group are signed with its own key. The admin applies each one
    /// it issues before sending it, so an admin that has revoked anything
    /// holds a record; one that hasn't has nothing to keep.
    fn administers(&self, env: &impl Env, tag: GroupTag) -> bool {
        let me = env.signer().public();
        self.group_revoked(tag)
            .next()
            .is_some_and(|(_, r)| r.admin_pub == me)
    }

    /// Leave `tag`'s tree: prune upstream, drop the tree, and drop the
    /// group's revocations unless this node administers the group (a later
    /// join gets them back through the digest). Called wherever a tree
    /// ends: the node is left with no branch and no local member
    /// (spec/net.md, Prune; Revoke, "Storage").
    fn drop_tree(&mut self, env: &mut impl Env, tag: GroupTag) -> Result<()> {
        if self.up
            && let Some(up) = self.upstream(tag)
            && self.reachable(up)
        {
            self.send_prune(env, tag, up)?;
        }
        // Cut off from every candidate root: they are still asked for at
        // each link-up until one announce period lapses (spec/net.md, Routing,
        // Seqno requests, When). Bounded per originator (`MAX_SOUGHT_PER_PEER`)
        // and globally (`max_trees`) so one hostile neighbor's Subscribe/Prune
        // churn cannot evict honest dropped trees or grow memory unboundedly.
        let origin = self.tree_origin.remove(&tag);
        if let Some(root) = self.current_root(tag)
            && !self.trees[&tag].roots.contains(&root)
        {
            let now = env.now();
            self.sought_roots.retain(|_, (_, exp, _)| now < *exp);
            let cap = env.config().max_trees;
            if cap > 0 {
                let peer_cap = MAX_SOUGHT_PER_PEER.min((cap / 2).max(1));
                if !self.sought_roots.contains_key(&tag) {
                    if let Some(peer) = origin {
                        let peer_count = self
                            .sought_roots
                            .values()
                            .filter(|(_, _, o)| *o == Some(peer))
                            .count();
                        if peer_count >= peer_cap
                            && let Some(evict) = self
                                .sought_roots
                                .iter()
                                .filter(|(_, (_, _, o))| *o == Some(peer))
                                .min_by_key(|(_, (_, exp, _))| *exp)
                                .map(|(t, _)| *t)
                        {
                            self.sought_roots.remove(&evict);
                        }
                    }
                    if self.sought_roots.len() >= cap {
                        // Evict from the heaviest originator (tie-broken by
                        // oldest expiry) so a single heavy peer cannot evict an
                        // honest peer's sole entry.
                        let mut counts: BTreeMap<Option<NodeId>, usize> = BTreeMap::new();
                        for (_, _, o) in self.sought_roots.values() {
                            *counts.entry(*o).or_default() += 1;
                        }
                        if let Some(evict) = self
                            .sought_roots
                            .iter()
                            .min_by_key(|(_, (_, exp, o))| (std::cmp::Reverse(counts[o]), *exp))
                            .map(|(t, _)| *t)
                        {
                            self.sought_roots.remove(&evict);
                        }
                    }
                }
                let exp = now.saturating_add(us(env.config().announce_s * 1000.0));
                self.sought_roots
                    .insert(tag, (self.trees[&tag].roots.clone(), exp, origin));
            }
        }
        self.pre(RowKey::Tree(tag));
        self.trees.remove(&tag);
        self.log_tree(tag);
        if self.administers(env, tag) {
            return Ok(());
        }
        let gone: Vec<_> = self.group_revoked(tag).map(|(k, _)| *k).collect();
        if gone.is_empty() {
            return Ok(());
        }
        for k in gone {
            self.pre(RowKey::Revoked(k));
            if let Some(r) = self.revoked.remove(&k) {
                // A record's dedup key stands for holding it: forgotten
                // with it, so a resend after a later join is taken again.
                self.forget_record_seen(env.crypto(), &r);
            }
            self.changes.push(|| Change::Revoked(k, None));
        }
        env.metrics().revocations_evicted += 1;
        env.revocations_evicted(tag);
        Ok(())
    }

    /// Drop `tag`'s tree if this node is left with no branch and no local
    /// member ([`NetNode::drop_tree`]).
    fn drop_tree_if_empty(&mut self, env: &mut impl Env, tag: GroupTag) -> Result<()> {
        if self
            .trees
            .get(&tag)
            .is_some_and(|t| !t.local && t.down.is_empty())
        {
            self.drop_tree(env, tag)?;
        }
        Ok(())
    }

    /// Whether a held copy of `m` lost its authority since it was taken:
    /// its source is revoked from the network, or the publish capability
    /// it carries (or references) is revoked. Replays drop such a copy rather than offer it on (spec/net.md, Custody).
    fn copy_revoked(&self, m: &NetMessage) -> bool {
        if self.net_revoked.contains_key(&m.src) {
            return true;
        }
        let (Kind::Data, Dest::Group(tag)) = (m.kind, m.dest) else {
            return false;
        };
        m.cap
            .clone()
            .or_else(|| m.cap_ref.and_then(|r| self.held_cap(r)))
            .is_some_and(|c| self.is_revoked(tag, &c, Right::Publish))
    }

    /// Whether this node knows a revocation voiding capability `c`.
    pub fn is_revoked(&self, tag: GroupTag, c: &Capability, right: Right) -> bool {
        self.revoked
            .get(&(tag, c.node, right as u8))
            .is_some_and(|r| c.version <= r.version)
    }

    /// Whether `c` is valid for `m`: [`cap_binds`] it, and signed by the
    /// group's admin. The signature is verified only if `c` isn't
    /// byte-identical to one this node already verified (CachedRef's
    /// cache, [`Self::verified`]); revocation is checked apart
    /// ([`Self::is_revoked`]).
    fn cap_valid(&self, crypto: &dyn Crypto, m: &NetMessage, c: &Capability) -> bool {
        cap_binds(m, c) && (self.verified.get(&c.reference()) == Some(c) || c.signed(crypto))
    }

    /// CachedRef: remember a full capability as soon as the message is
    /// reassembled (the ACK that tells the sender we have it goes out
    /// before the deferred relay).
    pub fn cache_capability(&mut self, env: &impl Env, msg: &[u8]) {
        if env.config().caps != CapPolicy::CachedRef {
            return;
        }
        if let Ok(m) = NetMessage::decode(msg, env.crypto())
            && let Some(c) = &m.cap
            && self.cap_valid(env.crypto(), &m, c)
        {
            let pub_key = (!NetMessage::pub_omitted(msg))
                .then(|| Self::verified_pub_for(c, &m))
                .flatten();
            self.put_verified(c, pub_key);
        }
    }

    /// A complete network message arrived over a stream link from
    /// neighbor `from` (the node id its handshake proved).
    pub fn deliver_net(
        &mut self,
        env: &mut impl Env,
        from: NodeId,
        bytes: &[u8],
    ) -> Result<IngressOutcome> {
        self.ingress(env, Via::Stream(from), bytes)
    }

    /// Whether a newly accepted datagram message shows its bound neighbor
    /// active on that path (spec/link.md, Earlier boot epochs and replay
    /// window). A LinkHello is credited by its own bind. An announce counts
    /// only when the neighbor originated it: one it passes on is someone
    /// else's signed message, and so is this node's own heard back.
    pub fn fresh_datagram(&self, d: Datagram, m: &NetMessage) -> bool {
        let Some(from) = d.from else { return false };
        match m.kind {
            Kind::LinkHello => false,
            Kind::Announce => m.src == from && from != self.id,
            _ => true,
        }
    }

    /// A complete network message arrived over a datagram link, in the
    /// transfer `d` names. It is the only way a LinkHello is taken: one that passes binds its
    /// address ([`Env::bound`]). Anything else must come from a bound
    /// address (`d.from`); the link layer ignores frames from others
    /// (spec/link.md, Unbound addresses), so one that doesn't is an error.
    pub fn deliver_datagram(
        &mut self,
        env: &mut impl Env,
        d: Datagram,
        bytes: &[u8],
    ) -> Result<IngressOutcome> {
        self.ingress(env, Via::Datagram(d), bytes)
    }

    /// Build this node's LinkHello for datagram link interface address
    /// `addr` at boot epoch `boot`, with its credential `chain` (its own
    /// first; empty for the origination node): signed, with a fresh
    /// message id, so a neighbor that already took an earlier one takes
    /// this one too (spec/net.md, LinkHello).
    pub fn link_hello(
        &self,
        env: &mut impl Env,
        addr: Addr,
        boot: u16,
        chain: &[Credential],
    ) -> Result<Vec<u8>> {
        let mut m = NetMessage {
            id: self.new_id(env),
            kind: Kind::LinkHello,
            src: self.id,
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: HOP_LOCAL_LIFETIME_S,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: LinkHello {
                addr,
                boot,
                chain: chain.to_vec(),
                digest: self.net_revocation_digest(),
            }
            .encode(),
            auth: None,
        };
        authenticate(env, &mut m);
        m.encode()
    }

    /// A complete network message arrived `via` a link (spec/net.md,
    /// Receiving).
    fn ingress(&mut self, env: &mut impl Env, via: Via, bytes: &[u8]) -> Result<IngressOutcome> {
        let Ok(mut m) = NetMessage::decode(bytes, env.crypto()) else {
            return Ok(refuse(env, Refusal::Malformed));
        };
        let datagram = match via {
            Via::Datagram(d) => Some(d),
            Via::Stream(_) => None,
        };
        // The neighbor it came from. A LinkHello's address may not be
        // bound yet: it speaks for its source, whose address it binds.
        let from = match via {
            Via::Stream(p) => p,
            Via::Datagram(Datagram { from: Some(p), .. }) => p,
            Via::Datagram(Datagram { from: None, .. }) if m.kind == Kind::LinkHello => m.src,
            Via::Datagram(Datagram { addr, .. }) => {
                anyhow::bail!("a {:?} from unbound address {addr}", m.kind)
            }
        };
        // If `src`, `dest`, and `auth.public` were omitted on a steady-state
        // `CompactRef` message, resolve all three from `verified` +
        // `verified_pubs` BEFORE dedup (`key_of`/`seen`) or signature checks;
        // on any cache miss, ask the sender for the full capability + key.
        if NetMessage::pub_omitted(bytes) {
            let Some(r) = m.cap_ref else {
                return Ok(refuse(env, Refusal::Malformed));
            };
            let Some(cap) = self.verified.get(&r) else {
                return Ok(refuse(env, Refusal::UnknownCapRef));
            };
            let Some(pub_key) = self.verified_pubs.get(&r).copied() else {
                return Ok(refuse(env, Refusal::UnknownCapRef));
            };
            if env.crypto().node_id_of(&pub_key) != cap.node {
                return Ok(refuse(env, Refusal::UnknownCapRef));
            }
            m.src = cap.node;
            m.dest = Dest::Group(cap.tag());
            if let Some(a) = &mut m.auth {
                a.public = pub_key;
            }
        }
        // A copy of contents already taken is a duplicate before any other
        // check: they were checked in full when first taken, and a
        // duplicate changes nothing but a later expiry (spec/net.md,
        // Receiving, step 1). The key of a revocation record comes from
        // its unverified bytes, which the digest then pins. Announces are
        // never recorded, so they compute neither.
        let recordable =
            (m.kind != Kind::Announce).then(|| (key_of(env, &m), seen_of(&m, env.now())));
        if let Some((key, this)) = recordable
            && self.seen.get(&key).is_some_and(|s| s.digest == this.digest)
        {
            self.pre(RowKey::Seen(key));
            let s = self.seen.get_mut(&key).expect("looked up above");
            // A copy may expire later than the first (a revocation re-sent
            // by another router, a younger copy over another path): keep
            // the later one. A record's resend carries a lifetime of its
            // own, unchecked here, so only one within the bound extends the
            // horizon (spec/net.md, Receiving, step 1).
            if this.expires > s.expires && lifetime_within_bound(env, &m) {
                s.expires = this.expires;
                let s = *s;
                self.changes.push(|| Change::Seen(key, Some(s)));
            }
            env.metrics().duplicates += 1;
            return Ok(IngressOutcome::Duplicate);
        }
        // An announce identical to the stored one in its signed fields and
        // signature needs no second check (spec/net.md, Routing, Table).
        let known = m.kind == Kind::Announce && self.routing.as_ref().is_some_and(|t| t.known(&m));
        if !known && !m.verify_source(env.crypto()) {
            return Ok(refuse(env, Refusal::Malformed));
        }
        // A source revoked from the network speaks for no one.
        if self.net_revoked.contains_key(&m.src) {
            return Ok(refuse(env, Refusal::Revoked));
        }
        // Both judged from the message alone: no clock is read, so a
        // receiver's clock can never destroy a message (spec/net.md, "Age").
        if m.expired() {
            return Ok(refuse(env, Refusal::Expired));
        }
        if !lifetime_within_bound(env, &m) {
            return Ok(refuse(env, Refusal::LifetimeTooLong));
        }
        // The destinations each kind travels to (spec/net.md, "Kinds").
        match (m.kind, m.dest) {
            (Kind::Data, Dest::Node(_) | Dest::Group(_))
            | (Kind::SeqnoRequest, Dest::Node(_))
            | (Kind::Subscribe | Kind::Prune | Kind::Revoke, Dest::Group(_))
            | (
                Kind::Announce | Kind::NetRevoke | Kind::LinkHello | Kind::Withdraw,
                Dest::Neighbors,
            ) => {}
            (_, Dest::Node(_)) => return Ok(refuse(env, Refusal::NotUnicast)),
            _ => return Ok(refuse(env, Refusal::Malformed)),
        }
        // The radio hop handshake: a stream link's own handshake proves
        // the neighbor (spec/net.md, LinkHello).
        if m.kind == Kind::LinkHello && datagram.is_none() {
            return Ok(refuse(env, Refusal::Malformed));
        }
        // An announce goes to the route table once its payload checks, and
        // nowhere else: no dedup state, no custody (spec/net.md, Receiving,
        // step 6).
        if m.kind == Kind::Announce {
            let Ok(a) = Announce::from_message(&m) else {
                return Ok(refuse(env, Refusal::Malformed));
            };
            // Gateway announces (`addr.is_some()`) require either the
            // network's origination key (with no gateway credential) or a
            // valid 70-byte compact `MAY_GATEWAY` credential issued by the
            // origination key (spec/net.md, Announce). An identical stored
            // announce (`known`) already passed verification; revocation of
            // `m.src` was checked above.
            if !known && a.addr.is_some() {
                let Some(origination) = env.origination() else {
                    return Ok(refuse(env, Refusal::Unauthorized));
                };
                let public = m.auth.as_ref().expect("signed").public;
                if public == origination {
                    if a.gateway_cred.is_some() {
                        return Ok(refuse(env, Refusal::Malformed));
                    }
                } else {
                    let Some(compact) = a.gateway_cred.as_ref() else {
                        return Ok(refuse(env, Refusal::Unauthorized));
                    };
                    if cred::check_gateway_compact(
                        env.crypto(),
                        compact,
                        &public,
                        &origination,
                        &|id| self.net_revoked.contains_key(&id),
                    )
                    .is_err()
                    {
                        return Ok(refuse(env, Refusal::Unauthorized));
                    }
                }
            }
            // A neighbor with an up stream link delivers announces and
            // withdrawals reliably and in-order over that stream; ignore
            // redundant slower datagram copies from the same neighbor so
            // reordering cannot clobber a fresher route (spec/net.md, Routing).
            if datagram.is_some() && self.has_stream_up(env, from) {
                return Ok(IngressOutcome::Accepted);
            }
            let now = env.now();
            let changes = self.table(env).take(from, &m, now)?;
            self.route_changes(env, changes)?;
            return Ok(IngressOutcome::Accepted);
        }
        // Hop-local control speaks only for the neighbor that sent it.
        let hop_local = matches!(m.kind, Kind::Subscribe | Kind::Prune | Kind::Withdraw)
            || (m.kind == Kind::Revoke && m.priority == SYNC);
        if hop_local && from != m.src {
            return Ok(refuse(env, Refusal::Unauthorized));
        }
        // A LinkHello speaks for the address and epoch it arrived from: a
        // recorded one binds only what its node signed, wherever replayed.
        let hello = match (m.kind, datagram) {
            (Kind::LinkHello, Some(d)) => {
                let public = m.auth.as_ref().expect("signed").public;
                let anchor = env.origination().unwrap_or([0; PUB_LEN]);
                let Ok(h) = LinkHello::decode(&m.payload, &public, &anchor) else {
                    return Ok(refuse(env, Refusal::Malformed));
                };
                if (h.addr, h.boot) != (d.addr, d.boot) {
                    return Ok(refuse(env, Refusal::Unauthorized));
                }
                Some((d, h))
            }
            _ => None,
        };
        match self.authorized(env, &m) {
            Authz::Ok => {}
            Authz::Denied => return Ok(refuse(env, Refusal::Unauthorized)),
            Authz::Revoked => return Ok(refuse(env, Refusal::Revoked)),
            Authz::UnknownRef => return Ok(refuse(env, Refusal::UnknownCapRef)),
        }
        // Validate kind-specific contents before the message can claim its
        // identity: nothing rejected here ever enters `seen`.
        let mut revocation = None;
        let mut net_revocation = None;
        let mut join_cap = None;
        let mut wanted = None;
        let mut withdraw_batch = None;
        match (m.kind, m.dest) {
            (Kind::Withdraw, _) => {
                let Ok(batch) = WithdrawBatch::decode(&m.payload) else {
                    return Ok(refuse(env, Refusal::Malformed));
                };
                withdraw_batch = Some(batch);
            }
            (Kind::NetRevoke, _) => {
                let Ok(r) = NetRevocation::decode(&m.payload) else {
                    return Ok(refuse(env, Refusal::Malformed));
                };
                // A node in no network checks against no anchor.
                let Some(origination) = env.origination() else {
                    return Ok(refuse(env, Refusal::Unauthorized));
                };
                if !r.valid_with(env.crypto(), &origination) {
                    return Ok(refuse(env, Refusal::Unauthorized));
                }
                // One signer: a valid record for a node id held is the one
                // held, which changes nothing.
                if !self.net_revoked.contains_key(&r.subject) {
                    if self.net_revoked.len() >= MAX_NET_REVOCATIONS {
                        return Ok(refuse(env, Refusal::RevocationLimit));
                    }
                    net_revocation = Some(r);
                }
            }
            (Kind::SeqnoRequest, _) => {
                let Ok(r) = SeqnoRequest::decode(&m.payload) else {
                    return Ok(refuse(env, Refusal::Malformed));
                };
                wanted = Some(r.seq);
            }
            (Kind::LinkHello, _) => {
                let (_, h) = hello.as_ref().expect("decoded above");
                let public = m.auth.as_ref().expect("signed").public;
                if cred::chain_ids(env.crypto(), &public, &h.chain)
                    .iter()
                    .any(|id| self.net_revoked.contains_key(id))
                {
                    return Ok(refuse(env, Refusal::Revoked));
                }
                // A node in no network admits no neighbor.
                let Some(origination) = env.origination() else {
                    return Ok(refuse(env, Refusal::Unauthorized));
                };
                if cred::check_chain(env.crypto(), &public, &h.chain, &origination, &|_| false)
                    .is_err()
                {
                    return Ok(refuse(env, Refusal::Unauthorized));
                }
            }
            (Kind::Subscribe, Dest::Group(tag)) => {
                if Subscribe::decode(&m.payload).is_err() {
                    return Ok(refuse(env, Refusal::Malformed));
                }
                // The capability the branch brings, which a router join of
                // ours may carry later. A reference was resolved by the
                // check above (unless no policy checks).
                join_cap = m
                    .cap
                    .clone()
                    .or_else(|| m.cap_ref.and_then(|r| self.held_cap(r)));
                if join_cap.is_none() {
                    return Ok(refuse(env, Refusal::UnknownCapRef));
                }
                let now = env.now();
                let branch = from;
                let has_branch = self
                    .trees
                    .get(&tag)
                    .is_some_and(|t| t.down.get(&branch).is_some_and(|e| *e >= now));
                let limited = (!self.trees.contains_key(&tag)
                    && self.trees.len() >= env.config().max_trees)
                    || (!has_branch
                        && self
                            .trees
                            .values()
                            .filter(|t| t.down.get(&branch).is_some_and(|e| *e >= now))
                            .count()
                            >= env.config().max_branches_per_neighbor);
                if limited {
                    // Capacity, not validity: retried by the sender.
                    return Ok(defer(env, Defer::StateFull));
                }
            }
            (Kind::Data, Dest::Group(tag))
                if !self.trees.contains_key(&tag) && !self.subs.contains_key(&tag) =>
            {
                // Not on this group's tree: don't consume it, so the
                // sender's copy (or another path's) still gets through. The
                // tree may be rejoining; a branch that really left is closed
                // by its prune or expiry at the sender.
                return Ok(defer(env, Defer::NotOnTree));
            }
            (Kind::Revoke, Dest::Group(tag)) => {
                // An empty sync request only asks (the codec takes an empty
                // payload only with priority 3).
                let r = if m.payload.is_empty() {
                    None
                } else {
                    let Ok(r) = Revocation::decode(&m.payload) else {
                        return Ok(refuse(env, Refusal::Malformed));
                    };
                    if !r.valid_with(env.crypto(), tag) {
                        return Ok(refuse(env, Refusal::Unauthorized));
                    }
                    Some(r)
                };
                // Only groups this node carries: their tree, or its own.
                // One it isn't on gets its revocations when it joins (the
                // join's digest syncs them then).
                if !self.trees.contains_key(&tag) && !self.administers(env, tag) {
                    return Ok(defer(env, Defer::NotOnTree));
                }
                if let Some(r) = &r
                    && !self.revocation_fits(tag, r.subject)
                {
                    return Ok(refuse(env, Refusal::RevocationLimit));
                }
                revocation = r;
            }
            _ => {}
        }
        // The same key with the same contents was answered at the top: a
        // key held here has other contents, which every step above passed.
        let (key, this) = recordable.expect("announces returned above");
        if self.seen.contains_key(&key) {
            return Ok(refuse(env, Refusal::Conflict));
        }
        // Everything that can refuse a new message is decided before it is
        // recorded: a refused or deferred message commits nothing.
        if let Dest::Node(d) = m.dest
            && m.kind == Kind::Data
            && d != self.id
            && let Err(o) = self.unicast_next_hop(env, &m, Some(from))
        {
            return Ok(o);
        }
        // Group data is taken if any branch can take it; a branch that
        // can't fails explicitly (see `branch_room`).
        if m.kind == Kind::Data && matches!(m.dest, Dest::Group(_)) {
            match self.branch_room(env, &m, Some(from))? {
                Onward::Takes => {}
                Onward::Full => return Ok(defer(env, Defer::NextHopFull)),
                Onward::TooLarge => return Ok(refuse(env, Refusal::TooLarge)),
            }
        }
        // Bound `seen` for `Kind::Data` globally, per `m.src`, and per ingress
        // neighbor `from` so one admitted peer cannot exhaust router RAM/SQLite
        // (even via synthetic `m.src` keys), while short-lived control
        // (`Subscribe`, `Prune`, `Withdraw`, `SeqnoRequest`, `LinkHello`) and
        // revocations remain unaffected.
        if m.kind == Kind::Data
            && (self.seen.len() >= MAX_SEEN
                || self.seen_count_for(key.src) >= MAX_SEEN_PER_SRC
                || self.seen_from_counts.get(&from).copied().unwrap_or(0) >= MAX_SEEN_PER_PEER)
        {
            return Ok(defer(env, Defer::StateFull));
        }
        // Only a capability `authorized` judged (group data or a join) is
        // cached: a cached one's signature is not verified again.
        if env.config().caps == CapPolicy::CachedRef
            && matches!(
                (m.kind, m.dest),
                (Kind::Data | Kind::Subscribe, Dest::Group(_))
            )
            && let Some(c) = &m.cap
        {
            let pub_key = Self::verified_pub_for(c, &m);
            self.put_verified(c, pub_key);
        }
        // A group revocation (not a sync, keyed as any message) is keyed
        // by its record, and that key stands for holding the record: it is
        // recorded below, only once the record is held. One that changes
        // nothing leaves no entry, so stale or superseded records can't
        // accumulate here.
        if revocation.is_none() || m.priority == SYNC {
            self.put_seen(key, this);
        }
        if m.kind == Kind::Data {
            self.record_seen_from(key, from);
        }
        match (m.kind, m.dest) {
            (Kind::Subscribe, Dest::Group(tag)) => {
                let Subscribe { roots, digest } = Subscribe::decode(&m.payload)?;
                let expires = env.now() + us(env.config().sub_expiry_s * 1000.0);
                self.pre(RowKey::Tree(tag));
                let creating = !self.trees.contains_key(&tag);
                if creating {
                    self.tree_origin.insert(tag, from);
                }
                let t = self.trees.entry(tag).or_insert(Tree {
                    roots,
                    local: false,
                    down: BTreeMap::new(),
                    joined_at: None,
                    up: None,
                    caps: BTreeMap::new(),
                });
                // New, or restored after its soft state had lapsed.
                let now = env.now();
                let was_leaf = t.local && !t.down.values().any(|e| *e >= now);
                let new_branch = t.down.insert(from, expires).is_none_or(|old| old < now);
                let cap = BranchCap {
                    cap: join_cap.expect("resolved above"),
                    member: !m.router_join,
                };
                t.caps.insert(from, cap);
                self.log_tree(tag);
                // Security first: a branch whose revocations differ from
                // ours (new, restored, or one that missed some) gets ours,
                // and is asked for any we lack.
                if digest != self.revocation_digest(tag) {
                    self.send_revocations(env, tag, from, true)?;
                }
                if new_branch {
                    // A new or restored branch gets the whole window (the
                    // link leaves out what the neighbor already accepted).
                    // The neighbor's catch-up cursor is left alone: it covers
                    // its other groups too, and is ended by the next
                    // catch-up.
                    let pending = env.in_flight_to(from);
                    self.replay_to(env, tag, from, 0, &pending)?;
                }
                if was_leaf && m.src != self.id {
                    // We now relay for others: re-join as a router at once,
                    // so upstream stops treating our branch as only ours.
                    self.send_join(env, tag, Class::Control)?;
                }
                let t = self.trees.get_mut(&tag).expect("tree");
                // Aggregate: a new branch joins upstream only if we haven't
                // recently (spec/net.md, Aggregation); a refresh from below
                // doesn't, our own refresh timer covers it.
                let half = us(env.config().sub_refresh_s * 500.0);
                let stale = t.joined_at.is_none_or(|j| env.now() >= j + half);
                if t.joined_at.is_none() || (new_branch && stale) {
                    self.send_join(env, tag, Class::Control)?;
                }
                self.ensure_refresh(env);
            }
            (Kind::Prune, Dest::Group(tag)) => {
                let is_up = self.upstream(tag) == Some(from);
                self.pre(RowKey::Tree(tag));
                let leave = match self.trees.get_mut(&tag) {
                    Some(t) => {
                        let removed = t.remove_branch(&from).is_some();
                        if removed && !is_up {
                            env.branch_closed(from, tag);
                        }
                        let leave = !t.local && t.down.is_empty();
                        if removed {
                            self.log_tree(tag);
                        }
                        leave
                    }
                    None => false,
                };
                if leave {
                    self.drop_tree(env, tag)?;
                }
            }
            (Kind::Revoke, Dest::Group(tag)) => {
                let sync = m.priority == SYNC;
                let applied = match revocation {
                    Some(r) => {
                        let applied = self.apply_revocation(env, tag, r.clone())?;
                        if !sync && (applied || self.holds_revocation(tag, &r)) {
                            self.put_seen(key, this);
                        }
                        applied
                    }
                    None => false,
                };
                if applied {
                    let mut f = m;
                    f.priority = 2;
                    self.forward_group(env, f, Some(from))?;
                    // Passed on first, while the tree still names its
                    // branches. If it took the last branch, leaving the
                    // tree then retires the group's queued revocations
                    // (`Env::revocations_evicted`), this copy included.
                    // Upstream almost always holds it already: it reached
                    // us from the subject's own branch only if the
                    // subject resent it.
                    self.drop_tree_if_empty(env, tag)?;
                }
                if sync {
                    // Answer a sync once per branch per minute with our set,
                    // so the other side learns what it missed.
                    let key = (tag, from);
                    let last = self.sync_replied.get(&key).copied();
                    if last.is_none_or(|l| env.now() >= l + SYNC_REPLY_EVERY) {
                        self.sync_replied_set(key, Some(env.now()));
                        self.send_revocations(env, tag, from, false)?;
                    }
                }
            }
            (Kind::Withdraw, _) => {
                let batch = withdraw_batch.expect("decoded above");
                if !(datagram.is_some() && self.has_stream_up(env, from)) {
                    let now = env.now();
                    let mut changes = Vec::new();
                    for (origin, seq) in batch.entries {
                        changes.extend(self.table(env).take_withdrawal(from, origin, seq, now));
                    }
                    self.route_changes(env, changes)?;
                }
            }
            (Kind::NetRevoke, _) => {
                if let Some(r) = net_revocation {
                    self.apply_net_revocation(env, r, Some(from))?;
                }
            }
            (Kind::LinkHello, _) => {
                let (d, h) = hello.expect("decoded above");
                let public = m.auth.as_ref().expect("signed").public;
                env.bound(
                    d.link,
                    Bound {
                        addr: h.addr,
                        boot: h.boot,
                        seq: d.seq,
                        hello_id: m.id,
                        node: m.src,
                        public,
                        chain: cred::chain_ids(env.crypto(), &public, &h.chain),
                        digest: h.digest,
                    },
                );
            }
            (Kind::SeqnoRequest, Dest::Node(target)) => {
                let wanted = wanted.expect("decoded above");
                self.seqno_request(env, m, target, wanted, via, from)?;
            }
            (Kind::Data, Dest::Group(tag)) => {
                // Valid group data from an active downstream branch refreshes
                // its soft-state expiry (throttled to half a refresh period
                // to avoid per-message row writes).
                let now = env.now();
                let branch_exp = now + us(env.config().sub_expiry_s * 1000.0);
                let half = us(env.config().sub_refresh_s * 500.0);
                let refresh_branch = self.trees.get(&tag).is_some_and(|t| {
                    t.down
                        .get(&from)
                        .is_some_and(|&old| old >= now && branch_exp > old.saturating_add(half))
                        && t.caps
                            .get(&from)
                            .is_some_and(|c| !self.is_revoked(tag, &c.cap, Right::Subscribe))
                });
                if refresh_branch {
                    self.pre(RowKey::Tree(tag));
                    if let Some(t) = self.trees.get_mut(&tag) {
                        t.down.insert(from, branch_exp);
                    }
                    self.log_tree(tag);
                }
                if self.subs.contains_key(&tag) {
                    let expires = m.expires_at(now);
                    env.deliver(m.id, m.src, m.dest, m.payload.clone(), expires);
                }
                self.forward_group(env, m, Some(from))?;
            }
            (Kind::Data, Dest::Node(d)) => {
                if d == self.id {
                    let expires = m.expires_at(env.now());
                    env.deliver(m.id, m.src, m.dest, m.payload, expires);
                } else {
                    // A relay takes a unicast message only if it can pass it
                    // on: otherwise the previous hop keeps it, and nothing
                    // stays recorded here.
                    let o = self.forward_unicast(env, m, Some(from))?;
                    if !o.commits() {
                        self.pre(RowKey::Seen(key));
                        self.seen.remove(&key);
                        self.changes.push(|| Change::Seen(key, None));
                        self.clear_seen_from(key);
                    }
                    return Ok(o);
                }
            }
            _ => {}
        }
        Ok(IngressOutcome::Accepted)
    }

    /// A hop transfer of `msg` to `peer` failed (or was refused).
    pub fn hop_failed(&mut self, env: &mut impl Env, peer: NodeId, msg: &[u8]) {
        let Ok(m) = self.decode_own(env.crypto(), msg) else {
            return;
        };
        if matches!(m.kind, Kind::Data | Kind::Revoke) && matches!(m.dest, Dest::Group(_)) {
            let key = key_of(env, &m);
            // The branch missed this message; first miss wins. Cached
            // copies were stored when the message was forwarded, which is
            // no later than now.
            let since = self.retention.replay_at(&key).unwrap_or(env.now());
            self.retention.catch_up_from(&mut self.changes, peer, since);
        }
        if m.kind == Kind::Subscribe
            && let Dest::Group(tag) = m.dest
        {
            // Soft state: retry the join soon rather than at the next refresh.
            let delay = us(env.rng().random_range(30_000.0..90_000.0));
            let at = env.now() + delay;
            env.schedule(at, Timer::Rejoin(tag));
            return;
        }
        env.metrics().hop_failures += 1;
    }

    /// Neighbor `peer` was heard (any frame, any path): note it and resend
    /// what its branch missed (revocations, replay). The driver then
    /// handles path revival.
    pub fn neighbor_heard(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        self.last_heard.insert(peer, env.now());
        self.catch_up(env, peer)
    }

    /// Resend what the branch to `peer` missed (revocations, replay from
    /// its first miss), if it is behind.
    fn catch_up(&mut self, env: &mut impl Env, peer: NodeId) -> Result<()> {
        let now = env.now();
        if let Some(since) = self.retention.take_catch_up(&mut self.changes, peer) {
            let tags: Vec<GroupTag> = self
                .trees
                .iter()
                .filter(|(_, t)| t.down.get(&peer).is_some_and(|e| *e >= now) || t.up == Some(peer))
                .map(|(k, _)| *k)
                .collect();
            // What is already on its way to this neighbor is not replayed
            // as well.
            let pending = env.in_flight_to(peer);
            // No live branch left (dropped while unreachable): the cursor
            // ends here, and a rejoin is a new branch.
            for tag in tags {
                self.send_revocations(env, tag, peer, false)?;
                self.replay_to(env, tag, peer, since, &pending)?;
            }
        }
        Ok(())
    }

    /// A neighbor refused `msg` for good: counted. Unlike
    /// [`NetNode::hop_failed`], the branch is not marked behind and a join
    /// is not retried early. The driver's scheduler remembers the refusal,
    /// so no path (replay, forwarding) offers it to that neighbor again.
    pub fn hop_rejected(&mut self, env: &mut impl Env) {
        env.metrics().hop_rejections += 1;
    }

    /// A neighbor durably accepted `msg` (real nodes): if it carried a full
    /// capability, the neighbor now has it cached.
    pub fn hop_accepted(&mut self, crypto: &dyn Crypto, peer: NodeId, msg: &[u8]) {
        if let Ok(m) = NetMessage::decode(msg, crypto)
            && let Some(c) = m.cap
        {
            self.put_cap_sent((peer, c.reference()));
        }
    }

    /// A neighbor rejected `msg`. If it carried only a capability reference
    /// (the neighbor lost or never had the capability or cached publisher
    /// key), forget that the neighbor has it and return the same message with
    /// the full capability and `F_PUB` to resend. `None` if there is nothing
    /// to repair.
    pub fn ref_rejected(
        &mut self,
        crypto: &dyn Crypto,
        peer: NodeId,
        msg: &[u8],
    ) -> Option<Vec<u8>> {
        let mut m = NetMessage::decode(msg, crypto).ok()?;
        let r = m.cap_ref?;
        self.forget_caps(peer);
        let cap = self.held_cap(r)?;
        if NetMessage::pub_omitted(msg) {
            m.src = cap.node;
            m.dest = Dest::Group(cap.tag());
            let pub_key = self
                .verified_pubs
                .get(&r)
                .copied()
                .or_else(|| (m.src == self.id).then_some(self.own_pub).flatten())
                .or_else(|| {
                    self.retention.msgs().values().find_map(|ret| {
                        ret.fwd.as_ref().and_then(|f| {
                            (f.src == m.src)
                                .then(|| f.auth.as_ref().map(|a| a.public))
                                .flatten()
                        })
                    })
                })?;
            if let Some(a) = &mut m.auth {
                a.public = pub_key;
            }
        }
        m.cap_ref = None;
        m.cap = Some(cap);
        m.encode().ok()
    }

    /// Periodic housekeeping: expire retained copies, old dedup entries
    /// and sync rate limits.
    pub fn sweep(&mut self, env: &mut impl Env) {
        self.retention.sweep_replay(env, &mut self.changes);
        let now = env.now();
        let slack = us(env.config().expiry_slack_s * 1000.0);
        // Forget a message only once any copy of it would be rejected as
        // expired anyway (with the slack for under-counted age), so dedup
        // never lapses early. Retained copies end at their message's
        // expiry (swept above), and each is covered by a dedup entry
        // lasting at least that long.
        let mut expired_seen = Vec::new();
        self.seen.retain(|k, s| {
            let keep = s.expires.saturating_add(slack) > now;
            if !keep {
                expired_seen.push(*k);
                self.changes
                    .before(RowKey::Seen(*k), || Change::Seen(*k, Some(*s)));
                self.changes.push(|| Change::Seen(*k, None));
            }
            keep
        });
        for k in expired_seen {
            self.clear_seen_from(k);
        }
        // An answer older than the rate-limit window no longer limits.
        let lapsed: Vec<_> = self
            .sync_replied
            .iter()
            .filter(|(_, l)| now >= **l + SYNC_REPLY_EVERY)
            .map(|(k, _)| *k)
            .collect();
        for k in lapsed {
            self.sync_replied_set(k, None);
        }
        self.sweep_caps();
    }

    /// Drop cached capabilities that can authorize nothing any more
    /// (voided by a revocation this node holds) unless a retained copy
    /// still names one, and acknowledgements of capabilities this node no
    /// longer holds.
    fn sweep_caps(&mut self) {
        let dead: Vec<[u8; 8]> = self
            .verified
            .iter()
            .filter(|(_, c)| !self.revoked.is_empty() && self.is_revoked(c.tag(), c, c.right))
            .map(|(r, _)| *r)
            .collect();
        if !dead.is_empty() {
            let pinned = self.pinned_refs();
            for r in dead.into_iter().filter(|r| !pinned.contains(r)) {
                self.drop_verified(r);
            }
        }
        let own: BTreeSet<[u8; 8]> = self.own_caps().map(Capability::reference).collect();
        let stale: Vec<_> = self
            .cap_sent
            .iter()
            .filter(|(_, r)| !self.verified.contains_key(r) && !own.contains(r))
            .copied()
            .collect();
        for k in stale {
            self.pre(RowKey::CapSent(k));
            self.cap_sent.remove(&k);
            self.changes.push(|| Change::CapSent(k, false));
        }
    }
}

/// The production build (no `modelled` feature): what a real node does.
#[cfg(all(test, not(feature = "modelled")))]
mod real_only_tests {
    use super::*;
    use crate::msg::{PUB_LEN, SIG_LEN};

    /// A neighbor.
    const P5: NodeId = NodeId([5; 16]);

    struct AnyKey;

    impl Crypto for AnyKey {
        fn verify(&self, _: &[u8; PUB_LEN], _: &[u8], _: &[u8], _: &[u8; SIG_LEN]) -> bool {
            true
        }
        fn node_id_of(&self, _: &[u8; PUB_LEN]) -> NodeId {
            NodeId::from_name("me")
        }
    }

    impl Signer for AnyKey {
        fn public(&self) -> [u8; PUB_LEN] {
            [1; PUB_LEN]
        }
        fn sign(&self, _: &[u8], _: &[u8]) -> [u8; SIG_LEN] {
            [2; SIG_LEN]
        }
    }

    /// A node with no live links.
    struct Isolated {
        cfg: Config,
        rng: rand::rngs::StdRng,
        metrics: Metrics,
        next: u64,
        sent: usize,
    }

    impl Env for Isolated {
        fn now(&self) -> Time {
            1_000 * SEC
        }
        fn config(&self) -> &Config {
            &self.cfg
        }
        fn rng(&mut self) -> &mut dyn RngCore {
            &mut self.rng
        }
        fn metrics(&mut self) -> &mut Metrics {
            &mut self.metrics
        }
        fn next_msg(&mut self) -> u64 {
            self.next += 1;
            self.next
        }
        fn transmit(
            &mut self,
            _: usize,
            _: Vec<Addr>,
            _: Vec<u8>,
            _: Class,
        ) -> Vec<(Addr, TxRefusal)> {
            self.sent += 1;
            Vec::new()
        }
        fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
            Vec::new()
        }
        fn is_stream(&self, _: usize) -> bool {
            false
        }
        fn in_flight_to(&self, _: NodeId) -> BTreeSet<MsgKey> {
            BTreeSet::new()
        }
        fn schedule(&mut self, _: Time, _: Timer) {}
        fn deliver(&mut self, _: MsgId, _: NodeId, _: Dest, _: Vec<u8>, _: Time) {}
        fn revocation_applied(&mut self, _: NodeId, _: u32) {}
        fn origination(&self) -> Option<[u8; PUB_LEN]> {
            None
        }
        fn crypto(&self) -> &dyn Crypto {
            &AnyKey
        }
        fn signer(&self) -> &dyn Signer {
            &AnyKey
        }
    }

    #[test]
    fn publishing_without_a_capability_is_refused_and_records_nothing() {
        let cfg = Config {
            caps: CapPolicy::CachedRef,
            ..Config::default()
        };
        let mut env = Isolated {
            cfg,
            rng: rand::SeedableRng::seed_from_u64(1),
            metrics: Metrics::default(),
            next: 0,
            sent: 0,
        };
        let me = NodeId::from_name("me");
        let mut n = NetNode::new("me".into(), me);
        let tag = GroupTag([7; 16]);
        // Subscribed, with a root elsewhere and no route to it: a message
        // would be cached for replay, owed up to the real tree.
        n.subscribe(&mut env, tag, vec![NodeId::from_name("root")], None)
            .unwrap();
        let before = env.next;
        let e = n.send_group(&mut env, tag, b"hello".to_vec()).unwrap_err();
        assert!(e.to_string().contains("no publish capability"), "{e}");
        assert!(n.seen.is_empty(), "nothing marked seen");
        assert!(n.retention.msgs().is_empty(), "nothing retained");
        assert!(n.retention.owed().is_empty(), "nothing owed");
        assert_eq!(env.next, before, "no message id used");
        assert_eq!(env.sent, 0);
    }
    fn isolated() -> Isolated {
        Isolated {
            cfg: Config {
                caps: CapPolicy::CachedRef,
                ..Config::default()
            },
            rng: rand::SeedableRng::seed_from_u64(1),
            metrics: Metrics::default(),
            next: 0,
            sent: 0,
        }
    }

    /// A publish capability for `holder` in group nonce 7.
    fn cap(holder: &str) -> Capability {
        Capability::issue_with(&AnyKey, 7, NodeId::from_name(holder), Right::Publish, 1)
    }

    fn removed(changes: &[Change]) -> (BTreeSet<[u8; 8]>, BTreeSet<(NodeId, [u8; 8])>) {
        let mut verified = BTreeSet::new();
        let mut sent = BTreeSet::new();
        for c in changes {
            match c {
                Change::Verified(r, None) => {
                    verified.insert(*r);
                }
                Change::CapSent(k, false) => {
                    sent.insert(*k);
                }
                _ => {}
            }
        }
        (verified, sent)
    }

    #[test]
    fn revoked_capabilities_are_evicted_with_their_acks() {
        let mut env = isolated();
        let mut n = NetNode::new("me".into(), NodeId::from_name("me"));
        n.record_changes();
        let (live, old, voided) = (cap("a"), cap("b"), cap("c"));
        for c in [&live, &old, &voided] {
            n.put_verified(c, None);
            n.put_cap_sent((P5, c.reference()));
        }
        // An acknowledgement of a capability this node never held.
        n.put_cap_sent((P5, [9; 8]));
        n.take_changes();

        n.sweep(&mut env);
        let (v, s) = removed(&n.take_changes());
        assert!(v.is_empty(), "a sweep ends no capability");
        assert_eq!(
            s,
            BTreeSet::from([(P5, [9; 8])]),
            "the ack for nothing held"
        );

        let r = Revocation::issue_with(&AnyKey, 7, NodeId::from_name("c"), &[Right::Publish], 1);
        assert!(n.apply_revocation(&mut env, voided.tag(), r).unwrap());
        let (v, s) = removed(&n.take_changes());
        assert_eq!(v, BTreeSet::from([voided.reference()]), "revoked at once");
        assert_eq!(s, BTreeSet::from([(P5, voided.reference())]));
        let kept = BTreeSet::from([live.reference(), old.reference()]);
        assert_eq!(n.verified.keys().copied().collect::<BTreeSet<_>>(), kept);
        assert_eq!(
            n.cap_sent,
            kept.iter().map(|r| (P5, *r)).collect::<BTreeSet<_>>()
        );
    }

    #[test]
    fn a_capability_a_retained_copy_names_stays_until_the_copy_goes() {
        let mut env = isolated();
        let mut n = NetNode::new("me".into(), NodeId::from_name("me"));
        let old = cap("b");
        n.put_verified(&old, None);
        let r = Revocation::issue_with(&AnyKey, 7, NodeId::from_name("b"), &[Right::Publish], 1);
        let m = NetMessage {
            id: MsgId([1; 8]),
            kind: Kind::Data,
            src: NodeId::from_name("b"),
            dest: Dest::Group(old.tag()),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 4000,
            priority: 0,
            cap: None,
            cap_ref: Some(old.reference()),
            payload: b"x".to_vec(),
            auth: None,
        };
        let key = MsgKey {
            src: m.src,
            id: m.id,
        };
        let kept = crate::retain::Retained {
            expires: m.expires_at(env.now()),
            fwd: Some(m),
            replay: None,
        };
        n.retention
            .revert(BTreeMap::from([(key, Some(kept))]), BTreeMap::new());
        assert!(n.apply_revocation(&mut env, old.tag(), r).unwrap());
        n.sweep(&mut env);
        assert!(n.verified.contains_key(&old.reference()), "pinned");
        n.retention
            .revert(BTreeMap::from([(key, None)]), BTreeMap::new());
        n.sweep(&mut env);
        assert!(n.verified.is_empty());
    }

    /// A kept copy is checked against revocations again when replayed: a
    /// revoked publisher's or network-revoked source's copy is no longer
    /// offered (spec/net.md, Custody).
    #[test]
    fn revoked_copies_are_not_replayed() {
        let mut env = isolated();
        let mut n = NetNode::new("me".into(), NodeId::from_name("me"));
        let tag = cap("a").tag();
        let msg = |src: &str, id: u8| {
            let mut m = NetMessage {
                id: MsgId([id; 8]),
                kind: Kind::Data,
                src: NodeId::from_name(src),
                dest: Dest::Group(tag),
                hop_limit: 8,
                hops: 1,
                router_join: false,
                age_ms: 0,
                lifetime_s: 4000,
                priority: 0,
                cap: Some(cap(src)),
                cap_ref: None,
                payload: b"x".to_vec(),
                auth: None,
            };
            m.sign(&AnyKey);
            m
        };
        // "a" stays live, "b" loses its publish capability, "c" is revoked
        // from the network.
        // "me" publishes under its own capability, which a copy may name
        // only by reference; it is revoked too.
        n.grant_publish(cap("me"));
        let mut own = msg("me", 4);
        own.cap_ref = own.cap.take().map(|c| c.reference());
        own.sign(&AnyKey);
        let msgs = [msg("a", 1), msg("b", 2), msg("c", 3), own];
        for m in &msgs {
            n.cache_for_replay(&mut env, tag, m, None).unwrap();
        }
        let r = Revocation::issue_with(&AnyKey, 7, NodeId::from_name("b"), &[Right::Publish], 1);
        assert!(n.apply_revocation(&mut env, tag, r).unwrap());
        let r = Revocation::issue_with(&AnyKey, 7, NodeId::from_name("me"), &[Right::Publish], 1);
        assert!(n.apply_revocation(&mut env, tag, r).unwrap());
        n.net_revoked.insert(
            NodeId::from_name("c"),
            NetRevocation::issue(&AnyKey, NodeId::from_name("c")),
        );

        n.replay_to(&mut env, tag, P5, 0, &BTreeSet::new()).unwrap();
        assert_eq!(env.metrics.replayed, 1, "only the live copy is replayed");
    }

    #[test]
    fn caches_are_capped() {
        let mut n = NetNode::new("me".into(), NodeId::from_name("me"));
        n.record_changes();
        for i in 0..MAX_VERIFIED as u32 {
            // Distinct capabilities by policy version.
            let c = Capability::issue_with(&AnyKey, 7, NodeId::from_name("a"), Right::Publish, i);
            n.put_verified(&c, None);
        }
        // The one with the lowest reference makes room.
        let first = *n.verified.keys().next().unwrap();
        let newer = cap("z");
        n.take_changes();
        n.put_verified(&newer, None);
        assert_eq!(n.verified.len(), MAX_VERIFIED);
        assert!(!n.verified.contains_key(&first));
        assert!(n.verified.contains_key(&newer.reference()));
        let (v, _) = removed(&n.take_changes());
        assert_eq!(v, BTreeSet::from([first]), "evicted as a row too");

        // Acks: the neighbor heard least recently makes room.
        n.last_heard.insert(NodeId([1; 16]), 5);
        n.last_heard.insert(NodeId([2; 16]), 9);
        for i in 0..MAX_CAP_SENT {
            let a = if i == 0 { 1 } else { 2 };
            n.put_cap_sent((NodeId([a; 16]), (i as u64).to_be_bytes()));
        }
        n.put_cap_sent((NodeId([3; 16]), [0xff; 8]));
        assert_eq!(n.cap_sent.len(), MAX_CAP_SENT);
        assert!(!n.cap_sent.contains(&(NodeId([1; 16]), 0u64.to_be_bytes())));
        assert!(n.cap_sent.contains(&(NodeId([3; 16]), [0xff; 8])));
    }

    /// Crypto test double whose public key encodes the node's 16-byte ID.
    struct IdCrypto;

    impl Crypto for IdCrypto {
        fn verify(&self, _: &[u8; PUB_LEN], _: &[u8], _: &[u8], _: &[u8; SIG_LEN]) -> bool {
            true
        }
        fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
            let mut id = [0u8; 16];
            id.copy_from_slice(&public[..16]);
            NodeId(id)
        }
    }

    struct IdSigner(NodeId);

    impl Signer for IdSigner {
        fn public(&self) -> [u8; PUB_LEN] {
            let mut p = [0u8; PUB_LEN];
            p[..16].copy_from_slice(&self.0.0);
            p
        }
        fn sign(&self, _: &[u8], _: &[u8]) -> [u8; SIG_LEN] {
            [2; SIG_LEN]
        }
    }

    /// Test environment with link 0 = stream (QUIC) and link 1 = datagram (LoRa).
    struct DualEnv {
        signer: IdSigner,
        cfg: Config,
        now: Time,
        rng: rand::rngs::StdRng,
        metrics: Metrics,
        next: u64,
        sent: Vec<(usize, Vec<Addr>, NetMessage)>,
        broadcasts: Vec<(usize, NetMessage)>,
        stream_announces: Vec<(NodeId, NodeId, NetMessage)>,
    }

    impl DualEnv {
        fn new(me: NodeId) -> Self {
            Self {
                signer: IdSigner(me),
                cfg: Config {
                    caps: CapPolicy::None,
                    ..Config::default()
                },
                now: 1_000 * SEC,
                rng: rand::SeedableRng::seed_from_u64(7),
                metrics: Metrics::default(),
                next: 0,
                sent: Vec::new(),
                broadcasts: Vec::new(),
                stream_announces: Vec::new(),
            }
        }
    }

    impl Env for DualEnv {
        fn now(&self) -> Time {
            self.now
        }
        fn config(&self) -> &Config {
            &self.cfg
        }
        fn rng(&mut self) -> &mut dyn RngCore {
            &mut self.rng
        }
        fn metrics(&mut self) -> &mut Metrics {
            &mut self.metrics
        }
        fn next_msg(&mut self) -> u64 {
            self.next += 1;
            self.next
        }
        fn transmit(
            &mut self,
            link: usize,
            rx: Vec<Addr>,
            bytes: Vec<u8>,
            _: Class,
        ) -> Vec<(Addr, TxRefusal)> {
            if let Ok(m) = NetMessage::decode(&bytes, &IdCrypto) {
                self.sent.push((link, rx, m));
            }
            Vec::new()
        }
        fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
            Vec::new()
        }
        fn is_stream(&self, link: usize) -> bool {
            link == 0
        }
        fn in_flight_to(&self, _: NodeId) -> BTreeSet<MsgKey> {
            BTreeSet::new()
        }
        fn schedule(&mut self, _: Time, _: Timer) {}
        fn deliver(&mut self, _: MsgId, _: NodeId, _: Dest, _: Vec<u8>, _: Time) {}
        fn revocation_applied(&mut self, _: NodeId, _: u32) {}
        fn origination(&self) -> Option<[u8; PUB_LEN]> {
            None
        }
        fn crypto(&self) -> &dyn Crypto {
            &IdCrypto
        }
        fn signer(&self) -> &dyn Signer {
            &self.signer
        }
        fn announce_to(&mut self, peer: NodeId, origin: NodeId, bytes: Vec<u8>, _: Time) {
            if let Ok(m) = NetMessage::decode(&bytes, &IdCrypto) {
                self.stream_announces.push((peer, origin, m));
            }
        }
        fn broadcast(&mut self, link: usize, bytes: Vec<u8>, _: Time) {
            if let Ok(m) = NetMessage::decode(&bytes, &IdCrypto) {
                self.broadcasts.push((link, m));
            }
        }
    }

    fn signed_announce(origin: NodeId, id: u8, seq: u64, metric: u32) -> NetMessage {
        let mut m = NetMessage {
            id: MsgId([id; 8]),
            kind: Kind::Announce,
            src: origin,
            dest: Dest::Neighbors,
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 2700,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Announce {
                seq,
                addr: None,
                services: Vec::new(),
                gateway_cred: None,
                metric,
            }
            .encode()
            .unwrap(),
            auth: None,
        };
        m.sign(&IdSigner(origin));
        m
    }

    fn signed_withdraw(from: NodeId, id: u8, origin: NodeId, seq: u64) -> NetMessage {
        let mut m = NetMessage {
            id: MsgId([id; 8]),
            kind: Kind::Withdraw,
            src: from,
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: HOP_LOCAL_LIFETIME_S,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: WithdrawBatch {
                entries: vec![(origin, seq)],
            }
            .encode()
            .unwrap(),
            auth: None,
        };
        m.sign(&IdSigner(from));
        m
    }

    #[test]
    fn only_a_neighbors_own_announce_credits_its_radio_path() {
        let me = NodeId::from_name("receiver");
        let peer = NodeId::from_name("neighbor");
        let other = NodeId::from_name("origin");
        let mut env = DualEnv::new(me);
        let mut n = NetNode::new("receiver".into(), me);
        for path in [(0, 1), (1, 2)] {
            n.path_up(&mut env, peer, path, 1).unwrap();
        }
        let d = Datagram {
            link: 1,
            addr: 2,
            boot: 1,
            seq: 9,
            from: Some(peer),
        };
        // A stream carried the announce first: the radio copy is still
        // accepted, and still shows the neighbor on the radio path.
        let msg = signed_announce(peer, 4, 7, 0);
        let bytes = msg.encode().unwrap();
        n.deliver_net(&mut env, peer, &bytes).unwrap();
        assert_eq!(
            n.deliver_datagram(&mut env, d, &bytes).unwrap(),
            IngressOutcome::Accepted
        );
        assert!(n.fresh_datagram(d, &msg));
        // A periodic announce keeps its sequence number and has a new id.
        assert!(n.fresh_datagram(d, &signed_announce(peer, 5, 7, 0)));
        // One the neighbor passes on, this node's own heard back, and
        // anything from an unbound address say nothing about the neighbor.
        assert!(!n.fresh_datagram(d, &signed_announce(other, 6, 3, 1)));
        assert!(!n.fresh_datagram(d, &signed_announce(me, 9, 9, 1)));
        assert!(!n.fresh_datagram(Datagram { from: None, ..d }, &msg));
    }

    #[test]
    fn dual_link_ignores_datagram_withdraw_and_announce_while_stream_is_up() {
        let pixel = NodeId::from_name("pixel");
        let home = NodeId::from_name("home");
        let emu = NodeId::from_name("emu");
        let mut env = DualEnv::new(pixel);
        let mut n = NetNode::new("pixel".into(), pixel);
        let tag = GroupTag([0x42; 16]);

        // Both QUIC (link 0) and LoRa (link 1) are up to `home`.
        n.path_up(&mut env, home, (0, 1), 1).unwrap();
        n.path_up(&mut env, home, (1, 2), 10).unwrap();
        n.neighbor_changed(&mut env, home).unwrap();

        // Learn route to `emu` over QUIC stream and subscribe to `emu`'s group.
        let ann = signed_announce(emu, 1, 5, 1).encode().unwrap();
        assert_eq!(
            n.deliver_net(&mut env, home, &ann).unwrap(),
            IngressOutcome::Accepted
        );
        assert_eq!(n.route(emu), Some(home));
        n.subscribe(&mut env, tag, vec![emu], None).unwrap();
        assert_eq!(n.upstream(tag), Some(home));
        env.sent.clear();

        // Delayed LoRa Withdraw at the same seq arrives from `home` -> ignored.
        let dg = Datagram {
            link: 1,
            addr: 2,
            boot: 1,
            seq: 0,
            from: Some(home),
        };
        let w = signed_withdraw(home, 2, emu, 5).encode().unwrap();
        assert_eq!(
            n.deliver_datagram(&mut env, dg, &w).unwrap(),
            IngressOutcome::Accepted
        );
        assert_eq!(
            n.route(emu),
            Some(home),
            "stale LoRa withdraw must not clobber live QUIC route"
        );
        assert_eq!(n.upstream(tag), Some(home));
        assert!(
            !env.sent.iter().any(|(_, _, m)| m.kind == Kind::Prune),
            "must not prune group tree on ignored LoRa withdraw"
        );

        // Delayed LoRa withdrawn Announce from `home` -> also ignored while QUIC is up.
        let stale_ann = signed_announce(emu, 3, 5, crate::msg::WITHDRAWN)
            .encode()
            .unwrap();
        assert_eq!(
            n.deliver_datagram(&mut env, dg, &stale_ann).unwrap(),
            IngressOutcome::Accepted
        );
        assert_eq!(n.route(emu), Some(home));

        // Once QUIC drops (only LoRa remains up), datagram Withdraw takes effect.
        n.path_down(&mut env, home, (0, 1)).unwrap();
        n.neighbor_changed(&mut env, home).unwrap();
        assert_eq!(n.route(emu), Some(home));
        let w2 = signed_withdraw(home, 4, emu, 5).encode().unwrap();
        assert_eq!(
            n.deliver_datagram(&mut env, dg, &w2).unwrap(),
            IngressOutcome::Accepted
        );
        assert_eq!(
            n.route(emu),
            None,
            "LoRa withdraw applies once stream is down"
        );
    }

    #[test]
    fn broadcast_withdraws_skips_datagram_when_all_neighbors_have_stream() {
        let home = NodeId::from_name("home");
        let pixel = NodeId::from_name("pixel");
        let emu = NodeId::from_name("emu");
        let lora_only = NodeId::from_name("lora-only");
        let mut env = DualEnv::new(home);
        let mut n = NetNode::new("home".into(), home);

        // `pixel` has both stream (link 0) and datagram (link 1); `emu` has stream (link 0).
        n.path_up(&mut env, pixel, (0, 1), 1).unwrap();
        n.path_up(&mut env, pixel, (1, 2), 10).unwrap();
        n.neighbor_changed(&mut env, pixel).unwrap();
        n.path_up(&mut env, emu, (0, 3), 1).unwrap();
        n.neighbor_changed(&mut env, emu).unwrap();

        let ann = signed_announce(emu, 10, 5, 0).encode().unwrap();
        n.deliver_net(&mut env, emu, &ann).unwrap();
        env.broadcasts.clear();
        env.stream_announces.clear();

        // Losing `emu` withdraws over stream to `pixel`, but skips LoRa broadcast
        // because `pixel` is already reached over an up stream link.
        n.path_down(&mut env, emu, (0, 3)).unwrap();
        n.neighbor_changed(&mut env, emu).unwrap();
        assert!(
            env.stream_announces.iter().any(|(p, o, m)| *p == pixel
                && *o == emu
                && m.announce_metric() == Some(crate::msg::WITHDRAWN)),
            "stream neighbor still receives withdrawal"
        );
        assert!(
            !env.broadcasts.iter().any(|(_, m)| m.kind == Kind::Withdraw),
            "redundant LoRa Withdraw skipped when every datagram neighbor has a stream"
        );

        // Now add a LoRa-only neighbor on link 1 and repeat: LoRa Withdraw IS broadcast.
        n.path_up(&mut env, lora_only, (1, 4), 10).unwrap();
        n.neighbor_changed(&mut env, lora_only).unwrap();
        n.path_up(&mut env, emu, (0, 3), 1).unwrap();
        n.neighbor_changed(&mut env, emu).unwrap();
        env.now += 70 * SEC;
        let ann2 = signed_announce(emu, 11, 6, 0).encode().unwrap();
        n.deliver_net(&mut env, emu, &ann2).unwrap();
        env.broadcasts.clear();

        n.path_down(&mut env, emu, (0, 3)).unwrap();
        n.neighbor_changed(&mut env, emu).unwrap();
        assert!(
            env.broadcasts
                .iter()
                .any(|(link, m)| *link == 1 && m.kind == Kind::Withdraw),
            "LoRa Withdraw is broadcast when a LoRa-only neighbor is present"
        );
    }

    #[test]
    fn send_group_asks_for_candidate_roots_when_cut_off() {
        let pixel = NodeId::from_name("pixel");
        let home = NodeId::from_name("home");
        let emu = NodeId::from_name("emu");
        let mut env = DualEnv::new(pixel);
        let mut n = NetNode::new("pixel".into(), pixel);
        let tag = GroupTag([0x55; 16]);

        n.path_up(&mut env, home, (0, 1), 1).unwrap();
        n.neighbor_changed(&mut env, home).unwrap();
        n.subscribe(&mut env, tag, vec![emu], None).unwrap();
        assert_eq!(n.route(emu), None);
        env.sent.clear();

        // Originating into a cut-off group sends a SeqnoRequest for candidate root `emu`.
        n.send_group(&mut env, tag, b"hello".to_vec()).unwrap();
        assert!(
            env.sent
                .iter()
                .any(|(_, _, m)| m.kind == Kind::SeqnoRequest && m.dest == Dest::Node(emu)),
            "expected SeqnoRequest for unreachable candidate root"
        );

        // Once a route to `emu` exists, send_group emits no SeqnoRequest.
        let ann = signed_announce(emu, 20, 1, 1).encode().unwrap();
        n.deliver_net(&mut env, home, &ann).unwrap();
        assert_eq!(n.route(emu), Some(home));
        env.sent.clear();
        env.now += 70 * SEC;
        n.send_group(&mut env, tag, b"connected".to_vec()).unwrap();
        assert!(
            !env.sent
                .iter()
                .any(|(_, _, m)| m.kind == Kind::SeqnoRequest),
            "no SeqnoRequest when a candidate root is reachable"
        );
    }
}

/// Network revocations, with real Ed25519.
#[cfg(test)]
#[path = "netrev_tests.rs"]
mod netrev_tests;
