//! The step engine: one input (a hop request, a hop reply, a timer, an
//! application request) runs the core against [`RealEnv`]; the step then
//! commits in memory, and the rows it changed, the scheduler's entry
//! changes and the inbox rows go to the store as one write (`sink`), or
//! nothing of the step survives in memory. What the step decided is held
//! ([`Engine::hold`]) and released, in order, once its batch is durable
//! ([`Engine::released`]). See the module docs of `daemon` for the
//! invariant and the rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use identity::NodeKey;
use link_sched::{self as ls, Quota, Scheduler};
use mesh_core::msg::{Crypto, Dest, Signer};
use mesh_core::{
    Addr, Bound, BranchFailure, Class, Config, Env, GroupTag, IngressOutcome, Metrics, MsgId,
    MsgKey, NetNode, NodeId, Path, SEC, Time, Timer, TxRefusal,
};
use radio_link::ReplyTo;
use rand::rngs::StdRng;

use super::links::Link;
use super::mailbox::{self, Mailbox};
use super::now_us;
use super::sink::Sink;
use crate::app::Response;
use crate::clock;
use crate::config::{NodeConfig, PeerId};
use crate::crypto::{Ed25519, KeySigner};
use crate::failpoint;
use crate::hop::HopReply;
use crate::hop::MAX_MESSAGE;
use crate::invite::EnrollResponse;
use crate::persist;
use crate::store::{Idem, IdemKey, InboxMeta, InboxRow, MailboxEntry, Store, SubApp};
use tokio::sync::oneshot;

/// Marks the error of a step that failed inside the core and was rolled
/// back (memory as committed): the input may be answered or dropped and
/// the daemon goes on. A failed rollback or a dirty core never carries it.
#[derive(Debug)]
pub(super) struct RolledBack;

impl std::fmt::Display for RolledBack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("step rolled back")
    }
}

/// The link scheduler: one queue per neighbor, whatever link reaches it
/// (the link is chosen at each poll, see `Daemon::dispatch`). Changed only through [`Sched::edit`] inside a step, which opens
/// the scheduler's undo journal until the step commits or rolls back.
pub(super) struct Sched {
    live: Scheduler<PeerId>,
    /// The open step ended an attempt in flight ([`Sched::complete`],
    /// [`Sched::retry_with`]). Such a step can't be rolled back: the undo
    /// would put the attempt back in flight while its `HopDone`, the only
    /// thing that ever ends it, has been consumed, so the entry would stall
    /// until a restart. See [`Sched::roll_back`].
    landed: bool,
}

impl Sched {
    pub(super) fn new(live: Scheduler<PeerId>) -> Self {
        Self {
            live,
            landed: false,
        }
    }

    /// End `attempt` with its reply, in the current step (which then can
    /// only commit; see [`Sched::landed`]).
    pub(super) fn complete(
        &mut self,
        attempt: ls::AttemptId,
        peer: &PeerId,
        reply: ls::Reply,
        now: Time,
    ) -> std::result::Result<(), ls::Error> {
        // An error ends nothing (the attempt is unknown or another peer's).
        self.edit().complete(attempt, peer, reply, now)?;
        self.landed = true;
        Ok(())
    }

    /// End `attempt` by re-encoding it, in the current step (as
    /// [`Sched::complete`]).
    pub(super) fn retry_with(
        &mut self,
        attempt: ls::AttemptId,
        peer: &PeerId,
        bytes: Vec<u8>,
        now: Time,
    ) -> std::result::Result<(), ls::Error> {
        self.edit().retry_with(attempt, peer, bytes, now)?;
        self.landed = true;
        Ok(())
    }

    pub(super) fn get(&self) -> &Scheduler<PeerId> {
        &self.live
    }

    /// The scheduler, to change in the current step.
    pub(super) fn edit(&mut self) -> &mut Scheduler<PeerId> {
        self.live.begin();
        &mut self.live
    }

    /// The scheduler, for changes outside any step that write no rows:
    /// starting attempts after a commit, and a link going down.
    pub(super) fn outside_step(&mut self) -> Result<&mut Scheduler<PeerId>> {
        ensure!(
            !self.live.in_step(),
            "a step changed the scheduler and neither committed nor rolled back"
        );
        Ok(&mut self.live)
    }

    /// Steps up to `seq` are durable: what they touched may be started.
    pub(super) fn durable(&mut self, seq: u64) {
        self.live.durable(seq);
    }

    /// The open step is committed in memory as step `seq`: what it
    /// touched waits for `seq` to be durable before it is started
    /// ([`Scheduler::commit_pending`]).
    fn committed(&mut self, seq: u64) {
        self.live.commit_pending(seq);
        self.landed = false;
    }

    /// Undo the open step. A step that ended an attempt in flight is
    /// refused with an error that is always fatal (it carries neither
    /// [`CommitFailed`] nor [`RolledBack`]): the daemon stops, and a
    /// restart rebuilds the scheduler from the committed rows with nothing
    /// in flight, so the entry is offered again. Every failure of such a
    /// step (`on_hop_done`) is fatal anyway; this makes it so by
    /// construction, not by the callers' handling.
    fn roll_back(&mut self) -> Result<()> {
        ensure!(
            !self.landed,
            "rolling back a step that ended an attempt in flight (its hop reply is consumed)"
        );
        self.live.roll_back();
        Ok(())
    }
}

/// Per-neighbor in-flight attempt cap for stream (QUIC) links in the daemon
/// scheduler, well within [`crate::quic::MAX_STREAMS`] (32). Datagram (radio)
/// interfaces still dispatch at most one transfer at a time via
/// `poll_one_with_peers` while the interface is free.
const STREAM_CONCURRENCY: usize = 8;

/// The scheduler's configuration from the node's: based on
/// [`ls::Config::for_node`], with [`STREAM_CONCURRENCY`] for pipelined QUIC
/// streams and the per-peer control cap the node's configuration may set.
pub(super) fn sched_config(cfg: &NodeConfig) -> Result<ls::Config> {
    let keep_done = cfg
        .keep_done_s
        .checked_mul(SEC)
        .ok_or_else(|| anyhow!("keep_done too large"))?;
    Ok(ls::Config {
        concurrency: STREAM_CONCURRENCY,
        max_control_groups: cfg.max_control_rows,
        ..ls::Config::for_node(&cfg.core, cfg.max_outbox_bytes, keep_done)
    })
}

/// The scheduler's request for `bytes` (a message the core encoded at
/// `now`, its age current then) to `peer` ([`ls::driver::request`]), no
/// larger than a hop: every link takes a message that size, so any of the
/// neighbor's links can carry what is queued for it.
fn request(
    peer: PeerId,
    origination: Option<NodeId>,
    bytes: Vec<u8>,
    compact: Option<(NodeId, GroupTag)>,
    now: Time,
) -> Result<ls::Request<PeerId>> {
    ensure!(bytes.len() <= MAX_MESSAGE, "message too large for a hop");
    Ok(ls::driver::request_hydrated(
        peer,
        &Ed25519,
        origination,
        bytes,
        compact,
        now,
    )?)
}

/// The link an attempt to `peer` with a queued message of `len` bytes goes
/// out on now: the first of the core's paths to it, cheapest first
/// ([`NetNode::paths_in_order`]), whose link the transport has up (`up`)
/// and takes that size ([`Link::takes`]). `None`: no link to the neighbor
/// that takes it is up, and what is queued for it waits.
pub(super) fn link_now(
    node: &NetNode,
    links: Links<'_>,
    peer: &PeerId,
    len: usize,
    up: impl Fn(usize) -> bool,
) -> Option<usize> {
    node.paths_in_order(NodeId(peer.0))
        .into_iter()
        .filter_map(|p| links.at(p))
        .find(|l| up(*l) && links.links[*l].takes(len))
}

/// An admission the scheduler refused in a step.
#[derive(Clone, Copy, Debug)]
struct Refused {
    peer: PeerId,
    /// The quota short of room; `None`: larger than the quota itself.
    quota: Option<Quota>,
    /// The group, if it was a join.
    join: Option<GroupTag>,
}

/// One application delivery the core made during a step.
pub(super) struct Delivered {
    /// The application it goes to ([`sort`]).
    pub app: String,
    pub(super) id: MsgId,
    pub(super) src: NodeId,
    /// The group it was published to; `None`: unicast to this node.
    group: Option<GroupTag>,
    pub payload: Vec<u8>,
    /// When it expires here (node clock).
    expires: Time,
    /// How this delivery arrived at the node (live hop metadata or mailbox).
    pub(super) meta: Option<crate::app::DeliveryMeta>,
}

impl Delivered {
    /// An entry of a `Batch` pulled for `tag` from `mailbox`, for `app`,
    /// expiring here at `expires` (spec/mailbox.md §6).
    pub(super) fn pulled(
        app: String,
        tag: GroupTag,
        mailbox: NodeId,
        e: MailboxEntry,
        expires: Time,
    ) -> Self {
        Self {
            app,
            id: e.msg_id,
            src: e.src,
            group: Some(tag),
            payload: e.payload,
            expires,
            meta: Some(crate::app::DeliveryMeta::Mailbox { mailbox }),
        }
    }

    /// Immediate authenticated ingress neighbor for a live unicast delivery.
    fn unicast_via(&self) -> Option<[u8; 16]> {
        if self.group.is_some() {
            return None;
        }
        self.meta
            .as_ref()
            .and_then(crate::app::DeliveryMeta::live_via)
    }
}

/// An effect a step decided that leaves the process: held until every
/// step applied before it was held is durable ([`Engine::hold`],
/// [`Engine::released`]), then carried out by the daemon in the order it
/// was held.
pub(super) enum Held {
    /// A hop reply to a neighbor.
    Hop(oneshot::Sender<HopReply>, HopReply),
    /// A datagram hop reply: the decision on the message the transfer
    /// brought, for its sender (a Reply frame) on core link `.0`. `.3` is true
    /// only when the core confirmed a cryptographically fresh acceptance (`B1`).
    Datagram(usize, ReplyTo, IngressOutcome, bool),
    /// A datagram broadcast delivery (non-LinkHello) on core link `.0` that
    /// passed signature verification and committed. `.3`: it is also fresh
    /// proof of the neighbor.
    DatagramVerified(usize, radio_link::TransferId, mesh_link::PeerId, bool),
    /// A LinkHello taken on core link `.0`: bind it in the link layer.
    Bind(usize, Bound),
    /// This node's LinkHello for core link `.0`, asked for by its task of
    /// generation `.1`, and when it expires.
    Hello(usize, u64, Vec<u8>, Time),
    /// An announce to broadcast on core link `.0`, and when it expires
    /// (spec/net.md, Routing, Carriage).
    Broadcast(usize, Vec<u8>, Time),
    /// An announce for stream neighbor `.0` from origin `.1`, and when it
    /// expires: it takes the (neighbor, origin) slot (`Daemon::announce_to`).
    Announce(NodeId, NodeId, Vec<u8>, Time),
    /// A reply to the local application.
    App(oneshot::Sender<Response>, Response),
    /// An answer to a node enrolling with this one.
    Enroll(oneshot::Sender<EnrollResponse>, EnrollResponse),
    /// A step added inbox rows: wake the application's waiting reads.
    Wake,
    /// A crash point after a step is durable, before what follows it
    /// (`test-failpoints`): point and message kind.
    Failpoint(&'static str, &'static str),
}

/// The crash points around a step's commit (`test-failpoints`): before it,
/// after it is durable, and the kind of message the step is about.
pub(super) type Crash = (&'static str, &'static str, &'static str);

/// A write of the daemon's own rows, part of a step's transaction.
pub(super) type Write = persist::RowWrite;

/// The applications' inboxes as memory knows them: what a step decides by
/// (admission's room) without reading the database, and whether an
/// application has a durable delivery to read. Unacknowledged rows by
/// (source, message id): one message goes to one application. The
/// acknowledged rows still kept are known by key, so a delivery of one
/// is ignored here as its row's insert is (a mailbox may serve what was
/// delivered live).
#[derive(Default)]
pub(super) struct Inbox {
    unacked: BTreeMap<([u8; 16], [u8; 8]), Unacked>,
    /// Acknowledged rows kept, with when each expires (node clock, s):
    /// pruned as their rows are (`Store::prune_inbox`).
    acked: BTreeMap<([u8; 16], [u8; 8]), i64>,
    /// Each application's share of them.
    apps: BTreeMap<String, AppInbox>,
}

/// One application's unacknowledged rows, as [`Inbox`] knows them.
#[derive(Default)]
struct AppInbox {
    /// By the step that delivered them.
    by_step: BTreeSet<(u64, [u8; 16], [u8; 8])>,
    usage: InboxUsage,
    sources: BTreeMap<[u8; 16], InboxUsage>,
    /// Live unicast usage by authenticated ingress neighbor (`via`).
    unicast_neighbors: BTreeMap<[u8; 16], InboxUsage>,
}

/// Fixed budgeting allowance for each stored row and its in-memory indexes.
const INBOX_ROW_BYTES: u64 = 128;

/// Per-source share of an inbox limit: half, rounded up.
fn source_share(limit: u64) -> u64 {
    limit.div_ceil(2)
}

/// Per-neighbor share of an inbox limit for live unicast deliveries:
/// three-quarters, rounded down (`limit - ceil(limit / 4)`), so no single
/// admitted neighbor can consume an offline application's entire inbox even
/// under self-generated source keys while an honest relay aggregating multiple
/// senders still has headroom past a single source's half share.
fn neighbor_unicast_share(limit: u64) -> u64 {
    limit - limit.div_ceil(4)
}

#[derive(Clone, Copy, Default)]
struct InboxUsage {
    rows: u64,
    bytes: u64,
}

impl InboxUsage {
    fn with_row(self, charge: u64) -> Self {
        Self {
            rows: self.rows + 1,
            bytes: self.bytes + charge,
        }
    }

    fn remove(&mut self, charge: u64) {
        self.rows -= 1;
        self.bytes -= charge;
    }

    fn fits(self, max_bytes: u64, max_rows: u64) -> bool {
        self.bytes <= max_bytes && self.rows <= max_rows
    }
}

/// One unacknowledged inbox row, as [`Inbox`] knows it.
struct Unacked {
    /// The application it is for.
    app: String,
    /// Payload bytes plus the per-row allowance.
    charge: u64,
    /// The step that delivered it.
    seq: u64,
    /// The group it was published to (`None`: unicast).
    group: Option<[u8; 16]>,
    /// Authenticated ingress neighbor if this is a live unicast delivery.
    unicast_via: Option<[u8; 16]>,
    /// When its message expires here (node clock, s).
    expires: i64,
}

impl Inbox {
    fn load(store: &Store) -> Result<Self> {
        let mut i = Self::default();
        store.visit_inbox_meta(|r| i.add_meta(r, 0))?;
        store.visit_inbox_acked_keys(|(src, id, expires)| {
            i.acked.insert((src, id), expires);
        })?;
        Ok(i)
    }

    /// Row `r`, delivered by step `seq` (one the inbox already holds is
    /// ignored, as the row's insert is).
    fn add(&mut self, r: &InboxRow, seq: u64) {
        self.add_meta(InboxMeta::from_row(r), seq);
    }

    fn add_meta(&mut self, r: InboxMeta<'_>, seq: u64) {
        let (src, id) = (r.src, r.msg_id);
        if self.acked.contains_key(&(src, id)) {
            return;
        }
        if let std::collections::btree_map::Entry::Vacant(e) = self.unacked.entry((src, id)) {
            let charge = INBOX_ROW_BYTES + r.payload_len;
            let a = self.apps.entry(r.app.to_owned()).or_default();
            a.by_step.insert((seq, src, id));
            a.usage = a.usage.with_row(charge);
            let source = a.sources.entry(src).or_default();
            *source = source.with_row(charge);
            let unicast_via = if r.group.is_none() { r.via } else { None };
            if let Some(via) = unicast_via {
                let neighbor = a.unicast_neighbors.entry(via).or_default();
                *neighbor = neighbor.with_row(charge);
            }
            e.insert(Unacked {
                app: r.app.to_owned(),
                charge,
                seq,
                group: r.group,
                unicast_via,
                expires: r.expires,
            });
        }
    }

    /// Forget acknowledged rows whose message expired before `before`, as
    /// `Store::prune_inbox` deletes them.
    fn prune(&mut self, before: i64) {
        self.acked.retain(|_, e| *e >= before);
    }

    /// Whether a prune at `before` deletes a row once `acks` are
    /// acknowledged: if not, the step leaves the table alone.
    fn prunes(&self, before: i64, acks: &[([u8; 16], [u8; 8])]) -> bool {
        self.acked.values().any(|e| *e < before)
            || acks
                .iter()
                .any(|k| self.unacked.get(k).is_some_and(|u| u.expires < before))
    }

    /// Whether `app` has an unacknowledged row.
    pub(super) fn holds(&self, app: &str) -> bool {
        self.apps.contains_key(app)
    }

    /// The acknowledged rows kept.
    pub(super) fn acked_len(&self) -> u64 {
        self.acked.len() as u64
    }

    fn ack(&mut self, src: [u8; 16], id: [u8; 8]) {
        let Some(u) = self.unacked.remove(&(src, id)) else {
            return;
        };
        self.acked.insert((src, id), u.expires);
        let a = self.apps.get_mut(&u.app).expect("an unacked row's app");
        a.by_step.remove(&(u.seq, src, id));
        a.usage.remove(u.charge);
        let source = a.sources.get_mut(&src).expect("an unacked row's source");
        source.remove(u.charge);
        if source.rows == 0 {
            a.sources.remove(&src);
        }
        if let Some(via) = u.unicast_via {
            let neighbor = a
                .unicast_neighbors
                .get_mut(&via)
                .expect("an unacked unicast row's neighbor");
            neighbor.remove(u.charge);
            if neighbor.rows == 0 {
                a.unicast_neighbors.remove(&via);
            }
        }
        if a.by_step.is_empty() {
            self.apps.remove(&u.app);
        }
    }

    /// The application an unacknowledged row is for.
    pub(super) fn app_of(&self, src: [u8; 16], id: [u8; 8]) -> Option<&str> {
        self.unacked.get(&(src, id)).map(|u| u.app.as_str())
    }

    /// The unacknowledged rows published to `group` (source, message id).
    pub(super) fn of_group(&self, group: GroupTag) -> Vec<([u8; 16], [u8; 8])> {
        self.unacked
            .iter()
            .filter(|(_, u)| u.group == Some(group.0))
            .map(|(k, _)| *k)
            .collect()
    }

    fn usage(&self, app: &str) -> InboxUsage {
        self.apps
            .get(app)
            .map_or(InboxUsage::default(), |a| a.usage)
    }

    /// Whether a pull could admit even a zero-length new row.
    pub(super) fn has_room(&self, app: &str, max_bytes: u64, max_rows: u64) -> bool {
        self.usage(app)
            .with_row(INBOX_ROW_BYTES)
            .fits(max_bytes, max_rows)
    }

    /// Number of leading deliveries that can be committed together. The
    /// store ignores repeated (source, message id) keys, even after Ack.
    pub(super) fn fitting_prefix<'a>(
        &self,
        deliveries: impl IntoIterator<Item = &'a Delivered>,
        max_bytes: u64,
        max_rows: u64,
    ) -> usize {
        let mut seen = BTreeSet::new();
        let mut apps = BTreeMap::new();
        let mut sources = BTreeMap::new();
        let mut unicast_neighbors = BTreeMap::new();
        let mut count = 0;
        let max_source_bytes = source_share(max_bytes);
        let max_source_rows = source_share(max_rows);
        let max_neighbor_bytes = neighbor_unicast_share(max_bytes);
        let max_neighbor_rows = neighbor_unicast_share(max_rows);
        for d in deliveries {
            let key = (d.src.0, d.id.0);
            if !self.unacked.contains_key(&key)
                && !self.acked.contains_key(&key)
                && seen.insert(key)
            {
                let app = d.app.as_str();
                let charge = INBOX_ROW_BYTES + d.payload.len() as u64;
                let total = apps.entry(app).or_insert_with(|| self.usage(app));
                *total = total.with_row(charge);
                let source = sources.entry((app, d.src.0)).or_insert_with(|| {
                    self.apps
                        .get(app)
                        .and_then(|a| a.sources.get(&d.src.0))
                        .copied()
                        .unwrap_or_default()
                });
                *source = source.with_row(charge);
                let neighbor_over = if let Some(via) = d.unicast_via() {
                    let neighbor = unicast_neighbors.entry((app, via)).or_insert_with(|| {
                        self.apps
                            .get(app)
                            .and_then(|a| a.unicast_neighbors.get(&via))
                            .copied()
                            .unwrap_or_default()
                    });
                    *neighbor = neighbor.with_row(charge);
                    neighbor.rows > 1 && !neighbor.fits(max_neighbor_bytes, max_neighbor_rows)
                } else {
                    false
                };
                // One individually admissible row can exceed a source's or
                // neighbor's byte share when an operator configures a small
                // inbox.
                if !total.fits(max_bytes, max_rows)
                    || (source.rows > 1 && !source.fits(max_source_bytes, max_source_rows))
                    || neighbor_over
                {
                    break;
                }
            }
            count += 1;
        }
        count
    }

    /// Whether some unacknowledged row of `app` was delivered by a step up
    /// to `durable`.
    fn ready(&self, app: &str, durable: u64) -> bool {
        self.apps
            .get(app)
            .and_then(|a| a.by_step.first())
            .is_some_and(|(seq, ..)| *seq <= durable)
    }
}

/// Where a delivery goes (spec/app.md §3).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Sorted {
    /// Into this application's inbox.
    App(String),
    /// To the mailbox ([`super::mailbox`]).
    Mailbox,
    /// Nowhere: dropped, counted under this reason.
    Dropped(&'static str),
}

/// Sort a delivery from `src` to `dest` (spec/app.md §3): group data to
/// the application that subscribed, or to the mailbox for a group it
/// serves (one of the two always did: the core delivers only to a local
/// subscription, and each is an application's, `subs`, or the mailbox's,
/// `served`); unicast by its first byte. Mailbox messages (0x10–0x1F) are
/// the node's own: `Join` and `Pull` go to the mailbox if it is switched
/// on (`served` is `Some`), `Batch` and `Refused` to the member side;
/// `Stored`, `JoinRefused` / `Refused` for full, and `JoinAck` go to the
/// application subscribed to the group they name if they came from one of
/// that group's mailboxes; the rest are dropped. Anything else goes to the
/// configured unicast `receiver`, and is dropped with none configured.
pub(super) fn sort(
    dest: Dest,
    src: NodeId,
    payload: &[u8],
    subs: &BTreeMap<GroupTag, SubApp>,
    served: Option<&BTreeSet<GroupTag>>,
    receiver: Option<&str>,
) -> Result<Sorted> {
    if let Dest::Group(tag) = dest {
        if let Some(s) = subs.get(&tag) {
            return Ok(Sorted::App(s.app.clone()));
        }
        if served.is_some_and(|s| s.contains(&tag)) {
            return Ok(Sorted::Mailbox);
        }
        bail!("a delivery for {tag:?}, which nothing on this node subscribed to");
    }
    let to_app = match payload.first() {
        Some(&mailbox::STORED) if payload.len() == mailbox::STORED_LEN => {
            Some(("stored_not_from_mailbox", "stored_unknown_group"))
        }
        Some(&mailbox::REFUSED)
            if payload.len() == mailbox::REFUSED_LEN && payload[17] == mailbox::FULL =>
        {
            Some(("full_not_from_mailbox", "full_unknown_group"))
        }
        Some(&mailbox::JOIN_REFUSED)
            if payload.len() == mailbox::JOIN_REFUSED_LEN
                && payload[21] == mailbox::FULL
                && u32::from_be_bytes(payload[17..21].try_into().expect("4 bytes")) >= 1 =>
        {
            Some(("full_not_from_mailbox", "full_unknown_group"))
        }
        Some(&mailbox::JOIN_ACK)
            if payload.len() == mailbox::JOIN_ACK_LEN
                && u32::from_be_bytes(payload[17..21].try_into().expect("4 bytes")) >= 1 =>
        {
            Some(("join_ack_not_from_mailbox", "join_ack_unknown_group"))
        }
        _ => None,
    };
    if let Some((not_listed, unknown)) = to_app {
        let tag = GroupTag(payload[1..17].try_into().expect("16 bytes"));
        return Ok(match subs.get(&tag) {
            Some(s) if s.mailboxes.contains(&src) => Sorted::App(s.app.clone()),
            Some(_) => Sorted::Dropped(not_listed),
            None => Sorted::Dropped(unknown),
        });
    }
    Ok(match payload.first() {
        Some(&(mailbox::JOIN | mailbox::PULL)) if served.is_some() => Sorted::Mailbox,
        Some(&(mailbox::BATCH | mailbox::REFUSED)) => Sorted::Mailbox,
        Some(0x10..=0x1F) => Sorted::Dropped("mailbox"),
        _ => match receiver {
            Some(r) => Sorted::App(r.to_owned()),
            None => Sorted::Dropped("no_receiver"),
        },
    })
}

/// Effects recorded during one step.
#[derive(Default)]
pub(super) struct Effects {
    pub deliveries: Vec<Delivered>,
    /// Announces to broadcast (core link, bytes, expiry), sent once the
    /// step is durable ([`Held::Broadcast`]).
    pub broadcasts: Vec<(usize, Vec<u8>, Time)>,
    /// Announces for stream neighbors (neighbor, origin, bytes, expiry),
    /// sent once the step is durable ([`Held::Announce`]).
    pub announces: Vec<(NodeId, NodeId, Vec<u8>, Time)>,
    /// Origins this node gained a route to: a mailbox among them is pulled
    /// from once the step commits (spec/mailbox.md §6).
    pub gained: Vec<NodeId>,
    /// Origins this node lost its route to: a chosen gateway among them
    /// is deselected (`gateways`).
    pub lost: Vec<NodeId>,
    /// Nodes newly revoked from the network: once the step commits, the
    /// transport learns them and links whose chain names one close.
    pub net_revoked: Vec<NodeId>,
    /// Whether the step applied any group-level capability revocation.
    pub group_revoked: bool,
    /// LinkHellos taken (core link, binding): bound in the link layer once
    /// the step is durable ([`Held::Bind`]).
    pub bound: Vec<(usize, Bound)>,
    /// Deliveries the core made that went to no inbox, by reason
    /// ([`sort`]).
    pub dropped: Vec<&'static str>,
    /// Delete acknowledged inbox rows, and forget idempotency keys, whose
    /// message expired before this (node clock, s).
    pub prune_before: Option<i64>,
    /// Transmissions the scheduler took (queued, or already queued or
    /// accepted for that peer).
    pub admitted: usize,
    /// Transmissions the scheduler refused, in order.
    refused: Vec<Refused>,
    /// An application's idempotency key and the message it produced,
    /// committed with the step.
    pub idem: Option<(IdemKey, Idem)>,
    /// A local subscription's application and mailboxes, set (or, `None`,
    /// gone with the subscription), committed with the step after the
    /// core's rows.
    pub sub_app: Option<(GroupTag, Option<SubApp>)>,
    /// Inbox rows the application acknowledged (source, message id).
    pub acks: Vec<([u8; 16], [u8; 8])>,
    /// The daemon's own rows (a boot counter, say), written in the step's
    /// transaction after everything else.
    pub writes: Vec<Write>,
    /// The mailbox's work in the step.
    pub mailbox: mailbox::Found,
    /// Newly logged mailbox group messages `(tag, src)` for push wake-up.
    #[cfg(feature = "push")]
    pub push_group_logged: Vec<(GroupTag, NodeId)>,
    /// Unicast destinations queued in this step for push wake-up.
    #[cfg(feature = "push")]
    pub push_unicast: Vec<NodeId>,
    /// An error inside the core's callbacks (a transmission the scheduler
    /// can't take): fails the step.
    error: Option<anyhow::Error>,
}

pub(super) struct RealEnv<'a> {
    now: Time,
    cfg: &'a Config,
    rng: &'a mut StdRng,
    metrics: &'a mut Metrics,
    next_msg: &'a mut u64,
    timers: &'a mut Vec<(Time, Timer)>,
    sched: &'a mut Sched,
    links: Links<'a>,
    signer: KeySigner<'a>,
    pub fx: &'a mut Effects,
    /// What sorts deliveries ([`sort`]).
    subs: &'a BTreeMap<GroupTag, SubApp>,
    receiver: Option<&'a str>,
    /// The mailbox, if switched on.
    pub mailbox: Option<&'a Mailbox>,
    /// This node's network's origination key ([`Env::origination`]).
    origination: Option<[u8; 32]>,
}

impl RealEnv<'_> {
    /// The node id of the origination key, which network revocations are
    /// keyed by ([`mesh_core::msg_key`]).
    fn origin_id(&self) -> Option<NodeId> {
        self.origination.map(|k| Ed25519.node_id_of(&k))
    }

    /// The neighbor at `addr` on core link `link`, and its link's record
    /// (`None`: no link of this node is that path).
    fn at(&self, link: usize, addr: Addr) -> Option<&Link> {
        self.links.at((link, addr)).map(|i| &self.links.links[i])
    }

    /// Admission of `bytes` to the neighbor at `addr` on core link `link`
    /// (see [`Env::transmit`]): `None` if the scheduler took it. An error
    /// fails the step.
    fn admit(
        &mut self,
        link: usize,
        addr: Addr,
        bytes: &[u8],
        compact: Option<(NodeId, GroupTag)>,
    ) -> Result<Option<TxRefusal>> {
        // Queue admission (see `link_sched`): retried until the peer
        // accepts it or the message expires. Data is bounded by the byte
        // quota and joins and prunes by the per-neighbor group cap; over
        // them the admission is refused (the core decides what that means
        // for custody). Revocations are never refused for space. The entry
        // is owed to the link's neighbor and does not remember the link:
        // it goes out over the neighbor's path when it is sent.
        let Some(l) = self.at(link, addr) else {
            return Ok(Some(TxRefusal::Down));
        };
        let (peer, takes) = (PeerId(l.peer()), l.takes(bytes.len()));
        let req = request(peer, self.origin_id(), bytes.to_vec(), compact, self.now)?;
        // A message this link never carries goes over the neighbor's next
        // path, if one takes it (the core tries them in order).
        if !takes {
            return Ok(Some(TxRefusal::TooLarge));
        }
        let join = match (req.kind, req.stream) {
            (ls::Kind::Join, ls::Stream::Group(tag)) => Some(tag),
            _ => None,
        };
        let admission = self.sched.edit().admit(req, self.now)?;
        let Some(why) = ls::driver::tx_refusal(admission) else {
            self.fx.admitted += 1;
            return Ok(None);
        };
        let quota = match admission {
            ls::Admission::Refused(q) => Some(q),
            _ => None,
        };
        if quota != Some(Quota::ControlGroups) {
            self.metrics.queue_drops += 1;
        }
        self.fx.refused.push(Refused { peer, quota, join });
        Ok(Some(why))
    }

    /// What [`RealEnv::admit`] would answer, changing nothing.
    fn would_admit(
        &self,
        link: usize,
        addr: Addr,
        bytes: &[u8],
        compact: Option<(NodeId, GroupTag)>,
    ) -> Option<TxRefusal> {
        let Some(l) = self.at(link, addr) else {
            return Some(TxRefusal::Down);
        };
        // A request that can't be made fails the step at `transmit`.
        let Ok(req) = request(
            PeerId(l.peer()),
            self.origin_id(),
            bytes.to_vec(),
            compact,
            self.now,
        ) else {
            return Some(TxRefusal::Down);
        };
        if !l.takes(bytes.len()) {
            return Some(TxRefusal::TooLarge);
        }
        match self.sched.get().would_admit(&req) {
            Ok(a) => ls::driver::tx_refusal(a),
            Err(_) => Some(TxRefusal::Down),
        }
    }
}

impl Env for RealEnv<'_> {
    fn now(&self) -> Time {
        self.now
    }
    fn config(&self) -> &Config {
        self.cfg
    }
    fn rng(&mut self) -> &mut dyn rand::RngCore {
        self.rng
    }
    fn metrics(&mut self) -> &mut Metrics {
        self.metrics
    }
    fn next_msg(&mut self) -> u64 {
        *self.next_msg += 1;
        *self.next_msg
    }
    /// One admission per receiver: each is its own neighbor's entry
    /// ([`RealEnv::admit`]).
    fn transmit(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        self.transmit_compact(link, rx, bytes, class, None)
    }
    fn transmit_compact(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        _class: Class,
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        let down = |rx: &[Addr]| rx.iter().map(|a| (*a, TxRefusal::Down)).collect();
        // A failed step.
        if self.fx.error.is_some() {
            return down(&rx);
        }
        let mut refused = Vec::new();
        for &a in &rx {
            match self.admit(link, a, &bytes, compact) {
                Ok(None) => {}
                Ok(Some(why)) => refused.push((a, why)),
                Err(e) => {
                    self.fx.error = Some(e);
                    return down(&rx);
                }
            }
        }
        refused
    }
    fn would_refuse(&self, link: usize, rx: &[Addr], bytes: &[u8]) -> Vec<(Addr, TxRefusal)> {
        self.would_refuse_compact(link, rx, bytes, None)
    }
    fn would_refuse_compact(
        &self,
        link: usize,
        rx: &[Addr],
        bytes: &[u8],
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        if self.fx.error.is_some() {
            return rx.iter().map(|a| (*a, TxRefusal::Down)).collect();
        }
        rx.iter()
            .filter_map(|a| Some((*a, self.would_admit(link, *a, bytes, compact)?)))
            .collect()
    }
    fn is_stream(&self, link: usize) -> bool {
        self.links.on(link).is_some_and(Link::is_stream)
    }
    fn airtime(&self, link: usize, len: usize) -> Time {
        match self.links.lora.get(&link) {
            Some(l) if !self.is_stream(link) => {
                super::transport::radio::broadcast_airtime(&l.settings, len)
            }
            _ => 0,
        }
    }
    fn in_flight_to(&self, peer: NodeId) -> BTreeSet<MsgKey> {
        self.sched.get().in_flight_to(&PeerId(peer.0))
    }
    fn owed_unicast(&self) -> BTreeSet<NodeId> {
        self.sched
            .get()
            .entries()
            .filter(|e| matches!(e.kind, ls::Kind::Data) && !e.bytes.is_empty())
            .filter_map(|e| match mesh_core::msg::NetMessage::dest_of(&e.bytes) {
                Some(Dest::Node(d)) => Some(d),
                _ => None,
            })
            .collect()
    }
    fn schedule(&mut self, at: Time, timer: Timer) {
        self.timers.push((at, timer));
    }
    fn deliver(&mut self, id: MsgId, src: NodeId, dest: Dest, payload: Vec<u8>, expires: Time) {
        let group = match dest {
            Dest::Group(t) => Some(t),
            Dest::Node(_) | Dest::Neighbors => None,
        };
        let served = self.mailbox.map(|m| &m.served);
        let app = match sort(dest, src, &payload, self.subs, served, self.receiver) {
            Ok(Sorted::App(app)) => app,
            Ok(Sorted::Mailbox) => {
                match (group, mailbox::parse(&payload)) {
                    (Some(tag), _) => self.fx.mailbox.log.push((tag, src, id, payload)),
                    (None, Some(r)) => self.fx.mailbox.requests.push((src, r)),
                    (None, None) => self.fx.dropped.push("mailbox_malformed"),
                }
                return;
            }
            Ok(Sorted::Dropped(why)) => {
                log!("delivery {:?} from {src:?} dropped: {why}", &id.0[..2]);
                self.fx.dropped.push(why);
                return;
            }
            // Fails the step.
            Err(e) => {
                if self.fx.error.is_none() {
                    self.fx.error = Some(e);
                }
                return;
            }
        };
        self.fx.deliveries.push(Delivered {
            app,
            id,
            src,
            group,
            payload,
            expires,
            meta: None,
        });
    }
    fn broadcast(&mut self, link: usize, bytes: Vec<u8>, expires: Time) {
        self.fx.broadcasts.push((link, bytes, expires));
    }
    fn announce_to(&mut self, peer: NodeId, origin: NodeId, bytes: Vec<u8>, expires: Time) {
        self.fx.announces.push((peer, origin, bytes, expires));
    }
    fn route_gained(&mut self, origin: NodeId) {
        self.fx.gained.push(origin);
    }
    fn route_lost(&mut self, origin: NodeId) {
        self.fx.lost.push(origin);
    }
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {
        // Whether it voided the mailbox's own subscription is checked once
        // the core is done (`mailbox::in_step`).
        self.fx.mailbox.revoked = true;
        self.fx.group_revoked = true;
    }
    fn net_revoked(&mut self, subject: NodeId) {
        self.fx.net_revoked.push(subject);
    }
    fn bound(&mut self, link: usize, b: Bound) {
        self.fx.bound.push((link, b));
    }
    fn origination(&self) -> Option<[u8; 32]> {
        self.origination
    }
    fn branch_closed(&mut self, peer: NodeId, tag: GroupTag) {
        // Data for the branch is no longer owed: queued entries go, those
        // in flight are dropped when they come back unaccepted.
        self.sched.edit().close_branch(&PeerId(peer.0), tag);
    }
    fn revocations_evicted(&mut self, tag: GroupTag) {
        self.sched.edit().retire_revocations(tag);
    }
    fn branch_failed(&mut self, f: BranchFailure) {
        // Counted in the core's metrics (status); the branch catches up
        // from the replay window when its queue has room again.
        log!(
            "branch to {:?} (path {:?}) failed ({}) for {:?}",
            f.peer,
            f.path,
            f.why.name(),
            &f.key.id.0[..2]
        );
    }
    fn crypto(&self) -> &dyn Crypto {
        &Ed25519
    }
    fn signer(&self) -> &dyn Signer {
        &self.signer
    }
}

/// Hand a scheduler outcome to the core, which resolves its obligation.
/// The core gets the bytes with their age as it is now: the time they
/// waited in the scheduler counts (spec/net.md, "Age and lifetime").
pub(super) fn resolve(
    n: &mut NetNode,
    env: &mut RealEnv<'_>,
    o: &ls::Outcome<PeerId>,
) -> Result<()> {
    let peer = NodeId(o.peer.0);
    let now = env.now;
    let aged = |b: &[u8]| ls::driver::aged(b, o.expires, now);
    match &o.verdict {
        ls::Verdict::Accepted { bytes } => n.hop_accepted(&crate::crypto::Ed25519, peer, bytes),
        ls::Verdict::Rejected { refusal, .. } => {
            log!("entry {:?} refused for good: {}", o.entry, refusal.name());
            n.hop_rejected(env)
        }
        ls::Verdict::Failed { bytes } => {
            let b = aged(bytes)?;
            n.hop_failed(env, peer, &b)
        }
        // The scheduler keeps it and tries again: nothing for the core.
        ls::Verdict::Busy { .. } => {}
    }
    Ok(())
}

/// What a step sees of the daemon's links: their records, by link number.
/// Which are up the core knows (its paths, `NetNode::path_up`).
#[derive(Clone, Copy)]
pub(super) struct Links<'a> {
    pub links: &'a [Link],
    /// Each LoRa interface, by core link.
    pub lora: &'a super::links::LoraCores,
}

impl Links<'_> {
    /// The number of the link that is the core's path `path` (a datagram
    /// link only while bound there).
    pub(super) fn at(&self, path: Path) -> Option<usize> {
        self.links.iter().position(|l| l.bound && l.path == path)
    }

    /// A link on core link `core` (every link on one shares its
    /// interface, and so its kind and size).
    fn on(&self, core: usize) -> Option<&Link> {
        self.links.iter().find(|l| l.path.0 == core)
    }
}

/// What a commit changed beyond its rows, for the daemon's counters and
/// post-commit work. Scheduler room notices and refused joins stay in the
/// engine until [`Engine::take_rooms`] and [`Engine::take_refused_joins`].
#[derive(Default)]
pub(super) struct Committed {
    /// Entries removed as superseded (or as retired revocations).
    pub superseded: u64,
    /// Entries removed because their branch closed or is no longer owed.
    pub branch_closed_rows: u64,
    /// Admissions refused over the per-neighbor control cap.
    pub control_refused: u64,
}

/// The step engine: the core, the driver's timers and counters, the link
/// scheduler and the store they are committed to. Each input runs as one
/// step against it ([`Engine::run`], then [`Engine::commit`] or
/// [`Engine::roll_back`]): all of its changes commit in one transaction or
/// none survive in memory (see the module docs of `daemon`). It knows
/// nothing of how messages travel: the caller says which links are up,
/// and carries out what the scheduler starts after the commit.
pub(super) struct Engine {
    /// Where the steps' rows go to become durable (`sink`).
    pub sink: Sink,
    /// The core and the driver's state, held to the rows.
    pub state: persist::State,
    pub sched: Sched,
    rng: StdRng,
    key: Arc<NodeKey>,
    /// Scheduler events of the current step not yet committed (outcomes
    /// go to the core instead).
    staged: Vec<ls::Event<PeerId>>,
    /// Neighbors the scheduler has room for again after refusing
    /// admissions: the core reconsiders them after the commit
    /// (`reconsider`).
    rooms: BTreeSet<(PeerId, Quota)>,
    /// Groups whose join to a neighbor was refused over the control cap,
    /// since its last room notice.
    refused_joins: BTreeMap<PeerId, BTreeSet<GroupTag>>,
    /// The inboxes, the applications' idempotency keys and the local
    /// subscriptions' applications as committed steps left them: read by
    /// steps instead of the database.
    pub inbox: Inbox,
    pub idem: BTreeMap<IdemKey, Idem>,
    pub subs: BTreeMap<GroupTag, SubApp>,
    /// Subscribed groups with mailboxes that may have an unpulled gap behind
    /// the mailbox tip (spec/mailbox.md §6). While a group is here, live
    /// deliveries do not advance its pull cursor; only a committed `Batch`
    /// with `more` clear and no entry refused for inbox limits clears it.
    pub pull_pending: BTreeSet<GroupTag>,
    /// The application unicast goes to (config `unicast_receiver`).
    receiver: Option<String>,
    /// The mailbox, if switched on (config `mailbox`).
    pub mailbox: Option<Mailbox>,
    /// Deliveries dropped by committed steps, by reason ([`sort`]).
    pub dropped: BTreeMap<String, u64>,
    /// Effects held for durability, each with the number of steps that
    /// were applied when it was held.
    held: std::collections::VecDeque<(u64, Held)>,
    /// Bounds on steps (and their estimated bytes) applied but not yet
    /// durable: over either, the daemon takes no new input
    /// ([`Engine::pressured`]).
    pub max_pending: (u64, u64),
    /// This node's network's origination key, once it has a network: the
    /// core checks network revocations against it ([`Env::origination`]).
    pub origination: Option<[u8; 32]>,
}

impl Engine {
    pub(super) fn new(
        store: Store,
        state: persist::State,
        sched: Sched,
        key: Arc<NodeKey>,
        rng: StdRng,
        receiver: Option<String>,
        mailbox: Option<u64>,
    ) -> Result<Self> {
        let mailbox = match mailbox {
            Some(total) => Some(Mailbox {
                total,
                served: store.mailbox_groups()?.into_iter().collect(),
            }),
            None => None,
        };
        let subs: BTreeMap<GroupTag, SubApp> = store.sub_apps()?.into_iter().collect();
        let pull_pending: BTreeSet<GroupTag> = subs
            .iter()
            .filter(|(_, s)| !s.mailboxes.is_empty())
            .map(|(t, _)| *t)
            .collect();
        Ok(Self {
            inbox: Inbox::load(&store)?,
            idem: store.requests()?.into_iter().collect(),
            subs,
            pull_pending,
            receiver,
            mailbox,
            dropped: BTreeMap::new(),
            sink: Sink::inline(store),
            state,
            sched,
            rng,
            key,
            staged: Vec::new(),
            rooms: BTreeSet::new(),
            refused_joins: BTreeMap::new(),
            held: Default::default(),
            max_pending: (64, 256 << 10),
            origination: None,
        })
    }

    /// Steps `..=seq` are durable: what they queued may be sent, and what
    /// they decided may be released ([`Engine::released`]).
    pub(super) fn durable_to(&mut self, seq: u64) {
        self.sink.durable_to(seq);
        self.sched.durable(seq);
    }

    /// Whether application `app` has an unacknowledged delivery that is
    /// durable.
    pub(super) fn inbox_ready(&self, app: &str) -> bool {
        self.inbox.ready(app, self.sink.durable())
    }

    /// Whether more steps are pending than [`Engine::max_pending`] allows.
    pub(super) fn pressured(&self) -> bool {
        let (steps, bytes) = self.sink.pending();
        steps >= self.max_pending.0 || bytes >= self.max_pending.1
    }

    /// Hold effect `h` until every step applied so far is durable: what a
    /// step decided leaves the process only once that step would survive
    /// a crash, and so does an answer judged on state not yet durable (a
    /// duplicate of a message whose first copy is still pending, a
    /// refusal for a queue that holds pending entries).
    pub(super) fn hold(&mut self, h: Held) {
        self.held.push_back((self.sink.applied(), h));
    }

    /// The held effects whose steps are all durable, in the order held.
    pub(super) fn released(&mut self) -> Vec<Held> {
        let mut out = Vec::new();
        while self
            .held
            .front()
            .is_some_and(|(seq, _)| *seq <= self.sink.durable())
        {
            let effect = self.held.pop_front().expect("checked").1;
            // A later step may have revoked the peer or its issuer while its
            // signed hello waited for durability.
            if let Held::Bind(_, b) = &effect
                && b.chain
                    .iter()
                    .any(|id| self.state.node.net_revoked.contains_key(id))
            {
                continue;
            }
            out.push(effect);
        }
        out
    }

    /// Run `f` against the core, recording effects. The scheduler changes
    /// it makes are part of the step (see [`Sched`]). A step that fails is
    /// rolled back before the error is returned.
    pub(super) fn run<R>(
        &mut self,
        cfg: &Config,
        links: Links<'_>,
        f: impl FnOnce(&mut NetNode, &mut RealEnv<'_>) -> Result<R>,
    ) -> Result<(R, Effects)> {
        self.state.ensure_clean()?;
        self.run_open(cfg, links, f)
    }

    /// End `attempt`, whose reference the peer didn't know, by resending
    /// the message re-encoded as `full` (with the capability), in the step
    /// the caller opened (the core already forgot what the peer was sent:
    /// [`NetNode::ref_rejected`]). The entry keeps its place and goes out
    /// again over whatever path the peer has then. The caller commits.
    pub(super) fn retry_full(
        &mut self,
        cfg: &Config,
        links: Links<'_>,
        attempt: ls::AttemptId,
        peer: &PeerId,
        full: Vec<u8>,
        now: Time,
    ) -> Result<Effects> {
        if let Err(e) = self.sched.retry_with(attempt, peer, full, now) {
            self.roll_back(false)?;
            return Err(e.into());
        }
        let outcomes = self.take_outcomes();
        let ((), fx) = self.run_open(cfg, links, |n, env| {
            for o in &outcomes {
                resolve(n, env, o)?;
            }
            Ok(())
        })?;
        Ok(fx)
    }

    /// [`Engine::run`] in a step already open: the core may hold this
    /// step's changes.
    fn run_open<R>(
        &mut self,
        cfg: &Config,
        links: Links<'_>,
        f: impl FnOnce(&mut NetNode, &mut RealEnv<'_>) -> Result<R>,
    ) -> Result<(R, Effects)> {
        let mut fx = Effects::default();
        let persist::State { node, driver, .. } = &mut self.state;
        let persist::Driver {
            timers,
            next_msg,
            metrics,
            clock,
            ..
        } = driver;
        let now = now_us();
        // The checkpoint the node clock resumes from after a restart.
        *clock = now;
        let mut env = RealEnv {
            now,
            cfg,
            rng: &mut self.rng,
            metrics,
            next_msg,
            timers,
            sched: &mut self.sched,
            links,
            signer: KeySigner(&self.key),
            fx: &mut fx,
            subs: &self.subs,
            receiver: self.receiver.as_deref(),
            mailbox: self.mailbox.as_ref(),
            origination: self.origination,
        };
        let r = f(node, &mut env);
        let r = match fx.error.take() {
            Some(e) => Err(e.context("queuing a transmission")),
            None => r,
        };
        match r {
            Ok(r) => Ok((r, fx)),
            Err(e) => {
                self.roll_back(false)?;
                Err(e.context(RolledBack))
            }
        }
    }

    /// Drain the scheduler's events: outcomes are returned (for the core
    /// to resolve), the rest staged for the commit.
    pub(super) fn take_outcomes(&mut self) -> Vec<ls::Outcome<PeerId>> {
        let mut out = Vec::new();
        for ev in self.sched.live.take_events() {
            match ev {
                ls::Event::Outcome(o) => out.push(o),
                ev => self.staged.push(ev),
            }
        }
        out
    }

    /// Commit the core's changed rows and the step's effects in one
    /// transaction. `crash` names the failpoints around the commit. A failed commit is
    /// fatal (crash-only): its error must stop the daemon, which has then
    /// sent nothing the step decided; memory is not undone, and a restart
    /// rebuilds it from the rows.
    pub(super) fn commit(&mut self, fx: Effects, crash: Option<Crash>) -> Result<Committed> {
        self.persist(true, fx, crash)
    }

    /// Commit only the scheduler's changes: the core did not take part in
    /// this step, so none of its rows changed.
    pub(super) fn commit_sched(&mut self) -> Result<Committed> {
        self.persist(false, Effects::default(), None)
    }

    /// Commit a step the core did not take part in: the scheduler's
    /// changes and `fx`'s rows (the daemon's own writes, acknowledgements).
    pub(super) fn commit_rows(&mut self, fx: Effects) -> Result<Committed> {
        self.persist(false, fx, None)
    }

    /// Run `f` on the store, outside any step, once everything appended
    /// before is written, and wait for it: what only enrollment and
    /// invitations do (rare, administrative; the loop blocks meanwhile).
    pub(super) fn sync<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Store) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        self.sink.sync(f)
    }

    /// Run `f` on the store once every step appended so far is durable
    /// (a read the application waits for: it answers it itself).
    pub(super) fn read(&mut self, f: impl FnOnce(&mut Store) + Send + 'static) -> Result<()> {
        self.sink.read(Box::new(f))
    }

    fn persist(&mut self, core: bool, mut fx: Effects, crash: Option<Crash>) -> Result<Committed> {
        let outcomes = self.take_outcomes();
        if !outcomes.is_empty() {
            self.roll_back(false)?;
            bail!("scheduler outcomes not given to the core: {outcomes:?}");
        }
        if !core && let Err(e) = self.state.ensure_clean() {
            self.roll_back(false)?;
            return Err(e);
        }
        let events = std::mem::take(&mut self.staged);
        let writes = std::mem::take(&mut fx.writes);
        let mut new_inbox = false;
        let kind = crash.map_or("", |c| c.2);
        if let Some((before, _, kind)) = crash {
            failpoint::hit_kind(before, kind);
        }
        // The step's rows, owned: the core's and the driver's (staged:
        // memory builds on this step from here), the scheduler's entry
        // changes, the inbox, the application's key, the daemon's own.
        let staged = if core {
            Some(self.state.stage(kind)?)
        } else {
            None
        };
        let mut bytes = staged.as_ref().map_or(64, |s| s.bytes) + fx.mailbox.bytes;
        let outbox: Vec<ls::Change<PeerId>> = events
            .iter()
            .filter_map(|ev| match ev {
                ls::Event::Change(c) => Some(c.clone()),
                _ => None,
            })
            .collect();
        for c in &outbox {
            bytes += 64;
            if let ls::Change::Inserted(e) = c {
                bytes += e.bytes.len() as u64;
            }
        }
        // In the order delivered: the inbox is read oldest first.
        let at = clock::wall_us() as i64;
        let inbox: Vec<InboxRow> = std::mem::take(&mut fx.deliveries)
            .into_iter()
            .enumerate()
            .map(|(i, d)| InboxRow {
                app: d.app,
                msg_id: d.id.0,
                src: d.src.0,
                group: d.group.map(|g| g.0),
                payload: d.payload,
                at: at + i as i64,
                expires: (d.expires / SEC) as i64,
                meta: d.meta,
            })
            .collect();
        for r in &inbox {
            bytes += 64 + r.payload.len() as u64;
            new_inbox = true;
        }
        // Each group's cursor: live deliveries advance it only while the
        // group is caught up with its mailbox (not in `pull_pending`); pulled
        // batches always advance it to their last committed entry
        // (spec/mailbox.md §6).
        let mut cursors: BTreeMap<GroupTag, (NodeId, MsgId)> = BTreeMap::new();
        for r in &inbox {
            if let Some(g) = r.group {
                let tag = GroupTag(g);
                if !self.pull_pending.contains(&tag) {
                    cursors.insert(tag, (NodeId(r.src), MsgId(r.msg_id)));
                }
            }
        }
        // A pull's last entry, delivered or this node's own.
        let pulled_from = fx.mailbox.pulled.map(|(tag, mb, last)| {
            if let Some(c) = last {
                cursors.insert(tag, c);
            }
            (tag, mb)
        });
        let (inbox_mem, cursors_w) = (inbox.clone(), cursors.clone());
        let idem = fx.idem.clone();
        let acks = fx.acks.clone();
        let prune_before = fx.prune_before;
        let prune_inbox = prune_before.is_some_and(|b| self.inbox.prunes(b, &acks));
        // The subscription's own row (the core's, `subs`) is written first:
        // this one refers to it. One that went with its subscription is
        // deleted by that (`ON DELETE CASCADE`).
        let sub_app = match &fx.sub_app {
            Some((tag, Some(s))) => Some((*tag, s.clone())),
            _ => None,
        };
        let write: Write = Box::new(move |t| {
            if let Some(s) = staged {
                (s.write)(t)?;
            }
            if let Some((tag, s)) = &sub_app {
                t.put_sub_app(tag, s)?;
            }
            for c in &outbox {
                t.outbox_change(c)?;
            }
            for r in &inbox {
                t.deliver(r)?;
            }
            for (tag, (src, id)) in &cursors_w {
                t.set_cursor(tag, src, id)?;
            }
            if let Some((tag, mb)) = &pulled_from {
                t.set_pulled_from(tag, mb)?;
            }
            if let Some((key, idem)) = &idem {
                t.put_request(key, idem)?;
            }
            for (src, id) in &acks {
                t.ack(src, id)?;
            }
            if let Some(before) = prune_before {
                if prune_inbox {
                    t.prune_inbox(before)?;
                }
                t.prune_requests(before)?;
            }
            for w in writes {
                w(t)?;
            }
            Ok(())
        });
        // A failure to write (inline) is fatal (crash-only): nothing of
        // the step left, none of its effects either, and a restart
        // rebuilds memory from the rows. Nothing is undone in memory.
        let seq = match self.sink.append(kind, bytes, write) {
            Ok(seq) => seq,
            Err(e) => {
                self.state.failed(&format!("{e:#}"));
                return Err(e.context("commit failed"));
            }
        };
        self.sched.committed(seq);
        if self.sink.durable() >= seq {
            self.sched.durable(seq);
        }
        for r in &inbox_mem {
            self.inbox.add(r, seq);
        }
        for (src, id) in &fx.acks {
            self.inbox.ack(*src, *id);
        }
        if let Some((key, idem)) = fx.idem {
            self.idem.insert(key, idem);
        }
        if let Some(before) = prune_before {
            self.idem.retain(|_, i| i.expires >= before);
            self.inbox.prune(before);
        }
        match fx.sub_app {
            Some((tag, Some(s))) => {
                if s.mailboxes.is_empty() {
                    self.pull_pending.remove(&tag);
                }
                self.subs.insert(tag, s);
            }
            Some((tag, None)) => {
                self.subs.remove(&tag);
                self.pull_pending.remove(&tag);
            }
            None => {}
        }
        for (tag, c) in cursors {
            if let Some(s) = self.subs.get_mut(&tag) {
                s.cursor = Some(c);
            }
        }
        if let Some((tag, mb)) = pulled_from
            && let Some(s) = self.subs.get_mut(&tag)
        {
            s.pulled_from = Some(mb);
        }
        for why in fx.dropped {
            *self.dropped.entry(why.to_owned()).or_default() += 1;
        }
        if let Some(mb) = &mut self.mailbox {
            for (tag, on) in fx.mailbox.served {
                if on {
                    mb.served.insert(tag);
                } else {
                    mb.served.remove(&tag);
                }
            }
        }
        let mut done = Committed::default();
        for ev in events {
            match ev {
                ls::Event::Change(ls::Change::Removed { id, reason }) => {
                    log!("entry {id:?} removed: {reason:?}");
                    match reason {
                        ls::Removal::Superseded | ls::Removal::RevocationsRetired => {
                            done.superseded += 1;
                        }
                        ls::Removal::BranchClosed | ls::Removal::NoLongerOwed => {
                            done.branch_closed_rows += 1;
                        }
                        ls::Removal::Expired | ls::Removal::Forgotten => {}
                    }
                }
                ls::Event::Room { peer, quota } => {
                    self.rooms.insert((peer, quota));
                }
                _ => {}
            }
        }
        for r in &fx.refused {
            if r.quota == Some(Quota::ControlGroups) {
                done.control_refused += 1;
                if let Some(tag) = r.join {
                    self.refused_joins.entry(r.peer).or_default().insert(tag);
                }
            }
        }
        if new_inbox {
            self.hold(Held::Wake);
        }
        if let Some((_, after, kind)) = crash {
            self.hold(Held::Failpoint(after, kind));
        }
        // Post-commit work (waking the app, sending) is the caller's, so a
        // failure there is never reported as a failure of this step.
        Ok(done)
    }

    /// Drop in-memory changes not committed (a step that failed part way,
    /// or one not taken): the scheduler and the core go back to their
    /// committed state, undoing what the step touched (see the module
    /// docs). `keep_metrics`: the core's counters keep what the step
    /// counted. Failing to roll back is fatal (memory and rows would
    /// disagree); nothing was committed, so a restart loses nothing.
    pub(super) fn roll_back(&mut self, keep_metrics: bool) -> Result<()> {
        self.staged.clear();
        self.sched.roll_back()?;
        self.state
            .roll_back(self.sink.store_if_current(), keep_metrics)
            .context("rolling back a step")
    }

    /// The neighbors the scheduler has room for again since the last
    /// call, in order, each with its quota.
    pub(super) fn take_rooms(&mut self) -> BTreeSet<(PeerId, Quota)> {
        std::mem::take(&mut self.rooms)
    }

    /// The groups whose join to `peer` was refused over the control cap
    /// since its last room notice, forgotten here (rejoining is the
    /// caller's). Taken per neighbor as the caller reaches it, so a join
    /// refused by a step of an earlier neighbor in the same pass is
    /// included.
    pub(super) fn take_refused_joins(&mut self, peer: PeerId) -> BTreeSet<GroupTag> {
        self.refused_joins.remove(&peer).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::links::STREAM_ADDR;
    use mesh_core::MsgKey;

    /// Group data to its subscribing application; unicast by first byte:
    /// mailbox messages are the node's, `Stored` to the group's application
    /// only from a listed mailbox and at its exact length, the rest to the
    /// receiver, or dropped with none.
    #[test]
    fn deliveries_are_sorted_by_group_and_first_byte() {
        let tag = GroupTag([3; 16]);
        let mb = NodeId([4; 16]);
        let other = NodeId([5; 16]);
        let subs = BTreeMap::from([(
            tag,
            SubApp {
                app: "chat".into(),
                mailboxes: vec![mb],
                ..SubApp::default()
            },
        )]);
        let me = Dest::Node(NodeId([1; 16]));
        let stored = |t: GroupTag| [&[mailbox::STORED][..], &t.0, &[0; 24]].concat();
        let app = |s: &str| Sorted::App(s.into());
        let s = |dest, src, p: &[u8], r| sort(dest, src, p, &subs, None, r).unwrap();
        assert_eq!(s(Dest::Group(tag), other, b"x", None), app("chat"));
        assert!(
            sort(
                Dest::Group(GroupTag([8; 16])),
                other,
                b"x",
                &subs,
                None,
                None
            )
            .is_err()
        );
        assert_eq!(s(me, other, b"\x01knock", Some("rx")), app("rx"));
        assert_eq!(s(me, other, b"", Some("rx")), app("rx"));
        assert_eq!(s(me, other, b"\x20", Some("rx")), app("rx"));
        assert_eq!(s(me, other, b"\x01", None), Sorted::Dropped("no_receiver"));
        for b in [0x10u8, 0x11, 0x1f] {
            assert_eq!(s(me, mb, &[b; 41], Some("rx")), Sorted::Dropped("mailbox"));
        }
        // A member's: Batch and Refused, but Refused for full is the
        // application's, as Stored is.
        for b in [0x12u8, 0x14] {
            assert_eq!(s(me, mb, &[b; 41], Some("rx")), Sorted::Mailbox);
        }
        let refused = |t: GroupTag, r: u8| [&[mailbox::REFUSED][..], &t.0, &[r]].concat();
        assert_eq!(s(me, mb, &refused(tag, 2), None), Sorted::Mailbox);
        assert_eq!(s(me, mb, &refused(tag, 3), None), app("chat"));
        assert_eq!(
            s(me, other, &refused(tag, 3), None),
            Sorted::Dropped("full_not_from_mailbox")
        );
        assert_eq!(
            s(me, mb, &refused(GroupTag([8; 16]), 3), None),
            Sorted::Dropped("full_unknown_group")
        );
        let join_refused = |t: GroupTag, v: u32, r: u8| {
            [&[mailbox::JOIN_REFUSED][..], &t.0, &v.to_be_bytes(), &[r]].concat()
        };
        assert_eq!(s(me, mb, &join_refused(tag, 1, 3), None), app("chat"));
        assert_eq!(
            s(me, other, &join_refused(tag, 1, 3), None),
            Sorted::Dropped("full_not_from_mailbox")
        );
        assert_eq!(
            s(me, mb, &join_refused(GroupTag([8; 16]), 1, 3), None),
            Sorted::Dropped("full_unknown_group")
        );
        assert_eq!(
            s(me, mb, &join_refused(tag, 0, 3), Some("rx")),
            Sorted::Dropped("mailbox")
        );
        assert_eq!(
            s(me, mb, &join_refused(tag, 1, 2), Some("rx")),
            Sorted::Dropped("mailbox")
        );
        let join_ack =
            |t: GroupTag, v: u32| [&[mailbox::JOIN_ACK][..], &t.0, &v.to_be_bytes()].concat();
        assert_eq!(s(me, mb, &join_ack(tag, 1), None), app("chat"));
        assert_eq!(
            s(me, other, &join_ack(tag, 1), None),
            Sorted::Dropped("join_ack_not_from_mailbox")
        );
        assert_eq!(
            s(me, mb, &join_ack(GroupTag([8; 16]), 1), None),
            Sorted::Dropped("join_ack_unknown_group")
        );
        assert_eq!(
            s(me, mb, &join_ack(tag, 0), Some("rx")),
            Sorted::Dropped("mailbox")
        );
        assert_eq!(
            s(me, mb, &join_ack(tag, 1)[..20], Some("rx")),
            Sorted::Dropped("mailbox")
        );
        assert_eq!(
            s(me, mb, &[&join_ack(tag, 1)[..], &[0]].concat(), Some("rx")),
            Sorted::Dropped("mailbox")
        );
        assert_eq!(s(me, mb, &stored(tag), None), app("chat"));
        assert_eq!(
            s(me, other, &stored(tag), None),
            Sorted::Dropped("stored_not_from_mailbox")
        );
        assert_eq!(
            s(me, mb, &stored(GroupTag([8; 16])), None),
            Sorted::Dropped("stored_unknown_group")
        );
        let short = &stored(tag)[..40];
        assert_eq!(s(me, mb, short, Some("rx")), Sorted::Dropped("mailbox"));
        // With the mailbox on: its groups' data and Join and Pull are its,
        // the member's still the member side's.
        let served = BTreeSet::from([GroupTag([8; 16])]);
        let on = |dest, p: &[u8]| sort(dest, other, p, &subs, Some(&served), None).unwrap();
        assert_eq!(on(Dest::Group(GroupTag([8; 16])), b"x"), Sorted::Mailbox);
        assert_eq!(on(Dest::Group(tag), b"x"), app("chat"));
        assert_eq!(on(me, &[0x10; 9]), Sorted::Mailbox);
        assert_eq!(on(me, &[0x11; 9]), Sorted::Mailbox);
        for b in [0x12u8, 0x14] {
            assert_eq!(on(me, &[b; 9]), Sorted::Mailbox);
        }
        assert_eq!(on(me, &[0x1f; 9]), Sorted::Dropped("mailbox"));
    }

    /// Each application's rows, bytes and readiness are its own.
    #[test]
    fn the_inbox_is_kept_per_application() {
        let row = |app: &str, src: u8, len: usize, group: Option<[u8; 16]>| InboxRow {
            app: app.into(),
            msg_id: [1; 8],
            src: [src; 16],
            group,
            payload: vec![0; len],
            at: 0,
            expires: 100,
            meta: None,
        };
        let mut i = Inbox::default();
        i.add(&row("a", 1, 10, None), 2);
        i.add(&row("b", 2, 7, Some([3; 16])), 1);
        i.add(&row("a", 1, 10, None), 3); // a duplicate
        assert_eq!(
            (i.usage("a").bytes, i.usage("b").bytes, i.usage("c").bytes),
            (INBOX_ROW_BYTES + 10, INBOX_ROW_BYTES + 7, 0)
        );
        assert!(i.ready("b", 1) && !i.ready("a", 1) && i.ready("a", 2));
        assert_eq!(i.app_of([2; 16], [1; 8]), Some("b"));
        assert_eq!(i.of_group(GroupTag([3; 16])), vec![([2; 16], [1; 8])]);
        i.ack([2; 16], [1; 8]);
        assert_eq!(i.usage("b").bytes, 0);
        assert!(!i.ready("b", 9));
        assert_eq!(i.app_of([2; 16], [1; 8]), None);
        // What `Next`, status and the sweep take from memory.
        assert!(i.holds("a") && !i.holds("b"));
        assert_eq!(i.acked_len(), 1);
        assert!(!i.prunes(100, &[]), "expires at 100");
        assert!(i.prunes(101, &[]));
        let mut fresh = Inbox::default();
        fresh.add(&row("a", 1, 10, None), 1);
        assert!(!fresh.prunes(101, &[]), "unacknowledged rows stay");
        assert!(!fresh.prunes(100, &[([1; 16], [1; 8])]));
        assert!(fresh.prunes(101, &[([1; 16], [1; 8])]), "acked by the step");
        // An acknowledged row is still held: delivered again, it is
        // ignored, as its row's insert is, until it is pruned.
        i.add(&row("b", 2, 7, Some([3; 16])), 4);
        assert_eq!(i.usage("b").bytes, 0);
        i.prune(100);
        i.add(&row("b", 2, 7, Some([3; 16])), 5);
        assert_eq!(i.usage("b").bytes, 0, "expires at 100, not before");
        i.prune(101);
        i.add(&row("b", 2, 7, Some([3; 16])), 6);
        assert_eq!(i.usage("b").bytes, INBOX_ROW_BYTES + 7);
    }

    #[test]
    fn inbox_admission_charges_only_new_rows_in_the_step() {
        let delivery = |src, id, len| Delivered {
            app: "chat".into(),
            src: NodeId([src; 16]),
            id: MsgId([id; 8]),
            group: None,
            payload: vec![0; len],
            expires: 0,
            meta: None,
        };
        let mut inbox = Inbox::default();
        let batch = [
            delivery(1, 1, 0),
            delivery(1, 1, 0),
            delivery(2, 1, 0),
            delivery(1, 2, 0),
        ];
        // Two distinct sources can each fill one slot with an empty row.
        assert_eq!(inbox.fitting_prefix(&batch, 2 * INBOX_ROW_BYTES, 4), 3);
        assert_eq!(inbox.fitting_prefix(&batch, u64::MAX, 2), 3);
        assert!(!inbox.has_room("chat", INBOX_ROW_BYTES - 1, 4));
        assert!(!inbox.has_room("chat", u64::MAX, 0));

        let meta = InboxMeta {
            app: "chat",
            src: [1; 16],
            msg_id: [1; 8],
            payload_len: 0,
            group: None,
            expires: 0,
            via: None,
        };
        inbox.add_meta(meta, 0);
        // Replays still succeed after limits have been lowered to zero,
        // both before and after the application's acknowledgment.
        assert_eq!(inbox.fitting_prefix(&batch, 0, 0), 2);
        inbox.ack([1; 16], [1; 8]);
        assert_eq!(inbox.fitting_prefix(&batch, 0, 0), 2);

        let large = [delivery(3, 1, 100), delivery(3, 2, 0)];
        assert_eq!(inbox.fitting_prefix(&large, INBOX_ROW_BYTES + 99, 4), 0);
        assert_eq!(inbox.fitting_prefix(&large, INBOX_ROW_BYTES + 100, 4), 1);
    }

    #[test]
    fn inbox_bounds_live_unicast_per_neighbor_while_preserving_headroom() {
        use crate::app::{DeliveryMeta, DeliveryTransport};

        assert_eq!(neighbor_unicast_share(0), 0);
        assert_eq!(neighbor_unicast_share(1), 0);
        assert_eq!(neighbor_unicast_share(2), 1);
        assert_eq!(neighbor_unicast_share(3), 2);
        assert_eq!(neighbor_unicast_share(4), 3);
        assert_eq!(neighbor_unicast_share(6), 4);
        assert_eq!(neighbor_unicast_share(4096), 3072);
        assert_eq!(neighbor_unicast_share(16 << 20), 12 << 20);
        // Never overflows on u64::MAX.
        assert!(neighbor_unicast_share(u64::MAX) < u64::MAX);

        let live_meta = |via: u8| {
            Some(DeliveryMeta::Live {
                hops: 1,
                age_ms: 0,
                via: NodeId([via; 16]),
                transport: DeliveryTransport::Quic,
                rssi_dbm: None,
                snr_qdb: None,
            })
        };
        let unicast = |src: u8, id: u8, via: u8, len: usize| Delivered {
            app: "chat".into(),
            src: NodeId([src; 16]),
            id: MsgId([id; 8]),
            group: None,
            payload: vec![0; len],
            expires: 0,
            meta: live_meta(via),
        };
        let group = |src: u8, id: u8, via: u8, len: usize| Delivered {
            app: "chat".into(),
            src: NodeId([src; 16]),
            id: MsgId([id; 8]),
            group: Some(GroupTag([9; 16])),
            payload: vec![0; len],
            expires: 0,
            meta: live_meta(via),
        };
        let add_delivered = |inbox: &mut Inbox, d: &Delivered, seq: u64| {
            inbox.add(
                &InboxRow {
                    app: d.app.clone(),
                    msg_id: d.id.0,
                    src: d.src.0,
                    group: d.group.map(|g| g.0),
                    payload: d.payload.clone(),
                    at: 0,
                    expires: 100,
                    meta: d.meta.clone(),
                },
                seq,
            );
        };

        // Row cap: max_rows = 6 -> source share 3, neighbor unicast share 4.
        let mut inbox = Inbox::default();
        let rogue = 0xaa;
        let honest = 0xbb;
        // One sender via rogue hits the 50% source share at 3 rows.
        for id in 1..=3 {
            let d = unicast(1, id, rogue, 0);
            assert_eq!(inbox.fitting_prefix([&d], u64::MAX, 6), 1);
            add_delivered(&mut inbox, &d, u64::from(id));
        }
        assert_eq!(
            inbox.fitting_prefix([&unicast(1, 4, rogue, 0)], u64::MAX, 6),
            0,
            "single source capped at half"
        );
        // A second distinct source through the same neighbor still fits (honest
        // relay aggregation gets past one source's 50% share up to 75%).
        let d4 = unicast(2, 1, rogue, 0);
        assert_eq!(inbox.fitting_prefix([&d4], u64::MAX, 6), 1);
        add_delivered(&mut inbox, &d4, 4);
        // A third synthetic source through the same neighbor hits the 75%
        // neighbor unicast cap (4 of 6 rows).
        assert_eq!(
            inbox.fitting_prefix([&unicast(3, 1, rogue, 0)], u64::MAX, 6),
            0,
            "neighbor unicast cap blocks synthetic sources"
        );
        // Replays of already-held keys from the capped neighbor still fit.
        assert_eq!(
            inbox.fitting_prefix([&unicast(2, 1, rogue, 0)], u64::MAX, 6),
            1
        );
        // Headroom remains for (a) another neighbor's unicast AND (b) group
        // data (even via the same neighbor or pulled from a mailbox).
        let other_uni = unicast(4, 1, honest, 0);
        assert_eq!(inbox.fitting_prefix([&other_uni], u64::MAX, 6), 1);
        add_delivered(&mut inbox, &other_uni, 5);
        let grp_via_rogue = group(5, 1, rogue, 0);
        assert_eq!(inbox.fitting_prefix([&grp_via_rogue], u64::MAX, 6), 1);
        let mb_entry = MailboxEntry {
            src: NodeId([6; 16]),
            msg_id: MsgId([1; 8]),
            payload: vec![],
        };
        let pulled = Delivered::pulled(
            "chat".into(),
            GroupTag([9; 16]),
            NodeId([0xcc; 16]),
            mb_entry,
            0,
        );
        assert_eq!(inbox.fitting_prefix([&pulled], u64::MAX, 6), 1);
        add_delivered(&mut inbox, &grp_via_rogue, 6);
        // Hard total ceiling still holds.
        assert_eq!(
            inbox.fitting_prefix([&unicast(7, 1, honest, 0)], u64::MAX, 6),
            0
        );
        // Acknowledging all rows from rogue reclaims its neighbor share cleanly.
        for (src, id) in [(1, 1), (1, 2), (1, 3), (2, 1)] {
            inbox.ack([src; 16], [id; 8]);
        }
        assert!(
            !inbox.apps["chat"]
                .unicast_neighbors
                .contains_key(&[rogue; 16]),
            "empty neighbor entry removed on ack"
        );
        assert_eq!(
            inbox.fitting_prefix([&unicast(3, 1, rogue, 0)], u64::MAX, 6),
            1
        );

        // Byte cap: max_bytes = 1000 -> neighbor unicast share 750.
        // Each 200-byte payload charges 328 bytes; 2 fit (656 <= 750), 3rd
        // (984 > 750) is deferred even under synthetic sources, leaving 344 B
        // for another neighbor or group delivery.
        let mut by_bytes = Inbox::default();
        let u1 = unicast(10, 1, rogue, 200);
        let u2 = unicast(11, 1, rogue, 200);
        let u3 = unicast(12, 1, rogue, 200);
        assert_eq!(by_bytes.fitting_prefix([&u1, &u2, &u3], 1000, 4096), 2);
        add_delivered(&mut by_bytes, &u1, 1);
        add_delivered(&mut by_bytes, &u2, 2);
        assert_eq!(by_bytes.fitting_prefix([&u3], 1000, 4096), 0);
        assert_eq!(
            by_bytes.fitting_prefix([&unicast(13, 1, honest, 200)], 1000, 4096),
            1
        );
        assert_eq!(
            by_bytes.fitting_prefix([&group(14, 1, rogue, 200)], 1000, 4096),
            1
        );

        // First-row exemption for a small operator-configured inbox: a single
        // row that fits the total budget can still enter an empty inbox.
        let fresh = Inbox::default();
        assert_eq!(
            fresh.fitting_prefix([&unicast(20, 1, rogue, 800)], 1000, 4),
            1
        );
    }

    /// A step that ended an attempt in flight can't be rolled back (the
    /// attempt would be in flight again with its reply consumed): refused,
    /// with an error no caller treats as survivable. Other steps roll back.
    #[test]
    fn a_step_that_landed_an_attempt_cannot_roll_back() {
        let cfg = ls::Config {
            concurrency: 1,
            max_data_bytes: 1 << 20,
            max_control_groups: 8,
            keep_accepted: 0,
        };
        let peer = PeerId([1; 16]);
        let mut sched = Sched::new(Scheduler::new(cfg).unwrap());
        let req = ls::Request {
            peer,
            key: MsgKey {
                src: NodeId([9; 16]),
                id: MsgId([1; 8]),
            },
            bytes: b"x".to_vec(),
            kind: ls::Kind::Data,
            stream: ls::Stream::Local,
            expires: 100 * SEC,
        };
        sched.edit().admit(req, SEC).unwrap();
        sched.committed(1);
        sched.durable(1);
        let t = sched
            .outside_step()
            .unwrap()
            .poll_transmit(SEC, |_, _| Some(0usize))
            .remove(0);
        // A step that ends nothing (an unknown attempt) rolls back.
        let other = ls::AttemptId(t.attempt.0 + 1);
        assert!(
            sched
                .complete(other, &peer, ls::Reply::Accepted, SEC)
                .is_err()
        );
        sched.roll_back().unwrap();
        // One that ended the attempt does not, and the attempt stays ended.
        sched
            .complete(t.attempt, &peer, ls::Reply::Accepted, SEC)
            .unwrap();
        let e = sched.roll_back().unwrap_err();
        assert!(e.downcast_ref::<RolledBack>().is_none());
        assert!(
            format!("{e:#}").contains("ended an attempt in flight"),
            "{e:#}"
        );
        assert!(!sched.get().is_in_flight(t.entry));
        // Committing it clears the mark: the next step rolls back again.
        sched.committed(1);
        sched.edit().retry_peer_now(&peer, 2 * SEC);
        sched.roll_back().unwrap();
    }

    /// The LoRa interfaces the test links are numbered with: `radio`, at
    /// core link 0.
    fn test_lora() -> super::super::links::LoraCores {
        let settings = crate::config::LoraSettings {
            radio: rnode::RadioConfig {
                frequency_hz: 869_525_000,
                bandwidth_hz: 125_000,
                tx_power_dbm: 14,
                spreading_factor: 9,
                coding_rate: 5,
            },
            duty: 0.1,
            addr: 9,
            cost: 700,
            key: [0; 32],
        };
        let id = crate::config::InterfaceId::new("radio").unwrap();
        [(0, super::super::links::Lora { id, settings })].into()
    }

    /// The links a step sees: one neighbor over two interfaces.
    fn two_links(peer: PeerId) -> Vec<Link> {
        // The radio took core link 0.
        let mut numbers = super::super::links::CoreNumbers::default();
        numbers.take();
        ["lan", "wan"]
            .iter()
            .map(|i| {
                let id =
                    crate::config::LinkId::new(crate::config::InterfaceId::new(i).unwrap(), peer);
                Link::quic(id, format!("p-{i}"))
            })
            .fold(Vec::new(), |mut v, mut l| {
                l.own_core_link(&test_lora(), &mut numbers);
                v.push(l);
                v
            })
    }

    /// The scheduler's pending entries: (id, counted attempts).
    fn pending(e: &Engine) -> Vec<(ls::EntryId, u32)> {
        e.sched
            .get()
            .entries()
            .filter(|x| x.state == ls::State::Pending)
            .map(|x| (x.id, x.attempts))
            .collect()
    }

    /// Start what is due at `now`, as `Daemon::dispatch` does, with the
    /// links the core's path table has up.
    fn poll(e: &mut Engine, links: &[Link], now: Time) -> Vec<ls::Transmit<usize, PeerId>> {
        let node = &e.state.node;
        let links = Links {
            links,
            lora: &Default::default(),
        };
        e.sched
            .outside_step()
            .unwrap()
            .poll_transmit(now, |p, len| {
                link_now(node, links, p, len, |l| {
                    node.paths[&NodeId(p.0)]
                        .get(&links.links[l].path)
                        .is_some_and(|s| s.up)
                })
            })
    }

    /// An engine whose node reaches peer [5; 16] over `lan` (link 0, cost
    /// 10) and `wan` (link 1, cost 20), both up, with one unicast message
    /// queued for it. Returns the engine, its links, the peer and its dir
    /// (kept alive).
    fn queued_for_two_links() -> (Engine, Vec<Link>, NodeId, tempfile::TempDir) {
        use mesh_core::PathState;
        use rand::SeedableRng as _;
        let _ = clock::start(None);
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("n.db")).unwrap();
        let peer = PeerId([5; 16]);
        let links = two_links(peer);
        let key = Arc::new(NodeKey::generate());
        let now = now_us();
        let id = crate::crypto::node_id(&key);
        let state = persist::State::open(&mut store, "me".into(), id, now, now).unwrap();
        let sched = Sched::new(Scheduler::new(sched_cfg()).unwrap());
        let mut e = Engine::new(
            store,
            state,
            sched,
            key,
            StdRng::seed_from_u64(1),
            None,
            None,
        )
        .unwrap();
        let p = NodeId(peer.0);
        e.state.node.paths = BTreeMap::from([(
            p,
            BTreeMap::from([
                ((1, STREAM_ADDR), PathState { cost: 10, up: true }),
                ((2, STREAM_ADDR), PathState { cost: 20, up: true }),
            ]),
        )]);
        e.state.node.routes.insert(p, p);
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let ((), fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.send_unicast(env, p, b"x".to_vec())?;
                Ok(())
            })
            .unwrap();
        e.commit(fx, None).unwrap();
        (e, links, p, dir)
    }

    fn sched_cfg() -> ls::Config {
        ls::Config {
            concurrency: 1,
            max_data_bytes: 1 << 20,
            max_control_groups: 8,
            keep_accepted: 0,
        }
    }

    /// A path change moves nothing: the step that takes the cheaper link
    /// down writes no outbox change, the entry keeps its id, and the next
    /// attempt goes out over the other link. A restart from the rows needs
    /// no step to put the queue anywhere either.
    #[test]
    fn a_path_change_moves_no_row() {
        use rand::SeedableRng as _;
        let (mut e, links, p, _dir) = queued_for_two_links();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let core = Config::default();
        let before = pending(&e);
        assert_eq!(before.len(), 1);
        let rows = e.sink.store().unwrap().outbox().unwrap();
        let lan = (1, STREAM_ADDR);
        let ((), fx) = e.run(&core, lk, |n, env| n.path_down(env, p, lan)).unwrap();
        assert!(e.sched.live.take_events().is_empty(), "no entry changed");
        e.commit(fx, None).unwrap();
        assert_eq!(pending(&e), before);
        assert_eq!(e.sink.store().unwrap().outbox().unwrap(), rows);

        // The restart: memory from the rows, the paths as the transport
        // has them (lan still down), and the entry goes out over wan.
        let paths = e.state.node.paths.clone();
        let Engine { sink, key, .. } = e;
        let mut store = sink.into_store();
        let now = now_us();
        let id = crate::crypto::node_id(&key);
        let state = persist::State::open(&mut store, "me".into(), id, now, now).unwrap();
        let sched = Sched::new(Scheduler::restore(sched_cfg(), store.outbox().unwrap()).unwrap());
        let mut e = Engine::new(
            store,
            state,
            sched,
            key,
            StdRng::seed_from_u64(2),
            None,
            None,
        )
        .unwrap();
        e.state.node.paths = paths;
        assert_eq!(pending(&e), before, "the rows' queue");
        let t = poll(&mut e, &links, now_us());
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].link, t[0].entry), (1, before[0].0), "over wan");
    }

    /// The peer answers UnknownCapRef for an attempt that went out over
    /// lan, which has gone down meanwhile: the repaired message keeps its
    /// entry and goes out over wan.
    #[test]
    fn a_reference_repaired_after_a_path_change_goes_over_the_new_link() {
        let (mut e, links, p, _dir) = queued_for_two_links();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let core = Config::default();
        let t = poll(&mut e, &links, now_us()).remove(0);
        assert_eq!(t.link, 0, "over the cheaper link");
        let ((), fx) = e
            .run(&core, lk, |n, env| n.path_down(env, p, (1, STREAM_ADDR)))
            .unwrap();
        e.commit(fx, None).unwrap();
        assert!(
            poll(&mut e, &links, now_us()).is_empty(),
            "one attempt per neighbor"
        );
        // The reply: the repaired copy (here the same bytes).
        e.state.ensure_clean().unwrap();
        let full = t.bytes.to_vec();
        let fx = e
            .retry_full(&core, lk, t.attempt, &t.peer, full, now_us())
            .unwrap();
        e.commit(fx, None).unwrap();
        assert_eq!(pending(&e), [(t.entry, 0)], "the same entry, not counted");
        let again = poll(&mut e, &links, now_us()).remove(0);
        assert_eq!((again.link, again.entry), (1, t.entry), "over wan");
    }

    /// lan goes down while an attempt is in flight on it, and the attempt
    /// is lost: the same entry is retried, after its backoff, over wan;
    /// and over lan again if lan is back by then.
    #[test]
    fn an_attempt_lost_with_its_link_is_retried_over_the_path_then() {
        let lost = ls::Reply::Lost {
            connection_replaced: false,
        };
        for lan_back in [false, true] {
            let (mut e, links, p, _dir) = queued_for_two_links();
            let lk = Links {
                links: &links,
                lora: &Default::default(),
            };
            let core = Config::default();
            let lan = (1, STREAM_ADDR);
            let t = poll(&mut e, &links, now_us()).remove(0);
            assert_eq!(t.link, 0);
            let ((), fx) = e.run(&core, lk, |n, env| n.path_down(env, p, lan)).unwrap();
            e.commit(fx, None).unwrap();
            e.sched
                .complete(t.attempt, &t.peer, lost, now_us())
                .unwrap();
            assert!(e.take_outcomes().is_empty(), "nothing for the core");
            e.commit_sched().unwrap();
            assert_eq!(pending(&e), [(t.entry, 1)], "kept, the attempt counted");
            if lan_back {
                let ((), fx) = e
                    .run(&core, lk, |n, env| n.path_up(env, p, lan, 10))
                    .unwrap();
                e.commit(fx, None).unwrap();
            }
            let due = e.sched.get().entry(t.entry).unwrap().next_try;
            let again = poll(&mut e, &links, due).remove(0);
            assert_eq!(again.entry, t.entry);
            assert_eq!(again.link, if lan_back { 0 } else { 1 });
        }
    }

    /// An engine with a manual sink (steps wait for [`Engine::flush`])
    /// whose node reaches peer [5; 16] over `lan` (link 0), up.
    fn manual_engine() -> (Engine, Vec<Link>, NodeId, tempfile::TempDir) {
        use mesh_core::PathState;
        use rand::SeedableRng as _;
        let _ = clock::start(None);
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("n.db")).unwrap();
        let peer = PeerId([5; 16]);
        let links = two_links(peer);
        let key = Arc::new(NodeKey::generate());
        let now = now_us();
        let id = crate::crypto::node_id(&key);
        let state = persist::State::open(&mut store, "me".into(), id, now, now).unwrap();
        let cfg = ls::Config {
            concurrency: 1,
            max_data_bytes: 1 << 20,
            max_control_groups: 8,
            keep_accepted: 0,
        };
        let sched = Sched::new(Scheduler::new(cfg).unwrap());
        let mut e = Engine::new(
            store,
            state,
            sched,
            key,
            StdRng::seed_from_u64(1),
            None,
            None,
        )
        .unwrap();
        e.sink = std::mem::replace(&mut e.sink, Sink::gone()).manual();
        let p = NodeId(peer.0);
        e.state.node.paths = BTreeMap::from([(
            p,
            BTreeMap::from([((1, STREAM_ADDR), PathState { cost: 10, up: true })]),
        )]);
        e.state.node.routes.insert(p, p);
        (e, links, p, dir)
    }

    impl Engine {
        /// Write what the manual sink holds, as the store thread does, and
        /// take it as durable (a failure: as the daemon takes one).
        fn flush(&mut self) -> Result<()> {
            match self.sink.flush() {
                Ok(Some(seq)) => {
                    self.durable_to(seq);
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(e) => {
                    self.state.failed(&format!("{e:#}"));
                    Err(e)
                }
            }
        }
    }

    /// A step's effects (a reply, the transmission it queued) leave only
    /// once its batch is durable; so does an effect held after it by a
    /// step that changed nothing (a duplicate's answer, say).
    #[test]
    fn effects_wait_for_their_steps_to_be_durable() {
        let (mut e, links, p, _dir) = manual_engine();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let ((), fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.send_unicast(env, p, b"x".to_vec())?;
                Ok(())
            })
            .unwrap();
        e.commit(fx, None).unwrap();
        let (tx, mut rx) = oneshot::channel();
        e.hold(Held::App(tx, Response::Ok));
        // A step that commits nothing, answered after the pending one.
        let ((), fx) = e.run(&Config::default(), lk, |_, _| Ok(())).unwrap();
        drop(fx);
        e.roll_back(false).unwrap();
        e.hold(Held::Wake);
        assert!(e.released().is_empty(), "released before durable");
        assert!(rx.try_recv().is_err());
        assert!(
            poll(&mut e, &links, now_us()).is_empty(),
            "sent before durable"
        );
        assert!(e.sink.store().unwrap().outbox().unwrap().is_empty());

        e.flush().unwrap();
        let out = e.released();
        assert!(
            matches!(out[..], [Held::App(..), Held::Wake]),
            "in the order held"
        );
        assert_eq!(poll(&mut e, &links, now_us()).len(), 1);
        assert_eq!(e.sink.store().unwrap().outbox().unwrap().len(), 1);
    }

    #[test]
    fn released_radio_binds_observe_revocations_applied_while_waiting() {
        let (mut e, links, peer, _dir) = manual_engine();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let (_, fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.send_unicast(env, peer, b"x".to_vec())
            })
            .unwrap();
        e.commit(fx, None).unwrap();

        let issuer = NodeId([81; 16]);
        for (addr, chain) in [(1, vec![peer, issuer]), (2, vec![issuer]), (3, vec![peer])] {
            e.hold(Held::Bind(
                0,
                Bound {
                    addr,
                    node: chain[0],
                    chain,
                    boot: 1,
                    seq: 0,
                    hello_id: MsgId([0; 8]),
                    public: [0; 32],
                    digest: [0; 4],
                },
            ));
        }
        assert!(e.released().is_empty());
        e.state.node.net_revoked.insert(
            issuer,
            mesh_core::msg::NetRevocation {
                subject: issuer,
                sig: [0; 64],
            },
        );
        e.flush().unwrap();
        assert!(matches!(&e.released()[..], [Held::Bind(_, b)] if b.addr == 3));
    }

    /// Rolling back a step restores what the step before it applied, even
    /// while that one is not durable yet (the database still holds the
    /// older value): the pre-images come from memory.
    #[test]
    fn a_rolled_back_step_restores_the_pending_value() {
        let (mut e, links, _p, _dir) = manual_engine();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let me = e.state.node.id;
        let tag = GroupTag([3; 16]);
        let ((), fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.subscribe(env, tag, vec![me], None)
            })
            .unwrap();
        e.commit(fx, None).unwrap();
        let applied = e.state.node.rows();
        let durable = persist::rows(e.sink.store().unwrap()).unwrap();
        assert_ne!(applied, durable, "the subscription is pending");
        let other = NodeId([8; 16]);
        let ((), _fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.subscribe(env, tag, vec![other], None)
            })
            .unwrap();
        assert_ne!(e.state.node.rows(), applied);
        e.roll_back(false).unwrap();
        assert_eq!(e.state.node.rows(), applied, "back to the pending value");
        e.flush().unwrap();
        assert_eq!(persist::rows(e.sink.store().unwrap()).unwrap(), applied);
    }

    /// A batch that fails to commit writes none of its steps and leaves the
    /// engine unusable (crash-only), with none of their effects released.
    #[test]
    fn a_failed_batch_writes_nothing_and_releases_nothing() {
        let (mut e, links, p, _dir) = manual_engine();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let rows = persist::rows(e.sink.store().unwrap()).unwrap();
        for body in [b"a".to_vec(), b"b".to_vec()] {
            let ((), fx) = e
                .run(&Config::default(), lk, |n, env| {
                    n.send_unicast(env, p, body)?;
                    Ok(())
                })
                .unwrap();
            e.commit(fx, None).unwrap();
            let (tx, _rx) = oneshot::channel();
            e.hold(Held::App(tx, Response::Ok));
        }
        e.sink
            .store()
            .unwrap()
            .conn()
            .execute_batch(
                "CREATE TEMP TRIGGER fail BEFORE INSERT ON outbox
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        let err = e.flush().unwrap_err();
        assert!(format!("{err:#}").contains("injected"), "{err:#}");
        assert!(e.released().is_empty(), "nothing released");
        assert!(e.sink.store().unwrap().outbox().unwrap().is_empty());
        assert_eq!(persist::rows(e.sink.store().unwrap()).unwrap(), rows);
        assert!(e.run(&Config::default(), lk, |_, _| Ok(())).is_err());
    }

    /// Add a datagram link to `peer` on interface `iface`, at `addr` (a
    /// radio neighbor heard at an address), numbered as the daemon does.
    fn add_datagram_link(links: &mut Vec<Link>, iface: &str, peer: PeerId, addr: Addr) {
        let mut l = datagram_link(iface, peer, (0, addr));
        l.own_core_link(&test_lora(), &mut Default::default());
        links.push(l);
    }

    /// A link to `peer` on interface `iface` that is a datagram link at
    /// `path`.
    fn datagram_link(iface: &str, peer: PeerId, path: Path) -> Link {
        let id = crate::config::LinkId::new(crate::config::InterfaceId::new(iface).unwrap(), peer);
        let mut l = Link::quic(id, format!("{iface}-{}", peer.0[0]));
        l.info.caps = mesh_link::LinkCaps {
            mtu: mesh_link::LORA_CAPS.mtu - 8,
            ..mesh_link::LORA_CAPS
        };
        l.path = path;
        l.bound = true;
        l
    }

    /// One core link carries several neighbors: a transmission on it is
    /// one admission per listed address, each its own neighbor's entry,
    /// and an address no link is is refused as down.
    #[test]
    fn a_transmission_admits_each_listed_neighbor() {
        let (mut e, mut links, a, _dir) = queued_for_two_links();
        let b = PeerId([6; 16]);
        add_datagram_link(&mut links, "radio", PeerId(a.0), 1);
        add_datagram_link(&mut links, "radio", b, 2);
        // One core link for the interface, the QUIC links' after it.
        let paths: Vec<Path> = links.iter().map(|l| l.path).collect();
        assert_eq!(
            paths,
            vec![(1, STREAM_ADDR), (2, STREAM_ADDR), (0, 1), (0, 2)]
        );
        let bytes = e.sched.get().entries().next().unwrap().bytes.to_vec();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let (refused, fx) = e
            .run(&Config::default(), lk, |_, env| {
                Ok(env.transmit(0, vec![1, 2, 3], bytes, Class::Data))
            })
            .unwrap();
        assert_eq!(refused, vec![(3, TxRefusal::Down)]);
        // `a` already had it queued; `b` gets an entry of its own.
        assert_eq!(fx.admitted, 2);
        e.commit(fx, None).unwrap();
        let peers: Vec<PeerId> = e.sched.get().entries().map(|x| x.peer).collect();
        assert_eq!(peers, vec![PeerId(a.0), b]);
    }

    /// The link an attempt takes is the first live path whose link takes
    /// its size: past a datagram link too small for it, to the next.
    #[test]
    fn an_attempt_takes_the_first_link_that_carries_it() {
        use mesh_core::PathState;
        let (mut e, mut links, a, _dir) = queued_for_two_links();
        add_datagram_link(&mut links, "radio", PeerId(a.0), 1);
        e.state
            .node
            .paths
            .get_mut(&a)
            .unwrap()
            .insert((0, 1), PathState { cost: 1, up: true });
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let up = |_| true;
        let peer = PeerId(a.0);
        assert_eq!(link_now(&e.state.node, lk, &peer, 100, up), Some(2));
        assert_eq!(link_now(&e.state.node, lk, &peer, 60_000, up), Some(0));
        assert_eq!(link_now(&e.state.node, lk, &peer, 1 << 20, up), None);
    }

    /// While a group is in `pull_pending`, live deliveries enter the inbox
    /// without advancing its pull cursor; pulled batches still advance it,
    /// and once `pull_pending` is cleared, live deliveries advance it again
    /// (spec/mailbox.md §6).
    #[test]
    fn live_delivery_holds_cursor_while_pull_pending() {
        let (mut e, links, root, _dir) = manual_engine();
        let lk = Links {
            links: &links,
            lora: &Default::default(),
        };
        let tag = GroupTag([7; 16]);
        let mb = NodeId([9; 16]);
        let sender = NodeId([5; 16]);
        let ((), mut fx) = e
            .run(&Config::default(), lk, |n, env| {
                n.subscribe(env, tag, vec![root], None)
            })
            .unwrap();
        fx.sub_app = Some((
            tag,
            Some(SubApp {
                app: "chat".into(),
                mailboxes: vec![mb],
                cursor: None,
                pulled_from: None,
            }),
        ));
        e.commit(fx, None).unwrap();
        e.flush().unwrap();

        let live = |id: u8| Delivered {
            app: "chat".into(),
            src: sender,
            id: MsgId([id; 8]),
            group: Some(tag),
            payload: vec![id],
            expires: 60 * SEC,
            meta: None,
        };

        // Caught up: live delivery advances the cursor.
        let mut fx = Effects::default();
        fx.deliveries.push(live(1));
        e.commit_rows(fx).unwrap();
        e.flush().unwrap();
        assert_eq!(e.subs[&tag].cursor, Some((sender, MsgId([1; 8]))));

        // While pending catch-up, live delivery must not jump the cursor.
        e.pull_pending.insert(tag);
        let mut fx = Effects::default();
        fx.deliveries.push(live(2));
        e.commit_rows(fx).unwrap();
        e.flush().unwrap();
        assert_eq!(e.subs[&tag].cursor, Some((sender, MsgId([1; 8]))));
        let persisted = e
            .sink
            .store()
            .unwrap()
            .sub_apps()
            .unwrap()
            .into_iter()
            .find(|(t, _)| *t == tag)
            .unwrap()
            .1;
        assert_eq!(persisted.cursor, Some((sender, MsgId([1; 8]))));

        // A pulled batch still advances the cursor even while pull_pending.
        let mut fx = Effects::default();
        fx.deliveries.push(live(3));
        fx.mailbox.pulled = Some((tag, mb, Some((sender, MsgId([3; 8])))));
        e.commit_rows(fx).unwrap();
        e.flush().unwrap();
        assert_eq!(e.subs[&tag].cursor, Some((sender, MsgId([3; 8]))));
        assert_eq!(e.subs[&tag].pulled_from, Some(mb));

        // Once caught up, live deliveries advance the cursor again.
        e.pull_pending.remove(&tag);
        let mut fx = Effects::default();
        fx.deliveries.push(live(4));
        e.commit_rows(fx).unwrap();
        e.flush().unwrap();
        assert_eq!(e.subs[&tag].cursor, Some((sender, MsgId([4; 8]))));

        // Unsubscribing drops the group from `pull_pending` as well.
        e.pull_pending.insert(tag);
        let fx = Effects {
            sub_app: Some((tag, None)),
            ..Default::default()
        };
        e.commit_rows(fx).unwrap();
        e.flush().unwrap();
        assert!(!e.pull_pending.contains(&tag));
    }

    /// On startup, `Engine::new` seeds `pull_pending` with every persisted
    /// subscription that lists mailboxes (and omits mailbox-less groups) so a
    /// restarted node holds its cursor until initial catch-up finishes
    /// (spec/mailbox.md §6).
    #[test]
    fn engine_startup_seeds_pull_pending_for_mailbox_groups_only() {
        use rand::SeedableRng as _;
        let _ = clock::start(None);
        let dir = tempfile::tempdir().unwrap();
        let store_path = dir.path().join("node.db");
        let key = Arc::new(NodeKey::generate());
        let id = crate::crypto::node_id(&key);
        let root = NodeId([1; 16]);
        let mb = NodeId([2; 16]);
        let with_mb = GroupTag([10; 16]);
        let without_mb = GroupTag([11; 16]);
        let open_engine = |seed| {
            let mut store = Store::open(&store_path).unwrap();
            let now = now_us();
            let state = persist::State::open(&mut store, "me".into(), id, now, now).unwrap();
            let sched = Sched::new(
                Scheduler::new(ls::Config {
                    concurrency: 1,
                    max_data_bytes: 1 << 20,
                    max_control_groups: 8,
                    keep_accepted: 0,
                })
                .unwrap(),
            );
            Engine::new(
                store,
                state,
                sched,
                key.clone(),
                StdRng::seed_from_u64(seed),
                None,
                None,
            )
            .unwrap()
        };

        {
            let mut e = open_engine(0);
            let links = Vec::new();
            let lk = Links {
                links: &links,
                lora: &Default::default(),
            };
            for (tag, mailboxes) in [(with_mb, vec![mb]), (without_mb, vec![])] {
                let ((), mut fx) = e
                    .run(&Config::default(), lk, |n, env| {
                        n.subscribe(env, tag, vec![root], None)
                    })
                    .unwrap();
                fx.sub_app = Some((
                    tag,
                    Some(SubApp {
                        app: "chat".into(),
                        mailboxes,
                        cursor: None,
                        pulled_from: None,
                    }),
                ));
                e.commit(fx, None).unwrap();
            }
            e.flush().unwrap();
        }

        let e = open_engine(1);
        assert!(e.pull_pending.contains(&with_mb));
        assert!(!e.pull_pending.contains(&without_mb));
    }
}
