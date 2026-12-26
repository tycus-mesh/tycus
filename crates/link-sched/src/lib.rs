//! Sans-IO link scheduler: what to send to which neighbor, when, and in what
//! order, shared by the QUIC daemon, the simulator and the radio driver.
//!
//! Nothing here reads a clock, touches a socket or a database, or decodes a
//! message ([`driver`] is the drivers' shared way to describe one; the
//! scheduler itself only masks the fixed-offset age when it compares two
//! queued copies of one message). The driver passes the time in, supplies
//! each message's metadata at admission ([`Request`]), carries out the
//! [`Transmit`]s it is handed,
//! feeds hop replies back ([`Scheduler::complete`]), and drains [`Event`]s:
//! entry [`Change`]s to persist as rows, [`Outcome`]s for the network core,
//! and [`Event::Room`] notices.
//!
//! # The queue is the neighbor's
//!
//! An entry is owed to a neighbor and names no link. Streams, quotas,
//! room, concurrency and [`Scheduler::in_flight_to`] are per neighbor.
//! The driver names the link each time it polls: a function from
//! (neighbor, message size) to the link an attempt would go out on now,
//! which for a node is the cheapest live path whose link takes that size
//! (`mesh_core::NetNode::paths_in_order`), or `None` when no live path
//! takes it. The [`Transmit`] carries the link chosen. An attempt that
//! comes back unaccepted is retried on whatever the function answers then:
//! the entry keeps its id, its place in its stream and its attempt count.
//! So when a neighbor's path changes nothing moves, and a neighbor
//! reachable over two links has one queue, one allowance and one attempt
//! in flight. A driver with several transports polls each with a function
//! that names only that transport's links: a transport is offered the
//! entries of the neighbors whose path is on it.
//!
//! # Ownership and custody
//!
//! - The **network core** owns branch delivery obligations ("this message is
//!   owed to that neighbor") and requests transmission with
//!   [`Scheduler::admit`].
//! - The **scheduler** accepts or refuses *queue admission*, and owns the
//!   queued entries, their retries and in-flight attempts. Admission does
//!   **not** discharge the core's obligation.
//! - The **transport** moves bytes and collects authenticated hop feedback,
//!   which the driver reports with [`Scheduler::complete`].
//! - [`Outcome`]s go back to the core, which resolves its obligation:
//!   [`Verdict::Accepted`] (the receiver committed it durably: the only
//!   verdict that completes custody transfer), [`Verdict::Rejected`] (a
//!   permanent refusal), [`Verdict::Busy`] (deferred: the scheduler keeps
//!   the entry and retries it; informational) and [`Verdict::Failed`] (the
//!   message expired before any acceptance).
//! - A refusal of admission for capacity ([`Admission::Refused`]) queues
//!   nothing and leaves the core's obligation pending. The scheduler
//!   remembers the refusal and emits [`Event::Room`] for that neighbor and
//!   [`Quota`] as soon as room is freed, so the core can try again.
//! - Every [`Outcome`] and [`Transmit`] carries the entry id, peer and
//!   message key (a [`Transmit`] also the link it goes out on); replies
//!   are matched by [`AttemptId`] and checked against the attempt's peer
//!   ([`Error::PeerMismatch`]), so a later hop outcome (a radio ACK, say)
//!   can't be applied to the wrong transfer.
//!
//! # Policy
//!
//! Ported from the QUIC daemon at 274bb76 (`crates/node/src/daemon.rs`
//! and `crates/node/src/store.rs`), which is the reference behaviour.
//!
//! - **Classes** ([`Class`]): revocations, then other control (joins,
//!   prunes, hellos), then data. Entries keep their order (by entry id)
//!   within one *stream*: a (class, [`Stream`]) pair, where the stream is
//!   the group or the unicast destination. From `stream_of` (daemon.rs).
//! - **Concurrency**: at most [`Config::concurrency`] attempts in flight
//!   per neighbor, over whichever links (the daemon sends one row per
//!   neighbor at a time; the radio also has one acknowledged transfer per
//!   interface, which is its driver's to keep with
//!   [`Scheduler::poll_one_with_peers`]). From `dispatch` (daemon.rs: a
//!   link with a row in flight is skipped).
//! - **Selection** ([`Scheduler::poll_transmit`]): walk a neighbor's
//!   entries by (class, id). An entry the driver names no link for (no
//!   live path takes it, or it is another transport's) is not started. An entry whose stream is blocked is skipped;
//!   an entry not yet due blocks its stream; a backing-off control entry
//!   also blocks data with the same stream key (data never passes the join
//!   it relies on); revocations block nothing outside their own stream.
//!   An entry in flight blocks its stream like one not yet due (only
//!   observable with a concurrency above 1). From `dispatch` (daemon.rs).
//! - **One attempt at a time across neighbors** ([`Scheduler::poll_one`],
//!   [`Scheduler::poll_one_with_peers`]): for a transport that carries one
//!   transfer at a time to several neighbors (a radio interface), the same
//!   selection, but only the single due stream head that comes first by
//!   (class, entry id) over the neighbors the driver names a link for is
//!   started; optionally with the same message to the other peers whose
//!   entry for it is itself a due stream head (one multicast transfer,
//!   one attempt per peer).
//! - **Coalescing** ([`implies`]): a new join or prune for (neighbor,
//!   group) supersedes pending joins and prunes for the same (neighbor,
//!   group) that are not in flight. A revocation supersedes an older pending one for
//!   the same subject only if `!old.sync || new.sync` and either (an older
//!   version whose rights are a subset of the new rights) or (the same
//!   version and rights). An in-flight entry that comes back without being
//!   accepted is retired if a newer pending entry implies it. From
//!   `implies`, `Step::coalesce` and `Step::retire_if_implied` (store.rs).
//! - **Branch close** ([`Scheduler::close_branch`]) drops pending data for
//!   (neighbor, group); entries in flight are marked abandoned. An abandoned
//!   entry that comes back accepted is accepted (custody moved anyway) and
//!   one refused for good is rejected (remembered as any rejection is, see
//!   Dedup); any other answer (busy, lost, expired) removes it as
//!   [`Removal::NoLongerOwed`] with no outcome: nothing is owed for it.
//!   An abandoned entry is not reported by [`Scheduler::in_flight_to`], so
//!   a branch that rejoins meanwhile gets it offered again by the core's
//!   replay; that admission ([`Admission::Duplicate`]) clears the mark.
//!   **Revocation retirement** ([`Scheduler::retire_revocations`]) does
//!   the same for a group's revocations to every neighbor. From
//!   `Step::close_branch`, `Step::retire_revocations` (store.rs), and the
//!   `abandon` set and `retry_row` (daemon.rs).
//! - **Quotas** (per neighbor, whatever links reach it): data bytes over
//!   [`Config::max_data_bytes`] refuse admission; joins and prunes over
//!   [`Config::max_control_groups`] distinct groups refuse admission;
//!   revocations are never refused. From
//!   `RealEnv::transmit` and the room computed in `run_core` (daemon.rs).
//! - **Backoff** ([`backoff`]): the next try is `now + 0.5 s ×
//!   2^min(attempts, 5)`, or `2^min(attempts, 7)` for slow defers
//!   ([`Defer::slow`]) and for reply codes this build doesn't know. A
//!   transport error on a replaced connection makes the neighbor's entries
//!   due now without counting an attempt; so does the driver when a
//!   neighbor becomes reachable ([`Scheduler::retry_peer_now`]). From
//!   `retry_row` and `on_hop_done` (daemon.rs) and `Step::retry_link_now`
//!   (store.rs), which were per link.
//! - **Expiry** ([`Scheduler::expire`]): entries not in flight whose
//!   message expired fail with [`Verdict::Failed`]; so does an attempt that
//!   comes back with a transport error after expiry. Every poll
//!   ([`Scheduler::poll_transmit`], [`Scheduler::poll_one`],
//!   [`Scheduler::poll_one_with_peers`]) fails expired entries first, so
//!   an expired message is never started ([`Scheduler::has_expired`] tells
//!   a driver that resolves outcomes in steps of its own to expire them in
//!   one first). From `expired_rows`, `fail_rows` and `on_hop_done`
//!   (daemon.rs).
//! - **Giving up**: a transport that gave up on the peer itself (a
//!   radio's absent receiver or round cap) reports [`Reply::Lost`], as a
//!   QUIC transport whose connection failed does: the entry stays owed and
//!   is retried with backoff until it is accepted, refused or expires,
//!   over whatever path the neighbor has then (spec/net.md, Custody).
//! - **Dedup**: one entry per (peer, message key), whatever links reach
//!   the peer. Admitting a message
//!   already queued is [`Admission::Duplicate`]; one already accepted is
//!   [`Admission::AlreadyAccepted`]; one the peer rejected for good is
//!   [`Admission::AlreadyRejected`]; one that failed or was superseded is
//!   queued afresh at the tail. An accepted or rejected entry keeps its
//!   row, without its bytes, until [`Config::keep_accepted`] past its
//!   expiry, so a message is never sent twice to a peer that accepted it
//!   and offered exactly once to one that refused it, by whatever path
//!   the core offers it again (a replay) and over
//!   whatever link. Only pending entries are coalesced, closed or
//!   retired, so that memory outlives a newer implying entry. From
//!   `Step::enqueue` and `Step::prune_done` (store.rs); the rejected
//!   memory replaced the core's per-neighbor refusal set.
//! - **`in_flight_to`** ([`Scheduler::in_flight_to`]): the keys queued or
//!   in flight for a peer and still owed (not abandoned), so the core does
//!   not offer them twice. From `RealEnv::in_flight_to` (daemon.rs).
//! - **Dry run** ([`Scheduler::would_admit`]): the answer
//!   [`Scheduler::admit`] would give, changing nothing, so a relay can
//!   decide before it commits anything whether any branch has room.
//! - **Configuration** ([`Config::for_node`]): one definition for every
//!   driver.
//! - **Durability** ([`Scheduler::commit_pending`], [`Scheduler::durable`]):
//!   a driver whose commits become durable after the step (a store on its
//!   own thread, batching steps) commits a step in memory with its
//!   sequence number; what it made eligible to start (the entries it
//!   added or changed, the new head of a stream whose head it ended, an
//!   attempt slot it freed) is not started, or due for
//!   [`Scheduler::next_wakeup`], until the driver reports that step
//!   durable. What was eligible before stays eligible, so steady
//!   admissions never starve a neighbor. An attempt is only ever started
//!   from rows that would survive a crash, in stream order across one.
//!   [`Scheduler::commit`] is durable at once.
//! - **One scheduler, several interfaces**: a poll or a wakeup
//!   ([`Scheduler::poll_transmit`], [`Scheduler::poll_one_with_peers`],
//!   [`Scheduler::next_wakeup`]) whose path function names only one
//!   interface's links is that interface's, so an interface that carries
//!   one transfer at a time is woken only for the neighbors whose path is
//!   on it, while dedup per (peer, key), the entry ids and the journal
//!   are one for every interface.
//!
//! ## Deliberate differences from the daemon
//!
//! - A join or prune over the control cap is **refused** explicitly
//!   ([`Admission::Refused`] with [`Quota::ControlGroups`]); the daemon
//!   dropped it while reporting success. The core rebuilds join state on
//!   its next refresh, and [`Event::Room`] tells it when that can work.
//! - Dedup is checked before coalescing: a duplicate admission never
//!   retires other entries (the daemon coalesced first, so a re-admitted
//!   old copy could retire a newer one).
//! - One key per message ([`Request::key`]) serves both dedup and
//!   `in_flight_to`; the daemon deduplicated on the wire (source, id) and
//!   reported `msg_key` to the core. Drivers pass `mesh_core::msg_key`.
//!   For a non-sync revocation that key is the record's content, so a
//!   wire-distinct copy of the same record (this node's own and a
//!   forwarded one) is a [`Admission::Duplicate`] or
//!   [`Admission::AlreadyAccepted`] here, where the daemon queued a second
//!   row that coalescing then retired (or sent again after acceptance).
//! - The queue is per neighbor, not per (interface, neighbor) link, and
//!   the link is chosen at each poll (see "The queue is the neighbor's").
//!   Dedup per (peer, key) is here, in the neighbor's one queue; the
//!   daemon's outbox rows no longer carry a `UNIQUE (peer, src, msg_id)`.
//! - Admitting a message already queued for the peer clears its abandoned
//!   mark: the core asking again means it is owed again. (The daemon
//!   asked the core instead, `owed_again`, when the entry came back.)
//! - Data larger than the whole quota is [`Admission::TooLarge`], a
//!   permanent answer, not a capacity refusal that room would never
//!   follow (the daemon refused it as "outbox full" every time).
//! - Re-encoding an attempt smaller ([`Scheduler::retry_with`]) frees room
//!   like any release. Like the daemon's `replace`, a larger re-encoding
//!   is not checked against the quota.
//! - An entry the peer refused for good keeps its row as
//!   [`State::Rejected`] (the daemon deleted it, and its core kept a
//!   refusal set of its own).
//! - Joins, prunes and revocations must be addressed to a group, and a
//!   revocation's record is required ([`Error::NeedsGroup`]); the daemon
//!   quietly skipped coalescing for such rows.
//!
//! # Persistence
//!
//! Entries have stable ids assigned by the scheduler. Each [`Change`] is a
//! row operation (insert, retime, replace bytes, mark accepted or
//! rejected, remove), in
//! the order it happened; applying them to a table reproduces
//! [`Scheduler::entries`], and [`Scheduler::restore`] rebuilds a scheduler
//! from such rows after a restart (with nothing in flight, as the daemon).
//! In-flight attempts, abandoned marks and pending room notices live in
//! memory only. Which links are up is the driver's to know: it says so
//! in every poll.
//!
//! Message bytes are shared ([`Bytes`]): a copy of the scheduler (the
//! daemon keeps one per step to roll back to) copies no message.
//!
//! # Cost
//!
//! Drivers call the polls on every event, so nothing on that path walks
//! the whole queue. An index derived from the entries (kept in step on
//! every change and restored by [`Scheduler::roll_back`]) holds pending
//! entries by expiry, settled ones by when they are forgotten, and each
//! neighbor's pending entries per (class, stream) with its quota counters.
//! [`Scheduler::has_expired`] is O(1); expiry costs O(log n) per entry it
//! ends; selection ([`Scheduler::poll_transmit`], [`Scheduler::poll_one`],
//! [`Scheduler::poll_one_with_peers`], [`Scheduler::next_wakeup`]) costs
//! per stream of the neighbors with pending entries, not per entry (the
//! driver's path function is called once per candidate); quota checks are
//! O(log n).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::Arc;

use mesh_core::{Defer, GroupTag, MsgKey, NodeId, Refusal, SEC, Time};

pub mod driver;

/// Message bytes, shared between entries, attempts, events and copies of
/// the scheduler.
pub type Bytes = Arc<[u8]>;

/// The first retry delay: 0.5 s, doubled per attempt up to a cap.
pub const BACKOFF_BASE: Time = SEC / 2;
/// Doublings for ordinary retries (16 s at most).
pub const FAST_CAP: u32 = 5;
/// Doublings for slow defers and unknown reply codes (64 s at most).
pub const SLOW_CAP: u32 = 7;

/// The delay before the next try of an entry that has had `attempts`
/// counted retries (`retry_row`, daemon.rs).
pub fn backoff(attempts: u32, slow: bool) -> Time {
    let cap = if slow { SLOW_CAP } else { FAST_CAP };
    BACKOFF_BASE << attempts.min(cap)
}

/// A queued entry's stable id; ids grow with admission order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(pub u64);

/// One transmission attempt of an entry (in memory only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttemptId(pub u64);

/// A revocation record's coalescing metadata. An empty sync request (no
/// record, spec/net.md, Revoke) has no rights, a zero subject and version
/// 0: it replaces only another empty sync request, and never a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub subject: NodeId,
    /// Revoked rights, as a bitmask (0: an empty sync request).
    pub rights: u8,
    pub version: u32,
    /// A sync request: asks the neighbor to answer with its own set.
    pub sync: bool,
}

/// What a message is, as far as scheduling cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Data,
    Join,
    Prune,
    Revocation(Revocation),
    /// Other control: hellos, link state.
    Control,
}

impl Kind {
    pub fn class(&self) -> Class {
        match self {
            Kind::Revocation(_) => Class::Revocation,
            Kind::Data => Class::Data,
            Kind::Join | Kind::Prune | Kind::Control => Class::Control,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Kind::Data => "data",
            Kind::Join => "join",
            Kind::Prune => "prune",
            Kind::Revocation(_) => "revocation",
            Kind::Control => "control",
        }
    }

    /// Counted against [`Config::max_data_bytes`] (the daemon's room
    /// counted everything but joins, prunes and revocations).
    fn uses_bytes(&self) -> bool {
        matches!(self, Kind::Data | Kind::Control)
    }

    fn is_join_or_prune(&self) -> bool {
        matches!(self, Kind::Join | Kind::Prune)
    }
}

/// Dispatch priority, highest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    /// Security first: it may pass everything. A receiver not on the
    /// group's tree yet defers it (spec/net.md, Revoke, "Storage").
    Revocation = 0,
    /// Joins, prunes, hellos.
    Control = 1,
    Data = 2,
}

/// The stream within a class whose order is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    Group(GroupTag),
    /// Unicast destination.
    Node(NodeId),
    /// Neither (hop-local messages).
    Local,
}

impl Stream {
    fn group(&self) -> Option<GroupTag> {
        match self {
            Stream::Group(g) => Some(*g),
            _ => None,
        }
    }
}

/// Whether queuing `new` makes a pending `old` for the same neighbor and
/// group redundant (`implies`, store.rs).
/// - A join or prune replaces any join or prune: soft state, only the
///   latest matters.
/// - A revocation replaces one for the same subject that it fully implies:
///   an older version whose rights it covers, or the same record again. A
///   sync request is only replaced by another sync request, so the ask for
///   an answer is never lost.
pub fn implies(new: &Kind, old: &Kind) -> bool {
    match (new, old) {
        (Kind::Join | Kind::Prune, Kind::Join | Kind::Prune) => true,
        (Kind::Revocation(n), Kind::Revocation(o)) => {
            o.subject == n.subject
                && (!o.sync || n.sync)
                && ((o.version < n.version && o.rights & !n.rights == 0)
                    || (o.version == n.version && o.rights == n.rights))
        }
        _ => false,
    }
}

/// A transmission the core asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<P> {
    /// The neighbor it is owed to. No link: the driver names one when it
    /// polls.
    pub peer: P,
    /// The message's dedup identity (`mesh_core::msg_key`).
    pub key: MsgKey,
    /// Opaque: never decoded here. The driver restamps the message's age
    /// (`mesh_core::msg::restamp`, from `expires`) whenever it takes bytes
    /// out of a [`Transmit`] or an [`Outcome`], so the time spent queued
    /// here counts.
    pub bytes: Vec<u8>,
    pub kind: Kind,
    pub stream: Stream,
    /// When the message expires on this node (µs, same clock as `now`: the
    /// node's monotonic clock, never wall-clock time).
    pub expires: Time,
}

/// Whether an entry still waits for delivery, or how the peer settled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Queued or in flight.
    Pending,
    /// The peer accepted it durably. Kept, without its bytes, until
    /// [`Config::keep_accepted`] past its expiry, so it is not sent again.
    Accepted,
    /// The peer refused it for good ([`Reply::Rejected`]). Kept like an
    /// accepted entry, so it is not offered again.
    Rejected,
}

/// A queued transmission: one row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<P> {
    pub id: EntryId,
    pub peer: P,
    pub key: MsgKey,
    /// Empty once accepted or rejected.
    pub bytes: Bytes,
    pub kind: Kind,
    pub stream: Stream,
    pub expires: Time,
    /// Counted retries (not every attempt counts; see [`backoff`]).
    pub attempts: u32,
    pub next_try: Time,
    pub state: State,
}

/// Which per-neighbor bound refused an admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Quota {
    /// [`Config::max_data_bytes`].
    DataBytes,
    /// [`Config::max_control_groups`].
    ControlGroups,
}

/// The answer to [`Scheduler::admit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Queued(EntryId),
    /// The same message is already queued or in flight to this peer.
    Duplicate(EntryId),
    /// This peer already accepted it.
    AlreadyAccepted(EntryId),
    /// This peer refused it for good: it is not offered again.
    AlreadyRejected(EntryId),
    /// Nothing was queued; the core's obligation is still pending.
    /// [`Event::Room`] follows when room is freed.
    Refused(Quota),
    /// Larger than [`Config::max_data_bytes`] on its own: no room will
    /// ever come for it, so this is permanent (no [`Event::Room`]).
    TooLarge,
}

/// An attempt to carry out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transmit<L, P> {
    pub attempt: AttemptId,
    pub entry: EntryId,
    /// The link the driver chose for this attempt when it polled.
    pub link: L,
    pub peer: P,
    pub key: MsgKey,
    /// The bytes as queued: the driver restamps their age from `expires`
    /// when they leave ([`driver::aged`]).
    pub bytes: Bytes,
    /// The entry's [`Request::expires`].
    pub expires: Time,
}

/// What came back for an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The receiver committed it durably.
    Accepted,
    /// A permanent refusal.
    Rejected(Refusal),
    /// A refusal code this build doesn't know: a compatibility problem,
    /// not a delivery. Kept and retried slowly until it expires.
    RejectedUnknown(u8),
    /// A retryable condition.
    Busy(Defer),
    /// A busy code this build doesn't know: retried slowly.
    BusyUnknown(u8),
    /// No reply (transport error). `connection_replaced`: the connection
    /// it used was replaced by a live one, so retry there now.
    /// A transport that gave up on the peer (a radio's ARQ) reports this
    /// too.
    Lost { connection_replaced: bool },
}

/// The result for the core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Custody transferred.
    Accepted { bytes: Bytes },
    /// Refused for good; the entry is kept, without its bytes, as
    /// [`State::Rejected`].
    Rejected { refusal: Refusal, bytes: Bytes },
    /// Deferred; the scheduler keeps it and tries again at `next_try`.
    Busy { defer: Defer, next_try: Time },
    /// Expired before any acceptance; the entry is gone.
    Failed { bytes: Bytes },
}

/// An outcome for the core, with its correlation fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome<P> {
    pub entry: EntryId,
    pub peer: P,
    pub key: MsgKey,
    /// The entry's [`Request::expires`]: what the driver restamps the
    /// verdict's bytes from before the core sees them.
    pub expires: Time,
    pub verdict: Verdict,
}

/// Why an entry was removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    Expired,
    /// A newer entry implies it ([`implies`]).
    Superseded,
    /// [`Scheduler::close_branch`].
    BranchClosed,
    /// [`Scheduler::retire_revocations`].
    RevocationsRetired,
    /// It came back while abandoned, neither accepted nor refused.
    NoLongerOwed,
    /// An accepted or rejected entry's dedup memory ran out.
    Forgotten,
}

/// A row operation, in the order it happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change<P> {
    Inserted(Entry<P>),
    Retimed {
        id: EntryId,
        attempts: u32,
        next_try: Time,
    },
    /// The same message re-encoded ([`Scheduler::retry_with`]).
    Replaced {
        id: EntryId,
        bytes: Bytes,
        next_try: Time,
    },
    /// State [`State::Accepted`], bytes dropped.
    Accepted {
        id: EntryId,
    },
    /// State [`State::Rejected`], bytes dropped.
    Rejected {
        id: EntryId,
    },
    Removed {
        id: EntryId,
        reason: Removal,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P> {
    Change(Change<P>),
    Outcome(Outcome<P>),
    /// Room was freed in `peer`'s queue for `quota` after an admission
    /// refusal.
    Room {
        peer: P,
        quota: Quota,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Attempts in flight per neighbor (the daemon and the radio: 1).
    pub concurrency: usize,
    /// Bytes of data and other non-join control queued per neighbor
    /// (`max_outbox_bytes`).
    pub max_data_bytes: u64,
    /// Distinct groups with a queued join or prune per neighbor
    /// (`max_control_rows`).
    pub max_control_groups: usize,
    /// How long past its expiry an accepted or rejected entry is
    /// remembered (the daemon: `expiry_slack_s + keep_done_s`).
    pub keep_accepted: Time,
}

impl Config {
    /// The configuration every driver uses (daemon, simulator, radio), so
    /// their policies don't drift apart:
    /// - one attempt in flight per neighbor (one QUIC request, or one
    ///   acknowledged radio transfer waiting for its hop outcome), over
    ///   whichever link reaches it;
    /// - `max_data_bytes` of data and other non-join control per neighbor;
    /// - joins and prunes for up to twice `core.max_trees` groups per
    ///   neighbor
    ///   (every tree this node may hold, with room for prunes of old trees
    ///   beside joins of new ones);
    /// - accepted entries remembered for the expiry slack plus `keep_done`
    ///   past their message's expiry, so a copy that could still be
    ///   accepted is never sent again (rejected entries alike).
    pub fn for_node(core: &mesh_core::Config, max_data_bytes: u64, keep_done: Time) -> Self {
        Config {
            concurrency: 1,
            max_data_bytes,
            max_control_groups: core.max_trees.saturating_mul(2),
            keep_accepted: mesh_core::config::us(core.expiry_slack_s * 1000.0)
                .saturating_add(keep_done),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("concurrency must be at least 1")]
    ZeroConcurrency,
    #[error("a {0} must be addressed to a group")]
    NeedsGroup(&'static str),
    #[error("no attempt {0:?} in flight")]
    UnknownAttempt(AttemptId),
    #[error("attempt {attempt:?} (entry {entry:?}) answered by another peer")]
    PeerMismatch { attempt: AttemptId, entry: EntryId },
    #[error("entry id {0:?} restored twice")]
    DuplicateEntry(EntryId),
    #[error("entries {0:?} and {1:?} hold the same message for the same peer")]
    DuplicateKey(EntryId, EntryId),
}

#[derive(Clone, Debug)]
struct Slot<P> {
    entry: Entry<P>,
    flight: Option<AttemptId>,
    /// Its obligation ended while it was in flight.
    abandoned: bool,
}

impl<P> Slot<P> {
    fn pending(&self) -> bool {
        self.entry.state == State::Pending
    }
}

/// The scheduler for a node's neighbors, over every link. See the crate
/// docs.
#[derive(Clone, Debug)]
pub struct Scheduler<P> {
    cfg: Config,
    next_id: u64,
    next_attempt: u64,
    slots: BTreeMap<EntryId, Slot<P>>,
    keys: BTreeMap<(P, MsgKey), EntryId>,
    attempts: BTreeMap<AttemptId, EntryId>,
    /// Derived from `slots`: what the polls, admission and expiry look up,
    /// so that their cost follows what they find, not the queue's length.
    index: Index<P>,
    want_room: BTreeSet<(P, Quota)>,
    events: Vec<Event<P>>,
    /// While a step is open ([`Scheduler::begin`]): what it changed.
    journal: Option<Journal<P>>,
    /// What steps committed in memory but not yet durable made eligible
    /// to start ([`Scheduler::commit_pending`]): held until
    /// [`Scheduler::durable`] reaches them.
    holds: Holds<P>,
}

/// What pending steps hold back from starting, each with the latest step
/// (sequence number) that holds it.
#[derive(Clone, Debug)]
struct Holds<P> {
    /// Entries a pending step added or changed.
    entries: BTreeMap<EntryId, u64>,
    /// Streams whose head a pending step ended or removed (or, for data,
    /// the last control entry ahead of it): their new head waits.
    streams: BTreeMap<(P, Class, Stream), u64>,
    /// Attempt slots a pending step freed (ended an attempt), per neighbor
    /// and step: the neighbor may use the slots that were free already,
    /// not these.
    slots: BTreeMap<P, BTreeMap<u64, usize>>,
}

impl<P> Default for Holds<P> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            streams: BTreeMap::new(),
            slots: BTreeMap::new(),
        }
    }
}

/// The undo journal of an open step: the state of every entry the step
/// touched as it was when the step began (`None`: it did not exist), and
/// the small rest of the scheduler. `keys`, `attempts` and the index
/// follow from the entries and are rebuilt for the touched ones.
#[derive(Clone, Debug)]
struct Journal<P> {
    slots: BTreeMap<EntryId, Option<Slot<P>>>,
    next_id: u64,
    next_attempt: u64,
    want_room: BTreeSet<(P, Quota)>,
    /// Events queued before the step began and still queued (the rest
    /// are the step's).
    events_before: usize,
}

/// Lookups derived from the entries, kept in step with them: every change
/// to an entry's indexed fields (state, attempt in flight, kind, stream,
/// expiry, byte length) goes through [`Index::remove`] before and
/// [`Index::add`] after, so the index is always exactly what
/// [`Index::of`] would build from the entries (empty sets and zero
/// counters are dropped, so equal entries give an equal index).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Index<P> {
    /// Pending entries not in flight, by message expiry: what expires.
    expiry: BTreeSet<(Time, EntryId)>,
    /// Accepted and rejected entries, by when their dedup memory runs out
    /// (expiry plus [`Config::keep_accepted`]).
    forget: BTreeSet<(Time, EntryId)>,
    /// Pending entries per neighbor.
    peers: BTreeMap<P, PeerIndex>,
}

/// One neighbor's pending entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PeerIndex {
    /// By (class, stream), in id order (in flight or not).
    streams: BTreeMap<(Class, Stream), BTreeSet<EntryId>>,
    /// Those in flight.
    flying: BTreeSet<EntryId>,
    /// Bytes counted against [`Config::max_data_bytes`].
    bytes: u64,
    /// Joins and prunes per group.
    control: BTreeMap<GroupTag, usize>,
}

impl<P: Ord + Clone> Index<P> {
    fn new() -> Self {
        Self {
            expiry: BTreeSet::new(),
            forget: BTreeSet::new(),
            peers: BTreeMap::new(),
        }
    }

    /// The index of `slots`, built from scratch.
    fn of<'a>(slots: impl Iterator<Item = &'a Slot<P>>, keep: Time) -> Self
    where
        P: 'a,
    {
        let mut ix = Self::new();
        for s in slots {
            ix.add(s, keep);
        }
        ix
    }

    fn add(&mut self, s: &Slot<P>, keep: Time) {
        let e = &s.entry;
        if !s.pending() {
            self.forget.insert((e.expires.saturating_add(keep), e.id));
            return;
        }
        if s.flight.is_none() {
            self.expiry.insert((e.expires, e.id));
        }
        let li = self.peers.entry(e.peer.clone()).or_default();
        li.streams
            .entry((e.kind.class(), e.stream))
            .or_default()
            .insert(e.id);
        if s.flight.is_some() {
            li.flying.insert(e.id);
        }
        if e.kind.uses_bytes() {
            li.bytes += e.bytes.len() as u64;
        }
        if e.kind.is_join_or_prune()
            && let Some(g) = e.stream.group()
        {
            *li.control.entry(g).or_default() += 1;
        }
    }

    /// Undo [`Index::add`] of the same slot.
    fn remove(&mut self, s: &Slot<P>, keep: Time) {
        let e = &s.entry;
        if !s.pending() {
            let had = self.forget.remove(&(e.expires.saturating_add(keep), e.id));
            debug_assert!(had, "index out of step");
            return;
        }
        if s.flight.is_none() {
            let had = self.expiry.remove(&(e.expires, e.id));
            debug_assert!(had, "index out of step");
        }
        let li = self.peers.get_mut(&e.peer).expect("index out of step");
        let k = (e.kind.class(), e.stream);
        let ids = li.streams.get_mut(&k).expect("index out of step");
        ids.remove(&e.id);
        if ids.is_empty() {
            li.streams.remove(&k);
        }
        if s.flight.is_some() {
            li.flying.remove(&e.id);
        }
        if e.kind.uses_bytes() {
            li.bytes -= e.bytes.len() as u64;
        }
        if e.kind.is_join_or_prune()
            && let Some(g) = e.stream.group()
        {
            let n = li.control.get_mut(&g).expect("index out of step");
            *n -= 1;
            if *n == 0 {
                li.control.remove(&g);
            }
        }
        if li.streams.is_empty() {
            debug_assert!(li.flying.is_empty() && li.bytes == 0 && li.control.is_empty());
            self.peers.remove(&e.peer);
        }
    }

    /// The pending entries for `peer`, in id order within each (class,
    /// stream).
    fn streams(&self, peer: &P) -> impl Iterator<Item = (&(Class, Stream), &BTreeSet<EntryId>)> {
        self.peers.get(peer).into_iter().flat_map(|li| &li.streams)
    }

    /// The pending entries in (class, stream) for `peer`, by id.
    fn stream(&self, peer: &P, class: Class, stream: Stream) -> Option<&BTreeSet<EntryId>> {
        self.peers.get(peer)?.streams.get(&(class, stream))
    }
}

impl<P: Ord + Clone + Debug> Scheduler<P> {
    pub fn new(cfg: Config) -> Result<Self, Error> {
        if cfg.concurrency == 0 {
            return Err(Error::ZeroConcurrency);
        }
        Ok(Self {
            cfg,
            next_id: 1,
            next_attempt: 1,
            slots: BTreeMap::new(),
            keys: BTreeMap::new(),
            attempts: BTreeMap::new(),
            index: Index::new(),
            want_room: BTreeSet::new(),
            events: Vec::new(),
            journal: None,
            holds: Holds::default(),
        })
    }

    /// Rebuild from persisted rows (after a restart: nothing in flight).
    pub fn restore(cfg: Config, rows: impl IntoIterator<Item = Entry<P>>) -> Result<Self, Error> {
        let mut s = Self::new(cfg)?;
        for e in rows {
            validate(&e.kind, &e.stream)?;
            if s.slots.contains_key(&e.id) {
                return Err(Error::DuplicateEntry(e.id));
            }
            if let Some(other) = s.keys.insert((e.peer.clone(), e.key), e.id) {
                return Err(Error::DuplicateKey(other, e.id));
            }
            s.next_id = s.next_id.max(e.id.0 + 1);
            let slot = Slot {
                entry: e,
                flight: None,
                abandoned: false,
            };
            s.index.add(&slot, s.cfg.keep_accepted);
            s.slots.insert(slot.entry.id, slot);
        }
        Ok(s)
    }

    /// Panics unless the derived lookups (message keys, attempts, the
    /// index) are exactly what the entries give: for tests.
    #[doc(hidden)]
    pub fn check_consistent(&self) {
        let index = Index::of(self.slots.values(), self.cfg.keep_accepted);
        assert_eq!(self.index, index, "index out of step with the entries");
        let keys: BTreeMap<(P, MsgKey), EntryId> = self
            .slots
            .values()
            .map(|s| ((s.entry.peer.clone(), s.entry.key), s.entry.id))
            .collect();
        assert_eq!(self.keys, keys, "message keys out of step");
        let attempts: BTreeMap<AttemptId, EntryId> = self
            .slots
            .values()
            .filter_map(|s| s.flight.map(|a| (a, s.entry.id)))
            .collect();
        assert_eq!(self.attempts, attempts, "attempts out of step");
        // The selection rule as the crate docs read it, walking every
        // pending entry of the neighbor by (class, id): what `heads`
        // computes per stream from the index.
        let peers: BTreeSet<&P> = self.slots.values().map(|s| &s.entry.peer).collect();
        for peer in peers {
            let mut rows: Vec<(Class, EntryId)> = self
                .slots
                .values()
                .filter(|s| s.pending() && s.entry.peer == *peer)
                .map(|s| (s.entry.kind.class(), s.entry.id))
                .collect();
            rows.sort();
            let mut flying = 0;
            let mut blocked = BTreeSet::new();
            for (class, id) in &rows {
                let s = &self.slots[id];
                if s.flight.is_some() {
                    flying += 1;
                    block(&mut blocked, *class, s.entry.stream);
                }
            }
            let mut heads = Vec::new();
            for (class, id) in rows {
                let s = &self.slots[&id];
                if s.flight.is_some() || blocked.contains(&(class, s.entry.stream)) {
                    continue;
                }
                block(&mut blocked, class, s.entry.stream);
                heads.push(id);
            }
            assert_eq!(self.heads(peer), (flying, heads), "heads of {peer:?}");
        }
    }

    /// Pending entries (queued or in flight).
    pub fn pending_len(&self) -> usize {
        self.slots.len() - self.index.forget.len()
    }

    /// Accepted and rejected entries kept for dedup.
    pub fn settled_len(&self) -> usize {
        self.index.forget.len()
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Events since the last call, in order.
    pub fn take_events(&mut self) -> Vec<Event<P>> {
        if let Some(j) = &mut self.journal {
            j.events_before = 0;
        }
        std::mem::take(&mut self.events)
    }

    /// Open a step: from now until [`Scheduler::commit`] or
    /// [`Scheduler::roll_back`], every change is journaled so that a roll
    /// back returns the scheduler to this point, at a cost proportional to
    /// what the step touched. Opening a step that is open is a no-op.
    pub fn begin(&mut self) {
        if self.journal.is_some() {
            return;
        }
        self.journal = Some(Journal {
            slots: BTreeMap::new(),
            next_id: self.next_id,
            next_attempt: self.next_attempt,
            want_room: self.want_room.clone(),
            events_before: self.events.len(),
        });
    }

    /// Whether a step is open.
    pub fn in_step(&self) -> bool {
        self.journal.is_some()
    }

    /// Keep the open step's changes (no-op without one), durable at once:
    /// what it queued may be started.
    pub fn commit(&mut self) {
        self.journal = None;
    }

    /// Keep the open step's changes in memory (no-op without one), as step
    /// `seq` of a driver whose commits become durable later. What the step
    /// made eligible to start is held back from the polls (and from
    /// [`Scheduler::next_wakeup`]) until [`Scheduler::durable`] reaches
    /// `seq`, so an attempt only ever starts from rows that would survive a
    /// crash, in stream order across one:
    ///
    /// - every entry the step added or changed;
    /// - the new head of every stream whose head the step ended or removed
    ///   (accepted, refused, expired, superseded), and of the data stream
    ///   a removed control entry was the last block of;
    /// - every attempt slot the step freed by ending an attempt: the
    ///   neighbor may still use the slots that were free before.
    ///
    /// Nothing else is held: a step that only admits entries for a
    /// neighbor never holds back what was already eligible for it. Sequence numbers
    /// must grow, and polls happen outside any step (an attempt a poll
    /// inside the step started would not be held).
    pub fn commit_pending(&mut self, seq: u64) {
        let Some(j) = self.journal.take() else {
            return;
        };
        let mut streams = Vec::new();
        for (id, before) in &j.slots {
            let now = self.slots.get(id);
            if now.is_some() {
                self.holds.entries.insert(*id, seq);
            }
            let Some(b) = before else { continue };
            if b.flight.is_some() && now.is_none_or(|n| n.flight.is_none()) {
                *self
                    .holds
                    .slots
                    .entry(b.entry.peer.clone())
                    .or_default()
                    .entry(seq)
                    .or_default() += 1;
            }
            if b.pending() && now.is_none_or(|n| !n.pending()) {
                streams.push((
                    *id,
                    b.entry.peer.clone(),
                    b.entry.kind.class(),
                    b.entry.stream,
                ));
            }
        }
        for (id, peer, class, stream) in streams {
            let li = self.index.peers.get(&peer);
            let first = |c: Class| li.and_then(|li| li.streams.get(&(c, stream))?.first().copied());
            // Something ahead of the stream's current head is gone.
            if first(class).is_some_and(|h| h > id) {
                self.holds
                    .streams
                    .insert((peer.clone(), class, stream), seq);
            }
            // The last control entry of the stream key is gone: data was
            // blocked behind it.
            if class == Class::Control && first(Class::Control).is_none() {
                self.holds.streams.insert((peer, Class::Data, stream), seq);
            }
        }
    }

    /// Steps up to `seq` are durable: what they held may start.
    pub fn durable(&mut self, seq: u64) {
        let h = &mut self.holds;
        h.entries.retain(|_, s| *s > seq);
        h.streams.retain(|_, s| *s > seq);
        h.slots.retain(|_, by| {
            by.retain(|s, _| *s > seq);
            !by.is_empty()
        });
    }

    /// Whether entry `id` waits for a step to become durable
    /// ([`Scheduler::commit_pending`]): its own, or the one that made it
    /// its stream's head.
    pub fn is_undurable(&self, id: EntryId) -> bool {
        self.slots.get(&id).is_some_and(|s| self.held(s))
    }

    fn held(&self, s: &Slot<P>) -> bool {
        let e = &s.entry;
        self.holds.entries.contains_key(&e.id)
            || self
                .holds
                .streams
                .contains_key(&(e.peer.clone(), e.kind.class(), e.stream))
    }

    /// Attempt slots of `peer` freed by steps not yet durable.
    fn freed(&self, peer: &P) -> usize {
        self.holds.slots.get(peer).map_or(0, |by| by.values().sum())
    }

    /// Undo the open step (no-op without one): entries, attempts in
    /// flight, room notices owed and counters go back to what
    /// they were at [`Scheduler::begin`]. Events the step queued that were
    /// not taken are dropped; events already taken are the caller's to
    /// discard.
    pub fn roll_back(&mut self) {
        let Some(j) = self.journal.take() else {
            return;
        };
        // What the touched entries index now goes, then what they indexed
        // when the step began comes back (two passes: a step may have
        // moved a message key from one entry to another).
        let keep = self.cfg.keep_accepted;
        for id in j.slots.keys() {
            if let Some(s) = self.slots.remove(id) {
                let k = (s.entry.peer.clone(), s.entry.key);
                if self.keys.get(&k) == Some(id) {
                    self.keys.remove(&k);
                }
                if let Some(a) = s.flight {
                    self.attempts.remove(&a);
                }
                self.index.remove(&s, keep);
            }
        }
        for (id, s) in j.slots {
            if let Some(s) = s {
                self.keys.insert((s.entry.peer.clone(), s.entry.key), id);
                if let Some(a) = s.flight {
                    self.attempts.insert(a, id);
                }
                self.index.add(&s, keep);
                self.slots.insert(id, s);
            }
        }
        self.next_id = j.next_id;
        self.next_attempt = j.next_attempt;
        self.want_room = j.want_room;
        self.events.truncate(j.events_before);
    }

    /// Journal entry `id` before the open step first changes it.
    fn touch(&mut self, id: EntryId) {
        if let Some(j) = &mut self.journal {
            j.slots
                .entry(id)
                .or_insert_with(|| self.slots.get(&id).cloned());
        }
    }

    /// Change live entry `id` with `f`, journaled and kept indexed: the
    /// only way an entry's indexed fields change.
    fn modify<R>(&mut self, id: EntryId, f: impl FnOnce(&mut Slot<P>) -> R) -> R {
        self.touch(id);
        let keep = self.cfg.keep_accepted;
        let s = self.slots.get_mut(&id).expect("a live entry");
        self.index.remove(s, keep);
        let r = f(s);
        self.index.add(s, keep);
        r
    }

    /// Every entry (pending and accepted), by id.
    pub fn entries(&self) -> impl Iterator<Item = &Entry<P>> {
        self.slots.values().map(|s| &s.entry)
    }

    pub fn entry(&self, id: EntryId) -> Option<&Entry<P>> {
        self.slots.get(&id).map(|s| &s.entry)
    }

    pub fn is_in_flight(&self, id: EntryId) -> bool {
        self.slots.get(&id).is_some_and(|s| s.flight.is_some())
    }

    /// Message keys queued or in flight for `peer` and still owed. An abandoned entry (its obligation ended while it was in
    /// flight) is left out: if it is owed again, the core offers it again,
    /// which clears the mark ([`Admission::Duplicate`]).
    pub fn in_flight_to(&self, peer: &P) -> BTreeSet<MsgKey> {
        self.index
            .streams(peer)
            .flat_map(|(_, ids)| ids)
            .map(|id| &self.slots[id])
            .filter(|s| !s.abandoned)
            .map(|s| s.entry.key)
            .collect()
    }

    /// The answer [`Scheduler::admit`] would give `req` now, changing
    /// nothing. `Queued` names the id the entry would get.
    pub fn would_admit(&self, req: &Request<P>) -> Result<Admission, Error> {
        validate(&req.kind, &req.stream)?;
        if let Some(&id) = self.keys.get(&(req.peer.clone(), req.key)) {
            return Ok(match self.slots[&id].entry.state {
                State::Pending => Admission::Duplicate(id),
                State::Accepted => Admission::AlreadyAccepted(id),
                State::Rejected => Admission::AlreadyRejected(id),
            });
        }
        if req.kind == Kind::Data && req.bytes.len() as u64 > self.cfg.max_data_bytes {
            return Ok(Admission::TooLarge);
        }
        if let Some(quota) = self.over_quota(req) {
            return Ok(Admission::Refused(quota));
        }
        Ok(Admission::Queued(EntryId(self.next_id)))
    }

    /// Ask for a transmission. See [`Admission`].
    pub fn admit(&mut self, req: Request<P>, now: Time) -> Result<Admission, Error> {
        match self.would_admit(&req)? {
            Admission::Queued(_) => {}
            Admission::Duplicate(id) => {
                // Asked for again: owed again, whatever ended its
                // obligation while it was in flight.
                self.modify(id, |s| s.abandoned = false);
                return Ok(Admission::Duplicate(id));
            }
            Admission::Refused(quota) => {
                self.want_room.insert((req.peer.clone(), quota));
                return Ok(Admission::Refused(quota));
            }
            a @ (Admission::AlreadyAccepted(_)
            | Admission::AlreadyRejected(_)
            | Admission::TooLarge) => return Ok(a),
        }
        // Superseded entries are removed after the new one is in, so a
        // join replacing its group's join never looks like a freed slot.
        // Only entries of the same class can be implied (joins and prunes
        // are control, revocations their own class).
        let retire: Vec<EntryId> = self
            .index
            .stream(&req.peer, req.kind.class(), req.stream)
            .filter(|_| req.stream.group().is_some())
            .into_iter()
            .flatten()
            .map(|id| &self.slots[id])
            .filter(|s| s.flight.is_none() && implies(&req.kind, &s.entry.kind))
            .map(|s| s.entry.id)
            .collect();
        let id = EntryId(self.next_id);
        self.next_id += 1;
        let entry = Entry {
            id,
            peer: req.peer,
            key: req.key,
            bytes: req.bytes.into(),
            kind: req.kind,
            stream: req.stream,
            expires: req.expires,
            attempts: 0,
            next_try: now,
            state: State::Pending,
        };
        self.touch(id);
        self.keys.insert((entry.peer.clone(), entry.key), id);
        self.events
            .push(Event::Change(Change::Inserted(entry.clone())));
        let slot = Slot {
            entry,
            flight: None,
            abandoned: false,
        };
        self.index.add(&slot, self.cfg.keep_accepted);
        self.slots.insert(id, slot);
        for old in retire {
            self.remove(old, Removal::Superseded);
        }
        Ok(Admission::Queued(id))
    }

    fn over_quota(&self, req: &Request<P>) -> Option<Quota> {
        match req.kind {
            Kind::Data => {
                let used = self.index.peers.get(&req.peer).map_or(0, |li| li.bytes);
                let room = self.cfg.max_data_bytes.saturating_sub(used);
                (req.bytes.len() as u64 > room).then_some(Quota::DataBytes)
            }
            Kind::Join | Kind::Prune => {
                let group = req.stream.group()?;
                let (has, groups) = self.index.peers.get(&req.peer).map_or((false, 0), |li| {
                    (li.control.contains_key(&group), li.control.len())
                });
                (!has && groups >= self.cfg.max_control_groups).then_some(Quota::ControlGroups)
            }
            Kind::Revocation(_) | Kind::Control => None,
        }
    }

    /// Make `peer`'s pending entries due now, without counting an attempt.
    /// For a neighbor that became reachable again: backoff accumulated
    /// while it was away is moot (what was queued, a revocation say, goes
    /// first).
    pub fn retry_peer_now(&mut self, peer: &P, now: Time) {
        let mut due: Vec<EntryId> = self
            .index
            .streams(peer)
            .flat_map(|(_, ids)| ids.iter().copied())
            .filter(|id| self.slots[id].entry.next_try > now)
            .collect();
        due.sort_unstable();
        for id in due {
            let attempts = self.modify(id, |s| {
                s.entry.next_try = now;
                s.entry.attempts
            });
            self.events.push(Event::Change(Change::Retimed {
                id,
                attempts,
                next_try: now,
            }));
        }
    }

    /// Start the attempts due now: for each neighbor, up to
    /// [`Config::concurrency`] in flight, by the selection rule in the
    /// crate docs. `path` names the link an entry goes out on now, given
    /// its neighbor and its size in bytes: the driver's choice among the
    /// neighbor's live paths (the cheapest whose link takes that size).
    /// `None` leaves the entry queued: no live path takes it, or it is
    /// not for the transport being polled. Entries whose message expired
    /// fail first ([`Verdict::Failed`]): an expired message is never sent.
    pub fn poll_transmit<L>(
        &mut self,
        now: Time,
        path: impl Fn(&P, usize) -> Option<L>,
    ) -> Vec<Transmit<L, P>> {
        self.fail_expired(now);
        let mut out = Vec::new();
        let peers: Vec<P> = self.index.peers.keys().cloned().collect();
        for peer in peers {
            let (mut flying, heads) = self.heads(&peer);
            flying += self.freed(&peer);
            for id in heads {
                if flying >= self.cfg.concurrency {
                    break;
                }
                let s = &self.slots[&id];
                if s.entry.next_try > now || self.held(s) {
                    continue;
                }
                let Some(link) = path(&peer, s.entry.bytes.len()) else {
                    continue;
                };
                flying += 1;
                out.push(self.start(id, link));
            }
        }
        out
    }

    /// Start the single attempt that comes first, for a transport that
    /// carries one transfer at a time to several neighbors (a radio
    /// interface).
    ///
    /// The candidates are exactly those [`Scheduler::poll_transmit`] would
    /// start at `now` with the same `path`: for each neighbor with fewer
    /// than [`Config::concurrency`] attempts in flight, the stream heads
    /// due at `now` that `path` names a link for. Of these, only the first
    /// by ([`Class`], [`EntryId`]) is started (revocations, then other
    /// control, then data; oldest first within a class), whatever its
    /// neighbor. Nothing else is started or changed, except that expired
    /// entries fail first (as in [`Scheduler::poll_transmit`]). `None` if
    /// there is no candidate.
    pub fn poll_one<L>(
        &mut self,
        now: Time,
        path: impl Fn(&P, usize) -> Option<L>,
    ) -> Option<Transmit<L, P>> {
        self.fail_expired(now);
        let (_, id, link) = self
            .due_heads(now, self.cfg.concurrency, &path)
            .into_iter()
            .min_by_key(|(class, id, _)| (*class, *id))?;
        Some(self.start(id, link))
    }

    /// [`Scheduler::poll_one`], plus the same message to other neighbors
    /// in the same transfer (one multicast on a shared medium).
    ///
    /// Chooses and starts the first attempt exactly as `poll_one` does.
    /// Then, for every *other* neighbor among `poll_one`'s candidates, it
    /// also starts the entry with the same [`MsgKey`] and byte-identical
    /// bytes, if that entry is itself a candidate: a stream head due at
    /// `now` that `path` names a link for (not necessarily that neighbor's
    /// first by class and id). Each is its own attempt for its own peer,
    /// ended by its own [`Scheduler::complete`]. The others come in peer
    /// order. Nothing else is started or changed, except that expired
    /// entries fail first. `None` if there is no candidate.
    #[allow(clippy::type_complexity)]
    pub fn poll_one_with_peers<L>(
        &mut self,
        now: Time,
        path: impl Fn(&P, usize) -> Option<L>,
    ) -> Option<(Transmit<L, P>, Vec<Transmit<L, P>>)> {
        self.poll_one_with_peers_capped(now, self.cfg.concurrency, path)
    }

    /// Like [`Scheduler::poll_one_with_peers`], but caps per-neighbor in-flight
    /// attempts (including pending-durable completions) at `max_concurrency`
    /// (clamped to [`Config::concurrency`]). Used by half-duplex datagram
    /// interfaces (which keep at most 1 attempt per neighbor while awaiting a
    /// custody reply) sharing a scheduler whose stream links pipeline more.
    #[allow(clippy::type_complexity)]
    pub fn poll_one_with_peers_capped<L>(
        &mut self,
        now: Time,
        max_concurrency: usize,
        path: impl Fn(&P, usize) -> Option<L>,
    ) -> Option<(Transmit<L, P>, Vec<Transmit<L, P>>)> {
        self.fail_expired(now);
        let mut heads = self.due_heads(now, max_concurrency, &path);
        let at = (0..heads.len()).min_by_key(|i| (heads[*i].0, heads[*i].1))?;
        let (_, first, link) = heads.swap_remove(at);
        let e = &self.slots[&first].entry;
        let mut others: Vec<(P, EntryId, L)> = heads
            .into_iter()
            .map(|(_, id, link)| (&self.slots[&id].entry, link))
            .filter(|(o, _)| o.peer != e.peer && o.key == e.key && same_but_age(&o.bytes, &e.bytes))
            .map(|(o, link)| (o.peer.clone(), o.id, link))
            .collect();
        others.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        let first = self.start(first, link);
        let others = others
            .into_iter()
            .map(|(_, id, link)| self.start(id, link))
            .collect();
        Some((first, others))
    }

    /// (class, id, link) of every candidate at `now` with `path` for each
    /// neighbor under `max_concurrency.min(self.cfg.concurrency)` attempts in
    /// flight.
    fn due_heads<L>(
        &self,
        now: Time,
        max_concurrency: usize,
        path: &impl Fn(&P, usize) -> Option<L>,
    ) -> Vec<(Class, EntryId, L)> {
        let cap = max_concurrency.min(self.cfg.concurrency);
        let mut out = Vec::new();
        for peer in self.index.peers.keys() {
            let (flying, heads) = self.heads(peer);
            if flying + self.freed(peer) >= cap {
                continue;
            }
            for id in heads {
                let s = &self.slots[&id];
                if s.entry.next_try <= now
                    && !self.held(s)
                    && let Some(link) = path(peer, s.entry.bytes.len())
                {
                    out.push((s.entry.kind.class(), id, link));
                }
            }
        }
        out
    }

    /// Put pending entry `id`, not in flight, in flight with a new attempt
    /// over `link`.
    fn start<L>(&mut self, id: EntryId, link: L) -> Transmit<L, P> {
        let attempt = AttemptId(self.next_attempt);
        self.next_attempt += 1;
        self.attempts.insert(attempt, id);
        self.modify(id, |s| {
            debug_assert!(s.pending() && s.flight.is_none());
            s.flight = Some(attempt);
            Transmit {
                attempt,
                entry: id,
                link,
                peer: s.entry.peer.clone(),
                key: s.entry.key,
                bytes: s.entry.bytes.clone(),
                expires: s.entry.expires,
            }
        })
    }

    /// `peer`'s attempts in flight, and its entries not in flight that
    /// head an unblocked stream, in dispatch order: the only candidates
    /// for [`Scheduler::poll_transmit`]. Each candidate blocks its stream
    /// whether or not it is due.
    ///
    /// Walking the neighbor's entries by (class, id), as the rule reads, comes
    /// to this per (class, stream), from the index (a cost per stream, not
    /// per entry): a stream with an entry in flight is blocked; data is
    /// also blocked by any pending control entry with the same stream key
    /// (in flight it blocks it, otherwise the first one is a head and
    /// blocks it); otherwise the stream's first entry is a head.
    fn heads(&self, peer: &P) -> (usize, Vec<EntryId>) {
        let Some(li) = self.index.peers.get(peer) else {
            return (0, Vec::new());
        };
        let mut blocked = BTreeSet::new();
        for id in &li.flying {
            let e = &self.slots[id].entry;
            block(&mut blocked, e.kind.class(), e.stream);
        }
        let mut heads: Vec<(Class, EntryId)> = li
            .streams
            .iter()
            .filter(|((class, stream), _)| {
                let behind_control =
                    *class == Class::Data && li.streams.contains_key(&(Class::Control, *stream));
                !behind_control && !blocked.contains(&(*class, *stream))
            })
            .map(|((class, _), ids)| (*class, *ids.first().expect("no empty stream")))
            .collect();
        heads.sort_unstable();
        (
            li.flying.len(),
            heads.into_iter().map(|(_, id)| id).collect(),
        )
    }

    /// The earliest time something is due: a try that
    /// [`Scheduler::poll_transmit`] would start with the same `path`
    /// ([`Scheduler::next_try`]), an expiry ([`Scheduler::next_expiry`]),
    /// or an accepted or rejected entry to forget. A time at or before `now`
    /// means `poll_transmit(now, path)` sends something. A `path` that
    /// names only one interface's links gives that interface's wakeup (one
    /// that carries one transfer at a time is woken only for its own
    /// neighbors); expiries and settled entries to forget count whatever
    /// `path` says. What waits for a step to become durable
    /// ([`Scheduler::commit_pending`]) is not due: [`Scheduler::durable`]
    /// is the driver's wakeup for it.
    pub fn next_wakeup<L>(&self, path: impl Fn(&P, usize) -> Option<L>) -> Option<Time> {
        let forget = self.index.forget.first().map(|(t, _)| t.saturating_add(1));
        [self.next_try(path), self.next_expiry(), forget]
            .into_iter()
            .flatten()
            .min()
    }

    /// The earliest try that [`Scheduler::poll_transmit`] would start with
    /// the same `path`: a stream head of a neighbor with room for another
    /// attempt, that `path` names a link for, and that waits for no step to
    /// become durable. A time at or before `now` means `poll_transmit(now,
    /// path)` sends something. Expiries and entries to forget don't count:
    /// a driver that forgets settled entries on its own schedule wakes for
    /// tries with this and for expiries with [`Scheduler::next_expiry`].
    pub fn next_try<L>(&self, path: impl Fn(&P, usize) -> Option<L>) -> Option<Time> {
        self.next_try_capped(self.cfg.concurrency, path)
    }

    /// Like [`Scheduler::next_try`], but matches
    /// [`Scheduler::poll_one_with_peers_capped`] by capping per-neighbor
    /// in-flight attempts at `max_concurrency` (clamped to
    /// [`Config::concurrency`]).
    pub fn next_try_capped<L>(
        &self,
        max_concurrency: usize,
        path: impl Fn(&P, usize) -> Option<L>,
    ) -> Option<Time> {
        let cap = max_concurrency.min(self.cfg.concurrency);
        let path = &path;
        self.index
            .peers
            .keys()
            .flat_map(move |peer| {
                let (flying, heads) = self.heads(peer);
                let open = flying + self.freed(peer) < cap;
                heads
                    .into_iter()
                    .map(|id| &self.slots[&id])
                    .filter(move |s| {
                        open && !self.held(s) && path(peer, s.entry.bytes.len()).is_some()
                    })
                    .map(|s| s.entry.next_try)
            })
            .min()
    }

    /// The earliest time a pending entry not in flight has expired: just
    /// after the first message expiry, when [`Scheduler::has_expired`]
    /// turns true and the next poll or [`Scheduler::expire`] fails it.
    /// From the expiry index: O(1).
    pub fn next_expiry(&self) -> Option<Time> {
        self.index.expiry.first().map(|(t, _)| t.saturating_add(1))
    }

    /// End `attempt` with what came back from `peer`. An abandoned entry
    /// (see [`Scheduler::close_branch`]) that is neither accepted nor
    /// refused for good is removed as [`Removal::NoLongerOwed`], with no
    /// outcome.
    pub fn complete(
        &mut self,
        attempt: AttemptId,
        peer: &P,
        reply: Reply,
        now: Time,
    ) -> Result<(), Error> {
        let id = self.land(attempt, peer)?;
        let abandoned = self.modify(id, |s| std::mem::take(&mut s.abandoned));
        let settled = matches!(reply, Reply::Accepted | Reply::Rejected(_));
        if abandoned && !settled {
            self.remove(id, Removal::NoLongerOwed);
            return Ok(());
        }
        match reply {
            Reply::Accepted => {
                let (bytes, e) = self.settle(id, State::Accepted);
                self.events.push(Event::Change(Change::Accepted { id }));
                self.outcome(&e, Verdict::Accepted { bytes });
                self.released(&e);
            }
            Reply::Rejected(refusal) => {
                let (bytes, e) = self.settle(id, State::Rejected);
                self.events.push(Event::Change(Change::Rejected { id }));
                self.outcome(&e, Verdict::Rejected { refusal, bytes });
                self.released(&e);
            }
            Reply::RejectedUnknown(_) | Reply::BusyUnknown(_) => {
                self.retry(id, true, None, now);
            }
            Reply::Busy(defer) => self.retry(id, defer.slow(), Some(defer), now),
            Reply::Lost {
                connection_replaced,
            } => {
                if self.slots[&id].entry.expires < now {
                    self.fail(id);
                } else if connection_replaced {
                    self.retry_peer_now(peer, now);
                } else {
                    self.retry(id, false, None, now);
                }
            }
        }
        Ok(())
    }

    /// Put entry `id` in settled `state`, dropping its bytes: they and the
    /// entry as it is now.
    fn settle(&mut self, id: EntryId, state: State) -> (Bytes, Entry<P>) {
        self.modify(id, |s| {
            s.entry.state = state;
            let bytes = std::mem::replace(&mut s.entry.bytes, Bytes::from([]));
            (bytes, s.entry.clone())
        })
    }

    /// End `attempt` by resending the same message re-encoded as `bytes`
    /// (the peer lacked the capability behind a reference): it keeps its
    /// place and is due now, without counting an attempt.
    pub fn retry_with(
        &mut self,
        attempt: AttemptId,
        peer: &P,
        bytes: Vec<u8>,
        now: Time,
    ) -> Result<(), Error> {
        let id = self.land(attempt, peer)?;
        let bytes = Bytes::from(bytes);
        let (shrank, e) = self.modify(id, |s| {
            let shrank = bytes.len() < s.entry.bytes.len();
            s.entry.bytes = bytes.clone();
            s.entry.next_try = now;
            (shrank, s.entry.clone())
        });
        self.events.push(Event::Change(Change::Replaced {
            id,
            bytes,
            next_try: now,
        }));
        if shrank {
            self.released(&e);
        }
        Ok(())
    }

    /// `peer`'s branch left `group`'s tree: data for it is no longer owed
    /// to that neighbor. Pending entries are removed; entries in flight
    /// are abandoned. Returns how many were removed.
    pub fn close_branch(&mut self, peer: &P, group: GroupTag) -> usize {
        let ids: Vec<EntryId> = self
            .index
            .stream(peer, Class::Data, Stream::Group(group))
            .into_iter()
            .flatten()
            .copied()
            .collect();
        self.drop_ids(Removal::BranchClosed, ids)
    }

    /// The core dropped its revocation state for `group`: revocations for
    /// it to any neighbor are no longer owed. Pending entries are removed;
    /// entries in flight are abandoned. Returns how many were removed.
    pub fn retire_revocations(&mut self, group: GroupTag) -> usize {
        let mut ids: Vec<EntryId> = self
            .index
            .peers
            .values()
            .filter_map(|li| li.streams.get(&(Class::Revocation, Stream::Group(group))))
            .flatten()
            .copied()
            .collect();
        ids.sort_unstable();
        self.drop_ids(Removal::RevocationsRetired, ids)
    }

    /// Whether a pending entry not in flight has a message that expired
    /// before `now`: the next poll fails it ([`Verdict::Failed`]). From the
    /// expiry index: O(1).
    pub fn has_expired(&self, now: Time) -> bool {
        self.index.expiry.first().is_some_and(|(t, _)| *t < now)
    }

    /// The entries in `set` whose time is before `now`, by id (the order
    /// their outcomes and removals come in, as before the index).
    fn due_in(set: &BTreeSet<(Time, EntryId)>, now: Time) -> Vec<EntryId> {
        let mut ids: Vec<EntryId> = set
            .iter()
            .take_while(|(t, _)| *t < now)
            .map(|(_, id)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Fail pending entries not in flight whose message expired before
    /// `now`.
    fn fail_expired(&mut self, now: Time) {
        for id in Self::due_in(&self.index.expiry, now) {
            self.fail(id);
        }
    }

    /// Fail entries not in flight whose message expired before `now`, and
    /// forget accepted and rejected entries past [`Config::keep_accepted`].
    /// The cost follows what expires (the expiry index), not the queue.
    pub fn expire(&mut self, now: Time) {
        self.fail_expired(now);
        for id in Self::due_in(&self.index.forget, now) {
            self.remove(id, Removal::Forgotten);
        }
    }

    /// Drop pending entries `ids` (by id): those in flight are abandoned,
    /// the rest removed. Returns how many were removed.
    fn drop_ids(&mut self, reason: Removal, ids: Vec<EntryId>) -> usize {
        let mut removed = 0;
        for id in ids {
            if self.slots[&id].flight.is_some() {
                self.modify(id, |s| s.abandoned = true);
            } else {
                self.remove(id, reason);
                removed += 1;
            }
        }
        removed
    }

    /// The entry `attempt` was for, which is no longer in flight.
    fn land(&mut self, attempt: AttemptId, peer: &P) -> Result<EntryId, Error> {
        let id = *self
            .attempts
            .get(&attempt)
            .ok_or(Error::UnknownAttempt(attempt))?;
        if self.slots[&id].entry.peer != *peer {
            return Err(Error::PeerMismatch { attempt, entry: id });
        }
        self.attempts.remove(&attempt);
        self.modify(id, |s| s.flight = None);
        Ok(id)
    }

    /// Keep entry `id` and try again later, unless a newer entry implies
    /// it (`retry_row`, daemon.rs).
    fn retry(&mut self, id: EntryId, slow: bool, defer: Option<Defer>, now: Time) {
        if self.implied_by_newer(id) {
            self.remove(id, Removal::Superseded);
            return;
        }
        let (next_try, e) = self.modify(id, |s| {
            let next_try = now + backoff(s.entry.attempts, slow);
            s.entry.attempts += 1;
            s.entry.next_try = next_try;
            (next_try, s.entry.clone())
        });
        self.events.push(Event::Change(Change::Retimed {
            id,
            attempts: e.attempts,
            next_try,
        }));
        if let Some(defer) = defer {
            self.outcome(&e, Verdict::Busy { defer, next_try });
        }
    }

    /// Whether a newer pending entry for the same peer, of the same class
    /// and group stream, implies entry `id`.
    fn implied_by_newer(&self, id: EntryId) -> bool {
        let old = &self.slots[&id].entry;
        if old.stream.group().is_none() {
            return false;
        }
        self.index
            .stream(&old.peer, old.kind.class(), old.stream)
            .into_iter()
            .flat_map(|ids| ids.range(EntryId(id.0 + 1)..))
            .any(|n| implies(&self.slots[n].entry.kind, &old.kind))
    }

    fn fail(&mut self, id: EntryId) {
        let (bytes, e) = take_bytes(self.remove(id, Removal::Expired));
        self.outcome(&e, Verdict::Failed { bytes });
    }

    fn remove(&mut self, id: EntryId, reason: Removal) -> Entry<P> {
        self.touch(id);
        let s = self.slots.remove(&id).expect("removing a live entry");
        debug_assert!(s.flight.is_none(), "entries in flight are never removed");
        self.index.remove(&s, self.cfg.keep_accepted);
        self.keys.remove(&(s.entry.peer.clone(), s.entry.key));
        self.events
            .push(Event::Change(Change::Removed { id, reason }));
        if s.entry.state == State::Pending {
            self.released(&s.entry);
        }
        s.entry
    }

    /// Pending entry `e` stopped counting against its neighbor's quotas:
    /// tell a core that was refused room.
    fn released(&mut self, e: &Entry<P>) {
        let quota = if e.kind.uses_bytes() {
            Quota::DataBytes
        } else if e.kind.is_join_or_prune() {
            let group = e.stream.group();
            if group.is_some_and(|g| {
                self.index
                    .peers
                    .get(&e.peer)
                    .is_some_and(|li| li.control.contains_key(&g))
            }) {
                return;
            }
            Quota::ControlGroups
        } else {
            return;
        };
        if self.want_room.remove(&(e.peer.clone(), quota)) {
            self.events.push(Event::Room {
                peer: e.peer.clone(),
                quota,
            });
        }
    }

    fn outcome(&mut self, e: &Entry<P>, verdict: Verdict) {
        self.events.push(Event::Outcome(Outcome {
            entry: e.id,
            peer: e.peer.clone(),
            key: e.key,
            expires: e.expires,
            verdict,
        }));
    }
}

/// The same encoded message, except perhaps its age: entries for one
/// message queued at different times carry different ages (the driver
/// restamps them when they leave), and still share one transfer. The age
/// is the 4 bytes at `mesh_core::msg::AGE_AT`, the only field read here.
/// A driver that checks the attempts it was handed together uses it too.
pub fn same_but_age(a: &[u8], b: &[u8]) -> bool {
    use mesh_core::msg::AGE_AT;
    let end = AGE_AT + 4;
    if a.len() < end || b.len() < end {
        return a == b;
    }
    a.len() == b.len() && a[..AGE_AT] == b[..AGE_AT] && a[end..] == b[end..]
}

fn take_bytes<P>(mut e: Entry<P>) -> (Bytes, Entry<P>) {
    (std::mem::replace(&mut e.bytes, Bytes::from([])), e)
}

fn validate(kind: &Kind, stream: &Stream) -> Result<(), Error> {
    match (kind, stream) {
        (Kind::Join | Kind::Prune | Kind::Revocation(_), Stream::Node(_) | Stream::Local) => {
            Err(Error::NeedsGroup(kind.name()))
        }
        _ => Ok(()),
    }
}

/// Block `stream` in `class`; a control entry also blocks data with the
/// same stream key (data never passes the join it relies on).
fn block(blocked: &mut BTreeSet<(Class, Stream)>, class: Class, stream: Stream) {
    blocked.insert((class, stream));
    if class == Class::Control {
        blocked.insert((Class::Data, stream));
    }
}
