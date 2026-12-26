//! The mesh link layer over a packet radio.
//!
//! [`Link`] is one radio interface. It wraps `mesh-link`'s hop reliability
//! ([`Arq`]) with what a real radio needs around it: the tags on every
//! frame, the bindings of neighbors' addresses, the network layer's hop
//! replies, one frame handed to the radio at a time, and the timers. It
//! is the transport half of a radio driver, and sans-IO: the caller owns
//! the radio, the clock, the network core and the link scheduler
//! ([`link_sched::Scheduler`]) that chooses what to send.
//!
//! ```text
//! sched.admit(link.request(message)?, now)?;   ask for a transmission
//! link.on_frame(now, bytes, jitter);           a frame came off the radio
//! link.advance(now);                           timers
//! for e in link.take_events() { .. }           deliveries, outcomes, bindings
//! link.bind(now, &bound, allow_hasten);        a LinkHello the core took
//! link.reply(now, reply_to, outcome);          a delivery's step is durable
//! link.hello(now, bytes, expires)?;            after Event::HelloWanted
//! link.broadcast(now, bytes, expires)?;        an unacknowledged message
//! if link.free() {                             start the next transfer
//!     sched.begin();                           expiry is a step of its own
//!     sched.expire(now);                       (its outcomes and rows commit)
//!     sched.commit();
//!     if let Some((first, others)) =           then, at the same now, a poll
//!         sched.poll_one_with_peers(now, |p, len| link.link_for(p, len))
//!     {
//!         link.start(now, first, others)?;     a refusal is a caller bug
//!     }
//! }
//! while let Some(frame) = link.poll(now) {     the next frame to send
//!     radio.send(&frame)
//! }
//! link.next_wake()                             when to call advance again
//!                                              (and, while free, the
//!                                              scheduler's next_wakeup with
//!                                              the same path choice)
//! ```
//!
//! The scheduler's queue is per neighbor and names no link. The caller
//! says, at each poll, which link each neighbor's entry would go out on
//! now. With this interface alone that is [`Link::link_for`]: the
//! neighbors bound here, for messages that fit its frames. A node with
//! several interfaces passes the path its core chooses (the cheapest live
//! one whose link takes the message, `NetNode::paths_in_order`) and keeps
//! only this interface's: the interface is then offered the entries of
//! the neighbors whose path is on it.
//!
//! Re-read [`Link::next_wake`] after `on_frame`, `bind`, `hello`,
//! `reply`, `broadcast` and `start`: each can make it earlier. `on_frame`
//! and `advance` can free the interface. The scheduler's next wakeup can
//! move earlier on anything that changes it (admission, a neighbor's path
//! changing, completing an attempt, a step becoming durable).
//!
//! One scheduler for every interface (radio and QUIC alike), polled and
//! woken per interface: [`Scheduler::poll_one_with_peers`] and
//! [`Scheduler::next_wakeup`] with a path choice that names only this
//! interface's links, so a free interface is never woken for an entry
//! only another can send. Dedup per (neighbor, message), the entry ids
//! and the undo journal are one across interfaces.
//!
//! A node runs each interface's link in a clocked task of its own
//! ([`task::Task`]): feedback slots, repair rounds, reply waits and
//! give-ups keep their timing whatever the caller's commits cost, and the
//! caller hands the task only what its steps decided, once durable.
//!
//! # The caller's API
//!
//! What a driver (the daemon's radio transport) uses, all through
//! [`task::Input`] and [`task::Report`] when the link runs in its task:
//!
//! - **In:** [`Link::start`] (attempts), [`Link::bind`] (a LinkHello the
//!   core took, `mesh_core::Env::bound`), [`Link::net_revoked`] (a network
//!   revocation the core took, `Env::net_revoked`), [`Link::reply`] (the
//!   core's decision on a delivery, once durable), [`Link::hello`] (this
//!   node's LinkHello, built by `NetNode::link_hello` when asked),
//!   [`Link::announce`] (the interface started, or its credential chain
//!   changed),
//!   [`Link::broadcast`] (messages nobody acknowledges: Announces).
//! - **Out ([`Event`]):** `Delivered` (to `NetNode::deliver_datagram`),
//!   `Outcome` (to the scheduler and the core) and `GaveUp` (to the
//!   scheduler, as lost), `Bound`, `Up`, `Down` and `Unbound` (paths:
//!   `NetNode::path_up`, `path_down`, `path_forget`; see "Liveness"),
//!   `HelloWanted`, and `Epoch` (persist it).
//!
//! # Boot epochs
//!
//! [`Config::boot`] must come from a counter the caller persists, one
//! write per link made (`spec/link.md`, Conventions). An interface that
//! stops and starts again while its node runs keeps its link, and with it
//! the epoch, the sequence counter and the bindings ([`Link::resume`]). When the sequence number
//! would wrap, the link takes the next epoch itself and reports it
//! ([`Event::Epoch`]): the caller persists the counter past it in its next
//! step. A crash before that step lets the next boot repeat the epoch,
//! once per 65536 transfers at most.
//!
//! # Who owns the scheduler
//!
//! The caller does, and checks it fits this link at construction
//! ([`Link::new`]: concurrency 1). The link never reads or changes it: it
//! is handed what to send ([`Link::start`], attempts the scheduler
//! started), and reports what became of them as [`Event`]s for the caller
//! to apply: [`Event::Outcome`] is [`Scheduler::complete`] with its
//! reply, [`Event::GaveUp`] is `complete` with [`Reply::Lost`]. Every
//! scheduler change is the caller's, made in its own steps
//! ([`Scheduler::begin`], [`Scheduler::commit`], [`Scheduler::roll_back`]);
//! the link's state changes only on what the caller has decided. The
//! contract:
//!
//! - **Start only what stays started.** Hand [`Link::start`] attempts
//!   from a poll that will not be undone: made after the step that
//!   preceded it committed, or in a step that has committed. The link has
//!   no undo.
//! - **A refused start is a caller bug.** For a caller that polls
//!   `poll_one_with_peers` with [`Link::link_for`] (or a path choice that
//!   names this interface only for neighbors and sizes it takes) while
//!   the link is free, with a concurrency-1 scheduler, `start` never
//!   refuses. A refusal changes nothing in the link, but
//!   the scheduler then holds attempts in flight that nothing will end:
//!   treat it as fatal, not as a step to roll back and retry (the same
//!   poll would return the same attempts).
//! - **Events are consumed facts.** [`Link::take_events`] hands each over
//!   once. The link ends an attempt when it reports its `Outcome` or
//!   `GaveUp`; applying either ends it in the scheduler. If the step
//!   applying one is rolled back, the caller must apply it again, or the
//!   attempt stays in flight for good (and with one attempt per neighbor,
//!   that neighbor is stuck). A step that applies an outcome may start the
//!   peer's next attempt in the same step.
//!
//! How the daemon drives it (`results/r3_2/commit_task.md`), which a
//! radio interface follows as QUIC's links do:
//!
//! - **Expire in a step, then poll outside one, at the same `now`.** The
//!   expiry before a poll ([`Scheduler::expire`], and the expiry
//!   [`Scheduler::poll_one_with_peers`] does itself) yields outcomes and
//!   row changes, so it runs in a journaled step that commits; the poll
//!   after it has nothing left to expire, yields no events, and starts
//!   only what stays started.
//! - **Durable before started.** The daemon commits a step in memory
//!   before its rows are durable ([`Scheduler::commit_pending`]); what the
//!   step touched is not polled until [`Scheduler::durable`] reaches it,
//!   so [`Link::start`] is only ever handed attempts whose rows would
//!   survive a crash.
//! - **Durable before replied.** A receiver hands [`Link::reply`] the
//!   core's decision on a delivery only once the step that took it is
//!   durable, as a stream link's reply waits: Accepted means committed.
//! - **A step that ends an attempt must commit** (the daemon's
//!   `Sched::landed`). Applying [`Event::GaveUp`] is such a step, and so
//!   is an outcome. A failed commit is fatal (crash-only), and a restart
//!   rebuilds the scheduler with nothing in flight and the link too, so
//!   nothing is ever re-applied.
//! - **One scheduler, one queue per neighbor.** An entry names its
//!   neighbor and no link; an attempt names the link it went out on
//!   ([`LinkId`]: this interface and the neighbor). A (neighbor, message)
//!   is queued at most once, whatever interfaces reach the neighbor, by
//!   the scheduler's own dedup per (peer, key), which the outbox's one row
//!   per neighbor and message mirrors.
//! - **Neighbors, not links.** The core keys every neighbor by node id and
//!   chooses a link per neighbor by cost (`NetNode::path_to`). A radio is
//!   one core link with many addresses: each bound neighbor is a path
//!   (that link, its address), brought up on [`Event::Bound`] and
//!   [`Event::Up`] (`NetNode::path_up`), put down on [`Event::Down`]
//!   (`path_down`), and forgotten on [`Event::Unbound`] or when `Bound`
//!   names the neighbor it replaced (`path_forget`). When a
//!   neighbor's path moves to or from this interface, nothing is moved:
//!   its entries are simply offered to the interface its path is on at
//!   the next poll, and an attempt this interface gave up on or lost is
//!   retried over the path the neighbor has then.
//!
//! # Bindings and the hop handshake
//!
//! An address is a neighbor's only once its LinkHello has bound it
//! (`spec/net.md`, LinkHello): the core checks the hello
//! (`NetNode::deliver_datagram`) and reports the binding
//! (`Env::bound`), which the caller hands to [`Link::bind`]. A new binding
//! replaces the old one at that address. A network revocation drops every
//! binding whose chain names the revoked node ([`Link::net_revoked`]).
//!
//! Frames from an address with no binding are ignored, except broadcast
//! data frames, whose message is handed up only if it is a LinkHello
//! (`spec/link.md`, Unbound addresses).
//!
//! The link decides when this node's LinkHello is due (`spec/net.md`,
//! LinkHello, "When it is sent"): it is only ever broadcast, once per
//! interval of a Trickle timer ([`mesh_link::trickle`]) running from
//! [`Config::hello_imin`] to [`Config::hello_imax`]. The timer starts when
//! the interface does ([`Link::announce`]; the task announces at its
//! start; a resume starts it anew, [`Link::resume`]), and is reset by another announce (the chain changed), by a
//! binding that is new, names another node or a new boot epoch, and by
//! giving up on a bound receiver that stayed silent. After a start or
//! another announce (reset 1), the interval's hello is brought forward
//! into [`RadioTiming::hello_window`]. After a new or changed binding
//! (reset 2), unless the bound node is currently a group tree upstream,
//! the hello is brought forward into [`RadioTiming::reply_hello_window`],
//! which scales with bound neighbor count and `Imin` so pairs and small
//! groups bind quickly while dense routers keep the full Trickle spread.
//! When a hello is due
//! the link asks for the bytes ([`Event::HelloWanted`]): a fresh message
//! from the core, so a neighbor that took an earlier one takes it too.
//!
//! # Liveness
//!
//! Each binding is up or down (`spec/net.md`, LinkHello, "Liveness";
//! `spec/link.md`, Liveness), and the link reports every change:
//!
//! - **Bound** ([`Event::Bound`]) only when a hello changes the binding:
//!   the address is new, another node takes it, or the same node comes at
//!   a new boot epoch. A repeat hello reports nothing, so the caller's
//!   link-up runs once per binding, not once per hello. A link that
//!   resumes after a stop reports each binding it kept ([`Link::resume`]).
//! - **Down** ([`Event::Down`]) when a receiver silent through its absent
//!   rounds is given up on for the [`mesh_link::ident::DOWN_AFTER`]th time
//!   in a row, after that round's [`Event::GaveUp`]s. Proof it hears us,
//!   or a hello, clears the count. One given up on only at the round cap,
//!   while it was still answering, counts nothing. A neighbor whose
//!   bindings are all down isn't offered anything here
//!   ([`Link::link_for`]).
//! - **Up** ([`Event::Up`]) on fresh two-way evidence: an accepted LinkHello,
//!   the first usable ACK or NACK for a pending receiver in a transfer,
//!   a verified custody receipt, a matching Pong, or a newly completed
//!   message listing this interface in the bound epoch.
//! - **Unbound** ([`Event::Unbound`]) by network revocation or after
//!   [`Config::silence`] without fresh traffic, checked by the hello timer.
//!
//! # Scheduling
//!
//! Every bound neighbor is reached over one link, [`LinkId`] = (this
//! interface, the neighbor's [`PeerId`]); addresses are mapped to peers by
//! a [`NeighborTable`]. Admission is the scheduler's: quotas, coalescing
//! and explicit refusal ([`Admission`]). [`Link::request`] only checks that
//! the peer is a neighbor here and that the message can fit, and builds
//! the scheduler's [`Request`]. The link has no queue of messages.
//!
//! The interface carries one acknowledged transfer at a time. Whenever it
//! is [`Link::free`], the caller starts the scheduler's first ready entry
//! over this interface's neighbors ([`Scheduler::poll_one_with_peers`]):
//! revocations, then other control, then data; per-stream order; a
//! backing-off stream holds up only itself. The same message due for other
//! neighbors goes in the same transfer (a multicast: one attempt per peer,
//! union repair), as many receivers as the frame format allows at once;
//! the link carries the rest in the next transfers itself, before it is
//! free again. A LinkHello due goes first; attempts started meanwhile
//! wait for it, carried like the rest of a multicast.
//!
//! The scheduler's concurrency must be 1 ([`Link::new`] refuses another):
//! a radio neighbor has one attempt at a time, which waits for its hop
//! outcome.
//!
//! # Transfers have names
//!
//! Every transfer on the air is named by a [`TransferId`]: sender address,
//! boot epoch and sequence number (`spec/link.md`). A delivery carries the
//! name of the transfer that brought it ([`Event::Delivered`], broadcasts
//! included), and so does the sender's [`Event::Outcome`]: both ends of a
//! transfer know it by the same name, which is what the receiver's Reply
//! names.
//!
//! # Custody: the hop reply
//!
//! An [`Arq`] transfer completing for a receiver means only that its bytes
//! were reassembled there, never that it took custody. The receiver's
//! network layer decides the message and, once that is durable, sends a
//! Reply frame for the transfer ([`Link::reply`]), tagged with a key derived
//! from the exact transmitted bytes and the pair key of the two nodes
//! (`mesh_link::pairkey`).
//!
//! The sender takes a receiver's Reply while the transfer is in flight to
//! it, and for [`Config::reply_wait`] after that receiver's ACK
//! (`spec/link.md`, Replies, "Taking one"; `spec/net.md`, Custody). The
//! first that passes is the attempt's [`Event::Outcome`]. With none by
//! then the outcome is [`Reply::Lost`]: the message stays owed, and the
//! scheduler offers it again. A bad tag is counted ([`Stats::rx_bad_tag`]).
//!
//! The next transfer starts as soon as the interface is free, which is
//! before a reply for the last one can have come: a neighbor still
//! waiting for its outcome is left out of it (the scheduler holds one
//! attempt per neighbor), and gets its next entry (still in priority order) in
//! a later transfer.
//!
//! A receiver the [`Arq`] gives up on (silent for its absent rounds, or the
//! round cap reached) ends its attempt at once: [`Event::GaveUp`], counted
//! in [`Stats::gave_up`], which the caller applies as [`Reply::Lost`], as
//! a missing reply: the message stays owed, and the scheduler offers it
//! again with its backoff, over the path the neighbor has then
//! (`spec/net.md`, Custody). It is not retried here.
//!
//! Unacknowledged broadcasts ([`Link::broadcast`]: LinkHellos and
//! Announces) bypass the scheduler. They get no reply. An Announce still
//! queued unsent is replaced by a later one from the same origin.
//!
//! # Timing without a transmit-done signal
//!
//! The radio is assumed to do its own channel access (an RNode does), to
//! queue what it is handed, and to say nothing about when a transmission
//! ends. So the link estimates, from [`RadioTiming`]: an airtime model
//! plus two measured allowances, `lead` and `access`.
//!
//! - **Pacing.** The next frame is handed over when the previous one is
//!   *expected* to have left (`lead` + airtime). If channel access held it
//!   up, the radio queues the next one behind it.
//! - **When a round is settled.** The sender must not settle before a
//!   correctly timed answer can have arrived. It waits for the later of:
//!   the latest moment its own frames can have left (every frame may take
//!   the full `access`), and the latest moment a receiver that heard only
//!   the round's first frame would wait for the rest of the burst. Then
//!   the feedback window itself. That is the upper bound: a round is
//!   settled as soon as every receiver still pending has answered it,
//!   provided nothing else used the channel while it was sent (then a
//!   receiver may have answered before hearing the round out) and no
//!   answer came before its last frame was handed over.
//! - **Quiet during the feedback window.** After a round's last frame the
//!   link sends nothing but its own feedback until the round is settled,
//!   so it can hear the answers it is waiting for. Priority does not break
//!   into a window: a revocation admitted meanwhile waits for at most that
//!   window. It does wait for the transfer in flight to finish, though
//!   (one interface, one acknowledged transfer): its remaining repair
//!   rounds, each ending in its own window. It goes first after that,
//!   ahead of everything queued before it, except the rest of a multicast
//!   too large for all its receivers at once, already started and carried
//!   into the next transfers (see Scheduling).
//!
//! The scheduler is consulted only while the interface is free, so an
//! entry that expires meanwhile is failed when the transfer ends (never
//! started: the scheduler fails expired entries before choosing).
//!
//! Broadcasts wait like every other frame but feedback: for the feedback
//! window of the round in flight.
//!
//! Once a round has settled, on its timer or early, nothing more is
//! waited for: a repair round, the next transfer or a broadcast is handed
//! over as soon as pacing allows, and the radio's channel access decides
//! when it leaves (`spec/link.md`, Sending, "Settling early").

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Result, bail, ensure};
pub use link_sched::{
    Admission, AttemptId, Bytes, Change, EntryId, Kind, Outcome, Quota, Removal, Reply, Request,
    Scheduler, State, Stream, Transmit, Verdict,
};
use mesh_core::msg::Kind as MsgKind;
use mesh_core::{Bound, Defer, IngressOutcome, MsgKey, NodeId, Refusal};
use mesh_link::arq::{Arq, Feedback, ReceiveWindow, Received, Started, Timing};
use mesh_link::auth::{
    LinkKey, MessageDigest, TagLen, decrypt_unverified, seal, seal_with, verify_tag,
};
use mesh_link::ident::PROBE_MIN;
use mesh_link::pairkey::{self, pair_key};
use mesh_link::trickle::Trickle;
use mesh_link::{
    ACK_LEN, Addr, Bind, DATA_HEADER, DatagramCodec, DutyBudget, Frame, HopReply, InterfaceId,
    LinkCaps, LinkId, Neighbor, NeighborTable, PONG_BYTE, PROBE_BYTE, PROBE_LEN, PeerId, Push,
    REPLY_BYTE, Time,
};

/// Microseconds per millisecond.
pub const MS: Time = 1_000;

/// Sliding window for transmit duty-cycle enforcement (1 hour).
const DUTY_WINDOW: Time = 3_600_000 * MS;

/// Expiry for abandoned incomplete multi-fragment partials (60 s), shorter
/// than the completed-transfer memory window so incomplete junk clears rapidly.
const INCOMPLETE_TIMEOUT: Time = 60_000 * MS;

/// Maximum concurrent active feedback holds / pending feedback timers tracked
/// on a radio interface (`H5`), bounding memory under floods.
const MAX_FEEDBACK_HOLDS: usize = 64;

/// The longest feedback frame: a NACK with a full bitmap.
const MAX_FEEDBACK: usize = ACK_LEN + 1 + 32;

/// What the link knows about its radio's timing.
#[derive(Clone, Copy, Debug)]
pub struct RadioTiming {
    /// Airtime model of the modulation in use.
    pub profile: lora::Profile,
    /// Fixed delay between handing the radio a frame and it being on air
    /// (host link and firmware handling).
    pub lead: Time,
    /// The most the radio's own channel access adds before a frame goes
    /// out.
    pub access: Time,
}

impl RadioTiming {
    /// Time on air of a `len`-byte unit plus the radio's own framing.
    pub fn on_air(&self, caps: &LinkCaps, len: usize) -> Time {
        (self.profile.airtime_ms(len + caps.overhead) * 1000.0).round() as Time
    }

    /// When a frame handed to an idle radio has normally left it.
    fn expected(&self, caps: &LinkCaps, len: usize) -> Time {
        self.lead + self.on_air(caps, len)
    }

    /// When it has left at the latest.
    fn latest(&self, caps: &LinkCaps, len: usize) -> Time {
        self.expected(caps, len) + self.access
    }

    /// The LinkHello timer's shortest and longest interval for this radio
    /// (`spec/net.md`, LinkHello, "When it is sent"): Imin keeps the
    /// hellos of a timer held there to a quarter of the duty budget, and
    /// is at least 60 s; Imax is Imin doubled as often as stays within an
    /// hour. A hello is taken as two full frames, the most a chain of one
    /// or two credentials takes, and the own announce that follows it as
    /// one more (`spec/net.md`, Routing, Link-up). `imin`: the node's
    /// configured Imin instead (Imax still follows from it).
    pub fn hello_intervals(&self, caps: &LinkCaps, imin: Option<Time>) -> (Time, Time) {
        let hello = 3 * self.on_air(caps, caps.mtu);
        let duty = self.profile.duty_cycle.clamp(f64::MIN_POSITIVE, 1.0);
        let imin = imin.unwrap_or_else(|| {
            let floor = ((4 * hello) as f64 / duty).ceil() as Time;
            floor.max(60_000 * MS)
        });
        let mut imax = imin;
        while imax.saturating_mul(2) <= 3_600_000 * MS {
            imax *= 2;
        }
        (imin, imax)
    }

    /// The window a LinkHello is brought forward into after reset 1
    /// (`spec/net.md`, LinkHello, "Soon after a reset 1 or 2"): 8 full
    /// LoRa frame airtimes (a 1-credential LinkHello fits in one frame).
    pub fn hello_window(&self, caps: &LinkCaps) -> Time {
        8 * self.on_air(caps, caps.mtu)
    }

    /// The window a LinkHello is brought forward into after reset 2
    /// (`spec/net.md`, LinkHello, "Soon after a reset 1 or 2"):
    /// `8*A + (k - 1) * (Imin / 4)` for `k >= 1` bound neighbors, or
    /// `None` when that reaches or exceeds `Imin` (dense routers keep
    /// Trickle's full `[Imin/2, Imin)` spread).
    pub fn reply_hello_window(
        &self,
        caps: &LinkCaps,
        neighbors: usize,
        imin: Time,
    ) -> Option<Time> {
        let deg = neighbors.max(1) as u64;
        let window = self
            .hello_window(caps)
            .saturating_add((deg - 1).saturating_mul(imin / 4));
        (window < imin).then_some(window)
    }

    /// Feedback timing for the hop reliability. `floor` is the shortest
    /// delay before a receiver answers.
    pub fn arq(&self, caps: &LinkCaps, tag: TagLen, floor: Time) -> Timing {
        let fb = self.latest(caps, MAX_FEEDBACK + tag.bytes());
        Timing {
            floor,
            slot: fb,
            burst_gap: self.latest(caps, caps.mtu),
            // A receiver answers within `floor` plus its jitter (at most
            // `floor`) of its slot. Its radio may be busy with a frame of
            // its own first (one frame: a receiver in the middle of its
            // own burst under sustained access delay can be later still,
            // which costs a resend, not correctness). One more slot of
            // margin.
            wait_base: 2 * floor + fb + self.latest(caps, caps.mtu),
            wait_per_rx: fb,
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// This interface's configured name: the first half of every
    /// [`LinkId`] it reports.
    pub iface: InterfaceId,
    pub me: Addr,
    /// The boot epoch, from a counter the caller persists (one write per
    /// boot; see "Boot epochs").
    pub boot: u16,
    /// This node's id, and its X25519 key for pair keys
    /// ([`pairkey::secret`] of its seed).
    pub node: PeerId,
    pub secret: pairkey::Secret,
    /// The medium's link key.
    pub key: LinkKey,
    pub tag: TagLen,
    /// The radio's frame size and own framing (tag included in `mtu`).
    pub caps: LinkCaps,
    pub radio: RadioTiming,
    /// Shortest delay before answering data.
    pub floor: Time,
    /// Silent rounds before a receiver is given up on.
    pub absent_rounds: u32,
    /// Rounds before everyone left is given up on.
    pub round_cap: u32,
    /// Bytes of partial messages held.
    pub reassembly_cap: usize,
    /// How long finished and abandoned transfers are remembered.
    pub remember: Time,
    /// How long a receiver's Reply is waited for after its ACK before the
    /// attempt is lost: its commit and the Reply's wait for the medium
    /// (`spec/net.md`, Custody, "No reply").
    pub reply_wait: Time,
    /// The Trickle timer of this interface's LinkHello broadcasts: its
    /// shortest and longest interval (`spec/net.md`, LinkHello, "When it
    /// is sent").
    pub hello_imin: Time,
    pub hello_imax: Time,
    /// The silence horizon: a binding from which no frame has been heard
    /// for this long is dropped (`spec/net.md`, LinkHello, "Liveness":
    /// three announce periods). Checked when the hello timer fires.
    pub silence: Time,
}

/// A transfer's name on the air (`mesh-link`'s `spec/link.md`): the sender's
/// address, its boot epoch and its sequence number. Broadcasts and
/// acknowledged transfers share the numbering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransferId {
    pub src: Addr,
    pub boot: u16,
    pub seq: u16,
}

/// Opaque receipt context carried with the delivery until its decision is durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyTo {
    transfer: TransferId,
    total: u8,
    peer: PeerId,
    digest: MessageDigest,
}

/// A transmission the core asks for: [`link_sched::Request`] for one of
/// this interface's neighbors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub peer: PeerId,
    /// The message's dedup identity (`mesh_core::msg_key`).
    pub key: MsgKey,
    pub bytes: Vec<u8>,
    pub kind: Kind,
    pub stream: Stream,
    /// When the message expires on this node, on the clock of `now`
    /// (`NetMessage::expires_at`): each transfer restamps the message's
    /// age from it ([`Link::start`]).
    pub expires: Time,
}

/// What happened, for the layer above.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A whole message arrived by `transfer`, from address `transfer.src`,
    /// bound to `from` (`None`: unbound, or bound at a later boot epoch
    /// than `transfer.boot`, and the message is a LinkHello):
    /// for `NetNode::deliver_datagram`. When `reply_to` is present, return it
    /// with the durable decision in [`Link::reply`].
    Delivered {
        transfer: TransferId,
        from: Option<PeerId>,
        reply_to: Option<ReplyTo>,
        msg: Vec<u8>,
    },
    /// Peer `to`'s hop outcome for attempt `attempt`, sent by `transfer`:
    /// its Reply, or [`Reply::Lost`] when none came within the reply wait.
    /// The caller completes the attempt with `reply`
    /// ([`Scheduler::complete`]); the link waits for it no longer.
    Outcome {
        to: PeerId,
        attempt: AttemptId,
        entry: EntryId,
        key: MsgKey,
        transfer: TransferId,
        reply: Reply,
    },
    /// The transfer gave up on peer `to`: the caller ends attempt
    /// `attempt` with [`Reply::Lost`] ([`Scheduler::complete`]): the
    /// message stays owed.
    GaveUp {
        to: PeerId,
        attempt: AttemptId,
        entry: EntryId,
        key: MsgKey,
    },
    /// Address `addr` is now `peer`'s ([`Link::bind`]), and its binding
    /// up: its path is up. Only on a change (`spec/net.md`, LinkHello,
    /// "Link-up"): the address bound for the first time, another node at
    /// it, or the same node at a new boot epoch. A repeat hello reports
    /// nothing. Also for each binding a link kept through a stop, when it
    /// resumes ([`Link::resume`]). `replaced`: another neighbor that held the address, whose
    /// path there is gone. `restarted`: `peer` held it already, at another
    /// boot epoch.
    Bound {
        addr: Addr,
        peer: PeerId,
        replaced: Option<PeerId>,
        restarted: bool,
    },
    /// `peer`'s binding at `addr`, which was down, is up again: proof
    /// that it hears this interface came from it (a LinkHello, or an ACK,
    /// NACK, Reply or data frame addressed to this interface;
    /// `spec/link.md`, Liveness). Its path there is up again.
    Up { addr: Addr, peer: PeerId },
    /// `peer`'s binding at `addr` is down: it was given up on as a
    /// receiver silent through its absent rounds (`spec/link.md`,
    /// Sending, "Giving up"). Its path there is down, and kept: what is
    /// owed to it goes over another link that is up, or waits. Reported
    /// after the [`Event::GaveUp`]s of the round that put it down.
    Down { addr: Addr, peer: PeerId },
    /// Address `addr` is no longer `peer`'s (a network revocation, or
    /// silence for [`Config::silence`]): its path there is gone.
    Unbound { addr: Addr, peer: PeerId },
    /// This node's LinkHello is due: hand the link one for epoch `boot`
    /// ([`Link::hello`]).
    HelloWanted { boot: u16 },
    /// The sequence number wrapped and the interface took epoch `boot`:
    /// persist the boot counter past it.
    Epoch(u16),
}

/// Counters since the link was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames handed to the radio, and their bytes (tags included).
    pub tx_frames: u64,
    pub tx_bytes: u64,
    /// Modelled airtime of those frames (µs).
    pub tx_air: Time,
    /// Of `tx_frames`: data in a first round, data in repair rounds, ACKs
    /// and NACKs (this node's LinkHellos are `tx_hellos`).
    pub tx_data: u64,
    pub tx_repair: u64,
    pub tx_acks: u64,
    pub tx_nacks: u64,
    pub nacks_suppressed: u64,
    /// Frames received that verified and decoded.
    pub rx_frames: u64,
    /// Received units dropped: wrong tag (a Reply's under its message-specific key
    /// included), or not a frame.
    pub rx_bad_tag: u64,
    pub rx_malformed: u64,
    /// Frames ignored because their address is not bound.
    pub rx_unbound: u64,
    /// Replies sent, and attempts lost for want of one.
    pub tx_replies: u64,
    pub replies_lost: u64,
    /// Frames of this node's LinkHello broadcasts, and of Announce
    /// broadcasts.
    pub tx_hellos: u64,
    pub tx_announces: u64,
    /// Lightweight down-binding Probes and Pongs sent.
    pub tx_probes: u64,
    pub tx_pongs: u64,
    /// Queued Announce broadcasts replaced, unsent, by a later one from the
    /// same origin.
    pub announces_superseded: u64,
    /// Fragments dropped because the reassembly buffer was full.
    pub reassembly_full: u64,
    /// Repair rounds started.
    pub repair_rounds: u64,
    /// Receivers given up on ([`Event::GaveUp`]).
    pub gave_up: u64,
}

enum Timer {
    Feedback {
        from: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        epoch: u64,
        /// Whether the triggering fragment belongs to the transfer's
        /// completed message (guards against repeating an earlier Reply on
        /// a reused `(boot, seq, total)`).
        matched: bool,
        repeat: bool,
    },
    Evaluate {
        seq: u16,
        round: u32,
    },
    /// The reply wait for an attempt its receiver ACKed.
    Reply(AttemptId),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Data,
    Repair,
    Ack,
    Nack,
    Reply,
    /// A Reply sent as feedback, in place of the ACK.
    ReplyInSlot,
    Hello,
    Announce,
    Probe,
    Pong(Addr),
}

impl Sort {
    fn feedback(self) -> bool {
        matches!(self, Self::Ack | Self::Nack | Self::ReplyInSlot)
    }
}

/// An attempt in an acknowledged transfer, waiting for its receiver's
/// Reply.
struct Waiting {
    t: Attempt,
    addr: Addr,
    transfer: TransferId,
    /// The reply key derived for this peer from the bytes sent in this transfer.
    reply_key: LinkKey,
    /// Its reply-wait timer, once the receiver ACKed.
    timer: Option<(Time, u64)>,
}

/// Where a frame sits in an acknowledged round.
#[derive(Clone, Copy)]
struct InRound {
    first: bool,
    /// Frames of the round still to follow this one.
    left: usize,
    /// The round's last frame: (seq, round).
    last: Option<(u16, u32)>,
}

/// A round waiting to be settled.
#[derive(Clone, Copy)]
struct Awaiting {
    seq: u16,
    round: u32,
    /// Its `Evaluate` timer.
    timer: (Time, u64),
    /// Settle it as soon as every receiver still pending has answered,
    /// NACKs included. Only while every NACK is known to be final: see
    /// [`Link::settle_if_answered`].
    early: bool,
    /// No receiver had answered when the round's last frame was handed
    /// over. One that had answers again in its slot after that frame, so
    /// such a round is never settled early: what is sent next would land
    /// in that slot.
    fresh: bool,
}

struct Out {
    limited_feedback: bool,
    bytes: Vec<u8>,
    sort: Sort,
    /// `None`: feedback, or a broadcast.
    round: Option<InRound>,
    /// An Announce broadcast of one frame: its origin, so a later one from
    /// the same origin replaces it while it is unsent.
    origin: Option<[u8; 16]>,
}

/// The [`Arq`] tag of broadcasts (transfers are numbered from 1).
const BROADCAST: u64 = 0;

/// One scheduler attempt to one neighbor.
pub type Attempt = Transmit<LinkId, PeerId>;

pub struct Link {
    cfg: Config,
    /// `cfg.caps` less the tag: what a frame may occupy.
    room: LinkCaps,
    timing: Timing,
    /// Tagged with the transfer number.
    arq: Arq<u64>,
    neighbors: NeighborTable<Addr>,
    /// The acknowledged transfer in flight: its number, and the attempt
    /// each receiver address stands for.
    transfer: Option<(u64, BTreeMap<Addr, Attempt>)>,
    next_transfer: u64,
    /// Attempts started that haven't gone in a transfer yet: the rest of
    /// a multicast that didn't fit the one in flight. The next transfers,
    /// before the interface is free.
    carry: Vec<Attempt>,
    /// Attempts in an acknowledged transfer, waiting for their Reply.
    waiting: BTreeMap<AttemptId, Waiting>,
    /// The LinkHello timer, once the interface has started.
    hellos: Option<Trickle>,
    /// [`Event::HelloWanted`] is out; no bytes yet.
    hello_asked: bool,
    /// Peers currently owed custody work with no other live link up:
    /// down bindings for these peers are probed with exponential backoff.
    owed: BTreeSet<PeerId>,
    /// The random source of the hello and probe timers (seeded per node and
    /// boot).
    rand: u64,
    /// Sliding-window transmit duty-cycle budget (no-op when duty >= 1.0).
    duty: DutyBudget,
    retry_duty: DutyBudget,
    /// Earliest time the head frame fits in [`Self::duty`] (0 when not held).
    duty_until: Time,
    /// The epoch last reported (or configured).
    boot: u16,
    queue: VecDeque<Out>,
    /// The radio is expected to be transmitting until then (pacing).
    busy_until: Time,
    /// Everything handed to the radio has left it by then, at the latest.
    clear_by: Time,
    /// The latest a receiver of the current round waits before answering,
    /// over the frames handed out so far: one that heard a frame as late
    /// as it can have left, and none after it, waits out the rest of the
    /// burst from there.
    round_wait: Time,
    /// A round's last frame is out and it isn't settled yet: only
    /// feedback may be sent.
    awaiting: Option<Awaiting>,
    /// The current round's first frame is handed over, its last isn't.
    sending_round: bool,
    /// Nothing but the current round's frames used the channel, as far as
    /// this node knows, since its first frame was handed over.
    round_clean: bool,
    receive_window: ReceiveWindow,
    /// Active `Timer::Feedback` key per `(from, boot, seq)` so superseding
    /// removes stale timers and pruning drops abandoned ones.
    feedback_timers: BTreeMap<(Addr, u16, u16), (Time, u64)>,
    /// The transfers this node, as a receiver, holds whole and has
    /// answered or decided: `None` once its ACK went, or the sealed Reply
    /// that is its feedback in place of the ACK (`spec/link.md`, Replies,
    /// "Sending"). Keyed by `(transfer, total)` so a conflicting fragment count
    /// cannot reuse another transfer's cached Reply. Kept while remembered.
    answered: BTreeMap<(TransferId, u8), Option<Vec<u8>>>,
    timers: BTreeMap<(Time, u64), Timer>,
    timer_ctr: u64,
    next_prune: Time,
    events: Vec<Event>,
    stats: Stats,
}

impl Link {
    /// A link driven by a scheduler configured with `sched`: refused
    /// unless its concurrency is 1 (one attempt per neighbor, which waits
    /// for the hop outcome), or if the frames are too small.
    pub fn new(cfg: Config, sched: &link_sched::Config) -> Result<Self> {
        ensure!(
            sched.concurrency == 1,
            "a radio neighbor has one attempt in flight at a time, not {}",
            sched.concurrency
        );
        let tag = cfg.tag.bytes();
        // Every frame the link can produce must fit: the longest feedback
        // frame, and a data frame with at least one receiver and one byte.
        ensure!(
            cfg.caps.mtu >= (MAX_FEEDBACK + tag).max(DATA_HEADER + 2 + 1 + tag),
            "a {}-byte frame is too small for this link's frames",
            cfg.caps.mtu
        );
        let room = LinkCaps {
            mtu: cfg.caps.mtu - tag,
            ..cfg.caps
        };
        let duty = DutyBudget::new(cfg.radio.profile.duty_cycle, DUTY_WINDOW);
        Ok(Self {
            timing: cfg.radio.arq(&cfg.caps, cfg.tag, cfg.floor),
            arq: Arq::new(cfg.me, cfg.boot, cfg.reassembly_cap)
                .with_feedback_round_limit(cfg.round_cap),
            neighbors: NeighborTable::new(cfg.iface.clone()),
            transfer: None,
            next_transfer: BROADCAST + 1,
            carry: Vec::new(),
            waiting: BTreeMap::new(),
            hellos: None,
            hello_asked: false,
            owed: BTreeSet::new(),
            rand: seed(&cfg.node, cfg.boot),
            retry_duty: duty.retry_allowance(),
            duty,
            duty_until: 0,
            boot: cfg.boot,
            room,
            queue: VecDeque::new(),
            busy_until: 0,
            clear_by: 0,
            round_wait: 0,
            awaiting: None,
            sending_round: false,
            round_clean: false,
            receive_window: ReceiveWindow::default(),
            feedback_timers: BTreeMap::new(),
            answered: BTreeMap::new(),
            timers: BTreeMap::new(),
            timer_ctr: 0,
            next_prune: 0,
            events: Vec::new(),
            stats: Stats::default(),
            cfg,
        })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn timing(&self) -> Timing {
        self.timing
    }

    pub fn neighbors(&self) -> &NeighborTable<Addr> {
        &self.neighbors
    }

    /// This interface's name: the `iface` of every [`LinkId`] it serves.
    pub fn iface(&self) -> &InterfaceId {
        &self.cfg.iface
    }

    /// The link to neighbor `peer` on this interface.
    pub fn link_to(&self, peer: PeerId) -> LinkId {
        LinkId::new(self.cfg.iface.clone(), peer)
    }

    /// The link a `len`-byte message for `peer` goes out on over this
    /// interface: `None` if `peer` has no binding here that is up, or the
    /// message can never fit this link's frames. What a caller with this
    /// interface alone passes the scheduler's polls and wakeups as their
    /// path choice.
    pub fn link_for(&self, peer: &PeerId, len: usize) -> Option<LinkId> {
        (self.neighbors.peer_up(*peer) && self.fits(1, len)).then(|| self.link_to(*peer))
    }

    /// Message bytes one data frame to `receivers` receivers carries.
    /// `None`: that many receivers leave no room.
    pub fn frame_room(&self, receivers: usize) -> Option<usize> {
        DatagramCodec(self.room).frame_room(receivers)
    }

    /// Whether a `len`-byte message fits one transfer to `receivers`
    /// receivers.
    fn fits(&self, receivers: usize, len: usize) -> bool {
        DatagramCodec(self.room).fits(receivers, len)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Nothing to hand the radio, no transfer in flight and no timer
    /// (reply waits included): the radio side has nothing to do until it
    /// is handed more.
    pub fn quiet(&self) -> bool {
        self.queue.is_empty()
            && self.arq.idle()
            && self.transfer.is_none()
            && self.carry.is_empty()
            && self.timers.is_empty()
    }

    /// No acknowledged transfer is in flight or carried over: the caller
    /// may [`Link::start`] the next.
    pub fn free(&self) -> bool {
        self.transfer.is_none() && self.carry.is_empty()
    }

    fn feedback_hold(&self) -> Time {
        self.receive_window.until()
    }

    /// Whether the frame at the head of the queue may be sent at `now`,
    /// apart from pacing. Feedback always may; anything else once no round
    /// is awaited and active feedback windows have passed.
    fn head_may_go(&self, now: Time) -> bool {
        self.queue.front().is_some_and(|o| {
            o.sort.feedback() || (self.awaiting.is_none() && now >= self.feedback_hold())
        })
    }

    /// When [`Link::advance`] and [`Link::poll`] next have something to
    /// do, if ever. While the link is [`Link::free`], the scheduler's
    /// next wakeup matters too: that is the caller's to add.
    pub fn next_wake(&self) -> Option<Time> {
        let timer = self.timers.keys().next().map(|k| k.0);
        let send = self.queue.front().and_then(|o| {
            let base = if o.sort.feedback() {
                Some(self.busy_until)
            } else if self.awaiting.is_none() {
                Some(self.busy_until.max(self.feedback_hold()))
            } else {
                None
            };
            base.map(|b| b.max(self.duty_until))
        });
        let hello = self
            .hellos
            .as_ref()
            .filter(|_| !self.hello_asked)
            .map(Trickle::next);
        let probe = self.neighbors.next_probe();
        [timer, send, hello, probe].into_iter().flatten().min()
    }

    /// Update the set of peers currently owed custody work with no other
    /// live link up. Down bindings for those peers are probed with a
    /// lightweight pair-keyed [`Frame::Probe`] using exponential backoff up
    /// to [`Config::hello_imax`].
    pub fn set_owed(&mut self, now: Time, peers: BTreeSet<PeerId>) {
        self.owed = peers;
        self.sync_probes(now);
    }

    /// Shortest initial probe backoff for this radio: at least [`PROBE_MIN`]
    /// and kept within a quarter of the duty budget even under 1% duty.
    fn probe_imin(&self) -> Time {
        let probe_air = self
            .cfg
            .radio
            .on_air(&self.cfg.caps, PROBE_LEN + self.cfg.tag.bytes());
        let duty = self
            .cfg
            .radio
            .profile
            .duty_cycle
            .clamp(f64::MIN_POSITIVE, 1.0);
        let floor = ((4 * probe_air) as f64 / duty).ceil() as Time;
        floor.max(PROBE_MIN).min(self.cfg.hello_imax.max(1))
    }

    fn sync_probes(&mut self, now: Time) {
        let imin = self.probe_imin();
        let imax = self.cfg.hello_imax;
        let rand = &mut self.rand;
        let owed = &self.owed;
        self.neighbors.sync_owed(
            now,
            imin,
            imax,
            |n| next_rand(rand) % n,
            |peer| owed.contains(&peer),
        );
    }

    fn poll_probes(&mut self, now: Time) {
        let imax = self.cfg.hello_imax;
        let rand = &mut self.rand;
        let due = self
            .neighbors
            .poll_probes(now, imax, |n| next_rand(rand) % n, self.boot);
        for p in due {
            let frame = Frame::Probe {
                src: self.cfg.me,
                to: p.addr,
                boot: self.boot,
                nonce: p.nonce,
            };
            let bytes = seal_with(
                &self.cfg.key,
                &LinkKey(p.pair),
                self.cfg.tag,
                frame.encode(),
            );
            self.queue.push_back(Out {
                limited_feedback: false,
                bytes,
                sort: Sort::Probe,
                round: None,
                origin: None,
            });
        }
    }

    /// The current boot epoch: [`Config::boot`], or the one a sequence
    /// wrap took ([`Event::Epoch`]).
    pub fn boot(&self) -> u16 {
        self.boot
    }

    /// Bind address `b.addr` to neighbor `b.node`: a LinkHello the core
    /// took (`Env::bound`). It replaces any binding there, which is up and
    /// heard from now on. Ignored (counted in [`Stats::rx_unbound`]) for
    /// this interface's own address, a key that gives no pair key, or the
    /// bound node at a boot epoch earlier than the binding's, which leaves
    /// that binding as it was (`spec/link.md`, Earlier boot epochs).
    /// Another node at the address binds whatever its epoch.
    ///
    /// A binding that is new, names another node or a later boot epoch is
    /// reported ([`Event::Bound`]) and resets the hello timer: that node
    /// may not have bound this one (`spec/net.md`, LinkHello, "When it is
    /// sent", reset 2). When `allow_hasten` is true (the bound node is not
    /// currently an upstream of any group tree this node carries) and the
    /// interface has few bound neighbors, the hello is brought forward
    /// within [`RadioTiming::reply_hello_window`]. A hello for a binding
    /// that was down brings it up again ([`Event::Up`]). A repeat hello
    /// reports nothing.
    /// Returns whether the link accepted this hello for the binding.
    pub fn bind(&mut self, now: Time, b: &Bound, allow_hasten: bool) -> bool {
        let peer = PeerId(b.node.0);
        let pair = pair_key(
            &self.cfg.secret,
            self.cfg.node,
            peer,
            &b.public,
            &self.cfg.key,
        );
        let Some(pair) = pair.filter(|_| b.addr != self.cfg.me) else {
            self.stats.rx_unbound += 1;
            return false;
        };
        let (change, evicted) = self.neighbors.bind_with_hello_evicting(
            b.addr,
            Neighbor {
                peer,
                public: b.public,
                boot: b.boot,
                chain: b.chain.iter().map(|n| PeerId(n.0)).collect(),
                pair: pair.0,
            },
            now,
            Some(b.hello_id.0),
        );
        if let Some((old_addr, old_nb)) = evicted {
            self.events.push(Event::Unbound {
                addr: old_addr,
                peer: old_nb.peer,
            });
        }
        match change {
            Bind::Refused => {
                self.stats.rx_unbound += 1;
                return false;
            }
            Bind::Unchanged => {}
            Bind::Revived => self.events.push(Event::Up { addr: b.addr, peer }),
            Bind::Changed(old) => {
                self.reset_hellos(now);
                if allow_hasten {
                    let count = self.neighbors.iter().count();
                    if let Some(window) = self.cfg.radio.reply_hello_window(
                        &self.cfg.caps,
                        count,
                        self.cfg.hello_imin,
                    ) {
                        self.hasten_hello_within(now, window);
                    }
                }
                self.events.push(Event::Bound {
                    addr: b.addr,
                    peer,
                    replaced: old.as_ref().map(|o| o.peer).filter(|p| *p != peer),
                    restarted: old.is_some_and(|o| o.peer == peer),
                });
            }
        }
        self.want_hello(now);
        true
    }

    /// Node `subject` is revoked from the network (`Env::net_revoked`):
    /// drop every binding whose chain names it, reporting
    /// [`Event::Unbound`] for each.
    pub fn net_revoked(&mut self, subject: NodeId) {
        for (addr, n) in self.neighbors.revoke(PeerId(subject.0)) {
            self.events.push(Event::Unbound { addr, peer: n.peer });
        }
    }

    /// The interface stopped: its device is lost (`spec/link.md`, Stopping
    /// and starting an interface). Every attempt it holds ends as a lost
    /// hop, so the caller's scheduler keeps none in flight and the
    /// messages stay owed: each one in a transfer, its Reply awaited or
    /// not, as [`Event::Outcome`] with [`Reply::Lost`], and each carried
    /// over to a later transfer as [`Event::GaveUp`]. Neither is a silent
    /// give-up: no binding goes down. The link is not used again, unless
    /// it resumes ([`Link::resume`]).
    pub fn give_up_all(&mut self) {
        for (_, w) in std::mem::take(&mut self.waiting) {
            self.outcome(
                w,
                Reply::Lost {
                    connection_replaced: false,
                },
            );
        }
        for t in std::mem::take(&mut self.carry) {
            self.events.push(Event::GaveUp {
                to: t.peer,
                attempt: t.attempt,
                entry: t.entry,
                key: t.key,
            });
        }
        self.transfer = None;
    }

    /// The interface starts again at `now` after it stopped
    /// ([`Link::give_up_all`]), its node still running (`spec/link.md`,
    /// Stopping and starting an interface, "A resume"). Kept: the boot
    /// epoch and the sequence counter, so no transfer name is used twice;
    /// the bindings; partial messages and the memory of finished
    /// transfers. Each binding is up and heard now, with no give-up
    /// counted, and reported ([`Event::Bound`], neither replacing nor
    /// restarted). Dropped: what was in flight or queued at the stop (the
    /// rounds and their timers, feedback and deliveries not yet due, the
    /// send queue and its pacing), so late feedback names no transfer. The
    /// hello timer is dropped too: the task's [`Link::announce`] starts
    /// it, as at any start.
    pub fn resume(&mut self, now: Time) {
        self.give_up_all();
        self.arq.abort();
        self.queue.clear();
        self.timers.clear();
        self.awaiting = None;
        self.sending_round = false;
        self.receive_window = ReceiveWindow::default();
        // The dropped slots are no longer pending: a retry of one of those
        // transfers schedules feedback again.
        for (from, boot, seq) in std::mem::take(&mut self.feedback_timers).into_keys() {
            self.arq.cancel_feedback(from, boot, seq);
        }
        (self.busy_until, self.clear_by, self.duty_until) = (0, 0, 0);
        (self.hellos, self.hello_asked) = (None, false);
        self.neighbors.resume(now);
        for (addr, n) in self.neighbors.iter() {
            self.events.push(Event::Bound {
                addr,
                peer: n.peer,
                replaced: None,
                restarted: false,
            });
        }
    }

    /// The interface started, or its credential chain changed: the hello
    /// timer starts, or is reset (`spec/net.md`, LinkHello, "When it is
    /// sent", reset 1). The task announces at its start.
    pub fn announce(&mut self, now: Time) {
        match &mut self.hellos {
            Some(_) => self.reset_hellos(now),
            None => {
                let (imin, imax) = (self.cfg.hello_imin, self.cfg.hello_imax);
                let rand = &mut self.rand;
                self.hellos = Some(Trickle::new(imin, imax, now, |n| next_rand(rand) % n));
            }
        }
        self.hasten_hello(now);
    }

    /// This node's LinkHello for epoch [`Link::boot`], asked for by
    /// [`Event::HelloWanted`] (`NetNode::link_hello`), expiring at
    /// `expires` on this node: broadcast ([`Link::broadcast`]). Refused if
    /// it isn't a LinkHello or can never fit.
    pub fn hello(&mut self, now: Time, bytes: Vec<u8>, expires: Time) -> Result<()> {
        ensure!(is_hello(&bytes), "not a LinkHello");
        self.hello_asked = false;
        self.broadcast(now, bytes, expires)?;
        self.want_hello(now);
        Ok(())
    }

    /// Start the hello timer's interval again at its shortest.
    fn reset_hellos(&mut self, now: Time) {
        let rand = &mut self.rand;
        if let Some(t) = &mut self.hellos {
            t.reset(now, |n| next_rand(rand) % n);
        }
        self.want_hello(now);
    }

    /// Bring the current interval's hello forward into the next
    /// [`RadioTiming::hello_window`] (reset 1).
    fn hasten_hello(&mut self, now: Time) {
        let window = self.cfg.radio.hello_window(&self.cfg.caps);
        self.hasten_hello_within(now, window);
    }

    /// Bring the current interval's hello forward into `[now, now + window)`.
    fn hasten_hello_within(&mut self, now: Time, window: Time) {
        let rand = &mut self.rand;
        if let Some(t) = &mut self.hellos {
            t.hasten(now, window, |n| next_rand(rand) % n);
        }
        self.want_hello(now);
    }

    /// Ask for this node's LinkHello if the timer has one due.
    fn want_hello(&mut self, now: Time) {
        if self.hello_asked {
            return;
        }
        let rand = &mut self.rand;
        if self
            .hellos
            .as_mut()
            .is_some_and(|t| t.poll(now, |n| next_rand(rand) % n))
        {
            self.hello_asked = true;
            self.events.push(Event::HelloWanted { boot: self.boot });
            self.sweep_silent(now);
        }
    }

    /// Drop the bindings unheard for [`Config::silence`], up or down, even
    /// if something is owed to their neighbor (`spec/net.md`, LinkHello,
    /// "Liveness", silence): reported as [`Event::Unbound`].
    fn sweep_silent(&mut self, now: Time) {
        for (addr, n) in self.neighbors.silent(now, self.cfg.silence) {
            self.events.push(Event::Unbound { addr, peer: n.peer });
        }
    }

    /// The rest of a multicast too large for one transfer goes next.
    fn next(&mut self, now: Time) {
        debug_assert!(self.transfer.is_none());
        if !self.carry.is_empty() {
            let carry = std::mem::take(&mut self.carry);
            self.transmit(now, carry);
        }
    }

    /// Report a new epoch the [`Arq`] took at a sequence wrap.
    fn epoch_check(&mut self) {
        if self.arq.boot() != self.boot {
            self.boot = self.arq.boot();
            self.events.push(Event::Epoch(self.boot));
            // Peers require a signed LinkHello before taking data at the new epoch.
            self.hello_asked = true;
            self.events.push(Event::HelloWanted { boot: self.boot });
        }
    }

    /// The network core verified the message `transfer` brought from `peer`
    /// (it answered `Accepted` or `Duplicate`). Records the exact sequence,
    /// so the frame cannot be replayed once reassembly forgets it. `live`:
    /// the message is also fresh proof of the neighbor, and updates its
    /// liveness (`heard_us` for acknowledged transfers, `heard` for
    /// broadcasts).
    pub fn verified_delivery(
        &mut self,
        now: Time,
        transfer: TransferId,
        peer: PeerId,
        acked: bool,
        live: bool,
    ) {
        let Some(n) = self.neighbors.data_from(transfer.src, transfer.boot) else {
            return;
        };
        if n.peer != peer {
            return;
        }
        self.neighbors
            .record_seq(transfer.src, transfer.boot, transfer.seq, now);
        if !live {
            return;
        }
        if acked {
            self.heard_us(now, transfer.src);
        } else {
            self.neighbors.heard(transfer.src, now);
        }
    }

    /// The core's decision on a message delivered by acknowledged
    /// transfer, once the step is durable. Use the context from the original
    /// [`Event::Delivered`] to authenticate the decision for those exact bytes.
    /// A Duplicate is answered Accepted. A changed peer binding drops the reply.
    ///
    /// `Accepted` and `Duplicate` record the transfer's sequence. Only
    /// `Accepted` updates liveness here; callers with finer freshness
    /// knowledge (such as `Announce` filtering) use
    /// [`Link::reply_with_verify`].
    ///
    /// Before this node has ACKed the transfer (a completed message is
    /// handed up immediately), the Reply is kept as its feedback: it goes
    /// in the transfer's feedback slot in place of the ACK, and in the slot
    /// of every later round whose fragment matches the completed transfer.
    /// After the ACK it is sent once, waiting for the medium like data.
    pub fn reply(&mut self, now: Time, reply_to: ReplyTo, outcome: IngressOutcome) {
        self.reply_with_verify(now, reply_to, outcome, outcome == IngressOutcome::Accepted);
    }

    /// Like [`Link::reply`], updating `heard_us` only when `verify` is true
    /// and `outcome == IngressOutcome::Accepted` (`B1`).
    pub fn reply_with_verify(
        &mut self,
        now: Time,
        reply_to: ReplyTo,
        outcome: IngressOutcome,
        verify: bool,
    ) {
        let transfer = reply_to.transfer;
        let Some(n) = self.neighbors.get(transfer.src) else {
            return;
        };
        if n.peer != reply_to.peer {
            return;
        }
        let pair = n.pair;
        if matches!(
            outcome,
            IngressOutcome::Accepted | IngressOutcome::Duplicate
        ) {
            let live = verify && outcome == IngressOutcome::Accepted;
            self.verified_delivery(now, transfer, reply_to.peer, true, live);
        }
        let reply = match outcome {
            IngressOutcome::Accepted | IngressOutcome::Duplicate => HopReply::Accepted,
            IngressOutcome::Rejected(r) => HopReply::Rejected(r.code()),
            IngressOutcome::Deferred(d) => HopReply::Busy(d.code()),
        };
        let frame = Frame::Reply {
            src: self.cfg.me,
            to: transfer.src,
            boot: transfer.boot,
            seq: transfer.seq,
            reply,
        };
        let key = reply_to.digest.reply_key(&LinkKey(pair));
        let bytes = seal_with(&self.cfg.key, &key, self.cfg.tag, frame.encode());
        let ans_key = (transfer, reply_to.total);
        if self.answered.get(&ans_key) == Some(&None) {
            self.queue.push_back(Out {
                limited_feedback: false,
                bytes,
                sort: Sort::Reply,
                round: None,
                origin: None,
            });
        } else {
            self.answered.insert(ans_key, Some(bytes));
        }
    }

    /// The scheduler's request for `m`, for the caller to admit
    /// ([`Scheduler::admit`]); per receiver, [`Event::Outcome`] or
    /// [`Event::GaveUp`] follows once it is started. An error: the peer is
    /// not a neighbor here, or the message can never fit this link's
    /// frames.
    pub fn request(&self, m: Message) -> Result<Request<PeerId>> {
        ensure!(
            self.neighbors.addr_of(m.peer).is_some(),
            "{} is not a neighbor on {}",
            m.peer,
            self.cfg.iface
        );
        let len = m.bytes.len();
        ensure!(
            self.fits(1, len),
            "a {len}-byte message doesn't fit this link's frames"
        );
        Ok(Request {
            peer: m.peer,
            key: m.key,
            bytes: m.bytes,
            kind: m.kind,
            stream: m.stream,
            expires: m.expires,
        })
    }

    /// Send network message `bytes`, expiring at `expires` on this node,
    /// to every neighbor in range: unacknowledged and outside the
    /// scheduler, for the messages nobody acknowledges (LinkHellos,
    /// Announces; `spec/link.md`, Liveness). It leaves with its age as it
    /// is now, and waits only for the quiet window of a transfer in
    /// flight. An Announce (one frame) replaces one from the same origin
    /// (the source node id of its header) still queued unsent, and takes
    /// the back of the queue: the later one handed over is taken as the
    /// newer (`spec/net.md`, Routing, Carriage), and an own announce
    /// stays behind the LinkHello it follows. Refused if the age can't be
    /// restamped or it can never fit.
    pub fn broadcast(&mut self, now: Time, bytes: Vec<u8>, expires: Time) -> Result<()> {
        let msg = link_sched::driver::aged(&bytes, expires, now)?;
        let len = msg.len();
        ensure!(
            self.fits(0, len),
            "a {len}-byte broadcast doesn't fit this link's frames"
        );
        let (sort, origin) = if is_hello(&msg) {
            (Sort::Hello, None)
        } else if let Some(o) = announce_origin(&msg) {
            (Sort::Announce, Some(o))
        } else {
            (Sort::Data, None)
        };
        let frames = match self.arq.start(self.room, Vec::new(), msg, BROADCAST) {
            Started::Sent { frames, .. } => frames,
            other => bail!("a broadcast could not start: {other:?}"),
        };
        self.epoch_check();
        match (origin, &frames[..]) {
            (Some(o), [frame]) => {
                let bytes = seal(&self.cfg.key, self.cfg.tag, frame.clone());
                // The newer one goes to the back, so an own announce
                // handed over behind a LinkHello leaves behind it.
                if let Some(i) = self.queue.iter().position(|q| q.origin == Some(o)) {
                    self.queue.remove(i);
                    self.stats.announces_superseded += 1;
                }
                self.queue.push_back(Out {
                    limited_feedback: false,
                    bytes,
                    sort,
                    round: None,
                    origin: Some(o),
                });
            }
            _ => {
                for f in frames {
                    self.enqueue(f, sort, None, false);
                }
            }
        }
        Ok(())
    }

    /// Carry attempts the scheduler started together
    /// ([`Scheduler::poll_one_with_peers`]) at `now`: one message to one or
    /// more of this interface's neighbors, in one transfer, or in as many
    /// as the frame format needs for that many receivers.
    ///
    /// Each transfer leaves with the message's age as it is when that
    /// transfer starts (spec/net.md, "Age and lifetime"): restamped from the
    /// attempts' `expires`, the soonest of those it carries (copies queued
    /// at different times differ only in age). The rest of a split
    /// multicast is restamped when its own transfer starts, so the time it
    /// waited for the first counts too.
    ///
    /// Refused, with nothing changed: the link isn't [`Link::free`]; an
    /// attempt is for another interface; two are for one peer; they don't
    /// all carry the same message (age aside); a message isn't one the age
    /// can be restamped in; or it can never fit. Each is a caller bug (see
    /// "Who owns the scheduler"). An attempt for a peer no longer bound
    /// here is not: a caller on another thread learns of an unbinding
    /// ([`Event::Unbound`], [`Event::Bound`] replacing one) only after the
    /// link made it. It is given up on ([`Event::GaveUp`]), as a carried
    /// attempt whose peer lost its binding is.
    pub fn start(&mut self, now: Time, first: Attempt, others: Vec<Attempt>) -> Result<()> {
        ensure!(self.free(), "a transfer is in flight on {}", self.cfg.iface);
        let mut peers = BTreeSet::new();
        for t in std::iter::once(&first).chain(&others) {
            ensure!(
                t.link == self.link_to(t.peer),
                "attempt {:?} is for {:?}, not {}'s link to {}",
                t.attempt,
                t.link,
                self.cfg.iface,
                t.peer
            );
            ensure!(peers.insert(t.peer), "two attempts for {}", t.peer);
            ensure!(
                t.key == first.key && link_sched::same_but_age(&t.bytes, &first.bytes),
                "one transfer carries one message"
            );
            link_sched::driver::aged(&t.bytes, t.expires, now)?;
        }
        let len = first.bytes.len();
        ensure!(
            self.fits(1, len),
            "a {len}-byte message doesn't fit this link's frames"
        );
        let mut group = vec![first];
        group.extend(others);
        self.transmit(now, group);
        Ok(())
    }

    fn at(&mut self, when: Time, t: Timer) -> (Time, u64) {
        self.timer_ctr += 1;
        let key = (when, self.timer_ctr);
        self.timers.insert(key, t);
        key
    }

    fn enqueue(&mut self, frame: Vec<u8>, sort: Sort, round: Option<InRound>, front: bool) {
        let out = Out {
            limited_feedback: false,
            bytes: seal(&self.cfg.key, self.cfg.tag, frame),
            sort,
            round,
            origin: None,
        };
        if front {
            self.duty_until = 0;
            self.queue.push_front(out);
        } else {
            self.queue.push_back(out);
        }
    }

    fn enqueue_feedback(&mut self, now: Time, bytes: Vec<u8>, sort: Sort, limited: bool) {
        let airtime = self.cfg.radio.on_air(&self.cfg.caps, bytes.len());
        if limited
            && self.retry_duty.enabled()
            && (self.retry_duty.wait_until(now, airtime).is_some()
                || self.duty.wait_until(now, airtime).is_some()
                || self.queue.iter().any(|o| o.limited_feedback))
        {
            return;
        }
        self.duty_until = 0;
        self.queue.push_front(Out {
            limited_feedback: limited,
            bytes,
            sort,
            round: None,
            origin: None,
        });
    }

    fn enqueue_round(&mut self, frames: Vec<Vec<u8>>, sort: Sort, seq: u16, round: u32) {
        let n = frames.len();
        for (i, f) in frames.into_iter().enumerate() {
            let in_round = InRound {
                first: i == 0,
                left: n - 1 - i,
                last: (i + 1 == n).then_some((seq, round)),
            };
            self.enqueue(f, sort, Some(in_round), false);
        }
    }

    /// Start one transfer of `group`'s message at `now` (checked: one
    /// message, age aside, restampable, for neighbors, fitting one
    /// receiver), to as many of its receivers as fit; carry the rest.
    fn transmit(&mut self, now: Time, group: Vec<Attempt>) {
        debug_assert!(self.transfer.is_none());
        // A carried attempt's peer may have lost its binding since it was
        // started (a rebind, a network revocation): given up on here, so
        // the caller ends it and sends it over the path the peer has now.
        let (mut group, gone): (Vec<Attempt>, Vec<Attempt>) = group
            .into_iter()
            .partition(|t| self.neighbors.addr_of(t.peer).is_some());
        for t in gone {
            self.waiting.remove(&t.attempt);
            self.stats.gave_up += 1;
            self.events.push(Event::GaveUp {
                to: t.peer,
                attempt: t.attempt,
                entry: t.entry,
                key: t.key,
            });
        }
        let Some(first) = group.first() else {
            return;
        };
        let len = first.bytes.len();
        let fit = (1..=group.len())
            .rev()
            .find(|k| self.fits(*k, len))
            .expect("checked to fit one receiver");
        self.carry = group.split_off(fit);
        let rx: Vec<Addr> = group
            .iter()
            .map(|t| {
                self.neighbors
                    .addr_of(t.peer)
                    .expect("checked to be a neighbor")
            })
            .collect();
        let n = self.next_transfer;
        self.next_transfer += 1;
        // The oldest copy's age (the soonest expiry): never under-counted.
        let oldest = group
            .iter()
            .min_by_key(|t| t.expires)
            .expect("a transfer has a receiver");
        let bytes = link_sched::driver::aged(&oldest.bytes, oldest.expires, now)
            .expect("checked to be restampable");
        let digest = MessageDigest::of(&bytes);
        let seq = match self.arq.start(self.room, rx.clone(), bytes, n) {
            Started::Sent {
                seq,
                frames,
                reliable: true,
            } => {
                self.enqueue_round(frames, Sort::Data, seq, 0);
                seq
            }
            other => unreachable!("an idle interface starts a fitting transfer: {other:?}"),
        };
        self.epoch_check();
        let transfer = TransferId {
            src: self.cfg.me,
            boot: self.boot,
            seq,
        };
        for (addr, t) in rx.iter().zip(&group) {
            let pair = LinkKey(self.neighbors.get(*addr).expect("checked to be bound").pair);
            self.waiting.insert(
                t.attempt,
                Waiting {
                    t: t.clone(),
                    addr: *addr,
                    transfer,
                    reply_key: digest.reply_key(&pair),
                    timer: None,
                },
            );
        }
        self.transfer = Some((n, rx.into_iter().zip(group).collect()));
    }

    /// A unit came off the radio at `now`. `jitter` is called at most
    /// once with the feedback floor, and returns a random delay in
    /// `0..=floor`.
    pub fn on_frame(&mut self, now: Time, unit: &[u8], jitter: impl FnOnce(Time) -> Time) {
        let Some((bytes, tag)) = decrypt_unverified(&self.cfg.key, self.cfg.tag, unit) else {
            self.stats.rx_bad_tag += 1;
            self.channel_used(false);
            return;
        };
        match bytes.first().copied() {
            Some(REPLY_BYTE) => {
                self.on_reply(now, &bytes, tag);
                return;
            }
            Some(PROBE_BYTE) => {
                self.on_probe(now, &bytes, tag);
                return;
            }
            Some(PONG_BYTE) => {
                self.on_pong(now, &bytes, tag);
                return;
            }
            _ => {}
        }
        if !verify_tag(&self.cfg.key, self.cfg.tag, &bytes, tag) {
            self.stats.rx_bad_tag += 1;
            self.channel_used(false);
            return;
        }
        let Ok(frame) = Frame::decode(&bytes) else {
            self.stats.rx_malformed += 1;
            self.channel_used(false);
            return;
        };
        self.stats.rx_frames += 1;
        let me = self.cfg.me;
        self.channel_used(matches!(
            frame,
            Frame::Ack { to, .. } | Frame::Nack { to, .. } if to == me
        ));
        // From a bound address, or a broadcast, which may be a LinkHello's:
        // data from a different boot epoch than the binding's is taken as if
        // the address were unbound. Anything else from an unbound address
        // is dropped once whole ([`Link::deliver`]). A broadcast gets no
        // feedback, so taking its frames answers nothing, and reassembly
        // is keyed by epoch, so it can't mix with the bound epoch's.
        if !self.neighbors.takes(&frame) {
            self.stats.rx_unbound += 1;
            return;
        }
        // A completed transfer may still owe feedback, and an in-flight
        // multi-fragment partial must not be dropped by a conflicting replay
        // check on another fragment count. Broadcast LinkHellos bypass the
        // data sequence window and are gated by signed `hello_id` history in
        // `bind()` (`B1`).
        if let Frame::Data {
            src,
            boot,
            seq,
            idx,
            total,
            rx,
            chunk,
            ..
        } = &frame
            && !(rx.is_empty() && *idx == 0 && is_hello(chunk))
            && self.neighbors.is_replayed_seq(*src, *boot, *seq)
            && !self.arq.reassembly().completed(*src, *boot, *seq, *total)
            && !self.arq.reassembly().has_partial(*src, *boot, *seq, *total)
        {
            self.stats.rx_unbound += 1;
            return;
        }
        // An acknowledged LinkHello is illegal (LinkHello is broadcast-only);
        // reject fragment 0 before `Arq` so it never arms `feedback_holds` or
        // transmits an `ACK` (`M1`).
        if let Frame::Data {
            idx: 0, rx, chunk, ..
        } = &frame
            && !rx.is_empty()
            && is_hello(chunk)
        {
            self.stats.rx_unbound += 1;
            return;
        }
        let is_bound = match &frame {
            Frame::Data { src, boot, .. } => self.neighbors.data_from(*src, *boot).is_some(),
            _ => true,
        };
        // Unbound broadcasts may only carry a LinkHello within the isolated
        // fragment budget; count rejected unbound broadcasts in `rx_unbound`.
        if !is_bound
            && let Frame::Data {
                idx, total, chunk, ..
            } = &frame
            && (*total > mesh_link::MAX_UNBOUND_TOTAL || (*idx == 0 && !is_hello(chunk)))
        {
            self.stats.rx_unbound += 1;
            return;
        }
        let transfer = match frame {
            Frame::Data { src, boot, seq, .. } => Some(TransferId { src, boot, seq }),
            Frame::Ack { .. }
            | Frame::Nack { .. }
            | Frame::Reply { .. }
            | Frame::Probe { .. }
            | Frame::Pong { .. } => None,
        };
        let (left, chunk_matches, frame_total) = match &frame {
            Frame::Data {
                src,
                boot,
                seq,
                idx,
                total,
                left,
                chunk,
                ..
            } => (
                *left,
                self.arq
                    .reassembly()
                    .chunk_matches(*src, *boot, *seq, *total, *idx, chunk),
                *total,
            ),
            Frame::Ack { .. }
            | Frame::Nack { .. }
            | Frame::Reply { .. }
            | Frame::Probe { .. }
            | Frame::Pong { .. } => (0, false, 0),
        };
        match self
            .arq
            .on_frame_checked(now, frame, &self.timing, None, is_bound, jitter)
        {
            Received::Answered(src) => {
                let peer = self
                    .transfer
                    .as_ref()
                    .and_then(|(_, attempts)| attempts.get(&src))
                    .map(|a| a.peer);
                if peer.is_some_and(|peer| self.neighbors.get(src).is_some_and(|n| n.peer == peer))
                {
                    self.heard_us(now, src);
                }
                self.settle_if_answered(now);
            }
            Received::Nothing => self.settle_if_answered(now),
            Received::Broadcast(None) => {}
            Received::Broadcast(Some(msg)) => {
                let transfer = transfer.expect("only a data frame completes a message");
                self.deliver(transfer, frame_total, false, msg);
            }
            Received::Data { push, feedback, .. } => {
                let xfer = transfer.expect("a data frame");
                if push == Push::Full {
                    self.stats.reassembly_full += 1;
                    return;
                }
                if let Push::Complete(ref msg) = push
                    && is_hello(msg)
                {
                    self.stats.rx_unbound += 1;
                    return;
                }
                let fkey = (feedback.from, feedback.boot, feedback.seq);
                let mismatch = push == Push::Duplicate
                    && !chunk_matches
                    && self
                        .arq
                        .reassembly()
                        .completed(xfer.src, xfer.boot, xfer.seq, frame_total);
                if !mismatch {
                    let waiting = self.queue.iter().any(|o| !o.sort.feedback());
                    self.receive_window
                        .observe(now, fkey, left, feedback.hold, waiting);
                }
                let matched = match push {
                    // Hand up immediately so verification and durable
                    // commit can complete before this receiver's feedback
                    // slot; outgoing relays wait for `feedback_holds`.
                    Push::Complete(msg) => {
                        self.answered.remove(&(xfer, feedback.total));
                        self.deliver(xfer, feedback.total, true, msg);
                        true
                    }
                    Push::Duplicate => chunk_matches,
                    Push::Partial => false,
                    Push::Full => unreachable!("handled above"),
                };
                if let Some(old_tkey) = self.feedback_timers.remove(&fkey) {
                    self.timers.remove(&old_tkey);
                } else if self.feedback_timers.len() >= MAX_FEEDBACK_HOLDS
                    && let Some(evict) = self
                        .feedback_timers
                        .iter()
                        // The slot farthest off: one about to come up is the
                        // answer a waiting sender needs soonest.
                        .max_by_key(|(_, tkey)| **tkey)
                        .map(|(k, _)| *k)
                    && let Some(old_tkey) = self.feedback_timers.remove(&evict)
                {
                    self.timers.remove(&old_tkey);
                    self.arq.cancel_feedback(evict.0, evict.1, evict.2);
                }
                let tkey = self.at(
                    now.saturating_add(feedback.after),
                    Timer::Feedback {
                        from: feedback.from,
                        boot: feedback.boot,
                        seq: feedback.seq,
                        total: feedback.total,
                        epoch: feedback.epoch,
                        matched,
                        repeat: feedback.repeat || mismatch,
                    },
                );
                self.feedback_timers.insert(fkey, tkey);
            }
        }
    }

    /// Run the timers due at `now`. This can free the interface (a
    /// transfer settled), and report deliveries, reassembly and give-ups.
    pub fn advance(&mut self, now: Time) {
        while let Some(e) = self.timers.first_entry()
            && e.key().0 <= now
        {
            let tkey = *e.key();
            match e.remove() {
                Timer::Feedback {
                    from,
                    boot,
                    seq,
                    total,
                    epoch,
                    matched,
                    repeat,
                } => {
                    let fkey = (from, boot, seq);
                    if self.feedback_timers.get(&fkey) == Some(&tkey) {
                        self.feedback_timers.remove(&fkey);
                    }
                    let transfer = TransferId {
                        src: from,
                        boot,
                        seq,
                    };
                    match self.arq.feedback(now, from, boot, seq, total, epoch) {
                        // Its Reply, if the message is decided and the fragment
                        // matches the completed transfer, in place of the ACK;
                        // the ACK otherwise, and its Reply follows.
                        Some(Feedback::Ack { frame, .. }) => {
                            let reply = matched
                                .then(|| {
                                    self.answered.entry((transfer, total)).or_default().clone()
                                })
                                .flatten();
                            let (bytes, sort) = match reply {
                                Some(bytes) => (bytes, Sort::ReplyInSlot),
                                None => (seal(&self.cfg.key, self.cfg.tag, frame), Sort::Ack),
                            };
                            self.enqueue_feedback(now, bytes, sort, repeat);
                        }
                        Some(Feedback::Nack { frame }) => {
                            self.enqueue_feedback(
                                now,
                                seal(&self.cfg.key, self.cfg.tag, frame),
                                Sort::Nack,
                                true,
                            );
                        }
                        Some(Feedback::Suppressed) => {
                            self.stats.nacks_suppressed += 1;
                        }
                        None => {}
                    }
                }
                Timer::Evaluate { seq, round } => {
                    self.awaiting = None;
                    self.evaluate(now, seq, round);
                }
                Timer::Reply(attempt) => {
                    if let Some(w) = self.waiting.remove(&attempt) {
                        self.stats.replies_lost += 1;
                        self.outcome(
                            w,
                            Reply::Lost {
                                connection_replaced: false,
                            },
                        );
                    }
                }
            }
        }
        if now >= self.next_prune {
            let completed_before = now.saturating_sub(self.cfg.remember);
            let incomplete_before = now.saturating_sub(INCOMPLETE_TIMEOUT.min(self.cfg.remember));
            self.arq.prune_split(completed_before, incomplete_before);
            let held = self.arq.reassembly();
            self.answered
                .retain(|(t, total), _| held.get(t.src, t.boot, t.seq, *total).is_some());
            let timers = &mut self.timers;
            self.feedback_timers.retain(|&(src, boot, seq), tkey| {
                let keep = held.has(src, boot, seq);
                if !keep {
                    timers.remove(tkey);
                }
                keep
            });
            self.next_prune = now.saturating_add((self.cfg.remember / 4).clamp(1, 30_000 * MS));
        }
        self.want_hello(now);
        self.poll_probes(now);
    }

    /// Hand up a whole message from `transfer`, with the neighbor its
    /// address is bound to now. From an unbound address, or one bound at
    /// a different epoch than the transfer's, only a LinkHello is.
    ///
    /// Defers recording the sequence and updating binding liveness: those are
    /// updated only via [`Link::verified_delivery`] / [`Link::reply`], the
    /// sequence once the network core has verified the message (new or a
    /// duplicate) and liveness only when it newly accepts it.
    fn deliver(&mut self, transfer: TransferId, total: u8, acked: bool, msg: Vec<u8>) {
        if acked && is_hello(&msg) {
            self.stats.rx_unbound += 1;
            return;
        }
        let from = self
            .neighbors
            .data_from(transfer.src, transfer.boot)
            .map(|n| n.peer);
        let mut reply_to = None;
        if !is_hello(&msg) {
            let Some(peer) = from else {
                self.stats.rx_unbound += 1;
                return;
            };
            if acked {
                reply_to = Some(ReplyTo {
                    transfer,
                    total,
                    peer,
                    digest: MessageDigest::of(&msg),
                });
            }
        }
        self.events.push(Event::Delivered {
            transfer,
            from,
            reply_to,
            msg,
        });
    }

    /// The neighbor at `src` proved it hears this interface at `now`: up
    /// again if its binding was down ([`Event::Up`]).
    fn heard_us(&mut self, now: Time, src: Addr) {
        if self.neighbors.heard_us(src, now) {
            let peer = self.neighbors.get(src).expect("bound").peer;
            self.events.push(Event::Up { addr: src, peer });
        }
    }

    /// Verify the Reply using the key saved for this transfer and receiver
    /// before settling the attempt (`spec/link.md`, Replies, "Taking one").
    fn on_reply(&mut self, now: Time, frame_bytes: &[u8], tag: &[u8]) {
        let Ok(Frame::Reply {
            src,
            to,
            boot,
            seq,
            reply,
        }) = Frame::decode(frame_bytes)
        else {
            self.stats.rx_malformed += 1;
            self.channel_used(false);
            return;
        };
        self.channel_used(false);
        let me = TransferId {
            src: self.cfg.me,
            boot,
            seq,
        };
        let found = (to == self.cfg.me)
            .then(|| {
                self.waiting
                    .iter()
                    .find(|(_, w)| w.addr == src && w.transfer == me)
                    .map(|(a, _)| *a)
            })
            .flatten();
        let Some(attempt) = found else {
            if self.neighbors.get(src).is_none() {
                self.stats.rx_unbound += 1;
            }
            return;
        };
        if !verify_tag(
            &self.waiting[&attempt].reply_key,
            self.cfg.tag,
            frame_bytes,
            tag,
        ) {
            self.stats.rx_bad_tag += 1;
            return;
        }
        self.stats.rx_frames += 1;
        // Addressed to this interface, naming its transfer at its epoch:
        // proof the neighbor hears it.
        let w = self.waiting.remove(&attempt).expect("found above");
        if self.neighbors.get(src).is_some_and(|n| n.peer == w.t.peer) {
            self.heard_us(now, src);
        }
        if let Some(t) = w.timer {
            self.timers.remove(&t);
        }
        // The receiver decided the message, so it holds all of it: the
        // Reply is its ACK for the round in flight, and settles the round
        // if nobody else is pending.
        self.arq.replied(boot, seq, src);
        let reply = match reply {
            HopReply::Accepted => Reply::Accepted,
            HopReply::Rejected(c) => {
                Refusal::from_code(c).map_or(Reply::RejectedUnknown(c), Reply::Rejected)
            }
            HopReply::Busy(c) => Defer::from_code(c).map_or(Reply::BusyUnknown(c), Reply::Busy),
        };
        self.outcome(w, reply);
        self.settle_if_answered(now);
    }

    /// A decrypted candidate frame whose first byte says Probe: tagged with
    /// the pair key of the bound neighbor at `src`. Validating it updates
    /// `heard` (never `heard_us`, so one-way links cannot flap) and enqueues a
    /// pair-keyed [`Frame::Pong`] echoing `(boot, nonce)`.
    fn on_probe(&mut self, now: Time, frame_bytes: &[u8], tag: &[u8]) {
        let Ok(Frame::Probe {
            src,
            to,
            boot,
            nonce,
        }) = Frame::decode(frame_bytes)
        else {
            self.stats.rx_malformed += 1;
            self.channel_used(false);
            return;
        };
        self.channel_used(false);
        if to != self.cfg.me {
            return;
        }
        let Some(n) = self.neighbors.get(src).cloned() else {
            self.stats.rx_unbound += 1;
            return;
        };
        if boot != n.boot {
            return;
        }
        if !verify_tag(&LinkKey(n.pair), self.cfg.tag, frame_bytes, tag) {
            self.stats.rx_bad_tag += 1;
            return;
        }
        self.stats.rx_frames += 1;
        let min_gap = self.probe_imin() * 3 / 4;
        if !self.neighbors.accept_probe(src, boot, nonce, now, min_gap) {
            return;
        }
        let pong = Frame::Pong {
            src: self.cfg.me,
            to: src,
            boot,
            nonce,
        };
        let bytes = seal_with(&self.cfg.key, &LinkKey(n.pair), self.cfg.tag, pong.encode());
        let Some(bytes) = mesh_link::coalesce_pong_by_dest(
            self.queue.iter_mut().filter_map(|out| match out.sort {
                Sort::Pong(dest) => Some((dest, &mut out.bytes)),
                _ => None,
            }),
            src,
            bytes,
        ) else {
            return;
        };
        self.queue.push_back(Out {
            limited_feedback: false,
            bytes,
            sort: Sort::Pong(src),
            round: None,
            origin: None,
        });
    }

    /// A decrypted candidate frame whose first byte says Pong: tagged with the
    /// pair key of `src`. Echoing our current `boot` and outstanding `nonce` is
    /// two-way proof that `src` hears us, immediately reviving its down binding.
    fn on_pong(&mut self, now: Time, frame_bytes: &[u8], tag: &[u8]) {
        let Ok(Frame::Pong {
            src,
            to,
            boot,
            nonce,
        }) = Frame::decode(frame_bytes)
        else {
            self.stats.rx_malformed += 1;
            self.channel_used(false);
            return;
        };
        self.channel_used(false);
        if to != self.cfg.me || boot != self.boot {
            return;
        }
        let Some(n) = self.neighbors.get(src).cloned() else {
            self.stats.rx_unbound += 1;
            return;
        };
        if !verify_tag(&LinkKey(n.pair), self.cfg.tag, frame_bytes, tag) {
            self.stats.rx_bad_tag += 1;
            return;
        }
        self.stats.rx_frames += 1;
        if self.neighbors.accept_pong(src, boot, nonce, now) {
            self.events.push(Event::Up {
                addr: src,
                peer: n.peer,
            });
        }
    }

    fn outcome(&mut self, w: Waiting, reply: Reply) {
        self.events.push(Event::Outcome {
            to: w.t.peer,
            attempt: w.t.attempt,
            entry: w.t.entry,
            key: w.t.key,
            transfer: w.transfer,
            reply,
        });
    }

    /// The next frame to hand to the radio at `now`, if it is free. Runs
    /// the timers due first ([`Link::advance`]): a caller that starts the
    /// next transfer when one settles advances, starts, then polls. Call
    /// again until it returns `None`, then at [`Link::next_wake`].
    pub fn poll(&mut self, now: Time) -> Option<Vec<u8>> {
        self.advance(now);
        if now < self.busy_until || !self.head_may_go(now) {
            return None;
        }
        let (radio, caps) = (self.cfg.radio, self.cfg.caps);
        // Queued local traffic goes ahead of further feedback once the
        // current slot has had its turn, and only if it has the airtime to
        // go now: waiting at the head, it would hold the feedback back.
        let mut index = 0;
        if self.awaiting.is_none()
            && self.receive_window.local_due(now)
            && self.queue.front().is_some_and(|o| o.sort.feedback())
            && let Some(local) = self.queue.iter().position(|o| !o.sort.feedback())
            && self
                .duty
                .wait_until(now, radio.on_air(&caps, self.queue[local].bytes.len()))
                .is_none()
        {
            index = local;
        }
        let dur = radio.on_air(&caps, self.queue.get(index)?.bytes.len());
        if let Some(at) = self.duty.wait_until(now, dur) {
            self.duty_until = at;
            return None;
        }
        self.duty_until = 0;
        let out = self.queue.remove(index)?;
        let len = out.bytes.len();
        self.duty.record(now, dur);
        if out.limited_feedback {
            self.retry_duty.record(now, dur);
        }
        if out.sort.feedback() {
            self.receive_window.sent_feedback(now);
        } else {
            self.receive_window.sent_local();
        }
        self.busy_until = now + radio.expected(&caps, len);
        // The radio sends in order: this frame can start once the ones
        // before it have left, and may then take the full access delay.
        self.clear_by = self.clear_by.max(now + radio.lead) + dur + radio.access;
        if out.round.is_none() {
            // Our own feedback or a broadcast between the round's frames.
            self.round_clean &= !self.sending_round;
        }
        if let Some(r) = out.round {
            if r.first {
                self.round_wait = 0;
                self.sending_round = true;
                self.round_clean = true;
            }
            // Taken per frame, so anything sent between the round's frames
            // (this node's own feedback) is covered too.
            let rest = self.timing.burst_gap * r.left as Time;
            self.round_wait = self.round_wait.max(self.clear_by + rest);
            if let Some((seq, round)) = r.last {
                let receivers = self.arq.receivers(seq);
                let when = self.round_wait + self.timing.sender_wait(receivers.unwrap_or(1));
                let timer = self.at(when, Timer::Evaluate { seq, round });
                self.sending_round = false;
                // An answer that came before the last frame was handed over
                // can be about earlier frames.
                let fresh = receivers.is_some() && self.arq.unanswered(seq, round) == receivers;
                self.awaiting = Some(Awaiting {
                    seq,
                    round,
                    timer,
                    early: self.round_clean && fresh,
                    fresh,
                });
            }
        }
        let s = &mut self.stats;
        s.tx_frames += 1;
        s.tx_bytes += len as u64;
        s.tx_air += radio.on_air(&caps, len);
        match out.sort {
            Sort::Data => s.tx_data += 1,
            Sort::Repair => s.tx_repair += 1,
            Sort::Ack => s.tx_acks += 1,
            Sort::Nack => s.tx_nacks += 1,
            Sort::Reply | Sort::ReplyInSlot => s.tx_replies += 1,
            Sort::Hello => s.tx_hellos += 1,
            Sort::Announce => s.tx_announces += 1,
            Sort::Probe => s.tx_probes += 1,
            Sort::Pong(_) => s.tx_pongs += 1,
        }
        Some(out.bytes)
    }

    /// A unit came off the radio. `answer`: feedback addressed to this
    /// node. Anything else on the channel can hold up the round's frames
    /// in our radio past the receivers' `burst_gap` allowance, while one
    /// is being sent and, unseen, while the last may still be queued; so
    /// can an answer while the round is still being handed over.
    fn channel_used(&mut self, answer: bool) {
        if self.sending_round || !answer {
            self.round_clean = false;
            if let Some(a) = &mut self.awaiting {
                a.early = false;
            }
        }
    }

    /// Settle the awaited round now if every receiver still pending has
    /// answered it.
    ///
    /// An ACK or a taken Reply is final: the receiver holds every
    /// fragment, whatever else was on the channel. A round all of whose
    /// pending receivers gave one after its last frame was handed over is
    /// settled at once. (One given before that is as final, but its
    /// receiver answers again in its slot after the last frame, and
    /// nothing may be sent into that slot: such a round waits.)
    ///
    /// A NACK is final only if its receiver heard the round out first.
    /// It answers `burst_gap` per frame still to come after the last frame
    /// it heard, which holds as long as nothing else used the channel
    /// during the round (`burst_gap` allows for one frame and its access
    /// delay). Otherwise it can NACK a frame still on its way and ACK
    /// once that arrives, and settling on the NACK would resend the
    /// frame. So a round with a NACK is settled early only if it is clean
    /// and every answer to it came after its last frame was handed over;
    /// any other waits for the timer.
    fn settle_if_answered(&mut self, now: Time) {
        let Some(a) = self.awaiting else { return };
        if (a.fresh && self.arq.acked(a.seq, a.round))
            || (a.early && self.arq.unanswered(a.seq, a.round) == Some(0))
        {
            self.timers.remove(&a.timer);
            self.awaiting = None;
            self.evaluate(now, a.seq, a.round);
        }
    }

    fn evaluate(&mut self, now: Time, seq: u16, round: u32) {
        let Some(e) = self
            .arq
            .evaluate(seq, round, self.cfg.absent_rounds, self.cfg.round_cap)
        else {
            return;
        };
        let (n, attempts) = self
            .transfer
            .as_mut()
            .expect("an acknowledged transfer is in flight");
        debug_assert_eq!(*n, e.tag);
        let mut done = Vec::new();
        let mut absent_peers: BTreeMap<Addr, PeerId> = BTreeMap::new();
        for (addr, gave_up) in e
            .completed
            .iter()
            .map(|a| (a, false))
            .chain(e.failed.iter().map(|a| (a, true)))
        {
            if let Some(t) = attempts.remove(addr) {
                if gave_up && e.absent.contains(addr) {
                    absent_peers.insert(*addr, t.peer);
                }
                done.push((t, gave_up));
            }
        }
        // Receivers whose Reply already came: proof they hear us.
        let mut replied = BTreeSet::new();
        for (t, gave_up) in done {
            // An attempt whose Reply already came is over.
            if !self.waiting.contains_key(&t.attempt) {
                replied.insert(t.peer);
                continue;
            }
            if gave_up {
                self.waiting.remove(&t.attempt);
                self.stats.gave_up += 1;
                self.events.push(Event::GaveUp {
                    to: t.peer,
                    attempt: t.attempt,
                    entry: t.entry,
                    key: t.key,
                });
            } else {
                let timer = self.at(now + self.cfg.reply_wait, Timer::Reply(t.attempt));
                self.waiting.get_mut(&t.attempt).expect("checked").timer = Some(timer);
            }
        }
        // A receiver silent through its absent rounds counts a silent
        // give-up, once its give-up is reported; the DOWN_AFTER-th in a row
        // puts its binding down (one given up on only at the round cap,
        // while answering, isn't absent; `spec/link.md`, Sending, "Giving
        // up"). Verify the address still belongs to the absent peer so an
        // address rebinding mid-transfer cannot falsely penalize the new peer.
        let mut any_down = false;
        let mut any_absent_bound = false;
        for a in &e.absent {
            if let Some(peer) = self.neighbors.get(*a).map(|n| n.peer)
                && absent_peers.get(a) == Some(&peer)
            {
                any_absent_bound = true;
                if !replied.contains(&peer) && self.neighbors.gave_up_silent(*a) {
                    any_down = true;
                    self.events.push(Event::Down { addr: *a, peer });
                }
            }
        }
        if any_down {
            self.sync_probes(now);
        }
        // A bound receiver silent through its absent rounds may not have
        // bound this node (`spec/net.md`, LinkHello, reset 3), whether or
        // not this give-up put it down. After the give-ups and downs are
        // reported: the reset can fire the hello timer, and with it the
        // silence sweep.
        if any_absent_bound {
            self.reset_hellos(now);
        }
        if e.finished {
            // The next of a split multicast goes at once (it has no wakeup
            // of its own); otherwise the interface is free.
            self.transfer = None;
            self.next(now);
            return;
        }
        if let Some(r) = self.arq.next_round(seq) {
            self.stats.repair_rounds += 1;
            self.enqueue_round(r.frames, Sort::Repair, seq, r.round);
        }
    }
}

/// The hello timer's random source: splitmix64, seeded per node and boot
/// epoch, so neighbors that start together draw apart.
fn seed(node: &PeerId, boot: u16) -> u64 {
    let id = u64::from_be_bytes(node.0[..8].try_into().expect("8 of 16 bytes"));
    id ^ (u64::from(boot) << 48) ^ 0x9e37_79b9_7f4a_7c15
}

fn next_rand(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Whether `msg` (or its first fragment) is a LinkHello: its first byte.
fn is_hello(msg: &[u8]) -> bool {
    msg.first() == Some(&(mesh_core::msg::VERSION << 4 | MsgKind::LinkHello as u8))
}

/// The kind number of an Announce (`spec/net.md`, Kinds).
const ANNOUNCE: u8 = 3;

/// Where the source node id sits in a network message's header: its
/// offset is fixed (`spec/net.md`, Message layout).
const SOURCE_AT: usize = 20;

/// If `msg` is an Announce, an opaque 16-byte key identifying its origin
/// for broadcast coalescing: in v5 both signed announces (`auth.public`) and
/// unsigned announces (`src`) begin at offset `SOURCE_AT` (20).
fn announce_origin(msg: &[u8]) -> Option<[u8; 16]> {
    if msg.first() != Some(&(mesh_core::msg::VERSION << 4 | ANNOUNCE)) {
        return None;
    }
    msg.get(SOURCE_AT..SOURCE_AT + 16)?.try_into().ok()
}

pub mod task;

#[cfg(any(test, feature = "test-support"))]
pub mod medium;

#[cfg(test)]
mod tests;
