//! Deterministic discrete-event world: nodes, interfaces, media and the
//! network layer.
//!
//! - Media:
//!   - one shared LoRa channel: a hearing graph, CSMA, collisions, half
//!     duplex and duty budgets;
//!   - point-to-point UDP pipes (bandwidth, latency, jitter, loss);
//!   - point-to-point TCP pipes (reliable, ordered, re-send on reconnect).
//! - Hop reliability on datagram links: fragments, per-neighbor
//!   completion state, ACK/NACK with suppression, and union repair.
//! - Network layer: dedup, unicast routes, group subscriptions, replay,
//!   expiry and capability checks. The per-node state machine lives in
//!   `mesh-core` ([`NetNode`]), routing included: each node announces
//!   itself and keeps its route table (spec/net.md, Routing); this world is
//!   its [`Env`], carrying announces as broadcasts on datagram links and as
//!   hop requests outside custody on stream links. A restarted node keeps
//!   only what the daemon persists ([`World::set_node_up`]).
//!
//! # Link scheduling and hop outcomes
//!
//! Each node has a [`link_sched::Scheduler`] (the one the daemon and the
//! radio driver use) with one queue per neighbor, whichever of the node's
//! interfaces reaches it. It decides what goes next: revocations, then
//! control, then data; per-stream order; join coalescing; per-neighbor
//! queue quotas; retries with backoff. Each interface polls it for the
//! neighbors it is the path to now ([`World::link_now`]: the first of the
//! core's paths to the neighbor, cheapest first, that can carry a frame),
//! so a neighbor on two interfaces has one queue, and what is queued for
//! it goes out over the other interface when its path changes.
//!
//! - **Datagram links** (radio, UDP) run one acknowledged transfer at a
//!   time ([`Arq`]): when it is idle, the scheduler's first due entry is
//!   started together with the same message for every other neighbor
//!   whose entry for it is a due stream head
//!   ([`Scheduler::poll_one_with_peers`]), so one transmission still
//!   reaches a whole tree fan-out; receivers that don't fit one transfer's
//!   frames follow in the next transfers, before anything else is chosen
//!   (as the radio driver does). Broadcasts (LinkHellos and announces)
//!   bypass the scheduler; on a radio they wait, like
//!   every frame but feedback, for the feedback window of the round in
//!   flight, until that round settles (as the radio driver does).
//! - **Stream links** (TCP) carry one message per neighbor at a time, as
//!   the daemon's QUIC links do; the reply comes back after one latency.
//!
//! **Neighbors on datagram links.** An address is a neighbor's only once
//! its LinkHello has bound it (spec/net.md, LinkHello): every datagram
//! interface broadcasts its node's LinkHello once per interval of a
//! Trickle timer ([`Trickle`], shared with the radio driver), which starts
//! with the interface and again when its node restarts (at the next boot
//! epoch, with its bindings gone), and is reset by a new or changed
//! binding, a neighbor's new epoch, a bound receiver given up on as
//! silent, and a pipe coming up. After a start and a pipe coming up its
//! hello is brought forward into a short window, and the node's own
//! announce follows each hello. Each node has a credential
//! from one simulated origination key, which the core checks. Frames from
//! an unbound address are ignored but for a LinkHello's (spec/link.md,
//! Unbound addresses), and the path to a neighbor exists only while it is
//! bound. Each binding is up or down, in the link layer's
//! [`NeighborTable`] as in the radio driver (spec/net.md, LinkHello,
//! "Liveness"): the second give-up in a row on a receiver silent through
//! its absent rounds puts it down (its path down, its branches kept),
//! proof that it hears us brings it up, and a binding unheard for 3*P* is
//! dropped. Nothing is sent to a neighbor whose binding is down
//! ([`World::link_now`]): what is owed to it goes over another interface
//! that reaches it, or waits for the proof (its LinkHello, or a frame of
//! its own addressed to this node). Everything is on the medium, airtime
//! and collisions included.
//!
//! **Outcomes.** A link ACK only says the receiver reassembled the
//! message. Custody moves only when the receiver *accepts* it. On a
//! datagram link the receiver says so in a Reply frame (spec/link.md,
//! Replies) once its core has decided the message: tagged with the message-specific
//! reply key, waiting for the medium like data, charged as the
//! transfer's ACK is. The sender takes it while the transfer is in flight
//! to that receiver and for the reply wait after its ACK; with none by
//! then the attempt is `Lost` and the scheduler sends it again (a receiver
//! that had accepted answers the repeat as a duplicate, Accepted). On a
//! stream link the reply comes back after one latency. Accepted or
//! duplicate → `Accepted`; refused → `Rejected` (a refused capability
//! reference is re-sent in full); deferred → `Busy` (the scheduler keeps
//! it and retries). An [`Arq`] that gives up on a receiver (silent
//! through its absent rounds or the round cap) → `Lost`, as a missing
//! reply: the entry stays owed and the scheduler sends it again, over the
//! path the neighbor has then, once it has one that is up (spec/net.md,
//! Custody). The simulator's pair key is modelled, as its signatures are
//! ([`modelled_pair_key`]).
//!
//! **Queue room.** The core's transmissions are admitted per receiver
//! ([`Env::transmit`] reports which refused). A relay takes group data if
//! any branch has room, failing the full ones explicitly; when a
//! scheduler reports room again ([`SchedEvent::Room`]) the core
//! reconsiders that neighbor ([`NetNode::room`]: catch-up, stored and
//! held copies), and groups whose join was refused over the control cap
//! rejoin, as in the daemon. Scheduler configuration is the shared one
//! ([`link_sched::Config::for_node`]).
//!
//! **Early settle.** A round is evaluated as soon as every pending
//! receiver has answered it ([`Arq::unanswered`]), with the feedback wait
//! as the bound. The simulator knows when each frame left, so its guard is
//! exact: only a round whose frames left at most `burst_gap` apart (so no
//! receiver can have answered an earlier frame as if it were the last) and
//! that no receiver had answered by the time its last frame left settles
//! early. Nothing more is waited for then, on a radio as on a pipe: the
//! repair round, the next transfer or a broadcast contends by carrier
//! sense like any other frame (spec/link.md, Sending, "Settling early").
//! A receiver relays after its feedback slot, so on a radio the sender's
//! next frames can collide at it with its downstream neighbors' answers,
//! hidden from the sender. That costs a repair round or a resend of a
//! message still owed, not a delivery (results/no_hold.md). Before a
//! give-up was a lost hop that is sent again (R4b) it cost deliveries, and
//! a radio sender stayed quiet until the feedback wait would have ended.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use anyhow::{Result, anyhow, bail, ensure};
use link_sched::{
    Admission, AttemptId, Change as SchedChange, EntryId, Event as SchedEvent, Kind as SchedKind,
    Quota, Reply, Request, Scheduler, Stream, Transmit, Verdict, driver,
};
use mesh_core::cred::Credential;
use mesh_core::{
    Bound, Datagram, Defer, Env, IngressOutcome, MsgKey, NetNode, Refusal, Timer, TxRefusal,
};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha8Rng;

use mesh_core::config::us;
pub use mesh_core::config::{CLASSES, CapPolicy, Class, Config, Forwarding, Metrics, SEC, Time};

use crate::ids::{GroupTag, MsgId, NodeId};
use crate::link::arq::{Arq, Feedback, ReceiveWindow, Received, Started, Timing};
use crate::link::auth::{LinkKey, MessageDigest, TagLen};
use crate::link::ident::{Bind, InterfaceId, Neighbor, NeighborTable, PROBE_MIN, PeerId};
use crate::link::trickle::Trickle;
use crate::link::{
    self, ACK_LEN, Addr, DatagramCodec, DutyBudget, Frame, HopReply, LORA_CAPS, LinkCaps,
    LinkCodec, PONG_BYTE, PROBE_BYTE, PROBE_LEN, Push, REPLY_BYTE, StreamCodec, StreamDecoder,
    TCP_CAPS, UDP_CAPS,
};
use crate::msg::{
    Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, PUB_LEN, Right, Signer,
};

// ---- configuration ----------------------------------------------------------

/// The simulator's configuration: the core's ([`Config`]), and how the
/// simulated links and radio MAC behave.
#[derive(Clone, Debug)]
pub struct SimConfig {
    pub core: Config,
    /// Seed of the world's random number generator.
    pub seed: u64,
    /// Transfer rounds before an acknowledged radio transfer gives up.
    pub round_cap: u32,
    /// Consecutive silent rounds before a neighbor counts as absent.
    pub absent_rounds: u32,
    /// Bytes of data and other non-join control queued per neighbor (the
    /// link scheduler's `max_data_bytes`).
    pub queue_quota: usize,
    /// Bytes of partial messages each datagram link reassembles at once.
    pub reassembly_cap: usize,
    /// (fraction, window_s): radio transmit budget, e.g. (0.01, 3600).
    pub duty: Option<(f64, f64)>,
    /// Per-frame link authentication tag, bytes: [radio, IP]. Authenticated
    /// neighbor links are what lets a router trust its upstream (FirstHop,
    /// aggregated joins); Reticulum's IFAC is the comparable cost.
    pub link_mac: [usize; 2],
    /// How long a datagram link's sender waits for a receiver's hop reply
    /// after its ACK before the hop is lost (spec/net.md, Custody, "No
    /// reply"), s.
    pub reply_wait_s: f64,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            core: Config::default(),
            seed: 1,
            // The daemon's radio settings (its `radio_link::Config`).
            round_cap: 6,
            absent_rounds: 3,
            queue_quota: 64 * 1024,
            reassembly_cap: 16 * 1024,
            duty: None,
            link_mac: [8, 16],
            // Matches the daemon's SF9/125 kHz default (10 s + 4 * access).
            reply_wait_s: 14.1,
        }
    }
}

// ---- metrics ----------------------------------------------------------------

/// The simulator's counters: the core's ([`Metrics`], summed over every
/// node), and what the simulated media, links and routing count.
#[derive(Clone, Debug, Default)]
pub struct SimMetrics {
    pub core: Metrics,
    pub radio_air_us: [u64; CLASSES],
    pub radio_frames: [u64; CLASSES],
    pub ip_bytes: [u64; CLASSES],
    /// IP datagrams (UDP) or records (TCP) sent, by class.
    pub ip_units: [u64; CLASSES],
    /// Per node, per [`Class`].
    pub per_node_air_us: Vec<[u64; CLASSES]>,
    pub collisions: u64,
    pub half_duplex_misses: u64,
    pub loss_drops: u64,
    pub acks: u64,
    pub nacks: u64,
    pub nacks_suppressed: u64,
    pub reassembly_full: u64,
    /// Datagram bindings put down: a give-up on a receiver silent through
    /// its absent rounds (spec/net.md, LinkHello, "Liveness").
    pub downs: u64,
    /// Down bindings brought up again by proof the neighbor hears us.
    pub revivals: u64,
    /// Bindings dropped as unheard for the silence horizon.
    pub unbinds: u64,
    /// Announces broadcast on datagram links: this node's own, and others'
    /// passed on (spec/net.md, Routing, Carriage).
    pub announce_own: u64,
    pub announce_relayed: u64,
    /// Announces sent to stream neighbors, as hop requests outside custody.
    pub announce_records: u64,
    /// Announces dropped unsent: expired before their turn on the medium,
    /// replaced by a newer one from the same origin, or a stream link gone.
    pub announce_dropped: u64,
    /// Seqno requests handed to a neighbor's queue (originated or passed
    /// on), per neighbor.
    pub seqno_requests: u64,
    /// Radio airtime of announce frames (µs, also in `radio_air_us`), and
    /// per node.
    pub radio_announce_us: u64,
    pub per_node_announce_us: Vec<u64>,
    /// Every radio frame has one outcome per listener: received, collided,
    /// half-duplex miss, lost, or listener down.
    pub listener_slots: u64,
    /// Listeners expected, counted at transmit time (independent of the
    /// per-outcome counters above).
    pub listener_expected: u64,
    pub rx_frames: u64,
    pub listener_down: u64,
    /// IP units: sent = arrived + lost (UDP) + stale (connection or node
    /// gone; TCP re-sends those).
    pub ip_arrived: u64,
    pub ip_lost: u64,
    pub ip_stale: u64,
    /// Reliable hop transfers, per receiver: started = completed + failed
    /// + aborted (link torn down) once the world is idle.
    pub hop_rx_started: u64,
    pub hop_rx_completed: u64,
    pub hop_rx_failed: u64,
    pub hop_rx_aborted: u64,
    /// Link-scheduler attempts (one per receiver of a transfer, or per
    /// message on a stream link) and how each ended, from the receiver's
    /// ingress decision: started = accepted + refused + deferred + lost +
    /// re-encoded once the world is idle.
    pub hop_attempts: u64,
    pub hop_accepted: u64,
    pub hop_refused: u64,
    pub hop_deferred: u64,
    /// No decision came back (receiver down, connection lost, or the
    /// transfer gave up on the receiver): retried.
    pub hop_lost: u64,
    /// Of `hop_lost`: the transfer gave up on the receiver (silent through
    /// the rounds).
    pub hop_gave_up: u64,
    /// Refused as naming an unknown capability reference: re-sent in full.
    pub hop_reencoded: u64,
    /// Transfer rounds settled as soon as every receiver had answered,
    /// before the feedback wait ran out.
    pub early_settled: u64,
    /// Feedback wait those rounds did not sit out (µs): how much sooner
    /// their senders knew the outcome.
    pub early_saved_us: u64,
    /// LinkHello broadcasts on datagram links.
    pub link_hellos: u64,
    /// Radio airtime of those broadcasts, and of hop reply frames (µs,
    /// also counted in `radio_air_us` under their classes).
    pub radio_hello_us: u64,
    pub radio_reply_us: u64,
    /// Hop reply frames sent on datagram links.
    pub replies: u64,
    /// Lightweight down-binding Probe and Pong frames sent on datagram links.
    pub probes: u64,
    pub pongs: u64,
    /// Hop replies dropped for a tag that doesn't verify under the expected reply key.
    pub reply_bad_tag: u64,
    /// Datagram frames (or messages) ignored as from an unbound address.
    pub rx_unbound: u64,
}

impl SimMetrics {
    pub fn radio_total_us(&self) -> u64 {
        self.radio_air_us.iter().sum()
    }
}

// ---- topology ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeKind {
    Udp,
    Tcp,
}

#[derive(Clone, Debug)]
pub struct PipeSpec {
    pub a: usize,
    pub b: usize,
    pub kind: PipeKind,
    pub bandwidth_bps: f64,
    pub latency_ms: f64,
    pub jitter_ms: f64,
    pub loss: f64,
}

#[derive(Clone, Debug)]
pub struct NodeSpec {
    pub name: String,
    pub radio: Option<lora::Profile>,
}

#[derive(Clone, Debug, Default)]
pub struct Topology {
    pub nodes: Vec<NodeSpec>,
    /// Radio hearing graph (symmetric) with per-direction frame loss.
    pub hears: Vec<(usize, usize, f64)>,
    pub pipes: Vec<PipeSpec>,
}

impl Topology {
    pub fn index(&self, name: &str) -> Result<usize> {
        self.nodes
            .iter()
            .position(|n| n.name == name)
            .ok_or_else(|| anyhow!("no node {name}"))
    }
}

// ---- results ----------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Delivery {
    pub node: usize,
    pub id: MsgId,
    pub src: NodeId,
    pub payload: Vec<u8>,
    pub at: Time,
}

// ---- internal state ---------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IfKind {
    Radio,
    Pipe { pipe: usize, end: usize },
}

/// A frame of an acknowledged transfer's round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RoundFrame {
    /// The boot epoch of the interface's link state the transfer belongs
    /// to: a frame of a transfer from before a restart settles nothing.
    boot: u16,
    seq: u16,
    round: u32,
    first: bool,
    /// The round is evaluated after this frame leaves.
    last: bool,
}

#[derive(Clone, Debug)]
struct Out {
    bytes: Vec<u8>,
    class: Class,
    round: Option<RoundFrame>,
    /// Stream links: the last record of the message an attempt carries.
    attempt: Option<AttemptId>,
    /// Our own ACK or NACK: never held back.
    feedback: bool,
    limited_feedback: bool,
    /// A frame of this node's LinkHello (accounting only).
    hello: bool,
    /// A Reply frame (accounting only).
    reply: bool,
    /// If a queued Pong, its destination address (for in-place coalescing).
    pong_to: Option<Addr>,
    /// An announce from this origin, unsent unless before this time: a
    /// newer one from the same origin replaces it while it waits
    /// (spec/net.md, Routing, Carriage).
    announce: Option<(NodeId, Time)>,
}

/// The round being sent or awaited on an interface (early settle).
#[derive(Clone, Copy, Debug)]
struct RoundState {
    seq: u16,
    round: u32,
    /// When the round's latest frame left.
    prev_end: Time,
    /// Every frame so far left within `burst_gap` of the one before.
    clean: bool,
    /// Its last frame has left, cleanly, before any answer: settle on any
    /// complete answer set (including NACKs).
    early: bool,
    /// No receiver had answered when the round's last frame left: an ACK
    /// or taken Reply from every pending receiver settles the round at once,
    /// whatever else was heard.
    fresh: bool,
    /// Its last frame has left: until the round settles, at `bound` at
    /// the latest, nothing but feedback is sent (on a radio).
    awaiting: bool,
    /// When the feedback wait runs out (the round is settled by then).
    bound: Time,
}

/// A transfer on one interface, by its name on the medium without the
/// sender's address: (boot epoch, sequence number).
type TransferKey = (u16, u16);

/// An attempt in an acknowledged transfer, waiting for its receiver's
/// hop reply (spec/link.md, Replies).
#[derive(Clone, Copy, Debug)]
struct Waiting {
    digest: MessageDigest,
    attempt: AttemptId,
    /// The node the transfer was sent to at that address: its pair key
    /// and the message digest determine the reply key.
    peer: NodeId,
}

/// A datagram interface's LinkHello timer (spec/net.md, LinkHello, "When
/// it is sent"), and when its next event is scheduled.
#[derive(Clone, Debug)]
struct Hellos {
    trickle: Trickle,
    wake: Option<Time>,
}

type Sched = Scheduler<Addr>;

/// One node's link scheduling: what goes next to which neighbor, over
/// whichever interface reaches it.
struct Queue {
    sched: Sched,
    /// Cost class of each scheduler entry.
    class_of: BTreeMap<EntryId, Class>,
    /// Groups whose join to a neighbor was refused over the control cap:
    /// rejoined when the scheduler reports room for it.
    refused_joins: BTreeMap<Addr, BTreeSet<GroupTag>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mac {
    Idle,
    Waiting,
    Busy,
}

struct Iface {
    node: usize,
    kind: IfKind,
    caps: LinkCaps,
    /// Frames waiting for the medium: transfer rounds, feedback,
    /// broadcasts, stream records.
    queue: VecDeque<Out>,
    /// Datagram links: the transfer in flight, its receivers' attempts
    /// still waiting for an ACK.
    transfers: BTreeMap<u16, BTreeMap<Addr, AttemptId>>,
    /// Stream links: attempts sent and not yet answered, by neighbor.
    stream_attempts: BTreeMap<AttemptId, Addr>,
    round: Option<RoundState>,
    /// The scheduler wake-up pending for this interface.
    wake_at: Option<Time>,
    /// Attempts started with the transfer in flight that didn't fit its
    /// frames: the next transfers, before the scheduler is asked again.
    carry: Vec<Transmit<usize, Addr>>,
    /// The round evaluated last, as (transfer, round).
    last_settled: Option<(u16, u16, u32)>,
    mac: Mac,
    /// Invalidates pending MAC events after an outage (one attempt chain).
    mac_epoch: u64,
    /// (start, duration) of every radio transmission (for test inspection).
    airlog: Vec<(Time, Time)>,
    /// Sliding-window transmit duty-cycle budget (shared with `radio-link`).
    duty: DutyBudget,
    retry_duty: DutyBudget,
    stream: StreamDecoder,
    /// Hop reliability on datagram links (shared with real link drivers),
    /// tagged with each transfer's cost class. Rebuilt, at the next boot
    /// epoch, when its node restarts.
    arq: Arq<Class>,
    /// Datagram links: each address a LinkHello bound, and whether its
    /// binding is up (the link layer's [`NeighborTable`], shared with the
    /// radio driver). Frames from other addresses are ignored but for a
    /// LinkHello (spec/link.md, Unbound addresses).
    neighbors: NeighborTable<Addr>,
    /// Datagram links: the LinkHello timer.
    hellos: Option<Hellos>,
    /// Scheduled wake for down-binding probes on a datagram link.
    probe_wake: Option<Time>,
    /// Attempts waiting for their hop reply, by (transfer, receiver).
    waiting: BTreeMap<(TransferKey, Addr), Waiting>,
    receive_window: ReceiveWindow,
    /// Completed transfers this receiver has answered or decided: `None`
    /// once its ACK went, or the sealed Reply sent in place of the ACK.
    /// Keyed with `total` to match `radio-link` (`I4`).
    answered: BTreeMap<(Addr, u16, u16, u8), Option<Vec<u8>>>,
}

struct Pipe {
    spec: PipeSpec,
    ends: [usize; 2],
    /// Effective state: administratively up and both end nodes up.
    up: bool,
    admin_up: bool,
    epoch: u64,
}

struct RadioTx {
    node: usize,
    start: Time,
    end: Time,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
enum Ev {
    Attempt {
        iface: usize,
        phase: u8,
        epoch: u64,
    },
    TxEnd {
        iface: usize,
        round: Option<RoundFrame>,
    },
    RxEval {
        tx: u64,
    },
    PipeTx {
        iface: usize,
        epoch: u64,
    },
    PipeArrive {
        iface: usize,
        epoch: u64,
        bytes: Vec<u8>,
        attempt: Option<AttemptId>,
        /// An announce from this origin (it completes no attempt).
        announce: Option<NodeId>,
    },
    /// A datagram interface's LinkHello timer has something to do.
    LinkHello {
        iface: usize,
        at: Time,
    },
    /// The sequence counter rolled over and peers need the new signed epoch.
    EpochHello {
        iface: usize,
        boot: u16,
    },
    /// A datagram interface's down-binding probe timer fired.
    Probe {
        iface: usize,
        at: Time,
    },
    /// The reply wait for (transfer, receiver) on `iface` runs out.
    ReplyWait {
        iface: usize,
        key: (TransferKey, Addr),
    },
    /// A stream link's hop reply reaches the sender's `iface`.
    HopReply {
        iface: usize,
        epoch: u64,
        attempt: AttemptId,
        outcome: Option<IngressOutcome>,
    },
    /// The node's scheduler has something due for `iface` at `at`.
    Wake {
        iface: usize,
        at: Time,
    },
    /// A frame held back by a radio's feedback window may go.
    Kick {
        iface: usize,
    },
    Feedback {
        iface: usize,
        from: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        epoch: u64,
        matched: bool,
        repeat: bool,
    },
    SenderEval {
        iface: usize,
        boot: u16,
        seq: u16,
        round: u32,
    },
    NodeUp {
        node: usize,
        up: bool,
    },
    PipeUp {
        pipe: usize,
        up: bool,
    },
    SubRefresh {
        node: usize,
    },
    /// Retry a join whose hop transfer failed.
    Rejoin {
        node: usize,
        tag: GroupTag,
    },
    /// The node's [`Timer::Announce`].
    Announce {
        node: usize,
    },
    /// The node's [`Timer::PassOn`]: a held pass-on is due.
    PassOn {
        node: usize,
        origin: NodeId,
        link: usize,
        seq: u64,
    },
    /// An announce sent on a stream link was answered (or its connection
    /// went): the sender's slot for (`peer`, `origin`) is free.
    AnnounceDone {
        iface: usize,
        epoch: u64,
        peer: NodeId,
        origin: NodeId,
    },
    Sweep,
}

/// A stream neighbor's announce slot for one origin (spec/net.md, Routing,
/// Carriage): one in flight, and at most one unsent behind it, which a
/// newer one replaces.
#[derive(Clone, Debug, Default)]
struct Slot {
    busy: bool,
    next: Option<(Vec<u8>, Time)>,
}

pub struct World {
    now: Time,
    events: BTreeMap<(Time, u64), Ev>,
    ctr: u64,
    rng: ChaCha8Rng,
    cfg: SimConfig,
    profile: Option<lora::Profile>,
    /// Network-layer state per node (the sans-IO core).
    nodes: Vec<NetNode>,
    /// Interfaces of each node.
    node_ifaces: Vec<Vec<usize>>,
    /// Each node's link scheduler.
    queues: Vec<Queue>,
    ifaces: Vec<Iface>,
    hears: Vec<BTreeMap<usize, f64>>,
    pipes: Vec<Pipe>,
    radio_txs: BTreeMap<u64, RadioTx>,
    next_tx: u64,
    /// Each node's radio peers ever bound: the daemon keeps a peer row for
    /// each, so they stay its neighbors across a restart.
    radio_peers: Vec<BTreeSet<NodeId>>,
    /// Announce slots, by (node, stream neighbor, origin).
    slots: BTreeMap<(usize, NodeId, NodeId), Slot>,
    next_msg: u64,
    metrics: SimMetrics,
    deliveries: Vec<Delivery>,
    /// (node, subject, version, time) each time a node first applies a
    /// revocation.
    revocation_log: Vec<(usize, NodeId, u32, Time)>,
    /// Nodes that admit and forward unauthorized traffic (test hook).
    malicious: BTreeSet<usize>,
    /// The simulated network's origination key, every node's credential
    /// chain leads to (spec/enroll.md).
    origination: [u8; PUB_LEN],
    /// Each node's credential chain: one credential, from the origination
    /// key.
    chains: Vec<Vec<Credential>>,
    /// LinkHellos the core took in the step running now
    /// ([`Env::bound`]), as (interface, binding): bound once it returns.
    bound: Vec<(usize, Bound)>,
    /// Interfaces whose node's scheduler has events to handle or may
    /// start something on them (handled at the end of each event).
    dirty: BTreeSet<usize>,
    /// Node index by node id.
    index: BTreeMap<NodeId, usize>,
}

/// A node's unfinished work ([`World::pending`]): its name, its link
/// scheduler's pending entries as (neighbor, kind), and its queued frames.
pub type Pending = (String, Vec<(usize, String)>, usize);

/// The key every simulated link authenticates its frames with.
const LINK_KEY: LinkKey = LinkKey([0x4d; 32]);

/// The simulated network's origination node: a key that is no simulated
/// node's, which issues every node's credential.
const ORIGINATION: NodeId = NodeId([0x0b; 16]);

/// The pair key of nodes `a` and `b` (spec/link.md, Pair key), modelled
/// as the simulator's signatures are ([`ModelledKey`]): the simulated
/// nodes' keys are no Ed25519 points, so there is no X25519 to take. It is
/// HMAC-SHA256 under the link key of `pair-key` || the lower id || the
/// higher id: 32 bytes, the same for both nodes and per medium, as the
/// real key is. Simulator only; real nodes use `mesh_link::pairkey`.
fn modelled_pair_key(a: NodeId, b: NodeId) -> LinkKey {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let info = [&b"pair-key"[..], &lo.0, &hi.0].concat();
    let full = TagLen::new(32).expect("32 is a tag length");
    let mac = link::auth::seal(&LINK_KEY, full, info.clone());
    LinkKey(mac[info.len()..].try_into().expect("32 bytes"))
}

/// Whether `msg` (or its first fragment) is a LinkHello: its first byte.
fn is_hello(msg: &[u8]) -> bool {
    msg.first() == Some(&(crate::msg::VERSION << 4 | Kind::LinkHello as u8))
}

/// Class charged for acknowledging a transfer of class `c`: steady-state
/// data is acknowledged as control; recovery and security traffic are
/// acknowledged in their own class.
fn ack_class_for(c: Class) -> Class {
    match c {
        Class::Data | Class::Repair | Class::Control => Class::Control,
        other => other,
    }
}

/// A stream link's hop reply as the scheduler takes it (`None`: none came,
/// the connection went first).
fn reply_of(outcome: Option<IngressOutcome>) -> Reply {
    match outcome {
        None => Reply::Lost {
            connection_replaced: false,
        },
        Some(IngressOutcome::Accepted | IngressOutcome::Duplicate) => Reply::Accepted,
        Some(IngressOutcome::Rejected(r)) => Reply::Rejected(r),
        Some(IngressOutcome::Deferred(d)) => Reply::Busy(d),
    }
}

pub fn addr_of(node: usize) -> Addr {
    node as Addr + 1
}

fn node_of(addr: Addr) -> usize {
    addr as usize - 1
}

impl World {
    pub fn new(topo: &Topology, cfg: SimConfig) -> Result<Self> {
        for n in cfg.link_mac {
            TagLen::new(n)?;
        }
        let profiles: BTreeSet<String> = topo
            .nodes
            .iter()
            .filter_map(|n| n.radio.map(|p| format!("{p:?}")))
            .collect();
        ensure!(profiles.len() <= 1, "one shared radio channel per world");
        let profile = topo.nodes.iter().find_map(|n| n.radio);
        let mut w = World {
            now: 0,
            events: BTreeMap::new(),
            ctr: 0,
            rng: ChaCha8Rng::seed_from_u64(cfg.seed),
            profile,
            nodes: Vec::new(),
            node_ifaces: Vec::new(),
            queues: Vec::new(),
            ifaces: Vec::new(),
            hears: vec![BTreeMap::new(); topo.nodes.len()],
            pipes: Vec::new(),
            radio_txs: BTreeMap::new(),
            next_tx: 0,
            slots: BTreeMap::new(),
            radio_peers: vec![BTreeSet::new(); topo.nodes.len()],
            next_msg: 0,
            metrics: SimMetrics {
                per_node_air_us: vec![[0; CLASSES]; topo.nodes.len()],
                per_node_announce_us: vec![0; topo.nodes.len()],
                ..SimMetrics::default()
            },
            deliveries: Vec::new(),
            revocation_log: Vec::new(),
            malicious: BTreeSet::new(),
            origination: ModelledKey(ORIGINATION).public(),
            chains: Vec::new(),
            bound: Vec::new(),
            dirty: BTreeSet::new(),
            index: BTreeMap::new(),
            cfg,
        };
        for spec in &topo.nodes {
            let n = w.nodes.len();
            let mut ifaces = Vec::new();
            if spec.radio.is_some() {
                ifaces.push(w.new_iface(n, IfKind::Radio, LORA_CAPS));
            }
            let id = NodeId::from_name(&spec.name);
            w.index.insert(id, n);
            w.chains.push(vec![Credential::issue(
                &ModelledKey(ORIGINATION),
                ModelledKey(id).public(),
                0,
                n as u32,
            )]);
            w.nodes.push(NetNode::new(spec.name.clone(), id));
            w.node_ifaces.push(ifaces);
            // The configuration every driver uses: one attempt per
            // neighbor (on a datagram link the transfer is shared, see
            // `pump`).
            w.queues.push(Queue {
                sched: Sched::new(link_sched::Config::for_node(
                    &w.cfg.core,
                    w.cfg.queue_quota as u64,
                    0,
                ))
                .expect("concurrency is 1"),
                class_of: BTreeMap::new(),
                refused_joins: BTreeMap::new(),
            });
        }
        for &(a, b, loss) in &topo.hears {
            ensure!(
                topo.nodes[a].radio.is_some() && topo.nodes[b].radio.is_some(),
                "hearing edge between nodes without radios"
            );
            w.hears[a].insert(b, loss);
            w.hears[b].insert(a, loss);
        }
        for spec in &topo.pipes {
            let p = w.pipes.len();
            let caps = match spec.kind {
                PipeKind::Udp => UDP_CAPS,
                PipeKind::Tcp => TCP_CAPS,
            };
            let ia = w.new_iface(spec.a, IfKind::Pipe { pipe: p, end: 0 }, caps);
            let ib = w.new_iface(spec.b, IfKind::Pipe { pipe: p, end: 1 }, caps);
            w.node_ifaces[spec.a].push(ia);
            w.node_ifaces[spec.b].push(ib);
            w.pipes.push(Pipe {
                spec: spec.clone(),
                ends: [ia, ib],
                up: true,
                admin_up: true,
                epoch: 0,
            });
        }
        // Each node announces at start (spec/net.md, Routing, Timing):
        // stored, its announce goes to each link as it comes up.
        for n in 0..w.nodes.len() {
            w.with_node(n, |node, env| node.announce(env))?;
        }
        // Every stream link to a neighbor is a path to it, at its cost, and
        // comes up; a datagram link is one once the neighbor's LinkHello
        // binds its address (`bind`).
        for n in 0..w.nodes.len() {
            w.stream_paths_known(n)?;
        }
        for p in 0..w.pipes.len() {
            w.pipe_links(p, true)?;
        }
        w.schedule(60 * SEC, Ev::Sweep);
        // Every datagram interface starts its LinkHello timer.
        for iface in 0..w.ifaces.len() {
            if w.is_datagram(iface) {
                w.start_hellos(iface);
            }
        }
        Ok(w)
    }

    fn new_iface(&mut self, node: usize, kind: IfKind, caps: LinkCaps) -> usize {
        let duty = match (kind, self.cfg.duty) {
            (IfKind::Radio, Some((frac, window_s))) => {
                DutyBudget::new(frac, (window_s * SEC as f64) as Time)
            }
            _ => DutyBudget::unlimited(),
        };
        self.ifaces.push(Iface {
            node,
            kind,
            caps,
            queue: VecDeque::new(),
            transfers: BTreeMap::new(),
            stream_attempts: BTreeMap::new(),
            round: None,
            wake_at: None,
            carry: Vec::new(),
            last_settled: None,
            mac: Mac::Idle,
            mac_epoch: 0,
            airlog: Vec::new(),
            retry_duty: duty.retry_allowance(),
            duty,
            stream: StreamDecoder::default(),
            arq: Arq::new(addr_of(node), 0, self.cfg.reassembly_cap)
                .with_feedback_round_limit(self.cfg.round_cap),
            neighbors: NeighborTable::new(
                InterfaceId::new(if kind == IfKind::Radio {
                    "radio"
                } else {
                    "pipe"
                })
                .expect("a valid interface name"),
            ),
            hellos: None,
            probe_wake: None,
            waiting: BTreeMap::new(),
            receive_window: ReceiveWindow::default(),
            answered: BTreeMap::new(),
        });
        self.ifaces.len() - 1
    }

    fn is_datagram(&self, iface: usize) -> bool {
        self.ifaces[iface].caps.kind == link::LinkKind::Datagram
    }

    fn radio_iface(&self, node: usize) -> Option<usize> {
        self.node_ifaces[node]
            .iter()
            .copied()
            .find(|i| self.ifaces[*i].kind == IfKind::Radio)
    }

    /// Cost of `iface` as a path (ms to carry one full 255 B frame), as
    /// route computation weighs it.
    fn link_cost_ms(&self, iface: usize) -> f64 {
        match self.ifaces[iface].kind {
            IfKind::Radio => {
                let p = self.profile.expect("a radio has a profile");
                p.airtime_ms(255) + self.difs_ms()
            }
            IfKind::Pipe { pipe, .. } => {
                let s = &self.pipes[pipe].spec;
                s.latency_ms + 255.0 * 8.0 / s.bandwidth_bps * 1000.0
            }
        }
    }

    /// The neighbor addresses `iface` reaches.
    fn neighbors_on(&self, iface: usize) -> Vec<Addr> {
        match self.ifaces[iface].kind {
            IfKind::Radio => self.hears[self.ifaces[iface].node]
                .keys()
                .map(|b| addr_of(*b))
                .collect(),
            IfKind::Pipe { pipe, end } => {
                vec![addr_of(self.ifaces[self.pipes[pipe].ends[1 - end]].node)]
            }
        }
    }

    /// `node`'s links to node `peer`.
    fn ifaces_to(&self, node: usize, peer: usize) -> Vec<usize> {
        self.node_ifaces[node]
            .iter()
            .copied()
            .filter(|i| match self.ifaces[*i].kind {
                IfKind::Radio => self.hears[node].contains_key(&peer),
                IfKind::Pipe { pipe, end } => {
                    self.ifaces[self.pipes[pipe].ends[1 - end]].node == peer
                }
            })
            .collect()
    }

    /// The node with id `id`.
    fn node_by_id(&self, id: NodeId) -> usize {
        self.index[&id]
    }

    /// The node a datagram interface has bound at `addr`.
    fn bound_at(&self, iface: usize, addr: Addr) -> Option<NodeId> {
        self.ifaces[iface]
            .neighbors
            .get(addr)
            .map(|n| NodeId(n.peer.0))
    }

    /// `node`'s stream links are paths to their neighbors, known before
    /// any is up (as the daemon registers its configured links), so that
    /// what is owed to a neighbor queues while it is away.
    fn stream_paths_known(&mut self, node: usize) -> Result<()> {
        for iface in self.node_ifaces[node].clone() {
            if self.is_datagram(iface) {
                continue;
            }
            for a in self.neighbors_on(iface) {
                let peer = self.nodes[node_of(a)].id;
                let cost = self.link_cost_ms(iface).round() as u32;
                self.with_node(node, |n, env| n.path_known(env, peer, (iface, a), cost))?;
            }
        }
        Ok(())
    }

    /// Pipe `pipe`'s two ends see it come up or go down: on a stream pipe
    /// the link itself; on a datagram pipe the path of a neighbor bound at
    /// the other end, which comes up only if its binding is up (one that
    /// is down comes up on proof, as anywhere: [`World::link_now`]).
    fn pipe_links(&mut self, pipe: usize, up: bool) -> Result<()> {
        for end in 0..2 {
            let iface = self.pipes[pipe].ends[end];
            let other = self.ifaces[self.pipes[pipe].ends[1 - end]].node;
            let addr = addr_of(other);
            let peer = if self.is_datagram(iface) {
                match self.bound_at(iface, addr) {
                    Some(_) if up && !self.ifaces[iface].neighbors.is_up(addr) => continue,
                    Some(p) => p,
                    None => continue,
                }
            } else {
                self.nodes[other].id
            };
            if !self.nodes[self.ifaces[iface].node].up {
                continue;
            }
            if up {
                self.link_up(iface, addr, peer)?;
            } else {
                self.link_down(iface, addr, peer, false)?;
            }
        }
        Ok(())
    }

    /// The link `iface` to `peer` at `addr` came up, as the daemon handles
    /// it: what is queued for the neighbor is due now; the path comes up,
    /// and the routes it gives (a stream link gets this node's table, at
    /// every connection: spec/net.md, Routing, Link-up); then a neighbor
    /// that was unreachable is rejoined, caught up and sent what is stored
    /// for it.
    fn link_up(&mut self, iface: usize, addr: Addr, peer: NodeId) -> Result<()> {
        let node = self.ifaces[iface].node;
        let p = self.node_by_id(peer);
        self.queues[node]
            .sched
            .retry_peer_now(&addr_of(p), self.now);
        let cost = self.link_cost_ms(iface).round() as u32;
        let stream = !self.is_datagram(iface);
        let was = self.nodes[node].reachable(peer);
        self.with_node(node, |n, env| {
            n.path_up(env, peer, (iface, addr), cost)?;
            n.neighbor_changed(env, peer)?;
            if stream {
                n.stream_link_up(env, peer)?;
            }
            anyhow::Ok(())
        })?;
        self.with_node(node, |n, env| {
            if !was {
                n.rejoin_over(env, peer)?;
            }
            n.neighbor_heard(env, peer)?;
            anyhow::Ok(())
        })?;
        self.dirty.extend(self.ifaces_to(node, p));
        Ok(())
    }

    /// The link `iface` to `peer` at `addr` went down, as the daemon
    /// handles it. `unbound`: a datagram neighbor lost its binding there,
    /// and its path goes with it. Otherwise its path stays, down: a
    /// stream link, or a datagram binding put down, which only stops
    /// sending (its branches stay: spec/net.md, Neighbors and links). No
    /// route goes through the neighbor while no link to it is up; a stream
    /// link that closes with none up may mean it restarted, and its offers
    /// go (spec/net.md, Routing). What is queued for it goes over another
    /// path up at once; with none left, its branches go.
    fn link_down(&mut self, iface: usize, addr: Addr, peer: NodeId, unbound: bool) -> Result<()> {
        let node = self.ifaces[iface].node;
        let p = self.node_by_id(peer);
        let stream = !self.is_datagram(iface);
        let path = (iface, addr);
        self.with_node(node, |n, env| {
            if unbound {
                n.path_forget(env, peer, path)?;
            } else {
                n.path_down(env, peer, path)?;
            }
            n.neighbor_changed(env, peer)?;
            if stream && !n.reachable(peer) {
                n.neighbor_restarted(env, peer)?;
            }
            anyhow::Ok(())
        })?;
        if stream
            && !self
                .ifaces_to(node, p)
                .iter()
                .any(|i| !self.is_datagram(*i) && Self::can_send(&self.ifaces, &self.pipes, *i))
        {
            // Unsent announces to it go with its last stream link.
            let before = self.slots.len();
            self.slots
                .retain(|(n, q, _), _| !(*n == node && *q == peer));
            self.metrics.announce_dropped += (before - self.slots.len()) as u64;
        }
        if self.nodes[node].reachable(peer) {
            self.queues[node]
                .sched
                .retry_peer_now(&addr_of(p), self.now);
        } else if (stream || unbound) && !self.reaches(node, peer) {
            self.with_node(node, |n, env| n.drop_branches(env, peer))?;
        }
        self.dirty.extend(self.ifaces_to(node, p));
        Ok(())
    }

    /// Whether any link of `node` still reaches `peer` (a stream link that
    /// is up, or a datagram interface holding a binding for `peer`, up or
    /// down; matches `Daemon::reaches`).
    fn reaches(&self, node: usize, peer: NodeId) -> bool {
        let p = self.node_by_id(peer);
        let peer_id = PeerId(peer.0);
        self.ifaces_to(node, p).into_iter().any(|i| {
            if self.is_datagram(i) {
                self.ifaces[i].neighbors.addr_of(peer_id).is_some()
            } else {
                Self::can_send(&self.ifaces, &self.pipes, i)
            }
        })
    }

    /// Least-cost routes over the links usable now, for checking what the
    /// route tables converge to: per node, each node it reaches with the
    /// cost of the cheapest path there (the sum of path costs, as the
    /// route table's metric adds them). A radio pair counts if both nodes
    /// are up and hear each other; a pipe if it is up. Test support: the
    /// nodes route by their tables.
    pub fn least_cost(&self) -> Vec<BTreeMap<NodeId, u32>> {
        let n = self.nodes.len();
        let mut edges: Vec<Vec<(usize, u32)>> = vec![Vec::new(); n];
        for (a, out) in edges.iter_mut().enumerate() {
            if !self.nodes[a].up {
                continue;
            }
            if let Some(ia) = self.radio_iface(a) {
                let c = self.link_cost_ms(ia).round() as u32;
                out.extend(
                    self.hears[a]
                        .keys()
                        .filter(|b| self.nodes[**b].up)
                        .map(|&b| (b, c)),
                );
            }
        }
        for p in &self.pipes {
            if !p.up {
                continue;
            }
            let c = self.link_cost_ms(p.ends[0]).round() as u32;
            edges[p.spec.a].push((p.spec.b, c));
            edges[p.spec.b].push((p.spec.a, c));
        }
        (0..n)
            .map(|src| {
                let mut dist: Vec<Option<u32>> = vec![None; n];
                let mut done = vec![false; n];
                dist[src] = Some(0);
                while let Some(u) = (0..n)
                    .filter(|i| !done[*i] && dist[*i].is_some())
                    .min_by_key(|i| dist[*i])
                {
                    done[u] = true;
                    let du = dist[u].expect("set");
                    for &(v, c) in &edges[u] {
                        if dist[v].is_none_or(|dv| du + c < dv) {
                            dist[v] = Some(du + c);
                        }
                    }
                }
                (0..n)
                    .filter(|d| *d != src && self.nodes[src].up)
                    .filter_map(|d| Some((self.nodes[d].id, dist[d]?)))
                    .collect()
            })
            .collect()
    }

    /// Whether every node up that reaches node `dest` (over the links
    /// usable now) has a route to it.
    pub fn routed_to(&self, dest: usize) -> bool {
        let id = self.nodes[dest].id;
        self.least_cost()
            .iter()
            .enumerate()
            .filter(|(_, want)| want.contains_key(&id))
            .all(|(n, _)| self.nodes[n].routes.contains_key(&id))
    }

    /// Run until every node up has a route to each of `dests` that it
    /// reaches ([`World::routed_to`]), checked once a minute, or until
    /// `cap`. Whether they all had one.
    pub fn run_until_routed(&mut self, dests: &[usize], cap: Time) -> Result<bool> {
        loop {
            if dests.iter().all(|d| self.routed_to(*d)) {
                return Ok(true);
            }
            if self.now >= cap {
                return Ok(false);
            }
            let t = (self.now + 60 * SEC).min(cap);
            self.run_until(t)?;
        }
    }

    /// Whether every node's route table has converged to [`World::least_cost`]:
    /// every node up has a route to each node it reaches, at the least
    /// cost.
    pub fn converged(&self) -> bool {
        self.least_cost().iter().enumerate().all(|(n, want)| {
            want.iter().all(|(d, cost)| {
                self.nodes[n]
                    .route_table()
                    .and_then(|t| t.route(*d))
                    .is_some_and(|r| r.metric == *cost)
            })
        })
    }

    // ---- event plumbing ---------------------------------------------------

    fn schedule(&mut self, at: Time, ev: Ev) {
        self.ctr += 1;
        self.events.insert((at.max(self.now), self.ctr), ev);
    }

    pub fn now(&self) -> Time {
        self.now
    }

    pub fn config(&self) -> &SimConfig {
        &self.cfg
    }

    pub fn metrics(&self) -> &SimMetrics {
        &self.metrics
    }

    pub fn node_id(&self, node: usize) -> NodeId {
        self.nodes[node].id
    }

    pub fn node_name(&self, node: usize) -> &str {
        &self.nodes[node].name
    }

    /// Branches waiting to be heard again for a replay or revocation resend.
    pub fn pending_resends(&self) -> usize {
        self.nodes.iter().map(|n| n.retention.catch_ups()).sum()
    }

    /// What keeps the world from being idle, for test diagnostics: per
    /// node, its link scheduler's pending entries as (neighbor, kind), and
    /// its queued frames.
    pub fn pending(&self) -> Vec<Pending> {
        (0..self.nodes.len())
            .map(|n| {
                let entries: Vec<(usize, String)> = self.queues[n]
                    .sched
                    .entries()
                    .filter(|e| e.state == link_sched::State::Pending)
                    .map(|e| (node_of(e.peer), format!("{:?}", e.kind)))
                    .collect();
                let frames = self.node_ifaces[n]
                    .iter()
                    .map(|i| self.ifaces[*i].queue.len())
                    .sum();
                (self.nodes[n].name.clone(), entries, frames)
            })
            .filter(|(_, e, f)| !e.is_empty() || *f > 0)
            .collect()
    }

    /// A node's protocol state (read-only, for tests).
    pub fn node_state(&self, node: usize) -> &NetNode {
        &self.nodes[node]
    }

    pub fn take_deliveries(&mut self) -> Vec<Delivery> {
        std::mem::take(&mut self.deliveries)
    }

    /// Time of the next pending event, if any.
    pub fn next_time(&self) -> Option<Time> {
        self.events.keys().next().map(|k| k.0)
    }

    /// Process one event. Returns false when the queue is empty.
    pub fn step(&mut self) -> Result<bool> {
        let Some(((t, _), ev)) = self.events.pop_first() else {
            return Ok(false);
        };
        self.now = t;
        self.handle(ev)?;
        Ok(true)
    }

    pub fn run_until(&mut self, t: Time) -> Result<()> {
        while self.next_time().is_some_and(|n| n <= t) {
            self.step()?;
        }
        self.now = self.now.max(t);
        Ok(())
    }

    /// Run until no transmissions, transfers or queued frames remain
    /// (periodic timers keep firing, so this stops at `limit`).
    pub fn run_until_quiet(&mut self, limit: Time) -> Result<()> {
        while self.now < limit {
            if !self.step()? {
                break;
            }
            if self.idle() {
                break;
            }
        }
        Ok(())
    }

    /// No frame queued, on air or in flight, no message waiting in a link
    /// scheduler, and no hop transfer or hop outcome pending.
    pub fn idle(&self) -> bool {
        self.ifaces.iter().all(|i| {
            i.queue.is_empty()
                && i.arq.idle()
                && i.mac != Mac::Busy
                && i.stream_attempts.is_empty()
                && i.waiting.is_empty()
        }) && self.queues.iter().all(|q| {
            q.sched
                .entries()
                .all(|e| e.state != link_sched::State::Pending)
        }) && !self.events.values().any(|e| {
            matches!(
                e,
                Ev::RxEval { .. }
                    | Ev::PipeArrive { .. }
                    | Ev::HopReply { .. }
                    | Ev::Feedback { .. }
                    | Ev::SenderEval { .. }
                    | Ev::AnnounceDone { .. }
                    | Ev::Rejoin { .. }
                    | Ev::PassOn { .. }
                    | Ev::TxEnd { .. }
                    | Ev::Attempt { .. }
                    | Ev::PipeTx { .. }
            )
        })
    }

    fn handle(&mut self, ev: Ev) -> Result<()> {
        self.handle_event(ev)?;
        self.settle()
    }

    fn handle_event(&mut self, ev: Ev) -> Result<()> {
        match ev {
            Ev::Attempt {
                iface,
                phase,
                epoch,
            } => {
                if epoch == self.ifaces[iface].mac_epoch {
                    self.attempt(iface, phase)?;
                }
                Ok(())
            }
            Ev::TxEnd { iface, round } => {
                self.ifaces[iface].mac = Mac::Idle;
                if let Some(rf) = round
                    && self.ifaces[iface].arq.transfer_boot(rf.seq) == Some(rf.boot)
                {
                    self.frame_left(iface, rf, self.now);
                }
                self.kick(iface);
                Ok(())
            }
            Ev::RxEval { tx } => self.rx_eval(tx),
            Ev::PipeTx { iface, epoch } => {
                let IfKind::Pipe { pipe, .. } = self.ifaces[iface].kind else {
                    unreachable!()
                };
                if epoch == self.pipes[pipe].epoch {
                    self.pipe_tx(iface)?;
                }
                Ok(())
            }
            Ev::PipeArrive {
                iface,
                epoch,
                bytes,
                attempt,
                announce,
            } => self.pipe_arrive(iface, epoch, bytes, attempt, announce),
            Ev::HopReply {
                iface,
                epoch,
                attempt,
                outcome,
            } => {
                let IfKind::Pipe { pipe, .. } = self.ifaces[iface].kind else {
                    unreachable!("hop replies travel on stream links")
                };
                // A reply on a connection since replaced is lost with it
                // (its attempt already ended as lost).
                if self.pipes[pipe].epoch == epoch
                    && let Some(peer) = self.ifaces[iface].stream_attempts.remove(&attempt)
                {
                    self.resolve(iface, attempt, peer, reply_of(outcome))?;
                }
                Ok(())
            }
            Ev::LinkHello { iface, at } => self.hello_timer(iface, at),
            Ev::EpochHello { iface, boot } => {
                if self.ifaces[iface].arq.boot() == boot {
                    self.broadcast_hello(iface)?;
                }
                Ok(())
            }
            Ev::Probe { iface, at } => self.probe_timer(iface, at),
            Ev::ReplyWait { iface, key } => {
                if let Some(w) = self.ifaces[iface].waiting.remove(&key) {
                    let lost = Reply::Lost {
                        connection_replaced: false,
                    };
                    self.complete(iface, w.attempt, key.1, lost)?;
                }
                Ok(())
            }
            Ev::Wake { iface, at } => {
                if self.ifaces[iface].wake_at == Some(at) {
                    self.ifaces[iface].wake_at = None;
                    self.dirty.insert(iface);
                }
                Ok(())
            }
            Ev::Kick { iface } => {
                self.kick(iface);
                Ok(())
            }
            Ev::Feedback {
                iface,
                from,
                boot,
                seq,
                total,
                epoch,
                matched,
                repeat,
            } => self.feedback(iface, from, boot, seq, total, epoch, matched, repeat),
            Ev::SenderEval {
                iface,
                boot,
                seq,
                round,
            } => {
                if self.ifaces[iface].arq.transfer_boot(seq) == Some(boot) {
                    self.sender_eval(iface, seq, round)?;
                }
                Ok(())
            }
            Ev::NodeUp { node, up } => self.node_up(node, up),
            Ev::PipeUp { pipe, up } => {
                self.pipes[pipe].admin_up = up;
                self.refresh_pipe(pipe)
            }
            Ev::SubRefresh { node } => self.with_node(node, |n, env| n.sub_refresh(env)),
            Ev::Rejoin { node, tag } => self.with_node(node, |n, env| n.rejoin(env, tag)),
            Ev::Announce { node } => {
                if self.nodes[node].up {
                    self.with_node(node, |n, env| n.announce_due(env))?;
                }
                Ok(())
            }
            Ev::PassOn {
                node,
                origin,
                link,
                seq,
            } => {
                if self.nodes[node].up {
                    self.with_node(node, |n, env| n.pass_on_due(env, origin, link, seq))?;
                }
                Ok(())
            }
            Ev::AnnounceDone {
                iface,
                epoch,
                peer,
                origin,
            } => {
                let IfKind::Pipe { pipe, .. } = self.ifaces[iface].kind else {
                    unreachable!("announces go as hop requests on stream links only")
                };
                if self.pipes[pipe].epoch == epoch {
                    self.announce_done(self.ifaces[iface].node, peer, origin);
                }
                Ok(())
            }
            Ev::Sweep => {
                self.sweep()?;
                self.schedule(self.now + 60 * SEC, Ev::Sweep);
                Ok(())
            }
        }
    }

    // ---- radio MAC ----------------------------------------------------------

    fn slot_ms(&self) -> f64 {
        self.profile
            .map_or(24.0, |p| (p.symbol_ms() * 12.0).clamp(24.0, 100.0))
    }

    fn difs_ms(&self) -> f64 {
        2.0 * self.slot_ms()
    }

    fn airtime(&self, len: usize) -> Time {
        us(self.profile.map_or(0.0, |p| p.airtime_ms(len)))
    }

    // ---- link scheduling and hop outcomes -----------------------------------

    /// Handle every interface whose node's scheduler has events or may
    /// start something on it, until none has.
    fn settle(&mut self) -> Result<()> {
        while let Some(iface) = self.dirty.pop_first() {
            self.drain(self.ifaces[iface].node)?;
            self.pump(iface)?;
        }
        Ok(())
    }

    /// Whether `iface` can carry a transmission now: a pipe that is up;
    /// the radio always. Whether a neighbor on it is sent to is its
    /// binding's state ([`World::link_now`]).
    fn can_send(ifaces: &[Iface], pipes: &[Pipe], iface: usize) -> bool {
        match ifaces[iface].kind {
            IfKind::Radio => true,
            IfKind::Pipe { pipe, .. } => pipes[pipe].up,
        }
    }

    /// The interface `node`'s transmissions to the neighbor at `addr` go
    /// out on now: the first of the core's paths to it (live ones first,
    /// cheapest first) that can carry one, and on a datagram interface
    /// whose binding for the neighbor is up. Nothing is sent to a binding
    /// that is down, as in the radio driver (`radio_link::Link::link_for`)
    /// and the daemon (`link_now`; spec/net.md, LinkHello, "Liveness").
    /// `None`: no path can, and what is queued for the neighbor waits for
    /// a link to come up ([`World::link_up`]). Chosen when a transmission
    /// starts, so what was queued while another path was best follows the
    /// neighbor to this one. (A message no frame format of that interface
    /// carries is refused when its transfer starts, as before.)
    fn link_now(
        nodes: &[NetNode],
        ifaces: &[Iface],
        pipes: &[Pipe],
        link_mac: [usize; 2],
        node: usize,
        addr: Addr,
        len: usize,
    ) -> Option<usize> {
        nodes[node]
            .paths_in_order(nodes[node_of(addr)].id)
            .into_iter()
            .find(|(iface, at)| {
                if !Self::can_send(ifaces, pipes, *iface) {
                    return false;
                }
                let i = &ifaces[*iface];
                if i.caps.kind != link::LinkKind::Datagram {
                    return len <= i.caps.mtu;
                }
                let mac = match i.kind {
                    IfKind::Radio => link_mac[0],
                    IfKind::Pipe { .. } => link_mac[1],
                };
                let room = LinkCaps {
                    mtu: i.caps.mtu - mac,
                    ..i.caps
                };
                i.neighbors.is_up(*at) && DatagramCodec(room).fits(1, len)
            })
            .map(|(iface, _)| iface)
    }

    /// Hand `node`'s scheduler events on: entry removals to the class
    /// table, outcomes to the node's core.
    fn drain(&mut self, node: usize) -> Result<()> {
        let events = self.queues[node].sched.take_events();
        if events.is_empty() {
            return Ok(());
        }
        for ev in events {
            match ev {
                SchedEvent::Change(SchedChange::Removed { id, .. }) => {
                    self.queues[node].class_of.remove(&id);
                }
                SchedEvent::Change(_) => {}
                // Room again for a neighbor whose queue refused something:
                // the core reconsiders it, as the daemon does.
                SchedEvent::Room {
                    peer,
                    quota: Quota::DataBytes,
                } => {
                    let peer = self.nodes[node_of(peer)].id;
                    if self.nodes[node].up {
                        self.with_node(node, |n, env| n.room(env, peer))?;
                    }
                }
                SchedEvent::Room {
                    peer,
                    quota: Quota::ControlGroups,
                } => {
                    let tags = self.queues[node]
                        .refused_joins
                        .remove(&peer)
                        .unwrap_or_default();
                    if self.nodes[node].up {
                        for tag in tags {
                            self.with_node(node, |n, env| n.rejoin(env, tag))?;
                        }
                    }
                }
                SchedEvent::Outcome(o) => {
                    // The core gets the bytes with their age as it is now.
                    let now = self.now;
                    let aged = |b: &[u8]| driver::aged(b, o.expires, now);
                    let peer = self.nodes[node_of(o.peer)].id;
                    match o.verdict {
                        Verdict::Accepted { bytes } => {
                            self.nodes[node].hop_accepted(&Modelled, peer, &bytes);
                        }
                        Verdict::Rejected { .. } => {
                            self.with_node(node, |n, env| n.hop_rejected(env));
                        }
                        Verdict::Busy { .. } => {}
                        Verdict::Failed { bytes } => {
                            let b = aged(&bytes)?;
                            self.with_node(node, |n, env| n.hop_failed(env, peer, &b));
                        }
                    }
                }
            }
        }
        // Whatever ended may have freed a neighbor for its next entry, on
        // whichever interface reaches it.
        self.dirty.extend(self.node_ifaces[node].iter().copied());
        Ok(())
    }

    /// Start what the node's scheduler has due for the neighbors `iface`
    /// is the path to, and arrange to come back when the next thing is.
    fn pump(&mut self, iface: usize) -> Result<()> {
        let now = self.now;
        let node = self.ifaces[iface].node;
        self.queues[node].sched.expire(now);
        if self.nodes[node].up && Self::can_send(&self.ifaces, &self.pipes, iface) {
            match self.ifaces[iface].caps.kind {
                link::LinkKind::Datagram => {
                    if self.ifaces[iface].arq.idle() {
                        self.start_transfer(iface)?;
                    }
                }
                link::LinkKind::Stream => {
                    let World {
                        queues,
                        nodes,
                        ifaces,
                        pipes,
                        cfg,
                        ..
                    } = self;
                    let link_mac = cfg.link_mac;
                    let started = queues[node].sched.poll_transmit(now, |a, len| {
                        Self::link_now(nodes, ifaces, pipes, link_mac, node, *a, len)
                            .filter(|i| *i == iface)
                    });
                    for t in started {
                        self.metrics.hop_attempts += 1;
                        let class = self.class_of(node, t.entry)?;
                        let bytes = driver::aged(&t.bytes, t.expires, now)?;
                        let sealed = self.seal(iface, bytes);
                        let recs = StreamCodec
                            .encode(0, 0, 0, &[], &sealed)
                            .expect("record within mtu");
                        let n = recs.len();
                        for (k, r) in recs.into_iter().enumerate() {
                            let attempt = (k + 1 == n).then_some(t.attempt);
                            self.enqueue_frame(
                                iface,
                                Out {
                                    bytes: r,
                                    class,
                                    round: None,
                                    attempt,
                                    feedback: false,
                                    limited_feedback: false,
                                    hello: false,
                                    reply: false,
                                    pong_to: None,
                                    announce: None,
                                },
                                false,
                            );
                        }
                        self.ifaces[iface].stream_attempts.insert(t.attempt, t.peer);
                    }
                }
            }
        }
        // Expiries and refusals above: hand them on (and come back).
        self.drain(node)?;
        // Only a time to come back: anything due now was started, or waits
        // for the transfer in flight (whose end makes this dirty again), the
        // node or the link.
        let World {
            queues,
            nodes,
            ifaces,
            pipes,
            cfg,
            ..
        } = self;
        let link_mac = cfg.link_mac;
        if let Some(t) = queues[node].sched.next_wakeup(|a, len| {
            Self::link_now(nodes, ifaces, pipes, link_mac, node, *a, len).filter(|i| *i == iface)
        }) && t > now
        {
            self.wake(iface, t);
        }
        if self.is_datagram(iface) {
            self.sync_probes(iface);
        }
        Ok(())
    }

    /// Come back to the scheduler for `iface` at `t` (keeping an earlier
    /// wake).
    fn wake(&mut self, iface: usize, t: Time) {
        if self.ifaces[iface].wake_at.is_none_or(|w| t < w) {
            self.ifaces[iface].wake_at = Some(t);
            self.schedule(t, Ev::Wake { iface, at: t });
        }
    }

    fn class_of(&self, node: usize, entry: EntryId) -> Result<Class> {
        self.queues[node]
            .class_of
            .get(&entry)
            .copied()
            .ok_or_else(|| anyhow!("entry {entry:?} has no class"))
    }

    /// Datagram link, transfer idle: start the next transfer. That is the
    /// receivers carried over from a multicast too large for all of them
    /// at once, or else the scheduler's first due entry among the neighbors
    /// this interface is the path to, to its neighbor and to every other
    /// such neighbor the same message is due for. As many
    /// receivers as the frame format allows go in this transfer (in link
    /// order, as the radio driver does); the rest are carried.
    fn start_transfer(&mut self, iface: usize) -> Result<()> {
        let now = self.now;
        let node = self.ifaces[iface].node;
        let mut group = if self.ifaces[iface].carry.is_empty() {
            let World {
                queues,
                nodes,
                ifaces,
                pipes,
                cfg,
                ..
            } = self;
            let link_mac = cfg.link_mac;
            let Some((first, others)) = queues[node].sched.poll_one_with_peers(now, |a, len| {
                Self::link_now(nodes, ifaces, pipes, link_mac, node, *a, len)
                    .filter(|i| *i == iface)
            }) else {
                return Ok(());
            };
            self.metrics.hop_attempts += 1 + others.len() as u64;
            let mut g = vec![first];
            g.extend(others);
            g
        } else {
            std::mem::take(&mut self.ifaces[iface].carry)
        };
        let class = self.class_of(node, group[0].entry)?;
        let room = self.room(iface);
        // Copies queued at different times share a transfer: it carries the
        // oldest one's age (the soonest local expiry), never under-counting.
        let oldest = group
            .iter()
            .min_by_key(|t| t.expires)
            .expect("a transfer has a receiver");
        let expires = oldest.expires;
        let queued = oldest.bytes.clone();
        let len = queued.len();
        let Some(fit) = (1..=group.len())
            .rev()
            .find(|k| DatagramCodec(room).fits(*k, len))
        else {
            // Permanent: no frame format carries it on this link.
            for t in group {
                self.complete(iface, t.attempt, t.peer, Reply::Rejected(Refusal::TooLarge))?;
            }
            return Ok(());
        };
        self.ifaces[iface].carry = group.split_off(fit);
        let mut attempts: BTreeMap<Addr, AttemptId> = BTreeMap::new();
        for t in &group {
            ensure!(
                attempts.insert(t.peer, t.attempt).is_none(),
                "two attempts for one neighbor in one transfer"
            );
        }
        let rx: Vec<Addr> = group.iter().map(|t| t.peer).collect();
        let n_rx = rx.len() as u64;
        let bytes = driver::aged(&queued, expires, now)?;
        let digest = MessageDigest::of(&bytes);
        // Each receiver is the node bound at its address: it is a path
        // only while bound (`bind`).
        let mut waiting = Vec::new();
        for t in &group {
            let peer = self
                .bound_at(iface, t.peer)
                .ok_or_else(|| anyhow!("attempt to unbound address {}", t.peer))?;
            waiting.push((
                t.peer,
                Waiting {
                    digest,
                    attempt: t.attempt,
                    peer,
                },
            ));
        }
        let old_boot = self.ifaces[iface].arq.boot();
        match self.ifaces[iface].arq.start(room, rx, bytes, class) {
            Started::Backlogged => bail!("transfer started while another is in flight"),
            Started::TooLarge => bail!("a transfer that fits its frames was refused as too large"),
            Started::Sent {
                seq,
                frames,
                reliable,
            } => {
                ensure!(reliable, "a transfer to neighbors is acknowledged");
                self.metrics.hop_rx_started += n_rx;
                let boot = self.ifaces[iface].arq.boot();
                for (a, w) in waiting {
                    self.ifaces[iface].waiting.insert(((boot, seq), a), w);
                }
                self.ifaces[iface].transfers.insert(seq, attempts);
                self.enqueue_round(iface, seq, 0, frames, class);
                if boot != old_boot {
                    self.schedule(now, Ev::EpochHello { iface, boot });
                }
            }
        }
        Ok(())
    }

    fn enqueue_round(
        &mut self,
        iface: usize,
        seq: u16,
        round: u32,
        frames: Vec<Vec<u8>>,
        class: Class,
    ) {
        let n = frames.len();
        let boot = self.ifaces[iface]
            .arq
            .transfer_boot(seq)
            .expect("active round");
        for (k, f) in frames.into_iter().enumerate() {
            self.enqueue_frame(
                iface,
                Out {
                    bytes: f,
                    class,
                    round: Some(RoundFrame {
                        boot,
                        seq,
                        round,
                        first: k == 0,
                        last: k + 1 == n,
                    }),
                    attempt: None,
                    feedback: false,
                    limited_feedback: false,
                    hello: false,
                    reply: false,
                    pong_to: None,
                    announce: None,
                },
                false,
            );
        }
    }

    /// End `attempt` (to `peer`, sent over `iface`) with `reply`.
    fn complete(
        &mut self,
        iface: usize,
        attempt: AttemptId,
        peer: Addr,
        reply: Reply,
    ) -> Result<()> {
        let m = &mut self.metrics;
        match reply {
            Reply::Accepted => m.hop_accepted += 1,
            Reply::Rejected(_) | Reply::RejectedUnknown(_) => m.hop_refused += 1,
            Reply::Busy(_) | Reply::BusyUnknown(_) => m.hop_deferred += 1,
            Reply::Lost { .. } => m.hop_lost += 1,
        }
        let now = self.now;
        self.queues[self.ifaces[iface].node]
            .sched
            .complete(attempt, &peer, reply, now)?;
        self.dirty.insert(iface);
        Ok(())
    }

    /// The receiver's hop reply to `attempt` came back to the sender (a
    /// stream link's reply, or a datagram link's Reply frame).
    fn resolve(
        &mut self,
        iface: usize,
        attempt: AttemptId,
        peer: Addr,
        reply: Reply,
    ) -> Result<()> {
        if reply == Reply::Rejected(Refusal::UnknownCapRef) {
            let node = self.ifaces[iface].node;
            let sched = &self.queues[node].sched;
            let entry = sched
                .entries()
                .find(|e| {
                    e.peer == peer
                        && sched.is_in_flight(e.id)
                        && e.state == link_sched::State::Pending
                })
                .map(|e| e.bytes.clone())
                .ok_or_else(|| anyhow!("attempt {attempt:?} has no entry"))?;
            let peer_id = self.nodes[node_of(peer)].id;
            if let Some(full) = self.nodes[node].ref_rejected(&Modelled, peer_id, &entry) {
                // The neighbor lacks the capability: send it in full.
                self.metrics.hop_reencoded += 1;
                let now = self.now;
                self.queues[node]
                    .sched
                    .retry_with(attempt, &peer, full, now)?;
                self.dirty.insert(iface);
                return Ok(());
            }
        }
        self.complete(iface, attempt, peer, reply)
    }

    /// The sender ends receiver `rx`'s attempt on transfer `seq` without
    /// its reply, as `reply`. Nothing if its reply already came: that
    /// attempt is over.
    fn end_waiting(
        &mut self,
        iface: usize,
        transfer: TransferKey,
        rx: Addr,
        reply: Reply,
    ) -> Result<()> {
        let key = (transfer, rx);
        match self.ifaces[iface].waiting.remove(&key) {
            Some(w) => self.complete(iface, w.attempt, rx, reply),
            None => Ok(()),
        }
    }

    /// Every attempt on `iface` still waiting for its reply ends as lost:
    /// its node went down, and no reply reaches it.
    fn lose_waiting(&mut self, iface: usize) -> Result<()> {
        let lost = Reply::Lost {
            connection_replaced: false,
        };
        for ((_, rx), w) in std::mem::take(&mut self.ifaces[iface].waiting) {
            self.complete(iface, w.attempt, rx, lost)?;
        }
        Ok(())
    }

    /// The interface `src` sent from, as seen from our `iface`
    /// (accounting only).
    fn sender_iface(&self, iface: usize, src: Addr) -> Result<usize> {
        match self.ifaces[iface].kind {
            IfKind::Radio => self
                .radio_iface(node_of(src))
                .ok_or_else(|| anyhow!("radio frame from a node without a radio")),
            IfKind::Pipe { pipe, end } => Ok(self.pipes[pipe].ends[1 - end]),
        }
    }

    // ---- LinkHello and hop replies (datagram links) ---------------------------

    /// What one frame on `iface` may carry, the tag aside.
    fn room(&self, iface: usize) -> LinkCaps {
        let caps = self.ifaces[iface].caps;
        LinkCaps {
            mtu: caps.mtu - self.mac_len(iface),
            ..caps
        }
    }

    /// This node's LinkHello for `iface`, at its current boot epoch: a
    /// fresh message, so a neighbor that took an earlier one takes it too.
    fn link_hello(&mut self, iface: usize) -> Result<Vec<u8>> {
        let node = self.ifaces[iface].node;
        let (addr, boot) = (self.my_addr(iface), self.ifaces[iface].arq.boot());
        let chain = self.chains[node].clone();
        self.with_node(node, |n, env| n.link_hello(env, addr, boot, &chain))
    }

    /// Start `iface`'s LinkHello timer: the interface starts, or its node
    /// restarted (reset 1). Its intervals are the radio driver's
    /// (`radio_link::Profile::hello_intervals`): the shortest keeps hellos
    /// (two full frames) and the announces behind them (one) within a
    /// quarter of the duty budget, at least
    /// 60 s; the longest is it doubled while within an hour.
    fn start_hellos(&mut self, iface: usize) {
        let imin = self.hello_imin(iface);
        let mut imax = imin;
        while imax.saturating_mul(2) <= 3600 * SEC {
            imax *= 2;
        }
        let window = self.hello_window(iface);
        let rng = &mut self.rng;
        let mut trickle = Trickle::new(imin, imax, self.now, |n| rng.random_range(0..n));
        trickle.hasten(self.now, window, |n| rng.random_range(0..n));
        self.ifaces[iface].hellos = Some(Hellos {
            trickle,
            wake: None,
        });
        self.arm_hellos(iface);
    }

    /// The window a hello is brought forward into after a reset 1
    /// (spec/net.md, LinkHello, "Soon after a reset 1"): 8 airtimes of a
    /// hello, taken as two full frames
    /// (`radio_link::RadioTiming::hello_window`).
    /// The window a hello is brought forward into after a reset 1
    /// (`spec/net.md`, LinkHello, "Soon after a reset 1 or 2"): 8 full
    /// frame airtimes (`radio_link::RadioTiming::hello_window`).
    fn hello_window(&self, iface: usize) -> Time {
        let frame = match self.ifaces[iface].kind {
            IfKind::Radio => self.full_frame_airtime(iface),
            IfKind::Pipe { .. } => self.frame_time(iface),
        };
        8 * frame
    }

    /// The window a hello is brought forward into after a reset 2
    /// (`spec/net.md`, LinkHello, "Soon after a reset 1 or 2"):
    /// `8*A + (k - 1) * (Imin / 4)` for `k >= 1` bound neighbors, or
    /// `None` when that reaches `Imin` (`radio_link::RadioTiming::reply_hello_window`).
    fn reply_hello_window(&self, iface: usize, neighbors: usize) -> Option<Time> {
        let imin = self.hello_imin(iface);
        let deg = neighbors.max(1) as u64;
        let window = self
            .hello_window(iface)
            .saturating_add((deg - 1).saturating_mul(imin / 4));
        (window < imin).then_some(window)
    }

    fn reset_hellos_hasten(&mut self, iface: usize, window: Time) {
        let (now, rng) = (self.now, &mut self.rng);
        if let Some(h) = &mut self.ifaces[iface].hellos {
            h.trickle.reset(now, |n| rng.random_range(0..n));
            h.trickle.hasten(now, window, |n| rng.random_range(0..n));
            self.arm_hellos(iface);
        }
    }

    fn hello_imin(&self, iface: usize) -> Time {
        let floor = 60 * SEC;
        match (self.ifaces[iface].kind, self.cfg.duty) {
            (IfKind::Radio, Some((frac, _))) => {
                let hello = 3 * self.full_frame_airtime(iface);
                ((4 * hello) as f64 / frac.clamp(f64::MIN_POSITIVE, 1.0)).ceil() as Time
            }
            _ => floor,
        }
        .max(floor)
    }

    /// [`World::reset_hellos`], then the interval's hello brought forward
    /// into [`World::hello_window`]: reset 1 (a datagram pipe's link
    /// starts).
    fn reset_hellos_soon(&mut self, iface: usize) {
        let window = self.hello_window(iface);
        self.reset_hellos_hasten(iface, window);
    }

    /// Start `iface`'s LinkHello timer again at its shortest interval
    /// (resets 2 and 3), unless it is there already.
    fn reset_hellos(&mut self, iface: usize) {
        let (now, rng) = (self.now, &mut self.rng);
        if let Some(h) = &mut self.ifaces[iface].hellos {
            h.trickle.reset(now, |n| rng.random_range(0..n));
            self.arm_hellos(iface);
        }
    }

    /// Schedule `iface`'s timer event for when it next has something to do.
    fn arm_hellos(&mut self, iface: usize) {
        let Some(h) = &mut self.ifaces[iface].hellos else {
            return;
        };
        let at = h.trickle.next();
        if h.wake != Some(at) {
            h.wake = Some(at);
            self.schedule(at, Ev::LinkHello { iface, at });
        }
    }

    /// `iface`'s timer event at `at`: broadcast this node's LinkHello if
    /// one is due (not while its node or link is down: the timer runs on,
    /// and the next interval's goes).
    fn hello_timer(&mut self, iface: usize, at: Time) -> Result<()> {
        let (now, rng) = (self.now, &mut self.rng);
        let Some(h) = &mut self.ifaces[iface].hellos else {
            return Ok(());
        };
        if h.wake != Some(at) {
            return Ok(());
        }
        h.wake = None;
        let due = h.trickle.poll(now, |n| rng.random_range(0..n));
        self.arm_hellos(iface);
        if due && self.nodes[self.ifaces[iface].node].up {
            // The silence horizon is checked when the hello is due, as the
            // radio driver does.
            self.sweep_silent(iface)?;
        }
        if due {
            self.broadcast_hello(iface)?;
        }
        Ok(())
    }

    fn broadcast_hello(&mut self, iface: usize) -> Result<()> {
        if self.nodes[self.ifaces[iface].node].up
            && Self::can_send(&self.ifaces, &self.pipes, iface)
        {
            let hello = self.link_hello(iface)?;
            self.broadcast(iface, hello, Class::Control, None);
            self.metrics.link_hellos += 1;
            // Its own announce right behind it (spec/net.md, Routing,
            // Link-up): a neighbor binding it on this hello takes it.
            let node = self.ifaces[iface].node;
            self.with_node(node, |n, env| n.after_hello(env, iface))?;
        }
        Ok(())
    }

    /// Drop `iface`'s bindings unheard for the silence horizon, 3*P*, up
    /// or down (spec/net.md, LinkHello, "Liveness", silence).
    fn sweep_silent(&mut self, iface: usize) -> Result<()> {
        let horizon = 3 * us(self.cfg.core.announce_s * 1000.0);
        let gone = self.ifaces[iface].neighbors.silent(self.now, horizon);
        for (addr, n) in gone {
            self.metrics.unbinds += 1;
            self.link_down(iface, addr, NodeId(n.peer.0), true)?;
        }
        Ok(())
    }

    /// Shortest initial probe backoff and cap for `iface` (matching
    /// `radio_link::Link::probe_imin` and `hello_imax`).
    fn probe_bounds(&self, iface: usize) -> (Time, Time) {
        let imax = self.ifaces[iface]
            .hellos
            .as_ref()
            .map_or(3600 * SEC, |h| h.trickle.imax());
        let imin = match (self.ifaces[iface].kind, self.cfg.duty) {
            (IfKind::Radio, Some((frac, _))) => {
                let len = PROBE_LEN + self.mac_len(iface) + self.ifaces[iface].caps.overhead;
                let air = self.airtime(len);
                ((4 * air) as f64 / frac.clamp(f64::MIN_POSITIVE, 1.0)).ceil() as Time
            }
            _ => PROBE_MIN,
        }
        .max(PROBE_MIN)
        .min(imax.max(1));
        (imin, imax.max(1))
    }

    /// Synchronize down-binding probe timers on datagram interface `iface`
    /// with the peers currently owed custody work and with no live path up.
    fn sync_probes(&mut self, iface: usize) {
        let node = self.ifaces[iface].node;
        if !self.nodes[node].up {
            return;
        }
        let (imin, imax) = self.probe_bounds(iface);
        let owed: BTreeSet<PeerId> = self.queues[node]
            .sched
            .entries()
            .filter(|e| {
                e.state == link_sched::State::Pending
                    && Self::link_now(
                        &self.nodes,
                        &self.ifaces,
                        &self.pipes,
                        self.cfg.link_mac,
                        node,
                        e.peer,
                        e.bytes.len(),
                    )
                    .is_none()
            })
            .map(|e| PeerId(self.nodes[node_of(e.peer)].id.0))
            .collect();
        let (now, rng) = (self.now, &mut self.rng);
        self.ifaces[iface].neighbors.sync_owed(
            now,
            imin,
            imax,
            |n| rng.random_range(0..n),
            |peer| owed.contains(&peer),
        );
        self.arm_probes(iface);
    }

    fn arm_probes(&mut self, iface: usize) {
        let Some(at) = self.ifaces[iface].neighbors.next_probe() else {
            self.ifaces[iface].probe_wake = None;
            return;
        };
        if self.ifaces[iface].probe_wake != Some(at) {
            self.ifaces[iface].probe_wake = Some(at);
            self.schedule(at, Ev::Probe { iface, at });
        }
    }

    fn probe_timer(&mut self, iface: usize, at: Time) -> Result<()> {
        if self.ifaces[iface].probe_wake != Some(at) {
            return Ok(());
        }
        self.ifaces[iface].probe_wake = None;
        let node = self.ifaces[iface].node;
        if !self.nodes[node].up || !Self::can_send(&self.ifaces, &self.pipes, iface) {
            self.arm_probes(iface);
            return Ok(());
        }
        let (_, imax) = self.probe_bounds(iface);
        let (now, rng) = (self.now, &mut self.rng);
        let iface_state = &mut self.ifaces[iface];
        let due = iface_state.neighbors.poll_probes(
            now,
            imax,
            |n| rng.random_range(0..n),
            iface_state.arq.boot(),
        );
        self.arm_probes(iface);
        let my_addr = self.my_addr(iface);
        let boot = self.ifaces[iface].arq.boot();
        let tag = self.tag_len(iface);
        for p in due {
            let frame = Frame::Probe {
                src: my_addr,
                to: p.addr,
                boot,
                nonce: p.nonce,
            };
            let bytes = link::auth::seal_with(&LINK_KEY, &LinkKey(p.pair), tag, frame.encode());
            self.metrics.probes += 1;
            self.enqueue_sealed(
                iface,
                Out {
                    bytes,
                    class: Class::Recovery,
                    round: None,
                    attempt: None,
                    feedback: false,
                    limited_feedback: false,
                    hello: false,
                    reply: false,
                    pong_to: None,
                    announce: None,
                },
                false,
            );
        }
        Ok(())
    }

    fn on_probe(&mut self, iface: usize, frame_bytes: &[u8], tag: &[u8]) -> Result<()> {
        let tag_len = self.tag_len(iface);
        let Ok(Frame::Probe {
            src,
            to,
            boot,
            nonce,
        }) = Frame::decode(frame_bytes)
        else {
            self.metrics.core.malformed += 1;
            return Ok(());
        };
        if to != self.my_addr(iface) {
            return Ok(());
        }
        let Some(n) = self.ifaces[iface].neighbors.get(src).cloned() else {
            self.metrics.rx_unbound += 1;
            return Ok(());
        };
        if boot != n.boot {
            return Ok(());
        }
        if !link::auth::verify_tag(&LinkKey(n.pair), tag_len, frame_bytes, tag) {
            self.metrics.reply_bad_tag += 1;
            return Ok(());
        }
        // Only updates `heard` (never `heard_us`), so one-way links cannot
        // flap. The Pong proves two-way reachability back to `src`.
        let min_gap = self.probe_bounds(iface).0 * 3 / 4;
        if !self.ifaces[iface]
            .neighbors
            .accept_probe(src, boot, nonce, self.now, min_gap)
        {
            return Ok(());
        }
        let pong = Frame::Pong {
            src: self.my_addr(iface),
            to: src,
            boot,
            nonce,
        };
        let bytes = link::auth::seal_with(&LINK_KEY, &LinkKey(n.pair), tag_len, pong.encode());
        let Some(bytes) = link::coalesce_pong_by_dest(
            self.ifaces[iface]
                .queue
                .iter_mut()
                .filter_map(|out| out.pong_to.map(|dest| (dest, &mut out.bytes))),
            src,
            bytes,
        ) else {
            return Ok(());
        };
        self.metrics.pongs += 1;
        self.enqueue_sealed(
            iface,
            Out {
                bytes,
                class: Class::Recovery,
                round: None,
                attempt: None,
                feedback: false,
                limited_feedback: false,
                hello: false,
                reply: false,
                pong_to: Some(src),
                announce: None,
            },
            false,
        );
        Ok(())
    }

    fn on_pong(&mut self, iface: usize, frame_bytes: &[u8], tag: &[u8]) -> Result<()> {
        let tag_len = self.tag_len(iface);
        let Ok(Frame::Pong {
            src,
            to,
            boot,
            nonce,
        }) = Frame::decode(frame_bytes)
        else {
            self.metrics.core.malformed += 1;
            return Ok(());
        };
        if to != self.my_addr(iface) || boot != self.ifaces[iface].arq.boot() {
            return Ok(());
        }
        let Some(n) = self.ifaces[iface].neighbors.get(src).cloned() else {
            self.metrics.rx_unbound += 1;
            return Ok(());
        };
        if !link::auth::verify_tag(&LinkKey(n.pair), tag_len, frame_bytes, tag) {
            self.metrics.reply_bad_tag += 1;
            return Ok(());
        }
        if self.ifaces[iface]
            .neighbors
            .accept_pong(src, boot, nonce, self.now)
        {
            self.metrics.revivals += 1;
            self.link_up(iface, src, NodeId(n.peer.0))?;
            self.neighbor_seen(iface, src)?;
        }
        Ok(())
    }

    /// A LinkHello the core took on `iface` ([`Env::bound`]): bind its
    /// address, as the radio driver and the daemon do. A first binding,
    /// another node at the address or a new boot epoch is a change: the
    /// hello timer resets (that node may not have bound this one), a
    /// replaced node's path and offers go, a restarted one's offers go
    /// before its link comes up. This node's own announce reaches the
    /// new neighbor behind its next hello (spec/net.md, Routing,
    /// Link-up). A hello from a down binding is proof: the link comes up
    /// again.
    fn bind(&mut self, iface: usize, b: Bound) -> Result<()> {
        if b.addr == self.my_addr(iface) {
            self.metrics.rx_unbound += 1;
            return Ok(());
        }
        let node = self.ifaces[iface].node;
        let me = self.nodes[node].id;
        let n = Neighbor {
            peer: PeerId(b.node.0),
            public: ModelledKey(b.node).public(),
            boot: b.boot,
            chain: vec![PeerId(b.node.0)],
            pair: modelled_pair_key(me, b.node).0,
        };
        let (change, evicted) = self.ifaces[iface].neighbors.bind_with_hello_evicting(
            b.addr,
            n,
            self.now,
            Some(b.hello_id.0),
        );
        if let Some((addr, neighbor)) = evicted {
            self.link_down(iface, addr, NodeId(neighbor.peer.0), true)?;
        }
        match change {
            Bind::Refused => {
                self.metrics.rx_unbound += 1;
                return Ok(());
            }
            Bind::Unchanged => {}
            Bind::Revived => {
                self.metrics.revivals += 1;
                self.link_up(iface, b.addr, b.node)?;
            }
            Bind::Changed(old) => {
                self.radio_peers[node].insert(b.node);
                let is_upstream = self.nodes[node].is_relay_upstream(b.node);
                if !is_upstream
                    && let Some(window) =
                        self.reply_hello_window(iface, self.ifaces[iface].neighbors.iter().count())
                {
                    self.reset_hellos_hasten(iface, window);
                } else {
                    self.reset_hellos(iface);
                }
                match old {
                    Some(o) if NodeId(o.peer.0) != b.node => {
                        let o = NodeId(o.peer.0);
                        self.with_node(node, |n, env| n.neighbor_restarted(env, o))?;
                        self.link_down(iface, b.addr, o, true)?;
                    }
                    Some(_) => {
                        self.with_node(node, |n, env| n.neighbor_restarted(env, b.node))?;
                    }
                    None => {}
                }
                self.link_up(iface, b.addr, b.node)?;
            }
        }
        self.neighbor_seen(iface, b.addr)?;
        if b.digest != self.nodes[node].net_revocation_digest() {
            self.with_node(node, |n, env| n.send_net_revocations(env, b.node))?;
        }
        Ok(())
    }

    /// Store or send the Reply to acknowledged transfer `(boot, seq)` from
    /// `to` with the core's decision `outcome`, bound to the digest of the decided bytes
    /// and the peer at `to` (spec/link.md, Replies). If this node hasn't
    /// ACKed the transfer yet, the sealed Reply is stored to go in its
    /// feedback slot in place of the ACK; otherwise it is queued once after
    /// the ACK.
    #[allow(clippy::too_many_arguments)]
    fn send_reply(
        &mut self,
        iface: usize,
        to: Addr,
        (boot, seq): TransferKey,
        total: u8,
        digest: MessageDigest,
        outcome: IngressOutcome,
        class: Class,
    ) {
        let Some(peer) = self.bound_at(iface, to) else {
            return;
        };
        let reply = match outcome {
            IngressOutcome::Accepted | IngressOutcome::Duplicate => HopReply::Accepted,
            IngressOutcome::Rejected(r) => HopReply::Rejected(r.code()),
            IngressOutcome::Deferred(d) => HopReply::Busy(d.code()),
        };
        let frame = Frame::Reply {
            src: self.my_addr(iface),
            to,
            boot,
            seq,
            reply,
        };
        let key = modelled_pair_key(self.nodes[self.ifaces[iface].node].id, peer);
        let bytes = link::auth::seal_with(
            &LINK_KEY,
            &digest.reply_key(&key),
            self.tag_len(iface),
            frame.encode(),
        );
        let xfer = (to, boot, seq, total);
        if self.ifaces[iface].answered.get(&xfer) == Some(&None) {
            self.metrics.replies += 1;
            let out = Out {
                bytes,
                class,
                round: None,
                attempt: None,
                feedback: false,
                limited_feedback: false,
                hello: false,
                reply: true,
                pong_to: None,
                announce: None,
            };
            self.enqueue_sealed(iface, out, false);
        } else {
            self.ifaces[iface].answered.insert(xfer, Some(bytes));
        }
    }

    /// A decrypted candidate frame whose first byte says Reply: its tag uses
    /// the message-specific key, so the transfer it names says which
    /// (spec/link.md, Replies, "Taking one"). The first that passes is the
    /// attempt's outcome.
    fn on_reply(&mut self, iface: usize, frame_bytes: &[u8], tag: &[u8]) -> Result<()> {
        let tag_len = self.tag_len(iface);
        let Ok(Frame::Reply {
            src,
            to,
            boot,
            seq,
            reply,
        }) = Frame::decode(frame_bytes)
        else {
            self.metrics.core.malformed += 1;
            return Ok(());
        };
        if to != self.my_addr(iface) {
            return Ok(());
        }
        let key = ((boot, seq), src);
        let Some(w) = self.ifaces[iface].waiting.get(&key).copied() else {
            return Ok(());
        };
        let me = self.nodes[self.ifaces[iface].node].id;
        let reply_key = w.digest.reply_key(&modelled_pair_key(me, w.peer));
        if !link::auth::verify_tag(&reply_key, tag_len, frame_bytes, tag) {
            self.metrics.reply_bad_tag += 1;
            return Ok(());
        }
        self.ifaces[iface].waiting.remove(&key);
        // The receiver decided the message, so it holds all of it: the
        // Reply is its ACK for the round in flight, and settles the round
        // if nobody else is pending.
        self.ifaces[iface].arq.replied(boot, seq, src);
        if let Some(s) = &mut self.ifaces[iface].round {
            s.early = false;
        }
        // Addressed to this interface, naming its transfer at its epoch:
        // proof the neighbor hears it.
        if self.bound_at(iface, src) == Some(w.peer) {
            self.heard_us(iface, src)?;
            self.neighbor_seen(iface, src)?;
        }
        let reply = match reply {
            HopReply::Accepted => Reply::Accepted,
            HopReply::Rejected(c) => {
                Refusal::from_code(c).map_or(Reply::RejectedUnknown(c), Reply::Rejected)
            }
            HopReply::Busy(c) => Defer::from_code(c).map_or(Reply::BusyUnknown(c), Reply::Busy),
        };
        self.resolve(iface, w.attempt, src, reply)?;
        self.settle_if_answered(iface)
    }

    /// A complete message on datagram link `iface`, from transfer
    /// `(src, boot, …)`, to the core with the node bound at `src`. From an
    /// unbound address, or one bound at a different epoch than `boot`, only a
    /// LinkHello is taken (`None` otherwise).
    fn deliver_datagram(
        &mut self,
        iface: usize,
        src: Addr,
        boot: u16,
        seq: u16,
        bytes: &[u8],
        acked: bool,
    ) -> Result<Option<IngressOutcome>> {
        if acked && is_hello(bytes) {
            self.metrics.rx_unbound += 1;
            return Ok(None);
        }
        let from = self.ifaces[iface]
            .neighbors
            .data_from(src, boot)
            .map(|n| NodeId(n.peer.0));
        if !is_hello(bytes) && from.is_none() {
            self.metrics.rx_unbound += 1;
            return Ok(None);
        }
        let node = self.ifaces[iface].node;
        let d = Datagram {
            link: iface,
            addr: src,
            boot,
            seq,
            from,
        };
        let mut fresh_for_link = false;
        let o = self.with_node(node, |n, env| {
            let mut decoded = NetMessage::decode(bytes, &Modelled).ok();
            if let Some(m) = decoded.as_mut() {
                n.hydrate_compact(bytes, m);
            }
            let o = n.deliver_datagram(env, d, bytes)?;
            fresh_for_link = o == IngressOutcome::Accepted
                && decoded.as_ref().is_some_and(|m| n.fresh_datagram(d, m));
            if o == IngressOutcome::Rejected(Refusal::Revoked)
                && let Some(peer) = from
            {
                n.answer_revoked_join(env, peer, bytes)?;
            }
            anyhow::Ok(o)
        })?;
        let verified = matches!(o, IngressOutcome::Accepted | IngressOutcome::Duplicate);
        if !is_hello(bytes) && verified {
            self.ifaces[iface]
                .neighbors
                .record_seq(src, boot, seq, self.now);
        }
        if !is_hello(bytes) && fresh_for_link {
            if acked {
                self.heard_us(iface, src)?;
            } else {
                self.ifaces[iface].neighbors.heard(src, self.now);
            }
            self.neighbor_seen(iface, src)?;
        }
        for (link, b) in std::mem::take(&mut self.bound) {
            self.bind(link, b)?;
        }
        Ok(Some(o))
    }

    /// Datagram link `iface` drops everything in flight: frames not sent
    /// go, and every attempt it carried or held ends as lost (the
    /// scheduler keeps the messages; a link going down ends no
    /// obligation). Attempts already ACKed keep their reply wait.
    fn abort_datagram(&mut self, iface: usize) -> Result<()> {
        let lost = Reply::Lost {
            connection_replaced: false,
        };
        self.ifaces[iface].queue.clear();
        self.ifaces[iface].round = None;
        self.ifaces[iface].receive_window = ReceiveWindow::default();
        for t in std::mem::take(&mut self.ifaces[iface].carry) {
            self.metrics.hop_rx_aborted += 1;
            self.complete(iface, t.attempt, t.peer, lost)?;
        }
        for (seq, rx) in std::mem::take(&mut self.ifaces[iface].transfers) {
            let boot = self.ifaces[iface]
                .arq
                .transfer_boot(seq)
                .expect("active transfer");
            for (a, _) in rx {
                self.metrics.hop_rx_aborted += 1;
                self.end_waiting(iface, (boot, seq), a, lost)?;
            }
        }
        let aborted = self.ifaces[iface].arq.abort();
        ensure!(aborted.backlog.is_empty(), "transfers are never backlogged");
        Ok(())
    }

    /// Datagram link `iface`'s node restarted: the link starts afresh at
    /// the next boot epoch (from the counter a real node persists), with
    /// no bindings (they needn't survive a restart: spec/net.md, LinkHello)
    /// and nothing in flight. Its LinkHello timer starts again.
    fn restart_datagram(&mut self, iface: usize) -> Result<()> {
        let node = self.ifaces[iface].node;
        let i = &mut self.ifaces[iface];
        ensure!(
            i.transfers.is_empty() && i.waiting.is_empty() && i.carry.is_empty(),
            "a datagram link restarts with something in flight"
        );
        let boot = i.arq.boot().wrapping_add(1);
        i.arq = Arq::new(addr_of(node), boot, self.cfg.reassembly_cap)
            .with_feedback_round_limit(self.cfg.round_cap);
        i.round = None;
        i.last_settled = None;
        i.receive_window = ReceiveWindow::default();
        i.answered.clear();
        i.duty.clear();
        i.retry_duty.clear();
        i.probe_wake = None;
        // Its node starts afresh too (`node_up`): no path to forget.
        i.neighbors = NeighborTable::new(i.neighbors.iface().clone());
        self.start_hellos(iface);
        Ok(())
    }

    /// A frame of a transfer round finished leaving at `end`: track how
    /// clean the round is, and after its last frame wait for feedback.
    fn frame_left(&mut self, iface: usize, rf: RoundFrame, end: Time) {
        let gap = self.burst_gap(iface);
        let st = &mut self.ifaces[iface].round;
        match st {
            Some(s) if !rf.first && s.seq == rf.seq && s.round == rf.round => {
                s.clean &= end <= s.prev_end + gap;
                s.prev_end = end;
            }
            _ => {
                *st = Some(RoundState {
                    seq: rf.seq,
                    round: rf.round,
                    prev_end: end,
                    clean: true,
                    early: false,
                    fresh: false,
                    awaiting: false,
                    bound: end,
                });
            }
        }
        if !rf.last {
            return;
        }
        let receivers = self.ifaces[iface].arq.receivers(rf.seq);
        let wait = self.timing(iface).sender_wait(receivers.unwrap_or(1));
        let (seq, round) = (rf.seq, rf.round);
        let boot = rf.boot;
        self.schedule(
            end + wait,
            Ev::SenderEval {
                iface,
                boot,
                seq,
                round,
            },
        );
        // An answer already in may be about an earlier frame of the round.
        let untouched =
            receivers.is_some() && self.ifaces[iface].arq.unanswered(seq, round) == receivers;
        if let Some(s) = &mut self.ifaces[iface].round {
            s.early = s.clean && untouched;
            s.fresh = untouched;
            s.awaiting = true;
            s.bound = end + wait;
        }
    }

    /// Feedback or Reply arrived on `iface`: settle the awaited round now
    /// if every receiver still pending has answered it.
    fn settle_if_answered(&mut self, iface: usize) -> Result<()> {
        let Some(s) = self.ifaces[iface].round else {
            return Ok(());
        };
        if (s.fresh && self.ifaces[iface].arq.acked(s.seq, s.round))
            || (s.early && self.ifaces[iface].arq.unanswered(s.seq, s.round) == Some(0))
        {
            self.ifaces[iface].round = None;
            self.metrics.early_settled += 1;
            self.metrics.early_saved_us += s.bound.saturating_sub(self.now);
            self.sender_eval(iface, s.seq, s.round)?;
            // The feedback window ended with the round: a broadcast it
            // held back may go.
            self.kick(iface);
        }
        Ok(())
    }

    fn kick(&mut self, iface: usize) {
        let i = &mut self.ifaces[iface];
        if i.mac != Mac::Idle || i.queue.is_empty() {
            return;
        }
        i.mac = Mac::Waiting;
        match i.kind {
            IfKind::Radio => {
                let epoch = i.mac_epoch;
                self.schedule(
                    self.now,
                    Ev::Attempt {
                        iface,
                        phase: 0,
                        epoch,
                    },
                )
            }
            IfKind::Pipe { pipe, .. } => {
                let epoch = self.pipes[pipe].epoch;
                self.schedule(self.now, Ev::PipeTx { iface, epoch });
            }
        }
    }

    fn carrier(&self, node: usize) -> bool {
        self.radio_txs.values().any(|t| {
            t.start <= self.now
                && self.now < t.end
                && (t.node == node || self.hears[node].contains_key(&t.node))
        })
    }

    /// Until when a radio sends nothing but feedback, at the latest: the
    /// feedback window of the round awaited (which ends sooner if the round
    /// settles early) and any active feedback slots of incoming transfers.
    fn window_until(&self, iface: usize) -> Time {
        let i = &self.ifaces[iface];
        if i.kind != IfKind::Radio {
            return 0;
        }
        let own = i.round.filter(|s| s.awaiting).map_or(0, |s| s.bound);
        own.max(i.receive_window.until())
    }

    fn attempt(&mut self, iface: usize, phase: u8) -> Result<()> {
        let node = self.ifaces[iface].node;
        if !self.nodes[node].up || self.ifaces[iface].queue.is_empty() {
            self.ifaces[iface].mac = Mac::Idle;
            return Ok(());
        }
        // A broadcast waits out the feedback window (as the radio driver's
        // does); feedback, pushed to the front, never does.
        let held = self.window_until(iface);
        if !self.ifaces[iface].queue[0].feedback && self.now < held {
            self.ifaces[iface].mac = Mac::Idle;
            self.schedule(held, Ev::Kick { iface });
            return Ok(());
        }
        let slot = self.slot_ms();
        if self.carrier(node) {
            let k = self.rng.random_range(1..=15);
            self.schedule(
                self.now + us(slot * k as f64),
                Ev::Attempt {
                    iface,
                    phase: 0,
                    epoch: self.ifaces[iface].mac_epoch,
                },
            );
            return Ok(());
        }
        if phase == 0 {
            let k = self.rng.random_range(0..=15);
            let wait = self.difs_ms() + slot * k as f64;
            let epoch = self.ifaces[iface].mac_epoch;
            self.schedule(
                self.now + us(wait),
                Ev::Attempt {
                    iface,
                    phase: 1,
                    epoch,
                },
            );
            return Ok(());
        }
        // An announce whose lifetime ran out while it waited isn't sent.
        if self.ifaces[iface].queue[0]
            .announce
            .is_some_and(|(_, expires)| expires <= self.now)
        {
            self.ifaces[iface].queue.pop_front();
            self.metrics.announce_dropped += 1;
            self.ifaces[iface].mac = Mac::Idle;
            self.kick(iface);
            return Ok(());
        }
        // Queued local traffic goes ahead of further feedback once the
        // current slot has had its turn, and only if it has the airtime to
        // go now (as the radio driver's does).
        let i = &self.ifaces[iface];
        let mut index = 0;
        if !i.round.is_some_and(|r| r.awaiting)
            && i.receive_window.local_due(self.now)
            && i.queue[0].feedback
            && let Some(local) = i.queue.iter().position(|o| !o.feedback)
            && !i.queue[local]
                .announce
                .is_some_and(|(_, expires)| expires <= self.now)
            && i.duty
                .wait_until(
                    self.now,
                    self.airtime(i.queue[local].bytes.len() + i.caps.overhead),
                )
                .is_none()
        {
            index = local;
        }
        // The radio's own framing is on air too.
        let len = self.ifaces[iface].queue[index].bytes.len() + self.ifaces[iface].caps.overhead;
        let dur = self.airtime(len);
        if let Some(at) = self.ifaces[iface].duty.wait_until(self.now, dur) {
            let epoch = self.ifaces[iface].mac_epoch;
            self.schedule(
                at,
                Ev::Attempt {
                    iface,
                    phase: 0,
                    epoch,
                },
            );
            return Ok(());
        }
        let out = self.ifaces[iface].queue.remove(index).expect("non-empty");
        self.ifaces[iface].mac = Mac::Busy;
        self.ifaces[iface].airlog.push((self.now, dur));
        self.ifaces[iface].duty.record(self.now, dur);
        if out.limited_feedback {
            self.ifaces[iface].retry_duty.record(self.now, dur);
        }
        if out.feedback {
            self.ifaces[iface].receive_window.sent_feedback(self.now);
        } else {
            self.ifaces[iface].receive_window.sent_local();
        }
        self.metrics.listener_expected += self.hears[node].len() as u64;
        let m = &mut self.metrics;
        m.radio_air_us[out.class as usize] += dur;
        m.radio_frames[out.class as usize] += 1;
        if out.hello {
            m.radio_hello_us += dur;
        } else if out.announce.is_some() {
            m.radio_announce_us += dur;
            m.per_node_announce_us[node] += dur;
        } else if out.reply {
            m.radio_reply_us += dur;
        }
        m.per_node_air_us[node][out.class as usize] += dur;
        let id = self.next_tx;
        self.next_tx += 1;
        self.radio_txs.insert(
            id,
            RadioTx {
                node,
                start: self.now,
                end: self.now + dur,
                bytes: out.bytes,
            },
        );
        self.schedule(
            self.now + dur,
            Ev::TxEnd {
                iface,
                round: out.round,
            },
        );
        self.schedule(self.now + dur, Ev::RxEval { tx: id });
        Ok(())
    }

    fn rx_eval(&mut self, id: u64) -> Result<()> {
        let Some(tx) = self.radio_txs.get(&id) else {
            return Ok(());
        };
        let (src, start, end) = (tx.node, tx.start, tx.end);
        let bytes = tx.bytes.clone();
        let listeners: Vec<(usize, f64)> = self.hears[src].iter().map(|(a, b)| (*a, *b)).collect();
        for (n, loss) in listeners {
            self.metrics.listener_slots += 1;
            if !self.nodes[n].up || self.nodes[n].up_since > start {
                self.metrics.listener_down += 1;
                continue;
            }
            let overlaps = |t: &RadioTx| t.start < end && start < t.end;
            if self.radio_txs.values().any(|t| t.node == n && overlaps(t)) {
                self.metrics.half_duplex_misses += 1;
                continue;
            }
            let collided = self.radio_txs.iter().any(|(k, t)| {
                *k != id && t.node != n && self.hears[n].contains_key(&t.node) && overlaps(t)
            });
            if collided {
                self.metrics.collisions += 1;
                continue;
            }
            if self.rng.random_bool(loss) {
                self.metrics.loss_drops += 1;
                continue;
            }
            self.metrics.rx_frames += 1;
            if let Some(iface) = self.radio_iface(n) {
                self.on_datagram(iface, &bytes)?;
            }
        }
        Ok(())
    }

    // ---- pipes ----------------------------------------------------------------

    fn pipe_tx(&mut self, iface: usize) -> Result<()> {
        let IfKind::Pipe { pipe, end } = self.ifaces[iface].kind else {
            unreachable!()
        };
        if !self.pipes[pipe].up || !self.nodes[self.ifaces[iface].node].up {
            self.ifaces[iface].mac = Mac::Idle;
            return Ok(());
        }
        let Some(out) = self.ifaces[iface].queue.pop_front() else {
            self.ifaces[iface].mac = Mac::Idle;
            return Ok(());
        };
        self.ifaces[iface].mac = Mac::Busy;
        let spec = self.pipes[pipe].spec.clone();
        let overhead = match spec.kind {
            PipeKind::Udp => link::UDP_IP_OVERHEAD,
            PipeKind::Tcp => out.bytes.len().div_ceil(link::TCP_MSS) * link::TCP_IP_OVERHEAD,
        };
        let wire = out.bytes.len() + overhead;
        self.metrics.ip_bytes[out.class as usize] += wire as u64;
        self.metrics.ip_units[out.class as usize] += 1;
        let ser = us(wire as f64 * 8.0 / spec.bandwidth_bps * 1000.0);
        let other = self.pipes[pipe].ends[1 - end];
        let epoch = self.pipes[pipe].epoch;
        let mut arrive = self.now + ser + us(spec.latency_ms);
        if let Some(rf) = out.round {
            self.frame_left(iface, rf, self.now + ser);
        }
        match spec.kind {
            PipeKind::Tcp => {
                self.schedule(
                    arrive,
                    Ev::PipeArrive {
                        iface: other,
                        epoch,
                        bytes: out.bytes,
                        attempt: out.attempt,
                        announce: out.announce.map(|(o, _)| o),
                    },
                );
            }
            PipeKind::Udp => {
                if spec.jitter_ms > 0.0 {
                    arrive += us(self.rng.random_range(0.0..spec.jitter_ms));
                }
                if self.rng.random_bool(spec.loss) {
                    self.metrics.ip_lost += 1;
                } else {
                    self.schedule(
                        arrive,
                        Ev::PipeArrive {
                            iface: other,
                            epoch,
                            bytes: out.bytes,
                            attempt: None,
                            announce: None,
                        },
                    );
                }
            }
        }
        self.schedule(self.now + ser, Ev::PipeTx { iface, epoch });
        Ok(())
    }

    fn pipe_arrive(
        &mut self,
        iface: usize,
        epoch: u64,
        bytes: Vec<u8>,
        attempt: Option<AttemptId>,
        announce: Option<NodeId>,
    ) -> Result<()> {
        let IfKind::Pipe { pipe, end } = self.ifaces[iface].kind else {
            unreachable!()
        };
        // Lost with the connection: the sender's attempt ended as lost when
        // it went down, and its scheduler sends it again.
        if self.pipes[pipe].epoch != epoch || !self.nodes[self.ifaces[iface].node].up {
            self.metrics.ip_stale += 1;
            return Ok(());
        }
        self.metrics.ip_arrived += 1;
        match self.pipes[pipe].spec.kind {
            PipeKind::Tcp => {
                let records = self.ifaces[iface].stream.push(&bytes)?;
                let sender = self.pipes[pipe].ends[1 - end];
                let from = addr_of(self.ifaces[sender].node);
                self.neighbor_seen(iface, from)?;
                // A message's last record completes it: exactly one.
                ensure!(
                    attempt.is_none() || records.len() == 1,
                    "a message's last record completed {} records",
                    records.len()
                );
                for r in records {
                    if attempt.is_none() {
                        // Completes no attempt: an announce, a hop request
                        // outside custody whose answer frees the sender's
                        // slot (spec/net.md, Routing, Carriage).
                        match self.unseal(iface, &r) {
                            Some(body) => {
                                self.deliver_net(iface, from, &body)?;
                            }
                            None => self.metrics.core.malformed += 1,
                        }
                        if let Some(origin) = announce {
                            let back = self.now + us(self.pipes[pipe].spec.latency_ms);
                            let peer = self.nodes[self.ifaces[iface].node].id;
                            self.schedule(
                                back,
                                Ev::AnnounceDone {
                                    iface: sender,
                                    epoch,
                                    peer,
                                    origin,
                                },
                            );
                        }
                        continue;
                    }
                    let outcome = match self.unseal(iface, &r) {
                        Some(body) => {
                            self.cache_capability(iface, &body);
                            self.deliver_net(iface, from, &body)?
                        }
                        None => {
                            self.metrics.core.malformed += 1;
                            IngressOutcome::Rejected(Refusal::Malformed)
                        }
                    };
                    if let Some(attempt) = attempt {
                        // The hop reply goes back over the connection.
                        let back = self.now + us(self.pipes[pipe].spec.latency_ms);
                        self.schedule(
                            back,
                            Ev::HopReply {
                                iface: sender,
                                epoch,
                                attempt,
                                outcome: Some(outcome),
                            },
                        );
                    }
                }
                Ok(())
            }
            PipeKind::Udp => self.on_datagram(iface, &bytes),
        }
    }

    /// Recompute a pipe's effective state from its admin state and both
    /// end nodes (a node that is down has no connections).
    fn refresh_pipe(&mut self, pipe: usize) -> Result<()> {
        let p = &self.pipes[pipe];
        let up = p.admin_up && p.ends.iter().all(|i| self.nodes[self.ifaces[*i].node].up);
        if self.pipes[pipe].up == up {
            return Ok(());
        }
        self.pipes[pipe].up = up;
        self.pipes[pipe].epoch += 1;
        for end in 0..2 {
            let iface = self.pipes[pipe].ends[end];
            self.ifaces[iface].mac = Mac::Idle;
        }
        if !up {
            // Nothing more goes out on it. What it carried and had not
            // been answered ends as lost: the schedulers keep those
            // messages (a link going down ends no obligation) and send
            // them again when it is back, or over another interface that
            // reaches the neighbor. Frames not yet sent go with the
            // connection.
            for end in 0..2 {
                let iface = self.pipes[pipe].ends[end];
                let node = self.ifaces[iface].node;
                let peer = self.ifaces[self.pipes[pipe].ends[1 - end]].node;
                self.dirty.extend(self.ifaces_to(node, peer));
                self.ifaces[iface].stream = StreamDecoder::default();
                let lost = Reply::Lost {
                    connection_replaced: false,
                };
                for (attempt, peer) in std::mem::take(&mut self.ifaces[iface].stream_attempts) {
                    self.complete(iface, attempt, peer, lost)?;
                }
                self.abort_datagram(iface)?;
            }
            return self.pipe_links(pipe, false);
        }
        // A datagram pipe coming up is its interfaces' link starting: each
        // end's hello timer resets, so the ends bind soon whether or not
        // they were bound before.
        for end in 0..2 {
            let iface = self.pipes[pipe].ends[end];
            if self.is_datagram(iface) {
                self.reset_hellos_soon(iface);
            }
        }
        // Backoff accumulated while the neighbor was away (or on a worse
        // path) is moot: what is queued for it is due now (`link_up`).
        self.pipe_links(pipe, true)?;
        for end in 0..2 {
            let iface = self.pipes[pipe].ends[end];
            let peer = addr_of(self.ifaces[self.pipes[pipe].ends[1 - end]].node);
            self.dirty.insert(iface);
            self.kick(iface);
            self.neighbor_seen(iface, peer)?;
        }
        Ok(())
    }

    pub fn set_pipe_up(&mut self, pipe: usize, up: bool) -> Result<()> {
        self.pipes[pipe].admin_up = up;
        self.refresh_pipe(pipe)?;
        self.settle()
    }

    pub fn schedule_pipe_up(&mut self, at: Time, pipe: usize, up: bool) {
        self.schedule(at, Ev::PipeUp { pipe, up });
    }

    // ---- datagram hop reliability ----------------------------------------

    fn my_addr(&self, iface: usize) -> Addr {
        addr_of(self.ifaces[iface].node)
    }

    fn mac_len(&self, iface: usize) -> usize {
        match self.ifaces[iface].kind {
            IfKind::Radio => self.cfg.link_mac[0],
            IfKind::Pipe { .. } => self.cfg.link_mac[1],
        }
    }

    /// Append the link authentication tag (every simulated link shares
    /// one key).
    fn seal(&self, iface: usize, b: Vec<u8>) -> Vec<u8> {
        link::auth::seal(&LINK_KEY, self.tag_len(iface), b)
    }

    /// Check and strip the link authentication tag (decrypting v2 SIV).
    fn unseal(&self, iface: usize, b: &[u8]) -> Option<Vec<u8>> {
        link::auth::open(&LINK_KEY, self.tag_len(iface), b)
    }

    fn tag_len(&self, iface: usize) -> TagLen {
        TagLen::new(self.mac_len(iface)).expect("link_mac is 1 to 32 bytes (checked at start)")
    }

    /// Queue a frame for the medium (datagram frames are sealed here with
    /// the link key; a stream record was sealed before framing).
    fn enqueue_frame(&mut self, iface: usize, mut out: Out, front: bool) {
        if self.is_datagram(iface) {
            out.bytes = self.seal(iface, out.bytes);
        }
        self.enqueue_sealed(iface, out, front);
    }

    /// Queue a unit that already carries its tag.
    fn enqueue_sealed(&mut self, iface: usize, out: Out, front: bool) {
        let i = &mut self.ifaces[iface];
        if front {
            i.queue.push_front(out);
        } else {
            i.queue.push_back(out);
        }
        self.kick(iface);
    }

    /// Airtime of a full frame on `iface`, with the radio's own framing.
    fn full_frame_airtime(&self, iface: usize) -> Time {
        let caps = self.ifaces[iface].caps;
        self.airtime(caps.mtu + caps.overhead)
    }

    /// Upper bound on the spacing of consecutive frames in one burst.
    fn burst_gap(&self, iface: usize) -> Time {
        match self.ifaces[iface].kind {
            IfKind::Radio => self.frame_time(iface) + us(15.0 * self.slot_ms()),
            IfKind::Pipe { .. } => self.frame_time(iface),
        }
    }

    /// Time one full frame occupies the link.
    fn frame_time(&self, iface: usize) -> Time {
        match self.ifaces[iface].kind {
            IfKind::Radio => self.full_frame_airtime(iface) + us(self.difs_ms()),
            IfKind::Pipe { pipe, .. } => {
                let s = &self.pipes[pipe].spec;
                us(self.ifaces[iface].caps.mtu as f64 * 8.0 / s.bandwidth_bps * 1000.0)
            }
        }
    }

    /// Feedback timing of `iface`'s link, for the shared hop reliability.
    fn timing(&self, iface: usize) -> Timing {
        let burst_gap = self.burst_gap(iface);
        match self.ifaces[iface].kind {
            IfKind::Radio => {
                let frame = self.full_frame_airtime(iface);
                // One feedback frame plus a full CSMA backoff.
                let fb = self.airtime(ACK_LEN + 34) + us(self.difs_ms() + 15.0 * self.slot_ms());
                let floor = us(self.difs_ms());
                Timing {
                    floor,
                    slot: fb,
                    burst_gap,
                    // Feedback may also wait behind one hidden-terminal frame.
                    wait_base: 2 * floor + 2 * fb + 2 * frame,
                    wait_per_rx: fb,
                }
            }
            IfKind::Pipe { pipe, .. } => {
                let s = &self.pipes[pipe].spec;
                let rtt = us(2.0 * s.latency_ms + 2.0 * s.jitter_ms) + 20_000;
                Timing {
                    floor: us(s.jitter_ms) + 2_000,
                    slot: 2_000,
                    burst_gap,
                    wait_base: rtt + 10_000,
                    wait_per_rx: 0,
                }
            }
        }
    }

    /// Broadcast announce `bytes` once on datagram link `iface`, unless it
    /// expires first at `expires`; it replaces one from the same origin
    /// still queued unsent there ([`Env::broadcast`]).
    fn broadcast_announce(&mut self, node: usize, iface: usize, bytes: Vec<u8>, expires: Time) {
        let Ok(m) = NetMessage::decode(&bytes, &Modelled) else {
            return;
        };
        if m.kind != Kind::Announce {
            self.broadcast(
                iface,
                bytes,
                Class::Control,
                Some((NodeId([0; 16]), expires)),
            );
            return;
        }
        let origin = m.src;
        let q = &mut self.ifaces[iface].queue;
        let before = q.len();
        q.retain(|o| o.announce.is_none_or(|(src, _)| src != origin));
        self.metrics.announce_dropped += (before - q.len()) as u64;
        if origin == self.nodes_id(node) {
            self.metrics.announce_own += 1;
        } else {
            self.metrics.announce_relayed += 1;
        }
        self.broadcast(iface, bytes, Class::Control, Some((origin, expires)));
    }

    /// `node`'s id, also while its core is out for a step.
    fn nodes_id(&self, node: usize) -> NodeId {
        self.index
            .iter()
            .find(|(_, n)| **n == node)
            .map(|(id, _)| *id)
            .expect("every node has an id")
    }

    /// Send announce `bytes` from `origin` to stream neighbor `peer` of
    /// `node` ([`Env::announce_to`]): at once if its slot for `origin` is
    /// free, else in place of the one waiting there.
    fn announce_to(
        &mut self,
        node: usize,
        peer: NodeId,
        origin: NodeId,
        bytes: Vec<u8>,
        expires: Time,
    ) {
        let key = (node, peer, origin);
        if let Some(s) = self.slots.get_mut(&key)
            && s.busy
        {
            if s.next.replace((bytes, expires)).is_some() {
                self.metrics.announce_dropped += 1;
            }
            return;
        }
        if self.send_announce(node, peer, origin, bytes) {
            self.slots.insert(
                key,
                Slot {
                    busy: true,
                    next: None,
                },
            );
        } else {
            self.metrics.announce_dropped += 1;
        }
    }

    /// The announce in flight in `node`'s slot for (`peer`, `origin`) was
    /// answered: the one waiting behind it goes, unless it expired.
    fn announce_done(&mut self, node: usize, peer: NodeId, origin: NodeId) {
        let key = (node, peer, origin);
        let Some(s) = self.slots.get_mut(&key) else {
            return;
        };
        s.busy = false;
        match s.next.take() {
            Some((bytes, expires)) if expires > self.now => {
                if self.send_announce(node, peer, origin, bytes) {
                    self.slots.get_mut(&key).expect("present").busy = true;
                    return;
                }
                self.metrics.announce_dropped += 1;
            }
            Some(_) => self.metrics.announce_dropped += 1,
            None => {}
        }
        self.slots.remove(&key);
    }

    /// Send announce `bytes` from `origin` to `peer` over `node`'s cheapest
    /// stream link to it that is up, as a record that completes no
    /// attempt. Whether one was up.
    fn send_announce(&mut self, node: usize, peer: NodeId, origin: NodeId, bytes: Vec<u8>) -> bool {
        let p = self.node_by_id(peer);
        let Some(iface) = self
            .ifaces_to(node, p)
            .into_iter()
            .filter(|i| !self.is_datagram(*i) && Self::can_send(&self.ifaces, &self.pipes, *i))
            .min_by(|a, b| self.link_cost_ms(*a).total_cmp(&self.link_cost_ms(*b)))
        else {
            return false;
        };
        self.metrics.announce_records += 1;
        let sealed = self.seal(iface, bytes);
        for r in StreamCodec
            .encode(0, 0, 0, &[], &sealed)
            .expect("record within mtu")
        {
            let out = Out {
                bytes: r,
                class: Class::Control,
                round: None,
                attempt: None,
                feedback: false,
                limited_feedback: false,
                hello: false,
                reply: false,
                pong_to: None,
                announce: Some((origin, Time::MAX)),
            };
            self.enqueue_frame(iface, out, false);
        }
        true
    }

    /// Broadcast `msg` on datagram link `iface`, unacknowledged
    /// (`announce`: an announce from that origin, unsent after that time).
    fn broadcast(
        &mut self,
        iface: usize,
        msg: Vec<u8>,
        class: Class,
        announce: Option<(NodeId, Time)>,
    ) {
        let caps = self.ifaces[iface].caps;
        let room = LinkCaps {
            mtu: caps.mtu - self.mac_len(iface),
            ..caps
        };
        let hello = is_hello(&msg);
        let old_boot = self.ifaces[iface].arq.boot();
        match self.ifaces[iface].arq.start(room, Vec::new(), msg, class) {
            Started::Sent { frames, .. } => {
                for f in frames {
                    self.enqueue_frame(
                        iface,
                        Out {
                            bytes: f,
                            class,
                            round: None,
                            attempt: None,
                            feedback: false,
                            limited_feedback: false,
                            hello,
                            reply: false,
                            pong_to: None,
                            announce,
                        },
                        false,
                    );
                }
                let boot = self.ifaces[iface].arq.boot();
                if boot != old_boot {
                    self.schedule(self.now, Ev::EpochHello { iface, boot });
                }
            }
            Started::TooLarge => self.metrics.core.queue_drops += 1,
            Started::Backlogged => unreachable!("broadcasts are never backlogged"),
        }
    }

    /// The scheduler's request for `msg` (its age current at `now`) to
    /// neighbor `a`.
    fn sched_request(
        a: Addr,
        msg: &[u8],
        compact: Option<(NodeId, GroupTag)>,
        now: Time,
    ) -> Request<Addr> {
        driver::request_hydrated(a, &Modelled, None, msg.to_vec(), compact, now)
            .expect("the core transmits messages it encoded")
    }

    /// [`Env::would_refuse`]: what the scheduler of `iface`'s node would
    /// refuse.
    fn would_refuse(
        &self,
        iface: usize,
        rx: &[Addr],
        msg: &[u8],
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        let s = &self.queues[self.ifaces[iface].node].sched;
        rx.iter()
            .filter_map(|a| {
                let r = s
                    .would_admit(&Self::sched_request(*a, msg, compact, self.now))
                    .expect("the simulator's requests are well formed");
                driver::tx_refusal(r).map(|w| (*a, w))
            })
            .collect()
    }

    /// [`Env::transmit`]: ask the scheduler of `iface`'s node to send `msg`
    /// to each of `rx`; the receivers whose queue refused it, and why. The
    /// entries are the neighbors', not `iface`'s: each goes out over the
    /// interface that is its neighbor's path when it is sent.
    fn transmit(
        &mut self,
        iface: usize,
        rx: Vec<Addr>,
        msg: Vec<u8>,
        class: Class,
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        let now = self.now;
        let node = self.ifaces[iface].node;
        let mut refused = Vec::new();
        if msg.first().map(|b| b & 0x0f) == Some(Kind::SeqnoRequest as u8) {
            self.metrics.seqno_requests += rx.len() as u64;
        }
        for a in rx {
            // Whichever interface reaches the neighbor may be the one to
            // send it.
            self.dirty.extend(self.ifaces_to(node, node_of(a)));
            let q = &mut self.queues[node];
            let req = Self::sched_request(a, &msg, compact, now);
            let join = match (req.kind, req.stream) {
                (SchedKind::Join, Stream::Group(tag)) => Some(tag),
                _ => None,
            };
            let admitted = q
                .sched
                .admit(req, now)
                .expect("the simulator's requests are well formed");
            if let Admission::Queued(id) = admitted {
                q.class_of.insert(id, class);
            }
            let Some(why) = driver::tx_refusal(admitted) else {
                continue;
            };
            self.metrics.core.queue_drops += 1;
            if let (Admission::Refused(Quota::ControlGroups), Some(tag)) = (admitted, join) {
                q.refused_joins.entry(a).or_default().insert(tag);
            }
            refused.push((a, why));
        }
        self.dirty.insert(iface);
        refused
    }

    /// Keys of messages queued or in flight from `node` to neighbor `peer`.
    fn in_flight_to(&self, node: usize, peer: NodeId) -> BTreeSet<MsgKey> {
        let a = addr_of(self.node_by_id(peer));
        self.queues[node].sched.in_flight_to(&a)
    }

    /// Class of the transfer `seq` that `src` is sending us on `iface`'s
    /// medium (simulator-side lookup for cost accounting).
    fn sender_class(&self, iface: usize, src: Addr, seq: u16) -> Option<Class> {
        let sender = self.sender_iface(iface, src).ok()?;
        self.ifaces[sender].arq.tag(seq)
    }

    fn on_datagram(&mut self, iface: usize, bytes: &[u8]) -> Result<()> {
        let tag_len = self.tag_len(iface);
        let Some((plain, tag)) = link::auth::decrypt_unverified(&LINK_KEY, tag_len, bytes) else {
            self.metrics.core.malformed += 1;
            return Ok(());
        };
        match plain.first().copied() {
            Some(REPLY_BYTE) => return self.on_reply(iface, &plain, tag),
            Some(PROBE_BYTE) => return self.on_probe(iface, &plain, tag),
            Some(PONG_BYTE) => return self.on_pong(iface, &plain, tag),
            _ => {}
        }
        if !link::auth::verify_tag(&LINK_KEY, tag_len, &plain, tag) {
            self.metrics.core.malformed += 1;
            return Ok(());
        }
        let Ok(frame) = Frame::decode(&plain) else {
            self.metrics.core.malformed += 1;
            return Ok(());
        };
        let src = frame.src();
        // From a bound address, or a broadcast, which may be a LinkHello's
        // (spec/link.md, Unbound addresses, Earlier boot epochs): data from
        // a boot epoch different from the binding's is taken as if the
        // address were unbound. Anything else from an unbound address is
        // dropped once whole. A broadcast gets no feedback.
        if !self.ifaces[iface].neighbors.takes(&frame) {
            self.metrics.rx_unbound += 1;
            return Ok(());
        }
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
            && self.ifaces[iface]
                .neighbors
                .is_replayed_seq(*src, *boot, *seq)
            && !self.ifaces[iface]
                .arq
                .reassembly()
                .completed(*src, *boot, *seq, *total)
            && !self.ifaces[iface]
                .arq
                .reassembly()
                .has_partial(*src, *boot, *seq, *total)
        {
            self.metrics.rx_unbound += 1;
            return Ok(());
        }
        if let Frame::Data {
            idx: 0, rx, chunk, ..
        } = &frame
            && !rx.is_empty()
            && is_hello(chunk)
        {
            self.metrics.rx_unbound += 1;
            return Ok(());
        }
        let is_bound = match &frame {
            Frame::Data { src, boot, .. } => self.ifaces[iface]
                .neighbors
                .data_from(*src, *boot)
                .is_some(),
            _ => true,
        };
        if !is_bound
            && let Frame::Data {
                idx, total, chunk, ..
            } = &frame
            && (*total > link::MAX_UNBOUND_TOTAL || (*idx == 0 && !is_hello(chunk)))
        {
            self.metrics.rx_unbound += 1;
            return Ok(());
        }
        let (boot, seq) = match &frame {
            Frame::Data { boot, seq, .. }
            | Frame::Ack { boot, seq, .. }
            | Frame::Nack { boot, seq, .. } => (*boot, *seq),
            _ => unreachable!("pair-authenticated frame handled before medium-key decoding"),
        };
        let timing = self.timing(iface);
        // Accounting only (not protocol): charge our ACK to the class of
        // the sender's transfer.
        let ack_class = match &frame {
            Frame::Data { seq, rx, .. } if !rx.is_empty() => {
                self.sender_class(iface, src, *seq).map(ack_class_for)
            }
            _ => None,
        };
        let (left, chunk_matches) = match &frame {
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
                self.ifaces[iface]
                    .arq
                    .reassembly()
                    .chunk_matches(*src, *boot, *seq, *total, *idx, chunk),
            ),
            _ => (0, false),
        };
        let answer = matches!(frame, Frame::Ack { .. } | Frame::Nack { .. });
        let now = self.now;
        let rng = &mut self.rng;
        let got = self.ifaces[iface].arq.on_frame_checked(
            now,
            frame,
            &timing,
            ack_class,
            is_bound,
            |floor| rng.random_range(0..=floor),
        );
        match got {
            Received::Answered(src) => {
                let peer = self.ifaces[iface]
                    .waiting
                    .get(&((boot, seq), src))
                    .map(|w| w.peer);
                if peer.is_some() && self.bound_at(iface, src) == peer {
                    self.heard_us(iface, src)?;
                    self.neighbor_seen(iface, src)?;
                }
                self.settle_if_answered(iface)?;
            }
            Received::Nothing if answer => self.settle_if_answered(iface)?,
            Received::Nothing | Received::Broadcast(None) => {}
            // A LinkHello, or an announce from a bound neighbor (from an
            // unbound one only a LinkHello is taken): no reply either way.
            Received::Broadcast(Some(m)) => {
                self.deliver_datagram(iface, src, boot, seq, &m, false)?;
            }
            Received::Data { push, feedback, .. } => {
                if push == Push::Full {
                    self.metrics.reassembly_full += 1;
                    return Ok(());
                }
                if let Push::Complete(ref m) = push
                    && is_hello(m)
                {
                    self.metrics.rx_unbound += 1;
                    return Ok(());
                }
                let i = &mut self.ifaces[iface];
                let mismatch = push == Push::Duplicate
                    && !chunk_matches
                    && i.arq.reassembly().completed(src, boot, seq, feedback.total);
                if !mismatch {
                    let waiting = i.queue.iter().any(|o| !o.feedback);
                    i.receive_window
                        .observe(now, (src, boot, seq), left, feedback.hold, waiting);
                }
                let matched = match push {
                    Push::Complete(m) => {
                        self.ifaces[iface]
                            .answered
                            .remove(&(src, boot, seq, feedback.total));
                        self.cache_capability(iface, &m);
                        if let Some(outcome) =
                            self.deliver_datagram(iface, src, boot, seq, &m, true)?
                            && !is_hello(&m)
                        {
                            self.send_reply(
                                iface,
                                src,
                                (boot, seq),
                                feedback.total,
                                MessageDigest::of(&m),
                                outcome,
                                ack_class.unwrap_or(Class::Control),
                            );
                        }
                        true
                    }
                    Push::Duplicate => chunk_matches,
                    Push::Partial => false,
                    Push::Full => unreachable!("handled above"),
                };
                self.schedule(
                    self.now + feedback.after,
                    Ev::Feedback {
                        iface,
                        from: feedback.from,
                        boot: feedback.boot,
                        seq: feedback.seq,
                        total: feedback.total,
                        epoch: feedback.epoch,
                        matched,
                        repeat: feedback.repeat || mismatch,
                    },
                );
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn feedback(
        &mut self,
        iface: usize,
        from: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        epoch: u64,
        matched: bool,
        repeat: bool,
    ) -> Result<()> {
        let node = self.ifaces[iface].node;
        if !self.nodes[node].up {
            // A slot dropped while the interface is stopped is no longer
            // pending (as the radio driver's resume has it): a retry of the
            // transfer schedules feedback again.
            self.ifaces[iface].arq.cancel_feedback(from, boot, seq);
            return Ok(());
        }
        let now = self.now;
        let Some(fb) = self.ifaces[iface]
            .arq
            .feedback(now, from, boot, seq, total, epoch)
        else {
            return Ok(());
        };
        let limited = repeat || matches!(fb, Feedback::Nack { .. });
        let (bytes, class, sealed) = match fb {
            Feedback::Ack { frame, tag } => {
                let class = tag.unwrap_or(Class::Control);
                let xfer = (from, boot, seq, total);
                let reply = matched
                    .then(|| self.ifaces[iface].answered.entry(xfer).or_default().clone())
                    .flatten();
                match reply {
                    Some(bytes) => {
                        self.metrics.replies += 1;
                        (bytes, class, true)
                    }
                    None => {
                        self.metrics.acks += 1;
                        (frame, class, false)
                    }
                }
            }
            Feedback::Suppressed => {
                self.metrics.nacks_suppressed += 1;
                return Ok(());
            }
            Feedback::Nack { frame } => {
                self.metrics.nacks += 1;
                (frame, Class::Control, false)
            }
        };
        if limited && self.ifaces[iface].retry_duty.enabled() {
            let i = &self.ifaces[iface];
            let tag = if sealed {
                0
            } else {
                self.tag_len(iface).bytes()
            };
            let dur = self.airtime(bytes.len() + tag + i.caps.overhead);
            if i.retry_duty.wait_until(now, dur).is_some()
                || i.duty.wait_until(now, dur).is_some()
                || i.queue.iter().any(|o| o.limited_feedback)
            {
                return Ok(());
            }
        }
        let out = Out {
            bytes,
            class,
            round: None,
            attempt: None,
            feedback: true,
            limited_feedback: limited,
            hello: false,
            reply: sealed,
            pong_to: None,
            announce: None,
        };
        if sealed {
            self.enqueue_sealed(iface, out, true);
        } else {
            self.enqueue_frame(iface, out, true);
        }
        Ok(())
    }

    fn sender_eval(&mut self, iface: usize, seq: u16, round: u32) -> Result<()> {
        let (absent_rounds, round_cap) = (self.cfg.absent_rounds, self.cfg.round_cap);
        let Some(boot) = self.ifaces[iface].arq.transfer_boot(seq) else {
            return Ok(());
        };
        let Some(e) = self.ifaces[iface]
            .arq
            .evaluate(seq, round, absent_rounds, round_cap)
        else {
            return Ok(());
        };
        // Settled early, a round must not be settled again by its timer.
        ensure!(
            self.ifaces[iface].last_settled != Some((boot, seq, round)),
            "round {round} of transfer {seq} settled twice"
        );
        self.ifaces[iface].last_settled = Some((boot, seq, round));
        if self.ifaces[iface]
            .round
            .is_some_and(|s| s.seq == seq && s.round == round)
        {
            self.ifaces[iface].round = None;
        }
        self.metrics.hop_rx_completed += e.completed.len() as u64;
        self.metrics.hop_rx_failed += e.failed.len() as u64;
        // An ACK says only that the receiver reassembled it: the hop
        // outcome is its Reply, taken while the transfer is in flight to
        // it and for the reply wait after its ACK.
        // The absent receivers whose Reply hadn't come: those count a
        // silent give-up, once their give-ups are reported. A receiver
        // whose Reply came was heard to hear us, and stays up.
        let silent: Vec<(Addr, NodeId)> = e
            .absent
            .iter()
            .filter_map(|&a| {
                self.ifaces[iface]
                    .waiting
                    .get(&((boot, seq), a))
                    .map(|w| (a, w.peer))
            })
            .collect();
        let reply_wait = us(self.cfg.reply_wait_s * 1000.0);
        for a in e.completed {
            self.transfer_attempt(iface, seq, a)?;
            let key = ((boot, seq), a);
            if self.ifaces[iface].waiting.contains_key(&key) {
                self.schedule(self.now + reply_wait, Ev::ReplyWait { iface, key });
            }
        }
        // Given up on: lost, as with no reply (spec/net.md, Custody).
        for a in e.failed {
            self.transfer_attempt(iface, seq, a)?;
            if self.ifaces[iface].waiting.contains_key(&((boot, seq), a)) {
                self.metrics.hop_gave_up += 1;
            }
            let lost = Reply::Lost {
                connection_replaced: false,
            };
            self.end_waiting(iface, (boot, seq), a, lost)?;
        }
        // A receiver silent through its absent rounds counts a silent
        // give-up; the DOWN_AFTER-th in a row puts its binding down
        // (spec/link.md, Sending, "Giving up"; one given up on only at the
        // round cap, while answering, isn't absent). Verify the address still
        // belongs to the absent peer so an address rebinding mid-transfer
        // cannot penalize the new peer (`I4`).
        let mut any_absent_bound = false;
        for (a, absent_peer) in silent {
            if self.bound_at(iface, a) == Some(absent_peer) {
                any_absent_bound = true;
                if self.ifaces[iface].neighbors.gave_up_silent(a) {
                    self.metrics.downs += 1;
                    self.link_down(iface, a, absent_peer, false)?;
                }
            }
        }
        // A bound receiver silent through its absent rounds may not have
        // bound this node (reset 3), after the give-ups and downs.
        if any_absent_bound {
            self.reset_hellos(iface);
        }
        if e.finished {
            ensure!(
                self.ifaces[iface]
                    .transfers
                    .remove(&seq)
                    .is_some_and(|rx| rx.is_empty()),
                "transfer {seq} finished with receivers left"
            );
            // The interface is free for the next transfer.
            self.dirty.insert(iface);
            return Ok(());
        }
        // The transfer moves to its next round now (so the evaluation
        // timer of the round just settled finds nothing to do).
        let Some(r) = self.ifaces[iface].arq.next_round(seq) else {
            return Ok(());
        };
        // Retransmissions of data are Repair; other classes keep their own.
        let class = match e.tag {
            Class::Data => Class::Repair,
            c => c,
        };
        self.enqueue_round(iface, seq, r.round, r.frames, class);
        Ok(())
    }

    /// Take receiver `a`'s attempt out of transfer `seq`.
    fn transfer_attempt(&mut self, iface: usize, seq: u16, a: Addr) -> Result<AttemptId> {
        self.ifaces[iface]
            .transfers
            .get_mut(&seq)
            .and_then(|rx| rx.remove(&a))
            .ok_or_else(|| anyhow!("transfer {seq} has no attempt for {a}"))
    }

    // ---- nodes up/down -------------------------------------------------------

    /// Take `node` down, or bring it back up: a restart, as the daemon's
    /// (`restart_core`), at its datagram links' next boot epoch.
    pub fn set_node_up(&mut self, node: usize, up: bool) -> Result<()> {
        self.node_up(node, up)?;
        self.settle()
    }

    fn node_up(&mut self, node: usize, up: bool) -> Result<()> {
        if self.nodes[node].up == up {
            return Ok(());
        }
        self.nodes[node].up = up;
        self.nodes[node].up_since = self.now;
        if up {
            self.restart_core(node)?;
        }
        let ifaces = self.node_ifaces[node].clone();
        // A restarted node's datagram links start afresh, as a real node's
        // do: the next boot epoch, no bindings, then its LinkHello (a
        // pipe's when it comes up with its other end).
        if up {
            for &i in &ifaces {
                if self.is_datagram(i) {
                    self.restart_datagram(i)?;
                }
            }
        }
        for &i in &ifaces {
            match self.ifaces[i].kind {
                IfKind::Pipe { pipe, .. } => self.refresh_pipe(pipe)?,
                IfKind::Radio if up => {
                    // Drop any attempt chain left from before the outage.
                    self.ifaces[i].mac_epoch += 1;
                    self.ifaces[i].mac = Mac::Idle;
                    self.kick(i);
                    self.dirty.insert(i);
                }
                IfKind::Radio => self.abort_datagram(i)?,
            }
        }
        // Going down, nothing it waits for a reply to gets one.
        if !up {
            for &i in &ifaces {
                if self.is_datagram(i) {
                    self.lose_waiting(i)?;
                }
            }
        }
        Ok(())
    }

    /// `node` restarts: its core is loaded from what it persisted, as the
    /// daemon's is (spec/delivery.md §4): every row stays, and what is
    /// volatile (paths, the route table, its own announce, routes, when
    /// neighbors were heard) starts empty. Then, as the daemon starts: its
    /// subscriptions restored, its stream links known, and its announce
    /// (which goes to each link as it comes up).
    fn restart_core(&mut self, node: usize) -> Result<()> {
        let old = &mut self.nodes[node];
        let mut n = NetNode::new(old.name.clone(), old.id);
        n.up = old.up;
        n.up_since = old.up_since;
        n.subs = std::mem::take(&mut old.subs);
        n.publish = std::mem::take(&mut old.publish);
        n.seen = std::mem::take(&mut old.seen);
        n.trees = std::mem::take(&mut old.trees);
        n.refresh_scheduled = old.refresh_scheduled;
        n.retention = std::mem::take(&mut old.retention);
        n.verified = std::mem::take(&mut old.verified);
        n.verified_pubs = std::mem::take(&mut old.verified_pubs);
        n.revoked = std::mem::take(&mut old.revoked);
        n.net_revoked = std::mem::take(&mut old.net_revoked);
        n.cap_sent = std::mem::take(&mut old.cap_sent);
        self.nodes[node] = n;
        self.stream_paths_known(node)?;
        // Branches and cached capabilities of peers that are no neighbor
        // (no stream link, and never bound on radio) go, as at the
        // daemon's start; its radio neighbors keep theirs.
        let neighbors: BTreeSet<NodeId> = self.nodes[node]
            .paths
            .keys()
            .chain(&self.radio_peers[node])
            .copied()
            .collect();
        // Its announce slots went with its connections.
        let before = self.slots.len();
        self.slots.retain(|(n, _, _), _| *n != node);
        self.metrics.announce_dropped += (before - self.slots.len()) as u64;
        let gone: BTreeSet<NodeId> = {
            let n = &self.nodes[node];
            n.trees
                .values()
                .flat_map(|t| t.down.keys().chain(t.up.iter()))
                .chain(n.cap_sent.iter().map(|(p, _)| p))
                .copied()
                .filter(|p| !neighbors.contains(p))
                .collect()
        };
        self.with_node(node, |n, env| {
            for peer in gone {
                n.drop_branches(env, peer)?;
                n.forget_caps(peer);
            }
            n.restore_subscriptions(env)?;
            n.routes_changed(env)?;
            n.announce(env)
        })
    }

    /// `node`'s radio interface stops, or starts again, while the node
    /// keeps running (spec/link.md, Stopping and starting an interface),
    /// for a node whose only interface is its radio.
    ///
    /// Stopped: its attempts in flight end as lost hops and it sends and
    /// hears nothing; its core forgets the path of each bound neighbor, so
    /// routes through them go, while offers, branches and what is owed
    /// stay. The link keeps its bindings, its boot epoch and its sequence
    /// counter.
    ///
    /// Started again, it resumes: the kept bindings are up and heard now,
    /// each link comes up, and its LinkHello timer starts as at any start
    /// (reset 1). Its neighbors see no restart.
    ///
    /// The simulator stops the node's sweeps too while its interface is
    /// stopped (one `up` flag gates both): a real node's keep running.
    pub fn set_iface_up(&mut self, node: usize, up: bool) -> Result<()> {
        ensure!(
            self.node_ifaces[node].len() == 1,
            "an interface stop is modelled for a node with only its radio"
        );
        let iface = self
            .radio_iface(node)
            .ok_or_else(|| anyhow!("not a radio node"))?;
        if self.nodes[node].up == up {
            return Ok(());
        }
        let bound: Vec<(Addr, NodeId)> = self.ifaces[iface]
            .neighbors
            .iter()
            .map(|(a, n)| (a, NodeId(n.peer.0)))
            .collect();
        if !up {
            self.node_up(node, false)?;
            for (a, peer) in bound {
                self.with_node(node, |n, env| {
                    n.path_forget(env, peer, (iface, a))?;
                    n.neighbor_changed(env, peer)
                })?;
            }
            return self.settle();
        }
        self.nodes[node].up = true;
        self.nodes[node].up_since = self.now;
        let i = &mut self.ifaces[iface];
        (i.round, i.last_settled) = (None, None);
        i.neighbors.resume(self.now);
        // Drop any attempt chain left from before the stop.
        i.mac_epoch += 1;
        i.mac = Mac::Idle;
        self.start_hellos(iface);
        for (a, peer) in bound {
            self.link_up(iface, a, peer)?;
        }
        self.kick(iface);
        self.dirty.insert(iface);
        self.settle()
    }

    pub fn schedule_node_up(&mut self, at: Time, node: usize, up: bool) {
        self.schedule(at, Ev::NodeUp { node, up });
    }

    // ---- network layer --------------------------------------------------------

    /// Run a [`NetNode`] entry point for `node` with this world as its
    /// [`Env`]. The node is taken out of `nodes` for the call (no effect
    /// reaches back into it).
    fn with_node<R>(&mut self, node: usize, f: impl FnOnce(&mut NetNode, &mut Ctx<'_>) -> R) -> R {
        let placeholder = NetNode::new(String::new(), self.nodes[node].id);
        let mut n = std::mem::replace(&mut self.nodes[node], placeholder);
        let key = ModelledKey(n.id);
        let r = f(&mut n, &mut Ctx { w: self, node, key });
        self.nodes[node] = n;
        r
    }

    /// A subscribe capability for `node` on the group of admin `admin`
    /// (nonce 1, policy version 1).
    pub fn subscribe_cap(&self, admin: usize, node: usize) -> Capability {
        Capability::issue(
            self.nodes[admin].id,
            1,
            self.nodes[node].id,
            Right::Subscribe,
        )
    }

    /// Give `node` the capability to publish to `tag`.
    pub fn grant_publish(&mut self, node: usize, cap: Capability) {
        self.nodes[node].grant_publish(cap);
    }

    /// Subscribe `node` to `tag`, whose tree is rooted at node `rp` (the
    /// group admin). The join travels hop by hop toward `rp` and stops at
    /// the first router already on the tree; it is refreshed every
    /// `sub_refresh_s`. Every join carries a subscribe capability: `cap`
    /// on the member's own join, or one from below on a router join.
    /// Without `cap`, `node` joins only as a router for others.
    pub fn subscribe(
        &mut self,
        node: usize,
        tag: GroupTag,
        roots: &[usize],
        cap: Option<Capability>,
    ) -> Result<()> {
        ensure!(!roots.is_empty(), "a group needs at least one root");
        let roots: Vec<NodeId> = roots.iter().map(|r| self.nodes[*r].id).collect();
        self.with_node(node, |n, env| n.subscribe(env, tag, roots, cap))?;
        self.settle()
    }

    /// Originate a group message from `node`. A send the node refuses (no
    /// branch has room) fails with [`mesh_core::SendRefused`].
    pub fn send_group(&mut self, node: usize, tag: GroupTag, payload: Vec<u8>) -> Result<MsgId> {
        let id = self.with_node(node, |n, env| n.send_group(env, tag, payload))?;
        self.settle()?;
        Ok(id)
    }

    /// Originate a unicast message from `node` to `dest` (refused as
    /// [`World::send_group`] is).
    pub fn send_unicast(&mut self, node: usize, dest: NodeId, payload: Vec<u8>) -> Result<MsgId> {
        // Settled whether or not the send is refused: a refusal can queue a
        // seqno request.
        let id = self.with_node(node, |n, env| n.send_unicast(env, dest, payload));
        self.settle()?;
        id
    }

    /// The group admin at `node` revokes `subject`'s `rights` up to policy
    /// `version`. Applied locally, then disseminated on the group tree as
    /// security traffic; every router keeps it and hands it to branches
    /// that join later.
    pub fn revoke(
        &mut self,
        node: usize,
        tag: GroupTag,
        subject: NodeId,
        rights: &[Right],
        version: u32,
    ) -> Result<MsgId> {
        // Simulated groups use nonce 1.
        let id = self.with_node(node, |n, env| {
            n.revoke(env, tag, 1, subject, rights, version)
        })?;
        self.settle()?;
        Ok(id)
    }

    /// (node, subject, version, time) each time a node first applied a
    /// revocation.
    pub fn revocation_log(&self) -> &[(usize, NodeId, u32, Time)] {
        &self.revocation_log
    }

    /// Test hook: `node` admits and forwards unauthorized traffic.
    pub fn set_malicious(&mut self, node: usize) {
        self.malicious.insert(node);
    }

    fn deliver_net(&mut self, iface: usize, from: Addr, bytes: &[u8]) -> Result<IngressOutcome> {
        let node = self.ifaces[iface].node;
        let peer = self.nodes[node_of(from)].id;
        self.with_node(node, |n, env| {
            let o = n.deliver_net(env, peer, bytes)?;
            if o == IngressOutcome::Rejected(Refusal::Revoked) {
                n.answer_revoked_join(env, peer, bytes)?;
            }
            Ok(o)
        })
    }

    fn cache_capability(&mut self, iface: usize, msg: &[u8]) {
        let node = self.ifaces[iface].node;
        self.with_node(node, |n, env| n.cache_capability(env, msg))
    }

    /// A frame from neighbor `addr` on `iface`: it is heard. On a datagram
    /// link only a bound address is a neighbor.
    fn neighbor_seen(&mut self, iface: usize, addr: Addr) -> Result<()> {
        let node = self.ifaces[iface].node;
        let peer = if self.is_datagram(iface) {
            match self.bound_at(iface, addr) {
                Some(p) => p,
                None => return Ok(()),
            }
        } else {
            self.nodes[node_of(addr)].id
        };
        self.with_node(node, |n, env| n.neighbor_heard(env, peer))?;
        Ok(())
    }

    /// The neighbor at `addr` on datagram link `iface` proved it hears
    /// this interface: a down binding there comes up again.
    fn heard_us(&mut self, iface: usize, addr: Addr) -> Result<()> {
        if self.ifaces[iface].neighbors.heard_us(addr, self.now) {
            self.metrics.revivals += 1;
            let peer = self.bound_at(iface, addr).expect("bound");
            self.link_up(iface, addr, peer)?;
        }
        Ok(())
    }

    fn sweep(&mut self) -> Result<()> {
        let now = self.now;
        for node in 0..self.nodes.len() {
            if !self.nodes[node].up {
                continue;
            }
            self.with_node(node, |n, env| {
                n.sweep(env);
                n.sweep_routes(env)
            })?;
        }
        let horizon = now.saturating_sub(30 * SEC);
        self.radio_txs.retain(|_, t| t.end >= horizon);
        for i in &mut self.ifaces {
            i.arq
                .prune_split(now.saturating_sub(600 * SEC), now.saturating_sub(60 * SEC));
            let held = i.arq.reassembly();
            i.answered
                .retain(|(s, b, q, t), _| held.get(*s, *b, *q, *t).is_some());
        }
        // Expire what the schedulers hold.
        self.dirty.extend(0..self.ifaces.len());
        Ok(())
    }

    // ---- inspection for tests -------------------------------------------------

    /// Every radio transmission so far, per node: (start, duration).
    pub fn airlog(&self, node: usize) -> Vec<(Time, Time)> {
        self.radio_iface(node)
            .map(|i| self.ifaces[i].airlog.clone())
            .unwrap_or_default()
    }

    /// Next node toward `dest` by unicast route, whether or not a link to
    /// it is up (or, on a datagram link, bound yet).
    pub fn route_next(&self, node: usize, dest: NodeId) -> Option<usize> {
        Some(self.node_by_id(*self.nodes[node].routes.get(&dest)?))
    }

    /// Next hop node toward `dest` by unicast route: (node, over a pipe).
    pub fn next_hop(&self, node: usize, dest: NodeId) -> Option<(usize, bool)> {
        let next = *self.nodes[node].routes.get(&dest)?;
        let (i, _) = self.nodes[node].path_to(next)?;
        Some((
            self.node_by_id(next),
            matches!(self.ifaces[i].kind, IfKind::Pipe { .. }),
        ))
    }

    /// Neighbors of `node` on `tag`'s tree: (node, reached over a pipe).
    pub fn tree_neighbors(&self, node: usize, tag: GroupTag) -> Vec<(usize, bool)> {
        let mut v: Vec<NodeId> = self.nodes[node]
            .trees
            .get(&tag)
            .map(|t| {
                t.down
                    .iter()
                    .filter(|(_, e)| **e >= self.now)
                    .map(|(k, _)| *k)
                    .collect()
            })
            .unwrap_or_default();
        v.extend(self.nodes[node].upstream(tag));
        v.into_iter()
            .map(|p| {
                let pipe = self.nodes[node]
                    .path_to(p)
                    .is_some_and(|(i, _)| matches!(self.ifaces[i].kind, IfKind::Pipe { .. }));
                (self.node_by_id(p), pipe)
            })
            .collect()
    }

    pub fn duty(&self) -> Option<(f64, f64)> {
        self.cfg.duty
    }

    /// Radio transmissions only (test hook): start a raw frame now on
    /// `node`'s radio, bypassing the MAC (for collision tests).
    #[cfg(test)]
    fn raw_tx(&mut self, node: usize, len: usize) {
        let dur = self.airtime(len);
        let id = self.next_tx;
        self.next_tx += 1;
        let f = Frame::Data {
            src: addr_of(node),
            boot: 0,
            seq: id as u16,
            idx: 0,
            total: 2,
            left: 0,
            rx: Vec::new(),
            chunk: vec![0; len.saturating_sub(link::DATA_HEADER)],
        };
        let bytes = self.seal(self.radio_iface(node).unwrap(), f.encode());
        self.radio_txs.insert(
            id,
            RadioTx {
                node,
                start: self.now,
                end: self.now + dur,
                bytes,
            },
        );
        self.schedule(self.now + dur, Ev::RxEval { tx: id });
    }
}

/// The world as the [`Env`] of one node's network layer.
struct Ctx<'a> {
    w: &'a mut World,
    node: usize,
    key: ModelledKey,
}

impl Env for Ctx<'_> {
    fn now(&self) -> Time {
        self.w.now
    }

    fn config(&self) -> &Config {
        &self.w.cfg.core
    }

    fn rng(&mut self) -> &mut dyn RngCore {
        &mut self.w.rng
    }

    fn metrics(&mut self) -> &mut Metrics {
        &mut self.w.metrics.core
    }

    fn next_msg(&mut self) -> u64 {
        self.w.next_msg += 1;
        self.w.next_msg
    }

    fn transmit(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        self.w.transmit(link, rx, bytes, class, None)
    }

    fn transmit_compact(
        &mut self,
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        class: Class,
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        self.w.transmit(link, rx, bytes, class, compact)
    }

    fn would_refuse(&self, link: usize, rx: &[Addr], bytes: &[u8]) -> Vec<(Addr, TxRefusal)> {
        self.w.would_refuse(link, rx, bytes, None)
    }

    fn would_refuse_compact(
        &self,
        link: usize,
        rx: &[Addr],
        bytes: &[u8],
        compact: Option<(NodeId, GroupTag)>,
    ) -> Vec<(Addr, TxRefusal)> {
        self.w.would_refuse(link, rx, bytes, compact)
    }

    fn is_stream(&self, link: usize) -> bool {
        self.w.ifaces[link].caps.kind == link::LinkKind::Stream
    }

    fn airtime(&self, link: usize, len: usize) -> Time {
        match self.w.ifaces[link].kind {
            // A data frame with no receiver list, its tag and the radio's
            // own framing, as `World::broadcast` sends it.
            IfKind::Radio => self.w.airtime(
                link::DATA_HEADER + len + self.w.mac_len(link) + self.w.ifaces[link].caps.overhead,
            ),
            IfKind::Pipe { .. } => 0,
        }
    }

    fn in_flight_to(&self, peer: NodeId) -> BTreeSet<MsgKey> {
        self.w.in_flight_to(self.node, peer)
    }

    fn branch_closed(&mut self, peer: NodeId, tag: GroupTag) {
        let p = self.w.node_by_id(peer);
        self.w.queues[self.node]
            .sched
            .close_branch(&addr_of(p), tag);
        self.w.dirty.extend(self.w.ifaces_to(self.node, p));
    }

    fn revocations_evicted(&mut self, tag: GroupTag) {
        self.w.queues[self.node].sched.retire_revocations(tag);
        self.w
            .dirty
            .extend(self.w.node_ifaces[self.node].iter().copied());
    }

    fn schedule(&mut self, at: Time, timer: Timer) {
        let node = self.node;
        let ev = match timer {
            Timer::SubRefresh => Ev::SubRefresh { node },
            Timer::Rejoin(tag) => Ev::Rejoin { node, tag },
            Timer::Announce => Ev::Announce { node },
            Timer::PassOn { origin, link, seq } => Ev::PassOn {
                node,
                origin,
                link,
                seq,
            },
        };
        self.w.schedule(at, ev);
    }

    fn deliver(&mut self, id: MsgId, src: NodeId, _dest: Dest, payload: Vec<u8>, _expires: Time) {
        self.w.deliveries.push(Delivery {
            node: self.node,
            id,
            src,
            payload,
            at: self.w.now,
        });
    }

    fn revocation_applied(&mut self, subject: NodeId, version: u32) {
        self.w
            .revocation_log
            .push((self.node, subject, version, self.w.now));
    }

    /// Every simulated node belongs to one network, whose origination key
    /// is no node's ([`ORIGINATION`]). The simulator issues no network
    /// revocation.
    fn origination(&self) -> Option<[u8; 32]> {
        Some(self.w.origination)
    }

    fn bound(&mut self, link: usize, b: Bound) {
        self.w.bound.push((link, b));
    }

    fn broadcast(&mut self, link: usize, bytes: Vec<u8>, expires: Time) {
        self.w.broadcast_announce(self.node, link, bytes, expires);
    }

    fn announce_to(&mut self, peer: NodeId, origin: NodeId, bytes: Vec<u8>, expires: Time) {
        self.w.announce_to(self.node, peer, origin, bytes, expires);
    }

    /// The destinations of the unicast data queued for a neighbor, read
    /// from each entry's header as the daemon does.
    fn owed_unicast(&self) -> BTreeSet<NodeId> {
        self.w.queues[self.node]
            .sched
            .entries()
            .filter(|e| matches!(e.kind, SchedKind::Data) && !e.bytes.is_empty())
            .filter_map(|e| match NetMessage::dest_of(&e.bytes) {
                Some(Dest::Node(d)) => Some(d),
                _ => None,
            })
            .collect()
    }

    fn crypto(&self) -> &dyn Crypto {
        &Modelled
    }

    fn signer(&self) -> &dyn Signer {
        &self.key
    }

    fn admit_unauthorized(&self) -> bool {
        self.w.malicious.contains(&self.node)
    }
}

/// Largest airtime inside any window of `window` (checked at every
/// transmission end).
pub fn window_max(log: &[(Time, Time)], window: Time) -> Time {
    log.iter()
        .map(|&(s, d)| {
            let end = s + d;
            let start = end.saturating_sub(window);
            log.iter()
                .map(|&(s2, d2)| (s2 + d2).min(end).saturating_sub(s2.max(start)))
                .sum()
        })
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn radio(name: &str) -> NodeSpec {
        NodeSpec {
            name: name.into(),
            radio: Some(lora::RNODE_SF9),
        }
    }

    fn three_in_a_row() -> Topology {
        // a - b - c: a and c are hidden from each other.
        Topology {
            nodes: vec![radio("a"), radio("b"), radio("c")],
            hears: vec![(0, 1, 0.0), (1, 2, 0.0)],
            pipes: vec![],
        }
    }

    /// `w` once every datagram interface whose link is up has bound all
    /// its neighbors through their LinkHellos and every route table has
    /// converged, with the counters, air logs
    /// and duty budgets reset: what a test measures comes after.
    fn bound(mut w: World) -> World {
        let all = |w: &World| {
            (0..w.ifaces.len())
                .filter(|i| w.is_datagram(*i) && World::can_send(&w.ifaces, &w.pipes, *i))
                .all(|i| {
                    w.neighbors_on(i)
                        .iter()
                        .all(|a| w.ifaces[i].neighbors.get(*a).is_some())
                })
        };
        while !all(&w) || !w.converged() {
            assert!(
                w.now() < 4 * 3600 * SEC,
                "never bound and converged: bound {}",
                all(&w)
            );
            let t = w.now() + 30 * SEC;
            w.run_until(t).unwrap();
        }
        w.metrics = SimMetrics {
            per_node_air_us: vec![[0; CLASSES]; w.nodes.len()],
            per_node_announce_us: vec![0; w.nodes.len()],
            ..SimMetrics::default()
        };
        for i in &mut w.ifaces {
            i.airlog.clear();
        }
        w
    }

    fn partials(w: &World, node: usize) -> usize {
        let i = w.radio_iface(node).unwrap();
        w.ifaces[i].arq.reassembly().used()
    }

    #[test]
    fn airtime_matches_profile() {
        let w = World::new(&three_in_a_row(), SimConfig::default()).unwrap();
        assert_eq!(w.airtime(100), us(lora::RNODE_SF9.airtime_ms(100)));
    }

    #[test]
    fn hidden_terminal_collides_at_common_receiver() {
        let mut w = bound(World::new(&three_in_a_row(), SimConfig::default()).unwrap());
        w.raw_tx(0, 100);
        w.raw_tx(2, 100);
        let t = w.now() + 10 * SEC;
        w.run_until(t).unwrap();
        assert_eq!(w.metrics.collisions, 2, "b loses both frames");
        assert_eq!(partials(&w, 1), 0);
    }

    #[test]
    fn lone_frame_is_received() {
        let mut w = bound(World::new(&three_in_a_row(), SimConfig::default()).unwrap());
        w.raw_tx(0, 100);
        let t = w.now() + 10 * SEC;
        w.run_until(t).unwrap();
        assert_eq!(w.metrics.collisions, 0);
        assert!(partials(&w, 1) > 0, "b stored the fragment");
    }

    #[test]
    fn half_duplex_misses_while_transmitting() {
        let mut w = bound(World::new(&three_in_a_row(), SimConfig::default()).unwrap());
        w.raw_tx(0, 100);
        w.raw_tx(1, 100);
        let t = w.now() + 10 * SEC;
        w.run_until(t).unwrap();
        assert_eq!(
            w.metrics.half_duplex_misses, 2,
            "a and b each miss the other"
        );
    }

    #[test]
    fn csma_defers_on_carrier() {
        let mut w = bound(World::new(&three_in_a_row(), SimConfig::default()).unwrap());
        let t0 = w.now();
        w.raw_tx(0, 200);
        // b wants to send while a is on air: it must wait, so no collision
        // at a or c from b.
        let i = w.radio_iface(1).unwrap();
        w.broadcast(i, vec![1; 50], Class::Control, None);
        w.run_until(t0 + 30 * SEC).unwrap();
        let b_log = w.airlog(1);
        assert_eq!(b_log.len(), 1);
        assert!(
            b_log[0].0 >= t0 + w.airtime(200),
            "b started after a finished"
        );
        assert_eq!(w.metrics.collisions, 0);
    }

    #[test]
    fn lossless_multi_frame_needs_no_repair() {
        // a -> b unicast of 600 B (3 frames), lossless, nobody hidden.
        let topo = Topology {
            nodes: vec![radio("a"), radio("b")],
            hears: vec![(0, 1, 0.0)],
            pipes: vec![],
        };
        let mut w = bound(World::new(&topo, SimConfig::default()).unwrap());
        let c = w.node_id(1);
        for k in 0..20u8 {
            w.send_unicast(0, c, vec![k; 600]).unwrap();
        }
        let t = w.now() + 3600 * SEC;
        w.run_until(t).unwrap();
        assert_eq!(w.take_deliveries().len(), 20);
        // Only a LinkHello broadcast between a burst's frames (the receiver
        // waits out one frame's gap, not a hello's) can cost a NACK.
        let m = &w.metrics;
        assert!(m.nacks <= m.link_hellos, "{m:?}");
        assert!(
            m.radio_frames[Class::Repair as usize] <= 3 * m.nacks,
            "{m:?}"
        );
    }

    #[test]
    fn returning_member_rejoins() {
        let mut w = World::new(&three_in_a_row(), SimConfig::default()).unwrap();
        let tag = GroupTag::derive(&crate::ids::public_key(w.node_id(0)), 1);
        for n in 0..3 {
            w.subscribe(n, tag, &[0], Some(w.subscribe_cap(0, n)))
                .unwrap();
        }
        w.run_until(300 * SEC).unwrap();
        w.set_node_up(2, false).unwrap();
        // Traffic while c is away makes b put its binding down.
        for k in 0..3u8 {
            w.send_group(0, tag, vec![k; 50]).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
        }
        w.set_node_up(2, true).unwrap();
        let t = w.now() + 60 * SEC;
        w.run_until(t).unwrap();
        w.take_deliveries();
        for k in 10..20u8 {
            w.send_group(0, tag, vec![k; 50]).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
        }
        // (What c missed while away may arrive meanwhile too.)
        let to_c: BTreeSet<u8> = w
            .take_deliveries()
            .iter()
            .filter(|d| d.node == 2 && d.payload[0] >= 10)
            .map(|d| d.payload[0])
            .collect();
        assert_eq!(
            to_c,
            (10..20).collect(),
            "c gets everything after it returns"
        );
    }

    fn line() -> (World, GroupTag) {
        let mut w = World::new(&three_in_a_row(), SimConfig::default()).unwrap();
        let tag = GroupTag::derive(&crate::ids::public_key(w.node_id(0)), 1);
        for n in 0..3 {
            w.subscribe(n, tag, &[0], Some(w.subscribe_cap(0, n)))
                .unwrap();
        }
        w.run_until(300 * SEC).unwrap();
        (w, tag)
    }

    #[test]
    fn nothing_is_sent_to_a_down_binding_until_its_neighbor_proves_it_hears() {
        // Line a - b - c. c goes out of b's range (neither hears the
        // other; no restart, both keep their bindings) and a sends it a
        // message: b takes it, gives up on c twice and puts its binding
        // down. As in the radio driver and the daemon (spec/net.md,
        // LinkHello, "Liveness"), b then sends c nothing: the message
        // stays owed. c returns with nothing of its own to send b, so
        // only its next LinkHello proves it hears b; b sends the message
        // at once then.
        let mut w = bound(World::new(&three_in_a_row(), SimConfig::default()).unwrap());
        let c = w.node_id(2);
        let cut = |w: &mut World, loss: Option<f64>| {
            for (x, y) in [(1, 2), (2, 1)] {
                match loss {
                    Some(l) => w.hears[x].insert(y, l),
                    None => w.hears[x].remove(&y),
                };
            }
        };
        let data_air = |w: &World| w.metrics.per_node_air_us[1][Class::Data as usize];
        let owed = |w: &World| {
            w.queues[1]
                .sched
                .entries()
                .filter(|e| e.peer == addr_of(2) && e.state == link_sched::State::Pending)
                .count()
        };
        cut(&mut w, None);
        w.send_unicast(0, c, vec![9; 169]).unwrap();
        let limit = w.now + 600 * SEC;
        while w.ifaces[1].neighbors.is_up(addr_of(2)) {
            assert!(w.now < limit, "b never put c down");
            w.step().unwrap();
        }
        let down_after = u64::from(mesh_link::ident::DOWN_AFTER);
        assert_eq!((w.metrics.downs, w.metrics.hop_gave_up), (1, down_after));
        assert_eq!(owed(&w), 1, "what b owes c stays owed");
        // c is back in range, and idle. b sends c no data while down, only
        // lightweight pair-keyed probes with exponential backoff; c's Pong
        // (or hello) revives the binding promptly.
        let t = w.now + 120 * SEC;
        w.run_until(t).unwrap();
        cut(&mut w, Some(0.0));
        let (air, hellos) = (data_air(&w), w.metrics.link_hellos);
        let returned_at = w.now;
        let limit = w.now + 600 * SEC;
        while w.metrics.revivals == 0 {
            assert!(w.now < limit, "probe/pong or hello never revived binding");
            w.step().unwrap();
        }
        assert_eq!(data_air(&w), air, "b sent data while c's binding was down");
        assert_eq!(
            w.metrics.hop_gave_up, down_after,
            "and gave up on nothing more"
        );
        assert!(
            w.metrics.pongs > 0 || w.metrics.link_hellos > hellos,
            "a pong or hello revived it"
        );
        assert!(
            w.now - returned_at < 300 * SEC,
            "revived in {}s",
            (w.now - returned_at) / SEC
        );
        assert!(w.take_deliveries().iter().all(|d| d.node != 2));
        // Up again: the owed message goes out at once.
        let t = w.now + 30 * SEC;
        w.run_until(t).unwrap();
        let got: Vec<u8> = w
            .take_deliveries()
            .iter()
            .filter(|d| d.node == 2)
            .map(|d| d.payload[0])
            .collect();
        assert_eq!(got, [9]);
        assert_eq!(owed(&w), 0);
    }

    #[test]
    fn a_returning_branch_is_sent_only_what_it_missed() {
        // c gets 3 messages, misses 3 while down long enough for its
        // binding to go down, then returns at its next boot epoch.
        // b's accepted data entries for c.
        let accepted = |w: &World| -> BTreeSet<EntryId> {
            w.queues[1]
                .sched
                .entries()
                .filter(|e| {
                    e.peer == addr_of(2)
                        && e.kind == SchedKind::Data
                        && e.state == link_sched::State::Accepted
                })
                .map(|e| e.id)
                .collect()
        };
        let (mut w, tag) = line();
        for k in 0..3u8 {
            w.send_group(0, tag, vec![k; 50]).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
        }
        w.set_node_up(2, false).unwrap();
        for k in 3..6u8 {
            w.send_group(0, tag, vec![k; 50]).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
        }
        let t = w.now() + 900 * SEC;
        w.run_until(t).unwrap();
        let had = accepted(&w);
        assert_eq!(had.len(), 3);
        // What c missed that b still owes it (a give-up is a lost hop).
        let owed = w.queues[1]
            .sched
            .entries()
            .filter(|e| e.peer == addr_of(2) && e.state == link_sched::State::Pending)
            .count() as u64;
        w.set_node_up(2, true).unwrap();
        let t = w.now() + 1200 * SEC;
        w.run_until(t).unwrap();
        let got: BTreeSet<u8> = w
            .take_deliveries()
            .iter()
            .filter(|d| d.node == 2)
            .map(|d| d.payload[0])
            .collect();
        assert_eq!(got, (0..6).collect());
        // b put c's binding down and kept its branch (spec/net.md,
        // Neighbors and links): what c missed is owed to it, or offered
        // by replay.
        assert!(w.metrics.core.replayed + owed >= 3, "{:?}", w.metrics);
        // Only a lost Reply sends a message twice.
        assert!(
            w.metrics.core.duplicates <= w.metrics.hop_lost,
            "{:?}",
            w.metrics
        );
        // The 3 it had accepted are not sent again: b's scheduler
        // still holds their accepted entries (a second transmission
        // would be a new entry), beside the 3 it missed.
        let now = accepted(&w);
        assert!(had.is_subset(&now));
        assert_eq!(now.len(), 6);
    }

    #[test]
    fn capability_reference_refused_is_sent_again_in_full() {
        let cfg = SimConfig {
            core: Config {
                caps: CapPolicy::CachedRef,
                ..Config::default()
            },
            ..SimConfig::default()
        };
        // A TCP line.
        let pipe = |a, b| PipeSpec {
            a,
            b,
            kind: PipeKind::Tcp,
            bandwidth_bps: 1e6,
            latency_ms: 20.0,
            jitter_ms: 0.0,
            loss: 0.0,
        };
        let node = |n: &str| NodeSpec {
            name: n.into(),
            radio: None,
        };
        let topo = Topology {
            nodes: vec![node("a"), node("b"), node("c")],
            hears: vec![],
            pipes: vec![pipe(0, 1), pipe(1, 2)],
        };
        let mut w = World::new(&topo, cfg).unwrap();
        let admin = w.node_id(0);
        let tag = GroupTag::derive(&crate::ids::public_key(admin), 1);
        for n in 0..3 {
            let cap = Capability::issue(admin, 1, w.node_id(n), Right::Subscribe);
            w.subscribe(n, tag, &[0], Some(cap)).unwrap();
        }
        w.grant_publish(0, Capability::issue(admin, 1, admin, Right::Publish));
        w.run_until(300 * SEC).unwrap();
        w.send_group(0, tag, vec![1; 50]).unwrap();
        w.run_until(400 * SEC).unwrap();
        // b lost the capability a believes it holds: a's reference is
        // refused, and a sends the message again with it in full.
        w.nodes[1].verified.clear();
        w.send_group(0, tag, vec![2; 50]).unwrap();
        w.run_until(500 * SEC).unwrap();
        let got: Vec<(usize, u8)> = w
            .take_deliveries()
            .iter()
            .map(|d| (d.node, d.payload[0]))
            .collect();
        assert_eq!(got.iter().filter(|(n, _)| *n == 1).count(), 2, "{got:?}");
        assert_eq!(got.iter().filter(|(n, _)| *n == 2).count(), 2, "{got:?}");
        assert_eq!(w.metrics.hop_reencoded, 1, "{:?}", w.metrics);
        assert_eq!(w.metrics.core.unknown_ref, 1);
        assert!(w.idle());
    }

    /// One radio hop, a real chat text's payload (spec/mls.md: 173 B for
    /// 2 characters, 203 B for 32): the capability goes in full until b
    /// accepted it, then by reference, b's restart included (its cache is
    /// durable). When b lost its cache, a's reference is refused in the
    /// Reply after the whole transfer, a sends that message again in
    /// full, and the next goes by reference again.
    ///
    /// `cargo test --release -p mesh a_radio_hop_carries -- --nocapture`
    /// prints each message's frames and airtime (results/cap_ref_radio.md).
    #[test]
    fn a_radio_hop_carries_a_reference_once_the_capability_was_accepted() {
        let cfg = SimConfig {
            core: Config {
                caps: CapPolicy::CachedRef,
                ..Config::default()
            },
            ..SimConfig::default()
        };
        let topo = Topology {
            nodes: vec![radio("a"), radio("b")],
            hears: vec![(0, 1, 0.0)],
            pipes: vec![],
        };
        for (payload, want_frames) in [(130, (2, 1)), (173, (2, 2)), (203, (2, 2))] {
            let mut w = bound(World::new(&topo, cfg.clone()).unwrap());
            let admin = w.node_id(0);
            let tag = GroupTag::derive(&crate::ids::public_key(admin), 1);
            for n in 0..2 {
                let cap = Capability::issue(admin, 1, w.node_id(n), Right::Subscribe);
                w.subscribe(n, tag, &[0], Some(cap)).unwrap();
            }
            w.grant_publish(0, Capability::issue(admin, 1, admin, Right::Publish));
            let t = w.now() + 300 * SEC;
            w.run_until(t).unwrap();
            // One message: (data frames, their airtime in ms, all of the
            // radio's airtime in ms, ms until b has it, references refused).
            let mut k = 0u8;
            let mut one = |w: &mut World| {
                k += 1;
                let m0 = w.metrics.clone();
                let t0 = w.now();
                w.take_deliveries();
                w.send_group(0, tag, vec![k; payload]).unwrap();
                w.run_until(t0 + 120 * SEC).unwrap();
                let got = w.take_deliveries();
                let at: Vec<Time> = got.iter().filter(|d| d.node == 1).map(|d| d.at).collect();
                assert_eq!(at.len(), 1, "b gets message {k} once: {got:?}");
                let m = &w.metrics;
                let d = |f: &dyn Fn(&SimMetrics) -> u64| f(m) - f(&m0);
                let data = |x: &[u64; CLASSES]| x[Class::Data as usize] + x[Class::Repair as usize];
                let row = (
                    d(&|m| data(&m.radio_frames)),
                    d(&|m| data(&m.radio_air_us)) / 1000,
                    d(&|m| m.radio_air_us.iter().sum()) / 1000,
                    (at[0] - t0) / 1000,
                    d(&|m| m.hop_reencoded),
                );
                assert_eq!(row.4, d(&|m| m.core.unknown_ref));
                println!(
                    "MEAS cap-ref payload={payload} message={k}: data_frames={} data_air_ms={} \
                     all_air_ms={} delivered_ms={} refused_refs={} hellos={}",
                    row.0,
                    row.1,
                    row.2,
                    row.3,
                    row.4,
                    d(&|m| m.link_hellos),
                );
                row
            };
            let full = one(&mut w);
            let by_ref = one(&mut w);
            assert_eq!((full.4, by_ref.4), (0, 0));
            assert!(by_ref.1 < full.1, "{by_ref:?} {full:?}");
            // In net v5: 130 B (compressed 2-char chat text) is 384 B full (2
            // frames) / 222 B CompactRef (1 single LoRa frame!); 173 B is 427 B
            // full (2) / 265 B ref (2); 203 B is 457 B full (2) / 295 B ref (2).
            assert_eq!((full.0, by_ref.0), want_frames, "payload {payload}");
            // b restarts: a hears it at a new boot epoch, and still sends
            // the reference, which b's persisted cache answers.
            w.set_node_up(1, false).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
            w.set_node_up(1, true).unwrap();
            let t = w.now() + 600 * SEC;
            w.run_until(t).unwrap();
            let after_restart = one(&mut w);
            assert_eq!((after_restart.0, after_restart.4), (by_ref.0, 0));
            // b lost its cache with nothing a could see: the reference is
            // refused once, and the message goes again in full.
            w.nodes[1].verified.clear();
            let stale = one(&mut w);
            assert_eq!(stale.4, 1, "{stale:?}");
            assert_eq!(stale.0, by_ref.0 + full.0);
            let again = one(&mut w);
            assert_eq!((again.0, again.1, again.4), (by_ref.0, by_ref.1, 0));
            assert!(w.idle());
        }
    }

    /// A lossy line, a - b - c at 30% frame loss with a and c hidden from
    /// each other, on `seed`: a sends c ten three-frame messages at once.
    /// Run until idle, or for 6 h.
    fn lossy_line(seed: u64) -> World {
        let topo = Topology {
            nodes: vec![radio("a"), radio("b"), radio("c")],
            hears: vec![(0, 1, 0.3), (1, 2, 0.3)],
            pipes: vec![],
        };
        // Announces are unacknowledged: on a lossy line, a shorter
        // period converges the routes sooner.
        let cfg = SimConfig {
            seed,
            core: Config {
                announce_s: 600.0,
                ..Config::default()
            },
            ..SimConfig::default()
        };
        let mut w = bound(World::new(&topo, cfg).unwrap());
        let c = w.node_id(2);
        for k in 0..10u8 {
            w.send_unicast(0, c, vec![k; 600]).unwrap();
        }
        let t = w.now() + 6 * 3600 * SEC;
        w.run_until_quiet(t).unwrap();
        w
    }

    /// The median, 90th percentile and largest of `v`.
    fn spread(name: &str, v: &[Time]) -> String {
        let mut v = v.to_vec();
        v.sort();
        let pct = |p: usize| match v.get((v.len().max(1) - 1) * p / 100) {
            Some(x) => x.to_string(),
            None => "-".into(),
        };
        format!("{name} p50={} p90={} max={}", pct(50), pct(90), pct(100))
    }

    /// Whether some binding of `w` is down.
    fn a_binding_is_down(w: &World) -> bool {
        w.ifaces
            .iter()
            .any(|i| i.neighbors.iter().any(|(a, _)| !i.neighbors.is_up(a)))
    }

    #[test]
    fn early_settled_round_with_gaps_is_repaired_once() {
        // Lossy line, three-frame messages: rounds settle early, some on
        // NACKs, and their repair rounds follow at once. Each round is
        // settled once (`sender_eval` refuses a second), and every attempt
        // ends. The counters show only that rounds settled early and that
        // repairs were sent, not that one followed the other.
        //
        // A seed that ends with a binding down is not idle, and is checked
        // for the rounds and the attempts only. On seed 4, b puts c's binding down 1,018 s
        // in and it is still down at 6 h, with 3 of the 10 messages
        // delivered: c has nothing to send b, so only its LinkHello can
        // revive the binding (one per Imax, two frames at 30% loss, while
        // a, hidden from c, keeps offering b what b defers for want of a
        // route), and 11 in a row are lost. That is what the radio driver
        // does too. Until the simulator stopped sending to down bindings,
        // b's retries drew an ACK from c that revived it, and all 5 seeds
        // went idle with 10 of 10 (results/sim_down_faithful.md: over
        // seeds 1-100, 98 go idle now, 100 did).
        let mut idle = 0;
        for seed in 1..=5 {
            let w = lossy_line(seed);
            let m = &w.metrics;
            assert!(
                m.early_settled > 0 && m.radio_frames[Class::Repair as usize] > 0,
                "seed {seed}: early settles and repairs both happen: {m:?}"
            );
            // Every attempt ended, but for those in flight when a seed
            // that isn't idle ran out of time.
            let in_flight: usize = w
                .ifaces
                .iter()
                .map(|i| i.waiting.len() + i.carry.len() + i.stream_attempts.len())
                .sum();
            assert_eq!(
                m.hop_attempts,
                m.hop_accepted + m.hop_refused + m.hop_deferred + m.hop_lost + in_flight as u64,
                "seed {seed}: {m:?}"
            );
            if a_binding_is_down(&w) {
                continue;
            }
            assert!(w.idle(), "seed {seed}");
            assert_eq!(in_flight, 0, "seed {seed}");
            idle += 1;
        }
        assert!(idle >= 4, "{idle} of 5 seeds went idle");
    }

    /// results/sim_down_faithful.md, what waits for a down binding:
    /// `cargo test --release -p mesh -- --ignored --nocapture
    /// down_binding_measured` in `sim/`.
    ///
    /// - **Returning idle.** Chain a - r - b - c. The link r - b is cut
    ///   (neither hears the other; no restart), a sends b a message, and r
    ///   gives up on b twice and puts its binding down. 120 s later the
    ///   link returns. b has nothing of its own to send r. Seconds from
    ///   the return until b has the message, within an hour.
    /// - **Lossy line.** [`lossy_line`]: runs that went idle within 6 h,
    ///   runs that ended with a binding down, and messages delivered.
    #[test]
    #[ignore = "a measurement: 100 seeds, an hour each at three loss levels, then 6 h each"]
    fn down_binding_measured() {
        let seeds = 100;
        for loss in [0.0, 0.1, 0.2] {
            let (mut down, mut got, mut never) = (vec![], vec![], 0);
            for seed in 1..=seeds {
                let topo = Topology {
                    nodes: vec![radio("a"), radio("r"), radio("b"), radio("c")],
                    hears: vec![(0, 1, loss), (1, 2, loss), (2, 3, loss)],
                    pipes: vec![],
                };
                let cfg = SimConfig {
                    seed,
                    ..SimConfig::default()
                };
                let mut w = World::new(&topo, cfg).unwrap();
                // Routed, or three announce periods (a sends once it has
                // a route).
                w.run_until_routed(&[0, 1, 2, 3], 27_000 * SEC).unwrap();
                let t = w.now + 300 * SEC;
                w.run_until(t).unwrap();
                let b = w.node_id(2);
                if !w.ifaces[1].neighbors.is_up(addr_of(2)) {
                    continue;
                }
                w.hears[1].remove(&2);
                w.hears[2].remove(&1);
                let t0 = w.now;
                let mut sent = false;
                let mut s = 0;
                while w.ifaces[1].neighbors.is_up(addr_of(2)) && s < 1200 {
                    if !sent && s % 30 == 0 {
                        sent = w.send_unicast(0, b, vec![9; 169]).is_ok();
                    }
                    s += 5;
                    w.run_until(t0 + s * SEC).unwrap();
                }
                if w.ifaces[1].neighbors.is_up(addr_of(2)) {
                    continue;
                }
                down.push(s);
                let t = w.now + 120 * SEC;
                w.run_until(t).unwrap();
                w.take_deliveries();
                w.hears[1].insert(2, loss);
                w.hears[2].insert(1, loss);
                let t0 = w.now;
                w.run_until(t0 + 3600 * SEC).unwrap();
                match w.take_deliveries().iter().find(|d| d.node == 2) {
                    Some(d) => got.push((d.at - t0).div_ceil(SEC)),
                    None => never += 1,
                }
            }
            println!(
                "MEAS returning-idle loss={loss} seeds={seeds} binding_down_on={} | {} | {} | over_600s={} never_in_1h={never}",
                down.len(),
                spread("cut_to_down_s", &down),
                spread("delivered_s", &got),
                got.iter().filter(|s| **s > 600).count(),
            );
        }
        let (mut idle, mut down, mut got) = (0, 0, 0);
        for seed in 1..=seeds {
            let mut w = lossy_line(seed);
            idle += u64::from(w.idle());
            down += u64::from(a_binding_is_down(&w));
            got += w.take_deliveries().len();
        }
        println!(
            "MEAS lossy-line seeds={seeds} idle_within_6h={idle} ended_with_a_binding_down={down} delivered={got} of {}",
            seeds * 10
        );
    }

    #[test]
    fn duty_budget_defers() {
        let cfg = SimConfig {
            duty: Some((0.1, 60.0)),
            ..SimConfig::default()
        };
        let mut w = bound(World::new(&three_in_a_row(), cfg).unwrap());
        let i = w.radio_iface(0).unwrap();
        for _ in 0..30 {
            w.broadcast(i, vec![1; 200], Class::Control, None);
        }
        let t = w.now() + 3600 * SEC;
        w.run_until(t).unwrap();
        let log = w.airlog(0);
        // Its LinkHellos go too, under the same budget.
        let frame = link::DATA_HEADER + 200 + w.mac_len(i) + w.ifaces[i].caps.overhead;
        let ours = log.iter().filter(|(_, d)| *d == w.airtime(frame)).count();
        assert_eq!(ours, 30);
        assert!(window_max(&log, 60 * SEC) <= 6 * SEC + 1);
    }

    fn pipe_world(kind: PipeKind, loss: f64, jitter: f64) -> World {
        let topo = Topology {
            nodes: vec![
                NodeSpec {
                    name: "x".into(),
                    radio: None,
                },
                NodeSpec {
                    name: "y".into(),
                    radio: None,
                },
            ],
            hears: vec![],
            pipes: vec![PipeSpec {
                a: 0,
                b: 1,
                kind,
                bandwidth_bps: 1e6,
                latency_ms: 20.0,
                jitter_ms: jitter,
                loss,
            }],
        };
        bound(
            World::new(
                &topo,
                SimConfig {
                    seed: 3,
                    ..SimConfig::default()
                },
            )
            .unwrap(),
        )
    }

    #[test]
    fn udp_medium_reorders() {
        let mut w = pipe_world(PipeKind::Udp, 0.0, 50.0);
        let iface = w.node_ifaces[0][0];
        for k in 0..20u8 {
            // Unacknowledged datagrams: no hop ARQ serializing them.
            w.broadcast(iface, vec![k; 50], Class::Data, None);
        }
        let sent: Vec<Vec<u8>> = w.ifaces[iface]
            .queue
            .iter()
            .map(|o| o.bytes.clone())
            .collect();
        let mut got = Vec::new();
        let end = w.now() + 10 * SEC;
        while let Some(((t, _), ev)) = w.events.first_key_value()
            && *t <= end
        {
            if let Ev::PipeArrive { bytes, .. } = ev {
                got.push(bytes.clone());
            }
            w.step().unwrap();
        }
        assert_eq!(got.len(), sent.len());
        assert!(sent.iter().all(|s| got.contains(s)));
        assert_ne!(got, sent, "jitter reordered datagrams");
    }

    #[test]
    fn udp_loss_repaired_by_hop_arq() {
        let mut w = pipe_world(PipeKind::Udp, 0.3, 5.0);
        let y = w.node_id(1);
        for k in 0..20u8 {
            w.send_unicast(0, y, vec![k; 100]).unwrap();
        }
        // A lost Reply costs its reply wait and a resend.
        let t = w.now() + 1800 * SEC;
        w.run_until(t).unwrap();
        let mut got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
        assert!(w.metrics.ip_lost > 0, "UDP lost datagrams");
        got.sort_unstable();
        assert_eq!(got, (0..20).collect::<Vec<u8>>(), "ARQ repaired all");
    }

    #[test]
    fn tcp_in_order_and_resent_after_reconnect() {
        let run = |flap: bool| {
            let mut w = pipe_world(PipeKind::Tcp, 0.0, 0.0);
            let t0 = w.now();
            let y = w.node_id(1);
            for k in 0..10u8 {
                w.send_unicast(0, y, vec![k; 1000]).unwrap();
            }
            if flap {
                // Drop the connection mid-stream, reconnect later.
                w.schedule_pipe_up(t0 + 30_000, 0, false);
                w.schedule_pipe_up(t0 + 5 * SEC, 0, true);
            }
            w.run_until(t0 + 60 * SEC).unwrap();
            let got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
            assert_eq!(got, (0..10).collect::<Vec<u8>>());
            w.metrics.ip_bytes[Class::Data as usize]
        };
        assert!(run(true) > run(false), "re-sent bytes are counted");
    }

    #[test]
    fn tcp_record_not_lost_when_receiver_node_is_down() {
        let mut w = pipe_world(PipeKind::Tcp, 0.0, 0.0);
        let t0 = w.now();
        let y = w.node_id(1);
        w.schedule_node_up(t0 + 5_000, 1, false);
        w.schedule_node_up(t0 + 10 * SEC, 1, true);
        for k in 0..3u8 {
            w.send_unicast(0, y, vec![k; 1000]).unwrap();
        }
        w.run_until(t0 + 60 * SEC).unwrap();
        let got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
        assert_eq!(got, vec![0, 1, 2]);
        assert!(w.idle());
    }

    #[test]
    fn udp_outage_keeps_the_message_queued_until_the_link_returns() {
        // A link going down ends no obligation: the scheduler keeps what
        // it was given and sends it when the link is back (it used to fail
        // at once).
        let mut w = pipe_world(PipeKind::Udp, 0.0, 0.0);
        let t0 = w.now();
        let y = w.node_id(1);
        // Queued while the route is there; then the link goes down before
        // it is sent (with no route left, a send would be refused).
        w.send_unicast(0, y, vec![1; 100]).unwrap();
        w.set_pipe_up(0, false).unwrap();
        w.run_until(t0 + 10 * SEC).unwrap();
        assert!(!w.idle(), "still owed");
        w.set_pipe_up(0, true).unwrap();
        w.run_until(t0 + 20 * SEC).unwrap();
        assert_eq!(w.take_deliveries().len(), 1);
        assert_eq!(w.metrics.hop_accepted, 1);
        assert!(w.idle());
    }

    #[test]
    fn udp_outage_mid_transfer_is_lost_and_sent_again() {
        let mut w = pipe_world(PipeKind::Udp, 0.0, 0.0);
        let t0 = w.now();
        let y = w.node_id(1);
        w.send_unicast(0, y, vec![1; 100]).unwrap();
        // Down while the transfer waits for its ACK, up a minute later.
        w.schedule_pipe_up(t0 + 30_000, 0, false);
        w.schedule_pipe_up(t0 + 60 * SEC, 0, true);
        w.run_until(t0 + 120 * SEC).unwrap();
        assert_eq!(w.take_deliveries().len(), 1);
        let m = &w.metrics;
        assert!(m.hop_lost + m.hop_accepted >= 1, "{m:?}");
        assert_eq!(
            m.hop_attempts,
            m.hop_accepted + m.hop_lost + m.hop_refused + m.hop_deferred,
            "{m:?}"
        );
        assert!(w.idle());
    }

    /// x and y hear each other on LoRa and also have a TCP link (cheaper):
    /// y is one neighbor of x with one queue, whichever interface carries
    /// it.
    #[test]
    fn a_neighbor_on_two_interfaces_has_one_queue_that_follows_its_path() {
        let topo = Topology {
            nodes: vec![radio("x"), radio("y")],
            hears: vec![(0, 1, 0.0)],
            pipes: vec![PipeSpec {
                a: 0,
                b: 1,
                kind: PipeKind::Tcp,
                bandwidth_bps: 1e6,
                latency_ms: 20.0,
                jitter_ms: 0.0,
                loss: 0.0,
            }],
        };
        let cfg = SimConfig {
            seed: 3,
            ..SimConfig::default()
        };
        let mut w = bound(World::new(&topo, cfg).unwrap());
        let t0 = w.now();
        let y = w.node_id(1);
        let data = Class::Data as usize;
        for k in 0..6u8 {
            w.send_unicast(0, y, vec![k; 300]).unwrap();
        }
        // TCP drops while the first message is on it: that attempt is lost
        // and retried over LoRa, and the rest of the queue follows it
        // there, in order, each message once.
        w.schedule_pipe_up(t0 + 30_000, 0, false);
        w.run_until(t0 + 600 * SEC).unwrap();
        let got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
        assert_eq!(got, (0..6).collect::<Vec<u8>>());
        assert!(w.idle());
        let m = w.metrics();
        assert!(m.hop_lost >= 1, "{m:?}");
        assert_eq!(m.hop_accepted, 6, "{m:?}");
        // The first message reached y over TCP before its reply was lost
        // with the connection: LoRa carries it again and y's dedup drops
        // that copy. Nothing else is sent twice.
        assert!(m.core.duplicates <= 1, "{m:?}");
        let on_radio = m.radio_air_us[data];
        assert!(on_radio > 0, "the queue went out over LoRa");
        // TCP returns: what is sent from then on goes over it again.
        w.set_pipe_up(0, true).unwrap();
        for k in 6..9u8 {
            w.send_unicast(0, y, vec![k; 300]).unwrap();
        }
        w.run_until(t0 + 700 * SEC).unwrap();
        let got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
        assert_eq!(got, vec![6, 7, 8]);
        assert_eq!(w.metrics().radio_air_us[data], on_radio, "no more LoRa");
        assert!(w.idle());
    }

    #[test]
    fn a_give_up_goes_again_over_the_path_the_neighbor_has_now() {
        // x reaches y over LoRa (which never gets through) and TCP (down
        // at first). The messages go out over LoRa; TCP comes back while
        // LoRa is still trying, and LoRa's give-up is a lost hop: every
        // message goes again over TCP, once, in order.
        let topo = Topology {
            nodes: vec![radio("x"), radio("y")],
            hears: vec![(0, 1, 1.0)],
            pipes: vec![PipeSpec {
                a: 0,
                b: 1,
                kind: PipeKind::Tcp,
                bandwidth_bps: 1e6,
                latency_ms: 20.0,
                jitter_ms: 0.0,
                loss: 0.0,
            }],
        };
        let cfg = SimConfig {
            seed: 3,
            ..SimConfig::default()
        };
        let mut w = World::new(&topo, cfg).unwrap();
        w.set_pipe_up(0, false).unwrap();
        // LoRa never gets through, so the LinkHellos are bound by hand: the
        // test is about a give-up on a bound link.
        for (n, peer) in [(0, 1), (1, 0)] {
            let i = w.radio_iface(n).unwrap();
            let b = Bound {
                addr: addr_of(peer),
                boot: 0,
                seq: 0,
                hello_id: MsgId([0; 8]),
                node: w.node_id(peer),
                public: ModelledKey(w.node_id(peer)).public(),
                chain: vec![w.node_id(peer)],
                digest: [0; 4],
            };
            w.bind(i, b).unwrap();
        }
        let t0 = w.now();
        let y = w.node_id(1);
        for k in 0..3u8 {
            w.send_unicast(0, y, vec![k; 300]).unwrap();
        }
        w.schedule_pipe_up(t0 + 2 * SEC, 0, true);
        w.run_until(t0 + 600 * SEC).unwrap();
        let got: Vec<u8> = w.take_deliveries().iter().map(|d| d.payload[0]).collect();
        assert_eq!(got, vec![0, 1, 2]);
        let m = w.metrics();
        assert_eq!(m.core.hop_failures, 0, "{m:?}");
        assert!(m.hop_gave_up >= 1, "LoRa gave up: {m:?}");
        assert!(m.hop_lost >= m.hop_gave_up, "{m:?}");
        assert!(w.idle());
    }

    /// a - b over TCP, b - c and b - d too: b relays a's group to c and d.
    fn tcp_relay(queue_quota: usize) -> (World, GroupTag) {
        let node = |n: &str| NodeSpec {
            name: n.into(),
            radio: None,
        };
        let pipe = |a, b| PipeSpec {
            a,
            b,
            kind: PipeKind::Tcp,
            bandwidth_bps: 1e6,
            latency_ms: 20.0,
            jitter_ms: 0.0,
            loss: 0.0,
        };
        let topo = Topology {
            nodes: vec![node("a"), node("b"), node("c"), node("d")],
            hears: vec![],
            pipes: vec![pipe(0, 1), pipe(1, 2), pipe(1, 3)],
        };
        let cfg = SimConfig {
            queue_quota,
            ..SimConfig::default()
        };
        let mut w = World::new(&topo, cfg).unwrap();
        let tag = GroupTag::derive(&crate::ids::public_key(w.node_id(0)), 1);
        for n in [0, 2, 3] {
            w.subscribe(n, tag, &[0], Some(w.subscribe_cap(0, n)))
                .unwrap();
        }
        w.run_until(10 * SEC).unwrap();
        (w, tag)
    }

    fn got(w: &mut World, node: usize) -> BTreeSet<u8> {
        w.take_deliveries()
            .iter()
            .filter(|d| d.node == node)
            .map(|d| d.payload[0])
            .collect()
    }

    /// Pipe `pipe` carries `bps` from now on (a congested link fills its
    /// queue; a link down with no other path would drop the branch).
    fn set_bandwidth(w: &mut World, pipe: usize, bps: f64) {
        w.pipes[pipe].spec.bandwidth_bps = bps;
    }

    #[test]
    fn a_full_branch_fails_explicitly_and_catches_up_when_its_queue_has_room() {
        let (mut w, tag) = tcp_relay(700);
        // c's connection crawls: b's queue to c fills, d's doesn't.
        set_bandwidth(&mut w, 1, 100.0);
        for k in 0..6u8 {
            w.send_group(0, tag, vec![k; 200]).unwrap();
            let t = w.now() + SEC;
            w.run_until(t).unwrap();
        }
        assert_eq!(got(&mut w, 3), (0..6).collect(), "d is not held up");
        assert!(w.metrics.core.branch_failed_full > 0, "{:?}", w.metrics);
        assert_eq!(w.metrics.core.next_hop_full, 0, "b took every message");
        // Fast again: b's queue to c drains, and each time it has room the
        // core resends what c missed.
        set_bandwidth(&mut w, 1, 1e6);
        let t = w.now() + 300 * SEC;
        w.run_until(t).unwrap();
        assert_eq!(got(&mut w, 2), (0..6).collect(), "{:?}", w.metrics);
    }

    #[test]
    fn every_branch_full_keeps_the_message_upstream() {
        let (mut w, tag) = tcp_relay(700);
        set_bandwidth(&mut w, 1, 100.0);
        set_bandwidth(&mut w, 2, 100.0);
        let mut sent = BTreeSet::new();
        for k in 0..6u8 {
            // a's own queue to b fills too: then a refuses the send.
            match w.send_group(0, tag, vec![k; 200]) {
                Ok(_) => {
                    sent.insert(k);
                }
                Err(e) => assert!(e.downcast_ref::<mesh_core::SendRefused>().is_some()),
            }
            let t = w.now() + SEC;
            w.run_until(t).unwrap();
        }
        assert!(sent.len() >= 2, "{sent:?}");
        // b refused what neither branch had room for: a keeps it.
        assert!(w.metrics.core.next_hop_full > 0, "{:?}", w.metrics);
        assert!(w.metrics.hop_deferred > 0);
        set_bandwidth(&mut w, 1, 1e6);
        set_bandwidth(&mut w, 2, 1e6);
        let t = w.now() + 600 * SEC;
        w.run_until(t).unwrap();
        let d = w.take_deliveries();
        for n in [2, 3] {
            let got: BTreeSet<u8> = d
                .iter()
                .filter(|x| x.node == n)
                .map(|x| x.payload[0])
                .collect();
            assert_eq!(got, sent, "node {n}: {:?}", w.metrics);
        }
    }

    #[test]
    fn a_multicast_too_large_for_all_its_receivers_at_once_is_split() {
        // A hub and ten leaves, and a message too large for one transfer
        // to all ten (each receiver listed takes 2 bytes of every frame; a
        // transfer has at most 255 fragments).
        let mut nodes = vec![NodeSpec {
            name: "hub".into(),
            radio: Some(lora::RNODE_SF7),
        }];
        let mut hears = Vec::new();
        for k in 1..=10 {
            nodes.push(NodeSpec {
                name: format!("leaf{k}"),
                radio: Some(lora::RNODE_SF7),
            });
            hears.push((0, k, 0.0));
        }
        let topo = Topology {
            nodes,
            hears,
            pipes: vec![],
        };
        let cfg = SimConfig {
            reassembly_cap: 1 << 17,
            ..SimConfig::default()
        };
        let mut w = bound(World::new(&topo, cfg).unwrap());
        let ri = w.radio_iface(0).unwrap();
        let caps = w.ifaces[ri].caps;
        let room = DatagramCodec(LinkCaps {
            mtu: caps.mtu - w.mac_len(ri),
            ..caps
        });
        let len = 255 * room.frame_room(10).unwrap() + 1;
        assert!(!room.fits(10, len) && room.fits(1, len + 200));
        let tag = GroupTag::derive(&crate::ids::public_key(w.node_id(0)), 1);
        // One at a time: the leaves are hidden from each other.
        for n in 0..=10 {
            w.subscribe(n, tag, &[0], Some(w.subscribe_cap(0, n)))
                .unwrap();
            let t = w.now() + 30 * SEC;
            w.run_until(t).unwrap();
        }
        assert_eq!(w.tree_neighbors(0, tag).len(), 10);
        w.send_group(0, tag, vec![1; len]).unwrap();
        let t = w.now() + 3600 * SEC;
        w.run_until(t).unwrap();
        let got: BTreeSet<usize> = w.take_deliveries().iter().map(|d| d.node).collect();
        assert_eq!(got, (1..=10).collect(), "{:?}", w.metrics);
        assert_eq!(w.metrics.hop_refused, 0);
    }

    #[test]
    fn a_broadcast_waits_for_the_round_awaited_to_settle() {
        let topo = Topology {
            nodes: vec![radio("a"), radio("b")],
            hears: vec![(0, 1, 0.0)],
            pipes: vec![],
        };
        let mut w = bound(World::new(&topo, SimConfig::default()).unwrap());
        let ia = w.radio_iface(0).unwrap();
        let b = w.node_id(1);
        w.send_unicast(0, b, vec![1; 600]).unwrap();
        // Until a's round is awaiting its feedback.
        while !w.ifaces[ia].round.is_some_and(|s| s.awaiting) {
            assert!(w.step().unwrap());
        }
        let window = w.window_until(ia);
        assert!(window > w.now());
        let before = w.airlog(0).len();
        let hello = w.link_hello(ia).unwrap();
        w.broadcast(ia, hello, Class::Control, None);
        // Until b's ACK settles the round, early.
        while w.ifaces[ia].round.is_some_and(|s| s.awaiting) {
            assert!(w.step().unwrap());
        }
        let settled = w.now();
        assert!(settled < window, "settled at {settled}, before {window}");
        assert_eq!(w.airlog(0).len(), before, "nothing went in the window");
        w.run_until(window + 60 * SEC).unwrap();
        let log = w.airlog(0);
        assert!(log.len() > before, "the hello went");
        // It goes once the round has settled, with nothing more to wait
        // for than the medium: before the window would have run out.
        let (start, _) = log[before];
        assert!(
            settled <= start && start < window,
            "sent at {start}: settled at {settled}, the window ran to {window}"
        );
        assert_eq!(w.take_deliveries().len(), 1);
    }
}

/// An interface that stops and resumes while its node runs
/// (spec/link.md, Stopping and starting an interface, "A resume";
/// results/iface_resume.md).
#[cfg(test)]
mod iface_resume {
    use super::*;

    fn pair_world(loss: f64, seed: u64) -> World {
        let radio = |name: &str| NodeSpec {
            name: name.into(),
            radio: Some(lora::RNODE_SF9),
        };
        let topo = Topology {
            nodes: vec![radio("a"), radio("b")],
            hears: vec![(0, 1, loss)],
            pipes: vec![],
        };
        let cfg = SimConfig {
            seed,
            ..SimConfig::default()
        };
        World::new(&topo, cfg).unwrap()
    }

    fn boot(w: &World, n: usize) -> u16 {
        w.ifaces[w.node_ifaces[n][0]].arq.boot()
    }

    /// `a` would send to `b` (its binding of b is up) and `b` takes a's
    /// frames at a's current epoch.
    fn sends(w: &World, a: usize, b: usize) -> bool {
        let (ia, ib) = (w.node_ifaces[a][0], w.node_ifaces[b][0]);
        let takes = w.ifaces[ib].neighbors.data_from(addr_of(a), boot(w, a));
        w.nodes[a].up
            && w.nodes[b].up
            && w.ifaces[ia].neighbors.is_up(addr_of(b))
            && takes.is_some()
    }

    fn usable(w: &World, a: usize, b: usize) -> bool {
        sends(w, a, b) && sends(w, b, a)
    }

    /// The epoch `a` holds `b` bound at.
    fn bound_at(w: &World, a: usize, b: usize) -> Option<u16> {
        let n = w.ifaces[w.node_ifaces[a][0]].neighbors.get(addr_of(b));
        n.map(|n| n.boot)
    }

    /// From `t0`, each node of the pair tries one unicast to the other
    /// each second until one is accepted; seconds until each is
    /// delivered: (from node 1, to node 1).
    fn probe_pair(w: &mut World, t0: Time, cap_s: Time) -> (Option<Time>, Option<Time>) {
        w.take_deliveries();
        let ids = [w.node_id(0), w.node_id(1)];
        let (mut sent, mut got) = ([false; 2], [None; 2]);
        let mut s = 0;
        while (got[0].is_none() || got[1].is_none()) && s < cap_s {
            for from in 0..2 {
                sent[from] = sent[from] || w.send_unicast(from, ids[1 - from], vec![7; 20]).is_ok();
            }
            s += 1;
            w.run_until(t0 + s * SEC).unwrap();
            for d in w.take_deliveries() {
                // Delivered at d.node: sent by the other.
                got[1 - d.node].get_or_insert((d.at.saturating_sub(t0)).div_ceil(SEC));
            }
        }
        (got[1], got[0])
    }

    /// A fresh node joining a running pair binds both ways well under 30 s
    /// (reset 1 + scaled reset 2: `spec/net.md`, LinkHello, "Soon after a
    /// reset 1 or 2"), even on a 1%-duty medium.
    #[test]
    fn a_fresh_pair_binds_quickly_including_at_one_percent_duty() {
        for duty in [None, Some((0.01, 3600.0))] {
            let radio = |name: &str| NodeSpec {
                name: name.into(),
                radio: Some(lora::RNODE_SF9),
            };
            let topo = Topology {
                nodes: vec![radio("a"), radio("b")],
                hears: vec![(0, 1, 0.0)],
                pipes: vec![],
            };
            for seed in 1..=10 {
                let mut w = World::new(
                    &topo,
                    SimConfig {
                        seed,
                        duty,
                        ..SimConfig::default()
                    },
                )
                .unwrap();
                w.set_node_up(1, false).unwrap();
                w.run_until(3600 * SEC).unwrap();
                let t0 = w.now;
                w.set_node_up(1, true).unwrap();
                let mut s = 0;
                while !usable(&w, 0, 1) && s < 60 {
                    s += 1;
                    w.run_until(t0 + s * SEC).unwrap();
                }
                assert!(
                    usable(&w, 0, 1) && s <= 25,
                    "duty={duty:?} seed={seed}: bound in {s}s"
                );
            }
        }
    }

    /// A pair that carries groups rooted on the restarting peer itself (or an
    /// offline-root group that fell back to that peer by lowest node id) must
    /// still hasten Reset 2 (spec/net.md, LinkHello, "Reset 2"): only a
    /// multi-hop relay upstream withholds hastening.
    #[test]
    fn a_pair_with_bidirectional_and_fallback_groups_still_fast_joins() {
        for duty in [None, Some((0.01, 3600.0))] {
            let radio = |name: &str| NodeSpec {
                name: name.into(),
                radio: Some(lora::RNODE_SF9),
            };
            let topo = Topology {
                nodes: vec![radio("home"), radio("phone"), radio("offline")],
                hears: vec![(0, 1, 0.0)],
                pipes: vec![],
            };
            for seed in 1..=10 {
                let mut w = World::new(
                    &topo,
                    SimConfig {
                        seed,
                        duty,
                        ..SimConfig::default()
                    },
                )
                .unwrap();
                w.set_node_up(2, false).unwrap();
                w.run_until(1800 * SEC).unwrap();
                assert!(usable(&w, 0, 1), "seed {seed}: initially bound");
                let g_phone = GroupTag([0xA1; 16]);
                let g_offline = GroupTag([0xA2; 16]);
                let (id_phone, id_offline) = (w.node_id(1), w.node_id(2));
                w.subscribe(0, g_phone, &[1], Some(w.subscribe_cap(1, 0)))
                    .unwrap();
                w.subscribe(1, g_phone, &[1], Some(w.subscribe_cap(1, 1)))
                    .unwrap();
                w.subscribe(0, g_offline, &[2], Some(w.subscribe_cap(2, 0)))
                    .unwrap();
                w.subscribe(1, g_offline, &[2], Some(w.subscribe_cap(2, 1)))
                    .unwrap();
                w.run_until(2400 * SEC).unwrap();
                assert_eq!(
                    w.node_state(0).trees.get(&g_phone).and_then(|t| t.up),
                    Some(id_phone),
                    "home has phone as direct-root upstream"
                );
                assert!(
                    !w.node_state(0).is_relay_upstream(id_phone),
                    "direct root + fallback root must not mark phone as a relay upstream (offline={id_offline:?})"
                );
                // Restart phone: home must still hasten Reset 2 even at 1% duty.
                w.set_node_up(1, false).unwrap();
                let t0 = w.now + 60 * SEC;
                w.run_until(t0).unwrap();
                w.set_node_up(1, true).unwrap();
                let mut s = 0;
                while !usable(&w, 0, 1) && s < 60 {
                    s += 1;
                    w.run_until(t0 + s * SEC).unwrap();
                }
                assert!(
                    usable(&w, 0, 1) && s <= 25,
                    "duty={duty:?} seed={seed}: pair with direct/fallback roots bound in {s}s"
                );
            }
        }
    }

    /// Mixed 3-node topology mirroring live testing: phone —(LoRa)— home —(TCP)— emu,
    /// with a group rooted at 2-hop emu. After phone restarts cold (with persisted
    /// trees and empty route table), home answers phone's link-up ask_root locally
    /// from cache without flooding emu, and phone delivers a group message promptly.
    #[test]
    fn three_node_mixed_cold_start_recovers_two_hop_root_and_delivers() {
        for (loss, max_s) in [(0.0, 60)] {
            let topo = Topology {
                nodes: vec![
                    NodeSpec {
                        name: "phone".into(),
                        radio: Some(lora::RNODE_SF9),
                    },
                    NodeSpec {
                        name: "home".into(),
                        radio: Some(lora::RNODE_SF9),
                    },
                    NodeSpec {
                        name: "emu".into(),
                        radio: None,
                    },
                ],
                hears: vec![(0, 1, loss)],
                pipes: vec![crate::topo::ip_link(1, 2, PipeKind::Tcp, 0.0)],
            };
            for seed in 1..=10 {
                let mut w = World::new(
                    &topo,
                    SimConfig {
                        seed,
                        ..SimConfig::default()
                    },
                )
                .unwrap();
                let tag = GroupTag([0xB0; 16]);
                for m in [0, 1, 2] {
                    w.subscribe(m, tag, &[2], Some(w.subscribe_cap(2, m)))
                        .unwrap();
                }
                w.run_until(1800 * SEC).unwrap();
                assert_eq!(w.node_state(0).route(w.node_id(2)), Some(w.node_id(1)));
                // Cold-restart phone (persists trees, wipes volatile routes).
                w.set_node_up(0, false).unwrap();
                let t0 = w.now + 60 * SEC;
                w.run_until(t0).unwrap();
                w.take_deliveries();
                w.set_node_up(0, true).unwrap();
                // Wait for phone to regain route to 2-hop emu and attach to home.
                let mut s = 0;
                while w.node_state(0).trees.get(&tag).and_then(|t| t.up) != Some(w.node_id(1))
                    && s < max_s
                {
                    s += 1;
                    w.run_until(t0 + s * SEC).unwrap();
                }
                assert_eq!(
                    w.node_state(0).trees.get(&tag).and_then(|t| t.up),
                    Some(w.node_id(1)),
                    "loss={loss} seed={seed}: phone failed to rejoin 2-hop tree within {max_s}s"
                );
                // Phone sends a group message; emu must receive it promptly.
                let body = b"hello-from-phone".to_vec();
                w.send_group(0, tag, body.clone()).unwrap();
                let send_at = w.now;
                let mut got = false;
                while !got && w.now < send_at + 120 * SEC && w.step().unwrap() {
                    if w.take_deliveries()
                        .iter()
                        .any(|d| d.node == 2 && d.payload == body)
                    {
                        got = true;
                    }
                }
                assert!(
                    got,
                    "loss={loss} seed={seed}: emu did not receive phone's group message"
                );
            }
        }
    }

    /// b's interface is stopped for a minute and resumes: at that moment
    /// each still holds the other bound and up at the epoch it had, b's
    /// epoch hasn't moved, and a message each way is delivered within
    /// seconds, with no frame turned away as unbound.
    #[test]
    fn a_pair_is_usable_the_moment_an_interface_resumes() {
        for seed in 1..=10 {
            let mut w = pair_world(0.0, seed);
            w.run_until(1800 * SEC).unwrap();
            assert!(usable(&w, 0, 1), "seed {seed}: bound before");
            let epochs = (boot(&w, 0), boot(&w, 1));
            w.set_iface_up(1, false).unwrap();
            assert!(w.node_state(1).route(w.node_id(0)).is_none(), "stopped");
            let t = w.now + 60 * SEC;
            w.run_until(t).unwrap();
            let unbound = w.metrics.rx_unbound;
            w.set_iface_up(1, true).unwrap();
            assert!(usable(&w, 0, 1), "seed {seed}: usable at the return");
            assert_eq!((boot(&w, 0), boot(&w, 1)), epochs, "seed {seed}");
            assert_eq!(bound_at(&w, 0, 1), Some(epochs.1), "seed {seed}");
            assert_eq!(bound_at(&w, 1, 0), Some(epochs.0), "seed {seed}");
            let (out, back) = probe_pair(&mut w, t, 60);
            assert!(out.is_some_and(|s| s <= 15), "seed {seed}: {out:?}");
            assert!(back.is_some_and(|s| s <= 15), "seed {seed}: {back:?}");
            w.run_until(t + 600 * SEC).unwrap();
            assert_eq!(w.metrics.rx_unbound, unbound, "seed {seed}");
            assert_eq!(bound_at(&w, 0, 1), Some(epochs.1), "no restart seen");
        }
    }

    fn line(name: &str, v: &[Time]) -> String {
        let mut v = v.to_vec();
        v.sort();
        let pct = |p: usize| v[(v.len() - 1) * p / 100];
        format!("{name} p50={} p90={} max={}", pct(50), pct(90), pct(100))
    }

    /// results/iface_resume.md, the pair: `cargo test --release -p mesh
    /// -- --ignored --nocapture pair_measured` in `sim/`. `NODE=1`: a
    /// node restart instead, for contrast.
    #[test]
    #[ignore = "a measurement: 200 seeds at three loss levels, twice"]
    fn pair_measured() {
        let node = std::env::var("NODE").is_ok();
        let outage = |w: &mut World, up: bool| match node {
            true => w.set_node_up(1, up).unwrap(),
            false => w.set_iface_up(1, up).unwrap(),
        };
        for (down_s, loss) in [(5, 0.0), (60, 0.0), (60, 0.1), (60, 0.2)] {
            let (mut us, mut out, mut inn) = (vec![], vec![], vec![]);
            let (mut undelivered, mut unbound, seeds) = (0, 0, 200);
            for seed in 1..=seeds {
                // Until usable, with no traffic added.
                let mut w = pair_world(loss, seed);
                w.run_until(1800 * SEC).unwrap();
                outage(&mut w, false);
                let t0 = w.now + down_s * SEC;
                w.run_until(t0).unwrap();
                outage(&mut w, true);
                let mut s = 0;
                while !usable(&w, 0, 1) {
                    s += 1;
                    assert!(s < 6 * 3600, "never usable");
                    w.run_until(t0 + s * SEC).unwrap();
                }
                us.push(s);
                // A message each way from the moment of the return.
                let mut w = pair_world(loss, seed);
                w.run_until(1800 * SEC).unwrap();
                outage(&mut w, false);
                w.run_until(t0).unwrap();
                let m0 = w.metrics.rx_unbound;
                outage(&mut w, true);
                let (o, i) = probe_pair(&mut w, t0, 3600);
                undelivered += usize::from(o.is_none()) + usize::from(i.is_none());
                out.extend(o);
                inn.extend(i);
                w.run_until(t0 + 600 * SEC).unwrap();
                unbound += w.metrics.rx_unbound - m0;
            }
            println!(
                "MEAS {} pair down={down_s}s loss={loss} seeds={seeds} | {} | {} | {} | undelivered={undelivered} rx_unbound/seed={:.2}",
                if node { "node-restart" } else { "iface-resume" },
                line("usable_s", &us),
                line("returning->neighbor_delivered_s", &out),
                line("neighbor->returning_delivered_s", &inn),
                unbound as f64 / seeds as f64,
            );
        }
    }

    /// results/iface_resume.md, the 20-node mesh: `cargo test --release
    /// -p mesh -- --ignored --nocapture mesh20_measured` in `sim/`.
    /// `NODE=1`: a node restart instead, for contrast.
    #[test]
    #[ignore = "a measurement: 100 seeds of a 20-node mesh for over two hours each"]
    fn mesh20_measured() {
        let node = std::env::var("NODE").is_ok();
        let seeds = 100;
        let (mut us, mut nbrs) = (vec![], 0);
        let (mut col, mut air, mut hel, mut unb) = (0, 0, 0, 0);
        for seed in 1..=seeds {
            let net = crate::topo::t2(lora::RNODE_SF9, 0.0, seed);
            let cfg = SimConfig {
                seed,
                ..SimConfig::default()
            };
            let mut w = World::new(&net.topo, cfg).unwrap();
            w.run_until(7200 * SEC).unwrap();
            // The node with the most neighbors.
            let b = (0..net.topo.nodes.len())
                .max_by_key(|&i| w.hears[i].len())
                .unwrap();
            let ns: Vec<usize> = w.hears[b].keys().copied().collect();
            nbrs += ns.len();
            let outage = |w: &mut World, up: bool| match node {
                true => w.set_node_up(b, up).unwrap(),
                false => w.set_iface_up(b, up).unwrap(),
            };
            outage(&mut w, false);
            let t0 = w.now + 60 * SEC;
            w.run_until(t0).unwrap();
            let m0 = w.metrics.clone();
            outage(&mut w, true);
            let mut s = 0;
            while !ns.iter().all(|&m| usable(&w, b, m)) && s < 4 * 3600 {
                s += 1;
                w.run_until(t0 + s * SEC).unwrap();
            }
            us.push(s);
            w.run_until(t0 + 600 * SEC).unwrap();
            let m = &w.metrics;
            col += m.collisions - m0.collisions;
            hel += m.link_hellos - m0.link_hellos;
            unb += m.rx_unbound - m0.rx_unbound;
            air += m.radio_air_us.iter().sum::<u64>() - m0.radio_air_us.iter().sum::<u64>();
        }
        let f = seeds as f64;
        println!(
            "MEAS {} mesh20 seeds={seeds} neighbors/seed={:.1} | {} | 600s after: collisions/seed={:.1} airtime_s/seed={:.1} hellos/seed={:.1} rx_unbound/seed={:.1}",
            if node { "node-restart" } else { "iface-resume" },
            nbrs as f64 / f,
            line("usable_all_s", &us),
            col as f64 / f,
            air as f64 / f / 1e6,
            hel as f64 / f,
            unb as f64 / f,
        );
    }
}
