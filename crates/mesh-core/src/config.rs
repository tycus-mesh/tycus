//! Configuration, cost classes, metrics and time units shared by the
//! network layer and its drivers.

pub type Time = u64; // microseconds

pub const SEC: Time = 1_000_000;

/// Milliseconds to [`Time`], rounded.
pub fn us(ms: f64) -> Time {
    (ms * 1000.0).round().max(0.0) as Time
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Forwarding {
    /// One logical delivery per recipient (the source fans out).
    Unicast,
    /// One copy per interested branch; broadcast reaches all next hops.
    Multicast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CapPolicy {
    /// No authorization (measures the bare protocol).
    None,
    /// Every router checks the capability carried by the message.
    EveryHop,
    /// The first router checks it and strips it; later hops trust the
    /// upstream router (requires authenticated hop links, which are
    /// modelled, not built).
    FirstHop,
    /// Every router checks, but each link carries the full capability only
    /// once per (publisher, group); afterwards an 8 B reference to the
    /// cached, verified capability plus the source signature.
    CachedRef,
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Config {
    pub forwarding: Forwarding,
    pub caps: CapPolicy,
    pub sub_refresh_s: f64,
    pub sub_expiry_s: f64,
    pub hop_limit: u8,
    pub msg_ttl_s: f64,
    /// Replay cache size (bytes). Each router keeps the group messages it
    /// forwards until they expire, up to this many bytes (oldest evicted
    /// first, counted). It replays them to a new or restored downstream
    /// branch when it joins, to a branch that missed some when it is heard
    /// again, and to a new upstream after a reroute. Recovery is only
    /// possible for messages still in the cache of the node that replays;
    /// at 0 nothing is cached, so nothing is recovered.
    pub replay_bytes: usize,
    /// How long (s) dedup state and refusals outlive a message's local
    /// expiry. A copy's age can under-count what really elapsed (time on
    /// the wire isn't counted, a restart loses the time since the last
    /// clock checkpoint, spec/net.md "Age"), so a copy that arrives this much
    /// "younger" than the first is still recognized as a duplicate.
    pub expiry_slack_s: f64,
    /// Longest lifetime accepted from any sender (s): a protocol bound,
    /// deliberately not the local `msg_ttl_s`, so nodes may use different
    /// lifetimes. Bounds how long a sender can pin dedup state.
    pub max_lifetime_s: f64,
    /// Lifetime of originated unicast messages (s); `None` = `msg_ttl_s`.
    pub unicast_ttl_s: Option<f64>,
    /// At most this many group trees (bounds state a neighbor can create).
    pub max_trees: usize,
    /// At most this many trees in which one neighbor holds a branch.
    pub max_branches_per_neighbor: usize,
    /// The announce period *P* (s): one for the whole network
    /// (spec/net.md, Routing, Timing). Announces live 3*P*
    /// ([`Config::announce_lifetime_s`]); the budget rule bounds it.
    pub announce_s: f64,
    /// Most seqno requests this node sends per announce period, all
    /// targets together (spec/net.md, Routing, Seqno requests, Limits).
    pub seqno_per_period: usize,
}

/// Shortest announce period (s): its shortest jittered period, 0.75 of
/// it, stays above the one-minute bound on passing announces on
/// (spec/net.md, Routing, Timing). Whoever reads [`Config::announce_s`]
/// from configuration refuses a lower value.
pub const MIN_ANNOUNCE_S: f64 = 120.0;
/// Most origins a route table keeps beyond the node's neighbors: a
/// protocol bound (spec/net.md, Routing, Cap).
pub const MAX_ROUTES: usize = 1024;
/// Longest announce lifetime a receiver takes (s): 1 day, which bounds how
/// long a made-up origin holds a route-table entry (spec/net.md, Announce).
pub const MAX_ANNOUNCE_LIFETIME_S: u32 = 86_400;
/// The fixed lifetime of a seqno request (s) (spec/delivery.md §2). It is
/// also the shortest gap between two requests for one target and between
/// two answers of one target (spec/net.md, Routing, Seqno requests).
pub const SEQNO_LIFETIME_S: u32 = 60;

impl Config {
    /// Lifetime of an originated announce (s): 3*P*, at most
    /// [`MAX_ANNOUNCE_LIFETIME_S`].
    pub fn announce_lifetime_s(&self) -> u32 {
        (3.0 * self.announce_s).min(f64::from(MAX_ANNOUNCE_LIFETIME_S)) as u32
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            forwarding: Forwarding::Multicast,
            caps: CapPolicy::None,
            sub_refresh_s: 1800.0,
            sub_expiry_s: 5400.0,
            hop_limit: 16,
            msg_ttl_s: 6.0 * 3600.0,
            replay_bytes: 16 * 1024,
            expiry_slack_s: 300.0,
            max_lifetime_s: 7.0 * 86_400.0,
            unicast_ttl_s: None,
            max_trees: 2_048,
            max_branches_per_neighbor: 512,
            announce_s: 9000.0,
            seqno_per_period: 16,
        }
    }
}

// ---- metrics ----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Class {
    /// First transmission of a data message's fragments.
    Data = 0,
    /// Retransmitted data fragments (repair).
    Repair = 1,
    /// Steady-state upkeep: joins and refreshes, hellos, ACKs and NACKs.
    Control = 2,
    /// Recovery after disruption: link-state notices, reroute joins and
    /// prunes, replays.
    Recovery = 3,
    /// Security control: revocation records (and their ACKs).
    Security = 4,
}

pub const CLASSES: usize = 5;

#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Metrics {
    pub hop_failures: u64,
    pub expired: u64,
    pub queue_drops: u64,
    pub unauthorized: u64,
    pub duplicates: u64,
    /// Same (source, message id) seen again with different contents.
    pub conflicts: u64,
    /// Joins refused by `max_trees` / `max_branches_per_neighbor`.
    pub state_limited: u64,
    /// Group data refused because this node is not on the group's tree.
    pub off_tree: u64,
    /// Messages refused for a lifetime beyond `max_lifetime_s`.
    pub bad_lifetime: u64,
    /// Unicast messages dropped rather than sent back out their arrival link.
    pub split_horizon: u64,
    /// Frames or messages that failed to decode (dropped).
    pub malformed: u64,
    /// Route repair: tree reroutes, prunes sent.
    pub reroutes: u64,
    pub prunes: u64,
    /// The path transmissions to a neighbor take moved to another link
    /// (`NetNode::path_up` and friends).
    pub path_switches: u64,
    /// Replay buffer: messages offered again to joining branches, to
    /// branches that fell behind and to a new upstream (the link leaves out
    /// those the neighbor already accepted), and cache entries dropped by
    /// quota or because the message expired (unrecoverable from this
    /// cache).
    pub replayed: u64,
    /// Revocations newly applied (per node), and revoked-capability
    /// rejections.
    pub revocations_applied: u64,
    pub revoked_rejections: u64,
    pub replay_evicted_quota: u64,
    pub replay_expired: u64,
    /// Refused as naming a capability reference the receiver lacks.
    pub unknown_ref: u64,
    /// Unicast deferred for want of a usable next hop.
    pub no_route: u64,
    /// Refused for exceeding the hop limit (unicast relays).
    pub hop_limit: u64,
    /// Revocations refused past the per-group bound.
    pub revocation_limited: u64,
    /// Times a group's revocation state was dropped on leaving its tree.
    pub revocations_evicted: u64,
    /// Permanent refusals received from neighbors (real nodes).
    pub hop_rejections: u64,
    /// Explicit branch failures ([`crate::node::BranchFailure`]): a group
    /// message this node took that one branch did not get, because its
    /// queue was full, or the link never takes a message that large.
    pub branch_failed_full: u64,
    pub branch_failed_too_large: u64,
    /// Messages not taken (or local sends refused) because no branch's
    /// queue had room ([`crate::Defer::NextHopFull`]).
    pub next_hop_full: u64,
}
