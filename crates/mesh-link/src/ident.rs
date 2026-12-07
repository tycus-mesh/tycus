//! Stable link identity, shared by the daemon, the simulator and link
//! drivers.
//!
//! - An [`InterfaceId`] is a configured local interface name. It is never
//!   an index: it survives restarts and reordering, and renaming one is an
//!   explicit migration of the state stored under it.
//! - A [`PeerId`] is the neighbor's authenticated node id.
//! - A [`LinkId`] is one (interface, peer) pair, so two interfaces to the
//!   same peer (QUIC and LoRa, say) are two links.
//!
//! A link-local address ([`crate::Addr`] on a radio, a socket address on
//! IP) is a transport locator, not an identity: a per-interface
//! [`NeighborTable`] maps it to the peer whose LinkHello bound it.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use anyhow::{Result, ensure};

use crate::frame::{Frame, LinkCaps};
use crate::{Addr, Time};

/// Longest interface name.
pub const MAX_INTERFACE_NAME: usize = 32;

/// A configured local interface name: 1 to [`MAX_INTERFACE_NAME`] ASCII
/// letters, digits, `-` or `_`, starting with a letter.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceId(String);

impl InterfaceId {
    pub fn new(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && name.len() <= MAX_INTERFACE_NAME,
            "interface name {name:?} must be 1 to {MAX_INTERFACE_NAME} characters"
        );
        ensure!(
            name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
            "interface name {name:?} must start with a letter and hold only letters, digits, '-' and '_'"
        );
        Ok(Self(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InterfaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A neighbor's authenticated node id (the same bytes as
/// `mesh_core::NodeId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 16]);

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// One link: a peer as reached over one local interface.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkId {
    pub iface: InterfaceId,
    pub peer: PeerId,
}

impl LinkId {
    pub fn new(iface: InterfaceId, peer: PeerId) -> Self {
        Self { iface, peer }
    }
}

impl fmt::Display for LinkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.iface, self.peer)
    }
}

/// A link as the network layer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub id: LinkId,
    pub caps: LinkCaps,
}

/// A bound address: the neighbor whose LinkHello proved the address its
/// own (`spec/net.md`, LinkHello).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub peer: PeerId,
    /// Its Ed25519 public key.
    pub public: [u8; 32],
    /// The boot epoch its hello named: a hello from the same node at a
    /// later epoch means it restarted, and frames from an earlier one are
    /// ignored ([`earlier`]).
    pub boot: u16,
    /// The node ids of every key in its checked chain, its own included:
    /// a network revocation of any of them drops the binding.
    pub chain: Vec<PeerId>,
    /// The pair key of this node and it on this medium
    /// ([`crate::pairkey`]), which tags its hop replies.
    pub pair: [u8; 32],
}

/// What [`NeighborTable::bind`] changed at the address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// The same node at the same boot epoch, already up: nothing.
    Unchanged,
    /// The same node at the same boot epoch, whose binding was down: up
    /// again (`spec/net.md`, LinkHello, "Liveness", a hello is proof).
    Revived,
    /// A change: the address bound for the first time (`None`), or the
    /// binding it replaced, of another node at any boot epoch or of the
    /// same node at a later one (`spec/net.md`, LinkHello, "Binding" and
    /// reset 2).
    Changed(Option<Neighbor>),
    /// Nothing: a hello from the bound node at a boot epoch earlier than
    /// the binding's, a replay from before its restart (`spec/link.md`,
    /// Earlier boot epochs). The binding stays as it was.
    Refused,
}

/// Whether boot epoch `a` is earlier than `b`, compared as serial numbers
/// on 16 bits (RFC 1982; `spec/link.md`, Earlier boot epochs): `b - a` mod
/// 2¹⁶ is between 1 and 2¹⁵.
pub fn earlier(a: u16, b: u16) -> bool {
    (1..=0x8000).contains(&b.wrapping_sub(a))
}

/// Exact completions in one boot epoch. A link sequence authenticates no
/// ordering between peers. Seeing one number says nothing about earlier ones.
/// The u16 space needs at most 8 KiB, allocated as the interface uses it.
#[derive(Clone, Debug, Default)]
struct CompletedSeqs(Vec<u64>);

impl CompletedSeqs {
    fn contains(&self, seq: u16) -> bool {
        self.0
            .get(usize::from(seq / 64))
            .is_some_and(|word| word & (1 << (seq % 64)) != 0)
    }

    fn record(&mut self, seq: u16) {
        let index = usize::from(seq / 64);
        if index >= self.0.len() {
            self.0.resize((index + 1).next_power_of_two(), 0);
        }
        self.0[index] |= 1 << (seq % 64);
    }
}

/// Bounded ring of signed `LinkHello` message ids seen for one `(addr, peer, boot)`,
/// preventing re-framed `LinkHello` replays without trusting unauthenticated link
/// sequence numbers. Stored solely in `RememberedPeer` to avoid duplicating or
/// cloning the ring on every verified data packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SeenHellos(VecDeque<[u8; 8]>);

impl SeenHellos {
    fn contains(&self, id: &[u8; 8]) -> bool {
        self.0.iter().any(|x| x == id)
    }

    fn insert(&mut self, id: [u8; 8]) {
        if self.contains(&id) {
            return;
        }
        if self.0.len() >= MAX_SEEN_HELLOS {
            self.0.pop_front();
        }
        self.0.push_back(id);
    }
}

/// Epoch, verified completions, and signed hello history remembered per
/// `(addr, peer)` across unbinds, capped at [`MAX_REMEMBERED_PEERS`], so a
/// recorder cannot replay an old `LinkHello` after silence unbinding or
/// address reuse.
#[derive(Clone, Debug, Default)]
struct RememberedPeer {
    boot: u16,
    /// Highest authenticated Probe nonce for this peer, address and epoch.
    probe_high: Option<u16>,
    /// When we last admitted a Pong for this binding.
    last_pong: Option<Time>,
    completed: CompletedSeqs,
    seen_hellos: SeenHellos,
    heard: Time,
}

/// Cap on peers remembered across unbinds (keeps memory bounded).
const MAX_REMEMBERED_PEERS: usize = 128;
/// Cap on remembered address entries per peer across unbinds.
const MAX_REMEMBERED_PER_PEER: usize = 2;
/// Cap on active bound addresses per peer on one interface.
pub const MAX_ADDRS_PER_PEER: usize = 2;
/// Cap on total active bindings on one interface.
pub const MAX_ACTIVE_BINDINGS: usize = 128;
/// Cap on signed LinkHello message ids remembered per `(addr, peer, boot)`.
const MAX_SEEN_HELLOS: usize = 1024;

/// A binding and its liveness (`spec/net.md`, LinkHello, "Liveness").
#[derive(Clone, Debug)]
struct Binding {
    n: Neighbor,
    /// When a frame from the address was last heard (`spec/link.md`,
    /// Liveness).
    heard: Time,
    /// Given up on as silent [`DOWN_AFTER`] times in a row, and not heard
    /// to hear us since.
    down: bool,
    /// Silent give-ups since it was last bound or heard to hear us.
    silent: u8,
    /// Next time to send a lightweight [`Frame::Probe`] while this binding is
    /// down and custody work is owed to its peer.
    probe_at: Option<Time>,
    /// Current exponential backoff interval for down-binding probes.
    probe_gap: Time,
    /// Local epoch, nonce and expiry of the most recently issued probe.
    probe_nonce: Option<(u16, u16, Time)>,
}

/// One probe due to be sent to a down binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeDue<A> {
    pub addr: A,
    pub peer: PeerId,
    pub pair: [u8; 32],
    pub nonce: u16,
}

/// How many consecutive give-ups on a silent receiver put its binding down
/// (`spec/net.md`, LinkHello, "Liveness"): transient bursts of frame loss or
/// collisions are not taken for a neighbor that is gone.
pub const DOWN_AFTER: u8 = 3;

/// Shortest initial backoff between lightweight probes of a down binding
/// when custody work is owed to it (30 s).
pub const PROBE_MIN: Time = 30_000_000;

/// Jitter `gap` uniformly into `[0.75 * gap, 1.25 * gap]`.
fn jittered(gap: Time, rand: &mut impl FnMut(Time) -> Time) -> Time {
    let lo = gap.saturating_mul(3) / 4;
    let span = (gap / 2).max(1);
    lo.saturating_add(rand(span))
}

/// One interface's bindings: link-local address → neighbor. An address
/// names at most one neighbor, and a new binding replaces the old one. A
/// neighbor may be bound at several addresses (one per interface it has
/// on the medium).
///
/// Each binding is up or down (`spec/net.md`, LinkHello, "Liveness"): a
/// hello that binds leaves it up, [`DOWN_AFTER`] give-ups in a row on a
/// silent receiver put it down ([`NeighborTable::gave_up_silent`]), and
/// only proof that the neighbor hears us brings it up again
/// ([`NeighborTable::heard_us`], or a hello).
/// A binding unheard for the silence horizon is dropped
/// ([`NeighborTable::silent`]).
#[derive(Clone, Debug)]
pub struct NeighborTable<A> {
    iface: InterfaceId,
    /// Nonces issued in the local boot epoch, shared by all destinations.
    probe_counter: (u16, u16),
    by_addr: BTreeMap<A, Binding>,
    /// Last epoch and verified completions per `(addr, peer)` across unbinds and
    /// address takeovers. Keyed by `(addr, peer)` because boot epochs and
    /// sequence counters are per-interface (one peer with two addresses on the
    /// medium has independent boot counters).
    remembered: BTreeMap<(A, PeerId), RememberedPeer>,
}

impl<A: Ord + Copy + fmt::Debug> NeighborTable<A> {
    pub fn new(iface: InterfaceId) -> Self {
        Self {
            iface,
            probe_counter: (0, 0),
            by_addr: BTreeMap::new(),
            remembered: BTreeMap::new(),
        }
    }

    pub fn iface(&self) -> &InterfaceId {
        &self.iface
    }

    /// Bind `addr` to `n`, a LinkHello taken at `now`, replacing any
    /// earlier binding there.
    pub fn bind(&mut self, addr: A, n: Neighbor, now: Time) -> Bind {
        self.bind_with_hello(addr, n, now, None)
    }

    /// Bind `addr` to `n`, a LinkHello taken at `now` with signed network
    /// message id `hello_id` (when arrived over the air). Refuses any hello
    /// whose boot epoch is earlier than the active or remembered epoch for
    /// `(addr, n.peer)`, whose signed `hello_id` has already been accepted in
    /// the same `(addr, n.peer, boot)`, or that exceeds [`MAX_ACTIVE_BINDINGS`].
    /// If `n.peer` already holds [`MAX_ADDRS_PER_PEER`] active bindings at
    /// other addresses, only a down binding may be displaced.
    /// Does not record completions from unauthenticated link transfer
    /// sequence numbers.
    pub fn bind_with_hello(
        &mut self,
        addr: A,
        n: Neighbor,
        now: Time,
        hello_id: Option<[u8; 8]>,
    ) -> Bind {
        self.bind_with_hello_evicting(addr, n, now, hello_id).0
    }

    /// Like [`NeighborTable::bind_with_hello`], also returning any older
    /// active binding of `n.peer` evicted to stay within
    /// [`MAX_ADDRS_PER_PEER`] so the caller can report [`Event::Unbound`].
    pub fn bind_with_hello_evicting(
        &mut self,
        addr: A,
        n: Neighbor,
        now: Time,
        hello_id: Option<[u8; 8]>,
    ) -> (Bind, Option<(A, Neighbor)>) {
        // Check remembered epoch + signed hello history for `(addr, n.peer)`
        // across unbinds and address takeovers. `seen_hellos` lives solely in
        // `self.remembered` so verified data packets never clone it (M2).
        if let Some(rem) = self.remembered.get(&(addr, n.peer))
            && (earlier(n.boot, rem.boot)
                || (n.boot == rem.boot && hello_id.is_some_and(|id| rem.seen_hellos.contains(&id))))
        {
            return (Bind::Refused, None);
        }

        // Enforce active binding table caps before mutating state:
        // - If `n.peer` already holds `MAX_ADDRS_PER_PEER` other addresses,
        //   replace its oldest down binding so legitimate radio
        //   address reconfigurations succeed without growing the table.
        // - If the table is still at `MAX_ACTIVE_BINDINGS` for a brand-new
        //   address, refuse.
        let same_peer_here = self.by_addr.get(&addr).is_some_and(|b| b.n.peer == n.peer);
        let mut evicted = None;
        if !same_peer_here {
            let peer_addrs = self.by_addr.values().filter(|b| b.n.peer == n.peer).count();
            if peer_addrs >= MAX_ADDRS_PER_PEER {
                let Some(old_addr) = self
                    .by_addr
                    .iter()
                    .filter(|(_, b)| b.n.peer == n.peer && b.down)
                    .min_by_key(|(_, b)| b.heard)
                    .map(|(a, _)| *a)
                else {
                    return (Bind::Refused, None);
                };
                evicted = self.by_addr.remove(&old_addr).map(|b| (old_addr, b.n));
            } else if !self.by_addr.contains_key(&addr) && self.by_addr.len() >= MAX_ACTIVE_BINDINGS
            {
                return (Bind::Refused, None);
            }
        }

        let new = Binding {
            n: n.clone(),
            heard: now,
            down: false,
            silent: 0,
            probe_at: None,
            probe_gap: 0,
            probe_nonce: None,
        };
        let change = match self.by_addr.get(&addr) {
            Some(b) if b.n.peer == new.n.peer && b.n.boot == new.n.boot => {
                if b.down {
                    Bind::Revived
                } else {
                    Bind::Unchanged
                }
            }
            old => Bind::Changed(old.map(|b| b.n.clone())),
        };
        self.by_addr.insert(addr, new);
        self.remember_peer(addr, n.peer, n.boot, hello_id, now);
        (change, evicted)
    }

    fn remember_peer(
        &mut self,
        addr: A,
        peer: PeerId,
        boot: u16,
        hello_id: Option<[u8; 8]>,
        now: Time,
    ) {
        let key = (addr, peer);
        if !self.remembered.contains_key(&key) {
            let peer_count = self.remembered.keys().filter(|(_, p)| *p == peer).count();
            if peer_count >= MAX_REMEMBERED_PER_PEER
                && let Some(oldest) = self
                    .remembered
                    .iter()
                    .filter(|((a, p), _)| {
                        *p == peer && self.by_addr.get(a).is_none_or(|b| b.n.peer != *p)
                    })
                    .min_by_key(|(_, r)| r.heard)
                    .map(|(k, _)| *k)
            {
                self.remembered.remove(&oldest);
            }
            if self.remembered.len() >= MAX_REMEMBERED_PEERS {
                // Evict the oldest unheard remembered entry (never one currently bound).
                if let Some(oldest) = self
                    .remembered
                    .iter()
                    .filter(|((a, p), _)| self.by_addr.get(a).is_none_or(|b| b.n.peer != *p))
                    .min_by_key(|(_, r)| r.heard)
                    .map(|(k, _)| *k)
                {
                    self.remembered.remove(&oldest);
                }
            }
        }
        let rem = self.remembered.entry(key).or_default();
        if rem.boot != boot {
            *rem = RememberedPeer {
                boot,
                ..Default::default()
            };
        }
        if let Some(id) = hello_id {
            rem.seen_hellos.insert(id);
        }
        rem.heard = now;
    }

    /// Whether a `Data` frame from bound address `addr` at `(boot, seq)` is a
    /// replay of an already-completed same-epoch transfer.
    /// A retained completion of the same fragment count can still answer a retry.
    pub fn is_replayed_seq(&self, addr: A, boot: u16, seq: u16) -> bool {
        self.by_addr
            .get(&addr)
            .filter(|b| b.n.boot == boot)
            .and_then(|b| self.remembered.get(&(addr, b.n.peer)))
            .is_some_and(|r| r.completed.contains(seq))
    }

    /// Record transfer `(addr, boot, seq)` as completed in the active
    /// binding's remembered peer state.
    pub fn record_seq(&mut self, addr: A, boot: u16, seq: u16, now: Time) {
        let Some(b) = self.by_addr.get_mut(&addr) else {
            return;
        };
        if b.n.boot != boot {
            return;
        }
        let rem = self
            .remembered
            .get_mut(&(addr, b.n.peer))
            .expect("active binding remembered");
        rem.completed.record(seq);
        rem.heard = now;
    }

    /// Forget whatever `addr` is bound to.
    pub fn unbind(&mut self, addr: A) -> Option<Neighbor> {
        self.by_addr.remove(&addr).map(|b| b.n)
    }

    /// Drop every binding whose chain names `id` (a network revocation),
    /// returning them.
    pub fn revoke(&mut self, id: PeerId) -> Vec<(A, Neighbor)> {
        self.drop_where(|b| b.n.chain.contains(&id))
    }

    /// Drop every binding unheard for `horizon` at `now` (`spec/net.md`,
    /// LinkHello, "Liveness", silence), up or down, returning them.
    pub fn silent(&mut self, now: Time, horizon: Time) -> Vec<(A, Neighbor)> {
        self.drop_where(|b| now.saturating_sub(b.heard) >= horizon)
    }

    fn drop_where(&mut self, f: impl Fn(&Binding) -> bool) -> Vec<(A, Neighbor)> {
        let gone: Vec<A> = self
            .by_addr
            .iter()
            .filter(|(_, b)| f(b))
            .map(|(a, _)| *a)
            .collect();
        gone.into_iter()
            .filter_map(|a| Some((a, self.by_addr.remove(&a)?.n)))
            .collect()
    }

    /// The interface resumes at `now` after a stop (`spec/link.md`,
    /// Stopping and starting an interface): every binding is up and heard
    /// at `now`, with no silent give-up counted.
    pub fn resume(&mut self, now: Time) {
        for b in self.by_addr.values_mut() {
            (b.heard, b.down, b.silent) = (now, false, 0);
            (b.probe_at, b.probe_gap, b.probe_nonce) = (None, 0, None);
        }
    }

    /// A frame from `addr` was heard at `now`. Whether it is bound.
    pub fn heard(&mut self, addr: A, now: Time) -> bool {
        match self.by_addr.get_mut(&addr) {
            Some(b) => {
                b.heard = b.heard.max(now);
                true
            }
            None => false,
        }
    }

    /// A frame from `addr` heard at `now` proves the neighbor there hears
    /// this interface (`spec/link.md`, Liveness, "heard us"). Whether that
    /// brought a down binding up again. It clears the count of silent
    /// give-ups and any pending down-binding probe state.
    pub fn heard_us(&mut self, addr: A, now: Time) -> bool {
        match self.by_addr.get_mut(&addr) {
            Some(b) => {
                b.heard = b.heard.max(now);
                b.silent = 0;
                (b.probe_at, b.probe_gap, b.probe_nonce) = (None, 0, None);
                std::mem::replace(&mut b.down, false)
            }
            None => false,
        }
    }

    /// Synchronize down-binding probe timers with the set of peers currently
    /// owed custody work (and with no other live link up). Each down binding
    /// whose peer is owed gets an initial jittered probe at `imin` (capped at
    /// `imax`) if not already armed; bindings that are up or no longer owed
    /// are disarmed (keeping `probe_nonce` so an in-flight Pong can still
    /// verify).
    pub fn sync_owed(
        &mut self,
        now: Time,
        imin: Time,
        imax: Time,
        mut rand: impl FnMut(Time) -> Time,
        is_owed: impl Fn(PeerId) -> bool,
    ) {
        let imax = imax.max(1);
        let init = imin.min(imax).max(1);
        for b in self.by_addr.values_mut() {
            if !b.down || !is_owed(b.n.peer) {
                b.probe_at = None;
                b.probe_gap = 0;
                continue;
            }
            if b.probe_at.is_none() {
                b.probe_gap = init;
                b.probe_at = Some(now.saturating_add(jittered(init, &mut rand)));
            }
        }
    }

    /// Earliest time at which any down binding is due for a probe.
    pub fn next_probe(&self) -> Option<Time> {
        self.by_addr
            .values()
            .filter(|b| b.down)
            .filter_map(|b| b.probe_at)
            .min()
    }

    /// Return every down binding whose probe timer has fired by `now`,
    /// recording a fresh nonce and doubling its backoff up to `imax`.
    pub fn poll_probes(
        &mut self,
        now: Time,
        imax: Time,
        mut rand: impl FnMut(Time) -> Time,
        local_boot: u16,
    ) -> Vec<ProbeDue<A>> {
        if self.probe_counter.0 != local_boot {
            self.probe_counter = (local_boot, 0);
        }
        let imax = imax.max(1);
        let mut due = Vec::new();
        for (&addr, b) in &mut self.by_addr {
            if !b.down || !b.probe_at.is_some_and(|t| t <= now) {
                continue;
            }
            let next_gap = b.probe_gap.saturating_mul(2).min(imax).max(1);
            b.probe_gap = next_gap;
            let expires = now.saturating_add(jittered(next_gap, &mut rand));
            b.probe_at = Some(expires);
            // Reusing a nonce in one boot would also reuse its valid Pong.
            // At exhaustion a hello can still recover this binding.
            let Some(nonce) = self.probe_counter.1.checked_add(1) else {
                b.probe_nonce = None;
                continue;
            };
            self.probe_counter.1 = nonce;
            b.probe_nonce = Some((local_boot, nonce, expires));
            due.push(ProbeDue {
                addr,
                peer: b.n.peer,
                pair: b.n.pair,
                nonce,
            });
        }
        due
    }

    /// A pair-authenticated Probe at this binding's epoch. Admit a response to
    /// each increasing nonce at most once, paced by the local probe interval.
    /// Remember even a rate-limited nonce so repeating it cannot refresh silence.
    pub fn accept_probe(
        &mut self,
        addr: A,
        boot: u16,
        nonce: u16,
        now: Time,
        min_gap: Time,
    ) -> bool {
        let Some(b) = self.by_addr.get_mut(&addr).filter(|b| b.n.boot == boot) else {
            return false;
        };
        let remembered = self
            .remembered
            .get_mut(&(addr, b.n.peer))
            .expect("active binding remembered");
        if remembered.probe_high.is_some_and(|high| nonce <= high) {
            return false;
        }
        remembered.probe_high = Some(nonce);
        if remembered
            .last_pong
            .is_some_and(|last| now.saturating_sub(last) < min_gap)
        {
            return false;
        }
        remembered.last_pong = Some(now);
        b.heard = b.heard.max(now);
        true
    }

    /// Accept a verified [`Frame::Pong`] from `addr` echoing `nonce` at `now`.
    /// Only revives the binding if `nonce` matches the most recently sent
    /// probe (preventing replay of stale Pongs from earlier in the same boot
    /// epoch). Returns whether a down binding came up.
    pub fn accept_pong(&mut self, addr: A, local_boot: u16, nonce: u16, now: Time) -> bool {
        let matches = self
            .by_addr
            .get(&addr)
            .and_then(|b| b.probe_nonce)
            .is_some_and(|(boot, expected, expires)| {
                boot == local_boot && expected == nonce && now < expires
            });
        if !matches {
            return false;
        }
        self.heard_us(addr, now)
    }

    /// The link layer gave up on `addr` as a receiver silent through its
    /// absent rounds. At the [`DOWN_AFTER`]th such give-up in a row its
    /// binding goes down. Whether this put it down.
    pub fn gave_up_silent(&mut self, addr: A) -> bool {
        let Some(b) = self.by_addr.get_mut(&addr) else {
            return false;
        };
        b.silent = b.silent.saturating_add(1);
        b.silent >= DOWN_AFTER && !std::mem::replace(&mut b.down, true)
    }

    pub fn get(&self, addr: A) -> Option<&Neighbor> {
        self.by_addr.get(&addr).map(|b| &b.n)
    }

    /// A neighbor authenticates its epoch in its signed LinkHello. Until
    /// then only broadcasts are reassembled, so a hello may establish it.
    pub fn data_from(&self, addr: A, boot: u16) -> Option<&Neighbor> {
        self.get(addr).filter(|n| n.boot == boot)
    }

    /// Whether `addr` is bound and its binding up.
    pub fn is_up(&self, addr: A) -> bool {
        self.by_addr.get(&addr).is_some_and(|b| !b.down)
    }

    /// Whether `peer` has a binding that is up: a datagram link to it is
    /// up (`spec/net.md`, Neighbors and links).
    pub fn peer_up(&self, peer: PeerId) -> bool {
        self.by_addr.values().any(|b| b.n.peer == peer && !b.down)
    }

    /// The address `peer` is reached at: the lowest it is bound at with
    /// its binding up, else the lowest it is bound at.
    pub fn addr_of(&self, peer: PeerId) -> Option<A> {
        let mut at = self.by_addr.iter().filter(|(_, b)| b.n.peer == peer);
        let first = at.clone().next().map(|(a, _)| *a);
        at.find(|(_, b)| !b.down).map(|(a, _)| *a).or(first)
    }

    /// The link `addr` reaches, if it is bound.
    pub fn link(&self, addr: A) -> Option<LinkId> {
        self.get(addr)
            .map(|n| LinkId::new(self.iface.clone(), n.peer))
    }

    pub fn iter(&self) -> impl Iterator<Item = (A, &Neighbor)> + '_ {
        self.by_addr.iter().map(|(a, b)| (*a, &b.n))
    }
}

impl NeighborTable<Addr> {
    /// Whether to take `frame`, its tag verified (`spec/link.md`, Unbound
    /// addresses and Earlier boot epochs): any frame from a bound address,
    /// but a Data frame outside the binding's boot epoch is
    /// taken as if the address were unbound
    /// ([`NeighborTable::data_from`]): from an unbound address only a
    /// broadcast Data frame, which may be a LinkHello's.
    pub fn takes(&self, frame: &Frame) -> bool {
        match frame {
            Frame::Data { src, boot, rx, .. } => {
                self.data_from(*src, *boot).is_some() || rx.is_empty()
            }
            _ => self.get(frame.src()).is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(s: &str) -> InterfaceId {
        InterfaceId::new(s).unwrap()
    }

    #[test]
    fn interface_names_are_validated() {
        for ok in [
            "quic",
            "lora0",
            "wan-2",
            "a_b",
            &"x".repeat(MAX_INTERFACE_NAME),
        ] {
            assert_eq!(iface(ok).as_str(), ok);
        }
        for bad in [
            "",
            "0lan",
            "-x",
            "a b",
            "a:b",
            "127.0.0.1:7000",
            "é",
            &"x".repeat(MAX_INTERFACE_NAME + 1),
        ] {
            assert!(InterfaceId::new(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn links_to_one_peer_over_two_interfaces_are_distinct() {
        let p = PeerId([7; 16]);
        let quic = LinkId::new(iface("quic"), p);
        let lora = LinkId::new(iface("lora"), p);
        assert_ne!(quic, lora);
        assert_eq!(quic, LinkId::new(iface("quic"), p));
        assert_eq!(quic.to_string(), format!("quic/{}", "07".repeat(16)));
    }

    fn n(b: u8, chain: &[u8]) -> Neighbor {
        Neighbor {
            peer: PeerId([b; 16]),
            public: [b; 32],
            boot: 1,
            chain: chain.iter().map(|c| PeerId([*c; 16])).collect(),
            pair: [0; 32],
        }
    }

    #[test]
    fn neighbor_table_rebinds_and_drops_revoked_chains() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        let (a, b) = (PeerId([1; 16]), PeerId([2; 16]));
        assert_eq!(t.bind(10, n(1, &[1, 9]), 0), Bind::Changed(None));
        assert_eq!(t.get(10).map(|x| x.peer), Some(a));
        assert_eq!(t.link(10), Some(LinkId::new(iface("lora"), a)));
        assert_eq!(t.addr_of(a), Some(10));
        // A new binding replaces the old one; one node may hold two
        // addresses.
        assert_eq!(
            t.bind(10, n(2, &[2]), 0),
            Bind::Changed(Some(n(1, &[1, 9])))
        );
        assert_eq!(t.bind(11, n(1, &[1, 9]), 0), Bind::Changed(None));
        assert_eq!(t.bind(12, n(1, &[1, 9]), 0), Bind::Changed(None));
        assert_eq!(t.addr_of(b), Some(10));
        assert_eq!(t.addr_of(a), Some(11));
        assert_eq!(t.iter().count(), 3);
        // Revoking a key in a chain drops every binding through it.
        let gone: Vec<Addr> = t
            .revoke(PeerId([9; 16]))
            .into_iter()
            .map(|(x, _)| x)
            .collect();
        assert_eq!(gone, [11, 12]);
        assert_eq!(t.addr_of(a), None);
        assert_eq!(t.unbind(10).map(|x| x.peer), Some(b));
        assert_eq!(t.link(10), None);
    }

    #[test]
    fn epochs_compare_as_serial_numbers() {
        assert!(earlier(1, 2) && !earlier(2, 1) && !earlier(2, 2));
        // Across the wrap: 0 comes after 65535.
        assert!(earlier(u16::MAX, 0) && !earlier(0, u16::MAX));
        assert!(earlier(65530, 3));
        // Half the circle ahead is the limit.
        assert!(earlier(0, 0x8000) && !earlier(0, 0x8001));
    }

    #[test]
    fn the_bound_nodes_hello_from_an_earlier_epoch_is_refused() {
        let at = |boot| Neighbor { boot, ..n(1, &[1]) };
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        t.bind(10, at(5), 0);
        t.gave_up_silent(10);
        // An earlier epoch, even across the wrap, changes nothing: not
        // heard, the give-up count kept, no restart.
        assert_eq!(t.bind(10, at(4), 7), Bind::Refused);
        assert_eq!(t.bind(10, at(5u16.wrapping_sub(0x8000)), 7), Bind::Refused);
        assert_eq!(t.get(10).map(|x| x.boot), Some(5));
        for _ in 1..DOWN_AFTER - 1 {
            assert!(!t.gave_up_silent(10));
        }
        assert!(t.gave_up_silent(10), "the count wasn't cleared");
        assert_eq!(t.silent(7, 7).len(), 1, "not heard since 0");
        // A later one is a restart, across the wrap too.
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        t.bind(10, at(u16::MAX), 0);
        assert_eq!(t.bind(10, at(0), 1), Bind::Changed(Some(at(u16::MAX))));
        // Another node binds whatever its epoch: epochs are each node's
        // own, so the address moved to another device.
        let other = Neighbor {
            boot: u16::MAX,
            ..n(2, &[2])
        };
        assert_eq!(t.bind(10, other.clone(), 2), Bind::Changed(Some(at(0))));
        assert_eq!(t.get(10), Some(&other));
    }

    #[test]
    fn addressed_data_requires_the_exact_bound_epoch() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        t.bind(
            10,
            Neighbor {
                boot: 5,
                ..n(1, &[1])
            },
            0,
        );
        let data = |src, boot, rx: Vec<Addr>| Frame::Data {
            src,
            boot,
            seq: 0,
            idx: 0,
            total: 1,
            left: 0,
            rx,
            chunk: vec![],
        };
        assert!(t.takes(&data(10, 5, vec![1])));
        assert!(!t.takes(&data(10, 6, vec![1])));
        assert!(
            t.takes(&data(10, 6, vec![])),
            "a new epoch can send its hello"
        );
        assert!(!t.takes(&data(10, 4, vec![1])));
        // An earlier epoch's broadcast is taken as from an unbound
        // address: it may be another node's hello, the address moved.
        assert!(t.takes(&data(10, 4, vec![])));
        assert!(t.data_from(10, 4).is_none());
        assert!(t.data_from(10, 5).is_some() && t.data_from(10, 6).is_none());
        // Unbound: broadcasts only, at any epoch.
        assert!(t.takes(&data(11, 0, vec![])));
        assert!(!t.takes(&data(11, 0, vec![1])));
        // Feedback names this node's epoch, not the sender's.
        let ack = Frame::Ack {
            src: 10,
            to: 1,
            boot: 0,
            seq: 0,
        };
        assert!(t.takes(&ack));
    }

    #[test]
    fn a_binding_goes_down_comes_up_on_proof_and_goes_when_silent() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        let a = PeerId([1; 16]);
        t.bind(10, n(1, &[1]), 0);
        // A repeat hello changes nothing; a new epoch does.
        assert_eq!(t.bind(10, n(1, &[1]), 5), Bind::Unchanged);
        let mut later = n(1, &[1]);
        later.boot = 2;
        assert_eq!(
            t.bind(10, later.clone(), 6),
            Bind::Changed(Some(n(1, &[1])))
        );
        assert!(t.is_up(10) && t.peer_up(a));
        // Silent give-ups below DOWN_AFTER leave it up; the DOWN_AFTER-th
        // in a row puts it down.
        assert_eq!(DOWN_AFTER, 3);
        for _ in 0..DOWN_AFTER - 1 {
            assert!(!t.gave_up_silent(10));
            assert!(t.is_up(10));
        }
        assert!(t.gave_up_silent(10));
        assert!(!t.gave_up_silent(10), "already down");
        assert!(!t.is_up(10) && !t.peer_up(a));
        assert_eq!(t.addr_of(a), Some(10), "still bound");
        // Heard is not proof; heard us is.
        assert!(t.heard(10, 20));
        assert!(!t.is_up(10));
        assert!(t.heard_us(10, 21));
        assert!(!t.heard_us(10, 22), "already up");
        assert!(t.is_up(10));
        // Proof cleared the count: one give-up leaves it up again.
        assert!(!t.gave_up_silent(10));
        assert!(t.is_up(10));
        // A hello clears it too, and revives a down binding.
        t.bind(10, later.clone(), 25);
        for _ in 0..DOWN_AFTER - 1 {
            assert!(!t.gave_up_silent(10), "count cleared by the hello");
        }
        assert!(t.gave_up_silent(10));
        assert_eq!(t.bind(10, later, 30), Bind::Revived);
        // Another address up is preferred.
        t.bind(11, n(1, &[1]), 30);
        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(10);
        }
        assert_eq!(t.addr_of(a), Some(11));
        // Silence drops a binding, down or not, once unheard for the
        // horizon.
        assert!(t.heard(11, 40));
        assert_eq!(t.silent(39, 10), []);
        let gone: Vec<Addr> = t.silent(40, 10).into_iter().map(|(x, _)| x).collect();
        assert_eq!(gone, [10]);
        assert_eq!(t.silent(50, 10).len(), 1);
        assert!(t.iter().next().is_none());
    }

    #[test]
    fn probe_history_survives_a_rebind_and_changes_only_with_the_authenticated_epoch() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        let mut peer = n(1, &[1]);
        t.bind(10, peer.clone(), 0);
        assert!(!t.accept_probe(10, 2, 100, 5, 20));
        assert!(t.accept_probe(10, 1, 100, 10, 20));
        assert!(!t.accept_probe(10, 1, 101, 15, 20));
        assert!(!t.accept_probe(10, 1, 101, 30, 20));
        assert_eq!(t.silent(30, 20).len(), 1);
        t.bind(10, peer.clone(), 31);
        assert!(!t.accept_probe(10, 1, 100, 32, 20));
        assert!(t.accept_probe(10, 1, 102, 32, 20));
        peer.boot = 2;
        t.bind(10, peer, 40);
        assert!(t.accept_probe(10, 2, 1, 41, 20));
        assert!(!t.accept_probe(10, 1, 103, 70, 20));
    }

    #[test]
    fn disarming_probes_preserves_only_the_current_response_window() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        t.bind(10, n(1, &[1]), 0);
        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(10);
        }
        t.sync_owed(0, 4, 4, |_| 0, |_| true);
        let nonce = t.poll_probes(3, 4, |_| 0, 1)[0].nonce;
        let expires = t.next_probe().unwrap();
        t.sync_owed(4, 4, 4, |_| 0, |_| false);
        assert!(!t.accept_pong(10, 2, nonce, expires - 1));
        assert!(t.clone().accept_pong(10, 1, nonce, expires - 1));
        assert!(!t.accept_pong(10, 1, nonce, expires));
        assert_eq!(t.silent(expires, expires).len(), 1);
    }

    #[test]
    fn exhausted_probe_nonces_wait_for_a_new_local_epoch() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        t.bind(10, n(1, &[1]), 0);
        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(10);
        }
        t.sync_owed(0, 4, 4, |_| 0, |_| true);
        t.probe_counter = (7, u16::MAX - 1);
        assert_eq!(t.poll_probes(3, 4, |_| 0, 7)[0].nonce, u16::MAX);
        assert!(t.poll_probes(6, 4, |_| 0, 7).is_empty());
        assert!(!t.accept_pong(10, 7, u16::MAX, 7));
        assert_eq!(t.poll_probes(9, 4, |_| 0, 8)[0].nonce, 1);
    }

    #[test]
    fn down_binding_probes_back_off_and_accept_only_matching_pong() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        let a = PeerId([1; 16]);
        t.bind(10, n(1, &[1]), 0);
        // Up bindings are not probed even if work is owed.
        t.sync_owed(0, 100, 400, |_| 0, |p| p == a);
        assert_eq!(t.next_probe(), None);

        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(10);
        }
        assert!(!t.is_up(10));
        // Not owed: still not probed.
        t.sync_owed(10, 100, 400, |_| 0, |_| false);
        assert_eq!(t.next_probe(), None);
        // Owed: armed at [0.75 * 100] = 75 -> 10 + 75 = 85.
        t.sync_owed(10, 100, 400, |_| 0, |p| p == a);
        assert_eq!(t.next_probe(), Some(85));

        t.probe_counter = (7, 40);
        let due = t.poll_probes(85, 400, |_| 0, 7);
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].addr, due[0].nonce), (10, 41));
        // Doubled to 200 -> 0.75 * 200 = 150 -> 85 + 150 = 235.
        assert_eq!(t.next_probe(), Some(235));

        // Wrong nonce is refused.
        assert!(!t.accept_pong(10, 7, 99, 90));
        assert!(!t.is_up(10));
        // Matching nonce brings the binding up and clears probing.
        assert!(t.accept_pong(10, 7, 41, 95));
        assert!(t.is_up(10));
        assert_eq!(t.next_probe(), None);
        // Replaying the same Pong changes nothing.
        assert!(!t.accept_pong(10, 7, 41, 96));
    }

    #[test]
    fn out_of_order_completions_survive_rebinding_until_the_epoch_changes() {
        let mut table = NeighborTable::new(iface("radio"));
        let mut peer = n(1, &[1]);
        let boot = peer.boot;
        table.bind(10, peer.clone(), 1);
        for seq in [u16::MAX, 64, 0, 1024, 63] {
            assert!(!table.is_replayed_seq(10, boot, seq));
            table.record_seq(10, boot, seq, 2);
        }
        table.unbind(10);
        table.bind(10, peer.clone(), 3);
        for seq in [0, 63, 64, 1024, u16::MAX] {
            assert!(table.is_replayed_seq(10, boot, seq));
        }
        assert!(!table.is_replayed_seq(10, boot, 1));
        peer.boot += 1;
        table.bind(10, peer, 4);
        assert!(!table.is_replayed_seq(10, boot + 1, 0));
    }

    #[test]
    fn bind_with_hello_refuses_replayed_hellos_without_poisoning_seq_window() {
        let at = |peer_byte, boot| Neighbor {
            boot,
            ..n(peer_byte, &[peer_byte])
        };
        let hid = |v: u8| Some([v; 8]);
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));

        // Initial hello at (boot=5, hello_id=10).
        assert_eq!(
            t.bind_with_hello(10, at(1, 5), 100, hid(10)),
            Bind::Changed(None)
        );
        // The signed hello does not authenticate the outer transfer sequence.
        assert!(!t.is_replayed_seq(10, 5, 0));
        assert!(!t.is_replayed_seq(10, 5, 10));

        // Same-epoch replay of hello_id 10 is refused even when up or down.
        assert_eq!(t.bind_with_hello(10, at(1, 5), 110, hid(10)), Bind::Refused);
        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(10);
        }
        assert!(!t.is_up(10));
        assert_eq!(t.bind_with_hello(10, at(1, 5), 120, hid(10)), Bind::Refused);
        assert!(!t.is_up(10), "replayed hello must not revive down binding");

        // Fresh same-epoch hello (hello_id=11) revives cleanly.
        assert_eq!(t.bind_with_hello(10, at(1, 5), 130, hid(11)), Bind::Revived);
        assert!(t.is_up(10));

        // Silence unbind: remembered peer state still blocks replayed hello_ids
        // 10/11 and earlier epoch boot=4 from creating a phantom neighbor.
        assert_eq!(t.silent(500, 100).len(), 1);
        assert!(t.get(10).is_none());
        assert_eq!(t.bind_with_hello(10, at(1, 5), 510, hid(10)), Bind::Refused);
        assert_eq!(t.bind_with_hello(10, at(1, 5), 510, hid(11)), Bind::Refused);
        assert_eq!(t.bind_with_hello(10, at(1, 4), 510, hid(99)), Bind::Refused);
        assert!(t.get(10).is_none());

        // Another node binds addr 10; peer 1's replayed hello cannot hijack it,
        // while a fresh hello (hello_id=12) can rebind it.
        assert_eq!(
            t.bind_with_hello(10, at(2, 1), 520, hid(1)),
            Bind::Changed(None)
        );
        assert_eq!(t.bind_with_hello(10, at(1, 5), 530, hid(11)), Bind::Refused);
        assert_eq!(t.get(10).map(|x| x.peer), Some(PeerId([2; 16])));
        assert_eq!(
            t.bind_with_hello(10, at(1, 5), 540, hid(12)),
            Bind::Changed(Some(at(2, 1)))
        );

        // Remembered table stays bounded at MAX_REMEMBERED_PEERS.
        for i in 0..(MAX_REMEMBERED_PEERS + 20) {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&(i as u16 + 100).to_be_bytes());
            let peer = Neighbor {
                peer: PeerId(id),
                public: [0; 32],
                boot: 1,
                chain: vec![PeerId(id)],
                pair: [0; 32],
            };
            t.bind_with_hello(200, peer, 1000 + i as Time, hid(1));
            t.unbind(200);
        }
        assert!(t.remembered.len() <= MAX_REMEMBERED_PEERS);
    }

    #[test]
    fn neighbor_table_caps_addresses_per_peer_and_total_active_bindings() {
        let mut t: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        // One peer holds at most MAX_ADDRS_PER_PEER (2) active addresses:
        // a third address can replace a down binding after reconfiguration.
        assert_eq!(t.bind(1, n(1, &[1]), 10), Bind::Changed(None));
        assert_eq!(t.bind(2, n(1, &[1]), 20), Bind::Changed(None));
        assert_eq!(t.bind(3, n(1, &[1]), 25), Bind::Refused);
        assert!(t.is_up(1) && t.is_up(2));
        for _ in 0..DOWN_AFTER {
            t.gave_up_silent(1);
        }
        let (chg, evicted) = t.bind_with_hello_evicting(3, n(1, &[1]), 30, None);
        assert_eq!(chg, Bind::Changed(None));
        assert_eq!(
            evicted.map(|(a, nb)| (a, nb.peer)),
            Some((1, PeerId([1; 16])))
        );
        assert!(t.get(1).is_none());
        assert_eq!(
            t.by_addr
                .values()
                .filter(|b| b.n.peer == PeerId([1; 16]))
                .count(),
            MAX_ADDRS_PER_PEER
        );

        // Remembered entries per peer are capped at MAX_REMEMBERED_PER_PEER.
        t.unbind(2);
        t.unbind(3);
        for a in 10..20u16 {
            assert_eq!(
                t.bind(a, n(1, &[1]), 100 + Time::from(a)),
                Bind::Changed(None)
            );
            t.unbind(a);
        }
        let rem_for_peer1 = t
            .remembered
            .keys()
            .filter(|(_, p)| *p == PeerId([1; 16]))
            .count();
        assert!(
            rem_for_peer1 <= MAX_REMEMBERED_PER_PEER,
            "rem_for_peer1={rem_for_peer1}"
        );

        // Total active bindings stay capped at MAX_ACTIVE_BINDINGS.
        let mut big: NeighborTable<Addr> = NeighborTable::new(iface("lora"));
        for i in 0..(MAX_ACTIVE_BINDINGS + 10) {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&(i as u16).to_be_bytes());
            let nb = Neighbor {
                peer: PeerId(id),
                public: [0; 32],
                boot: 1,
                chain: vec![PeerId(id)],
                pair: [0; 32],
            };
            let res = big.bind(i as Addr, nb, i as Time);
            if i < MAX_ACTIVE_BINDINGS {
                assert_eq!(res, Bind::Changed(None));
            } else {
                assert_eq!(res, Bind::Refused);
            }
        }
        assert_eq!(big.by_addr.len(), MAX_ACTIVE_BINDINGS);
    }
}
