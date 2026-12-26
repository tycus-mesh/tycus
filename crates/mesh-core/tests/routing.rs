//! Routing by announces in the core (spec/net.md, Routing), over a tiny
//! driver: stream links between pairs of nodes, and one radio medium
//! (datagram link [`RADIO`]) that every node on it hears.

use std::collections::{BTreeMap, BTreeSet};

use mesh_core::msg::{
    Announce, Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, NetRevocation,
    Right, SeqnoRequest, Signer, WithdrawBatch,
};
use mesh_core::{
    Addr, CapPolicy, Class, Config, Datagram, Defer, Env, GroupTag, IngressOutcome, Metrics, MsgId,
    MsgKey, NetNode, NodeId, SEC, SendRefused, Time, Timer, Tree, TxRefusal,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;

/// The radio medium's link number at every node on it.
const RADIO: usize = 100;
/// Cost of a stream link, and of the radio.
const STREAM_COST: u32 = 10;
const RADIO_COST: u32 = 1000;

/// What a node asked its driver to send.
#[derive(Clone, Debug)]
enum Out {
    Broadcast {
        link: usize,
        bytes: Vec<u8>,
    },
    Announce {
        peer: NodeId,
        bytes: Vec<u8>,
    },
    Transmit {
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
    },
}

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: Box<dyn rand::RngCore>,
    metrics: Metrics,
    next: u64,
    key: ModelledKey,
    origination: Option<[u8; 32]>,
    out: Vec<Out>,
    timers: Vec<(Time, Timer)>,
    gained: Vec<NodeId>,
    /// Destinations of the unicast data this node owes a neighbor.
    owed: BTreeSet<NodeId>,
    /// The airtime of a broadcast on the radio ([`Env::airtime`]); 0
    /// holds no pass-on.
    air: Time,
    /// Application payloads delivered to this node.
    delivered: Vec<(Dest, Vec<u8>)>,
}

impl Env for TestEnv {
    fn now(&self) -> Time {
        self.now
    }
    fn config(&self) -> &Config {
        &self.cfg
    }
    fn rng(&mut self) -> &mut dyn rand::RngCore {
        &mut *self.rng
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
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        self.out.push(Out::Transmit { link, rx, bytes });
        Vec::new()
    }
    fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
        Vec::new()
    }
    fn is_stream(&self, link: usize) -> bool {
        link != RADIO
    }
    fn airtime(&self, link: usize, _len: usize) -> Time {
        if link == RADIO { self.air } else { 0 }
    }
    fn in_flight_to(&self, _peer: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, at: Time, timer: Timer) {
        self.timers.push((at, timer));
    }
    fn deliver(&mut self, _: MsgId, _: NodeId, dest: Dest, payload: Vec<u8>, _: Time) {
        self.delivered.push((dest, payload));
    }
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {}
    fn broadcast(&mut self, link: usize, bytes: Vec<u8>, _expires: Time) {
        self.out.push(Out::Broadcast { link, bytes });
    }
    fn announce_to(&mut self, peer: NodeId, _origin: NodeId, bytes: Vec<u8>, _expires: Time) {
        self.out.push(Out::Announce { peer, bytes });
    }
    fn route_gained(&mut self, origin: NodeId) {
        self.gained.push(origin);
    }
    fn owed_unicast(&self) -> BTreeSet<NodeId> {
        self.owed.clone()
    }
    fn origination(&self) -> Option<[u8; 32]> {
        self.origination
    }
    fn crypto(&self) -> &dyn Crypto {
        &Modelled
    }
    fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

struct Node {
    n: NetNode,
    env: TestEnv,
}

/// Nodes by name; stream links between pairs; the radio medium.
struct World {
    nodes: Vec<Node>,
    /// Stream links: (node, link number) → the node at the other end.
    streams: BTreeMap<(usize, usize), usize>,
    radio: BTreeSet<usize>,
    /// Every send so far, by sender: (kind, origin of an announce).
    sent: Vec<(usize, Out)>,
}

fn origination_key() -> ModelledKey {
    ModelledKey(NodeId::from_name("origination"))
}

impl World {
    fn new(names: &[&str]) -> Self {
        let nodes = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let id = NodeId::from_name(name);
                Node {
                    n: NetNode::new((*name).into(), id),
                    env: TestEnv {
                        now: 1000 * SEC,
                        cfg: Config::default(),
                        rng: Box::new(StdRng::seed_from_u64(i as u64)),
                        metrics: Metrics::default(),
                        next: 0,
                        key: ModelledKey(id),
                        origination: Some(origination_key().public()),
                        out: Vec::new(),
                        timers: Vec::new(),
                        gained: Vec::new(),
                        owed: BTreeSet::new(),
                        air: 0,
                        delivered: Vec::new(),
                    },
                }
            })
            .collect();
        Self {
            nodes,
            streams: BTreeMap::new(),
            radio: BTreeSet::new(),
            sent: Vec::new(),
        }
    }

    fn id(&self, i: usize) -> NodeId {
        self.nodes[i].n.id
    }

    fn at(&self, id: NodeId) -> usize {
        self.nodes.iter().position(|x| x.n.id == id).unwrap()
    }

    /// Every node originates its announce (as at start).
    fn start(&mut self) {
        for x in &mut self.nodes {
            x.n.announce(&mut x.env).unwrap();
        }
        self.run();
    }

    /// A stream link between `a` and `b` comes up at both ends.
    fn link(&mut self, a: usize, b: usize) {
        let (la, lb) = (b, a);
        self.streams.insert((a, la), b);
        self.streams.insert((b, lb), a);
        for (x, l, y) in [(a, la, b), (b, lb, a)] {
            let peer = self.id(y);
            let node = &mut self.nodes[x];
            node.n
                .path_up(&mut node.env, peer, (l, 0), STREAM_COST)
                .unwrap();
            node.n.neighbor_changed(&mut node.env, peer).unwrap();
            node.n.stream_link_up(&mut node.env, peer).unwrap();
        }
        self.run();
    }

    /// The stream link between `a` and `b` goes down at both ends.
    fn cut(&mut self, a: usize, b: usize) {
        for (x, y) in [(a, b), (b, a)] {
            let peer = self.id(y);
            self.streams.remove(&(x, y));
            let node = &mut self.nodes[x];
            node.n.path_down(&mut node.env, peer, (y, 0)).unwrap();
            node.n.neighbor_changed(&mut node.env, peer).unwrap();
            node.n.neighbor_restarted(&mut node.env, peer).unwrap();
        }
        self.run();
    }

    /// Nodes `on` share the radio, each bound at the others' addresses.
    fn radio(&mut self, on: &[usize]) {
        self.radio.extend(on.iter().copied());
        for &x in on {
            for &y in on.iter().filter(|y| **y != x) {
                let peer = self.id(y);
                let node = &mut self.nodes[x];
                node.n
                    .path_up(&mut node.env, peer, (RADIO, y as Addr), RADIO_COST)
                    .unwrap();
                node.n.neighbor_changed(&mut node.env, peer).unwrap();
            }
            let node = &mut self.nodes[x];
            node.n.after_hello(&mut node.env, RADIO).unwrap();
        }
        self.run();
    }

    /// Deliver what was sent until nothing is left.
    fn run(&mut self) {
        for _ in 0..10_000 {
            let mut any = false;
            for x in 0..self.nodes.len() {
                let outs = std::mem::take(&mut self.nodes[x].env.out);
                for o in outs {
                    any = true;
                    self.sent.push((x, o.clone()));
                    self.carry(x, o);
                }
            }
            if !any {
                return;
            }
        }
        panic!("never settled");
    }

    fn carry(&mut self, from: usize, o: Out) {
        let src = self.id(from);
        match o {
            Out::Broadcast { link, bytes } => {
                assert_eq!(link, RADIO);
                let to: Vec<usize> = self.radio.iter().copied().filter(|y| *y != from).collect();
                for y in to {
                    let d = Datagram {
                        link: RADIO,
                        addr: from as Addr,
                        boot: 0,
                        seq: 0,
                        from: Some(src),
                    };
                    let node = &mut self.nodes[y];
                    node.n.deliver_datagram(&mut node.env, d, &bytes).unwrap();
                }
            }
            Out::Announce { peer, bytes } => {
                let y = self.at(peer);
                if self.streams.contains_key(&(from, y)) {
                    let node = &mut self.nodes[y];
                    let o = node.n.deliver_net(&mut node.env, src, &bytes).unwrap();
                    assert_eq!(o, IngressOutcome::Accepted);
                }
            }
            Out::Transmit {
                link: RADIO,
                rx,
                bytes,
            } => {
                // Directed radio transmission reaches only the addressed neighbors.
                let to: Vec<usize> = self
                    .radio
                    .iter()
                    .copied()
                    .filter(|y| *y != from && rx.contains(&(*y as Addr)))
                    .collect();
                for y in to {
                    let d = Datagram {
                        link: RADIO,
                        addr: from as Addr,
                        boot: 0,
                        seq: 0,
                        from: Some(src),
                    };
                    let node = &mut self.nodes[y];
                    node.n.deliver_datagram(&mut node.env, d, &bytes).unwrap();
                }
            }
            Out::Transmit { link, bytes, .. } => {
                if let Some(&y) = self.streams.get(&(from, link)) {
                    let node = &mut self.nodes[y];
                    node.n.deliver_net(&mut node.env, src, &bytes).unwrap();
                }
            }
        }
    }

    /// Node `x`'s held pass-ons ([`Timer::PassOn`]): (when, origin).
    fn holds(&self, x: usize) -> Vec<(Time, usize)> {
        self.nodes[x]
            .env
            .timers
            .iter()
            .filter_map(|(at, t)| match t {
                Timer::PassOn { origin, .. } => Some((*at, self.at(*origin))),
                _ => None,
            })
            .collect()
    }

    /// Node `x`'s held pass-ons fire, in time order, its clock moving on
    /// to each; then what they sent is delivered.
    fn fire_holds(&mut self, x: usize) {
        let node = &mut self.nodes[x];
        let (mut due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut node.env.timers)
            .into_iter()
            .partition(|(_, t)| matches!(t, Timer::PassOn { .. }));
        node.env.timers = keep;
        due.sort_by_key(|(at, _)| *at);
        for (at, t) in due {
            let Timer::PassOn { origin, link, seq } = t else {
                unreachable!()
            };
            node.env.now = node.env.now.max(at);
            node.n
                .pass_on_due(&mut node.env, origin, link, seq)
                .unwrap();
        }
        self.run();
    }

    /// Every node's clock moves on by `secs`.
    fn advance(&mut self, secs: u64) {
        for x in &mut self.nodes {
            x.env.now += secs * SEC;
        }
    }

    fn route(&self, x: usize, to: usize) -> Option<usize> {
        self.nodes[x].n.route(self.id(to)).map(|n| self.at(n))
    }

    /// Seqno requests `x` sent or passed on, one per message however many
    /// neighbors it went to, as their targets.
    fn seqno_by(&self, x: usize) -> Vec<NodeId> {
        let mut ids = BTreeSet::new();
        self.sent
            .iter()
            .filter(|(s, _)| *s == x)
            .filter_map(|(_, o)| match o {
                Out::Transmit { bytes, .. } => {
                    let m = NetMessage::decode(bytes, &Modelled).unwrap();
                    match (m.kind, m.dest) {
                        (Kind::SeqnoRequest, Dest::Node(t)) if ids.insert(m.id) => Some(t),
                        _ => None,
                    }
                }
                _ => None,
            })
            .collect()
    }

    /// Announces sent by `x`, as (origin, metric, on the radio).
    fn announces_by(&self, x: usize) -> Vec<(usize, u32, bool)> {
        self.sent
            .iter()
            .filter(|(s, _)| *s == x)
            .filter_map(|(_, o)| {
                let (bytes, radio) = match o {
                    Out::Broadcast { bytes, .. } => (bytes, true),
                    Out::Announce { bytes, .. } => (bytes, false),
                    Out::Transmit { .. } => return None,
                };
                let m = NetMessage::decode(bytes, &Modelled).unwrap();
                if m.kind != Kind::Announce {
                    return None;
                }
                let a = Announce::from_message(&m).unwrap();
                Some((self.at(m.src), a.metric, radio))
            })
            .collect()
    }

    /// Batched `Kind::Withdraw` broadcasts sent by `x`: each entry's origin list.
    fn withdraws_by(&self, x: usize) -> Vec<Vec<(usize, u64)>> {
        self.sent
            .iter()
            .filter(|(s, _)| *s == x)
            .filter_map(|(_, o)| {
                let Out::Broadcast { bytes, .. } = o else {
                    return None;
                };
                let m = NetMessage::decode(bytes, &Modelled).unwrap();
                if m.kind != Kind::Withdraw {
                    return None;
                }
                let b = WithdrawBatch::decode(&m.payload).unwrap();
                Some(
                    b.entries
                        .into_iter()
                        .map(|(o, s)| (self.at(o), s))
                        .collect(),
                )
            })
            .collect()
    }
}

#[test]
fn a_chain_learns_every_route_and_split_horizon_holds() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.link(2, 3);
    for x in 0..4 {
        for y in (0..4).filter(|y| *y != x) {
            let want = if y > x { x + 1 } else { x - 1 };
            assert_eq!(w.route(x, y), Some(want), "{x} → {y}");
        }
    }
    // b never sent a's announce back to a, nor c's to c.
    for (s, o) in &w.sent {
        if let Out::Announce { peer, bytes } = o {
            let m = NetMessage::decode(bytes, &Modelled).unwrap();
            if *s == 1 {
                assert!(
                    !(m.src == w.id(0) && *peer == w.id(0)),
                    "a's announce went back to a"
                );
            }
        }
    }
    // A metric is the sum of stream costs on the way.
    let r = w.nodes[3].n.route_table().unwrap().route(w.id(0)).unwrap();
    assert_eq!(r.metric, 3 * STREAM_COST);
}

#[test]
fn a_cut_withdraws_and_reroutes_through_the_ring() {
    // a - b - c - d - a: a reaches c through b (lower id at a tie).
    let mut w = World::new(&["a", "b", "c", "d"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.link(2, 3);
    w.link(3, 0);
    let first = w.route(0, 2).unwrap();
    assert!(first == 1 || first == 3);
    let other = if first == 1 { 3 } else { 1 };
    w.advance(61);
    w.cut(0, first);
    // The other way round the ring was offered to a all along, and is
    // feasible: a reroutes at once.
    assert_eq!(w.route(0, 2), Some(other), "rerouted round the ring");
    // The neighbor it lost is offered only at a worse metric than a's
    // feasibility distance, so a has no route to it (spec/net.md, Routing,
    // Seqno requests)...
    assert_eq!(w.route(0, first), None);
    // ...until a seqno request reaches it, the long way round, and its
    // answer, a raised sequence number, floods back.
    let (a, lost) = (w.id(0), w.id(first));
    let req = seqno(a, lost, 2, 9);
    let node = &mut w.nodes[other];
    let o = node.n.deliver_net(&mut node.env, a, &req).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    w.run();
    assert_eq!(w.route(0, first), Some(other));
}

#[test]
fn a_radio_passes_each_announce_on_once_per_node() {
    // One medium where all hear all: at binding each node broadcasts only
    // its own announce, and passes each other origin's on at most once per
    // message it takes.
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.radio(&[0, 1, 2]);
    for x in 0..3 {
        for y in (0..3).filter(|y| *y != x) {
            assert_eq!(w.route(x, y), Some(y));
        }
    }
    for x in 0..3 {
        let mut by_origin: BTreeMap<usize, usize> = BTreeMap::new();
        for (o, _, radio) in w.announces_by(x) {
            assert!(radio);
            *by_origin.entry(o).or_default() += 1;
        }
        assert_eq!(by_origin.get(&x), Some(&1), "node {x}'s own, once");
        for (o, n) in by_origin {
            assert!(n <= 1, "node {x} broadcast {n} announces of {o}");
        }
    }
}

#[test]
fn a_root_needs_a_route_and_a_partition_falls_back() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    let tag = GroupTag([7; 16]);
    let roots = vec![w.id(2), w.id(1)];
    w.nodes[0].n.trees.insert(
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
    // c is unknown to a: b, the second candidate, is the root.
    assert_eq!(w.nodes[0].n.current_root(tag), Some(w.id(1)));
    w.link(1, 2);
    assert_eq!(w.nodes[0].n.current_root(tag), Some(w.id(2)));
    // Cut off from both: a falls back to the lowest id it routes to, itself.
    w.cut(0, 1);
    assert_eq!(w.nodes[0].n.current_root(tag), Some(w.id(0)));
}

#[test]
fn a_revoked_node_loses_its_routes() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    assert_eq!(w.route(0, 2), Some(1));
    let r = NetRevocation::issue(&origination_key(), w.id(1));
    let node = &mut w.nodes[0];
    node.n.revoke_node(&mut node.env, r).unwrap();
    assert_eq!(w.route(0, 1), None);
    assert_eq!(w.route(0, 2), None, "the route through it went too");
}

#[test]
fn routes_gained_are_reported() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    let gained: BTreeSet<NodeId> = w.nodes[0].env.gained.iter().copied().collect();
    assert_eq!(gained, BTreeSet::from([w.id(1), w.id(2)]));
}

fn seqno(from: NodeId, to: NodeId, seq: u64, id: u8) -> Vec<u8> {
    seqno_hops(from, to, seq, id, 16, 0)
}

/// A seqno request with the source's `hop_limit`, `hops` along.
fn seqno_hops(from: NodeId, to: NodeId, seq: u64, id: u8, hop_limit: u8, hops: u8) -> Vec<u8> {
    let mut m = NetMessage {
        id: MsgId([id; 8]),
        kind: Kind::SeqnoRequest,
        src: from,
        dest: Dest::Node(to),
        hop_limit,
        hops,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: None,
        cap_ref: None,
        payload: SeqnoRequest { seq }.encode(),
        auth: None,
    };
    m.sign(&ModelledKey(from));
    m.encode().unwrap()
}

#[test]
fn a_seqno_request_is_passed_on_and_answered_by_a_raised_announce() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    let seq_c = w.nodes[0]
        .n
        .route_table()
        .unwrap()
        .route(w.id(2))
        .unwrap()
        .seq;
    w.sent.clear();
    // A minute on, so that c's answer is passed on (spec/net.md, Routing,
    // Taking an announce, step 3).
    w.advance(61);
    // a asks for more than c has: b passes it on, c raises its number by
    // one and floods a fresh announce, which reaches a.
    let req = seqno(w.id(0), w.id(2), seq_c + 5, 1);
    let (a, b) = (w.id(0), 1);
    let node = &mut w.nodes[b];
    let o = node.n.deliver_net(&mut node.env, a, &req).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    w.run();
    let r = w.nodes[0].n.route_table().unwrap().route(w.id(2)).unwrap();
    assert_eq!(r.seq, seq_c + 1);
    // A second request within the minute isn't answered.
    let before = w.announces_by(2).len();
    let req = seqno(w.id(0), w.id(2), seq_c + 9, 2);
    let node = &mut w.nodes[b];
    node.n.deliver_net(&mut node.env, a, &req).unwrap();
    w.run();
    assert_eq!(w.announces_by(2).len(), before);
}

/// A forwarder never passes a seqno request on past its own configured hop
/// limit, whatever the source's (security review H5).
#[test]
fn a_seqno_request_ends_at_the_configured_hop_limit() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.sent.clear();
    let (a, b, c) = (w.id(0), 1, w.id(2));
    let deliver = |w: &mut World, req: &[u8]| {
        let node = &mut w.nodes[b];
        let o = node.n.deliver_net(&mut node.env, a, req).unwrap();
        assert_eq!(o, IngressOutcome::Accepted);
        w.run();
    };
    // A source's hop limit of 255 counts as b's own. Ask for a higher seq
    // than b holds so b must forward rather than answer from cache.
    let want = w.nodes[b].n.route_table().unwrap().route(c).unwrap().seq + 1;
    let limit = w.nodes[b].env.cfg.hop_limit;
    deliver(&mut w, &seqno_hops(a, c, want, 2, 255, limit - 1));
    assert!(w.seqno_by(b).is_empty(), "{:?}", w.seqno_by(b));
    // One hop short of it, the request goes on toward c.
    deliver(&mut w, &seqno_hops(a, c, want, 3, 255, limit - 2));
    assert_eq!(w.seqno_by(b), vec![c]);
}

#[test]
fn an_announce_timer_left_from_before_is_ignored() {
    let mut w = World::new(&["a"]);
    let node = &mut w.nodes[0];
    node.n.announce(&mut node.env).unwrap();
    let (next, _) = node.env.timers[0];
    node.env.out.clear();
    // An older timer (a restart's leftover) fires first: nothing.
    node.n.announce_due(&mut node.env).unwrap();
    assert!(node.env.timers.len() == 1);
    // The current one, when due: a fresh announce, the same number.
    node.env.now = next;
    node.n.announce_due(&mut node.env).unwrap();
    assert_eq!(node.env.timers.len(), 2);
    let p = node.env.cfg.announce_s;
    let (after, _) = node.env.timers[1];
    let gap = (after - next) as f64 / SEC as f64;
    assert!(gap >= 0.75 * p && gap <= p, "{gap}");
}

/// `node` refuses a send to `dest` for no route.
fn refused(node: &mut Node, dest: NodeId) {
    let e = node
        .n
        .send_unicast(&mut node.env, dest, vec![1; 8])
        .unwrap_err();
    assert_eq!(
        e.downcast_ref::<SendRefused>(),
        Some(&SendRefused(Defer::NoRoute))
    );
}

/// A tree on `tag` at node `x`, with candidate roots `roots`.
fn tree(w: &mut World, x: usize, tag: GroupTag, roots: Vec<NodeId>) {
    w.nodes[x].n.trees.insert(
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
}

/// A ring a - b - c - d - a, a minute on (so that a target's answer is
/// passed on). Returns (the neighbor a reaches c through, the other one).
fn ring(w: &mut World) -> (usize, usize) {
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.link(2, 3);
    w.link(3, 0);
    let first = w.route(0, 2).unwrap();
    let other = if first == 1 { 3 } else { 1 };
    w.advance(61);
    w.sent.clear();
    (first, other)
}

/// [`ring`], with a's link to `first` cut: that neighbor is now offered
/// to a only the long way round, at a worse metric than a's feasibility
/// distance, so a has no route to it.
fn ring_cut(w: &mut World) -> (usize, usize) {
    let (first, other) = ring(w);
    w.cut(0, first);
    assert_eq!(w.route(0, first), None);
    (first, other)
}

#[test]
fn a_send_refused_for_no_route_asks_and_the_route_comes_back_at_once() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let (first, other) = ring_cut(&mut w);
    let lost = w.id(first);
    let node = &mut w.nodes[0];
    refused(node, lost);
    w.run();
    // One request, the long way round; the target's raised announce
    // floods back, and a routes through the other neighbor. No clock
    // moved since the cut: no period passed.
    assert_eq!(w.seqno_by(0), vec![lost]);
    assert_eq!(w.route(0, first), Some(other));
}

#[test]
fn a_second_refusal_within_the_minute_sends_no_second_request() {
    // d - a - b, with c only behind b: c has no route at a once b goes.
    let mut w = World::new(&["a", "b", "c", "d"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.link(0, 3);
    w.advance(61);
    w.sent.clear();
    w.cut(1, 2);
    let c = w.id(2);
    assert_eq!(w.route(0, 2), None);
    for _ in 0..3 {
        let node = &mut w.nodes[0];
        refused(node, c);
        w.run();
    }
    assert_eq!(w.seqno_by(0), vec![c], "one request in the minute");
    w.advance(61);
    let node = &mut w.nodes[0];
    refused(node, c);
    w.run();
    assert_eq!(w.seqno_by(0), vec![c, c], "another a minute later");
}

#[test]
fn a_lost_route_nothing_needs_is_not_asked_for() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let (first, _) = ring_cut(&mut w);
    for x in &mut w.nodes {
        x.n.sweep_routes(&mut x.env).unwrap();
    }
    w.run();
    assert!(w.seqno_by(0).is_empty(), "{:?}", w.seqno_by(0));
    assert_eq!(w.route(0, first), None);
}

#[test]
fn owed_data_asks_for_its_lost_route() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let (first, other) = ring(&mut w);
    let lost = w.id(first);
    w.nodes[0].env.owed.insert(lost);
    // Losing the route is enough: the request goes with the cut.
    w.cut(0, first);
    assert_eq!(w.seqno_by(0), vec![lost]);
    assert_eq!(w.route(0, first), Some(other));
}

#[test]
fn a_root_ahead_of_the_current_one_is_asked_for() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let (first, other) = ring(&mut w);
    let tag = GroupTag([9; 16]);
    let roots = vec![w.id(first), w.id(2)];
    tree(&mut w, 0, tag, roots);
    w.cut(0, first);
    // The preferred root is back within the same instant, through the
    // other neighbor.
    assert_eq!(w.seqno_by(0), vec![w.id(first)]);
    assert_eq!(w.nodes[0].n.current_root(tag), Some(w.id(first)));
    assert_eq!(w.route(0, first), Some(other));
}

#[test]
fn a_root_behind_the_current_one_is_not_asked_for() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let (first, _) = ring(&mut w);
    // c, still reachable, is the current root; the lost neighbor comes
    // after it.
    let tag = GroupTag([9; 16]);
    let roots = vec![w.id(2), w.id(first)];
    tree(&mut w, 0, tag, roots);
    w.cut(0, first);
    assert_eq!(w.route(0, first), None);
    assert_eq!(w.nodes[0].n.current_root(tag), Some(w.id(2)));
    assert!(w.seqno_by(0).is_empty(), "{:?}", w.seqno_by(0));
}

/// d - a - b - c, and c is cut off for good.
fn chain_cut(w: &mut World) -> NodeId {
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.link(0, 3);
    w.advance(61);
    w.sent.clear();
    w.id(2)
}

#[test]
fn a_lost_root_is_asked_for_once_not_at_every_sweep() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let c = chain_cut(&mut w);
    let tag = GroupTag([9; 16]);
    tree(&mut w, 0, tag, vec![c]);
    w.cut(1, 2);
    assert_eq!(w.seqno_by(0), vec![c], "asked on the loss");
    for _ in 0..3 {
        w.advance(61);
        let node = &mut w.nodes[0];
        node.n.sweep_routes(&mut node.env).unwrap();
        w.run();
    }
    assert_eq!(w.seqno_by(0), vec![c], "not again");
}

#[test]
fn owed_data_asks_again_at_the_sweep() {
    let mut w = World::new(&["a", "b", "c", "d"]);
    let c = chain_cut(&mut w);
    w.nodes[0].env.owed.insert(c);
    w.cut(1, 2);
    assert_eq!(w.seqno_by(0), vec![c], "asked on the loss");
    // Within the minute the sweep asks nothing; after it, again.
    let node = &mut w.nodes[0];
    node.n.sweep_routes(&mut node.env).unwrap();
    w.run();
    assert_eq!(w.seqno_by(0), vec![c]);
    w.advance(61);
    let node = &mut w.nodes[0];
    node.n.sweep_routes(&mut node.env).unwrap();
    w.run();
    assert_eq!(w.seqno_by(0), vec![c, c]);
}

#[test]
fn an_announces_address_and_services_reach_the_table_and_resolve() {
    use mesh_core::cred::{Credential, MAY_GATEWAY, encode_compact};

    let mut w = World::new(&["a", "b", "c"]);
    let addr: mesh_core::Host = "auth.example.com:7002".parse().unwrap();
    let gw_cred = Credential::issue(
        &origination_key(),
        w.nodes[2].env.key.public(),
        MAY_GATEWAY,
        1,
    );
    let node = &mut w.nodes[2];
    node.n
        .set_announce(
            &mut node.env,
            Some(addr.clone()),
            vec!["gateway".into()],
            Some(&gw_cred),
        )
        .unwrap();
    let node = &mut w.nodes[1];
    node.n
        .set_announce(
            &mut node.env,
            None,
            vec!["gateway".into(), "echo".into()],
            None,
        )
        .unwrap();
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    let (b, c) = (w.id(1), w.id(2));
    let a = &w.nodes[0].n;
    let r = a.route_table().unwrap().route(c).unwrap();
    let ann = r.announce.unwrap();
    assert_eq!(ann.addr, Some(addr));
    assert_eq!(ann.services, ["gateway"]);
    assert_eq!(ann.gateway_cred, Some(encode_compact(&gw_cred)));
    // The nearest offering it; this node for its own; none for no one.
    assert_eq!(a.resolve("gateway"), Some(b));
    assert_eq!(a.resolve("echo"), Some(b));
    assert_eq!(a.resolve("other"), None);
    assert_eq!(w.nodes[1].n.resolve("echo"), Some(b));

    // A change is announced at once, with the same sequence number: b
    // stops offering echo, and a sees it.
    let seq = w.nodes[0].n.route_table().unwrap().route(b).unwrap().seq;
    w.advance(1);
    let node = &mut w.nodes[1];
    node.n
        .set_announce(&mut node.env, None, vec!["gateway".into()], None)
        .unwrap();
    w.run();
    let a = &w.nodes[0].n;
    assert_eq!(a.resolve("echo"), None);
    assert_eq!(a.route_table().unwrap().route(b).unwrap().seq, seq);
    // Too much to fit one announce is refused, and so is a bad name.
    let many: Vec<String> = (0..7).map(|i| format!("{i:016}")).collect();
    let node = &mut w.nodes[1];
    assert!(
        node.n
            .set_announce(&mut node.env, None, many, None)
            .is_err()
    );
    assert!(
        node.n
            .set_announce(&mut node.env, None, vec!["Bad".into()], None)
            .is_err()
    );
}

#[test]
fn gateway_announce_validation_covers_origination_credentials_and_revocation() {
    use mesh_core::Refusal;
    use mesh_core::cred::{Credential, MAY_ADD, MAY_GATEWAY, encode_compact};
    use mesh_core::msg::NetMessage;
    use mesh_core::node::net_revocation_id;

    let mut w = World::new(&["recv", "origination", "gw", "std", "admin"]);
    w.start();
    w.link(0, 1);
    let orig_key = origination_key();
    let addr: mesh_core::Host = "192.0.2.1:4433".parse().unwrap();

    let make = |signer: &ModelledKey,
                addr: Option<mesh_core::Host>,
                gateway_cred: Option<[u8; mesh_core::cred::COMPACT_CRED_LEN]>,
                seq: u64| {
        let id = Modelled.node_id_of(&signer.public());
        let mut m = NetMessage {
            id: mesh_core::msg_id(id, seq),
            kind: Kind::Announce,
            src: id,
            dest: Dest::Neighbors,
            hop_limit: 16,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 600,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Announce {
                seq,
                addr,
                services: vec!["gateway".into()],
                gateway_cred,
                metric: 0,
            }
            .encode()
            .unwrap(),
            auth: None,
        };
        m.sign(signer);
        m.encode().unwrap()
    };

    let from = w.id(1);
    let deliver = |w: &mut World, bytes: &[u8]| {
        let node = &mut w.nodes[0];
        node.n.deliver_net(&mut node.env, from, bytes).unwrap()
    };

    // 1. Origination node gateway announce with 0 B cred: accepted.
    assert_eq!(
        deliver(&mut w, &make(&orig_key, Some(addr.clone()), None, 10)),
        IngressOutcome::Accepted
    );
    assert_eq!(
        w.nodes[0]
            .n
            .route_table()
            .unwrap()
            .route(w.id(1))
            .unwrap()
            .announce
            .unwrap()
            .addr,
        Some(addr.clone())
    );

    // 2. Origination node carrying a gateway_cred: refused as Malformed.
    let self_cred = Credential::issue(&orig_key, orig_key.public(), MAY_GATEWAY, 1);
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &orig_key,
                Some(addr.clone()),
                Some(encode_compact(&self_cred)),
                11
            )
        ),
        IngressOutcome::Rejected(Refusal::Malformed)
    );

    // 3. Non-origination node without gateway_cred: refused as Unauthorized.
    let gw_key = ModelledKey(w.id(2));
    assert_eq!(
        deliver(&mut w, &make(&gw_key, Some(addr.clone()), None, 1)),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
    assert!(w.nodes[0].n.route_table().unwrap().route(w.id(2)).is_none());

    // 4. Non-origination node with MAY_ADD only (lacks MAY_GATEWAY): Unauthorized.
    let admin_key = ModelledKey(w.id(4));
    let admin_only = Credential::issue(&orig_key, admin_key.public(), MAY_ADD, 2);
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &admin_key,
                Some(addr.clone()),
                Some(encode_compact(&admin_only)),
                1
            )
        ),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );

    // 5. Non-origination node with flags=0 cred: Unauthorized.
    let std_key = ModelledKey(w.id(3));
    let std_cred = Credential::issue(&orig_key, std_key.public(), 0, 3);
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &std_key,
                Some(addr.clone()),
                Some(encode_compact(&std_cred)),
                1
            )
        ),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );

    // 6. Non-origination node with MAY_GATEWAY signed by admin (not origination): Unauthorized.
    let forged_by_admin = Credential::issue(&admin_key, gw_key.public(), MAY_GATEWAY, 4);
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &gw_key,
                Some(addr.clone()),
                Some(encode_compact(&forged_by_admin)),
                2
            )
        ),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );

    // 7. Non-origination node with valid depth-1 MAY_GATEWAY cred: Accepted.
    let gw_cred = Credential::issue(&orig_key, gw_key.public(), MAY_GATEWAY, 5);
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &gw_key,
                Some(addr.clone()),
                Some(encode_compact(&gw_cred)),
                3
            )
        ),
        IngressOutcome::Accepted
    );
    assert_eq!(
        w.nodes[0]
            .n
            .route_table()
            .unwrap()
            .route(w.id(2))
            .unwrap()
            .announce
            .unwrap()
            .addr,
        Some(addr.clone())
    );

    // 8. Another node reusing gw's compact cred (wrong subject): Unauthorized.
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &std_key,
                Some(addr.clone()),
                Some(encode_compact(&gw_cred)),
                2
            )
        ),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );

    // 9. Bad signature in compact cred: Unauthorized.
    let mut bad_sig = encode_compact(&gw_cred);
    bad_sig[69] ^= 1;
    assert_eq!(
        deliver(&mut w, &make(&gw_key, Some(addr.clone()), Some(bad_sig), 4)),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );

    // 10. Revoking gw drops its route and refuses future announces as Revoked.
    let rev = NetRevocation::issue(&orig_key, w.id(2));
    {
        let node = &mut w.nodes[0];
        let mut rm = NetMessage {
            id: net_revocation_id(&rev.encode()),
            kind: Kind::NetRevoke,
            src: orig_key.public()[..16].try_into().map(NodeId).unwrap(),
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 600,
            priority: 2,
            cap: None,
            cap_ref: None,
            payload: rev.encode(),
            auth: None,
        };
        rm.sign(&orig_key);
        assert_eq!(
            node.n
                .deliver_net(&mut node.env, from, &rm.encode().unwrap())
                .unwrap(),
            IngressOutcome::Accepted
        );
    }
    assert!(w.nodes[0].n.route_table().unwrap().route(w.id(2)).is_none());
    assert_eq!(
        deliver(
            &mut w,
            &make(
                &gw_key,
                Some(addr.clone()),
                Some(encode_compact(&gw_cred)),
                5
            )
        ),
        IngressOutcome::Rejected(Refusal::Revoked)
    );

    // 11. Un-enrolled receiver (origination == None) refuses gateway announces as Unauthorized
    //     while still accepting addressless announces.
    w.nodes[0].env.origination = None;
    assert_eq!(
        deliver(&mut w, &make(&orig_key, Some(addr.clone()), None, 3)),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
    assert_eq!(
        deliver(&mut w, &make(&std_key, None, None, 10)),
        IngressOutcome::Accepted
    );
}

#[test]
fn a_root_with_no_entry_is_asked_for_when_a_link_comes_up() {
    // a (as after a restart) knows its group's root r from the group, not
    // from any announce: when its radio link to b comes up, b gives it
    // only b's own announce, and a asks for r; r's answer floods back.
    let mut w = World::new(&["a", "b", "r"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let r = w.id(2);
    tree(&mut w, 0, GroupTag([7; 16]), vec![r]);
    assert_eq!(w.route(0, 2), None);
    w.radio(&[0, 1]);
    assert_eq!(w.seqno_by(0), vec![r]);
    assert_eq!(w.route(0, 2), Some(1));
}

#[test]
fn a_root_behind_the_current_one_with_no_entry_is_not_asked_for() {
    // b is a's first candidate root and is reached as soon as the link is
    // up; r, behind it, isn't needed.
    let mut w = World::new(&["a", "b", "r"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let (b, r) = (w.id(1), w.id(2));
    tree(&mut w, 0, GroupTag([7; 16]), vec![b, r]);
    w.radio(&[0, 1]);
    assert!(w.seqno_by(0).is_empty());
}

#[test]
fn a_root_with_no_entry_is_asked_over_each_link_that_comes_up() {
    // a's first link is to c, a child as cut off as a: the request dies
    // there. Its link to b, toward r, comes up within the minute; that
    // link is asked too, exempt from the per-target minute, and r's
    // answer floods back.
    let mut w = World::new(&["a", "b", "r", "c"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let r = w.id(2);
    tree(&mut w, 0, GroupTag([7; 16]), vec![r]);
    w.radio(&[0, 3]);
    assert_eq!(w.seqno_by(0), vec![r]);
    assert_eq!(w.route(0, 2), None);
    w.advance(10);
    w.radio(&[0, 1]);
    assert_eq!(w.seqno_by(0), vec![r, r]);
    assert_eq!(w.route(0, 2), Some(1));
}

/// `a`'s radio link to `c` goes down and comes up again.
fn flap(w: &mut World, a: usize, c: usize) {
    let peer = w.id(c);
    let node = &mut w.nodes[a];
    node.n
        .path_down(&mut node.env, peer, (RADIO, c as Addr))
        .unwrap();
    node.n.neighbor_changed(&mut node.env, peer).unwrap();
    node.n
        .path_up(&mut node.env, peer, (RADIO, c as Addr), RADIO_COST)
        .unwrap();
    node.n.neighbor_changed(&mut node.env, peer).unwrap();
    w.run();
}

#[test]
fn a_flapping_link_asks_for_no_root_while_a_candidate_is_reached() {
    // a's preferred root d is offline (no entry anywhere), and r, a later
    // candidate, is reached: a's tree isn't cut off, so link-ups ask for
    // nothing.
    let mut w = World::new(&["a", "b", "r", "c", "d"]);
    w.start();
    w.link(0, 1);
    w.link(1, 2);
    w.advance(61);
    let (r, d) = (w.id(2), w.id(4));
    tree(&mut w, 0, GroupTag([7; 16]), vec![d, r]);
    assert_eq!(w.route(0, 2), Some(1));
    w.radio(&[0, 3]);
    for _ in 0..5 {
        flap(&mut w, 0, 3);
    }
    assert!(w.seqno_by(0).is_empty(), "{:?}", w.seqno_by(0));
}

#[test]
fn link_up_root_requests_stop_at_the_per_period_cap() {
    // a is cut off from its only root d, which never answers: each link-up
    // asks, until the per-period count is spent.
    let mut w = World::new(&["a", "c", "d"]);
    w.start();
    let d = w.id(2);
    tree(&mut w, 0, GroupTag([7; 16]), vec![d]);
    w.radio(&[0, 1]);
    for _ in 0..30 {
        flap(&mut w, 0, 1);
    }
    let cap = Config::default().seqno_per_period;
    assert_eq!(w.seqno_by(0).len(), cap);
}

/// r - b by stream, b - a by radio, a - c by stream: a, on a tree rooted
/// at r, reaches it through its relay b. Returns (b, r).
fn child_of_a_relay(w: &mut World) -> (NodeId, NodeId) {
    w.start();
    w.radio(&[0, 1]);
    w.link(1, 2);
    w.link(0, 3);
    w.advance(61);
    let (b, r) = (w.id(1), w.id(2));
    tree(w, 0, GroupTag([7; 16]), vec![r]);
    assert_eq!(w.route(0, 2), Some(1));
    w.sent.clear();
    (b, r)
}

#[test]
fn a_child_cut_off_by_its_relays_restart_asks_the_relay_at_its_link_up() {
    // a's relay b restarts: a's link to it goes down and its offers go,
    // r's among them. a asks for r at the loss, which reaches only c, as
    // cut off as a. When b's link is up again a asks b too, within the
    // same minute and though it holds an entry for r; r's answer comes
    // back through b.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (b, r) = child_of_a_relay(&mut w);
    let node = &mut w.nodes[0];
    node.n.path_down(&mut node.env, b, (RADIO, 1)).unwrap();
    node.n.neighbor_changed(&mut node.env, b).unwrap();
    node.n.neighbor_restarted(&mut node.env, b).unwrap();
    w.run();
    assert_eq!(w.seqno_by(0), vec![r], "asked at the loss");
    assert_eq!(w.route(0, 2), None);
    let node = &mut w.nodes[0];
    node.n
        .path_up(&mut node.env, b, (RADIO, 1), RADIO_COST)
        .unwrap();
    node.n.neighbor_changed(&mut node.env, b).unwrap();
    let node = &mut w.nodes[1];
    node.n.after_hello(&mut node.env, RADIO).unwrap();
    w.run();
    assert_eq!(w.seqno_by(0), vec![r, r], "and b at its link-up");
    assert_eq!(w.route(0, 2), Some(1));
}

#[test]
fn link_up_requests_for_a_root_with_an_entry_stop_at_the_per_period_cap() {
    // b loses r for good: a, cut off, asks at the loss and at each
    // link-up, until the per-period count is spent.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, r) = child_of_a_relay(&mut w);
    w.cut(1, 2);
    assert_eq!(w.seqno_by(0), vec![r], "asked at the loss");
    for _ in 0..30 {
        flap(&mut w, 0, 1);
    }
    let cap = Config::default().seqno_per_period;
    assert_eq!(w.seqno_by(0).len(), cap);
}

/// At a, a relay's tree on `tag` with the candidate roots `roots` and the
/// one branch `c`, which then goes: a drops the tree.
fn relay_drops_its_tree(w: &mut World, tag: GroupTag, roots: Vec<NodeId>, c: NodeId) {
    tree(w, 0, tag, roots);
    let t = w.nodes[0].n.trees.get_mut(&tag).unwrap();
    t.local = false;
    t.down.insert(c, Time::MAX);
    let node = &mut w.nodes[0];
    node.n.drop_branches(&mut node.env, c).unwrap();
    assert!(w.nodes[0].n.trees.is_empty());
}

#[test]
fn a_relay_that_dropped_its_tree_while_cut_off_asks_at_each_link_up() {
    // a (a relay, as after a restart) has no route to its tree's root r
    // when its last branch goes and it drops the tree. It still asks for r
    // over each link that comes up, until a route to r arrives; after
    // that, a link-up asks nothing, even with the route lost again.
    let mut w = World::new(&["a", "b", "r", "c"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let (r, c) = (w.id(2), w.id(3));
    relay_drops_its_tree(&mut w, GroupTag([7; 16]), vec![r], c);
    w.radio(&[0, 3]);
    assert_eq!(w.seqno_by(0), vec![r]);
    assert_eq!(w.route(0, 2), None);
    w.radio(&[0, 1]);
    assert_eq!(w.seqno_by(0), vec![r, r]);
    assert_eq!(w.route(0, 2), Some(1));
    w.cut(1, 2);
    assert_eq!(w.route(0, 2), None);
    flap(&mut w, 0, 1);
    assert_eq!(w.seqno_by(0), vec![r, r], "forgotten once reached");
}

#[test]
fn a_dropped_trees_roots_are_forgotten_together_once_one_is_reached() {
    // a dropped, while cut off, a tree whose preferred root d is offline
    // and whose second candidate is r. It asks for both over each link,
    // until r is reached: then it asks for d no more, as a held tree
    // that reaches a later candidate wouldn't.
    let mut w = World::new(&["a", "b", "r", "c", "d"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let (r, c, d) = (w.id(2), w.id(3), w.id(4));
    relay_drops_its_tree(&mut w, GroupTag([7; 16]), vec![d, r], c);
    w.radio(&[0, 3]);
    assert_eq!(w.seqno_by(0).len(), 2, "d and r over the link to c");
    w.radio(&[0, 1]);
    assert_eq!(w.seqno_by(0).len(), 4, "and over the link to b");
    assert_eq!(w.route(0, 2), Some(1));
    for _ in 0..3 {
        flap(&mut w, 0, 1);
    }
    assert_eq!(w.seqno_by(0).len(), 4, "d isn't asked for again");
}

#[test]
fn a_dropped_trees_roots_are_forgotten_when_the_tree_is_held_again() {
    // a dropped its tree while cut off, then holds it again, still cut
    // off: the tree asks at a link-up, and what was remembered goes. With
    // the tree gone again (here without a drop), a link-up asks nothing.
    let mut w = World::new(&["a", "b", "r", "c"]);
    w.start();
    let (r, c) = (w.id(2), w.id(3));
    let tag = GroupTag([7; 16]);
    relay_drops_its_tree(&mut w, tag, vec![r], c);
    tree(&mut w, 0, tag, vec![r]);
    w.radio(&[0, 3]);
    assert_eq!(w.seqno_by(0), vec![r], "the held tree asks");
    w.nodes[0].n.trees.remove(&tag);
    w.radio(&[0, 1]);
    assert_eq!(w.seqno_by(0), vec![r], "nothing remembered");
}

#[test]
fn a_relay_that_dropped_its_tree_while_reaching_a_root_asks_nothing() {
    let mut w = World::new(&["a", "b", "r", "c"]);
    w.start();
    w.radio(&[0, 1]);
    w.link(1, 2);
    w.advance(61);
    let (r, c) = (w.id(2), w.id(3));
    assert_eq!(w.route(0, 2), Some(1));
    relay_drops_its_tree(&mut w, GroupTag([7; 16]), vec![r], c);
    w.cut(1, 2);
    assert_eq!(w.route(0, 2), None);
    flap(&mut w, 0, 1);
    assert!(w.seqno_by(0).is_empty(), "{:?}", w.seqno_by(0));
}

/// A random source that returns one value: the wait drawn from a gap is
/// then 0.5 times it for 0, the gap itself for `1 << 63`, and just under
/// 1.5 times it for `u64::MAX`.
struct Fixed(u64);

impl rand::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        (self.0 >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        self.0
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        dst.fill(self.0 as u8);
    }
}

/// [`child_of_a_relay`], then a's relay b restarts: a hello at a new boot
/// epoch reaches a over a binding still up, and a drops b's offers, r's
/// among them. The radio carries nothing from then on, so no answer
/// comes. a draws its waits from `rng`. Returns (r, the time of the
/// restart).
fn relay_restarted(w: &mut World, rng: u64) -> (NodeId, Time) {
    let (b, r) = child_of_a_relay(w);
    w.radio.clear();
    let node = &mut w.nodes[0];
    node.env.rng = Box::new(Fixed(rng));
    node.n.neighbor_restarted(&mut node.env, b).unwrap();
    w.run();
    assert_eq!(w.route(0, 2), None);
    assert_eq!(w.seqno_by(0), vec![r], "asked at the loss");
    (r, w.nodes[0].env.now)
}

/// a's periodic sweep at `at`; the seqno requests a has sent by then.
fn sweep_at(w: &mut World, at: Time) -> usize {
    let node = &mut w.nodes[0];
    node.env.now = at;
    node.n.sweep_routes(&mut node.env).unwrap();
    w.run();
    w.seqno_by(0).len()
}

#[test]
fn a_root_lost_at_a_neighbors_restart_is_asked_for_again_with_backoff() {
    // With every wait the gap itself: 2 minutes after the restart, then
    // after 4, 8, 16, 32 and 32 minutes more, and not before; and for one
    // announce period (9,000 s) only, so the ask due at 9,480 s isn't sent.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, t0) = relay_restarted(&mut w, 1 << 63);
    let mut asks = 1;
    for at in [120, 360, 840, 1800, 3720, 5640, 7560] {
        assert_eq!(sweep_at(&mut w, t0 + (at - 1) * SEC), asks, "before {at} s");
        asks += 1;
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), asks, "at {at} s");
    }
    for at in [9480, 11_400, 13_320] {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), asks, "at {at} s");
    }
}

#[test]
fn the_wait_before_asking_again_is_half_to_one_and_a_half_times_the_gap() {
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, t0) = relay_restarted(&mut w, 0);
    assert_eq!(sweep_at(&mut w, t0 + 59 * SEC), 1);
    assert_eq!(sweep_at(&mut w, t0 + 60 * SEC), 2);
    // The next gap is 4 minutes: half of it later.
    assert_eq!(sweep_at(&mut w, t0 + 179 * SEC), 2);
    assert_eq!(sweep_at(&mut w, t0 + 180 * SEC), 3);

    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, t0) = relay_restarted(&mut w, u64::MAX);
    assert_eq!(sweep_at(&mut w, t0 + 179 * SEC), 1);
    assert_eq!(sweep_at(&mut w, t0 + 180 * SEC), 2);
}

#[test]
fn a_root_lost_another_way_is_not_asked_for_again() {
    // By a withdrawal: b loses r and says so.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, r) = child_of_a_relay(&mut w);
    let t0 = w.nodes[0].env.now;
    w.cut(1, 2);
    assert_eq!(w.route(0, 2), None);
    assert_eq!(w.seqno_by(0), vec![r], "asked at the loss");
    for at in (60..=4000).step_by(60) {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), 1, "at {at} s");
    }

    // By the binding to b going down, before b's hello drops its offers.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (b, r) = child_of_a_relay(&mut w);
    let t0 = w.nodes[0].env.now;
    w.radio.clear();
    let node = &mut w.nodes[0];
    node.n.path_down(&mut node.env, b, (RADIO, 1)).unwrap();
    node.n.neighbor_changed(&mut node.env, b).unwrap();
    node.n.neighbor_restarted(&mut node.env, b).unwrap();
    w.run();
    assert_eq!(w.route(0, 2), None);
    assert_eq!(w.seqno_by(0), vec![r], "asked at the loss");
    for at in (60..=4000).step_by(60) {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), 1, "at {at} s");
    }
}

#[test]
fn a_restart_lost_root_is_asked_for_only_until_its_route_returns() {
    // The radio carries again when a asks the second time: r's answer
    // comes back through b. r is then lost by a withdrawal, and no sweep
    // asks for it any more.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (r, t0) = relay_restarted(&mut w, 1 << 63);
    w.radio.extend([0, 1]);
    assert_eq!(sweep_at(&mut w, t0 + 120 * SEC), 2);
    assert_eq!(w.route(0, 2), Some(1));
    w.advance(100);
    w.cut(1, 2);
    assert_eq!(w.route(0, 2), None);
    assert_eq!(w.seqno_by(0), vec![r, r, r], "asked at the second loss");
    for at in (360..=4000).step_by(60) {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), 3, "at {at} s");
    }
}

#[test]
fn asking_again_for_a_restart_lost_root_keeps_to_one_request_a_minute() {
    // Data owed toward r asks for it at the sweep 100 s after the restart,
    // so the ask due at 120 s falls within the minute and isn't sent, nor
    // made up for later: the next is at 360 s.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (r, t0) = relay_restarted(&mut w, 1 << 63);
    w.nodes[0].env.owed.insert(r);
    assert_eq!(sweep_at(&mut w, t0 + 100 * SEC), 2);
    assert_eq!(sweep_at(&mut w, t0 + 120 * SEC), 2);
    w.nodes[0].env.owed.clear();
    assert_eq!(sweep_at(&mut w, t0 + 200 * SEC), 2);
    assert_eq!(sweep_at(&mut w, t0 + 359 * SEC), 2);
    assert_eq!(sweep_at(&mut w, t0 + 360 * SEC), 3);
}

#[test]
fn asking_again_for_a_restart_lost_root_keeps_to_the_per_period_cap() {
    // Link-up requests spend the period's count: no sweep asks after that.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, t0) = relay_restarted(&mut w, 1 << 63);
    for _ in 0..30 {
        flap(&mut w, 0, 1);
    }
    let cap = Config::default().seqno_per_period;
    assert_eq!(w.seqno_by(0).len(), cap);
    for at in [120, 360, 840, 1800, 3720] {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), cap, "at {at} s");
    }
}

#[test]
fn a_restart_of_the_node_itself_forgets_the_roots_to_ask_for_again() {
    // a restarts: its tree is persisted, the marks are not. It asks b and
    // c for r as their links come up, and nothing at the sweeps.
    let mut w = World::new(&["a", "b", "r", "c"]);
    let (_, t0) = relay_restarted(&mut w, 1 << 63);
    let (b, c) = (w.id(1), w.id(3));
    let node = &mut w.nodes[0];
    let trees = std::mem::take(&mut node.n.trees);
    node.n = NetNode::new("a".into(), node.n.id);
    node.n.trees = trees;
    for (peer, path, cost) in [(b, (RADIO, 1), RADIO_COST), (c, (3, 0), STREAM_COST)] {
        node.n.path_up(&mut node.env, peer, path, cost).unwrap();
        node.n.neighbor_changed(&mut node.env, peer).unwrap();
    }
    w.run();
    assert_eq!(w.seqno_by(0).len(), 3, "the loss, and each link-up");
    for at in (60..=4000).step_by(60) {
        assert_eq!(sweep_at(&mut w, t0 + at * SEC), 3, "at {at} s");
    }
}

#[test]
fn a_refused_send_asks_for_a_destination_with_no_entry() {
    // a (as after a restart) binds b by radio: b gives it only b's own
    // announce, so a holds no entry for c behind b. A send to c is refused
    // and asks for it anyway; c's answer floods back.
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let c = w.id(2);
    w.radio(&[0, 1]);
    w.sent.clear();
    assert_eq!(w.route(0, 2), None);
    let node = &mut w.nodes[0];
    refused(node, c);
    w.run();
    assert_eq!(w.seqno_by(0), vec![c]);
    assert_eq!(w.route(0, 2), Some(1));
}

#[test]
fn a_destination_nobody_announced_is_asked_at_most_three_times_a_period() {
    // A contact that is gone: initial ask plus two retries at +2 min and
    // +4 min, then nothing more until a full period after the first ask.
    let mut w = World::new(&["a", "b"]);
    w.start();
    w.link(0, 1);
    w.advance(61);
    w.sent.clear();
    let gone = NodeId([0x5a; 16]);
    for _ in 0..3 {
        let node = &mut w.nodes[0];
        refused(node, gone);
        w.run();
    }
    assert_eq!(w.seqno_by(0), vec![gone], "first request");
    w.advance(119);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(w.seqno_by(0), vec![gone], "none before 2 min");
    w.advance(1);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(w.seqno_by(0), vec![gone, gone], "second at +2 min");
    w.advance(239);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(w.seqno_by(0), vec![gone, gone], "none before +4 min");
    w.advance(1);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(w.seqno_by(0), vec![gone, gone, gone], "third at +4 min");
    w.advance(600);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(
        w.seqno_by(0),
        vec![gone, gone, gone],
        "capped at 3 within period"
    );
    // Advance to one full period after the first ask (120 + 240 + 600 = 960 s elapsed).
    w.advance(Config::default().announce_s as u64 - 960);
    refused(&mut w.nodes[0], gone);
    w.run();
    assert_eq!(
        w.seqno_by(0),
        vec![gone, gone, gone, gone],
        "new burst a period after first ask"
    );
}

#[test]
fn a_missed_first_contact_recovers_on_retry() {
    // a asks for c over radio, and its first request is lost on RF; 2 minutes
    // later a's application retries, sends the 2nd ask, and b answers locally.
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(1, 2);
    w.advance(61);
    let c = w.id(2);
    w.radio(&[0, 1]);
    w.sent.clear();
    assert_eq!(w.route(0, 2), None);

    // First ask is lost before leaving node a.
    refused(&mut w.nodes[0], c);
    assert_eq!(w.nodes[0].env.out.len(), 1);
    w.nodes[0].env.out.clear();
    w.run();
    assert_eq!(w.route(0, 2), None);

    // 2 minutes later the retry goes out and succeeds.
    w.advance(120);
    refused(&mut w.nodes[0], c);
    w.run();
    assert_eq!(w.seqno_by(0), vec![c]);
    assert_eq!(w.route(0, 2), Some(1));
}

#[test]
fn owed_data_for_a_destination_with_no_entry_asks_nothing() {
    // A relay's owed data was taken with a route: with no entry at all,
    // the sweep asks for nothing.
    let mut w = World::new(&["a", "b"]);
    w.start();
    w.link(0, 1);
    w.advance(61);
    w.sent.clear();
    w.nodes[0].env.owed.insert(NodeId([0x5a; 16]));
    for x in &mut w.nodes {
        x.n.sweep_routes(&mut x.env).unwrap();
    }
    w.run();
    assert!(w.seqno_by(0).is_empty(), "{:?}", w.seqno_by(0));
}

#[test]
fn a_first_contact_ask_leaves_later_recovery_asks_free() {
    // a asks for c with no entry and gets the route; two minutes later c's
    // route is lost, and a refused send asks again at once: the period's
    // hold covers only asks for a target with no entry.
    let mut w = World::new(&["a", "b", "c", "d"]);
    w.start();
    w.link(1, 2);
    w.link(2, 3);
    w.link(3, 1);
    w.advance(61);
    let c = w.id(2);
    w.radio(&[0, 1]);
    w.sent.clear();
    let node = &mut w.nodes[0];
    refused(node, c);
    w.run();
    assert_eq!(w.route(0, 2), Some(1));
    w.advance(120);
    w.cut(1, 2);
    w.cut(2, 3);
    assert_eq!(w.route(0, 2), None);
    let node = &mut w.nodes[0];
    refused(node, c);
    w.run();
    assert_eq!(w.seqno_by(0), vec![c, c]);
}

/// The airtime of a broadcast on the test radio when pass-ons are held.
const AIR: Time = SEC;

#[test]
fn neighbors_passing_on_the_same_announce_hold_for_different_delays() {
    // a's announce reaches b and c on one medium: each holds its pass-on
    // for its own draw from [0, 8*A*], so they don't transmit together.
    // Once b broadcasts first, c overhears b's offer and suppresses its
    // redundant echo because every neighbor on the medium already has a's
    // announce at no worse a metric.
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    for x in &mut w.nodes {
        x.env.air = AIR;
    }
    let t0 = w.nodes[1].env.now;
    w.radio(&[0, 1, 2]);
    let (hb, hc) = (w.holds(1), w.holds(2));
    let of_a = |h: &[(Time, usize)]| -> Vec<Time> {
        h.iter().filter(|(_, o)| *o == 0).map(|(t, _)| *t).collect()
    };
    let (tb, tc) = (of_a(&hb), of_a(&hc));
    assert_eq!((tb.len(), tc.len()), (1, 1), "{hb:?} {hc:?}");
    assert_ne!(tb[0], tc[0]);
    for t in [tb[0], tc[0]] {
        assert!(t >= t0 && t <= t0 + 8 * AIR, "{t}");
    }
    // Nothing of a's went out on the radio before the holds end: each
    // node's broadcasts so far are its own announce.
    for x in [1, 2] {
        assert!(w.announces_by(x).iter().all(|(o, _, _)| *o == x));
    }
    w.fire_holds(1);
    w.fire_holds(2);
    let b_of_a = w.announces_by(1).into_iter().filter(|(o, _, _)| *o == 0);
    let c_of_a = w.announces_by(2).into_iter().filter(|(o, _, _)| *o == 0);
    assert_eq!(b_of_a.count(), 1, "b passed a's on once");
    assert_eq!(c_of_a.count(), 0, "c suppressed after overhearing b");
}

#[test]
fn a_cheaper_copy_taken_during_the_hold_is_the_one_passed_on() {
    // x hears o's announce on the radio first (cost 1000) and holds its
    // pass-on there for y (whose own hold has not fired yet); the same
    // message then comes through s over streams (10 + 10): the held
    // pass-on carries the cheaper metric.
    let mut w = World::new(&["o", "x", "s", "y"]);
    let (o, x, s, y) = (0, 1, 2, 3);
    w.start();
    w.nodes[x].env.air = AIR;
    w.nodes[y].env.air = AIR;
    w.radio(&[o, x, y]);
    assert_eq!(w.holds(x).iter().filter(|(_, g)| *g == o).count(), 1);
    w.link(o, s);
    w.link(s, x);
    assert_eq!(w.route(x, o), Some(s));
    let before = w.announces_by(x).len();
    w.fire_holds(x);
    let sent: Vec<_> = w.announces_by(x)[before..]
        .iter()
        .filter(|(g, _, radio)| *g == o && *radio)
        .copied()
        .collect();
    assert_eq!(sent, vec![(o, 2 * STREAM_COST, true)]);
}

#[test]
fn dense_clique_overhearing_suppresses_redundant_pass_on_without_hiding_from_new_neighbor() {
    // a —(stream)— b —(radio)— {c, d}: c and d both hear b's radio pass-on
    // of a. Once c broadcasts first, d overhears c's offer and suppresses its
    // redundant echo. If d also has a fourth bound neighbor e that has NOT
    // advertised a, d still broadcasts so e learns the route.
    let mut w = World::new(&["a", "b", "c", "d", "e"]);
    let (a, b, c, d, e) = (0, 1, 2, 3, 4);
    w.start();
    for x in [c, d] {
        w.nodes[x].env.air = AIR;
    }
    w.radio(&[b, c, d]);
    w.link(a, b);
    w.fire_holds(c);
    w.fire_holds(d);
    let d_echoes = w
        .announces_by(d)
        .into_iter()
        .filter(|(o, _, radio)| *o == a && *radio)
        .count();
    assert_eq!(d_echoes, 0, "d suppressed after overhearing c");
    // Now bind e only to d (simulating a hidden terminal behind d) and verify
    // d does NOT suppress when a fresh announce arrives.
    let id_e = w.id(e);
    let nd = &mut w.nodes[d];
    nd.n.path_up(&mut nd.env, id_e, (RADIO, e as Addr), RADIO_COST)
        .unwrap();
    nd.n.neighbor_changed(&mut nd.env, id_e).unwrap();
    let now = w.nodes[a].env.now + 120 * SEC;
    for x in &mut w.nodes {
        x.env.now = now;
    }
    let na = &mut w.nodes[a];
    na.n.announce(&mut na.env).unwrap();
    w.run();
    w.fire_holds(c);
    w.fire_holds(d);
    let d_sent = w
        .announces_by(d)
        .into_iter()
        .filter(|(o, _, radio)| *o == a && *radio)
        .count();
    assert_eq!(d_sent, 1, "d passed a's announce on for hidden neighbor e");
}

#[test]
fn radio_withdrawals_batch_multiple_lost_origins_into_one_frame() {
    // {a,b,c,d} —(streams)— gw —(radio)— r1 —(stream)— tail:
    // cutting gw's upstream relay drops 4 routes behind one link and emits
    // a single batched Kind::Withdraw frame on the radio, retracting all 4
    // routes on r1 and cascading cleanly to tail.
    let mut w = World::new(&["a", "b", "c", "d", "up", "gw", "r1", "tail"]);
    let (up, gw, r1, tail) = (4, 5, 6, 7);
    w.start();
    w.radio(&[gw, r1]);
    w.link(r1, tail);
    for x in 0..4 {
        w.link(x, up);
    }
    w.link(up, gw);
    for x in 0..4 {
        assert_eq!(w.route(r1, x), Some(gw));
        assert_eq!(w.route(tail, x), Some(r1));
    }
    let before = w.withdraws_by(gw).len();
    w.cut(up, gw);
    let batches = &w.withdraws_by(gw)[before..];
    // 5 lost origins (a, b, c, d, up) -> 2 frames (4 + 1) instead of 5.
    assert_eq!(batches.len(), 2, "{batches:?}");
    let total: usize = batches.iter().map(Vec::len).sum();
    assert_eq!(total, 5, "{batches:?}");
    for x in 0..=up {
        assert_eq!(w.route(r1, x), None, "r1 lost route to {x}");
        assert_eq!(w.route(tail, x), None, "tail lost route to {x}");
    }
}

#[test]
fn a_route_lost_during_the_hold_sends_nothing_and_streams_go_at_once() {
    // o's announce reaches x over a stream; x passes it on at once to its
    // stream neighbor z and holds it on the radio it shares with y. The
    // route goes during the hold: the hold ends with nothing sent.
    let mut w = World::new(&["o", "x", "y", "z"]);
    let (o, x, y, z) = (0, 1, 2, 3);
    w.start();
    w.nodes[x].env.air = AIR;
    w.radio(&[x, y]);
    w.link(x, z);
    w.link(o, x);
    let to_z = w
        .announces_by(x)
        .into_iter()
        .filter(|(g, _, radio)| *g == o && !radio);
    assert!(to_z.count() >= 1, "z got o's at once over its stream");
    assert_eq!(w.route(z, o), Some(x));
    assert!(
        w.announces_by(x)
            .iter()
            .all(|(g, _, radio)| !(*g == o && *radio))
    );
    assert_eq!(w.holds(x).iter().filter(|(_, g)| *g == o).count(), 1);
    w.cut(o, x);
    assert_eq!(w.route(x, o), None);
    let before = w.announces_by(x).len();
    w.fire_holds(x);
    let of_o = w.announces_by(x)[before..]
        .iter()
        .filter(|(g, _, _)| *g == o)
        .count();
    assert_eq!(of_o, 0, "the hold sent nothing");
}

#[test]
fn quic_to_lora_handoff_within_pass_gap_recovers_two_hop_root() {
    // phone — home — emu: group rooted at emu (2 hops from phone).
    // phone connects over stream (QUIC) at t=0, drops stream at t=5s, then
    // binds home over radio (LoRa) at t=48s (< PASS_GAP_S = 60s).
    // phone must still obtain a route to emu instead of stalling for 9,000s.
    let mut w = World::new(&["phone", "home", "emu"]);
    let (phone, home, emu) = (0, 1, 2);
    w.start();
    w.link(home, emu);
    w.advance(61);
    let id_emu = w.id(emu);
    tree(&mut w, phone, GroupTag([0xB0; 16]), vec![id_emu]);
    // Cold-start connect over QUIC: neighbor_changed fires ask_root before
    // home's stream_link_up announces arrive.
    w.link(phone, home);
    assert_eq!(w.route(phone, emu), Some(home));
    // Drop QUIC 5s later, then bind home on LoRa 43s later (48s total < 60s).
    w.advance(5);
    w.cut(phone, home);
    assert_eq!(w.route(phone, emu), None);
    w.advance(43);
    w.radio(&[phone, home]);
    assert_eq!(
        w.route(phone, emu),
        Some(home),
        "phone must recover route to 2-hop root emu after QUIC->LoRa handoff within 60s"
    );
}

#[test]
fn a_cached_announce_answers_a_seqno_request_locally_without_flooding() {
    // phone —(radio)— home —(stream)— emu —(stream)— other:
    // phone cold-starts with a tree rooted at emu and binds home on radio.
    // home already holds an unexpired stored announce for emu with seq >= 1,
    // so home answers phone locally without forwarding SeqnoRequest to emu
    // or triggering a network-wide announce flood of emu to other.
    let mut w = World::new(&["phone", "home", "emu", "other"]);
    let (phone, home, emu, other) = (0, 1, 2, 3);
    w.start();
    w.link(home, emu);
    w.link(emu, other);
    w.advance(61);
    let id_emu = w.id(emu);
    tree(&mut w, phone, GroupTag([0xB0; 16]), vec![id_emu]);
    w.sent.clear();
    w.radio(&[phone, home]);
    assert_eq!(
        w.route(phone, emu),
        Some(home),
        "phone learned emu from home"
    );
    assert!(
        w.seqno_by(home).is_empty(),
        "home should answer locally without forwarding to emu: {:?}",
        w.seqno_by(home)
    );
    let emu_announces: Vec<_> = w
        .announces_by(emu)
        .into_iter()
        .filter(|(o, _, _)| *o == emu)
        .collect();
    assert!(
        emu_announces.is_empty(),
        "emu should not originate a flood announce: {emu_announces:?}"
    );
    let other_emu: Vec<_> = w
        .announces_by(other)
        .into_iter()
        .filter(|(o, _, _)| *o == emu)
        .collect();
    assert!(other_emu.is_empty(), "other should see zero flood traffic");
}

#[test]
fn relay_upstream_guard_allows_direct_and_fallback_roots_but_blocks_relays() {
    // 1. Direct candidate root (roots = [phone], up = phone): NOT a relay.
    // 2. Offline-root partition fallback (roots = [offline], phone < home,
    //    so home falls back to up = phone): NOT a relay.
    // 3. Multi-hop relay upstream (roots = [alice], bob routes to alice via
    //    rb): IS a relay upstream!
    let mut w = World::new(&["home", "phone", "offline", "alice"]);
    let (home, phone, offline, alice) = (0, 1, 2, 3);
    w.start();
    w.link(home, phone);
    w.link(phone, alice);
    let (id_phone, id_offline, id_alice) = (w.id(phone), w.id(offline), w.id(alice));

    // Case 1: direct root on phone.
    let g_direct = GroupTag([1; 16]);
    tree(&mut w, home, g_direct, vec![id_phone]);
    w.nodes[home].n.trees.get_mut(&g_direct).unwrap().up = Some(id_phone);
    assert!(
        !w.nodes[home].n.is_relay_upstream(id_phone),
        "direct candidate root must allow hastening"
    );

    // Case 2: offline candidate root -> fallback to lowest reachable id.
    let g_fallback = GroupTag([2; 16]);
    tree(&mut w, home, g_fallback, vec![id_offline]);
    w.nodes[home].n.trees.get_mut(&g_fallback).unwrap().up = Some(id_phone);
    assert!(
        !w.nodes[home].n.is_relay_upstream(id_phone),
        "partition fallback upstream must allow hastening"
    );

    // Case 3: multi-hop relay toward live candidate root alice beyond phone.
    let g_relay = GroupTag([3; 16]);
    tree(&mut w, home, g_relay, vec![id_alice]);
    w.nodes[home].n.trees.get_mut(&g_relay).unwrap().up = Some(id_phone);
    assert!(
        w.nodes[home].n.is_relay_upstream(id_phone),
        "multi-hop relay upstream must withhold hastening"
    );
}

#[test]
fn dual_link_delayed_radio_withdraw_does_not_clobber_reconnected_root() {
    // pixel —(stream + radio)— home —(stream)— emu, plus lora_only —(radio)— home:
    // Because lora_only has no stream link to home, home legitimately broadcasts
    // a radio Kind::Withdraw when emu disconnects. Even if that radio frame is
    // delayed and arrives at pixel AFTER emu reconnects and re-announces over
    // QUIC at the same seq, pixel ignores the datagram withdrawal while its
    // stream to home is up, keeps its group tree, and delivers group messages.
    let mut w = World::new(&["pixel", "home", "emu", "lora_only"]);
    let (pixel, home, emu, lora_only) = (0, 1, 2, 3);
    for node in &mut w.nodes {
        node.env.cfg.caps = CapPolicy::None;
    }
    w.start();
    w.link(pixel, home);
    w.radio(&[pixel, home, lora_only]);
    w.link(home, emu);
    assert_eq!(w.route(pixel, emu), Some(home));

    let tag = GroupTag([0xC1; 16]);
    let id_emu = w.id(emu);
    let id_home = w.id(home);
    for x in [pixel, emu] {
        let cap = Capability::issue(id_emu, 1, w.id(x), Right::Subscribe);
        let node = &mut w.nodes[x];
        node.n
            .subscribe(&mut node.env, tag, vec![id_emu], Some(cap))
            .unwrap();
    }
    w.run();
    assert_eq!(w.nodes[pixel].n.upstream(tag), Some(id_home));

    // Cut home <-> emu manually so we can hold back home's radio Kind::Withdraw
    // and deliver it to pixel only AFTER emu has already reconnected over QUIC.
    for (x, y) in [(home, emu), (emu, home)] {
        let peer = w.id(y);
        w.streams.remove(&(x, y));
        let node = &mut w.nodes[x];
        node.n.path_down(&mut node.env, peer, (y, 0)).unwrap();
        node.n.neighbor_changed(&mut node.env, peer).unwrap();
        node.n.neighbor_restarted(&mut node.env, peer).unwrap();
    }
    let mut delayed_radio_withdraws = Vec::new();
    w.nodes[home].env.out.retain(|o| match o {
        Out::Broadcast { bytes, .. }
            if NetMessage::decode(bytes, &Modelled).is_ok_and(|m| m.kind == Kind::Withdraw) =>
        {
            delayed_radio_withdraws.push(bytes.clone());
            false
        }
        _ => true,
    });
    assert!(
        !delayed_radio_withdraws.is_empty(),
        "home broadcasts radio Withdraw because lora_only has no stream"
    );
    w.run();
    assert_eq!(w.route(pixel, emu), None);

    // emu reconnects to home -> home re-announces emu over stream -> pixel
    // regains its route and re-subscribes to home.
    w.link(home, emu);
    assert_eq!(w.route(pixel, emu), Some(home));
    assert_eq!(w.nodes[pixel].n.upstream(tag), Some(id_home));

    // Now the delayed radio Withdraw from before emu's reconnect arrives at pixel.
    for bytes in &delayed_radio_withdraws {
        let d = Datagram {
            link: RADIO,
            addr: home as Addr,
            boot: 0,
            seq: 0,
            from: Some(id_home),
        };
        let p = &mut w.nodes[pixel];
        assert_eq!(
            p.n.deliver_datagram(&mut p.env, d, bytes).unwrap(),
            IngressOutcome::Accepted
        );
    }
    w.run();
    assert_eq!(
        w.route(pixel, emu),
        Some(home),
        "delayed radio Withdraw must not clobber live QUIC route"
    );
    assert_eq!(w.nodes[pixel].n.upstream(tag), Some(id_home));

    // End-to-end group message from pixel still reaches emu immediately.
    {
        let p = &mut w.nodes[pixel];
        p.n.send_group(&mut p.env, tag, b"still-live".to_vec())
            .unwrap();
    }
    w.run();
    assert!(
        w.nodes[emu]
            .env
            .delivered
            .iter()
            .any(|(d, p)| *d == Dest::Group(tag) && p == b"still-live"),
        "emu must receive pixel's group message"
    );

    // Once pixel's stream to home drops (only radio remains), a radio Withdraw
    // from home takes effect immediately.
    for (x, y) in [(pixel, home), (home, pixel)] {
        let peer = w.id(y);
        w.streams.remove(&(x, y));
        let node = &mut w.nodes[x];
        node.n.path_down(&mut node.env, peer, (y, 0)).unwrap();
        node.n.neighbor_changed(&mut node.env, peer).unwrap();
    }
    w.run();
    assert_eq!(w.route(pixel, emu), Some(home));
    w.cut(home, emu);
    assert_eq!(
        w.route(pixel, emu),
        None,
        "radio Withdraw applies once stream to home is down"
    );
}

#[test]
fn send_group_while_cut_off_recovers_root_and_delivers_retained_message() {
    // pixel —(radio)— home —(stream)— emu:
    // pixel and home bind over radio first, then emu connects to home and
    // home's radio pass-on of emu's announce is lost in flight, leaving home
    // with emu's route while pixel is subscribed to emu's group with no route
    // to emu. Originating a group message on pixel triggers a SeqnoRequest for
    // emu, home answers, pixel re-subscribes, and the retained message is
    // replayed all the way to emu.
    // Ensure pixel's NodeId < home's NodeId so when pixel has no route to emu,
    // partition fallback picks pixel itself (upstream == None) and holds
    // outgoing group messages in the replay cache until recovery.
    let (pixel_name, home_name) = if NodeId::from_name("pixel") < NodeId::from_name("home") {
        ("pixel", "home")
    } else {
        ("home", "pixel")
    };
    let mut w = World::new(&[pixel_name, home_name, "emu"]);
    let (pixel, home, emu) = (0, 1, 2);
    assert!(w.id(pixel) < w.id(home));
    for node in &mut w.nodes {
        node.env.cfg.caps = CapPolicy::None;
    }
    w.start();
    w.nodes[home].env.air = AIR;
    w.radio(&[pixel, home]);
    w.link(home, emu);
    // Drop home's held radio pass-on of emu so pixel misses the announce.
    w.nodes[home]
        .env
        .timers
        .retain(|(_, t)| !matches!(t, Timer::PassOn { .. }));
    assert_eq!(w.route(home, emu), Some(emu));
    assert_eq!(w.route(pixel, emu), None);

    let tag = GroupTag([0xC2; 16]);
    let id_emu = w.id(emu);
    let id_home = w.id(home);
    for x in [pixel, emu] {
        let cap = Capability::issue(id_emu, 1, w.id(x), Right::Subscribe);
        let node = &mut w.nodes[x];
        node.n
            .subscribe(&mut node.env, tag, vec![id_emu], Some(cap))
            .unwrap();
    }
    w.run();
    assert_eq!(w.nodes[pixel].n.upstream(tag), None);
    w.sent.clear();

    // Pixel originates a group message while cut off -> asks for emu ->
    // home answers -> pixel regains route, re-subscribes, and replays message.
    {
        let p = &mut w.nodes[pixel];
        p.n.send_group(&mut p.env, tag, b"recovered".to_vec())
            .unwrap();
    }
    w.run();
    // Home's cached local answer on radio is held for [0, 8*AIR]; fire it.
    w.fire_holds(home);
    assert!(
        w.seqno_by(pixel).contains(&id_emu),
        "pixel must send SeqnoRequest for unreachable candidate root emu"
    );
    assert_eq!(w.route(pixel, emu), Some(home));
    assert_eq!(w.nodes[pixel].n.upstream(tag), Some(id_home));
    assert!(
        w.nodes[emu]
            .env
            .delivered
            .iter()
            .any(|(d, p)| *d == Dest::Group(tag) && p == b"recovered"),
        "emu must receive the retained group message once pixel recovers the route"
    );
}

#[test]
fn seen_cap_defers_data_per_peer_and_keeps_control_exempt() {
    let mut w = World::new(&["a", "b", "c"]);
    w.start();
    w.link(0, 1);
    w.link(0, 2);
    let a_id = w.id(0);
    let b_id = w.id(1);
    let c_id = w.id(2);

    // 1. Compact `Kind::Withdraw` is accepted and its exact replay deduplicates.
    let mut wd = NetMessage {
        id: mesh_core::msg_id(b_id, 9_001),
        kind: Kind::Withdraw,
        src: b_id,
        dest: Dest::Neighbors,
        hop_limit: 1,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: None,
        cap_ref: None,
        payload: mesh_core::msg::WithdrawBatch {
            entries: vec![(NodeId([0xEE; 16]), 1)],
        }
        .encode()
        .unwrap(),
        auth: None,
    };
    let b_signer = mesh_core::msg::ModelledKey(b_id);
    wd.sign(&b_signer);
    let bytes = wd.encode().unwrap();
    let a = &mut w.nodes[0];
    assert_eq!(
        a.n.deliver_net(&mut a.env, b_id, &bytes).unwrap(),
        mesh_core::IngressOutcome::Accepted
    );
    assert_eq!(
        a.n.deliver_net(&mut a.env, b_id, &bytes).unwrap(),
        mesh_core::IngressOutcome::Duplicate,
        "replayed Kind::Withdraw must deduplicate"
    );

    // 2. One hostile peer rotating synthetic `m.src` keys hits `MAX_SEEN_PER_PEER`
    //    on `Kind::Data` without exhausting global `MAX_SEEN` or blocking honest peer `c`,
    //    and short-lived control (`Kind::Withdraw`) remains exempt.
    let data_msg = |src: NodeId, seq: u64| {
        let mut dm = NetMessage {
            id: mesh_core::msg_id(src, seq),
            kind: Kind::Data,
            src,
            dest: Dest::Node(a_id),
            hop_limit: 4,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: b"flood".to_vec(),
            auth: None,
        };
        dm.sign(&mesh_core::msg::ModelledKey(src));
        dm.encode().unwrap()
    };
    for i in 0..mesh_core::node::MAX_SEEN_PER_PEER {
        let synthetic_src = NodeId([0x40 + (i % 16) as u8; 16]);
        let bytes = data_msg(synthetic_src, 10_000 + i as u64);
        assert_eq!(
            a.n.deliver_net(&mut a.env, b_id, &bytes).unwrap(),
            mesh_core::IngressOutcome::Accepted,
            "data {i} within per-peer cap must be accepted"
        );
    }
    // Next Data from peer `b` under a fresh synthetic `m.src` is deferred.
    let overflow_b = data_msg(NodeId([0x7F; 16]), 999_999);
    assert_eq!(
        a.n.deliver_net(&mut a.env, b_id, &overflow_b).unwrap(),
        mesh_core::IngressOutcome::Deferred(mesh_core::Defer::StateFull)
    );
    // Short-lived control (`Kind::Withdraw`) from `b` is NOT blocked by data saturation.
    let mut wd2 = wd;
    wd2.id = mesh_core::msg_id(b_id, 9_002);
    wd2.sign(&b_signer);
    assert_eq!(
        a.n.deliver_net(&mut a.env, b_id, &wd2.encode().unwrap())
            .unwrap(),
        mesh_core::IngressOutcome::Accepted,
        "control messages must remain exempt from data seen caps"
    );
    // Honest peer `c` can still deliver Data while `b` is at its per-peer cap.
    let honest_c = data_msg(c_id, 1);
    assert_eq!(
        a.n.deliver_net(&mut a.env, c_id, &honest_c).unwrap(),
        mesh_core::IngressOutcome::Accepted,
        "honest neighbor must not be starved by another peer's seen flood"
    );
}

#[test]
fn subscribe_updates_existing_tree_roots_and_reconciles_upstream() {
    // Topology: a -- b, a -- d, a -- c.
    let mut w = World::new(&["a", "b", "c", "d"]);
    for node in &mut w.nodes {
        node.env.cfg.caps = CapPolicy::None;
    }
    w.start();
    w.link(0, 1);
    w.link(0, 2);
    w.link(0, 3);

    let a_id = w.id(0);
    let b_id = w.id(1);
    let c_id = w.id(2);
    let d_id = w.id(3);
    let tag = GroupTag([0x55; 16]);

    // First, b sends a Subscribe to a naming decoy root `d_id` -> creates
    // `a.trees[tag]` with `roots = [d_id]` and `up = Some(d_id)`.
    let mut sub = NetMessage {
        id: mesh_core::msg_id(b_id, 42),
        kind: Kind::Subscribe,
        src: b_id,
        dest: Dest::Group(tag),
        hop_limit: 1,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: Some(Capability::issue(d_id, 1, b_id, Right::Subscribe)),
        cap_ref: None,
        payload: mesh_core::msg::Subscribe {
            roots: vec![d_id],
            digest: [0; 4],
        }
        .encode()
        .unwrap(),
        auth: None,
    };
    sub.sign(&mesh_core::msg::ModelledKey(b_id));
    let sub_bytes = sub.encode().unwrap();
    {
        let a = &mut w.nodes[0];
        assert_eq!(
            a.n.deliver_net(&mut a.env, b_id, &sub_bytes).unwrap(),
            mesh_core::IngressOutcome::Accepted
        );
    }
    w.run();
    assert_eq!(w.nodes[0].n.trees[&tag].roots, vec![d_id]);
    assert_eq!(w.nodes[0].n.upstream(tag), Some(d_id));

    // Authoritative local subscribe on `a` with real root `[c_id]` must
    // overwrite `Tree::roots`, prune stale upstream `d_id`, and attach `c_id`.
    {
        let a = &mut w.nodes[0];
        let cap = Capability::issue(c_id, 1, a_id, Right::Subscribe);
        a.n.subscribe(&mut a.env, tag, vec![c_id], Some(cap))
            .unwrap();
    }
    w.run();
    assert_eq!(w.nodes[0].n.trees[&tag].roots, vec![c_id]);
    assert_eq!(w.nodes[0].n.upstream(tag), Some(c_id));
}

#[test]
fn sought_roots_is_capped_expires_and_yields_to_active_trees() {
    // Topology: relay `r` connected to hostile neighbor `h` and honest neighbor `g`;
    // later links to `up`.
    let mut w = World::new(&["r", "h", "g", "up"]);
    for node in &mut w.nodes {
        node.env.cfg.caps = CapPolicy::None;
        node.env.cfg.max_trees = 4;
        node.env.cfg.seqno_per_period = 2;
    }
    w.start();
    w.link(0, 1);
    w.link(0, 2);

    let h_id = w.id(1);
    let g_id = w.id(2);
    let cycle_sub_prune = |w: &mut World, from: NodeId, tag: GroupTag, root: NodeId, seq: u64| {
        let signer = mesh_core::msg::ModelledKey(from);
        let mut sub = NetMessage {
            id: mesh_core::msg_id(from, seq),
            kind: Kind::Subscribe,
            src: from,
            dest: Dest::Group(tag),
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: Some(Capability::issue(root, 1, from, Right::Subscribe)),
            cap_ref: None,
            payload: mesh_core::msg::Subscribe {
                roots: vec![root],
                digest: [0; 4],
            }
            .encode()
            .unwrap(),
            auth: None,
        };
        sub.sign(&signer);
        let sub_bytes = sub.encode().unwrap();
        let mut pr = NetMessage {
            id: mesh_core::msg_id(from, seq + 1),
            kind: Kind::Prune,
            src: from,
            dest: Dest::Group(tag),
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Vec::new(),
            auth: None,
        };
        pr.sign(&signer);
        let pr_bytes = pr.encode().unwrap();
        let r = &mut w.nodes[0];
        assert_eq!(
            r.n.deliver_net(&mut r.env, from, &sub_bytes).unwrap(),
            mesh_core::IngressOutcome::Accepted
        );
        assert_eq!(
            r.n.deliver_net(&mut r.env, from, &pr_bytes).unwrap(),
            mesh_core::IngressOutcome::Accepted
        );
    };

    // Honest peer `g` records a dropped tree seeking `honest_dropped_root`.
    let honest_tag = GroupTag([0x10; 16]);
    let honest_dropped_root = NodeId([0xDD; 16]);
    cycle_sub_prune(&mut w, g_id, honest_tag, honest_dropped_root, 50);

    // Hostile neighbor `h` cycles Subscribe(fake_root) -> Prune across 20 tags
    // with lexicographically smallest NodeIds (`0x00..`). Per-peer cap must
    // bound `h`'s entries and preserve `g`'s dropped entry.
    for i in 0..20u8 {
        let tag = GroupTag([0x80 + i; 16]);
        let fake_root = NodeId([i; 16]);
        cycle_sub_prune(&mut w, h_id, tag, fake_root, 100 + u64::from(i) * 2);
    }

    // Add one genuine active cut-off tree on `r` seeking `real_root`.
    let real_tag = GroupTag([0x01; 16]);
    let real_root = NodeId([0xEE; 16]);
    {
        let r_id = w.id(0);
        let r = &mut w.nodes[0];
        let cap = Capability::issue(real_root, 1, r_id, Right::Subscribe);
        r.n.subscribe(&mut r.env, real_tag, vec![real_root], Some(cap))
            .unwrap();
    }
    w.sent.clear();
    // Link `r` to `up`: with `seqno_per_period = 2`, active tree's `real_root`
    // MUST be queried before dropped `sought_roots` entries.
    w.link(0, 3);
    let asked = w.seqno_by(0);
    assert!(
        asked.contains(&real_root),
        "active tree candidate root must take priority over dropped sought_roots; asked={asked:?}"
    );

    // 2. With a larger `seqno_per_period`, verify per-originator cap (<= 4),
    //    survival of honest peer `g`'s dropped root under `h`'s 20-tag churn,
    //    and expiry after `announce_s`.
    let mut w2 = World::new(&["r", "h", "g", "up"]);
    for node in &mut w2.nodes {
        node.env.cfg.caps = CapPolicy::None;
        node.env.cfg.max_trees = 4;
        node.env.cfg.seqno_per_period = 20;
    }
    w2.start();
    w2.link(0, 1);
    w2.link(0, 2);
    let h2 = w2.id(1);
    let g2 = w2.id(2);
    cycle_sub_prune(&mut w2, g2, honest_tag, honest_dropped_root, 50);
    for i in 0..20u8 {
        let tag = GroupTag([0x80 + i; 16]);
        let fake_root = NodeId([i; 16]);
        cycle_sub_prune(&mut w2, h2, tag, fake_root, 100 + u64::from(i) * 2);
    }
    w2.sent.clear();
    w2.link(0, 3);
    let asked_all = w2.seqno_by(0);
    assert!(
        asked_all.contains(&honest_dropped_root),
        "honest peer's dropped sought_root must not be evicted by hostile peer; asked={asked_all:?}"
    );
    let hostile_asked = asked_all.iter().filter(|id| id.0[0] < 20).count();
    assert!(
        hostile_asked <= 4,
        "hostile peer must be capped to MAX_SOUGHT_PER_PEER=4 entries; got {hostile_asked}"
    );

    // After one announce period (`announce_s`), stale `sought_roots` entries expire
    // on sweep and are no longer queried on link-up.
    let ttl = w2.nodes[0].env.cfg.announce_s as u64 + 1;
    w2.advance(ttl);
    w2.sent.clear();
    w2.cut(0, 3);
    w2.link(0, 3);
    let asked_after_expiry = w2.seqno_by(0);
    assert!(
        !asked_after_expiry.contains(&honest_dropped_root),
        "expired sought_roots must not be queried after announce_s; asked={asked_after_expiry:?}"
    );
    assert!(
        asked_after_expiry.iter().all(|id| id.0[0] >= 20),
        "expired hostile sought_roots must be swept; asked={asked_after_expiry:?}"
    );
}
