//! The route table (spec/net.md, Routing) against a simple network model:
//! a synchronous flood driver over one [`RouteTable`] per node, with random
//! graphs, link failures, cost changes and restarts that wipe a node's
//! table. After every event the next hops toward each destination form no
//! loop; on a static graph the tables converge to least-cost routes.
//!
//! Randomized with fixed seeds, so a failure always reproduces: each case
//! prints its seed and the events that led to it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use mesh_core::config::{Config, MAX_ROUTES, SEC, Time};
use mesh_core::ids::{MsgId, NodeId};
use mesh_core::msg::{Announce, Dest, Kind, NetMessage, WITHDRAWN};
use mesh_core::route::{AnnounceOut, RouteChange, RouteTable, Why};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const P_S: f64 = 120.0;
const SLACK_S: f64 = 10.0;

fn config() -> Config {
    Config {
        announce_s: P_S,
        expiry_slack_s: SLACK_S,
        seqno_per_period: 1000,
        ..Config::default()
    }
}

/// Node `i`'s id (`i` below 16).
fn id(i: usize) -> NodeId {
    static IDS: OnceLock<Vec<NodeId>> = OnceLock::new();
    IDS.get_or_init(|| {
        (0..16)
            .map(|i| NodeId::from_name(&format!("node-{i}")))
            .collect()
    })[i]
}

/// The node whose id is `node`.
fn index(node: NodeId) -> usize {
    (0..16).find(|i| id(*i) == node).expect("a node")
}

/// Origin `src`'s announce with sequence number `seq`, message id `n`
/// (unsigned: the table never checks signatures).
fn announce(src: NodeId, seq: u64, n: u64, lifetime_s: u32) -> NetMessage {
    NetMessage {
        id: MsgId(n.to_be_bytes()),
        kind: Kind::Announce,
        src,
        dest: Dest::Neighbors,
        hop_limit: 16,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s,
        priority: 1,
        cap: None,
        cap_ref: None,
        payload: Announce {
            seq,
            addr: None,
            services: Vec::new(),
            gateway_cred: None,
            metric: 0,
        }
        .encode()
        .unwrap(),
        auth: None,
    }
}

/// `m` as it leaves a node: its age stamped from its local expiry there.
fn stamped(mut m: NetMessage, expires: Time, now: Time) -> NetMessage {
    m.stamp(expires, now);
    m
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Medium {
    /// Hop requests, with split horizon.
    Stream,
    /// Broadcasts, which every neighbor on the link hears.
    Datagram,
}

#[derive(Clone, Debug)]
enum Item {
    /// An announce, and when it was sent: the time it waits counts in
    /// its age, as the sender's holding time.
    Announce(Box<NetMessage>, Time),
    /// A seqno request from `requester` for `target`, wanting `seq`.
    Seqno {
        requester: usize,
        target: usize,
        seq: u64,
        n: u64,
        hops: u8,
    },
}

struct Net {
    n: usize,
    tables: Vec<RouteTable>,
    /// Links up: (a, b) with a < b, their medium.
    links: BTreeMap<(usize, usize), Medium>,
    /// The cost each node gives each neighbor.
    cost: BTreeMap<(usize, usize), u32>,
    /// In flight: (from, to, item).
    queue: Vec<(usize, usize, Item)>,
    /// Each origin's persisted sequence number.
    seq: Vec<u64>,
    /// Each node's stored own announce and its local expiry.
    own: Vec<Option<(NetMessage, Time)>>,
    /// Seqno requests each node has taken: (requester, n).
    seen: Vec<BTreeSet<(usize, u64)>>,
    /// When each target last answered a seqno request.
    answered: Vec<Option<Time>>,
    now: Time,
    next_id: u64,
    log: Vec<String>,
    rng: StdRng,
    seqno: bool,
    /// Items between one pair of neighbors arrive in the order sent.
    ordered: bool,
}

impl Net {
    fn new(n: usize, rng: StdRng) -> Self {
        Self {
            n,
            tables: (0..n).map(|i| RouteTable::new(id(i), &config())).collect(),
            links: BTreeMap::new(),
            cost: BTreeMap::new(),
            queue: Vec::new(),
            seq: vec![0; n],
            own: vec![None; n],
            seen: vec![BTreeSet::new(); n],
            answered: vec![None; n],
            now: 1_000 * SEC,
            next_id: 1,
            log: Vec::new(),
            rng,
            seqno: true,
            ordered: false,
        }
    }

    fn linked(&self, a: usize, b: usize) -> Option<Medium> {
        self.links.get(&(a.min(b), a.max(b))).copied()
    }

    fn neighbors(&self, a: usize) -> Vec<(usize, Medium)> {
        (0..self.n)
            .filter_map(|b| self.linked(a, b).map(|m| (b, m)))
            .collect()
    }

    fn lifetime_s(&self) -> u32 {
        config().announce_lifetime_s()
    }

    /// A fresh announce of origin `i`, kept as its stored own announce.
    fn mint(&mut self, i: usize) -> NetMessage {
        let m = announce(id(i), self.seq[i], self.next_id, self.lifetime_s());
        self.next_id += 1;
        self.own[i] = Some((m.clone(), m.expires_at(self.now)));
        m
    }

    /// Origin `i` originates its announce, to every neighbor.
    fn originate(&mut self, i: usize) {
        self.log.push(format!("originate {i}"));
        let m = self.mint(i);
        for (b, _) in self.neighbors(i) {
            self.queue
                .push((i, b, Item::Announce(Box::new(m.clone()), self.now)));
        }
    }

    fn send_to(&mut self, from: usize, to: usize, out: &AnnounceOut) {
        if out.expires > self.now {
            let m = stamped(out.msg.clone(), out.expires, self.now);
            self.queue
                .push((from, to, Item::Announce(Box::new(m), self.now)));
        }
    }

    /// Carry out what node `i`'s table asked for.
    fn apply(&mut self, i: usize, changes: Vec<RouteChange>) {
        for c in changes {
            match c {
                RouteChange::Send(out) => {
                    for (b, medium) in self.neighbors(i) {
                        if medium == Medium::Datagram || Some(id(b)) != out.except {
                            self.send_to(i, b, &out);
                        }
                    }
                }
                RouteChange::NextHop {
                    origin,
                    next_hop: None,
                } if self.seqno => self.ask(i, index(origin)),
                RouteChange::NextHop { .. } => {}
            }
        }
    }

    /// Every node asks for every route it lacks, as a node that needs them
    /// does (spec/net.md, Routing, Seqno requests, When).
    fn ask_all(&mut self) {
        for a in 0..self.n {
            for d in (0..self.n).filter(|d| *d != a) {
                if self.tables[a].route(id(d)).is_none() {
                    self.ask(a, d);
                }
            }
        }
    }

    /// Node `i` sends a seqno request for `target`, if its table lets it.
    fn ask(&mut self, i: usize, target: usize) {
        let Some(ask) = self.tables[i].seqno_request(id(target), self.now) else {
            return;
        };
        let n = self.next_id;
        self.next_id += 1;
        self.seen[i].insert((i, n));
        for to in ask.to {
            let b = index(to);
            if self.linked(i, b).is_some() {
                self.queue.push((
                    i,
                    b,
                    Item::Seqno {
                        requester: i,
                        target,
                        seq: ask.seq,
                        n,
                        hops: 0,
                    },
                ));
            }
        }
    }

    /// Deliver one item in flight, chosen at random: links reorder, and
    /// with `ordered`, only between different pairs of neighbors.
    fn step(&mut self) {
        let mut k = self.rng.random_range(0..self.queue.len());
        if self.ordered {
            let (f, t) = (self.queue[k].0, self.queue[k].1);
            k = self
                .queue
                .iter()
                .position(|(a, b, _)| (*a, *b) == (f, t))
                .expect("item k");
        }
        let (from, to, item) = self.queue.remove(k);
        if self.linked(from, to).is_none() {
            return;
        }
        match item {
            Item::Announce(mut m, sent) => {
                m.age_ms = m.age_ms.saturating_add(((self.now - sent) / 1000) as u32);
                if m.expired() {
                    return;
                }
                let changes = self.tables[to].take(id(from), &m, self.now).unwrap();
                self.apply(to, changes);
            }
            Item::Seqno {
                requester,
                target,
                seq,
                n,
                hops,
            } => {
                if !self.seen[to].insert((requester, n)) {
                    return;
                }
                if to == target {
                    let gap = 60 * SEC;
                    if self.answered[to].is_some_and(|t| t + gap > self.now) {
                        return;
                    }
                    self.answered[to] = Some(self.now);
                    if seq > self.seq[to] {
                        self.seq[to] += 1;
                    }
                    self.originate(to);
                    return;
                }
                if hops + 1 >= 16 {
                    return;
                }
                for nb in self.tables[to].seqno_forward(id(target), id(from)) {
                    let b = index(nb);
                    if self.linked(to, b).is_some() {
                        self.queue.push((
                            to,
                            b,
                            Item::Seqno {
                                requester,
                                target,
                                seq,
                                n,
                                hops: hops + 1,
                            },
                        ));
                    }
                }
            }
        }
    }

    /// Deliver everything in flight, checking for loops after each.
    fn flood(&mut self) {
        let mut steps = 0;
        while !self.queue.is_empty() {
            self.step();
            self.check_loop_free();
            steps += 1;
            assert!(steps < 200_000, "no quiescence\n{}", self.log.join("\n"));
        }
    }

    fn link_up(&mut self, a: usize, b: usize, medium: Medium, ca: u32, cb: u32) {
        self.log
            .push(format!("link {a}-{b} up {medium:?} {ca}/{cb}"));
        self.links.insert((a.min(b), a.max(b)), medium);
        self.cost.insert((a, b), ca);
        self.cost.insert((b, a), cb);
        for (x, y, c) in [(a, b, ca), (b, a, cb)] {
            let ch = self.tables[x].neighbor(id(y), Some(c), self.now);
            self.apply(x, ch);
        }
        self.greet(a, b, medium);
        self.greet(b, a, medium);
        self.check_loop_free();
    }

    /// What `x` sends `y` when the link between them comes up: its own
    /// announce, and on a stream link its table (spec/net.md, Routing,
    /// Link-up).
    fn greet(&mut self, x: usize, y: usize, medium: Medium) {
        let own = match self.own[x].clone() {
            Some((m, expires)) if expires > self.now => stamped(m, expires, self.now),
            _ => self.mint(x),
        };
        self.queue
            .push((x, y, Item::Announce(Box::new(own), self.now)));
        if medium == Medium::Stream {
            for out in self.tables[x].link_up(id(y), self.now) {
                assert_ne!(out.why, Why::Withdraw);
                self.send_to(x, y, &out);
            }
        }
    }

    fn link_down(&mut self, a: usize, b: usize) {
        let Some(medium) = self.links.remove(&(a.min(b), a.max(b))) else {
            return;
        };
        self.log.push(format!("link {a}-{b} down {medium:?}"));
        self.queue
            .retain(|(f, t, _)| !((*f, *t) == (a, b) || (*f, *t) == (b, a)));
        for (x, y) in [(a, b), (b, a)] {
            let mut ch = self.tables[x].neighbor(id(y), None, self.now);
            // A stream link that closes drops the neighbor's offers; a
            // radio binding that goes down keeps them.
            if medium == Medium::Stream {
                ch.extend(self.tables[x].drop_neighbor_offers(id(y), self.now));
            }
            self.apply(x, ch);
        }
        self.check_loop_free();
    }

    fn set_cost(&mut self, a: usize, b: usize, c: u32) {
        if self.linked(a, b).is_none() {
            return;
        }
        self.log.push(format!("cost {a}->{b} {c}"));
        self.cost.insert((a, b), c);
        let ch = self.tables[a].neighbor(id(b), Some(c), self.now);
        self.apply(a, ch);
        self.check_loop_free();
    }

    /// Node `r` restarts: its table and feasibility distances are gone, its
    /// sequence number persists. Its neighbors drop its offers (the stream
    /// link closed, or its LinkHello comes at a new boot epoch), and every
    /// link comes up again.
    fn restart(&mut self, r: usize) {
        self.log.push(format!("restart {r}"));
        self.tables[r] = RouteTable::new(id(r), &config());
        self.seen[r].clear();
        self.queue.retain(|(f, _, _)| *f != r);
        // It originates a fresh announce at start (sent with the greetings
        // below).
        self.mint(r);
        // Every node that holds offers from it drops them: a neighbor over
        // a stream link sees it close, and one whose radio binding to it is
        // down (or comes up later) sees its next LinkHello at a new boot
        // epoch before anything else from it.
        for b in (0..self.n).filter(|b| *b != r) {
            let ch = self.tables[b].drop_neighbor_offers(id(r), self.now);
            self.apply(b, ch);
        }
        self.check_loop_free();
        for (b, medium) in self.neighbors(r) {
            let c = self.cost[&(r, b)];
            let ch = self.tables[r].neighbor(id(b), Some(c), self.now);
            self.apply(r, ch);
            self.greet(b, r, medium);
            self.greet(r, b, medium);
        }
        self.check_loop_free();
    }

    fn advance(&mut self, dt: Time) {
        self.log.push(format!("advance {} s", dt / SEC));
        self.now += dt;
        for i in 0..self.n {
            let ch = self.tables[i].sweep(self.now);
            self.apply(i, ch);
        }
        self.check_loop_free();
    }

    /// One announce period: every node originates, everything is
    /// delivered, and the clock moves on by `P`.
    fn period(&mut self) {
        for i in 0..self.n {
            self.originate(i);
        }
        self.flood();
        self.advance((P_S as Time) * SEC);
    }

    /// Next hops toward each destination never form a loop, and each goes
    /// to a node this one has a link up to.
    fn check_loop_free(&self) {
        for d in 0..self.n {
            for start in 0..self.n {
                let mut at = start;
                let mut visited = BTreeSet::new();
                while at != d {
                    if !visited.insert(at) {
                        panic!(
                            "loop toward {d} from {start}: {visited:?} {:?}\n{}",
                            visited
                                .iter()
                                .map(|v| (
                                    *v,
                                    self.tables[*v].route(id(d)).map(|r| (
                                        index(r.next_hop),
                                        r.seq,
                                        r.metric
                                    ))
                                ))
                                .collect::<Vec<_>>(),
                            self.log.join("\n")
                        );
                    }
                    let Some(nh) = self.tables[at].next_hop(id(d)) else {
                        break;
                    };
                    let nh = index(nh);
                    assert!(
                        self.linked(at, nh).is_some(),
                        "{at} routes to {d} via {nh}, not a neighbor\n{}",
                        self.log.join("\n")
                    );
                    at = nh;
                }
            }
        }
    }

    /// Least-cost metric from every node to `d` over the links up
    /// (Bellman-Ford over the costs each node gives its neighbors).
    fn distances(&self, d: usize) -> Vec<Option<u32>> {
        let mut dist = vec![None; self.n];
        dist[d] = Some(0);
        for _ in 0..self.n {
            for a in 0..self.n {
                for (b, _) in self.neighbors(a) {
                    if a == d {
                        continue;
                    }
                    if let Some(db) = dist[b] {
                        let via = db + self.cost[&(a, b)];
                        if dist[a].is_none_or(|x: u32| via < x) {
                            dist[a] = Some(via);
                        }
                    }
                }
            }
        }
        dist
    }

    /// Every node has a least-cost route to every node it can reach, and
    /// none to a node it can't.
    fn check_least_cost(&self) {
        for d in 0..self.n {
            let dist = self.distances(d);
            for a in (0..self.n).filter(|a| *a != d) {
                let route = self.tables[a].route(id(d));
                match (dist[a], route) {
                    (None, None) => {}
                    (Some(want), Some(r)) => {
                        let nh = index(r.next_hop);
                        assert_eq!(
                            r.metric,
                            want,
                            "{a} to {d}: metric via {nh}\n{}",
                            self.log.join("\n")
                        );
                        let rest = if nh == d { Some(0) } else { dist[nh] };
                        assert_eq!(
                            rest.map(|x| x + self.cost[&(a, nh)]),
                            Some(want),
                            "{a} to {d}: next hop {nh} isn't on a least-cost path"
                        );
                    }
                    (want, got) => panic!(
                        "{a} to {d}: want {want:?}, have {:?}\n{}",
                        got.map(|r| (r.next_hop, r.metric)),
                        self.log.join("\n")
                    ),
                }
            }
        }
    }

    fn random_link(&mut self, density: f64) -> Vec<(usize, usize)> {
        let mut pairs = Vec::new();
        for a in 0..self.n {
            for b in a + 1..self.n {
                if self.rng.random_bool(density) {
                    pairs.push((a, b));
                }
            }
        }
        pairs
    }

    fn random_medium(&mut self) -> Medium {
        if self.rng.random_bool(0.3) {
            Medium::Datagram
        } else {
            Medium::Stream
        }
    }
}

/// A random graph, links brought up in random order, then periods until
/// every route has settled.
fn build(seed: u64) -> Net {
    let mut rng = StdRng::seed_from_u64(seed);
    let n = rng.random_range(3..10);
    let mut net = Net::new(n, rng);
    let density = net.rng.random_range(0.2..0.7);
    let pairs = net.random_link(density);
    for (a, b) in pairs {
        let medium = net.random_medium();
        let ca = net.rng.random_range(1..20);
        let cb = net.rng.random_range(1..20);
        net.link_up(a, b, medium, ca, cb);
        if net.rng.random_bool(0.5) {
            net.flood();
        }
    }
    net.flood();
    net
}

#[test]
fn static_graphs_converge_to_least_cost_routes() {
    for seed in 0..300 {
        let mut net = build(seed);
        for _ in 0..net.n + 1 {
            net.period();
        }
        net.check_least_cost();
    }
}

#[test]
fn next_hops_stay_loop_free_under_failures_cost_changes_and_restarts() {
    for seed in 1000..1300 {
        let mut net = build(seed);
        net.period();
        for _ in 0..60 {
            let r = net.rng.random_range(0..100);
            let (a, b) = (
                net.rng.random_range(0..net.n),
                net.rng.random_range(0..net.n),
            );
            match r {
                _ if a == b => {}
                0..25 => net.link_down(a, b),
                25..45 if net.linked(a, b).is_none() => {
                    let medium = net.random_medium();
                    let (ca, cb) = (net.rng.random_range(1..20), net.rng.random_range(1..20));
                    net.link_up(a, b, medium, ca, cb);
                }
                45..70 => {
                    let c = net.rng.random_range(1..40);
                    net.set_cost(a, b, c);
                }
                70..80 => net.restart(a),
                80..90 => net.originate(a),
                _ => {
                    let dt = net.rng.random_range(1..(2 * P_S as u64)) * SEC;
                    net.advance(dt);
                }
            }
            // Deliver only part of what is in flight: events overlap.
            let k = net.rng.random_range(0..=net.queue.len());
            for _ in 0..k {
                if net.queue.is_empty() {
                    break;
                }
                net.step();
                net.check_loop_free();
            }
        }
        net.flood();
        // Every origin raises its sequence number (as a seqno request
        // makes it do): the tables converge to least-cost routes again.
        for i in 0..net.n {
            net.seq[i] += 1;
        }
        for _ in 0..net.n + 1 {
            net.period();
        }
        net.check_least_cost();
    }
}

#[test]
fn seqno_requests_restore_routes_after_failures() {
    let mut restored = 0;
    for seed in 2000..2200 {
        let mut net = build(seed);
        for _ in 0..net.n + 1 {
            net.period();
        }
        // Announces from one neighbor arrive in the order sent: an older
        // advertisement overtaking a withdrawal would leave a stale offer
        // through a node that has no route, until the next period.
        net.ordered = true;
        for _ in 0..net.rng.random_range(1..4) {
            let pairs: Vec<_> = net.links.keys().copied().collect();
            if pairs.is_empty() {
                break;
            }
            let (a, b) = pairs[net.rng.random_range(0..pairs.len())];
            net.link_down(a, b);
        }
        net.flood();
        // A node keeps asking, once a minute, while it needs a route it
        // lacks (here: every one). A reordered withdrawal can take a route
        // again after the first answer, and the target answers once a
        // minute.
        for _ in 0..2 {
            net.advance(61 * SEC);
            net.ask_all();
            net.flood();
        }
        // Without waiting for a period, every node has a route to every
        // node it can still reach, and none to the others. A node whose
        // neighbors routed through it holds no offer from them (split
        // horizon): its request goes to every neighbor, and reaches one
        // that still has a path.
        for d in 0..net.n {
            let dist = net.distances(d);
            for a in (0..net.n).filter(|a| *a != d) {
                let route = net.tables[a].route(id(d));
                assert_eq!(
                    dist[a].is_some(),
                    route.is_some(),
                    "seed {seed}: {a} to {d}\n{}",
                    net.log.join("\n")
                );
                // Made of an answer to a seqno request.
                if route.is_some_and(|r| r.seq > 0) {
                    restored += 1;
                }
            }
        }
    }
    assert!(restored > 0, "no seqno request ever restored a route");
}

#[test]
fn routes_expire_with_their_announces() {
    for seed in 3000..3050 {
        let mut net = build(seed);
        net.seqno = false;
        for _ in 0..net.n + 1 {
            net.period();
        }
        // Split the network in two, with no seqno request: routes to the far
        // side go, withdrawn or at the latest when their announces expire,
        // while the near side keeps announcing.
        let cut: Vec<_> = net
            .links
            .keys()
            .copied()
            .filter(|(a, b)| (a % 2) != (b % 2))
            .collect();
        for (a, b) in cut {
            net.link_down(a, b);
        }
        net.flood();
        let lifetime = Time::from(net.lifetime_s()) * SEC;
        let mut waited = 0;
        while waited <= lifetime + (SLACK_S as Time) * SEC {
            net.period();
            waited += (P_S as Time) * SEC;
        }
        for d in 0..net.n {
            for a in (0..net.n).filter(|a| a % 2 != d % 2) {
                assert!(
                    net.tables[a].route(id(d)).is_none(),
                    "seed {seed}: {a} still routes to {d}"
                );
            }
        }
        // With no seqno request, a route that turned infeasible may stay
        // lost or above least cost; a raised sequence number restores
        // least-cost routes on each side.
        for i in 0..net.n {
            net.seq[i] += 1;
        }
        for _ in 0..net.n + 1 {
            net.period();
        }
        net.check_least_cost();
    }
}

// ---- single rules ------------------------------------------------------------

struct Line {
    tables: Vec<RouteTable>,
    now: Time,
}

/// Neighbor tables over a line 0 - 1 - 2 ..., each link cost 1.
fn line(n: usize) -> Line {
    let now = 1_000 * SEC;
    let mut tables: Vec<RouteTable> = (0..n).map(|i| RouteTable::new(id(i), &config())).collect();
    for (i, t) in tables.iter_mut().enumerate() {
        if i > 0 {
            t.neighbor(id(i - 1), Some(1), now);
        }
        if i + 1 < n {
            t.neighbor(id(i + 1), Some(1), now);
        }
    }
    Line { tables, now }
}

fn sends(changes: &[RouteChange]) -> Vec<&AnnounceOut> {
    changes
        .iter()
        .filter_map(|c| match c {
            RouteChange::Send(o) => Some(&**o),
            _ => None,
        })
        .collect()
}

#[test]
fn a_new_message_is_passed_on_once_with_this_nodes_metric() {
    let mut l = line(3);
    let m = announce(id(0), 1, 1, 300);
    let ch = l.tables[1].take(id(0), &m, l.now).unwrap();
    let s = sends(&ch);
    assert_eq!(s.len(), 1);
    assert_eq!((s[0].why, s[0].except), (Why::PassOn, Some(id(0))));
    assert_eq!(s[0].msg.announce_metric(), Some(1));
    assert_eq!(s[0].msg.hops, 1);
    assert_eq!(s[0].msg.source_fields(), m.source_fields());
    assert_eq!(l.tables[1].next_hop(id(0)), Some(id(0)));
    // The same message again, from either side: only the offer changes.
    assert!(sends(&l.tables[1].take(id(0), &m, l.now).unwrap()).is_empty());
    let mut back = s[0].msg.clone();
    back.set_announce_metric(2).unwrap();
    assert!(sends(&l.tables[1].take(id(2), &back, l.now).unwrap()).is_empty());
    // A new message with the same sequence number, a minute later, is
    // passed on.
    let minute = 60 * SEC;
    let m2 = announce(id(0), 1, 2, 300);
    assert_eq!(
        sends(&l.tables[1].take(id(0), &m2, l.now + minute).unwrap()).len(),
        1
    );
    // Not past the hop limit.
    let mut far = announce(id(0), 1, 3, 300);
    far.hops = 14;
    assert_eq!(
        sends(&l.tables[1].take(id(0), &far, l.now + 2 * minute).unwrap()).len(),
        1
    );
    far.id = MsgId([9; 8]);
    far.hops = 15;
    assert!(sends(&l.tables[1].take(id(0), &far, l.now + 3 * minute).unwrap()).is_empty());
    // Its own announce, passed back, is ignored.
    assert!(
        l.tables[1]
            .take(id(0), &announce(id(1), 1, 4, 300), l.now)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_higher_sequence_number_wins_over_a_lower_metric() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, b, o) = (id(1), id(2), id(0));
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    let mut m = announce(o, 4, 1, 300);
    m.set_announce_metric(1).unwrap();
    t.take(a, &m, now).unwrap();
    assert_eq!(t.route(o).map(|r| (r.next_hop, r.metric)), Some((a, 2)));
    // A minute later (one message per origin per minute is passed on).
    let mut m = announce(o, 5, 2, 300);
    m.set_announce_metric(30).unwrap();
    let ch = t.take(b, &m, now + 60 * SEC).unwrap();
    assert_eq!(t.route(o).map(|r| (r.next_hop, r.metric)), Some((b, 31)));
    assert_eq!(sends(&ch).len(), 1, "the newer number is passed on");
    // Ties at one number and metric go to the lower neighbor id.
    let mut t = RouteTable::new(id(9), &config());
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    t.take(a, &announce(o, 1, 1, 300), now).unwrap();
    t.take(b, &announce(o, 1, 1, 300), now).unwrap();
    assert_eq!(t.next_hop(o), Some(a.min(b)));
}

#[test]
fn a_lost_route_is_withdrawn_downstream_and_regained() {
    // 0 - 1 - 2: 2 routes to 0 through 1.
    let mut l = line(3);
    let now = l.now;
    let m = announce(id(0), 1, 1, 300);
    let ch = l.tables[1].take(id(0), &m, now).unwrap();
    let relayed = sends(&ch)[0].msg.clone();
    l.tables[2].take(id(1), &relayed, now).unwrap();
    assert_eq!(l.tables[2].next_hop(id(0)), Some(id(1)));
    // 1 loses its only route (a radio binding down: the offer stays).
    let ch = l.tables[1].neighbor(id(0), None, now);
    let s = sends(&ch);
    assert_eq!((s.len(), s[0].why, s[0].except), (1, Why::Withdraw, None));
    assert_eq!(s[0].msg.announce_metric(), Some(WITHDRAWN));
    // 2 loses it in turn and withdraws too.
    let ch = l.tables[2].take(id(1), &s[0].msg, now).unwrap();
    assert_eq!(l.tables[2].next_hop(id(0)), None);
    assert!(ch.contains(&RouteChange::NextHop {
        origin: id(0),
        next_hop: None,
    }));
    assert_eq!(sends(&ch)[0].why, Why::Withdraw);
    // Withdrawn once only.
    assert!(sends(&l.tables[1].neighbor(id(0), None, now)).is_empty());
    // The binding comes up again: 1 selects the route again and sends its
    // stored announce once, with its own metric.
    let ch = l.tables[1].neighbor(id(0), Some(1), now);
    let s = sends(&ch);
    assert_eq!((s.len(), s[0].why), (1, Why::Regain));
    assert_eq!(s[0].msg.announce_metric(), Some(1));
    let ch = l.tables[2].take(id(1), &s[0].msg, now).unwrap();
    assert_eq!(l.tables[2].next_hop(id(0)), Some(id(1)));
    assert_eq!(sends(&ch)[0].why, Why::Regain);
}

#[test]
fn an_infeasible_update_from_the_selected_neighbor_drops_the_route() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, o) = (id(1), id(0));
    t.neighbor(a, Some(1), now);
    let mut m = announce(o, 1, 1, 300);
    m.set_announce_metric(3).unwrap();
    t.take(a, &m, now).unwrap();
    assert_eq!(t.route(o).map(|r| r.metric), Some(4));
    // The same number at metric 4 (= FD): no longer feasible.
    m.set_announce_metric(4).unwrap();
    t.take(a, &m, now).unwrap();
    assert_eq!(t.next_hop(o), None);
    // A lower one is feasible again.
    m.set_announce_metric(2).unwrap();
    t.take(a, &m, now).unwrap();
    assert_eq!(t.route(o).map(|r| r.metric), Some(3));
}

#[test]
fn the_feasibility_distance_lapses_after_the_last_announce_sent_on() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, b, o) = (id(1), id(2), id(0));
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    // Through a at metric 1 (FD 1), passed on: lifetime 300 s.
    t.take(a, &announce(o, 1, 1, 300), now).unwrap();
    assert_eq!(t.route(o).map(|r| r.metric), Some(1));
    // a's link goes; b offers metric 5: infeasible against FD 1.
    let mut m = announce(o, 1, 1, 300);
    m.set_announce_metric(5).unwrap();
    t.neighbor(a, None, now);
    t.take(b, &m, now).unwrap();
    assert_eq!(t.next_hop(o), None);
    // A later message, with a lifetime past the first's lapse, stays
    // infeasible until FD lapses: the first's expiry plus the slack.
    let mut later = announce(o, 1, 2, 600);
    later.set_announce_metric(5).unwrap();
    t.take(b, &later, now).unwrap();
    assert_eq!(t.next_hop(o), None);
    let lapse = now + 300 * SEC + (SLACK_S as Time) * SEC;
    t.sweep(lapse - 1);
    assert_eq!(t.next_hop(o), None);
    t.sweep(lapse);
    assert_eq!(t.route(o).map(|r| (r.next_hop, r.metric)), Some((b, 6)));
}

#[test]
fn offers_and_entries_expire() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, o) = (id(1), id(0));
    t.neighbor(a, Some(1), now);
    t.take(a, &announce(o, 1, 1, 300), now).unwrap();
    assert_eq!(t.next_expiry(), Some(now + 300 * SEC));
    let ch = t.sweep(now + 300 * SEC);
    assert_eq!(t.next_hop(o), None);
    assert!(ch.contains(&RouteChange::NextHop {
        origin: o,
        next_hop: None,
    }));
    // Expired: nothing to withdraw.
    assert!(sends(&ch).is_empty());
    t.sweep(now + 400 * SEC);
    assert_eq!(t.view().count(), 1, "only the neighbor, a route to itself");
    assert_eq!(t.next_hop(a), Some(a));
    assert_eq!(t.next_expiry(), None);
}

#[test]
fn the_cap_counts_origins_beyond_the_neighbors() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let a = id(1);
    t.neighbor(a, Some(1), now);
    for i in 0..MAX_ROUTES + 10 {
        let o = NodeId::from_name(&format!("far-{i}"));
        t.take(a, &announce(o, 1, i as u64, 300), now).unwrap();
    }
    assert_eq!(t.overflow(), 10);
    assert_eq!(t.view().count(), MAX_ROUTES + 1);
    // A neighbor always has an entry, outside the cap, and its announce
    // is taken.
    let b = id(2);
    t.neighbor(b, Some(1), now);
    assert_eq!(t.next_hop(b), Some(b));
    t.take(b, &announce(b, 3, 7, 300), now).unwrap();
    assert_eq!(t.route(b).map(|r| r.seq), Some(3));
    assert_eq!(t.overflow(), 10);
}

#[test]
fn revocation_and_restart_drop_offers() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, b, o) = (id(1), id(2), id(0));
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    t.take(a, &announce(o, 1, 1, 300), now).unwrap();
    // b offers a route to a, worse than the direct one.
    let mut via_b = announce(a, 1, 2, 300);
    via_b.set_announce_metric(1).unwrap();
    t.take(b, &via_b, now).unwrap();
    assert_eq!(t.next_hop(o), Some(a));
    // a restarted: its offers go, and the route through it.
    t.drop_neighbor_offers(a, now);
    assert_eq!(t.next_hop(o), None);
    assert_eq!(t.next_hop(a), Some(a), "still a route to itself");
    // a is revoked: its entry goes too.
    let ch = t.drop_node(a, now);
    assert!(ch.contains(&RouteChange::NextHop {
        origin: a,
        next_hop: None,
    }));
    assert!(t.route(a).is_none());
}

#[test]
fn link_up_sends_the_table_except_routes_through_that_neighbor() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, b, o) = (id(1), id(2), id(0));
    t.neighbor(a, Some(1), now);
    t.take(a, &announce(o, 1, 1, 300), now).unwrap();
    t.take(a, &announce(a, 1, 2, 300), now).unwrap();
    assert!(t.link_up(a, now).is_empty(), "every route is through a");
    t.neighbor(b, Some(2), now);
    let mut sent: Vec<_> = t
        .link_up(b, now)
        .into_iter()
        .map(|s| (s.origin, s.msg.announce_metric().unwrap()))
        .collect();
    sent.sort();
    let mut want = vec![(o, 1), (a, 1)];
    want.sort();
    assert_eq!(sent, want);
}

#[test]
fn resolve_picks_the_nearest_announcer() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    t.neighbor(id(1), Some(1), now);
    let offer = |t: &mut RouteTable, o: usize, metric: u32, services: &[&str]| {
        let mut m = announce(id(o), 1, o as u64, 300);
        m.payload = Announce {
            seq: 1,
            addr: None,
            services: services.iter().map(|s| s.to_string()).collect(),
            gateway_cred: None,
            metric,
        }
        .encode()
        .unwrap();
        t.take(id(1), &m, now).unwrap();
    };
    offer(&mut t, 3, 5, &["gateway"]);
    offer(&mut t, 4, 2, &["gateway", "chat"]);
    offer(&mut t, 5, 0, &["chat"]);
    assert_eq!(t.resolve("gateway"), Some(id(4)));
    assert_eq!(t.resolve("chat"), Some(id(5)));
    assert_eq!(t.resolve("mail"), None);
}

#[test]
fn seqno_requests_follow_the_rules_and_limits() {
    let now = 1_000 * SEC;
    let cfg = Config {
        seqno_per_period: 2,
        ..config()
    };
    let sorted = |mut v: Vec<NodeId>| {
        v.sort();
        v
    };
    let mut t = RouteTable::new(id(9), &cfg);
    let (a, b) = (id(1), id(2));
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    let o = id(0);
    let mut m = announce(o, 4, 1, 300);
    t.take(a, &m, now).unwrap();
    // With a route, nothing to ask.
    assert_eq!(t.seqno_request(o, now), None);
    // a withdraws; b holds an infeasible offer: ask b (a withdrawal isn't
    // usable) for FD.seq + 1.
    m.set_announce_metric(WITHDRAWN).unwrap();
    t.take(a, &m, now).unwrap();
    let mut far = announce(o, 4, 1, 300);
    far.set_announce_metric(9).unwrap();
    t.take(b, &far, now).unwrap();
    assert_eq!(t.next_hop(o), None);
    let ask = t.seqno_request(o, now).unwrap();
    assert_eq!((ask.seq, ask.to), (5, vec![b]));
    // One per target per minute.
    assert_eq!(t.seqno_request(o, now + 59 * SEC), None);
    assert!(t.seqno_request(o, now + 60 * SEC).is_some());
    // At most the configured number per period, all targets together.
    let o2 = id(5);
    let mut m2 = announce(o2, 1, 2, 300);
    m2.set_announce_metric(WITHDRAWN).unwrap();
    t.take(a, &m2, now).unwrap();
    assert_eq!(t.seqno_request(o2, now + 61 * SEC), None);
    // With only a withdrawal held, every neighbor with a link up is asked.
    let ask = t.seqno_request(o2, now + (P_S as Time + 1) * SEC).unwrap();
    assert_eq!(sorted(ask.to), sorted(vec![a, b]));
    // Forwarding: with no route, to the usable offerers but the sender...
    assert_eq!(t.seqno_forward(o, a), vec![b]);
    // ...or, with none, to every neighbor with a link up but the sender.
    assert_eq!(t.seqno_forward(o, b), vec![a]);
    assert_eq!(t.seqno_forward(o2, b), vec![a]);
    // A usable offer from a neighbor whose binding went down doesn't count:
    // b's infeasible offer for o goes with b's link, so every neighbor
    // with a link up is asked.
    let c = id(3);
    t.neighbor(c, Some(1), now);
    t.neighbor(b, None, now);
    assert_eq!(sorted(t.seqno_forward(o, a)), vec![c]);
    t.neighbor(b, Some(1), now);
    // With a route, to its next hop only, and never back.
    let fresh = announce(o, 5, 3, 300);
    t.take(b, &fresh, now).unwrap();
    assert_eq!(t.seqno_forward(o, a), vec![b]);
    assert!(t.seqno_forward(o, b).is_empty());
    // An unknown target: every neighbor with a link up but the sender.
    assert_eq!(sorted(t.seqno_forward(id(7), b)), sorted(vec![a, c]));
    t.neighbor(a, None, now);
    assert_eq!(t.seqno_forward(id(7), b), vec![c]);
    // At the target itself: nowhere.
    assert!(t.seqno_forward(id(9), b).is_empty());
}

#[test]
fn each_origin_is_passed_on_at_most_once_a_minute() {
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, o) = (id(1), id(0));
    t.neighbor(a, Some(1), now);
    assert_eq!(
        sends(&t.take(a, &announce(o, 1, 1, 300), now).unwrap()).len(),
        1
    );
    // A new message 59 s later updates the offer and the stored announce,
    // but isn't passed on.
    let m = announce(o, 1, 2, 300);
    let ch = t.take(a, &m, now + 59 * SEC).unwrap();
    assert!(sends(&ch).is_empty());
    assert_eq!(t.route(o).map(|r| r.metric), Some(1));
    // A copy of the unpassed message after the minute is passed on (it
    // never was), and the next new one waits another minute.
    let copy = announce(o, 1, 2, 300);
    assert_eq!(sends(&t.take(a, &copy, now + 60 * SEC).unwrap()).len(), 1);
    let next = announce(o, 1, 3, 300);
    assert!(sends(&t.take(a, &next, now + 61 * SEC).unwrap()).is_empty());
    assert_eq!(sends(&t.take(a, &next, now + 120 * SEC).unwrap()).len(), 1);
}

#[test]
fn passing_on_an_older_number_sets_the_feasibility_distance() {
    // The stored announce (number 5) has expired; a first copy of a
    // message with number 4 is selected and passed on. FD must bound what
    // was advertised, or a later offer through this node would be
    // feasible.
    let now = 1_000 * SEC;
    let mut t = RouteTable::new(id(9), &config());
    let (a, b, o) = (id(1), id(2), id(0));
    t.neighbor(a, Some(1), now);
    t.neighbor(b, Some(1), now);
    t.take(a, &announce(o, 5, 1, 10), now).unwrap();
    // Its offer expires and the FD it made lapses.
    let later = now + 20 * SEC;
    t.sweep(later);
    let ch = t.take(b, &announce(o, 4, 2, 300), later).unwrap();
    assert_eq!(sends(&ch).len(), 1, "passed on");
    assert_eq!(t.route(o).map(|r| (r.next_hop, r.seq)), Some((b, 4)));
    // b withdraws; a offers number 4 at a metric above what was
    // advertised: infeasible, so no route.
    let mut w = announce(o, 4, 2, 300);
    w.set_announce_metric(WITHDRAWN).unwrap();
    t.take(b, &w, later).unwrap();
    let mut m = announce(o, 4, 3, 300);
    m.set_announce_metric(5).unwrap();
    t.take(a, &m, later).unwrap();
    assert_eq!(t.next_hop(o), None);
}
