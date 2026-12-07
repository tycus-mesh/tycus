//! Retention, obligations and the change log, driven by random operations
//! against a minimal driver. After every operation:
//!
//! - the retention invariant holds;
//! - every retained copy that went away has an outcome ([`Release`]);
//! - a refused or deferred message, or a refused local send, commits
//!   nothing;
//! - dedup covers every retained copy for at least its message's life;
//! - bounded state stays within its bound;
//! - replaying the change log onto empty rows reproduces the node's
//!   persisted state, and the retention rebuilt from those rows equals the
//!   node's.

use std::collections::{BTreeMap, BTreeSet};

use mesh_core::msg::{
    Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, Revocation, Right, Signer,
};
use mesh_core::node::SYNC;
use mesh_core::{
    Addr, Cause, Class, Config, Defer, Env, GroupTag, IngressOutcome, Metrics, MsgId, MsgKey,
    NetNode, NodeId, PathState, Release, Retention, Rows, SEC, SendRefused, Time, Timer, TxRefusal,
    msg_id, msg_key,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng as _};

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    /// Probability a transmission is refused by the link.
    fail: f64,
    /// Data transmissions the links still take before refusing them as
    /// [`TxRefusal::Full`] (unbounded if `None`).
    room: Option<usize>,
    /// Data transmissions refused as full.
    full: Vec<(usize, Vec<Addr>, Vec<u8>)>,
    sent: Vec<(usize, Vec<Addr>, Vec<u8>)>,
    released: Vec<Release>,
    key: ModelledKey,
}

impl Env for TestEnv {
    fn now(&self) -> Time {
        self.now
    }
    fn config(&self) -> &Config {
        &self.cfg
    }
    fn rng(&mut self) -> &mut dyn rand::RngCore {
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
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        if self.rng.random_bool(self.fail) {
            // A link that refuses for reasons other than room: the core
            // recovers as it always did (catch-up, rejoin timer).
            return rx.into_iter().map(|a| (a, TxRefusal::Down)).collect();
        }
        if NetMessage::decode(&bytes, &Modelled).is_ok_and(|m| m.kind == Kind::Data)
            && let Some(room) = &mut self.room
        {
            if *room == 0 {
                self.full.push((link, rx.clone(), bytes));
                return rx.into_iter().map(|a| (a, TxRefusal::Full)).collect();
            }
            *room -= 1;
        }
        self.sent.push((link, rx, bytes));
        if self.sent.len() > 64 {
            self.sent.remove(0);
        }
        Vec::new()
    }
    fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
        Vec::new()
    }
    fn is_stream(&self, _link: usize) -> bool {
        false
    }
    fn in_flight_to(&self, _peer: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, _at: Time, _timer: Timer) {}
    fn deliver(
        &mut self,
        _id: MsgId,
        _src: NodeId,
        _dest: Dest,
        _payload: Vec<u8>,
        _expires: Time,
    ) {
    }
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {}
    fn released(&mut self, r: Release) {
        self.released.push(r);
    }
    fn origination(&self) -> Option<[u8; 32]> {
        None
    }
    fn crypto(&self) -> &dyn Crypto {
        &Modelled
    }
    fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

fn neighbor(link: usize, addr: Addr) -> NodeId {
    NodeId::from_name(&format!("n{link}-{addr}"))
}

const NONCE: u32 = 7;

/// `holder`'s subscribe capability for `tag`: one of the groups here (of
/// "root" with nonce 1, "other-root" with nonce 3, or of "me" with nonce
/// `NONCE` or `NONCE + 1`).
fn sub_cap(tag: GroupTag, holder: NodeId) -> Capability {
    let (root, me) = (NodeId::from_name("root"), NodeId::from_name("me"));
    let other = NodeId::from_name("other-root");
    let (admin, nonce) = [(root, 1), (other, 3), (me, NONCE), (me, NONCE + 1)]
        .into_iter()
        .find(|(a, n)| GroupTag::derive(&mesh_core::ids::public_key(*a), *n) == tag)
        .expect("a group of this test");
    Capability::issue(admin, nonce, holder, Right::Subscribe)
}

struct World {
    n: NetNode,
    env: TestEnv,
    /// Rows rebuilt from the change log alone.
    rows: Rows,
    /// Group tree off the preferred root until a route to it appears
    /// (replays up to its upstream), and one this node is admin and root
    /// of (revocations).
    off_tag: GroupTag,
    admin_tag: GroupTag,
    root: NodeId,
    counter: u64,
    version: u32,
}

impl World {
    fn new(seed: u64) -> Self {
        let me = NodeId::from_name("me");
        let cfg = Config {
            replay_bytes: 1500,
            msg_ttl_s: 300.0,
            expiry_slack_s: 30.0,
            ..Config::default()
        };
        let mut env = TestEnv {
            now: 1000 * SEC,
            cfg,
            rng: StdRng::seed_from_u64(seed),
            metrics: Metrics::default(),
            next: 0,
            fail: 0.3,
            room: None,
            full: Vec::new(),
            sent: Vec::new(),
            released: Vec::new(),
            key: ModelledKey(me),
        };
        let mut n = NetNode::new("me".into(), me);
        // Six neighbors, one path each: links 0 and 1, addresses 1 to 3.
        for l in 0..2 {
            for a in 1..=3 {
                n.paths
                    .entry(neighbor(l, a))
                    .or_default()
                    .insert((l, a), PathState { cost: 1, up: true });
            }
        }
        n.record_changes();
        let root = NodeId::from_name("root");
        let off_tag = GroupTag::derive(&mesh_core::ids::public_key(root), 1);
        let admin_tag = GroupTag::derive(&mesh_core::ids::public_key(me), NONCE);
        n.subscribe(&mut env, off_tag, vec![root], Some(sub_cap(off_tag, me)))
            .unwrap();
        n.subscribe(&mut env, admin_tag, vec![me], Some(sub_cap(admin_tag, me)))
            .unwrap();
        let mut w = Self {
            n,
            env,
            rows: Rows::default(),
            off_tag,
            admin_tag,
            root,
            counter: 0,
            version: 0,
        };
        w.drain();
        w
    }

    fn drain(&mut self) {
        for c in self.n.take_changes() {
            self.rows.apply(c);
        }
    }

    fn branch(&mut self) -> (usize, Addr) {
        (
            self.env.rng.random_range(0..2),
            self.env.rng.random_range(1..=3),
        )
    }

    fn tag(&mut self) -> GroupTag {
        if self.env.rng.random_bool(0.5) {
            self.off_tag
        } else {
            self.admin_tag
        }
    }

    fn data(&mut self, tag: GroupTag) -> Vec<u8> {
        self.counter += 1;
        let src = NodeId::from_name(["alice", "bob"][self.env.rng.random_range(0..2)]);
        let len = self.env.rng.random_range(10..80);
        let lifetime_s = self.env.rng.random_range(5..900);
        let mut m = NetMessage {
            id: msg_id(src, self.counter),
            kind: Kind::Data,
            src,
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 0,
            router_join: false,
            age_ms: self.env.rng.random_range(0..lifetime_s * 500),
            lifetime_s,
            priority: 0,
            cap: None,
            cap_ref: None,
            payload: vec![0xAB; len],
            auth: None,
        };
        m.sign(&ModelledKey(src));
        m.encode().unwrap()
    }

    fn control(&mut self, kind: Kind, b: (usize, Addr), tag: GroupTag) -> Vec<u8> {
        self.control_msg(kind, b, tag).encode().unwrap()
    }

    /// A join (a router join, with the neighbor's own capability) or a
    /// prune from neighbor `b`, signed if it must be.
    fn control_msg(
        &mut self,
        kind: Kind,
        (link, addr): (usize, Addr),
        tag: GroupTag,
    ) -> NetMessage {
        self.counter += 1;
        let src = neighbor(link, addr);
        let payload = if kind == Kind::Subscribe {
            let roots = if tag == self.off_tag {
                self.root
            } else {
                self.n.id
            };
            let mut p = roots.0.to_vec();
            p.extend_from_slice(&[0; 4]);
            p
        } else {
            Vec::new()
        };
        let join = kind == Kind::Subscribe;
        let mut m = NetMessage {
            id: msg_id(src, self.counter),
            kind,
            src,
            dest: Dest::Group(tag),
            hop_limit: 2,
            hops: 0,
            router_join: join,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: join.then(|| sub_cap(tag, src)),
            cap_ref: None,
            payload,
            auth: None,
        };
        m.sign(&ModelledKey(src));
        m
    }

    /// A revocation sync from a neighbor (a record this node, the admin,
    /// may not have yet).
    fn sync(&mut self, (link, addr): (usize, Addr)) -> Vec<u8> {
        self.counter += 1;
        self.version += 1;
        let subject = NodeId::from_name(&format!("s{}", self.version % 5));
        let r = Revocation::issue_with(
            &ModelledKey(self.n.id),
            NONCE,
            subject,
            &[Right::Publish],
            self.version,
        );
        let src = neighbor(link, addr);
        let mut m = NetMessage {
            id: msg_id(src, self.counter),
            kind: Kind::Revoke,
            src,
            dest: Dest::Group(self.admin_tag),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: SYNC,
            cap: None,
            cap_ref: None,
            payload: r.encode(),
            auth: None,
        };
        m.sign(&ModelledKey(src));
        m.encode().unwrap()
    }

    /// An ingress of `bytes`: a refusal commits nothing.
    fn ingress(&mut self, (l, a): (usize, Addr), bytes: &[u8]) {
        let rows = self.n.rows();
        let o = self
            .n
            .deliver_net(&mut self.env, neighbor(l, a), bytes)
            .unwrap();
        if !o.commits() {
            assert_eq!(self.n.rows(), rows, "{o:?} committed something");
        }
    }

    /// A local send: refused, it records nothing and uses no id.
    fn local(&mut self, send: impl FnOnce(&mut NetNode, &mut TestEnv) -> anyhow::Result<MsgId>) {
        let rows = self.n.rows();
        let next = self.env.next;
        if let Err(e) = send(&mut self.n, &mut self.env) {
            assert!(e.downcast_ref::<SendRefused>().is_some(), "{e}");
            assert_eq!(self.n.rows(), rows, "a refused send committed something");
            assert_eq!(self.env.next, next, "a refused send used an id");
        }
    }

    fn step(&mut self) {
        let e = &mut self.env;
        match e.rng.random_range(0..18) {
            0 | 1 => {
                let dt = e.rng.random_range(0..240);
                e.now += dt * SEC;
            }
            2 | 3 => {
                let tag = self.tag();
                let m = self.data(tag);
                let b = self.branch();
                self.ingress(b, &m);
            }
            4 => {
                let tag = self.tag();
                let len = self.env.rng.random_range(10..80);
                self.local(|n, env| n.send_group(env, tag, vec![1; len]));
            }
            5 => {
                let tag = self.tag();
                let b = self.branch();
                let m = self.control(Kind::Subscribe, b, tag);
                self.ingress(b, &m);
            }
            6 => {
                let tag = self.tag();
                let b = self.branch();
                let m = self.control(Kind::Prune, b, tag);
                self.ingress(b, &m);
            }
            7 | 8 => {
                // A hop transfer of something this node sent failed.
                if !self.env.sent.is_empty() {
                    let i = self.env.rng.random_range(0..self.env.sent.len());
                    let (l, rx, bytes) = self.env.sent[i].clone();
                    for a in rx {
                        self.n.hop_failed(&mut self.env, neighbor(l, a), &bytes);
                    }
                }
            }
            9 => {
                let (l, a) = self.branch();
                self.n
                    .neighbor_heard(&mut self.env, neighbor(l, a))
                    .unwrap();
            }
            10 => {
                // The preferred root becomes reachable, or not.
                let b = self.branch();
                if self.n.routes.remove(&self.root).is_none() {
                    self.n.routes.insert(self.root, neighbor(b.0, b.1));
                }
                self.n.routes_changed(&mut self.env).unwrap();
            }
            11 => {
                let (l, a) = self.branch();
                self.n.drop_branches(&mut self.env, neighbor(l, a)).unwrap();
            }
            12 => {
                if !self.env.sent.is_empty() {
                    let i = self.env.rng.random_range(0..self.env.sent.len());
                    for _ in self.env.sent[i].1.clone() {
                        self.n.hop_rejected(&mut self.env);
                    }
                }
            }
            13 => {
                self.version += 1;
                let subject = NodeId::from_name(&format!("s{}", self.version % 5));
                self.n
                    .revoke(
                        &mut self.env,
                        self.admin_tag,
                        NONCE,
                        subject,
                        &[Right::Publish],
                        self.version,
                    )
                    .unwrap();
            }
            14 => {
                let b = self.branch();
                let m = self.sync(b);
                self.ingress(b, &m);
            }
            15 => {
                // Unicast through a neighbor.
                let b = self.branch();
                let dest = NodeId::from_name("far");
                self.n.routes.insert(dest, neighbor(b.0, b.1));
                let len = self.env.rng.random_range(10..80);
                self.local(|n, env| n.send_unicast(env, dest, vec![2; len]));
            }
            16 => {
                // The application leaves the group, or joins it again.
                let tag = self.tag();
                if self.n.subs.contains_key(&tag) {
                    self.n.unsubscribe(&mut self.env, tag).unwrap();
                } else {
                    let root = if tag == self.off_tag {
                        self.root
                    } else {
                        self.n.id
                    };
                    let cap = sub_cap(tag, self.n.id);
                    self.n
                        .subscribe(&mut self.env, tag, vec![root], Some(cap))
                        .unwrap();
                }
            }
            _ => {
                self.n.sweep(&mut self.env);
                self.n.sub_refresh(&mut self.env).unwrap();
            }
        }
    }
}

/// Every retained replay copy, by message.
fn copies(r: &Retention) -> BTreeSet<MsgKey> {
    r.msgs()
        .iter()
        .filter(|(_, m)| m.replay.is_some())
        .map(|(k, _)| *k)
        .collect()
}

fn check(w: &mut World, before: &BTreeSet<MsgKey>, op: usize) {
    let n = &w.n;
    let env = &w.env;
    n.retention
        .check()
        .unwrap_or_else(|e| panic!("op {op}: {e}"));
    // Outcomes: whatever went has a release.
    let after = copies(&n.retention);
    let released: BTreeSet<MsgKey> = env.released.iter().map(|r| r.key).collect();
    for c in before.difference(&after) {
        assert!(
            released.contains(c),
            "op {op}: {c:?} went without an outcome"
        );
    }
    // Dedup outlives every retained copy.
    for (k, r) in n.retention.msgs() {
        let s = n
            .seen
            .get(k)
            .unwrap_or_else(|| panic!("op {op}: {k:?} retained but not in seen"));
        assert!(
            s.expires >= r.expires,
            "op {op}: dedup for {k:?} ends early"
        );
        if let Some(m) = &r.fwd {
            assert_eq!(m.age_ms, 0, "op {op}: a kept form carries no age");
        }
    }
    // Bounds.
    let cfg = &env.cfg;
    assert!(n.retention.replay_bytes() <= cfg.replay_bytes);
    for t in n.trees.values() {
        assert!(
            t.caps.keys().eq(t.down.keys()),
            "op {op}: every branch has its capability"
        );
    }
    // The change log reproduces the persisted state.
    assert_eq!(w.rows, n.rows(), "op {op}: change log replay");
    let rebuilt = Retention::from_rows(w.rows.retained.clone(), w.rows.owed.clone()).unwrap();
    assert_eq!(rebuilt, n.retention, "op {op}: retention from rows");
}

#[test]
fn random_operations_keep_every_invariant() {
    let mut totals: BTreeMap<&str, u64> = BTreeMap::new();
    for seed in 0..120 {
        let mut w = World::new(seed);
        for op in 0..400 {
            let before = copies(&w.n.retention);
            w.env.released.clear();
            w.step();
            w.drain();
            check(&mut w, &before, op);
            for r in &w.env.released {
                let k = match r.cause {
                    Cause::Expired => "replay expired",
                    Cause::Quota => "replay evicted",
                };
                *totals.entry(k).or_default() += 1;
            }
        }
        // Sweeping after everything expired leaves nothing retained, and
        // no dedup entry behind.
        w.env.now += 3600 * SEC;
        let before = copies(&w.n.retention);
        w.env.released.clear();
        w.n.sweep(&mut w.env);
        w.drain();
        check(&mut w, &before, usize::MAX);
        assert!(w.n.retention.msgs().is_empty(), "everything expired");
        assert!(w.n.seen.is_empty(), "dedup lapses after expiry + slack");
        assert!(w.n.sync_replied.is_empty(), "sync rate limits lapse");
    }
    // The run must actually exercise every path it checks.
    for k in ["replay expired", "replay evicted"] {
        assert!(totals.get(k).is_some_and(|n| *n > 0), "never hit: {k}");
    }
}

/// A member join from neighbor `b` for `tag`, rooted at `root`.
fn member_join(w: &mut World, b: (usize, Addr), tag: GroupTag, root: NodeId) {
    let mut join = w.control_msg(Kind::Subscribe, b, tag);
    join.router_join = false;
    join.payload = root.0.to_vec();
    join.payload.extend_from_slice(&[0; 4]);
    join.sign(&ModelledKey(join.src));
    w.n.deliver_net(&mut w.env, neighbor(b.0, b.1), &join.encode().unwrap())
        .unwrap();
    assert!(w.n.trees[&tag].caps[&neighbor(b.0, b.1)].member);
}

#[test]
fn the_admin_drops_a_tree_a_revocation_empties_and_keeps_its_revocations() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    // A tree this node is admin and root of but not subscribed to, with
    // one subscriber's own branch (a member join).
    let me = w.n.id;
    let tag = GroupTag::derive(&mesh_core::ids::public_key(me), NONCE + 1);
    let b = (0, 1);
    member_join(&mut w, b, tag, me);
    // Revoking the subscriber's Subscribe right removes its branch, which
    // leaves the tree: it goes at once, and the log says so.
    let subject = neighbor(b.0, b.1);
    w.n.revoke(&mut w.env, tag, NONCE + 1, subject, &[Right::Subscribe], 1)
        .unwrap();
    w.drain();
    assert!(!w.n.trees.contains_key(&tag));
    // The admin keeps its own group's revocations with no tree.
    assert!(
        w.n.revoked
            .contains_key(&(tag, subject, Right::Subscribe as u8))
    );
    assert_eq!(w.env.metrics.revocations_evicted, 0);
    assert_eq!(w.rows, w.n.rows());
}

#[test]
fn a_relay_a_revocation_empties_prunes_and_drops_the_groups_revocations() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    // A relay for another node's group: its upstream toward the root is
    // neighbor (1, 1), and one member joined from (0, 1).
    let root = NodeId::from_name("other-root");
    let tag = GroupTag::derive(&mesh_core::ids::public_key(root), 3);
    let up = (1, 1);
    w.n.routes.insert(root, neighbor(up.0, up.1));
    let b = (0, 1);
    member_join(&mut w, b, tag, root);
    w.drain();
    // The root revokes the member's Subscribe right; the record arrives
    // from upstream.
    let subject = neighbor(b.0, b.1);
    let r = Revocation::issue_with(&ModelledKey(root), 3, subject, &[Right::Subscribe], 1);
    let mut m = NetMessage {
        id: MsgId([7; 8]),
        kind: Kind::Revoke,
        src: root,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 200,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    m.sign(&ModelledKey(m.src));
    w.env.sent.clear();
    w.ingress(up, &m.encode().unwrap());
    w.drain();
    // No branch and no local member left: it prunes upstream, drops the
    // tree and the group's revocations (a later join gets them back).
    let prunes = w
        .env
        .sent
        .iter()
        .filter(|(l, rx, bytes)| {
            *l == up.0
                && rx == &vec![up.1]
                && NetMessage::decode(bytes, &Modelled).is_ok_and(|m| m.kind == Kind::Prune)
        })
        .count();
    assert_eq!(prunes, 1, "{:?}", w.env.sent);
    assert!(!w.n.trees.contains_key(&tag));
    assert!(!w.n.revoked.keys().any(|(t, _, _)| *t == tag));
    assert_eq!(w.env.metrics.revocations_evicted, 1);
    assert_eq!(w.rows, w.n.rows());
}

/// The messages of `kind` sent to neighbor `(link, addr)`.
fn sent_to(w: &World, (link, addr): (usize, Addr), kind: Kind) -> Vec<NetMessage> {
    w.env
        .sent
        .iter()
        .filter(|(l, rx, _)| *l == link && rx == &vec![addr])
        .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
        .filter(|m| m.kind == kind)
        .collect()
}

/// A relay for another node's group, upstream (1, 1), with one member
/// joined from (0, 1). Returns the group's tag.
fn relay(w: &mut World) -> GroupTag {
    let root = NodeId::from_name("other-root");
    let tag = GroupTag::derive(&mesh_core::ids::public_key(root), 3);
    w.n.routes.insert(root, neighbor(1, 1));
    member_join(w, (0, 1), tag, root);
    w.drain();
    tag
}

/// Upstream (1, 1) passes on the admin's record revoking `subject`'s
/// subscribe right on `relay`'s group (other-root's, nonce 3).
fn revoke_from_upstream(w: &mut World, tag: GroupTag, subject: NodeId) -> Revocation {
    let admin = ModelledKey(NodeId::from_name("other-root"));
    let r = Revocation::issue_with(&admin, 3, subject, &[Right::Subscribe], 1);
    let mut m = NetMessage {
        id: MsgId(mesh_core::ids::hash(&[b"revmsg", &r.encode()])),
        kind: Kind::Revoke,
        src: neighbor(1, 1),
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 200,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    m.sign(&ModelledKey(m.src));
    w.ingress((1, 1), &m.encode().unwrap());
    r
}

/// A router join from neighbor `b` carrying `holder`'s capability.
fn router_join_with(w: &mut World, b: (usize, Addr), tag: GroupTag, holder: NodeId) -> Vec<u8> {
    let mut join = w.control_msg(Kind::Subscribe, b, tag);
    join.payload = NodeId::from_name("other-root").0.to_vec();
    join.payload.extend_from_slice(&[0; 4]);
    join.cap = Some(sub_cap(tag, holder));
    join.sign(&ModelledKey(join.src));
    join.encode().unwrap()
}

#[test]
fn a_join_with_a_revoked_capability_is_refused_and_answered_with_the_record() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    w.env.cfg.caps = mesh_core::CapPolicy::CachedRef;
    let tag = relay(&mut w);
    let revoked = NodeId::from_name("revoked member");
    let r = revoke_from_upstream(&mut w, tag, revoked);
    w.drain();
    // Neighbor (0, 2) relays for the revoked member: its join carries
    // that member's capability.
    let b = (0, 2);
    let join = router_join_with(&mut w, b, tag, revoked);
    let rows = w.n.rows();
    let o =
        w.n.deliver_net(&mut w.env, neighbor(b.0, b.1), &join)
            .unwrap();
    assert_eq!(o, IngressOutcome::Rejected(mesh_core::Refusal::Revoked));
    assert_eq!(w.n.rows(), rows, "the refusal changed nothing");
    assert!(!w.n.trees[&tag].down.contains_key(&neighbor(b.0, b.1)));
    // The driver answers it, in a step of its own: the record, as a sync
    // request to that neighbor only, with a fresh id each time.
    let mut ids = BTreeSet::new();
    for _ in 0..2 {
        w.env.sent.clear();
        w.n.answer_revoked_join(&mut w.env, neighbor(b.0, b.1), &join)
            .unwrap();
        let sent: Vec<_> = w
            .env
            .sent
            .iter()
            .map(|(l, rx, _)| (*l, rx.clone()))
            .collect();
        assert_eq!(sent, [(b.0, vec![b.1])], "only to the joiner");
        let ans = &sent_to(&w, b, Kind::Revoke)[0];
        assert_eq!(ans.payload, r.encode());
        assert_eq!((ans.src, ans.hops, ans.priority), (w.n.id, 1, SYNC));
        assert_eq!(ans.lifetime_s, mesh_core::node::HOP_LOCAL_LIFETIME_S);
        ids.insert(ans.id);
    }
    assert_eq!(ids.len(), 2, "a fresh id per answer");
    // A join with a capability that isn't revoked gets no answer.
    w.env.sent.clear();
    let ok = router_join_with(&mut w, b, tag, neighbor(0, 1));
    w.n.answer_revoked_join(&mut w.env, neighbor(b.0, b.1), &ok)
        .unwrap();
    assert!(w.env.sent.is_empty());
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

/// A join's candidate roots are signed by no one: more than
/// `MAX_ROOTS` is refused as malformed, and a new tree never sees them.
#[test]
fn a_join_with_more_than_max_roots_is_malformed() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    w.env.cfg.caps = mesh_core::CapPolicy::CachedRef;
    let root = NodeId::from_name("other-root");
    let tag = GroupTag::derive(&mesh_core::ids::public_key(root), 3);
    let b = (0, 2);
    let join = |w: &mut World, k: usize| {
        let mut join = w.control_msg(Kind::Subscribe, b, tag);
        join.payload = root.0.repeat(k);
        join.payload.extend_from_slice(&[0; 4]);
        join.cap = Some(sub_cap(tag, neighbor(b.0, b.1)));
        join.sign(&ModelledKey(join.src));
        join.encode().unwrap()
    };
    let rows = w.n.rows();
    let over = join(&mut w, mesh_core::node::MAX_ROOTS + 1);
    let o =
        w.n.deliver_net(&mut w.env, neighbor(b.0, b.1), &over)
            .unwrap();
    assert_eq!(o, IngressOutcome::Rejected(mesh_core::Refusal::Malformed));
    assert_eq!(w.n.rows(), rows, "the refusal changed nothing");
    assert!(!w.n.trees.contains_key(&tag));
    let at = join(&mut w, mesh_core::node::MAX_ROOTS);
    let o =
        w.n.deliver_net(&mut w.env, neighbor(b.0, b.1), &at)
            .unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(w.n.trees[&tag].roots.len(), mesh_core::node::MAX_ROOTS);
}

#[test]
fn a_join_carries_a_capability_that_isnt_revoked_or_none_is_sent() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    w.env.cfg.caps = mesh_core::CapPolicy::CachedRef;
    let tag = relay(&mut w);
    let me = w.n.id;
    let up = (1, 1);
    let joins = |w: &World| sent_to(w, up, Kind::Subscribe);
    // A local member too: the router join carries its own capability.
    w.n.subscribe(
        &mut w.env,
        tag,
        vec![NodeId::from_name("other-root")],
        Some(sub_cap(tag, me)),
    )
    .unwrap();
    w.env.sent.clear();
    w.n.send_join(&mut w.env, tag, Class::Control).unwrap();
    let j = joins(&w);
    assert!(j[0].router_join);
    assert_eq!(j[0].cap.as_ref().unwrap().node, me);
    // Its own revoked: the refresh carries the member's below instead.
    revoke_from_upstream(&mut w, tag, me);
    w.env.sent.clear();
    w.n.send_join(&mut w.env, tag, Class::Control).unwrap();
    let j = joins(&w);
    assert_eq!(j[0].cap.as_ref().unwrap().node, neighbor(0, 1));
    // That one revoked too (its member branch goes): no capability left,
    // so no join, and the branch upstream lapses at soft-state expiry.
    revoke_from_upstream(&mut w, tag, neighbor(0, 1));
    assert!(w.n.trees[&tag].down.is_empty());
    w.env.sent.clear();
    w.n.send_join(&mut w.env, tag, Class::Control).unwrap();
    assert!(joins(&w).is_empty());
    // A subscription without a capability never joins.
    let root = w.root;
    let other = GroupTag::derive(&mesh_core::ids::public_key(root), 1);
    w.n.unsubscribe(&mut w.env, other).unwrap();
    w.n.routes.insert(root, neighbor(1, 2));
    w.env.sent.clear();
    w.n.subscribe(&mut w.env, other, vec![root], None).unwrap();
    assert!(sent_to(&w, (1, 2), Kind::Subscribe).is_empty());
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

#[test]
fn soft_state_expiry_of_the_last_branch_prunes_upstream() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    let tag = relay(&mut w);
    w.env.sent.clear();
    w.env.now += (w.env.cfg.sub_expiry_s as Time + 1) * SEC;
    w.n.sub_refresh(&mut w.env).unwrap();
    w.drain();
    assert!(!w.n.trees.contains_key(&tag));
    assert_eq!(sent_to(&w, (1, 1), Kind::Prune).len(), 1);
    assert_eq!(w.rows, w.n.rows());
}

#[test]
fn valid_group_data_refreshes_downstream_branch_expiry() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    let tag = relay(&mut w);
    let b = (0, 1);
    let peer = neighbor(b.0, b.1);
    let initial = w.n.trees[&tag].down[&peer];
    // Past half a refresh period, valid data from the branch extends its
    // soft-state expiry and logs the tree row cleanly.
    w.env.now += (w.env.cfg.sub_refresh_s as Time) * SEC;
    let mut m = NetMessage {
        id: MsgId([0x77; 8]),
        kind: Kind::Data,
        src: peer,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 3600,
        priority: 0,
        cap: Some(Capability::issue(
            NodeId::from_name("other-root"),
            3,
            peer,
            Right::Publish,
        )),
        cap_ref: None,
        payload: b"active".to_vec(),
        auth: None,
    };
    m.sign(&ModelledKey(peer));
    w.ingress(b, &m.encode().unwrap());
    let extended = w.n.trees[&tag].down[&peer];
    assert!(extended > initial, "expiry {extended} > {initial}");
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

#[test]
fn unsubscribing_prunes_unless_the_node_still_relays() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    let root = w.root;
    let tag = w.off_tag;
    w.n.routes.insert(root, neighbor(1, 1));
    // Still relaying for a branch: it stays on the tree.
    let b = (0, 2);
    let join = w.control(Kind::Subscribe, b, tag);
    w.ingress(b, &join);
    w.env.sent.clear();
    w.n.unsubscribe(&mut w.env, tag).unwrap();
    w.drain();
    assert!(!w.n.subs.contains_key(&tag));
    assert!(w.n.trees.get(&tag).is_some_and(|t| !t.local));
    assert!(sent_to(&w, (1, 1), Kind::Prune).is_empty());
    // The branch prunes: nothing left, so it leaves upstream.
    let prune = w.control(Kind::Prune, b, tag);
    w.ingress(b, &prune);
    w.drain();
    assert!(!w.n.trees.contains_key(&tag));
    assert_eq!(sent_to(&w, (1, 1), Kind::Prune).len(), 1);
    assert_eq!(w.rows, w.n.rows());
    // A leaf member unsubscribing leaves at once.
    w.n.subscribe(&mut w.env, tag, vec![root], Some(sub_cap(tag, w.n.id)))
        .unwrap();
    w.env.sent.clear();
    w.n.unsubscribe(&mut w.env, tag).unwrap();
    w.drain();
    assert!(!w.n.trees.contains_key(&tag));
    assert_eq!(sent_to(&w, (1, 1), Kind::Prune).len(), 1);
    assert_eq!(w.rows, w.n.rows());
}

#[test]
fn a_revocation_for_a_group_the_node_doesnt_carry_is_not_on_tree() {
    let mut w = World::new(2);
    let root = NodeId::from_name("unrelated");
    let tag = GroupTag::derive(&mesh_core::ids::public_key(root), 4);
    let x = NodeId::from_name("x");
    let r = Revocation::issue_with(&ModelledKey(root), 4, x, &[Right::Publish], 1);
    let mut m = NetMessage {
        id: MsgId([8; 8]),
        kind: Kind::Revoke,
        src: root,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 200,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    m.sign(&ModelledKey(m.src));
    let rows = w.n.rows();
    let o =
        w.n.deliver_net(&mut w.env, neighbor(0, 1), &m.encode().unwrap())
            .unwrap();
    assert_eq!(o, IngressOutcome::Deferred(Defer::NotOnTree));
    assert_eq!(w.n.rows(), rows);
}

#[test]
fn a_node_holding_no_records_asks_with_an_empty_sync_request() {
    let mut w = World::new(2);
    w.env.fail = 0.0;
    let tag = relay(&mut w);
    assert!(!w.n.revoked.keys().any(|(t, _, _)| *t == tag));
    // A join whose digest says the branch holds records this node lacks.
    let b = (0, 3);
    let mut join = w.control_msg(Kind::Subscribe, b, tag);
    let n = join.payload.len();
    join.payload[n - 4..].copy_from_slice(&[1, 2, 3, 4]);
    join.sign(&ModelledKey(join.src));
    w.env.sent.clear();
    w.ingress(b, &join.encode().unwrap());
    let asks = sent_to(&w, b, Kind::Revoke);
    assert_eq!(asks.len(), 1, "{asks:?}");
    assert_eq!(asks[0].priority, SYNC);
    assert!(asks[0].payload.is_empty());
    // An empty sync request is answered with the records held.
    let me = w.n.id;
    let subject = NodeId::from_name("s1");
    w.n.revoke(
        &mut w.env,
        w.admin_tag,
        NONCE,
        subject,
        &[Right::Publish],
        1,
    )
    .unwrap();
    let mut ask = NetMessage {
        id: MsgId([9; 8]),
        kind: Kind::Revoke,
        src: neighbor(0, 2),
        dest: Dest::Group(w.admin_tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: SYNC,
        cap: None,
        cap_ref: None,
        payload: Vec::new(),
        auth: None,
    };
    ask.sign(&ModelledKey(ask.src));
    w.env.sent.clear();
    w.ingress((0, 2), &ask.encode().unwrap());
    let answers = sent_to(&w, (0, 2), Kind::Revoke);
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0].priority, 2);
    let r = Revocation::decode(&answers[0].payload).unwrap();
    assert_eq!(
        (r.subject, r.admin_pub),
        (subject, mesh_core::ids::public_key(me))
    );
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

/// A rolled-back step (`NetNode::revert` with the committed values of the
/// rows it touched) leaves the node's rows, its retention index and its
/// `sync_replied` exactly as before the step, and logs nothing: the next
/// committed step's log still replays to the node's rows.
#[test]
fn reverting_a_step_puts_back_exactly_what_it_changed() {
    let mut reverted = 0u64;
    let mut touched = 0usize;
    let mut sync_undone = 0u64;
    for seed in 0..60 {
        let mut w = World::new(seed);
        let mut coin = StdRng::seed_from_u64(seed ^ 0x5eed);
        for op in 0..400 {
            let before = copies(&w.n.retention);
            let retention = w.n.retention.clone();
            let sync = w.n.sync_replied.clone();
            w.env.released.clear();
            w.step();
            if coin.random_bool(0.4) {
                let keys = w.n.touched();
                touched += keys.len();
                let committed = keys.iter().map(|k| w.rows.get(k)).collect();
                sync_undone += u64::from(w.n.sync_replied != sync);
                w.n.revert(committed).unwrap();
                assert!(!w.n.has_changes(), "op {op}: log drained by revert");
                assert_eq!(w.n.rows(), w.rows, "op {op}: rows after revert");
                assert_eq!(w.n.retention, retention, "op {op}: retention index");
                assert_eq!(w.n.sync_replied, sync, "op {op}: sync_replied");
                reverted += 1;
            } else {
                w.drain();
                check(&mut w, &before, op);
            }
        }
    }
    assert!(
        reverted > 1000 && touched > 1000 && sync_undone > 0,
        "{reverted} {touched} {sync_undone}"
    );
}

#[test]
fn revert_refuses_values_for_other_rows() {
    let mut w = World::new(3);
    let tag = w.admin_tag;
    let m = w.data(tag);
    w.n.deliver_net(&mut w.env, neighbor(0, 1), &m).unwrap();
    let keys = w.n.touched();
    assert!(!keys.is_empty());
    let rows = w.n.rows();
    // One row short: refused, nothing changed.
    let mut short: Vec<_> = keys.iter().map(|k| w.rows.get(k)).collect();
    short.pop();
    assert!(w.n.revert(short).is_err());
    assert_eq!(w.n.rows(), rows);
    assert_eq!(w.n.touched(), keys);
    // A row twice: refused.
    let mut twice: Vec<_> = keys.iter().map(|k| w.rows.get(k)).collect();
    twice.push(twice[0].clone());
    assert!(w.n.revert(twice).is_err());
    assert_eq!(w.n.rows(), rows);
    let all = keys.iter().map(|k| w.rows.get(k)).collect();
    w.n.revert(all).unwrap();
    assert_eq!(w.n.rows(), w.rows);
}

/// Keys of the data messages in `sent` that went to branch `b`.
fn data_to(sent: &[(usize, Vec<Addr>, Vec<u8>)], (link, addr): (usize, Addr)) -> Vec<MsgKey> {
    sent.iter()
        .filter(|(l, rx, _)| *l == link && rx.contains(&addr))
        .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
        .filter(|m| m.kind == Kind::Data)
        .map(|m| msg_key(&Modelled, None, &m))
        .collect()
}

/// A replay into a queue that fills stops at the first message it
/// refuses: q taken, one refused, the rest not offered. The branch's room
/// event resumes from that message, and it gets everything.
#[test]
fn a_replay_stops_at_a_full_queue_and_resumes_from_the_miss() {
    let mut w = World::new(1);
    w.env.fail = 0.0;
    let tag = w.admin_tag;
    let (from, first, late) = ((1, 3), (0, 1), (0, 2));
    let join = w.control(Kind::Subscribe, first, tag);
    w.ingress(first, &join);
    // Cached a second apart (a resend from the miss on would
    // otherwise include the ones cached at the same instant).
    let mut keys = Vec::new();
    for _ in 0..6 {
        w.env.now += SEC;
        let m = w.data(tag);
        w.ingress(from, &m);
        keys.push(msg_key(
            &Modelled,
            None,
            &NetMessage::decode(&m, &Modelled).unwrap(),
        ));
    }
    assert_eq!(data_to(&w.env.sent, first), keys);
    // A new branch joins over a queue with room for two.
    let q = 2;
    w.env.room = Some(q);
    let join = w.control(Kind::Subscribe, late, tag);
    w.ingress(late, &join);
    let taken = data_to(&w.env.sent, late);
    let refused = data_to(&w.env.full, late);
    assert_eq!(taken, keys[..q]);
    assert_eq!(refused, keys[q..=q], "offered q + 1");
    // Room again: the rest goes, from the miss on.
    w.env.room = None;
    w.n.room(&mut w.env, neighbor(late.0, late.1)).unwrap();
    let got = data_to(&w.env.sent, late);
    assert_eq!(got, keys, "everything, once");
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

/// A catch-up over two groups into a full queue: the second group's
/// replay misses a message cached before the first group's miss, and the
/// branch resumes from that earlier one, so it still gets everything.
#[test]
fn a_catch_up_over_groups_resumes_from_the_earliest_miss() {
    let mut w = World::new(1);
    w.env.fail = 0.0;
    let (from, late) = ((1, 3), (0, 2));
    let mut tags = [w.admin_tag, w.off_tag];
    tags.sort();
    for tag in tags {
        let join = w.control(Kind::Subscribe, late, tag);
        w.ingress(late, &join);
    }
    // Interleaved, a second apart, all refused as full on first sending.
    w.env.room = Some(0);
    let mut keys = Vec::new();
    for i in 0..4 {
        w.env.now += SEC;
        let m = w.data(tags[i % 2]);
        w.ingress(from, &m);
        keys.push(msg_key(
            &Modelled,
            None,
            &NetMessage::decode(&m, &Modelled).unwrap(),
        ));
    }
    assert!(data_to(&w.env.sent, late).is_empty());
    // Room for one: the first group's first copy goes, its second is
    // refused, and so is the second group's first (cached before it).
    w.env.room = Some(1);
    w.n.room(&mut w.env, neighbor(late.0, late.1)).unwrap();
    assert_eq!(data_to(&w.env.sent, late), vec![keys[0]]);
    // Room again: everything else.
    w.env.room = None;
    w.n.room(&mut w.env, neighbor(late.0, late.1)).unwrap();
    let got: BTreeSet<MsgKey> = data_to(&w.env.sent, late).into_iter().collect();
    assert_eq!(got, keys.iter().copied().collect(), "nothing lost");
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}

/// Over `replay_bytes`, expired copies go first and then the oldest live
/// ones; under it, an expired copy waits for the next sweep or replay,
/// and is never replayed.
#[test]
fn replay_quota_evicts_expired_then_oldest() {
    let mut w = World::new(1);
    w.env.fail = 0.0;
    let tag = w.admin_tag;
    let join = w.control(Kind::Subscribe, (0, 1), tag);
    w.ingress((0, 1), &join);
    // 300-byte messages; the quota holds four.
    w.env.cfg.replay_bytes = 1200;
    let msg = |w: &mut World, lifetime_s: u32| {
        let mut m = NetMessage::decode(&w.data(tag), &Modelled).unwrap();
        m.lifetime_s = lifetime_s;
        m.age_ms = 0;
        m.payload = vec![0; 300 - (m.encode().unwrap().len() - m.payload.len())];
        m.sign(&ModelledKey(m.src));
        let bytes = m.encode().unwrap();
        assert_eq!(bytes.len(), 300);
        w.ingress((1, 3), &bytes);
        msg_key(&Modelled, None, &m)
    };
    let replayed = |w: &World| -> BTreeSet<MsgKey> {
        w.n.retention
            .msgs()
            .iter()
            .filter(|(_, r)| r.replay.is_some())
            .map(|(k, _)| *k)
            .collect()
    };
    let short = msg(&mut w, 10);
    let a = msg(&mut w, 600);
    let b = msg(&mut w, 600);
    w.env.now += 20 * SEC;
    // Under the quota: the expired copy stays until a sweep or replay.
    let c = msg(&mut w, 600);
    assert_eq!(replayed(&w), BTreeSet::from([short, a, b, c]));
    // ...and a replay drops it rather than sending it.
    let late = (0, 2);
    let join = w.control(Kind::Subscribe, late, tag);
    w.ingress(late, &join);
    assert_eq!(data_to(&w.env.sent, late), vec![a, b, c]);
    assert_eq!(replayed(&w), BTreeSet::from([a, b, c]));
    // Over it: the oldest goes.
    let short2 = msg(&mut w, 10);
    let d = msg(&mut w, 600);
    assert_eq!(replayed(&w), BTreeSet::from([b, c, short2, d]));
    // Over it with an expired copy: that one goes, not a live one.
    w.env.now += 20 * SEC;
    w.env.released.clear();
    let e = msg(&mut w, 600);
    assert_eq!(replayed(&w), BTreeSet::from([b, c, d, e]));
    assert_eq!(
        w.env.released,
        vec![Release {
            key: short2,
            cause: Cause::Expired
        }]
    );
    w.drain();
    assert_eq!(w.rows, w.n.rows());
}
