//! Per-entry persistence: rows follow every change of a core driven by
//! random operations (real signatures and capabilities), a failed step
//! leaves rows unchanged, and a forwarded message writes only its own
//! rows.

use std::collections::BTreeSet;

use identity::NodeKey;
use mesh_core::msg::{
    Capability, Crypto, Dest, Kind, NetMessage, Revocation, Right, Signer, SourceAuth,
};
use mesh_core::node::SYNC;
use mesh_core::{
    Addr, CapPolicy, Change, Class, Config, Env, GroupTag, Metrics, MsgId, MsgKey, NetNode, NodeId,
    Obligation, SEC, Time, Timer, TxRefusal, msg_id,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng as _};

use super::*;
use crate::crypto::{Ed25519, KeySigner, node_id};

/// A key as a core signer.
struct Key(NodeKey);

impl Signer for Key {
    fn public(&self) -> [u8; 32] {
        self.0.public()
    }
    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; 64] {
        KeySigner(&self.0).sign(domain, fields)
    }
}

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    timers: Vec<(Time, Timer)>,
    me: Key,
    /// Probability a transmission is refused by the link.
    fail: f64,
    sent: Vec<(usize, Vec<Addr>, Vec<u8>)>,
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
        _: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        if self.rng.random_bool(self.fail) {
            return rx.into_iter().map(|a| (a, TxRefusal::Full)).collect();
        }
        self.sent.push((link, rx, bytes));
        if self.sent.len() > 64 {
            self.sent.remove(0);
        }
        Vec::new()
    }
    fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
        // Refusals are drawn at send time (`fail`): the dry run admits.
        Vec::new()
    }
    fn is_stream(&self, _: usize) -> bool {
        // As the daemon's links: QUIC streams, so references are sent.
        true
    }
    fn in_flight_to(&self, _: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, at: Time, timer: Timer) {
        self.timers.push((at, timer));
    }
    fn deliver(&mut self, _: MsgId, _: NodeId, _: Dest, _: Vec<u8>, _: Time) {}
    fn revocation_applied(&mut self, _: NodeId, _: u32) {}
    fn origination(&self) -> Option<[u8; 32]> {
        None
    }
    fn crypto(&self) -> &dyn Crypto {
        &Ed25519
    }
    fn signer(&self) -> &dyn Signer {
        &self.me
    }
}

fn neighbor(link: usize, addr: Addr) -> NodeId {
    node_id(&neighbor_key(link, addr))
}

/// The key of the neighbor at (`link`, `addr`): its joins are signed.
fn neighbor_key(link: usize, addr: Addr) -> NodeKey {
    NodeKey::from_secret(
        NodeId::from_name(&format!("n{link}-{addr}"))
            .0
            .repeat(2)
            .try_into()
            .unwrap(),
    )
}

const NONCE: u32 = 7;
/// Links the random world uses (numbers 0..LINKS).
const LINKS: usize = 3;

struct World {
    n: NetNode,
    env: TestEnv,
    store: Store,
    /// The driver's rows as last committed.
    committed: DriverRows,
    root: NodeKey,
    sources: Vec<NodeKey>,
    off_tag: GroupTag,
    admin_tag: GroupTag,
    counter: u64,
    version: u32,
    /// A steady relay's traffic: a fixed message lifetime (s) instead of a
    /// random one, and a capability reference exactly when this node has
    /// verified the capability (instead of at random).
    ttl: Option<u32>,
    _dir: tempfile::TempDir,
}

fn open() -> (Store, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(&dir.path().join("n.db")).unwrap();
    (s, dir)
}

fn driver(env: &TestEnv) -> Driver {
    Driver {
        timers: env.timers.clone(),
        next_msg: env.next,
        metrics: env.metrics.clone(),
        next_sweep: env.now + 60 * SEC,
        clock: env.now,
    }
}

impl World {
    fn new(seed: u64, cfg: Config, links: usize) -> Self {
        let me = NodeKey::generate();
        let me_id = node_id(&me);
        let root = NodeKey::generate();
        let off_tag = GroupTag::derive(&root.public(), 1);
        let admin_tag = GroupTag::derive(&me.public(), NONCE);
        let env = TestEnv {
            now: 1_000_000 * SEC,
            cfg,
            rng: StdRng::seed_from_u64(seed),
            metrics: Metrics::default(),
            next: 0,
            timers: Vec::new(),
            me: Key(me),
            fail: 0.3,
            sent: Vec::new(),
        };
        let mut n = NetNode::new("me".into(), me_id);
        // One neighbor per (link, address): its only path.
        for l in 0..links {
            for a in 1..=(links.max(2) as Addr + 1) {
                n.paths
                    .entry(neighbor(l, a))
                    .or_default()
                    .insert((l, a), mesh_core::PathState { cost: 1, up: true });
            }
        }
        n.record_changes();
        let (store, dir) = open();
        let committed = DriverRows::of(&driver(&env)).unwrap();
        let mut w = Self {
            n,
            env,
            store,
            committed,
            root,
            sources: vec![NodeKey::generate(), NodeKey::generate()],
            off_tag,
            admin_tag,
            counter: 0,
            version: 0,
            ttl: None,
            _dir: dir,
        };
        let rows = w.committed.clone();
        w.store.step(|t| init(t, me_id, &rows)).unwrap();
        w
    }

    /// The random world: a group off its preferred root (until a route to
    /// it appears) and one
    /// this node administers and roots, both subscribed, with publish
    /// rights in both.
    fn random(seed: u64) -> Self {
        let cfg = Config {
            caps: CapPolicy::CachedRef,
            replay_bytes: 4000,
            msg_ttl_s: 300.0,
            expiry_slack_s: 30.0,
            ..Config::default()
        };
        let mut w = Self::new(seed, cfg, LINKS);
        let me = w.n.id;
        let sub = w.cap(w.off_tag, me, Right::Subscribe);
        w.n.subscribe(&mut w.env, w.off_tag, vec![node_id(&w.root)], Some(sub))
            .unwrap();
        w.n.subscribe(&mut w.env, w.admin_tag, vec![me], None)
            .unwrap();
        for tag in [w.off_tag, w.admin_tag] {
            let c = w.cap(tag, me, Right::Publish);
            w.n.grant_publish(c);
        }
        w.commit().unwrap();
        w
    }

    /// A capability for `node` in `tag`, from its admin.
    fn cap(&self, tag: GroupTag, node: NodeId, right: Right) -> Capability {
        if tag == self.off_tag {
            Capability::issue_with(&KeySigner(&self.root), 1, node, right, 1)
        } else {
            Capability::issue_with(&self.env.me, NONCE, node, right, 1)
        }
    }

    /// Write what the core and the driver changed, in one step.
    fn commit(&mut self) -> Result<()> {
        let changes = self.n.take_changes();
        let now = DriverRows::of(&driver(&self.env))?;
        let committed = &self.committed;
        self.store.step(|t| {
            apply(t, &changes)?;
            save_driver(t, committed, &now)
        })?;
        self.committed = now;
        Ok(())
    }

    fn branch(&mut self) -> (usize, Addr) {
        (
            self.env.rng.random_range(0..LINKS),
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

    /// A signed data message from one of the sources, with its full
    /// capability or (sometimes) only a reference to it.
    fn data(&mut self, tag: GroupTag, len: usize) -> Vec<u8> {
        self.counter += 1;
        let i = self.env.rng.random_range(0..self.sources.len());
        let src = node_id(&self.sources[i]);
        let cap = self.cap(tag, src, Right::Publish);
        let by_ref = match self.ttl {
            Some(_) => self.n.verified.contains_key(&cap.reference()),
            None => self.env.rng.random_bool(0.3),
        };
        let mut m = NetMessage {
            id: msg_id(src, self.counter),
            kind: Kind::Data,
            src,
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: self
                .ttl
                .unwrap_or_else(|| self.env.rng.random_range(5..900)),
            priority: 0,
            cap: (!by_ref).then(|| cap.clone()),
            cap_ref: by_ref.then(|| cap.reference()),
            payload: vec![0xAB; len],
            auth: None,
        };
        let s = KeySigner(&self.sources[i]);
        m.auth = Some(SourceAuth {
            public: s.public(),
            sig: s.sign(b"msg", &m.source_fields()),
        });
        m.encode().unwrap()
    }

    fn control(&mut self, kind: Kind, (link, addr): (usize, Addr), tag: GroupTag) -> Vec<u8> {
        self.counter += 1;
        let src = neighbor(link, addr);
        let payload = if kind == Kind::Subscribe {
            let root = if tag == self.off_tag {
                node_id(&self.root)
            } else {
                self.n.id
            };
            let mut p = root.0.to_vec();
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
            cap: join.then(|| self.cap(tag, src, Right::Subscribe)),
            cap_ref: None,
            payload,
            auth: None,
        };
        if join {
            m.sign(&KeySigner(&neighbor_key(link, addr)));
        }
        m.encode().unwrap()
    }

    /// A revocation sync from a neighbor (a record this node, the admin,
    /// may not have yet).
    fn sync(&mut self, (link, addr): (usize, Addr)) -> Vec<u8> {
        self.counter += 1;
        self.version += 1;
        let subject = NodeId::from_name(&format!("s{}", self.version % 5));
        let r = Revocation::issue_with(
            &self.env.me,
            NONCE,
            subject,
            &[Right::Publish],
            self.version,
        );
        let src = neighbor(link, addr);
        NetMessage {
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
        }
        .encode()
        .unwrap()
    }

    fn sent(&mut self) -> Option<(usize, Vec<Addr>, Vec<u8>)> {
        if self.env.sent.is_empty() {
            return None;
        }
        let i = self.env.rng.random_range(0..self.env.sent.len());
        Some(self.env.sent[i].clone())
    }

    /// One random operation; returns which kind of change it was meant to
    /// exercise.
    fn op(&mut self) {
        let e = &mut self.env;
        match e.rng.random_range(0..21) {
            0 | 1 => {
                let dt = e.rng.random_range(0..240);
                e.now += dt * SEC;
            }
            2..=4 => {
                let tag = self.tag();
                let len = self.env.rng.random_range(10..80);
                let m = self.data(tag, len);
                let (l, a) = self.branch();
                self.n.cache_capability(&self.env, &m);
                self.n
                    .deliver_net(&mut self.env, neighbor(l, a), &m)
                    .unwrap();
            }
            5 => {
                let tag = self.tag();
                let len = self.env.rng.random_range(10..80);
                // Refused sometimes: commits nothing.
                let _ = self.n.send_group(&mut self.env, tag, vec![1; len]);
            }
            6 => {
                let tag = self.tag();
                let b = self.branch();
                let m = self.control(Kind::Subscribe, b, tag);
                self.n
                    .deliver_net(&mut self.env, neighbor(b.0, b.1), &m)
                    .unwrap();
            }
            7 => {
                let tag = self.tag();
                let b = self.branch();
                let m = self.control(Kind::Prune, b, tag);
                self.n
                    .deliver_net(&mut self.env, neighbor(b.0, b.1), &m)
                    .unwrap();
            }
            8 | 9 => {
                if let Some((l, rx, bytes)) = self.sent() {
                    for a in rx {
                        self.n.hop_failed(&mut self.env, neighbor(l, a), &bytes);
                    }
                }
            }
            10 => {
                if let Some((l, rx, bytes)) = self.sent() {
                    for a in rx {
                        self.n.hop_accepted(&Ed25519, neighbor(l, a), &bytes);
                    }
                }
            }
            11 => {
                if let Some((_, rx, _)) = self.sent() {
                    for _ in rx {
                        self.n.hop_rejected(&mut self.env);
                    }
                }
            }
            12 => {
                let (l, a) = self.branch();
                self.n.forget_caps(neighbor(l, a));
            }
            13 => {
                let (l, a) = self.branch();
                self.n
                    .neighbor_heard(&mut self.env, neighbor(l, a))
                    .unwrap();
            }
            14 => {
                // The preferred root becomes reachable, or not.
                let b = self.branch();
                let root = node_id(&self.root);
                if self.n.routes.remove(&root).is_none() {
                    self.n.routes.insert(root, neighbor(b.0, b.1));
                }
                self.n.routes_changed(&mut self.env).unwrap();
            }
            15 => {
                let (l, a) = self.branch();
                self.n.drop_branches(&mut self.env, neighbor(l, a)).unwrap();
            }
            16 => {
                self.version += 1;
                let subject = NodeId::from_name(&format!("s{}", self.version % 5));
                let rights: &[Right] = if self.env.rng.random_bool(0.5) {
                    &[Right::Publish]
                } else {
                    &[Right::Subscribe, Right::Publish]
                };
                self.n
                    .revoke(
                        &mut self.env,
                        self.admin_tag,
                        NONCE,
                        subject,
                        rights,
                        self.version,
                    )
                    .unwrap();
            }
            17 => {
                let b = self.branch();
                let m = self.sync(b);
                self.n
                    .deliver_net(&mut self.env, neighbor(b.0, b.1), &m)
                    .unwrap();
            }
            18 => {
                // Unicast through a neighbor.
                let b = self.branch();
                let dest = NodeId::from_name("far");
                self.n.routes.insert(dest, neighbor(b.0, b.1));
                let len = self.env.rng.random_range(10..80);
                let _ = self.n.send_unicast(&mut self.env, dest, vec![2; len]);
            }
            19 => {
                // Fire the timers that are due, as the daemon does.
                let now = self.env.now;
                let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.env.timers)
                    .into_iter()
                    .partition(|(at, _)| *at <= now);
                self.env.timers = keep;
                for (_, t) in due {
                    match t {
                        Timer::SubRefresh => self.n.sub_refresh(&mut self.env).unwrap(),
                        Timer::Rejoin(tag) => self.n.rejoin(&mut self.env, tag).unwrap(),
                        Timer::Announce => self.n.announce_due(&mut self.env).unwrap(),
                        Timer::PassOn { origin, link, seq } => self
                            .n
                            .pass_on_due(&mut self.env, origin, link, seq)
                            .unwrap(),
                    }
                }
            }
            _ => self.n.sweep(&mut self.env),
        }
    }

    /// The rows equal the live node's state, and a full load rebuilds it.
    fn check(&self, full: bool, op: usize) {
        assert_eq!(rows(&self.store).unwrap(), self.n.rows(), "op {op}: rows");
        if !full {
            return;
        }
        let l = load(&self.store, "me".into(), self.n.id).unwrap().unwrap();
        assert_eq!(l.node.rows(), self.n.rows(), "op {op}: loaded rows");
        assert_eq!(l.node.retention, self.n.retention, "op {op}: retention");
        assert_eq!(l.node.refresh_scheduled, self.n.refresh_scheduled);
        assert_eq!(l.driver_rows, self.committed, "op {op}: driver rows");
        let mut want = self.env.timers.clone();
        let enc = |t: &Timer| minicbor::to_vec(t).unwrap();
        want.sort_by_key(|(at, t)| (*at, enc(t)));
        let got: Vec<_> = l.driver.timers.iter().map(|(a, t)| (*a, enc(t))).collect();
        let want: Vec<_> = want.iter().map(|(a, t)| (*a, enc(t))).collect();
        assert_eq!(got, want, "op {op}: timers");
        assert_eq!(l.driver.next_msg, self.env.next);
    }
}

/// Which tables a run filled at some point (so the test is known to cover
/// every kind of row).
fn filled(s: &Store, seen: &mut BTreeSet<&'static str>) {
    for t in CORE_TABLES {
        let n: i64 = s
            .conn()
            .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
            .unwrap();
        if n > 0 {
            seen.insert(t);
        }
    }
}

#[test]
fn rows_follow_every_change_and_load_rebuilds_the_node() {
    let mut covered = BTreeSet::new();
    for seed in 0..12 {
        let mut w = World::random(seed);
        for op in 0..300 {
            w.op();
            w.commit()
                .unwrap_or_else(|e| panic!("seed {seed} op {op}: {e:#}"));
            w.check(op % 50 == 49, op);
            filled(&w.store, &mut covered);
            if op % 100 == 99 {
                // Carry on from the loaded node, as a restart (or the
                // daemon's `restore`) does.
                let l = load(&w.store, "me".into(), w.n.id).unwrap().unwrap();
                // Routes are the driver's to derive: kept.
                let routes = std::mem::take(&mut w.n.routes);
                w.n = l.node;
                w.n.routes = routes;
                w.env.timers = l.driver.timers;
                w.committed = l.driver_rows;
            }
        }
        w.check(true, usize::MAX);
        // Everything expires: the rows empty out with the node.
        w.env.now += 3600 * SEC;
        w.n.sweep(&mut w.env);
        w.commit().unwrap();
        w.check(true, usize::MAX);
        assert!(w.n.retention.msgs().is_empty());
        for t in ["seen", "retained"] {
            let n: i64 = w
                .store
                .conn()
                .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "{t} emptied");
        }
    }
    let missing: Vec<_> = CORE_TABLES
        .iter()
        .filter(|t| !covered.contains(*t))
        .collect();
    assert!(missing.is_empty(), "never filled: {missing:?}");
}

/// What a cut-off node forwarded is in its persisted replay cache: after a
/// restart, the new upstream it gets when the partition heals is replayed
/// it, after the join.
#[test]
fn a_restarted_node_replays_its_window_to_a_new_upstream() {
    let mut w = World::random(0);
    w.env.fail = 0.0;
    let tag = w.off_tag;
    // No route to the preferred root: this node is its partition's root.
    w.env.now += SEC;
    let id = w.n.send_group(&mut w.env, tag, vec![5; 40]).unwrap();
    w.commit().unwrap();
    // Restart.
    let l = load(&w.store, "me".into(), w.n.id).unwrap().unwrap();
    // Paths are the driver's to derive: kept.
    let paths = std::mem::take(&mut w.n.paths);
    w.n = l.node;
    w.n.paths = paths;
    w.committed = l.driver_rows;
    w.check(true, 0);
    // The preferred root becomes reachable: a join, then the replay.
    w.env.sent.clear();
    let up = (0, 1);
    w.n.routes.insert(node_id(&w.root), neighbor(up.0, up.1));
    w.n.routes_changed(&mut w.env).unwrap();
    let to_up: Vec<(Kind, MsgId)> = w
        .env
        .sent
        .iter()
        .filter(|(l, rx, _)| *l == up.0 && rx.contains(&up.1))
        .map(|(_, _, b)| NetMessage::decode(b, &Ed25519).unwrap())
        .filter(|m| m.dest == Dest::Group(tag))
        .map(|m| (m.kind, m.id))
        .collect();
    assert_eq!(to_up.len(), 2, "{to_up:?}");
    assert_eq!(to_up[0].0, Kind::Subscribe);
    assert_eq!(to_up[1], (Kind::Data, id));
    w.commit().unwrap();
    w.check(true, 1);
}

#[test]
fn a_failed_step_leaves_rows_unchanged() {
    let mut w = World::random(1);
    for _ in 0..200 {
        w.op();
        w.commit().unwrap();
    }
    let before = rows(&w.store).unwrap();
    let meta = w.committed.clone();
    // A step that wrote its rows and then failed.
    w.env.now += 10 * SEC;
    for _ in 0..20 {
        w.op();
    }
    let changes = w.n.take_changes();
    assert!(!changes.is_empty());
    let now = DriverRows::of(&driver(&w.env)).unwrap();
    let r: Result<()> = w.store.step(|t| {
        apply(t, &changes)?;
        save_driver(t, &meta, &now)?;
        bail!("crash mid-step")
    });
    assert!(r.is_err());
    assert_eq!(rows(&w.store).unwrap(), before);
    let l = load(&w.store, "me".into(), w.n.id).unwrap().unwrap();
    assert_eq!(l.driver_rows, meta);

    // A change for a row that isn't there fails the step.
    let gone = MsgKey {
        src: NodeId([9; 16]),
        id: MsgId([9; 8]),
    };
    for c in [
        Change::Seen(gone, None),
        Change::Retained(gone, None),
        Change::Owed(Obligation::CatchUp(NodeId([99; 16])), None),
        Change::Tree(GroupTag([9; 16]), None),
        Change::CapSent((NodeId([99; 16]), [9; 8]), false),
        Change::Revoked((GroupTag([9; 16]), NodeId([9; 16]), 1), None),
    ] {
        let e = w
            .store
            .step(|t| apply(t, std::slice::from_ref(&c)))
            .unwrap_err();
        assert!(format!("{e:#}").contains("matched 0 rows"), "{c:?}: {e:#}");
    }
    assert_eq!(rows(&w.store).unwrap(), before);
}

#[test]
fn load_refuses_rows_it_cannot_trust() {
    let mut w = World::random(2);
    for _ in 0..100 {
        w.op();
        w.commit().unwrap();
    }
    let id = w.n.id;
    assert!(
        load(&w.store, "me".into(), NodeId([1; 16])).is_err(),
        "another node's rows"
    );
    // An undecodable value.
    let c = w.store.conn();
    c.execute("UPDATE trees SET roots = x'ff'", []).unwrap();
    let e = load(&w.store, "me".into(), id).err().unwrap();
    assert!(format!("{e:#}").contains("tree roots"), "{e:#}");
    // Rows without a node row.
    c.execute("DELETE FROM node_meta", []).unwrap();
    assert!(load(&w.store, "me".into(), id).is_err());
    // A fresh store has no node.
    let (s, _dir) = open();
    assert!(load(&s, "me".into(), id).unwrap().is_none());
}

/// A relay with `retained` messages in its replay cache and `fanout`
/// branches below it forwards one more: what the step writes.
struct Relay {
    w: World,
    up: (usize, Addr),
    tag: GroupTag,
}

impl Relay {
    fn new(retained: usize, fanout: usize) -> Self {
        let cfg = Config {
            caps: CapPolicy::CachedRef,
            replay_bytes: 64 << 20,
            msg_ttl_s: 3600.0,
            expiry_slack_s: 30.0,
            ..Config::default()
        };
        let mut w = World::new(0, cfg, fanout + 1);
        w.env.fail = 0.0;
        w.ttl = Some(3000);
        let tag = w.off_tag;
        let up = (0, 1);
        w.n.routes.insert(node_id(&w.root), neighbor(up.0, up.1));
        for l in 1..=fanout {
            let b = (l, l as Addr + 1);
            let m = w.control(Kind::Subscribe, b, tag);
            w.n.deliver_net(&mut w.env, neighbor(b.0, b.1), &m).unwrap();
        }
        w.commit().unwrap();
        let mut r = Self { w, up, tag };
        for _ in 0..retained {
            r.forward();
            r.w.commit().unwrap();
        }
        assert_eq!(r.w.n.retention.msgs().len(), retained);
        r
    }

    /// A 500 B message from upstream, forwarded to every branch.
    fn forward(&mut self) {
        let w = &mut self.w;
        w.env.now += SEC / 10;
        let m = w.data(self.tag, 500);
        w.n.cache_capability(&w.env, &m);
        let o =
            w.n.deliver_net(&mut w.env, neighbor(self.up.0, self.up.1), &m)
                .unwrap();
        assert!(o.commits(), "{o:?}");
    }

    /// WAL bytes written by committing what `f` changed (and the number of
    /// changes).
    fn measure(&mut self, f: impl FnOnce(&mut Self)) -> (u64, usize) {
        f(self);
        let n = self.w.n.take_changes();
        let len = n.len();
        let now = DriverRows::of(&driver(&self.w.env)).unwrap();
        let before = self.w.store.io().wal.bytes;
        let committed = &self.w.committed;
        self.w
            .store
            .step(|t| {
                apply(t, &n)?;
                save_driver(t, committed, &now)
            })
            .unwrap();
        self.w.committed = now;
        (self.w.store.io().wal.bytes - before, len)
    }
}

#[test]
fn a_forwarded_message_writes_only_its_own_rows() {
    let mut table = Vec::new();
    let mut per_msg = Vec::new();
    for (retained, fanout) in [(10, 3), (1000, 3), (1000, 10)] {
        let mut r = Relay::new(retained, fanout);
        let snapshot = postcard::to_stdvec(&r.w.n).unwrap().len();
        // Several samples: page splits make single commits vary.
        let samples: Vec<(u64, usize)> = (0..20).map(|_| r.measure(|r| r.forward())).collect();
        let avg = samples.iter().map(|s| s.0).sum::<u64>() / samples.len() as u64;
        let max = samples.iter().map(|s| s.0).max().unwrap();
        let (join, _) = r.measure(|r| {
            let b = (1, 2);
            let m = r.w.control(Kind::Subscribe, b, r.tag);
            r.w.n
                .deliver_net(&mut r.w.env, neighbor(b.0, b.1), &m)
                .unwrap();
        });
        let size =
            |sql: &str| -> i64 { r.w.store.conn().query_row(sql, [], |r| r.get(0)).unwrap() };
        let rows = format!(
            "rows: retained {} B, seen {} B, node_meta {} B",
            size("SELECT CAST(avg(length(fwd)) AS INTEGER) FROM retained WHERE r_seq IS NOT NULL"),
            size("SELECT 36"),
            size("SELECT 24"),
        );
        table.push(format!(
            "retained {retained:>4} fanout {fanout:>2}: forward avg {avg} B max {max} B \
             ({} changes); join refresh {join} B; \
             snapshot blob {snapshot} B; {rows}",
            samples[0].1
        ));
        per_msg.push((retained, fanout, avg));
    }
    eprintln!("{}", table.join("\n"));
    // Flat with retained state: 1000 retained costs about what 10 does.
    let (small, big) = (per_msg[0].2, per_msg[1].2);
    assert!(
        big <= small * 3 / 2 + 4200,
        "{small} B at 10 retained, {big} B at 1000"
    );
    // Tens of KB at most per forwarded message.
    for (r, f, b) in &per_msg {
        assert!(
            *b <= 40_000,
            "{b} B per message at {r} retained, fanout {f}"
        );
    }
}

/// The pre-image the core took in memory of every row a step touched
/// ([`NetNode::pre_images`]) is its committed value, read back one by one
/// ([`committed`]) and in a full read of the rows, and rolling back from
/// them ([`NetNode::roll_back`]) leaves the node equal to its rows,
/// whatever the step did (every kind of row is covered).
#[test]
fn rolling_back_from_pre_images_restores_the_node() {
    let mut reverted = 0;
    let mut kinds = BTreeSet::new();
    for seed in 0..8 {
        let mut w = World::random(seed);
        let mut coin = StdRng::seed_from_u64(seed + 100);
        // A subscription and a publish right of a new group, rolled back
        // (the random operations never change those).
        let nonce = NONCE + 1 + seed as u32;
        let tag = GroupTag::derive(&w.env.me.0.public(), nonce);
        let me = w.n.id;
        let cap = Capability::issue_with(&w.env.me, nonce, me, Right::Publish, 1);
        let timers = w.env.timers.clone();
        w.n.grant_publish(cap);
        w.n.subscribe(&mut w.env, tag, vec![me], None).unwrap();
        let keys = w.n.touched();
        kinds.extend(keys.iter().map(row_kind));
        let before = committed(&w.store, &keys).unwrap();
        assert_eq!(w.n.pre_images().unwrap(), before);
        w.n.roll_back().unwrap();
        w.env.timers = timers;
        assert_eq!(w.n.rows(), rows(&w.store).unwrap());
        for op in 0..300 {
            let timers = w.env.timers.clone();
            let next = w.env.next;
            w.op();
            if coin.random_bool(0.4) {
                let keys = w.n.touched();
                let before = committed(&w.store, &keys).unwrap();
                let all = rows(&w.store).unwrap();
                for (k, c) in keys.iter().zip(&before) {
                    assert_eq!(*c, all.get(k), "seed {seed} op {op}: {k:?}");
                    kinds.insert(row_kind(k));
                }
                assert_eq!(w.n.pre_images().unwrap(), before, "seed {seed} op {op}");
                w.n.roll_back().unwrap();
                // The driver's state goes back too (the daemon's `State`).
                w.env.timers = timers;
                w.env.next = next;
                w.n.refresh_scheduled = w
                    .env
                    .timers
                    .iter()
                    .any(|(_, t)| matches!(t, Timer::SubRefresh));
                assert_eq!(w.n.rows(), all, "seed {seed} op {op}: reverted");
                reverted += 1;
            } else {
                w.commit().unwrap();
            }
            w.check(op % 50 == 49, op);
        }
    }
    assert!(reverted > 500, "{reverted}");
    let missing: Vec<_> = CORE_TABLES
        .iter()
        .filter(|t| !matches!(**t, "timers" | "tree_branches"))
        .filter(|t| !kinds.contains(*t))
        .collect();
    assert!(missing.is_empty(), "never rolled back: {missing:?}");
}

/// The table a row key's head row lives in.
fn row_kind(k: &RowKey) -> &'static str {
    match k {
        RowKey::Seen(_) => "seen",
        RowKey::Retained(_) => "retained",
        RowKey::Owed(_) => "catch_up",
        RowKey::Tree(_) => "trees",
        RowKey::Sub(_) => "subs",
        RowKey::Publish(_) => "publish",
        RowKey::Revoked(_) => "revoked",
        RowKey::NetRevoked(_) => "net_revoked",
        RowKey::Verified(_) => "verified",
        RowKey::CapSent(_) => "cap_sent",
    }
}

/// Swap `st`'s node into the world, run `n` random operations on it, and
/// give the driver what the operations did.
fn ops_on(w: &mut World, st: &mut State, n: usize) {
    std::mem::swap(&mut w.n, &mut st.node);
    for _ in 0..n {
        w.op();
    }
    std::mem::swap(&mut w.n, &mut st.node);
    st.driver.timers = w.env.timers.clone();
    st.driver.next_msg = w.env.next;
    st.driver.metrics = w.env.metrics.clone();
}

/// The world's driver as `st` has it (after a rollback or a reload).
fn env_from(w: &mut World, st: &State) {
    w.env.timers = st.driver.timers.clone();
    w.env.next = st.driver.next_msg;
    w.env.metrics = st.driver.metrics.clone();
}

/// A store with a busy node's rows, and its state as the daemon holds it.
fn state(seed: u64) -> (World, State) {
    let mut w = World::random(seed);
    for _ in 0..150 {
        w.op();
        w.commit().unwrap();
    }
    let id = w.n.id;
    let st = State::open(&mut w.store, "me".into(), id, 0, 0).unwrap();
    env_from(&mut w, &st);
    (w, st)
}

/// What a rollback must restore: core rows, the retention index, the
/// driver's timers, counter and metrics.
fn memory(st: &State) -> (Rows, Retention, Vec<u8>, u64, Vec<u8>) {
    let mut timers: Vec<Vec<u8>> = st
        .driver
        .timers
        .iter()
        .map(|t| postcard::to_stdvec(t).unwrap())
        .collect();
    timers.sort();
    (
        st.node.rows(),
        st.node.retention.clone(),
        timers.concat(),
        st.driver.next_msg,
        postcard::to_stdvec(&st.driver.metrics).unwrap(),
    )
}

/// A commit that fails writes nothing and leaves the state unusable
/// (crash-only): every later commit, rollback or check fails, and a
/// restart loads exactly the rows as they were before the failed step.
#[test]
fn a_failed_commit_writes_nothing_and_stops_the_state() {
    let (mut w, mut st) = state(3);
    let mut failed = 0;
    for round in 0..30 {
        let stored = rows(&w.store).unwrap();
        ops_on(&mut w, &mut st, 5);
        if !st.node.has_changes() {
            st.commit(&mut w.store, "", |_| Ok(())).unwrap();
            env_from(&mut w, &st);
            continue;
        }
        // An SQL error after the core's rows are written (a missing
        // table), or in the middle of them (a trigger on every table the
        // step writes).
        let r = if round % 2 == 0 {
            st.commit(&mut w.store, "", |t| {
                t.exec("INSERT INTO no_such_table VALUES (1)", [])?;
                Ok(())
            })
        } else {
            let tables: BTreeSet<&str> = st.node.touched().iter().map(row_kind).collect();
            let c = w.store.conn();
            for (i, t) in tables.iter().enumerate() {
                for op in ["INSERT", "UPDATE", "DELETE"] {
                    c.execute_batch(&format!(
                        "CREATE TEMP TRIGGER boom_{i}_{op} BEFORE {op} ON main.{t}
                         BEGIN SELECT RAISE(ABORT, 'injected'); END;"
                    ))
                    .unwrap();
                }
            }
            let r = st.commit(&mut w.store, "", |_| Ok(()));
            let c = w.store.conn();
            for i in 0..tables.len() {
                for op in ["INSERT", "UPDATE", "DELETE"] {
                    c.execute_batch(&format!("DROP TRIGGER temp.boom_{i}_{op}"))
                        .unwrap();
                }
            }
            r
        };
        let Err(e) = r else {
            // Every write was an unchanged upsert: nothing fired.
            env_from(&mut w, &st);
            continue;
        };
        let msg = format!("{e:#}");
        assert!(
            msg.contains("no such table") || msg.contains("injected"),
            "{msg}"
        );
        failed += 1;
        assert_eq!(rows(&w.store).unwrap(), stored, "round {round}: rows");
        // Unusable from now on.
        assert!(st.ensure_clean().is_err());
        assert!(st.roll_back(Some(&w.store), false).is_err());
        assert!(st.commit(&mut w.store, "", |_| Ok(())).is_err());
        // The restart: memory is the rows as they were.
        let id = st.node.id;
        st = State::open(&mut w.store, "me".into(), id, 0, 0).unwrap();
        assert_eq!(st.node.rows(), stored, "round {round}: restarted");
        env_from(&mut w, &st);
    }
    assert!(failed > 10, "{failed}");
    // And the next commit works.
    ops_on(&mut w, &mut st, 5);
    st.commit(&mut w.store, "", |_| Ok(())).unwrap();
    assert_eq!(rows(&w.store).unwrap(), st.node.rows());
}

#[test]
fn a_rolled_back_step_leaves_memory_as_before() {
    let (mut w, mut st) = state(4);
    let mut touched = 0;
    // The metrics of the last commit: what a rollback goes back to unless
    // it keeps the step's.
    let mut committed_metrics = memory(&st).4;
    for round in 0..40 {
        let before = memory(&st);
        ops_on(&mut w, &mut st, 3);
        touched += st.node.touched().len();
        let keep = round % 3 == 0;
        let counted = postcard::to_stdvec(&st.driver.metrics).unwrap();
        st.roll_back(Some(&w.store), keep).unwrap();
        let after = memory(&st);
        assert_eq!(after.0, before.0, "round {round}: rows");
        assert_eq!(after.1, before.1, "round {round}: retention");
        assert_eq!(after.2, before.2, "round {round}: timers");
        assert_eq!(after.3, before.3, "round {round}: next_msg");
        let want = if keep { &counted } else { &committed_metrics };
        assert_eq!(&after.4, want, "round {round}: metrics");
        assert!(!st.node.has_changes());
        assert_eq!(rows(&w.store).unwrap(), st.node.rows());
        env_from(&mut w, &st);
        // Commit now and then, so the rollbacks start from new states.
        if round % 4 == 3 {
            ops_on(&mut w, &mut st, 3);
            st.commit(&mut w.store, "", |_| Ok(())).unwrap();
            env_from(&mut w, &st);
            committed_metrics = memory(&st).4;
        }
    }
    assert!(touched > 40, "{touched}");
    assert_eq!(st.stats.rollbacks, 40);
    // Metrics aren't stored: a load starts them from zero.
    st.commit(&mut w.store, "", |_| Ok(())).unwrap();
    let l = load(&w.store, "me".into(), st.node.id).unwrap().unwrap();
    assert_eq!(
        postcard::to_stdvec(&l.driver.metrics).unwrap(),
        postcard::to_stdvec(&Metrics::default()).unwrap()
    );
}

#[test]
fn a_change_outside_a_step_is_caught() {
    let (_w, mut st) = state(5);
    st.ensure_clean().unwrap();
    let c = Capability::issue_with(
        &KeySigner(&NodeKey::generate()),
        1,
        st.node.id,
        Right::Publish,
        1,
    );
    st.node.grant_publish(c);
    assert!(st.ensure_clean().is_err());
}

/// Memory that may disagree with the rows stops the state: a core change
/// outside a step, or a failed reload after a failed commit, makes every
/// later commit, rollback and check fail (the daemon then exits and
/// reloads on restart).
#[test]
fn a_state_that_may_disagree_with_its_rows_is_unusable() {
    let (w, mut st) = state(6);
    let c = Capability::issue_with(
        &KeySigner(&NodeKey::generate()),
        1,
        st.node.id,
        Right::Publish,
        1,
    );
    st.node.grant_publish(c);
    assert!(st.ensure_clean().is_err());
    assert!(st.roll_back(Some(&w.store), false).is_err(), "poisoned");
}

#[test]
fn a_state_reset_keeps_the_message_counter() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("n.db");
    let id = NodeId([5; 16]);
    {
        let mut s = Store::open(&path).unwrap();
        State::open(&mut s, "me".into(), id, 0, 0).unwrap();
        s.step(|t| {
            t.exec("UPDATE node_meta SET next_msg = 42", [])?;
            // An older kept counter loses to the node row's.
            t.put(crate::store::RESET_NEXT_MSG, &7i64.to_be_bytes())
        })
        .unwrap();
    }
    Store::reset_state(&path).unwrap();
    // Again with no start between: no node row now, and the counter stays.
    Store::reset_state(&path).unwrap();
    let mut s = Store::open(&path).unwrap();
    let st = State::open(&mut s, "me".into(), id, 0, 0).unwrap();
    assert_eq!(st.driver.next_msg, 42);
    assert_eq!(s.get(crate::store::RESET_NEXT_MSG).unwrap(), None, "taken");
    drop(s);
    let mut s = Store::open(&path).unwrap();
    let st = State::open(&mut s, "me".into(), id, 0, 0).unwrap();
    assert_eq!(st.driver.next_msg, 42, "and written to the node row");
}

#[test]
fn a_state_reset_keeps_membership_and_the_trees_come_back() {
    let mut w = World::random(11);
    for _ in 0..150 {
        w.op();
        w.commit().unwrap();
    }
    let (subs, publish, revoked) = (w.n.subs.clone(), w.n.publish.clone(), w.n.revoked.clone());
    assert_eq!(subs.len(), 2);
    assert_eq!(publish.len(), 2);
    let id = w.n.id;
    let path = w._dir.path().join("n.db");
    let World {
        store,
        mut env,
        _dir,
        ..
    } = w;
    drop(store);

    Store::reset_state(&path).unwrap();
    let mut s = Store::open(&path).unwrap();
    let mut st = State::open(&mut s, "me".into(), id, 0, 0).unwrap();
    assert_eq!(st.node.subs, subs);
    assert_eq!(st.node.publish, publish);
    assert_eq!(st.node.revoked, revoked);
    assert!(st.node.trees.is_empty(), "trees are state");

    env.timers.clear();
    st.node.restore_subscriptions(&mut env).unwrap();
    for (tag, sub) in &subs {
        let t = &st.node.trees[tag];
        assert!(t.local);
        assert_eq!(t.roots, sub.roots);
    }
    assert!(
        env.timers
            .iter()
            .any(|(_, t)| matches!(t, Timer::SubRefresh)),
        "refreshed as usual"
    );
    let changes = st.node.take_changes();
    s.step(|t| apply(t, &changes)).unwrap();
    drop(s);
    let s = Store::open(&path).unwrap();
    let l = load(&s, "me".into(), id).unwrap().unwrap();
    assert_eq!(l.node.trees.len(), 2, "restored trees are rows");
    assert_eq!(l.node.subs, subs);
}

/// The node clock resumes from the checkpoint the last committed step
/// wrote, rounded down to a multiple of `clock::CHECKPOINT`, and a first
/// start has none. Steps within the same interval don't rewrite the node
/// row for it.
#[test]
fn the_clock_checkpoint_is_committed_with_the_step() {
    let c = crate::clock::CHECKPOINT;
    let (mut s, _dir) = open();
    assert_eq!(clock_checkpoint(&s).unwrap(), None, "first start");
    let id = NodeId([7; 16]);
    let mut st = State::open(&mut s, "me".into(), id, 12 * c + 3 * SEC, 0).unwrap();
    assert_eq!(clock_checkpoint(&s).unwrap(), Some(12 * c));
    let node_rows = |s: &Store| s.written().get("node_meta").copied().unwrap_or(0);
    let before = node_rows(&s);
    st.driver.clock = 13 * c - 1;
    st.commit(&mut s, "", |_| Ok(())).unwrap();
    assert_eq!(node_rows(&s), before, "same interval: no node row");
    assert_eq!(clock_checkpoint(&s).unwrap(), Some(12 * c));
    st.driver.clock = 49 * c - 1;
    st.commit(&mut s, "", |_| Ok(())).unwrap();
    assert_eq!(node_rows(&s), before + 1, "a later interval: one node row");
    assert_eq!(clock_checkpoint(&s).unwrap(), Some(48 * c));
    // A rolled-back step doesn't move it.
    st.driver.clock = 90 * c;
    st.roll_back(Some(&s), false).unwrap();
    assert_eq!(st.driver.clock, 49 * c - 1);
    let again = State::open(&mut s, "me".into(), id, 0, 0).unwrap();
    assert_eq!(again.driver.clock, 48 * c);
}

#[test]
fn load_refuses_corrupted_verified_pub_mismatch() {
    let mut w = World::random(3);
    w.env.fail = 0.0;
    w.ttl = Some(3000);
    let tag = w.admin_tag;
    let m = w.data(tag, 20);
    assert_eq!(
        w.n.deliver_net(&mut w.env, neighbor(0, 1), &m).unwrap(),
        mesh_core::IngressOutcome::Accepted
    );
    w.commit().unwrap();
    assert!(!w.n.verified_pubs.is_empty(), "verified_pubs populated");

    let (cap_ref, cap) = w.n.verified.iter().next().unwrap();
    let mut corrupted = cap.encode();
    // Append a 32-byte public key that does NOT hash to `cap.node`.
    corrupted.extend_from_slice(&NodeKey::generate().public());
    assert_eq!(corrupted.len(), mesh_core::msg::CAP_LEN + 32);
    w.store
        .conn()
        .execute(
            "UPDATE verified SET cap = ?1 WHERE ref = ?2",
            rusqlite::params![corrupted, &cap_ref[..]],
        )
        .unwrap();
    let e = load(&w.store, "me".into(), w.n.id).err().unwrap();
    assert!(
        format!("{e:#}").contains("does not match capability holder"),
        "{e:#}"
    );
}
