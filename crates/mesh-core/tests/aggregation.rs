//! Join aggregation at a relay (spec/net.md, Group trees, Aggregation): a
//! new branch joins upstream only if the relay hasn't joined within half a
//! refresh period, and a refresh from an existing branch never does (the
//! relay's own refresh timer keeps its branch upstream alive). A tree that
//! never managed to join still joins on any join from below.

use std::collections::BTreeSet;

use mesh_core::msg::{
    Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, Right, Signer,
};
use mesh_core::{
    Addr, BranchFailure, Class, Config, Env, GroupTag, IngressOutcome, Metrics, MsgId, MsgKey,
    NetNode, NodeId, PathState, SEC, Time, Timer, TxRefusal, msg_id,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    /// Receivers whose control queue is full.
    full: BTreeSet<Addr>,
    /// Transmissions taken: (receiver, bytes).
    sent: Vec<(Addr, Vec<u8>)>,
    key: ModelledKey,
}

impl TestEnv {
    fn joins_to(&self, addr: Addr) -> usize {
        self.sent
            .iter()
            .filter(|(a, b)| {
                *a == addr
                    && NetMessage::decode(b, &Modelled).is_ok_and(|m| m.kind == Kind::Subscribe)
            })
            .count()
    }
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
        _link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        let mut refused = Vec::new();
        for a in rx {
            if self.full.contains(&a) {
                refused.push((a, TxRefusal::Full));
            } else {
                self.sent.push((a, bytes.clone()));
            }
        }
        refused
    }
    fn would_refuse(&self, _link: usize, rx: &[Addr], _bytes: &[u8]) -> Vec<(Addr, TxRefusal)> {
        rx.iter()
            .filter(|a| self.full.contains(a))
            .map(|a| (*a, TxRefusal::Full))
            .collect()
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
    fn branch_failed(&mut self, _f: BranchFailure) {}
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

const NOW: Time = 1_000 * SEC;
/// The relay's upstream, toward the root.
const UP: Addr = 9;

fn peer(a: Addr) -> NodeId {
    NodeId::from_name(&format!("n{a}"))
}

fn tag() -> GroupTag {
    GroupTag([7; 16])
}

fn root() -> NodeId {
    NodeId::from_name("root")
}

/// A relay whose route to the root goes through neighbor `UP`, with
/// downstream neighbors 2, 3 and 4. It is on no tree yet.
fn relay() -> (NetNode, TestEnv) {
    let me = NodeId::from_name("relay");
    let mut n = NetNode::new("relay".into(), me);
    n.routes.insert(root(), peer(UP));
    for a in [UP, 2, 3, 4] {
        n.paths
            .entry(peer(a))
            .or_default()
            .insert((0, a), PathState { cost: 1, up: true });
    }
    let env = TestEnv {
        now: NOW,
        cfg: Config::default(),
        rng: StdRng::seed_from_u64(1),
        metrics: Metrics::default(),
        next: 0,
        full: BTreeSet::new(),
        sent: Vec::new(),
        key: ModelledKey(me),
    };
    (n, env)
}

/// Join number `seq` from neighbor `a` toward the root, a member join
/// signed by it with its own capability.
fn join(a: Addr, seq: u64) -> Vec<u8> {
    let src = peer(a);
    let mut payload = root().0.to_vec();
    payload.extend_from_slice(&[0; 4]);
    let cap = Capability::issue(NodeId::from_name("admin"), 1, src, Right::Subscribe);
    let mut m = NetMessage {
        id: msg_id(src, seq),
        kind: Kind::Subscribe,
        src,
        dest: Dest::Group(tag()),
        hop_limit: 2,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: Some(cap),
        cap_ref: None,
        payload,
        auth: None,
    };
    m.sign(&ModelledKey(src));
    m.encode().unwrap()
}

fn take(n: &mut NetNode, env: &mut TestEnv, a: Addr, seq: u64) {
    let o = n.deliver_net(env, peer(a), &join(a, seq)).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
}

/// Just past half a refresh period.
fn past_half(env: &TestEnv) -> Time {
    (env.cfg.sub_refresh_s * 500.0) as Time * 1_000 + SEC
}

#[test]
fn a_refresh_from_below_doesnt_join_upstream_a_new_branch_does_when_stale() {
    let (mut n, mut env) = relay();
    // The first branch: the relay joins upstream at once.
    take(&mut n, &mut env, 2, 1);
    assert_eq!(env.joins_to(UP), 1);
    // A second branch right after: aggregated.
    take(&mut n, &mut env, 3, 1);
    assert_eq!(env.joins_to(UP), 1, "joined within half a period");
    // Past half a period, branch 2 refreshes: still no upstream join, our
    // own refresh timer covers that.
    env.now += past_half(&env);
    take(&mut n, &mut env, 2, 2);
    assert_eq!(env.joins_to(UP), 1, "a refresh from below doesn't join");
    // A new branch at that moment joins upstream, once.
    take(&mut n, &mut env, 4, 1);
    assert_eq!(env.joins_to(UP), 2, "a new branch when stale joins");
    take(&mut n, &mut env, 3, 2);
    assert_eq!(env.joins_to(UP), 2);
}

#[test]
fn a_tree_that_never_joined_joins_on_a_refresh_from_below() {
    let (mut n, mut env) = relay();
    // The first branch's upstream join is refused: the control queue is
    // full, so the tree has never joined.
    env.full.insert(UP);
    take(&mut n, &mut env, 2, 1);
    assert_eq!(env.joins_to(UP), 0);
    assert_eq!(n.trees[&tag()].joined_at, None);
    // Branch 2's refresh, an existing branch, still makes it join.
    env.full.clear();
    env.now += SEC;
    take(&mut n, &mut env, 2, 2);
    assert_eq!(env.joins_to(UP), 1);
    assert_eq!(n.trees[&tag()].joined_at, Some(env.now));
}
