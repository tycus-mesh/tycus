//! Custody at a relay whose branches' queues are full (R3.1 stage 3c):
//! a relay takes a group message if any branch can, fails the full
//! branches explicitly (counted, reported, caught up later), and answers
//! `NextHopFull` only when no branch can, committing nothing.
//!
//! And recovery upward (R3.2): a node whose upstream changes replays its
//! window to the new upstream after the join.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use mesh_core::msg::{
    Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, Right, Signer,
};
use mesh_core::{
    Addr, BranchFailed, BranchFailure, Class, Config, Defer, Env, GroupTag, IngressOutcome,
    Metrics, MsgId, MsgKey, NetNode, NodeId, PathState, Refusal, SEC, SendRefused, Time, Timer,
    Tree, TxRefusal, msg_id,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    /// Branches whose queue has no room / never takes these messages.
    full: BTreeSet<(usize, Addr)>,
    too_large: BTreeSet<(usize, Addr)>,
    /// Transmissions taken: (link, receiver, bytes).
    sent: Vec<(usize, Addr, Vec<u8>)>,
    failures: Vec<BranchFailure>,
    timers: Vec<Timer>,
    delivered: usize,
    key: Counting,
}

/// A [`ModelledKey`] that counts its signatures.
struct Counting(ModelledKey, Cell<usize>);

impl Signer for Counting {
    fn public(&self) -> [u8; 32] {
        self.0.public()
    }
    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; 64] {
        self.1.set(self.1.get() + 1);
        self.0.sign(domain, fields)
    }
}

impl TestEnv {
    fn refusal(&self, link: usize, a: Addr) -> Option<TxRefusal> {
        if self.full.contains(&(link, a)) {
            Some(TxRefusal::Full)
        } else if self.too_large.contains(&(link, a)) {
            Some(TxRefusal::TooLarge)
        } else {
            None
        }
    }

    /// Ids of data messages sent to `addr`.
    fn data_to(&self, addr: Addr) -> Vec<MsgId> {
        self.sent
            .iter()
            .filter(|(_, a, _)| *a == addr)
            .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
            .filter(|m| m.kind == Kind::Data)
            .map(|m| m.id)
            .collect()
    }

    fn joins_to(&self, addr: Addr) -> usize {
        self.sent
            .iter()
            .filter(|(_, a, b)| {
                *a == addr
                    && NetMessage::decode(b, &Modelled).is_ok_and(|m| m.kind == Kind::Subscribe)
            })
            .count()
    }

    fn rejoin_timers(&self) -> usize {
        self.timers
            .iter()
            .filter(|t| matches!(t, Timer::Rejoin(_)))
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
        link: usize,
        rx: Vec<Addr>,
        bytes: Vec<u8>,
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        let mut refused = Vec::new();
        for a in rx {
            match self.refusal(link, a) {
                Some(w) => refused.push((a, w)),
                None => self.sent.push((link, a, bytes.clone())),
            }
        }
        refused
    }
    fn would_refuse(&self, link: usize, rx: &[Addr], _bytes: &[u8]) -> Vec<(Addr, TxRefusal)> {
        rx.iter()
            .filter_map(|a| self.refusal(link, *a).map(|w| (*a, w)))
            .collect()
    }
    fn is_stream(&self, _link: usize) -> bool {
        false
    }
    fn in_flight_to(&self, _peer: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, _at: Time, timer: Timer) {
        self.timers.push(timer);
    }
    fn deliver(
        &mut self,
        _id: MsgId,
        _src: NodeId,
        _dest: Dest,
        _payload: Vec<u8>,
        _expires: Time,
    ) {
        self.delivered += 1;
    }
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {}
    fn branch_failed(&mut self, f: BranchFailure) {
        self.failures.push(f);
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

const NOW: Time = 1_000 * SEC;

/// The neighbor at address `a`.
fn peer(a: Addr) -> NodeId {
    NodeId::from_name(&format!("n{a}"))
}

/// `n` reaches neighbor `a` over link `link`, at address `a`.
fn path(n: &mut NetNode, link: usize, a: Addr) {
    n.paths
        .entry(peer(a))
        .or_default()
        .insert((link, a), PathState { cost: 1, up: true });
}

fn env() -> TestEnv {
    TestEnv {
        now: NOW,
        cfg: Config::default(),
        rng: StdRng::seed_from_u64(1),
        metrics: Metrics::default(),
        next: 0,
        full: BTreeSet::new(),
        too_large: BTreeSet::new(),
        sent: Vec::new(),
        failures: Vec::new(),
        timers: Vec::new(),
        delivered: 0,
        // The only node here that originates anything is the member.
        key: Counting(ModelledKey(lo_hi()[1]), Cell::new(0)),
    }
}

fn tag() -> GroupTag {
    GroupTag([7; 16])
}

/// A relay at the root of `tag`'s tree with downstream branches 2, 3 and
/// 4 on link 0.
fn relay() -> NetNode {
    let me = NodeId::from_name("relay");
    let mut n = NetNode::new("relay".into(), me);
    let far = NOW + 3600 * SEC;
    n.trees.insert(
        tag(),
        Tree {
            roots: vec![me],
            local: false,
            down: BTreeMap::from([(peer(2), far), (peer(3), far), (peer(4), far)]),
            joined_at: None,
            up: None,
            caps: BTreeMap::new(),
        },
    );
    for a in [2, 3, 4] {
        path(&mut n, 0, a);
    }
    n
}

/// `node`'s subscribe capability for `tag` (unchecked here: the policy
/// is `None`, but every join carries one).
fn sub_cap(node: NodeId) -> Capability {
    Capability::issue(NodeId::from_name("admin"), 1, node, Right::Subscribe)
}

/// A join from neighbor `src` toward `root`, signed, with `src`'s own
/// capability.
fn join(src: NodeId, root: NodeId, router_join: bool) -> Vec<u8> {
    join_in(tag(), src, root, router_join)
}

/// [`join`] for group `tag`.
fn join_in(tag: GroupTag, src: NodeId, root: NodeId, router_join: bool) -> Vec<u8> {
    let mut payload = root.0.to_vec();
    payload.extend_from_slice(&[0; 4]);
    let mut m = NetMessage {
        id: msg_id(src, 1),
        kind: Kind::Subscribe,
        src,
        dest: Dest::Group(tag),
        hop_limit: 2,
        hops: 0,
        router_join,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: Some(sub_cap(src)),
        cap_ref: None,
        payload,
        auth: None,
    };
    m.sign(&ModelledKey(src));
    m.encode().unwrap()
}

fn data(n: u8) -> (MsgId, Vec<u8>) {
    data_in(tag(), n)
}

/// [`data`] for group `tag`.
fn data_in(tag: GroupTag, n: u8) -> (MsgId, Vec<u8>) {
    let id = msg_id(NodeId::from_name("src"), u64::from(n));
    let m = NetMessage {
        id,
        kind: Kind::Data,
        src: NodeId::from_name("src"),
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 3600,
        priority: 0,
        cap: None,
        cap_ref: None,
        payload: vec![n; 100],
        auth: None,
    };
    let mut m = m;
    m.sign(&ModelledKey(m.src));
    (id, m.encode().unwrap())
}

#[test]
fn a_full_branch_fails_explicitly_and_catches_up_when_room_returns() {
    let (mut n, mut env) = (relay(), env());
    env.full.insert((0, 2));
    let (id, bytes) = data(1);
    // From branch 4: branches 2 (full) and 3 are owed it.
    let o = n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    assert_eq!(o, IngressOutcome::Accepted, "branch 3 has room");
    assert_eq!(env.data_to(3), [id]);
    assert!(env.data_to(2).is_empty());
    assert_eq!(env.metrics.branch_failed_full, 1);
    assert_eq!(
        env.failures,
        [BranchFailure {
            peer: peer(2),
            path: Some((0, 2)),
            tag: tag(),
            key: MsgKey {
                src: NodeId::from_name("src"),
                id
            },
            why: BranchFailed::Full,
        }]
    );
    // Room again on branch 2: it catches up from the replay window.
    env.full.clear();
    n.room(&mut env, peer(2)).unwrap();
    assert_eq!(env.data_to(2), [id]);
    assert_eq!(env.data_to(3), [id], "only the branch that missed it");
    assert_eq!(
        env.metrics.branch_failed_full, 1,
        "a resend is no new failure"
    );
}

#[test]
fn every_branch_full_defers_upstream_and_commits_nothing() {
    let (mut n, mut env) = (relay(), env());
    env.full.extend([(0, 2), (0, 3)]);
    let (_, bytes) = data(1);
    let o = n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    assert_eq!(o, IngressOutcome::Deferred(Defer::NextHopFull));
    assert!(n.seen.is_empty(), "a later copy is judged afresh");
    assert!(n.retention.msgs().is_empty(), "nothing cached for replay");
    assert!(n.retention.owed().is_empty(), "no catch-up recorded");
    assert!(env.sent.is_empty());
    assert!(env.failures.is_empty());
    assert_eq!(env.metrics.next_hop_full, 1);
    // One branch with room again: taken.
    env.full.remove(&(0, 3));
    let o = n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(env.metrics.branch_failed_full, 1);
}

/// A relayed unicast the next hop can't take leaves nothing behind
/// (spec/net.md, Receiving, step 11): not the neighbor's share of the
/// dedup state either, so messages a neighbor is told to keep never add up
/// to `StateFull` for it.
#[test]
fn a_unicast_the_next_hop_cannot_take_uses_none_of_the_neighbors_share() {
    let mut n = NetNode::new("relay".into(), NodeId::from_name("relay"));
    let dest = NodeId::from_name("dest");
    n.routes.insert(dest, peer(3));
    for a in [3, 4] {
        path(&mut n, 0, a);
    }
    let mut env = env();
    let unicast = |seq: u64| {
        let src = NodeId::from_name("src");
        let mut m = NetMessage {
            id: msg_id(src, seq),
            kind: Kind::Data,
            src,
            dest: Dest::Node(dest),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 0,
            cap: None,
            cap_ref: None,
            payload: vec![1; 8],
            auth: None,
        };
        m.sign(&ModelledKey(src));
        m.encode().unwrap()
    };
    let cap = mesh_core::node::MAX_SEEN_PER_PEER as u64;
    // Half deferred (the next hop is full), half refused (it never takes
    // them): as many as the neighbor's whole share.
    env.full.insert((0, 3));
    for seq in 0..cap / 2 {
        let o = n.deliver_net(&mut env, peer(4), &unicast(seq)).unwrap();
        assert_eq!(o, IngressOutcome::Deferred(Defer::NextHopFull));
    }
    env.full.clear();
    env.too_large.insert((0, 3));
    for seq in cap / 2..cap {
        let o = n.deliver_net(&mut env, peer(4), &unicast(seq)).unwrap();
        assert_eq!(o, IngressOutcome::Rejected(Refusal::TooLarge));
    }
    assert!(n.seen.is_empty(), "nothing was taken");
    // Room again: the neighbor's next message is taken.
    env.too_large.clear();
    let o = n.deliver_net(&mut env, peer(4), &unicast(cap)).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
}

#[test]
fn a_local_member_takes_it_when_every_branch_is_full() {
    let (mut n, mut env) = (relay(), env());
    n.subs.insert(
        tag(),
        mesh_core::Sub {
            roots: Vec::new(),
            cap: None,
        },
    );
    env.full.extend([(0, 2), (0, 3)]);
    let o = n.deliver_net(&mut env, peer(4), &data(1).1).unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(env.delivered, 1);
    assert_eq!(env.metrics.branch_failed_full, 2);
}

#[test]
fn too_large_for_a_branch_fails_it_once_and_is_not_remembered() {
    let (mut n, mut env) = (relay(), env());
    env.too_large.insert((0, 2));
    let (id1, bytes) = data(1);
    assert_eq!(
        n.deliver_net(&mut env, peer(4), &bytes).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(env.metrics.branch_failed_too_large, 1);
    assert!(n.retention.owed().is_empty(), "no catch-up");
    // The branch falls behind for another reason (its queue is full), then
    // has room again while its link still takes neither message: the
    // replay asks the link again, and it is refused again, with nothing
    // sent and nothing left behind.
    env.full.insert((0, 2));
    let (id2, bytes) = data(2);
    n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    env.full.clear();
    n.room(&mut env, peer(2)).unwrap();
    assert!(env.data_to(2).is_empty());
    assert_eq!(
        env.metrics.branch_failed_too_large, 1,
        "a resend is no new failure"
    );
    assert!(n.retention.owed().is_empty(), "the catch-up ended");
    // Behind again, and now a link that takes them: the replay delivers
    // the message that was too large before.
    env.full.insert((0, 2));
    let (id3, bytes) = data(3);
    n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    env.full.clear();
    env.too_large.clear();
    n.room(&mut env, peer(2)).unwrap();
    let got = env.data_to(2);
    assert_eq!(got.len(), 3);
    assert!([id1, id2, id3].iter().all(|id| got.contains(id)));
    // Too large for every branch: refused, not deferred.
    env.too_large.extend([(0, 2), (0, 3)]);
    let o = n.deliver_net(&mut env, peer(4), &data(4).1).unwrap();
    assert_eq!(o, IngressOutcome::Rejected(Refusal::TooLarge));
}

#[test]
fn a_new_branch_in_one_group_keeps_the_catch_up_of_the_others() {
    // Branch 2 is on the first group's tree, not yet on the second's
    // (branches 3 and 4 only), and both groups have something in the
    // window when it joins the second.
    let (mut n, mut env) = (relay(), env());
    let other = GroupTag([8; 16]);
    let far = NOW + 3600 * SEC;
    n.trees.insert(
        other,
        Tree {
            roots: vec![n.id],
            local: false,
            down: BTreeMap::from([(peer(3), far), (peer(4), far)]),
            joined_at: None,
            up: None,
            caps: BTreeMap::new(),
        },
    );
    let (early, bytes) = data_in(other, 1);
    n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    // Later, branch 2's queue is full and it misses a message of the
    // first group: it is behind from there.
    env.now += SEC;
    env.full.insert((0, 2));
    let (missed, bytes) = data(2);
    n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    assert_eq!(n.retention.owed().len(), 1, "branch 2 is behind");
    // Its join for the second group arrives while its queue is still
    // full: the catch-up on hearing it is refused again.
    env.now += SEC;
    n.neighbor_heard(&mut env, peer(2)).unwrap();
    let o = n
        .deliver_net(&mut env, peer(2), &join_in(other, peer(2), n.id, false))
        .unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    // Room again: it gets what it missed in the first group, and the
    // second group's whole window, as a new branch.
    env.full.clear();
    n.room(&mut env, peer(2)).unwrap();
    let got = env.data_to(2);
    assert!(
        got.contains(&missed),
        "first group's miss replayed: {got:?}"
    );
    assert!(got.contains(&early), "new branch's whole window: {got:?}");
}

#[test]
fn a_dropped_branch_loses_its_cursor_and_rejoins_as_a_new_branch() {
    let (mut n, mut env) = (relay(), env());
    env.full.insert((0, 2));
    let (id, bytes) = data(1);
    n.deliver_net(&mut env, peer(4), &bytes).unwrap();
    assert_eq!(n.retention.owed().len(), 1, "branch 2 is behind");
    // Its branch is dropped, then it is heard: nothing to catch up, and
    // the cursor ends.
    n.trees.get_mut(&tag()).unwrap().down.remove(&peer(2));
    env.full.clear();
    n.neighbor_heard(&mut env, peer(2)).unwrap();
    assert!(n.retention.owed().is_empty());
    assert!(env.data_to(2).is_empty());
    // It rejoins: a new branch, which gets the replay window.
    let o = n
        .deliver_net(&mut env, peer(2), &join(peer(2), n.id, false))
        .unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(env.data_to(2), [id]);
    assert!(n.retention.owed().is_empty());
}

#[test]
fn an_upstream_join_over_the_control_cap_never_defers_a_downstream_join() {
    // A router below the root: upstream 9 on link 1.
    let me = NodeId::from_name("router");
    let root = NodeId::from_name("root");
    let mut n = NetNode::new("router".into(), me);
    n.routes.insert(root, peer(9));
    path(&mut n, 1, 9);
    let mut env = env();
    env.full.insert((1, 9));
    path(&mut n, 0, 2);
    let o = n
        .deliver_net(&mut env, peer(2), &join(peer(2), root, false))
        .unwrap();
    assert_eq!(o, IngressOutcome::Accepted, "the branch is taken");
    assert!(n.trees[&tag()].down.contains_key(&peer(2)));
    assert_eq!(env.joins_to(9), 0);
    // No timer: the driver rejoins when the cap has room.
    assert_eq!(env.rejoin_timers(), 0);
    env.full.clear();
    n.rejoin(&mut env, tag()).unwrap();
    assert_eq!(env.joins_to(9), 1);
}

/// Two node ids, lowest first: a fallback root and this node.
fn lo_hi() -> [NodeId; 2] {
    let mut v = [NodeId::from_name("a"), NodeId::from_name("b")];
    v.sort();
    v
}

/// A member (`hi`) of `tag`'s group, whose only candidate root is
/// `preferred`, with neighbors 5, 6 and 7 (7 a downstream branch). Its
/// upstream is neighbor 5, toward `preferred` if `at_preferred`, else
/// toward the partition's fallback root (`lo`, the lowest id it reaches).
fn member(at_preferred: bool) -> NetNode {
    let preferred = NodeId::from_name("preferred");
    let [lo, hi] = lo_hi();
    let mut n = NetNode::new("member".into(), hi);
    n.routes.insert(lo, peer(5));
    if at_preferred {
        n.routes.insert(preferred, peer(5));
    }
    for a in [5, 6, 7] {
        path(&mut n, 0, a);
    }
    n.subs.insert(
        tag(),
        mesh_core::Sub {
            roots: Vec::new(),
            cap: Some(sub_cap(hi)),
        },
    );
    n.trees.insert(
        tag(),
        Tree {
            roots: vec![preferred],
            local: true,
            down: BTreeMap::from([(peer(7), NOW + 3600 * SEC)]),
            joined_at: None,
            up: Some(peer(5)),
            caps: BTreeMap::new(),
        },
    );
    n
}

/// What went to `addr`, in order: `J` for a join, else the data's id.
fn to(env: &TestEnv, addr: Addr) -> Vec<Option<MsgId>> {
    env.sent
        .iter()
        .filter(|(_, a, _)| *a == addr)
        .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
        .filter_map(|m| match m.kind {
            Kind::Subscribe => Some(None),
            Kind::Data => Some(Some(m.id)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_new_upstream_is_replayed_the_window_after_the_join() {
    let mut n = member(true);
    let mut env = env();
    let preferred = NodeId::from_name("preferred");
    let m0 = n.send_group(&mut env, tag(), vec![0; 50]).unwrap();
    env.now += SEC;
    let (m1, bytes) = data(1);
    assert_eq!(
        n.deliver_net(&mut env, peer(7), &bytes).unwrap(),
        IngressOutcome::Accepted
    );
    // Neighbor 6 joins as a branch and sends one too.
    n.deliver_net(&mut env, peer(6), &join(peer(6), preferred, true))
        .unwrap();
    env.now += SEC;
    let (m2, bytes) = data(2);
    n.deliver_net(&mut env, peer(6), &bytes).unwrap();
    // The upstream moves to 6: the join goes first, then the window,
    // oldest first, but not m2 (6 sent it).
    env.sent.clear();
    let replayed = env.metrics.replayed;
    n.routes.insert(preferred, peer(6));
    n.routes_changed(&mut env).unwrap();
    assert_eq!(to(&env, 6), [None, Some(m0), Some(m1)]);
    assert_eq!(env.metrics.replayed - replayed, 2);
    // Routes change again without moving the upstream: nothing.
    env.sent.clear();
    n.routes_changed(&mut env).unwrap();
    assert!(env.sent.is_empty());
    // The upstream moves to 7: the same again, without m1 (7 sent it).
    n.routes.insert(preferred, peer(7));
    n.routes_changed(&mut env).unwrap();
    assert_eq!(to(&env, 7), [None, Some(m0), Some(m2)]);
    // The cache doesn't depend on the tree: dropped and re-created, the
    // tree's next upstream still gets the window.
    let t = n.trees.remove(&tag()).unwrap();
    n.trees.insert(tag(), t);
    env.sent.clear();
    n.routes.insert(preferred, peer(5));
    n.routes_changed(&mut env).unwrap();
    assert_eq!(to(&env, 5), [None, Some(m0), Some(m1), Some(m2)]);
}

#[test]
fn a_new_upstream_gets_the_revocations_before_the_replayed_window() {
    use mesh_core::msg::{Revocation, Right};
    let mut n = member(true);
    let mut env = env();
    let preferred = NodeId::from_name("preferred");
    // The cut-off side learned a revocation the other side may not have,
    // and this node cached data from the revoked publisher before it.
    let bob = NodeId::from_name("bob");
    let admin = ModelledKey(NodeId::from_name("admin"));
    let r = Revocation::issue_with(&admin, 1, bob, &[Right::Publish], 1);
    n.revoked.insert((tag(), bob, 2), r);
    let m0 = n.send_group(&mut env, tag(), vec![0; 50]).unwrap();
    env.sent.clear();
    n.routes.insert(preferred, peer(6));
    n.routes_changed(&mut env).unwrap();
    let kinds: Vec<(Kind, MsgId)> = env
        .sent
        .iter()
        .filter(|(_, a, _)| *a == 6)
        .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
        .map(|m| (m.kind, m.id))
        .collect();
    let at = |k: Kind| kinds.iter().position(|(x, _)| *x == k);
    let (rev, data) = (at(Kind::Revoke), at(Kind::Data));
    assert!(rev.is_some(), "the revocation goes up: {kinds:?}");
    assert!(rev < data, "before the replayed data: {kinds:?}");
    assert_eq!(kinds[data.unwrap()].1, m0);
}

#[test]
fn a_partition_heal_replays_up_what_the_cut_off_side_forwarded() {
    // Cut off from the preferred root: the partition's fallback root is
    // behind neighbor 5. What this node publishes there reaches the
    // preferred tree when the preferred root is reachable again.
    let mut n = member(false);
    let mut env = env();
    let preferred = NodeId::from_name("preferred");
    let id = n.send_group(&mut env, tag(), vec![1; 50]).unwrap();
    assert_eq!(env.data_to(5), [id]);
    env.sent.clear();
    n.routes.insert(preferred, peer(6));
    n.routes_changed(&mut env).unwrap();
    assert_eq!(to(&env, 6), [None, Some(id)]);
}

#[test]
fn an_upward_replay_refused_for_room_goes_when_room_returns() {
    let mut n = member(false);
    let mut env = env();
    let [lo, _] = lo_hi();
    let id = n.send_group(&mut env, tag(), vec![1; 50]).unwrap();
    assert_eq!(env.data_to(5), [id]);
    // The upstream moves to 6, which is full: the replay is refused and
    // 6 is marked behind from that message.
    n.routes.insert(lo, peer(6));
    env.full.insert((0, 6));
    n.routes_changed(&mut env).unwrap();
    assert!(env.data_to(6).is_empty());
    assert_eq!(
        n.retention.owed().keys().collect::<Vec<_>>(),
        [&mesh_core::Obligation::CatchUp(peer(6))]
    );
    // Room on 6: it catches up as the upstream it now is.
    env.full.clear();
    n.room(&mut env, peer(6)).unwrap();
    assert_eq!(env.data_to(6), [id]);
    assert!(n.retention.owed().is_empty());
}

#[test]
fn a_cut_off_node_keeps_taking_group_data_past_64_kib() {
    // Off the preferred root's tree for good: 200 messages of 400 B (80 KB
    // of payload, past the 64 KiB that held copies used to stall at). Each
    // is taken; the replay cache keeps the newest within its quota.
    let mut n = member(false);
    let mut env = env();
    for k in 0..200u8 {
        let mut m = NetMessage::decode(&data(k).1, &Modelled).unwrap();
        m.payload = vec![k; 400];
        m.sign(&ModelledKey(m.src));
        env.now += SEC;
        let o = n
            .deliver_net(&mut env, peer(7), &m.encode().unwrap())
            .unwrap();
        assert_eq!(o, IngressOutcome::Accepted, "message {k}");
    }
    let id = n
        .send_group(&mut env, tag(), vec![9; 400])
        .expect("a local send too");
    assert_eq!(env.data_to(5).len(), 201);
    assert!(env.data_to(5).contains(&id));
    assert!(n.retention.replay_bytes() <= env.cfg.replay_bytes);
    assert!(
        env.metrics.replay_evicted_quota > 0,
        "the oldest went, counted"
    );
    n.retention.check().unwrap();
}

#[test]
fn a_local_send_with_every_branch_full_is_refused_before_anything_is_recorded() {
    let (mut n, mut env) = (relay(), env());
    n.subs.insert(
        tag(),
        mesh_core::Sub {
            roots: Vec::new(),
            cap: None,
        },
    );
    env.full.extend([(0, 2), (0, 3), (0, 4)]);
    let e = n.send_group(&mut env, tag(), vec![1; 50]).unwrap_err();
    assert_eq!(
        e.downcast_ref::<SendRefused>(),
        Some(&SendRefused(Defer::NextHopFull))
    );
    assert!(n.seen.is_empty());
    assert!(n.retention.msgs().is_empty());
    assert_eq!(env.next, 0, "no id spent");
}

/// An originated message is signed once, and goes out signed as its
/// source signs it (group data, and unicast through a neighbor).
#[test]
fn an_originated_message_is_signed_once() {
    let mut n = member(false);
    let mut env = env();
    let [lo, hi] = lo_hi();
    let signed_once = |env: &TestEnv, id: MsgId, addr: Addr| {
        let sent: Vec<NetMessage> = env
            .sent
            .iter()
            .filter(|(_, a, _)| *a == addr)
            .filter_map(|(_, _, b)| NetMessage::decode(b, &Modelled).ok())
            .filter(|m| m.id == id)
            .collect();
        assert_eq!(sent.len(), 1);
        let mut resigned = sent[0].clone();
        resigned.sign(&ModelledKey(hi));
        assert_eq!(sent[0], resigned, "signed as its source signs it");
    };
    let id = n.send_group(&mut env, tag(), vec![1; 50]).unwrap();
    assert_eq!(env.key.1.get(), 1, "group data");
    signed_once(&env, id, 5);
    env.key.1.set(0);
    let id = n.send_unicast(&mut env, lo, vec![2; 50]).unwrap();
    assert_eq!(env.key.1.get(), 1, "unicast");
    signed_once(&env, id, 5);
    // Refused (every branch full), it signs nothing.
    env.key.1.set(0);
    env.full.extend([(0, 5), (0, 7)]);
    n.send_group(&mut env, tag(), vec![1; 50]).unwrap_err();
    n.send_unicast(&mut env, lo, vec![2; 50]).unwrap_err();
    assert_eq!(env.key.1.get(), 0, "refused");
}
