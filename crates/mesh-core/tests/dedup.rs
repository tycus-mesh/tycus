//! Dedup identity and ordering in the core, against a minimal driver.

use std::cell::RefCell;
use std::collections::BTreeSet;

use mesh_core::msg::{
    Announce, Capability, Crypto, Dest, Kind, Modelled, ModelledKey, NetMessage, Right, Signer,
};
use mesh_core::{
    Addr, Class, Config, Env, GroupTag, IngressOutcome, Metrics, MsgId, MsgKey, NetNode, NodeId,
    Refusal, SEC, Time, Timer, TxRefusal, msg_id,
};
use rand::SeedableRng as _;
use rand::rngs::StdRng;

struct TestEnv {
    now: Time,
    cfg: Config,
    rng: StdRng,
    metrics: Metrics,
    next: u64,
    sent: Vec<Vec<u8>>,
    delivered: Vec<(MsgId, NodeId, Vec<u8>)>,
    key: ModelledKey,
    crypto: Counting,
}

/// [`Modelled`], recording the public key of every signature it verifies.
#[derive(Default)]
struct Counting(RefCell<Vec<[u8; 32]>>);

impl Crypto for Counting {
    fn verify(&self, public: &[u8; 32], domain: &[u8], fields: &[u8], sig: &[u8; 64]) -> bool {
        self.0.borrow_mut().push(*public);
        Modelled.verify(public, domain, fields, sig)
    }
    fn node_id_of(&self, public: &[u8; 32]) -> NodeId {
        Modelled.node_id_of(public)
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
        _rx: Vec<Addr>,
        bytes: Vec<u8>,
        _class: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        self.sent.push(bytes);
        Vec::new()
    }
    fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
        Vec::new()
    }
    fn is_stream(&self, _link: usize) -> bool {
        true
    }
    fn in_flight_to(&self, _peer: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, _at: Time, _timer: Timer) {}
    fn deliver(&mut self, id: MsgId, src: NodeId, _dest: Dest, payload: Vec<u8>, _expires: Time) {
        self.delivered.push((id, src, payload));
    }
    fn revocation_applied(&mut self, _subject: NodeId, _version: u32) {}
    fn origination(&self) -> Option<[u8; 32]> {
        None
    }
    fn crypto(&self) -> &dyn Crypto {
        &self.crypto
    }
    fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

const ADMIN: &str = "admin";

fn setup() -> (NetNode, TestEnv, GroupTag) {
    let admin = NodeId::from_name(ADMIN);
    let me = NodeId::from_name("me");
    let cfg = Config {
        caps: mesh_core::CapPolicy::CachedRef,
        ..Config::default()
    };
    let mut env = TestEnv {
        now: 100 * SEC,
        cfg,
        rng: StdRng::seed_from_u64(1),
        metrics: Metrics::default(),
        next: 0,
        sent: Vec::new(),
        delivered: Vec::new(),
        key: ModelledKey(me),
        crypto: Counting::default(),
    };
    let mut n = NetNode::new("me".into(), me);
    let tag = GroupTag::derive(&mesh_core::ids::public_key(admin), 1);
    let cap = Capability::issue(admin, 1, me, Right::Subscribe);
    n.subscribe(&mut env, tag, vec![me], Some(cap)).unwrap();
    (n, env, tag)
}

fn data(tag: GroupTag, src: &str, id: MsgId, payload: &[u8], lifetime_s: u32) -> Vec<u8> {
    let admin = NodeId::from_name(ADMIN);
    let src = NodeId::from_name(src);
    let mut m = NetMessage {
        id,
        kind: Kind::Data,
        src,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s,
        priority: 0,
        cap: Some(Capability::issue(admin, 1, src, Right::Publish)),
        cap_ref: None,
        payload: payload.to_vec(),
        auth: None,
    };
    m.sign(&ModelledKey(src));
    m.encode().unwrap()
}

#[test]
fn another_source_cannot_claim_an_id() {
    let (mut n, mut env, tag) = setup();
    let id = msg_id(NodeId::from_name("alice"), 1);
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &data(tag, "bob", id, b"bob", 1000),
    )
    .unwrap();
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &data(tag, "alice", id, b"alice", 1000),
    )
    .unwrap();
    let got: Vec<&[u8]> = env.delivered.iter().map(|d| d.2.as_slice()).collect();
    assert_eq!(got, vec![&b"bob"[..], b"alice"]);
}

#[test]
fn same_key_other_contents_is_a_conflict() {
    let (mut n, mut env, tag) = setup();
    let id = msg_id(NodeId::from_name("alice"), 1);
    let first = data(tag, "alice", id, b"first", 1000);
    n.deliver_net(&mut env, NodeId::from_name("neighbor"), &first)
        .unwrap();
    n.deliver_net(&mut env, NodeId::from_name("neighbor"), &first)
        .unwrap();
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &data(tag, "alice", id, b"second", 1000),
    )
    .unwrap();
    assert_eq!(env.delivered.len(), 1);
    assert_eq!((env.metrics.duplicates, env.metrics.conflicts), (1, 1));
}

/// A copy of contents already taken is a duplicate before any check: no
/// signature is verified, and the signature isn't part of the contents
/// (spec/net.md, Receiving, step 1).
#[test]
fn an_exact_duplicate_is_answered_before_any_check() {
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let id = msg_id(NodeId::from_name("alice"), 1);
    let first = data(tag, "alice", id, b"first", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &first).unwrap(),
        IngressOutcome::Accepted
    );
    assert!(!verified_by(&env).is_empty(), "the first copy was verified");
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &first).unwrap(),
        IngressOutcome::Duplicate
    );
    assert!(verified_by(&env).is_empty(), "a duplicate verifies nothing");
    // A bad signature over the same source fields: still the same contents.
    let mut bad = NetMessage::decode(&first, &Modelled).unwrap();
    bad.auth.as_mut().unwrap().sig[0] ^= 1;
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &bad.encode().unwrap())
            .unwrap(),
        IngressOutcome::Duplicate
    );
    // Other contents under the same key with a bad signature go through
    // every step, and fail the signature before they can conflict.
    let mut other = NetMessage::decode(&data(tag, "alice", id, b"other", 1000), &Modelled).unwrap();
    other.auth.as_mut().unwrap().sig[0] ^= 1;
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &other.encode().unwrap())
            .unwrap(),
        IngressOutcome::Rejected(Refusal::Malformed)
    );
    assert_eq!(env.delivered.len(), 1);
    let m = &env.metrics;
    assert_eq!((m.duplicates, m.malformed, m.conflicts), (2, 1, 0));
}

/// A copy of a message whose source was revoked from the network after it
/// was taken is a duplicate, not `Revoked`; a new message from it is
/// refused.
#[test]
fn a_copy_from_a_source_revoked_since_is_a_duplicate() {
    use mesh_core::msg::NetRevocation;
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let alice = NodeId::from_name("alice");
    let first = data(tag, "alice", msg_id(alice, 1), b"first", 1000);
    n.deliver_net(&mut env, neighbor, &first).unwrap();
    n.net_revoked.insert(
        alice,
        NetRevocation::issue(&ModelledKey(NodeId::from_name("origin")), alice),
    );
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &first).unwrap(),
        IngressOutcome::Duplicate
    );
    assert_eq!(
        n.deliver_net(
            &mut env,
            neighbor,
            &data(tag, "alice", msg_id(alice, 2), b"new", 1000)
        )
        .unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
    assert_eq!(env.delivered.len(), 1);
}

#[test]
fn rejected_messages_never_enter_seen() {
    let (mut n, mut env, tag) = setup();
    let before = n.seen.len();
    // Unauthorized: no capability.
    let mut m =
        NetMessage::decode(&data(tag, "alice", MsgId([1; 8]), b"x", 1000), &Modelled).unwrap();
    m.cap = None;
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &m.encode().unwrap(),
    )
    .unwrap();
    // Expired: its age reached its lifetime.
    let mut m = NetMessage::decode(&data(tag, "alice", MsgId([2; 8]), b"x", 1), &Modelled).unwrap();
    m.age_ms = 1000;
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &m.encode().unwrap(),
    )
    .unwrap();
    // A join that doesn't speak for the neighbor that sent it (with a
    // valid capability, signed by its source).
    let not_neighbor = NodeId::from_name("not the neighbor");
    let mut join = NetMessage {
        id: MsgId([3; 8]),
        kind: Kind::Subscribe,
        src: not_neighbor,
        dest: Dest::Group(tag),
        hop_limit: 2,
        hops: 0,
        router_join: true,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: Some(Capability::issue(
            NodeId::from_name(ADMIN),
            1,
            not_neighbor,
            Right::Subscribe,
        )),
        cap_ref: None,
        payload: vec![0; 20],
        auth: None,
    };
    join.sign(&ModelledKey(not_neighbor));
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &join.encode().unwrap(),
    )
    .unwrap();
    // Junk revocation.
    let rev = NetMessage {
        id: MsgId([4; 8]),
        kind: Kind::Revoke,
        router_join: false,
        priority: 2,
        payload: vec![0xEE; 64],
        cap: None,
        auth: None,
        ..join.clone()
    };
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &rev.encode().unwrap(),
    )
    .unwrap();
    // Group data for a group this node is not on.
    let admin = NodeId::from_name(ADMIN);
    let other = GroupTag::derive(&mesh_core::ids::public_key(admin), 2);
    let mut m =
        NetMessage::decode(&data(other, "alice", MsgId([5; 8]), b"x", 1000), &Modelled).unwrap();
    m.cap = Some(Capability::issue(admin, 2, m.src, Right::Publish));
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &m.encode().unwrap(),
    )
    .unwrap();
    assert_eq!(n.seen.len(), before, "nothing rejected was recorded");
    let m = &env.metrics;
    assert_eq!(
        (m.unauthorized, m.expired, m.malformed, m.off_tree),
        (2, 1, 1, 1)
    );
}

#[test]
fn seen_lasts_until_local_expiry_plus_slack() {
    let (mut n, mut env, tag) = setup();
    let id = MsgId([7; 8]);
    // Lifetime 300 s, already 100 s old: 200 s left at receipt.
    let mut m = NetMessage::decode(&data(tag, "alice", id, b"x", 300), &Modelled).unwrap();
    m.age_ms = 100_000;
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &m.encode().unwrap(),
    )
    .unwrap();
    let key = MsgKey {
        src: NodeId::from_name("alice"),
        id,
    };
    let expires = env.now + 200 * SEC;
    assert_eq!(n.seen[&key].expires, expires);
    let slack = env.cfg.expiry_slack_s as Time * SEC;
    env.now = expires + slack - SEC;
    n.sweep(&mut env);
    assert!(
        n.seen.contains_key(&key),
        "kept while a copy could still be accepted"
    );
    env.now = expires + slack + SEC;
    n.sweep(&mut env);
    assert!(!n.seen.contains_key(&key), "forgotten afterwards");
}

#[test]
fn the_receivers_clock_never_refuses_a_message() {
    // Whatever this node's clock reads (just booted at 0, or decades
    // ahead), a message is judged by its own age and lifetime.
    for now in [0, 100 * SEC, 4_000_000_000 * SEC] {
        let (mut n, mut env, tag) = setup();
        env.now = now;
        let mut m =
            NetMessage::decode(&data(tag, "alice", MsgId([6; 8]), b"x", 600), &Modelled).unwrap();
        m.age_ms = 599_999;
        n.deliver_net(
            &mut env,
            NodeId::from_name("neighbor"),
            &m.encode().unwrap(),
        )
        .unwrap();
        assert_eq!(env.delivered.len(), 1, "now = {now}");
        assert_eq!((env.metrics.expired, env.metrics.bad_lifetime), (0, 0));
    }
}

#[test]
fn revocation_resend_with_later_expiry_is_a_duplicate() {
    use mesh_core::msg::Revocation;
    let (mut n, mut env, tag) = setup();
    let admin = NodeId::from_name(ADMIN);
    let r = Revocation::issue_with(
        &ModelledKey(admin),
        1,
        NodeId::from_name("bob"),
        &[Right::Publish],
        1,
    );
    let mk = |src: &str, id: u8, lifetime_s| {
        let mut m = NetMessage {
            id: MsgId([id; 8]),
            kind: Kind::Revoke,
            src: NodeId::from_name(src),
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s,
            priority: 2,
            cap: None,
            cap_ref: None,
            payload: r.encode(),
            auth: None,
        };
        m.sign(&ModelledKey(m.src));
        m
    };
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &mk("r1", 1, 1000).encode().unwrap(),
    )
    .unwrap();
    // Another router re-sends the same record, with its own lifetime.
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &mk("r2", 2, 2000).encode().unwrap(),
    )
    .unwrap();
    assert_eq!((env.metrics.duplicates, env.metrics.conflicts), (1, 0));
    assert_eq!(env.metrics.revocations_applied, 1);
    // Dedup state lasts as long as the latest copy could arrive.
    let later = env.now + 2000 * SEC;
    assert!(
        n.seen.values().any(|s| s.expires == later),
        "later expiry kept"
    );
}

/// A revocation's dedup entry stands for holding its record. A record that
/// changes nothing leaves none, and a newer one takes the place of the one
/// it replaces, so neither a neighbor resending stale records nor an admin
/// issuing version after version grows dedup state past the records held.
#[test]
fn revocation_dedup_entries_never_outnumber_the_records_held() {
    use mesh_core::msg::Revocation;
    let (mut n, mut env, tag) = setup();
    let admin = NodeId::from_name(ADMIN);
    let neighbor = NodeId::from_name("neighbor");
    let mut next_id = 0u8;
    let mut send = |n: &mut NetNode, env: &mut TestEnv, subject: &str, rights: &[Right], v| {
        next_id += 1;
        let r = Revocation::issue_with(
            &ModelledKey(admin),
            1,
            NodeId::from_name(subject),
            rights,
            v,
        );
        let mut m = NetMessage {
            id: MsgId([next_id; 8]),
            kind: Kind::Revoke,
            src: NodeId::from_name("relay"),
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 7 * 86_400,
            priority: 2,
            cap: None,
            cap_ref: None,
            payload: r.encode(),
            auth: None,
        };
        m.sign(&ModelledKey(m.src));
        n.deliver_net(env, neighbor, &m.encode().unwrap()).unwrap()
    };
    let base = n.seen.len();

    assert_eq!(
        send(&mut n, &mut env, "bob", &[Right::Publish], 5),
        IngressOutcome::Accepted
    );
    assert_eq!(n.seen.len(), base + 1, "the held record's entry");

    // Stale records: taken, nothing changes, nothing is recorded.
    for v in 1..5 {
        assert_eq!(
            send(&mut n, &mut env, "bob", &[Right::Publish], v),
            IngressOutcome::Accepted
        );
    }
    assert_eq!(env.metrics.revocations_applied, 1);
    assert_eq!(n.seen.len(), base + 1, "stale records leave no entry");

    // Newer records: each replaces the last, entry and all.
    for v in 6..40 {
        send(&mut n, &mut env, "bob", &[Right::Publish], v);
    }
    assert_eq!(env.metrics.revocations_applied, 35);
    assert_eq!(n.seen.len(), base + 1, "one entry for the one record held");

    // The held record itself, sent again, is still a duplicate.
    let dups = env.metrics.duplicates;
    assert_eq!(
        send(&mut n, &mut env, "bob", &[Right::Publish], 39),
        IngressOutcome::Duplicate
    );
    assert_eq!(env.metrics.duplicates, dups + 1);

    // A record replaced under one right only is still held under the
    // other, and keeps its entry until that goes too.
    send(
        &mut n,
        &mut env,
        "carol",
        &[Right::Subscribe, Right::Publish],
        1,
    );
    send(&mut n, &mut env, "carol", &[Right::Publish], 2);
    assert_eq!(n.seen.len(), base + 3, "both of carol's records are held");
    send(&mut n, &mut env, "carol", &[Right::Subscribe], 2);
    assert_eq!(n.seen.len(), base + 3, "the first is replaced under both");

    // An entry lapses while its record is still held. The record sent
    // again changes nothing, and its entry is recorded again; an older one
    // still leaves none.
    let slack = env.cfg.expiry_slack_s as Time * SEC;
    env.now += 7 * 86_400 * SEC + slack + SEC;
    n.sweep(&mut env);
    let lapsed = n.seen.len();
    let applied = env.metrics.revocations_applied;
    assert_eq!(
        send(&mut n, &mut env, "bob", &[Right::Publish], 39),
        IngressOutcome::Accepted
    );
    assert_eq!(n.seen.len(), lapsed + 1, "the held record's entry is back");
    assert_eq!(
        send(&mut n, &mut env, "bob", &[Right::Publish], 39),
        IngressOutcome::Duplicate
    );
    send(&mut n, &mut env, "bob", &[Right::Publish], 38);
    assert_eq!(n.seen.len(), lapsed + 1);
    assert_eq!(env.metrics.revocations_applied, applied);
}

/// A duplicate skips the checks but not the lifetime bound: a record's
/// resend carries an outer lifetime of its own, and one beyond the bound
/// doesn't extend the dedup horizon (spec/net.md, Receiving, step 1).
#[test]
fn a_duplicate_record_beyond_the_lifetime_bound_extends_nothing() {
    use mesh_core::msg::Revocation;
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let r = Revocation::issue_with(
        &ModelledKey(NodeId::from_name(ADMIN)),
        1,
        NodeId::from_name("bob"),
        &[Right::Publish],
        1,
    );
    let mut m = NetMessage {
        id: MsgId([1; 8]),
        kind: Kind::Revoke,
        src: NodeId::from_name("r1"),
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 1000,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    m.sign(&ModelledKey(m.src));
    n.deliver_net(&mut env, neighbor, &m.encode().unwrap())
        .unwrap();
    let before: Vec<Time> = n.seen.values().map(|s| s.expires).collect();
    // The same record, unsigned, with a lifetime past the bound.
    m.lifetime_s = u32::MAX;
    m.auth = None;
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &m.encode().unwrap())
            .unwrap(),
        IngressOutcome::Duplicate
    );
    let after: Vec<Time> = n.seen.values().map(|s| s.expires).collect();
    assert_eq!(before, after, "the horizon stays within the bound");
}

/// A revocation whose payload is another message's source fields, under
/// that message's key, is not that message's contents: it goes through
/// every step.
#[test]
fn a_record_never_matches_another_kinds_contents() {
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let alice = NodeId::from_name("alice");
    let first = data(tag, "alice", msg_id(alice, 1), b"first", 1000);
    n.deliver_net(&mut env, neighbor, &first).unwrap();
    let d = NetMessage::decode(&first, &Modelled).unwrap();
    let forged = NetMessage {
        kind: Kind::Revoke,
        priority: 2,
        cap: None,
        payload: d.source_fields(),
        auth: None,
        ..d.clone()
    };
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &forged.encode().unwrap())
            .unwrap(),
        IngressOutcome::Rejected(Refusal::Malformed)
    );
    assert_eq!(env.metrics.duplicates, 0);
}

#[test]
fn lifetime_beyond_the_bound_is_refused() {
    let (mut n, mut env, tag) = setup();
    let before = n.seen.len();
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &data(tag, "alice", MsgId([8; 8]), b"x", u32::MAX),
    )
    .unwrap();
    assert_eq!(
        n.seen.len(),
        before,
        "a sender can't pin dedup state forever"
    );
    assert_eq!(env.metrics.bad_lifetime, 1);
    assert!(env.delivered.is_empty());
    // Exactly at the bound is still accepted.
    let bound = env.cfg.max_lifetime_s;
    n.deliver_net(
        &mut env,
        NodeId::from_name("neighbor"),
        &data(tag, "alice", MsgId([9; 8]), b"y", bound as u32),
    )
    .unwrap();
    assert_eq!(env.delivered.len(), 1);
    assert_eq!(env.metrics.bad_lifetime, 1);
}

/// Kinds with a fixed 60 s lifetime (hop-local control, seqno requests)
/// are refused above it, so none can pin a dedup row for the 7-day bound
/// (spec/net.md, Receiving, step 4).
#[test]
fn fixed_lifetime_kinds_are_refused_above_60_s() {
    use mesh_core::node::{HOP_LOCAL_LIFETIME_S, SYNC};
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let msg = |kind: Kind, dest: Dest, priority: u8, lifetime_s: u32| {
        let mut m = NetMessage {
            id: msg_id(
                neighbor,
                u64::from(kind as u8) << 32 | u64::from(lifetime_s),
            ),
            kind,
            src: neighbor,
            dest,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s,
            priority,
            // A join can't be encoded without one.
            cap: (kind == Kind::Subscribe).then(|| {
                Capability::issue(NodeId::from_name(ADMIN), 1, neighbor, Right::Subscribe)
            }),
            cap_ref: None,
            payload: Vec::new(),
            auth: None,
        };
        m.sign(&ModelledKey(neighbor));
        m.encode().unwrap()
    };
    let far = Dest::Node(NodeId::from_name("far"));
    let fixed = [
        (Kind::Subscribe, Dest::Group(tag), 1),
        (Kind::Prune, Dest::Group(tag), 1),
        (Kind::Revoke, Dest::Group(tag), SYNC),
        (Kind::LinkHello, Dest::Neighbors, 1),
        (Kind::Withdraw, Dest::Neighbors, 1),
        (Kind::SeqnoRequest, far, 1),
    ];
    for (kind, dest, priority) in fixed {
        let over = msg(kind, dest, priority, HOP_LOCAL_LIFETIME_S + 1);
        let o = n.deliver_net(&mut env, neighbor, &over).unwrap();
        assert_eq!(
            o,
            IngressOutcome::Rejected(Refusal::LifetimeTooLong),
            "{kind:?}"
        );
        let at = msg(kind, dest, priority, HOP_LOCAL_LIFETIME_S);
        let o = n.deliver_net(&mut env, neighbor, &at).unwrap();
        assert_ne!(
            o,
            IngressOutcome::Rejected(Refusal::LifetimeTooLong),
            "{kind:?}"
        );
    }
    // A revocation crossing the tree carries the data lifetime.
    let plain = msg(Kind::Revoke, Dest::Group(tag), 2, 3600);
    let o = n.deliver_net(&mut env, neighbor, &plain).unwrap();
    assert_ne!(o, IngressOutcome::Rejected(Refusal::LifetimeTooLong));
}

/// spec/net.md, Receiving, step 6: an announce goes to the route table
/// and never to the dedup state, so it changes no row; one whose payload
/// doesn't decode is refused. A seqno request is checked like any message.
#[test]
fn an_announce_changes_no_row_and_bad_payloads_are_refused() {
    let (mut n, mut env, _) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let mut announce = NetMessage {
        id: MsgId([1; 8]),
        kind: Kind::Announce,
        src: neighbor,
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
            seq: 1,
            addr: None,
            services: Vec::new(),
            gateway_cred: None,
            metric: 0,
        }
        .encode()
        .unwrap(),
        auth: None,
    };
    announce.sign(&ModelledKey(neighbor));
    let rows = n.rows();
    let o = n
        .deliver_net(&mut env, neighbor, &announce.encode().unwrap())
        .unwrap();
    assert_eq!(o, IngressOutcome::Accepted);
    assert_eq!(n.rows(), rows, "an announce changes no row");
    assert!(n.seen.is_empty());
    let mut bad = NetMessage {
        id: MsgId([2; 8]),
        payload: vec![0; 3],
        ..announce.clone()
    };
    bad.sign(&ModelledKey(neighbor));
    let o = n
        .deliver_net(&mut env, neighbor, &bad.encode().unwrap())
        .unwrap();
    assert_eq!(o, IngressOutcome::Rejected(Refusal::Malformed));
    let mut too_long = NetMessage {
        id: MsgId([3; 8]),
        lifetime_s: 86_401,
        ..announce.clone()
    };
    too_long.sign(&ModelledKey(neighbor));
    let o = n
        .deliver_net(&mut env, neighbor, &too_long.encode().unwrap())
        .unwrap();
    assert_eq!(o, IngressOutcome::Rejected(Refusal::LifetimeTooLong));
    let mut seqno = NetMessage {
        id: MsgId([4; 8]),
        kind: Kind::SeqnoRequest,
        dest: Dest::Node(NodeId::from_name("far")),
        lifetime_s: 60,
        payload: vec![1, 0, 0, 0, 1],
        ..announce
    };
    seqno.sign(&ModelledKey(neighbor));
    let o = n
        .deliver_net(&mut env, neighbor, &seqno.encode().unwrap())
        .unwrap();
    assert_eq!(o, IngressOutcome::Rejected(Refusal::Malformed));
    assert_eq!(n.rows(), rows);
    assert!(env.sent.is_empty());
}

/// The keys whose signatures `env` verified since the last call.
fn verified_by(env: &TestEnv) -> Vec<NodeId> {
    let keys = std::mem::take(&mut *env.crypto.0.borrow_mut());
    keys.iter().map(|k| Modelled.node_id_of(k)).collect()
}

/// A capability already verified and cached is not verified again: a
/// second message carrying the same one costs only its source signature.
#[test]
fn a_cached_capability_is_not_verified_again() {
    let (mut n, mut env, tag) = setup();
    let (admin, alice) = (NodeId::from_name(ADMIN), NodeId::from_name("alice"));
    let neighbor = NodeId::from_name("neighbor");
    verified_by(&env);
    let first = data(tag, "alice", MsgId([1; 8]), b"1", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &first).unwrap(),
        IngressOutcome::Accepted
    );
    let v = verified_by(&env);
    assert!(
        v.contains(&admin),
        "first copy: capability verified ({v:?})"
    );
    let second = data(tag, "alice", MsgId([2; 8]), b"2", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &second).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(verified_by(&env), vec![alice], "only the source signature");
    // A capability for the same holder whose bytes differ (another
    // version) is verified in full.
    let mut m =
        NetMessage::decode(&data(tag, "alice", MsgId([3; 8]), b"3", 1000), &Modelled).unwrap();
    m.cap = Some(Capability::issue_with(
        &ModelledKey(admin),
        1,
        alice,
        Right::Publish,
        2,
    ));
    m.sign(&ModelledKey(alice));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &m.encode().unwrap())
            .unwrap(),
        IngressOutcome::Accepted
    );
    assert!(verified_by(&env).contains(&admin), "new bytes: verified");
    // So is one with the cached one's fields under a forged signature,
    // and it is refused.
    let mut m =
        NetMessage::decode(&data(tag, "alice", MsgId([4; 8]), b"4", 1000), &Modelled).unwrap();
    m.cap.as_mut().unwrap().sig[0] ^= 1;
    m.sign(&ModelledKey(alice));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &m.encode().unwrap())
            .unwrap(),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
    assert!(verified_by(&env).contains(&admin), "forged: verified");
}

/// Skipping the signature of a cached capability skips nothing else: a
/// revoked one is still refused, and so is one carried by a source that
/// doesn't hold it (by value or by reference).
#[test]
fn a_cached_capability_is_still_bound_and_revocable() {
    use mesh_core::msg::Revocation;
    let (mut n, mut env, tag) = setup();
    let (admin, bob) = (NodeId::from_name(ADMIN), NodeId::from_name("bob"));
    let neighbor = NodeId::from_name("neighbor");
    let first = data(tag, "bob", MsgId([1; 8]), b"1", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &first).unwrap(),
        IngressOutcome::Accepted
    );
    let bobs = NetMessage::decode(&first, &Modelled).unwrap().cap.unwrap();
    assert!(n.verified.contains_key(&bobs.reference()), "cached");
    // Carol carries bob's capability, by value and by reference.
    for by_ref in [false, true] {
        let mut m =
            NetMessage::decode(&data(tag, "carol", MsgId([2; 8]), b"c", 1000), &Modelled).unwrap();
        if by_ref {
            m.cap = None;
            m.cap_ref = Some(bobs.reference());
        } else {
            m.cap = Some(bobs.clone());
        }
        m.sign(&ModelledKey(m.src));
        assert_eq!(
            n.deliver_net(&mut env, neighbor, &m.encode().unwrap())
                .unwrap(),
            IngressOutcome::Rejected(Refusal::Unauthorized),
            "by reference: {by_ref}"
        );
    }
    // Bob's capability is revoked.
    let r = Revocation::issue_with(&ModelledKey(admin), 1, bob, &[Right::Publish], 1);
    let mut rev = NetMessage {
        id: MsgId([9; 8]),
        kind: Kind::Revoke,
        src: admin,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 1000,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    rev.sign(&ModelledKey(admin));
    n.deliver_net(&mut env, neighbor, &rev.encode().unwrap())
        .unwrap();
    assert_eq!(env.metrics.revocations_applied, 1);
    let again = data(tag, "bob", MsgId([3; 8]), b"3", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &again).unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
    // By reference too. The revocation dropped the voided capability
    // from the cache, so its reference is unknown, and the full resend
    // that asks for is refused as revoked and caches nothing.
    let by_ref = |id: u8| {
        let mut m =
            NetMessage::decode(&data(tag, "bob", MsgId([id; 8]), b"r", 1000), &Modelled).unwrap();
        m.cap = None;
        m.cap_ref = Some(bobs.reference());
        m.sign(&ModelledKey(bob));
        m.encode().unwrap()
    };
    assert!(!n.verified.contains_key(&bobs.reference()), "dropped");
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &by_ref(4)).unwrap(),
        IngressOutcome::Rejected(Refusal::UnknownCapRef)
    );
    let full = data(tag, "bob", MsgId([4; 8]), b"r", 1000);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &full).unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
    assert!(!n.verified.contains_key(&bobs.reference()), "not cached");
    // While it is still cached (a retained copy names it), its
    // reference is refused as revoked.
    n.verified.insert(bobs.reference(), bobs.clone());
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &by_ref(5)).unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
}

/// Only a capability that was judged is cached: a forged one carried on
/// a message that needs none (unicast data to this node) is not, so group
/// data carrying it later is still refused.
#[test]
fn a_capability_on_a_message_that_needs_none_is_not_cached() {
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let mut forged =
        NetMessage::decode(&data(tag, "eve", MsgId([1; 8]), b"g", 1000), &Modelled).unwrap();
    forged.cap.as_mut().unwrap().sig = [0; 64];
    let cap = forged.cap.clone().unwrap();
    let mut unicast = forged.clone();
    unicast.dest = Dest::Node(n.id);
    unicast.sign(&ModelledKey(unicast.src));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &unicast.encode().unwrap())
            .unwrap(),
        IngressOutcome::Accepted
    );
    assert!(!n.verified.contains_key(&cap.reference()), "not cached");
    forged.id = MsgId([2; 8]);
    forged.sign(&ModelledKey(forged.src));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &forged.encode().unwrap())
            .unwrap(),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
}

#[test]
fn net_v5_compact_ref_flags_and_ingress_checks() {
    let (mut n, mut env, tag) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let alice = NodeId::from_name("alice");
    let bob = NodeId::from_name("bob");

    // 1. Decoder & encoder flag invariants:
    //    - reserved dest_mode == 3 -> refused.
    let mut b = data(tag, "alice", MsgId([1; 8]), b"hi", 1000);
    b[1] = (b[1] & !0x03) | 0x03;
    assert!(
        NetMessage::decode(&b, &Modelled).is_err(),
        "reserved dest_mode 3 must fail decode"
    );

    //    - priority > 3 -> refused by encode().
    let mut over_prio =
        NetMessage::decode(&data(tag, "alice", MsgId([2; 8]), b"hi", 1000), &Modelled).unwrap();
    over_prio.priority = 4;
    assert!(over_prio.encode().is_err(), "priority > 3 must fail encode");

    //    - CompactRef (0x0c) without F_AUTH (0x10) -> refused.
    let mut b = data(tag, "alice", MsgId([2; 8]), b"hi", 1000);
    b[1] = (b[1] | 0x0c) & !0x10;
    assert!(
        NetMessage::decode(&b, &Modelled).is_err(),
        "CompactRef without F_AUTH must fail decode"
    );

    //    - CompactRef with dest_mode != Group -> refused.
    let mut b = data(tag, "alice", MsgId([2; 8]), b"hi", 1000);
    b[1] = (b[1] & !0x03) | 0x0c; // dest_mode = Node (0), cap_mode = CompactRef
    assert!(
        NetMessage::decode(&b, &Modelled).is_err(),
        "CompactRef with non-Group dest must fail decode"
    );

    //    - CompactRef with F_ROUTER_JOIN (0x20) -> refused by encode_without_pub & decode.
    let sub_cap = Capability::issue(NodeId::from_name(ADMIN), 1, neighbor, Right::Subscribe);
    let mut rj = NetMessage {
        id: MsgId([3; 8]),
        kind: Kind::Subscribe,
        src: neighbor,
        dest: Dest::Group(tag),
        hop_limit: 2,
        hops: 0,
        router_join: true,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: None,
        cap_ref: Some(sub_cap.reference()),
        payload: vec![0; 20],
        auth: None,
    };
    rj.sign(&ModelledKey(neighbor));
    assert!(rj.encode_without_pub().is_err());
    let mut non_rj = rj.clone();
    non_rj.router_join = false;
    let mut crafted = non_rj.encode_without_pub().unwrap();
    crafted[1] |= 0x20; // F_ROUTER_JOIN
    assert!(
        NetMessage::decode(&crafted, &Modelled).is_err(),
        "CompactRef with F_ROUTER_JOIN must fail decode"
    );

    //    - Truncated CompactRef (below header + sig) -> refused.
    let short_compact = non_rj.encode_without_pub().unwrap();
    assert!(
        NetMessage::decode(&short_compact[..20 + 8 + 63], &Modelled).is_err(),
        "truncated CompactRef must fail decode"
    );

    // 2. router_join with full cap NEVER populates verified_pubs (holder != neighbor).
    let mut rj_full = NetMessage {
        id: MsgId([4; 8]),
        kind: Kind::Subscribe,
        src: neighbor,
        dest: Dest::Group(tag),
        hop_limit: 2,
        hops: 0,
        router_join: true,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: Some(Capability::issue(
            NodeId::from_name(ADMIN),
            1,
            alice,
            Right::Subscribe,
        )),
        cap_ref: None,
        payload: vec![0; 20],
        auth: None,
    };
    rj_full.sign(&ModelledKey(neighbor));
    let rj_ref = rj_full.cap.as_ref().unwrap().reference();
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &rj_full.encode().unwrap())
            .unwrap(),
        IngressOutcome::Accepted
    );
    assert!(n.verified.contains_key(&rj_ref));
    assert!(
        !n.verified_pubs.contains_key(&rj_ref),
        "router_join must not cache neighbor's pub under member's cap_ref"
    );

    // 3. Ingress refuses CompactRef BEFORE touching `seen` when verified_pubs lacks the ref
    //    (even if `verified` has `cap`!), never poisoning `seen` with sentinel NodeId([0; 16]).
    let full = data(tag, "alice", MsgId([5; 8]), b"seed", 1000);
    let alice_cap = NetMessage::decode(&full, &Modelled).unwrap().cap.unwrap();
    let alice_ref = alice_cap.reference();
    n.verified.insert(alice_ref, alice_cap.clone());
    assert!(!n.verified_pubs.contains_key(&alice_ref));

    let make_compact = |src: NodeId, id: u8, cap_ref: [u8; 8], signer: NodeId| {
        let mut m = NetMessage {
            id: MsgId([id; 8]),
            kind: Kind::Data,
            src,
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 1000,
            priority: 0,
            cap: None,
            cap_ref: Some(cap_ref),
            payload: b"compact".to_vec(),
            auth: None,
        };
        m.sign(&ModelledKey(signer));
        m.encode_without_pub().unwrap()
    };

    let seen_before = n.seen.len();
    let compact_missing = make_compact(alice, 6, alice_ref, alice);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &compact_missing).unwrap(),
        IngressOutcome::Rejected(Refusal::UnknownCapRef)
    );
    assert_eq!(n.seen.len(), seen_before, "miss must not touch seen");
    assert!(
        !n.seen.keys().any(|k| k.src == NodeId([0; 16])),
        "seen must never contain sentinel zero src"
    );

    // Deliver full message to populate verified_pubs for alice_ref.
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &full).unwrap(),
        IngressOutcome::Accepted
    );
    assert!(n.verified_pubs.contains_key(&alice_ref));

    // Forged signature under alice's cap_ref (signed by bob) -> Malformed (hydrates alice's pub,
    // fails Ed25519 verification, enters nothing in seen).
    let compact_bad_sig = make_compact(alice, 8, alice_ref, bob);
    let seen_before_bad = n.seen.len();
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &compact_bad_sig).unwrap(),
        IngressOutcome::Rejected(Refusal::Malformed)
    );
    assert_eq!(n.seen.len(), seen_before_bad);

    // Genuine CompactRef message from alice -> Accepted (and duplicate is detected cleanly!).
    let compact_ok = make_compact(alice, 9, alice_ref, alice);
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &compact_ok).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &compact_ok).unwrap(),
        IngressOutcome::Duplicate
    );
}

#[test]
fn withdraw_checks_source_and_deduplicates_replay() {
    use mesh_core::msg::WithdrawBatch;

    let (mut n, mut env, _) = setup();
    let neighbor = NodeId::from_name("neighbor");
    let impostor = NodeId::from_name("impostor");
    let origin = NodeId::from_name("origin");
    n.announce(&mut env).unwrap();
    n.path_up(&mut env, neighbor, (0, 1), 1).unwrap();
    n.neighbor_changed(&mut env, neighbor).unwrap();

    // First give `n` a route to `origin` via `neighbor` at seq 1.
    let mut ann = NetMessage {
        id: MsgId([10; 8]),
        kind: Kind::Announce,
        src: origin,
        dest: Dest::Neighbors,
        hop_limit: 16,
        hops: 1,
        router_join: false,
        age_ms: 0,
        lifetime_s: 600,
        priority: 1,
        cap: None,
        cap_ref: None,
        payload: Announce {
            seq: 1,
            addr: None,
            services: Vec::new(),
            gateway_cred: None,
            metric: 1,
        }
        .encode()
        .unwrap(),
        auth: None,
    };
    ann.sign(&ModelledKey(origin));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &ann.encode().unwrap())
            .unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(n.routes.get(&origin).copied(), Some(neighbor));

    // 1. A Withdraw whose m.src != from is refused as Unauthorized and changes nothing.
    let mut forged_w = NetMessage {
        id: MsgId([11; 8]),
        kind: Kind::Withdraw,
        src: impostor,
        dest: Dest::Neighbors,
        hop_limit: 1,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 1,
        cap: None,
        cap_ref: None,
        payload: WithdrawBatch {
            entries: vec![(origin, 1)],
        }
        .encode()
        .unwrap(),
        auth: None,
    };
    forged_w.sign(&ModelledKey(impostor));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &forged_w.encode().unwrap())
            .unwrap(),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
    assert_eq!(n.routes.get(&origin).copied(), Some(neighbor));

    // 2. Valid Withdraw from `neighbor` retracts the route and enters `seen`.
    let mut good_w = NetMessage {
        id: MsgId([12; 8]),
        src: neighbor,
        ..forged_w
    };
    good_w.sign(&ModelledKey(neighbor));
    let good_bytes = good_w.encode().unwrap();
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &good_bytes).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(n.routes.get(&origin).copied(), None);

    // 3. Neighbor regains the route at the SAME seq 1 (via a fresh Announce),
    //    then a replayer replays `good_bytes`: must be dropped as Duplicate,
    //    leaving the regained route intact!
    let mut regain = ann.clone();
    regain.id = MsgId([13; 8]);
    regain.sign(&ModelledKey(origin));
    assert_eq!(
        n.deliver_net(&mut env, neighbor, &regain.encode().unwrap())
            .unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(n.routes.get(&origin).copied(), Some(neighbor));

    assert_eq!(
        n.deliver_net(&mut env, neighbor, &good_bytes).unwrap(),
        IngressOutcome::Duplicate
    );
    assert_eq!(
        n.routes.get(&origin).copied(),
        Some(neighbor),
        "replayed Withdraw must not clobber regained route"
    );
}
