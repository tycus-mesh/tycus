//! R11: the network never reads an application's payload, and routing
//! travels in its own message kind, the announce, which no application
//! sees.
//!
//! Before, routing information travelled as unicast data whose payload
//! began with byte 5, and a relay took unicast only when its payload began
//! with a chat envelope type. Any delivery beginning with 5 was swallowed,
//! and no application but chat could use unicast.

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use common::fake::Fake;
use common::{Cluster, message};
use identity::NodeKey;
use mesh_core::msg::{Announce, Dest, Kind, NetMessage, Right};
use mesh_core::{GroupTag, NodeId, Refusal, msg_id};
use node::app::AppDelivery;
use node::hop::HopReply;

/// Everything `name`'s inbox yields within `wait`, acknowledged.
fn drain(c: &Cluster, name: &str, wait: Duration) -> Vec<AppDelivery> {
    let mut cl = c.client(name);
    let mut out = Vec::new();
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if let Some(d) = cl.next(Duration::from_millis(300)).unwrap() {
            cl.ack(d.src, d.msg_id).unwrap();
            out.push(d);
        }
    }
    out
}

#[test]
fn any_payload_reaches_the_inbox_exactly_once_by_group_and_by_unicast() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "bob"],
        &[("alice", "ra"), ("ra", "bob")],
        "cachedref",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for who in ["alice", "bob"] {
        c.client(who)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(who, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while common::status(&c, "ra").trees != 1 {
        assert!(Instant::now() < deadline, "ra never built the tree");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));

    let bob = c.nodes[c.idx("bob")].id;
    // 5 was the presence marker; 1 to 4 are chat's envelope types; 9 and
    // an empty payload are neither.
    let group: Vec<Vec<u8>> = vec![b"\x05group".to_vec(), b"\x09group".to_vec()];
    let unicast: Vec<Vec<u8>> = vec![
        b"\x05unicast".to_vec(),
        b"\x09unicast".to_vec(),
        b"\x04unicast".to_vec(),
        Vec::new(),
    ];
    let mut alice = c.client("alice");
    for p in &group {
        alice.send(tag, p.clone()).unwrap();
    }
    // Across the relay ra: alice and bob are not neighbors.
    for p in &unicast {
        alice.send_to(bob, p.clone(), None).unwrap();
    }

    let got = drain(&c, "bob", Duration::from_secs(8));
    let mut by_payload: BTreeMap<Vec<u8>, Vec<Option<GroupTag>>> = BTreeMap::new();
    for d in &got {
        by_payload
            .entry(d.payload.clone())
            .or_default()
            .push(d.group);
    }
    for p in &group {
        assert_eq!(
            by_payload.remove(p),
            Some(vec![Some(tag)]),
            "group payload {p:?}: once, marked with its group"
        );
    }
    for p in &unicast {
        assert_eq!(
            by_payload.remove(p),
            Some(vec![None]),
            "unicast payload {p:?}: once, marked as unicast"
        );
    }
    assert!(by_payload.is_empty(), "unexpected: {by_payload:?}");
    // The relay is not a member and not the destination: it delivered
    // nothing to its own application.
    assert!(drain(&c, "ra", Duration::from_secs(1)).is_empty());
}

#[test]
fn unsubscribing_discards_the_groups_undelivered_messages_and_leaves_the_tree() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "bob"],
        &[("alice", "ra"), ("ra", "bob")],
        "cachedref",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for who in ["alice", "bob"] {
        c.client(who)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(who, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    let wait = |what: &str, f: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait("ra's tree", &|| common::status(&c, "ra").trees == 1);
    std::thread::sleep(Duration::from_secs(1));
    let bob = c.nodes[c.idx("bob")].id;
    let mut alice = c.client("alice");
    alice.send(tag, b"group 1".to_vec()).unwrap();
    alice.send(tag, b"group 2".to_vec()).unwrap();
    alice.send_to(bob, b"unicast".to_vec(), None).unwrap();
    let inbox = |name: &str| {
        c.client(name)
            .status_with_rows()
            .unwrap()
            .storage
            .table_rows
            .unwrap()
            .get("inbox")
            .copied()
            .unwrap_or(0)
    };
    wait("all three in bob's inbox", &|| inbox("bob") == 3);
    // None read yet: bob leaves the group, its two are discarded, the
    // unicast stays. bob relays for nobody, so it leaves the tree.
    c.client("bob").unsubscribe(tag).unwrap();
    let got = drain(&c, "bob", Duration::from_secs(2));
    let payloads: Vec<&[u8]> = got.iter().map(|d| d.payload.as_slice()).collect();
    assert_eq!(payloads, [b"unicast".as_slice()]);
    assert_eq!(common::status(&c, "bob").trees, 0);
    // Nothing published after reaches bob's inbox.
    alice.send(tag, b"group 3".to_vec()).unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(drain(&c, "bob", Duration::from_secs(1)).is_empty());
}

/// Applications are named (spec/app.md §3, §5): group deliveries go to the
/// application that subscribed, unicast to the configured receiver, and
/// mailbox messages are the node's (`Stored` only from a listed mailbox).
/// Each application reads and acknowledges only its own, owns its groups,
/// has its own idempotency keys, and has its own inbox bound.
#[test]
fn each_application_has_its_own_inbox_groups_and_keys() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "bob"],
        &[("alice", "ra"), ("ra", "bob")],
        "cachedref",
        "unicast_receiver uni\nmax_inbox 600\n",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    let alice_id = c.nodes[c.idx("alice")].id;
    let bob = c.nodes[c.idx("bob")].id;
    let sock = common::data_dir(&c, "bob").join("app.sock");
    let app = |name: &str| node::app::Client::connect(&sock, name).unwrap();
    // alice is the group's only listed mailbox.
    app("grp")
        .subscribe(
            tag,
            roots.clone(),
            Some(c.cap("bob", Right::Subscribe, 1)),
            vec![alice_id],
        )
        .unwrap();
    c.client("alice")
        .subscribe(
            tag,
            roots.clone(),
            Some(c.cap("alice", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    // One group, one application.
    let e = app("uni")
        .subscribe(
            tag,
            roots.clone(),
            Some(c.cap("bob", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("subscribed by application"),
        "{e:#}"
    );
    assert!(app("uni").unsubscribe(tag).is_err());
    let deadline = Instant::now() + Duration::from_secs(10);
    while common::status(&c, "ra").trees != 1 {
        assert!(Instant::now() < deadline, "ra never built the tree");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(1));

    let stored = |t: GroupTag| {
        let mut p = vec![0x13];
        p.extend_from_slice(&t.0);
        p.extend_from_slice(&alice_id.0);
        p.extend_from_slice(&[1; 8]);
        p
    };
    let mut alice = c.client("alice");
    alice.send(tag, b"g1".to_vec()).unwrap();
    alice.send_to(bob, b"u1".to_vec(), None).unwrap();
    alice.send_to(bob, stored(tag), None).unwrap();
    alice.send_to(bob, stored(GroupTag([9; 16])), None).unwrap();
    alice.send_to(bob, b"\x11pull".to_vec(), None).unwrap();

    let next = |name: &str| app(name).next(Duration::from_secs(5)).unwrap();
    let first = next("grp").expect("a group delivery");
    // Another application's delivery is not to be acknowledged by it.
    assert!(app("uni").ack(first.src, first.msg_id).is_err());
    let mut grp = app("grp");
    let mut got = Vec::new();
    let mut d = Some(first);
    while let Some(x) = d {
        grp.ack(x.src, x.msg_id).unwrap();
        got.push(x.payload);
        d = grp.next(Duration::from_secs(2)).unwrap();
    }
    got.sort();
    assert_eq!(
        got,
        [stored(tag), b"g1".to_vec()],
        "its group and its Stored"
    );
    let u = next("uni").expect("the unicast");
    assert_eq!(u.payload, b"u1");
    assert_eq!(u.group, None);
    // Nothing for an application that took no part.
    assert!(
        app("test")
            .next(Duration::from_millis(500))
            .unwrap()
            .is_none()
    );
    let dropped = common::status(&c, "bob").dropped;
    assert_eq!(dropped.get("mailbox"), Some(&1), "{dropped:?}");
    assert_eq!(dropped.get("stored_unknown_group"), Some(&1), "{dropped:?}");

    // u1 costs 130 bytes and the next unicast costs 227. Together they
    // exceed Alice's 300-byte share of uni, while grp can take group data.
    alice.send_to(bob, vec![7; 99], None).unwrap();
    alice.send(tag, b"g2".to_vec()).unwrap();
    let g2 = next("grp").expect("group data flows");
    assert_eq!(g2.payload, b"g2");
    app("grp").ack(g2.src, g2.msg_id).unwrap();
    common::wait_until(
        "unicast gets inbox backpressure",
        Duration::from_secs(10),
        || {
            common::status(&c, "bob")
                .hops
                .answered
                .contains_key("inbox_full")
        },
    );
    let mut uni = app("uni");
    assert_eq!(uni.next(Duration::ZERO).unwrap().unwrap().payload, b"u1");
    uni.ack(u.src, u.msg_id).unwrap();
    let big = uni
        .next(Duration::from_secs(20))
        .unwrap()
        .expect("taken once room is made");
    assert_eq!(big.payload, vec![7; 99]);

    // Idempotency keys are per application; a repeat says how long is left.
    let key = [5; 16];
    let a = alice.send_idem(tag, b"once".to_vec(), Some(key)).unwrap();
    // ttl 3600 + slack 300 (less a second if the clock ticked between).
    assert!((3899..=3900).contains(&a.expires_s), "{a:?}");
    std::thread::sleep(Duration::from_millis(1100));
    let again = alice.send_idem(tag, b"once".to_vec(), Some(key)).unwrap();
    assert_eq!(again.msg_id, a.msg_id);
    assert!(
        again.expires_s < a.expires_s && again.expires_s >= 3890,
        "{again:?}"
    );
    let sock_a = common::data_dir(&c, "alice").join("app.sock");
    let other = node::app::Client::connect(&sock_a, "other")
        .unwrap()
        .send_idem(tag, b"once".to_vec(), Some(key))
        .unwrap();
    assert_ne!(other.msg_id, a.msg_id, "another application's key");
}

/// An announce from `src` with sequence number `seq` (spec/net.md,
/// Announce), message number `n`.
fn announce(key: &NodeKey, signed: bool, src: NodeId, dest: Dest, n: u64) -> NetMessage {
    let payload = Announce {
        seq: n,
        addr: None,
        services: Vec::new(),
        gateway_cred: None,
        metric: 0,
    }
    .encode()
    .unwrap();
    with_payload(key, signed, src, dest, n, payload)
}

fn with_payload(
    key: &NodeKey,
    signed: bool,
    src: NodeId,
    dest: Dest,
    n: u64,
    payload: Vec<u8>,
) -> NetMessage {
    let mut m = message(
        key,
        false,
        Kind::Announce,
        src,
        dest,
        msg_id(src, 5_000 + n),
        None,
        payload,
        0,
        600,
    );
    m.hop_limit = 16;
    m.priority = 1;
    if signed {
        sign(key, &mut m);
    }
    m
}

fn sign(key: &NodeKey, m: &mut NetMessage) {
    use mesh_core::msg::{Signer as _, SourceAuth};
    let s = node::crypto::KeySigner(key);
    m.auth = Some(SourceAuth {
        public: s.public(),
        sig: s.sign(b"msg", &m.source_fields()),
    });
}

fn refused(r: &HopReply, why: Refusal) -> bool {
    matches!(r, HopReply::Rejected { code, .. } if *code == why as u8)
}

/// An announce goes to the route table and is passed on, never to an
/// application, and is checked as spec/net.md (Receiving, Announce) says.
#[test]
fn announces_are_signed_routed_and_never_delivered() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "fake"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let ra = c.nodes[c.idx("ra")].id;
    let routes = |name: &str| -> Vec<(NodeId, NodeId)> { common::status(&c, name).routes };

    // The neighbor's own, signed: taken, and passed on to alice, which
    // routes to the fake through ra.
    let own = announce(&fake.key, true, fake.id, Dest::Neighbors, 1);
    let r = fake.send(&c, "ra", std::slice::from_ref(&own));
    assert!(matches!(r[0], HopReply::Accepted { .. }), "{:?}", r[0]);
    common::wait_until("alice routes to the fake", Duration::from_secs(10), || {
        routes("alice").contains(&(fake.id, ra))
    });
    // Again: accepted, never a duplicate (an announce isn't in the dedup
    // state: the route table decides what is new).
    let r = fake.send(&c, "ra", &[own]);
    assert!(matches!(r[0], HopReply::Accepted { .. }), "{:?}", r[0]);
    let answered = common::status(&c, "ra").hops.answered;
    assert_eq!(answered.get("duplicate"), None, "{answered:?}");

    // Unsigned: the link's word is not enough.
    let unsigned = announce(&fake.key, false, fake.id, Dest::Neighbors, 3);
    let r = fake.send(&c, "ra", &[unsigned]);
    assert!(refused(&r[0], Refusal::Malformed), "{:?}", r[0]);

    // Addressed to a node, or published to a group.
    let addressed = announce(&fake.key, true, fake.id, Dest::Node(ra), 4);
    let r = fake.send(&c, "ra", &[addressed]);
    assert!(refused(&r[0], Refusal::NotUnicast), "{:?}", r[0]);
    let grouped = announce(&fake.key, true, fake.id, Dest::Group(c.tag()), 6);
    let r = fake.send(&c, "ra", &[grouped]);
    assert!(refused(&r[0], Refusal::Malformed), "{:?}", r[0]);

    // Claiming to live for more than a day.
    let mut long = announce(&fake.key, false, fake.id, Dest::Neighbors, 7);
    long.lifetime_s = 86_401;
    sign(&fake.key, &mut long);
    let r = fake.send(&c, "ra", &[long]);
    assert!(refused(&r[0], Refusal::LifetimeTooLong), "{:?}", r[0]);

    // A payload that doesn't decode, or a message over one LoRa frame.
    let too_many = Announce {
        seq: 1,
        addr: None,
        services: ["a", "b", "c", "d", "e", "f", "g"]
            .iter()
            .map(|c| c.repeat(16))
            .collect(),
        gateway_cred: None,
        metric: 0,
    }
    .encode()
    .unwrap();
    for (n, bad) in [
        Vec::new(),
        vec![0u8; 3],
        vec![0, 0, 0, 0, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0],
        too_many,
    ]
    .into_iter()
    .enumerate()
    {
        let m = with_payload(
            &fake.key,
            true,
            fake.id,
            Dest::Neighbors,
            10 + n as u64,
            bad,
        );
        let r = fake.send(&c, "ra", &[m]);
        assert!(refused(&r[0], Refusal::Malformed), "{:?}", r[0]);
    }

    // Nothing reached an application, at ra or beyond it.
    assert!(drain(&c, "ra", Duration::from_secs(1)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(1)).is_empty());
}
