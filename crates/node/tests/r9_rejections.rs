//! R9: hop rejection semantics. A permanent refusal ends the transfer to
//! that neighbor for good (no path offers it again, before or after a
//! restart: the scheduler's rejected row answers it); a retryable condition
//! keeps the message until it is delivered or expires; tree state that is
//! only temporarily absent never loses a message.

mod common;

use std::time::{Duration, Instant};

use common::fake::Fake;
use common::{Cluster, expect, join_payload, message, status};
use identity::NodeKey;
use mesh_core::msg::{Capability, Dest, Kind, NetMessage, Right};
use mesh_core::{Defer, GroupTag, NodeId, Refusal, msg_id};
use node::crypto::KeySigner;
use node::hop::{HopReply, HopRequest};

fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// alice (admin, publisher) — ra (root) — fake (a scripted router peer,
/// subscribed through ra). `extra`: config lines for every node.
fn with_fake(extra: &str, more: &[&str]) -> (Cluster, Fake) {
    let mut names = vec!["alice", "ra", "fake"];
    names.extend_from_slice(more);
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &names,
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        extra,
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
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
    subscribe(&c, &fake, 1);
    wait_until(
        "ra's tree has both branches",
        Duration::from_secs(10),
        || status(&c, "ra").trees == 1,
    );
    std::thread::sleep(Duration::from_secs(1));
    (c, fake)
}

/// The fake joins the group through ra (its own join: hop 0, with cap).
fn subscribe(c: &Cluster, fake: &Fake, n: u64) {
    let roots = vec![c.nodes[c.idx("ra")].id];
    let j = message(
        &fake.key,
        true,
        Kind::Subscribe,
        fake.id,
        Dest::Group(c.tag()),
        msg_id(fake.id, 1_000 + n),
        Some(c.cap("fake", Right::Subscribe, 1)),
        join_payload(&roots),
        0,
        60,
    );
    let r = fake.send(c, "ra", &[j]);
    assert!(
        matches!(r[0], HopReply::Accepted { .. }),
        "join: {:?}",
        r[0]
    );
}

fn prune(c: &Cluster, fake: &Fake, n: u64) {
    let p = message(
        &fake.key,
        true,
        Kind::Prune,
        fake.id,
        Dest::Group(c.tag()),
        msg_id(fake.id, 2_000 + n),
        None,
        Vec::new(),
        0,
        60,
    );
    let r = fake.send(c, "ra", &[p]);
    assert!(
        matches!(r[0], HopReply::Accepted { .. }),
        "prune: {:?}",
        r[0]
    );
}

fn publish(c: &Cluster, payload: &[u8]) -> mesh_core::MsgId {
    c.client("alice")
        .send(c.tag(), payload.to_vec())
        .unwrap()
        .msg_id
}

fn alice(c: &Cluster) -> NodeId {
    c.nodes[c.idx("alice")].id
}

#[test]
fn a_permanent_refusal_is_offered_exactly_once() {
    let (mut c, fake) = with_fake("", &[]);
    fake.script(|m, _| {
        let id = m.id.0;
        Some(match m.payload.as_slice() {
            b"refuse-unauthorized" => HopReply::rejected(id, Refusal::Unauthorized, ""),
            b"refuse-malformed" => HopReply::rejected(id, Refusal::Malformed, ""),
            b"refuse-revoked" => HopReply::rejected(id, Refusal::Revoked, ""),
            _ => HopReply::Accepted { msg_id: id },
        })
    });
    let ids: Vec<_> = [
        &b"refuse-unauthorized"[..],
        b"refuse-malformed",
        b"refuse-revoked",
    ]
    .iter()
    .map(|p| publish(&c, p))
    .collect();
    let a = alice(&c);
    wait_until("each offered once", Duration::from_secs(10), || {
        ids.iter().all(|id| fake.attempts(a, *id) >= 1)
    });
    // Every replay trigger: the link flaps (ra hears the fake again), the
    // branch is pruned and rejoins (a new branch replays the window), and
    // time passes beyond any backoff.
    fake.disconnect(&c, "ra");
    std::thread::sleep(Duration::from_secs(1));
    fake.connect(&c, "ra");
    prune(&c, &fake, 1);
    subscribe(&c, &fake, 2);
    publish(&c, b"after the rejoin");
    fake.wait_for("the later message", Duration::from_secs(10), |m, _| {
        m.payload == b"after the rejoin"
    });
    std::thread::sleep(Duration::from_secs(5));
    for id in &ids {
        assert_eq!(fake.attempts(a, *id), 1, "refused message re-offered");
    }
    let s = status(&c, "ra");
    for name in ["unauthorized", "malformed", "revoked"] {
        assert_eq!(s.hops.received.get(name), Some(&1), "{name}: {:?}", s.hops);
    }
    // The rejoin's replay offered the window again, the refused three
    // among them (nothing else was published before it), and none went
    // out: the scheduler answered them as already rejected.
    assert!(s.metrics.replayed >= 3, "{}", s.metrics.replayed);
    assert_eq!(s.pending_outbox, 0);
    // ra restarts: its rejected rows come back with it, so the next
    // rejoin's replay sends none of them either. Its counters start from
    // zero (they aren't stored).
    c.kill("ra");
    c.start("ra");
    fake.connect(&c, "ra");
    prune(&c, &fake, 2);
    subscribe(&c, &fake, 3);
    publish(&c, b"after the restart");
    fake.wait_for(
        "the message after the restart",
        Duration::from_secs(10),
        |m, _| m.payload == b"after the restart",
    );
    std::thread::sleep(Duration::from_secs(5));
    for id in &ids {
        assert_eq!(
            fake.attempts(a, *id),
            1,
            "refused message re-offered after a restart"
        );
    }
    let s = status(&c, "ra");
    assert!(
        s.metrics.replayed >= 3,
        "the replay after the restart reached them: {}",
        s.metrics.replayed
    );
    assert_eq!(s.pending_outbox, 0);
}

#[test]
fn an_unknown_capability_reference_gets_the_full_capability_once() {
    let (c, fake) = with_fake("", &[]);
    fake.script(|m, n| {
        let id = m.id.0;
        Some(if m.cap_ref.is_some() && n == 1 {
            HopReply::rejected(id, Refusal::UnknownCapRef, "")
        } else {
            HopReply::Accepted { msg_id: id }
        })
    });
    let a = alice(&c);
    let first = publish(&c, b"first");
    wait_until("first accepted", Duration::from_secs(10), || {
        fake.attempts(a, first) == 1
    });
    std::thread::sleep(Duration::from_millis(500));
    let second = publish(&c, b"second");
    wait_until("second resent", Duration::from_secs(10), || {
        fake.attempts(a, second) == 2
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(fake.attempts(a, second), 2, "resent exactly once");
    let tries: Vec<NetMessage> = fake
        .log()
        .into_iter()
        .filter(|(m, _)| m.src == a && m.id == second)
        .map(|(m, _)| m)
        .collect();
    assert!(
        tries[0].cap_ref.is_some() && tries[0].cap.is_none(),
        "first try by reference"
    );
    assert!(
        tries[1].cap.is_some() && tries[1].cap_ref.is_none(),
        "resent with the full capability"
    );
}

#[test]
fn retryable_and_unknown_replies_keep_the_message() {
    let (c, fake) = with_fake("", &[]);
    fake.script(|m, n| {
        let id = m.id.0;
        match (m.payload.as_slice(), n) {
            (b"busy", 1..=2) => Some(HopReply::busy(id, Defer::InboxFull)),
            (b"silent", 1) => None,
            (b"unknown", 1..=2) => Some(HopReply::Rejected {
                msg_id: id,
                code: 250,
                detail: "from the future".into(),
            }),
            (b"unknown-busy", 1) => Some(HopReply::Busy {
                msg_id: id,
                code: 251,
            }),
            _ => Some(HopReply::Accepted { msg_id: id }),
        }
    });
    let a = alice(&c);
    let want = [
        (publish(&c, b"busy"), 3),
        (publish(&c, b"silent"), 2),
        (publish(&c, b"unknown"), 3),
        (publish(&c, b"unknown-busy"), 2),
    ];
    wait_until("all delivered", Duration::from_secs(40), || {
        want.iter().all(|(id, n)| fake.attempts(a, *id) == *n)
            && status(&c, "ra").pending_outbox == 0
    });
    std::thread::sleep(Duration::from_secs(2));
    for (id, n) in want {
        assert_eq!(fake.attempts(a, id), n, "no attempts after acceptance");
    }
    let s = status(&c, "ra");
    assert_eq!(s.hops.incompatible_replies, 3, "{:?}", s.hops);
    assert_eq!(s.hops.received.get("unknown_reject_250"), Some(&2));
    assert_eq!(s.metrics.hop_rejections, 0, "nothing treated as permanent");
}

#[test]
fn a_real_receiver_answers_with_the_right_codes() {
    let (c, fake) = with_fake("", &["bob"]);
    let tag = c.tag();
    let exp = 600;
    let me = fake.id;
    let bob_key = NodeKey::load_or_create(&c.nodes[c.idx("bob")].dir.join("node.key")).unwrap();
    let bob = c.nodes[c.idx("bob")].id;
    let data = |key: &NodeKey, src, n, cap, tag, expiry| {
        message(
            key,
            true,
            Kind::Data,
            src,
            Dest::Group(tag),
            msg_id(src, n),
            cap,
            b"x".to_vec(),
            0,
            expiry,
        )
    };
    // A forged source signature: claims alice, signed by the fake.
    let forged = data(&fake.key, alice(&c), 1, None, tag, exp);
    // No capability.
    let nocap = data(&fake.key, me, 2, None, tag, exp);
    // A lifetime beyond the protocol's 7-day bound.
    let far = data(
        &fake.key,
        me,
        3,
        Some(c.cap("fake", Right::Publish, 1)),
        tag,
        30 * 86_400,
    );
    // A group whose tree ra doesn't have (yet): retryable.
    let admin = c.admin_key();
    let tag2 = GroupTag::derive(&admin.public(), 2);
    let cap2 = Capability::issue_with(&KeySigner(&admin), 2, me, Right::Publish, 1);
    let offtree = data(&fake.key, me, 4, Some(cap2), tag2, exp);
    let r = fake.send(&c, "ra", &[forged, nocap, far, offtree]);
    assert_eq!(r[0].refusal(), Some(Refusal::Malformed), "{:?}", r[0]);
    assert_eq!(r[1].refusal(), Some(Refusal::Unauthorized), "{:?}", r[1]);
    assert_eq!(r[2].refusal(), Some(Refusal::LifetimeTooLong), "{:?}", r[2]);
    assert_eq!(r[3].defer(), Some(Defer::NotOnTree), "{:?}", r[3]);
    // A revoked publisher.
    c.client("alice")
        .revoke(tag, bob, vec![Right::Publish], 1)
        .unwrap();
    wait_until("ra applied the revocation", Duration::from_secs(10), || {
        status(&c, "ra").metrics.revocations_applied >= 1
    });
    let revoked = data(
        &bob_key,
        bob,
        5,
        Some(c.cap("bob", Right::Publish, 1)),
        tag,
        exp,
    );
    let r = fake.send(&c, "ra", &[revoked]);
    assert_eq!(r[0].refusal(), Some(Refusal::Revoked), "{:?}", r[0]);
    // A request framing version this build doesn't speak.
    let mut raw = HopRequest {
        msg_id: [7; 8],
        bytes: vec![1, 2, 3],
    }
    .encode();
    raw[1] = 9;
    let rep = HopReply::decode(&fake.send_raw(&c, "ra", raw)).unwrap();
    assert_eq!(rep.refusal(), Some(Refusal::Unsupported), "{rep:?}");
}

/// A relay with no route to a unicast destination defers it, and the
/// sender keeps it (spec/net.md, Forwarding, Unicast); a source with no
/// route refuses the send (spec/app.md, Refusals). When the destination's
/// announce comes back, the send goes through.
#[test]
fn a_relay_with_no_route_defers_and_the_sender_keeps_it() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "fake", "bob"],
        &[("alice", "ra"), ("ra", "fake"), ("ra", "bob")],
        "cachedref",
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    c.wait_routes(Duration::from_secs(10));
    let bob = c.nodes[c.idx("bob")].id;
    let knock = {
        let mut p = vec![1u8];
        p.extend_from_slice(b"hello bob");
        p
    };
    // bob isn't running: nobody has a route to it. Alice refuses the send.
    let e = c
        .client("alice")
        .send_to(bob, knock.clone(), None)
        .unwrap_err();
    assert!(format!("{e:#}").contains("no route"), "{e:#}");
    // A neighbor hands ra a message for bob anyway: ra defers it and
    // takes nothing, so the neighbor keeps it.
    let m = message(
        &fake.key,
        true,
        Kind::Data,
        fake.id,
        Dest::Node(bob),
        msg_id(fake.id, 77),
        None,
        knock.clone(),
        0,
        600,
    );
    let r = fake.send(&c, "ra", &[m]);
    assert_eq!(r[0].defer(), Some(Defer::NoRoute), "{:?}", r[0]);
    let s = status(&c, "ra");
    assert!(
        !s.pending_by_kind.keys().any(|k| k.ends_with("/data")),
        "ra took nothing: {:?}",
        s.pending_by_kind
    );
    // bob comes up behind ra: its announce reaches alice, and the send
    // goes through, once.
    c.start("bob");
    wait_until("alice routes to bob", Duration::from_secs(20), || {
        status(&c, "alice").routes.iter().any(|(d, _)| *d == bob)
    });
    c.client("alice").send_to(bob, knock.clone(), None).unwrap();
    expect(&c, "bob", &[&knock], Duration::from_secs(20));
    wait_until("alice's row done", Duration::from_secs(10), || {
        status(&c, "alice").pending_outbox == 0
    });
    assert!(
        common::drain(&c, "bob", Duration::from_secs(2)).is_empty(),
        "exactly once"
    );
}

#[test]
fn data_published_while_a_tree_is_gone_is_delivered_when_it_is_rebuilt() {
    // alice — ra (root) — rb (relay) — bob. bob stalls (SIGSTOP) with its
    // link still up: rb's branch to him lapses as soft state, so rb, left
    // with no branch, prunes upstream and drops its tree (spec/net.md,
    // Prune). What alice publishes meanwhile stops at ra; once bob
    // resumes and the tree is rebuilt, ra's replay window delivers it.
    // (A refresh well under the 8 s idle timeout makes the lapse come
    // first.)
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob"],
        &[("alice", "ra"), ("ra", "rb"), ("rb", "bob")],
        "cachedref",
        "refresh 1.5\n",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob"] {
        c.client(m)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(m, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    publish(&c, b"m0");
    expect(&c, "bob", &[b"m0"], Duration::from_secs(10));
    c.signal("bob", "STOP");
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut after = 0;
    while after < 3 {
        let p = format!("m{}", sent.len() + 1).into_bytes();
        publish(&c, &p);
        sent.push(p);
        std::thread::sleep(Duration::from_millis(200));
        let rb = status(&c, "rb");
        if rb.metrics.prunes >= 1 && rb.trees == 0 {
            // Some published with rb off the tree.
            after += 1;
        }
        assert!(
            Instant::now() < deadline,
            "rb never left the tree: {:?}",
            rb.metrics
        );
    }
    c.signal("bob", "CONT");
    let want: Vec<&[u8]> = sent.iter().map(|p| p.as_slice()).collect();
    expect(&c, "bob", &want, Duration::from_secs(90));
    assert_eq!(
        status(&c, "ra").metrics.hop_rejections,
        0,
        "nothing refused for good"
    );
}

#[test]
fn a_closed_branch_ends_a_deferred_transfer() {
    let (c, fake) = with_fake("", &[]);
    fake.script(|m, _| Some(HopReply::busy(m.id.0, Defer::NotOnTree)));
    let a = alice(&c);
    let id = publish(&c, b"for a branch that leaves");
    wait_until("deferred twice", Duration::from_secs(10), || {
        fake.attempts(a, id) >= 2
    });
    // The fake's scripted replies would defer the prune too; let control
    // through.
    fake.script(|m, _| {
        Some(if m.kind == Kind::Data {
            HopReply::busy(m.id.0, Defer::NotOnTree)
        } else {
            HopReply::Accepted { msg_id: m.id.0 }
        })
    });
    prune(&c, &fake, 1);
    wait_until("ra dropped the row", Duration::from_secs(10), || {
        status(&c, "ra").pending_outbox == 0
    });
    let n = fake.attempts(a, id);
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(fake.attempts(a, id), n, "no attempts after the branch left");
    let s = status(&c, "ra");
    assert!(s.hops.branch_closed_rows >= 1, "{:?}", s.hops);
    assert_eq!(s.metrics.hop_rejections, 0, "closed, not refused");
}

#[test]
fn a_deferred_stream_does_not_hold_up_other_groups() {
    // The fake is on two groups through ra. Group 2's data is deferred
    // (tree not there yet) and backs off; group 1's data on the same link
    // must keep flowing.
    let (c, fake) = with_fake("", &[]);
    let admin = c.admin_key();
    let g2 = GroupTag::derive(&admin.public(), 2);
    let ra = c.nodes[c.idx("ra")].id;
    let cap = |node: NodeId, right| Capability::issue_with(&KeySigner(&admin), 2, node, right, 1);
    let mut a = c.client("alice");
    a.subscribe(g2, vec![ra], Some(cap(alice(&c), Right::Subscribe)), vec![])
        .unwrap();
    a.grant_publish(cap(alice(&c), Right::Publish)).unwrap();
    let j = message(
        &fake.key,
        true,
        Kind::Subscribe,
        fake.id,
        Dest::Group(g2),
        msg_id(fake.id, 3_000),
        Some(cap(fake.id, Right::Subscribe)),
        join_payload(&[ra]),
        0,
        60,
    );
    let r = fake.send(&c, "ra", &[j]);
    assert!(
        matches!(r[0], HopReply::Accepted { .. }),
        "join g2: {:?}",
        r[0]
    );
    std::thread::sleep(Duration::from_secs(1));
    fake.script(move |m, _| {
        Some(if m.kind == Kind::Data && m.dest == Dest::Group(g2) {
            HopReply::busy(m.id.0, Defer::NotOnTree)
        } else {
            HopReply::Accepted { msg_id: m.id.0 }
        })
    });
    let stuck = a.send(g2, b"stuck".to_vec()).unwrap().msg_id;
    let al = alice(&c);
    wait_until("group 2 deferred", Duration::from_secs(10), || {
        fake.attempts(al, stuck) >= 2
    });
    let ids: Vec<_> = (0..5)
        .map(|i| publish(&c, format!("g1-{i}").as_bytes()))
        .collect();
    wait_until("group 1 flows past it", Duration::from_secs(5), || {
        ids.iter().all(|id| fake.attempts(al, *id) == 1)
    });
    assert!(
        status(&c, "ra")
            .pending_by_kind
            .get(&format!("{}/data", c.link_name("ra", "fake")))
            == Some(&1),
        "only group 2's row still waits"
    );
}

#[test]
fn a_full_relay_defers_and_the_sender_keeps_the_message() {
    // Custody: ra takes a message only with room for what it owes onward.
    // The fake (ra's only branch besides alice) defers all data, so ra's
    // queue to it fills; from then on ra answers alice BUSY (next hop
    // full) and alice keeps the message, rather than ra taking it and
    // relying on a replay it can't promise.
    let (c, fake) = with_fake("max_outbox 2000\n", &[]);
    fake.script(|m, _| {
        Some(if m.kind == Kind::Data {
            HopReply::busy(m.id.0, Defer::InboxFull)
        } else {
            HopReply::Accepted { msg_id: m.id.0 }
        })
    });
    let mut sent: Vec<Vec<u8>> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !status(&c, "ra")
        .hops
        .answered
        .contains_key(Defer::NextHopFull.name())
    {
        assert!(Instant::now() < deadline, "ra never filled up");
        let mut p = format!("m{:03}-", sent.len()).into_bytes();
        p.resize(300, b'.');
        match c.client("alice").send(c.tag(), p.clone()) {
            Ok(_) => sent.push(p),
            // alice's own queue may fill too: her app is told.
            Err(e) => assert!(format!("{e:#}").contains("next_hop_full"), "{e:#}"),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let ra = status(&c, "ra");
    assert!(ra.metrics.next_hop_full > 0, "{:?}", ra.metrics);
    assert!(
        status(&c, "alice").pending_outbox >= 1,
        "alice keeps what ra deferred"
    );
    // A deferred message left no trace at ra: everything arrives once the
    // fake takes data, exactly once and in publication order.
    let got = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = got.clone();
    fake.script(move |m, _| {
        if m.kind == Kind::Data {
            log.lock().unwrap().push(m.payload.clone());
        }
        Some(HopReply::Accepted { msg_id: m.id.0 })
    });
    wait_until("everything delivered", Duration::from_secs(90), || {
        got.lock().unwrap().len() >= sent.len()
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(*got.lock().unwrap(), sent, "once each, in order");
    assert_eq!(status(&c, "alice").pending_outbox, 0);
    assert_eq!(status(&c, "ra").pending_outbox, 0);
}

/// A node below its storage reserve (`storage_reserve`, here more than any
/// disk has) refuses data with `BUSY StorageLow`, leaving it with the
/// sender, and refuses its own application's sends; control (the fake's
/// join in the setup) and revocations still pass.
#[test]
fn a_node_low_on_storage_defers_data_but_takes_control() {
    let (c, fake) = with_fake("storage_reserve 18446744073709551615\n", &[]);
    let tag = c.tag();
    let me = fake.id;
    let d = message(
        &fake.key,
        true,
        Kind::Data,
        me,
        Dest::Group(tag),
        msg_id(me, 1),
        Some(c.cap("fake", Right::Publish, 1)),
        b"x".to_vec(),
        0,
        600,
    );
    let r = fake.send(&c, "ra", &[d]);
    assert_eq!(r[0].defer(), Some(Defer::StorageLow), "{:?}", r[0]);
    let e = c.client("alice").send(tag, b"y".to_vec()).unwrap_err();
    assert!(format!("{e:#}").contains("storage_low"), "{e:#}");
    // A revocation still goes through.
    c.client("alice")
        .revoke(tag, fake.id, vec![Right::Publish], 1)
        .unwrap();
    wait_until("ra applied the revocation", Duration::from_secs(10), || {
        status(&c, "ra").metrics.revocations_applied >= 1
    });
    assert!(status(&c, "ra").storage.pipeline.storage_low >= 1);
}

/// A message a node already took is answered `ACCEPTED` from dedup even
/// once the node is low on storage: a duplicate writes almost nothing, and
/// a `BUSY` would leave the sender holding (and failing) a message this
/// node already forwards.
#[test]
fn a_duplicate_is_accepted_when_low_on_storage() {
    let (mut c, fake) = with_fake("", &[]);
    let me = fake.id;
    let d = message(
        &fake.key,
        true,
        Kind::Data,
        me,
        Dest::Group(c.tag()),
        msg_id(me, 1),
        Some(c.cap("fake", Right::Publish, 1)),
        b"x".to_vec(),
        0,
        600,
    );
    let r = fake.send(&c, "ra", std::slice::from_ref(&d));
    assert!(matches!(r[0], HopReply::Accepted { .. }), "{:?}", r[0]);
    // ra restarts below its reserve; the fake retries the same message.
    c.kill("ra");
    let conf = c.nodes[c.idx("ra")].dir.join("node.conf");
    let mut text = std::fs::read_to_string(&conf).unwrap();
    text += "storage_reserve 18446744073709551615\n";
    std::fs::write(&conf, text).unwrap();
    c.start("ra");
    fake.connect(&c, "ra");
    let r = fake.send(&c, "ra", &[d]);
    assert!(matches!(r[0], HopReply::Accepted { .. }), "{:?}", r[0]);
}

/// A join carrying a revoked member's capability is refused as revoked,
/// and the node answers the joiner with the record that covers it
/// (spec/net.md, Subscribe), in a step of its own.
#[test]
fn a_join_with_a_revoked_capability_is_answered_with_the_record() {
    let (c, fake) = with_fake("", &["bob"]);
    let tag = c.tag();
    let bob = c.nodes[c.idx("bob")].id;
    // The fake leaves the tree first, so the revocation doesn't reach it.
    prune(&c, &fake, 1);
    c.client("alice")
        .revoke(tag, bob, vec![Right::Subscribe], 1)
        .unwrap();
    wait_until("ra applied the revocation", Duration::from_secs(10), || {
        status(&c, "ra").metrics.revocations_applied >= 1
    });
    assert!(!fake.log().iter().any(|(m, _)| m.kind == Kind::Revoke));
    let roots = vec![c.nodes[c.idx("ra")].id];
    let join = message(
        &fake.key,
        true,
        Kind::Subscribe,
        fake.id,
        Dest::Group(tag),
        msg_id(fake.id, 5_000),
        Some(c.cap("bob", Right::Subscribe, 1)),
        join_payload(&roots),
        0,
        60,
    );
    assert!(join.router_join);
    let r = fake.send(&c, "ra", &[join]);
    assert_eq!(r[0].refusal(), Some(Refusal::Revoked), "{:?}", r[0]);
    let ans = fake.wait_for("the record", Duration::from_secs(10), |m, _| {
        m.kind == Kind::Revoke
    });
    let rec = mesh_core::msg::Revocation::decode(&ans.payload).unwrap();
    assert_eq!(
        (rec.subject, ans.hops, ans.priority),
        (bob, 1, mesh_core::node::SYNC)
    );
    assert!(rec.covers(Right::Subscribe));
    assert_eq!(status(&c, "ra").trees, 1, "no branch for the fake");
}
