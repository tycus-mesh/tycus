//! R10: bounded security-control traffic. Joins and prunes are soft state:
//! coalesced per group and budgeted per neighbor. Revocations have their
//! own reserved budget, are never refused for lack of space, coalesce only
//! when a newer one fully implies them, survive restarts and expiry, and
//! are bounded per group by a hard protocol limit.

mod common;

use std::time::{Duration, Instant};

use common::fake::Fake;
use common::{Cluster, join_payload, message, status};
use identity::NodeKey;
use mesh_core::msg::{Capability, Dest, Kind, NetMessage, Revocation, Right};
use mesh_core::{Defer, GroupTag, NodeId, Refusal, msg_id};
use node::crypto::KeySigner;
use node::hop::HopReply;

fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn id_of(c: &Cluster, name: &str) -> NodeId {
    c.nodes[c.idx(name)].id
}

/// A revocation record signed by the group admin (alice), as a message the
/// fake hands on.
fn revocation(
    c: &Cluster,
    fake: &Fake,
    n: u64,
    subject: NodeId,
    rights: &[Right],
    version: u32,
) -> NetMessage {
    let admin = c.admin_key();
    let r = Revocation::issue_with(&KeySigner(&admin), 1, subject, rights, version);
    message(
        &fake.key,
        true,
        Kind::Revoke,
        fake.id,
        Dest::Group(c.tag()),
        msg_id(fake.id, n),
        None,
        r.encode(),
        1,
        600,
    )
}

/// The revocation version a message carries, if it is one.
fn revoke_version(m: &NetMessage) -> Option<u32> {
    (m.kind == Kind::Revoke)
        .then(|| Revocation::decode(&m.payload).ok().map(|r| r.version))
        .flatten()
}

/// Rows `name` holds pending for neighbor `peer`, of `kind`.
fn pending(c: &Cluster, name: &str, peer: &str, kind: &str) -> usize {
    status(c, name)
        .pending_by_kind
        .get(&format!("{}/{kind}", c.link_name(name, peer)))
        .copied()
        .unwrap_or(0)
}

/// alice subscribed with the fake as the group's root (her upstream).
fn alice_under_fake(extra: &str) -> (Cluster, Fake) {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "fake"],
        &[("alice", "fake")],
        "cachedref",
        extra,
    );
    c.start("alice");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "alice");
    (c, fake)
}

fn subscribe_alice(c: &Cluster, root: NodeId) {
    let tag = c.tag();
    c.client("alice")
        .subscribe(
            tag,
            vec![root],
            Some(c.cap("alice", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
}

#[test]
fn joins_coalesce_while_the_upstream_defers() {
    let (c, fake) = alice_under_fake("refresh 1\n");
    fake.script(|m, _| Some(HopReply::busy(m.id.0, Defer::ControlBudget)));
    subscribe_alice(&c, fake.id);
    // Several refresh periods with every join deferred: at most one
    // pending join for the group (plus the one in flight).
    let mut most = 0;
    let until = Instant::now() + Duration::from_secs(8);
    while Instant::now() < until {
        most = most.max(pending(&c, "alice", "fake", "subscribe"));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(most <= 2, "joins piled up: {most}");
    let s = status(&c, "alice");
    assert!(s.hops.superseded >= 4, "refreshes coalesced: {:?}", s.hops);
    fake.script(|m, _| Some(HopReply::Accepted { msg_id: m.id.0 }));
    wait_until("the join gets through", Duration::from_secs(30), || {
        pending(&c, "alice", "fake", "subscribe") == 0
    });
}

#[test]
fn a_control_flood_is_budgeted_but_revocations_get_through() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "fake", "bob"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        "control_per_min 60\n",
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    subscribe_alice(&c, id_of(&c, "ra"));
    std::thread::sleep(Duration::from_secs(2));
    let roots = vec![id_of(&c, "ra")];
    // Joins to groups of the fake's own (it is their admin), each with
    // its valid capability.
    let joins: Vec<NetMessage> = (0..100u32)
        .map(|i| {
            let cap =
                Capability::issue_with(&KeySigner(&fake.key), i, fake.id, Right::Subscribe, 1);
            message(
                &fake.key,
                true,
                Kind::Subscribe,
                fake.id,
                Dest::Group(cap.tag()),
                msg_id(fake.id, u64::from(i) + 1),
                Some(cap),
                join_payload(&roots),
                0,
                60,
            )
        })
        .collect();
    let replies = fake.send(&c, "ra", &joins);
    let taken = replies
        .iter()
        .filter(|r| matches!(r, HopReply::Accepted { .. }))
        .count();
    let budget = replies
        .iter()
        .filter(|r| r.defer() == Some(Defer::ControlBudget))
        .count();
    assert!(taken <= 32, "burst bounded: {taken} taken");
    assert!(budget >= 60, "the rest deferred: {budget}");
    // Something already taken costs nothing to repeat.
    let again = fake.send(&c, "ra", &joins[..1]);
    assert!(
        matches!(again[0], HopReply::Accepted { .. }),
        "{:?}",
        again[0]
    );
    // A revocation mid-flood draws on its own reserved budget.
    let bob = id_of(&c, "bob");
    let r = fake.send(
        &c,
        "ra",
        &[revocation(&c, &fake, 500, bob, &[Right::Publish], 1)],
    );
    assert!(
        matches!(r[0], HopReply::Accepted { .. }),
        "revocation: {:?}",
        r[0]
    );
    // ...and is applied: bob's capability is refused.
    let bob_key = NodeKey::load_or_create(&c.nodes[c.idx("bob")].dir.join("node.key")).unwrap();
    let publish = message(
        &bob_key,
        true,
        Kind::Data,
        bob,
        Dest::Group(c.tag()),
        msg_id(bob, 1),
        Some(c.cap("bob", Right::Publish, 1)),
        b"after".to_vec(),
        0,
        600,
    );
    let r = fake.send(&c, "ra", &[publish]);
    assert_eq!(r[0].refusal(), Some(Refusal::Revoked), "{:?}", r[0]);
    // The join budget is still spent.
    let more = fake.send(&c, "ra", &joins[99..]);
    assert_eq!(more[0].defer(), Some(Defer::ControlBudget), "{:?}", more[0]);
}

#[test]
fn a_revocation_beats_a_full_outbox_coalesces_and_survives_a_restart() {
    let (mut c, fake) = alice_under_fake("max_outbox 2000\nmax_control_rows 1\n");
    fake.script(|m, _| Some(HopReply::busy(m.id.0, Defer::ControlBudget)));
    subscribe_alice(&c, fake.id);
    // Saturate the data quota towards the fake.
    let tag = c.tag();
    let mut full = false;
    for _ in 0..20 {
        if let Err(e) = c.client("alice").send(tag, vec![7; 500]) {
            assert!(format!("{e:#}").contains("next_hop_full"), "{e:#}");
            full = true;
            break;
        }
    }
    assert!(full, "data quota reached");
    // The control cap is taken by the pending join; the revocation is
    // queued anyway.
    let bob = NodeId([7; 16]);
    c.client("alice")
        .revoke(tag, bob, vec![Right::Publish], 1)
        .unwrap();
    let v1 = fake.wait_for("v1 offered", Duration::from_secs(10), |m, n| {
        revoke_version(m) == Some(1) && n >= 2
    });
    // A newer revocation that implies it replaces it.
    c.client("alice")
        .revoke(tag, bob, vec![Right::Publish, Right::Subscribe], 2)
        .unwrap();
    wait_until("one revocation pending", Duration::from_secs(20), || {
        pending(&c, "alice", "fake", "revoke") == 1
    });
    let v1_tries = fake.attempts(v1.src, v1.id);
    // A crash with it pending loses nothing.
    c.kill("alice");
    c.start("alice");
    fake.script(|m, _| Some(HopReply::Accepted { msg_id: m.id.0 }));
    fake.connect(&c, "alice");
    wait_until("v2 delivered", Duration::from_secs(40), || {
        pending(&c, "alice", "fake", "revoke") == 0
            && fake.log().iter().any(|(m, _)| revoke_version(m) == Some(2))
    });
    assert_eq!(
        fake.attempts(v1.src, v1.id),
        v1_tries,
        "the superseded v1 was never sent again"
    );
}

#[test]
fn an_expired_revocation_is_resent_when_the_neighbor_is_heard() {
    let (c, fake) = alice_under_fake("ttl 8\nslack 0.8\nsweep 1\n");
    fake.script(|m, _| {
        Some(if m.kind == Kind::Revoke {
            HopReply::busy(m.id.0, Defer::ControlBudget)
        } else {
            HopReply::Accepted { msg_id: m.id.0 }
        })
    });
    subscribe_alice(&c, fake.id);
    std::thread::sleep(Duration::from_secs(2));
    let bob = NodeId([7; 16]);
    c.client("alice")
        .revoke(c.tag(), bob, vec![Right::Publish], 1)
        .unwrap();
    fake.wait_for("offered", Duration::from_secs(10), |m, _| {
        revoke_version(m) == Some(1)
    });
    wait_until("the row expired", Duration::from_secs(30), || {
        pending(&c, "alice", "fake", "revoke") == 0
    });
    let before = fake.log().len();
    fake.script(|m, _| Some(HopReply::Accepted { msg_id: m.id.0 }));
    // Hearing the neighbor again (here, its announce) resends what it
    // missed.
    let payload = mesh_core::msg::Announce {
        seq: 1,
        addr: None,
        services: Vec::new(),
        gateway_cred: None,
        metric: 0,
    }
    .encode()
    .unwrap();
    let hello = message(
        &fake.key,
        true,
        Kind::Announce,
        fake.id,
        Dest::Neighbors,
        msg_id(fake.id, 9_000),
        None,
        payload,
        0,
        60,
    );
    let r = fake.send(&c, "alice", &[hello]);
    assert!(matches!(r[0], HopReply::Accepted { .. }), "{:?}", r[0]);
    wait_until("resent after expiry", Duration::from_secs(20), || {
        fake.log()[before..]
            .iter()
            .any(|(m, _)| revoke_version(m) == Some(1))
    });
}

/// Revocation rows `name` holds (durable).
fn revoked_rows(c: &Cluster, name: &str) -> u64 {
    c.client(name)
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get("revoked")
        .copied()
        .unwrap_or(0)
}

#[test]
fn revocations_per_group_are_bounded_explicitly() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "fake"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        // The revocation budget isn't under test here.
        "revoke_per_min 1000000\n",
    );
    c.start("alice");
    c.start("ra");
    let tag = c.tag();
    let max = mesh_core::node::MAX_REVOCATIONS_PER_GROUP;
    let s = |n: usize| {
        let mut id = [0xee; 16];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        NodeId(id)
    };
    // ra carries alice's group: alice joins it with ra as the root.
    c.client("alice")
        .subscribe(
            tag,
            vec![id_of(&c, "ra")],
            Some(c.cap("alice", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
    wait_until("ra on the tree", Duration::from_secs(10), || {
        status(&c, "ra").trees == 1
    });
    // The admin can't issue past the bound, and is told so.
    let mut a = c.client("alice");
    for n in 0..max {
        a.revoke(tag, s(n), vec![Right::Publish], 1).unwrap();
    }
    let e = a.revoke(tag, s(max), vec![Right::Publish], 1).unwrap_err();
    assert!(e.is::<mesh_core::node::RevocationLimit>(), "{e:#}");
    // A newer version for a subject already revoked always fits.
    a.revoke(tag, s(0), vec![Right::Publish, Right::Subscribe], 2)
        .unwrap();
    // A router (the same constant: it can't disagree with the admin)
    // refuses a subject past the bound, for good, but takes a newer
    // record for one it holds. The fake fills it with newer records.
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let fill: Vec<NetMessage> = (0..max)
        .map(|n| revocation(&c, &fake, n as u64 + 1, s(n), &[Right::Publish], 3))
        .collect();
    let r = fake.send(&c, "ra", &fill);
    assert!(r.iter().all(|r| matches!(r, HopReply::Accepted { .. })));
    let r = fake.send(
        &c,
        "ra",
        &[
            revocation(&c, &fake, 10_001, s(max), &[Right::Publish], 1),
            revocation(
                &c,
                &fake,
                10_002,
                s(1),
                &[Right::Publish, Right::Subscribe],
                4,
            ),
        ],
    );
    assert_eq!(r[0].refusal(), Some(Refusal::RevocationLimit), "{:?}", r[0]);
    assert!(matches!(r[1], HopReply::Accepted { .. }), "{:?}", r[1]);
}

#[test]
fn revocations_are_kept_only_for_groups_carried() {
    // A router keeps revocations only for groups whose tree it is on. It
    // defers one for any other group, drops a group's revocations when it
    // leaves that tree, and gets them back through the digest when a
    // member joins again (an empty sync request: it holds none).
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "fake"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        "",
    );
    c.start("alice");
    c.start("ra");
    let admin = c.admin_key();
    let group = |n: u32| GroupTag::derive(&admin.public(), n);
    let alice = id_of(&c, "alice");
    let ra = id_of(&c, "ra");
    let join = |n: u32| {
        let cap = mesh_core::msg::Capability::issue_with(
            &KeySigner(&admin),
            n,
            alice,
            Right::Subscribe,
            1,
        );
        c.client("alice")
            .subscribe(group(n), vec![ra], Some(cap), vec![])
            .unwrap();
    };
    join(1);
    wait_until("ra on group 1", Duration::from_secs(10), || {
        status(&c, "ra").trees == 1
    });
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let rev = |n: u64, g: u32, subject: u8| {
        let r = Revocation::issue_with(
            &KeySigner(&admin),
            g,
            NodeId([subject; 16]),
            &[Right::Publish],
            1,
        );
        message(
            &fake.key,
            true,
            Kind::Revoke,
            fake.id,
            Dest::Group(group(g)),
            msg_id(fake.id, n),
            None,
            r.encode(),
            1,
            600,
        )
    };
    let ok = |r: &HopReply| matches!(r, HopReply::Accepted { .. });
    // Not on group 2's tree: the revocation waits.
    let r = fake.send(&c, "ra", &[rev(1, 2, 1)]);
    assert_eq!(r[0].defer(), Some(Defer::NotOnTree), "{:?}", r[0]);
    // On group 1's: taken, and passed on to alice.
    let r = fake.send(&c, "ra", &[rev(2, 1, 1)]);
    assert!(ok(&r[0]), "{:?}", r[0]);
    wait_until("both hold it", Duration::from_secs(10), || {
        revoked_rows(&c, "ra") == 1 && revoked_rows(&c, "alice") == 1
    });
    // alice leaves: ra has no branch left, leaves the tree and drops the
    // group's revocations. alice, the admin, keeps hers with no tree.
    c.client("alice").unsubscribe(group(1)).unwrap();
    wait_until("ra off the tree", Duration::from_secs(10), || {
        status(&c, "ra").trees == 0
    });
    assert_eq!(status(&c, "ra").metrics.revocations_evicted, 1);
    wait_until("ra dropped them", Duration::from_secs(10), || {
        revoked_rows(&c, "ra") == 0
    });
    assert_eq!(status(&c, "alice").trees, 0);
    assert_eq!(revoked_rows(&c, "alice"), 1);
    // alice joins again: her digest differs, ra asks with an empty sync
    // request, and alice's answer brings the record back.
    join(1);
    wait_until("ra has it again", Duration::from_secs(10), || {
        revoked_rows(&c, "ra") == 1
    });
}

#[test]
fn a_join_over_the_control_cap_is_refused_and_sent_when_room_comes() {
    // One group with a pending join per link. alice joins two groups
    // through the fake, which defers joins: the second group's join is
    // refused admission (not queued and silently dropped), and goes out
    // once the first join is accepted and frees the slot.
    let (c, fake) = alice_under_fake("max_control_rows 1\n");
    fake.script(|m, _| Some(HopReply::busy(m.id.0, Defer::ControlBudget)));
    let admin = c.admin_key();
    let alice = id_of(&c, "alice");
    let g2 = GroupTag::derive(&admin.public(), 2);
    let cap2 =
        mesh_core::msg::Capability::issue_with(&KeySigner(&admin), 2, alice, Right::Subscribe, 1);
    subscribe_alice(&c, fake.id);
    wait_until("the first join is offered", Duration::from_secs(10), || {
        fake.log().iter().any(|(m, _)| m.kind == Kind::Subscribe)
    });
    c.client("alice")
        .subscribe(g2, vec![fake.id], Some(cap2), vec![])
        .unwrap();
    wait_until(
        "the second join is refused",
        Duration::from_secs(10),
        || status(&c, "alice").hops.control_refused >= 1,
    );
    let joins_for = |tag: GroupTag| {
        fake.log()
            .iter()
            .filter(|(m, _)| m.kind == Kind::Subscribe && m.dest == Dest::Group(tag))
            .count()
    };
    // Refused joins wait for room rather than retrying on a timer (which
    // would be refused again, a commit each time, about 5 a second). A
    // rejoin when the link comes up again may still be refused once.
    std::thread::sleep(Duration::from_secs(1));
    let before = status(&c, "alice").hops.control_refused;
    std::thread::sleep(Duration::from_secs(3));
    let after = status(&c, "alice").hops.control_refused;
    assert!(
        after <= before + 1,
        "refused joins retried in a loop: {before} -> {after}"
    );
    assert_eq!(pending(&c, "alice", "fake", "subscribe"), 1);
    assert_eq!(joins_for(g2), 0, "never queued, so never sent");
    fake.script(|m, _| Some(HopReply::Accepted { msg_id: m.id.0 }));
    wait_until(
        "the second group's join gets through",
        Duration::from_secs(40),
        || joins_for(g2) >= 1 && pending(&c, "alice", "fake", "subscribe") == 0,
    );
}
