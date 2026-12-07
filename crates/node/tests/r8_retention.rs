//! R8: bounded storage. Finished rows and dedup state are kept exactly as
//! long as a copy could still be accepted, a full inbox pushes back
//! instead of dropping, and a full outbox falls back on recovery.

mod common;

use std::time::{Duration, Instant};

use common::{Cluster, Mallory, drain, expect, message, status};
use mesh_core::msg::{Dest, Kind, Right};
use mesh_core::msg_id;
use node::hop::HopReply;

fn cluster(extra: &str) -> Cluster {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "mallory"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "mallory"),
        ],
        "cachedref",
        extra,
    );
    for n in ["alice", "ra", "rb", "bob"] {
        c.start(n);
    }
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
    c
}

fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[test]
fn dedup_and_rows_last_until_local_expiry_plus_slack_then_go() {
    let c = cluster("slack 2\nsweep 1\n");
    let mut mallory = Mallory::new(&c, "mallory");
    let alice = c.nodes[c.idx("alice")].id;
    let key = c.admin_key();
    let cap = c.cap("alice", Right::Publish, 1);
    let m = message(
        &key,
        true,
        Kind::Data,
        alice,
        Dest::Group(c.tag()),
        msg_id(alice, 9_000),
        Some(cap),
        b"short-lived".to_vec(),
        0,
        8,
    );
    assert!(matches!(
        mallory.send(&c, "rb", std::slice::from_ref(&m))[0],
        HopReply::Accepted { .. }
    ));
    expect(&c, "bob", &[b"short-lived"], Duration::from_secs(10));
    // The daemon holds its database exclusively, so rb's rows are read
    // through its status. Everything else rb finished lives for the 3600 s
    // ttl; only this message's rows can expire during the test.
    let rows = || status(&c, "rb").done_rows.0;
    // bob delivers before he answers rb's hop, so rb settles its entries
    // a moment after bob's app has the message.
    wait_until("rb's hops for it accepted", Duration::from_secs(10), || {
        !status(&c, "rb")
            .pending_by_kind
            .keys()
            .any(|k| k.ends_with("/data"))
    });
    let kept = rows();
    // rb forwarded it down to bob and up to ra: finished rows, kept.
    assert!(kept >= 1, "finished rows are kept before expiry");
    // A retransmission inside the window, after the app acknowledged it:
    // still a duplicate, never redelivered.
    assert!(matches!(
        mallory.send(&c, "rb", std::slice::from_ref(&m))[0],
        HopReply::Accepted { .. }
    ));
    assert!(
        drain(&c, "bob", Duration::from_secs(2)).is_empty(),
        "redelivered inside the window"
    );
    let seen_before = status(&c, "bob").seen;
    assert!(
        status(&c, "bob").done_rows.1 >= 1,
        "acked row kept until expiry"
    );
    // After expiry + slack + a sweep, the rows and the dedup entry are
    // gone, and a late copy is refused as expired (not redelivered): an
    // honest hop that held it this long stamps that age on it. (A hop
    // that lies about age can replay it once dedup lapsed: spec/net.md, "Age".)
    wait_until("bob forgets the message", Duration::from_secs(30), || {
        let s = status(&c, "bob");
        s.done_rows.1 == 0 && s.seen < seen_before
    });
    wait_until("rb drops the finished row", Duration::from_secs(30), || {
        rows() < kept
    });
    let mut late = m;
    late.age_ms = 8_000;
    let r = &mallory.send(&c, "rb", &[late])[0];
    assert!(
        r.refusal() == Some(mesh_core::Refusal::Expired),
        "late copy: {r:?}"
    );
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

#[test]
fn full_inbox_pushes_back_and_loses_nothing() {
    // One 60-byte payload plus its 128-byte row charge.
    let c = cluster("max_inbox 188\n");
    let tag = c.tag();
    let mut alice = c.client("alice");
    let payloads: Vec<Vec<u8>> = (0..4u8).map(|i| vec![b'a' + i; 60]).collect();
    for p in &payloads {
        alice.send(tag, p.clone()).unwrap();
    }
    // bob's app is slow: only one fits; the rest wait upstream.
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(status(&c, "bob").pending_outbox, 0);
    assert!(
        status(&c, "rb").pending_outbox >= 2,
        "rb keeps what bob can't take yet"
    );
    // The app drains: everything arrives exactly once, and in the order
    // it was published (backpressure must not reorder a publisher's data:
    // MLS messages depend on what came before).
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut bob = c.client("bob");
    while got.len() < payloads.len() {
        assert!(
            Instant::now() < deadline,
            "got {} of {}",
            got.len(),
            payloads.len()
        );
        if let Some(d) = bob.next(Duration::from_millis(500)).unwrap() {
            bob.ack(d.src, d.msg_id).unwrap();
            got.push(d.payload);
        }
    }
    assert_eq!(got, payloads, "in publication order");
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

#[test]
fn lowering_the_row_limit_preserves_pending_deliveries_and_room_for_another_source() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "bob", "carol"],
        &[("alice", "bob"), ("carol", "bob")],
        "cachedref",
    );
    c.start_all();
    let timeout = Duration::from_secs(30);
    c.wait_links(timeout);
    let bob_id = c.nodes[c.idx("bob")].id;
    let mut alice = c.client("alice");
    for payload in [b"".as_slice(), b"1", b"2", b"3"] {
        alice.send_to(bob_id, payload.to_vec(), None).unwrap();
    }
    wait_until("all four unicasts accepted", timeout, || {
        status(&c, "alice").pending_outbox == 0
    });

    c.kill("bob");
    c.configure("bob", "max_inbox_rows 3\n");
    c.start("bob");
    c.wait_links(timeout);
    alice.send_to(bob_id, b"4".to_vec(), None).unwrap();
    let refusals = || {
        status(&c, "alice")
            .hops
            .received
            .get("inbox_full")
            .copied()
            .unwrap_or(0)
    };
    wait_until("restored inbox pushes back", timeout, || refusals() > 0);
    let mut bob = c.client("bob");
    let mut received = Vec::new();
    let mut receive = |wait| {
        let d = bob.next(wait).unwrap().expect("pending unicast");
        bob.ack(d.src, d.msg_id).unwrap();
        received.push(d.payload);
    };
    receive(Duration::ZERO);
    receive(Duration::ZERO);

    // The app now has one free slot. Alice still owns her two-row share.
    let before = refusals();
    wait_until("alice remains at her source limit", timeout, || {
        refusals() > before
    });
    c.client("carol")
        .send_to(bob_id, b"carol".to_vec(), None)
        .unwrap();
    wait_until("carol's unicast accepted", timeout, || {
        status(&c, "carol").pending_outbox == 0
    });
    for _ in 0..4 {
        receive(timeout);
    }
    received.sort();
    assert_eq!(received, [b"".as_slice(), b"1", b"2", b"3", b"4", b"carol"]);
}

#[test]
fn single_neighbor_cannot_exhaust_offline_inbox_with_synthetic_unicast_sources() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "bob", "mallory"],
        &[("alice", "bob"), ("bob", "mallory")],
        "cachedref",
        // 6 rows -> per-source share 3 (50%), per-neighbor unicast share 4 (75%),
        // leaving 2 slots guaranteed for other neighbors and group deliveries.
        "max_inbox_rows 6\n",
    );
    for n in ["alice", "bob"] {
        c.start(n);
    }
    let timeout = Duration::from_secs(30);
    let wait_alice_bob = |c: &Cluster, what: &str| {
        wait_until(what, timeout, || {
            status(c, "alice").is_up(&c.link_name("alice", "bob"))
                && status(c, "bob").is_up(&c.link_name("bob", "alice"))
        });
    };
    wait_alice_bob(&c, "alice and bob linked");

    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("alice")].id];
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
    wait_until("alice has bob on the group tree", timeout, || {
        status(&c, "alice").trees == 1 && status(&c, "bob").trees == 1
    });
    // Allow bob's subscribe to reach alice before sending group data.
    std::thread::sleep(Duration::from_secs(1));

    let bob_id = c.nodes[c.idx("bob")].id;
    let synth_unicast = |key: &identity::NodeKey, seq: u64, body: &[u8]| {
        let src = mesh_core::NodeId(key.node_id());
        message(
            key,
            true,
            Kind::Data,
            src,
            Dest::Node(bob_id),
            msg_id(src, seq),
            None,
            body.to_vec(),
            1,
            300,
        )
    };

    let s1 = identity::NodeKey::generate();
    let s2 = identity::NodeKey::generate();
    let s3 = identity::NodeKey::generate();
    let mut mallory = Mallory::new(&c, "mallory");

    // First synthetic source reaches the 50% per-source share (3 of 6 rows).
    for i in 1..=3u64 {
        let m = synth_unicast(&s1, i, format!("s1-{i}").as_bytes());
        assert_eq!(
            mallory.send(&c, "bob", &[m])[0],
            HopReply::Accepted {
                msg_id: msg_id(mesh_core::NodeId(s1.node_id()), i).0
            }
        );
    }
    let s1_over = synth_unicast(&s1, 4, b"s1-4");
    assert_eq!(
        mallory.send(&c, "bob", std::slice::from_ref(&s1_over))[0],
        HopReply::busy(s1_over.id.0, mesh_core::Defer::InboxFull),
        "single source capped at half share"
    );

    // A second source through the same neighbor fits (honest relay aggregation
    // gets headroom past a single source's 50% cap up to the 75% neighbor cap).
    let s2_first = synth_unicast(&s2, 1, b"s2-1");
    assert_eq!(
        mallory.send(&c, "bob", std::slice::from_ref(&s2_first))[0],
        HopReply::Accepted {
            msg_id: s2_first.id.0
        }
    );

    // A third synthetic source through mallory hits the per-neighbor unicast cap.
    let s3_blocked = synth_unicast(&s3, 1, b"s3-1");
    assert_eq!(
        mallory.send(&c, "bob", std::slice::from_ref(&s3_blocked))[0],
        HopReply::busy(s3_blocked.id.0, mesh_core::Defer::InboxFull),
        "neighbor unicast cap blocks further synthetic sources"
    );

    // Restart bob: per-neighbor unicast accounting must survive restart.
    drop(mallory);
    c.kill("bob");
    c.start("bob");
    wait_alice_bob(&c, "alice and bob relinked after restart");
    let mut mallory = Mallory::new(&c, "mallory");
    assert_eq!(
        mallory.send(&c, "bob", std::slice::from_ref(&s3_blocked))[0],
        HopReply::busy(s3_blocked.id.0, mesh_core::Defer::InboxFull),
        "neighbor unicast cap survives daemon restart"
    );

    // Guaranteed headroom remains for both another neighbor's unicast AND a
    // group delivery to the same application.
    let mut alice = c.client("alice");
    alice.send_to(bob_id, b"alice-uni".to_vec(), None).unwrap();
    alice.send(tag, b"alice-grp".to_vec()).unwrap();
    wait_until(
        "alice unicast and group deliveries accepted",
        timeout,
        || status(&c, "alice").pending_outbox == 0,
    );

    // Bob's app drains and acknowledges all 6 pending deliveries intact.
    let mut bob = c.client("bob");
    let mut got = Vec::new();
    for _ in 0..6 {
        let d = bob.next(timeout).unwrap().expect("pending delivery");
        bob.ack(d.src, d.msg_id).unwrap();
        got.push(d.payload);
    }
    got.sort();
    assert_eq!(
        got,
        [
            b"alice-grp".as_slice(),
            b"alice-uni",
            b"s1-1",
            b"s1-2",
            b"s1-3",
            b"s2-1",
        ]
    );

    // After acknowledgment, mallory's neighbor unicast capacity is reclaimed.
    assert_eq!(
        mallory.send(&c, "bob", std::slice::from_ref(&s3_blocked))[0],
        HopReply::Accepted {
            msg_id: s3_blocked.id.0
        },
        "capacity reclaimed after ack"
    );
    let reclaimed = bob.next(timeout).unwrap().expect("reclaimed delivery");
    bob.ack(reclaimed.src, reclaimed.msg_id).unwrap();
    assert_eq!(reclaimed.payload, b"s3-1");
}

#[test]
fn a_relay_whose_only_branch_is_full_pushes_back_without_loss() {
    let mut c = cluster("max_outbox 1000\n");
    let tag = c.tag();
    c.kill("bob");
    // Spaced so the live links drain; rb's queue to bob (gone) fills up,
    // and rb, with no other branch, then answers ra BUSY (next hop full):
    // the backpressure reaches alice's app.
    let mut accepted = Vec::new();
    for i in 0..10u8 {
        let p = vec![b'a' + i; 200];
        match c.client("alice").send(tag, p.clone()) {
            Ok(_) => accepted.push(p),
            Err(e) => assert!(format!("{e:#}").contains("next_hop_full"), "{e:#}"),
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    std::thread::sleep(Duration::from_secs(2));
    let rb = status(&c, "rb");
    assert!(rb.metrics.next_hop_full > 0, "{:?}", rb.metrics);
    assert_eq!(rb.metrics.branch_failed_full, 0, "{:?}", rb.metrics);
    c.start("bob");
    let want: Vec<&[u8]> = accepted.iter().map(Vec::as_slice).collect();
    expect(&c, "bob", &want, Duration::from_secs(60));
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

#[test]
fn a_full_branch_fails_explicitly_and_catches_up_while_the_others_flow() {
    // rb relays to bob and carol; bob is gone, so rb's queue to him fills.
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "carol"),
        ],
        "cachedref",
        "max_outbox 1000\n",
    );
    for n in ["alice", "ra", "rb", "bob", "carol"] {
        c.start(n);
    }
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob", "carol"] {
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
    c.kill("bob");
    let payloads: Vec<Vec<u8>> = (0..6u8).map(|i| vec![b'a' + i; 200]).collect();
    for p in &payloads {
        // Never refused: carol's branch always has room.
        c.client("alice").send(tag, p.clone()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    let want: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
    // One slow branch doesn't hold up the group.
    expect(&c, "carol", &want, Duration::from_secs(30));
    let rb = status(&c, "rb");
    assert!(rb.metrics.branch_failed_full > 0, "{:?}", rb.metrics);
    assert_eq!(rb.metrics.next_hop_full, 0, "rb took everything");
    // bob's branch catches up from rb's replay window.
    c.start("bob");
    expect(&c, "bob", &want, Duration::from_secs(60));
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

#[test]
fn app_send_over_a_full_outbox_is_refused_not_lost() {
    let mut c = cluster("max_outbox 1000\n");
    let tag = c.tag();
    c.kill("ra");
    let mut alice = c.client("alice");
    let mut accepted = Vec::new();
    let mut refused = 0;
    for i in 0..10u8 {
        match alice.send(tag, vec![b'a' + i; 200]) {
            Ok(_) => accepted.push(vec![b'a' + i; 200]),
            Err(e) => {
                assert!(format!("{e:#}").contains("next_hop_full"), "{e:#}");
                refused += 1;
            }
        }
    }
    assert!(
        refused > 0 && !accepted.is_empty(),
        "accepted {}, refused {refused}",
        accepted.len()
    );
    // Everything the app was told was sent arrives once ra is back.
    c.start("ra");
    let want: Vec<&[u8]> = accepted.iter().map(Vec::as_slice).collect();
    expect(&c, "bob", &want, Duration::from_secs(60));
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}
