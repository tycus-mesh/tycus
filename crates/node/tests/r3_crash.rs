//! R3: crash injection at every delivery boundary (needs
//! `--features test-failpoints`). After each crash and restart: no
//! accepted message is lost and the application sees it exactly once.
#![cfg(feature = "test-failpoints")]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::fake::Fake;
use common::{Cluster, join_payload, message, status};
use mesh_core::msg::{Dest, Kind, Right};
use mesh_core::{Defer, MsgId, msg_id};
use node::hop::HopReply;

fn line() -> Cluster {
    Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob"],
        &[("alice", "ra"), ("ra", "rb"), ("rb", "bob")],
        "cachedref",
    )
}

fn setup(c: &Cluster) {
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
}

/// Collect bob's deliveries until `want` distinct ones arrived; fail on a
/// duplicate.
fn collect(c: &Cluster, want: usize, timeout: Duration) -> BTreeMap<MsgId, Vec<u8>> {
    let mut cl = c.client("bob");
    let mut got = BTreeMap::new();
    let deadline = Instant::now() + timeout;
    while got.len() < want && Instant::now() < deadline {
        if let Some(d) = cl.next(Duration::from_millis(500)).unwrap() {
            assert!(
                got.insert(d.msg_id, d.payload).is_none(),
                "duplicate application delivery"
            );
            cl.ack(d.src, d.msg_id).unwrap();
        }
    }
    // Nothing more arrives afterwards.
    assert!(
        cl.next(Duration::from_secs(2)).unwrap().is_none(),
        "extra delivery"
    );
    got
}

/// Arm `victim` to abort at `point` for data messages, send one message,
/// restart the victim, send another, and check both arrive exactly once.
fn crash_case(victim: &str, point: &str) {
    let mut c = line();
    for n in ["alice", "ra", "rb", "bob"] {
        if n == victim {
            c.start_with(n, Some(&format!("{point}:data")));
        } else {
            c.start(n);
        }
    }
    setup(&c);
    let tag = c.tag();
    let first = c.client("alice").send(tag, b"before the crash".to_vec());
    assert!(
        c.wait_exit(victim, Duration::from_secs(30)),
        "{victim} did not hit {point}"
    );
    // A crash of the sender's own node can fail the app call; the message
    // was committed (after_commit) or not (before_commit) accordingly.
    let expect_first = first.is_ok() || point == "app_send_after_commit";
    c.start(victim);
    if victim == "alice" {
        std::thread::sleep(Duration::from_secs(1));
    }
    c.client("alice")
        .send(tag, b"after the restart".to_vec())
        .unwrap();
    let want = if expect_first { 2 } else { 1 };
    let got = collect(&c, want, Duration::from_secs(60));
    assert_eq!(got.len(), want, "{victim}@{point}: {got:?}");
    assert!(got.values().any(|p| p == b"after the restart"));
    if expect_first {
        assert!(
            got.values().any(|p| p == b"before the crash"),
            "{victim}@{point}: accepted message lost"
        );
    }
}

#[test]
fn receiver_crash_before_commit() {
    crash_case("rb", "recv_before_commit");
}

#[test]
fn receiver_crash_after_commit() {
    crash_case("rb", "recv_after_commit");
}

#[test]
fn receiver_crash_before_reply() {
    crash_case("rb", "recv_before_reply");
}

#[test]
fn sender_crash_after_accept_before_record() {
    crash_case("ra", "sender_before_record");
}

#[test]
fn publishers_first_hop_crashes_after_accepting() {
    crash_case("ra", "recv_after_commit");
}

#[test]
fn publishers_node_crashes_after_committing_the_send() {
    crash_case("alice", "app_send_after_commit");
}

/// Inside the transaction, half way through the core's rows (R3.1): the
/// step is lost as a whole and redone from the sender's retry.
#[test]
fn receiver_crash_mid_row_writes() {
    crash_case("rb", "persist_mid_apply");
}

/// Inside the transaction, after the core's rows, before the outbox and
/// inbox rows.
#[test]
fn receiver_crash_between_core_rows_and_outbox() {
    crash_case("rb", "persist_mid_step");
}

#[test]
fn publishers_first_hop_crashes_mid_row_writes() {
    crash_case("ra", "persist_mid_apply");
}

/// The publisher's own node, mid-commit of the send: not accepted (the
/// app call fails), so nothing is owed; the next send goes through.
#[test]
fn publishers_node_crashes_mid_row_writes() {
    crash_case("alice", "persist_mid_apply");
}

/// A commit that fails (crash-only, R3.2): rb's first data ingress fails
/// in its SQL transaction (`NODE_FAIL_AT=persist_fail_step`). rb exits
/// with the error, having answered nothing: ra got no reply and retries.
/// Restarted, rb loads its rows (nothing of the failed step), takes the
/// retry, and bob gets the message exactly once. rb then forwards as
/// usual.
#[test]
fn a_failed_commit_stops_the_receiver_which_takes_the_retry_after_a_restart() {
    let mut c = line();
    for n in ["alice", "ra", "rb", "bob"] {
        if n == "rb" {
            c.start_with_env(n, &[("NODE_FAIL_AT", "persist_fail_step:data")]);
        } else {
            c.start(n);
        }
    }
    setup(&c);
    let tag = c.tag();
    c.client("alice")
        .send(tag, b"through a failed commit".to_vec())
        .unwrap();
    assert!(
        c.wait_exit("rb", Duration::from_secs(30)),
        "rb did not stop after a failed commit"
    );
    // Nothing of the failed step left rb: bob has nothing.
    assert!(
        c.client("bob")
            .next(Duration::from_secs(2))
            .unwrap()
            .is_none(),
        "a delivery from a step that never committed"
    );
    c.start("rb");
    let got = collect(&c, 1, Duration::from_secs(60));
    assert_eq!(
        got.values().collect::<Vec<_>>(),
        [&b"through a failed commit".to_vec()]
    );
    let ra = status(&c, "ra");
    assert!(
        ra.hops.received.get("no_reply").copied().unwrap_or(0) >= 1,
        "{:?}",
        ra.hops.received
    );
    c.client("alice").send(tag, b"afterwards".to_vec()).unwrap();
    let got = collect(&c, 1, Duration::from_secs(30));
    assert_eq!(got.values().collect::<Vec<_>>(), [&b"afterwards".to_vec()]);
}

/// rb's store waits `slow_ms` before each batch (`NODE_SLOW_COMMIT_MS`),
/// so the data alice sends quickly is applied in memory as several steps
/// that share one batch; rb also runs with `env`. Alice sends `n`
/// messages, rb hits its failpoint (crash or failed commit) with the batch
/// pending, and must have let nothing of those steps out: bob has
/// nothing. Restarted plainly, rb takes ra's retries and bob gets every
/// message exactly once.
fn batch_lost(env: &[(&str, &str)], n: usize) {
    let mut c = line();
    for name in ["alice", "ra", "rb", "bob"] {
        if name == "rb" {
            let mut e = vec![("NODE_SLOW_COMMIT_MS", "1500")];
            e.extend_from_slice(env);
            c.start_with_env(name, &e);
        } else {
            c.start(name);
        }
    }
    setup(&c);
    let tag = c.tag();
    let sent: Vec<Vec<u8>> = (0..n)
        .map(|i| format!("pending {i}").into_bytes())
        .collect();
    for m in &sent {
        c.client("alice").send(tag, m.clone()).unwrap();
    }
    assert!(
        c.wait_exit("rb", Duration::from_secs(60)),
        "rb did not stop at {env:?}"
    );
    assert!(
        c.client("bob")
            .next(Duration::from_secs(2))
            .unwrap()
            .is_none(),
        "a delivery from a step that was never durable"
    );
    c.start("rb");
    let got = collect(&c, n, Duration::from_secs(90));
    let mut got: Vec<Vec<u8>> = got.into_values().collect();
    got.sort();
    assert_eq!(got, sent, "{env:?}");
    let ra = status(&c, "ra");
    assert!(
        ra.hops.received.get("no_reply").copied().unwrap_or(0) >= 1,
        "ra was answered for a step that was never durable: {:?}",
        ra.hops.received
    );
}

/// A crash inside a batch's transaction, several steps applied in memory:
/// none of them was answered or forwarded, and all are redone.
#[test]
fn a_relay_crash_with_a_batch_pending_leaks_nothing() {
    batch_lost(&[("NODE_CRASH_AT", "batch_before_commit:data")], 3);
}

/// A crash right after a batch is durable, before any of its effects are
/// released: the senders retry, and dedup answers them.
#[test]
fn a_relay_crash_after_a_batch_is_durable_but_unanswered() {
    batch_lost(&[("NODE_CRASH_AT", "batch_after_commit:data")], 3);
}

/// A batch of several steps that fails to commit stops rb (crash-only)
/// with none of its steps answered; restarted, rb redoes them.
#[test]
fn a_failed_batch_stops_the_relay_and_leaks_nothing() {
    batch_lost(&[("NODE_FAIL_AT", "persist_fail_step:data")], 3);
}

/// With slow commits (batches of several steps) and no crash, every
/// message is delivered once and the relay's batches held more than one
/// step.
#[test]
fn slow_commits_batch_steps_and_deliver_everything_once() {
    let mut c = line();
    for name in ["alice", "ra", "rb", "bob"] {
        if name == "rb" {
            c.start_with_env(name, &[("NODE_SLOW_COMMIT_MS", "700")]);
        } else {
            c.start(name);
        }
    }
    setup(&c);
    let tag = c.tag();
    let sent: Vec<Vec<u8>> = (0..12)
        .map(|i| format!("batched {i}").into_bytes())
        .collect();
    for m in &sent {
        c.client("alice").send(tag, m.clone()).unwrap();
    }
    let got = collect(&c, sent.len(), Duration::from_secs(90));
    let mut got: Vec<Vec<u8>> = got.into_values().collect();
    got.sort();
    let mut want = sent.clone();
    want.sort();
    assert_eq!(got, want);
    let rb = status(&c, "rb");
    let b = &rb.storage.batches;
    assert!(b.steps > b.batches, "no batch held two steps: {b:?}");
    assert!(
        rb.storage.pipeline.pending_max_steps >= 2,
        "{:?}",
        rb.storage.pipeline
    );
}

/// Backpressure: with at most one step pending (`max_pending_steps 1`) and
/// rb's commits slow, rb sets new inputs aside until its store catches up
/// (counted), and still delivers everything once.
#[test]
fn a_relay_over_its_pending_bound_sets_inputs_aside_and_loses_nothing() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob"],
        &[("alice", "ra"), ("ra", "rb"), ("rb", "bob")],
        "cachedref",
        "max_pending_steps 1\n",
    );
    for name in ["alice", "ra", "rb", "bob"] {
        if name == "rb" {
            c.start_with_env(name, &[("NODE_SLOW_COMMIT_MS", "300")]);
        } else {
            c.start(name);
        }
    }
    setup(&c);
    let tag = c.tag();
    let sent: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("bounded {i}").into_bytes())
        .collect();
    for m in &sent {
        c.client("alice").send(tag, m.clone()).unwrap();
    }
    let got = collect(&c, sent.len(), Duration::from_secs(90));
    let mut got: Vec<Vec<u8>> = got.into_values().collect();
    got.sort();
    assert_eq!(got, sent);
    let p = status(&c, "rb").storage.pipeline;
    assert!(p.deferred >= 1, "{p:?}");
}

/// A step that ends an attempt frees its stream (and the link's attempt
/// slot); the next entry may start only once that step is durable. ra
/// holds a durable backlog for the fake, restarts with slow commits, and
/// dies inside the batch that records the fake's acceptance of the first
/// message: by then the fake must have been offered nothing else, or the
/// restart (the first message pending again) would resend it after the
/// second, reordering the stream.
#[test]
fn a_freed_stream_waits_for_the_step_that_freed_it() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "fake"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        "",
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let tag = c.tag();
    let ra = c.nodes[c.idx("ra")].id;
    let mut alice = c.client("alice");
    alice
        .subscribe(
            tag,
            vec![ra],
            Some(c.cap("alice", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
    alice
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    let join = message(
        &fake.key,
        true,
        Kind::Subscribe,
        fake.id,
        Dest::Group(tag),
        msg_id(fake.id, 1),
        Some(c.cap("fake", Right::Subscribe, 1)),
        join_payload(&[ra]),
        0,
        60,
    );
    assert!(matches!(
        fake.send(&c, "ra", &[join])[0],
        HopReply::Accepted { .. }
    ));
    std::thread::sleep(Duration::from_secs(1));
    let take = Arc::new(AtomicBool::new(false));
    let offered = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    {
        let (take, offered) = (take.clone(), offered.clone());
        fake.script(move |m, _| {
            if m.kind != Kind::Data {
                return Some(HopReply::Accepted { msg_id: m.id.0 });
            }
            Some(if take.load(Ordering::SeqCst) {
                offered.lock().unwrap().push(m.payload.clone());
                HopReply::Accepted { msg_id: m.id.0 }
            } else {
                HopReply::busy(m.id.0, Defer::InboxFull)
            })
        });
    }
    let backlog: Vec<Vec<u8>> = (0..3)
        .map(|i| format!("backlog {i}").into_bytes())
        .collect();
    for p in &backlog {
        alice.send(tag, p.clone()).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while !fake
        .log()
        .iter()
        .any(|(m, n)| m.payload == backlog[0] && *n >= 2)
    {
        assert!(Instant::now() < deadline, "the backlog is never deferred");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(status(&c, "ra").pending_outbox, 3);
    c.kill("ra");
    take.store(true, Ordering::SeqCst);
    c.start_with_env(
        "ra",
        &[
            ("NODE_SLOW_COMMIT_MS", "1500"),
            ("NODE_CRASH_AT", "batch_before_commit:data"),
        ],
    );
    fake.connect(&c, "ra");
    assert!(
        c.wait_exit("ra", Duration::from_secs(60)),
        "ra did not record an acceptance"
    );
    assert_eq!(
        *offered.lock().unwrap(),
        [backlog[0].clone()],
        "offered more before the first acceptance was durable"
    );
    c.start("ra");
    fake.connect(&c, "ra");
    let deadline = Instant::now() + Duration::from_secs(60);
    while status(&c, "ra").pending_outbox > 0 {
        assert!(Instant::now() < deadline, "ra's queue never drains");
        std::thread::sleep(Duration::from_millis(200));
    }
    let mut firsts: Vec<Vec<u8>> = Vec::new();
    for p in offered.lock().unwrap().iter() {
        if !firsts.contains(p) {
            firsts.push(p.clone());
        }
    }
    assert_eq!(firsts, backlog, "stream order across the crash");
}

/// alice — ra (root) — a scripted subscriber (the fake). ra holds a
/// backlog of data for the fake (deferred, backing off), is restarted
/// armed to abort at `point` for data, aborts there while alice sends one
/// more message, and restarts again: its scheduler is rebuilt from the
/// rows each time. Once the fake takes data, the data it accepted, in
/// order, must be exactly `expected(backlog, last)`.
fn crash_relay_with_a_backlog(point: &str, expected: impl Fn(&[Vec<u8>], &[u8]) -> Vec<Vec<u8>>) {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "ra", "fake"],
        &[("alice", "ra"), ("ra", "fake")],
        "cachedref",
        "",
    );
    c.start("alice");
    c.start("ra");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "ra");
    let tag = c.tag();
    let ra = c.nodes[c.idx("ra")].id;
    let mut alice = c.client("alice");
    alice
        .subscribe(
            tag,
            vec![ra],
            Some(c.cap("alice", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
    alice
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    let join = message(
        &fake.key,
        true,
        Kind::Subscribe,
        fake.id,
        Dest::Group(tag),
        msg_id(fake.id, 1),
        Some(c.cap("fake", Right::Subscribe, 1)),
        join_payload(&[ra]),
        0,
        60,
    );
    assert!(matches!(
        fake.send(&c, "ra", &[join])[0],
        HopReply::Accepted { .. }
    ));
    std::thread::sleep(Duration::from_secs(1));
    // The fake defers data until `take`; what it accepts is recorded.
    let take = Arc::new(AtomicBool::new(false));
    let accepted = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    {
        let (take, accepted) = (take.clone(), accepted.clone());
        fake.script(move |m, _| {
            if m.kind != Kind::Data {
                return Some(HopReply::Accepted { msg_id: m.id.0 });
            }
            Some(if take.load(Ordering::SeqCst) {
                accepted.lock().unwrap().push(m.payload.clone());
                HopReply::Accepted { msg_id: m.id.0 }
            } else {
                HopReply::busy(m.id.0, Defer::InboxFull)
            })
        });
    }
    let backlog: Vec<Vec<u8>> = (0..3)
        .map(|i| format!("backlog {i}").into_bytes())
        .collect();
    for p in &backlog {
        alice.send(tag, p.clone()).unwrap();
    }
    let wait = |what: &str, f: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !f() {
            assert!(Instant::now() < deadline, "{point}: timed out: {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait("the backlog is deferred", &|| {
        fake.log()
            .iter()
            .any(|(m, n)| m.payload == backlog[0] && *n >= 2)
    });
    assert_eq!(status(&c, "ra").pending_outbox, 3);
    // Restart ra armed; the sender's crash point is reached when the fake
    // accepts.
    c.kill("ra");
    c.start_with("ra", Some(&format!("{point}:data")));
    if point == "sender_before_record" {
        take.store(true, Ordering::SeqCst);
    }
    fake.connect(&c, "ra");
    let last = b"after the backlog".to_vec();
    let sent = c.client("alice").send(tag, last.clone());
    assert!(sent.is_ok(), "{point}: alice's own send: {sent:?}");
    assert!(
        c.wait_exit("ra", Duration::from_secs(60)),
        "ra did not hit {point}"
    );
    c.start("ra");
    fake.connect(&c, "ra");
    take.store(true, Ordering::SeqCst);
    let want = expected(&backlog, &last);
    let count = |v: &[Vec<u8>], p: &Vec<u8>| v.iter().filter(|q| *q == p).count();
    wait("everything reaches the fake", &|| {
        let got = accepted.lock().unwrap();
        want.iter().all(|p| count(&got, p) >= count(&want, p))
    });
    wait("ra's queue drains", &|| {
        status(&c, "ra").pending_outbox == 0
    });
    std::thread::sleep(Duration::from_secs(2));
    // A reply lost to a connection replaced after the restart (both sides
    // dial) makes one more offer, which the receiver dedups: compare the
    // order of first offers, and require at least the expected offers.
    let got = accepted.lock().unwrap().clone();
    let firsts = |v: &[Vec<u8>]| {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for p in v {
            if !out.contains(p) {
                out.push(p.clone());
            }
        }
        out
    };
    assert_eq!(firsts(&got), firsts(&want), "{point}: order");
    for p in &want {
        assert!(count(&got, p) >= count(&want, p), "{point}: {got:?}");
    }
}

#[test]
fn a_relay_crash_before_committing_keeps_its_backlog() {
    // `last` was not taken: alice resends it after the restart.
    crash_relay_with_a_backlog("recv_before_commit", |backlog, last| {
        let mut w = backlog.to_vec();
        w.push(last.to_vec());
        w
    });
}

#[test]
fn a_relay_crash_mid_row_writes_keeps_its_backlog() {
    // Half the new message's rows were written, none committed: `last`
    // was not taken and is resent; the backlog's rows are untouched.
    crash_relay_with_a_backlog("persist_mid_apply", |backlog, last| {
        let mut w = backlog.to_vec();
        w.push(last.to_vec());
        w
    });
}

#[test]
fn a_relay_crash_after_committing_keeps_its_backlog_and_the_new_message() {
    crash_relay_with_a_backlog("recv_after_commit", |backlog, last| {
        let mut w = backlog.to_vec();
        w.push(last.to_vec());
        w
    });
}

#[test]
fn a_relay_crash_before_recording_an_acceptance_offers_it_again() {
    // The first backlog message was accepted but not recorded: offered
    // once more (the receiver dedups it), then the rest, in order.
    crash_relay_with_a_backlog("sender_before_record", |backlog, last| {
        let mut w = vec![backlog[0].clone()];
        w.extend(backlog.iter().cloned());
        w.push(last.to_vec());
        w
    });
}

#[test]
fn app_that_crashes_before_ack_gets_the_message_again() {
    let mut c = line();
    c.start_all();
    setup(&c);
    c.client("alice").send(c.tag(), b"hello".to_vec()).unwrap();
    // The app reads but "crashes" (drops its client) before acknowledging.
    let first = {
        let mut cl = c.client("bob");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(d) = cl.next(Duration::from_millis(500)).unwrap() {
                break d;
            }
            assert!(Instant::now() < deadline);
        }
    };
    // Even across a restart of bob's node, it is offered again until acked.
    c.kill("bob");
    c.start("bob");
    let mut cl = c.client("bob");
    let again = cl
        .next(Duration::from_secs(10))
        .unwrap()
        .expect("offered again");
    assert_eq!(again, first);
    cl.ack(again.src, again.msg_id).unwrap();
    assert!(
        cl.next(Duration::from_secs(2)).unwrap().is_none(),
        "gone once acknowledged"
    );
}
