//! The scheduling policy, ported from the daemon's store tests
//! (`crates/node/src/store.rs`) and the scheduler-level behaviours of
//! `crates/node/tests/r9_rejections.rs` and `r10_control_budget.rs`.

use std::collections::BTreeMap;

use link_sched::*;
use mesh_core::{Defer, GroupTag, MsgId, MsgKey, NodeId, Refusal, SEC, Time};

type Sched = Scheduler<u8>;

const T0: Time = 1_000 * SEC;
const PEER: u8 = 2;

fn cfg() -> Config {
    Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 512,
        keep_accepted: 60 * SEC,
    }
}

fn sched(cfg: Config) -> Sched {
    Sched::new(cfg).unwrap()
}

/// Every neighbor is reachable: the peers of [`on`] each over the link
/// they are named after, `PEER` and any other over link 0.
fn any(p: &u8, _len: usize) -> Option<u32> {
    Some(if *p >= 10 { (*p - 10) as u32 } else { 0 })
}

/// No neighbor is reachable.
fn none(_: &u8, _len: usize) -> Option<u32> {
    None
}

/// Only `PEER` is reachable, over link 0.
fn to_peer(p: &u8, _len: usize) -> Option<u32> {
    (*p == PEER).then_some(0)
}

fn key(n: u8) -> MsgKey {
    MsgKey {
        src: NodeId([3; 16]),
        id: MsgId([n; 8]),
    }
}

fn g(n: u8) -> GroupTag {
    GroupTag([n; 16])
}

fn req(n: u8, kind: Kind, stream: Stream) -> Request<u8> {
    Request {
        peer: PEER,
        key: key(n),
        bytes: vec![n; 10],
        kind,
        stream,
        expires: T0 + 100 * SEC,
    }
}

fn data(n: u8, group: u8) -> Request<u8> {
    req(n, Kind::Data, Stream::Group(g(group)))
}

fn join(n: u8, group: u8) -> Request<u8> {
    req(n, Kind::Join, Stream::Group(g(group)))
}

fn prune(n: u8, group: u8) -> Request<u8> {
    req(n, Kind::Prune, Stream::Group(g(group)))
}

fn rev(n: u8, subject: u8, rights: u8, version: u32, sync: bool) -> Request<u8> {
    req(
        n,
        Kind::Revocation(Revocation {
            subject: NodeId([subject; 16]),
            rights,
            version,
            sync,
        }),
        Stream::Group(g(1)),
    )
}

fn admit(s: &mut Sched, r: Request<u8>) -> EntryId {
    match s.admit(r, T0).unwrap() {
        Admission::Queued(id) => id,
        other => panic!("not queued: {other:?}"),
    }
}

fn queue(s: &mut Sched, rows: Vec<Request<u8>>) {
    for r in rows {
        admit(s, r);
    }
}

/// Message numbers of pending entries, by entry id.
fn pending(s: &Sched) -> Vec<u8> {
    s.entries()
        .filter(|e| e.state == State::Pending)
        .map(|e| e.key.id.0[0])
        .collect()
}

/// Exactly one transmission to `PEER` due at `now`.
fn send(s: &mut Sched, now: Time) -> Transmit<u32, u8> {
    let mut t = s.poll_transmit(now, to_peer);
    assert_eq!(t.len(), 1, "{t:?}");
    t.pop().unwrap()
}

fn sent(t: &Transmit<u32, u8>) -> u8 {
    t.key.id.0[0]
}

fn reply(s: &mut Sched, t: &Transmit<u32, u8>, r: Reply, now: Time) {
    s.complete(t.attempt, &t.peer, r, now).unwrap();
}

fn outcomes(s: &mut Sched) -> Vec<Outcome<u8>> {
    s.take_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Outcome(o) => Some(o),
            _ => None,
        })
        .collect()
}

fn rooms(s: &mut Sched) -> Vec<(u8, Quota)> {
    s.take_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Room { peer, quota } => Some((peer, quota)),
            _ => None,
        })
        .collect()
}

// --- store.rs unit tests ---------------------------------------------------

#[test]
fn joins_coalesce_per_group_but_never_in_flight() {
    let mut s = sched(Config {
        concurrency: 8,
        ..cfg()
    });
    // Three refreshes for group 1 before anything is sent, one for 2.
    queue(&mut s, vec![join(1, 1), join(2, 2), join(3, 1), join(4, 1)]);
    assert_eq!(pending(&s), vec![2, 4], "one join per group");
    // Both go in flight. A prune doesn't replace the in-flight join.
    let t = s.poll_transmit(T0, any);
    assert_eq!(t.iter().map(sent).collect::<Vec<_>>(), vec![2, 4]);
    queue(&mut s, vec![prune(5, 1)]);
    assert_eq!(pending(&s), vec![2, 4, 5], "in-flight join untouched");
    // The join comes back unaccepted: the newer prune retires it.
    for t in &t {
        reply(&mut s, t, Reply::BusyUnknown(250), T0);
    }
    assert_eq!(pending(&s), vec![2, 5]);
    queue(&mut s, vec![join(6, 1)]);
    assert_eq!(pending(&s), vec![2, 6]);
    // Data for the group is never coalesced.
    queue(&mut s, vec![data(7, 1), data(8, 1)]);
    assert_eq!(pending(&s), vec![2, 6, 7, 8]);
}

#[test]
fn revocations_coalesce_only_when_fully_implied() {
    let mut s = sched(cfg());
    // v1 {publish}, then v2 {publish, subscribe}: v1 is implied.
    queue(
        &mut s,
        vec![rev(1, 9, 0b10, 1, false), rev(2, 9, 0b11, 2, false)],
    );
    assert_eq!(pending(&s), vec![2]);
    // v3 {publish} does not imply v2's subscribe revocation: both stay.
    queue(&mut s, vec![rev(3, 9, 0b10, 3, false)]);
    assert_eq!(pending(&s), vec![2, 3]);
    // Another subject is independent.
    queue(&mut s, vec![rev(4, 8, 0b11, 1, false)]);
    assert_eq!(pending(&s), vec![2, 3, 4]);
    // A sync request is only replaced by a sync request.
    queue(
        &mut s,
        vec![rev(5, 7, 0b11, 1, true), rev(6, 7, 0b11, 1, false)],
    );
    assert_eq!(pending(&s), vec![2, 3, 4, 5, 6]);
    queue(&mut s, vec![rev(7, 7, 0b11, 1, true)]);
    assert_eq!(
        pending(&s),
        vec![2, 3, 4, 7],
        "sync and plain copy both implied"
    );
    // A superseded entry can be queued afresh later.
    queue(&mut s, vec![rev(1, 9, 0b10, 1, false)]);
    assert!(pending(&s).contains(&1));
}

#[test]
fn implies_matches_the_daemon() {
    let r = |rights, version, sync| {
        Kind::Revocation(Revocation {
            subject: NodeId([9; 16]),
            rights,
            version,
            sync,
        })
    };
    assert!(implies(&Kind::Join, &Kind::Prune));
    assert!(implies(&Kind::Prune, &Kind::Join));
    assert!(!implies(&Kind::Join, &Kind::Data));
    assert!(!implies(&Kind::Data, &Kind::Data));
    assert!(!implies(&Kind::Control, &Kind::Control));
    assert!(!implies(&Kind::Join, &r(1, 1, false)));
    assert!(implies(&r(0b11, 2, false), &r(0b10, 1, false)));
    assert!(implies(&r(0b11, 2, false), &r(0b11, 2, false)));
    assert!(
        !implies(&r(0b01, 2, false), &r(0b11, 2, false)),
        "same version, other rights"
    );
    assert!(
        !implies(&r(0b10, 2, false), &r(0b11, 1, false)),
        "rights not covered"
    );
    assert!(!implies(&r(0b11, 1, false), &r(0b11, 2, false)), "older");
    assert!(!implies(&r(0b11, 2, false), &r(0b11, 1, true)), "sync kept");
    assert!(implies(&r(0b11, 2, true), &r(0b11, 1, true)));
    let other = Kind::Revocation(Revocation {
        subject: NodeId([8; 16]),
        rights: 0,
        version: 0,
        sync: false,
    });
    assert!(!implies(&r(0b11, 2, false), &other), "other subject");
}

#[test]
fn an_entry_in_flight_is_retired_when_it_returns_superseded() {
    let mut s = sched(cfg());
    queue(&mut s, vec![rev(1, 9, 0b10, 1, false)]);
    let v1 = send(&mut s, T0);
    // v2 arrives while v1 is in flight: v1 is left alone...
    queue(&mut s, vec![rev(2, 9, 0b11, 2, false)]);
    assert_eq!(pending(&s), vec![1, 2]);
    s.take_events();
    // ...and retired when it comes back without being taken.
    reply(&mut s, &v1, Reply::Busy(Defer::NextHopFull), T0);
    assert_eq!(pending(&s), vec![2]);
    let ev = s.take_events();
    assert_eq!(
        ev,
        vec![Event::Change(Change::Removed {
            id: v1.entry,
            reason: Removal::Superseded
        })],
        "retired, no Busy outcome"
    );
    let v2 = send(&mut s, T0);
    reply(&mut s, &v2, Reply::Busy(Defer::NextHopFull), T0);
    assert_eq!(pending(&s), vec![2], "newest stays");
}

#[test]
fn closing_a_branch_drops_its_pending_data_only() {
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1)]);
    let first = send(&mut s, T0);
    queue(&mut s, vec![data(2, 2), join(3, 1), data(4, 1)]);
    assert_eq!(s.close_branch(&PEER, g(1)), 1);
    assert_eq!(
        pending(&s),
        vec![1, 2, 3],
        "in-flight data and other groups kept"
    );
    // The abandoned entry is dropped when it comes back unaccepted.
    s.take_events();
    reply(&mut s, &first, Reply::Busy(Defer::NotOnTree), T0);
    assert_eq!(pending(&s), vec![2, 3]);
    assert_eq!(
        s.take_events(),
        vec![Event::Change(Change::Removed {
            id: first.entry,
            reason: Removal::NoLongerOwed
        })]
    );
}

#[test]
fn an_abandoned_entry_ends_with_its_answer_only_if_accepted_or_refused() {
    let lost = Reply::Lost {
        connection_replaced: false,
    };
    // Busy, lost, lost after expiry: no longer owed, no outcome.
    for (r, at) in [
        (Reply::Busy(Defer::NextHopFull), T0),
        (Reply::BusyUnknown(99), T0),
        (Reply::RejectedUnknown(99), T0),
        (lost, T0),
        (lost, T0 + 200 * SEC),
    ] {
        let mut s = sched(cfg());
        queue(&mut s, vec![data(1, 1)]);
        let t = send(&mut s, T0);
        assert_eq!(s.close_branch(&PEER, g(1)), 0);
        s.take_events();
        reply(&mut s, &t, r, at);
        assert_eq!(
            s.take_events(),
            vec![Event::Change(Change::Removed {
                id: t.entry,
                reason: Removal::NoLongerOwed
            })],
            "{r:?}"
        );
        assert!(s.entries().next().is_none());
    }
    // Accepted: custody moved anyway. Refused: remembered as rejected.
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1), data(2, 1)]);
    let t = send(&mut s, T0);
    s.close_branch(&PEER, g(1));
    s.take_events();
    reply(&mut s, &t, Reply::Accepted, T0);
    assert!(matches!(
        &outcomes(&mut s)[..],
        [Outcome {
            verdict: Verdict::Accepted { .. },
            ..
        }]
    ));
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1)]);
    let t = send(&mut s, T0);
    s.close_branch(&PEER, g(1));
    s.take_events();
    reply(&mut s, &t, Reply::Rejected(Refusal::Unauthorized), T0);
    assert!(matches!(
        &outcomes(&mut s)[..],
        [Outcome {
            verdict: Verdict::Rejected { .. },
            ..
        }]
    ));
    assert_eq!(s.entry(t.entry).unwrap().state, State::Rejected);
}

#[test]
fn an_abandoned_entry_is_not_reported_in_flight_so_a_rejoin_offers_it_again() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = send(&mut s, T0);
    assert!(s.in_flight_to(&PEER).contains(&key(1)));
    s.close_branch(&PEER, g(1));
    assert!(
        s.in_flight_to(&PEER).is_empty(),
        "no longer owed: a replay to a rejoined branch must not skip it"
    );
    // The replay offers it again: the same entry, owed again.
    assert_eq!(s.admit(data(1, 1), T0).unwrap(), Admission::Duplicate(id));
    assert!(s.in_flight_to(&PEER).contains(&key(1)));
    reply(
        &mut s,
        &t,
        Reply::Lost {
            connection_replaced: false,
        },
        T0,
    );
    assert_eq!(pending(&s), vec![1], "kept and retried");
}

#[test]
fn retired_revocations_go_for_every_neighbor_and_spare_in_flight_ones() {
    let mut s = sched(cfg());
    queue(
        &mut s,
        vec![
            rev(1, 9, 1, 1, false),
            on(1, rev(2, 9, 1, 1, false)),
            rev(3, 8, 1, 1, false),
        ],
    );
    let mut other = rev(4, 9, 1, 1, false);
    other.stream = Stream::Group(g(5));
    admit(&mut s, other);
    let t = s.poll_transmit(T0, any);
    assert_eq!(t.iter().map(sent).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(
        s.retire_revocations(g(1)),
        1,
        "3 removed; 1 and 2 in flight"
    );
    assert_eq!(pending(&s), vec![1, 2, 4]);
    for t in &t {
        reply(&mut s, t, Reply::Busy(Defer::NextHopFull), T0);
    }
    assert_eq!(pending(&s), vec![4], "other group kept");
}

#[test]
fn duplicates_are_ignored_and_failed_entries_requeue_at_the_tail() {
    let mut s = sched(cfg());
    let a = admit(&mut s, data(1, 1));
    assert_eq!(s.admit(data(1, 1), T0).unwrap(), Admission::Duplicate(a));
    let mut other = data(1, 1);
    other.key.src = NodeId([4; 16]);
    let b = admit(&mut s, other.clone());
    assert_ne!(a, b, "same id, other source: distinct");
    let mut to_other_peer = data(1, 1);
    to_other_peer.peer = 9;
    admit(&mut s, to_other_peer);
    // Refused for good; the other accepted.
    let t = send(&mut s, T0);
    assert_eq!(t.entry, a);
    reply(&mut s, &t, Reply::Rejected(Refusal::Unauthorized), T0);
    let t = send(&mut s, T0);
    assert_eq!(t.entry, b);
    reply(&mut s, &t, Reply::Accepted, T0);
    // Re-admitted: neither is queued again.
    assert_eq!(
        s.admit(data(1, 1), T0).unwrap(),
        Admission::AlreadyRejected(a)
    );
    assert_eq!(
        s.admit(other.clone(), T0).unwrap(),
        Admission::AlreadyAccepted(b)
    );
    // Expired: queued afresh at the tail.
    let mut late = data(1, 1);
    late.key.id = MsgId([7; 8]);
    late.expires = T0;
    let c = admit(&mut s, late.clone());
    s.expire(T0 + 1);
    let d = admit(&mut s, late);
    assert!(d > c, "revived at the tail");
    assert_eq!(s.entry(d).unwrap().attempts, 0);
    // Accepted entries are forgotten once past expiry plus keep_accepted.
    let exp = T0 + 100 * SEC;
    s.expire(exp + 60 * SEC);
    assert!(s.entry(b).is_some());
    s.take_events();
    s.expire(exp + 60 * SEC + 1);
    assert!(s.entry(b).is_none());
    assert!(s.take_events().contains(&Event::Change(Change::Removed {
        id: b,
        reason: Removal::Forgotten
    })));
}

// --- r9 / r10 behaviours ---------------------------------------------------

#[test]
fn a_permanent_refusal_is_offered_exactly_once() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = send(&mut s, T0);
    s.take_events();
    reply(&mut s, &t, Reply::Rejected(Refusal::Revoked), T0);
    assert_eq!(
        outcomes(&mut s),
        vec![Outcome {
            entry: id,
            peer: PEER,
            key: key(1),
            expires: T0 + 100 * SEC,
            verdict: Verdict::Rejected {
                refusal: Refusal::Revoked,
                bytes: vec![1; 10].into()
            }
        }]
    );
    // Kept without its bytes; offered again, over any link, it is not
    // queued, and nothing is sent.
    let e = s.entry(id).unwrap();
    assert_eq!((e.state, e.bytes.len()), (State::Rejected, 0));
    assert_eq!(s.pending_len(), 0);
    assert_eq!(
        s.admit(data(1, 1), T0 + SEC).unwrap(),
        Admission::AlreadyRejected(id)
    );
    assert_eq!(
        s.would_admit(&data(1, 1)).unwrap(),
        Admission::AlreadyRejected(id)
    );
    assert!(s.in_flight_to(&PEER).is_empty());
    assert!(s.poll_transmit(T0 + SEC, any).is_empty());
    // Another peer is asked on its own.
    let mut other = data(1, 1);
    other.peer = 9;
    assert!(matches!(
        s.admit(other, T0 + SEC).unwrap(),
        Admission::Queued(_)
    ));
}

#[test]
fn a_refusal_holds_over_every_link() {
    // The peer is reached over link 0, then over link 1 (its path moved).
    let link = |l: u32| move |p: &u8, _: usize| (*p == PEER).then_some(l);
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = s.poll_transmit(T0, link(0)).remove(0);
    assert_eq!(t.link, 0);
    reply(&mut s, &t, Reply::Rejected(Refusal::Unauthorized), T0);
    // Offered again by any path of the core (a replay over the new link):
    // nothing is queued or sent, over either link.
    assert_eq!(
        s.admit(data(1, 1), T0).unwrap(),
        Admission::AlreadyRejected(id)
    );
    assert!(s.poll_transmit(T0 + SEC, link(1)).is_empty());
    assert!(s.poll_transmit(T0 + SEC, link(0)).is_empty());
    assert_eq!(
        s.next_wakeup(link(1)),
        Some(T0 + 160 * SEC + 1),
        "only its forgetting"
    );
}

#[test]
fn a_rejected_entry_is_forgotten_on_the_accepted_schedule() {
    let mut s = sched(cfg());
    let a = admit(&mut s, data(1, 1));
    let b = admit(&mut s, data(2, 1));
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Rejected(Refusal::Revoked), T0);
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(s.settled_len(), 2);
    // Both expire at T0 + 100 s and are kept 60 s past it.
    let exp = T0 + 100 * SEC;
    assert_eq!(s.next_wakeup(any), Some(exp + 60 * SEC + 1));
    s.expire(exp + 60 * SEC);
    assert!(s.entry(a).is_some() && s.entry(b).is_some());
    s.take_events();
    s.expire(exp + 60 * SEC + 1);
    assert_eq!(
        s.take_events(),
        vec![
            Event::Change(Change::Removed {
                id: a,
                reason: Removal::Forgotten
            }),
            Event::Change(Change::Removed {
                id: b,
                reason: Removal::Forgotten
            }),
        ]
    );
    s.check_consistent();
    // Forgotten: offered again, it is queued again.
    assert!(matches!(
        s.admit(data(1, 1), exp + 61 * SEC).unwrap(),
        Admission::Queued(_)
    ));
}

#[test]
fn a_rejected_entry_outlives_a_newer_implying_one() {
    let mut s = sched(cfg());
    let old = admit(&mut s, join(1, 1));
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Rejected(Refusal::Unauthorized), T0);
    // A newer join for the group supersedes pending joins only.
    admit(&mut s, join(2, 1));
    assert_eq!(s.entry(old).unwrap().state, State::Rejected);
    assert_eq!(
        s.admit(join(1, 1), T0).unwrap(),
        Admission::AlreadyRejected(old)
    );
    s.check_consistent();
}

#[test]
fn retryable_and_unknown_replies_keep_the_message() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let mut now = T0;
    for r in [
        Reply::Busy(Defer::NextHopFull),
        Reply::RejectedUnknown(250),
        Reply::BusyUnknown(251),
        Reply::Lost {
            connection_replaced: false,
        },
    ] {
        let t = send(&mut s, now);
        reply(&mut s, &t, r, now);
        now = s.entry(id).unwrap().next_try;
    }
    let t = send(&mut s, now);
    s.take_events();
    reply(&mut s, &t, Reply::Accepted, now);
    assert!(matches!(
        outcomes(&mut s)[..],
        [Outcome {
            verdict: Verdict::Accepted { .. },
            ..
        }]
    ));
    assert!(
        s.poll_transmit(now + 1000 * SEC, any).is_empty(),
        "no attempts after acceptance"
    );
}

#[test]
fn busy_is_reported_with_its_next_try() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = send(&mut s, T0);
    s.take_events();
    reply(&mut s, &t, Reply::Busy(Defer::NotOnTree), T0);
    assert_eq!(
        outcomes(&mut s),
        vec![Outcome {
            entry: id,
            peer: PEER,
            key: key(1),
            expires: T0 + 100 * SEC,
            verdict: Verdict::Busy {
                defer: Defer::NotOnTree,
                next_try: T0 + SEC / 2
            }
        }]
    );
    assert_eq!(s.entry(id).unwrap().state, State::Pending, "still owed");
}

#[test]
fn a_deferred_stream_does_not_hold_up_other_groups() {
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 2)]);
    let mut now = T0;
    for _ in 0..2 {
        let t = send(&mut s, now);
        reply(&mut s, &t, Reply::Busy(Defer::NotOnTree), now);
        now = s.entry(t.entry).unwrap().next_try;
    }
    now -= 1;
    // Group 1's data flows past it, in order.
    queue(&mut s, (2..7).map(|n| data(n, 1)).collect());
    for n in 2..7 {
        let t = send(&mut s, now);
        assert_eq!(sent(&t), n);
        reply(&mut s, &t, Reply::Accepted, now);
    }
    assert_eq!(pending(&s), vec![1], "only group 2's entry still waits");
}

#[test]
fn a_backing_off_join_holds_its_groups_data() {
    let mut s = sched(cfg());
    queue(&mut s, vec![join(1, 1), data(2, 1), data(3, 2)]);
    let j = send(&mut s, T0);
    assert_eq!(sent(&j), 1, "control before data");
    reply(&mut s, &j, Reply::Busy(Defer::ControlBudget), T0);
    // Group 1's data waits for its join; group 2's goes.
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 3);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert!(
        s.poll_transmit(T0, any).is_empty(),
        "data never passes its join"
    );
    let due = s.entry(j.entry).unwrap().next_try;
    let j = send(&mut s, due);
    assert_eq!(sent(&j), 1);
    reply(&mut s, &j, Reply::Accepted, due);
    assert_eq!(sent(&send(&mut s, due)), 2);
}

#[test]
fn revocations_go_first_and_hold_up_nothing_else() {
    let mut s = sched(cfg());
    queue(
        &mut s,
        vec![
            data(1, 1),
            join(2, 1),
            rev(3, 9, 1, 1, false),
            rev(4, 9, 1, 2, false),
        ],
    );
    // rev 3 is superseded by rev 4 (same rights, newer version).
    assert_eq!(pending(&s), vec![1, 2, 4]);
    let r = send(&mut s, T0);
    assert_eq!(sent(&r), 4, "revocation first");
    reply(&mut s, &r, Reply::Busy(Defer::NextHopFull), T0);
    // A backing-off revocation blocks neither the group's join nor data.
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 2);
    reply(&mut s, &t, Reply::Accepted, T0);
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 1);
    reply(&mut s, &t, Reply::Accepted, T0);
    // A revocation passes a backing-off join of its group.
    queue(&mut s, vec![join(5, 1)]);
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 5);
    reply(&mut s, &t, Reply::Busy(Defer::ControlBudget), T0 + 1);
    let due = s.entry(r.entry).unwrap().next_try;
    assert!(due < s.entry(t.entry).unwrap().next_try);
    assert_eq!(sent(&send(&mut s, due)), 4);
}

#[test]
fn revocations_are_never_refused() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        max_control_groups: 1,
        ..cfg()
    });
    queue(&mut s, vec![data(1, 1), data(2, 1)]);
    assert_eq!(
        s.admit(data(3, 1), T0).unwrap(),
        Admission::Refused(Quota::DataBytes)
    );
    queue(&mut s, vec![join(4, 1)]);
    assert_eq!(
        s.admit(join(5, 2), T0).unwrap(),
        Admission::Refused(Quota::ControlGroups)
    );
    let mut r = rev(6, 9, 1, 1, false);
    r.bytes = vec![0; 1000];
    r.stream = Stream::Group(g(2));
    assert!(matches!(s.admit(r, T0).unwrap(), Admission::Queued(_)));
    // And it goes first.
    assert_eq!(sent(&send(&mut s, T0)), 6);
}

#[test]
fn a_refused_admission_queues_nothing_and_room_is_reported() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        max_control_groups: 1,
        ..cfg()
    });
    queue(&mut s, vec![data(1, 2), data(2, 2)]);
    s.take_events();
    assert_eq!(
        s.admit(data(3, 2), T0).unwrap(),
        Admission::Refused(Quota::DataBytes)
    );
    assert_eq!(pending(&s), vec![1, 2]);
    assert!(s.take_events().is_empty(), "nothing changed");
    assert!(!s.in_flight_to(&PEER).contains(&key(3)));
    // A join that replaces one for the same group is admitted at the cap.
    queue(&mut s, vec![join(4, 1), join(5, 1)]);
    assert_eq!(pending(&s), vec![1, 2, 5]);
    assert_eq!(
        s.admit(join(6, 2), T0).unwrap(),
        Admission::Refused(Quota::ControlGroups)
    );
    s.take_events();
    // Delivering data frees room.
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 5);
    let d = send_after(&mut s, &t, Reply::Busy(Defer::ControlBudget));
    assert_eq!(sent(&d), 1);
    reply(&mut s, &d, Reply::Accepted, T0);
    assert_eq!(rooms(&mut s), vec![(PEER, Quota::DataBytes)]);
    assert_eq!(
        s.admit(data(3, 2), T0).unwrap(),
        Admission::Queued(EntryId(5)),
        "the retry fits"
    );
    // Reported once per refusal.
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert!(rooms(&mut s).is_empty());
    // The group's slot is held until no join or prune for it is queued.
    let due = s.entry(EntryId(4)).unwrap().next_try;
    let j = send(&mut s, due);
    assert_eq!(sent(&j), 5);
    reply(&mut s, &j, Reply::Accepted, due);
    assert_eq!(rooms(&mut s), vec![(PEER, Quota::ControlGroups)]);
    assert!(matches!(
        s.admit(join(6, 2), due).unwrap(),
        Admission::Queued(_)
    ));
}

/// Complete `t` with `r` and send the next due entry.
fn send_after(s: &mut Sched, t: &Transmit<u32, u8>, r: Reply) -> Transmit<u32, u8> {
    reply(s, t, r, T0);
    send(s, T0)
}

#[test]
fn the_backoff_schedule() {
    let half = SEC / 2;
    let expect = |slow: bool, r: Reply| {
        let mut s = sched(cfg());
        let mut d = data(1, 1);
        d.expires = T0 + 10_000 * SEC;
        let id = admit(&mut s, d);
        let mut now = T0;
        let mut delays = Vec::new();
        for _ in 0..9 {
            let t = send(&mut s, now);
            reply(&mut s, &t, r, now);
            let next = s.entry(id).unwrap().next_try;
            delays.push((next - now) / half);
            now = next;
        }
        let cap = if slow { 128 } else { 32 };
        let want: Vec<Time> = (0..9).map(|i: u32| (1 << i).min(cap)).collect();
        assert_eq!(delays, want, "{r:?}");
        assert_eq!(s.entry(id).unwrap().attempts, 9);
    };
    expect(false, Reply::Busy(Defer::NextHopFull));
    expect(false, Reply::Busy(Defer::ControlBudget));
    expect(
        false,
        Reply::Lost {
            connection_replaced: false,
        },
    );
    expect(true, Reply::Busy(Defer::NotOnTree));
    expect(true, Reply::Busy(Defer::StateFull));
    expect(true, Reply::BusyUnknown(200));
    expect(true, Reply::RejectedUnknown(200));
    assert_eq!(backoff(0, false), half);
    assert_eq!(backoff(9, false), 16 * SEC);
    assert_eq!(backoff(9, true), 64 * SEC);
}

#[test]
fn a_replaced_connection_and_a_neighbor_back_retry_now_without_counting() {
    let mut s = sched(cfg());
    let a = admit(&mut s, data(1, 1));
    let b = admit(&mut s, data(2, 2));
    let t = send(&mut s, T0);
    reply(
        &mut s,
        &t,
        Reply::Lost {
            connection_replaced: false,
        },
        T0,
    );
    assert_eq!(s.entry(a).unwrap().attempts, 1);
    let t = send(&mut s, T0);
    assert_eq!(t.entry, b);
    let now = T0 + 10;
    reply(
        &mut s,
        &t,
        Reply::Lost {
            connection_replaced: true,
        },
        now,
    );
    assert_eq!(s.entry(a).unwrap().next_try, now, "the neighbor is due now");
    assert_eq!(s.entry(a).unwrap().attempts, 1);
    assert_eq!(s.entry(b).unwrap().attempts, 0, "not counted");
    // Both back off; the neighbor has no live path and nothing goes; when
    // it is back, the driver makes its entries due now whatever their
    // backoff (another neighbor's keep theirs).
    for _ in 0..2 {
        let t = send(&mut s, now);
        reply(&mut s, &t, Reply::Busy(Defer::StateFull), now);
    }
    let c = admit(&mut s, on(1, data(3, 1)));
    let t = s.poll_transmit(now, any);
    assert_eq!(t.len(), 1);
    reply(&mut s, &t[0], Reply::Busy(Defer::StateFull), now);
    let later = s.entry(c).unwrap().next_try;
    assert!(s.poll_transmit(now + 60 * SEC, none).is_empty());
    s.retry_peer_now(&PEER, now + 1);
    for id in [a, b] {
        assert_eq!(s.entry(id).unwrap().next_try, now + 1);
    }
    assert_eq!(s.entry(c).unwrap().next_try, later);
    assert_eq!(s.poll_transmit(now + 1, any).len(), 1);
}

#[test]
fn expired_entries_fail() {
    let mut s = sched(cfg());
    let mut a = data(1, 1);
    a.expires = T0 + 5;
    let mut b = data(2, 2);
    b.expires = T0 + 5;
    let a = admit(&mut s, a);
    let b = admit(&mut s, b);
    let t = send(&mut s, T0);
    assert_eq!(t.entry, a);
    s.take_events();
    // Not while in flight.
    s.expire(T0 + 6);
    assert_eq!(pending(&s), vec![1]);
    let o = outcomes(&mut s);
    assert_eq!(o.len(), 1);
    assert_eq!(o[0].entry, b);
    assert_eq!(
        o[0].verdict,
        Verdict::Failed {
            bytes: vec![2; 10].into()
        }
    );
    // A transport error after expiry fails it too.
    reply(
        &mut s,
        &t,
        Reply::Lost {
            connection_replaced: false,
        },
        T0 + 6,
    );
    let o = outcomes(&mut s);
    assert_eq!(o[0].entry, a);
    assert!(matches!(o[0].verdict, Verdict::Failed { .. }));
    assert!(s.entries().next().is_none());
}

#[test]
fn polls_fail_expired_entries_instead_of_starting_them() {
    type Poll = fn(&mut Sched, Time) -> usize;
    let polls: [(&str, Poll); 3] = [
        ("poll_transmit", |s, now| s.poll_transmit(now, any).len()),
        ("poll_one", |s, now| {
            usize::from(s.poll_one(now, any).is_some())
        }),
        ("poll_one_with_peers", |s, now| {
            s.poll_one_with_peers(now, any)
                .map_or(0, |(_, o)| 1 + o.len())
        }),
    ];
    for (name, poll) in polls {
        let mut s = sched(cfg());
        let mut a = data(1, 1);
        a.expires = T0 + 5;
        let a = admit(&mut s, a);
        let b = admit(&mut s, data(2, 1));
        assert!(!s.has_expired(T0 + 5));
        assert!(s.has_expired(T0 + 6), "{name}");
        s.take_events();
        // The expired head of the stream fails; the next one goes.
        assert_eq!(poll(&mut s, T0 + 6), 1, "{name}");
        let o = outcomes(&mut s);
        assert_eq!(o.len(), 1, "{name}");
        assert_eq!(o[0].entry, a);
        assert!(matches!(o[0].verdict, Verdict::Failed { .. }));
        assert!(s.is_in_flight(b), "{name}");
        assert!(!s.has_expired(T0 + 6));
    }
}

#[test]
fn would_admit_answers_as_admit_and_changes_nothing() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        max_control_groups: 1,
        ..cfg()
    });
    let cases = [
        data(1, 1),
        data(1, 1),
        data(2, 1),
        data(3, 1),
        req(4, Kind::Data, Stream::Group(g(9))),
        join(5, 1),
        join(6, 2),
    ];
    let mut big = data(7, 1);
    big.bytes = vec![7; 26];
    for r in cases.into_iter().chain([big]) {
        s.take_events();
        let before: Vec<_> = s.entries().cloned().collect();
        let dry = s.would_admit(&r).unwrap();
        assert!(s.take_events().is_empty());
        assert_eq!(s.entries().cloned().collect::<Vec<_>>(), before);
        assert_eq!(s.admit(r, T0).unwrap(), dry);
    }
    // Accepted ones too.
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    let again = req(t.key.id.0[0], Kind::Join, Stream::Group(g(1)));
    assert!(matches!(
        s.would_admit(&again).unwrap(),
        Admission::AlreadyAccepted(_)
    ));
}

#[test]
fn outcomes_are_correlated_with_their_attempt_and_peer() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = send(&mut s, T0);
    assert_eq!((t.entry, t.link, t.peer, t.key), (id, 0, PEER, key(1)));
    assert_eq!(
        s.complete(t.attempt, &9, Reply::Accepted, T0),
        Err(Error::PeerMismatch {
            attempt: t.attempt,
            entry: id
        })
    );
    assert!(s.is_in_flight(id), "a mismatched reply changes nothing");
    assert_eq!(
        s.complete(AttemptId(99), &PEER, Reply::Accepted, T0),
        Err(Error::UnknownAttempt(AttemptId(99)))
    );
    s.take_events();
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(
        outcomes(&mut s),
        vec![Outcome {
            entry: id,
            peer: PEER,
            key: key(1),
            expires: T0 + 100 * SEC,
            verdict: Verdict::Accepted {
                bytes: vec![1; 10].into()
            }
        }]
    );
    assert_eq!(
        s.complete(t.attempt, &PEER, Reply::Accepted, T0),
        Err(Error::UnknownAttempt(t.attempt)),
        "an attempt ends once"
    );
    assert_eq!(s.entry(id).unwrap().state, State::Accepted);
    assert!(s.entry(id).unwrap().bytes.is_empty());
}

#[test]
fn a_resend_with_new_bytes_keeps_its_place() {
    let mut s = sched(cfg());
    let a = admit(&mut s, data(1, 1));
    admit(&mut s, data(2, 1));
    let t = send(&mut s, T0);
    assert_eq!(
        s.retry_with(t.attempt, &9, vec![], T0),
        Err(Error::PeerMismatch {
            attempt: t.attempt,
            entry: a
        })
    );
    s.retry_with(t.attempt, &PEER, b"full".to_vec(), T0 + 1)
        .unwrap();
    let t = send(&mut s, T0 + 1);
    assert_eq!((t.entry, &t.bytes[..]), (a, &b"full"[..]));
    assert_eq!(s.entry(a).unwrap().attempts, 0);
}

#[test]
fn concurrency_is_per_neighbor_and_keeps_stream_order() {
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1), on(1, data(2, 1)), data(3, 1)]);
    let t = s.poll_transmit(T0, any);
    assert_eq!(
        t.iter().map(sent).collect::<Vec<_>>(),
        vec![1, 2],
        "one per neighbor"
    );
    assert!(s.poll_transmit(T0, any).is_empty());

    let mut s = sched(Config {
        concurrency: 2,
        ..cfg()
    });
    queue(
        &mut s,
        vec![data(1, 1), data(2, 1), data(3, 2), join(4, 3), data(5, 3)],
    );
    let t = s.poll_transmit(T0, any);
    assert_eq!(
        t.iter().map(sent).collect::<Vec<_>>(),
        vec![4, 1],
        "an entry in flight holds up its stream"
    );
    reply(&mut s, &t[1], Reply::Accepted, T0);
    let t2 = s.poll_transmit(T0, any);
    assert_eq!(t2.iter().map(sent).collect::<Vec<_>>(), vec![2]);
    reply(&mut s, &t[0], Reply::Accepted, T0);
    let t3 = s.poll_transmit(T0, any);
    assert_eq!(t3.iter().map(sent).collect::<Vec<_>>(), vec![3]);
}

#[test]
fn in_flight_to_lists_queued_and_in_flight_keys_per_peer() {
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1), data(2, 1)]);
    let mut other = data(3, 1);
    other.peer = 9;
    admit(&mut s, other);
    let t = send(&mut s, T0);
    assert_eq!(
        s.in_flight_to(&PEER).into_iter().collect::<Vec<_>>(),
        vec![key(1), key(2)]
    );
    assert_eq!(s.in_flight_to(&9).len(), 1);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(
        s.in_flight_to(&PEER).into_iter().collect::<Vec<_>>(),
        vec![key(2)],
        "accepted ones are not owed"
    );
}

#[test]
fn changes_replay_into_rows_that_restore() {
    let mut s = sched(Config {
        max_control_groups: 1,
        ..cfg()
    });
    let mut rows: BTreeMap<EntryId, Entry<u8>> = BTreeMap::new();
    let mut apply = |s: &mut Sched| {
        for e in s.take_events() {
            let Event::Change(c) = e else { continue };
            match c {
                Change::Inserted(e) => assert!(rows.insert(e.id, e).is_none()),
                Change::Retimed {
                    id,
                    attempts,
                    next_try,
                } => {
                    let r = rows.get_mut(&id).unwrap();
                    r.attempts = attempts;
                    r.next_try = next_try;
                }
                Change::Replaced {
                    id,
                    bytes,
                    next_try,
                } => {
                    let r = rows.get_mut(&id).unwrap();
                    r.bytes = bytes;
                    r.next_try = next_try;
                }
                Change::Accepted { id } => {
                    let r = rows.get_mut(&id).unwrap();
                    r.state = State::Accepted;
                    r.bytes = Bytes::from([]);
                }
                Change::Rejected { id } => {
                    let r = rows.get_mut(&id).unwrap();
                    r.state = State::Rejected;
                    r.bytes = Bytes::from([]);
                }
                Change::Removed { id, .. } => assert!(rows.remove(&id).is_some()),
            }
        }
        rows.clone()
    };
    queue(
        &mut s,
        vec![
            data(1, 1),
            join(2, 1),
            join(3, 1),
            rev(4, 9, 1, 1, false),
            data(5, 2),
        ],
    );
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Busy(Defer::NextHopFull), T0);
    let t = send(&mut s, T0);
    s.retry_with(t.attempt, &PEER, b"re".to_vec(), T0).unwrap();
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Rejected(Refusal::Malformed), T0);
    s.close_branch(&PEER, g(2));
    s.retry_peer_now(&PEER, T0 + 1);
    let rows = apply(&mut s);
    let live: Vec<_> = s.entries().cloned().collect();
    assert_eq!(rows.values().cloned().collect::<Vec<_>>(), live);
    assert!(live.iter().any(|e| e.state == State::Accepted));
    let rejected = live.iter().find(|e| e.state == State::Rejected).unwrap();
    let rejected = (rejected.id, rejected.key);

    let mut r = Sched::restore(cfg(), rows.values().cloned()).unwrap();
    assert_eq!(r.entries().cloned().collect::<Vec<_>>(), live);
    r.check_consistent();
    // The refusal survives the restart: offered again, nothing is queued.
    let mut again = data(1, 1);
    again.key = rejected.1;
    again.kind = r.entry(rejected.0).unwrap().kind;
    again.stream = r.entry(rejected.0).unwrap().stream;
    assert_eq!(
        r.admit(again, T0).unwrap(),
        Admission::AlreadyRejected(rejected.0)
    );
    assert!(!r.entries().any(|e| r.is_in_flight(e.id)));
    let id = admit(&mut r, data(9, 1));
    assert!(id > *rows.keys().last().unwrap());
    let dup = rows.values().next().unwrap().clone();
    assert_eq!(
        Sched::restore(cfg(), [dup.clone(), dup.clone()]).unwrap_err(),
        Error::DuplicateEntry(dup.id)
    );
    let mut copy = dup.clone();
    copy.id = EntryId(100);
    assert_eq!(
        Sched::restore(cfg(), [dup.clone(), copy]).unwrap_err(),
        Error::DuplicateKey(dup.id, EntryId(100))
    );
}

#[test]
fn invalid_requests_and_config_are_errors() {
    assert_eq!(
        Sched::new(Config {
            concurrency: 0,
            ..cfg()
        })
        .unwrap_err(),
        Error::ZeroConcurrency
    );
    let mut s = sched(cfg());
    for kind in [Kind::Join, Kind::Prune] {
        for stream in [Stream::Local, Stream::Node(NodeId([1; 16]))] {
            assert!(matches!(
                s.admit(req(1, kind, stream), T0),
                Err(Error::NeedsGroup(_))
            ));
        }
    }
    let mut r = rev(1, 9, 1, 1, false);
    r.stream = Stream::Local;
    assert_eq!(s.admit(r, T0), Err(Error::NeedsGroup("revocation")));
    assert!(s.entries().next().is_none());
    // Data and other control may be unicast or hop-local.
    admit(&mut s, req(2, Kind::Data, Stream::Node(NodeId([1; 16]))));
    admit(&mut s, req(3, Kind::Control, Stream::Local));
}

#[test]
fn next_wakeup_tracks_tries_and_expiry() {
    let mut s = sched(cfg());
    assert_eq!(s.next_wakeup(any), None);
    let id = admit(&mut s, data(1, 1));
    assert_eq!(s.next_wakeup(any), Some(T0));
    let t = send(&mut s, T0);
    assert_eq!(
        s.next_wakeup(any),
        None,
        "in flight: the reply wakes the driver"
    );
    reply(&mut s, &t, Reply::Busy(Defer::NextHopFull), T0);
    assert_eq!(s.next_wakeup(any), Some(T0 + SEC / 2));
    // With no live path to the neighbor only its expiry is due.
    assert_eq!(s.next_wakeup(none), Some(s.entry(id).unwrap().expires + 1));
}

#[test]
fn next_wakeup_never_points_at_what_poll_transmit_would_not_send() {
    let mut s = sched(cfg());
    let expiry = T0 + 100 * SEC + 1;
    // A neighbor at its concurrency: the queued entry behind the one in
    // flight isn't due.
    queue(&mut s, vec![data(1, 1), data(2, 1), data(3, 2)]);
    let t = send(&mut s, T0);
    assert_eq!(s.next_wakeup(any), Some(expiry));
    // Behind a backing-off head of its stream: the head's time counts.
    reply(&mut s, &t, Reply::Busy(Defer::NextHopFull), T0);
    let t = send(&mut s, T0);
    assert_eq!(sent(&t), 3);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert!(s.poll_transmit(T0, any).is_empty());
    assert_eq!(s.next_wakeup(any), Some(T0 + SEC / 2));
    // Behind a backing-off join: the join's time counts.
    let mut s = sched(cfg());
    queue(&mut s, vec![join(1, 1), data(2, 1)]);
    let j = send(&mut s, T0);
    reply(&mut s, &j, Reply::Busy(Defer::StateFull), T0);
    assert!(s.poll_transmit(T0, any).is_empty());
    assert_eq!(s.next_wakeup(any), Some(T0 + SEC / 2));
    // With room for more attempts, every stream head counts.
    let mut s = sched(Config {
        concurrency: 2,
        ..cfg()
    });
    queue(&mut s, vec![data(1, 1), data(2, 1), data(3, 2)]);
    let t = s.poll_transmit(T0, any);
    assert_eq!(t.len(), 2);
    reply(&mut s, &t[1], Reply::Busy(Defer::NextHopFull), T0 + 1);
    assert_eq!(s.next_wakeup(any), Some(T0 + 1 + SEC / 2));
}

#[test]
fn next_try_and_next_expiry_split_next_wakeup() {
    let mut s = sched(cfg());
    assert_eq!((s.next_try(any), s.next_expiry()), (None, None));
    let a = admit(&mut s, data(1, 1));
    let b = admit(&mut s, data(2, 2));
    let first = s.entry(a).unwrap().expires.min(s.entry(b).unwrap().expires);
    assert_eq!(s.next_try(any), Some(T0));
    assert_eq!(s.next_try(none), None, "no path: no try");
    assert_eq!(s.next_expiry(), Some(first + 1), "the first expiry + 1");
    assert_eq!(s.next_wakeup(any), Some(T0));
    assert_eq!(s.next_wakeup(none), Some(first + 1));
    // Both accepted: nothing to try or expire, only to forget, which
    // `next_wakeup` counts and the other two don't.
    for _ in 0..2 {
        let t = send(&mut s, T0);
        reply(&mut s, &t, Reply::Accepted, T0);
    }
    assert_eq!(s.settled_len(), 2);
    assert_eq!((s.next_try(any), s.next_expiry()), (None, None));
    assert_eq!(s.next_wakeup(any), Some(T0 + 160 * SEC + 1));
}

#[test]
fn a_join_refresh_at_the_cap_frees_no_room() {
    let mut s = sched(Config {
        max_control_groups: 1,
        ..cfg()
    });
    queue(&mut s, vec![join(1, 5)]);
    assert_eq!(
        s.admit(join(2, 6), T0).unwrap(),
        Admission::Refused(Quota::ControlGroups)
    );
    // A refresh for the held group replaces its join: the slot stays taken.
    queue(&mut s, vec![join(3, 5)]);
    assert_eq!(pending(&s), vec![3]);
    assert!(rooms(&mut s).is_empty());
    // A prune for it too.
    queue(&mut s, vec![prune(4, 5)]);
    assert!(rooms(&mut s).is_empty());
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(rooms(&mut s), vec![(PEER, Quota::ControlGroups)]);
}

#[test]
fn asking_again_for_an_abandoned_entry_keeps_it_owed() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let t = send(&mut s, T0);
    s.close_branch(&PEER, g(1));
    // The branch rejoins and the core asks for the message again.
    assert_eq!(s.admit(data(1, 1), T0).unwrap(), Admission::Duplicate(id));
    reply(&mut s, &t, Reply::Busy(Defer::NotOnTree), T0);
    assert_eq!(pending(&s), vec![1]);
}

#[test]
fn data_larger_than_the_quota_is_too_large_not_refused_for_room() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        ..cfg()
    });
    let mut big = data(1, 1);
    big.bytes = vec![0; 26];
    assert_eq!(s.admit(big, T0).unwrap(), Admission::TooLarge);
    queue(&mut s, vec![data(2, 1)]);
    let t = send(&mut s, T0);
    reply(&mut s, &t, Reply::Accepted, T0);
    assert!(rooms(&mut s).is_empty(), "no room promised");
    // Exactly the quota fits an empty queue.
    let mut full = data(3, 1);
    full.bytes = vec![0; 25];
    assert!(matches!(s.admit(full, T0).unwrap(), Admission::Queued(_)));
}

#[test]
fn a_smaller_re_encoding_frees_room() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        ..cfg()
    });
    queue(&mut s, vec![data(1, 1), data(2, 2)]);
    assert_eq!(
        s.admit(data(3, 2), T0).unwrap(),
        Admission::Refused(Quota::DataBytes)
    );
    let t = send(&mut s, T0);
    s.retry_with(t.attempt, &PEER, vec![1; 4], T0).unwrap();
    assert_eq!(rooms(&mut s), vec![(PEER, Quota::DataBytes)]);
    assert!(matches!(
        s.admit(data(3, 2), T0).unwrap(),
        Admission::Queued(_)
    ));
}

/// `r` for the neighbor reached over link `link` (see [`any`]): peer
/// `10 + link`.
fn on(link: u8, mut r: Request<u8>) -> Request<u8> {
    r.peer = 10 + link;
    r
}

/// Only the neighbors reached over links up to `max`.
fn up_to(max: u32) -> impl Fn(&u8, usize) -> Option<u32> {
    move |p, len| any(p, len).filter(|l| *l <= max)
}

#[test]
fn poll_one_starts_a_revocation_for_another_neighbor_before_older_data() {
    let mut s = sched(cfg());
    queue(
        &mut s,
        vec![on(0, data(1, 1)), on(1, rev(2, 9, 1, 1, false))],
    );
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!((t.link, sent(&t)), (1, 2), "the revocation first");
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!((t.link, sent(&t)), (0, 1));
    assert!(s.poll_one(T0, any).is_none());
    // `path` restricts the links considered.
    let mut s = sched(cfg());
    queue(
        &mut s,
        vec![on(0, data(1, 1)), on(1, rev(2, 9, 1, 1, false))],
    );
    let t = s.poll_one(T0, up_to(0)).unwrap();
    assert_eq!((t.link, sent(&t)), (0, 1));
    assert!(s.poll_one(T0, up_to(0)).is_none());
}

#[test]
fn poll_one_keeps_stream_order() {
    let mut s = sched(cfg());
    queue(&mut s, vec![data(1, 1), data(2, 1), data(3, 2)]);
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!(sent(&t), 1);
    assert!(
        s.poll_one(T0, any).is_none(),
        "one in flight to the neighbor"
    );
    reply(&mut s, &t, Reply::Accepted, T0);
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!(sent(&t), 2, "oldest first within the class");
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(sent(&s.poll_one(T0, any).unwrap()), 3);
}

#[test]
fn poll_one_a_blocked_stream_of_one_neighbor_does_not_block_another() {
    let mut s = sched(cfg());
    queue(&mut s, vec![on(0, data(1, 1)), on(1, data(2, 1))]);
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!(t.link, 0);
    reply(&mut s, &t, Reply::Busy(Defer::NotOnTree), T0);
    // The first neighbor's stream backs off; the same group goes to the
    // other.
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!((t.link, sent(&t)), (1, 2));
    assert!(s.poll_one(T0, any).is_none());
}

#[test]
fn poll_one_skips_a_neighbor_at_its_concurrency() {
    let mut s = sched(cfg());
    queue(&mut s, vec![on(0, data(1, 1)), on(1, data(3, 2))]);
    let t = s.poll_one(T0, any).unwrap();
    assert_eq!(t.link, 0);
    // A revocation now waits for the first neighbor, which has an attempt
    // in flight: the other's data goes.
    admit(&mut s, on(0, rev(2, 9, 1, 1, false)));
    let t1 = s.poll_one(T0, any).unwrap();
    assert_eq!((t1.link, sent(&t1)), (1, 3));
    assert!(s.poll_one(T0, any).is_none());
    reply(&mut s, &t, Reply::Accepted, T0);
    assert_eq!(sent(&s.poll_one(T0, any).unwrap()), 2);
}

#[test]
fn poll_one_with_peers_carries_the_same_message_to_every_ready_peer() {
    let mut s = sched(cfg());
    let mut other_bytes = on(3, data(5, 1));
    other_bytes.bytes = b"re-encoded".to_vec();
    // Queued at another time: only its age (bytes 4-7) differs.
    let mut older = on(1, data(5, 1));
    older.bytes[5] = 9;
    queue(
        &mut s,
        vec![
            on(0, data(5, 1)),
            older,
            // Not a stream head for neighbor 12: behind message 4.
            on(2, data(4, 1)),
            on(2, data(5, 1)),
            other_bytes,
            // A head for neighbor 14, though its first is a join.
            on(4, join(6, 2)),
            on(4, data(5, 1)),
        ],
    );
    let (first, others) = s.poll_one_with_peers(T0, any).unwrap();
    assert_eq!(
        (first.link, sent(&first)),
        (4, 6),
        "control before data, whatever the neighbor"
    );
    assert!(others.is_empty(), "no other neighbor is owed the join");
    let (first, others) = s.poll_one_with_peers(T0, any).unwrap();
    assert_eq!((first.link, first.peer, sent(&first)), (0, 10, 5));
    let others: Vec<(u32, u8, u8)> = others.iter().map(|t| (t.link, t.peer, sent(t))).collect();
    assert_eq!(
        others,
        [(1, 11, 5)],
        "not neighbor 12 (not a head), 13 (other bytes) or 14 (in flight)"
    );
    assert!(s.poll_one_with_peers(T0, up_to(1)).is_none());
    let (first, others) = s.poll_one_with_peers(T0, any).unwrap();
    assert_eq!((first.link, sent(&first), others.len()), (2, 4, 0));
    let (first, others) = s.poll_one_with_peers(T0, any).unwrap();
    assert_eq!(
        (first.link, &first.bytes[..], others.len()),
        (3, &b"re-encoded"[..], 0)
    );
    assert_eq!(s.poll_one_with_peers(T0, any), None);
}

#[test]
fn poll_one_with_peers_attempts_end_separately() {
    let mut s = sched(cfg());
    queue(&mut s, vec![on(0, data(5, 1)), on(1, data(5, 1))]);
    let (a, others) = s.poll_one_with_peers(T0, any).unwrap();
    let [b] = &others[..] else {
        panic!("{others:?}")
    };
    assert_ne!(a.attempt, b.attempt);
    assert!(matches!(
        s.complete(a.attempt, &b.peer, Reply::Accepted, T0),
        Err(Error::PeerMismatch { .. })
    ));
    s.take_events();
    reply(&mut s, &a, Reply::Accepted, T0);
    reply(&mut s, b, Reply::Rejected(Refusal::Expired), T0);
    let o = outcomes(&mut s);
    assert_eq!((o[0].peer, o[1].peer), (10, 11));
    assert!(matches!(o[0].verdict, Verdict::Accepted { .. }));
    assert!(matches!(o[1].verdict, Verdict::Rejected { .. }));
}

// --- the queue is the neighbor's; the link is chosen at each poll -----------

/// `PEER` is reached over `link` only.
fn via(link: u32) -> impl Fn(&u8, usize) -> Option<u32> {
    move |p, _| (*p == PEER).then_some(link)
}

const LOST: Reply = Reply::Lost {
    connection_replaced: false,
};

#[test]
fn what_was_queued_goes_over_the_path_at_poll_time_in_its_place() {
    let mut s = sched(cfg());
    let ids: Vec<EntryId> = (1..=3).map(|n| admit(&mut s, data(n, 1))).collect();
    // Link 0 is the neighbor's path: the first goes out over it.
    let t = s.poll_transmit(T0, via(0));
    assert_eq!((t[0].link, t[0].entry), (0, ids[0]));
    reply(&mut s, &t[0], Reply::Accepted, T0);
    // The path changes to link 1: the rest follows there, the same
    // entries in the same order, with no change to any of them.
    s.take_events();
    for id in &ids[1..] {
        let t = s.poll_transmit(T0, via(1));
        assert_eq!((t.len(), t[0].link, t[0].entry), (1, 1, *id));
        assert_eq!(s.entry(*id).unwrap().attempts, 0);
        reply(&mut s, &t[0], Reply::Accepted, T0);
    }
    assert!(
        s.take_events().iter().all(|e| matches!(
            e,
            Event::Change(Change::Accepted { .. }) | Event::Outcome(_)
        )),
        "nothing removed, inserted or retimed by the move"
    );
}

#[test]
fn an_attempt_lost_on_one_link_is_retried_on_the_path_then() {
    let mut s = sched(cfg());
    let a = admit(&mut s, data(1, 1));
    let b = admit(&mut s, data(2, 1));
    let t = s.poll_transmit(T0, via(0)).remove(0);
    // The path changes while it is in flight: one attempt per neighbor,
    // so nothing more starts over the new link yet.
    assert!(s.poll_transmit(T0, via(1)).is_empty());
    s.take_events();
    reply(&mut s, &t, LOST, T0);
    assert!(outcomes(&mut s).is_empty(), "the core hears nothing");
    // The same entry, its attempt counted, ahead of the one behind it.
    let due = s.entry(a).unwrap().next_try;
    assert_eq!((s.entry(a).unwrap().attempts, due), (1, T0 + SEC / 2));
    assert!(s.poll_transmit(T0, via(1)).is_empty(), "backing off");
    let t = s.poll_transmit(due, via(1)).remove(0);
    assert_eq!((t.link, t.entry), (1, a));
    reply(&mut s, &t, Reply::Accepted, due);
    let t = s.poll_transmit(due, via(1)).remove(0);
    assert_eq!((t.link, t.entry), (1, b));
}

#[test]
fn a_join_and_a_later_prune_keep_their_order_across_a_path_change() {
    // Not in flight: the prune replaces the join, whatever the path.
    let mut s = sched(cfg());
    admit(&mut s, join(1, 1));
    let p = admit(&mut s, prune(2, 1));
    assert_eq!(pending(&s), vec![2]);
    let t = s.poll_transmit(T0, via(1)).remove(0);
    assert_eq!((t.link, t.entry), (1, p));

    // The join in flight over link 0 when the path changes and the tree
    // moves on: it comes back lost and the newer prune retires it, so a
    // stale join never follows the prune over the new link.
    let mut s = sched(cfg());
    let j = admit(&mut s, join(1, 1));
    let t = s.poll_transmit(T0, via(0)).remove(0);
    let p = admit(&mut s, prune(2, 1));
    assert_eq!(pending(&s), vec![1, 2]);
    assert!(s.poll_transmit(T0, via(1)).is_empty(), "behind the join");
    reply(&mut s, &t, LOST, T0);
    assert!(s.entry(j).is_none());
    let t = s.poll_transmit(T0, via(1));
    assert_eq!((t.len(), t[0].link, t[0].entry), (1, 1, p));
    reply(&mut s, &t[0], Reply::Accepted, T0);
    assert!(s.poll_transmit(T0 + 1000 * SEC, via(1)).is_empty());

    // The join accepted over the old link after all: the prune still
    // follows it, in order.
    let mut s = sched(cfg());
    admit(&mut s, join(1, 1));
    let t = s.poll_transmit(T0, via(0)).remove(0);
    let p = admit(&mut s, prune(2, 1));
    reply(&mut s, &t, Reply::Accepted, T0);
    let t = s.poll_transmit(T0, via(1)).remove(0);
    assert_eq!((t.link, t.entry), (1, p));
}

#[test]
fn a_neighbor_on_two_links_has_one_queue() {
    let mut s = sched(Config {
        max_data_bytes: 25,
        ..cfg()
    });
    let id = admit(&mut s, data(1, 1));
    // Asked for again (the core names another link): the same entry.
    assert_eq!(s.admit(data(1, 1), T0).unwrap(), Admission::Duplicate(id));
    // One allowance for the neighbor, not one per link.
    admit(&mut s, data(2, 2));
    assert_eq!(
        s.admit(data(3, 3), T0).unwrap(),
        Admission::Refused(Quota::DataBytes)
    );
    // One attempt at a time, over whichever link: never two copies.
    let t = s.poll_transmit(T0, via(0));
    assert_eq!(t.len(), 1);
    assert!(s.poll_transmit(T0, via(1)).is_empty());
    s.take_events();
    reply(&mut s, &t[0], Reply::Accepted, T0);
    assert_eq!(rooms(&mut s), vec![(PEER, Quota::DataBytes)]);
    assert_eq!(
        s.admit(data(1, 1), T0).unwrap(),
        Admission::AlreadyAccepted(id),
        "accepted over one link: not sent over the other"
    );
    assert_eq!(s.in_flight_to(&PEER).len(), 1);
}

#[test]
fn an_entry_goes_over_the_link_that_takes_its_size() {
    // Link 0 is cheaper and carries 10 bytes; link 1 carries 20.
    let fits = |up0: bool, up1: bool| {
        move |p: &u8, len: usize| {
            [(up0, 0, 10), (up1, 1, 20)]
                .into_iter()
                .find(|(up, _, mtu)| *p == PEER && *up && len <= *mtu)
                .map(|(_, link, _)| link)
        }
    };
    let mut s = sched(Config {
        concurrency: 4,
        ..cfg()
    });
    let small = admit(&mut s, data(1, 1));
    let mut big = data(2, 2);
    big.bytes = vec![2; 15];
    let big = admit(&mut s, big);
    let mut huge = data(3, 3);
    huge.bytes = vec![3; 30];
    let huge = admit(&mut s, huge);
    let t = s.poll_transmit(T0, fits(true, true));
    assert_eq!(
        t.iter().map(|t| (t.entry, t.link)).collect::<Vec<_>>(),
        vec![(small, 0), (big, 1)],
        "each over the cheapest link that takes it; none takes the third"
    );
    assert!(!s.is_in_flight(huge));
    assert_eq!(
        s.next_wakeup(fits(true, true)),
        Some(s.entry(huge).unwrap().expires + 1),
        "nothing to wake for but its expiry"
    );
    // With the larger link down the 15-byte message waits; it is not
    // dropped, and goes when the link is back.
    for t in &t {
        reply(&mut s, t, LOST, T0);
    }
    let now = T0 + SEC;
    let t = s.poll_transmit(now, fits(true, false));
    assert_eq!(t.iter().map(|t| t.entry).collect::<Vec<_>>(), vec![small]);
    let t = s.poll_transmit(now, fits(true, true));
    assert_eq!(
        t.iter().map(|t| (t.entry, t.link)).collect::<Vec<_>>(),
        vec![(big, 1)]
    );
    s.check_consistent();
}

#[test]
fn a_neighbor_with_no_live_path_keeps_its_queue_and_wakes_nobody() {
    let mut s = sched(cfg());
    let id = admit(&mut s, data(1, 1));
    let other = admit(&mut s, on(1, data(2, 1)));
    assert!(s.poll_transmit(T0, none).is_empty());
    assert!(s.poll_one(T0, none).is_none());
    assert!(s.poll_one_with_peers(T0, none).is_none());
    assert_eq!(s.next_wakeup(none), Some(s.entry(id).unwrap().expires + 1));
    // Another neighbor's link is polled: only that neighbor's entry goes.
    let only_other = |p: &u8, _: usize| (*p != PEER).then_some(7u32);
    assert_eq!(s.next_wakeup(only_other), Some(T0));
    let t = s.poll_transmit(T0, only_other);
    assert_eq!((t.len(), t[0].entry, t[0].link), (1, other, 7));
    assert_eq!(s.entry(id).unwrap().attempts, 0);
    assert_eq!(s.next_wakeup(via(3)), Some(T0));
    assert_eq!(s.poll_one(T0, via(3)).unwrap().link, 3);
}

/// A window of two attempts per neighbor: two streams in flight at once,
/// over different links after a path change, each retried by itself on
/// the path the neighbor has when it comes back; an entry in flight still
/// blocks its own stream, which is what keeps order within it.
#[test]
fn two_attempts_in_flight_to_one_neighbor_across_a_path_change() {
    let mut s = sched(Config {
        concurrency: 2,
        ..cfg()
    });
    let a1 = admit(&mut s, data(1, 1));
    let a2 = admit(&mut s, data(2, 1));
    let b1 = admit(&mut s, data(3, 2));
    let c1 = admit(&mut s, data(4, 3));
    // Stream 1's head goes out over link 0; then the path changes and
    // stream 2's head goes out over link 1: two attempts, two links.
    let ta = s.poll_one(T0, via(0)).unwrap();
    assert_eq!((ta.entry, ta.link), (a1, 0));
    let tb = s.poll_one(T0, via(1)).unwrap();
    assert_eq!((tb.entry, tb.link), (b1, 1));
    assert!(s.poll_transmit(T0, via(1)).is_empty(), "the window is full");
    assert_eq!(s.in_flight_to(&PEER).len(), 4);
    // The attempt on the old link is lost: its slot frees. The entry
    // backs off and blocks its stream (a2 stays behind it); stream 3
    // takes the slot, over the new link.
    reply(&mut s, &ta, LOST, T0);
    let t = s.poll_transmit(T0, via(1));
    assert_eq!(
        t.iter().map(|t| (t.entry, t.link)).collect::<Vec<_>>(),
        vec![(c1, 1)]
    );
    // The other attempt, also lost, is retried by itself, while c1 is
    // still in flight; a1 is retried over the new link, the same entry.
    reply(&mut s, &tb, LOST, T0);
    reply(&mut s, &t[0], Reply::Accepted, T0);
    let due = T0 + SEC / 2;
    let t = s.poll_transmit(due, via(1));
    assert_eq!(
        t.iter().map(|t| (t.entry, t.link)).collect::<Vec<_>>(),
        vec![(a1, 1), (b1, 1)]
    );
    assert_eq!(s.entry(a1).unwrap().attempts, 1);
    assert_eq!(s.entry(b1).unwrap().attempts, 1);
    // Order within stream 1: a2 only after a1 is accepted.
    reply(&mut s, &t[1], Reply::Accepted, due);
    assert!(s.poll_transmit(due, via(1)).is_empty(), "a2 behind a1");
    reply(&mut s, &t[0], Reply::Accepted, due);
    let t = s.poll_transmit(due, via(1));
    assert_eq!(t.iter().map(|t| t.entry).collect::<Vec<_>>(), vec![a2]);
    s.check_consistent();
}

#[test]
fn capped_datagram_poll_and_next_try_hold_one_per_peer_under_stream_concurrency() {
    let mut s = sched(Config {
        concurrency: 8,
        ..cfg()
    });
    // Peer 10 (link 0) has two independent streams; peer 11 (link 1) has one.
    queue(
        &mut s,
        vec![on(0, data(1, 1)), on(0, data(2, 2)), on(1, data(3, 3))],
    );
    // Capped at 1 (half-duplex radio): first transfer goes to peer 10.
    let (first, others) = s.poll_one_with_peers_capped(T0, 1, any).unwrap();
    assert_eq!((first.peer, sent(&first), others.len()), (10, 1, 0));

    // Peer 10 still has an attempt awaiting its custody Reply, so capped=1
    // skips peer 10 even though Config::concurrency == 8 and its 2nd stream is due.
    assert_eq!(s.next_try_capped(1, up_to(0)), None);
    assert!(s.poll_one_with_peers_capped(T0, 1, up_to(0)).is_none());

    // Meanwhile, peer 11 has 0 in flight and can be dispatched immediately.
    assert_eq!(s.next_try_capped(1, any), Some(T0));
    let (second, others) = s.poll_one_with_peers_capped(T0, 1, any).unwrap();
    assert_eq!((second.peer, sent(&second), others.len()), (11, 3, 0));

    // With both peers awaiting replies, capped=1 reports no next try (no busy-spin),
    // while uncapped stream polling would still see peer 10's 2nd stream.
    assert_eq!(s.next_try_capped(1, any), None);
    assert_eq!(s.next_try(up_to(0)), Some(T0));

    // Once peer 10's Reply settles, its 2nd stream becomes eligible under capped=1.
    reply(&mut s, &first, Reply::Accepted, T0);
    assert_eq!(s.next_try_capped(1, up_to(0)), Some(T0));
    let (third, _) = s.poll_one_with_peers_capped(T0, 1, up_to(0)).unwrap();
    assert_eq!((third.peer, sent(&third)), (10, 2));
    s.check_consistent();
}
