//! Steps committed in memory before they are durable
//! ([`Scheduler::commit_pending`], [`Scheduler::durable`]), and the polls
//! and wakeups filtered to the neighbors reached over some links (one
//! interface's).

use link_sched::*;
use mesh_core::{GroupTag, MsgId, MsgKey, NodeId, SEC};

type Sched = Scheduler<u8>;

/// Message `n` for the neighbor reached over `link` (peer `link + 10`).
fn request(link: u32, n: u8) -> Request<u8> {
    Request {
        peer: link as u8 + 10,
        key: MsgKey {
            src: NodeId([1; 16]),
            id: MsgId([n; 8]),
        },
        bytes: vec![n; 30],
        kind: Kind::Data,
        stream: Stream::Group(GroupTag([7; 16])),
        expires: 600 * SEC,
    }
}

fn sched() -> Sched {
    sched_with(1)
}

/// Every neighbor is reachable: peer `link + 10` over `link`, any other
/// over link 5.
fn any(p: &u8, _len: usize) -> Option<u32> {
    Some(if *p >= 10 { u32::from(*p) - 10 } else { 5 })
}

/// Only the neighbor reached over `link`.
fn only(link: u32) -> impl Fn(&u8, usize) -> Option<u32> {
    move |p, len| any(p, len).filter(|l| *l == link)
}

/// Admit `n` for the neighbor on `link` in a step committed as `seq`, not durable yet.
fn admit_pending(s: &mut Sched, link: u32, n: u8, seq: u64) {
    s.begin();
    assert!(matches!(
        s.admit(request(link, n), 0).unwrap(),
        Admission::Queued(_)
    ));
    s.commit_pending(seq);
    s.take_events();
}

#[test]
fn an_entry_is_started_only_once_its_step_is_durable() {
    let mut s = sched();
    admit_pending(&mut s, 1, 1, 1);
    assert!(s.poll_transmit(0, any).is_empty(), "started before durable");
    assert!(s.poll_one(0, any).is_none());
    assert_eq!(s.next_wakeup(any), Some(600 * SEC + 1), "only its expiry");
    s.durable(0);
    assert!(
        s.poll_transmit(0, any).is_empty(),
        "an earlier step is not its own"
    );
    s.durable(1);
    assert_eq!(s.next_wakeup(any), Some(0));
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1);
    s.check_consistent();
}

#[test]
fn a_held_entry_blocks_its_stream_and_a_later_step_holds_it_again() {
    let mut s = sched();
    // Entry 1 durable (due at 1 s), entry 2 (same stream) pending.
    s.begin();
    s.admit(request(1, 1), SEC).unwrap();
    s.commit();
    admit_pending(&mut s, 1, 2, 5);
    // A later step retimes entry 1 to now (the neighbor is back): held
    // too.
    s.begin();
    s.retry_peer_now(&11, 0);
    s.commit_pending(6);
    s.take_events();
    assert!(s.poll_transmit(0, any).is_empty());
    s.durable(5);
    assert!(
        s.poll_transmit(0, any).is_empty(),
        "entry 1 waits for step 6"
    );
    s.durable(6);
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].bytes[0], 1, "stream order kept");
}

#[test]
fn a_rolled_back_step_marks_nothing() {
    let mut s = sched();
    s.begin();
    s.admit(request(1, 1), 0).unwrap();
    s.roll_back();
    s.begin();
    s.admit(request(1, 2), 0).unwrap();
    s.commit();
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1);
    assert!(!s.is_undurable(t[0].entry));
}

#[test]
fn polls_and_wakeups_filtered_to_some_links() {
    // An interface is offered the entries of the neighbors whose path is
    // on it.
    let mut s = sched();
    s.begin();
    s.admit(request(1, 1), 0).unwrap();
    s.admit(request(2, 2), 5 * SEC).unwrap();
    s.commit();
    s.begin();
    s.retry_peer_now(&12, 0);
    s.roll_back();
    // Link 2's neighbor's entry is due at 5 s (the retiming was rolled
    // back).
    assert_eq!(s.next_wakeup(only(1)), Some(0));
    assert_eq!(s.next_wakeup(only(2)), Some(5 * SEC));
    let only2 = s.poll_transmit(10 * SEC, only(2));
    assert_eq!(only2.len(), 1);
    assert_eq!(only2[0].link, 2);
    // That neighbor has its attempt in flight now: link 2's wakeup is
    // only the expiry.
    assert_eq!(s.next_wakeup(only(2)), Some(600 * SEC + 1));
    assert_eq!(s.next_wakeup(only(1)), Some(0));
    let only1 = s.poll_transmit(10 * SEC, only(1));
    assert_eq!(only1.len(), 1);
    assert_eq!(only1[0].link, 1);
    s.check_consistent();
}

/// A step that ends an attempt frees its stream and the neighbor's slot; the
/// entry behind it, durable since long, must not start until that step is
/// durable (else a crash would bring the first back pending, and it would
/// be resent after the second: the stream reordered).
#[test]
fn an_entry_freed_by_a_pending_step_waits_for_it() {
    let mut s = sched();
    s.begin();
    s.admit(request(1, 1), 0).unwrap();
    s.admit(request(1, 2), 0).unwrap();
    s.commit();
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1);
    s.begin();
    s.complete(t[0].attempt, &t[0].peer, Reply::Accepted, 0)
        .unwrap();
    s.commit_pending(7);
    s.take_events();
    assert!(
        s.poll_transmit(0, any).is_empty(),
        "started behind a pending step"
    );
    assert_eq!(s.next_wakeup(only(1)), Some(600 * SEC + 1));
    // Another neighbor is not held up.
    s.begin();
    s.admit(request(2, 3), 0).unwrap();
    s.commit();
    assert_eq!(s.poll_transmit(0, any).len(), 1);
    s.durable(7);
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].bytes[0], 2);
}

/// Under steady load a pending step is always open when the one before
/// it becomes durable (durable() one step behind). Admitting entries in
/// those steps must not hold back what was already eligible: the neighbor
/// keeps starting its durable entries, one at a time, as each step that
/// ended the one before becomes durable.
#[test]
fn steady_admissions_do_not_starve_a_neighbor() {
    let mut s = sched();
    s.begin();
    s.admit(request(1, 0), 0).unwrap();
    s.commit();
    let mut flying: Option<Transmit<u32, u8>> = None;
    let mut started = Vec::new();
    for tick in 1..=12u8 {
        s.begin();
        // Each step admits one more, and ends what is in flight.
        s.admit(request(1, tick), 0).unwrap();
        if let Some(t) = flying.take() {
            s.complete(t.attempt, &t.peer, Reply::Accepted, 0).unwrap();
        }
        s.commit_pending(u64::from(tick));
        s.take_events();
        s.durable(u64::from(tick) - 1);
        let mut t = s.poll_transmit(0, any);
        assert!(t.len() <= 1);
        if let Some(t) = t.pop() {
            started.push(t.bytes[0]);
            flying = Some(t);
        }
    }
    assert!(
        started.len() >= 5,
        "the neighbor starved: started {started:?}"
    );
    let mut sorted = started.clone();
    sorted.sort();
    assert_eq!(started, sorted, "stream order");
}

/// Admissions for B in a pending step don't hold back A's durable entry
/// (on a radio both go out over the same link).
#[test]
fn pending_admissions_for_one_peer_leave_another_free() {
    let mut s = sched();
    let mut a = request(5, 1);
    a.peer = 1;
    a.stream = Stream::Node(NodeId([1; 16]));
    s.begin();
    s.admit(a, 0).unwrap();
    s.commit();
    for n in 2..6u8 {
        let mut b = request(5, n);
        b.peer = 2;
        b.stream = Stream::Node(NodeId([2; 16]));
        s.begin();
        s.admit(b, 0).unwrap();
        s.commit_pending(u64::from(n));
        s.take_events();
    }
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 1, "A's durable entry starts");
    assert_eq!(t[0].peer, 1);
}

fn sched_with(concurrency: usize) -> Sched {
    Sched::new(Config {
        concurrency,
        max_data_bytes: 1 << 20,
        max_control_groups: 8,
        keep_accepted: SEC,
    })
    .unwrap()
}

/// A pending step that removes a stream's head which was not in flight
/// (it expired: no attempt slot is freed) holds the entry behind it until
/// that step is durable.
#[test]
fn a_removed_head_holds_the_next_until_durable() {
    let mut s = sched();
    let mut a = request(1, 1);
    a.expires = 10 * SEC;
    s.begin();
    s.admit(a, 0).unwrap();
    s.admit(request(1, 2), 0).unwrap();
    s.commit();
    s.begin();
    s.expire(20 * SEC);
    s.commit_pending(3);
    s.take_events();
    assert!(
        s.poll_transmit(20 * SEC, any).is_empty(),
        "the next head started early"
    );
    s.durable(3);
    let t = s.poll_transmit(20 * SEC, any);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].bytes[0], 2);
}

/// Data waits behind a pending join for its group; a pending step that
/// removes the last such join holds the data until it is durable.
#[test]
fn removing_the_last_control_entry_holds_its_data_until_durable() {
    let mut s = sched();
    let mut join = request(1, 1);
    join.kind = Kind::Join;
    join.expires = 10 * SEC;
    s.begin();
    s.admit(join, 0).unwrap();
    s.admit(request(1, 2), 0).unwrap();
    s.commit();
    s.begin();
    s.expire(20 * SEC);
    s.commit_pending(4);
    s.take_events();
    assert!(
        s.poll_transmit(20 * SEC, any).is_empty(),
        "data started early"
    );
    s.durable(4);
    let t = s.poll_transmit(20 * SEC, any);
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].bytes[0], 2);
}

/// With three attempt slots, two in flight: a pending step that ends one
/// leaves the slot that was free usable, not the one it freed.
#[test]
fn a_freed_slot_waits_but_a_free_one_is_used() {
    let mut s = sched_with(3);
    let on = |n: u8| {
        let mut r = request(1, n);
        r.stream = Stream::Node(NodeId([n; 16]));
        r
    };
    s.begin();
    s.admit(on(1), 0).unwrap();
    s.admit(on(2), 0).unwrap();
    s.commit();
    let t = s.poll_transmit(0, any);
    assert_eq!(t.len(), 2);
    s.begin();
    s.admit(on(3), 0).unwrap();
    s.admit(on(4), 0).unwrap();
    s.commit();
    s.begin();
    s.complete(t[0].attempt, &t[0].peer, Reply::Accepted, 0)
        .unwrap();
    s.commit_pending(5);
    s.take_events();
    assert_eq!(
        s.poll_transmit(0, any).len(),
        1,
        "only the slot free before"
    );
    assert!(s.poll_transmit(0, any).is_empty());
    s.durable(5);
    assert_eq!(
        s.poll_transmit(0, any).len(),
        1,
        "the freed slot, once durable"
    );
}
