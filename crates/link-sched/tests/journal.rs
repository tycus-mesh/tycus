//! The undo journal: a step rolled back ([`Scheduler::roll_back`]) leaves
//! the scheduler exactly as it was at [`Scheduler::begin`], whatever the
//! step did; a committed one keeps everything. Random operations against
//! a small set of peers, groups and messages so keys collide.

use link_sched::*;
use mesh_core::{Defer, GroupTag, MsgId, MsgKey, NodeId, Refusal, SEC, Time};

type Sched = Scheduler<u8>;

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn request(r: &mut Rng, now: Time) -> Request<u8> {
    let peer = 10 + r.below(3) as u8;
    let group = GroupTag([r.below(3) as u8; 16]);
    let n = r.below(12) as u8;
    // Data and other control also on unicast and hop-local streams, so
    // data waits behind control there too.
    let other = match r.below(3) {
        0 => Stream::Group(group),
        1 => Stream::Node(NodeId([r.below(2) as u8; 16])),
        _ => Stream::Local,
    };
    let (kind, stream) = match r.below(7) {
        0 | 1 => (Kind::Data, Stream::Group(group)),
        2 => (Kind::Join, Stream::Group(group)),
        3 => (Kind::Prune, Stream::Group(group)),
        4 => (Kind::Data, other),
        5 => (Kind::Control, other),
        _ => (
            Kind::Revocation(Revocation {
                subject: NodeId([r.below(2) as u8; 16]),
                rights: 1 + r.below(3) as u8,
                version: r.below(4) as u32,
                sync: r.below(2) == 0,
            }),
            Stream::Group(group),
        ),
    };
    Request {
        peer,
        key: MsgKey {
            src: NodeId([1; 16]),
            id: MsgId([n; 8]),
        },
        bytes: vec![n; 20 + r.below(40) as usize],
        kind,
        stream,
        expires: now + r.below(60) * SEC,
    }
}

fn reply(r: &mut Rng) -> Reply {
    match r.below(6) {
        0 | 1 => Reply::Accepted,
        2 => Reply::Rejected(Refusal::Expired),
        3 => Reply::Busy(Defer::InboxFull),
        4 => Reply::Lost {
            connection_replaced: r.below(2) == 0,
        },
        _ => Reply::BusyUnknown(99),
    }
}

/// Every neighbor is reachable over link 0.
fn link0(_: &u8, _len: usize) -> Option<u32> {
    Some(0)
}

/// One random operation; attempts in flight are tracked in `flying`.
fn op(s: &mut Sched, r: &mut Rng, now: Time, flying: &mut Vec<Transmit<u32, u8>>) {
    match r.below(9) {
        0..=2 => {
            let _ = s.admit(request(r, now), now).unwrap();
        }
        3 => {
            // The neighbors with a live path now, each over one of two
            // links; the longest messages fit neither.
            let alive = r.below(8);
            flying.extend(s.poll_transmit(now, |p, len| {
                (alive >> (p - 10) & 1 == 1 && len < 55).then_some(u32::from(*p) % 2)
            }));
        }
        4 if !flying.is_empty() => {
            let t = flying.remove(r.below(flying.len() as u64) as usize);
            s.complete(t.attempt, &t.peer, reply(r), now).unwrap();
        }
        5 if !flying.is_empty() => {
            let t = flying.remove(r.below(flying.len() as u64) as usize);
            s.retry_with(t.attempt, &t.peer, vec![7; 10], now).unwrap();
        }
        6 => {
            let peer = 10 + r.below(3) as u8;
            let group = GroupTag([r.below(3) as u8; 16]);
            if r.below(2) == 0 {
                s.close_branch(&peer, group);
            } else {
                s.retire_revocations(group);
            }
        }
        7 => s.expire(now),
        _ => s.retry_peer_now(&(10 + r.below(3) as u8), now),
    }
}

#[test]
fn a_rolled_back_step_leaves_the_scheduler_as_it_began() {
    // Concurrency 2 has streams blocked by an attempt in flight while
    // others go: the per-stream selection must still match the walk.
    for concurrency in [1, 2] {
        random_steps(concurrency);
    }
}

fn random_steps(concurrency: usize) {
    let cfg = Config {
        concurrency,
        max_data_bytes: 200,
        max_control_groups: 2,
        keep_accepted: 30 * SEC,
    };
    let (mut rolled, mut touched) = (0, 0);
    for seed in 1..=200u64 {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut s = Sched::new(cfg).unwrap();
        let mut now: Time = 1_000 * SEC;
        let mut flying = Vec::new();
        for _ in 0..200 {
            now += r.below(5) * SEC;
            // Outside a step (what a driver commits): drained events.
            let _ = s.take_events();
            let before = format!("{s:?}");
            let flying_before = flying.clone();
            s.begin();
            assert!(s.in_step());
            for _ in 0..1 + r.below(4) {
                op(&mut s, &mut r, now, &mut flying);
                // The index (expiry, per-neighbor streams, quotas) is what
                // the entries give, after every operation...
                s.check_consistent();
            }
            if r.below(3) == 0 {
                touched += usize::from(format!("{s:?}") != before);
                s.roll_back();
                assert!(!s.in_step());
                // ...and after a roll back (the `Debug` form includes the
                // index, so it is restored exactly).
                s.check_consistent();
                assert_eq!(format!("{s:?}"), before, "seed {seed}");
                flying = flying_before;
                rolled += 1;
            } else {
                s.commit();
                assert!(!s.in_step());
            }
        }
        // A scheduler restored from the rows indexes them the same way.
        Sched::restore(cfg, s.entries().cloned())
            .unwrap()
            .check_consistent();
    }
    assert!(
        rolled > 5000 && touched > 3000,
        "{concurrency}: {rolled} {touched}"
    );
}

/// What the expiry index answers comes back with a roll back: entries a
/// step failed, accepted, started or forgot expire (or are forgotten) again
/// as before, and the wakeup time is the same.
#[test]
fn a_rolled_back_step_restores_what_expires() {
    let cfg = Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 8,
        keep_accepted: 10 * SEC,
    };
    let mut s = Sched::new(cfg).unwrap();
    let t0: Time = 1_000 * SEC;
    let mut r = Rng(9);
    let mut early = request(&mut r, t0);
    (early.peer, early.kind) = (10, Kind::Data);
    early.expires = t0 + 5 * SEC;
    early.stream = Stream::Group(GroupTag([1; 16]));
    let mut late = early.clone();
    late.key.id = MsgId([99; 8]);
    late.stream = Stream::Group(GroupTag([2; 16]));
    late.expires = t0 + 50 * SEC;
    s.admit(early, t0).unwrap();
    s.admit(late, t0).unwrap();
    // `early` goes first and is accepted: remembered until expiry + keep.
    let t = s.poll_transmit(t0, link0).remove(0);
    s.complete(t.attempt, &t.peer, Reply::Accepted, t0).unwrap();
    let _ = s.take_events();
    let probe = |s: &Sched| {
        (
            s.has_expired(t0 + 51 * SEC),
            s.has_expired(t0 + 50 * SEC),
            s.next_wakeup(link0),
            s.pending_len(),
            s.settled_len(),
        )
    };
    let before = probe(&s);
    assert_eq!(before, (true, false, Some(t0), 1, 1));
    for step in 0..3 {
        s.begin();
        match step {
            // Start `late`: nothing pending idle is left to expire.
            0 => {
                assert_eq!(s.poll_transmit(t0, link0).len(), 1);
                assert!(!s.has_expired(t0 + 51 * SEC));
            }
            // Fail `late` and forget `early`.
            1 => {
                s.expire(t0 + 51 * SEC);
                assert_eq!((s.pending_len(), s.settled_len()), (0, 0));
                assert_eq!(s.next_wakeup(link0), None);
            }
            // Start and accept `late`.
            _ => {
                let t = s.poll_transmit(t0, link0).remove(0);
                s.complete(t.attempt, &t.peer, Reply::Accepted, t0).unwrap();
                assert_eq!((s.pending_len(), s.settled_len()), (0, 2));
            }
        }
        s.check_consistent();
        s.roll_back();
        s.check_consistent();
        assert_eq!(probe(&s), before, "step {step}");
    }
}

#[test]
fn events_taken_in_the_step_are_not_requeued() {
    let mut s = Sched::new(Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 8,
        keep_accepted: 0,
    })
    .unwrap();
    let mut r = Rng(5);
    s.admit(request(&mut r, 0), 0).unwrap();
    // An event queued before the step and still queued survives a roll
    // back; one the step queued does not.
    s.begin();
    s.admit(request(&mut r, 0), 0).unwrap();
    s.roll_back();
    assert_eq!(s.take_events().len(), 1);
    s.begin();
    s.admit(request(&mut r, 0), 0).unwrap();
    let _ = s.take_events();
    s.admit(request(&mut r, 0), 0).unwrap();
    s.roll_back();
    assert!(s.take_events().is_empty());
    assert_eq!(s.entries().count(), 1);
}
