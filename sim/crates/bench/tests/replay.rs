//! Replay buffer: messages a detached branch missed are replayed when it
//! rejoins, if its (new) upstream still holds them. What its upstream
//! still owes it gets there by custody anyway (spec/net.md, Custody).

use bench::mesh_scenarios::group_world;
use mesh::{Config, Forwarding, SEC, SimConfig, World, topo};

fn cfg(replay: bool) -> SimConfig {
    SimConfig {
        core: Config {
            forwarding: Forwarding::Multicast,
            replay_bytes: if replay {
                Config::default().replay_bytes
            } else {
                0
            },
            ..Config::default()
        },
        ..SimConfig::default()
    }
}

/// rc (serving dave and eve) is down for 15 min while 3 messages go out,
/// and each return is followed by `settle_s`; returns (dave+eve deliveries
/// of those, world).
fn outage_for(c: SimConfig, flaps: usize, settle_s: u64) -> (usize, World) {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (rc, dave, eve) = (i("rc"), i("dave"), i("eve"));
    let (mut w, tag) = group_world(&net, &[net.source], c).unwrap();
    for f in 0..flaps {
        w.set_node_up(rc, false).unwrap();
        if f == 0 {
            for k in 0..3u8 {
                w.send_group(net.source, tag, vec![k; 169]).unwrap();
                let t = w.now() + 60 * SEC;
                w.run_until(t).unwrap();
            }
        }
        let t = w.now() + 900 * SEC;
        w.run_until(t).unwrap();
        w.set_node_up(rc, true).unwrap();
        let t = w.now() + settle_s * SEC;
        w.run_until(t).unwrap();
    }
    let got = w
        .take_deliveries()
        .iter()
        .filter(|d| d.node == dave || d.node == eve)
        .count();
    (got, w)
}

/// [`outage_for`], 10 minutes after each return.
fn outage(c: SimConfig, flaps: usize) -> (usize, World) {
    outage_for(c, flaps, 600)
}

/// The seeds the outage runs on. rc's recovery is a race the protocol
/// accepts (SPEC-STATUS, radio gaps 4 and 7), and collisions decide which
/// way it goes: one seed's run is one path through it.
const SEEDS: std::ops::RangeInclusive<u64> = 1..=10;

fn seeded(c: SimConfig, seed: u64) -> SimConfig {
    SimConfig { seed, ..c }
}

/// What dave and eve are owed: 3 messages each.
const OWED: usize = 6;

/// Long enough after a restart or a move for any recovery: a subtree can
/// wait up to an announce period for a route to a candidate root (gaps 1
/// and 7), and the join and the replay follow.
fn recovery_s() -> u64 {
    Config::default().announce_s as u64 + 7200
}

#[test]
fn a_detached_branch_gets_what_it_missed_by_replay() {
    // Without replay, custody gets only part of it there: the restarted rc
    // takes ra's retries before it has bound dave and eve again, and those
    // hops are refused as down (SPEC-STATUS, radio gap 4, accepted). With
    // replay, as the daemon runs, the window replays them once dave and
    // eve are heard again, and dave and eve's reroute also replays the
    // window to their new upstream, so some copies go twice and are
    // absorbed by dedup. So with the window nothing is lost, only late.
    let (mut without, mut soon, mut replayed) = (0, 0, 0);
    for seed in SEEDS {
        let (got, w0) = outage_for(seeded(cfg(false), seed), 1, recovery_s());
        // Raw deliveries: none twice.
        assert!(got <= OWED, "seed {seed}");
        assert_eq!(w0.metrics().core.replayed, 0, "seed {seed}");
        without += got;
        let (got, _) = outage(seeded(cfg(true), seed), 1);
        soon += got;
        let (with, w) = outage_for(seeded(cfg(true), seed), 1, recovery_s());
        assert_eq!(with, OWED, "seed {seed}: {:?}", w.metrics());
        // Custody may get every message there before the window has
        // anything to replay (seeds 8 and 10): counted over the seeds.
        replayed += w.metrics().core.replayed;
        assert!(
            w.metrics().radio_air_us[mesh::Class::Recovery as usize] > 0,
            "seed {seed}"
        );
    }
    let owed = OWED * SEEDS.count();
    assert!(replayed > 0, "the window replayed nothing over the seeds");
    // Custody alone loses some over the seeds (37 of 60 delivered over
    // seeds 1-10 when this bound was set).
    assert!(without < owed, "without replay: {without} of {owed}");
    // rc asks for its root as its first link comes up and rejoins (gap 1,
    // narrowed), so most arrive within 10 minutes of its return: 52 of 60
    // over seeds 1-10 when this bound was set, the rest held up by the
    // restart race (gap 7). Half is the floor.
    assert!(2 * soon >= owed, "within 10 minutes: {soon} of {owed}");
}

#[test]
fn repeated_reconnects_deliver_once() {
    let (got, w) = outage(cfg(true), 3);
    assert_eq!(got, 6, "each message once per member, despite 3 replays");
    assert!(
        w.metrics().core.duplicates > 0,
        "later replays were deduplicated"
    );
}

#[test]
fn expired_messages_are_recorded_unrecoverable() {
    let c = {
        let mut c = cfg(true);
        c.core.msg_ttl_s = 600.0;
        c
    };
    let (got, w) = outage(c, 1);
    assert_eq!(got, 0);
    assert!(w.metrics().core.replay_expired >= 3, "{:?}", w.metrics());
}

#[test]
fn quota_eviction_is_deterministic_and_counted() {
    let c = {
        let mut c = cfg(true);
        c.core.replay_bytes = 400;
        c
    };
    let mut replayed = 0;
    for seed in SEEDS {
        let (got_a, wa) = outage(seeded(c.clone(), seed), 1);
        let (got_b, wb) = outage(seeded(c.clone(), seed), 1);
        // The quota holds the newest message only, so the others are
        // evicted and counted, and that one is replayed to dave and eve.
        // What else they get is custody's, decided by the restart race
        // (gaps 4 and 7). In about 3 seeds of 100 that race leaves dave
        // and eve on a root of their own past the 10 minutes (gap 7), and
        // they get nothing yet.
        assert!(wa.metrics().core.replay_evicted_quota >= 2, "seed {seed}");
        assert!(got_a <= OWED, "seed {seed}: {got_a}");
        if got_a >= 2 {
            replayed += 1;
        }
        assert_eq!(got_b, got_a, "seed {seed}");
        assert_eq!(
            format!("{:?}", wa.metrics()),
            format!("{:?}", wb.metrics()),
            "seed {seed}"
        );
    }
    assert!(
        replayed >= 9,
        "the newest replayed in {replayed} of 10 seeds"
    );
}

#[test]
fn branch_moving_to_new_upstream_is_replayed_where_retained() {
    // T5, roots [ra, rb]: the admin (junction) goes down while bob sends.
    // carol's branch moves to rb - ry - rx - ra; ra retained bob's
    // messages, so the new branch receives them by replay. Finding the
    // dead junction and moving can take up to about an announce period
    // (SPEC-STATUS, radio gaps 1 and 3): when this test was set to cover
    // seeds 1-10, carol had them all within 30 minutes of the last send on
    // half of them, and within a period and an hour on all of seeds 1-20.
    // The 30 minutes aren't asserted: which seeds make it moves with
    // collision timing.
    let (net, roots) = topo::t5(lora::RNODE_SF9);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (admin, bob, carol) = (net.source, i("bob"), i("carol"));
    let settle = recovery_s() * SEC;
    let mut all_without = 0;
    for seed in SEEDS {
        for replay in [false, true] {
            let (mut w, tag) = group_world(&net, &roots, seeded(cfg(replay), seed)).unwrap();
            w.set_node_up(admin, false).unwrap();
            let mut ids = Vec::new();
            for k in 0..10u8 {
                ids.push(w.send_group(bob, tag, vec![k; 169]).unwrap());
                let t = w.now() + 60 * SEC;
                w.run_until(t).unwrap();
            }
            let t = w.now() + settle;
            w.run_until(t).unwrap();
            let got: std::collections::BTreeSet<_> = w
                .take_deliveries()
                .iter()
                .filter(|d| d.node == carol)
                .map(|d| d.id)
                .collect();
            if replay {
                assert_eq!(got.len(), ids.len(), "seed {seed}: with replay");
            } else {
                all_without += usize::from(got.len() == ids.len());
            }
        }
    }
    // Without the window the moved branch gets them only where the race
    // happens to leave them owed on its new path: on 1 of seeds 1-10 when
    // this bound was set.
    assert!(
        2 * all_without < SEEDS.count(),
        "without replay, carol got all on {all_without} seeds"
    );
}
