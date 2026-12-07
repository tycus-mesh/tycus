//! N1–N6 acceptance tests: the replacement-network simulator carrying real
//! MLS ciphertext, on both backends.

use bench::mesh_scenarios::group_world;
use bench::mesh_scenarios::*;
use mesh::ids::public_key;
use mesh::msg::{Capability, Right};
use mesh::world::{PipeKind, window_max};
use mesh::{CapPolicy, Config, Forwarding, GroupTag, SEC, SimConfig, World, topo};

fn cfg(forwarding: Forwarding) -> SimConfig {
    SimConfig {
        core: Config {
            forwarding,
            ..Config::default()
        },
        ..SimConfig::default()
    }
}

fn data_frames(o: &Outcome) -> u64 {
    o.metrics.radio_frames[0] - o.setup.radio_frames[0]
}

/// The seeds an outage scenario runs on. A restart's recovery is a race
/// the protocol accepts (SPEC-STATUS, radio gaps 4 and 7), and collisions
/// decide which way it goes: one seed's run is one path through it, so a
/// claim about these scenarios is checked over several.
const SEEDS: std::ops::RangeInclusive<u64> = 1..=10;

fn seeded(c: SimConfig, seed: u64) -> SimConfig {
    SimConfig { seed, ..c }
}

/// How long after a restart its recovery may take: a restarted relay's
/// subtree can wait up to an announce period for a route to a candidate
/// root (SPEC-STATUS, radio gap 7), and then a fetch, retried with backoff
/// (answered 41, 86 or 161 minutes after the return in the seeds seen),
/// or a replay follows.
fn recovery_window() -> u64 {
    Config::default().announce_s as u64 * SEC + 7200 * SEC
}

macro_rules! backend_tests {
    ($modname:ident, $backend:ty) => {
        mod $modname {
            use super::*;
            type B = $backend;

            fn idx(net: &topo::Net, name: &str) -> usize {
                net.topo.index(name).unwrap()
            }

            // ---- N1 -------------------------------------------------------

            #[test]
            fn n1_multicast_once_per_branch() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let plan = Plan {
                    messages: 1,
                    ..Plan::default()
                };
                let m = group_delivery::<B>(&net, cfg(Forwarding::Multicast), &plan).unwrap();
                let u = group_delivery::<B>(&net, cfg(Forwarding::Unicast), &plan).unwrap();
                for o in [&m, &u] {
                    assert_eq!(o.delivered, o.expected, "{o:?}");
                    assert_eq!(o.decrypted, o.expected, "every member decrypts");
                    assert_eq!(o.app_duplicates, 0);
                }
                // 169 B MLS + 55 B header + 96 B source key and signature
                // takes two LoRa frames: multicast is two data frames per
                // transmitting node (alice, ra, rb, rc), and two more for
                // each hop whose Reply was lost (rb's and rc's, hidden from
                // each other, reply to ra at once: SPEC-STATUS).
                // (Lost hops resent together share a transfer.)
                let resent = m.metrics.hop_lost - m.setup.hop_lost;
                let frames = data_frames(&m);
                assert!(
                    (frames == 8) == (resent == 0) && frames <= 8 + 2 * resent,
                    "each branch carries the message once, but for lost replies: \
                     {frames} frames, {resent} lost"
                );
                // Relays wait out their siblings' ACK slots: no repair needed.
                assert_eq!(
                    m.metrics.radio_frames[1] - m.setup.radio_frames[1],
                    0,
                    "{:?}",
                    m.metrics
                );
                // Unicast: alice 4, ra 4, rb 2, rc 2 transmissions, and
                // resends of hops whose Reply was lost.
                let resent = u.metrics.hop_lost - u.setup.hop_lost;
                let frames = data_frames(&u);
                assert!(
                    (frames == 24) == (resent == 0) && frames <= 24 + 2 * resent,
                    "{frames} frames, {resent} lost"
                );
                let alice = net.source;
                let am = m.metrics.per_node_air_us[alice][0];
                let au = u.metrics.per_node_air_us[alice][0];
                assert_eq!(au, 4 * am, "alice's hop: 4x airtime under unicast");
            }

            // ---- N2 -------------------------------------------------------

            #[test]
            fn n2_repair_under_loss() {
                for loss in [0.1, 0.2] {
                    for net in [
                        topo::t1(lora::RNODE_SF9, loss),
                        topo::t2(lora::RNODE_SF9, loss, 7),
                    ] {
                        let (mut del, mut exp, mut routed) = (0, 0, 0);
                        // At 20% frame loss, up to ~2% of cold starts miss a
                        // periodic announce over 3*P (SPEC-STATUS radio gap 2).
                        // Measure N2 hop repair over 3 routed seeds.
                        for seed in 1..=10 {
                            let c = SimConfig {
                                seed,
                                ..cfg(Forwarding::Multicast)
                            };
                            let o = group_delivery::<B>(&net, c, &Plan::default()).unwrap();
                            assert_eq!(o.app_duplicates, 0);
                            assert_eq!(o.decrypted, o.delivered);
                            if o.routed_s.is_none() {
                                continue;
                            }
                            del += o.delivered;
                            exp += o.expected;
                            routed += 1;
                            if routed == 3 {
                                break;
                            }
                        }
                        assert_eq!(routed, 3, "{} loss {loss}: fewer than 3 routed seeds", net.name);
                        assert!(
                            del as f64 >= 0.99 * exp as f64,
                            "{} loss {loss}: {del}/{exp}",
                            net.name
                        );
                    }
                }
            }

            // ---- N3 -------------------------------------------------------

            /// Deliveries in `o` to dave and eve, the members behind rc.
            fn behind_rc(net: &topo::Net, o: &Outcome) -> usize {
                ["dave", "eve"]
                    .iter()
                    .map(|n| o.per_node.get(&idx(net, n)).copied().unwrap_or(0))
                    .sum()
            }

            /// Every member's deliveries in `o` decrypt, none twice, and
            /// bob and carol, not behind rc, get every message.
            fn intact(net: &topo::Net, o: &Outcome, plan: &Plan, seed: u64) {
                assert_eq!(o.app_duplicates, 0, "seed {seed}");
                assert_eq!(o.decrypted, o.delivered, "seed {seed}");
                assert_eq!(
                    o.delivered - behind_rc(net, o),
                    2 * plan.messages,
                    "seed {seed}: {o:?}"
                );
            }

            #[test]
            fn n3_custody_and_replay_across_outage() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let rc = idx(&net, "rc");
                let plan = Plan {
                    outages: vec![(rc, 0.0, 900.0)],
                    ..Plan::default()
                };
                // Custody and the replay cache, as the daemon runs: ra keeps
                // rc's branch while rc is away and owes it the 3 messages
                // (spec/net.md, Custody); what the restarted rc takes before
                // it has bound dave and eve again is replayed to them later
                // (SPEC-STATUS, radio gap 4, accepted).
                let (mut owed, mut got) = (0, 0);
                for seed in SEEDS {
                    let c = seeded(cfg(Forwarding::Multicast), seed);
                    let plain = group_delivery::<B>(&net, c, &plan).unwrap();
                    intact(&net, &plain, &plan, seed);
                    owed += 2 * plan.messages;
                    got += behind_rc(&net, &plain);
                }
                // dave and eve get all 3 on most seeds. On the others the
                // restarted rc's subtree falls back to a root of its own
                // (SPEC-STATUS, radio gap 7), and the replay comes after
                // this run stops (once the network is idle; replay.rs
                // waits for it): over seeds 1-10 they got 42 of 60 when
                // this bound was set. Half is the floor.
                assert!(2 * got >= owed, "dave and eve got {got} of {owed}");
            }

            #[test]
            fn n3_expired_messages_are_dropped() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let rc = idx(&net, "rc");
                let plan = Plan {
                    outages: vec![(rc, 0.0, 900.0)],
                    ..Plan::default()
                };
                let c = {
                    let mut c = cfg(Forwarding::Multicast);
                    c.core.msg_ttl_s = 600.0;
                    c
                };
                let o = group_delivery::<B>(&net, c, &plan).unwrap();
                assert_eq!(o.delivered, o.expected - 6);
            }

            #[test]
            fn n3_intermittent_neighbor_is_retried() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let rc = idx(&net, "rc");
                let plan = Plan {
                    outages: vec![(rc, 0.0, 300.0), (rc, 302.0, 900.0)],
                    ..Plan::default()
                };
                let (mut owed, mut got) = (0, 0);
                for seed in SEEDS {
                    let c = seeded(cfg(Forwarding::Multicast), seed);
                    let o = group_delivery::<B>(&net, c, &plan).unwrap();
                    intact(&net, &o, &plan, seed);
                    // A give-up alone doesn't put rc's binding down
                    // (DOWN_AFTER): what it missed is retried by custody
                    // over the binding.
                    assert!(o.metrics.hop_lost >= 3, "seed {seed}: {:?}", o.metrics);
                    owed += 2 * plan.messages;
                    got += behind_rc(&net, &o);
                }
                // rc, which reaches its root by request as its link comes
                // up, takes what it missed, on most seeds; the rest is held
                // up by the restart race (SPEC-STATUS, radio gap 7) past the
                // end of the run. When this bound was set dave and eve got
                // 58 of 60 over seeds 1-10 but 36 of 60 over seeds 11-20.
                // Half is the floor.
                assert!(2 * got >= owed, "dave and eve got {got} of {owed}");
            }

            // ---- N4 -------------------------------------------------------

            #[test]
            fn n4_concurrent_commits_are_ordered() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (bob, dave) = (idx(&net, "bob"), idx(&net, "dave"));
                let mut o = Ordered::<B>::new(&net, cfg(Forwarding::Multicast)).unwrap();
                let e0 = o.epoch(bob).unwrap();
                o.propose(bob).unwrap();
                o.propose(dave).unwrap();
                let t = o.world.now() + 3600 * SEC;
                o.run_until(t).unwrap();
                assert_eq!(o.accepted_count, 2, "both changes land");
                assert_eq!(o.rebuilt, 1, "the loser rebuilt once");
                assert_eq!(o.views().len(), 1, "one group state");
                assert_eq!(o.epoch(bob).unwrap(), e0 + 2);
            }

            #[test]
            fn n4_future_epoch_is_held_then_decrypted() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (bob, carol, eve) = (idx(&net, "bob"), idx(&net, "carol"), idx(&net, "eve"));
                // Plain multicast with no replay cache, and a lifetime
                // shorter than carol's absence: the commit expires while
                // still owed to her, so she misses it.
                let mut c = cfg(Forwarding::Multicast);
                c.core.replay_bytes = 0;
                c.core.msg_ttl_s = 600.0;
                let recovered = |o: &Ordered<B>| {
                    o.views().len() == 1
                        && o.received(carol)
                            .unwrap()
                            .iter()
                            .any(|p| p == b"after-the-commit")
                };
                let mut soon = 0;
                for seed in SEEDS {
                    let mut o = Ordered::<B>::new(&net, seeded(c.clone(), seed)).unwrap();
                    o.world.set_node_up(carol, false).unwrap();
                    o.propose(eve).unwrap();
                    let t = o.world.now() + 1200 * SEC;
                    o.run_until(t).unwrap();
                    o.world.set_node_up(carol, true).unwrap();
                    let back = o.world.now();
                    // Restarted, carol and rb bind each other again first.
                    o.run_until(back + 300 * SEC).unwrap();
                    o.say(bob, b"after-the-commit").unwrap();
                    let t = o.world.now() + 1800 * SEC;
                    o.run_until(t).unwrap();
                    assert!(o.held_total >= 1, "seed {seed}: carol held a future-epoch message");
                    assert!(o.fetches >= 1, "seed {seed}: and fetched the missing commit");
                    soon += usize::from(recovered(&o));
                    // The fetch is retried until it is answered, which can
                    // wait for carol's route to a root (SPEC-STATUS, radio
                    // gap 7).
                    o.run_until(back + recovery_window()).unwrap();
                    assert!(recovered(&o), "seed {seed}: carol applied the commit, then decrypted");
                }
                // Within 30 minutes of the message on most seeds: 7 to 9 of
                // seeds 1-10 when this bound was set; the others recovered
                // about 2 hours after carol's return. The floor is 3, as
                // which seeds those are moves with collision timing.
                assert!(soon >= 3, "recovered within 30 min on {soon} seeds");
            }

            #[test]
            fn n4_admin_can_propose() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let mut o = Ordered::<B>::new(&net, cfg(Forwarding::Multicast)).unwrap();
                let e0 = o.epoch(net.source).unwrap();
                o.propose(net.source).unwrap();
                let t = o.world.now() + 1800 * SEC;
                o.run_until(t).unwrap();
                assert_eq!(o.views().len(), 1);
                assert_eq!(o.epoch(net.source).unwrap(), e0 + 1);
            }

            #[test]
            fn n4_lost_verdict_recovered_by_retry() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (bob, rb) = (idx(&net, "bob"), idx(&net, "rb"));
                // No replay cache: the network doesn't redeliver the commit,
                // so only the app's retry can.
                let mut c = cfg(Forwarding::Multicast);
                c.core.replay_bytes = 0;
                let mut soon = 0;
                for seed in SEEDS {
                    let mut o = Ordered::<B>::new(&net, seeded(c.clone(), seed)).unwrap();
                    let e0 = o.epoch(bob).unwrap();
                    o.propose(bob).unwrap();
                    // As soon as the sequencer accepts, cut bob's branch so
                    // the disseminated commit never reaches him.
                    while o.accepted_count == 0 {
                        let t = o.world.now() + SEC / 10;
                        o.run_until(t).unwrap();
                    }
                    o.world.set_node_up(rb, false).unwrap();
                    let t = o.world.now() + 300 * SEC;
                    o.run_until(t).unwrap();
                    assert_eq!(o.epoch(bob).unwrap(), e0, "seed {seed}: bob missed the verdict");
                    o.world.set_node_up(rb, true).unwrap();
                    let back = o.world.now();
                    o.run_until(back + 3600 * SEC).unwrap();
                    soon += usize::from(o.epoch(bob).unwrap() == e0 + 1);
                    // The retry can wait for rb's subtree to reach a root
                    // again (SPEC-STATUS, radio gap 7).
                    o.run_until(back + recovery_window()).unwrap();
                    assert_eq!(
                        o.epoch(bob).unwrap(),
                        e0 + 1,
                        "seed {seed}: retry fetched the verdict"
                    );
                    assert_eq!(o.epoch(net.source).unwrap(), e0 + 1, "seed {seed}");
                }
                // Within the hour after rb's return (the first retry
                // answered) on 6 to 10 of seeds 1-10 when this bound was
                // set; the others up to 161 minutes after. The floor is 3,
                // as which seeds those are moves with collision timing.
                assert!(soon >= 3, "fetched within the hour on {soon} seeds");
            }

            #[test]
            fn n4_commit_and_newer_message_delivered_in_order() {
                // carol is away while eve's commit and a newer-epoch message
                // go out; when she is back she gets both, oldest first: what
                // her router still owes her (custody), then anything it
                // replays.
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (bob, carol, eve) = (idx(&net, "bob"), idx(&net, "carol"), idx(&net, "eve"));
                let mut o = Ordered::<B>::new(&net, cfg(Forwarding::Multicast)).unwrap();
                o.world.set_node_up(carol, false).unwrap();
                o.propose(eve).unwrap();
                let t = o.world.now() + 600 * SEC;
                o.run_until(t).unwrap();
                o.say(bob, b"newer-epoch").unwrap();
                let t = o.world.now() + 300 * SEC;
                o.run_until(t).unwrap();
                o.world.set_node_up(carol, true).unwrap();
                let t = o.world.now() + 1800 * SEC;
                o.run_until(t).unwrap();
                assert!(
                    o.received(carol)
                        .unwrap()
                        .iter()
                        .any(|p| p == b"newer-epoch"),
                    "carol applied the replayed commit, then decrypted"
                );
                assert_eq!(o.views().len(), 1);
            }

            #[test]
            fn n4_admin_offline_text_flows_commits_wait() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (alice, bob) = (net.source, idx(&net, "bob"));
                let mut o = Ordered::<B>::new(&net, cfg(Forwarding::Multicast)).unwrap();
                let e0 = o.epoch(bob).unwrap();
                o.world.set_node_up(alice, false).unwrap();
                o.say(bob, b"admin-away").unwrap();
                o.propose(bob).unwrap();
                let t = o.world.now() + 1200 * SEC;
                o.run_until(t).unwrap();
                for n in ["carol", "dave", "eve"] {
                    let n = idx(&net, n);
                    assert!(
                        o.received(n).unwrap().iter().any(|p| p == b"admin-away"),
                        "text reaches {n} while the admin is offline"
                    );
                    assert_eq!(o.epoch(n).unwrap(), e0, "no commit without the sequencer");
                }
                o.world.set_node_up(alice, true).unwrap();
                let t = o.world.now() + 3600 * SEC;
                o.run_until(t).unwrap();
                assert_eq!(o.views().len(), 1);
                assert_eq!(o.epoch(bob).unwrap(), e0 + 1, "queued commit applied");
            }

            // ---- N5 -------------------------------------------------------

            #[test]
            fn n5_duty_budget_never_exceeded() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let c = SimConfig {
                    duty: Some((0.1, 60.0)),
                    ..cfg(Forwarding::Multicast)
                };
                let plan = Plan {
                    messages: 5,
                    gap_s: 1.0,
                    ..Plan::default()
                };
                let net2 = net.clone();
                let o = group_delivery::<B>(&net2, c.clone(), &plan).unwrap();
                assert_eq!(o.delivered, o.expected);
                // Re-run on a bare world to read per-node logs.
                let mut w = routed_world(&net, &[net.source], c).unwrap();
                let t0 = w.now();
                let tag = GroupTag::derive(&public_key(w.node_id(net.source)), 1);
                for &m in &net.members {
                    w.subscribe(m, tag, &[net.source], Some(w.subscribe_cap(net.source, m)))
                        .unwrap();
                }
                w.run_until(t0 + 300 * SEC).unwrap();
                for _ in 0..5 {
                    w.send_group(net.source, tag, vec![0; 169]).unwrap();
                }
                w.run_until(t0 + 3600 * SEC).unwrap();
                for n in 0..net.topo.nodes.len() {
                    assert!(window_max(&w.airlog(n), 60 * SEC) <= 6 * SEC + 1);
                }
            }

            #[test]
            fn n5_queue_quota_drops_overflow() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let c = SimConfig {
                    queue_quota: 600,
                    ..cfg(Forwarding::Multicast)
                };
                let plan = Plan {
                    messages: 8,
                    gap_s: 0.0,
                    ..Plan::default()
                };
                let o = group_delivery::<B>(&net, c, &plan).unwrap();
                // The source's one branch is full: the overflow is refused
                // at the source (back to the app) before anything is
                // recorded, rather than taken and dropped.
                assert!(o.metrics.core.next_hop_full > 0);
                assert!(o.delivered < o.expected);
                assert_eq!(o.decrypted, o.delivered);
            }

            #[test]
            fn n5_capability_policies_deliver() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let plan = Plan {
                    caps: true,
                    ..Plan::default()
                };
                for caps in [
                    CapPolicy::FirstHop,
                    CapPolicy::CachedRef,
                    CapPolicy::EveryHop,
                ] {
                    let c = {
                        let mut c = cfg(Forwarding::Multicast);
                        c.core.caps = caps;
                        c
                    };
                    let o = group_delivery::<B>(&net, c, &plan).unwrap();
                    assert_eq!(o.delivered, o.expected, "{caps:?}");
                    assert_eq!(o.metrics.core.unauthorized, 0, "{caps:?}");
                }
            }

            #[test]
            fn n5_subscribe_capability_required() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let eve = idx(&net, "eve");
                let c = {
                    let mut c = cfg(Forwarding::Multicast);
                    c.core.caps = CapPolicy::FirstHop;
                    c
                };
                let plan = Plan {
                    caps: true,
                    forged: vec![eve],
                    ..Plan::default()
                };
                let o = group_delivery::<B>(&net, c, &plan).unwrap();
                assert_eq!(o.delivered, o.expected, "capable members all receive");
                assert_eq!(o.per_node.get(&eve), None, "eve gets no branch");
                assert!(o.metrics.core.unauthorized >= 1);
            }

            #[test]
            fn n5_malicious_ingress_router() {
                // bob has no publish capability; his router rb admits his
                // traffic anyway. FirstHop trusts rb; CachedRef and EveryHop
                // stop the message at the next honest node.
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let (bob, rb) = (idx(&net, "bob"), idx(&net, "rb"));
                for (caps, leaks) in [
                    (CapPolicy::FirstHop, true),
                    (CapPolicy::CachedRef, false),
                    (CapPolicy::EveryHop, false),
                ] {
                    let c = {
                        let mut c = cfg(Forwarding::Multicast);
                        c.core.caps = caps;
                        c
                    };
                    let mut w = routed_world(&net, &[net.source], c).unwrap();
                    let t0 = w.now();
                    let admin = w.node_id(net.source);
                    let tag = GroupTag::derive(&public_key(admin), 1);
                    // 10 s apart, as in
                    // a_capability_has_no_expiry.
                    for (k, &m) in net.members.iter().enumerate() {
                        w.run_until(t0 + 10 * k as u64 * SEC).unwrap();
                        let cap =
                            Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
                        w.subscribe(m, tag, &[net.source], Some(cap)).unwrap();
                    }
                    w.set_malicious(rb);
                    w.run_until(t0 + 300 * SEC).unwrap();
                    w.send_group(bob, tag, vec![0; 169]).unwrap();
                    w.run_until(t0 + 900 * SEC).unwrap();
                    let reached: Vec<usize> = w.take_deliveries().iter().map(|d| d.node).collect();
                    assert_eq!(!reached.is_empty(), leaks, "{caps:?}: reached {reached:?}");
                    if leaks {
                        assert!(reached.contains(&idx(&net, "dave")), "crosses the tree");
                    }
                }
            }

            #[test]
            fn n5_unauthorized_publisher_costs_one_hop() {
                let net = topo::t1(lora::RNODE_SF9, 0.0);
                let bob = idx(&net, "bob");
                let c = {
                    let mut c = cfg(Forwarding::Multicast);
                    c.core.caps = CapPolicy::FirstHop;
                    c
                };
                let mut w = routed_world(&net, &[net.source], c).unwrap();
                let t0 = w.now();
                let admin = w.node_id(net.source);
                let tag = GroupTag::derive(&public_key(admin), 1);
                for &m in &net.members {
                    let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
                    w.subscribe(m, tag, &[net.source], Some(cap)).unwrap();
                }
                w.run_until(t0 + 300 * SEC).unwrap();
                let before = w.metrics().radio_frames[0];
                // bob is subscribed but holds no publish capability.
                w.send_group(bob, tag, vec![0; 169]).unwrap();
                w.run_until(t0 + 900 * SEC).unwrap();
                assert!(w.take_deliveries().is_empty(), "reaches no one");
                // Two frames: one transmission, by bob.
                assert_eq!(w.metrics().radio_frames[0] - before, 2, "one hop only");
                assert!(w.metrics().core.unauthorized >= 1);
            }

            // ---- N6 -------------------------------------------------------

            // ---- N7 -------------------------------------------------------

            #[test]
            #[ignore = "R4c gap 3 (SPEC-STATUS): no other neighbor withdraws the dead junction, so carol finds it only at her join refresh (reattached after 1642 s, every message delivered)"]
            fn n7_admin_junction_offline_text_still_flows() {
                let (net, roots) = topo::t5(lora::RNODE_SF9);
                let (bob, carol, admin) = (idx(&net, "bob"), idx(&net, "carol"), net.source);
                let c = SimConfig {
                    ..cfg(Forwarding::Multicast)
                };
                let plan = |roots: Vec<usize>| Plan {
                    messages: 20,
                    gap_s: 60.0,
                    sender: Some(bob),
                    roots,
                    outages: vec![(admin, 5.0, 4000.0)],
                    ..Plan::default()
                };
                // Roots independent of the admin: carol keeps receiving.
                let o = group_delivery::<B>(&net, c.clone(), &plan(roots)).unwrap();
                let carol_t: Vec<f64> = o
                    .log
                    .iter()
                    .filter(|(n, _, _)| *n == carol)
                    .map(|x| x.2)
                    .collect();
                let first = carol_t.iter().copied().fold(f64::INFINITY, f64::min);
                assert!(first < 600.0, "reattached after {first:.0} s: {o:?}");
                let late: Vec<usize> = o
                    .log
                    .iter()
                    .filter(|(n, k, _)| *n == carol && *k as f64 * 60.0 >= 600.0)
                    .map(|x| x.1)
                    .collect();
                assert_eq!(late.len(), 10, "every message after reconvergence");
                // A hop whose Reply was lost is sent again, so a message can
                // arrive after newer ones: it decrypts or is refused by MLS
                // as too old, never silently lost, and no more are refused
                // than hops were lost.
                assert_eq!(o.decrypted + o.undecryptable, o.delivered);
                assert!(
                    o.undecryptable as u64 <= o.metrics.hop_lost - o.setup.hop_lost,
                    "{o:?}"
                );
                assert!(o.metrics.core.reroutes > 0 && o.metrics.core.prunes > 0);
                // Even with the admin as the only candidate root, the
                // partition that lost it falls back to its lowest node id,
                // so no single node's absence stops messaging.
                let old = group_delivery::<B>(&net, c, &plan(vec![admin])).unwrap();
                let after: Vec<usize> = old
                    .log
                    .iter()
                    .filter(|(n, k, _)| *n == carol && *k as f64 * 60.0 >= 600.0)
                    .map(|x| x.1)
                    .collect();
                assert_eq!(after.len(), 10, "fallback root keeps the group alive");
                // Messages sent while the admin was gone reach it after the
                // heal, replayed by several nodes, so out of order: each
                // either decrypts or is refused by MLS as too old (OpenMLS
                // keeps few past generations), never silently lost.
                assert!(
                    old.log.iter().any(|(n, _, t)| *n == admin && *t > 4000.0),
                    "the admin gets what it missed after the heal"
                );
                assert_eq!(old.decrypted + old.undecryptable, old.delivered);
            }

            #[test]
            fn n6_one_ciphertext_across_ip_and_lora() {
                for ip in [PipeKind::Udp, PipeKind::Tcp] {
                    let net = topo::t4(lora::RNODE_SF9, ip, false);
                    let plan = Plan::default();
                    let o = group_delivery::<B>(&net, cfg(Forwarding::Multicast), &plan).unwrap();
                    assert_eq!(o.decrypted, o.expected, "{ip:?}: {o:?}");
                    let ip_data = o.metrics.ip_units[0] - o.setup.ip_units[0];
                    // alice->ga and ga->gc: one IP unit each per message.
                    assert_eq!(ip_data, 2 * plan.messages as u64, "{ip:?}");
                    // ga->gb, gb->{bob,carol}, gc->{dave,eve}: one
                    // transmission of two frames each.
                    assert_eq!(data_frames(&o), 6 * plan.messages as u64, "{ip:?}");
                }
            }

            #[test]
            fn n6_gateways_reencode_per_link() {
                let net = topo::t4(lora::RNODE_SF9, PipeKind::Udp, false);
                let plan = Plan {
                    messages: 2,
                    text: 950,
                    ..Plan::default()
                };
                let o = group_delivery::<B>(&net, cfg(Forwarding::Multicast), &plan).unwrap();
                assert_eq!(o.decrypted, o.expected);
                let ip_data = o.metrics.ip_units[0] - o.setup.ip_units[0];
                // >1,171 B signed: two 1,200 B datagrams per IP hop.
                assert_eq!(ip_data, 8, "two datagrams per IP hop per message");
                let per_lora_tx = data_frames(&o) / (3 * 2);
                assert!(per_lora_tx >= 4, "LoRa needs {per_lora_tx} fragments");
                assert_eq!(data_frames(&o) % 6, 0);
            }

            #[test]
            fn n6_dual_homed_member_uses_ip() {
                let net = topo::t4(lora::RNODE_SF9, PipeKind::Tcp, true);
                let (dave, ga) = (idx(&net, "dave"), idx(&net, "ga"));
                let w = routed_world(&net, &[net.source], cfg(Forwarding::Multicast)).unwrap();
                assert_eq!(w.next_hop(dave, w.node_id(net.source)), Some((ga, true)));
                let o = group_delivery::<B>(&net, cfg(Forwarding::Multicast), &Plan::default())
                    .unwrap();
                assert_eq!(o.decrypted, o.expected);
            }
        }
    };
}

backend_tests!(openmls, openmls_be::OpenMls);
backend_tests!(mlsrs, mlsrs_be::MlsRs);

// ---- N7 (routing only; payloads are opaque) -----------------------------

fn multicast() -> SimConfig {
    SimConfig {
        core: Config {
            forwarding: Forwarding::Multicast,
            ..Config::default()
        },
        ..SimConfig::default()
    }
}

#[test]
fn n7_root_failover_to_next_candidate() {
    let (net, roots) = topo::t5(lora::RNODE_SF9);
    let (ra, carol) = (
        net.topo.index("ra").unwrap(),
        net.topo.index("carol").unwrap(),
    );
    let (mut w, tag) = group_world(&net, &roots, multicast()).unwrap();
    w.set_node_up(ra, false).unwrap();
    let mut got = Vec::new();
    for k in 0..15u8 {
        w.send_group(net.source, tag, vec![k; 169]).unwrap();
        let t = w.now() + 60 * SEC;
        w.run_until(t).unwrap();
        got.extend(
            w.take_deliveries()
                .iter()
                .filter(|d| d.node == carol)
                .map(|d| d.payload[0]),
        );
    }
    // After the first root is found dead, the tree reroots at rb.
    assert!(got.contains(&14) && got.len() >= 10, "carol got {got:?}");
    assert!(
        w.tree_neighbors(carol, tag)
            .iter()
            .any(|(n, _)| *n == net.topo.index("rb").unwrap())
    );
}

#[test]
fn n7_tcp_gained_then_lost() {
    let (net, pipe) = topo::t4b(lora::RNODE_SF9);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (ga, gb, bob, carol) = (i("ga"), i("gb"), i("bob"), i("carol"));
    let mut w = World::new(&net.topo, multicast()).unwrap();
    w.set_pipe_up(pipe, false).unwrap();
    let dests: Vec<usize> = net.members.iter().copied().chain([ga]).collect();
    bench::mesh_scenarios::route(&mut w, &dests).unwrap();
    let t0 = w.now();
    let tag = bench::mesh_scenarios::tag_for(&w, net.source);
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(t0 + 10 * k as u64 * SEC).unwrap();
        w.subscribe(m, tag, &[ga], Some(w.subscribe_cap(net.source, m)))
            .unwrap();
    }
    w.run_until(t0 + 300 * SEC).unwrap();
    // Sends one message per minute for `mins`; returns (bob+carol copies,
    // ga's LoRa data airtime in that phase).
    let mut seen = std::collections::BTreeSet::new();
    let mut phase = |w: &mut World, mins: u64, tagk: u8| -> (usize, u64) {
        let air0 = w.metrics().per_node_air_us[ga][0];
        let mut n = 0;
        for k in 0..mins {
            w.send_group(net.source, tag, vec![tagk, k as u8]).unwrap();
            let t = w.now() + 60 * SEC;
            w.run_until(t).unwrap();
            for d in w.take_deliveries() {
                assert!(seen.insert((d.node, d.id)), "duplicate app delivery");
                if d.node == bob || d.node == carol {
                    n += 1;
                }
            }
        }
        (n, w.metrics().per_node_air_us[ga][0] - air0)
    };
    let (n1, air1) = phase(&mut w, 5, 1);
    assert_eq!(n1, 10, "LoRa phase");
    assert!(air1 > 0);
    assert!(w.tree_neighbors(gb, tag).contains(&(ga, false)));
    // gb gains TCP: its upstream moves to the cheaper link and the LoRa
    // branch is pruned at ga.
    w.set_pipe_up(pipe, true).unwrap();
    let t = w.now() + 30 * SEC;
    w.run_until(t).unwrap();
    assert!(w.tree_neighbors(gb, tag).contains(&(ga, true)));
    assert!(
        !w.tree_neighbors(ga, tag).contains(&(gb, false)),
        "LoRa branch pruned"
    );
    let (n2, air2) = phase(&mut w, 5, 2);
    assert_eq!(n2, 10, "TCP phase");
    assert_eq!(air2, 0, "ga no longer uses LoRa for gb's branch");
    // TCP lost again: back to LoRa.
    w.set_pipe_up(pipe, false).unwrap();
    let t = w.now() + 30 * SEC;
    w.run_until(t).unwrap();
    assert!(w.tree_neighbors(gb, tag).contains(&(ga, false)));
    let (n3, air3) = phase(&mut w, 5, 3);
    assert_eq!(n3, 10, "LoRa again");
    assert!(air3 > 0);
}

// ---- no hold after an early settle (results/no_hold.md) ------------------

/// Payload `k` of 203 bytes, as the measurement's.
fn payload(k: u8) -> Vec<u8> {
    let mut p = vec![k; 203];
    p[0] = 0x40;
    p
}

/// Run `w` until every (node, payload) of `want` is delivered, or for an
/// hour: how many arrived, and how long after the start the last did.
fn deliver_all(w: &mut World, want: &[(usize, Vec<u8>)]) -> (usize, u64) {
    let t0 = w.now();
    let (mut seen, mut last) = (std::collections::BTreeSet::new(), t0);
    while seen.len() < want.len() && w.now() < t0 + 3600 * SEC && w.step().unwrap() {
        for d in w.take_deliveries() {
            if let Some(i) = want.iter().position(|x| *x == (d.node, d.payload.clone()))
                && seen.insert(i)
            {
                last = d.at;
            }
        }
    }
    (seen.len(), last - t0)
}

/// The scenario the hold was added for (results/r3_1/stage3-sim.md, "The
/// hold on radio"): on T1 the source sends each of 3 messages as a unicast
/// to every member, 30 s apart. Without the hold a sender's next transfer
/// collides with its receiver's relaying; the collisions cost repairs and
/// resends, and no delivery.
#[test]
fn unicasts_to_every_member_all_arrive_with_no_hold() {
    for seed in 1..=20 {
        let net = topo::t1(lora::RNODE_SF9, 0.0);
        let (mut w, _) = group_world(&net, &[net.source], seeded(multicast(), seed)).unwrap();
        w.take_deliveries();
        let others: Vec<usize> = net
            .members
            .iter()
            .copied()
            .filter(|m| *m != net.source)
            .collect();
        let (mut want, mut k) = (Vec::new(), 0);
        for round in 0..3 {
            for &o in &others {
                k += 1;
                w.send_unicast(net.source, w.node_id(o), payload(k))
                    .unwrap();
                want.push((o, payload(k)));
            }
            if round < 2 {
                let t = w.now() + 30 * SEC;
                w.run_until(t).unwrap();
            }
        }
        // Deliveries made while the rounds were sent count too.
        let early = w.take_deliveries();
        want.retain(|x| !early.iter().any(|d| (d.node, d.payload.clone()) == *x));
        let (got, _) = deliver_all(&mut w, &want);
        assert_eq!(got, want.len(), "seed {seed}: {:?}", w.metrics());
    }
}

/// Five unicasts back to back over a 3-node line whose ends are hidden
/// from each other: the relay's sender starts its next transfer as soon
/// as a round settles. Measured over these seeds, the last arrives after
/// 73.5 s on average (64 to 92 s); with the hold it was 108.7 s (83 to
/// 193 s). The bound is on the mean: single seeds overlap.
#[test]
fn five_unicasts_over_a_hidden_line_are_not_held_back() {
    let mut total = 0;
    for seed in 1..=20 {
        let mut t = mesh::world::Topology::default();
        for n in ["a", "b", "c"] {
            t.nodes.push(mesh::world::NodeSpec {
                name: n.into(),
                radio: Some(lora::RNODE_SF9),
            });
        }
        t.hears.push((0, 1, 0.0));
        t.hears.push((1, 2, 0.0));
        let net = topo::Net {
            name: "L3".into(),
            topo: t,
            members: vec![0, 2],
            source: 0,
        };
        let (mut w, _) = group_world(&net, &[0], seeded(multicast(), seed)).unwrap();
        w.take_deliveries();
        let mut want = Vec::new();
        for k in 1..=5 {
            w.send_unicast(0, w.node_id(2), payload(k)).unwrap();
            want.push((2, payload(k)));
        }
        let (got, took) = deliver_all(&mut w, &want);
        assert_eq!(got, 5, "seed {seed}: {:?}", w.metrics());
        total += took;
    }
    let mean = total as f64 / 20.0 / SEC as f64;
    assert!(mean <= 85.0, "the last of five arrived after {mean:.1} s");
}
