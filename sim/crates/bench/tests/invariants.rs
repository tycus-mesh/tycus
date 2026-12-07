//! Simulator invariants: properties that must hold for every run, so the
//! airtime comparison can be trusted.

use bench::mesh_scenarios::group_world;
use mesh::ids::public_key;
use mesh::msg::{Capability, Right};
use mesh::world::{NodeSpec, PipeKind, Topology};
use mesh::{CapPolicy, Class, Config, Forwarding, GroupTag, SEC, SimConfig, SimMetrics, topo};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

fn radio(name: &str) -> NodeSpec {
    NodeSpec {
        name: name.into(),
        radio: Some(lora::RNODE_SF9),
    }
}

/// Every radio frame has exactly one outcome per listener, every IP unit
/// one outcome, every reliable hop transfer has ended for every receiver,
/// and every link-scheduler attempt has exactly one hop outcome once the
/// world is idle.
fn assert_accounted(m: &SimMetrics, idle: bool) {
    if idle {
        // Independent of the per-outcome counters: listeners counted when
        // each frame was transmitted.
        assert_eq!(m.listener_expected, m.listener_slots, "listeners: {m:?}");
    }
    assert_eq!(
        m.listener_slots,
        m.rx_frames + m.collisions + m.half_duplex_misses + m.loss_drops + m.listener_down,
        "radio outcomes: {m:?}"
    );
    if idle {
        assert_eq!(
            m.ip_units.iter().sum::<u64>(),
            m.ip_arrived + m.ip_lost + m.ip_stale,
            "IP outcomes: {m:?}"
        );
        assert_eq!(
            m.hop_rx_started,
            m.hop_rx_completed + m.hop_rx_failed + m.hop_rx_aborted,
            "hop transfers: {m:?}"
        );
        assert_eq!(
            m.hop_attempts,
            m.hop_accepted + m.hop_refused + m.hop_deferred + m.hop_lost + m.hop_reencoded,
            "hop outcomes: {m:?}"
        );
    }
    assert!(m.hop_gave_up <= m.hop_lost, "give-ups are lost hops: {m:?}");
}

#[test]
fn lossless_multicast_multi_frame_needs_no_repair() {
    // A clique: nobody is hidden, so lossless means no collisions at a
    // receiver that CSMA could not prevent.
    let topo = Topology {
        nodes: vec![radio("s"), radio("a"), radio("b"), radio("c")],
        hears: vec![
            (0, 1, 0.0),
            (0, 2, 0.0),
            (0, 3, 0.0),
            (1, 2, 0.0),
            (1, 3, 0.0),
            (2, 3, 0.0),
        ],
        pipes: vec![],
    };
    let net = topo::Net {
        name: "clique".into(),
        topo,
        members: vec![0, 1, 2, 3],
        source: 0,
    };
    let (mut w, tag) = group_world(&net, &[0], SimConfig::default()).unwrap();
    let before = w.metrics().clone();
    for k in 0..10u8 {
        // 600 B: three frames to three listed receivers.
        w.send_group(0, tag, vec![k; 600]).unwrap();
        let t = w.now() + 120 * SEC;
        w.run_until(t).unwrap();
    }
    assert_eq!(w.take_deliveries().len(), 30);
    let m = w.metrics();
    assert_eq!(m.nacks - before.nacks, 0, "{m:?}");
    assert_eq!(
        m.radio_frames[Class::Repair as usize] - before.radio_frames[Class::Repair as usize],
        0
    );
}

/// Bindings put down in 2 h on the 20-node mesh at `loss` in both
/// directions, one message every 5 min (every link physically alive, so
/// every down is false).
fn false_downs(loss: f64, seed: u64) -> u64 {
    let net = topo::t2(lora::RNODE_SF9, loss, 7);
    let c = SimConfig {
        seed,
        core: Config {
            forwarding: Forwarding::Multicast,
            ..Config::default()
        },
        ..SimConfig::default()
    };
    let (mut w, tag) = group_world(&net, &[net.source], c).unwrap();
    let before = w.metrics().downs;
    for k in 0..24u8 {
        w.send_group(net.source, tag, vec![k; 169]).unwrap();
        let t = w.now() + 300 * SEC;
        w.run_until(t).unwrap();
    }
    assert_accounted(w.metrics(), false);
    w.metrics().downs - before
}

#[test]
fn false_downs_stay_bounded_at_moderate_loss() {
    // A binding goes down at the second silent give-up in a row
    // (DOWN_AFTER; spec/net.md, LinkHello, "Liveness"); the next frame
    // proving it hears us brings it up. With the daemon's radio settings
    // (3 absent rounds, a round cap of 6) that is 0.18 ± 0.11 downs per
    // hour at 10% and 7.2 ± 2.9 at 20%, on T2 over 20 seeds × 2 h each
    // (`examples/false_downs.rs`; results/r4c/sim.md, F1), against 87 and
    // 232 when the first give-up put it down. A regression guard above
    // those, over those seeds (40 h).
    let downs: u64 = (1..=20).map(|seed| false_downs(0.1, seed)).sum();
    assert!(
        downs as f64 / 40.0 <= 1.5,
        "{downs} false downs in 40 h at 10%"
    );
    let downs: u64 = (1..=20).map(|seed| false_downs(0.2, seed)).sum();
    assert!(
        downs as f64 / 40.0 <= 12.0,
        "{downs} false downs in 40 h at 20%"
    );
}

#[test]
fn a_capability_has_no_expiry() {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let c = SimConfig {
        core: Config {
            forwarding: Forwarding::Multicast,
            caps: CapPolicy::CachedRef,
            ..Config::default()
        },
        ..SimConfig::default()
    };
    let mut w = bench::mesh_scenarios::routed_world(&net, &[net.source], c).unwrap();
    let t0 = w.now();
    let admin = w.node_id(net.source);
    let tag = GroupTag::derive(&public_key(admin), 1);
    // Subscriptions 10 s apart: joins sent at the same instant by routers
    // hidden from each other (rb, rc) collide at ra round after round,
    // and the race that follows (radio gap 7) isn't what this tests.
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(t0 + 10 * k as u64 * SEC).unwrap();
        let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
        w.subscribe(m, tag, &[net.source], Some(cap)).unwrap();
    }
    w.grant_publish(
        net.source,
        Capability::issue(admin, 1, admin, Right::Publish),
    );
    w.run_until(t0 + 300 * SEC).unwrap();
    for k in 0..3u8 {
        w.send_group(net.source, tag, vec![k; 169]).unwrap();
        let t = w.now() + 120 * SEC;
        w.run_until(t).unwrap();
    }
    assert_eq!(w.take_deliveries().len(), 12, "valid: full cap, then refs");
    w.run_until(t0 + 1000 * SEC).unwrap();
    w.send_group(net.source, tag, vec![9; 169]).unwrap();
    w.run_until(t0 + 1300 * SEC).unwrap();
    assert_eq!(w.take_deliveries().len(), 4, "a capability has no expiry");
    assert_eq!(w.metrics().core.unauthorized, 0);
}

#[test]
fn every_frame_and_transfer_is_accounted_for() {
    // Randomised runs: topology (radio mesh, lossy UDP, flapping TCP),
    // loss, forwarding, capability policy, replay, revocation and outages vary
    // (including at a pipe's end). At quiescence nothing is unaccounted for,
    // and across the set every outcome path is exercised.
    let mut rng = ChaCha8Rng::seed_from_u64(42);
    let mut seen = SimMetrics::default();
    // Enough runs that every counter below is exercised by more than one
    // run: one run alone covering store retries broke when message sizes
    // (and so collision timing) moved.
    for run in 0..48u64 {
        // Up to 40% loss.
        let loss = rng.random_range(0.0..0.4);
        let mut net = match run % 4 {
            0 => topo::t1(lora::RNODE_SF9, loss),
            1 => topo::t2(lora::RNODE_SF9, loss, run),
            2 => topo::t4(lora::RNODE_SF9, PipeKind::Udp, run % 2 == 0),
            _ => topo::t4(lora::RNODE_SF9, PipeKind::Tcp, run % 2 == 0),
        };
        for p in &mut net.topo.pipes {
            if p.kind == PipeKind::Udp {
                p.loss = loss;
            }
        }
        let forwarding = [Forwarding::Unicast, Forwarding::Multicast][rng.random_range(0..2)];
        let c = SimConfig {
            seed: run,
            core: Config {
                forwarding,
                replay_bytes: if rng.random_bool(0.5) {
                    Config::default().replay_bytes
                } else {
                    0
                },
                // Hop refusals: the first hop refuses group data the source
                // holds no publish capability for. (A relay can no longer
                // refuse what passed its hop limit: announces carry the
                // same limit, so no route reaches past it.)
                caps: if forwarding != Forwarding::Unicast && run % 6 == 1 {
                    CapPolicy::FirstHop
                } else {
                    CapPolicy::None
                },
                ..Config::default()
            },
            ..SimConfig::default()
        };
        let (mut w, tag) = group_world(&net, &[net.source], c).unwrap();
        // An outage: a radio leaf, or the gateway at the end of the pipes.
        let victim = if run % 4 >= 2 && rng.random_bool(0.5) {
            net.topo.index("ga").unwrap()
        } else {
            net.topo.nodes.len() - 1
        };
        let down_at = w.now() + rng.random_range(0..300) * SEC;
        w.schedule_node_up(down_at, victim, false);
        w.schedule_node_up(down_at + 900 * SEC, victim, true);
        if run % 4 >= 2 {
            // Drop the IP link while the first message is on the wire
            // (30 ms latency), so TCP records and UDP hop transfers are
            // caught in flight.
            // Pipe 0 is alice - ga: the source's own sends are in flight.
            w.schedule_pipe_up(w.now() + 10_000, 0, false);
            w.schedule_pipe_up(w.now() + 700 * SEC, 0, true);
        }
        if rng.random_bool(0.5) {
            let subject = w.node_id(*net.members.last().unwrap());
            w.revoke(net.source, tag, subject, &[mesh::msg::Right::Publish], 1)
                .unwrap();
        }
        for k in 0..5u8 {
            match forwarding {
                Forwarding::Unicast => {
                    for &m in &net.members {
                        if m != net.source {
                            let id = w.node_id(m);
                            // Refused for no route while the source's
                            // link is down: nothing to account for.
                            if let Err(e) = w.send_unicast(net.source, id, vec![k; 169]) {
                                assert!(e.downcast_ref::<mesh::SendRefused>().is_some(), "{e:#}");
                            }
                        }
                    }
                }
                _ => {
                    w.send_group(net.source, tag, vec![k; 169]).unwrap();
                }
            }
            let t = w.now() + 120 * SEC;
            w.run_until(t).unwrap();
        }
        // A lossy 20-node mesh can take hours to drain: what is owed to a
        // neighbor whose binding went down waits for proof it hears us
        // (its next LinkHello), and routes lost meanwhile come back at the
        // next announce periods (FINDINGS, R4c S). 4 h no longer always
        // sufficed.
        let t = w.now() + 24 * 3600 * SEC;
        w.run_until_quiet(t).unwrap();
        assert!(
            w.idle(),
            "run {run} (loss {loss:.2}, {}): work still pending after 24 h: {:?}",
            net.name,
            w.pending()
        );
        let m = w.metrics();
        assert_accounted(m, true);
        seen.ip_lost += m.ip_lost;
        seen.ip_stale += m.ip_stale;
        seen.hop_rx_aborted += m.hop_rx_aborted;
        seen.hop_rx_failed += m.hop_rx_failed;
        seen.collisions += m.collisions;
        seen.listener_down += m.listener_down;
        seen.core.replayed += m.core.replayed;
        seen.core.revocations_applied += m.core.revocations_applied;
        seen.hop_accepted += m.hop_accepted;
        seen.hop_refused += m.hop_refused;
        seen.hop_deferred += m.hop_deferred;
        seen.hop_gave_up += m.hop_gave_up;
        seen.hop_lost += m.hop_lost;
        seen.hop_reencoded += m.hop_reencoded;
        seen.early_settled += m.early_settled;
    }
    for (name, v) in [
        ("ip_lost", seen.ip_lost),
        ("ip_stale", seen.ip_stale),
        ("hop_rx_aborted", seen.hop_rx_aborted),
        ("hop_rx_failed", seen.hop_rx_failed),
        ("collisions", seen.collisions),
        ("listener_down", seen.listener_down),
        ("replayed", seen.core.replayed),
        ("revocations_applied", seen.core.revocations_applied),
        ("hop_accepted", seen.hop_accepted),
        ("hop_refused", seen.hop_refused),
        ("hop_deferred", seen.hop_deferred),
        ("hop_gave_up", seen.hop_gave_up),
        ("hop_lost", seen.hop_lost),
        // (A re-encoded capability needs a neighbor that lost one: covered
        // by `capability_reference_refused_is_sent_again_in_full`, mesh.)
        ("early_settled", seen.early_settled),
    ] {
        assert!(v > 0, "{name} never exercised: {seen:?}");
    }
}

/// Seqno requests handed to queues over the next hour on T1, with dave
/// trying to send to `dest` once a minute, or not at all.
fn requests_in_an_hour(dest: Option<mesh::NodeId>) -> u64 {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let mut w =
        bench::mesh_scenarios::routed_world(&net, &[net.source], SimConfig::default()).unwrap();
    let dave = net.topo.index("dave").unwrap();
    let t0 = w.now();
    let before = w.metrics().seqno_requests;
    for k in 1..=60 {
        if let Some(d) = dest {
            // Refused for no route, every time: nobody announces `d`.
            assert!(w.send_unicast(dave, d, vec![1; 8]).is_err());
        }
        w.run_until(t0 + k * 60 * SEC).unwrap();
    }
    w.metrics().seqno_requests - before
}

#[test]
fn a_destination_nobody_announced_costs_one_request_flood_per_period() {
    // An application retrying a gone contact once a minute for an hour:
    // dave asks once (spec/net.md, Seqno requests, Limits), and that one
    // request's flood is the whole cost, not one a minute.
    let quiet = requests_in_an_hour(None);
    let retried = requests_in_an_hour(Some(mesh::NodeId([0x5a; 16])));
    let flood = retried - quiet;
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let n = net.topo.nodes.len() as u64;
    assert!(flood >= n - 1, "the request reached every node: {flood}");
    assert!(flood <= n * n, "one flood, not sixty: {flood}");
}
