//! Signed, versioned revocation: routers stop forwarding a revoked
//! publisher once they learn of it; convergence and exposure are measured.

use bench::mesh_scenarios::tag_for;
use mesh::msg::{Capability, ModelledKey, Right};
use mesh::world::PipeKind;
use mesh::{CapPolicy, Config, Forwarding, GroupTag, SEC, SimConfig, World, topo};

fn cfg() -> SimConfig {
    SimConfig {
        core: Config {
            forwarding: Forwarding::Multicast,
            caps: CapPolicy::CachedRef,
            ..Config::default()
        },
        ..SimConfig::default()
    }
}

/// Members subscribe with capabilities under `roots`; `publishers` get a
/// version-1 publish capability.
fn setup(net: &topo::Net, roots: &[usize], publishers: &[usize]) -> (World, GroupTag) {
    setup_with(net, roots, publishers, cfg())
}

fn setup_with(
    net: &topo::Net,
    roots: &[usize],
    publishers: &[usize],
    c: SimConfig,
) -> (World, GroupTag) {
    let mut w = bench::mesh_scenarios::routed_world(net, roots, c).unwrap();
    let t0 = w.now();
    let admin = w.node_id(net.source);
    let tag = tag_for(&w, net.source);
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(t0 + 10 * k as u64 * SEC).unwrap();
        let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
        w.subscribe(m, tag, roots, Some(cap)).unwrap();
    }
    for &p in publishers {
        let id = w.node_id(p);
        w.grant_publish(p, Capability::issue(admin, 1, id, Right::Publish));
    }
    // Long enough for the joins.
    w.run_until(t0 + 900 * SEC).unwrap();
    (w, tag)
}

fn send_and_count(w: &mut World, from: usize, tag: GroupTag, k: u8) -> usize {
    w.send_group(from, tag, vec![k; 169]).unwrap();
    let t = w.now() + 120 * SEC;
    w.run_until(t).unwrap();
    w.take_deliveries().len()
}

#[test]
fn revocation_after_authorization_invalidates() {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let bob = net.topo.index("bob").unwrap();
    let (mut w, tag) = setup(&net, &[net.source], &[bob]);
    assert_eq!(send_and_count(&mut w, bob, tag, 1), 4, "authorized");
    assert_eq!(
        send_and_count(&mut w, bob, tag, 2),
        4,
        "by cached reference"
    );
    let issued = w.now();
    let bob_id = w.node_id(bob);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    // Every node on the tree applied it; convergence is bounded.
    let applied: Vec<_> = w.revocation_log().to_vec();
    assert_eq!(applied.len(), net.topo.nodes.len(), "{applied:?}");
    let conv = applied.iter().map(|x| x.3).max().unwrap() - issued;
    assert!(conv < 120 * SEC, "converged in {} s", conv / SEC);
    assert_eq!(
        send_and_count(&mut w, bob, tag, 3),
        0,
        "cached reference now void"
    );
    assert!(w.metrics().core.revoked_rejections >= 1);
}

#[test]
fn old_authorization_cannot_override_revocation() {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let bob = net.topo.index("bob").unwrap();
    let (mut w, tag) = setup(&net, &[net.source], &[bob]);
    let (admin, bob_id) = (w.node_id(net.source), w.node_id(bob));
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    // Replaying the old (version 1) capability doesn't help.
    w.grant_publish(bob, Capability::issue(admin, 1, bob_id, Right::Publish));
    assert_eq!(
        send_and_count(&mut w, bob, tag, 1),
        0,
        "old authorization rejected"
    );
    // A re-issued capability with a newer version is honoured.
    w.grant_publish(
        bob,
        Capability::issue_with(&ModelledKey(admin), 1, bob_id, Right::Publish, 2),
    );
    assert_eq!(send_and_count(&mut w, bob, tag, 2), 4, "version 2 accepted");
    // A stale (older) revocation record does not void version 2 either.
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    assert_eq!(send_and_count(&mut w, bob, tag, 3), 4);
}

#[test]
fn partition_delays_revocation_and_exposure_is_measured() {
    // T4 over TCP: dave (revoked) sits behind gc, cut off from ga while the
    // revocation goes out. eve, on dave's side, keeps accepting him until
    // the partition heals.
    let net = topo::t4(lora::RNODE_SF9, PipeKind::Tcp, false);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (ga, gc, dave, eve) = (i("ga"), i("gc"), i("dave"), i("eve"));
    let (mut w, tag) = setup(&net, &[ga], &[dave]);
    let ga_gc = 1; // pipe index in t4
    w.set_pipe_up(ga_gc, false).unwrap();
    let t = w.now() + 30 * SEC;
    w.run_until(t).unwrap();
    let issued = w.now();
    let dave_id = w.node_id(dave);
    w.revoke(net.source, tag, dave_id, &[Right::Publish], 1)
        .unwrap();
    let mut exposed_eve = 0;
    let mut exposed_far = 0;
    for k in 0..5u8 {
        w.send_group(dave, tag, vec![k; 169]).unwrap();
        let t = w.now() + 60 * SEC;
        w.run_until(t).unwrap();
        for d in w.take_deliveries() {
            if d.node == eve {
                exposed_eve += 1;
            } else {
                exposed_far += 1;
            }
        }
    }
    assert!(exposed_eve > 0, "the partitioned side can't enforce it");
    assert_eq!(exposed_far, 0, "the reachable side enforces it");
    assert!(
        !w.revocation_log().iter().any(|x| x.0 == gc),
        "gc hasn't heard"
    );
    w.set_pipe_up(ga_gc, true).unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    // dave's queued TCP records reach ga after the heal and are rejected.
    for d in w.take_deliveries() {
        assert_ne!(d.src, dave_id, "post-heal delivery of revoked traffic");
    }
    let gc_at = w
        .revocation_log()
        .iter()
        .find(|x| x.0 == gc)
        .map(|x| x.3)
        .expect("gc learns the revocation after the heal");
    assert!(gc_at > issued + 300 * SEC);
    assert_eq!(send_and_count(&mut w, dave, tag, 9), 0, "now stopped at gc");
}

#[test]
fn revoking_another_right_never_lifts_an_earlier_revocation() {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let bob = net.topo.index("bob").unwrap();
    let (mut w, tag) = setup(&net, &[net.source], &[bob]);
    let bob_id = w.node_id(bob);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    assert_eq!(send_and_count(&mut w, bob, tag, 1), 0);
    // A newer revocation of a different right (and one at the same
    // version) must not restore publishing.
    w.revoke(net.source, tag, bob_id, &[Right::Subscribe], 2)
        .unwrap();
    w.revoke(net.source, tag, bob_id, &[Right::Subscribe], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    assert_eq!(
        send_and_count(&mut w, bob, tag, 2),
        0,
        "publish stays revoked"
    );
}

#[test]
fn same_version_revocation_of_another_right_applies() {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let (bob, carol) = (
        net.topo.index("bob").unwrap(),
        net.topo.index("carol").unwrap(),
    );
    let (mut w, tag) = setup(&net, &[net.source], &[net.source]);
    let bob_id = w.node_id(bob);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    w.revoke(net.source, tag, bob_id, &[Right::Subscribe], 1)
        .unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    w.send_group(net.source, tag, vec![1; 169]).unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    let got: Vec<usize> = w.take_deliveries().iter().map(|d| d.node).collect();
    assert!(!got.contains(&bob), "bob's leaf branch removed: {got:?}");
    assert!(got.contains(&carol));
}

#[test]
fn router_that_missed_a_revocation_catches_up() {
    // rb is down while bob's publish right is revoked; when it returns it
    // must learn the revocation before carol accepts bob again.
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (rb, bob, carol) = (i("rb"), i("bob"), i("carol"));
    let (mut w, tag) = setup(&net, &[net.source], &[bob]);
    w.set_node_up(rb, false).unwrap();
    let bob_id = w.node_id(bob);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 200 * SEC;
    w.run_until(t).unwrap();
    w.set_node_up(rb, true).unwrap();
    let t = w.now() + 600 * SEC;
    w.run_until(t).unwrap();
    assert!(w.revocation_log().iter().any(|x| x.0 == rb), "rb caught up");
    w.take_deliveries();
    w.send_group(bob, tag, vec![1; 169]).unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    let got: Vec<usize> = w.take_deliveries().iter().map(|d| d.node).collect();
    assert!(!got.contains(&carol), "carol rejected revoked bob: {got:?}");
}

/// What followed rb's return in [`rb_returns`], in seconds after it.
struct Return {
    /// When bob and carol each had a route to alice again, having lost it:
    /// the later of the two.
    back: Option<u64>,
    /// When rb held the revocation it missed.
    held: Option<u64>,
    /// Seqno requests handed to a neighbor, and collisions, in the first
    /// 600 s.
    cost: (u64, u64),
    /// Whether bob or carol was ever seen without a route to alice, and
    /// whether rb was seen without the group's tree in the first 600 s.
    lost: bool,
    treeless: bool,
    /// Radio airtime of every node in the first 600 s (s).
    air_s: u64,
}

/// How rb is away: its node restarts, or only its radio interface stops
/// and resumes while the node runs (spec/link.md, Stopping and starting
/// an interface).
#[derive(Clone, Copy)]
enum Outage {
    Node,
    Interface,
}

impl Outage {
    fn set(self, w: &mut World, node: usize, up: bool) {
        match self {
            Outage::Node => w.set_node_up(node, up).unwrap(),
            Outage::Interface => w.set_iface_up(node, up).unwrap(),
        }
    }
}

/// T1: rb, the relay of bob and carol under ra and alice, is down for
/// 200 s, misses the revocation of bob's publish right, and returns. Its
/// children drop its offers at its hello and fall back to a root of their
/// own (SPEC-STATUS, radio gap 7). Polled every 10 s for `limit_s`.
fn rb_returns(seed: u64, limit_s: u64) -> Return {
    rb_away(Outage::Node, seed, limit_s)
}

/// [`rb_returns`], rb away by `outage`.
fn rb_away(outage: Outage, seed: u64, limit_s: u64) -> Return {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (rb, bob, carol) = (i("rb"), i("bob"), i("carol"));
    let c = SimConfig { seed, ..cfg() };
    let (mut w, tag) = setup_with(&net, &[net.source], &[bob], c);
    let (alice, bob_id) = (w.node_id(net.source), w.node_id(bob));
    outage.set(&mut w, rb, false);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 200 * SEC;
    w.run_until(t).unwrap();
    outage.set(&mut w, rb, true);
    let (t0, m0) = (w.now(), w.metrics().clone());
    let mut r = Return {
        back: None,
        held: None,
        cost: (0, 0),
        lost: false,
        treeless: false,
        air_s: 0,
    };
    let (mut lost, mut back) = ([false; 2], [None; 2]);
    for s in (10..=limit_s).step_by(10) {
        if s > 600 && r.back.is_some() && r.held.is_some() {
            break;
        }
        w.run_until(t0 + s * SEC).unwrap();
        for (k, n) in [bob, carol].into_iter().enumerate() {
            let routed = w.node_state(n).route(alice).is_some();
            lost[k] |= !routed;
            if lost[k] && routed {
                back[k].get_or_insert(s);
            }
        }
        r.back = back[0].zip(back[1]).map(|(a, b)| a.max(b));
        r.lost = lost[0] || lost[1];
        r.treeless |= s <= 600 && w.tree_neighbors(rb, tag).is_empty();
        if w.revocation_log().iter().any(|x| x.0 == rb) {
            r.held.get_or_insert(s);
        }
        if s == 600 {
            let m = w.metrics();
            r.cost = (
                m.seqno_requests - m0.seqno_requests,
                m.collisions - m0.collisions,
            );
            r.air_s = (m.radio_air_us.iter().sum::<u64>() - m0.radio_air_us.iter().sum::<u64>())
                / 1_000_000;
        }
    }
    r
}

/// Whether carol takes a message bob publishes 600 s after rb's return
/// from `outage`, his publish right revoked while rb was away: the check
/// of [`router_that_missed_a_revocation_catches_up`], on `seed`.
fn revoked_publisher_taken(outage: Outage, seed: u64) -> bool {
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (rb, bob, carol) = (i("rb"), i("bob"), i("carol"));
    let c = SimConfig { seed, ..cfg() };
    let (mut w, tag) = setup_with(&net, &[net.source], &[bob], c);
    outage.set(&mut w, rb, false);
    let bob_id = w.node_id(bob);
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 200 * SEC;
    w.run_until(t).unwrap();
    outage.set(&mut w, rb, true);
    let t = w.now() + 600 * SEC;
    w.run_until(t).unwrap();
    w.take_deliveries();
    w.send_group(bob, tag, vec![1; 169]).unwrap();
    let t = w.now() + 300 * SEC;
    w.run_until(t).unwrap();
    w.take_deliveries().iter().any(|d| d.node == carol)
}

/// rb's interface stops for 200 s and resumes, where
/// [`a_restarted_relays_children_are_soon_back_on_the_tree`] restarts the
/// node: its neighbors see no restart, so bob and carol drop nothing and
/// are never without their route to alice, rb keeps the tree, it holds
/// the revocation it missed within 10 minutes, and carol takes nothing
/// from the revoked bob.
#[test]
fn a_relays_children_keep_their_route_through_its_interface_outage() {
    for seed in 1..=20 {
        let r = rb_away(Outage::Interface, seed, 600);
        assert!(!r.lost, "seed {seed}: a child lost its route to alice");
        assert!(!r.treeless, "seed {seed}: rb dropped its tree");
        assert!(
            r.held.is_some(),
            "seed {seed}: rb never held the revocation"
        );
    }
    for seed in 1..=5 {
        assert!(
            !revoked_publisher_taken(Outage::Interface, seed),
            "seed {seed}"
        );
    }
}

/// The T1 table of results/iface_resume.md: `SEEDS=1-500 cargo test
/// --release -p bench --test revocation -- --ignored --nocapture
/// rb_interface_measured` in `sim/`. `NODE=1`: rb's node restarts
/// instead, for contrast.
#[test]
#[ignore = "a measurement: 500 seeds, two runs each"]
fn rb_interface_measured() {
    let outage = match std::env::var("NODE") {
        Ok(_) => Outage::Node,
        Err(_) => Outage::Interface,
    };
    let seeds = std::env::var("SEEDS").unwrap_or_else(|_| "1-500".into());
    let (from, to) = seeds.split_once('-').expect("SEEDS=from-to");
    for seed in from.parse::<u64>().unwrap()..=to.parse().unwrap() {
        let r = rb_away(outage, seed, 600);
        println!(
            "seed={seed} lost={} back_s={:?} held_s={:?} treeless={} seqno={} collisions={} air_s={} taken={}",
            r.lost,
            r.back,
            r.held,
            r.treeless,
            r.cost.0,
            r.cost.1,
            r.air_s,
            revoked_publisher_taken(outage, seed)
        );
    }
}

#[test]
fn a_restarted_relays_children_are_soon_back_on_the_tree() {
    // The children ask the relay for the root when its link is up for
    // them again, and the relay, which dropped its tree when they pruned
    // it, still asks its upstream; and the children, which lost the root
    // because rb restarted, ask for it again at a sweep 1 to 4 minutes
    // later and after that with backoff (spec/net.md, Seqno requests, When).
    //
    // Within 10 minutes on 75 of seeds 1-100 (406 of seeds 1-500; by
    // hundred 75, 79, 83, 83, 86), measured on ac0f3ad with the simulator
    // sending nothing to a down binding, as the radio driver does
    // (results/sim_down_faithful.md). 70 is the floor: 5 under this
    // range's 75, and well over what the rules' absence gives on the same
    // simulator (55 without asking again, 29 without the two link-up
    // rules either). The rest missed the answers to two requests and wait
    // for the third or fourth (the longest 1,370 s).
    //
    // The floor was 85 while the simulator kept offering a down neighbor
    // what it was owed, every 30 to 45 s: 90 of seeds 1-100 and 434 of
    // 1-500 on ac0f3ad. A child whose binding the restarted relay had put
    // down was then revived by the ACK to such an offer; it now waits for
    // its own next hello or frame to the relay, as on a real radio.
    //
    // Not all of 90 to 75 is the simulator. On the corrected simulator
    // the rules themselves gave 84 of seeds 1-100 (435 of 1-500) when
    // they were merged; dropping the hold after an early settle (#157)
    // made that 79 (415), and capability references on radio (#159) 75
    // (406, inside the noise of the 415). The old simulator showed
    // neither step (results/sim_down_faithful.md, Earlier decisions).
    let back = (1..=100)
        .filter(|seed| rb_returns(*seed, 600).back.is_some())
        .count();
    assert!(back >= 70, "back within 10 minutes on {back} of 100 seeds");
}

/// The table of results/gap7_ask.md: `cargo test --release -p bench --test
/// revocation -- --ignored --nocapture rb_returns_measured`. `SEEDS=1-500`
/// for another range (results/sim_down_faithful.md).
#[test]
#[ignore = "a measurement: 100 seeds, each run for an announce period and two hours"]
fn rb_returns_measured() {
    let limit = Config::default().announce_s as u64 + 7200;
    let seeds = std::env::var("SEEDS").unwrap_or_else(|_| "1-100".into());
    let (from, to) = seeds.split_once('-').expect("SEEDS=from-to");
    for seed in from.parse::<u64>().unwrap()..=to.parse().unwrap() {
        let r = rb_returns(seed, limit);
        println!(
            "seed={seed} back_s={:?} held_s={:?} seqno={} collisions={}",
            r.back, r.held, r.cost.0, r.cost.1
        );
    }
}

/// The line alice - bob - carol over LoRa, with `members` subscribed and
/// alice the admin.
fn line(members: Vec<usize>) -> topo::Net {
    use mesh::world::{NodeSpec, Topology};
    let topo = Topology {
        nodes: ["alice", "bob", "carol"]
            .iter()
            .map(|n| NodeSpec {
                name: (*n).into(),
                radio: Some(lora::RNODE_SF9),
            })
            .collect(),
        hears: vec![(0, 1, 0.0), (1, 2, 0.0)],
        pipes: vec![],
    };
    topo::Net {
        name: "line".into(),
        topo,
        members,
        source: 0,
    }
}

#[test]
fn revoking_a_relay_members_subscription_keeps_others_reachable() {
    // Line alice - bob - carol: bob is a member and carol's only path.
    let net = line(vec![0, 1, 2]);
    let (mut w, tag) = setup(&net, &[0], &[0]);
    let (bob_id, carol_id) = (w.node_id(1), w.node_id(2));
    let at_alice = |w: &World| w.node_state(0).trees[&tag].caps[&bob_id].clone();
    assert_eq!(at_alice(&w).cap.node, bob_id, "bob's join carries his own");
    assert!(!at_alice(&w).member, "a router join");
    w.revoke(0, tag, bob_id, &[Right::Subscribe], 1).unwrap();
    let mut carol = 0;
    for k in 0..5u8 {
        w.send_group(0, tag, vec![k; 169]).unwrap();
        let t = w.now() + 3600 * SEC;
        w.run_until(t).unwrap();
        carol += w.take_deliveries().iter().filter(|d| d.node == 2).count();
    }
    assert_eq!(carol, 5, "carol behind a revoked relay still receives");
    // Bob's refreshes switched to a capability that isn't revoked:
    // carol's.
    assert_eq!(at_alice(&w).cap.node, carol_id);
}

#[test]
fn a_relay_learns_the_revocation_from_its_refused_join_and_rebuilds_no_tree() {
    // Line alice - bob - carol: bob only relays. Revoking carol's
    // subscription empties bob's tree, so bob drops it and its records.
    // Carol keeps refreshing her join; bob takes it (he no longer holds
    // the record) and joins alice with carol's capability, which alice
    // refuses as revoked, answering with the record.
    let net = line(vec![0, 2]);
    let (mut w, tag) = setup(&net, &[0], &[0]);
    let carol_id = w.node_id(2);
    let bob_id = w.node_id(1);
    w.revoke(0, tag, carol_id, &[Right::Subscribe], 1).unwrap();
    let t = w.now() + 600 * SEC;
    w.run_until(t).unwrap();
    assert!(!w.node_state(1).trees.contains_key(&tag), "bob left");
    assert!(!w.node_state(0).trees[&tag].down.contains_key(&bob_id));
    let learned = |w: &World| {
        w.revocation_log()
            .iter()
            .filter(|x| x.0 == 1 && x.1 == carol_id)
            .count()
    };
    assert_eq!(learned(&w), 1);
    let refused = w.metrics().core.revoked_rejections;
    // Several of carol's refreshes, each taken by bob.
    let t = w.now() + 4 * 3600 * SEC;
    w.run_until(t).unwrap();
    let joins = w.metrics().core.revoked_rejections - refused;
    assert!(joins >= 2, "bob's joins with carol's capability: {joins}");
    assert!(
        !w.node_state(0).trees[&tag].down.contains_key(&bob_id),
        "alice rebuilt no branch for bob"
    );
    // Each refused join's answer taught bob the revocation again, which
    // removed carol's branch and left bob's tree empty.
    assert!(learned(&w) > 1, "bob learned it from the answer");
    let bob = w.node_state(1);
    assert!(
        bob.trees
            .get(&tag)
            .is_none_or(|t| !t.down.contains_key(&carol_id)),
        "bob holds no branch for carol"
    );
}

#[test]
fn upstream_learns_a_missed_revocation_after_an_earlier_sync() {
    // A first revocation forces a sync round (rb returns with a stale
    // digest). Later, ra misses a second revocation that rb has: rb's next
    // join must still get it to ra, despite the earlier sync.
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let i = |n: &str| net.topo.index(n).unwrap();
    let (ra, rb, bob, dave) = (i("ra"), i("rb"), i("bob"), i("dave"));
    let (mut w, tag) = setup(&net, &[net.source], &[bob, dave]);
    let (bob_id, dave_id) = (w.node_id(bob), w.node_id(dave));
    w.set_node_up(rb, false).unwrap();
    w.revoke(net.source, tag, bob_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 200 * SEC;
    w.run_until(t).unwrap();
    w.set_node_up(rb, true).unwrap();
    let t = w.now() + 600 * SEC;
    w.run_until(t).unwrap();
    assert!(
        w.revocation_log()
            .iter()
            .any(|x| x.0 == rb && x.1 == bob_id)
    );
    // Second revocation issued while ra is away; ra learns it from rb's
    // (or rc's) next join digest.
    w.set_node_up(ra, false).unwrap();
    w.revoke(net.source, tag, dave_id, &[Right::Publish], 1)
        .unwrap();
    let t = w.now() + 60 * SEC;
    w.run_until(t).unwrap();
    w.set_node_up(ra, true).unwrap();
    let t = w.now() + 2 * 3600 * SEC;
    w.run_until(t).unwrap();
    assert!(
        w.revocation_log()
            .iter()
            .any(|x| x.0 == ra && x.1 == dave_id),
        "ra caught up on the second revocation"
    );
}
