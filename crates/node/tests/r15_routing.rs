//! R15: routes from announces between real daemons (spec/net.md, Routing).
//! No route is configured anywhere: each node announces itself, and the
//! announces spread over the QUIC links.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{Cluster, expect, relay, status, wait_until};
use mesh_core::NodeId;
use mesh_core::msg::Right;
use node::config::NodeConfig;
use node_testkit::reserve_port;

/// The next hop `on` has toward `to`, by name.
fn next_hop(c: &Cluster, on: &str, to: &str) -> Option<String> {
    let dest = c.nodes[c.idx(to)].id;
    status(c, on)
        .routes
        .iter()
        .find(|(d, _)| *d == dest)
        .map(|(_, via)| c.nodes.iter().find(|n| n.id == *via).unwrap().name.clone())
}

/// A unicast payload (not a mailbox type byte).
fn payload(text: &str) -> Vec<u8> {
    let mut p = vec![0x40];
    p.extend_from_slice(text.as_bytes());
    p
}

#[test]
fn a_ring_learns_every_route_and_reroutes_round_a_dead_node() {
    // a - b - c - d - a
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["a", "b", "c", "d"],
        &[("a", "b"), ("b", "c"), ("c", "d"), ("d", "a")],
        "cachedref",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    let id = |c: &Cluster, n: &str| c.nodes[c.idx(n)].id;
    // Neighbors are their own next hop; the far side goes either way.
    assert_eq!(next_hop(&c, "a", "b").as_deref(), Some("b"));
    assert_eq!(next_hop(&c, "a", "d").as_deref(), Some("d"));
    let via = next_hop(&c, "a", "c").unwrap();
    assert!(via == "b" || via == "d", "{via}");
    c.client("a")
        .send_to(id(&c, "c"), payload("one"), None)
        .unwrap();
    expect(&c, "c", &[&payload("one")], Duration::from_secs(10));

    // a's next hop toward c dies: a reroutes round the other side at once
    // (the other way was offered all along, and is feasible), and loses
    // the dead node's route when it is withdrawn.
    let other = if via == "b" { "d" } else { "b" };
    c.kill(&via);
    wait_until("a reroutes to c", Duration::from_secs(20), || {
        next_hop(&c, "a", "c").as_deref() == Some(other)
    });
    wait_until("a loses the dead node", Duration::from_secs(20), || {
        next_hop(&c, "a", &via).is_none()
    });
    c.client("a")
        .send_to(id(&c, "c"), payload("two"), None)
        .unwrap();
    expect(&c, "c", &[&payload("two")], Duration::from_secs(10));

    // It comes back: its neighbors send it their tables when its links
    // come up, and its new announce reaches everyone.
    c.start(&via);
    c.wait_links(Duration::from_secs(30));
    c.client(&via)
        .send_to(id(&c, "a"), payload("three"), None)
        .unwrap();
    expect(&c, "a", &[&payload("three")], Duration::from_secs(10));
}

#[test]
fn a_node_that_never_announced_has_no_route() {
    let mut c = Cluster::new(common::NODE_BIN, &["a", "b"], &[("a", "b")], "cachedref");
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let e = c
        .client("a")
        .send_to(NodeId([9; 16]), payload("x"), None)
        .unwrap_err();
    assert!(format!("{e:#}").contains("no route"), "{e:#}");
}

#[test]
fn a_partition_falls_back_to_the_next_root_and_heals() {
    // alice - ra - bob - carol; the group's roots: carol, then alice.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "bob", "carol"],
        &[("alice", "ra"), ("ra", "bob"), ("bob", "carol")],
        "cachedref",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("carol")].id, c.nodes[c.idx("alice")].id];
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
    std::thread::sleep(Duration::from_secs(2));
    c.client("alice").send(tag, b"m0".to_vec()).unwrap();
    expect(&c, "bob", &[b"m0"], Duration::from_secs(10));
    expect(&c, "carol", &[b"m0"], Duration::from_secs(10));

    // carol, the preferred root, is gone: its route is withdrawn, and the
    // rest fall back to alice, the next candidate, and keep working.
    c.kill("carol");
    wait_until("bob loses carol's route", Duration::from_secs(20), || {
        next_hop(&c, "bob", "carol").is_none()
    });
    std::thread::sleep(Duration::from_secs(2));
    c.client("alice").send(tag, b"m1".to_vec()).unwrap();
    expect(&c, "bob", &[b"m1"], Duration::from_secs(20));

    // carol returns: the tree moves back to it, and the group spans the
    // healed network again.
    c.start("carol");
    c.wait_links(Duration::from_secs(30));
    std::thread::sleep(Duration::from_secs(2));
    c.client("alice").send(tag, b"m2".to_vec()).unwrap();
    expect(&c, "bob", &[b"m2"], Duration::from_secs(20));
    // carol may also get m1, replayed up the tree when it healed.
    let got = common::drain(&c, "carol", Duration::from_secs(5));
    assert!(got.contains(&b"m2".to_vec()), "{got:?}");
    assert!(status(&c, "bob").metrics.reroutes >= 2, "moved and back");
}

/// A route left only at a worse metric comes back by a seqno request, at
/// once (spec/net.md, Routing, Seqno requests). In the ring a - b - c - d,
/// a's link to b is cut while b keeps running: b is now offered to a only
/// the long way round, at a worse metric than a's feasibility distance, so
/// a has no route to it. a's send to b is refused, and the refusal's
/// request draws b's raised announce back round the ring within seconds,
/// though the announce period is 2.5 hours.
#[test]
fn a_refused_send_brings_a_worse_route_back_by_a_seqno_request() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["a", "b", "c", "d"],
        &[("a", "b"), ("b", "c"), ("c", "d"), ("d", "a")],
        "cachedref",
    );
    // b dials a through a relay this test can cut.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let lo = IpAddr::from([127, 0, 0, 1]);
    let open = Arc::new(AtomicBool::new(true));
    let via = SocketAddr::new(lo, reserve_port(lo));
    relay(&rt, via, node_testkit::listen_of(&c, "a"), open.clone());
    let path = c.nodes[c.idx("b")].cfg_path.clone();
    let mut cfg = NodeConfig::load(&path).unwrap();
    let to_a = c.nodes[c.idx("a")].id;
    cfg.peers.iter_mut().find(|p| p.id == to_a.0).unwrap().addr = via.into();
    std::fs::write(&path, cfg.render()).unwrap();
    c.start_all();
    let started = Instant::now();
    c.wait_links(Duration::from_secs(30));
    assert_eq!(next_hop(&c, "a", "b").as_deref(), Some("b"));
    let b = c.nodes[c.idx("b")].id;
    // A target's answer is passed on only a minute after its last
    // announce (spec/net.md, Routing, Taking an announce, step 3).
    std::thread::sleep(Duration::from_secs(62).saturating_sub(started.elapsed()));

    open.store(false, Ordering::SeqCst);
    wait_until("a loses its route to b", Duration::from_secs(30), || {
        next_hop(&c, "a", "b").is_none()
    });
    let e = c.client("a").send_to(b, payload("one"), None).unwrap_err();
    assert!(format!("{e:#}").contains("no route"), "{e:#}");
    let asked = Instant::now();
    wait_until(
        "a routes to b round the ring",
        Duration::from_secs(10),
        || next_hop(&c, "a", "b").as_deref() == Some("d"),
    );
    eprintln!(
        "route back {:.1} s after the refusal",
        asked.elapsed().as_secs_f64()
    );
    c.client("a").send_to(b, payload("one"), None).unwrap();
    expect(&c, "b", &[&payload("one")], Duration::from_secs(10));
}
