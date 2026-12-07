//! R3.2 track E: one neighbor reachable over two QUIC interfaces. alice
//! and ra share a cheap interface (`lan`, through a UDP relay this test can
//! cut) and a dear one (`wan`, cost 50); ra relays to bob. Traffic takes
//! the cheap link; when it drops, what alice queued for ra moves to `wan`
//! and nothing is lost, duplicated or rerouted (the tree's branch is the
//! neighbor, not the link); when it returns, traffic moves back by cost.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{Cluster, drain, expect, relay, status};
use mesh_core::msg::Right;
use node::config::{InterfaceId, NodeConfig, Peer};
use node_testkit::reserve_port;

/// Data attempts `node` started over the link to peer `link_name`.
fn data_over(c: &Cluster, node: &str, link_name: &str) -> u64 {
    status(c, node)
        .hops
        .attempts
        .get(&format!("link:{link_name}/data"))
        .copied()
        .unwrap_or(0)
}

#[test]
fn a_neighbor_on_two_interfaces_keeps_its_traffic_when_one_drops() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "bob"],
        // alice and bob dial ra.
        &[("ra", "alice"), ("ra", "bob")],
        "cachedref",
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let lo = IpAddr::from([127, 0, 0, 1]);
    let open = Arc::new(AtomicBool::new(true));
    let wan = InterfaceId::new("wan").unwrap();
    // Each of alice and ra: a `wan` interface (cost 50). alice, which
    // dials, reaches ra's `lan` through a relay, and has a second peer line
    // for ra on `wan`.
    let cfgs: Vec<NodeConfig> = ["alice", "ra"]
        .iter()
        .map(|n| NodeConfig::load(&c.nodes[c.idx(n)].cfg_path).unwrap())
        .collect();
    let wan_at: Vec<SocketAddr> = (0..2)
        .map(|_| SocketAddr::new(lo, reserve_port(lo)))
        .collect();
    for me in [0usize, 1] {
        let mut cfg = cfgs[me].clone();
        let mut lan = cfg.primary().clone();
        lan.id = wan.clone();
        lan.listen = wan_at[me];
        lan.cost = 50;
        cfg.interfaces.push(node::config::Interface::Quic(lan));
        if me == 0 {
            let via = SocketAddr::new(lo, reserve_port(lo));
            relay(&rt, via, cfgs[1].primary().listen, open.clone());
            let p = cfg.peers.iter_mut().find(|p| p.name == "ra").unwrap();
            p.addr = via.into();
            let mut on_wan: Peer = p.clone();
            on_wan.name = "ra-wan".to_owned();
            on_wan.iface = wan.clone();
            on_wan.addr = wan_at[1].into();
            cfg.peers.push(on_wan);
        }
        std::fs::write(&c.nodes[c.idx(["alice", "ra"][me])].cfg_path, cfg.render()).unwrap();
    }
    c.start_all();
    c.wait_links(Duration::from_secs(30));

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
    for p in ["alice", "bob"] {
        c.client(p)
            .grant_publish(c.cap(p, Right::Publish, 1))
            .unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));

    // Both links up: alice's data goes over the cheap one only.
    for m in [b"m1", b"m2"] {
        c.client("alice").send(tag, m.to_vec()).unwrap();
    }
    expect(&c, "bob", &[b"m1", b"m2"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", "ra") >= 2);
    assert_eq!(data_over(&c, "alice", "ra-wan"), 0, "nothing over wan");
    let reroutes = status(&c, "ra").metrics.reroutes;

    // The cheap link drops (silently: the relay drops everything). What
    // alice sends meanwhile waits on it until QUIC gives the connection up,
    // then moves to wan.
    open.store(false, Ordering::SeqCst);
    for m in [b"m3", b"m4", b"m5"] {
        c.client("alice").send(tag, m.to_vec()).unwrap();
    }
    expect(&c, "bob", &[b"m3", b"m4", b"m5"], Duration::from_secs(45));
    assert!(data_over(&c, "alice", "ra-wan") >= 3, "moved to wan");
    let a = status(&c, "alice");
    assert!(
        a.metrics.path_switches >= 1,
        "{:?}",
        a.metrics.path_switches
    );
    assert!(a.is_up("ra-wan"));
    assert!(!a.is_up("ra"), "{:?}", a.links_up);
    // ra kept alice's branch: bob's data reaches alice over wan, and no
    // tree rerouted.
    c.client("bob").send(tag, b"from bob".to_vec()).unwrap();
    expect(&c, "alice", &[b"from bob"], Duration::from_secs(20));
    assert_eq!(status(&c, "ra").metrics.reroutes, reroutes, "no reroute");

    // The cheap link returns: traffic goes back to it by cost.
    open.store(true, Ordering::SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !status(&c, "alice").is_up("ra") {
        assert!(std::time::Instant::now() < deadline, "lan never came back");
        std::thread::sleep(Duration::from_millis(200));
    }
    let (lan0, wan0) = (
        data_over(&c, "alice", "ra"),
        data_over(&c, "alice", "ra-wan"),
    );
    for m in [b"m6", b"m7"] {
        c.client("alice").send(tag, m.to_vec()).unwrap();
    }
    expect(&c, "bob", &[b"m6", b"m7"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", "ra") >= lan0 + 2, "back on lan");
    assert_eq!(data_over(&c, "alice", "ra-wan"), wan0, "not over wan");
    // Nothing lost, nothing twice (`expect` and `drain` fail on a
    // duplicate delivery).
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(1)).is_empty());
}
