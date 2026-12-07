//! R6: split and heal with two candidate roots and a partition fallback.
//!
//! ```text
//! alice - ra - rb - rd - {bob, carol}
//!         ra - x - rc - rd          rc - dave
//! ```
//! Candidate roots are [ra, rc]; `x` is a plain relay standing in for the
//! ra–rc link (killing it cuts that link). The script:
//! 1. cut rb and x: {rc, dave, rd, bob, carol} runs on the backup root rc;
//! 2. also cut rc: {rd, bob, carol} has no candidate root (fallback), dave
//!    is alone;
//! 3. heal rc, then rb and x: the selected upstream changes twice.
//!
//! Members publish on every side at every stage. The simulator and real
//! nodes must deliver the same sets, every member must get every message
//! exactly once.
//!
//! The real nodes run the production `node` binary; run with
//! `scripts/equivalence.sh`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use mesh::topo::ip_link;
use mesh::world::{NodeSpec, PipeKind};
use mesh::{CapPolicy, Config, Forwarding, SEC, SimConfig, Topology, World};
use mesh_core::msg::{Capability, Right};
use node_testkit::{Cluster, drain};

const NODES: [&str; 10] = [
    "alice", "ra", "rb", "rc", "rd", "x", "bob", "carol", "dave", "eve",
];
const EDGES: [(&str, &str); 10] = [
    ("alice", "ra"),
    ("ra", "rb"),
    ("rb", "rd"),
    ("ra", "x"),
    ("x", "rc"),
    ("rc", "rd"),
    ("rc", "dave"),
    ("rd", "bob"),
    ("rd", "carol"),
    ("ra", "eve"),
];
const MEMBERS: [&str; 5] = ["alice", "bob", "carol", "dave", "eve"];
const ROOTS: [&str; 2] = ["ra", "rc"];

enum Op {
    Send(&'static str, &'static [u8]),
    Down(&'static str),
    Up(&'static str),
    Settle(u64),
}

fn script() -> Vec<Op> {
    use Op::*;
    vec![
        Send("alice", b"s0-alice"),
        Settle(3),
        // Stage 1: backup root.
        Down("rb"),
        Down("x"),
        Settle(10),
        Send("alice", b"s1-alice"),
        Send("bob", b"s1-bob"),
        Send("dave", b"s1-dave"),
        Settle(3),
        // Stage 2: no candidate root on {rd, bob, carol}; dave alone.
        Down("rc"),
        Settle(10),
        Send("carol", b"s2-carol"),
        Send("dave", b"s2-dave"),
        Send("eve", b"s2-eve"),
        Settle(3),
        // Heal in two steps.
        Up("rc"),
        Settle(8),
        Send("bob", b"s3-bob"),
        Settle(3),
        Up("rb"),
        Up("x"),
        Settle(10),
        Send("carol", b"s4-carol"),
        Settle(10),
    ]
}

type Received = BTreeMap<String, BTreeSet<Vec<u8>>>;

fn sent() -> BTreeMap<&'static str, Vec<&'static [u8]>> {
    let mut by: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::new();
    for op in script() {
        if let Op::Send(n, p) = op {
            by.entry(n).or_default().push(p);
        }
    }
    by
}

/// Every member gets every message published by someone else.
fn everything() -> Received {
    let by = sent();
    MEMBERS
        .iter()
        .map(|m| {
            let want = by
                .iter()
                .filter(|(n, _)| **n != *m)
                .flat_map(|(_, ps)| ps.iter().map(|p| p.to_vec()))
                .collect();
            (m.to_string(), want)
        })
        .collect()
}

fn simulated() -> Received {
    let mut topo = Topology::default();
    for n in NODES {
        topo.nodes.push(NodeSpec {
            name: n.into(),
            radio: None,
        });
    }
    for (a, b) in EDGES {
        let (a, b) = (topo.index(a).unwrap(), topo.index(b).unwrap());
        topo.pipes.push(ip_link(a, b, PipeKind::Tcp, 0.0));
    }
    let cfg = SimConfig {
        // Nodes route by announces, as the real ones do: a down node's
        // connections close, and routes through it go.
        core: Config {
            forwarding: Forwarding::Multicast,
            caps: CapPolicy::CachedRef,
            msg_ttl_s: 3600.0,
            sub_refresh_s: 30.0,
            sub_expiry_s: 90.0,
            ..Config::default()
        },
        ..SimConfig::default()
    };
    let mut w = World::new(&topo, cfg).unwrap();
    let idx = |n: &str| topo.index(n).unwrap();
    let admin = w.node_id(idx("alice"));
    let tag = bench::mesh_scenarios::tag_for(&w, idx("alice"));
    let roots: Vec<usize> = ROOTS.iter().map(|r| idx(r)).collect();
    for m in MEMBERS {
        let id = w.node_id(idx(m));
        let cap = Capability::issue(admin, 1, id, Right::Subscribe);
        w.subscribe(idx(m), tag, &roots, Some(cap)).unwrap();
        w.grant_publish(idx(m), Capability::issue(admin, 1, id, Right::Publish));
    }
    let mut t = 3 * SEC;
    w.run_until(t).unwrap();
    for op in script() {
        match op {
            Op::Send(n, p) => {
                w.send_group(idx(n), tag, p.to_vec()).unwrap();
            }
            Op::Down(n) => w.set_node_up(idx(n), false).unwrap(),
            Op::Up(n) => w.set_node_up(idx(n), true).unwrap(),
            Op::Settle(s) => {
                t += s * SEC;
                w.run_until(t).unwrap();
            }
        }
    }
    w.run_until_quiet(t + 600 * SEC).unwrap();
    assert!(w.metrics().core.reroutes > 0, "the partitions happened");
    let mut out: Received = MEMBERS
        .iter()
        .map(|m| (m.to_string(), BTreeSet::new()))
        .collect();
    for d in w.take_deliveries() {
        let name = w.node_name(d.node).to_owned();
        assert!(
            out.entry(name.clone()).or_default().insert(d.payload),
            "simulator: duplicate delivery at {name}"
        );
    }
    out
}

fn real() -> Received {
    let mut c = Cluster::new(equivalence::node_bin(), &NODES, &EDGES, "cachedref");
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let tag = c.tag();
    let roots: Vec<_> = ROOTS.iter().map(|r| c.nodes[c.idx(r)].id).collect();
    for m in MEMBERS {
        let mut cl = c.client(m);
        cl.subscribe(
            tag,
            roots.clone(),
            Some(c.cap(m, Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
        cl.grant_publish(c.cap(m, Right::Publish, 1)).unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
    for op in script() {
        match op {
            Op::Send(n, p) => {
                c.client(n).send(tag, p.to_vec()).unwrap();
            }
            Op::Down(n) => c.kill(n),
            Op::Up(n) => c.start(n),
            Op::Settle(s) => std::thread::sleep(Duration::from_secs(s)),
        }
    }
    MEMBERS
        .iter()
        .map(|m| {
            let got = drain(&c, m, Duration::from_secs(10));
            let set: BTreeSet<Vec<u8>> = got.iter().cloned().collect();
            assert_eq!(set.len(), got.len(), "real: duplicate delivery at {m}");
            (m.to_string(), set)
        })
        .collect()
}

fn show(r: &Received) -> String {
    r.iter()
        .map(|(m, ps)| {
            let ps: Vec<String> = ps
                .iter()
                .map(|p| String::from_utf8_lossy(p).into())
                .collect();
            format!("{m}: {}", ps.join(" "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn simulator_split_heal_delivers_everything() {
    let sim = simulated();
    assert_eq!(sim, everything(), "simulator:\n{}", show(&sim));
}

#[test]
fn real_nodes_split_heal_match_the_simulator() {
    let sim = simulated();
    let real = real();
    assert_eq!(
        real,
        sim,
        "real:\n{}\nsimulator:\n{}",
        show(&real),
        show(&sim)
    );
    assert_eq!(real, everything(), "real:\n{}", show(&real));
}
