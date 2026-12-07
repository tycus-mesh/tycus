//! R5: the same scripted scenario through the simulator and through real
//! nodes must deliver the same messages to the same nodes. Timing is not
//! compared.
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

const NODES: [&str; 5] = ["alice", "ra", "rb", "bob", "carol"];
const EDGES: [(&str, &str); 4] = [
    ("alice", "ra"),
    ("ra", "rb"),
    ("rb", "bob"),
    ("rb", "carol"),
];
const MEMBERS: [&str; 3] = ["alice", "bob", "carol"];

/// One step of the script.
enum Op {
    Send(&'static str, &'static [u8]),
    Down(&'static str),
    Up(&'static str),
    RevokePublish(&'static str),
    /// Let the network settle (seconds).
    Settle(u64),
}

fn script() -> Vec<Op> {
    use Op::*;
    vec![
        Send("alice", b"a0"),
        Send("bob", b"b0"),
        Settle(3),
        Down("rb"),
        Settle(10),
        Send("alice", b"a1"),
        Send("carol", b"c0"),
        Settle(2),
        Up("rb"),
        Settle(5),
        RevokePublish("bob"),
        Settle(3),
        Send("bob", b"b1"),
        Send("alice", b"a2"),
        Settle(5),
    ]
}

type Received = BTreeMap<String, BTreeSet<Vec<u8>>>;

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
    for m in MEMBERS {
        let cap = Capability::issue(admin, 1, w.node_id(idx(m)), Right::Subscribe);
        w.subscribe(idx(m), tag, &[idx("ra")], Some(cap)).unwrap();
        let cap = Capability::issue(admin, 1, w.node_id(idx(m)), Right::Publish);
        w.grant_publish(idx(m), cap);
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
            Op::RevokePublish(n) => {
                let s = w.node_id(idx(n));
                w.revoke(idx("alice"), tag, s, &[Right::Publish], 1)
                    .unwrap();
            }
            Op::Settle(s) => {
                t += s * SEC;
                w.run_until(t).unwrap();
            }
        }
    }
    w.run_until_quiet(t + 600 * SEC).unwrap();
    assert!(w.metrics().core.reroutes > 0, "the outage happened");
    let mut out: Received = MEMBERS
        .iter()
        .map(|m| (m.to_string(), BTreeSet::new()))
        .collect();
    for d in w.take_deliveries() {
        let name = w.node_name(d.node).to_owned();
        assert!(
            out.entry(name).or_default().insert(d.payload),
            "simulator duplicate"
        );
    }
    out
}

fn real() -> Received {
    let mut c = Cluster::new(equivalence::node_bin(), &NODES, &EDGES, "cachedref");
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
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
            Op::RevokePublish(n) => {
                let s = c.nodes[c.idx(n)].id;
                c.client("alice")
                    .revoke(tag, s, vec![Right::Publish], 1)
                    .unwrap();
            }
            Op::Settle(s) => std::thread::sleep(Duration::from_secs(s)),
        }
    }
    MEMBERS
        .iter()
        .map(|m| {
            let got = drain(&c, m, Duration::from_secs(10));
            (m.to_string(), got.into_iter().collect())
        })
        .collect()
}

#[test]
fn real_nodes_deliver_what_the_simulator_delivers() {
    let sim = simulated();
    let real = real();
    eprintln!("simulator: {sim:?}\nreal:      {real:?}");
    // The script is meaningful: the outage and the revocation both matter.
    assert!(
        sim["bob"].contains(&b"a1"[..]),
        "outage recovered in the simulator"
    );
    assert!(
        !sim["carol"].contains(&b"b1"[..]),
        "revocation applied in the simulator"
    );
    assert_eq!(real, sim);
}
