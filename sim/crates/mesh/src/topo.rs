//! Seeded reference topologies.

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

use crate::world::{NodeSpec, PipeKind, PipeSpec, Topology};

/// A topology plus who is in the group and who sends.
#[derive(Clone, Debug)]
pub struct Net {
    pub name: String,
    pub topo: Topology,
    pub members: Vec<usize>,
    pub source: usize,
}

fn radio(name: &str, p: lora::Profile) -> NodeSpec {
    NodeSpec {
        name: name.into(),
        radio: Some(p),
    }
}

fn wired(name: &str) -> NodeSpec {
    NodeSpec {
        name: name.into(),
        radio: None,
    }
}

fn edges(t: &mut Topology, pairs: &[(&str, &str)], loss: f64) {
    for (a, b) in pairs {
        let (a, b) = (t.index(a).unwrap(), t.index(b).unwrap());
        t.hears.push((a, b, loss));
    }
}

fn members(t: &Topology, names: &[&str]) -> Vec<usize> {
    names.iter().map(|n| t.index(n).unwrap()).collect()
}

/// T1: alice - ra - {rb - {bob, carol}, rc - {dave, eve}}, one LoRa channel.
/// rb and rc are hidden from each other; each leaf pair hears each other.
pub fn t1(p: lora::Profile, loss: f64) -> Net {
    let mut topo = Topology::default();
    for n in ["alice", "ra", "rb", "rc", "bob", "carol", "dave", "eve"] {
        topo.nodes.push(radio(n, p));
    }
    edges(
        &mut topo,
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("ra", "rc"),
            ("rb", "bob"),
            ("rb", "carol"),
            ("bob", "carol"),
            ("rc", "dave"),
            ("rc", "eve"),
            ("dave", "eve"),
        ],
        loss,
    );
    let members = members(&topo, &["alice", "bob", "carol", "dave", "eve"]);
    Net {
        name: "T1".into(),
        source: members[0],
        members,
        topo,
    }
}

/// T2: `n` nodes placed uniformly in a unit square; nodes within `radius`
/// hear each other. Re-drawn until connected. The group is 8 nodes; the
/// first is the source.
pub fn t2(p: lora::Profile, loss: f64, seed: u64) -> Net {
    const N: usize = 20;
    const RADIUS: f64 = 0.32;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    loop {
        let pts: Vec<(f64, f64)> = (0..N).map(|_| (rng.random(), rng.random())).collect();
        let mut topo = Topology::default();
        for i in 0..N {
            topo.nodes.push(radio(&format!("n{i:02}"), p));
        }
        for i in 0..N {
            for j in i + 1..N {
                let d = ((pts[i].0 - pts[j].0).powi(2) + (pts[i].1 - pts[j].1).powi(2)).sqrt();
                if d <= RADIUS {
                    topo.hears.push((i, j, loss));
                }
            }
        }
        if !connected(&topo) {
            continue;
        }
        let mut idx: Vec<usize> = (0..N).collect();
        for i in (1..N).rev() {
            let j = rng.random_range(0..=i);
            idx.swap(i, j);
        }
        let mut members: Vec<usize> = idx[..8].to_vec();
        members.sort_unstable();
        return Net {
            name: "T2".into(),
            source: members[0],
            members,
            topo,
        };
    }
}

fn connected(t: &Topology) -> bool {
    let n = t.nodes.len();
    let mut seen = vec![false; n];
    let mut stack = vec![0];
    seen[0] = true;
    while let Some(u) = stack.pop() {
        for &(a, b, _) in &t.hears {
            for (x, y) in [(a, b), (b, a)] {
                if x == u && !seen[y] {
                    seen[y] = true;
                    stack.push(y);
                }
            }
        }
    }
    seen.iter().all(|s| *s)
}

/// T3: a 5-hop line n0 - n1 - ... - n5; members at both ends and the middle.
pub fn t3(p: lora::Profile, loss: f64) -> Net {
    let mut topo = Topology::default();
    for i in 0..6 {
        topo.nodes.push(radio(&format!("n{i}"), p));
    }
    for i in 0..5 {
        topo.hears.push((i, i + 1, loss));
    }
    Net {
        name: "T3".into(),
        source: 0,
        members: vec![0, 3, 5],
        topo,
    }
}

/// Default IP link: 10 Mbit/s, 30 ms one way, 5 ms jitter.
pub fn ip_link(a: usize, b: usize, kind: PipeKind, loss: f64) -> PipeSpec {
    PipeSpec {
        a,
        b,
        kind,
        bandwidth_bps: 10e6,
        latency_ms: 30.0,
        jitter_ms: if kind == PipeKind::Udp { 5.0 } else { 0.0 },
        loss: if kind == PipeKind::Udp { loss } else { 0.0 },
    }
}

/// T4: alice (desktop, IP only) - ga; ga ~ gb over LoRa, gb ~ {bob, carol};
/// ga - gc over IP, gc ~ {dave, eve} over LoRa (out of radio range of ga/gb).
/// With `dual_homed`, dave also has an IP link to ga.
pub fn t4(p: lora::Profile, ip: PipeKind, dual_homed: bool) -> Net {
    let mut topo = Topology::default();
    topo.nodes.push(wired("alice"));
    for n in ["ga", "gb", "gc", "bob", "carol", "dave", "eve"] {
        topo.nodes.push(radio(n, p));
    }
    edges(
        &mut topo,
        &[
            ("ga", "gb"),
            ("gb", "bob"),
            ("gb", "carol"),
            ("bob", "carol"),
            ("gc", "dave"),
            ("gc", "eve"),
            ("dave", "eve"),
        ],
        0.0,
    );
    let i = |n: &str| topo.index(n).unwrap();
    let mut pipes = vec![
        ip_link(i("alice"), i("ga"), ip, 0.0),
        ip_link(i("ga"), i("gc"), ip, 0.0),
    ];
    if dual_homed {
        pipes.push(ip_link(i("dave"), i("ga"), ip, 0.0));
    }
    topo.pipes = pipes;
    let members = members(&topo, &["alice", "bob", "carol", "dave", "eve"]);
    Net {
        name: if dual_homed { "T4+dual" } else { "T4" }.into(),
        source: members[0],
        members,
        topo,
    }
}

/// T5: the admin is the junction between two routers, with a longer
/// backup path: admin ~ {ra, rb}, ra ~ bob, rb ~ carol, ra ~ rx ~ ry ~ rb.
/// Candidate tree roots are the routers ra then rb (not the admin).
pub fn t5(p: lora::Profile) -> (Net, Vec<usize>) {
    let mut topo = Topology::default();
    for n in ["admin", "ra", "rb", "bob", "carol", "rx", "ry"] {
        topo.nodes.push(radio(n, p));
    }
    edges(
        &mut topo,
        &[
            ("admin", "ra"),
            ("admin", "rb"),
            ("ra", "bob"),
            ("rb", "carol"),
            ("ra", "rx"),
            ("rx", "ry"),
            ("ry", "rb"),
        ],
        0.0,
    );
    let members = members(&topo, &["admin", "bob", "carol"]);
    let roots = vec![topo.index("ra").unwrap(), topo.index("rb").unwrap()];
    (
        Net {
            name: "T5".into(),
            source: members[0],
            members,
            topo,
        },
        roots,
    )
}

/// T4b: T4 plus a TCP link gb - ga (pipe index 2) that the scenario brings
/// up and down. Returns the net and the pipe index.
pub fn t4b(p: lora::Profile) -> (Net, usize) {
    let mut net = t4(p, PipeKind::Tcp, false);
    let (ga, gb) = (net.topo.index("ga").unwrap(), net.topo.index("gb").unwrap());
    net.topo.pipes.push(ip_link(gb, ga, PipeKind::Tcp, 0.0));
    net.name = "T4b".into();
    let pipe = net.topo.pipes.len() - 1;
    (net, pipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t2_is_connected_and_deterministic() {
        let a = t2(lora::RNODE_SF9, 0.0, 7);
        let b = t2(lora::RNODE_SF9, 0.0, 7);
        assert!(connected(&a.topo));
        assert_eq!(a.members, b.members);
        assert_eq!(a.topo.hears.len(), b.topo.hears.len());
    }
}
