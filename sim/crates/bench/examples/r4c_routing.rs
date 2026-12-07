//! R4c routing in the simulator: what announces and seqno requests cost
//! and how fast routes settle, on the real protocol (results/r4c/sim.md).
//!
//! ```text
//! cargo run --manifest-path sim/Cargo.toml -p bench --release --example r4c_routing
//! ```

use std::collections::BTreeMap;

use anyhow::Result;
use mesh::topo::{self, Net, ip_link};
use mesh::world::{NodeSpec, PipeKind, Topology, window_max};
use mesh::{NodeId, SEC, SimConfig, Time, World};

const SEEDS: u64 = 3;

fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        ..SimConfig::default()
    }
}

fn s(t: Time) -> f64 {
    t as f64 / SEC as f64
}

/// Every node up has a route to every node it reaches.
fn routed(w: &World, n: usize) -> bool {
    (0..n).all(|d| w.routed_to(d))
}

/// Run until `done`, checked once a minute, or until `cap`: when it was.
fn until(w: &mut World, cap: Time, done: impl Fn(&World) -> bool) -> Result<Option<Time>> {
    loop {
        if done(w) {
            return Ok(Some(w.now()));
        }
        if w.now() >= cap {
            return Ok(None);
        }
        let t = (w.now() + 60 * SEC).min(cap);
        w.run_until(t)?;
    }
}

fn fmt(t: Option<Time>) -> String {
    t.map_or("not in 3P".into(), |t| format!("{:.0}", s(t)))
}

fn routes(w: &World, n: usize) -> Vec<BTreeMap<NodeId, NodeId>> {
    (0..n).map(|i| w.node_state(i).routes.clone()).collect()
}

fn next_hop_changes(a: &[BTreeMap<NodeId, NodeId>], b: &[BTreeMap<NodeId, NodeId>]) -> usize {
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            let keys: std::collections::BTreeSet<_> = x.keys().chain(y.keys()).collect();
            keys.into_iter().filter(|k| x.get(k) != y.get(k)).count()
        })
        .sum()
}

fn cold_start(nets: &[Net]) -> Result<()> {
    println!("## Cold start (lossless, {SEEDS} seeds each)\n");
    println!(
        "| topology | nodes | every route (s) | least cost (s) | announces own / passed on | announce air (s) | LinkHello air (s) |\n|---|---:|---:|---:|---:|---:|---:|"
    );
    for net in nets {
        let n = net.topo.nodes.len();
        for seed in 1..=SEEDS {
            let mut w = World::new(&net.topo, cfg(seed))?;
            let cap = 3 * 9000 * SEC;
            let r = until(&mut w, cap, |w| routed(w, n))?;
            let m = w.metrics().clone();
            let c = until(&mut w, cap, World::converged)?;
            println!(
                "| {} | {n} | {} | {} | {} / {} | {:.0} | {:.0} |",
                net.name,
                fmt(r),
                fmt(c),
                m.announce_own,
                m.announce_relayed,
                m.radio_announce_us as f64 / 1e6,
                m.radio_hello_us as f64 / 1e6
            );
        }
    }
    println!();
    Ok(())
}

fn steady(nets: &[Net]) -> Result<()> {
    println!("## Steady state: 6 h after the routes settled (lossless, {SEEDS} seeds each)\n");
    println!(
        "| topology | announce air / h | most by one node / h | originated | passed on per announce per other node | next-hop changes / h |\n|---|---:|---:|---:|---:|---:|"
    );
    for net in nets {
        let n = net.topo.nodes.len();
        for seed in 1..=SEEDS {
            let mut w = World::new(&net.topo, cfg(seed))?;
            until(&mut w, 3 * 9000 * SEC, |w| routed(w, n))?;
            let m0 = w.metrics().clone();
            let mut changes = 0;
            let mut before = routes(&w, n);
            for h in 1..=6u64 {
                let t = w.now() + 3600 * SEC;
                w.run_until(t)?;
                let now = routes(&w, n);
                changes += next_hop_changes(&before, &now);
                before = now;
                let _ = h;
            }
            let m = w.metrics();
            let own = m.announce_own - m0.announce_own;
            let relayed = m.announce_relayed - m0.announce_relayed;
            let most = (0..n)
                .map(|i| m.per_node_announce_us[i] - m0.per_node_announce_us[i])
                .max()
                .unwrap_or(0);
            println!(
                "| {} | {:.1} s | {:.1} s | {own} | {:.2} | {:.1} |",
                net.name,
                (m.radio_announce_us - m0.radio_announce_us) as f64 / 1e6 / 6.0,
                most as f64 / 1e6 / 6.0,
                relayed as f64 / (own.max(1) * (n as u64 - 1)) as f64,
                changes as f64 / 6.0
            );
        }
    }
    println!();
    Ok(())
}

fn duty_mesh() -> Result<()> {
    println!("## 20 LoRa nodes at 1% duty (T2, lossless)\n");
    println!(
        "The budget is 36 s of air per node per hour. *Steady* is the 6 h after the routes settled; \
         *restart* is the hour after the node with the most neighbors restarts.\n"
    );
    println!(
        "| seed | every route (s) | steady: announce air, most by one node / h | steady: most air by one node in any hour | restart: announce air, most by one node | restart: most air by one node in any hour | restart: every route again (s) |\n|---|---:|---:|---:|---:|---:|---:|"
    );
    for seed in 1..=SEEDS {
        let net = topo::t2(lora::RNODE_SF9, 0.0, 7);
        let n = net.topo.nodes.len();
        let c = SimConfig {
            duty: Some((0.01, 3600.0)),
            ..cfg(seed)
        };
        let mut w = World::new(&net.topo, c)?;
        let r = until(&mut w, 3 * 9000 * SEC, |w| routed(w, n))?;
        let m0 = w.metrics().clone();
        let t0 = w.now();
        w.run_until(t0 + 6 * 3600 * SEC)?;
        let m1 = w.metrics().clone();
        let per_node = |a: &mesh::SimMetrics, b: &mesh::SimMetrics| {
            (0..n)
                .map(|i| b.per_node_announce_us[i] - a.per_node_announce_us[i])
                .max()
                .unwrap_or(0) as f64
                / 1e6
        };
        let window = |w: &World, from: Time| {
            (0..n)
                .map(|i| {
                    let log: Vec<(Time, Time)> = w
                        .airlog(i)
                        .into_iter()
                        .filter(|(t, _)| *t >= from)
                        .collect();
                    window_max(&log, 3600 * SEC)
                })
                .max()
                .unwrap_or(0) as f64
                / 1e6
        };
        let steady_most = per_node(&m0, &m1) / 6.0;
        let steady_window = window(&w, t0);
        let hub = (0..n)
            .max_by_key(|i| {
                net.topo
                    .hears
                    .iter()
                    .filter(|h| h.0 == *i || h.1 == *i)
                    .count()
            })
            .expect("nodes");
        let t1 = w.now();
        w.set_node_up(hub, false)?;
        w.run_until(t1 + 60 * SEC)?;
        w.set_node_up(hub, true)?;
        let back = until(&mut w, t1 + 9000 * SEC, |w| routed(w, n))?;
        w.run_until((t1 + 3600 * SEC).max(w.now()))?;
        let m2 = w.metrics().clone();
        println!(
            "| {seed} | {} | {:.1} s ({:.0}%) | {:.1} s ({:.0}%) | {:.1} s ({:.0}%) | {:.1} s ({:.0}%) | {} |",
            fmt(r),
            steady_most,
            steady_most / 36.0 * 100.0,
            steady_window,
            steady_window / 36.0 * 100.0,
            per_node(&m1, &m2),
            per_node(&m1, &m2) / 36.0 * 100.0,
            window(&w, t1),
            window(&w, t1) / 36.0 * 100.0,
            back.map_or("not in P".into(), |t| format!("{:.0}", s(t - t1)))
        );
    }
    println!();
    Ok(())
}

fn failover() -> Result<()> {
    println!("## Failover with traffic (T5: the admin, the junction, goes down)\n");
    println!(
        "bob sends carol a unicast every 30 s; the admin goes down; the backup path is \
         ra - rx - ry - rb. *First after* is the first delivery to carol of a message sent \
         after the outage.\n"
    );
    println!(
        "| seed | first after (s) | delivered of 20 | seqno requests | bindings down |\n|---|---:|---:|---:|---:|"
    );
    for seed in 1..=SEEDS {
        let (net, _) = topo::t5(lora::RNODE_SF9);
        let i = |n: &str| net.topo.index(n).unwrap();
        let (admin, bob, carol) = (net.source, i("bob"), i("carol"));
        let mut w = World::new(&net.topo, cfg(seed))?;
        until(&mut w, 3 * 9000 * SEC, |w| routed(w, net.topo.nodes.len()))?;
        let m0 = w.metrics().clone();
        let t0 = w.now();
        w.set_node_up(admin, false)?;
        let mut sent: BTreeMap<mesh::MsgId, Time> = BTreeMap::new();
        let mut first = None;
        let mut got = 0;
        let carol_id = w.node_id(carol);
        for k in 0..40u64 {
            if k < 20
                && let Ok(id) = w.send_unicast(bob, carol_id, vec![k as u8; 100])
            {
                sent.insert(id, w.now());
            }
            w.run_until(t0 + (k + 1) * 30 * SEC)?;
            for d in w.take_deliveries() {
                if d.node == carol && sent.contains_key(&d.id) {
                    got += 1;
                    first.get_or_insert(d.at - t0);
                }
            }
        }
        let m = w.metrics();
        println!(
            "| {seed} | {} | {got} | {} | {} |",
            first.map_or("never".into(), |t| format!("{:.0}", s(t))),
            m.seqno_requests - m0.seqno_requests,
            m.downs - m0.downs
        );
    }
    println!();
    Ok(())
}

fn quic_link_up() -> Result<()> {
    println!("## A new stream neighbor behind a large table (TCP star)\n");
    println!(
        "A hub with *K* leaves over TCP (30 ms, 10 Mbit/s); once every route has settled, a new \
         node x links to the hub. The hub sends x its own announce and its whole table, one \
         record per origin, and a unicast to x the moment it has a route to x. The simulator \
         queues records per link in order and models neither QUIC streams nor their limit.\n"
    );
    println!(
        "| K | records to x | x has every route after | hub's unicast to x delivered after |\n|---:|---:|---:|---:|"
    );
    for k in [50usize, 200, 400] {
        let mut topo = Topology::default();
        let node = |n: String| NodeSpec {
            name: n,
            radio: None,
        };
        topo.nodes.push(node("hub".into()));
        for j in 0..k {
            topo.nodes.push(node(format!("l{j}")));
            topo.pipes.push(ip_link(0, j + 1, PipeKind::Tcp, 0.0));
        }
        let x = topo.nodes.len();
        topo.nodes.push(node("x".into()));
        topo.pipes.push(ip_link(0, x, PipeKind::Tcp, 0.0));
        let xp = topo.pipes.len() - 1;
        let mut w = World::new(&topo, cfg(1))?;
        w.set_pipe_up(xp, false)?;
        let n = topo.nodes.len();
        until(&mut w, 3600 * SEC, |w| {
            (0..n - 1).all(|d| {
                (0..n - 1).all(|i| i == d || w.node_state(i).routes.contains_key(&w.node_id(d)))
            })
        })?;
        let r0 = w.metrics().announce_records;
        let t0 = w.now();
        w.set_pipe_up(xp, true)?;
        let x_id = w.node_id(x);
        let mut sent_at = None;
        let mut delivered = None;
        let mut all = None;
        while w.now() < t0 + 60 * SEC {
            if sent_at.is_none() && w.node_state(0).routes.contains_key(&x_id) {
                w.send_unicast(0, x_id, vec![7; 100])?;
                sent_at = Some(w.now());
            }
            if all.is_none()
                && (0..n - 1).all(|d| w.node_state(x).routes.contains_key(&w.node_id(d)))
            {
                all = Some(w.now() - t0);
            }
            for d in w.take_deliveries() {
                if d.node == x {
                    delivered.get_or_insert(d.at - t0);
                }
            }
            if !w.step()? {
                break;
            }
        }
        let ms =
            |t: Option<Time>| t.map_or("–".into(), |t| format!("{:.0} ms", t as f64 / 1000.0));
        println!(
            "| {k} | {} | {} | {} |",
            w.metrics().announce_records - r0,
            ms(all),
            ms(delivered)
        );
    }
    println!();
    Ok(())
}

/// A relay on a group's tree restarts: how soon it has a route to the
/// group's root again (it has no entry for it after the restart: it asks
/// by seqno request as its first link comes up), and the announce air of
/// the hour after.
fn restart_root() -> Result<()> {
    println!("## A relay on a group tree restarts (lossless, root = the source)\n");
    println!(
        "T1: rc restarts (after 60 s down); T2 at 1% duty: the node on the tree with the most neighbors. \
         *Root back* is from its return until it has a route to the group's root.\n"
    );
    println!(
        "| topology | seed | root back (s) | seqno requests | restart: announce air, most by one node |\n|---|---:|---:|---:|---:|"
    );
    for (name, net, duty) in [
        ("T1", topo::t1(lora::RNODE_SF9, 0.0), None),
        (
            "T2",
            topo::t2(lora::RNODE_SF9, 0.0, 7),
            Some((0.01, 3600.0)),
        ),
    ] {
        let n = net.topo.nodes.len();
        for seed in 1..=SEEDS {
            let c = SimConfig { duty, ..cfg(seed) };
            let (mut w, _) = bench::mesh_scenarios::group_world(&net, &[net.source], c)?;
            let root = w.node_id(net.source);
            let relay = match name {
                "T1" => net.topo.index("rc").expect("rc"),
                _ => (0..n)
                    .filter(|i| *i != net.source && !w.node_state(*i).trees.is_empty())
                    .max_by_key(|i| {
                        net.topo
                            .hears
                            .iter()
                            .filter(|h| h.0 == *i || h.1 == *i)
                            .count()
                    })
                    .expect("nodes"),
            };
            let m1 = w.metrics().clone();
            let t1 = w.now();
            w.set_node_up(relay, false)?;
            w.run_until(t1 + 60 * SEC)?;
            w.set_node_up(relay, true)?;
            let t2 = w.now();
            let back = until(&mut w, t2 + 9000 * SEC, |w| {
                w.node_state(relay).route(root).is_some()
            })?;
            w.run_until((t1 + 3600 * SEC).max(w.now()))?;
            let m2 = w.metrics().clone();
            let most = (0..n)
                .map(|i| m2.per_node_announce_us[i] - m1.per_node_announce_us[i])
                .max()
                .unwrap_or(0) as f64
                / 1e6;
            println!(
                "| {name} | {seed} | {} | {} | {most:.1} s |",
                back.map_or("not in P".into(), |t| format!("{:.0}", s(t - t2))),
                m2.seqno_requests - m1.seqno_requests,
            );
        }
    }
    println!();
    Ok(())
}

/// T2 under loss: how far the 20-node mesh's route tables get towards least
/// cost within 3P, and how many pairs are at least cost at the end.
fn lossy_t2() -> Result<()> {
    println!("## T2 under loss (20 nodes, {SEEDS} seeds each, cap 3P)\n");
    println!(
        "| loss | seed | every route (s) | least cost (s) | pairs at least cost / routed / reachable at 3P | seqno requests |\n|---:|---:|---:|---:|---:|---:|"
    );
    for loss in [0.0, 0.1, 0.2] {
        for seed in 1..=SEEDS {
            let net = topo::t2(lora::RNODE_SF9, loss, 7);
            let n = net.topo.nodes.len();
            let mut w = World::new(&net.topo, cfg(seed))?;
            let cap = 3 * 9000 * SEC;
            let r = until(&mut w, cap, |w| routed(w, n))?;
            let c = until(&mut w, cap, World::converged)?;
            if c.is_none() {
                w.run_until(cap)?;
            }
            let want = w.least_cost();
            let (mut good, mut routed_pairs, mut all) = (0, 0, 0);
            for (i, row) in want.iter().enumerate() {
                for (d, cost) in row {
                    all += 1;
                    let r = w.node_state(i).route_table().and_then(|t| t.route(*d));
                    if r.is_some() {
                        routed_pairs += 1;
                    }
                    if r.is_some_and(|r| r.metric == *cost) {
                        good += 1;
                    }
                }
            }
            println!(
                "| {:.0}% | {seed} | {} | {} | {good} / {routed_pairs} / {all} | {} |",
                loss * 100.0,
                fmt(r),
                fmt(c),
                w.metrics().seqno_requests
            );
        }
    }
    println!();
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args().any(|a| a == "lossy") {
        return lossy_t2();
    }
    let nets = [
        topo::t1(lora::RNODE_SF9, 0.0),
        topo::t2(lora::RNODE_SF9, 0.0, 7),
        topo::t3(lora::RNODE_SF9, 0.0),
        topo::t4(lora::RNODE_SF9, PipeKind::Udp, false),
        topo::t5(lora::RNODE_SF9).0,
    ];
    cold_start(&nets)?;
    steady(&nets)?;
    duty_mesh()?;
    failover()?;
    restart_root()?;
    quic_link_up()?;
    lossy_t2()?;
    Ok(())
}
