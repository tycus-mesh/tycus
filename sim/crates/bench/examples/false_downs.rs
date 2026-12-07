//! False downs under loss, over many seeds.
//!
//! The report's table (`results/mesh.md`, *False downs*) uses 5 seeds × 2 h,
//! so one row is a handful of events. This runs the same scenario (T2, one
//! 169 B message every 5 minutes, every link physically alive, so every
//! binding put down is false) over more seeds and prints the mean with its
//! standard error, so two builds can be compared.
//!
//! ```text
//! cargo run --manifest-path sim/Cargo.toml -p bench --release --example false_downs -- [seeds]
//! ```

use anyhow::Result;
use mesh::{Config, Forwarding, SEC, SimConfig, topo};

fn main() -> Result<()> {
    let seeds: u64 = std::env::args()
        .nth(1)
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(100);
    println!("{seeds} seeds x 2 h per loss level");
    println!(
        "loss | downs/h (mean ± s.e.) | seeds with any | recovery air s/h | total air min/h | collisions/h | delivered of 168 per run"
    );
    for loss in [0.1, 0.2, 0.3, 0.4] {
        let mut deaths = Vec::new();
        let (mut rec, mut tot, mut coll, mut got) = (0u64, 0u64, 0u64, 0usize);
        for seed in 1..=seeds {
            let net = topo::t2(lora::RNODE_SF9, loss, 7);
            let c = SimConfig {
                seed,
                core: Config {
                    forwarding: Forwarding::Multicast,
                    ..Config::default()
                },
                ..SimConfig::default()
            };
            let (mut w, tag) = bench::mesh_scenarios::group_world(&net, &[net.source], c)?;
            let d0 = w.metrics().downs;
            w.take_deliveries();
            let (r0, t0, c0) = (
                w.metrics().radio_air_us[3],
                w.metrics().radio_total_us(),
                w.metrics().collisions,
            );
            for k in 0..24u8 {
                w.send_group(net.source, tag, vec![k; 169])?;
                let t = w.now() + 300 * SEC;
                w.run_until(t)?;
            }
            deaths.push((w.metrics().downs - d0) as f64 / 2.0);
            rec += w.metrics().radio_air_us[3] - r0;
            tot += w.metrics().radio_total_us() - t0;
            coll += w.metrics().collisions - c0;
            got += w.take_deliveries().len();
        }
        let n = deaths.len() as f64;
        let mean = deaths.iter().sum::<f64>() / n;
        let var = deaths.iter().map(|d| (d - mean).powi(2)).sum::<f64>() / (n - 1.0);
        let hours = n * 2.0;
        println!(
            "{:>3.0}% | {mean:.3} ± {:.3} | {:>3} | {:.1} | {:.2} | {:.1} | {:.2}",
            loss * 100.0,
            (var / n).sqrt(),
            deaths.iter().filter(|d| **d > 0.0).count(),
            rec as f64 / 1e6 / hours,
            tot as f64 / 1e6 / 60.0 / hours,
            coll as f64 / hours,
            got as f64 / n,
        );
    }
    Ok(())
}
