//! What R3's scenarios share regardless of where the relay runs (on the
//! OpenWrt router over ssh, or as a local process): the relay's config,
//! chat traffic between laptop nodes, and the storage delta between two
//! status reports. Include alongside `common/cli.rs` as `mod cli`.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use crate::cli::Net;
use node::app::Status;
use serde_json::{Value, json};

/// Config for a 16 MB-flash router: quotas well inside the ~5 MB left on
/// the overlay after install, so backpressure comes before the reserve.
pub const PROFILE: &str = "max_outbox 1048576\nmax_inbox 262144\nmax_trees 8\nmax_branches 8\n";

pub fn text(i: usize, size: usize, prefix: &str) -> String {
    let mut t = format!("{prefix}{i:06}.");
    while t.len() < size {
        t.push('x');
    }
    t
}

pub fn send(n: &Net, who: &str, tag: &str, t: &str) {
    n.send(&n.dir(who), tag, t).line();
}

/// Sync `who` until every text in `want` is in its history (or timeout).
pub fn wait_history(
    n: &Net,
    who: &str,
    tag: &str,
    want: &[String],
    timeout: Duration,
) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let want_set: BTreeSet<&str> = want.iter().map(String::as_str).collect();
    loop {
        let o = n.cli(&["chat", "sync", &n.dir(who)]);
        assert!(o.ok, "{who} sync failed: {}", o.stderr);
        let h: Vec<String> = n.history(who, tag).into_iter().map(|x| x.1).collect();
        let have: BTreeSet<&str> = h.iter().map(String::as_str).collect();
        if want_set.is_subset(&have) {
            return h;
        }
        assert!(
            Instant::now() < deadline,
            "{who}: {} of {} delivered",
            want_set.intersection(&have).count(),
            want.len()
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// Upper bound (ms) of the histogram bucket holding quantile `q`.
pub fn quantile(h: &[u64], q: f64) -> Value {
    let total: u64 = h.iter().sum();
    if total == 0 {
        return Value::Null;
    }
    let target = (total as f64 * q).ceil() as u64;
    let mut acc = 0;
    for (i, c) in h.iter().enumerate() {
        acc += c;
        if acc >= target {
            return match node::store::COMMIT_BUCKETS_MS.get(i) {
                Some(ms) => json!(format!("<={ms}ms")),
                None => json!(">1000ms"),
            };
        }
    }
    Value::Null
}

/// What the relay's storage did between two status reports. Divides by
/// `per` (messages or events) where given. Table row counts are `b`'s,
/// null unless `b` was a status with rows.
pub fn delta(a: &Status, b: &Status, per: Option<u64>) -> Value {
    let (x, y) = (&a.storage, &b.storage);
    let commits = y.commits.count - x.commits.count;
    let hist: Vec<u64> = y
        .commits
        .histogram
        .iter()
        .zip(&x.commits.histogram)
        .map(|(b, a)| b - a)
        .collect();
    let wal = y.io.wal.bytes - x.io.wal.bytes;
    let main = y.io.main.bytes - x.io.main.bytes;
    let syncs = (y.io.wal.syncs + y.io.main.syncs) - (x.io.wal.syncs + x.io.main.syncs);
    // The core's steps, and what the batches of steps wrote (all rows, the
    // core's and the daemon's), per table.
    let steps = y.rows.steps - x.rows.steps;
    let step_bytes = y.batches.bytes - x.batches.bytes;
    let rows_written = y.batches.rows - x.batches.rows;
    let batches = y.batches.batches - x.batches.batches;
    let batched_steps = y.batches.steps - x.batches.steps;
    let per_batch: Vec<u64> = y
        .batches
        .per_batch
        .iter()
        .zip(&x.batches.per_batch)
        .map(|(b, a)| b - a)
        .collect();
    let lag: Vec<u64> = y
        .batches
        .durable_lag
        .iter()
        .zip(&x.batches.durable_lag)
        .map(|(b, a)| b - a)
        .collect();
    let per_table: serde_json::Map<String, Value> = y
        .written
        .iter()
        .map(|(t, n)| (t.clone(), json!(n - x.written.get(t).copied().unwrap_or(0))))
        .filter(|(_, n)| n.as_u64() != Some(0))
        .collect();
    let taken = b.hops.taken - a.hops.taken;
    let taken_bytes = b.hops.taken_bytes - a.hops.taken_bytes;
    let mut v = json!({
        "commits": commits,
        // "commit" timings cover the whole step transaction (its SQL and
        // the commit), as `Store::step` measures them.
        "commit_ms_mean": if commits > 0 {
            (y.commits.micros - x.commits.micros) as f64 / commits as f64 / 1000.0
        } else { 0.0 },
        "commit_ms_max_since_start": y.commits.max_micros as f64 / 1000.0,
        "commit_p50": quantile(&hist, 0.5),
        "commit_p99": quantile(&hist, 0.99),
        "commit_histogram": hist,
        "wal_bytes": wal,
        "wal_writes": y.io.wal.writes - x.io.wal.writes,
        "db_bytes": main,
        "syncs": syncs,
        "checkpoints": y.io.checkpoints.count - x.io.checkpoints.count,
        "checkpoint_db_bytes": y.io.checkpoints.db_bytes - x.io.checkpoints.db_bytes,
        "checkpoint_ms": (y.io.checkpoints.micros - x.io.checkpoints.micros) as f64 / 1000.0,
        "core_steps": steps,
        "core_step_bytes": step_bytes,
        "batch_last": y.batches.last,
        "batch_max_since_start": y.batches.max,
        "batches": batches,
        "batched_steps": batched_steps,
        "steps_per_batch_histogram": per_batch,
        "durable_lag_p50": quantile(&lag, 0.5),
        "durable_lag_p99": quantile(&lag, 0.99),
        "durable_lag_histogram": lag,
        "durable_lag_ms_max_since_start": y.batches.durable_lag_max_micros as f64 / 1000.0,
        "pending_max_steps": y.pipeline.pending_max_steps,
        "pending_max_bytes": y.pipeline.pending_max_bytes,
        "deferred": y.pipeline.deferred - x.pipeline.deferred,
        "loop_lag_ms_max_since_start": y.pipeline.loop_lag_max_micros as f64 / 1000.0,
        "timer_lateness_ms_max_since_start": y.pipeline.timer_lateness_max_micros as f64 / 1000.0,
        "core_rows_written": rows_written,
        "rows_written": per_table,
        "rollbacks": y.rows.rollbacks - x.rows.rollbacks,
        "rolled_back_rows": y.rows.rolled_back_rows - x.rows.rolled_back_rows,
        // Only when `b` was asked for them (status with rows: the ends of
        // measured intervals, not periodic samples).
        "table_rows": b.storage.table_rows,
        "taken": taken,
        "taken_bytes": taken_bytes,
        "shm_maps": y.io.shm_maps,
        "db_file": y.db_bytes,
        "wal_file": y.wal_bytes,
        "seen": b.seen,
        "pending_outbox": b.pending_outbox,
    });
    if let Some(n) = per.filter(|n| *n > 0) {
        let n = n as f64;
        v["per"] = json!({
            "n": n,
            "commits": commits as f64 / n,
            "logical_bytes": (wal + main) as f64 / n,
            "wal_bytes": wal as f64 / n,
            "db_bytes": main as f64 / n,
            "syncs": syncs as f64 / n,
            "core_steps": steps as f64 / n,
            "core_step_bytes": step_bytes as f64 / n,
            "core_rows_written": rows_written as f64 / n,
            "rows_written": per_table
                .iter()
                .map(|(t, v)| (t.clone(), json!(v.as_u64().unwrap_or(0) as f64 / n)))
                .collect::<serde_json::Map<_, _>>(),
            "wire_bytes": taken_bytes as f64 / n,
            "amplification": if taken_bytes > 0 {
                (wal + main) as f64 / taken_bytes as f64
            } else { 0.0 },
        });
    }
    v
}
