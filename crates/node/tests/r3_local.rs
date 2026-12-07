//! R3.1: R3's S2 (storage written per forwarded message) with the relay as
//! a local process instead of the OpenWrt router, so the before/after of a
//! storage change can be measured on a laptop alone.
//!
//! ```text
//! cargo test -p node --features test-failpoints --test r3_local -- --ignored --exact s2_local_writes_per_message
//! ```
//!
//! Topology as on the router: alice (the origination node) enrolls the
//! relay `r` as a network admin, `r` enrolls bob, so alice ↔ r ↔ bob is the only path; `r` runs
//! with the router's config and never runs the chat app. Everything on
//! loopback. Writes `results/r3_1/local-<R3_LOCAL_LABEL>-s2.json` (label
//! defaults to `before`), in the schema of `results/r3/s2-*.json`.
//!
//! The byte counts are SQLite's logical writes (the VFS shim in
//! `node::iostat`), which don't depend on the disk; timings do, and are
//! this machine's, not the router's.

#[path = "common/cli.rs"]
mod cli;
#[path = "common/r3.rs"]
mod r3;

use std::process::Command;
use std::time::{Duration, Instant};

use cli::Net;
use node::app::Status;
use r3::{PROFILE, delta, send, text, wait_history};
use serde_json::{Value, json};

const RELAY: &str = "r";

struct Setup {
    net: Net,
    tag: String,
}

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

/// alice and bob, the relay between them, one conversation both are in.
fn setup() -> Setup {
    setup_with(PROFILE)
}

/// [`setup`] with the relay on config `profile`.
fn setup_with(profile: &str) -> Setup {
    let mut net = Net::new();
    net.init(RELAY, false);
    let conf = net.nodes[RELAY].dir.join("node.conf");
    let mut c = std::fs::read_to_string(&conf).unwrap();
    c += profile;
    std::fs::write(&conf, c).unwrap();
    net.start(RELAY);
    net.init("alice", true);
    net.start("alice");
    let t = net.cli(&["invite", &net.dir("alice"), "--may-add"]).line();
    net.join(&net.dir(RELAY), &t).line();
    net.init("bob", false);
    net.start("bob");
    let t = net.cli(&["invite", &net.dir(RELAY)]).line();
    net.join(&net.dir("bob"), &t).line();
    let tag = net
        .cli(&["chat", "create", &net.dir("alice"), "room"])
        .line();
    let offer = net.cli(&["chat", "offer", &net.dir("alice"), &tag]).line();
    net.accept(&net.dir("bob"), &offer).line();
    let want = {
        let mut v = vec![net.id("alice"), net.id("bob")];
        v.sort();
        v
    };
    net.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    net.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);
    Setup { net, tag }
}

fn status(s: &Setup) -> Status {
    s.net.client(RELAY).status().unwrap()
}

/// [`status`] with every table's row count (only where a report shows
/// them: a scan per table in the relay).
fn status_with_rows(s: &Setup) -> Status {
    s.net.client(RELAY).status_with_rows().unwrap()
}

/// Wait until the relay has nothing pending; its status then, with table
/// row counts (polled without them).
fn wait_drained(s: &Setup, timeout: Duration) -> Status {
    let deadline = Instant::now() + timeout;
    loop {
        let st = status(s);
        if st.pending_outbox == 0 {
            return status_with_rows(s);
        }
        assert!(Instant::now() < deadline, "relay outbox never drained");
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The relay process's counters from `/proc` (as the router harness's
/// `Proc`).
fn proc(s: &Setup) -> Value {
    let pid = s.net.nodes[RELAY].child.as_ref().unwrap().id();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let kb = |key: &str| -> u64 {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap()
            .parse()
            .unwrap()
    };
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // Fields after the command: utime and stime are the 12th and 13th.
    let f: Vec<&str> = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let ticks = f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap();
    json!({ "pid": pid, "rss_kb": kb("VmRSS"), "hwm_kb": kb("VmHWM"), "cpu_ticks": ticks })
}

fn data_dir_kb(s: &Setup) -> u64 {
    let bytes: u64 = std::fs::read_dir(&s.net.nodes[RELAY].dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum();
    bytes / 1024
}

fn snapshot(s: &Setup) -> Value {
    json!({ "proc": proc(s), "disk": { "data_dir_kb": data_dir_kb(s) } })
}

/// Send `n` messages of `size` bytes from alice, wait until bob has them
/// and the relay is drained; the relay's cost per message.
fn forward_batch(s: &Setup, n: usize, size: usize, prefix: &str) -> Value {
    let before = status(s);
    let cpu0 = proc(s);
    let t0 = Instant::now();
    let mut sent = Vec::new();
    for i in 0..n {
        let t = text(i, size, prefix);
        send(&s.net, "alice", &s.tag, &t);
        sent.push(t);
    }
    let send_s = t0.elapsed().as_secs_f64();
    wait_history(&s.net, "bob", &s.tag, &sent, Duration::from_secs(600));
    let after = wait_drained(s, Duration::from_secs(120));
    let cpu1 = proc(s);
    let mut d = delta(&before, &after, Some(sent.len() as u64));
    // alice ↔ r ↔ bob is the only path: every message went through r.
    assert!(
        d["taken"].as_u64().unwrap() >= n as u64,
        "relay took {} of {n} messages",
        d["taken"]
    );
    d["size"] = json!(size);
    d["elapsed_s"] = json!(t0.elapsed().as_secs_f64());
    d["send_s"] = json!(send_s);
    d["cpu_ticks"] =
        json!(cpu1["cpu_ticks"].as_u64().unwrap() - cpu0["cpu_ticks"].as_u64().unwrap());
    d["rss_kb"] = cpu1["rss_kb"].clone();
    d["hwm_kb"] = cpu1["hwm_kb"].clone();
    d
}

fn sh(cmd: &str, args: &[&str]) -> String {
    let o = Command::new(cmd).args(args).output().unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

/// Storage written per forwarded message, in batches of 100 so growth
/// with retained state shows (S2 of R3, locally).
#[test]
#[ignore]
fn s2_local_writes_per_message() {
    let label = std::env::var("R3_LOCAL_LABEL").unwrap_or_else(|_| "before".into());
    let s = setup();
    let dir = s.net.dir(RELAY);
    let mut v = json!({
        "scenario": "s2",
        "storage": "laptop",
        "relay": "local process on 127.0.0.1",
        "label": label,
        "profile": PROFILE,
        "binary_kb": std::fs::metadata(env!("CARGO_BIN_EXE_node")).unwrap().len() / 1024,
        "uname": sh("uname", &["-rm"]),
        "fs": sh("stat", &["-f", "-c", "%T", &dir]),
        "git": sh("git", &["rev-parse", "--short", "HEAD"]),
    });
    let total = env_u64("R3_S2_MSGS", 1000) as usize;
    let mut batches = Vec::new();
    let start = status(&s);
    for b in 0..total / 100 {
        let d = forward_batch(&s, 100, 200, &format!("s2b{b}-"));
        eprintln!(
            "batch {b}: seen {} written/msg {:.0} B amplification {:.0}x",
            d["seen"], d["per"]["logical_bytes"], d["per"]["amplification"]
        );
        batches.push(d);
    }
    let end = status_with_rows(&s);
    v["batches_200b"] = json!(batches);
    v["total_200b"] = delta(&start, &end, Some(end.hops.taken - start.hops.taken));
    v["batch_1kb"] = forward_batch(&s, 100, 1024, "s2k-");
    v["router"] = snapshot(&s);

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../results/r3_1");
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join(format!("local-{label}-s2.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    eprintln!("wrote {}", path.display());
}

/// S3 groups (`r3_openwrt::s3_scaling_groups`) with the relay local:
/// alice creates conversations one by one and bob accepts each, without
/// bob running any other chat command. Before bob's own knocks were
/// paced by the next hop (instead of refused by his daemon at 20 a
/// minute), this stalled at the 21st group. `R3_S3_GROUPS` (default 40)
/// sets the count; `R3_S3_BATCH` adds the router run's 50-message batches.
///
/// ```text
/// cargo test -p node --features test-failpoints --test r3_local -- --ignored --exact s3_local_many_groups
/// ```
#[test]
#[ignore]
fn s3_local_many_groups() {
    let max = env_u64("R3_S3_GROUPS", 40);
    let profile = format!(
        "max_outbox 1048576\nmax_inbox 262144\nmax_trees {}\nmax_branches {}\n",
        max + 4,
        max + 4
    );
    let s = setup_with(&profile);
    let mut groups = 1;
    for g in [8u64, 32, max].into_iter().filter(|g| *g <= max) {
        while groups < g {
            eprintln!("group {groups}");
            let tag = s
                .net
                .cli(&["chat", "create", &s.net.dir("alice"), &format!("g{groups}")])
                .line();
            let offer = s
                .net
                .cli(&["chat", "offer", &s.net.dir("alice"), &tag])
                .line();
            s.net.accept(&s.net.dir("bob"), &offer).line();
            s.net
                .sync_until("alice", "bob added", |n| n.roster("alice", &tag).len() == 2);
            groups += 1;
        }
        if std::env::var_os("R3_S3_BATCH").is_some() {
            forward_batch(&s, 50, 200, &format!("g{g}-"));
        }
    }
}
