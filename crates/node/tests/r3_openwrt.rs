//! R3: the daemon on a real OpenWrt router, measured.
//!
//! Ignored unless asked for; needs the deployed relay build
//! (`scripts/openwrt/deploy.sh`) and:
//!
//! ```text
//! R3_ROUTER=root@192.168.8.1 R3_LAN_IP=192.168.8.202 [R3_STORAGE=flash|tmpfs|usb] \
//!   cargo test -p node --test r3_openwrt -- --ignored --test-threads=1 <scenario>
//! ```
//!
//! Topology: alice (the origination node) and bob are laptop nodes on the
//! router's LAN; the router is enrolled by alice as a network admin and
//! enrolls bob itself, so
//! alice ↔ router ↔ bob is the only path. Each scenario writes
//! `results/r3/<scenario>-<storage>.json`.

#[path = "common/cli.rs"]
mod cli;
#[path = "common/r3.rs"]
mod r3;
#[path = "common/router.rs"]
mod router;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use cli::Net;
use node::app::Status;
use r3::{PROFILE, delta, send, text, wait_history};
use router::{Guard, Router, Storage, save};
use serde_json::{Value, json};

struct Setup {
    net: Net,
    r: Router,
    tag: String,
}

fn env_u64(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(d)
}

fn router_or_skip() -> Option<(String, String)> {
    let host = router::host()?;
    let lan =
        std::env::var("R3_LAN_IP").expect("R3_LAN_IP: this machine's address on the router LAN");
    Some((host, lan))
}

/// alice and bob on the laptop, the router between them, one conversation
/// both are in.
fn setup(host: &str, lan: &str, profile: &str) -> Setup {
    let mut r = Router::new(host, Storage::from_env());
    r.init(profile);
    let mut net = Net::on(lan);
    net.init("alice", true);
    net.start("alice");
    let t = net.cli(&["invite", &net.dir("alice"), "--may-add"]).line();
    r.try_ssh(&format!("echo '{t}' | msg-node join {}", router::DIR))
        .line();
    net.init("bob", false);
    net.start("bob");
    let t = r.cli(&format!("invite {}", router::DIR)).line();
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
    Setup { net, r, tag }
}

/// Like [`wait_history`], but returns what arrived by the deadline
/// instead of failing: (history, all delivered).
fn try_wait_history(
    n: &Net,
    who: &str,
    tag: &str,
    want: &[String],
    timeout: Duration,
) -> (Vec<String>, bool) {
    let deadline = Instant::now() + timeout;
    let want_set: BTreeSet<&str> = want.iter().map(String::as_str).collect();
    loop {
        let _ = n.cli(&["chat", "sync", &n.dir(who)]);
        let h: Vec<String> = n.history(who, tag).into_iter().map(|x| x.1).collect();
        let have: BTreeSet<&str> = h.iter().map(String::as_str).collect();
        if want_set.is_subset(&have) {
            return (h, true);
        }
        if Instant::now() >= deadline {
            return (h, false);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Delivery counts without asserting (for runs that may not finish).
fn count_delivery(history: &[String], sent: &[String]) -> Value {
    let sent_set: BTreeSet<&str> = sent.iter().map(String::as_str).collect();
    let got: Vec<&str> = history
        .iter()
        .map(String::as_str)
        .filter(|t| sent_set.contains(t))
        .collect();
    let unique: BTreeSet<&str> = got.iter().copied().collect();
    json!({ "sent": sent.len(), "delivered": unique.len(), "duplicates": got.len() - unique.len() })
}

/// Exactly once, and whether in send order, for `sent` within `history`.
fn check_delivery(history: &[String], sent: &[String]) -> Value {
    let sent_set: BTreeSet<&str> = sent.iter().map(String::as_str).collect();
    let got: Vec<&str> = history
        .iter()
        .map(String::as_str)
        .filter(|t| sent_set.contains(t))
        .collect();
    let unique: BTreeSet<&str> = got.iter().copied().collect();
    let in_order = got == sent.iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(unique.len(), sent.len(), "missing messages");
    assert_eq!(got.len(), sent.len(), "duplicated messages");
    json!({ "sent": sent.len(), "delivered_once": unique.len(), "in_order": in_order })
}

/// Wait until the router has nothing pending; its status then, with table
/// row counts (polled without them).
fn wait_router_drained(r: &Router, timeout: Duration) -> Status {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(s) = r.try_status()
            && s.pending_outbox == 0
        {
            return r.status_with_rows();
        }
        assert!(Instant::now() < deadline, "router outbox never drained");
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn snapshot(r: &Router) -> Value {
    json!({ "proc": r.proc(), "disk": r.disk() })
}

/// Send `n` messages of `size` bytes from alice, wait until bob has them
/// and the router is drained; the router's cost per message.
fn forward_batch(
    s: &Setup,
    n: usize,
    size: usize,
    prefix: &str,
    guard: Option<&Guard>,
) -> (Value, Vec<String>) {
    let before = s.r.status();
    let cpu0 = s.r.proc();
    let t0 = Instant::now();
    let mut sent = Vec::new();
    for i in 0..n {
        if guard.is_some_and(Guard::stop) {
            break;
        }
        let t = text(i, size, prefix);
        send(&s.net, "alice", &s.tag, &t);
        sent.push(t);
    }
    let send_s = t0.elapsed().as_secs_f64();
    wait_history(&s.net, "bob", &s.tag, &sent, Duration::from_secs(600));
    let after = wait_router_drained(&s.r, Duration::from_secs(120));
    let cpu1 = s.r.proc();
    let mut d = delta(&before, &after, Some(sent.len() as u64));
    d["size"] = json!(size);
    d["elapsed_s"] = json!(t0.elapsed().as_secs_f64());
    d["send_s"] = json!(send_s);
    d["cpu_ticks"] = json!(cpu1.cpu_ticks.saturating_sub(cpu0.cpu_ticks));
    d["rss_kb"] = json!(cpu1.rss_kb);
    d["hwm_kb"] = json!(cpu1.hwm_kb);
    (d, sent)
}

fn header(r: &Router, scenario: &str) -> Value {
    json!({
        "scenario": scenario,
        "storage": r.storage,
        "router": r.host,
        "profile": PROFILE,
        "binary_kb": r.ssh("du -k /usr/bin/msg-node | cut -f1").trim(),
        "uname": r.ssh("uname -rm").trim(),
    })
}

// ---------------------------------------------------------------- S0

/// Exclusive-locking WAL on the router's storage: no shared memory, a WAL,
/// a committed step that survives a restart.
#[test]
#[ignore]
fn s0_hardware_smoke() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let s = setup(&host, &lan, PROFILE);
    let r = &s.r;
    let st = r.status();
    let files = r.ssh(&format!("ls {}", r.storage.db_dir()));
    assert_eq!(st.storage.io.shm_maps, 0, "shared memory mapped");
    assert!(
        !files.contains("node.db-shm"),
        "a -shm file exists: {files}"
    );
    assert!(files.contains("node.db-wal"), "no WAL: {files}");
    assert!(st.storage.io.wal.bytes > 0 && st.storage.io.wal.syncs > 0);
    let peers_before = r.cli(&format!("peers {}", router::DIR)).line();
    r.restart();
    r.wait_ready(Duration::from_secs(60));
    let peers_after = r.cli(&format!("peers {}", router::DIR)).line();
    let names = |p: &str| -> Vec<String> {
        p.lines()
            .map(|l| l.split(' ').take(2).collect::<Vec<_>>().join(" "))
            .collect()
    };
    assert_eq!(
        names(&peers_before),
        names(&peers_after),
        "peers lost on restart"
    );
    let st2 = r.status();
    assert_eq!(st2.storage.io.shm_maps, 0);
    let mut v = header(r, "s0");
    v["files"] = json!(files.split_whitespace().collect::<Vec<_>>());
    v["io_first_run"] = json!(st.storage.io);
    v["peers"] = json!(names(&peers_after));
    v["state"] = snapshot(r);
    save("s0", r.storage, &v);
}

// ---------------------------------------------------------------- S1

/// Enroll, converse both ways, then survive a daemon restart, a SIGKILL
/// (procd respawn) and a full reboot mid-traffic.
#[test]
#[ignore]
fn s1_operate_and_recover() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let s = setup(&host, &lan, PROFILE);
    let n = env_u64("R3_S1_MSGS", 200) as usize;
    let mut v = header(&s.r, "s1");
    // Both directions.
    let mut sent_a = Vec::new();
    let mut sent_b = Vec::new();
    for i in 0..n {
        let t = text(i, 200, "a");
        send(&s.net, "alice", &s.tag, &t);
        sent_a.push(t);
        let t = text(i, 200, "b");
        send(&s.net, "bob", &s.tag, &t);
        sent_b.push(t);
    }
    let hb = wait_history(&s.net, "bob", &s.tag, &sent_a, Duration::from_secs(600));
    let ha = wait_history(&s.net, "alice", &s.tag, &sent_b, Duration::from_secs(600));
    v["operate"] = json!({
        "alice_to_bob": check_delivery(&hb, &sent_a),
        "bob_to_alice": check_delivery(&ha, &sent_b),
        "router": snapshot(&s.r),
    });

    let mut recover = Vec::new();
    for (step, action) in [("restart", 0), ("sigkill", 1), ("reboot", 2)] {
        // Traffic before, during and after the outage.
        let mut sent = Vec::new();
        for i in 0..10 {
            let t = text(i, 200, &format!("{step}-pre-"));
            send(&s.net, "alice", &s.tag, &t);
            sent.push(t);
        }
        let t0 = Instant::now();
        match action {
            0 => s.r.restart(),
            1 => s.r.kill9(),
            _ => {
                s.r.reboot(Duration::from_secs(300));
                s.r.after_reboot();
            }
        }
        let back_s = t0.elapsed().as_secs_f64();
        for i in 0..10 {
            let t = text(i, 200, &format!("{step}-during-"));
            send(&s.net, "alice", &s.tag, &t);
            sent.push(t);
        }
        // Daemon answering again (procd respawn / boot).
        let deadline = Instant::now() + Duration::from_secs(300);
        let mut answered = None;
        let mut routing = None;
        while routing.is_none() {
            assert!(Instant::now() < deadline, "{step}: router never recovered");
            if let Some(st) = s.r.try_status() {
                answered.get_or_insert(t0.elapsed().as_secs_f64());
                if st.readiness.routing_ms.is_some() && st.links_up.len() >= 2 {
                    routing = Some((t0.elapsed().as_secs_f64(), st));
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let (routing_s, st) = routing.unwrap();
        for i in 0..10 {
            let t = text(i, 200, &format!("{step}-post-"));
            send(&s.net, "alice", &s.tag, &t);
            sent.push(t);
        }
        let h = wait_history(&s.net, "bob", &s.tag, &sent, Duration::from_secs(600));
        let delivered_s = t0.elapsed().as_secs_f64();
        let log = s.r.log();
        recover.push(json!({
            "step": step,
            "action_returned_s": back_s,
            "daemon_answering_s": answered,
            "routing_usable_s": routing_s,
            "all_delivered_s": delivered_s,
            "readiness": st.readiness,
            "delivery": check_delivery(&h, &sent),
            "service": s.r.service(),
            "procd_log": log.lines().filter(|l| l.contains("procd") || l.contains("msg-node")).map(str::to_owned).collect::<Vec<_>>(),
            "router": snapshot(&s.r),
        }));
    }
    v["recover"] = json!(recover);
    save("s1", s.r.storage, &v);
}

// ---------------------------------------------------------------- S2

/// Storage written per forwarded message, in batches of 100 so growth
/// with retained state (the dedup set grows with every message) shows.
#[test]
#[ignore]
fn s2_writes_per_message() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let s = setup(&host, &lan, PROFILE);
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s2");
    let total = env_u64("R3_S2_MSGS", 1000) as usize;
    let mut batches = Vec::new();
    let start = s.r.status();
    for b in 0..total / 100 {
        if guard.stop() {
            break;
        }
        let (d, _) = forward_batch(&s, 100, 200, &format!("s2b{b}-"), Some(&guard));
        batches.push(d);
    }
    let end = s.r.status_with_rows();
    v["batches_200b"] = json!(batches);
    v["total_200b"] = delta(&start, &end, Some(end.hops.taken - start.hops.taken));
    let (big, _) = forward_batch(&s, 100, 1024, "s2k-", Some(&guard));
    v["batch_1kb"] = big;
    v["guard"] = json!(guard.finish());
    v["router"] = snapshot(&s.r);
    save("s2", s.r.storage, &v);
}

// ---------------------------------------------------------------- S2b

/// Storage written per control event, each isolated: a link flap (bob's
/// daemon restarts: link down/up, rejoin), a new conversation (joins), and
/// a member removal (MLS commit plus capability revocation).
#[test]
#[ignore]
fn s2b_control_events() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let mut s = setup(&host, &lan, PROFILE);
    let mut v = header(&s.r, "s2b");
    let settle = |r: &Router| {
        std::thread::sleep(Duration::from_secs(5));
        wait_router_drained(r, Duration::from_secs(120))
    };
    let a = settle(&s.r);
    s.net.kill("bob");
    // SIGKILL: the router notices only at the QUIC idle timeout.
    let deadline = Instant::now() + Duration::from_secs(60);
    while s.r.status().is_up("bob") {
        assert!(Instant::now() < deadline, "router never saw bob go");
        std::thread::sleep(Duration::from_millis(500));
    }
    let b = settle(&s.r);
    v["link_down"] = delta(&a, &b, Some(1));
    s.net.start("bob");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !s.r.status().is_up("bob") {
        assert!(Instant::now() < deadline, "bob never reconnected");
        std::thread::sleep(Duration::from_millis(500));
    }
    let c = settle(&s.r);
    v["link_up"] = delta(&b, &c, Some(1));
    let tag2 = s
        .net
        .cli(&["chat", "create", &s.net.dir("alice"), "second"])
        .line();
    let offer = s
        .net
        .cli(&["chat", "offer", &s.net.dir("alice"), &tag2])
        .line();
    s.net.accept(&s.net.dir("bob"), &offer).line();
    let mut want = vec![s.net.id("alice"), s.net.id("bob")];
    want.sort();
    s.net.sync_until("alice", "bob in second", |n| {
        n.roster("alice", &tag2) == want
    });
    s.net
        .sync_until("bob", "bob in second", |n| n.roster("bob", &tag2) == want);
    let d = settle(&s.r);
    v["conversation_join"] = delta(&c, &d, Some(1));
    s.net
        .cli(&[
            "chat",
            "remove",
            &s.net.dir("alice"),
            &tag2,
            &s.net.id("bob"),
        ])
        .line();
    let e = settle(&s.r);
    v["member_removal"] = delta(&d, &e, Some(1));
    v["revocations_applied"] = json!(e.metrics.revocations_applied);
    v["router"] = snapshot(&s.r);
    save("s2b", s.r.storage, &v);
}

// ---------------------------------------------------------------- S2c

/// One idle hour (`R3_IDLE_S`) with default timers.
#[test]
#[ignore]
fn s2c_idle_hour() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let s = setup(&host, &lan, PROFILE);
    let secs = env_u64("R3_IDLE_S", 3600);
    // Some retained state, as a router would have.
    let (_warm, _) = forward_batch(&s, 50, 200, "warm-", None);
    std::thread::sleep(Duration::from_secs(5));
    let a = s.r.status();
    let p0 = s.r.proc();
    let mut samples = Vec::new();
    let t0 = Instant::now();
    while t0.elapsed().as_secs() < secs {
        std::thread::sleep(Duration::from_secs(secs.min(300)));
        let st = s.r.status();
        samples.push(json!({ "t_s": t0.elapsed().as_secs(), "since_start": delta(&a, &st, None) }));
    }
    let b = s.r.status_with_rows();
    let p1 = s.r.proc();
    let mut v = header(&s.r, "s2c");
    v["seconds"] = json!(t0.elapsed().as_secs());
    v["idle"] = delta(&a, &b, None);
    v["cpu_ticks"] = json!(p1.cpu_ticks - p0.cpu_ticks);
    v["samples"] = json!(samples);
    v["router"] = snapshot(&s.r);
    save("s2c", s.r.storage, &v);
}

// ---------------------------------------------------------------- S3

/// Cost per forwarded message as the router's state grows: more neighbors
/// in the conversation, more conversations through it, more pending work.
#[test]
#[ignore]
fn s3_scaling_neighbors() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let s = setup(&host, &lan, PROFILE);
    let mut s = s;
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s3_neighbors");
    let steps: Vec<usize> = vec![1, 2, 4, 8];
    let mut points = Vec::new();
    let mut have = 1; // bob
    for k in steps {
        while have < k {
            let name = format!("e{have}");
            s.net.init(&name, false);
            s.net.start(&name);
            let t = s.r.cli(&format!("invite {}", router::DIR)).line();
            s.net.join(&s.net.dir(&name), &t).line();
            let offer = s
                .net
                .cli(&["chat", "offer", &s.net.dir("alice"), &s.tag])
                .line();
            s.net.accept(&s.net.dir(&name), &offer).line();
            let want = have + 2;
            let tag = s.tag.clone();
            s.net.sync_until("alice", "member added", |n| {
                n.roster("alice", &tag).len() == want
            });
            have += 1;
        }
        if guard.stop() {
            break;
        }
        let (mut d, _) = forward_batch(&s, 50, 200, &format!("n{k}-"), Some(&guard));
        d["neighbors_in_group"] = json!(k);
        d["router"] = snapshot(&s.r);
        points.push(d);
    }
    v["points"] = json!(points);
    v["guard"] = json!(guard.finish());
    save("s3_neighbors", s.r.storage, &v);
}

#[test]
#[ignore]
fn s3_scaling_groups() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let max = env_u64("R3_S3_GROUPS", 64);
    let profile = format!(
        "max_outbox 1048576\nmax_inbox 262144\nmax_trees {}\nmax_branches {}\n",
        max + 4,
        max + 4
    );
    let s = setup(&host, &lan, &profile);
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s3_groups");
    v["profile"] = json!(profile);
    let mut points = Vec::new();
    let mut groups = 1;
    for g in [1u64, 8, 32, 64].into_iter().filter(|g| *g <= max) {
        while groups < g {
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
        if guard.stop() {
            break;
        }
        std::thread::sleep(Duration::from_secs(3));
        let (mut d, _) = forward_batch(&s, 50, 200, &format!("g{g}-"), Some(&guard));
        d["groups"] = json!(g);
        d["trees"] = json!(s.r.status().trees);
        d["router"] = snapshot(&s.r);
        points.push(d);
    }
    v["points"] = json!(points);
    v["guard"] = json!(guard.finish());
    save("s3_groups", s.r.storage, &v);
}

/// Cost per accepted message while `P` messages wait at the router for
/// an offline bob.
#[test]
#[ignore]
fn s3_scaling_pending() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let mut s = setup(&host, &lan, PROFILE);
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s3_pending");
    s.net.kill("bob");
    std::thread::sleep(Duration::from_secs(3));
    let mut points = Vec::new();
    let mut all = Vec::new();
    let mut queued = 0;
    for p in [0usize, 100, 500, 1000, 2000] {
        while queued < p && !guard.stop() {
            let t = text(queued, 200, "q-");
            send(&s.net, "alice", &s.tag, &t);
            all.push(t);
            queued += 1;
        }
        // Let the router take what alice queued.
        std::thread::sleep(Duration::from_secs(5));
        let a = s.r.status();
        for i in 0..50 {
            if guard.stop() {
                break;
            }
            let t = text(i, 200, &format!("p{p}-"));
            send(&s.net, "alice", &s.tag, &t);
            all.push(t);
        }
        std::thread::sleep(Duration::from_secs(10));
        let b = s.r.status_with_rows();
        let n = b.hops.taken - a.hops.taken;
        let mut d = delta(&a, &b, Some(n));
        d["pending_target"] = json!(p);
        d["router_pending"] = json!(b.pending_outbox);
        d["router_trees"] = json!(b.trees);
        d["alice_pending"] = json!(s.net.client("alice").status().unwrap().pending_outbox);
        d["deferred_answers"] = json!(b.hops.answered);
        d["router"] = snapshot(&s.r);
        points.push(d);
        if guard.stop() {
            break;
        }
    }
    v["points"] = json!(points);
    s.net.start("bob");
    let t0 = Instant::now();
    let drain = Duration::from_secs(env_u64("R3_DRAIN_S", 1800));
    let (h, complete) = try_wait_history(&s.net, "bob", &s.tag, &all, drain);
    v["drain_s"] = json!(t0.elapsed().as_secs_f64());
    v["drain_complete"] = json!(complete);
    v["delivery"] = count_delivery(&h, &all);
    let st = s.r.status();
    v["router_after"] =
        json!({ "pending": st.pending_outbox, "trees": st.trees, "answered": st.hops.answered });
    v["guard"] = json!(guard.finish());
    save("s3_pending", s.r.storage, &v);
    assert!(complete, "not everything delivered: {}", v["delivery"]);
}

// ---------------------------------------------------------------- S4

/// bob offline for `R3_OUTAGE_S` while alice sends `R3_OUTAGE_PER_MIN`
/// messages a minute; the router is rebooted with the backlog; then bob
/// returns and everything is delivered once.
#[test]
#[ignore]
fn s4_prolonged_outage() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let mut s = setup(&host, &lan, PROFILE);
    let guard = Guard::start(&s.r);
    let secs = env_u64("R3_OUTAGE_S", 3600);
    let per_min = env_u64("R3_OUTAGE_PER_MIN", 30);
    let mut v = header(&s.r, "s4");
    v["outage_s"] = json!(secs);
    v["per_min"] = json!(per_min);
    s.net.kill("bob");
    let a = s.r.status();
    let t0 = Instant::now();
    let gap = Duration::from_secs_f64(60.0 / per_min as f64);
    let mut sent = Vec::new();
    let mut samples = Vec::new();
    let mut next_sample = Duration::ZERO;
    while t0.elapsed().as_secs() < secs {
        if guard.stop() {
            v["stopped_by_guard_at_s"] = json!(t0.elapsed().as_secs());
            break;
        }
        let t = text(sent.len(), 200, "o-");
        send(&s.net, "alice", &s.tag, &t);
        sent.push(t);
        if t0.elapsed() >= next_sample {
            let st = s.r.status();
            let alice = s.net.client("alice").status().unwrap();
            samples.push(json!({
                "t_s": t0.elapsed().as_secs(),
                "sent": sent.len(),
                "router_pending": st.pending_outbox,
                "alice_pending": alice.pending_outbox,
                "answered": st.hops.answered,
                "since_start": delta(&a, &st, None),
                "router": snapshot(&s.r),
            }));
            next_sample += Duration::from_secs(60);
        }
        std::thread::sleep(gap);
    }
    v["samples"] = json!(samples);
    let before_reboot = s.r.status();
    v["before_reboot"] = json!({
        "router_pending": before_reboot.pending_outbox,
        "alice_pending": s.net.client("alice").status().unwrap().pending_outbox,
        "router": snapshot(&s.r),
    });
    // Reboot with the backlog.
    let t1 = Instant::now();
    s.r.reboot(Duration::from_secs(300));
    let operator_step = s.r.after_reboot();
    s.r.wait_ready(Duration::from_secs(300));
    let up = s.r.status();
    v["after_reboot"] = json!({
        "ready_s": t1.elapsed().as_secs_f64(),
        "operator_step": operator_step,
        "router_pending": up.pending_outbox,
        "seen": up.seen,
        "trees": up.trees,
        "readiness": up.readiness,
    });
    // bob returns.
    s.net.start("bob");
    let t2 = Instant::now();
    let h = wait_history(&s.net, "bob", &s.tag, &sent, Duration::from_secs(3600));
    v["drain_s"] = json!(t2.elapsed().as_secs_f64());
    v["delivery"] = check_delivery(&h, &sent);
    v["guard"] = json!(guard.finish());
    v["router"] = snapshot(&s.r);
    save("s4", s.r.storage, &v);
}

// ---------------------------------------------------------------- S5

/// One storage configuration's side of the flash/volatile comparison:
/// throughput, the 2 MB cap, and what a restart and a reboot keep.
#[test]
#[ignore]
fn s5_storage_comparison() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    // 2 MB of storage cap: the outbox quota to bob, plus the inbox quota.
    let profile = "max_outbox 1835008\nmax_inbox 262144\nmax_trees 8\nmax_branches 8\n";
    let mut s = setup(&host, &lan, profile);
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s5");
    v["profile"] = json!(profile);
    // Throughput: alice sends as fast as the CLI allows; the router's rate
    // is what it forwards per second until drained.
    let n = env_u64("R3_S5_BURST", 300) as usize;
    let (burst, _) = forward_batch(&s, n, 200, "burst-", Some(&guard));
    let msgs_s = n as f64 / burst["elapsed_s"].as_f64().unwrap();
    v["burst"] = burst;
    v["burst_msgs_per_s"] = json!(msgs_s);
    // Retained before the cap: bob offline, alice sends until the router
    // pushes back (it answers "next hop full" and alice keeps the rest).
    s.net.kill("bob");
    std::thread::sleep(Duration::from_secs(2));
    let a = s.r.status();
    let mut sent = Vec::new();
    let limit = env_u64("R3_S5_MAX", 8000) as usize;
    let mut pushed_back_at = None;
    while sent.len() < limit && !guard.stop() {
        let t = text(sent.len(), 200, "cap-");
        send(&s.net, "alice", &s.tag, &t);
        sent.push(t);
        if sent.len() % 50 == 0 {
            let st = s.r.status();
            if st.hops.answered.get("next_hop_full").copied().unwrap_or(0) > 0 {
                pushed_back_at = Some((sent.len(), st.pending_outbox));
                break;
            }
        }
    }
    std::thread::sleep(Duration::from_secs(10));
    let b = s.r.status_with_rows();
    let alice = s.net.client("alice").status().unwrap();
    v["cap"] = json!({
        "sent": sent.len(),
        "pushed_back_at": pushed_back_at,
        "router_pending": b.pending_outbox,
        "alice_pending": alice.pending_outbox,
        "answered": b.hops.answered,
        "storage": delta(&a, &b, None),
        "router": snapshot(&s.r),
    });
    // What survives a daemon restart, then a reboot.
    let survive = |r: &Router, st: &Status| {
        json!({
            "pending_outbox": st.pending_outbox,
            "seen": st.seen,
            "trees": st.trees,
            "links_up": st.links_up,
            "db_file": st.storage.db_bytes,
            "readiness": st.readiness,
            "files": r.ssh(&format!("ls -la {} 2>&1", r.storage.db_dir())),
        })
    };
    v["before"] = survive(&s.r, &b);
    s.r.restart();
    s.r.wait_ready(Duration::from_secs(60));
    std::thread::sleep(Duration::from_secs(10));
    v["after_restart"] = survive(&s.r, &s.r.status());
    let t0 = Instant::now();
    s.r.reboot(Duration::from_secs(300));
    let mut operator_step = false;
    if s.r.storage != Storage::Flash {
        // The configured directory is gone: the daemon refuses to start
        // until it exists again (no silent fallback). Show that, then do
        // the operator step.
        std::thread::sleep(Duration::from_secs(20));
        v["boot_without_db_dir"] = json!({
            "answering": s.r.try_status().is_some(),
            "log": s.r.log().lines().rev().take(5).map(str::to_owned).collect::<Vec<_>>(),
        });
        operator_step = s.r.after_reboot();
    }
    s.r.wait_ready(Duration::from_secs(300));
    std::thread::sleep(Duration::from_secs(15));
    let mut after = survive(&s.r, &s.r.status());
    after["ready_s"] = json!(t0.elapsed().as_secs_f64());
    after["operator_step"] = json!(operator_step);
    v["after_reboot"] = after;
    // bob returns: is everything delivered once?
    s.net.start("bob");
    let t1 = Instant::now();
    let deadline = Duration::from_secs(env_u64("R3_S5_DRAIN_S", 900));
    let mut history = Vec::new();
    while t1.elapsed() < deadline {
        let _ = s.net.cli(&["chat", "sync", &s.net.dir("bob")]);
        history = s
            .net
            .history("bob", &s.tag)
            .into_iter()
            .map(|x| x.1)
            .collect();
        if sent.iter().all(|t| history.contains(t)) {
            break;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    let got: BTreeSet<&String> = history.iter().filter(|t| t.starts_with("cap-")).collect();
    let dups = history.iter().filter(|t| t.starts_with("cap-")).count() - got.len();
    v["recovery"] = json!({
        "sent": sent.len(),
        "delivered": got.len(),
        "duplicates": dups,
        "seconds": t1.elapsed().as_secs_f64(),
        "router": survive(&s.r, &s.r.status()),
    });
    v["guard"] = json!(guard.finish());
    save("s5", s.r.storage, &v);
}

// ---------------------------------------------------------------- S6

/// R3.2 F: does group commit scale with concurrent inputs? Hop delivery is
/// stop-and-wait per link (one attempt in flight), so a single sender
/// never gives the router two steps to batch. Here `R3_S6_SENDERS` laptop
/// nodes (default 4), each with its own link into the router, are members
/// of the conversation; for each count in `R3_S6_COUNTS` (default 1,2,4)
/// that many of them send `R3_S6_MSGS` messages each (default 100, 200 B)
/// as fast as they can, at once. bob must get every one exactly once.
/// Per count: throughput, the router's batch pipeline (steps per batch,
/// apply-to-durable lag: how long a reply waits at the router), loop lag,
/// timer lateness (a 50 ms probe), bytes per message, CPU and RSS.
#[test]
#[ignore]
fn s6_concurrent_senders() {
    let Some((host, lan)) = router_or_skip() else {
        return;
    };
    let profile = format!("{PROFILE}timer_probe 50\n");
    let mut s = setup(&host, &lan, &profile);
    let senders = env_u64("R3_S6_SENDERS", 4) as usize;
    let names: Vec<String> = (1..=senders).map(|i| format!("s{i}")).collect();
    for name in &names {
        s.net.init(name, false);
        s.net.start(name);
        let t = s.r.cli(&format!("invite {}", router::DIR)).line();
        s.net.join(&s.net.dir(name), &t).line();
        let offer = s
            .net
            .cli(&["chat", "offer", &s.net.dir("alice"), &s.tag])
            .line();
        s.net.accept(&s.net.dir(name), &offer).line();
        // The admin's chat app turns the Knock into a commit when it syncs.
        let id = s.net.id(name);
        s.net.sync_until("alice", "sender added", |n| {
            n.roster("alice", &s.tag).contains(&id)
        });
    }
    let want = {
        let mut v: Vec<String> = ["alice", "bob"]
            .iter()
            .map(|n| s.net.id(n))
            .chain(names.iter().map(|n| s.net.id(n)))
            .collect();
        v.sort();
        v
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    for who in std::iter::once("bob").chain(names.iter().map(String::as_str)) {
        loop {
            let _ = s.net.cli(&["chat", "sync", &s.net.dir(who)]);
            let have = s.net.roster(who, &s.tag);
            if have == want {
                break;
            }
            if Instant::now() >= deadline {
                let a = s.net.client("alice").status().unwrap();
                let w = s.net.client(who).status().unwrap();
                let r = s.r.status();
                panic!(
                    "{who}: roster {have:?}, want {want:?}; chat {:?}\n\
                     alice hops {:?} pending {:?} links {:?} metrics {:?}\n\
                     {who} hops {:?} links {:?} metrics {:?}\n\
                     router hops {:?} pending {:?} links {:?} metrics {:?}",
                    s.net.chat_status(who, &s.tag),
                    a.hops,
                    a.pending_by_kind,
                    a.links_up,
                    a.metrics,
                    w.hops,
                    w.links_up,
                    w.metrics,
                    r.hops,
                    r.pending_by_kind,
                    r.links_up,
                    r.metrics,
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    let guard = Guard::start(&s.r);
    let mut v = header(&s.r, "s6");
    v["senders"] = json!(senders);
    let counts: Vec<usize> = std::env::var("R3_S6_COUNTS")
        .unwrap_or_else(|_| "1,2,4".to_owned())
        .split(',')
        .map(|c| {
            c.trim()
                .parse()
                .expect("R3_S6_COUNTS: comma-separated counts")
        })
        .filter(|c| *c <= senders)
        .collect();
    let per_sender = env_u64("R3_S6_MSGS", 100) as usize;
    let mut points = Vec::new();
    let mut checks = Vec::new();
    for (k, count) in counts.iter().enumerate() {
        if guard.stop() {
            break;
        }
        let before = s.r.status();
        let cpu0 = s.r.proc();
        let t0 = Instant::now();
        let sent: Vec<String> = std::thread::scope(|sc| {
            let hs: Vec<_> = names[..*count]
                .iter()
                .map(|name| {
                    let (net, tag, guard) = (&s.net, &s.tag, &guard);
                    sc.spawn(move || {
                        let mut out = Vec::new();
                        for i in 0..per_sender {
                            if guard.stop() {
                                break;
                            }
                            let t = text(i, 200, &format!("s6c{k}{name}-"));
                            send(net, name, tag, &t);
                            out.push(t);
                        }
                        out
                    })
                })
                .collect();
            hs.into_iter()
                .flat_map(|h| h.join().expect("sender thread"))
                .collect()
        });
        let send_s = t0.elapsed().as_secs_f64();
        let (history, all) =
            try_wait_history(&s.net, "bob", &s.tag, &sent, Duration::from_secs(1200));
        let delivered_s = t0.elapsed().as_secs_f64();
        let after = wait_router_drained(&s.r, Duration::from_secs(300));
        let cpu1 = s.r.proc();
        let n = sent.len() as f64;
        let mut d = delta(&before, &after, Some(sent.len() as u64));
        let diff =
            |a: &[u64], b: &[u64]| -> Vec<u64> { b.iter().zip(a).map(|(b, a)| b - a).collect() };
        d["senders"] = json!(count);
        d["send_s"] = json!(send_s);
        d["delivered_s"] = json!(delivered_s);
        d["throughput_per_s"] = json!(n / delivered_s);
        d["cpu_ticks"] = json!(cpu1.cpu_ticks.saturating_sub(cpu0.cpu_ticks));
        d["cpu_ticks_per_msg"] = json!(cpu1.cpu_ticks.saturating_sub(cpu0.cpu_ticks) as f64 / n);
        d["rss_kb"] = json!(cpu1.rss_kb);
        d["hwm_kb"] = json!(cpu1.hwm_kb);
        d["timer_lateness_histogram"] = json!(diff(
            &before.storage.pipeline.timer_lateness,
            &after.storage.pipeline.timer_lateness
        ));
        d["loop_lag_histogram"] = json!(diff(
            &before.storage.pipeline.loop_lag,
            &after.storage.pipeline.loop_lag
        ));
        d["delivery"] = count_delivery(&history, &sent);
        d["all_delivered"] = json!(all);
        points.push(d);
        checks.push((history, sent));
    }
    v["points"] = json!(points);
    v["guard"] = json!(guard.finish());
    v["router"] = snapshot(&s.r);
    save("s6", s.r.storage, &v);
    for (history, sent) in &checks {
        let sent_set: BTreeSet<&str> = sent.iter().map(String::as_str).collect();
        let got: Vec<&str> = history
            .iter()
            .map(String::as_str)
            .filter(|t| sent_set.contains(t))
            .collect();
        let unique: BTreeSet<&str> = got.iter().copied().collect();
        assert_eq!(unique.len(), sent.len(), "missing messages");
        assert_eq!(got.len(), sent.len(), "duplicated messages");
    }
}
