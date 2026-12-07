//! R4: link loss, node restarts and reconnects.

mod common;

use std::time::{Duration, Instant};

use common::{Cluster, drain, expect, status};
use mesh_core::msg::Right;

fn line() -> Cluster {
    Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol"],
        // (a, b): b dials a. ra dials both its neighbors, so its peer
        // lines name rb (the tests below edit them).
        &[
            ("alice", "ra"),
            ("rb", "ra"),
            ("rb", "bob"),
            ("rb", "carol"),
        ],
        "cachedref",
    )
}

fn setup(c: &Cluster, publishers: &[&str]) {
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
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
    for p in publishers {
        c.client(p)
            .grant_publish(c.cap(p, Right::Publish, 1))
            .unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
}

#[test]
fn relay_outage_past_idle_timeout_recovers_messages() {
    let mut c = line();
    c.start_all();
    setup(&c, &["alice"]);
    let tag = c.tag();
    c.client("alice").send(tag, b"m0".to_vec()).unwrap();
    expect(&c, "bob", &[b"m0"], Duration::from_secs(20));
    expect(&c, "carol", &[b"m0"], Duration::from_secs(20));

    // rb goes away for longer than the QUIC idle timeout (8 s).
    c.kill("rb");
    std::thread::sleep(Duration::from_secs(10));
    c.client("alice").send(tag, b"m1".to_vec()).unwrap();
    c.client("alice").send(tag, b"m2".to_vec()).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    c.start("rb");
    for n in ["bob", "carol"] {
        expect(&c, n, &[b"m1", b"m2"], Duration::from_secs(60));
        assert!(
            drain(&c, n, Duration::from_secs(2)).is_empty(),
            "{n}: nothing extra"
        );
    }
}

#[test]
fn ids_and_dedup_survive_restart() {
    let mut c = line();
    c.start_all();
    setup(&c, &["alice"]);
    let tag = c.tag();
    let a = c.client("alice").send(tag, b"before".to_vec()).unwrap();
    expect(&c, "bob", &[b"before"], Duration::from_secs(20));
    // Restart every node (SIGKILL): nothing is redelivered, and new ids
    // never collide with old ones.
    for n in ["alice", "ra", "rb", "bob", "carol"] {
        c.kill(n);
    }
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let b = c.client("alice").send(tag, b"after".to_vec()).unwrap();
    assert_ne!(a, b, "message id reused after restart");
    expect(&c, "bob", &[b"after"], Duration::from_secs(30));
    assert!(
        drain(&c, "bob", Duration::from_secs(2)).is_empty(),
        "old message redelivered"
    );
    expect(&c, "carol", &[b"before", b"after"], Duration::from_secs(30));
}

#[test]
fn revocation_issued_while_relay_down_is_applied_when_it_returns() {
    let mut c = line();
    c.start_all();
    setup(&c, &["alice", "bob"]);
    let tag = c.tag();
    let bob_id = c.nodes[c.idx("bob")].id;
    c.client("bob").send(tag, b"bob ok".to_vec()).unwrap();
    expect(&c, "carol", &[b"bob ok"], Duration::from_secs(20));

    c.kill("rb");
    c.client("alice")
        .revoke(tag, bob_id, vec![Right::Publish], 1)
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    c.start("rb");
    c.wait_links(Duration::from_secs(20));
    std::thread::sleep(Duration::from_secs(3));
    c.client("bob").send(tag, b"bob revoked".to_vec()).unwrap();
    c.client("alice").send(tag, b"alice ok".to_vec()).unwrap();
    expect(&c, "carol", &[b"alice ok"], Duration::from_secs(30));
    assert!(
        drain(&c, "carol", Duration::from_secs(3)).is_empty(),
        "revoked publisher got through"
    );
}

#[test]
fn oversized_send_is_refused_and_leaves_no_state() {
    let mut c = line();
    c.start_all();
    setup(&c, &["alice"]);
    let tag = c.tag();
    let mut alice = c.client("alice");
    let before = alice.status().unwrap().metrics;
    // Encodable, but over the group data limit.
    let err = alice
        .send(tag, vec![0; node::daemon::MAX_GROUP_PAYLOAD + 1])
        .unwrap_err();
    assert!(format!("{err:#}").contains("payload over"), "{err:#}");
    assert_eq!(
        format!("{before:?}"),
        format!("{:?}", alice.status().unwrap().metrics),
        "a refused send leaves no state"
    );
    alice.send(tag, b"fits".to_vec()).unwrap();
    expect(&c, "bob", &[b"fits"], Duration::from_secs(20));
    assert_eq!(
        alice.status().unwrap().pending_outbox,
        0,
        "nothing stuck in the outbox"
    );
}

/// ra holding data owed to rb on disk: rb is killed and alice publishes
/// before ra notices (the QUIC idle timeout), then ra is killed too.
/// Returns how many rows ra owes rb.
fn ra_owes_rb(c: &mut Cluster) -> usize {
    c.start_all();
    setup(c, &["alice"]);
    let tag = c.tag();
    c.client("alice").send(tag, b"m0".to_vec()).unwrap();
    expect(c, "bob", &[b"m0"], Duration::from_secs(20));
    expect(c, "carol", &[b"m0"], Duration::from_secs(20));
    c.kill("rb");
    c.client("alice").send(tag, b"m1".to_vec()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let owed = loop {
        if let Some(n) = status(c, "ra").pending_by_kind.get("rb/data") {
            break *n;
        }
        assert!(Instant::now() < deadline, "ra queued nothing for rb");
        std::thread::sleep(Duration::from_millis(50));
    };
    c.kill("ra");
    owed
}

/// Rewrite `name`'s config through `f` (its lines in, lines out).
fn edit_config(c: &Cluster, name: &str, f: impl FnOnce(Vec<String>) -> Vec<String>) {
    let path = &c.nodes[c.idx(name)].cfg_path;
    let lines = std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    std::fs::write(path, f(lines).join("\n") + "\n").unwrap();
}

fn node_cmd(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_node"))
        .args(args)
        .output()
        .unwrap()
}

/// Run `name` expecting startup to be refused; returns its error output.
fn refused(c: &Cluster, name: &str) -> String {
    let n = &c.nodes[c.idx(name)];
    let out = node_cmd(&["run", n.dir.to_str().unwrap(), n.cfg_path.to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(!out.status.success(), "{name} started: {err}");
    err
}

/// ra's restarted outbox still owes rb `owed` rows (rb is down), and they
/// reach bob and carol once rb is back.
fn owed_work_survives(c: &mut Cluster, owed: usize) {
    c.start("ra");
    assert_eq!(
        status(c, "ra").pending_by_kind.get("rb/data"),
        Some(&owed),
        "ra's work for rb kept, under rb's link"
    );
    c.start("rb");
    c.wait_links(Duration::from_secs(20));
    for n in ["bob", "carol"] {
        expect(c, n, &[b"m1"], Duration::from_secs(30));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while status(c, "ra").pending_by_kind.contains_key("rb/data") {
        assert!(Instant::now() < deadline, "ra's rows for rb never went");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn reordered_peers_keep_their_links_and_owed_work() {
    let mut c = line();
    let owed = ra_owes_rb(&mut c);
    // Links are named by (interface, peer): order doesn't matter.
    edit_config(&c, "ra", |lines| {
        let (mut peers, mut rest): (Vec<String>, Vec<String>) =
            lines.into_iter().partition(|l| l.starts_with("peer "));
        peers.reverse();
        rest.extend(peers);
        rest
    });
    owed_work_survives(&mut c, owed);
    let tag = c.tag();
    c.client("alice").send(tag, b"m2".to_vec()).unwrap();
    for n in ["bob", "carol"] {
        expect(&c, n, &[b"m2"], Duration::from_secs(20));
    }
}

#[test]
fn removing_a_peer_with_owed_work_is_refused() {
    let mut c = line();
    ra_owes_rb(&mut c);
    let rb = node::config::hex(&c.nodes[c.idx("rb")].id.0);
    // Its peer line (routes name rb by id, and may stay).
    edit_config(&c, "ra", |lines| {
        lines
            .into_iter()
            .filter(|l| !l.starts_with("peer rb "))
            .collect()
    });
    let err = refused(&c, "ra");
    assert!(
        err.contains("peers removed from the configuration still have work owed")
            && err.contains(&rb),
        "{err}"
    );
}

#[test]
fn renaming_an_interface_keeps_owed_work_without_a_migration() {
    let mut c = line();
    let owed = ra_owes_rb(&mut c);
    let iface = common::IFACE;
    edit_config(&c, "ra", |lines| {
        lines
            .into_iter()
            .map(|l| l.replace(&format!(" {iface} "), " wan "))
            .collect()
    });
    // What ra owes names rb, not the interface it was queued under, and
    // ra's peers are configured, not enrolled: no stored state names the
    // old interface, so there is nothing to migrate (and the command says
    // so).
    let n = &c.nodes[c.idx("ra")];
    let (dir, cfg) = (n.dir.to_str().unwrap(), n.cfg_path.to_str().unwrap());
    let out = node_cmd(&["rename-interface", dir, iface, "wan", cfg]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("nothing to rename"), "{err}");
    // ra starts under the new name and sends the work over it.
    owed_work_survives(&mut c, owed);
}

/// A link configured on both sides is a configuration error: each node
/// refuses the other's connection, says why, stops dialing, and the link
/// never comes up (spec/net.md, Connection).
#[test]
fn a_link_configured_on_both_sides_never_comes_up() {
    let mut c = Cluster::new(common::NODE_BIN, &["a", "b"], &[("a", "b")], "cachedref");
    // b dials a (the testkit's side); a gets a peer line for b as well.
    let b = &c.nodes[c.idx("b")];
    let line = format!(
        "peer b {} {} {}\n",
        node::config::hex(&b.id.0),
        common::IFACE,
        common::listen_of(&c, "b")
    );
    edit_config(&c, "a", |mut lines| {
        lines.push(line.trim_end().to_owned());
        lines
    });
    c.start_all();
    std::thread::sleep(Duration::from_secs(5));
    let attempts = |n: &str, p: &str| status(&c, n).readiness.peers[p].dial_attempts;
    let before = (attempts("a", "b"), attempts("b", "a"));
    std::thread::sleep(Duration::from_secs(5));
    for n in ["a", "b"] {
        let s = status(&c, n);
        assert!(s.links_up.is_empty(), "{n}: {:?}", s.links_up);
        assert_eq!(
            s.readiness.peers.values().map(|p| p.connects).sum::<u64>(),
            0,
            "{n}"
        );
        let log = std::fs::read_to_string(common::data_dir(&c, n).join("node.log")).unwrap();
        assert!(
            log.matches("configured on both sides").count() >= 2,
            "{n} says it refused and was refused:\n{log}"
        );
    }
    // Neither keeps dialing a link that can't come up.
    assert_eq!(before, (attempts("a", "b"), attempts("b", "a")));
}

/// An idle node sleeps until its next deadline instead of polling: with
/// nothing due, its loop wakes for hardly any timer in a few seconds
/// (every 200 ms when it polled, about 15 times in 3 s). Two nodes with
/// their link up, so each is idle with a neighbor, not only alone.
#[test]
fn an_idle_node_does_not_poll() {
    let mut c = Cluster::new(common::NODE_BIN, &["a", "b"], &[("a", "b")], "cachedref");
    c.start_all();
    common::wait_until("the link is up", Duration::from_secs(30), || {
        !status(&c, "a").links_up.is_empty()
    });
    // Startup's own work (announces, the first hellos) settles first.
    std::thread::sleep(Duration::from_secs(2));
    let wakeups = |n: &str| status(&c, n).storage.pipeline.loop_lag.iter().sum::<u64>();
    let before = [wakeups("a"), wakeups("b")];
    std::thread::sleep(Duration::from_secs(3));
    for (n, before) in ["a", "b"].into_iter().zip(before) {
        let woke = wakeups(n) - before;
        assert!(woke <= 3, "{n} woke for a deadline {woke} times in 3 s");
    }
}
