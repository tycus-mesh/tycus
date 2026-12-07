//! Writes a fixture of the current version for the next bump's step test
//! (results/migrations.md §4): the data directories of real daemons,
//! filled through the CLI with a scenario that touches every store,
//! dumped as text (`sqlite3 .dump`) with each node's key and
//! configuration. Run it on the build before the bump changes a stored
//! format, and commit its output with that bump:
//!
//! ```text
//! FIXTURE_OUT=<repo>/crates/node/tests/fixtures/state-<N> \
//!     cargo test -p node --test fixture_write -- --ignored
//! ```
//!
//! The scenario: alice is the origination node and the conversation's
//! admin, mbox its mailbox, bob a member who talked both ways, carol a
//! member removed from the conversation and then from the network, and
//! dave a member whose Welcome sits unread in his node's inbox. Test keys
//! only.

#[path = "common/cli.rs"]
mod cli;

use std::path::Path;
use std::time::{Duration, Instant};

use cli::Net;

fn rows(n: &Net, name: &str, table: &str) -> u64 {
    n.client(name)
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get(table)
        .copied()
        .unwrap_or(0)
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn sorted(n: &Net, names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(|x| n.id(x)).collect();
    v.sort();
    v
}

fn node_id(hex: &str) -> mesh_core::NodeId {
    let b: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    mesh_core::NodeId(b.try_into().unwrap())
}

fn dump(db: &Path, out: &Path) {
    let o = std::process::Command::new("sqlite3")
        .arg(db)
        .arg(".dump")
        .output()
        .expect("the sqlite3 shell");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::write(out, o.stdout).unwrap();
}

#[test]
#[ignore = "writes the fixture; run by hand against the build being frozen"]
fn write_fixture() {
    let out = std::path::PathBuf::from(std::env::var("FIXTURE_OUT").expect("FIXTURE_OUT"));
    let mut n = Net::new();
    n.init("alice", true);
    for x in ["mbox", "bob", "carol", "dave"] {
        n.init(x, false);
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob", "carol", "dave"] {
        n.start(x);
    }
    let t = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("mbox"), &t).line();
    n.wait_up("alice", "mbox");
    let tag = n
        .cli(&[
            "chat",
            "create",
            &n.dir("alice"),
            "room",
            "--mailboxes",
            &n.id("mbox"),
        ])
        .line();
    n.approve_mailbox_group("mbox", &tag, "alice");

    for (who, members) in [
        ("bob", &["alice", "bob"][..]),
        ("carol", &["alice", "bob", "carol"][..]),
    ] {
        let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
        n.sync_until("alice", "mbox serving the approved group", |n| {
            rows(n, "mbox", "mailbox_groups") == 1
        });
        n.join(&n.dir(who), &t).line();
        let want = sorted(&n, members);
        for m in members {
            n.sync_until(m, "added", |n| n.roster(m, &tag) == want);
        }
    }

    n.send(&n.dir("alice"), &tag, "a1").line();
    n.sync_until("bob", "a1", |n| n.history("bob", &tag).len() == 1);
    n.send(&n.dir("bob"), &tag, "b1").line();
    n.sync_until("alice", "b1", |n| n.history("alice", &tag).len() == 2);
    n.sync_until("alice", "stored", |n| {
        n.delivery("alice", &tag).first().map(String::as_str) == Some("stored")
    });

    // carol leaves the conversation (a group revocation), then the network.
    n.cli(&["chat", "remove", &n.dir("alice"), &tag, &n.id("carol")])
        .line();
    let two = sorted(&n, &["alice", "bob"]);
    n.sync_until("alice", "carol removed", |n| n.roster("alice", &tag) == two);
    n.sync_until("bob", "carol removed", |n| n.roster("bob", &tag) == two);
    let carol = node_id(&n.id("carol"));
    n.client("alice").revoke_node(carol).unwrap();
    for x in ["bob", "mbox"] {
        wait_until("the network revocation", || {
            n.client(x).status().unwrap().net_revoked.contains(&carol)
        });
    }
    n.kill("carol");

    // dave is welcomed, but his app never reads it.
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.join(&n.dir("dave"), &t).line();
    let three = sorted(&n, &["alice", "bob", "dave"]);
    n.sync_until("alice", "dave added", |n| n.roster("alice", &tag) == three);
    wait_until("dave's Welcome in his inbox", || {
        rows(&n, "dave", "inbox") == 1
    });

    n.send(&n.dir("alice"), &tag, "a2").line();
    n.sync_until("bob", "a2", |n| n.history("bob", &tag).len() == 3);
    std::thread::sleep(Duration::from_secs(2));

    for x in ["alice", "mbox", "bob", "carol", "dave"] {
        n.kill(x);
    }
    for x in ["alice", "mbox", "bob", "dave"] {
        let from = &n.nodes[x].dir;
        let to = out.join(x);
        std::fs::create_dir_all(&to).unwrap();
        for f in ["node.key", "node.conf"] {
            std::fs::copy(from.join(f), to.join(f)).unwrap();
        }
        dump(&from.join("node.db"), &to.join("node.sql"));
        if from.join("chat.db").exists() {
            dump(&from.join("chat.db"), &to.join("chat.sql"));
        }
        let files: Vec<String> = std::fs::read_dir(from)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        eprintln!("{x}: {files:?}");
    }
    std::fs::write(out.join("tag"), format!("{tag}\n")).unwrap();
}
