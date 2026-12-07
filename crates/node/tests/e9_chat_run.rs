//! E9: `node chat run` answers a knock and handles messages with no
//! `chat` command run on its side, while other `chat` verbs still work.

#[path = "common/cli.rs"]
mod cli;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cli::Net;

/// `node chat run <dir>`, its output to `out`; killed on drop.
struct ChatRun(Child);

impl ChatRun {
    fn start(dir: &str, out: &std::path::Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_node"))
            .args(["chat", "run", dir])
            .stdout(std::fs::File::create(out).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        Self(child)
    }
}

impl Drop for ChatRun {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait (without syncing anyone) until `f` holds.
fn wait_until(n: &Net, what: &str, mut f: impl FnMut(&Net) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f(n) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn chat_run_answers_a_knock_without_a_command() {
    let mut n = Net::new();
    n.init("home", true);
    n.init("bob", false);
    n.start("home");
    n.start("bob");
    let (home, bob) = (n.dir("home"), n.dir("bob"));
    let token = n.cli(&["invite", &home]).line();
    n.join(&bob, &token).line();
    let tag = n.cli(&["chat", "create", &home, "room"]).line();

    let out = n.nodes["home"].dir.join("chat-run.out");
    let mut run = ChatRun::start(&home, &out);

    // Home's verbs wait for a pass to finish, not for `run` to end
    // (`chat send` below is sure to overlap the loop).
    let offer = n.cli(&["chat", "offer", &home, &tag]).line();
    n.accept(&bob, &offer).line();
    let want = {
        let mut v = vec![n.id("home"), n.id("bob")];
        v.sort();
        v
    };
    // Only bob syncs: home's `run` must answer the knock.
    n.sync_until("bob", "bob welcomed", |n| n.roster("bob", &tag) == want);
    wait_until(&n, "home's roster", |n| n.roster("home", &tag) == want);

    n.send(&bob, &tag, "hello home").line();
    n.sync_until("bob", "home's message received", |n| {
        n.history("home", &tag).len() == 1
    });
    n.send(&home, &tag, "hi bob").line();
    n.sync_until("bob", "home's reply", |n| n.history("bob", &tag).len() == 2);
    // Home's `run` takes bob's ack.
    n.sync_until("bob", "bob's ack at home", |n| {
        n.delivery("home", &tag) == ["received", "delivered"]
    });
    let want = vec![
        (n.id("bob"), "hello home".to_owned()),
        (n.id("home"), "hi bob".to_owned()),
    ];
    assert_eq!(n.history("home", &tag), want);
    assert_eq!(n.history("bob", &tag), want);

    assert!(
        run.0.try_wait().unwrap().is_none(),
        "`chat run` exited by itself"
    );
    drop(run);
    // A line only for a pass that did something: quiet when idle.
    let printed = std::fs::read_to_string(&out).unwrap();
    assert!(
        printed.lines().any(|l| l.starts_with("processed ")),
        "{printed}"
    );
    assert!(
        !printed.contains("processed 0 duplicates 0 dropped 0"),
        "{printed}"
    );
}

#[test]
fn chat_run_fails_fast_on_a_bad_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing");
    let o = Command::new(env!("CARGO_BIN_EXE_node"))
        .args(["chat", "run", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(!missing.exists(), "`chat run` created the directory");
}
