//! Regression test for A13: link and route transitions notify `app_core::on_change`
//! within a few hundred milliseconds instead of waiting for the 10 s `HEARTBEAT`.
//!
//! Needs the `node` binary: `NODE_BIN=<path>` (see `scripts/test-all.sh`).

use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use node::app::Client;

fn node_bin() -> String {
    std::env::var("NODE_BIN")
        .expect("NODE_BIN must name the node binary (see scripts/test-all.sh, integration)")
}

fn cli(args: &[&str]) -> String {
    let o = Command::new(node_bin()).args(args).output().unwrap();
    assert!(
        o.status.success(),
        "node {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

struct Kill(Option<Child>);

impl Kill {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    /// Gracefully stop the node (`SIGTERM`) so its QUIC endpoint sends
    /// `CONNECTION_CLOSE` immediately instead of waiting for an idle timeout.
    fn stop_gracefully(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = Command::new("kill")
                .args(["-TERM", &c.id().to_string()])
                .status();
            let _ = c.wait();
        }
    }
}

impl Drop for Kill {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[test]
fn link_up_and_down_notify_on_change_well_before_heartbeat() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = tmp.path().join("alice");
    let a = alice.to_str().unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let listen = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let enroll = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let alice_id = cli(&[
        "init",
        a,
        "--listen",
        &listen,
        "--enroll",
        &enroll,
        "--name",
        "alice",
        "--origination",
    ]);

    let mut alice_proc = Kill::new(
        Command::new(node_bin())
            .args(["run", a])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    Client::wait(&alice.join("app.sock"), "node", Duration::from_secs(20)).unwrap();
    let token = cli(&["invite", a]);

    // 1. Enroll bob once, wait for initial link up, then stop bob so we can
    //    test a clean restart (profile switch / app relaunch) with an existing
    //    enrollment and live server.
    let bob = tmp.path().join("bob");
    let bob_str = bob.to_str().unwrap();
    app_core::start(bob_str, "bob").unwrap();
    app_core::join(&token).unwrap();
    let wait_deadline = Instant::now() + Duration::from_secs(10);
    while app_core::status().unwrap().links_up.is_empty() {
        assert!(Instant::now() < wait_deadline, "initial link never came up");
        std::thread::sleep(Duration::from_millis(50));
    }
    app_core::stop().unwrap();

    // 2. Restart bob while alice is running and subscribe to `on_change`.
    //    `on_change` must fire within well under the 10 s HEARTBEAT and expose
    //    both `links_up` and `issuer_route`.
    let started_at = Instant::now();
    app_core::start(bob_str, "bob").unwrap();
    let (tx, rx) = mpsc::channel::<()>();
    app_core::on_change(move || {
        let _ = tx.send(());
    })
    .unwrap();

    let fast_budget = Duration::from_secs(3);
    let mut saw_up = false;
    let mut saw_tick = false;
    while started_at.elapsed() < fast_budget {
        let rem = fast_budget.saturating_sub(started_at.elapsed());
        if rx.recv_timeout(rem).is_err() {
            break;
        }
        saw_tick = true;
        let st = app_core::status().unwrap();
        if !st.links_up.is_empty() && st.issuer_route.as_deref() == Some(alice_id.as_str()) {
            saw_up = true;
            break;
        }
    }
    assert!(
        saw_tick && saw_up,
        "expected on_change to report link up + issuer_route within {fast_budget:?} (elapsed {:?}, status={:?})",
        started_at.elapsed(),
        app_core::status().unwrap(),
    );

    // 3. Let any startup burst settle, drain queued notifications, then stop
    //    alice cleanly. `on_change` must notify of the link drop well before
    //    the 10 s HEARTBEAT without any polling calls.
    std::thread::sleep(Duration::from_millis(400));
    while rx.try_recv().is_ok() {}

    let drop_at = Instant::now();
    alice_proc.stop_gracefully();

    let mut saw_down = false;
    while drop_at.elapsed() < fast_budget {
        let rem = fast_budget.saturating_sub(drop_at.elapsed());
        if rx.recv_timeout(rem).is_err() {
            break;
        }
        let st = app_core::status().unwrap();
        if st.links_up.is_empty() && st.issuer_route.is_none() {
            saw_down = true;
            break;
        }
    }
    assert!(
        saw_down,
        "expected on_change to report link down within {fast_budget:?} (elapsed {:?}, status={:?})",
        drop_at.elapsed(),
        app_core::status().unwrap(),
    );

    app_core::stop().unwrap();
}
