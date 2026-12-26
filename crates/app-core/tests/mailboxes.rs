//! End-to-end `app_core` mutable group mailbox tests: `Conversation.mailboxes`,
//! `set_group_mailboxes` (add, reorder, remove, clear, 8-mailbox cap, validation,
//! `changes()` ticks), open admission, and `refresh_group_mailboxes`.

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_node(dir: &str) -> Kill {
    Kill(
        Command::new(node_bin())
            .args(["run", dir])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn home_mailbox_groups(home: &std::path::Path) -> u64 {
    let mut c = Client::connect(&home.join("app.sock"), "node").unwrap();
    c.status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get("mailbox_groups")
        .copied()
        .unwrap_or(0)
}

#[test]
fn app_core_set_and_refresh_group_mailboxes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let h = home.to_str().unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let listen = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let enroll = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let home_id = cli(&[
        "init",
        h,
        "--listen",
        &listen,
        "--enroll",
        &enroll,
        "--name",
        "home",
        "--origination",
    ]);
    let mut conf = std::fs::read_to_string(home.join("node.conf")).unwrap();
    conf += "mailbox 16777216\nrefresh 2\n";
    std::fs::write(home.join("node.conf"), &conf).unwrap();

    let home_proc = spawn_node(h);
    Client::wait(&home.join("app.sock"), "node", Duration::from_secs(20)).unwrap();

    // Start embedded phone node and enroll against `home`.
    let phone = tmp.path().join("phone");
    let me = app_core::start(phone.to_str().unwrap(), "phone").unwrap();
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticks_bg = Arc::clone(&ticks);
    app_core::on_change(move || {
        ticks_bg.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();

    let tok = cli(&["invite", h]);
    app_core::join(&tok).unwrap();

    // Create a group: starts with the issuer as its sole mailbox.
    let conv_id = app_core::create("Mailboxes").unwrap();
    let conv = || {
        app_core::conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == conv_id)
            .expect("conversation exists")
    };
    let c = conv();
    assert!(c.has_mailbox);
    assert_eq!(c.mailboxes, vec![home_id.clone()]);
    // Open admission: home immediately starts serving the new group with no
    // `mailbox_allow` configuration and confirms via JoinAck without any message send.
    wait_until("home serving newly created group", || {
        home_mailbox_groups(&home) == 1
    });
    wait_until(
        "home confirmed via JoinAck without sending a message",
        || conv().unconfirmed_mailboxes.is_empty(),
    );

    // Validation errors: invalid hex, self, duplicates, >8, unknown conv.
    assert!(app_core::set_group_mailboxes(&conv_id, vec!["not-hex".into()]).is_err());
    assert!(app_core::set_group_mailboxes(&conv_id, vec![me.id.clone()]).is_err());
    assert!(
        app_core::set_group_mailboxes(&conv_id, vec![home_id.clone(), home_id.clone()]).is_err()
    );
    let nine: Vec<String> = (1..=9u8).map(|i| format!("{i:02x}").repeat(16)).collect();
    assert!(app_core::set_group_mailboxes(&conv_id, nine).is_err());
    assert!(app_core::set_group_mailboxes(&"ff".repeat(16), vec![]).is_err());
    assert!(app_core::refresh_group_mailboxes(&"ff".repeat(16)).is_err());

    // Valid boundary: 8 distinct mailboxes succeed and emit a change tick.
    let before = ticks.load(Ordering::Relaxed);
    let eight: Vec<String> = (1..=8u8).map(|i| format!("{i:02x}").repeat(16)).collect();
    app_core::set_group_mailboxes(&conv_id, eight.clone()).unwrap();
    assert_eq!(conv().mailboxes, eight);
    wait_until("changes tick after set_group_mailboxes", || {
        ticks.load(Ordering::Relaxed) > before
    });

    // Add a secondary mailbox (with uppercase + surrounding spaces to verify trimming/parsing),
    // then reorder, then clear.
    let mb2 = "b2".repeat(16);
    let mb2_padded = format!("  {}  ", mb2.to_uppercase());
    app_core::set_group_mailboxes(&conv_id, vec![home_id.clone(), mb2_padded]).unwrap();
    let c = conv();
    assert!(c.has_mailbox);
    assert_eq!(c.mailboxes, vec![home_id.clone(), mb2.clone()]);

    app_core::set_group_mailboxes(&conv_id, vec![mb2.clone(), home_id.clone()]).unwrap();
    assert_eq!(conv().mailboxes, vec![mb2.clone(), home_id.clone()]);

    // Clear all mailboxes (off-grid mode) and confirm home drops the group.
    app_core::set_group_mailboxes(&conv_id, vec![]).unwrap();
    let c = conv();
    assert!(!c.has_mailbox);
    assert!(c.mailboxes.is_empty());
    wait_until("home dropped group after clear", || {
        home_mailbox_groups(&home) == 0
    });

    // Re-add `home_id`: admitted immediately at a bumped capability version and
    // confirmed via JoinAck(v2) without sending a message.
    app_core::set_group_mailboxes(&conv_id, vec![home_id.clone()]).unwrap();
    let c = conv();
    assert!(c.has_mailbox);
    assert_eq!(c.mailboxes, vec![home_id.clone()]);
    wait_until("home serving group after re-add", || {
        home_mailbox_groups(&home) == 1
    });
    wait_until("home mailbox confirmed after re-add via JoinAck", || {
        conv().unconfirmed_mailboxes.is_empty()
    });

    // Explicit refresh_group_mailboxes re-sends Join and emits a change tick.
    let ticks_before_refresh = ticks.load(Ordering::Relaxed);
    app_core::refresh_group_mailboxes(&conv_id).unwrap();
    wait_until("changes tick after refresh_group_mailboxes", || {
        ticks.load(Ordering::Relaxed) > ticks_before_refresh
    });
    assert_eq!(home_mailbox_groups(&home), 1);

    // dismiss_mailbox_full_notices succeeds on an admin conversation and
    // rejects unknown conversation tags.
    assert!(conv().full_refused_mailboxes.is_empty());
    app_core::dismiss_mailbox_full_notices(&conv_id).unwrap();
    assert!(app_core::dismiss_mailbox_full_notices(&"ff".repeat(16)).is_err());

    // Fast pending-message retry on JoinAck: create a second chat and send a
    // message while `home` is offline so the message misses the mailbox and
    // starts with the full 10-minute default `msg_ttl_s`. When `home` returns
    // and answers `Join` with `JoinAck`, the admin confirms `home` and shortens
    // the pending deadline to ~2s so the message settles as `Stored` in seconds
    // rather than waiting 10 minutes.
    drop(home_proc);
    wait_until("phone link to home dropped", || {
        app_core::status().unwrap().links_up.is_empty()
    });
    let conv2_id = app_core::create("FastRetry").unwrap();
    let conv2 = || {
        app_core::conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == conv2_id)
            .expect("conv2 exists")
    };
    assert_eq!(conv2().unconfirmed_mailboxes, vec![home_id.clone()]);
    app_core::send(&conv2_id, "raced with join").unwrap();
    wait_until("message pending while home offline", || {
        app_core::history(&conv2_id)
            .unwrap()
            .iter()
            .any(|m| m.text == "raced with join" && m.delivery.as_deref() == Some("pending"))
    });

    let home_proc = spawn_node(h);
    Client::wait(&home.join("app.sock"), "node", Duration::from_secs(20)).unwrap();
    wait_until("home confirmed on conv2 via JoinAck", || {
        conv2().unconfirmed_mailboxes.is_empty()
    });
    assert_eq!(conv2().mailboxes, vec![home_id.clone()]);
    assert!(conv2().full_refused_mailboxes.is_empty());
    wait_until(
        "raced message settled as Stored via fast JoinAck retry",
        || {
            app_core::history(&conv2_id)
                .unwrap()
                .iter()
                .any(|m| m.text == "raced with join" && m.delivery.as_deref() == Some("stored"))
        },
    );

    drop(home_proc);
    app_core::stop().unwrap();
}
