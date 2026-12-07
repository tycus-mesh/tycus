//! E5: crashes during provisioning and messaging (needs
//! `--features test-failpoints`). Recovery is a plain rerun of the same
//! CLI command; every check ends with identical histories, in order, with
//! no gaps or duplicates.
#![cfg(feature = "test-failpoints")]

#[path = "common/cli.rs"]
mod cli;

use std::time::Duration;

use cli::Net;
use mesh_core::NodeId;
use node::config::unhex16;

fn crash(point: &str) -> [(&str, &str); 1] {
    [("NODE_CRASH_AT", point)]
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[test]
fn inviter_crash_after_recording_the_use_still_completes_enrollment() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.init("carol", false);
    n.start_env("alice", &crash("enroll_after_commit"));
    n.start("bob");
    n.start("carol");
    // The only invitation alice has issued.
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    let o = n.join(&n.dir("bob"), &token);
    assert!(!o.ok, "alice crashed before replying");
    assert!(
        n.wait_exit("alice", Duration::from_secs(10)),
        "alice hit the failpoint"
    );
    // On restart the listener reopens for the retry window; bob completes.
    n.start("alice");
    n.join(&n.dir("bob"), &token).line();
    n.wait_up("alice", "bob");
    // The used invitation never admits another key.
    let o = n.join(&n.dir("carol"), &token);
    assert!(!o.ok && o.stderr.contains("already used"), "{}", o.stderr);
}

#[test]
fn admin_crash_after_the_add_sends_the_saved_welcome() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.start("alice");
    n.start("bob");
    let tag = n.cli(&["chat", "create", &n.dir("alice"), "room"]).line();
    let token = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.join(&n.dir("bob"), &token).line();
    // alice processes bob's Knock and crashes right after committing the
    // add (Commit and Welcome saved, not yet sent)…
    let a = n.dir("alice");
    let o = n.cli_env(&["chat", "sync", &a], &crash("chat_sync_after_commit"));
    assert!(!o.ok, "crashed after the add");
    // …and again after sending the first action but before deleting it.
    let o = n.cli_env(&["chat", "sync", &a], &crash("chat_action_before_done"));
    assert!(!o.ok);
    let both = sorted(vec![n.id("alice"), n.id("bob")]);
    n.sync_until("alice", "drained", |n| n.roster("alice", &tag) == both);
    n.sync_until("bob", "joined from the saved welcome", |n| {
        n.roster("bob", &tag) == both
    });
    // The saved Welcome took effect; nothing was refused along the way.
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    assert!(n.dropped("alice").is_empty(), "{:?}", n.dropped("alice"));
    n.send(&a, &tag, "after the crashes").line();
    n.sync_until("bob", "message", |n| n.history("bob", &tag).len() == 1);
}

#[test]
fn joiner_crash_after_accept_reuses_its_knock() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.start("alice");
    n.start("bob");
    let tag = n.cli(&["chat", "create", &n.dir("alice"), "room"]).line();
    let token = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    let b = n.dir("bob");
    // bob enrolls, stores his KeyPackage and Knock, and dies before sending.
    let o = n.join_env(&b, &token, &crash("chat_accept_after_commit"));
    assert!(!o.ok, "bob crashed after accept");
    // Rerunning join (twice) reuses the stored Knock: one KeyPackage.
    n.join(&b, &token).line();
    n.join(&b, &token).line();
    let both = sorted(vec![n.id("alice"), n.id("bob")]);
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == both);
    // Repeat knocks carry the same KeyPackage and are answered (bob is
    // added once): nothing refused on either side.
    assert!(n.dropped("alice").is_empty(), "{:?}", n.dropped("alice"));
    // bob restarts (daemon too) before reading the Welcome; it still joins
    // with the key material stored at accept time.
    n.kill("bob");
    n.start("bob");
    n.sync_until("bob", "joined", |n| n.roster("bob", &tag) == both);
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    assert_eq!(n.roster("alice", &tag), both, "added once");
}

#[test]
fn messaging_survives_app_and_daemon_crashes() {
    let mut n = Net::new();
    let tag = n.pair();
    let (a, b) = (n.dir("alice"), n.dir("bob"));
    // The sender dies after handing a message to the daemon but before
    // recording that: the rerun must not send it twice.
    let o = n.cli_stdin(
        &["chat", "send", &a, &tag],
        "m1",
        &crash("chat_action_before_done"),
    );
    assert!(!o.ok);
    n.cli(&["chat", "sync", &a]).line(); // drains the outstanding action
    // The receiver dies after committing a message but before acking it.
    std::thread::sleep(Duration::from_secs(1));
    let o = n.cli_env(&["chat", "sync", &b], &crash("chat_sync_after_commit"));
    assert!(!o.ok);
    n.sync_until("bob", "m1", |n| n.history("bob", &tag).len() == 1);
    // Daemons die mid-conversation.
    n.kill("bob");
    n.send(&a, &tag, "m2").line();
    n.send(&a, &tag, "m3").line();
    n.start("bob");
    n.kill("alice");
    n.start("alice");
    n.send(&b, &tag, "m4").line();
    n.sync_until("bob", "m1..m3", |n| n.history("bob", &tag).len() == 4);
    n.sync_until("alice", "m4", |n| n.history("alice", &tag).len() == 4);
    let texts =
        |who: &str| -> Vec<String> { n.history(who, &tag).into_iter().map(|x| x.1).collect() };
    let mut want = vec!["m1", "m2", "m3", "m4"];
    want.sort();
    for who in ["alice", "bob"] {
        let mut got = texts(who);
        got.sort();
        assert_eq!(got, want, "{who}: no gaps, no duplicates");
    }
    // alice's own messages appear in the order she sent them, on both sides.
    let order =
        |who: &str| -> Vec<String> { texts(who).into_iter().filter(|t| t != "m4").collect() };
    assert_eq!(order("alice"), vec!["m1", "m2", "m3"]);
    assert_eq!(order("bob"), vec!["m1", "m2", "m3"]);
}

/// The app's send is answered only once its step is durable: alice's
/// daemon commits slowly and dies inside the batch holding the send, so
/// the daemon never answers it (the chat app keeps the action, as it does
/// any the daemon did not take) and nothing reached bob. Restarted, the
/// chat app's rerun replays the action with its idempotency key, and bob
/// sees the message once.
#[test]
fn an_app_send_is_answered_only_once_durable() {
    let mut n = Net::new();
    let tag = n.pair();
    let a = n.dir("alice");
    n.kill("alice");
    n.start_env(
        "alice",
        &[
            ("NODE_SLOW_COMMIT_MS", "1000"),
            ("NODE_CRASH_AT", "batch_before_commit:data"),
        ],
    );
    let _ = n.send(&a, &tag, "pending");
    assert!(
        n.wait_exit("alice", Duration::from_secs(30)),
        "alice did not reach the batch holding the send"
    );
    n.cli(&["chat", "sync", &n.dir("bob")]).line();
    assert!(n.history("bob", &tag).is_empty(), "sent before durable");
    n.start("alice");
    n.cli(&["chat", "sync", &a]).line(); // replays the outstanding action
    n.sync_until("bob", "pending", |n| n.history("bob", &tag).len() == 1);
    std::thread::sleep(Duration::from_secs(2));
    n.cli(&["chat", "sync", &n.dir("bob")]).line();
    let got: Vec<String> = n.history("bob", &tag).into_iter().map(|x| x.1).collect();
    assert_eq!(got, ["pending"], "once");
}

#[test]
fn unicast_is_bounded_in_size_not_rate_whatever_it_carries() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.start("alice");
    n.start("bob");
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &token).line();
    let bob = NodeId(unhex16(&n.id("bob")).unwrap());
    let mut c = n.client("alice");
    let knock = |len: usize| {
        let mut p = vec![1u8];
        p.resize(len, 0);
        p
    };
    assert!(c.send_to(bob, knock(64), None).is_ok());
    let e = c.send_to(bob, knock(20 * 1024), None).unwrap_err();
    assert!(format!("{e:#}").contains("too large"), "{e:#}");
    // The network doesn't read payloads: an App envelope sent by unicast
    // is carried like any other. The chat app refuses conversation traffic
    // that arrives that way (`chat::tests`, and `r11_opaque_payloads` for
    // the network side).
    let mut app = knock(64);
    app[0] = 4;
    assert!(c.send_to(bob, app, None).is_ok());
    // Unicast has no rate limit of its own (spec/delivery.md): a burst is
    // taken by bob as it comes, none of it deferred.
    let received = |c: &mut node::app::Client, what: &str| {
        c.status()
            .unwrap()
            .hops
            .received
            .get(what)
            .copied()
            .unwrap_or(0)
    };
    let before = received(&mut c, "accepted");
    for i in 0..40 {
        let r = c.send_to(bob, knock(64), None);
        assert!(r.is_ok(), "send {i} refused locally: {:#}", r.unwrap_err());
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let taken = received(&mut c, "accepted") - before;
        if taken >= 40 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bob took {taken} of 40"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(received(&mut c, "rate_limited"), 0);
}
