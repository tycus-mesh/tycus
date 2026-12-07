//! E3: a third member joins through a relay. The relay is enrolled on the
//! network only (it never runs `chat`); nobody configures a route.

#[path = "common/cli.rs"]
mod cli;

use cli::Net;

/// alice + bob (direct), r (a relay, invited by alice as a network admin),
/// carol (invited by r) who joins alice's conversation through an offer.
fn with_relay() -> (Net, String) {
    let mut n = Net::new();
    let tag = n.pair();
    n.init("r", false);
    n.init("carol", false);
    n.start("r");
    n.start("carol");
    let t = n.cli(&["invite", &n.dir("alice"), "--may-add"]).line();
    n.join(&n.dir("r"), &t).line();
    let t = n.cli(&["invite", &n.dir("r")]).line();
    n.join(&n.dir("carol"), &t).line();
    // The conversation offer is separate from network enrollment.
    let offer = n.cli(&["chat", "offer", &n.dir("alice"), &tag]).line();
    n.accept(&n.dir("carol"), &offer).line();
    let mut want = vec![n.id("alice"), n.id("bob"), n.id("carol")];
    want.sort();
    n.sync_until("alice", "carol added", |n| n.roster("alice", &tag) == want);
    n.sync_until("carol", "carol joined", |n| n.roster("carol", &tag) == want);
    n.sync_until("bob", "bob sees carol", |n| n.roster("bob", &tag) == want);
    (n, tag)
}

fn converse(n: &Net, tag: &str, round: &str) {
    for (who, other) in [("carol", "alice"), ("alice", "carol"), ("bob", "carol")] {
        let text = format!("{round}: {who}");
        n.send(&n.dir(who), tag, &text).line();
        n.sync_until(other, &text, |n| {
            n.history(other, tag).iter().any(|(_, t)| *t == text)
        });
    }
}

#[test]
fn third_member_through_a_relay() {
    let (mut n, tag) = with_relay();
    converse(&n, &tag, "first");
    // The relay holds no conversation state.
    assert!(
        !n.nodes["r"].dir.join("chat.db").exists(),
        "router ran the chat layer"
    );
    // The relay restarts: its neighbors send it their tables as its links
    // come up, and communication recovers with no configuration.
    n.kill("r");
    n.start("r");
    n.wait_up("r", "alice");
    n.wait_up("r", "carol");
    converse(&n, &tag, "after restart");
    // Everyone ends with all six messages, once each.
    for who in ["alice", "bob", "carol"] {
        n.sync_until(who, "all six", |n| n.history(who, &tag).len() >= 6);
        let h = n.history(who, &tag);
        let texts: std::collections::BTreeSet<&str> = h.iter().map(|x| x.1.as_str()).collect();
        assert_eq!((h.len(), texts.len()), (6, 6), "{who}: {h:?}");
    }
}

/// The group admin is not the origination node and sits two hops down the
/// invite tree; a joiner on another branch knocks first. Routes come from
/// every node's announce (spec/net.md, Routing), not from the admin having
/// spoken, and the inviter's link is no route by itself.
#[test]
fn admin_deep_in_the_invite_tree_is_reachable() {
    let mut n = Net::new();
    n.init("f", true);
    for x in ["r", "a", "b"] {
        n.init(x, false);
    }
    for x in ["f", "r", "a", "b"] {
        n.start(x);
    }
    let t = n.cli(&["invite", &n.dir("f"), "--may-add"]).line();
    n.join(&n.dir("r"), &t).line();
    let t = n.cli(&["invite", &n.dir("r")]).line();
    n.join(&n.dir("a"), &t).line();
    let t = n.cli(&["invite", &n.dir("f")]).line();
    n.join(&n.dir("b"), &t).line();
    // a (two hops below the origination node) runs the conversation; b, on another
    // branch, joins it.
    let tag = n.cli(&["chat", "create", &n.dir("a"), "deep"]).line();
    let offer = n.cli(&["chat", "offer", &n.dir("a"), &tag]).line();
    let mut want = vec![n.id("a"), n.id("b")];
    want.sort();
    // b may not have a's route yet when it first knocks (a send with no
    // route is refused); accept knocks again while still pending.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        n.accept(&n.dir("b"), &offer).line();
        n.cli(&["chat", "sync", &n.dir("a")]).line();
        n.cli(&["chat", "sync", &n.dir("b")]).line();
        if n.roster("b", &tag) == want {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "b never joined a's conversation"
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    n.send(&n.dir("b"), &tag, "from the other branch").line();
    n.sync_until("a", "b's message", |n| n.history("a", &tag).len() == 1);
    n.send(&n.dir("a"), &tag, "from deep down").line();
    n.sync_until("b", "a's message", |n| n.history("b", &tag).len() == 2);
    assert!(n.dropped("a").is_empty() && n.dropped("b").is_empty());
}
