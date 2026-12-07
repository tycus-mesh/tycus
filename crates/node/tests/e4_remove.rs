//! E4: removal is both network authorization and MLS membership.

#[path = "common/cli.rs"]
mod cli;

use std::time::Duration;

use cli::Net;
use mesh_core::GroupTag;
use node::config::unhex16;

#[test]
fn removed_member_is_cut_off_at_both_layers() {
    let mut n = Net::new();
    let tag = n.pair();
    n.init("carol", false);
    n.start("carol");
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.join(&n.dir("carol"), &t).line();
    let mut three = vec![n.id("alice"), n.id("bob"), n.id("carol")];
    three.sort();
    n.sync_until("alice", "carol added", |n| n.roster("alice", &tag) == three);
    n.sync_until("carol", "carol joined", |n| {
        n.roster("carol", &tag) == three
    });
    n.sync_until("bob", "bob sees carol", |n| n.roster("bob", &tag) == three);

    n.cli(&["chat", "remove", &n.dir("alice"), &tag, &n.id("bob")])
        .line();
    // MLS: bob's app processes its removal and closes the conversation.
    n.sync_until("bob", "removal", |n| {
        n.chat_status("bob", &tag)
            .is_some_and(|s| s.contains("closed=true"))
    });
    assert!(!n.send(&n.dir("bob"), &tag, "still here?").ok);
    let mut two = vec![n.id("alice"), n.id("carol")];
    two.sort();
    n.sync_until("carol", "bob removed", |n| n.roster("carol", &tag) == two);

    // Network: bob's publishes are refused (raw, through his daemon), and
    // he no longer receives the group's traffic.
    std::thread::sleep(Duration::from_secs(2));
    let gt = GroupTag(unhex16(&tag).unwrap());
    let before = n.client("alice").status().unwrap().metrics;
    let _ = n.client("bob").send(gt, b"raw from bob".to_vec());
    // The root refuses it as revoked (bob's publish capability is void).
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let m = n.client("alice").status().unwrap().metrics;
        if m.revoked_rejections > before.revoked_rejections {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "bob's publish was not refused"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    n.send(&n.dir("alice"), &tag, "after removal").line();
    n.sync_until("carol", "alice's message", |n| {
        n.history("carol", &tag)
            .iter()
            .any(|(_, t)| t == "after removal")
    });
    assert!(n.dropped("carol").is_empty(), "{:?}", n.dropped("carol"));
    assert!(
        n.client("bob")
            .next(Duration::from_secs(3))
            .unwrap()
            .is_none(),
        "bob still receives the group"
    );
    assert!(
        !n.history("carol", &tag)
            .iter()
            .any(|(s, _)| *s == n.id("bob")),
        "bob's message got through"
    );

    // Re-adding bob with a fresh offer issues v2 capabilities (bypassing the
    // v1 revocation) and restores messaging in both directions.
    let offer = n.cli(&["chat", "offer", &n.dir("alice"), &tag]).line();
    n.accept(&n.dir("bob"), &offer).line();
    n.sync_until("alice", "bob re-added", |n| {
        n.roster("alice", &tag) == three
    });
    n.sync_until("bob", "bob rejoined", |n| {
        n.chat_status("bob", &tag)
            .is_some_and(|s| s.contains("closed=false"))
            && n.roster("bob", &tag) == three
    });
    n.sync_until("carol", "carol sees bob back", |n| {
        n.roster("carol", &tag) == three
    });
    n.send(&n.dir("bob"), &tag, "back with v2").line();
    n.sync_until("alice", "alice sees bob's v2 message", |n| {
        n.history("alice", &tag)
            .iter()
            .any(|(s, t)| *s == n.id("bob") && t == "back with v2")
    });
    n.sync_until("carol", "carol sees bob's v2 message", |n| {
        n.history("carol", &tag)
            .iter()
            .any(|(s, t)| *s == n.id("bob") && t == "back with v2")
    });
    n.send(&n.dir("alice"), &tag, "welcome back bob").line();
    n.sync_until("bob", "bob receives after re-add", |n| {
        n.history("bob", &tag)
            .iter()
            .any(|(s, t)| *s == n.id("alice") && t == "welcome back bob")
    });
    assert!(n.dropped("alice").is_empty(), "{:?}", n.dropped("alice"));
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    assert!(n.dropped("carol").is_empty(), "{:?}", n.dropped("carol"));
}

/// A member leaves by proposing its own removal; the admin commits it.
/// Another rejoins with a fresh KeyPackage and keeps conversing.
#[test]
fn a_member_leaves_and_another_rejoins() {
    let mut n = Net::new();
    let tag = n.pair();
    n.init("carol", false);
    n.start("carol");
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.join(&n.dir("carol"), &t).line();
    let mut three = vec![n.id("alice"), n.id("bob"), n.id("carol")];
    three.sort();
    for who in ["alice", "carol", "bob"] {
        n.sync_until(who, "three members", |n| n.roster(who, &tag) == three);
    }

    n.cli(&["chat", "leave", &n.dir("carol"), &tag]).line();
    assert!(
        n.chat_status("carol", &tag)
            .is_some_and(|s| s.contains("closed=false leaving=true"))
    );
    let mut two = vec![n.id("alice"), n.id("bob")];
    two.sort();
    n.sync_until("alice", "carol's removal", |n| {
        n.roster("alice", &tag) == two
    });
    // carol sees the commit removing her, closes and unsubscribes.
    n.sync_until("carol", "carol's removal", |n| {
        n.chat_status("carol", &tag)
            .is_some_and(|s| s.contains("closed=true"))
    });
    n.sync_until("bob", "carol's removal", |n| n.roster("bob", &tag) == two);

    // bob rejoins: one commit replaces his leaf, and the Welcome his group.
    n.cli(&["chat", "rejoin", &n.dir("bob"), &tag]).line();
    let epoch = |n: &Net, who: &str| {
        n.chat_status(who, &tag).and_then(|s| {
            s.split(' ')
                .find_map(|f| f.strip_prefix("epoch="))
                .map(str::to_owned)
        })
    };
    let before = epoch(&n, "alice");
    n.sync_until("alice", "bob re-added", |n| epoch(n, "alice") != before);
    n.sync_until("bob", "bob's new group", |n| {
        epoch(n, "bob") == epoch(n, "alice")
    });
    assert_eq!(n.roster("bob", &tag), two);
    n.send(&n.dir("bob"), &tag, "back again").line();
    n.sync_until("alice", "bob's message", |n| {
        n.history("alice", &tag)
            .iter()
            .any(|(_, t)| t == "back again")
    });
    assert!(n.dropped("alice").is_empty(), "{:?}", n.dropped("alice"));
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
}
