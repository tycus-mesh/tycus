//! E2: two fresh nodes, one invitation, an MLS conversation both ways.

#[path = "common/cli.rs"]
mod cli;

use cli::Net;

#[test]
fn one_invitation_to_a_working_conversation() {
    let mut n = Net::new();
    let tag = n.pair();
    let (a, b) = (n.dir("alice"), n.dir("bob"));
    n.send(&a, &tag, "hello bob").line();
    n.sync_until("bob", "alice's message", |n| {
        n.history("bob", &tag).len() == 1
    });
    n.send(&b, &tag, "hi alice").line();
    n.sync_until("alice", "bob's reply", |n| {
        n.history("alice", &tag).len() == 2
    });
    let want = vec![
        (n.id("alice"), "hello bob".to_owned()),
        (n.id("bob"), "hi alice".to_owned()),
    ];
    // Same history on both sides; each line is attributed to the node the
    // MLS credential names, which the app checked equals the network
    // source (NodeId = H(leaf key)).
    assert_eq!(n.history("alice", &tag), want);
    assert_eq!(n.history("bob", &tag), want);
    // A two-person group with no mailbox: each Text is acked
    // (spec/mls.md §4).
    n.sync_until("alice", "bob's ack", |n| {
        n.delivery("alice", &tag) == ["delivered", "received"]
    });
    n.sync_until("bob", "alice's ack", |n| {
        n.delivery("bob", &tag) == ["received", "delivered"]
    });
    let st = n.chat_status("bob", &tag).unwrap();
    assert!(st.contains("unacked=0 not_delivered=0"), "{st}");
    assert!(st.contains(&format!("admin={}", n.id("alice"))), "{st}");
}

#[test]
fn chat_reads_private_input_and_prints_one_history_row_per_message() {
    let mut n = Net::new();
    let tag = n.pair();
    let a = n.dir("alice");
    let b = n.dir("bob");
    let offer = n.cli(&["chat", "offer", &a, &tag]).line();
    let old_body = "positional test body";
    for (out, sensitive) in [
        (n.cli(&["chat", "accept", &b, &offer]), offer.as_str()),
        (n.cli(&["chat", "send", &a, &tag, old_body]), old_body),
    ] {
        assert!(!out.ok);
        assert!(out.stderr.contains("stdin"));
        assert!(!out.stdout.contains(sensitive));
        assert!(!out.stderr.contains(sensitive));
    }

    let body = "München 🌻\nline two\tend\r\u{7f}\u{1b}\u{2028}\u{202e}\n";
    n.send(&a, &tag, body).line();
    n.sync_until("bob", "message from stdin", |n| {
        !n.cli(&["chat", "history", &b, &tag]).line().is_empty()
    });
    let out = n.cli(&["chat", "history", &b, &tag]);
    assert!(out.ok);
    let row = out.stdout.strip_suffix('\n').unwrap();
    assert!(!row.chars().any(char::is_control));
    assert!(row.ends_with(r" received München 🌻\nline two\tend\r\u{7f}\u{1b}\u{2028}\u{202e}\n"));

    let db = rusqlite::Connection::open_with_flags(
        n.nodes["bob"].dir.join("chat.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let stored: Vec<u8> = db
        .query_row("SELECT text FROM history", [], |row| row.get(0))
        .unwrap();
    assert_eq!(stored, body.as_bytes());
}

#[test]
#[cfg(feature = "chat")]
fn chat_send_enforces_the_stdin_byte_limit() {
    let mut n = Net::new();
    n.init("alice", true);
    n.start("alice");
    let dir = n.dir("alice");
    let tag = n.cli(&["chat", "create", &dir, "room"]).line();
    let mut text = "é".repeat(node::chat::MAX_TEXT_BYTES / 2);
    assert_eq!(text.len(), node::chat::MAX_TEXT_BYTES);
    n.send(&dir, &tag, &text).line();
    text.push('a');
    let over = n.send(&dir, &tag, &text);
    assert!(!over.ok);
    assert!(over.stderr.contains("message too long"));
    assert_eq!(n.history("alice", &tag).len(), 1);
}

#[test]
fn cli_rehome_and_migrate_accept_between_real_daemons() {
    let mut n = Net::new();
    let old_tag = n.pair();
    let (a, b) = (n.dir("alice"), n.dir("bob"));

    // Add carol into alice's network & conversation.
    n.init("carol", false);
    n.start("carol");
    let t_carol = n.cli(&["invite", &a, "--chat", &old_tag]).line();
    n.join(&n.dir("carol"), &t_carol).line();
    let c = n.dir("carol");
    let want3 = {
        let mut v = vec![n.id("alice"), n.id("bob"), n.id("carol")];
        v.sort();
        v
    };
    n.sync_until("alice", "carol added", |n| {
        n.roster("alice", &old_tag) == want3
    });
    n.sync_until("carol", "carol joined", |n| {
        n.roster("carol", &old_tag) == want3
    });
    n.sync_until("bob", "bob sees carol", |n| {
        n.roster("bob", &old_tag) == want3
    });

    n.send(&a, &old_tag, "before rehome").line();
    n.sync_until("bob", "bob got baseline", |n| {
        n.history("bob", &old_tag).len() == 1
    });
    n.sync_until("carol", "carol got baseline", |n| {
        n.history("carol", &old_tag).len() == 1
    });

    // Bob initiates a live re-home via CLI; Carol sees the pending migration
    // notice in `chat status`, accepts via `migrate-accept`, and both chat in
    // the replacement group.
    let new_tag = n.cli(&["chat", "rehome", &b, &old_tag]).line();
    assert_ne!(new_tag, old_tag);
    n.sync_until("carol", "carol sees pending migration", |n| {
        n.chat_status("carol", &old_tag)
            .is_some_and(|s| s.contains(&format!("migrations={new_tag}")))
    });

    let accept = n.cli(&["chat", "migrate-accept", &c, &old_tag, &new_tag]);
    assert!(accept.ok, "{}", accept.stderr);
    let want2 = {
        let mut v = vec![n.id("bob"), n.id("carol")];
        v.sort();
        v
    };
    n.sync_until("bob", "bob admits carol to new_tag", |n| {
        n.roster("bob", &new_tag) == want2
    });
    n.sync_until("carol", "carol joined new_tag", |n| {
        n.roster("carol", &new_tag) == want2
    });
    assert!(
        n.chat_status("carol", &old_tag)
            .unwrap()
            .contains(&format!("superseded_by={new_tag}"))
    );

    n.send(&b, &new_tag, "welcome to the new group").line();
    n.sync_until("carol", "carol got message in new_tag", |n| {
        n.history("carol", &new_tag).len() == 1
    });
    assert_eq!(
        n.history("carol", &new_tag),
        vec![(n.id("bob"), "welcome to the new group".to_owned())]
    );
}

#[test]
fn cli_pcs_rotate_and_mailbox_catchup_between_real_daemons() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    n.init("carol", false);
    for x in ["alice", "mbox", "bob", "carol"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob", "carol"] {
        n.start(x);
    }

    let t_mbox = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("mbox"), &t_mbox).line();
    n.wait_up("alice", "mbox");

    let (a, b, c) = (n.dir("alice"), n.dir("bob"), n.dir("carol"));
    let tag = n
        .cli(&[
            "chat",
            "create",
            &a,
            "pcs-room",
            "--mailboxes",
            &n.id("mbox"),
        ])
        .line();
    n.approve_mailbox_group("mbox", &tag, "alice");

    let t_bob = n.cli(&["invite", &a, "--chat", &tag]).line();
    n.join(&b, &t_bob).line();
    let t_carol = n.cli(&["invite", &a, "--chat", &tag]).line();
    n.join(&c, &t_carol).line();

    let want3 = {
        let mut v = vec![n.id("alice"), n.id("bob"), n.id("carol")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob and carol added", |n| {
        n.roster("alice", &tag) == want3
    });
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want3);
    n.sync_until("carol", "carol joined", |n| {
        n.roster("carol", &tag) == want3
    });

    // Stop Carol while Bob triggers PCS key rotation and sends a post-rotation
    // message; CommitBundle is logged on the mailbox for offline catch-up.
    n.kill("carol");

    let rot = n.cli(&["chat", "rotate", &b, &tag]);
    assert!(rot.ok, "{}", rot.stderr);
    assert!(
        n.chat_status("bob", &tag)
            .unwrap()
            .contains("pcs_pending=true")
    );

    // Alice commits Bob's UpdateProposal via CommitBundle (epoch 2 -> 3).
    n.sync_until("alice", "alice commits bob's PCS update", |n| {
        n.chat_status("alice", &tag)
            .is_some_and(|s| s.contains("epoch=3 "))
    });
    n.sync_until("bob", "bob merges CommitBundle", |n| {
        n.chat_status("bob", &tag)
            .is_some_and(|s| s.contains("epoch=3 ") && !s.contains("pcs_pending=true"))
    });

    // Admin self-update via CLI (epoch 3 -> 4).
    let admin_rot = n.cli(&["chat", "rotate", &a, &tag]);
    assert!(admin_rot.ok, "{}", admin_rot.stderr);
    assert!(n.chat_status("alice", &tag).unwrap().contains("epoch=4 "));
    n.sync_until("bob", "bob merges admin self-update", |n| {
        n.chat_status("bob", &tag)
            .is_some_and(|s| s.contains("epoch=4 "))
    });

    n.send(&b, &tag, "post-pcs secret").line();
    n.sync_until("bob", "post-pcs secret stored on mailbox", |n| {
        n.delivery("bob", &tag) == ["stored"]
    });
    n.sync_until("alice", "alice got post-pcs secret", |n| {
        n.history("alice", &tag).len() == 1
    });

    // Wait past the 3 s network TTL so Carol must catch up from the mailbox.
    std::thread::sleep(std::time::Duration::from_secs(5));
    n.start("carol");
    n.sync_until(
        "carol",
        "carol catches up CommitBundle + message via mailbox",
        |n| n.history("carol", &tag).len() == 1,
    );
    assert!(n.chat_status("carol", &tag).unwrap().contains("epoch=4 "));
    assert_eq!(
        n.history("carol", &tag),
        vec![(n.id("bob"), "post-pcs secret".to_owned())]
    );
    assert!(n.dropped("carol").is_empty(), "{:?}", n.dropped("carol"));
}
