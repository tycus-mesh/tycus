//! E8: a member away for longer than the message lifetime catches up from
//! the group's mailbox (spec/mailbox.md §6, delivery.md §6). Real daemons,
//! driven by the CLI: alice creates the conversation with mbox as its
//! mailbox (her `Join` makes mbox serve it), bob joins, then is stopped
//! while alice writes. With a 3 s lifetime nothing is left in the network
//! when bob returns; his node pulls from mbox when its link to alice comes
//! up, and the messages reach his chat app through his inbox.

#[path = "common/cli.rs"]
mod cli;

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

fn dropped(n: &Net, name: &str, why: &str) -> u64 {
    n.client(name)
        .status()
        .unwrap()
        .dropped
        .get(why)
        .copied()
        .unwrap_or(0)
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_member_away_past_the_lifetime_catches_up_from_the_mailbox() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    for x in ["alice", "mbox", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob"] {
        n.start(x);
    }
    // mbox is on the network only; it never runs `chat`.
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
    wait_until("initial Join awaiting operator approval", || {
        dropped(&n, "mbox", "mailbox_join_unapproved") == 1
    });
    assert_eq!(rows(&n, "mbox", "mailbox_groups"), 0);
    n.approve_mailbox_group("mbox", &tag, "alice");
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.sync_until("alice", "mbox serving the approved group", |n| {
        rows(n, "mbox", "mailbox_groups") == 1
    });
    n.join(&n.dir("bob"), &t).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);
    assert!(
        n.chat_status("bob", &tag)
            .unwrap()
            .contains(&format!("admin={}", n.id("alice")))
    );

    // Live, and stored: mbox's `Stored` is alice's ack.
    n.send(&n.dir("alice"), &tag, "before").line();
    n.sync_until("bob", "the live message", |n| {
        n.history("bob", &tag).len() == 1
    });
    n.sync_until("alice", "the stored ack", |n| {
        n.delivery("alice", &tag) == ["stored"]
    });
    // bob's own message is logged after his cursor: a pull serves it
    // back, and his node doesn't deliver it to him.
    n.send(&n.dir("bob"), &tag, "from bob").line();
    n.sync_until("bob", "bob's stored ack", |n| {
        n.delivery("bob", &tag) == ["received", "stored"]
    });

    // bob is away while alice writes, for longer than the lifetime.
    n.kill("bob");
    for text in ["while away 1", "while away 2"] {
        n.send(&n.dir("alice"), &tag, text).line();
    }
    n.sync_until("alice", "both stored", |n| {
        n.delivery("alice", &tag)
            .iter()
            .filter(|d| *d == "stored")
            .count()
            == 3
    });
    std::thread::sleep(Duration::from_secs(5));

    // Back: his node pulls after the last message it received, and the
    // entries reach his app once each.
    n.start("bob");
    n.sync_until("bob", "the messages from the mailbox", |n| {
        n.history("bob", &tag).len() == 4
    });
    let texts: Vec<String> = n.history("bob", &tag).into_iter().map(|h| h.1).collect();
    assert_eq!(
        texts,
        ["before", "from bob", "while away 1", "while away 2"]
    );
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    for why in [
        "mailbox_batch_unexpected",
        "mailbox_pull_refused",
        "mailbox_malformed",
    ] {
        assert_eq!(dropped(&n, "bob", why), 0, "{why}");
    }
    // The pull at link-up may find no route to the mailbox yet (after a
    // restart routes come only once links are up); the one when the route
    // appears goes (spec/mailbox.md §6).
    assert!(dropped(&n, "bob", "mailbox_pull_unsent") <= 1);
}

/// A member away for several key rotations gets a live message before its
/// pull: it waits for the commits the mailbox holds (spec/mls.md §7).
#[test]
fn a_live_message_waits_for_the_key_rotations_missed_while_away() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    for x in ["alice", "mbox", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob"] {
        n.start(x);
    }
    let t = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("mbox"), &t).line();
    n.wait_up("alice", "mbox");
    let (alice, mbox) = (n.dir("alice"), n.id("mbox"));
    let tag = n
        .cli(&["chat", "create", &alice, "room", "--mailboxes", &mbox])
        .line();
    n.approve_mailbox_group("mbox", &tag, "alice");
    let t = n.cli(&["invite", &alice, "--chat", &tag]).line();
    n.sync_until("alice", "mbox serving the approved group", |n| {
        rows(n, "mbox", "mailbox_groups") == 1
    });
    n.join(&n.dir("bob"), &t).line();
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag).len() == 2);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag).len() == 2);
    n.send(&alice, &tag, "before").line();
    n.sync_until("bob", "the live message", |n| {
        n.history("bob", &tag).len() == 1
    });

    n.sync_until("alice", "the stored ack", |n| {
        n.delivery("alice", &tag) == ["stored"]
    });

    n.kill("bob");
    let logged = rows(&n, "mbox", "mailbox_log");
    for _ in 0..4 {
        let rotated = n.cli(&["chat", "rotate", &alice, &tag]);
        assert!(rotated.ok, "{}", rotated.stderr);
    }
    n.send(&alice, &tag, "missed").line();
    wait_until("the rotations and the message logged", || {
        rows(&n, "mbox", "mailbox_log") == logged + 5
    });
    std::thread::sleep(Duration::from_secs(5));

    // The mailbox is away when bob returns, so the live message is first.
    n.kill("mbox");
    n.start("bob");
    n.wait_up("alice", "bob");
    n.send(&alice, &tag, "live").line();
    n.sync_until("bob", "the live message waiting or dropped", |n| {
        !n.dropped("bob").is_empty()
            || n.chat_status("bob", &tag)
                .is_some_and(|s| s.contains("pending=1"))
    });
    n.start("mbox");
    n.sync_until("bob", "the missed and the live message", |n| {
        n.history("bob", &tag).len() == 3
    });
    let mut texts: Vec<String> = n.history("bob", &tag).into_iter().map(|h| h.1).collect();
    texts.sort();
    assert_eq!(texts, ["before", "live", "missed"]);
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
}

/// A member's own messages come back in a pull and deliver nothing to it,
/// and here they fill batch after batch of the log. The round pulls through
/// them to the message it missed (spec/mailbox.md §6): how much of a `Batch`
/// is new to the member never ends a round.
#[test]
fn a_round_pulls_through_batches_of_the_members_own_messages() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    for x in ["alice", "mbox", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob"] {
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
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.sync_until("alice", "mbox serving the approved group", |n| {
        rows(n, "mbox", "mailbox_groups") == 1
    });
    n.join(&n.dir("bob"), &t).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);

    // bob's cursor: the last message he received.
    n.send(&n.dir("alice"), &tag, "before").line();
    n.sync_until("bob", "the live message", |n| {
        n.history("bob", &tag).len() == 1
    });

    // Twelve of bob's own, each over half a `Batch` (16 KiB), so the log
    // serves them one to a `Batch`: twelve batches that deliver nothing.
    let own = 12;
    for i in 0..own {
        let text = format!("{i} {}", "c".repeat(9500));
        n.send(&n.dir("bob"), &tag, &text).line();
    }
    n.sync_until("bob", "his own messages stored", |n| {
        n.delivery("bob", &tag)
            .iter()
            .filter(|d| *d == "stored")
            .count()
            == own
    });

    // Away past the lifetime while alice writes.
    n.kill("bob");
    n.send(&n.dir("alice"), &tag, "while away").line();
    n.sync_until("alice", "both of hers stored", |n| {
        n.delivery("alice", &tag)
            .iter()
            .filter(|d| *d == "stored")
            .count()
            == 2
    });
    std::thread::sleep(Duration::from_secs(5));

    // Back: one round, on the link that came up, reaches it.
    n.start("bob");
    n.sync_until("bob", "the message past his own", |n| {
        n.history("bob", &tag).iter().any(|h| h.1 == "while away")
    });
    assert_eq!(dropped(&n, "bob", "mailbox_pull_loop"), 0);
}

/// A member who is already online when it accepts a chat invite must pull from
/// the group's mailbox immediately on `Subscribe` (spec/mailbox.md §6), so it
/// receives the admin's `GroupMeta` (title/avatar) and `Name` sent during
/// `on_knock` before the joiner subscribed — without needing a reconnect.
#[test]
fn a_joiner_already_online_pulls_initial_group_meta_on_subscribe() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob"] {
        n.start(x);
    }

    // Both mbox and bob enroll in the network and establish links/routes
    // BEFORE any conversation exists, so no link-up or route-gained trigger
    // will fire when bob later accepts the chat invite.
    let t_mb = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("mbox"), &t_mb).line();
    n.wait_up("alice", "mbox");

    let t_bob = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &t_bob).line();
    n.wait_up("alice", "bob");
    // Alice sets a display name and creates a named group backed by mbox.
    n.cli(&["chat", "name", &n.dir("alice"), "Alice"]).line();
    let tag = n
        .cli(&[
            "chat",
            "create",
            &n.dir("alice"),
            "field ops",
            "--mailboxes",
            &n.id("mbox"),
        ])
        .line();
    n.approve_mailbox_group("mbox", &tag, "alice");
    let offer = n.cli(&["chat", "offer", &n.dir("alice"), &tag]).line();
    n.sync_until("alice", "mbox serving the approved group", |n| {
        rows(n, "mbox", "mailbox_groups") == 1
    });

    let mbox_id = mesh_core::NodeId(node::config::unhex16(&n.id("mbox")).unwrap());
    wait_until("bob has a route to mbox", || {
        n.client("bob")
            .status()
            .unwrap()
            .routes
            .iter()
            .any(|(dest, _)| *dest == mbox_id)
    });

    // Bob accepts the chat offer while already online.
    n.accept(&n.dir("bob"), &offer).line();

    // Alice processes bob's Knock -> emits Commit, Welcome, Name, GroupMeta
    // before bob has processed Welcome or subscribed to the group.
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    // Wait until mbox has logged the post-add Commit + Name + GroupMeta.
    wait_until("mbox logged alice's post-add messages", || {
        rows(&n, "mbox", "mailbox_log") >= 3
    });

    // Now bob processes Welcome -> Subscribe triggers an immediate mailbox pull
    // -> bob receives GroupMeta ("field ops") and alice's Name ("Alice")
    // without any link flap or restart.
    let bob_db = n.nodes["bob"].dir.join("chat.db");
    let alice_id = node::config::unhex16(&n.id("alice")).unwrap();
    let tag_bytes = node::config::unhex16(&tag).unwrap();
    n.sync_until("bob", "bob joined with synced title and sender name", |n| {
        if n.roster("bob", &tag) != want {
            return false;
        }
        let Ok(conn) = rusqlite::Connection::open(&bob_db) else {
            return false;
        };
        let title: Option<String> = conn
            .query_row(
                "SELECT name FROM conversations WHERE tag = ?1",
                [&tag_bytes[..]],
                |r| r.get(0),
            )
            .ok();
        let alice_name: Option<String> = conn
            .query_row(
                "SELECT name FROM names WHERE node = ?1",
                [&alice_id[..]],
                |r| r.get(0),
            )
            .ok();
        title.as_deref() == Some("field ops") && alice_name.as_deref() == Some("Alice")
    });
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    for why in [
        "mailbox_batch_unexpected",
        "mailbox_pull_refused",
        "mailbox_malformed",
        "mailbox_pull_unsent",
    ] {
        assert_eq!(dropped(&n, "bob", why), 0, "{why}");
    }
}

fn sub_state(n: &Net, name: &str, tag_hex: &str) -> (Option<Vec<u8>>, Option<[u8; 16]>) {
    #[derive(minicbor::Decode)]
    #[cbor(map)]
    struct Snap {
        #[n(8)]
        membership: Membership,
    }
    #[derive(minicbor::Decode)]
    #[cbor(map)]
    struct Membership {
        #[n(0)]
        subs: Vec<Sub>,
    }
    #[derive(minicbor::Decode)]
    #[cbor(map)]
    struct Sub {
        #[n(0)]
        tag: minicbor::bytes::ByteArray<16>,
        #[n(5)]
        cursor: Option<minicbor::bytes::ByteVec>,
        #[n(6)]
        pulled_from: Option<minicbor::bytes::ByteArray<16>>,
    }
    let tag_bytes = node::config::unhex16(tag_hex).unwrap();
    let raw = n.client(name).export_node().unwrap();
    let snap: Snap = minicbor::decode(&raw).unwrap();
    snap.membership
        .subs
        .into_iter()
        .find(|s| *s.tag == tag_bytes)
        .map(|s| (s.cursor.map(Into::into), s.pulled_from.map(|p| *p)))
        .unwrap_or((None, None))
}

fn sub_cursor(n: &Net, name: &str, tag_hex: &str) -> Option<Vec<u8>> {
    sub_state(n, name, tag_hex).0
}

fn sub_pulled_from(n: &Net, name: &str, tag_hex: &str) -> Option<[u8; 16]> {
    sub_state(n, name, tag_hex).1
}

/// Live traffic arriving before a returning member's mailbox pull completes
/// (both while the mailbox is unreachable and after an inbox-bounded pull ends
/// early) must not advance its pull cursor over missed messages
/// (spec/mailbox.md §6).
#[test]
fn live_traffic_before_pull_finishes_does_not_skip_missed_messages() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox", false);
    n.init("bob", false);
    for x in ["alice", "mbox", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox", "mailbox 67108864\n");
    for x in ["alice", "mbox", "bob"] {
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
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.sync_until("alice", "mbox serving the approved group", |n| {
        rows(n, "mbox", "mailbox_groups") == 1
    });
    n.join(&n.dir("bob"), &t).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);

    // Baseline live message, stored on mbox and received by bob.
    n.send(&n.dir("alice"), &tag, "before").line();
    n.sync_until("bob", "the baseline message", |n| {
        n.history("bob", &tag).len() == 1
    });
    n.sync_until("alice", "baseline stored", |n| {
        n.delivery("alice", &tag) == ["stored"]
    });
    let cursor_before = sub_cursor(&n, "bob", &tag).expect("bob cursor after baseline");
    assert_eq!(cursor_before.len(), 24);

    // Bob goes offline while alice sends two messages that expire from the
    // network before bob returns (stored only on mbox).
    n.kill("bob");
    for text in ["missed 1", "missed 2"] {
        n.send(&n.dir("alice"), &tag, text).line();
    }
    n.sync_until("alice", "missed messages stored", |n| {
        n.delivery("alice", &tag)
            .iter()
            .filter(|d| *d == "stored")
            .count()
            == 3
    });
    std::thread::sleep(Duration::from_secs(5));

    // Phase 1 (mailbox unreachable on reconnect): take mbox down so bob
    // reconnects to alice and receives a live message before any pull can
    // succeed. His persisted pull cursor must stay anchored at "before".
    n.kill("mbox");
    n.start("bob");
    n.wait_up("alice", "bob");
    n.send(&n.dir("alice"), &tag, "live on return").line();
    n.sync_until("bob", "live message delivered before pull", |n| {
        n.history("bob", &tag)
            .iter()
            .any(|h| h.1 == "live on return")
    });
    assert_eq!(
        sub_cursor(&n, "bob", &tag),
        Some(cursor_before.clone()),
        "live delivery while pull_pending must not advance persisted cursor"
    );

    // Bring mbox back: bob gains a route to mbox and recovers both missed
    // messages without duplicating "live on return".
    n.start("mbox");
    n.sync_until("bob", "all four messages recovered", |n| {
        n.history("bob", &tag).len() == 4
    });
    let mut texts: Vec<String> = n.history("bob", &tag).into_iter().map(|h| h.1).collect();
    texts.sort();
    assert_eq!(texts, ["before", "live on return", "missed 1", "missed 2"]);

    // Phase 2 (inbox-bounded truncation with mbox online the whole time):
    // Bob goes offline while alice sends two more messages that expire from
    // the network. Bob returns with `max_inbox_rows 1`, so his pull commits
    // only "trunc 1" and stops early. After bob drains his inbox, alice sends
    // "live after trunc" which BOTH reaches bob live AND is logged on mbox
    // after "trunc 2". Because bob is still pending catch-up, his cursor stays
    // at "trunc 1" (never jumping to "live after trunc", which mbox HAS logged,
    // so a buggy jump would return an empty Batch and permanently lose
    // "trunc 2").
    n.kill("bob");
    for text in ["trunc 1", "trunc 2"] {
        n.send(&n.dir("alice"), &tag, text).line();
    }
    n.sync_until("alice", "truncation messages stored", |n| {
        let d = n.delivery("alice", &tag);
        d.len() >= 6 && d[d.len() - 2..] == ["stored", "stored"]
    });
    std::thread::sleep(Duration::from_secs(5));

    n.configure("bob", "max_inbox_rows 1\n");
    n.start("bob");
    wait_until("bob's pull hits the inbox bound on trunc 1", || {
        dropped(&n, "bob", "mailbox_pull_inbox_full") >= 1
    });
    // Drain the 1-row inbox ("trunc 1") and record the truncated cursor.
    n.sync_until("bob", "trunc 1 synced", |n| {
        n.history("bob", &tag).iter().any(|h| h.1 == "trunc 1")
    });
    let cursor_after_trunc1 = sub_cursor(&n, "bob", &tag).expect("cursor after trunc 1");
    assert!(!n.history("bob", &tag).iter().any(|h| h.1 == "trunc 2"));

    // Send a live message while mbox is up: both mbox logs it AND bob gets it
    // live, yet bob's cursor must remain at "trunc 1".
    let log_before_live = rows(&n, "mbox", "mailbox_log");
    n.send(&n.dir("alice"), &tag, "live after trunc").line();
    wait_until("mbox logged live after trunc", || {
        rows(&n, "mbox", "mailbox_log") > log_before_live
    });
    n.sync_until("bob", "bob received live after trunc", |n| {
        n.history("bob", &tag)
            .iter()
            .any(|h| h.1 == "live after trunc")
    });
    assert_eq!(
        sub_cursor(&n, "bob", &tag),
        Some(cursor_after_trunc1),
        "live delivery after inbox-truncated pull must not jump past trunc 2"
    );

    // Reconnect bob: his next pull starts after "trunc 1" and recovers
    // "trunc 2" (deduplicating "live after trunc").
    n.kill("bob");
    n.start("bob");
    n.sync_until("bob", "trunc 2 recovered after reconnect", |n| {
        n.history("bob", &tag).len() == 7
    });
    let mut texts: Vec<String> = n.history("bob", &tag).into_iter().map(|h| h.1).collect();
    texts.sort();
    assert_eq!(
        texts,
        [
            "before",
            "live after trunc",
            "live on return",
            "missed 1",
            "missed 2",
            "trunc 1",
            "trunc 2",
        ]
    );
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
    for why in [
        "mailbox_batch_unexpected",
        "mailbox_pull_refused",
        "mailbox_malformed",
    ] {
        assert_eq!(dropped(&n, "bob", why), 0, "{why}");
    }
}

#[test]
fn mutable_mailboxes_cli_migration_revoke_readd_and_offgrid_look_back() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox1", false);
    n.init("mbox2", false);
    n.init("bob", false);
    for x in ["alice", "mbox1", "mbox2", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    n.configure("mbox1", "mailbox 67108864\nrefresh 2\n");
    n.configure("mbox2", "mailbox 67108864\nrefresh 2\n");
    for x in ["alice", "mbox1", "mbox2", "bob"] {
        n.start(x);
    }

    for peer in ["mbox1", "mbox2", "bob"] {
        let t = n.cli(&["invite", &n.dir("alice")]).line();
        n.join(&n.dir(peer), &t).line();
        n.wait_up("alice", peer);
    }

    // 1. Start off-grid with 0 mailboxes; Bob joins and receives a live message
    //    (advancing Bob's cursor while pulled_from is still None).
    let tag = n.cli(&["chat", "create", &n.dir("alice"), "field"]).line();
    let offer = n.cli(&["chat", "offer", &n.dir("alice"), &tag]).line();
    n.accept(&n.dir("bob"), &offer).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);
    n.send(&n.dir("alice"), &tag, "off-grid").line();
    n.sync_until("bob", "bob got off-grid msg", |n| {
        n.history("bob", &tag).len() == 1
    });
    n.sync_until("alice", "alice got off-grid Delivered ack from bob", |n| {
        n.delivery("alice", &tag) == ["delivered"]
    });
    assert!(
        sub_cursor(&n, "bob", &tag).is_some(),
        "live delivery advanced cursor while off-grid"
    );

    // Approve tag on both mailboxes.
    n.approve_mailbox_group("mbox1", &tag, "alice");
    n.approve_mailbox_group("mbox2", &tag, "alice");

    // Wait for bob to have routes to both mailboxes.
    for mb in ["mbox1", "mbox2"] {
        let mb_id = mesh_core::NodeId(node::config::unhex16(&n.id(mb)).unwrap());
        wait_until("bob routed to mailbox", || {
            n.client("bob")
                .status()
                .unwrap()
                .routes
                .iter()
                .any(|(dest, _)| *dest == mb_id)
        });
    }

    // 2. 0 -> 1 mailbox via CLI: mbox1 starts serving, Bob receives GroupMailboxes v1
    //    and pulls from mbox1 (setting pulled_from = mbox1 with look_back = true).
    let mbox1_bytes = node::config::unhex16(&n.id("mbox1")).unwrap();
    let mbox2_bytes = node::config::unhex16(&n.id("mbox2")).unwrap();
    n.cli(&[
        "chat",
        "mailboxes",
        &n.dir("alice"),
        &tag,
        "--set",
        &n.id("mbox1"),
    ])
    .line();
    wait_until("mbox1 serving after 0->1 add", || {
        rows(&n, "mbox1", "mailbox_groups") == 1
    });
    n.sync_until("bob", "bob synced to mbox1", |n| {
        let out = n.cli(&["chat", "mailboxes", &n.dir("bob"), &tag]).line();
        out.contains("version 1") && out.contains(&n.id("mbox1"))
    });
    wait_until("bob completed initial pull from mbox1", || {
        sub_pulled_from(&n, "bob", &tag) == Some(mbox1_bytes)
    });
    n.send(&n.dir("alice"), &tag, "stored on mbox1").line();
    n.sync_until("alice", "alice got Stored from mbox1", |n| {
        n.delivery("alice", &tag).iter().any(|d| d == "stored")
    });
    n.sync_until("bob", "bob got mbox1 msg", |n| {
        n.history("bob", &tag).len() == 2
    });

    // 3. Add mbox2 as secondary ([mbox1, mbox2]), then cut over to [mbox2] only.
    let pair_arg = format!("{},{}", n.id("mbox1"), n.id("mbox2"));
    n.cli(&[
        "chat",
        "mailboxes",
        &n.dir("alice"),
        &tag,
        "--set",
        &pair_arg,
    ])
    .line();
    wait_until("mbox2 serving as secondary", || {
        rows(&n, "mbox2", "mailbox_groups") == 1
    });
    n.sync_until("bob", "bob synced to [mbox1, mbox2]", |n| {
        let out = n.cli(&["chat", "mailboxes", &n.dir("bob"), &tag]).line();
        out.contains("version 2") && out.contains(&n.id("mbox2"))
    });

    // Remove mbox1: mbox1 is revoked and drops the group & log.
    n.cli(&[
        "chat",
        "mailboxes",
        &n.dir("alice"),
        &tag,
        "--set",
        &n.id("mbox2"),
    ])
    .line();
    wait_until("mbox1 revoked and dropped group", || {
        rows(&n, "mbox1", "mailbox_groups") == 0 && rows(&n, "mbox1", "mailbox_log") == 0
    });
    n.sync_until("bob", "bob synced to [mbox2]", |n| {
        let out = n.cli(&["chat", "mailboxes", &n.dir("bob"), &tag]).line();
        out.contains("version 3") && out.contains(&n.id("mbox2")) && !out.contains(&n.id("mbox1"))
    });
    // Wait for the SetMailboxes cutover pull from mbox2 to complete before
    // killing bob so no in-flight Batch from this pull remains in custody.
    wait_until("bob completed cutover pull from mbox2", || {
        sub_pulled_from(&n, "bob", &tag) == Some(mbox2_bytes)
    });

    // 4. Bob goes offline past 3 s TTL while Alice writes; Bob catches up from mbox2!
    n.kill("bob");
    n.send(&n.dir("alice"), &tag, "missed on mbox2").line();
    n.sync_until("alice", "alice got Stored from mbox2", |n| {
        n.delivery("alice", &tag) == ["delivered", "stored", "stored"]
    });
    std::thread::sleep(Duration::from_secs(5));
    n.start("bob");
    n.sync_until("bob", "bob caught up from mbox2", |n| {
        n.history("bob", &tag)
            .iter()
            .any(|h| h.1 == "missed on mbox2")
    });
    assert_eq!(dropped(&n, "bob", "mailbox_batch_unexpected"), 0);

    // 5. Re-add mbox1 after revocation: capability version 2 is accepted!
    let readd_arg = format!("{},{}", n.id("mbox2"), n.id("mbox1"));
    n.cli(&[
        "chat",
        "mailboxes",
        &n.dir("alice"),
        &tag,
        "--set",
        &readd_arg,
    ])
    .line();
    wait_until("mbox1 re-admitted with v2 capability", || {
        rows(&n, "mbox1", "mailbox_groups") == 1
    });

    // Explicit --sync does not bump version.
    n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag, "--sync"])
        .line();
    let alice_out = n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag]).line();
    assert!(alice_out.contains("version 4"));

    // 6. Daemon SetMailboxes & Subscribe validation: rejects self, duplicates, >8,
    //    unsubscribed tag, and another application's subscription; CLI rejects --set ""
    //    and supports --clear.
    let tag_id = mesh_core::GroupTag(node::config::unhex16(&tag).unwrap());
    let bob_id = mesh_core::NodeId(node::config::unhex16(&n.id("bob")).unwrap());
    let m1_id = mesh_core::NodeId(node::config::unhex16(&n.id("mbox1")).unwrap());
    let mut bob_cli = n.client("bob");
    assert!(bob_cli.set_mailboxes(tag_id, vec![bob_id]).is_err());
    assert!(bob_cli.set_mailboxes(tag_id, vec![m1_id, m1_id]).is_err());
    let nine: Vec<mesh_core::NodeId> = (1..=9u8).map(|i| mesh_core::NodeId([i; 16])).collect();
    assert!(bob_cli.set_mailboxes(tag_id, nine.clone()).is_err());
    assert!(
        bob_cli
            .set_mailboxes(mesh_core::GroupTag([0xEE; 16]), vec![m1_id])
            .is_err()
    );
    // Subscribe validation on the daemon.
    assert!(
        bob_cli
            .subscribe(
                mesh_core::GroupTag([0xEE; 16]),
                vec![bob_id],
                None,
                vec![bob_id]
            )
            .is_err()
    );
    assert!(
        bob_cli
            .subscribe(mesh_core::GroupTag([0xEE; 16]), vec![bob_id], None, nine)
            .is_err()
    );
    // Another application cannot mutate chat's subscription via SetMailboxes.
    let mut other_app = node::app::Client::wait(
        &n.nodes["bob"].dir.join("app.sock"),
        "other-app",
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(other_app.set_mailboxes(tag_id, vec![m1_id]).is_err());

    // CLI --set "" fails cleanly; --clear empties mailboxes.
    assert!(
        !n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag, "--set", ""])
            .ok
    );
    n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag, "--clear"])
        .line();
    let cleared = n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag]).line();
    assert!(cleared.contains("(none)"), "unexpected output: {cleared}");
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
}

#[test]
fn full_mailbox_sends_join_refused_v15_and_rolls_back_post_welcome() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox_ok", false);
    n.init("mbox_full", false);
    n.init("bob", false);
    n.configure("mbox_ok", "mailbox 67108864\n");
    // Exactly 1 group cap (64 MiB): second group is refused as full.
    n.configure("mbox_full", "mailbox 67108864\n");
    for x in ["alice", "mbox_ok", "mbox_full", "bob"] {
        n.start(x);
    }
    for peer in ["mbox_ok", "mbox_full", "bob"] {
        let t = n.cli(&["invite", &n.dir("alice")]).line();
        n.join(&n.dir(peer), &t).line();
        n.wait_up("alice", peer);
    }

    // Occupy mbox_full's single group slot with a filler conversation.
    let filler = n
        .cli(&[
            "chat",
            "create",
            &n.dir("alice"),
            "filler",
            "--mailboxes",
            &n.id("mbox_full"),
        ])
        .line();
    n.approve_mailbox_group("mbox_full", &filler, "alice");
    n.cli(&["chat", "mailboxes", &n.dir("alice"), &filler, "--sync"])
        .line();
    wait_until("mbox_full occupied by filler", || {
        rows(&n, "mbox_full", "mailbox_groups") == 1
    });

    // Create main conversation on mbox_ok and add bob.
    let tag = n
        .cli(&[
            "chat",
            "create",
            &n.dir("alice"),
            "main",
            "--mailboxes",
            &n.id("mbox_ok"),
        ])
        .line();
    n.approve_mailbox_group("mbox_ok", &tag, "alice");
    let offer = n.cli(&["chat", "offer", &n.dir("alice"), &tag]).line();
    n.sync_until("alice", "mbox_ok serving main", |n| {
        rows(n, "mbox_ok", "mailbox_groups") == 1
    });
    n.accept(&n.dir("bob"), &offer).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);

    // Approve main on mbox_full, then try to add mbox_full post-Welcome.
    n.approve_mailbox_group("mbox_full", &tag, "alice");
    let both = format!("{},{}", n.id("mbox_ok"), n.id("mbox_full"));
    n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag, "--set", &both])
        .line();

    // mbox_full answers with 0x15 JoinRefused(v=1, full); Alice drops & revokes
    // mbox_full and broadcasts the rollback to Bob!
    n.sync_until("alice", "alice dropped mbox_full on JoinRefused", |n| {
        let out = n.cli(&["chat", "mailboxes", &n.dir("alice"), &tag]).line();
        out.contains("version 2")
            && out.contains(&n.id("mbox_ok"))
            && !out.contains(&n.id("mbox_full"))
    });
    n.sync_until("bob", "bob received rollback GroupMailboxes", |n| {
        let out = n.cli(&["chat", "mailboxes", &n.dir("bob"), &tag]).line();
        out.contains("version 2")
            && out.contains(&n.id("mbox_ok"))
            && !out.contains(&n.id("mbox_full"))
    });
    assert_eq!(rows(&n, "mbox_full", "mailbox_groups"), 1);
    assert!(n.dropped("alice").is_empty(), "{:?}", n.dropped("alice"));
    assert!(n.dropped("bob").is_empty(), "{:?}", n.dropped("bob"));
}

/// A look-back `Pull` is served its *after* message again (spec/mailbox.md
/// §6), so its `Batch` can end exactly there with more to come: here the
/// cursor message and the next one don't fit one `Batch` together. That is
/// progress, not a loop: the round pulls on from the same mailbox.
#[test]
fn a_look_back_batch_that_ends_on_the_cursor_is_not_a_loop() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("mbox1", false);
    n.init("mbox2", false);
    n.init("bob", false);
    for x in ["alice", "mbox1", "mbox2", "bob"] {
        n.configure(x, "ttl 3\nslack 0.3\n");
    }
    for x in ["mbox1", "mbox2"] {
        n.configure(x, "mailbox 67108864\n");
    }
    for x in ["alice", "mbox1", "mbox2", "bob"] {
        n.start(x);
    }
    for mb in ["mbox1", "mbox2"] {
        let t = n.cli(&["invite", &n.dir("alice")]).line();
        n.join(&n.dir(mb), &t).line();
        n.wait_up("alice", mb);
    }

    let both = format!("{},{}", n.id("mbox1"), n.id("mbox2"));
    let tag = n
        .cli(&[
            "chat",
            "create",
            &n.dir("alice"),
            "room",
            "--mailboxes",
            &both,
        ])
        .line();
    for mb in ["mbox1", "mbox2"] {
        n.approve_mailbox_group(mb, &tag, "alice");
    }
    let t = n.cli(&["invite", &n.dir("alice"), "--chat", &tag]).line();
    n.sync_until("alice", "both mailboxes serving the group", |n| {
        rows(n, "mbox1", "mailbox_groups") == 1 && rows(n, "mbox2", "mailbox_groups") == 1
    });
    n.join(&n.dir("bob"), &t).line();
    let want = {
        let mut v = vec![n.id("alice"), n.id("bob")];
        v.sort();
        v
    };
    n.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
    n.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);

    // bob's first round is answered by the first mailbox.
    let mbox1 = node::config::unhex16(&n.id("mbox1")).unwrap();
    let mbox2 = node::config::unhex16(&n.id("mbox2")).unwrap();
    wait_until("bob pulled from mbox1", || {
        sub_pulled_from(&n, "bob", &tag) == Some(mbox1)
    });

    // His cursor: a message over half a `Batch`, received live.
    let big = |what: &str| format!("{what} {}", "c".repeat(9500));
    let log_before = rows(&n, "mbox2", "mailbox_log");
    n.send(&n.dir("alice"), &tag, &big("cursor")).line();
    n.sync_until("bob", "the cursor message", |n| {
        n.history("bob", &tag).len() == 1
    });
    wait_until("mbox2 logged the cursor message", || {
        rows(&n, "mbox2", "mailbox_log") > log_before
    });

    // Away, and the mailbox that last answered is gone, while alice
    // writes two more of that size.
    n.kill("bob");
    n.kill("mbox1");
    let log_before = rows(&n, "mbox2", "mailbox_log");
    for what in ["away 1", "away 2"] {
        n.send(&n.dir("alice"), &tag, &big(what)).line();
    }
    wait_until("mbox2 logged both", || {
        rows(&n, "mbox2", "mailbox_log") == log_before + 2
    });
    std::thread::sleep(Duration::from_secs(5));
    // alice has to have given up on mbox1 (the QUIC idle timeout) before
    // bob returns. While she still offers a route to it, bob can gain that
    // route before mbox2's and send his `Pull` there, and the round then
    // waits out that `Pull`'s expiry, ten minutes, before it moves on to
    // mbox2.
    let gone = n.id("mbox1");
    wait_until("alice lost mbox1", || {
        let peers = n.cli(&["peers", &n.dir("alice")]).line();
        !peers
            .lines()
            .any(|l| l.contains(&gone) && l.ends_with(" up"))
    });

    // Back: the round reaches mbox2 with look back. Its first `Batch` ends
    // on the cursor message, the two missed ones follow one to a `Batch`.
    n.start("bob");
    n.sync_until("bob", "both missed messages", |n| {
        n.history("bob", &tag).len() == 3
    });
    assert_eq!(sub_pulled_from(&n, "bob", &tag), Some(mbox2));
    assert_eq!(dropped(&n, "bob", "mailbox_pull_loop"), 0);
}
