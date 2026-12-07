//! R20: end-to-end encrypted identity backup and restore tests (spec/backup.md).

#[path = "common/cli.rs"]
mod cli;

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use cli::{Net, Out};
use node::backup::{KdfParams, export_dir, import_dir, read_backup_file};
use node::invite::Token;
use node::store::{BACKUP_BOOT_FLOOR, Store};

fn cli_stdin(args: &[&str], stdin: &str) -> Out {
    use std::io::Write as _;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_node"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

struct RunningNode {
    child: Child,
}

impl RunningNode {
    fn start(dir: PathBuf, name: &str) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_node"))
            .args(["run", dir.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(node_testkit::node_stderr(&dir))
            .env("NODE_NAME", name)
            .spawn()
            .unwrap();
        node_testkit::wait_ready(&mut child, &dir, name);
        Self { child }
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Member (non-admin) live export + restore:
/// - Strips non-admin OpenMLS secrets at export time.
/// - Restores NodeId, radio media, inviter link, and full pre-backup history.
/// - Automatically re-knocks via saved `joins` proof, replacing the old leaf
///   in one Commit with zero ghost members on the roster.
/// - Advances `next_msg` strictly past the exported counter.
/// - Isolates any stray old copy from decrypting post-restore group messages.
#[test]
fn member_backup_restore_reknocks_preserves_history_and_isolates_old_copy() {
    let mut n = Net::new();
    n.init("alice", true);
    let a = n.dir("alice");
    // Create a radio medium on the origination node before starting.
    n.cli(&[
        "medium",
        &a,
        "us915",
        "freq",
        "915000000",
        "bw",
        "125000",
        "sf",
        "9",
        "cr",
        "5",
        "duty",
        "1",
    ])
    .line();
    n.start("alice");

    let tag = n.cli(&["chat", "create", &a, "family"]).line();
    n.init("bob", false);
    n.start("bob");
    let b = n.dir("bob");
    let tok = n.cli(&["invite", &a, "--chat", &tag]).line();
    n.join(&b, &tok).line();
    n.sync_until("alice", "bob joins", |n| {
        n.chat_status("alice", &tag)
            .is_some_and(|s| s.contains(&n.id("bob")))
    });
    n.sync_until("bob", "bob receives welcome", |n| {
        n.chat_status("bob", &tag).is_some()
    });

    // Set Bob's display name and exchange messages both ways.
    n.cli(&["chat", "name", &b, "Bob Phone"]).line();
    n.send(&a, &tag, "before backup 1").line();
    n.sync_until("bob", "bob gets msg 1", |n| {
        n.history("bob", &tag).len() == 1
    });
    n.send(&b, &tag, "before backup 2").line();
    n.sync_until("alice", "alice gets msg 2", |n| {
        n.history("alice", &tag).len() == 2
    });

    // Live-export Bob while his daemon is running (auto-generated 30-digit code).
    let tmp = tempfile::tempdir().unwrap();
    let backup_file = tmp.path().join("bob.tycus");
    let code = cli_stdin(
        &[
            "export",
            &b,
            "-o",
            backup_file.to_str().unwrap(),
            "--low-mem",
        ],
        "",
    )
    .line();
    assert_eq!(code.len(), 35, "30-digit hyphenated code: {code}");

    // Inspect decrypted backup: non-admin OpenMLS group data must be stripped.
    let payload = read_backup_file(&backup_file, &code).unwrap();
    let chat_bak = payload.chat.as_ref().expect("chat backup present");
    let inspect_db = tmp.path().join("inspect.db");
    std::fs::write(&inspect_db, &chat_bak.db).unwrap();
    let conn = rusqlite::Connection::open(&inspect_db).unwrap();
    let group_rows: i64 = conn
        .query_row("SELECT count(*) FROM openmls_group_data", [], |r| r.get(0))
        .unwrap();
    let epoch_key_rows: i64 = conn
        .query_row("SELECT count(*) FROM openmls_epoch_keys_pairs", [], |r| {
            r.get(0)
        })
        .unwrap();
    let kp_rows: i64 = conn
        .query_row("SELECT count(*) FROM openmls_key_packages", [], |r| {
            r.get(0)
        })
        .unwrap();
    let hist_rows: i64 = conn
        .query_row("SELECT count(*) FROM history", [], |r| r.get(0))
        .unwrap();
    assert_eq!(group_rows, 0, "non-admin MLS group state must be stripped");
    assert_eq!(epoch_key_rows, 0, "non-admin epoch keys must be stripped");
    assert_eq!(kp_rows, 0, "unused KeyPackages must be stripped");
    assert_eq!(hist_rows, 2, "chat history preserved");
    drop(conn);

    // Stop old Bob before bringing restored Bob online.
    n.kill("bob");

    // Restore into a fresh directory using the 30-digit recovery code on stdin.
    let bob2_dir = tmp.path().join("bob2");
    let bob2_str = bob2_dir.to_str().unwrap();
    let bob2_listen = format!(
        "127.0.0.1:{}",
        node_testkit::reserve_port("127.0.0.1".parse().unwrap())
    );
    let restored_id = cli_stdin(
        &[
            "import",
            bob2_str,
            backup_file.to_str().unwrap(),
            "--listen",
            &bob2_listen,
        ],
        &format!("{code}\n"),
    )
    .line();
    assert_eq!(restored_id, n.id("bob"), "NodeId preserved across restore");

    // Verify radio medium was restored in node.db.
    {
        let st = Store::open(&bob2_dir.join("node.db")).unwrap();
        let media = st.media().unwrap();
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].name, "us915");
        assert!(
            st.next_msg().unwrap() >= payload.next_msg + node::backup::NEXT_MSG_JUMP,
            "next_msg advanced past exported value"
        );
    }

    // Start restored Bob: his queued re-Knock reaches Alice, who replaces his
    // leaf in one Commit and sends a fresh Welcome.
    let _bob2 = RunningNode::start(bob2_dir.clone(), "bob2");
    wait_until("bob2 connects to alice", || {
        n.cli(&["peers", bob2_str]).line().contains(" up")
    });
    wait_until(
        "alice processes bob2 re-knock and bob2 receives welcome",
        || {
            n.cli(&["chat", "sync", bob2_str]).line();
            n.cli(&["chat", "sync", &a]).line();
            n.cli(&["chat", "sync", bob2_str]).line();
            let st = n.cli(&["chat", "status", bob2_str]).line();
            st.contains(&tag) && !st.contains("out_of_sync=true")
        },
    );

    // Roster on Alice has ZERO ghosts: still exactly 2 members (alice + bob).
    let alice_st = n.chat_status("alice", &tag).unwrap();
    let roster_field = alice_st
        .split_whitespace()
        .find(|w| w.starts_with("roster="))
        .unwrap();
    assert_eq!(
        roster_field
            .trim_start_matches("roster=")
            .split(',')
            .count(),
        2,
        "no ghost member left on roster: {alice_st}"
    );

    // Pre-backup history is intact and new messages flow both ways with acks!
    n.send(&a, &tag, "after restore from alice").line();
    wait_until("bob2 gets post-restore message", || {
        n.cli(&["chat", "sync", bob2_str]).line();
        n.cli(&["chat", "history", bob2_str, &tag])
            .stdout
            .contains("after restore from alice")
    });
    n.send(bob2_str, &tag, "after restore from bob2").line();
    n.sync_until("alice", "alice gets bob2 message", |n| {
        n.history("alice", &tag).len() == 4
    });

    let bob2_hist = n.cli(&["chat", "history", bob2_str, &tag]).stdout;
    assert!(bob2_hist.contains("before backup 1"));
    assert!(bob2_hist.contains("before backup 2"));
    assert!(bob2_hist.contains("after restore from alice"));
    assert!(bob2_hist.contains("after restore from bob2"));
    assert_eq!(n.cli(&["chat", "name", bob2_str]).line(), "Bob Phone");

    // Stop bob2 and bring the stale old bob copy back online: because bob2
    // already replaced bob's MLS leaf in a newer epoch, old bob cannot decrypt
    // post-restore messages from Alice (and never shares an epoch/nonce with
    // bob2 since bob2's pre-backup MLS state was stripped at export).
    drop(_bob2);
    n.start("bob");
    wait_until("old bob reconnects to alice", || {
        n.cli(&["peers", &b]).line().contains(" up")
    });
    n.send(&a, &tag, "post-eviction secret").line();
    for _ in 0..5 {
        n.cli(&["chat", "sync", &b]).line();
        n.cli(&["chat", "sync", &a]).line();
        std::thread::sleep(Duration::from_millis(100));
    }
    let old_bob_hist = n.cli(&["chat", "history", &b, &tag]).stdout;
    assert!(
        !old_bob_hist.contains("post-eviction secret"),
        "evicted old copy must not decrypt post-restore messages: {old_bob_hist}"
    );
}

/// A snapshot predating a removal must never restart the old admin group.
#[test]
fn restoring_admin_history_after_a_removal_requires_a_fresh_group() {
    let mut n = Net::new();
    let tag = n.pair();
    let a = n.dir("alice");
    n.init("carol", false);
    n.start("carol");
    let carol = n.dir("carol");
    let token = n.cli(&["invite", &a, "--chat", &tag]).line();
    n.join(&carol, &token).line();
    n.sync_until("alice", "carol joins the old group", |n| {
        n.roster("alice", &tag).contains(&n.id("carol"))
    });
    n.sync_until("carol", "carol receives the old welcome", |n| {
        n.roster("carol", &tag).contains(&n.id("bob"))
    });
    n.sync_until("bob", "bob receives the old group commit", |n| {
        n.roster("bob", &tag).contains(&n.id("carol"))
    });
    n.send(&a, &tag, "before backup").line();
    n.sync_until("bob", "bob reads the pre-backup message", |n| {
        !n.history("bob", &tag).is_empty()
    });

    let tmp = tempfile::tempdir().unwrap();
    let backup_file = tmp.path().join("alice.tycus");
    let code = cli_stdin(
        &[
            "export",
            &a,
            "-o",
            backup_file.to_str().unwrap(),
            "--low-mem",
        ],
        "",
    )
    .line();
    let mut payload = read_backup_file(&backup_file, &code).unwrap();
    let chat = payload.chat.as_mut().unwrap();
    let sanitized_db = tmp.path().join("exported.db");
    std::fs::write(&sanitized_db, &chat.db).unwrap();
    let sanitized = rusqlite::Connection::open(sanitized_db).unwrap();
    for table in ["openmls_group_data", "openmls_epoch_keys_pairs"] {
        let count: i64 = sanitized
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0, "the new export still contains {table}");
    }

    // Earlier exporters retained live admin MLS state. Exercise that import
    // path with an actual copy of Alice's database from before the removal.
    let legacy_db = tmp.path().join("legacy-chat.db");
    let live = rusqlite::Connection::open(PathBuf::from(&a).join("chat.db")).unwrap();
    live.execute("VACUUM INTO ?1", [legacy_db.to_str().unwrap()])
        .unwrap();
    drop(live);
    chat.db = std::fs::read(&legacy_db).unwrap();
    let legacy_file = tmp.path().join("legacy.tycus");
    node::backup::write_backup_file(&legacy_file, &payload, &code, KdfParams::low_mem()).unwrap();

    n.cli(&["chat", "remove", &a, &tag, &n.id("bob")]).line();
    n.sync_until("bob", "bob receives removal made after export", |n| {
        n.chat_status("bob", &tag)
            .is_some_and(|s| s.contains("closed=true"))
    });
    n.sync_until("carol", "carol sees bob removed", |n| {
        !n.roster("carol", &tag).contains(&n.id("bob"))
    });

    let config = node::config::NodeConfig::load(&PathBuf::from(&a).join("node.conf")).unwrap();
    n.kill("alice");
    let restored = tmp.path().join("restored");
    let dir = restored.to_str().unwrap();
    let restored_id = cli_stdin(
        &[
            "import",
            dir,
            legacy_file.to_str().unwrap(),
            "--listen",
            &config.primary().listen.to_string(),
            "--enroll",
            &config.enroll.unwrap().to_string(),
        ],
        &format!("{code}\n"),
    )
    .line();
    assert_eq!(restored_id, n.id("alice"));

    let old_tag = mesh_core::GroupTag(node::config::unhex16(&tag).unwrap());
    let old_node = Store::open(&restored.join("node.db"))
        .unwrap()
        .membership_snapshot()
        .unwrap();
    assert!(!old_node.subs.iter().any(|s| s.tag == old_tag));
    assert!(!old_node.publish.iter().any(|(t, _)| *t == old_tag));
    let _restored = RunningNode::start(restored.clone(), "restored");
    assert!(
        n.cli(&["chat", "status", dir])
            .line()
            .contains("closed=true")
    );
    assert!(
        n.cli(&["chat", "history", dir, &tag])
            .line()
            .contains("before backup")
    );
    assert!(!n.send(dir, &tag, "old group").ok);
    assert!(!n.cli(&["chat", "offer", dir, &tag]).ok);
    assert!(!n.cli(&["chat", "rejoin", dir, &tag]).ok);

    // Alice explicitly invites Carol to a distinct group. Bob has no leaf.
    n.wait_up("carol", "alice");
    let fresh = n.cli(&["chat", "create", dir, "confirmed"]).line();
    assert_ne!(fresh, tag);
    let offer = n.cli(&["chat", "offer", dir, &fresh]).line();
    n.accept(&carol, &offer).line();
    let mut confirmed = vec![n.id("alice"), n.id("carol")];
    confirmed.sort();
    wait_until("only the confirmed recipients join the fresh group", || {
        n.cli(&["chat", "sync", dir]).line();
        n.cli(&["chat", "sync", &carol]).line();
        n.roster("carol", &fresh) == confirmed
    });
    n.send(dir, &fresh, "new conversation").line();
    n.sync_until("carol", "carol reads a message in the fresh group", |n| {
        n.history("carol", &fresh)
            .iter()
            .any(|(_, text)| text == "new conversation")
    });
}

/// Origination node stopped-node backup preserves origination authority,
/// the invite serial counter, radio media, network revocations, and radio
/// boot floor. Invitations outstanding at export must be reissued after restore.
#[test]
fn origination_stopped_backup_boot_floor_and_error_guards() {
    let mut n = Net::new();
    n.init("orig", true);
    let o = n.dir("orig");
    n.cli(&[
        "medium",
        &o,
        "eu868",
        "freq",
        "869525000",
        "bw",
        "125000",
        "sf",
        "9",
        "cr",
        "5",
        "duty",
        "0.01",
    ])
    .line();
    n.start("orig");

    // Issue one invite (serial 1) and revoke a dummy node id.
    let original_invite = n.cli(&["invite", &o, "--may-add"]).line();
    let revoked_id = "0123456789abcdef0123456789abcdef";
    n.cli(&["revoke-node", &o, revoked_id]).line();
    n.kill("orig");

    // Seed a radio boot counter (`boot:r0 = 40`) in node.db before stopped export.
    {
        let mut st = Store::open(&PathBuf::from(&o).join("node.db")).unwrap();
        st.step(|t| t.put("boot:r0", &40u16.to_be_bytes())).unwrap();
    }

    let tmp = tempfile::tempdir().unwrap();
    let backup_file = tmp.path().join("orig.tycus");
    let pass = "correct-horse-battery-staple";

    // Stopped-node export with custom passphrase on stdin.
    let out = cli_stdin(
        &[
            "export",
            &o,
            "-o",
            backup_file.to_str().unwrap(),
            "--passphrase-stdin",
            "--low-mem",
        ],
        &format!("{pass}\n"),
    );
    assert!(out.ok, "stopped export failed: {}", out.stderr);
    assert!(
        out.stderr.contains("origination key"),
        "expected origination warning: {}",
        out.stderr
    );

    // The snapshot predates this enrollment. Restore must still retire its token.
    n.start("orig");
    n.init("first", false);
    n.start("first");
    n.join(&n.dir("first"), &original_invite).line();
    n.kill("first");
    n.kill("orig");

    // Wrong passphrase leaves target untouched.
    let restore_dir = tmp.path().join("orig2");
    let bad = cli_stdin(
        &[
            "import",
            restore_dir.to_str().unwrap(),
            backup_file.to_str().unwrap(),
        ],
        "wrong-passphrase\n",
    );
    assert!(!bad.ok);
    assert!(
        !restore_dir.exists(),
        "failed import must not create target"
    );

    // Restore with right passphrase.
    let listen = format!(
        "127.0.0.1:{}",
        node_testkit::reserve_port("127.0.0.1".parse().unwrap())
    );
    // Restore at the original enrollment endpoint so the old token reaches it.
    let enroll = Token::decode(&original_invite).unwrap().enroll.to_string();
    let restored_id = cli_stdin(
        &[
            "import",
            restore_dir.to_str().unwrap(),
            backup_file.to_str().unwrap(),
            "--listen",
            &listen,
            "--enroll",
            &enroll,
        ],
        &format!("{pass}\n"),
    )
    .line();
    assert_eq!(restored_id, n.id("orig"));

    // Verify boot floor (40 + BOOT_JUMP), media, and network revocations.
    let expected_floor = 40u16.wrapping_add(node::backup::BOOT_JUMP);
    {
        let st = Store::open(&restore_dir.join("node.db")).unwrap();
        let floor = st.get(BACKUP_BOOT_FLOOR).unwrap().expect("boot floor set");
        assert_eq!(
            u16::from_be_bytes(floor.try_into().unwrap()),
            expected_floor
        );
        assert_eq!(st.media().unwrap().len(), 1);
        assert!(st.invites().unwrap().is_empty());
        assert_eq!(st.net_revoked_raw().unwrap().len(), 1);
    }

    // The published directory belongs to this installation. A second import is refused.
    let again = cli_stdin(
        &[
            "import",
            restore_dir.to_str().unwrap(),
            backup_file.to_str().unwrap(),
        ],
        &format!("{pass}\n"),
    );
    assert!(!again.ok);

    // The retired option is rejected before asking for a passphrase.
    let forced = n.cli(&[
        "import",
        restore_dir.to_str().unwrap(),
        backup_file.to_str().unwrap(),
        "--force",
    ]);
    assert!(!forced.ok && forced.stderr.contains("--force has been removed"));

    // Restored origination node starts and can issue --may-add invites (serial 2).
    let orig2 = RunningNode::start(restore_dir.clone(), "orig2");
    let tok2 = n
        .cli(&["invite", restore_dir.to_str().unwrap(), "--may-add"])
        .line();
    n.init("second", false);
    n.start("second");
    let refused = n.join(&n.dir("second"), &original_invite);
    assert!(
        !refused.ok && refused.stderr.contains("no matching invitation"),
        "{}",
        refused.stderr
    );
    n.join(&n.dir("second"), &tok2).line();
    assert!(n.client("second").status().unwrap().can_invite);

    // Direct library export_dir / import_dir also round-trips cleanly.
    let backup2 = tmp.path().join("orig2.tycus");
    let summary = export_dir(&restore_dir, None, &backup2, pass, KdfParams::low_mem()).unwrap();
    assert!(summary.is_origination);
    drop(orig2);
    let st = Store::open(&restore_dir.join("node.db")).unwrap();
    let invites = st.invites().unwrap();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].serial, 2);
    let restore3 = tmp.path().join("orig3");
    let imp = import_dir(&restore3, &backup2, pass, Default::default()).unwrap();
    assert!(imp.is_origination);
    assert_eq!(
        imp.boot_floor,
        Some(expected_floor.wrapping_add(node::backup::BOOT_JUMP))
    );
    let st = Store::open(&restore3.join("node.db")).unwrap();
    assert!(st.invites().unwrap().is_empty());
}

/// A stopped importer exposes either no destination or a complete, bootable
/// restore. Run the old node until the replacement is ready to start.
#[cfg(feature = "test-failpoints")]
#[test]
fn restore_publishes_a_complete_directory_across_process_crashes() {
    let mut n = Net::new();
    n.init("source", true);
    n.start("source");
    let source = n.dir("source");
    let tag = n.cli(&["chat", "create", &source, "family"]).line();
    n.send(&source, &tag, "before backup").line();

    let tmp = tempfile::tempdir().unwrap();
    let backup = tmp.path().join("backup.tycus");
    let backup = backup.to_str().unwrap();
    let code = n
        .cli(&["export", &source, "-o", backup, "--low-mem"])
        .line();
    n.send(&source, &tag, "after backup").line();
    let original_key = std::fs::read(n.nodes["source"].dir.join("node.key")).unwrap();

    let into_live = n.cli_stdin(&["import", &source, backup], &code, &[]);
    assert!(!into_live.ok);
    let restored = tmp.path().join("restored");
    let dest = restored.to_str().unwrap();
    let args = ["import", dest, backup];
    for point in ["restore_before_publish", "restore_after_publish"] {
        let crashed = n.cli_stdin(&args, &code, &[("NODE_CRASH_AT", point)]);
        assert!(
            !crashed.ok && crashed.stderr.contains(&format!("failpoint {point}")),
            "{}",
            crashed.stderr
        );
        assert_eq!(restored.exists(), point == "restore_after_publish");
    }

    assert!(n.client("source").status().unwrap().can_invite);
    assert_eq!(n.history("source", &tag).len(), 2);
    n.kill("source");
    assert_eq!(
        std::fs::read(restored.join("node.key")).unwrap(),
        original_key
    );
    assert!(!n.cli_stdin(&args, &code, &[]).ok);
    let _restored = RunningNode::start(restored.clone(), "restored");
    let history = n.cli(&["chat", "history", dest, &tag]).line();
    assert!(history.contains("before backup"));
    assert!(!history.contains("after backup"));
}

/// Finding #25: an origination node restored from a backup predating an
/// administrator's revocation must pause remote `msg-admin/1` delegated
/// enrollment until revocations/administrators are reconciled and the operator
/// explicitly runs `node enroll resume`, while keeping local `node invite`
/// available.
#[test]
fn restored_origin_pauses_delegated_enrollment_until_reconciled() {
    let mut n = Net::new();
    n.init("home", true);
    n.init("admin_revoked", false);
    n.init("admin_active", false);
    n.init("honest", false);
    n.init("local_user", false);
    n.init("carol", false);

    // Admins have no enroll listener of their own so `remote_invite` uses `msg-admin/1`.
    for name in ["admin_revoked", "admin_active"] {
        let conf = n.nodes[name].dir.join("node.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        let kept: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("enroll "))
            .map(|l| format!("{l}\n"))
            .collect();
        std::fs::write(&conf, kept).unwrap();
    }

    for name in [
        "home",
        "admin_revoked",
        "admin_active",
        "honest",
        "local_user",
        "carol",
    ] {
        n.start(name);
    }

    // Enroll two MAY_ADD admins and one honest standard peer on home.
    for admin in ["admin_revoked", "admin_active"] {
        let tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
        n.join(&n.dir(admin), &tok).line();
        n.wait_up(admin, "home");
        n.wait_up("home", admin);
    }
    let honest_tok = n.cli(&["invite", &n.dir("home")]).line();
    n.join(&n.dir("honest"), &honest_tok).line();
    n.wait_up("honest", "home");
    n.wait_up("home", "honest");

    // Export home BEFORE revoking `admin_revoked`.
    let tmp = tempfile::tempdir().unwrap();
    let backup_file = tmp.path().join("home-before-revoke.tycus");
    let code = cli_stdin(
        &[
            "export",
            &n.dir("home"),
            "-o",
            backup_file.to_str().unwrap(),
            "--low-mem",
        ],
        "",
    )
    .line();

    // Revoke `admin_revoked` on live home and wait until `honest` holds the
    // revocation record.
    let revoked_id = mesh_core::NodeId(node::config::unhex16(&n.id("admin_revoked")).unwrap());
    n.client("home").revoke_node(revoked_id).unwrap();
    wait_until("honest syncs admin_revoked revocation", || {
        n.client("honest")
            .status()
            .unwrap()
            .net_revoked
            .contains(&revoked_id)
    });

    // Stop `honest` so the restored origin starts with a genuinely stale
    // `net_revoked` table, then replace original `home` with the restore at
    // its original listen & enroll ports.
    let home_cfg = node::config::NodeConfig::load(&n.nodes["home"].dir.join("node.conf")).unwrap();
    n.kill("honest");
    n.kill("home");

    let home2_dir = tmp.path().join("home2");
    let home2_str = home2_dir.to_str().unwrap();
    let imp = cli_stdin(
        &[
            "import",
            home2_str,
            backup_file.to_str().unwrap(),
            "--listen",
            &home_cfg.primary().listen.to_string(),
            "--enroll",
            &home_cfg.enroll.unwrap().to_string(),
        ],
        &format!("{code}\n"),
    );
    assert!(imp.ok, "import failed: {}", imp.stderr);
    assert!(
        imp.stderr.contains("node enroll resume"),
        "expected restore hold notice in stderr: {}",
        imp.stderr
    );

    // Start restored origin while `honest` is still offline.
    let home2 = RunningNode::start(home2_dir.clone(), "home2");
    let home2_client = || node::app::Client::connect(&home2_dir.join("app.sock"), "test").unwrap();

    let st = home2_client().status().unwrap();
    assert!(
        st.delegated_enroll_paused,
        "restored origin must start with delegated enrollment paused"
    );
    assert!(
        !st.net_revoked.contains(&revoked_id),
        "backup predates revocation so net_revoked is initially stale"
    );

    // Hold persists across restart before explicit resume.
    drop(home2);
    let home2 = RunningNode::start(home2_dir.clone(), "home2");
    assert!(home2_client().status().unwrap().delegated_enroll_paused);

    // During the stale window, remote delegated minting by BOTH the stale
    // revoked admin and the active admin is refused.
    for admin in ["admin_revoked", "admin_active"] {
        let err = n.client(admin).remote_invite(600, None).unwrap_err();
        assert!(
            format!("{err:#}").contains("paused after origin restore"),
            "{admin} should be refused while paused, got: {err:#}"
        );
    }

    // Local operator `node invite` still works so the operator is never locked out.
    let local_tok = n.cli(&["invite", home2_str]).line();
    assert_eq!(
        n.join(&n.dir("local_user"), &local_tok).line(),
        n.id("home")
    );
    wait_until("local_user links to home2", || {
        home2_client().status().unwrap().is_up("local_user")
    });

    // Non-origination nodes cannot call `enroll resume`.
    let non_origin = n.cli(&["enroll", "resume", &n.dir("admin_active")]);
    assert!(
        !non_origin.ok && non_origin.stderr.contains("only the origination node"),
        "{}",
        non_origin.stderr
    );

    // Bring `honest` back online so it reconnects to `home2` and syncs the
    // missing revocation for `admin_revoked`.
    n.start("honest");
    wait_until(
        "home2 syncs missing admin_revoked revocation from honest",
        || {
            home2_client()
                .status()
                .unwrap()
                .net_revoked
                .contains(&revoked_id)
        },
    );

    // Operator reconciles and explicitly resumes delegated enrollment.
    let resumed = n.cli(&["enroll", "resume", home2_str]);
    assert!(resumed.ok, "enroll resume failed: {}", resumed.stderr);
    assert!(!home2_client().status().unwrap().delegated_enroll_paused);

    // Cleared state persists across restart.
    drop(home2);
    let _home2 = RunningNode::start(home2_dir.clone(), "home2");
    assert!(!home2_client().status().unwrap().delegated_enroll_paused);

    // The revoked admin stays rejected after resume.
    assert!(
        n.client("admin_revoked").remote_invite(600, None).is_err(),
        "revoked admin must stay rejected after reconciliation"
    );

    // The non-revoked admin works again and can onboard a new device.
    let delegated = n.client("admin_active").remote_invite(600, None).unwrap();
    assert_eq!(n.join(&n.dir("carol"), &delegated).line(), n.id("home"));
    wait_until("carol links to home2", || {
        home2_client().status().unwrap().is_up("carol")
    });
}

/// Regression test: backups exported from a node with Bluetooth/USB LoRa
/// interfaces and bound radio neighbors (including legacy backups that
/// still carry those radio-neighbor rows) must restore and boot cleanly on
/// the fresh single-QUIC `node.conf` without `load_links` failing on missing
/// radio interfaces.
#[test]
fn restore_with_legacy_ble_and_usb_radio_neighbors_starts_cleanly() {
    let mut n = Net::new();
    n.init("alice", true);
    n.start("alice");
    let a = n.dir("alice");

    n.init("bob", false);
    n.start("bob");
    let b = n.dir("bob");
    let tok = n.cli(&["invite", &a]).line();
    n.join(&b, &tok).line();
    n.wait_up("bob", "alice");

    // Export Bob, then inject legacy LoRa radio-neighbor rows exactly as
    // older builds exported from a phone with BLE + USB RNodes.
    let tmp = tempfile::tempdir().unwrap();
    let bob_bak = tmp.path().join("bob.tycus");
    let code = cli_stdin(
        &["export", &b, "-o", bob_bak.to_str().unwrap(), "--low-mem"],
        "",
    )
    .line();
    n.kill("bob");

    let mut payload = read_backup_file(&bob_bak, &code).unwrap();
    let alice_id = node::config::unhex16(&n.id("alice")).unwrap();
    let other_id = [0x9a; 16];
    let peers = payload.peers.get_or_insert_with(Vec::new);
    peers.push(node::backup::PeerBackup {
        iface: "rnode-903d-ble".into(),
        node_id: alice_id,
        name: format!("rnode-903d-ble-{}", n.id("alice")),
        addr: None,
        dial: false,
        inviter: false,
    });
    peers.push(node::backup::PeerBackup {
        iface: "wisblock-rak4631-usb".into(),
        node_id: other_id,
        name: format!("wisblock-rak4631-usb-{}", node::config::hex(&other_id)),
        addr: None,
        dial: false,
        inviter: false,
    });
    let legacy_bak = tmp.path().join("bob-legacy-radio.tycus");
    node::backup::write_backup_file(&legacy_bak, &payload, &code, KdfParams::low_mem()).unwrap();

    let bob2_dir = tmp.path().join("bob2");
    let bob2_str = bob2_dir.to_str().unwrap();
    let bob2_listen = format!(
        "127.0.0.1:{}",
        node_testkit::reserve_port("127.0.0.1".parse().unwrap())
    );
    let restored_id = cli_stdin(
        &[
            "import",
            bob2_str,
            legacy_bak.to_str().unwrap(),
            "--listen",
            &bob2_listen,
        ],
        &format!("{code}\n"),
    )
    .line();
    assert_eq!(restored_id, n.id("bob"));

    // Verify node.db dropped the legacy LoRa radio-neighbor rows and kept only Alice on quic0.
    {
        let st = Store::open(&bob2_dir.join("node.db")).unwrap();
        let persisted = st.peers().unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].link.iface.as_str(), "quic0");
        assert_eq!(persisted[0].link.peer.0, alice_id);
        assert!(persisted[0].inviter);
    }

    // Restored node starts cleanly (load_links sees only quic0) and reconnects to Alice.
    let _bob2 = RunningNode::start(bob2_dir.clone(), "bob2");
    wait_until(
        "bob2 reconnects to alice after legacy radio backup restore",
        || n.cli(&["peers", bob2_str]).line().contains(" up"),
    );
}

/// Live `Daemon::export_node` excludes peers on configured LoRa interfaces while
/// preserving QUIC peers, radio media, and `max_boot`, and the resulting backup
/// restores and boots cleanly.
#[test]
fn live_daemon_export_excludes_lora_radio_neighbors_and_keeps_boot_floor() {
    let mut n = Net::new();
    n.init("alice", true);
    let a = n.dir("alice");
    n.cli(&[
        "medium",
        &a,
        "us915",
        "freq",
        "915000000",
        "bw",
        "125000",
        "sf",
        "9",
        "cr",
        "5",
        "duty",
        "1",
    ])
    .line();
    n.start("alice");

    n.init("bob", false);
    n.start("bob");
    let b = n.dir("bob");
    let tok = n.cli(&["invite", &a]).line();
    n.join(&b, &tok).line();
    n.wait_up("bob", "alice");
    n.kill("bob");

    // Add an off LoRa interface to Bob's node.conf, plus a bound radio
    // neighbor row and boot epoch counter in Bob's node.db, then restart Bob
    // so `Daemon::export_node` runs against the live daemon.
    let bob_dir = PathBuf::from(&b);
    let conf_path = bob_dir.join("node.conf");
    let mut conf = std::fs::read_to_string(&conf_path).unwrap();
    conf.push_str("interface rnode-903d-ble lora /dev/null txp 14 medium us915 off\n");
    std::fs::write(&conf_path, conf).unwrap();

    let alice_id = node::config::unhex16(&n.id("alice")).unwrap();
    let radio_peer_id = [0x8c; 16];
    {
        let mut st = Store::open(&bob_dir.join("node.db")).unwrap();
        st.step(|t| {
            t.put("boot:rnode-903d-ble", &33u16.to_be_bytes())?;
            t.add_peer(&node::store::PeerRow {
                link: node::config::LinkId::new(
                    node::config::InterfaceId::new("rnode-903d-ble").unwrap(),
                    node::config::PeerId(radio_peer_id),
                ),
                name: format!("rnode-903d-ble-{}", node::config::hex(&radio_peer_id)),
                addr: None,
                dial: false,
                inviter: false,
            })
        })
        .unwrap();
    }

    n.start("bob");
    n.wait_up("bob", "alice");

    let tmp = tempfile::tempdir().unwrap();
    let bak = tmp.path().join("bob-live-radio.tycus");
    let code = cli_stdin(
        &["export", &b, "-o", bak.to_str().unwrap(), "--low-mem"],
        "",
    )
    .line();
    n.kill("bob");

    let payload = read_backup_file(&bak, &code).unwrap();
    assert_eq!(payload.max_boot, Some(33));
    assert_eq!(payload.media.as_deref().map(<[_]>::len), Some(1));
    let peers = payload.peers.as_deref().unwrap_or(&[]);
    assert_eq!(peers.len(), 1, "live export must omit LoRa radio neighbors");
    assert_eq!(peers[0].node_id, alice_id);
    assert!(peers[0].inviter);

    let bob2_dir = tmp.path().join("bob2");
    let bob2_str = bob2_dir.to_str().unwrap();
    let bob2_listen = format!(
        "127.0.0.1:{}",
        node_testkit::reserve_port("127.0.0.1".parse().unwrap())
    );
    let restored_id = cli_stdin(
        &[
            "import",
            bob2_str,
            bak.to_str().unwrap(),
            "--listen",
            &bob2_listen,
        ],
        &format!("{code}\n"),
    )
    .line();
    assert_eq!(restored_id, n.id("bob"));

    {
        let st = Store::open(&bob2_dir.join("node.db")).unwrap();
        let floor = st.get(BACKUP_BOOT_FLOOR).unwrap().expect("boot floor set");
        assert_eq!(
            u16::from_be_bytes(floor.try_into().unwrap()),
            33 + node::backup::BOOT_JUMP
        );
    }

    let _bob2 = RunningNode::start(bob2_dir.clone(), "bob2");
    wait_until("bob2 reconnects to alice after live radio export", || {
        n.cli(&["peers", bob2_str]).line().contains(" up")
    });
}
