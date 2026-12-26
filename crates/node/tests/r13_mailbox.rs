//! R13: a node that serves as a mailbox (spec/mailbox.md, the node side).
//! The admin hands it a group with `Join`; it logs the group's messages
//! with a `Stored` ack to the sender, serves `Pull` with a `Batch` within
//! 16 KiB, refuses what isn't authorized, and drops the group and its log
//! when its own capability is revoked. The member that pulls is a fake
//! neighbor, so the test reads the mailbox's answers off the wire (the
//! member side, with real daemons, is `e8_mailbox`).

mod common;

use std::time::{Duration, Instant};

use common::fake::Fake;
use common::{Cluster, message, status};
use mesh_core::msg::{Capability, Dest, Kind, NetMessage, Right};
use mesh_core::{GroupTag, MsgId, NodeId, msg_id};

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn rows(c: &Cluster, name: &str, table: &str) -> u64 {
    c.client(name)
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get(table)
        .copied()
        .unwrap_or(0)
}

fn join(tag: GroupTag, roots: &[NodeId], cap: &Capability) -> Vec<u8> {
    let mut p = vec![0x10];
    p.extend_from_slice(&tag.0);
    p.push(roots.len() as u8);
    for r in roots {
        p.extend_from_slice(&r.0);
    }
    p.extend_from_slice(&cap.encode());
    p
}

fn pull(tag: GroupTag, after: Option<(NodeId, MsgId)>, cap: &Capability) -> Vec<u8> {
    let mut p = vec![0x11];
    p.extend_from_slice(&tag.0);
    p.push(u8::from(after.is_some()));
    if let Some((src, id)) = after {
        p.extend_from_slice(&src.0);
        p.extend_from_slice(&id.0);
    }
    p.extend_from_slice(&cap.encode());
    p
}

/// A decoded `Batch`: whether more remain, and its entries.
type Batch = (bool, Vec<(NodeId, MsgId, Vec<u8>)>);

fn decode_batch(tag: GroupTag, p: &[u8]) -> Batch {
    assert_eq!(p[0], 0x12);
    assert_eq!(&p[1..17], &tag.0);
    assert!(p.len() <= 16 * 1024, "a Batch fits the minimum unicast");
    let more = match p[17] {
        0 => false,
        1 => true,
        f => panic!("Batch flags {f}"),
    };
    let n = u16::from_be_bytes([p[18], p[19]]) as usize;
    let mut out = Vec::new();
    let mut at = 20;
    for _ in 0..n {
        let src = NodeId(p[at..at + 16].try_into().unwrap());
        let id = MsgId(p[at + 16..at + 24].try_into().unwrap());
        let len = u16::from_be_bytes([p[at + 24], p[at + 25]]) as usize;
        out.push((src, id, p[at + 26..at + 26 + len].to_vec()));
        at += 26 + len;
    }
    assert_eq!(at, p.len());
    (more, out)
}

/// The fake: sends unicast to the mailbox, and reads its answers.
struct Member<'a> {
    c: &'a Cluster,
    fake: Fake,
    mb: NodeId,
    next: u64,
}

impl Member<'_> {
    /// Send `payload` to the mailbox by unicast; its answer.
    fn ask(&mut self, payload: Vec<u8>) -> Vec<u8> {
        self.next += 1;
        let id = msg_id(self.fake.id, self.next);
        let m = message(
            &self.fake.key,
            true,
            Kind::Data,
            self.fake.id,
            Dest::Node(self.mb),
            id,
            None,
            payload,
            0,
            600,
        );
        let seen = self.answers().len();
        self.fake.send(self.c, "mb", &[m]);
        wait_until("an answer", || self.answers().len() > seen);
        self.answers()[seen].clone()
    }

    /// Every unicast payload the mailbox sent the fake, in order.
    fn answers(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<(MsgId, Vec<u8>)> = Vec::new();
        for (m, _) in self.fake.log() {
            let NetMessage { src, dest, id, .. } = &m;
            if *src == self.mb && matches!(dest, Dest::Node(_)) && !out.iter().any(|(i, _)| i == id)
            {
                out.push((*id, m.payload.clone()));
            }
        }
        out.into_iter().map(|(_, p)| p).collect()
    }
}

#[test]
fn a_mailbox_logs_acks_serves_and_leaves_its_groups() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "mb", "fake"],
        &[("alice", "mb"), ("mb", "fake")],
        "cachedref",
        // Refreshes often: a revoked mailbox learns of it from the
        // refusal of its next join.
        "mailbox 8388608\nrefresh 5\n",
    );
    c.start("alice");
    c.start("mb");
    let fake = Fake::new(&c, "fake");
    fake.connect(&c, "mb");
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let mb = c.nodes[c.idx("mb")].id;
    // alice, the admin, is the root and lists mb as the group's mailbox.
    let mut a = c.client("alice");
    a.subscribe(
        tag,
        vec![alice],
        Some(c.cap("alice", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    a.grant_publish(c.cap("alice", Right::Publish, 1)).unwrap();

    // A Join whose capability another node holds is ignored and counted.
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("fake", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("the bad Join counted", || {
        status(&c, "mb").dropped.get("mailbox_join_unauthorized") == Some(&1)
    });
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 0);
    assert!(
        a.next(Duration::from_millis(300)).unwrap().is_none(),
        "unauthorized Join must not emit JoinAck"
    );
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving, on alice's tree", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
    // The committed Join answers the admin with JoinAck(tag, cap_version=1).
    let join_ack = {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
                a.ack(d.src, d.msg_id).unwrap();
                break d;
            }
            assert!(Instant::now() < deadline, "timed out waiting for JoinAck");
        }
    };
    assert_eq!(join_ack.src, mb);
    assert_eq!(join_ack.payload.len(), 21);
    assert_eq!(join_ack.payload[0], 0x16);
    assert_eq!(&join_ack.payload[1..17], &tag.0);
    assert_eq!(
        u32::from_be_bytes(join_ack.payload[17..21].try_into().unwrap()),
        1
    );
    std::thread::sleep(Duration::from_secs(1));
    // The group is the mailbox's: no application on mb may subscribe.
    let e = c
        .client("mb")
        .subscribe(
            tag,
            vec![alice],
            Some(c.cap("mb", Right::Subscribe, 1)),
            vec![],
        )
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("served by this node's mailbox"),
        "{e:#}"
    );

    // Three messages, the first a commit by its first byte; two fit a Batch.
    let payloads: Vec<Vec<u8>> = (1..=3u8)
        .map(|i| vec![if i == 1 { 3 } else { 4 }; 6000])
        .collect();
    let ids: Vec<MsgId> = payloads
        .iter()
        .map(|p| a.send(tag, p.clone()).unwrap().msg_id)
        .collect();
    // A Stored for each reaches alice's application (mb is listed).
    let mut acked = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while acked.len() < 3 && Instant::now() < deadline {
        if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
            a.ack(d.src, d.msg_id).unwrap();
            assert_eq!(d.src, mb);
            assert_eq!(d.payload[0], 0x13);
            assert_eq!(&d.payload[1..17], &tag.0);
            assert_eq!(&d.payload[17..33], &alice.0);
            acked.push(MsgId(d.payload[33..41].try_into().unwrap()));
        }
    }
    acked.sort();
    let mut want = ids.clone();
    want.sort();
    assert_eq!(acked, want, "one Stored per message");
    assert_eq!(rows(&c, "mb", "mailbox_log"), 3);

    let mut m = Member {
        c: &c,
        fake,
        mb,
        next: 0,
    };
    let cap = c.cap("fake", Right::Subscribe, 1);
    let entry = |i: usize| (alice, ids[i], payloads[i].clone());
    // From the start: two, and more.
    let b = decode_batch(tag, &m.ask(pull(tag, None, &cap)));
    assert_eq!(b, (true, vec![entry(0), entry(1)]));
    // After the last received: the rest.
    let b = decode_batch(tag, &m.ask(pull(tag, Some((alice, ids[1])), &cap)));
    assert_eq!(b, (false, vec![entry(2)]));
    let b = decode_batch(tag, &m.ask(pull(tag, Some((alice, ids[2])), &cap)));
    assert_eq!(b, (false, vec![]), "nothing new: an empty Batch");
    // An after the log doesn't hold: from the start.
    let b = decode_batch(tag, &m.ask(pull(tag, Some((alice, MsgId([9; 8]))), &cap)));
    assert_eq!(b.1.len(), 2);

    let refused = |r: u8| [&[0x14][..], &tag.0, &[r]].concat();
    // Not the puller's capability: not authorized.
    assert_eq!(
        m.ask(pull(tag, None, &c.cap("alice", Right::Subscribe, 1))),
        refused(1)
    );
    // A group mb doesn't serve.
    let other = GroupTag::derive(&c.admin_key().public(), 2);
    let other_cap = Capability::issue_with(
        &node::crypto::KeySigner(&c.admin_key()),
        2,
        m.fake.id,
        Right::Subscribe,
        1,
    );
    assert_eq!(
        m.ask(pull(other, None, &other_cap)),
        [&[0x14][..], &other.0, &[2]].concat()
    );
    // A malformed Pull is ignored and counted.
    m.fake.send(
        &c,
        "mb",
        &[message(
            &m.fake.key,
            true,
            Kind::Data,
            m.fake.id,
            Dest::Node(mb),
            msg_id(m.fake.id, 1000),
            None,
            vec![0x11; 30],
            0,
            600,
        )],
    );
    wait_until("the malformed Pull counted", || {
        status(&c, "mb").dropped.get("mailbox_malformed") == Some(&1)
    });

    // A removed member is refused, once its revocation reaches the mailbox.
    let fake_id = m.fake.id;
    a.revoke(tag, fake_id, vec![Right::Subscribe], 1).unwrap();
    wait_until("mb holds the revocation", || {
        status(&c, "mb").metrics.revocations_applied >= 1
    });
    assert_eq!(m.ask(pull(tag, None, &cap)), refused(1));

    // The admin revokes the mailbox: it drops the group and its log.
    a.revoke(tag, mb, vec![Right::Subscribe], 1).unwrap();
    wait_until("mb left the group", || {
        rows(&c, "mb", "mailbox_groups") == 0 && rows(&c, "mb", "mailbox_log") == 0
    });
    assert_eq!(status(&c, "mb").trees, 0);
    assert_eq!(m.ask(pull(tag, None, &cap)), refused(2));
}

/// A mailbox charges each group its full 8 MiB cap: any enrolled member's
/// group is admitted with no `mailbox_allow` config up to `total / 8 MiB`, a
/// group past capacity is refused with `JoinRefused` (full) however little the
/// served groups hold, repeat `Join`s still succeed, and legacy `mailbox_allow`
/// lines in `node.conf` are accepted without restricting admission.
#[test]
fn a_full_mailbox_refuses_new_groups() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "mb"],
        &[("alice", "mb")],
        "cachedref",
        &format!("mailbox {}\n", 2 * node::config::MAILBOX_GROUP_BYTES),
    );
    let admin = c.admin_key();
    // Legacy `mailbox_allow` line naming an unrelated group tag must parse
    // cleanly AND must not block other groups from being admitted.
    let legacy_only = GroupTag::derive(&admin.public(), 99);
    c.configure(
        "mb",
        &format!("mailbox_allow {}\n", node::config::hex(&legacy_only.0)),
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let mb = c.nodes[c.idx("mb")].id;
    let mut a = c.client("alice");
    a.subscribe(
        tag,
        vec![alice],
        Some(c.cap("alice", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    a.grant_publish(c.cap("alice", Right::Publish, 1)).unwrap();

    // Open admission: `tag` is NOT in the legacy `mailbox_allow` line, yet it
    // is admitted immediately.
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
    // Drain initial JoinAck(v1) for `tag`.
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
                a.ack(d.src, d.msg_id).unwrap();
                assert_eq!(d.payload[0], 0x16);
                assert_eq!(&d.payload[1..17], &tag.0);
                assert_eq!(u32::from_be_bytes(d.payload[17..21].try_into().unwrap()), 1);
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for JoinAck");
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    a.send(tag, vec![4; 100]).unwrap();
    wait_until("the entry stored", || rows(&c, "mb", "mailbox_log") == 1);
    // Drain the Stored ack for the message just sent.
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
                a.ack(d.src, d.msg_id).unwrap();
                assert_eq!(d.payload[0], 0x13);
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for Stored");
        }
    }
    // A second group takes the second cap; a third is refused, a repeat
    // Join for the first isn't.
    let group = |nonce| {
        let cap = Capability::issue_with(
            &node::crypto::KeySigner(&admin),
            nonce,
            mb,
            Right::Subscribe,
            1,
        );
        (cap.tag(), cap)
    };
    let (second, cap2) = group(2);
    a.send_to(mb, join(second, &[alice], &cap2), None).unwrap();
    wait_until("mb serving two", || rows(&c, "mb", "mailbox_groups") == 2);
    // `second` is unsubscribed on alice, so its JoinAck is dropped as join_ack_unknown_group.
    let unknown_acks = || {
        status(&c, "alice")
            .dropped
            .get("join_ack_unknown_group")
            .copied()
            .unwrap_or(0)
    };
    wait_until("JoinAck for unsubscribed second group counted", || {
        unknown_acks() == 1
    });
    let (third, cap3) = group(3);
    // `JoinRefused` (plus legacy `Refused` when cap_version == 1 for rc6 admin
    // interop) for full goes to the application subscribed to the group it
    // names; alice's node has none for `third`: dropped, counted.
    let refusals = || {
        status(&c, "alice")
            .dropped
            .get("full_unknown_group")
            .copied()
    };
    a.send_to(mb, join(third, &[alice], &cap3), None).unwrap();
    wait_until("v1 Refused + JoinRefused", || refusals() == Some(2));
    // For cap_version >= 2, only 0x15 JoinRefused is emitted (no legacy 0x14).
    let cap3_v2 =
        Capability::issue_with(&node::crypto::KeySigner(&admin), 3, mb, Right::Subscribe, 2);
    a.send_to(mb, join(third, &[alice], &cap3_v2), None)
        .unwrap();
    wait_until("v2 JoinRefused only", || refusals() == Some(3));
    assert_eq!(unknown_acks(), 1, "FULL Join must not emit JoinAck");
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    // Repeat Join for an already-served group also emits JoinAck.
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
                a.ack(d.src, d.msg_id).unwrap();
                assert_eq!(d.src, mb);
                assert_eq!(d.payload[0], 0x16);
                assert_eq!(&d.payload[1..17], &tag.0);
                assert_eq!(u32::from_be_bytes(d.payload[17..21].try_into().unwrap()), 1);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for repeat JoinAck"
            );
        }
    }
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 2);
    assert_eq!(refusals(), Some(3), "a repeat Join is not refused");

    // Serving, the mailbox can't be switched off by its configuration: the
    // node refuses to start rather than discard its logs.
    c.kill("mb");
    let n = &c.nodes[c.idx("mb")];
    let cfg = std::fs::read_to_string(&n.cfg_path).unwrap();
    let off: String = cfg
        .lines()
        .filter(|l| !l.starts_with("mailbox"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&n.cfg_path, off).unwrap();
    let out = std::process::Command::new(common::NODE_BIN)
        .args(["run", n.dir.to_str().unwrap(), n.cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("serves 2 groups as a mailbox; restore the `mailbox` line"),
        "{err}"
    );

    // Removing legacy `mailbox_allow` retains both logs and accepts a
    // replacement subscription for an already admitted group.
    let without_approvals = cfg
        .lines()
        .filter(|l| !l.starts_with("mailbox_allow "))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&n.cfg_path, without_approvals).unwrap();
    let db = n.dir.join("node.db");
    c.start("mb");
    c.wait_links(Duration::from_secs(15));
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 2);
    assert_eq!(rows(&c, "mb", "mailbox_log"), 1);
    let renewed = c.cap("mb", Right::Subscribe, 2);
    a.send_to(mb, join(tag, &[alice], &renewed), None).unwrap();
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(d) = a.next(Duration::from_millis(300)).unwrap() {
                a.ack(d.src, d.msg_id).unwrap();
                assert_eq!(d.src, mb);
                assert_eq!(d.payload[0], 0x16);
                assert_eq!(&d.payload[1..17], &tag.0);
                assert_eq!(u32::from_be_bytes(d.payload[17..21].try_into().unwrap()), 2);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for renewed v2 JoinAck"
            );
        }
    }
    a.send(tag, vec![4; 30]).unwrap();
    wait_until("group still logging after restart", || {
        rows(&c, "mb", "mailbox_log") == 2
    });
    c.kill("mb");
    let conn = rusqlite::Connection::open(db).unwrap();
    let stored: Vec<u8> = conn
        .query_row("SELECT cap FROM subs WHERE tag = ?1", [&tag.0[..]], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored, renewed.encode());
}

/// Revoking a group admin from the network (`RevokeNode` / `net_revoked`)
/// reclaims that admin's mailbox group and log — both when propagated over the
/// mesh to a remote mailbox and when issued locally on an origination+mailbox
/// node — freeing its 8 MiB slot for a new group and refusing future `Join`s
/// from the revoked admin (spec/mailbox.md §3).
#[test]
fn network_revocation_reclaims_admin_groups_and_frees_slot() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["orig", "mb", "alice", "bob"],
        &[("orig", "mb"), ("mb", "alice"), ("mb", "bob")],
        "cachedref",
        &format!("mailbox {}\n", node::config::MAILBOX_GROUP_BYTES),
    );
    c.start_all();
    c.wait_links(Duration::from_secs(15));
    c.wait_routes(Duration::from_secs(15));

    let orig_id = c.nodes[c.idx("orig")].id;
    let mb_id = c.nodes[c.idx("mb")].id;
    let alice_id = c.nodes[c.idx("alice")].id;
    let bob_id = c.nodes[c.idx("bob")].id;

    let alice_key =
        identity::NodeKey::load_or_create(&c.nodes[c.idx("alice")].dir.join("node.key")).unwrap();
    let bob_key =
        identity::NodeKey::load_or_create(&c.nodes[c.idx("bob")].dir.join("node.key")).unwrap();

    // Alice creates group A and joins `mb` (taking mb's sole 8 MiB slot).
    let alice_sub = Capability::issue_with(
        &node::crypto::KeySigner(&alice_key),
        1,
        alice_id,
        Right::Subscribe,
        1,
    );
    let alice_pub = Capability::issue_with(
        &node::crypto::KeySigner(&alice_key),
        1,
        alice_id,
        Right::Publish,
        1,
    );
    let alice_mb_cap = Capability::issue_with(
        &node::crypto::KeySigner(&alice_key),
        1,
        mb_id,
        Right::Subscribe,
        1,
    );
    let tag_a = alice_mb_cap.tag();
    let mut a = c.client("alice");
    a.subscribe(tag_a, vec![alice_id], Some(alice_sub), vec![mb_id])
        .unwrap();
    a.grant_publish(alice_pub).unwrap();
    a.send_to(mb_id, join(tag_a, &[alice_id], &alice_mb_cap), None)
        .unwrap();
    wait_until("mb serving alice's group", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
    std::thread::sleep(Duration::from_secs(1));
    a.send(tag_a, vec![0xAA; 64]).unwrap();
    wait_until("mb logged alice's message", || {
        rows(&c, "mb", "mailbox_log") == 1
    });

    // Bob's group B is refused by `mb` as full while Alice occupies the slot.
    let bob_mb_cap = Capability::issue_with(
        &node::crypto::KeySigner(&bob_key),
        1,
        mb_id,
        Right::Subscribe,
        1,
    );
    let tag_b = bob_mb_cap.tag();
    let mut b = c.client("bob");
    b.send_to(mb_id, join(tag_b, &[bob_id], &bob_mb_cap), None)
        .unwrap();
    wait_until("mb refused bob as full", || {
        status(&c, "bob")
            .dropped
            .get("full_unknown_group")
            .copied()
            .unwrap_or(0)
            >= 1
    });
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 1);

    // Origination revokes Alice from the network: `mb` receives the revocation
    // over the mesh, drops Alice's group & log, and frees the 8 MiB slot.
    c.client("orig").revoke_node(alice_id).unwrap();
    wait_until("mb dropped revoked alice's group and log", || {
        status(&c, "mb").net_revoked.contains(&alice_id)
            && rows(&c, "mb", "mailbox_groups") == 0
            && rows(&c, "mb", "mailbox_log") == 0
    });
    assert_eq!(status(&c, "mb").trees, 0);

    // Future `Join` from revoked Alice cannot be admitted (even if attempted).
    let alice_cap2 = Capability::issue_with(
        &node::crypto::KeySigner(&alice_key),
        2,
        mb_id,
        Right::Subscribe,
        1,
    );
    let _ = a.send_to(
        mb_id,
        join(alice_cap2.tag(), &[alice_id], &alice_cap2),
        None,
    );
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 0);

    // Now Bob's group B claims the freed 8 MiB slot on `mb`!
    b.send_to(mb_id, join(tag_b, &[bob_id], &bob_mb_cap), None)
        .unwrap();
    wait_until("mb admitted bob into freed slot", || {
        rows(&c, "mb", "mailbox_groups") == 1
    });

    // Also test local `RevokeNode` directly on the origination+mailbox node
    // (`orig` serves Bob's group, then `orig` revokes Bob locally).
    let bob_orig_cap = Capability::issue_with(
        &node::crypto::KeySigner(&bob_key),
        2,
        orig_id,
        Right::Subscribe,
        1,
    );
    let tag_b2 = bob_orig_cap.tag();
    let bob_sub2 = Capability::issue_with(
        &node::crypto::KeySigner(&bob_key),
        2,
        bob_id,
        Right::Subscribe,
        1,
    );
    let bob_pub2 = Capability::issue_with(
        &node::crypto::KeySigner(&bob_key),
        2,
        bob_id,
        Right::Publish,
        1,
    );
    b.subscribe(tag_b2, vec![bob_id], Some(bob_sub2), vec![orig_id])
        .unwrap();
    b.grant_publish(bob_pub2).unwrap();
    b.send_to(orig_id, join(tag_b2, &[bob_id], &bob_orig_cap), None)
        .unwrap();
    wait_until("orig serving bob's group", || {
        rows(&c, "orig", "mailbox_groups") == 1 && status(&c, "mb").trees == 2
    });
    std::thread::sleep(Duration::from_secs(1));
    b.send(tag_b2, vec![0xBB; 48]).unwrap();
    wait_until("orig logged bob's message", || {
        rows(&c, "orig", "mailbox_log") == 1
    });

    c.client("orig").revoke_node(bob_id).unwrap();
    wait_until("orig locally dropped bob's group and log", || {
        rows(&c, "orig", "mailbox_groups") == 0 && rows(&c, "orig", "mailbox_log") == 0
    });
    wait_until("mb also dropped bob's group", || {
        rows(&c, "mb", "mailbox_groups") == 0
    });
}

/// A non-admin whose initial `Pull` gets `Refused(NOT_SERVED)` (because the
/// admin's `Join` has not reached the mailbox yet) retries via bounded backoff
/// and pulls the stored message once the mailbox starts serving; unsubscribing
/// cancels any scheduled retry (spec/mailbox.md §6).
#[test]
fn non_admin_refused_pull_retries_with_backoff_and_catches_up_after_mailbox_joins() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "mb", "bob"],
        &[("alice", "mb"), ("mb", "bob")],
        "cachedref",
        &format!(
            "mailbox {}\nrefresh 5\n",
            2 * node::config::MAILBOX_GROUP_BYTES
        ),
    );
    c.start_all();
    c.wait_links(Duration::from_secs(10));
    c.wait_routes(Duration::from_secs(10));

    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let mb = c.nodes[c.idx("mb")].id;
    let bob_id = c.nodes[c.idx("bob")].id;
    let mut a = c.client("alice");
    let mut b = c.client("bob");

    a.subscribe(
        tag,
        vec![alice],
        Some(c.cap("alice", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    a.grant_publish(c.cap("alice", Right::Publish, 1)).unwrap();

    // Non-admin bob subscribes BEFORE `mb` has joined `tag`. Self-rooting at
    // `bob_id` keeps bob off `mb`'s live multicast tree so bob can only catch
    // up by pulling from `mb`.
    b.subscribe(
        tag,
        vec![bob_id],
        Some(c.cap("bob", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    let bob_refusals = || {
        status(&c, "bob")
            .dropped
            .get("mailbox_pull_refused")
            .copied()
            .unwrap_or(0)
    };
    wait_until("bob's initial Pull refused as NOT_SERVED", || {
        bob_refusals() == 1
    });

    // Now alice joins `mb` and publishes a message; `mb` logs it.
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving tag", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
    let payload = b"stored-after-initial-refusal".to_vec();
    a.send(tag, payload.clone()).unwrap();
    wait_until("mb logged message", || rows(&c, "mb", "mailbox_log") == 1);

    // Without any link bounce or manual trigger, bob's 5s bounded pull retry
    // fires automatically and delivers the message from `mb`.
    let delivery = {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(d) = b.next(Duration::from_millis(300)).unwrap() {
                b.ack(d.src, d.msg_id).unwrap();
                break d;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for bounded pull retry delivery"
            );
        }
    };
    assert_eq!(delivery.group, Some(tag));
    assert_eq!(delivery.src, alice);
    assert_eq!(delivery.payload, payload);
    assert_eq!(
        delivery.meta,
        Some(node::app::DeliveryMeta::Mailbox { mailbox: mb })
    );

    // Unsubscribing a group with a scheduled retry cancels further retries.
    let admin = c.admin_key();
    let cap2 = Capability::issue_with(
        &node::crypto::KeySigner(&admin),
        2,
        c.nodes[c.idx("bob")].id,
        Right::Subscribe,
        1,
    );
    let tag2 = cap2.tag();
    let before_tag2 = bob_refusals();
    b.subscribe(tag2, vec![bob_id], Some(cap2), vec![mb])
        .unwrap();
    wait_until("second group's initial Pull refused", || {
        bob_refusals() == before_tag2 + 1
    });
    b.unsubscribe(tag2).unwrap();
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(
        bob_refusals(),
        before_tag2 + 1,
        "unsubscribed group must not fire scheduled pull retry"
    );
}

/// Mobile resume / network change (`Embedded::network_changed`) triggers a
/// mailbox pull when a dialed link is up, catching up missed mailbox messages
/// even when the connection stayed up without firing `on_link_up`
/// (spec/mailbox.md §6).
#[test]
fn network_changed_pulls_missed_mailbox_messages_while_dialed_link_is_up() {
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "mb", "bob"],
        &[("alice", "mb"), ("mb", "bob")],
        "cachedref",
        "mailbox 8388608\nrefresh 5\n",
    );
    c.start("alice");
    c.start("mb");

    // Spawn `bob` in-process as an embedded node dialing `mb` so we can invoke
    // `Embedded::network_changed()` directly.
    let bob_node = &c.nodes[c.idx("bob")];
    let bob_cfg = node::config::NodeConfig::load(&bob_node.cfg_path).unwrap();
    let bob = node::daemon::spawn(
        bob_cfg,
        node::daemon::Paths {
            data: bob_node.dir.clone(),
        },
    )
    .unwrap();
    let mut b = bob.connect("chat").unwrap();
    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let mb = c.nodes[c.idx("mb")].id;
    let bob_id = c.nodes[c.idx("bob")].id;
    wait_until("bob's dialed link and routes to mb are up", || {
        b.peers().unwrap().iter().any(|p| p.up)
            && b.status().unwrap().routes.iter().any(|(d, _)| *d == mb)
    });
    wait_until("alice <-> mb <-> bob routes converged", || {
        status(&c, "alice").routes.iter().any(|(d, _)| *d == mb)
            && status(&c, "mb").routes.iter().any(|(d, _)| *d == alice)
            && status(&c, "mb").routes.iter().any(|(d, _)| *d == bob_id)
    });
    let mut a = c.client("alice");
    a.subscribe(
        tag,
        vec![alice],
        Some(c.cap("alice", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    a.grant_publish(c.cap("alice", Right::Publish, 1)).unwrap();
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving tag", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });

    // Bob subscribes (non-admin) self-rooted at `bob_id` so live multicast
    // never reaches bob; initial pull completes against the empty log.
    b.subscribe(
        tag,
        vec![bob_id],
        Some(c.cap("bob", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(1));

    // Alice publishes a message that `mb` stores while bob's dialed link stays
    // up (so `on_link_up` never fires).
    let payload = b"missed-while-suspended".to_vec();
    a.send(tag, payload.clone()).unwrap();
    wait_until("mb logged message", || rows(&c, "mb", "mailbox_log") == 1);
    assert!(
        b.next(Duration::from_millis(500)).unwrap().is_none(),
        "bob must not have received the message live before network_changed"
    );

    // Triggering network_changed while the dialed link is up pulls at once.
    bob.network_changed().unwrap();
    let delivery = b
        .next(Duration::from_secs(10))
        .unwrap()
        .expect("network_changed must pull missed mailbox message");
    b.ack(delivery.src, delivery.msg_id).unwrap();
    assert_eq!(delivery.group, Some(tag));
    assert_eq!(delivery.src, alice);
    assert_eq!(delivery.payload, payload);
    assert_eq!(
        delivery.meta,
        Some(node::app::DeliveryMeta::Mailbox { mailbox: mb })
    );
    drop(b);
    bob.shutdown().unwrap();
}
