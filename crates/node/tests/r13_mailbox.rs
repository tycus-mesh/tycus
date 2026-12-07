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

fn wait_until(what: &str, f: impl Fn() -> bool) {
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
        "mailbox 67108864\nrefresh 5\n",
    );
    c.configure(
        "mb",
        &format!("mailbox_allow {}\n", node::config::hex(&c.tag().0)),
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
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving, on alice's tree", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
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

/// A mailbox charges each group its full cap: with a total of two caps,
/// a third group is refused with `Refused` (full), however little the two
/// hold, and the mailbox keeps serving those, a repeat `Join` included.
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
    for nonce in [1, 2, 3] {
        let approved = GroupTag::derive(&admin.public(), nonce);
        c.configure(
            "mb",
            &format!("mailbox_allow {}\n", node::config::hex(&approved.0)),
        );
    }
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

    // This admin can issue a valid capability for other groups, but only
    // the three configured tags may claim a slot.
    let unapproved =
        Capability::issue_with(&node::crypto::KeySigner(&admin), 4, mb, Right::Subscribe, 1);
    a.send_to(mb, join(unapproved.tag(), &[alice], &unapproved), None)
        .unwrap();
    wait_until("unapproved Join counted", || {
        status(&c, "mb").dropped.get("mailbox_join_unapproved") == Some(&1)
    });
    assert_eq!(rows(&c, "mb", "mailbox_groups"), 0);
    assert_eq!(rows(&c, "mb", "subs"), 0);
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });
    std::thread::sleep(Duration::from_secs(1));
    a.send(tag, vec![4; 100]).unwrap();
    wait_until("the entry stored", || rows(&c, "mb", "mailbox_log") == 1);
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
    a.send_to(
        mb,
        join(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(2));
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

    // A mailbox upgraded with no approvals retains both logs and accepts
    // a replacement subscription for an already admitted group.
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
