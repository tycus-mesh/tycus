//! The chat layer against an in-process network of fake daemons.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use ::identity::NodeKey;
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, MsgId, NodeId};

use super::*;
use crate::crypto::KeySigner;

#[derive(Default)]
struct Net {
    /// Sends answer `Sent.expires_s` 0, so each attempt's deadline passes
    /// at once (otherwise an hour).
    expire_at_once: bool,
    inbox: BTreeMap<NodeId, VecDeque<AppDelivery>>,
    subs: BTreeMap<GroupTag, BTreeSet<NodeId>>,
    idem: BTreeMap<(NodeId, [u8; 16]), MsgId>,
    /// Effects actually applied, by kind (for exactly-once checks).
    effects: Vec<(NodeId, &'static str, Vec<u8>)>,
    /// One-shot daemon errors for queued revocations.
    revoke_errors: BTreeMap<NodeId, anyhow::Error>,
    /// Hold back group deliveries to these nodes (to reorder).
    held: BTreeMap<NodeId, Vec<AppDelivery>>,
    hold_for: BTreeSet<NodeId>,
}

struct Fake {
    me: NodeId,
    key: NodeKey,
    net: Rc<RefCell<Net>>,
}

impl Fake {
    fn deliver(net: &mut Net, to: NodeId, d: AppDelivery) {
        if net.hold_for.contains(&to) {
            net.held.entry(to).or_default().push(d);
        } else {
            net.inbox.entry(to).or_default().push_back(d);
        }
    }

    fn sent(&self, idem: [u8; 16], kind: &'static str, payload: &[u8]) -> Option<MsgId> {
        let mut net = self.net.borrow_mut();
        if let Some(id) = net.idem.get(&(self.me, idem)) {
            return Some(*id);
        }
        let id = MsgId(random());
        net.idem.insert((self.me, idem), id);
        net.effects.push((self.me, kind, payload.to_vec()));
        None
    }

    fn reply(&self, msg_id: MsgId) -> Sent {
        Sent {
            msg_id,
            expires_s: if self.net.borrow().expire_at_once {
                0
            } else {
                3600
            },
        }
    }
}

impl Daemon for Fake {
    fn send_group(&mut self, tag: GroupTag, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent> {
        anyhow::ensure!(
            payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
            "payload over {} bytes",
            crate::daemon::MAX_GROUP_PAYLOAD
        );
        if let Some(id) = self.sent(idem, "group", &payload) {
            return Ok(self.reply(id));
        }
        let id = self.net.borrow().idem[&(self.me, idem)];
        let mut net = self.net.borrow_mut();
        let to: Vec<NodeId> = net
            .subs
            .get(&tag)
            .into_iter()
            .flatten()
            .copied()
            .filter(|n| *n != self.me)
            .collect();
        for n in to {
            Fake::deliver(
                &mut net,
                n,
                AppDelivery {
                    msg_id: id,
                    src: self.me,
                    group: Some(tag),
                    payload: payload.clone(),
                    meta: None,
                },
            );
        }
        drop(net);
        Ok(self.reply(id))
    }
    fn send_to(&mut self, dest: NodeId, payload: Vec<u8>, idem: [u8; 16]) -> Result<Sent> {
        anyhow::ensure!(
            payload.len() <= crate::daemon::MAX_UNICAST,
            "unicast payload over {} bytes ({} B)",
            crate::daemon::MAX_UNICAST,
            payload.len()
        );
        if let Some(id) = self.sent(idem, "unicast", &payload) {
            return Ok(self.reply(id));
        }
        let id = self.net.borrow().idem[&(self.me, idem)];
        self.net
            .borrow_mut()
            .inbox
            .entry(dest)
            .or_default()
            .push_back(AppDelivery {
                msg_id: id,
                src: self.me,
                group: None,
                payload,
                meta: None,
            });
        Ok(self.reply(id))
    }
    fn issue_cap(
        &mut self,
        nonce: u32,
        node: NodeId,
        right: Right,
        version: u32,
    ) -> Result<Capability> {
        Ok(Capability::issue_with(
            &KeySigner(&self.key),
            nonce,
            node,
            right,
            version,
        ))
    }
    fn subscribe(
        &mut self,
        tag: GroupTag,
        _roots: Vec<NodeId>,
        _cap: Capability,
        mailboxes: Vec<NodeId>,
    ) -> Result<()> {
        let mut net = self.net.borrow_mut();
        net.subs.entry(tag).or_default().insert(self.me);
        net.effects
            .push((self.me, "subscribe", postcard::to_stdvec(&mailboxes)?));
        Ok(())
    }
    fn set_mailboxes(&mut self, _tag: GroupTag, mailboxes: Vec<NodeId>) -> Result<()> {
        self.net.borrow_mut().effects.push((
            self.me,
            "set_mailboxes",
            postcard::to_stdvec(&mailboxes)?,
        ));
        Ok(())
    }
    fn grant_publish(&mut self, _cap: Capability) -> Result<()> {
        Ok(())
    }
    fn unsubscribe(&mut self, tag: GroupTag) -> Result<()> {
        let mut net = self.net.borrow_mut();
        if let Some(s) = net.subs.get_mut(&tag) {
            s.remove(&self.me);
        }
        net.effects.push((self.me, "unsubscribe", tag.0.to_vec()));
        Ok(())
    }
    fn revoke(
        &mut self,
        tag: GroupTag,
        _nonce: u32,
        subject: NodeId,
        _rights: Vec<Right>,
        version: u32,
    ) -> Result<()> {
        let mut net = self.net.borrow_mut();
        if let Some(error) = net.revoke_errors.remove(&subject) {
            return Err(error);
        }
        if let Some(s) = net.subs.get_mut(&tag) {
            s.remove(&subject);
        }
        net.effects
            .push((self.me, "revoke", version.to_be_bytes().to_vec()));
        Ok(())
    }
    fn next(&mut self) -> Result<Option<AppDelivery>> {
        Ok(self
            .net
            .borrow()
            .inbox
            .get(&self.me)
            .and_then(|q| q.front().cloned()))
    }
    fn ack(&mut self, src: NodeId, msg_id: MsgId) -> Result<()> {
        let mut net = self.net.borrow_mut();
        let q = net.inbox.entry(self.me).or_default();
        if let Some(index) = q.iter().position(|d| d.src == src && d.msg_id == msg_id) {
            q.remove(index);
        }
        Ok(())
    }
}

struct Member {
    dir: tempfile::TempDir,
    secret: [u8; 32],
    d: Fake,
}

impl Member {
    fn new(net: &Rc<RefCell<Net>>) -> Self {
        let secret: [u8; 32] = random();
        let key = NodeKey::from_secret(secret);
        let me = NodeId(key.node_id());
        let d = Fake {
            me,
            key,
            net: net.clone(),
        };
        Self {
            dir: tempfile::tempdir().unwrap(),
            secret,
            d,
        }
    }
    fn id(&self) -> NodeId {
        self.d.me
    }
    /// A fresh `Chat` over this member's directory (as a new CLI run).
    fn chat(&self) -> Chat<NodeKey> {
        Chat::open(self.dir.path(), NodeKey::from_secret(self.secret)).unwrap()
    }
    fn sync(&mut self) -> SyncStats {
        let mut c = self.chat();
        c.sync(&mut self.d).unwrap()
    }
    fn texts(&self, tag: GroupTag) -> Vec<(NodeId, String)> {
        self.chat()
            .history(tag)
            .unwrap()
            .into_iter()
            .map(|l| (l.src, l.text))
            .collect()
    }
}

fn effects(net: &Rc<RefCell<Net>>, kind: &str) -> usize {
    net.borrow().effects.iter().filter(|e| e.1 == kind).count()
}

/// alice creates a conversation, bob joins through an offer.
fn pair() -> (Rc<RefCell<Net>>, Member, Member, GroupTag) {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    (net, alice, bob, tag)
}

#[test]
fn two_members_converse_both_ways() {
    let (_net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "hi bob", &mut alice.d).unwrap();
    bob.sync();
    bob.chat().send(tag, "hi alice", &mut bob.d).unwrap();
    alice.sync();
    let (a, b) = (alice.id(), bob.id());
    let want = vec![(a, "hi bob".to_owned()), (b, "hi alice".to_owned())];
    assert_eq!(alice.texts(tag), want);
    assert_eq!(bob.texts(tag), want);
    let roster: BTreeSet<_> = alice.chat().status().unwrap()[0]
        .roster
        .iter()
        .copied()
        .collect();
    assert_eq!(roster, BTreeSet::from([a, b]));
}

/// Each conversation's latest line, with its time and delivery; one
/// without history has none.
#[test]
fn last_lines_are_each_conversations_latest() {
    let (_net, mut alice, mut bob, tag) = pair();
    let empty = alice
        .chat()
        .create("empty", Vec::new(), &mut alice.d)
        .unwrap();
    assert!(alice.chat().last_lines().unwrap().is_empty());
    let before = now_s();
    alice.chat().send(tag, "first", &mut alice.d).unwrap();
    bob.sync();
    bob.chat().send(tag, "second", &mut bob.d).unwrap();
    alice.sync();
    let last = alice.chat().last_lines().unwrap();
    assert_eq!(last.len(), 1, "{last:?}");
    assert!(!last.contains_key(&empty));
    let l = &last[&tag];
    assert_eq!(
        (l.src, l.text.as_str(), l.delivery),
        (bob.id(), "second", None)
    );
    assert!((before..=now_s()).contains(&l.at), "{}", l.at);
    // Own: with its delivery state, as in history.
    let l = &bob.chat().last_lines().unwrap()[&tag];
    let h = bob.chat().history(tag).unwrap();
    assert_eq!(Some(l), h.last());
    assert!(l.delivery.is_some());
    assert!(h.iter().all(|l| (before..=now_s()).contains(&l.at)));
}

#[test]
fn admin_crash_after_add_resends_the_exact_welcome_once() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    {
        let mut c = alice.chat();
        c.crash_at = Some("chat_sync_after_commit");
        assert!(
            c.sync(&mut alice.d).is_err(),
            "crashed after the add committed"
        );
        assert_eq!(
            c.outstanding().unwrap(),
            2,
            "commit and welcome saved, not sent"
        );
    }
    assert_eq!(effects(&net, "unicast"), 1, "only bob's knock so far");
    // Crash again after the first action ran but before it was deleted.
    {
        let mut c = alice.chat();
        c.crash_at = Some("chat_action_before_done");
        assert!(c.drain(&mut alice.d).is_err());
    }
    alice.sync();
    bob.sync();
    assert_eq!(
        effects(&net, "unicast"),
        2,
        "one knock, one welcome: sent exactly once"
    );
    let roster = bob.chat().status().unwrap()[0].roster.len();
    assert_eq!(roster, 2, "bob joined from the saved welcome");
    alice.chat().send(tag, "after crash", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "after crash".to_owned())]);
}

#[test]
fn joiner_crash_after_accept_reuses_its_knock() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    {
        let mut c = bob.chat();
        c.crash_at = Some("chat_accept_after_commit");
        assert!(c.accept(&offer, &mut bob.d).is_err());
    }
    // The rerun sends the stored Knock; a further accept (still pending)
    // knocks again: every Knock carries the same single KeyPackage.
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    let knocks: BTreeSet<Vec<u8>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.1 == "unicast")
        .map(|e| e.2.clone())
        .collect();
    assert_eq!(knocks.len(), 1, "one KeyPackage, never regenerated");
    let s = alice.sync();
    assert_eq!(s.dropped, 0, "repeat knocks are answered, not refused");
    // bob (a fresh CLI run) joins with the key material stored at accept
    // time; the re-sent Welcomes after that are harmless.
    let s = bob.sync();
    assert_eq!(s.dropped, 0);
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);
    assert_eq!(
        alice.chat().status().unwrap()[0].roster.len(),
        2,
        "added once"
    );
}

#[test]
fn lost_welcome_is_recovered_by_knocking_again() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    // The Welcome is lost (expired in transit).
    let welcome = net.borrow_mut().inbox.remove(&bob.id()).unwrap()[0]
        .payload
        .clone();
    assert!(bob.chat().status().unwrap().is_empty(), "not joined");
    // Long after the offer expired, bob (a current member) knocks again;
    // alice re-sends the exact same Welcome.
    alice
        .chat()
        .conn
        .execute("UPDATE offers SET expires = 0", [])
        .unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    let before = effects(&net, "group");
    alice.sync();
    assert_eq!(effects(&net, "group"), before, "no commit: nothing changed");
    assert_eq!(
        net.borrow().inbox[&bob.id()][0].payload,
        welcome,
        "the same Welcome"
    );
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);
    alice.chat().send(tag, "made it", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "made it".to_owned())]);
}

#[test]
fn stale_welcome_is_replaced_after_the_group_moved_on() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    net.borrow_mut().inbox.remove(&bob.id()); // bob's Welcome lost
    // The group moves on (carol joins) before bob knocks again.
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    let before = net.borrow().effects.len();
    alice.sync();
    let commits_sent = net.borrow().effects[before..]
        .iter()
        .filter(|(_, kind, payload)| *kind == "group" && payload.first() == Some(&envelope::COMMIT))
        .count();
    assert_eq!(
        commits_sent, 1,
        "one commit removes the stale leaf and adds the new one"
    );
    bob.sync();
    carol.sync();
    let roster = |m: &Member| m.chat().status().unwrap()[0].roster.len();
    assert_eq!((roster(&alice), roster(&bob), roster(&carol)), (3, 3, 3));
    assert!(carol.chat().dropped().unwrap().is_empty());
    alice.chat().send(tag, "all three", &mut alice.d).unwrap();
    bob.sync();
    carol.sync();
    assert_eq!(bob.texts(tag).len(), 1);
    assert_eq!(carol.texts(tag).len(), 1);
}

/// Unicast needs no capability, so conversation traffic taken from it
/// would pass a publisher every router has revoked; and a bootstrap
/// envelope has no business on a group.
#[test]
fn envelopes_are_held_to_the_path_their_type_travels() {
    let (net, mut alice, mut bob, tag) = pair();
    // bob's genuine message to the group, captured and re-sent to alice
    // by unicast instead.
    net.borrow_mut().hold_for.insert(alice.id());
    bob.chat().send(tag, "from bob", &mut bob.d).unwrap();
    let held = net.borrow_mut().held.remove(&alice.id()).unwrap();
    net.borrow_mut().hold_for.clear();
    let genuine = held.into_iter().find(|d| d.src == bob.id()).unwrap();
    assert_eq!(genuine.group, Some(tag));
    let to = alice.id();
    let other_tag = alice.chat().create("other", vec![], &mut alice.d).unwrap();
    let oc = alice.chat().offer(other_tag, 600).unwrap();
    bob.chat().accept(&oc, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    let push = |d: AppDelivery| net.borrow_mut().inbox.entry(to).or_default().push_back(d);
    push(AppDelivery {
        msg_id: MsgId([9; 8]),
        group: None,
        ..genuine.clone()
    });
    // The same on an unknown group, and on a second active conversation at
    // the same epoch where bob is also a member.
    push(AppDelivery {
        msg_id: MsgId([10; 8]),
        group: Some(GroupTag([0xEE; 16])),
        ..genuine.clone()
    });
    push(AppDelivery {
        msg_id: MsgId([11; 8]),
        group: Some(other_tag),
        ..genuine.clone()
    });
    let s = alice.sync();
    assert_eq!(s.dropped, 3, "all three refused");
    assert!(alice.texts(tag).is_empty());
    assert!(alice.texts(other_tag).is_empty());
    let reasons = alice.chat().dropped().unwrap();
    assert!(
        reasons.iter().any(|r| r.contains("sent by unicast")),
        "{reasons:?}"
    );
    assert!(
        reasons.iter().any(|r| r.contains("no such conversation")),
        "{reasons:?}"
    );
    // The refused copies burned nothing: the genuine one still decrypts.
    push(genuine);
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (1, 0));
    assert_eq!(alice.texts(tag), vec![(bob.id(), "from bob".to_owned())]);
}

#[test]
fn a_member_cannot_burn_anothers_message() {
    let (net, mut alice, mut bob, tag) = pair();
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();
    // carol captures bob's ciphertext to alice and republishes it as hers,
    // ahead of bob's genuine copy.
    net.borrow_mut().hold_for.insert(alice.id());
    bob.chat().send(tag, "from bob", &mut bob.d).unwrap();
    let held = net.borrow_mut().held.remove(&alice.id()).unwrap();
    net.borrow_mut().hold_for.clear();
    let genuine = held.into_iter().find(|d| d.src == bob.id()).unwrap();
    let forged = AppDelivery {
        msg_id: MsgId([9; 8]),
        src: carol.id(),
        group: genuine.group,
        payload: genuine.payload.clone(),
        meta: None,
    };
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(forged);
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(genuine);
    let s = alice.sync();
    assert_eq!(s.dropped, 1, "the forgery is refused");
    assert_eq!(
        alice.texts(tag),
        vec![(bob.id(), "from bob".to_owned())],
        "bob's copy still decrypts"
    );
}

#[test]
fn bogus_future_epochs_are_bounded() {
    let (net, mut alice, mut bob, tag) = pair();
    let ours = bob.chat().status().unwrap()[0].epoch;
    let bob_id = bob.id();
    // An MLS PrivateMessage: version (2) wire format (2) group id (1-byte
    // length + 16) then the epoch (u64, big-endian), readable before
    // decryption. A member patches it.
    let forged = |n: u8, epoch: u64, alice: &mut Member| -> AppDelivery {
        alice.chat().send(tag, "x", &mut alice.d).unwrap();
        let mut d = net
            .borrow_mut()
            .inbox
            .get_mut(&bob_id)
            .unwrap()
            .pop_back()
            .unwrap();
        let env = Envelope::decode_for(&d.payload, d.group).unwrap().unwrap();
        let Body::App { mut msg } = env.body else {
            panic!("not an app message")
        };
        assert_eq!(&msg[5..21], &tag.0, "group id where expected");
        msg[21..29].copy_from_slice(&epoch.to_be_bytes());
        d.payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()
        .unwrap();
        d.msg_id = MsgId([n; 8]);
        d
    };
    let far = forged(1, 1_000_000, &mut alice);
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(far);
    let s = bob.sync();
    assert_eq!(
        (s.dropped, bob.chat().status().unwrap()[0].pending),
        (1, 0),
        "far epochs refused"
    );
    assert!(
        bob.chat().status().unwrap()[0].out_of_sync,
        "too far ahead: out of sync"
    );
    // Near-future ones are buffered, but only a bounded number per sender.
    for n in 2..50u8 {
        let d = forged(n, ours + 1, &mut alice);
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_back(d);
    }
    bob.sync();
    assert_eq!(
        bob.chat().status().unwrap()[0].pending,
        MAX_PENDING_PER_SENDER
    );
}

/// A member back after several key rotations can get live messages before
/// its mailbox pull has caught up. They wait for the commits before them
/// (spec/mls.md §7).
#[test]
fn live_messages_ahead_of_a_catch_up_are_not_lost() {
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().hold_for.insert(bob.id());
    for i in 0..5 {
        alice.chat().rotate_key(tag, &mut alice.d).unwrap();
        alice
            .chat()
            .send(tag, &format!("text {i}"), &mut alice.d)
            .unwrap();
    }
    let missed = net.borrow_mut().held.remove(&bob.id()).unwrap();
    net.borrow_mut().hold_for.clear();
    assert_eq!(missed.len(), 10);
    // The last rotation and its text arrive live, then the mailbox serves
    // everything in order, those two again included.
    for (msgs, waiting) in [(&missed[8..], 2), (&missed[..], 0)] {
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .extend(msgs.iter().cloned());
        bob.sync();
        let st = &bob.chat().status().unwrap()[0];
        assert_eq!((st.pending, st.out_of_sync), (waiting, false));
    }

    let (a, b) = (alice.chat().status().unwrap(), bob.chat().status().unwrap());
    assert_eq!((b[0].epoch, b[0].out_of_sync), (a[0].epoch, false));
    assert_eq!(bob.chat().dropped().unwrap(), Vec::<String>::new());
    // What waited can come out just ahead of older texts.
    let mut texts: Vec<_> = bob.texts(tag).into_iter().map(|t| t.1).collect();
    texts.sort();
    assert_eq!(texts, ["text 0", "text 1", "text 2", "text 3", "text 4"]);
}

#[test]
fn sync_crash_before_ack_does_not_duplicate_history() {
    let (_net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "once", &mut alice.d).unwrap();
    {
        let mut c = bob.chat();
        c.crash_at = Some("chat_sync_after_commit");
        assert!(c.sync(&mut bob.d).is_err());
    }
    let s = bob.sync();
    assert_eq!(s.duplicates, 1, "redelivered and absorbed");
    assert_eq!(bob.texts(tag), vec![(alice.id(), "once".to_owned())]);
}

#[test]
fn rejected_and_ignored_deliveries_have_bounded_bookkeeping() -> Result<()> {
    let (net, _alice, mut bob, tag) = pair();
    let mut chat = bob.chat();
    let processed = |c: &Chat<NodeKey>| {
        c.conn.query_row("SELECT count(*) FROM processed", [], |r| {
            r.get::<_, usize>(0)
        })
    };
    let before = processed(&chat)?;
    // Fill yesterday's diagnostics so four ordinary deliveries below cross the cap.
    let tx = chat.conn.transaction()?;
    for n in 0_i64..256 {
        tx.execute(
            "INSERT INTO dropped (src, msg_id, reason, at) VALUES (?1, ?2, 'old', 0)",
            params![&[0u8; 16], &n.to_be_bytes()],
        )?;
    }
    tx.commit()?;
    let src = NodeId([3; 16]);
    for (index, (group, payload)) in [
        (None, vec![]),
        (Some(tag), vec![]),
        (None, vec![0x7f]),
        (Some(tag), vec![0x7f]),
    ]
    .into_iter()
    .enumerate()
    {
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_back(AppDelivery {
                src,
                msg_id: MsgId((index as u64).to_be_bytes()),
                group,
                payload,
                meta: None,
            });
    }
    let stats = chat.sync(&mut bob.d)?;
    assert_eq!((stats.dropped, stats.processed), (2, 2));
    let reasons = chat.dropped()?;
    assert_eq!(reasons.len(), 256);
    assert_eq!(
        reasons
            .iter()
            .filter(|r| r.contains("empty envelope"))
            .count(),
        2
    );
    assert_eq!(processed(&chat)?, before);
    // An independent reoffer of a recently rejected group delivery uses its diagnostic.
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            src,
            msg_id: MsgId(1_u64.to_be_bytes()),
            group: Some(tag),
            payload: vec![],
            meta: None,
        });
    let replay = chat.sync(&mut bob.d)?;
    assert_eq!((replay.duplicates, replay.dropped), (1, 0));
    assert_eq!(chat.dropped()?, reasons);
    assert!(bob.d.next()?.is_none());
    Ok(())
}

#[test]
fn rejected_delivery_survives_both_ack_crash_boundaries() -> Result<()> {
    for point in ["chat_sync_after_commit", "chat_sync_after_ack"] {
        let net = Rc::new(RefCell::new(Net::default()));
        let mut bob = Member::new(&net);
        let delivery = AppDelivery {
            src: NodeId([3; 16]),
            msg_id: MsgId([1; 8]),
            group: None,
            payload: vec![],
            meta: None,
        };
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_back(delivery.clone());
        let mut chat = bob.chat();
        chat.crash_at = Some(point);
        assert!(
            chat.sync(&mut bob.d)
                .unwrap_err()
                .to_string()
                .contains(point)
        );
        let pending = |c: &Chat<NodeKey>| {
            c.conn
                .query_row("SELECT count(*) FROM pending_ack", [], |r| {
                    r.get::<_, usize>(0)
                })
        };
        assert_eq!(pending(&chat)?, 1);
        assert_eq!(bob.d.next()?.is_some(), point == "chat_sync_after_commit");
        drop(chat);

        // A different key can become the daemon's oldest pending delivery.
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_front(AppDelivery {
                msg_id: MsgId([2; 8]),
                payload: vec![0x7f],
                ..delivery
            });
        let mut reopened = bob.chat();
        let stats = reopened.sync(&mut bob.d)?;
        assert_eq!(stats.dropped, 0);
        assert_eq!(reopened.dropped()?.len(), 1);
        assert_eq!(pending(&reopened)?, 0);
        assert!(bob.d.next()?.is_none());
    }
    Ok(())
}

#[test]
fn mailbox_reoffer_after_live_ack_is_still_a_duplicate() -> Result<()> {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "only once", &mut alice.d)?;
    let mut delivery = bob.d.next()?.unwrap();
    bob.sync();
    delivery.meta = Some(DeliveryMeta::Mailbox {
        mailbox: NodeId([9; 16]),
    });
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(delivery);
    let stats = bob.sync();
    assert_eq!(
        (stats.processed, stats.duplicates, stats.dropped),
        (0, 1, 0)
    );
    assert_eq!(bob.texts(tag), vec![(alice.id(), "only once".into())]);
    Ok(())
}

#[test]
fn send_crash_before_done_sends_once() {
    let (net, mut alice, mut bob, tag) = pair();
    let before = effects(&net, "group");
    {
        let mut c = alice.chat();
        c.crash_at = Some("chat_action_before_done");
        assert!(c.send(tag, "exactly once", &mut alice.d).is_err());
    }
    alice.chat().drain(&mut alice.d).unwrap();
    assert_eq!(effects(&net, "group"), before + 1);
    bob.sync();
    assert_eq!(
        bob.texts(tag),
        vec![(alice.id(), "exactly once".to_owned())]
    );
}

#[test]
fn app_message_before_its_commit_waits_for_it() {
    let (net, mut alice, mut bob, tag) = pair();
    let mut carol = Member::new(&net);
    // bob's group deliveries are held so we can reorder them.
    net.borrow_mut().hold_for.insert(bob.id());
    let offer = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync(); // add commit (to bob, held) + welcome (to carol)
    carol.sync();
    carol
        .chat()
        .send(tag, "from the new epoch", &mut carol.d)
        .unwrap();
    // Release bob's held messages newest first: the app message before
    // the commit it depends on.
    let mut held = net.borrow_mut().held.remove(&bob.id()).unwrap();
    held.reverse();
    net.borrow_mut().hold_for.clear();
    for d in held {
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_back(d);
    }
    let s = bob.sync();
    assert_eq!(s.dropped, 0);
    assert_eq!(
        bob.texts(tag),
        vec![(carol.id(), "from the new epoch".to_owned())]
    );
    assert_eq!(bob.chat().status().unwrap()[0].pending, 0);
}

#[test]
fn removal_closes_the_conversation_for_the_removed_member() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    assert_eq!(effects(&net, "revoke"), 1, "network revocation issued");
    bob.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(st.closed, "bob's app saw its removal");
    assert!(bob.chat().send(tag, "still here?", &mut bob.d).is_err());
    // Asking to rejoin is bob's to try and the admin's to refuse.
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(alice.chat().dropped().unwrap()[0].contains("removed"));
    bob.sync();
    assert!(bob.chat().status().unwrap()[0].closed);
}

/// A Welcome that arrives late, after bob knocked again and the group
/// moved on: bob joins the leaf the re-add then removes, and his
/// conversation closes. Rejoining brings him back.
#[test]
fn a_late_welcome_then_a_readd_is_cured_by_rejoining() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    let w1 = net.borrow_mut().inbox.remove(&bob.id()).unwrap();
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    // bob retries (the same Knock); the group moved on, so he is re-added.
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    let w2 = net.borrow_mut().inbox.remove(&bob.id()).unwrap();
    // bob gets the first Welcome, the commits since it, then the second.
    let commits: Vec<Vec<u8>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == alice.id() && e.1 == "group")
        .map(|e| e.2.clone())
        .collect();
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        q.extend(w1);
        for (i, payload) in commits.into_iter().enumerate() {
            q.push_back(AppDelivery {
                msg_id: MsgId([0x40 + i as u8; 8]),
                src: alice.id(),
                group: Some(tag),
                payload,
                meta: None,
            });
        }
        q.extend(w2);
    }
    bob.sync();
    assert!(
        bob.chat().status().unwrap()[0].closed,
        "the re-add removed the leaf bob joined"
    );
    // Nobody asks bob: he has knocked again with a fresh KeyPackage.
    alice.sync();
    bob.sync();
    // GroupMeta and the second re-add commit reached bob's closed
    // conversation and were refused there, as was the first re-add's
    // Welcome, for the spent KeyPackage; the last Welcome then replaced
    // the group.
    assert_eq!(
        bob.chat().dropped().unwrap(),
        vec![
            "conversation closed".to_owned(),
            "welcome does not target this conversation's KeyPackage".to_owned(),
            "conversation closed".to_owned(),
        ]
    );
    carol.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(!st.closed);
    assert_eq!(st.roster.len(), 3);
    alice.chat().send(tag, "back", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "back".to_owned())]);
}

/// A backup keeps the stored Knock but not its private keys, so a restore
/// while a closed conversation waits to rejoin knocks with a fresh one.
#[cfg(feature = "backup")]
#[test]
fn a_restore_while_closed_and_rejoining_still_rejoins() {
    let (_net, mut alice, mut bob, tag) = pair();
    bob.chat()
        .conn
        .execute_batch("UPDATE conversations SET closed = 1; UPDATE joins SET state = 'rejoining';")
        .unwrap();
    let summary = bob.chat().recover_after_import().unwrap();
    assert_eq!(summary.member_rejoins, 1);
    bob.sync();
    alice.sync();
    bob.sync();
    assert!(!bob.chat().status().unwrap()[0].closed);
    alice.chat().send(tag, "back", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "back".to_owned())]);
}

/// A commit that only removes the member is the admin's choice: it does
/// not knock again.
#[test]
fn a_member_the_admin_removed_does_not_ask_to_rejoin() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .clear();
    bob.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(st.closed);
    assert!(!st.rejoining);
    assert!(net.borrow().inbox[&alice.id()].is_empty(), "no Knock sent");
}

/// A removed member's knock with a fresh KeyPackage (its offer replayed)
/// is refused, however it is built.
#[test]
fn removed_member_cannot_rejoin_with_a_fresh_key_package() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    // bob's app hasn't seen its removal yet (commit not synced), and asks
    // to rejoin: a fresh KeyPackage, the same offer.
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    net.borrow_mut().inbox.entry(bob.id()).or_default().clear();
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(
        alice
            .chat()
            .dropped()
            .unwrap()
            .iter()
            .any(|r| r.contains("removed"))
    );
    assert_eq!(alice.chat().status().unwrap()[0].roster.len(), 1);
}

/// Publish the plaintext `plain` on `tag` as `m` would.
fn send_plain(m: &mut Member, tag: GroupTag, plain: &[u8]) {
    let mut c = m.chat();
    let tx = c.conn.transaction().unwrap();
    let msg = {
        let provider = Provider::new(&tx);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        mls_bytes(
            &group
                .create_message(&provider, &MlsSigner(&c.id), plain)
                .unwrap(),
        )
        .unwrap()
    };
    let payload = Envelope {
        tag,
        body: Body::App { msg },
    }
    .encode()
    .unwrap();
    Chat::<NodeKey>::push(&tx, &Action::SendGroup { tag, payload }).unwrap();
    tx.commit().unwrap();
    c.drain(&mut m.d).unwrap();
}

#[test]
fn a_text_is_kept_once_per_sender_and_id() {
    let (_net, mut alice, mut bob, tag) = pair();
    let t = |text: &str| {
        Plain::Text {
            id: [7; 8],
            text: text.into(),
        }
        .encode()
    };
    // A retry: the same id, a new encryption.
    send_plain(&mut bob, tag, &t("once"));
    send_plain(&mut bob, tag, &t("once"));
    // An ack for a message alice never sent changes nothing; a type
    // mls.md doesn't define is ignored.
    send_plain(&mut bob, tag, &Plain::Ack { id: [1; 8] }.encode());
    send_plain(&mut bob, tag, &[0x7F, 1, 2, 3]);
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (4, 0));
    assert_eq!(alice.texts(tag), vec![(bob.id(), "once".to_owned())]);
    // An ack with a body is malformed, and refused.
    send_plain(&mut bob, tag, &[envelope::ACK, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (0, 1));
    assert!(alice.chat().dropped().unwrap()[0].contains("ack with a body"));
    // The same id from another sender is another message.
    send_plain(&mut alice, tag, &t("mine"));
    bob.sync();
    assert_eq!(
        bob.texts(tag),
        vec![(alice.id(), "mine".to_owned())],
        "bob's own sends aren't in its history (send_plain skips it)"
    );
}

/// A Welcome whose tree holds a leaf whose credential names another node
/// than its key's hash is refused whole (spec/mls.md §1).
#[test]
fn a_welcome_with_a_mismatched_leaf_is_refused() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    let knock = net.borrow_mut().inbox.remove(&alice.id()).unwrap()[0]
        .payload
        .clone();
    let Some(Envelope {
        body: Body::Knock { key_package, .. },
        ..
    }) = Envelope::decode(&knock).unwrap()
    else {
        panic!("not a knock")
    };
    let bob_kp = match MlsMessageIn::tls_deserialize_exact(&key_package)
        .unwrap()
        .extract()
    {
        MlsMessageBodyIn::KeyPackage(kp) => kp
            .validate(
                &openmls_rust_crypto::RustCrypto::default(),
                ProtocolVersion::Mls10,
            )
            .unwrap(),
        _ => panic!("not a key package"),
    };
    // eve's leaf: her key, but a credential naming another node.
    let eve = NodeKey::from_secret(random());
    let lying = CredentialWithKey {
        credential: BasicCredential::new(vec![9; 16]).into(),
        signature_key: eve.public().to_vec().into(),
    };
    let scratch = tempfile::tempdir().unwrap();
    let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
    let eve_kp = KeyPackage::builder()
        .build(
            GroupType::Classic.suite(),
            &Provider::new(&sconn),
            &MlsSigner(&eve),
            lying,
        )
        .unwrap()
        .key_package()
        .clone();
    // A rogue admin adds eve first, then welcomes bob into the poisoned tree.
    let welcome = {
        let c = alice.chat();
        let provider = Provider::new(&c.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let _ = group
            .add_members_without_update(&provider, &MlsSigner(&c.id), &[eve_kp])
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
        let (_commit, welcome, _) = group
            .add_members_without_update(&provider, &MlsSigner(&c.id), &[bob_kp])
            .unwrap();
        mls_bytes(&welcome).unwrap()
    };
    let nonce = store::conversation(&alice.chat().conn, tag)
        .unwrap()
        .unwrap()
        .nonce;
    let sub = alice
        .d
        .issue_cap(nonce, bob.id(), Right::Subscribe, 1)
        .unwrap();
    let publ = alice
        .d
        .issue_cap(nonce, bob.id(), Right::Publish, 1)
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([3; 8]),
            src: alice.id(),
            group: None,
            payload: Envelope {
                tag,
                body: Body::Welcome {
                    roots: vec![alice.id()],
                    mailboxes: vec![],
                    subscribe: Box::new(sub),
                    publish: Box::new(publ),
                    welcome,
                },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    let s = bob.sync();
    assert_eq!(s.dropped, 1);
    assert!(
        bob.chat().dropped().unwrap()[0].contains("doesn't match its key"),
        "{:?}",
        bob.chat().dropped().unwrap()
    );
    assert!(bob.chat().status().unwrap().is_empty(), "not joined");
}

/// The Welcome's mailbox list reaches the joiner's conversation and its
/// `Subscribe`.
#[test]
fn the_welcome_carries_the_mailbox_list() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let boxes = vec![NodeId([0xB0; 16]), NodeId([0xB1; 16])];
    let tag = alice
        .chat()
        .create("room", boxes.clone(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    let conv = store::conversation(&bob.chat().conn, tag).unwrap().unwrap();
    assert_eq!(conv.mailboxes, boxes);
    let subscribed: Vec<Vec<NodeId>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == bob.id() && e.1 == "subscribe")
        .map(|e| postcard::from_bytes(&e.2).unwrap())
        .collect();
    assert_eq!(subscribed, vec![boxes]);
}

/// At creation the admin sends each mailbox `Join` with a capability of
/// its own; one that refuses as full before the first Welcome leaves the
/// list, which is fixed once a Welcome is made (spec/mls.md §5).
#[test]
fn a_mailbox_that_refuses_at_creation_leaves_the_list() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let (full, ok) = (NodeId([0xB0; 16]), NodeId([0xB1; 16]));
    let tag = alice
        .chat()
        .create("room", vec![full, ok], &mut alice.d)
        .unwrap();
    for mb in [full, ok] {
        let j = net.borrow().inbox[&mb].front().unwrap().payload.clone();
        assert_eq!((j[0], &j[1..17], j[17]), (JOIN, &tag.0[..], 1));
        assert_eq!(&j[18..34], &alice.id().0, "rooted at the admin");
        let cap = Capability::decode(&j[34..]).unwrap();
        assert_eq!(
            (cap.node, cap.right, cap.tag()),
            (mb, Right::Subscribe, tag)
        );
    }
    let refused = |from: NodeId, reason: u8| AppDelivery {
        msg_id: MsgId(random()),
        src: from,
        group: None,
        payload: [&[REFUSED][..], &tag.0, &[reason]].concat(),
        meta: None,
    };
    let a = alice.id();
    let q = |d| net.borrow_mut().inbox.entry(a).or_default().push_back(d);
    // From a node the group doesn't list: refused.
    q(refused(NodeId([0xEE; 16]), FULL));
    q(refused(full, FULL));
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (1, 1));
    let list = |m: &Member| {
        store::conversation(&m.chat().conn, tag)
            .unwrap()
            .unwrap()
            .mailboxes
    };
    assert_eq!(list(&alice), vec![ok]);
    let subscribed: Vec<Vec<NodeId>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == a && e.1 == "subscribe")
        .map(|e| postcard::from_bytes(&e.2).unwrap())
        .collect();
    assert_eq!(subscribed, vec![vec![full, ok]]);
    let set_mbs: Vec<Vec<NodeId>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == a && e.1 == "set_mailboxes")
        .map(|e| postcard::from_bytes(&e.2).unwrap())
        .collect();
    assert_eq!(set_mbs, vec![vec![ok]]);
    assert_eq!(effects(&net, "revoke"), 1);
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert_eq!(list(&bob), vec![ok], "the Welcome carries the list");
    // After the first Welcome the list is fixed.
    q(refused(ok, FULL));
    alice.sync();
    assert_eq!(list(&alice), vec![ok]);
}

/// alice administers, bob and carol are members.
fn trio() -> (Rc<RefCell<Net>>, Member, Member, Member, GroupTag) {
    let (net, mut alice, mut bob, tag) = pair();
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();
    (net, alice, bob, carol, tag)
}

#[test]
fn a_member_leaves_by_proposing_its_own_removal() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();
    bob.chat().leave(tag, &mut bob.d).unwrap();
    // Leaving: still subscribed and open, but sending nothing and not
    // knocking again.
    let st = &bob.chat().status().unwrap()[0];
    assert!(st.leaving && !st.closed);
    assert_eq!(effects(&net, "unsubscribe"), 0);
    assert!(bob.chat().send(tag, "gone", &mut bob.d).is_err());
    assert!(bob.chat().rejoin(tag, &mut bob.d).is_err());
    // The admin commits the removal and revokes, as for `remove`.
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (1, 0));
    assert_eq!(effects(&net, "revoke"), 1);
    // bob sees the commit removing him: closed, and unsubscribed.
    let s = bob.sync();
    assert_eq!(s.dropped, 0, "{:?}", bob.chat().dropped().unwrap());
    assert!(bob.chat().status().unwrap()[0].closed);
    assert_eq!(effects(&net, "unsubscribe"), 1);
    let s = carol.sync();
    assert_eq!(s.dropped, 0, "{:?}", carol.chat().dropped().unwrap());
    let roster = |m: &Member| m.chat().status().unwrap()[0].roster.clone();
    assert_eq!(roster(&alice), roster(&carol));
    assert!(!roster(&alice).contains(&bob.id()));
    alice.chat().send(tag, "two of us", &mut alice.d).unwrap();
    carol.sync();
    assert_eq!(carol.texts(tag), vec![(alice.id(), "two of us".to_owned())]);
    // The admin can't leave its own conversation.
    assert!(alice.chat().leave(tag, &mut alice.d).is_err());
}

/// bob's proposal crosses a commit of the admin's (carol's removal), so
/// it dies with its epoch; bob proposes again in the new one, and is
/// removed once.
#[test]
fn a_leaving_member_proposes_again_after_a_crossing_commit() {
    let (net, mut alice, mut bob, carol, tag) = trio();
    bob.chat().leave(tag, &mut bob.d).unwrap();
    alice.chat().remove(tag, carol.id(), &mut alice.d).unwrap();
    let s = alice.sync();
    assert_eq!(s.dropped, 1, "the proposal is from a past epoch");
    assert_eq!(alice.chat().status().unwrap()[0].roster.len(), 2);
    let bob_id = bob.id();
    let proposals = |net: &Rc<RefCell<Net>>| {
        net.borrow()
            .effects
            .iter()
            .filter(|e| e.0 == bob_id && e.1 == "group" && e.2[0] == envelope::PROPOSAL)
            .count()
    };
    assert_eq!(proposals(&net), 1);
    // bob processes carol's removal (not his): he proposes again.
    let s = bob.sync();
    assert_eq!(s.dropped, 0, "{:?}", bob.chat().dropped().unwrap());
    assert_eq!(proposals(&net), 2);
    assert!(bob.chat().status().unwrap()[0].leaving);
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (1, 0));
    assert_eq!(effects(&net, "revoke"), 2, "carol's, then bob's");
    assert_eq!(alice.chat().status().unwrap()[0].roster, vec![alice.id()]);
    let s = bob.sync();
    assert_eq!(s.dropped, 0, "{:?}", bob.chat().dropped().unwrap());
    assert!(bob.chat().status().unwrap()[0].closed);
    assert_eq!(effects(&net, "unsubscribe"), 1);
    assert_eq!(proposals(&net), 2, "no proposal after the removal");
}

/// The revocation cut bob's branch before the removal commit reached
/// him: a second `leave` closes and unsubscribes without it.
#[test]
fn leaving_again_closes_without_the_commit() {
    let (net, mut alice, mut bob, _carol, tag) = trio();
    bob.chat().leave(tag, &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(effects(&net, "revoke"), 1);
    // The commit never reaches bob.
    net.borrow_mut().inbox.remove(&bob.id());
    let group_sends = effects(&net, "group");
    bob.chat().leave(tag, &mut bob.d).unwrap();
    assert_eq!(effects(&net, "group"), group_sends, "no proposal again");
    assert_eq!(effects(&net, "unsubscribe"), 1);
    let st = &bob.chat().status().unwrap()[0];
    assert!(st.closed && st.leaving);
    let left: Vec<_> = mls_rows(&bob)
        .into_iter()
        .filter(|(t, n)| *n > 0 && t != "openmls_sqlite_storage_migrations")
        .collect();
    assert_eq!(left, vec![], "MLS state left behind");
    assert!(bob.chat().leave(tag, &mut bob.d).is_err(), "already closed");
}

#[test]
fn the_admin_ignores_any_other_proposal() {
    let (net, mut alice, bob, carol, tag) = trio();
    // bob proposes carol's removal.
    let msg = {
        let c = bob.chat();
        let provider = Provider::new(&c.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let leaf = group
            .members()
            .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(carol.id()))
            .unwrap()
            .index;
        let (msg, _) = group
            .propose_remove_member(&provider, &MlsSigner(&c.id), leaf)
            .unwrap();
        mls_bytes(&msg).unwrap()
    };
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([5; 8]),
            src: bob.id(),
            group: Some(tag),
            payload: Envelope {
                tag,
                body: Body::Proposal { msg },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(
        alice.chat().dropped().unwrap()[0].contains("self-removal"),
        "{:?}",
        alice.chat().dropped().unwrap()
    );
    assert_eq!(alice.chat().status().unwrap()[0].roster.len(), 3);
    assert_eq!(effects(&net, "revoke"), 0);
}

/// bob misses a commit for good: what waited for it ages out, bob is told
/// it is out of sync, and rejoining (a fresh KeyPackage) brings it back.
#[test]
fn a_member_out_of_sync_rejoins() {
    let (net, mut alice, mut bob, tag) = pair();
    let mut carol = Member::new(&net);
    // carol's add commit never reaches bob.
    net.borrow_mut().hold_for.insert(bob.id());
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    net.borrow_mut().held.clear();
    net.borrow_mut().hold_for.clear();
    // A message from the epoch bob can't reach waits, then ages out.
    alice.chat().send(tag, "lost", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].pending, 1);
    assert!(!bob.chat().status().unwrap()[0].out_of_sync);
    bob.chat()
        .conn
        .execute("UPDATE pending SET at = 0", [])
        .unwrap();
    bob.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(st.out_of_sync && st.pending == 0);
    assert!(
        bob.chat()
            .dropped()
            .unwrap()
            .iter()
            .any(|r| r.contains("aged out"))
    );
    // Rejoin: alice replaces bob's stale leaf in one commit.
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    let before = net.borrow().effects.len();
    alice.sync();
    let commits_sent = net.borrow().effects[before..]
        .iter()
        .filter(|(_, kind, payload)| *kind == "group" && payload.first() == Some(&envelope::COMMIT))
        .count();
    assert_eq!(commits_sent, 1);
    let s = bob.sync();
    assert_eq!(s.dropped, 0, "{:?}", bob.chat().dropped().unwrap());
    carol.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(!st.out_of_sync && !st.closed);
    assert_eq!(st.roster.len(), 3);
    assert_eq!(carol.chat().status().unwrap()[0].roster.len(), 3);
    alice
        .chat()
        .send(tag, "welcome back", &mut alice.d)
        .unwrap();
    carol.chat().send(tag, "hi", &mut carol.d).unwrap();
    bob.sync();
    assert_eq!(
        bob.texts(tag),
        vec![
            (alice.id(), "welcome back".to_owned()),
            (carol.id(), "hi".to_owned())
        ]
    );
    bob.chat().send(tag, "back", &mut bob.d).unwrap();
    alice.sync();
    carol.sync();
    assert_eq!(carol.texts(tag).last().unwrap().1, "back");
    // A second rejoin later works the same way (another fresh leaf).
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    carol.sync();
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 3);
    alice.chat().send(tag, "again", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag).last().unwrap().1, "again");
}

#[test]
fn knocks_are_checked() {
    let (net, mut alice, _bob, tag) = pair();
    let mut eve = Member::new(&net);
    // A forged offer (wrong secret).
    let mut fake = alice.chat().offer(tag, 600).unwrap();
    fake.secret = [0; 16];
    eve.chat().accept(&fake, &mut eve.d).unwrap();
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(alice.chat().dropped().unwrap()[0].contains("valid offer"));
    assert_eq!(
        alice.chat().status().unwrap()[0].roster.len(),
        2,
        "eve not added"
    );
}

#[test]
fn an_undeliverable_action_does_not_block_others() {
    let (net, mut alice, mut bob, tag) = pair();
    // A unicast to a node with no route fails in the daemon; it waits
    // without holding back the conversation's own traffic.
    struct NoRoute<'a>(&'a mut Fake);
    impl Daemon for NoRoute<'_> {
        fn send_group(&mut self, t: GroupTag, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_group(t, p, i)
        }
        fn send_to(&mut self, _: NodeId, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("no route")
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, s: NodeId, m: MsgId) -> Result<()> {
            self.0.ack(s, m)
        }
    }
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    {
        let mut c = alice.chat();
        c.sync(&mut NoRoute(&mut alice.d)).unwrap(); // Welcome can't go
        assert_eq!(c.outstanding().unwrap(), 1, "the welcome waits");
        c.send(tag, "still flowing", &mut NoRoute(&mut alice.d))
            .unwrap();
    }
    bob.sync();
    assert_eq!(bob.texts(tag).len(), 1, "group traffic was not blocked");
    alice.sync(); // route back: the welcome goes
    carol.sync();
    assert_eq!(carol.chat().status().unwrap()[0].roster.len(), 3);
}

#[test]
fn due_in_names_the_next_timed_work() {
    let (net, mut alice, mut bob, tag) = pair();
    assert_eq!(alice.chat().due_in().unwrap(), None, "nothing timed");
    alice.chat().send(tag, "hi", &mut alice.d).unwrap();
    let due = alice.chat().due_in().unwrap().expect("a deadline");
    assert!(
        (3590..=3600).contains(&due),
        "the hour the fake grants: {due}"
    );
    bob.sync();
    alice.sync();
    assert_eq!(alice.chat().due_in().unwrap(), None, "acked");
    // A refused action is held and offered again each pass.
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    let to = carol.id();
    let mut c = alice.chat();
    c.sync(&mut NoRouteTo {
        d: &mut alice.d,
        to,
    })
    .unwrap();
    assert_eq!(c.due_in().unwrap(), Some(0), "the welcome waits");
}

/// A daemon whose unicasts to one node fail (no route), everything else
/// passing through.
struct NoRouteTo<'a> {
    d: &'a mut Fake,
    to: NodeId,
}

impl Daemon for NoRouteTo<'_> {
    fn send_group(&mut self, t: GroupTag, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
        self.d.send_group(t, p, i)
    }
    fn send_to(&mut self, dest: NodeId, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
        if dest == self.to {
            bail!("no route")
        }
        self.d.send_to(dest, p, i)
    }
    fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
        self.d.issue_cap(n, node, r, v)
    }
    fn subscribe(
        &mut self,
        t: GroupTag,
        r: Vec<NodeId>,
        c: Capability,
        m: Vec<NodeId>,
    ) -> Result<()> {
        self.d.subscribe(t, r, c, m)
    }
    fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
        self.d.set_mailboxes(t, m)
    }
    fn grant_publish(&mut self, c: Capability) -> Result<()> {
        self.d.grant_publish(c)
    }
    fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
        self.d.unsubscribe(t)
    }
    fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
        self.d.revoke(t, n, s, r, v)
    }
    fn next(&mut self) -> Result<Option<AppDelivery>> {
        self.d.next()
    }
    fn ack(&mut self, s: NodeId, m: MsgId) -> Result<()> {
        self.d.ack(s, m)
    }
}

#[test]
fn removed_member_cannot_rejoin_by_replaying_its_knock() {
    let (net, mut alice, bob, tag) = pair();
    let knock = net
        .borrow()
        .effects
        .iter()
        .find(|e| e.0 == bob.id() && e.1 == "unicast")
        .map(|e| e.2.clone())
        .unwrap();
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([42; 8]),
            src: bob.id(),
            group: None,
            payload: knock,
            meta: None,
        });
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(
        alice
            .chat()
            .dropped()
            .unwrap()
            .iter()
            .any(|r| r.contains("removed"))
    );
    assert_eq!(
        alice.chat().status().unwrap()[0].roster.len(),
        1,
        "bob stays out"
    );
}

#[test]
fn a_blocked_old_welcome_is_superseded_by_the_readd() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    let bob_id = bob.id();
    // bob's Welcome can't leave yet (no route), and stays queued.
    alice
        .chat()
        .sync(&mut NoRouteTo {
            d: &mut alice.d,
            to: bob_id,
        })
        .unwrap();
    // The group moves on: carol joins.
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice
        .chat()
        .sync(&mut NoRouteTo {
            d: &mut alice.d,
            to: bob_id,
        })
        .unwrap();
    carol.sync();
    // bob knocks again: alice re-adds him, dropping the stale queued
    // Welcome, so only the current one is ever sent.
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice
        .chat()
        .sync(&mut NoRouteTo {
            d: &mut alice.d,
            to: bob_id,
        })
        .unwrap();
    alice.sync(); // the route is back
    bob.sync();
    carol.sync();
    let st = |m: &Member| m.chat().status().unwrap()[0].roster.len();
    assert_eq!((st(&alice), st(&bob), st(&carol)), (3, 3, 3));
    alice.chat().send(tag, "everyone", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "everyone".to_owned())]);
    assert!(
        bob.chat().dropped().unwrap().is_empty(),
        "{:?}",
        bob.chat().dropped().unwrap()
    );
}

/// Where each of `m`'s own messages in `tag` stands, in order.
fn delivery(m: &Member, tag: GroupTag) -> Vec<Delivery> {
    m.chat()
        .history(tag)
        .unwrap()
        .into_iter()
        .filter(|l| l.src == m.id())
        .map(|l| l.delivery.expect("own messages have a state"))
        .collect()
}

/// Group messages `who` has published so far.
fn group_sends(net: &Rc<RefCell<Net>>, who: NodeId) -> Vec<Vec<u8>> {
    net.borrow()
        .effects
        .iter()
        .filter(|e| e.0 == who && e.1 == "group")
        .map(|e| e.2.clone())
        .collect()
}

/// Lose everything waiting in `who`'s inbox.
fn lose_inbox(net: &Rc<RefCell<Net>>, who: NodeId) {
    net.borrow_mut().inbox.remove(&who);
}

/// The (id, attempts, network id) of `m`'s only outgoing message.
fn outgoing(m: &Member) -> ([u8; 8], u32, Option<Vec<u8>>) {
    m.chat()
        .conn
        .query_row("SELECT msg_id, attempts, net_id FROM outgoing", [], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?.try_into().unwrap(),
                r.get(1)?,
                r.get(2)?,
            ))
        })
        .unwrap()
}

#[test]
fn the_recipient_acks_each_text_in_a_two_member_group() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "hi bob", &mut alice.d).unwrap();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);
    let bob_before = group_sends(&net, bob.id()).len();
    bob.sync();
    assert_eq!(group_sends(&net, bob.id()).len(), bob_before + 1, "an ack");
    let alice_before = group_sends(&net, alice.id()).len();
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Delivered]);
    assert_eq!(
        group_sends(&net, alice.id()).len(),
        alice_before,
        "acks are never acknowledged"
    );
    assert_eq!(
        delivery(&bob, tag),
        Vec::<Delivery>::new(),
        "bob sent no Text of its own"
    );
    let st = &alice.chat().status().unwrap()[0];
    assert_eq!((st.unacked, st.not_delivered), (0, 0));
}

#[test]
fn offline_offers_queue_one_fresh_join_per_mailbox() -> Result<()> {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mailbox = NodeId([0xB0; 16]);
    let tag = alice.chat().create("room", vec![mailbox], &mut alice.d)?;
    let first_join = net.borrow().inbox[&mailbox][0].clone();
    alice.chat().offer(tag, 600)?;
    alice.chat().offer(tag, 600)?;
    assert_eq!(net.borrow().inbox[&mailbox].len(), 1);
    alice.sync();
    alice.sync();
    let net = net.borrow();
    let joins = &net.inbox[&mailbox];
    assert_eq!(joins.len(), 2);
    assert_eq!(joins[1].payload, first_join.payload);
    assert_ne!(joins[1].msg_id, first_join.msg_id);
    Ok(())
}

#[test]
fn a_listed_mailboxs_stored_is_the_ack() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let (mbx, mbx2) = (NodeId([0xB0; 16]), NodeId([0xB1; 16]));
    let tag = alice
        .chat()
        .create("room", vec![mbx, mbx2], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    alice.chat().send(tag, "to the log", &mut alice.d).unwrap();
    let bob_before = group_sends(&net, bob.id()).len();
    bob.sync();
    assert_eq!(bob.texts(tag).len(), 1);
    assert_eq!(
        group_sends(&net, bob.id()).len(),
        bob_before,
        "a group a mailbox serves: the recipient doesn't ack"
    );
    let (_, _, net_id) = outgoing(&alice);
    let net_id = net_id.expect("the daemon took the attempt");
    let stored = |from: NodeId, about: NodeId| AppDelivery {
        msg_id: MsgId(random()),
        src: from,
        group: None,
        payload: [&[STORED][..], &tag.0, &about.0, &net_id].concat(),
        meta: None,
    };
    // Not from a listed mailbox, or about another node's message: refused.
    let stranger = NodeId([0xEE; 16]);
    let a = alice.id();
    let q = |d| net.borrow_mut().inbox.entry(a).or_default().push_back(d);
    q(stored(stranger, alice.id()));
    q(stored(mbx, bob.id()));
    let s = alice.sync();
    assert_eq!(s.dropped, 2);
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);
    let first_receipt = stored(mbx2, alice.id());
    q(first_receipt.clone());
    q(stored(mbx, alice.id()));
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (2, 0));
    assert_eq!(delivery(&alice, tag), vec![Delivery::Stored]);
    q(first_receipt);
    let replay = alice.sync();
    assert_eq!((replay.processed, replay.duplicates), (0, 1));
}

#[test]
fn no_ack_and_no_retry_in_three_without_a_mailbox() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, "all of you", &mut alice.d).unwrap();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Sent]);
    let before = |n: NodeId| group_sends(&net, n).len();
    let (b, c) = (before(bob.id()), before(carol.id()));
    bob.sync();
    carol.sync();
    assert_eq!((before(bob.id()), before(carol.id())), (b, c), "no acks");
    let a = before(alice.id());
    alice.sync();
    assert_eq!(before(alice.id()), a, "no retry");
    assert_eq!(delivery(&alice, tag), vec![Delivery::Sent]);
}

#[test]
fn an_unacked_text_is_sent_again_in_the_current_epoch() {
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, "lost once", &mut alice.d).unwrap();
    lose_inbox(&net, bob.id());
    let first = group_sends(&net, alice.id()).last().unwrap().clone();
    let epoch = |m: &Member| m.chat().status().unwrap()[0].epoch;
    // bob knocks again: a commit moves the group to a new epoch, still of
    // two members, before alice's deadline check.
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    let e0 = epoch(&alice);
    alice.sync();
    assert_eq!(epoch(&alice), e0 + 1);
    let (id, attempts, _) = outgoing(&alice);
    assert_eq!(attempts, 2);
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);
    let again = group_sends(&net, alice.id()).last().unwrap().clone();
    assert_ne!(again, first, "re-encrypted, not the old ciphertext");
    let Some(Envelope {
        body: Body::App { msg },
        ..
    }) = Envelope::decode_for(&again, Some(tag)).unwrap()
    else {
        panic!("the retry is an App message");
    };
    let pm = MlsMessageIn::tls_deserialize_exact(&msg)
        .unwrap()
        .try_into_protocol_message()
        .unwrap();
    assert_eq!(pm.epoch().as_u64(), e0 + 1, "in the current epoch");
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "lost once".to_owned())]);
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Delivered]);
    assert_eq!(outgoing(&alice).0, id);
}

#[test]
fn three_unacked_attempts_are_not_delivered_until_retried_by_hand() {
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, "anyone?", &mut alice.d).unwrap();
    let a = alice.id();
    let sends = || group_sends(&net, a).len();
    let start = sends();
    for _ in 0..4 {
        lose_inbox(&net, bob.id());
        alice.sync();
    }
    assert_eq!(
        sends(),
        start + MAX_ATTEMPTS as usize - 1,
        "3 attempts in all"
    );
    assert_eq!(delivery(&alice, tag), vec![Delivery::NotDelivered]);
    assert_eq!(alice.chat().status().unwrap()[0].not_delivered, 1);
    lose_inbox(&net, bob.id());
    let (id, ..) = outgoing(&alice);
    alice.chat().retry(tag, id, &mut alice.d).unwrap();
    assert_eq!(outgoing(&alice).1, 1, "the count starts again");
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);
    bob.sync();
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Delivered]);
    assert_eq!(bob.texts(tag).len(), 1);
    let e = alice.chat().retry(tag, id, &mut alice.d).unwrap_err();
    assert!(e.to_string().contains("not delivered"), "{e}");
}

#[test]
fn a_lost_ack_heals_when_the_receiver_acks_the_retry() {
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().expire_at_once = true;
    alice
        .chat()
        .send(tag, "did you get it?", &mut alice.d)
        .unwrap();
    bob.sync();
    lose_inbox(&net, alice.id()); // bob's ack
    alice.sync();
    assert_eq!(outgoing(&alice).1, 2, "sent again");
    let acks = group_sends(&net, bob.id()).len();
    let s = bob.sync();
    assert_eq!(s.processed, 1);
    assert_eq!(bob.texts(tag).len(), 1, "the duplicate is dropped");
    assert_eq!(group_sends(&net, bob.id()).len(), acks + 1, "and acked");
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Delivered]);
}

#[test]
fn a_leaving_member_does_not_ack() {
    let (net, mut alice, mut bob, tag) = pair();
    bob.chat().leave(tag, &mut bob.d).unwrap();
    alice.chat().send(tag, "bye?", &mut alice.d).unwrap();
    let before = group_sends(&net, bob.id()).len();
    bob.sync();
    assert_eq!(bob.texts(tag).len(), 1);
    assert_eq!(
        group_sends(&net, bob.id()).len(),
        before,
        "a leaving member sends no App, acks included"
    );
}

/// Rows in each OpenMLS table of `m`'s `chat.db`, by table.
fn mls_rows(m: &Member) -> BTreeMap<String, i64> {
    let c = m.chat();
    let tables: Vec<String> = {
        let mut st = c
            .conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'openmls_%'",
            )
            .unwrap();
        st.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    tables
        .into_iter()
        .map(|t| {
            let n = c
                .conn
                .query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))
                .unwrap();
            (t, n)
        })
        .collect()
}

#[cfg(feature = "backup")]
#[test]
fn restored_admin_history_ignores_old_admission_and_deletes_locally() -> Result<()> {
    let (net, mut alice, _, tag) = pair();
    let mut joiner = Member::new(&net);
    let old_offer = alice.chat().offer(tag, 600)?;
    // Exercise import of the earlier format, which retains the live admin's
    // keys, issued offers and cached Welcome.
    let summary = alice.chat().recover_after_import()?;
    assert_eq!(summary.admin_archived, BTreeSet::from([tag]));
    assert!(
        mls_rows(&alice)
            .iter()
            .all(|(table, n)| { table == "openmls_sqlite_storage_migrations" || *n == 0 })
    );

    joiner.chat().accept(&old_offer, &mut joiner.d)?;
    let before = net.borrow().effects.len();
    assert_eq!(alice.sync().dropped, 1);
    let mut archived = alice.chat();
    assert!(archived.status()?[0].closed);
    assert!(archived.offer(tag, 600).is_err());
    assert!(archived.accept(&old_offer, &mut alice.d).is_err());
    assert!(archived.rejoin(tag, &mut alice.d).is_err());
    assert!(archived.remove(tag, joiner.id(), &mut alice.d).is_err());
    archived.set_name("Restored Admin", &mut alice.d)?;
    archived.delete_conversation(tag, &mut alice.d)?;
    assert_eq!(archived.outstanding()?, 0);
    assert_eq!(net.borrow().effects.len(), before);
    Ok(())
}

/// A removed member keeps no MLS state for the group, its keys for the
/// epoch the removal left included; deletes overwrite (secure_delete).
#[test]
fn removal_deletes_the_groups_mls_state() {
    let (_net, mut alice, mut bob, tag) = pair();
    assert!(mls_rows(&bob)["openmls_epoch_keys_pairs"] > 0);
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    bob.sync();
    assert!(bob.chat().status().unwrap()[0].closed);
    let left: Vec<_> = mls_rows(&bob)
        .into_iter()
        .filter(|(t, n)| *n > 0 && t != "openmls_sqlite_storage_migrations")
        .collect();
    assert_eq!(left, vec![], "MLS state left behind");
    let on: i64 = bob
        .chat()
        .conn
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .unwrap();
    assert_eq!(on, 1);
}

/// A KeyPackage's private keys go with the join that was waiting on it
/// (spec/mls.md §6, Deleted data).
#[test]
fn a_dropped_join_deletes_its_key_package() {
    let key_packages = |m: &Member| mls_rows(m)["openmls_key_packages"];

    // Deleted while rejoining.
    let (_net, _alice, mut bob, tag) = pair();
    assert_eq!(key_packages(&bob), 0);
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    assert_eq!(key_packages(&bob), 1);
    bob.chat().delete_conversation(tag, &mut bob.d).unwrap();
    assert_eq!(key_packages(&bob), 0);

    // A move notice accepted, then dismissed before the Welcome.
    let (_net, mut alice, mut bob, old) = pair();
    let new = alice
        .chat()
        .rehome_conversation(old, None, None, None, &mut alice.d)
        .unwrap();
    bob.sync();
    bob.chat().accept_migration(old, new, &mut bob.d).unwrap();
    assert_eq!(key_packages(&bob), 1);
    assert!(bob.chat().dismiss_migration(old, new).unwrap());
    assert_eq!(key_packages(&bob), 0);

    // Moved to the new group while still rejoining the old one.
    let (_net, mut alice, mut bob, old) = pair();
    let new = alice
        .chat()
        .rehome_conversation(old, None, None, None, &mut alice.d)
        .unwrap();
    bob.sync();
    bob.chat().rejoin(old, &mut bob.d).unwrap();
    bob.chat().accept_migration(old, new, &mut bob.d).unwrap();
    assert_eq!(key_packages(&bob), 2);
    alice.sync();
    bob.sync();
    let st = bob.chat().status().unwrap();
    assert!(st.iter().any(|c| c.tag == new && !c.closed), "{st:?}");
    assert_eq!(key_packages(&bob), 0);
}

/// A KeyPackage an older build made has a lifetime, and may have outlived it.
/// Its join, and so its conversation, can still be deleted.
#[test]
fn a_join_with_an_expired_key_package_can_be_deleted() {
    let (_net, _alice, mut bob, tag) = pair();
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    {
        let c = bob.chat();
        c.conn
            .execute("DELETE FROM openmls_key_packages", [])
            .unwrap();
        let expired = KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(0, 1))
            .build(
                GroupType::Classic.suite(),
                &Provider::new(&c.conn),
                &MlsSigner(&c.id),
                credential(&c.id),
            )
            .unwrap();
        let knock = Envelope {
            tag,
            body: Body::Knock {
                proof: [0; 32],
                key_package: MlsMessageOut::from(expired.key_package().clone())
                    .tls_serialize_detached()
                    .unwrap(),
            },
        }
        .encode()
        .unwrap();
        c.conn
            .execute("UPDATE joins SET knock = ?1", params![knock])
            .unwrap();
    }
    assert_eq!(mls_rows(&bob)["openmls_key_packages"], 1);
    bob.chat().delete_conversation(tag, &mut bob.d).unwrap();
    assert_eq!(mls_rows(&bob)["openmls_key_packages"], 0);
}

/// While the app stays open, a deleted message is in neither `chat.db` nor
/// its log after the next pass (spec/mls.md §6, Deleted data).
#[test]
fn a_deleted_message_leaves_the_log_at_the_next_pass() {
    let (_net, mut alice, mut bob, tag) = pair();
    let text = "to be deleted for good";
    alice.chat().send(tag, text, &mut alice.d).unwrap();
    let on_disk = |m: &Member| {
        ["chat.db", "chat.db-wal"].into_iter().any(|f| {
            std::fs::read(m.dir.path().join(f))
                .unwrap()
                .windows(text.len())
                .any(|w| w == text.as_bytes())
        })
    };
    let mut open = bob.chat();
    open.sync(&mut bob.d).unwrap();
    assert!(on_disk(&bob));
    let msg_id = open.history(tag).unwrap()[0].id;
    assert!(open.delete_message(tag, alice.id(), msg_id).unwrap());
    open.sync(&mut bob.d).unwrap();
    assert!(!on_disk(&bob));
}

/// An idle pass must write nothing: the app runs one every tick.
#[test]
fn an_idle_pass_does_not_touch_the_database() {
    let (_net, _alice, mut bob, _tag) = pair();
    let mut open = bob.chat();
    open.sync(&mut bob.d).unwrap();
    let changes = open.conn.total_changes();
    for _ in 0..3 {
        open.sync(&mut bob.d).unwrap();
    }
    assert_eq!(open.conn.total_changes(), changes);
}

/// An `Ack` counts only where one applies (spec/delivery.md §5): from the
/// one other member of a two-person group no mailbox serves.
#[test]
fn an_ack_counts_only_where_one_applies() {
    // A group a mailbox serves: the mailbox's Stored is the ack, and a
    // member's Ack is refused.
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", vec![NodeId([0xB0; 16])], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    alice.chat().send(tag, "to the log", &mut alice.d).unwrap();
    let (id, ..) = outgoing(&alice);
    send_plain(&mut bob, tag, &Plain::Ack { id }.encode());
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(alice.chat().dropped().unwrap()[0].contains("no ack applies"));
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);

    // A message sent to two, still waiting when a third joins: the
    // newcomer can't settle it.
    let (net, mut alice, bob, tag) = pair();
    alice.chat().send(tag, "just us", &mut alice.d).unwrap();
    lose_inbox(&net, bob.id());
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    let (id, ..) = outgoing(&alice);
    send_plain(&mut carol, tag, &Plain::Ack { id }.encode());
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert_eq!(delivery(&alice, tag), vec![Delivery::Pending]);
}

/// A commit that adds a leaf whose credential doesn't name its key's
/// hash is refused whole, and the member stays in its epoch
/// (spec/mls.md §1).
#[test]
fn a_commit_adding_an_unbound_leaf_is_refused() {
    let (net, alice, mut bob, tag) = pair();
    let eve = NodeKey::from_secret(random());
    let lying = CredentialWithKey {
        credential: BasicCredential::new(vec![9; 16]).into(),
        signature_key: eve.public().to_vec().into(),
    };
    let scratch = tempfile::tempdir().unwrap();
    let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
    let eve_kp = KeyPackage::builder()
        .build(
            GroupType::Classic.suite(),
            &Provider::new(&sconn),
            &MlsSigner(&eve),
            lying,
        )
        .unwrap()
        .key_package()
        .clone();
    // A rogue admin adds her and publishes the commit.
    let commit = {
        let c = alice.chat();
        let provider = Provider::new(&c.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let (commit, _welcome, _) = group
            .add_members_without_update(&provider, &MlsSigner(&c.id), &[eve_kp])
            .unwrap();
        mls_bytes(&commit).unwrap()
    };
    let epoch = bob.chat().status().unwrap()[0].epoch;
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([5; 8]),
            src: alice.id(),
            group: Some(tag),
            payload: Envelope {
                tag,
                body: Body::Commit { msg: commit },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    let s = bob.sync();
    assert_eq!(s.dropped, 1);
    assert!(
        bob.chat().dropped().unwrap()[0].contains("doesn't match its key"),
        "{:?}",
        bob.chat().dropped().unwrap()
    );
    let st = &bob.chat().status().unwrap()[0];
    assert_eq!((st.epoch, st.roster.len()), (epoch, 2));
}

/// Only the admin commits, so only its future-epoch traffic marks a
/// group out of sync: a member's claim of a later epoch, far or aging
/// out, is dropped and changes nothing else (spec/mls.md §7).
#[test]
fn a_members_future_epoch_does_not_mark_out_of_sync() {
    let (net, _alice, mut bob, mut carol, tag) = trio();
    let ours = bob.chat().status().unwrap()[0].epoch;
    let bob_id = bob.id();
    let mut forged = |n: u8, epoch: u64| {
        carol.chat().send(tag, "x", &mut carol.d).unwrap();
        let mut n_ = net.borrow_mut();
        let q = n_.inbox.get_mut(&bob_id).unwrap();
        let mut d = q.pop_back().unwrap();
        let Some(Envelope {
            body: Body::App { mut msg },
            ..
        }) = Envelope::decode_for(&d.payload, d.group).unwrap()
        else {
            panic!("not an app message")
        };
        msg[21..29].copy_from_slice(&epoch.to_be_bytes());
        d.payload = Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()
        .unwrap();
        d.msg_id = MsgId([n; 8]);
        q.push_back(d);
    };
    forged(1, 1_000_000);
    forged(2, ours + 1);
    let s = bob.sync();
    assert_eq!(s.dropped, 1, "the far one refused");
    let st = &bob.chat().status().unwrap()[0];
    assert!(!st.out_of_sync && st.pending == 1);
    bob.chat()
        .conn
        .execute("UPDATE pending SET at = 0", [])
        .unwrap();
    bob.sync();
    let st = &bob.chat().status().unwrap()[0];
    assert!(
        !st.out_of_sync && st.pending == 0,
        "aged out, still in sync"
    );
}

/// A fresh offer supersedes a pending Knock whose offer expired unread:
/// the joiner knocks with the new offer's proof (and the same
/// KeyPackage), instead of re-sending a Knock the admin must refuse.
#[test]
fn fresh_offer_supersedes_a_pending_knock_whose_offer_expired() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let first = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&first, &mut bob.d).unwrap();
    // alice reads the Knock only after the offer expired.
    alice
        .chat()
        .conn
        .execute("UPDATE offers SET expires = 0", [])
        .unwrap();
    assert_eq!(alice.sync().dropped, 1, "expired offer refused");
    let fresh = alice.chat().offer(tag, 600).unwrap();
    // An offer for the same tag naming another admin is refused: tags
    // aren't secret.
    let forged = Offer {
        admin: bob.id(),
        ..fresh.clone()
    };
    assert!(bob.chat().accept(&forged, &mut bob.d).is_err());
    bob.chat().accept(&fresh, &mut bob.d).unwrap();
    assert_eq!(alice.sync().dropped, 0, "the fresh offer's Knock admits");
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);
    // Every Knock carried the one KeyPackage made at the first accept.
    let kps: BTreeSet<Vec<u8>> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.1 == "unicast")
        .filter_map(|e| match Envelope::decode(&e.2).ok()??.body {
            Body::Knock { key_package, .. } => Some(key_package),
            _ => None,
        })
        .collect();
    assert_eq!(kps.len(), 1, "one KeyPackage, never regenerated");
}

/// A pending joiner whose Welcome was lost, once its offer expired,
/// accepts a fresh offer: alice, seeing a current member knock, re-sends
/// the same Welcome rather than refusing it as "already a member".
#[test]
fn fresh_offer_recovers_a_lost_welcome() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let first = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&first, &mut bob.d).unwrap();
    alice.sync();
    let welcome = net.borrow_mut().inbox.remove(&bob.id()).unwrap()[0]
        .payload
        .clone();
    alice
        .chat()
        .conn
        .execute("UPDATE offers SET expires = 0", [])
        .unwrap();
    let fresh = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&fresh, &mut bob.d).unwrap();
    let before = effects(&net, "group");
    assert_eq!(alice.sync().dropped, 0, "a current member's knock");
    assert_eq!(effects(&net, "group"), before, "no commit: nothing changed");
    assert_eq!(net.borrow().inbox[&bob.id()][0].payload, welcome);
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);
}

/// Hand `to` each of `msgs` (source, group payload) again under a fresh
/// network id, as a mailbox serving the group's log does.
fn serve(net: &Rc<RefCell<Net>>, to: NodeId, tag: GroupTag, msgs: &[(NodeId, Vec<u8>)]) {
    let mut net = net.borrow_mut();
    for (src, payload) in msgs {
        net.inbox.entry(to).or_default().push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: *src,
            group: Some(tag),
            payload: payload.clone(),
            meta: None,
        });
    }
}

/// Every group message published so far, with its source.
fn group_log(net: &Rc<RefCell<Net>>) -> Vec<(NodeId, Vec<u8>)> {
    net.borrow()
        .effects
        .iter()
        .filter(|e| e.1 == "group")
        .map(|e| (e.0, e.2.clone()))
        .collect()
}

#[test]
fn messages_from_before_joining_are_ignored_not_dropped() {
    let (net, mut alice, mut bob, tag) = pair();
    alice
        .chat()
        .send(tag, "before carol", &mut alice.d)
        .unwrap();
    bob.chat().send(tag, "also before", &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    // The log so far: commits and texts from epochs before carol's.
    let before = group_log(&net);
    assert!(before.len() >= 3, "{}", before.len());
    let mut carol = Member::new(&net);
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();
    // A mailbox serves carol the whole log from the start.
    serve(&net, carol.id(), tag, &before);
    let s = carol.sync();
    assert_eq!(s.dropped, 0, "{:?}", carol.chat().dropped().unwrap());
    assert!(carol.chat().dropped().unwrap().is_empty());
    assert!(carol.texts(tag).is_empty(), "never readable to carol");

    // From carol's join epoch on, a failure is still recorded: the same
    // message again under another network id can't be decrypted twice.
    alice.chat().send(tag, "after", &mut alice.d).unwrap();
    carol.sync();
    assert_eq!(carol.texts(tag), vec![(alice.id(), "after".to_owned())]);
    let last = group_log(&net).pop().unwrap();
    serve(&net, carol.id(), tag, &[last]);
    let s = carol.sync();
    assert_eq!(s.dropped, 1);
    assert_eq!(carol.chat().dropped().unwrap().len(), 1);
}

/// An action row is exactly one minicbor value: a byte after it is
/// refused, as any undecodable row is.
#[test]
fn an_action_with_a_trailing_byte_is_refused() {
    let a = Action::Unsubscribe {
        tag: GroupTag([1; 16]),
    };
    let mut b = a.encode().unwrap();
    assert!(Action::decode(&b).is_ok());
    b.push(0);
    assert!(Action::decode(&b).is_err());
}

fn unread(m: &Member, tag: GroupTag) -> usize {
    m.chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag)
        .unwrap()
        .unread
}

/// Unread counts others' messages after the last mark, never own ones,
/// in each conversation on its own; marking again with nothing new moves
/// nothing.
#[test]
fn unread_counts_others_messages_since_the_mark() {
    let (_net, mut alice, mut bob, tag) = pair();
    let other = alice
        .chat()
        .create("other", Vec::new(), &mut alice.d)
        .unwrap();
    assert_eq!(unread(&alice, tag), 0);
    alice.chat().send(tag, "a1", &mut alice.d).unwrap();
    assert_eq!(unread(&alice, tag), 0, "own messages never count");
    bob.sync();
    assert_eq!(unread(&bob, tag), 1);
    bob.chat().send(tag, "b1", &mut bob.d).unwrap();
    bob.chat().send(tag, "b2", &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(unread(&alice, tag), 2);
    assert_eq!(unread(&alice, other), 0, "each conversation on its own");
    assert_eq!(unread(&bob, tag), 1, "bob's own replies don't mark a1 read");

    assert!(alice.chat().mark_read(tag).unwrap());
    assert_eq!(unread(&alice, tag), 0);
    assert!(!alice.chat().mark_read(tag).unwrap(), "nothing new");
    assert!(!alice.chat().mark_read(other).unwrap(), "no history");
    assert_eq!(unread(&bob, tag), 1, "alice's mark is hers");

    bob.chat().send(tag, "b3", &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(unread(&alice, tag), 1, "a message after the mark counts");
    assert!(alice.chat().mark_read(tag).unwrap());
    assert_eq!(unread(&alice, tag), 0);
    assert!(alice.chat().mark_read(GroupTag([9; 16])).is_err());
}

#[test]
fn send_at_max_text_bytes_succeeds_and_delivers() {
    let (net, mut alice, mut bob, tag) = pair();
    let max_text = "a".repeat(MAX_TEXT_BYTES);
    alice.chat().send(tag, &max_text, &mut alice.d).unwrap();
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), max_text.clone())]);

    // A retry in a later attempt must also fit within MAX_GROUP_PAYLOAD.
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, &max_text, &mut alice.d).unwrap();
    // Drop bob's inbox so no ack returns, then trigger retry_due.
    net.borrow_mut().inbox.clear();
    alice.sync();
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    bob.sync();
    assert_eq!(bob.texts(tag).len(), 2);
}

#[test]
fn send_over_max_text_bytes_is_refused_without_wedging() {
    let (_net, mut alice, mut bob, tag) = pair();

    // 1 byte over the limit (ASCII).
    let over_ascii = "a".repeat(MAX_TEXT_BYTES + 1);
    let err = alice
        .chat()
        .send(tag, &over_ascii, &mut alice.d)
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("message too long"),
        "unexpected error: {err:#}"
    );

    // Multi-byte UTF-8 checked by byte length (4,001 × 4 B = 16,004 B > 16,000 B).
    let over_utf8 = "😀".repeat(MAX_TEXT_BYTES / 4 + 1);
    assert!(over_utf8.chars().count() < MAX_TEXT_BYTES);
    assert!(over_utf8.len() > MAX_TEXT_BYTES);
    let err = alice
        .chat()
        .send(tag, &over_utf8, &mut alice.d)
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("message too long"),
        "unexpected error: {err:#}"
    );

    // Nothing was written to history, outgoing, or actions.
    assert!(alice.texts(tag).is_empty());
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    assert!(alice.chat().held().unwrap().is_empty());

    // Subsequent normal messages are not wedged and deliver cleanly.
    alice.chat().send(tag, "still works", &mut alice.d).unwrap();
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "still works".to_owned())]);
}

#[test]
fn plain_name_round_trip_and_malformed_refused() {
    let p = Plain::Name {
        id: [7; 8],
        version: 42,
        name: "Ana's Pixel".into(),
    };
    let wire = p.encode();
    assert_eq!(Plain::decode(&wire).unwrap(), Some(p));

    // Unknown types (> 3) are still ignored.
    assert_eq!(Plain::decode(&[99, 1, 2, 3]).unwrap(), None);

    // Malformed Name payloads are refused: short, empty, whitespace-only,
    // over 32 UTF-8 bytes, invalid UTF-8, or control characters.
    let bad: Vec<Vec<u8>> = vec![
        vec![envelope::NAME, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], // 3 B version
        [&[envelope::NAME][..], &[0; 8], &1u32.to_be_bytes()].concat(), // empty
        [&[envelope::NAME][..], &[0; 8], &1u32.to_be_bytes(), b"   "].concat(),
        [
            &[envelope::NAME][..],
            &[0; 8],
            &1u32.to_be_bytes(),
            &[b'a'; 33],
        ]
        .concat(),
        [
            &[envelope::NAME][..],
            &[0; 8],
            &1u32.to_be_bytes(),
            &[0xff, 0xfe],
        ]
        .concat(),
        [
            &[envelope::NAME][..],
            &[0; 8],
            &1u32.to_be_bytes(),
            b"bad\nname",
        ]
        .concat(),
    ];
    for b in bad {
        assert!(Plain::decode(&b).is_err(), "accepted malformed {b:?}");
    }
}

#[test]
fn device_names_propagate_on_join_add_rename_and_coalesce() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);

    // Seed initial names before joining.
    assert_eq!(
        alice.chat().seed_name("  Ana's Pixel ").unwrap(),
        "Ana's Pixel"
    );
    // Repeated seed keeps the existing name.
    assert_eq!(alice.chat().seed_name("ignored").unwrap(), "Ana's Pixel");
    bob.chat().seed_name("Bob Phone").unwrap();
    carol.chat().seed_name("Carol").unwrap();
    dave.chat().seed_name("Dave").unwrap();

    // Alice creates group; Bob joins.
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer_b = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer_b, &mut bob.d).unwrap();
    alice.sync(); // adds Bob, broadcasts Commit + Alice's Name
    bob.sync(); // processes Welcome, sends Bob's Name
    alice.sync(); // receives Bob's Name
    bob.sync(); // receives Alice's Name (if queued after Welcome)

    let name_of = |m: &Member, who: NodeId| -> Option<String> {
        m.chat()
            .names()
            .unwrap()
            .into_iter()
            .find_map(|(n, name)| (n == who).then_some(name))
    };
    assert_eq!(name_of(&alice, bob.id()).as_deref(), Some("Bob Phone"));
    // Own node ID is never stored in `names`.
    assert_eq!(name_of(&alice, alice.id()), None);

    // Carol and Dave both knock: Carol joins and subscribes first, then Dave
    // joins. Bob holds off syncing until both add commits arrive so he applies
    // both in one sync pass and must send only ONE Name message (coalesced).
    let offer_c = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&offer_c, &mut carol.d).unwrap();
    alice.sync();
    carol.sync(); // Carol joins, subscribes, and sends her Name

    let offer_d = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer_d, &mut dave.d).unwrap();
    alice.sync(); // commits Dave's add and broadcasts Alice's Name to subscribed members

    let before = effects(&net, "group");
    bob.sync(); // applies Carol's + Dave's add commits together -> 1 Name broadcast
    assert_eq!(
        effects(&net, "group") - before,
        1,
        "coalesced into one Name"
    );

    dave.sync(); // Dave joins, subscribes, and sends his Name
    alice.sync();
    bob.sync();
    carol.sync();
    dave.sync();

    // Carol (subscribed before Dave's add) learned Alice's and Bob's names from
    // the add-commit broadcasts, and Dave's name from Dave's join broadcast.
    assert_eq!(name_of(&carol, alice.id()).as_deref(), Some("Ana's Pixel"));
    assert_eq!(name_of(&carol, bob.id()).as_deref(), Some("Bob Phone"));
    assert_eq!(name_of(&carol, dave.id()).as_deref(), Some("Dave"));
    assert_eq!(name_of(&carol, carol.id()), None);
    // Alice and Bob learned Carol's and Dave's names on join.
    assert_eq!(name_of(&alice, carol.id()).as_deref(), Some("Carol"));
    assert_eq!(name_of(&alice, dave.id()).as_deref(), Some("Dave"));
    assert_eq!(name_of(&bob, carol.id()).as_deref(), Some("Carol"));
    assert_eq!(name_of(&bob, dave.id()).as_deref(), Some("Dave"));

    // Rename bumps counter and propagates across active groups.
    assert_eq!(
        alice.chat().set_name("  Ana  ", &mut alice.d).unwrap(),
        "Ana"
    );
    bob.sync();
    carol.sync();
    dave.sync();
    assert_eq!(name_of(&bob, alice.id()).as_deref(), Some("Ana"));
    assert_eq!(name_of(&carol, alice.id()).as_deref(), Some("Ana"));
    assert_eq!(name_of(&dave, alice.id()).as_deref(), Some("Ana"));

    // Lower or equal counter is ignored by store::put_name.
    assert!(!store::put_name(&bob.chat().conn, alice.id(), "Old", 1).unwrap());
    assert!(!store::put_name(&bob.chat().conn, alice.id(), "Same", 2).unwrap());
    assert_eq!(name_of(&bob, alice.id()).as_deref(), Some("Ana"));

    // A leaving member sends no Name on rename (spec/mls.md §6).
    dave.chat().leave(tag, &mut dave.d).unwrap();
    let before_leave_rename = effects(&net, "group");
    dave.chat().set_name("Dave New", &mut dave.d).unwrap();
    assert_eq!(
        effects(&net, "group"),
        before_leave_rename,
        "leaving member must not broadcast Name"
    );
}

#[test]
fn delete_message_removes_locally_and_updates_preview_and_unread() {
    let (_net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "first", &mut alice.d).unwrap();
    alice.chat().send(tag, "second", &mut alice.d).unwrap();
    bob.sync();

    let h = bob.chat().history(tag).unwrap();
    assert_eq!(h.len(), 2);
    assert_eq!(bob.chat().status().unwrap()[0].unread, 2);

    // Deleting the newest unread message drops unread to 1 and updates last_lines.
    let second = &h[1];
    assert!(
        bob.chat()
            .delete_message(tag, second.src, second.id)
            .unwrap()
    );
    // Deleting the same message again is a clean idempotent no-op.
    assert!(
        !bob.chat()
            .delete_message(tag, second.src, second.id)
            .unwrap()
    );

    assert_eq!(bob.texts(tag), vec![(alice.id(), "first".into())]);
    assert_eq!(bob.chat().status().unwrap()[0].unread, 1);
    assert_eq!(bob.chat().last_lines().unwrap()[&tag].text, "first");
    // Alice's copy is untouched (local-only delete).
    assert_eq!(alice.texts(tag).len(), 2);

    // Deleting the last remaining message leaves history empty, unread 0, and mark_read safe.
    let first = &h[0];
    assert!(bob.chat().delete_message(tag, first.src, first.id).unwrap());
    assert!(bob.chat().history(tag).unwrap().is_empty());
    assert!(!bob.chat().last_lines().unwrap().contains_key(&tag));
    assert_eq!(bob.chat().status().unwrap()[0].unread, 0);
    assert!(!bob.chat().mark_read(tag).unwrap());

    // Unknown conversation errors.
    assert!(
        bob.chat()
            .delete_message(GroupTag([0xEE; 16]), alice.id(), [0; 8])
            .is_err()
    );
}

#[test]
fn delete_own_pending_and_failed_messages_cleans_outgoing_and_actions() {
    let (net, mut alice, mut bob, tag) = pair();

    // 1. Delete an own pending message after it drained to the daemon:
    //    when its deadline expires, retry_due must NOT crash looking up history.
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, "pending msg", &mut alice.d).unwrap();
    let msg = alice.chat().history(tag).unwrap().pop().unwrap();
    assert_eq!(msg.delivery, Some(Delivery::Pending));
    assert_eq!(alice.chat().status().unwrap()[0].unacked, 1);
    assert!(alice.chat().delete_message(tag, msg.src, msg.id).unwrap());
    assert_eq!(alice.chat().status().unwrap()[0].unacked, 0);
    // Drop bob's inbox so no ack returns; alice.sync() runs retry_due cleanly.
    net.borrow_mut().inbox.clear();
    alice.sync();
    // Late Ack from bob (if he had delivered it) is also harmless.
    assert!(alice.chat().history(tag).unwrap().is_empty());

    // 2. Delete an own message whose SendGroup action was refused/held in `actions`:
    //    both `outgoing` and the queued `actions` row are removed.
    struct RefuseGroup<'a>(&'a mut Fake);
    impl Daemon for RefuseGroup<'_> {
        fn send_group(&mut self, _: GroupTag, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("offline")
        }
        fn send_to(&mut self, dest: NodeId, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_to(dest, p, i)
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, s: NodeId, id: MsgId) -> Result<()> {
            self.0.ack(s, id)
        }
    }
    alice
        .chat()
        .send(tag, "held msg", &mut RefuseGroup(&mut alice.d))
        .unwrap();
    assert_eq!(alice.chat().outstanding().unwrap(), 1);
    let held = alice.chat().history(tag).unwrap().pop().unwrap();
    assert!(alice.chat().delete_message(tag, held.src, held.id).unwrap());
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    assert_eq!(alice.chat().status().unwrap()[0].unacked, 0);
    alice.sync();
    bob.sync();
    assert!(bob.chat().history(tag).unwrap().is_empty());

    // 3. Delete a not_delivered message: not_delivered drops to 0 and retry() fails cleanly.
    alice.chat().send(tag, "will fail", &mut alice.d).unwrap();
    net.borrow_mut().inbox.clear();
    for _ in 0..MAX_ATTEMPTS {
        alice.sync();
        net.borrow_mut().inbox.clear();
    }
    let failed = alice.chat().history(tag).unwrap().pop().unwrap();
    assert_eq!(failed.delivery, Some(Delivery::NotDelivered));
    assert_eq!(alice.chat().status().unwrap()[0].not_delivered, 1);
    assert!(
        alice
            .chat()
            .delete_message(tag, failed.src, failed.id)
            .unwrap()
    );
    assert_eq!(alice.chat().status().unwrap()[0].not_delivered, 0);
    assert!(alice.chat().retry(tag, failed.id, &mut alice.d).is_err());
}

#[test]
fn deleted_message_is_not_resurrected_by_retry_and_still_acks() {
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().expire_at_once = true;
    alice.chat().send(tag, "ephemeral", &mut alice.d).unwrap();
    // Bob receives Alice's first attempt and queues an Ack.
    bob.sync();
    let msg = bob.chat().history(tag).unwrap().pop().unwrap();
    // Lose Bob's Ack before Alice sees it, and Bob deletes the message locally.
    net.borrow_mut().inbox.clear();
    assert!(bob.chat().delete_message(tag, msg.src, msg.id).unwrap());
    assert!(bob.chat().history(tag).unwrap().is_empty());

    // Alice's attempt timed out -> sends retry (new network msg_id, same chat msg_id).
    alice.sync();
    // Bob receives the retry: tombstone prevents resurrection, yet Bob still sends Ack.
    bob.sync();
    assert!(
        bob.chat().history(tag).unwrap().is_empty(),
        "deleted message must not be resurrected by a peer retry"
    );
    // Alice receives Bob's Ack and settles the message as delivered.
    alice.sync();
    assert_eq!(
        alice.chat().history(tag).unwrap()[0].delivery,
        Some(Delivery::Delivered)
    );
}

#[test]
fn admin_delete_conversation_removes_all_members_revokes_mailboxes_and_wipes_local_state() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mailbox = NodeId([0x99; 16]);

    let tag = alice
        .chat()
        .create("team", vec![mailbox], &mut alice.d)
        .unwrap();
    for m in [&mut bob, &mut carol] {
        let offer = alice.chat().offer(tag, 600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        m.sync();
    }
    bob.sync();
    alice
        .chat()
        .send(tag, "hello everyone", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();
    // Create an unused offer too so we verify offers are purged.
    let stale_offer = alice.chat().offer(tag, 600).unwrap();
    // Delete a single message first so deleted_messages has a row for tag.
    let line = alice.chat().history(tag).unwrap().pop().unwrap();
    alice.chat().delete_message(tag, line.src, line.id).unwrap();
    alice.chat().send(tag, "second", &mut alice.d).unwrap();

    let revokes_before = effects(&net, "revoke");
    let unsubs_before = effects(&net, "unsubscribe");
    alice.chat().delete_conversation(tag, &mut alice.d).unwrap();

    // Admin's local state is completely gone.
    assert!(alice.chat().status().unwrap().is_empty());
    assert!(alice.chat().history(tag).unwrap().is_empty());
    assert!(alice.chat().last_lines().unwrap().is_empty());
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    for table in [
        "conversations",
        "members",
        "history",
        "deleted_messages",
        "pending",
        "offers",
        "joins",
        "outgoing",
    ] {
        let count: i64 = alice
            .chat()
            .conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE tag = ?1"),
                params![&tag.0[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "table {table} must be empty for deleted tag");
    }

    // Revocations emitted for Bob, Carol, AND the mailbox (3 total), plus Unsubscribe.
    assert_eq!(effects(&net, "revoke") - revokes_before, 3);
    assert_eq!(effects(&net, "unsubscribe") - unsubs_before, 1);

    // Bob and Carol process the single removal Commit and close cleanly.
    bob.sync();
    carol.sync();
    assert!(bob.chat().status().unwrap()[0].closed);
    assert!(carol.chat().status().unwrap()[0].closed);

    // A late Knock using the stale offer is refused cleanly.
    let mut dave = Member::new(&net);
    dave.chat().accept(&stale_offer, &mut dave.d).unwrap();
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert!(alice.chat().status().unwrap().is_empty());
}

#[test]
fn admin_delete_solo_conversation_and_held_actions_cleans_up() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mailbox = NodeId([0x88; 16]);
    let tag = alice
        .chat()
        .create("solo", vec![mailbox], &mut alice.d)
        .unwrap();

    // Queue a held SendGroup action before deleting to ensure stale actions are purged
    // and don't block the cleanup Revoke/Unsubscribe stream.
    struct RefuseGroup<'a>(&'a mut Fake);
    impl Daemon for RefuseGroup<'_> {
        fn send_group(&mut self, _: GroupTag, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("offline")
        }
        fn send_to(&mut self, dest: NodeId, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_to(dest, p, i)
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, s: NodeId, id: MsgId) -> Result<()> {
            self.0.ack(s, id)
        }
    }
    alice
        .chat()
        .send(tag, "stuck offline", &mut RefuseGroup(&mut alice.d))
        .unwrap();
    assert_eq!(alice.chat().outstanding().unwrap(), 1);

    let groups_before = effects(&net, "group");
    let revokes_before = effects(&net, "revoke");
    let unsubs_before = effects(&net, "unsubscribe");
    alice.chat().delete_conversation(tag, &mut alice.d).unwrap();

    // No Commit needed for a solo group; mailbox revoked; unsubscribed; no stuck actions.
    assert_eq!(effects(&net, "group") - groups_before, 0);
    assert_eq!(effects(&net, "revoke") - revokes_before, 1);
    assert_eq!(effects(&net, "unsubscribe") - unsubs_before, 1);
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    assert!(alice.chat().status().unwrap().is_empty());
}

#[test]
fn member_delete_conversation_while_joined_leaving_and_closed() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "hi bob", &mut alice.d).unwrap();
    bob.sync();

    // 1. Joined member deletes: sends self-removal Proposal, unsubscribes, wipes local state.
    let groups_before = effects(&net, "group");
    let unsubs_before = effects(&net, "unsubscribe");
    bob.chat().delete_conversation(tag, &mut bob.d).unwrap();
    assert_eq!(effects(&net, "group") - groups_before, 1, "Proposal sent");
    assert_eq!(effects(&net, "unsubscribe") - unsubs_before, 1);
    assert!(bob.chat().status().unwrap().is_empty());
    assert!(bob.chat().history(tag).unwrap().is_empty());

    // Admin processes Bob's self-removal Proposal and removes Bob from the roster.
    alice.sync();
    assert_eq!(alice.chat().status().unwrap()[0].roster, vec![alice.id()]);

    // 2. Member deletes while already `leaving`: no extra Proposal, unsubscribes and wipes.
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    carol.chat().leave(tag, &mut carol.d).unwrap();
    let groups_before = effects(&net, "group");
    let unsubs_before = effects(&net, "unsubscribe");
    carol.chat().delete_conversation(tag, &mut carol.d).unwrap();
    assert_eq!(
        effects(&net, "group") - groups_before,
        0,
        "already leaving: no duplicate Proposal"
    );
    assert_eq!(effects(&net, "unsubscribe") - unsubs_before, 1);
    assert!(carol.chat().status().unwrap().is_empty());

    // 3. Member deletes after admin already removed/closed them: no Proposal, wipes cleanly.
    alice.sync(); // processes carol's leave proposal
    let mut dave = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer, &mut dave.d).unwrap();
    alice.sync();
    dave.sync();
    alice.chat().remove(tag, dave.id(), &mut alice.d).unwrap();
    dave.sync();
    assert!(dave.chat().status().unwrap()[0].closed);
    let groups_before = effects(&net, "group");
    dave.chat().delete_conversation(tag, &mut dave.d).unwrap();
    assert_eq!(effects(&net, "group") - groups_before, 0);
    assert!(dave.chat().status().unwrap().is_empty());

    // Deleting an unknown tag errors.
    assert!(
        dave.chat()
            .delete_conversation(GroupTag([0xFF; 16]), &mut dave.d)
            .is_err()
    );
}

#[test]
fn removed_and_left_members_can_be_readded_with_a_fresh_offer() {
    let (net, mut alice, mut bob, tag) = pair();
    alice
        .chat()
        .send(tag, "before removal", &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "before removal".into())]);

    // 1. Alice removes Bob; Bob receives the removal Commit (closed = 1).
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    bob.sync();
    assert!(bob.chat().status().unwrap()[0].closed);

    // An expired fresh offer is refused.
    let expired = Offer {
        expires: 0,
        ..alice.chat().offer(tag, 600).unwrap()
    };
    assert!(bob.chat().accept(&expired, &mut bob.d).is_err());

    // A fresh unexpired offer from Alice re-adds Bob at capability version 2,
    // preserving Bob's local history and restoring messaging both ways.
    let fresh = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&fresh, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert!(!bob.chat().status().unwrap()[0].closed);
    assert_eq!(
        store::member_version(&alice.chat().conn, tag, bob.id()).unwrap(),
        Some(2)
    );

    alice
        .chat()
        .send(tag, "welcome back", &mut alice.d)
        .unwrap();
    bob.sync();
    bob.chat().send(tag, "glad to be back", &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(
        bob.texts(tag),
        vec![
            (alice.id(), "before removal".into()),
            (alice.id(), "welcome back".into()),
            (bob.id(), "glad to be back".into()),
        ]
    );
    assert_eq!(
        alice.texts(tag).last().unwrap(),
        &(bob.id(), "glad to be back".into())
    );

    // Re-accepting the exact same offer now that Bob is joined is a harmless no-op.
    let unicasts_before = effects(&net, "unicast");
    bob.chat().accept(&fresh, &mut bob.d).unwrap();
    assert_eq!(effects(&net, "unicast"), unicasts_before);

    // 2. Alice removes Bob again, and Bob NEVER sees the removal Commit
    //    (simulating Revoke cutting Bob's branch first so closed stays false).
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    net.borrow_mut().inbox.entry(bob.id()).or_default().clear();
    assert!(!bob.chat().status().unwrap()[0].closed);

    // A fresh offer still re-adds Bob at capability version 3.
    let fresh2 = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&fresh2, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert_eq!(
        store::member_version(&alice.chat().conn, tag, bob.id()).unwrap(),
        Some(3)
    );
    alice.chat().send(tag, "round 3", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(
        bob.texts(tag).last().unwrap(),
        &(alice.id(), "round 3".into())
    );

    // 3. Bob voluntarily leaves (joins.state == 'leaving'), then accepts a fresh offer.
    bob.chat().leave(tag, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert!(bob.chat().status().unwrap()[0].closed);
    let fresh3 = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&fresh3, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert!(!bob.chat().status().unwrap()[0].closed);
    assert_eq!(
        store::member_version(&alice.chat().conn, tag, bob.id()).unwrap(),
        Some(4)
    );
    bob.chat()
        .send(tag, "back after leave", &mut bob.d)
        .unwrap();
    alice.sync();
    assert_eq!(
        alice.texts(tag).last().unwrap(),
        &(bob.id(), "back after leave".into())
    );
}

fn sample_attachment(caption: &str) -> AttachmentDescriptor {
    // 80,000 B plaintext pads to 131,072 B (2 full 64 KiB chunks) in format 0x02.
    AttachmentDescriptor {
        format: ATTACHMENT_FORMAT_V2,
        media_kind: MediaKind::Photo,
        mime: "image/webp".into(),
        blob_id: [0x33; 32],
        key: [0x44; 32],
        plaintext_size: 80_000,
        ciphertext_size: 131_072 + 2 * 16,
        width: 1280,
        height: 960,
        duration_ms: 0,
        preview: vec![0xAB; 24],
        caption: caption.into(),
    }
}

#[test]
fn send_and_receive_attachment_acks_retries_dedups_and_deletes() {
    // 1. Mailbox-less conversation refuses send_attachment (spec/media.md §1).
    {
        let (_net, mut alice, _bob, tag) = pair();
        let err = alice
            .chat()
            .send_attachment(tag, &sample_attachment("nope"), &mut alice.d)
            .unwrap_err();
        assert!(format!("{err:#}").contains("mailbox"), "{err:#}");
    }

    // 2. Mailbox-backed group: send, receive, retry, dedup, Stored ack, delete, unknown format.
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb = NodeId([0xB0; 16]);
    let tag = alice
        .chat()
        .create("photos", vec![mb], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb]);

    // Invalid descriptor is refused without writing history or actions.
    let mut bad = sample_attachment("bad");
    bad.ciphertext_size += 1;
    assert!(
        alice
            .chat()
            .send_attachment(tag, &bad, &mut alice.d)
            .is_err()
    );
    assert!(alice.chat().history(tag).unwrap().is_empty());

    // Valid attachment sends as Pending and delivers to Bob.
    net.borrow_mut().expire_at_once = true;
    let desc = sample_attachment("sunset");
    let msg_id = alice
        .chat()
        .send_attachment(tag, &desc, &mut alice.d)
        .unwrap();
    let alice_hist = alice.chat().history(tag).unwrap();
    assert_eq!(alice_hist.len(), 1);
    assert_eq!(alice_hist[0].id, msg_id);
    assert_eq!(alice_hist[0].text, "sunset");
    assert_eq!(alice_hist[0].attachment, Some(desc.clone()));
    assert_eq!(alice_hist[0].delivery, Some(Delivery::Pending));

    bob.sync();
    let bob_hist = bob.chat().history(tag).unwrap();
    assert_eq!(bob_hist.len(), 1);
    assert_eq!(bob_hist[0].id, msg_id);
    assert_eq!(bob_hist[0].text, "sunset");
    assert_eq!(bob_hist[0].attachment, Some(desc.clone()));
    assert_eq!(bob_hist[0].delivery, None);

    // No Stored ack arrives: Alice retries up to MAX_ATTEMPTS (re-encrypting
    // Plain::Attachment in current epoch), Bob deduplicates, then Alice marks NotDelivered.
    for _ in 0..MAX_ATTEMPTS {
        alice.sync();
        bob.sync();
    }
    assert_eq!(bob.chat().history(tag).unwrap().len(), 1, "deduplicated");
    assert_eq!(delivery(&alice, tag), vec![Delivery::NotDelivered]);

    // Late mailbox Stored ack transitions NotDelivered -> Stored.
    let last_net_id: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg_id[..]],
            |r| r.get(0),
        )
        .unwrap();
    let mut stored = vec![STORED];
    stored.extend_from_slice(&tag.0);
    stored.extend_from_slice(&alice.id().0);
    stored.extend_from_slice(&last_net_id);
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb,
            group: None,
            payload: stored,
            meta: None,
        });
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Stored]);

    // Delete on Bob + retry from Alice: tombstone prevents resurrection.
    let desc2 = sample_attachment("ephemeral photo");
    let id2 = alice
        .chat()
        .send_attachment(tag, &desc2, &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(bob.chat().history(tag).unwrap().len(), 2);
    // Two messages can reference the same media with different captions.
    assert_eq!(desc.blob_id, desc2.blob_id);
    assert_eq!(
        bob.chat().attachment(tag, alice.id(), msg_id).unwrap(),
        Some(desc)
    );
    assert_eq!(
        bob.chat().attachment(tag, alice.id(), id2).unwrap(),
        Some(desc2)
    );
    assert_eq!(bob.chat().attachment(tag, bob.id(), id2).unwrap(), None);
    assert!(bob.chat().delete_message(tag, alice.id(), id2).unwrap());
    assert_eq!(bob.chat().attachment(tag, alice.id(), id2).unwrap(), None);
    assert_eq!(bob.chat().history(tag).unwrap().len(), 1);
    alice.sync(); // triggers retry of id2
    bob.sync(); // tombstone blocks resurrection
    assert_eq!(bob.chat().history(tag).unwrap().len(), 1);

    // Legacy format 0x01 attachment still decodes and delivers cleanly.
    let desc_v1 = AttachmentDescriptor {
        format: ATTACHMENT_FORMAT_V1,
        ciphertext_size: 80_000 + 2 * 16,
        ..sample_attachment("legacy v1")
    };
    let id_v1 = alice
        .chat()
        .send_attachment(tag, &desc_v1, &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(
        bob.chat().attachment(tag, alice.id(), id_v1).unwrap(),
        Some(desc_v1)
    );

    // Unknown attachment format byte (0x03) is ignored cleanly (not dropped).
    let mut future = vec![envelope::ATTACHMENT];
    future.extend_from_slice(&[0x99; 8]);
    future.push(0x03);
    future.extend_from_slice(b"future v3 payload");
    send_plain(&mut alice, tag, &future);
    let stats = bob.sync();
    assert_eq!(stats.dropped, 0);
    assert_eq!(bob.chat().history(tag).unwrap().len(), 2);
}

#[test]
fn delivery_metadata_survives_history_pending_and_migration() {
    use crate::app::{DeliveryMeta, DeliveryTransport};

    let (net, mut alice, mut bob, tag) = pair();

    // 1. Live LoRa delivery with signal stats reaches Bob's history.
    alice.chat().send(tag, "over lora", &mut alice.d).unwrap();
    let live_meta = DeliveryMeta::Live {
        hops: 2,
        age_ms: 4200,
        via: NodeId([0x77; 16]),
        transport: DeliveryTransport::Lora,
        rssi_dbm: Some(-94),
        snr_qdb: Some(30),
    };
    net.borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .unwrap()
        .back_mut()
        .unwrap()
        .meta = Some(live_meta.clone());
    bob.sync();

    let alice_hist = alice.chat().history(tag).unwrap();
    assert_eq!(alice_hist[0].attempts, Some(1));
    assert_eq!(alice_hist[0].meta, None);

    let bob_hist = bob.chat().history(tag).unwrap();
    assert_eq!(bob_hist.len(), 1);
    assert_eq!(bob_hist[0].meta, Some(live_meta));
    assert_eq!(bob_hist[0].attempts, None);

    // 2. Mailbox-pulled delivery buffered in `pending` (future epoch) keeps
    // its metadata once the commit unlocks it.
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync(); // processes Carol's Knock -> emits Commit + Welcome (+ GroupMeta)
    // Hold the Commit (and any trailing epoch-2 App like GroupMeta) from Bob so
    // Alice's next message arrives for a future epoch.
    let held: Vec<_> = net
        .borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .unwrap()
        .drain(..)
        .collect();
    alice
        .chat()
        .send(tag, "from mailbox", &mut alice.d)
        .unwrap();
    let mb_meta = DeliveryMeta::Mailbox {
        mailbox: NodeId([0x88; 16]),
    };
    net.borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .unwrap()
        .back_mut()
        .unwrap()
        .meta = Some(mb_meta.clone());
    bob.sync(); // buffered in `pending`
    assert_eq!(bob.chat().history(tag).unwrap().len(), 1);
    // Deliver the held Commit (and GroupMeta) -> unlocks the pending message with its metadata.
    for d in held {
        net.borrow_mut()
            .inbox
            .get_mut(&bob.id())
            .unwrap()
            .push_back(d);
    }
    bob.sync();
    let bob_hist = bob.chat().history(tag).unwrap();
    assert_eq!(bob_hist.len(), 2);
    assert_eq!(bob_hist[1].text, "from mailbox");
    assert_eq!(bob_hist[1].meta, Some(mb_meta));
}

#[test]
fn group_meta_reaches_members_renames_clears_rejoins_and_refuses_non_admin() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);

    // 1. Unnamed 1:1 conversation (meta_version = 0): adding Bob sends no GroupMeta.
    let dm = alice
        .chat()
        .create_with_avatar(
            "",
            GroupAvatar::None,
            GroupType::Classic,
            Vec::new(),
            &mut alice.d,
        )
        .unwrap();
    let dm_offer = alice.chat().offer(dm, 600).unwrap();
    bob.chat().accept(&dm_offer, &mut bob.d).unwrap();
    let before = effects(&net, "group");
    alice.sync();
    // Only Commit on the group, no GroupMeta (meta_version == 0).
    assert_eq!(effects(&net, "group") - before, 1);
    bob.sync();
    let bob_dm = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == dm)
        .unwrap();
    assert_eq!(bob_dm.name, "");
    assert_eq!(bob_dm.avatar, GroupAvatar::None);

    // 2. Named group with initial icon avatar: Bob joins, then Carol joins
    // (simulating a subscribed member receiving the post-add GroupMeta).
    let initial_avatar = GroupAvatar::Icon { color: 3, icon: 4 };
    let tag = alice
        .chat()
        .create_with_avatar(
            "  Field Ops  ",
            initial_avatar.clone(),
            GroupType::Classic,
            Vec::new(),
            &mut alice.d,
        )
        .unwrap();
    let alice_st = alice
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag)
        .unwrap();
    assert_eq!(alice_st.name, "Field Ops");
    assert_eq!(alice_st.avatar, initial_avatar);

    let o_bob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&o_bob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Carol joins while Bob is subscribed -> Alice re-announces v1 GroupMeta
    // in epoch 2, so Bob learns "Field Ops" + initial_avatar automatically.
    let o_carol = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&o_carol, &mut carol.d).unwrap();
    alice.sync();
    bob.sync();
    carol.sync();
    let bob_st = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag)
        .unwrap();
    assert_eq!(bob_st.name, "Field Ops");
    assert_eq!(bob_st.avatar, initial_avatar);

    // 3. Admin renames + switches to emoji avatar -> Bob & Carol both update.
    let camp_avatar = GroupAvatar::Emoji {
        color: 5,
        emoji: "🏕️".into(),
    };
    let clean = alice
        .chat()
        .set_group_meta(tag, "  Basecamp  ", camp_avatar.clone(), &mut alice.d)
        .unwrap();
    assert_eq!(clean, "Basecamp");
    bob.sync();
    carol.sync();
    for m in [&bob, &carol] {
        let st = m
            .chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == tag)
            .unwrap();
        assert_eq!(st.name, "Basecamp");
        assert_eq!(st.avatar, camp_avatar);
    }

    // 4. Non-admin local call and forged wire GroupMeta are both refused.
    assert!(
        bob.chat()
            .set_group_meta(tag, "Hijack", GroupAvatar::None, &mut bob.d)
            .is_err()
    );
    let forged = Plain::GroupMeta {
        id: [0xAB; 8],
        meta: Box::new(GroupMeta {
            version: 99,
            name: "Hijack".into(),
            avatar: GroupAvatar::None,
        }),
    }
    .encode();
    send_plain(&mut bob, tag, &forged);
    let carol_stats = carol.sync();
    assert_eq!(carol_stats.dropped, 1);
    let carol_st = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag)
        .unwrap();
    assert_eq!(carol_st.name, "Basecamp");
    assert_eq!(carol_st.avatar, camp_avatar);

    // 5. Lower/equal version from admin is ignored (rollback protection).
    let stale = Plain::GroupMeta {
        id: [0xCD; 8],
        meta: Box::new(GroupMeta {
            version: 1,
            name: "Old Name".into(),
            avatar: GroupAvatar::None,
        }),
    }
    .encode();
    send_plain(&mut alice, tag, &stale);
    let bob_stats = bob.sync();
    assert_eq!(bob_stats.dropped, 0);
    assert_eq!(
        bob.chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == tag)
            .unwrap()
            .name,
        "Basecamp"
    );

    // 6. Unknown format byte (0x02) is ignored cleanly (not dropped).
    let mut future = vec![envelope::GROUP_META];
    future.extend_from_slice(&[0xEE; 8]);
    future.push(0x02);
    future.extend_from_slice(b"future");
    send_plain(&mut alice, tag, &future);
    assert_eq!(bob.sync().dropped, 0);

    // 7. Clearing name & avatar back to empty/None propagates to members.
    alice
        .chat()
        .set_group_meta(tag, "   ", GroupAvatar::None, &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();
    for m in [&alice, &bob, &carol] {
        let st = m
            .chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == tag)
            .unwrap();
        assert_eq!(st.name, "");
        assert_eq!(st.avatar, GroupAvatar::None);
    }

    // 8. Rejoining preserves existing metadata across Welcome.
    alice
        .chat()
        .set_group_meta(tag, "Back Online", initial_avatar.clone(), &mut alice.d)
        .unwrap();
    bob.sync();
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    let bob_rejoined = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag)
        .unwrap();
    assert_eq!(bob_rejoined.name, "Back Online");
    assert_eq!(bob_rejoined.avatar, initial_avatar);
}

#[test]
fn status_reports_member_last_active_and_welcome_epoch() {
    let (net, mut alice, mut bob, tag) = pair();
    let mut bob_new = Member::new(&net);

    // Before anyone sends a message, member_last_active is empty; admin knows
    // Bob joined at epoch 1.
    let st = alice.chat().status().unwrap();
    assert!(st[0].member_last_active.is_empty());
    assert_eq!(st[0].member_welcome_epoch.get(&bob.id()), Some(&1));
    assert_eq!(st[0].member_welcome_epoch.get(&alice.id()), None);

    // Bob sends a message; Alice and Bob both record Bob's last_active_s.
    bob.chat()
        .send(tag, "hello from old phone", &mut bob.d)
        .unwrap();
    alice.sync();
    let st = alice.chat().status().unwrap();
    assert!(st[0].member_last_active.contains_key(&bob.id()));
    assert!(!st[0].member_last_active.contains_key(&alice.id()));

    // A second device joins later (e.g., Bob reinstalled without a backup):
    // admin sees the new device joined at a higher epoch (2 > 1).
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob_new.chat().accept(&offer, &mut bob_new.d).unwrap();
    alice.sync();
    bob_new.sync();

    let st = alice.chat().status().unwrap();
    assert_eq!(st[0].member_welcome_epoch.get(&bob.id()), Some(&1));
    assert_eq!(st[0].member_welcome_epoch.get(&bob_new.id()), Some(&2));
    assert!(st[0].member_last_active.contains_key(&bob.id()));
    assert!(!st[0].member_last_active.contains_key(&bob_new.id()));

    // Removing the older device removes its welcome_epoch entry from status.
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();
    let st = alice.chat().status().unwrap();
    assert_eq!(st[0].member_welcome_epoch.get(&bob.id()), None);
    assert_eq!(st[0].member_welcome_epoch.get(&bob_new.id()), Some(&2));
}

#[test]
fn live_member_rehome_stitches_history_enforces_roster_and_defers_unsubscribe() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let mut eve = Member::new(&net);
    let mut dave = Member::new(&net);

    // Add carol and eve, then remove eve before re-home.
    for m in [&mut carol, &mut eve] {
        let offer = alice.chat().offer(old_tag, 600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        m.sync();
    }
    bob.sync();
    alice
        .chat()
        .remove(old_tag, eve.id(), &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();

    alice
        .chat()
        .set_group_meta(
            old_tag,
            "Field Team",
            GroupAvatar::Icon { color: 3, icon: 7 },
            &mut alice.d,
        )
        .unwrap();
    alice
        .chat()
        .send(old_tag, "before rehome", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();

    // Alice disappears; Bob re-homes old_tag into a fresh group he administers.
    let new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    assert_ne!(new_tag, old_tag);

    // Bob must NOT have unsubscribed old_tag immediately (Plain::Migrated
    // custody stays alive until expiry/Stored).
    assert!(
        net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&bob.id()))
    );
    assert!(
        net.borrow()
            .subs
            .get(&new_tag)
            .is_some_and(|s| s.contains(&bob.id()))
    );

    // Bob's status lists pending_rehome_members = [alice, carol] (not removed
    // eve, not outsider dave).
    let bob_st = bob.chat().status().unwrap();
    let new_st = bob_st.iter().find(|c| c.tag == new_tag).unwrap();
    assert_eq!(new_st.replaces_tag, Some(old_tag));
    assert_eq!(new_st.name, "Field Team");
    assert_eq!(new_st.avatar, GroupAvatar::Icon { color: 3, icon: 7 });
    let mut expected_pending = vec![alice.id(), carol.id()];
    expected_pending.sort();
    assert_eq!(new_st.pending_rehome_members, expected_pending);

    // Carol syncs and receives the advisory Plain::Migrated notice; old_tag
    // stays open and active for Carol until she opts in and gets Welcome.
    carol.sync();
    let carol_st = carol.chat().status().unwrap();
    let carol_old = carol_st.iter().find(|c| c.tag == old_tag).unwrap();
    assert!(!carol_old.closed);
    assert_eq!(carol_old.pending_migrations.len(), 1);
    let notice = &carol_old.pending_migrations[0];
    assert_eq!(notice.new_tag, new_tag);
    assert_eq!(notice.new_admin, bob.id());
    assert_eq!(notice.from_node, bob.id());
    assert_eq!(notice.reason, MIGRATE_REASON_ADMIN_LOST);

    // Neither removed eve nor outsider dave can redeem the secret even if
    // leaked.
    let leaked_offer = Offer {
        admin: bob.id(),
        tag: new_tag,
        secret: notice.secret,
        expires: now_s() + 3600,
        group_type: GroupType::Classic,
    };
    for intruder in [&mut eve, &mut dave] {
        intruder
            .chat()
            .accept(&leaked_offer, &mut intruder.d)
            .unwrap();
        bob.sync();
        intruder.sync();
        assert!(
            !intruder
                .chat()
                .status()
                .unwrap()
                .iter()
                .any(|c| c.tag == new_tag),
            "non-roster node must not join new_tag"
        );
    }
    assert!(
        bob.chat()
            .dropped()
            .unwrap()
            .iter()
            .any(|r| r.contains("not on this re-home offer's roster"))
    );

    // Carol taps Join: old_tag stays open while Knock is in flight!
    carol
        .chat()
        .accept_migration(old_tag, new_tag, &mut carol.d)
        .unwrap();
    assert!(
        !carol
            .chat()
            .status()
            .unwrap()
            .iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .closed
    );

    // Bob admits Carol and sends Welcome; Carol merges Welcome, supersedes and
    // unsubscribes old_tag, and inherits metadata.
    bob.sync();
    carol.sync();
    let carol_st = carol.chat().status().unwrap();
    let carol_old = carol_st.iter().find(|c| c.tag == old_tag).unwrap();
    assert!(carol_old.closed);
    assert_eq!(carol_old.superseded_by, Some(new_tag));
    assert!(
        !net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&carol.id()))
    );
    let carol_new = carol_st.iter().find(|c| c.tag == new_tag).unwrap();
    assert_eq!(carol_new.replaces_tag, Some(old_tag));
    assert_eq!(carol_new.name, "Field Team");
    assert_eq!(carol_new.avatar, GroupAvatar::Icon { color: 3, icon: 7 });

    // Bob and Carol converse in new_tag; stitched_history spans old_tag ->
    // Moved divider -> new_tag on both devices.
    bob.chat()
        .send(new_tag, "after rehome", &mut bob.d)
        .unwrap();
    carol.sync();
    for member in [&bob, &carol] {
        let stitched = member.chat().stitched_history(new_tag).unwrap();
        assert_eq!(stitched.len(), 3, "{stitched:?}");
        match &stitched[0] {
            StitchedLine::Message { origin_tag, line } => {
                assert_eq!(*origin_tag, old_tag);
                assert_eq!(line.text, "before rehome");
            }
            other => panic!("expected old message, got {other:?}"),
        }
        match &stitched[1] {
            StitchedLine::Moved {
                old_tag: o,
                new_tag: n,
                new_admin,
                ..
            } => {
                assert_eq!(*o, old_tag);
                assert_eq!(*n, new_tag);
                assert_eq!(*new_admin, bob.id());
            }
            other => panic!("expected Moved divider, got {other:?}"),
        }
        match &stitched[2] {
            StitchedLine::Message { origin_tag, line } => {
                assert_eq!(*origin_tag, new_tag);
                assert_eq!(line.text, "after rehome");
            }
            other => panic!("expected new message, got {other:?}"),
        }
    }

    // Deleting new_tag cascades and wipes superseded old_tag's local rows.
    carol
        .chat()
        .delete_conversation(new_tag, &mut carol.d)
        .unwrap();
    assert!(carol.chat().status().unwrap().is_empty());
    assert!(carol.chat().history(old_tag).unwrap().is_empty());
}

#[test]
#[cfg(feature = "backup")]
fn restored_admin_rehome_uses_unicast_migrate_offer_and_rejects_spoof() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();

    alice
        .chat()
        .send(old_tag, "before backup", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();

    // Export sanitized backup and open as restored Alice (same key, new dir).
    let snap_dir = tempfile::tempdir().unwrap();
    let snap_path = snap_dir.path().join("chat.db");
    alice.chat().export_sanitized_db(&snap_path).unwrap();
    let mut alice_restored = Member {
        dir: snap_dir,
        secret: alice.secret,
        d: Fake {
            me: alice.id(),
            key: NodeKey::from_secret(alice.secret),
            net: net.clone(),
        },
    };

    // Restored admin conversation is closed and requires explicit recipients.
    let err = alice_restored
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut alice_restored.d)
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("explicit recipients"),
        "{err:#}"
    );

    // A spoofed unicast MigrateOffer from non-admin carol is rejected by bob.
    let spoof = Envelope {
        tag: old_tag,
        body: Body::MigrateOffer {
            new_tag: GroupTag([0xAA; 16]),
            secret: [0xBB; 16],
            reason: MIGRATE_REASON_BACKUP_RESTORE,
            group_type: GroupType::Classic,
        },
    }
    .encode()
    .unwrap();
    carol.d.send_to(bob.id(), spoof, [1; 16]).unwrap();
    bob.sync();
    assert!(
        bob.chat()
            .status()
            .unwrap()
            .iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .is_empty()
    );
    assert!(
        bob.chat()
            .dropped()
            .unwrap()
            .iter()
            .any(|r| r.contains("not from the group admin"))
    );

    // Restored Alice explicitly re-homes only to Bob (not Carol).
    let new_tag = alice_restored
        .chat()
        .rehome_conversation(
            old_tag,
            None,
            Some(&[bob.id()]),
            None,
            &mut alice_restored.d,
        )
        .unwrap();
    bob.sync();
    let bob_old = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap();
    assert_eq!(bob_old.pending_migrations.len(), 1);
    let notice = bob_old.pending_migrations[0].clone();
    assert_eq!(notice.new_tag, new_tag);
    assert_eq!(notice.new_admin, alice.id());
    assert_eq!(notice.reason, MIGRATE_REASON_BACKUP_RESTORE);

    // Even if Carol intercepts Bob's unicast secret, Alice refuses Carol's Knock.
    let intercepted = Offer {
        admin: alice.id(),
        tag: new_tag,
        secret: notice.secret,
        expires: now_s() + 3600,
        group_type: GroupType::Classic,
    };
    carol.chat().accept(&intercepted, &mut carol.d).unwrap();
    alice_restored.sync();
    carol.sync();
    assert!(
        !carol
            .chat()
            .status()
            .unwrap()
            .iter()
            .any(|c| c.tag == new_tag)
    );

    // Bob accepts and joins new_tag seamlessly with stitched history.
    bob.chat()
        .accept_migration(old_tag, new_tag, &mut bob.d)
        .unwrap();
    alice_restored.sync();
    bob.sync();
    alice_restored
        .chat()
        .send(new_tag, "after restore", &mut alice_restored.d)
        .unwrap();
    bob.sync();
    let stitched = bob.chat().stitched_history(new_tag).unwrap();
    assert_eq!(stitched.len(), 3);
    assert!(matches!(
        &stitched[0],
        StitchedLine::Message { line, .. } if line.text == "before backup"
    ));
    assert!(matches!(&stitched[1], StitchedLine::Moved { .. }));
    assert!(matches!(
        &stitched[2],
        StitchedLine::Message { line, .. } if line.text == "after restore"
    ));
}

#[test]
fn live_rehome_unsubscribes_old_tag_on_mailbox_stored_ack() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mbox = NodeId([0x77; 16]);

    let old_tag = alice
        .chat()
        .create("ops", vec![mbox], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Capture the network id of Bob's Plain::Migrated send on old_tag.
    let sent_before = net.borrow().inbox.get(&alice.id()).map_or(0, VecDeque::len);
    let _new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    assert!(
        net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&bob.id())),
        "old_tag stays subscribed until Stored or expiry"
    );
    let sent_msg_id = net.borrow().inbox[&alice.id()][sent_before].msg_id;

    // Deliver a Stored ack from the listed mailbox matching Plain::Migrated.
    let mut stored_payload = vec![STORED];
    stored_payload.extend_from_slice(&old_tag.0);
    stored_payload.extend_from_slice(&bob.id().0);
    stored_payload.extend_from_slice(&sent_msg_id.0);
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0x99; 8]),
            src: mbox,
            group: None,
            payload: stored_payload,
            meta: None,
        });
    bob.sync();
    assert!(
        !net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&bob.id())),
        "old_tag unsubscribes once mailbox confirms Stored for Plain::Migrated"
    );
}

#[test]
fn forged_migrated_messages_are_refused_and_dismiss_hides_notice() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();

    let bob_id = bob.id();
    // 1. Non-admin Bob cannot claim reason = ADMIN_HANDOFF.
    send_plain(
        &mut bob,
        old_tag,
        &Plain::Migrated {
            id: [1; 8],
            new_tag: GroupTag([0x11; 16]),
            new_admin: bob_id,
            secret: [0x22; 16],
            reason: MIGRATE_REASON_ADMIN_HANDOFF,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    // 2. Non-admin Bob cannot claim ADMIN_LOST naming Carol as new_admin.
    send_plain(
        &mut bob,
        old_tag,
        &Plain::Migrated {
            id: [2; 8],
            new_tag: GroupTag([0x12; 16]),
            new_admin: carol.id(),
            secret: [0x23; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    // 3. Valid ADMIN_LOST from Bob naming himself succeeds and can be dismissed.
    let good_new = GroupTag([0x13; 16]);
    send_plain(
        &mut bob,
        old_tag,
        &Plain::Migrated {
            id: [3; 8],
            new_tag: good_new,
            new_admin: bob_id,
            secret: [0x24; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );

    carol.sync();
    let dropped = carol.chat().dropped().unwrap();
    assert!(
        dropped
            .iter()
            .any(|r| r.contains("admin handoff migration not from the admin")),
        "{dropped:?}"
    );
    assert!(
        dropped
            .iter()
            .any(|r| r.contains("must name its sender as new admin")),
        "{dropped:?}"
    );
    let pending = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].new_tag, good_new);

    assert!(carol.chat().dismiss_migration(old_tag, good_new).unwrap());
    let pending = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    assert!(pending.is_empty());
}

#[test]
fn pending_migrations_cap_keeps_admin_notice_over_non_admin() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);
    for m in [&mut carol, &mut dave] {
        let offer = alice.chat().offer(old_tag, 600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        m.sync();
    }
    carol.sync();
    dave.sync();
    bob.sync();

    // Admin Alice posts one handoff notice and honest member Dave posts one
    // ADMIN_LOST notice.
    let alice_id = alice.id();
    let bob_id = bob.id();
    let dave_id = dave.id();
    let admin_new = GroupTag([0xA0; 16]);
    let dave_new = GroupTag([0xD0; 16]);
    send_plain(
        &mut alice,
        old_tag,
        &Plain::Migrated {
            id: [0xA0; 8],
            new_tag: admin_new,
            new_admin: alice_id,
            secret: [0xA1; 16],
            reason: MIGRATE_REASON_ADMIN_HANDOFF,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    send_plain(
        &mut dave,
        old_tag,
        &Plain::Migrated {
            id: [0xD0; 8],
            new_tag: dave_new,
            new_admin: dave_id,
            secret: [0xD1; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    carol.sync();

    // Non-admin Bob floods 10 distinct ADMIN_LOST notices; per-sender cap
    // collapses Bob to 1 slot so neither Alice's nor Dave's notice is evicted.
    for i in 1u8..=10 {
        send_plain(
            &mut bob,
            old_tag,
            &Plain::Migrated {
                id: [i; 8],
                new_tag: GroupTag([i; 16]),
                new_admin: bob_id,
                secret: [0x50 + i; 16],
                reason: MIGRATE_REASON_ADMIN_LOST,
                group_type: GroupType::Classic,
            }
            .encode(),
        );
    }
    carol.sync();

    let pending = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    assert_eq!(pending.len(), 3, "Bob's 10 notices must collapse to 1 slot");
    assert!(
        pending.iter().any(|m| m.new_tag == admin_new),
        "admin migration notice must not be evicted by non-admin spam"
    );
    assert!(
        pending.iter().any(|m| m.new_tag == dave_new),
        "one member's spam must not evict another honest member's notice"
    );
    assert!(
        pending.iter().any(|m| m.new_tag == GroupTag([10; 16])),
        "sender's newest notice must replace its older ones"
    );

    // Distinct senders exceeding MAX_MIGRATIONS_PER_GROUP still cap at 8 while
    // protecting the admin's notice.
    for i in 1u8..=10 {
        store::put_migration(
            &carol.chat().conn,
            &MigrationNotice {
                old_tag,
                new_tag: GroupTag([0xE0 + i; 16]),
                new_admin: NodeId([0xE0 + i; 16]),
                secret: [0xF0 + i; 16],
                reason: MIGRATE_REASON_ADMIN_LOST,
                from_node: NodeId([0xE0 + i; 16]),
                received_at: now_s() + u32::from(i),
                group_type: GroupType::Classic,
            },
            alice_id,
        )
        .unwrap();
    }
    let capped = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    assert_eq!(capped.len(), store::MAX_MIGRATIONS_PER_GROUP);
    assert!(
        capped.iter().any(|m| m.new_tag == admin_new),
        "admin notice must remain protected under distinct-sender cap"
    );
}

#[test]
#[cfg(feature = "backup")]
fn chat_16_upgrades_to_17_and_sanitization_strips_ephemeral_rehome_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chat16.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO meta (k, v) VALUES ('schema', '16');
             CREATE TABLE conversations (
                 tag BLOB PRIMARY KEY, name TEXT NOT NULL, nonce INTEGER NOT NULL,
                 admin BLOB NOT NULL, roots BLOB NOT NULL, mailboxes BLOB NOT NULL,
                 closed INTEGER NOT NULL, out_of_sync INTEGER NOT NULL,
                 joined_epoch INTEGER NOT NULL, read_seq INTEGER NOT NULL DEFAULT 0,
                 meta_version INTEGER NOT NULL DEFAULT 0, avatar BLOB);
             CREATE TABLE joins (
                 tag BLOB PRIMARY KEY, admin BLOB NOT NULL, state TEXT NOT NULL, knock BLOB NOT NULL);
             CREATE TABLE offers (
                 secret BLOB PRIMARY KEY, tag BLOB NOT NULL, expires INTEGER NOT NULL, used_by BLOB);
             INSERT INTO conversations
                 (tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch)
                 VALUES
                 (X'01010101010101010101010101010101', 'Legacy', 1, zeroblob(16), zeroblob(16), X'', 0, 0, 0);",
        )
        .unwrap();
    }
    let conn = store::open(&path).unwrap();
    let c = store::conversation(&conn, GroupTag([1; 16]))
        .unwrap()
        .unwrap();
    assert_eq!(c.replaces_tag, None);
    assert_eq!(c.superseded_by, None);
    assert_eq!(c.rehomed_at, None);
    let (unsub_after, migrate_net_id, migrate_op_id): (
        Option<i64>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    ) = conn
        .query_row(
            "SELECT unsub_after, migrate_net_id, migrate_op_id FROM conversations WHERE tag = ?1",
            [&[1u8; 16][..]],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(unsub_after, None);
    assert_eq!(migrate_net_id, None);
    assert_eq!(migrate_op_id, None);
    drop(conn);

    // Live re-home + backup export: replaces_tag / superseded_by survive,
    // offer_roster and deferred-unsub metadata are stripped, admin-owned
    // migrations are stripped, and an active member's pending move notice
    // survives backup sanitization (spec/backup.md §4).
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();

    let new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    alice.sync();
    carol.sync();
    // Seed an admin-owned migration row on Alice to verify admin rows are stripped.
    store::put_migration(
        &alice.chat().conn,
        &MigrationNotice {
            old_tag,
            new_tag,
            new_admin: bob.id(),
            secret: [0x42; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            from_node: bob.id(),
            received_at: now_s(),
            group_type: GroupType::Classic,
        },
        alice.id(),
    )
    .unwrap();
    // Bob has offer_roster + unsub_after; Alice has an admin-owned migration
    // row; Carol (non-admin) has a live pending migration notice.
    let bob_snap = tempfile::tempdir().unwrap();
    let bob_snap_path = bob_snap.path().join("chat.db");
    bob.chat().export_sanitized_db(&bob_snap_path).unwrap();
    let bob_conn = store::open(&bob_snap_path).unwrap();
    let bob_new = store::conversation(&bob_conn, new_tag).unwrap().unwrap();
    let bob_old = store::conversation(&bob_conn, old_tag).unwrap().unwrap();
    assert_eq!(bob_new.replaces_tag, Some(old_tag));
    assert_eq!(bob_old.superseded_by, Some(new_tag));
    let (unsub_after, migrate_net_id): (Option<i64>, Option<Vec<u8>>) = bob_conn
        .query_row(
            "SELECT unsub_after, migrate_net_id FROM conversations WHERE tag = ?1",
            [&old_tag.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(unsub_after, None);
    assert_eq!(migrate_net_id, None);
    assert!(
        store::pending_rehome_members(&bob_conn, new_tag, now_s())
            .unwrap()
            .is_empty(),
        "offer_roster must be stripped from backups"
    );

    let alice_snap = tempfile::tempdir().unwrap();
    let alice_snap_path = alice_snap.path().join("chat.db");
    alice.chat().export_sanitized_db(&alice_snap_path).unwrap();
    let alice_conn = store::open(&alice_snap_path).unwrap();
    assert!(
        store::pending_migrations(&alice_conn, old_tag, alice.id())
            .unwrap()
            .is_empty(),
        "admin-owned migrations must be stripped from backups"
    );

    let carol_snap = tempfile::tempdir().unwrap();
    let carol_snap_path = carol_snap.path().join("chat.db");
    carol.chat().export_sanitized_db(&carol_snap_path).unwrap();
    let carol_conn = store::open(&carol_snap_path).unwrap();
    let carol_migs = store::pending_migrations(&carol_conn, old_tag, alice.id()).unwrap();
    assert_eq!(
        carol_migs.len(),
        1,
        "active member's pending move notice must survive backup export"
    );
    assert_eq!(carol_migs[0].new_tag, new_tag);
    let _ = net;
}

#[test]
fn malicious_member_cannot_hijack_evict_or_poison_admin_migration_notice() {
    let (net, mut alice, mut malory, old_tag) = pair();
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    malory.sync();

    let alice_id = alice.id();
    let malory_id = malory.id();
    let target_tag = GroupTag([0xAA; 16]);
    let real_secret = [0x11; 16];
    let fake_secret = [0x99; 16];

    // 1. Admin Alice announces target_tag.
    send_plain(
        &mut alice,
        old_tag,
        &Plain::Migrated {
            id: [1; 8],
            new_tag: target_tag,
            new_admin: alice_id,
            secret: real_secret,
            reason: MIGRATE_REASON_ADMIN_HANDOFF,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    carol.sync();

    // 2. Non-admin Malory sends a colliding ADMIN_LOST for the SAME target_tag
    //    followed by 10 spam notices trying to hijack and evict Alice's notice.
    send_plain(
        &mut malory,
        old_tag,
        &Plain::Migrated {
            id: [2; 8],
            new_tag: target_tag,
            new_admin: malory_id,
            secret: fake_secret,
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    for i in 10u8..20 {
        send_plain(
            &mut malory,
            old_tag,
            &Plain::Migrated {
                id: [i; 8],
                new_tag: GroupTag([i; 16]),
                new_admin: malory_id,
                secret: [i; 16],
                reason: MIGRATE_REASON_ADMIN_LOST,
                group_type: GroupType::Classic,
            }
            .encode(),
        );
    }
    carol.sync();

    let pending = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    let notice = pending
        .iter()
        .find(|m| m.new_tag == target_tag)
        .expect("admin notice must not be evicted");
    assert_eq!(notice.new_admin, alice_id);
    assert_eq!(notice.from_node, alice_id);
    assert_eq!(notice.secret, real_secret);

    // 3. Dismissal poisoning: Malory sends a bogus notice for tag2, Carol
    //    dismisses it; later admin Alice posts tag2 and displaces Malory's
    //    dismissed row so the genuine notice surfaces again.
    let tag2 = GroupTag([0xBB; 16]);
    send_plain(
        &mut malory,
        old_tag,
        &Plain::Migrated {
            id: [30; 8],
            new_tag: tag2,
            new_admin: malory_id,
            secret: fake_secret,
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    carol.sync();
    assert!(carol.chat().dismiss_migration(old_tag, tag2).unwrap());
    send_plain(
        &mut alice,
        old_tag,
        &Plain::Migrated {
            id: [31; 8],
            new_tag: tag2,
            new_admin: alice_id,
            secret: real_secret,
            reason: MIGRATE_REASON_ADMIN_HANDOFF,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    carol.sync();
    let pending = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    let displaced = pending
        .iter()
        .find(|m| m.new_tag == tag2)
        .expect("admin notice must clear dismissal from prior non-admin spoof");
    assert_eq!(displaced.new_admin, alice_id);
    assert_eq!(displaced.secret, real_secret);
}

#[test]
fn concurrent_accept_migration_and_post_rehome_rejoin_preserve_chain() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);
    for m in [&mut carol, &mut dave] {
        let offer = alice.chat().offer(old_tag, 600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        m.sync();
    }
    bob.sync();
    carol.sync();
    alice
        .chat()
        .send(old_tag, "shared history", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();
    dave.sync();

    // Both Bob and Carol start competing ADMIN_LOST re-homes of old_tag.
    let tag_a = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    let tag_b = carol
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut carol.d)
        .unwrap();
    dave.sync();

    // Dave accepts BOTH before either Welcome arrives.
    dave.chat()
        .accept_migration(old_tag, tag_a, &mut dave.d)
        .unwrap();
    dave.chat()
        .accept_migration(old_tag, tag_b, &mut dave.d)
        .unwrap();

    // Carol processes Dave's knock first -> Welcome(tag_b) supersedes old_tag.
    carol.sync();
    dave.sync();
    // Bob processes Dave's knock second -> Welcome(tag_a) arrives AFTER old_tag
    // is already superseded by tag_b.
    bob.sync();
    dave.sync();

    let st = dave.chat().status().unwrap();
    let dave_old = st.iter().find(|c| c.tag == old_tag).unwrap();
    let dave_a = st.iter().find(|c| c.tag == tag_a).unwrap();
    let dave_b = st.iter().find(|c| c.tag == tag_b).unwrap();
    assert_eq!(dave_old.superseded_by, Some(tag_b));
    assert_eq!(dave_b.replaces_tag, Some(old_tag));
    assert_eq!(
        dave_a.replaces_tag, None,
        "second Welcome must not fork old_tag's history chain"
    );

    // Deleting unwanted tag_a must NOT delete old_tag's history under tag_b!
    dave.chat().delete_conversation(tag_a, &mut dave.d).unwrap();
    let stitched_b = dave.chat().stitched_history(tag_b).unwrap();
    assert!(
        stitched_b.iter().any(|e| matches!(
            e,
            StitchedLine::Message { origin_tag, line }
                if *origin_tag == old_tag && line.text == "shared history"
        )),
        "deleting tag_a must preserve old_tag history stitched under tag_b"
    );

    // Superseded old_tag refuses rejoin and old offers.
    assert!(dave.chat().rejoin(old_tag, &mut dave.d).is_err());
    let old_offer = alice.chat().offer(old_tag, 600).unwrap();
    assert!(dave.chat().accept(&old_offer, &mut dave.d).is_err());

    // Post-migration rejoin(tag_b): preserves replaces_tag and does not emit a
    // spurious Unsubscribe(old_tag).
    let unsubs_before = effects(&net, "unsubscribe");
    dave.chat().rejoin(tag_b, &mut dave.d).unwrap();
    carol.sync();
    dave.sync();
    let dave_b = dave
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == tag_b)
        .unwrap();
    assert_eq!(
        dave_b.replaces_tag,
        Some(old_tag),
        "rejoin(tag_b) must preserve replaces_tag"
    );
    assert_eq!(
        effects(&net, "unsubscribe"),
        unsubs_before,
        "rejoin(tag_b) must not spuriously re-unsubscribe old_tag"
    );

    // Out-of-band join of a migration target clears its pending notice.
    let mut erin = Member::new(&net);
    let o_erin = alice.chat().offer(old_tag, 600).unwrap();
    erin.chat().accept(&o_erin, &mut erin.d).unwrap();
    alice.sync();
    erin.sync();
    let tag_c = alice
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut alice.d)
        .unwrap();
    erin.sync();
    assert_eq!(
        erin.chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .len(),
        1
    );
    let manual_offer = alice.chat().offer(tag_c, 600).unwrap();
    erin.chat().accept(&manual_offer, &mut erin.d).unwrap();
    alice.sync();
    erin.sync();
    assert!(
        erin.chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .is_empty(),
        "joining tag_c out-of-band must clear pending migration notices for tag_c"
    );
    assert!(
        erin.chat()
            .accept_migration(old_tag, tag_c, &mut erin.d)
            .is_err()
    );
}

#[test]
fn removed_member_cannot_redeem_unredeemed_rehome_offer_after_manual_join() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let offer = alice.chat().offer(old_tag, 600).unwrap();
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();

    let new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    carol.sync();
    let notice = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations[0]
        .clone();

    // Carol joins new_tag via a manual chat2: offer instead of the re-home secret.
    let manual = bob.chat().offer(new_tag, 600).unwrap();
    carol.chat().accept(&manual, &mut carol.d).unwrap();
    bob.sync();
    carol.sync();

    // Bob's pending_rehome_members no longer lists Carol.
    let bob_new = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == new_tag)
        .unwrap();
    assert!(
        !bob_new.pending_rehome_members.contains(&carol.id()),
        "manual join must clear member from pending_rehome_members"
    );

    // Bob removes Carol from new_tag; Carol must NOT be able to re-admit via
    // the still-unexpired 30-day re-home secret.
    bob.chat().remove(new_tag, carol.id(), &mut bob.d).unwrap();
    carol.sync();
    let rehome_offer = Offer {
        admin: bob.id(),
        tag: new_tag,
        secret: notice.secret,
        expires: now_s() + 3600,
        group_type: GroupType::Classic,
    };
    carol.chat().accept(&rehome_offer, &mut carol.d).unwrap();
    bob.sync();
    carol.sync();
    let carol_new = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == new_tag)
        .unwrap();
    assert!(
        carol_new.closed,
        "removed member must not re-admit via unredeemed re-home secret"
    );
}

#[test]
fn rehome_guards_out_of_sync_solo_direct_delete_and_expiry() {
    // 1. Solo live group skips Plain::Migrated and unsubscribes old_tag immediately.
    let net = Rc::new(RefCell::new(Net::default()));
    let mut solo = Member::new(&net);
    let solo_old = solo.chat().create("solo", Vec::new(), &mut solo.d).unwrap();
    let sends_before = effects(&net, "group");
    let solo_new = solo
        .chat()
        .rehome_conversation(solo_old, None, None, None, &mut solo.d)
        .unwrap();
    assert_eq!(
        effects(&net, "group"),
        sends_before,
        "solo re-home must not send Plain::Migrated"
    );
    assert!(
        !net.borrow()
            .subs
            .get(&solo_old)
            .is_some_and(|s| s.contains(&solo.id())),
        "solo re-home unsubscribes old_tag immediately"
    );
    assert!(
        net.borrow()
            .subs
            .get(&solo_new)
            .is_some_and(|s| s.contains(&solo.id()))
    );

    // 2. Live out_of_sync group refuses re-home.
    let (net, mut alice, mut bob, old_tag) = pair();
    {
        let ch = bob.chat();
        store::set_out_of_sync(&ch.conn, old_tag, true).unwrap();
    }
    let err = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap_err();
    assert!(format!("{err:#}").contains("out-of-sync"), "{err:#}");
    {
        let ch = bob.chat();
        store::set_out_of_sync(&ch.conn, old_tag, false).unwrap();
    }

    // 3. Live admin handoff: clears unread on old_tag, immediately deletes
    //    old_tag's MLS keys, and direct delete_conversation(old_tag) while
    //    unsub_after is pending unsubscribes old_tag and clears new_tag.replaces_tag.
    bob.chat().send(old_tag, "unread msg", &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(alice.chat().status().unwrap()[0].unread, 1);

    let new_tag = alice
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut alice.d)
        .unwrap();
    let alice_old = alice
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap();
    assert_eq!(
        alice_old.unread, 0,
        "superseded old_tag must have unread cleared"
    );
    // Old MLS group is already deleted even though unsub_after is still armed.
    assert!(
        net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&alice.id()))
    );
    {
        let ch = alice.chat();
        let provider = Provider::new(&ch.conn);
        assert!(
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_tag.0))
                .unwrap()
                .is_none(),
            "old_tag MLS group must be deleted immediately on re-home"
        );
    }
    // Bob receives ADMIN_HANDOFF notice.
    bob.sync();
    let bob_notice = &bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations[0];
    assert_eq!(bob_notice.reason, MIGRATE_REASON_ADMIN_HANDOFF);

    // Direct delete of superseded old_tag while unsub_after is still armed:
    // must unsubscribe old_tag and clear new_tag.replaces_tag.
    alice
        .chat()
        .delete_conversation(old_tag, &mut alice.d)
        .unwrap();
    assert!(
        !net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&alice.id())),
        "direct delete of old_tag must unsubscribe pending deferred unsub"
    );
    let alice_new = alice
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == new_tag)
        .unwrap();
    assert_eq!(
        alice_new.replaces_tag, None,
        "deleting old_tag directly must clear dangling replaces_tag on child"
    );

    // 4. No-mailbox deferred unsubscribe fires via due_in() / retry_due() on expiry.
    let (net2, _a2, mut b2, t2) = pair();
    net2.borrow_mut().expire_at_once = true;
    b2.chat()
        .rehome_conversation(t2, None, None, None, &mut b2.d)
        .unwrap();
    assert!(
        net2.borrow()
            .subs
            .get(&t2)
            .is_some_and(|s| s.contains(&b2.id()))
    );
    assert_eq!(b2.chat().due_in().unwrap(), Some(0));
    b2.sync();
    assert!(
        !net2
            .borrow()
            .subs
            .get(&t2)
            .is_some_and(|s| s.contains(&b2.id())),
        "deferred unsubscribe must fire once Plain::Migrated expires"
    );
}

#[test]
#[cfg(feature = "backup")]
fn restored_admin_empty_recipients_refused_and_recover_cleans_pending_joins_and_closed_member() {
    let (net, mut alice, mut bob, old_tag) = pair();
    let new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    alice.sync();
    // Live admin Alice ignores Bob's ADMIN_LOST notice and refuses accepting a
    // migration on an active group she administers.
    let alice_old = alice
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap();
    assert!(
        alice_old.pending_migrations.is_empty(),
        "live admin must ignore incoming Plain::Migrated for its own group"
    );
    store::put_migration(
        &alice.chat().conn,
        &MigrationNotice {
            old_tag,
            new_tag,
            new_admin: bob.id(),
            secret: [0x44; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            from_node: bob.id(),
            received_at: now_s(),
            group_type: GroupType::Classic,
        },
        alice.id(),
    )
    .unwrap();
    assert!(
        alice
            .chat()
            .accept_migration(old_tag, new_tag, &mut alice.d)
            .is_err(),
        "live admin must not abandon an active administered group via accept_migration"
    );
    // Create an orphaned pending join on Alice via an independent offer, then
    // run recover_after_import to verify cleanup.
    let orphan_offer = bob.chat().offer(new_tag, 600).unwrap();
    alice.chat().accept(&orphan_offer, &mut alice.d).unwrap();
    let summary_a = alice.chat().recover_after_import().unwrap();
    assert!(summary_a.admin_archived.contains(&old_tag));
    // Orphaned pending join for new_tag (no conversations row) must be deleted.
    assert!(
        store::join_state(&alice.chat().conn, new_tag)
            .unwrap()
            .is_none(),
        "recover_after_import must purge orphaned pending joins"
    );
    // Restored admin re-home refuses empty or self-only recipients.
    assert!(
        alice
            .chat()
            .rehome_conversation(old_tag, None, Some(&[]), None, &mut alice.d)
            .is_err()
    );
    assert!(
        alice
            .chat()
            .rehome_conversation(old_tag, None, Some(&[alice.id()]), None, &mut alice.d)
            .is_err()
    );

    // Bob's superseded non-admin old_tag (with unsub_after still armed) is
    // reported in summary.closed_member so backup restore skips subscribing it.
    let summary_b = bob.chat().recover_after_import().unwrap();
    assert!(summary_b.closed_member.contains(&old_tag));
    assert!(summary_b.admin_archived.contains(&new_tag));
    let _ = net;
}

#[test]
fn review_regressions_offline_rehome_dismiss_after_join_pending_outgoing_and_archived_stored() {
    struct NoGroupSend<'a>(&'a mut Fake);
    impl Daemon for NoGroupSend<'_> {
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, src: NodeId, id: MsgId) -> Result<()> {
            self.0.ack(src, id)
        }
        fn send_group(&mut self, _: GroupTag, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("no route")
        }
        fn send_to(&mut self, d: NodeId, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_to(d, p, i)
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
    }

    // 1 + 8. Offline re-home: queued Plain::Migrated must NOT be purged before
    // drain sends it, and unsent own pending messages on old_tag become
    // not_delivered rather than staying pending forever.
    let (net, mut alice, mut bob, old_tag) = pair();
    {
        let mut ch = alice.chat();
        let mut offline = NoGroupSend(&mut alice.d);
        ch.send(old_tag, "unsent before move", &mut offline)
            .unwrap();
    }
    let pre_hist = alice.chat().history(old_tag).unwrap();
    assert_eq!(pre_hist.last().unwrap().delivery, Some(Delivery::Pending));

    let new_tag = {
        let mut ch = alice.chat();
        let mut offline = NoGroupSend(&mut alice.d);
        ch.rehome_conversation(old_tag, None, None, None, &mut offline)
            .unwrap()
    };
    // Unsent own message on old_tag is marked not_delivered immediately.
    let post_hist = alice.chat().history(old_tag).unwrap();
    assert_eq!(
        post_hist.last().unwrap().delivery,
        Some(Delivery::NotDelivered),
        "supersede_old_tag must settle queued pending outgoing rows as not_delivered"
    );
    // While offline, unsub_after stays NULL so retry_due never purges the queued
    // Plain::Migrated even after arbitrarily many sync cycles.
    let unsub_before_drain: Option<i64> = alice
        .chat()
        .conn
        .query_row(
            "SELECT unsub_after FROM conversations WHERE tag = ?1",
            [&old_tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unsub_before_drain, None);
    {
        let mut ch = alice.chat();
        let mut offline = NoGroupSend(&mut alice.d);
        ch.sync(&mut offline).unwrap();
    }
    assert!(
        net.borrow()
            .subs
            .get(&old_tag)
            .is_some_and(|s| s.contains(&alice.id())),
        "old_tag must remain subscribed while Plain::Migrated is still queued"
    );
    // Once a route appears, drain delivers Plain::Migrated to Bob and arms unsub_after.
    alice.chat().drain(&mut alice.d).unwrap();
    let unsub_after_drain: Option<i64> = alice
        .chat()
        .conn
        .query_row(
            "SELECT unsub_after FROM conversations WHERE tag = ?1",
            [&old_tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(unsub_after_drain.is_some());

    // 2. Dismiss after Join cancels the waiting join so a late Welcome does NOT
    // supersede old_tag or join new_tag.
    bob.sync();
    bob.chat()
        .accept_migration(old_tag, new_tag, &mut bob.d)
        .unwrap();
    // Admin Alice processes Bob's Knock and queues the Welcome, then Bob
    // changes his mind and calls dismiss_migration before syncing the Welcome.
    alice.sync();
    assert!(bob.chat().dismiss_migration(old_tag, new_tag).unwrap());
    assert!(
        store::join_state(&bob.chat().conn, new_tag)
            .unwrap()
            .is_none(),
        "dismiss_migration must delete waiting joins row for (old_tag, new_tag)"
    );
    bob.sync();
    assert!(
        store::conversation(&bob.chat().conn, new_tag)
            .unwrap()
            .is_none(),
        "late Welcome after dismiss_migration must not join new_tag"
    );
    let bob_old = store::conversation(&bob.chat().conn, old_tag)
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_old.superseded_by, None,
        "late Welcome after dismiss_migration must not supersede old_tag"
    );

    // 9. Late Stored from a non-listed mailbox for an archived admin group (no
    // migrate_net_id) is silently ignored without adding a dropped error row.
    let archived = alice
        .chat()
        .create("archived-admin", Vec::new(), &mut alice.d)
        .unwrap();
    alice
        .chat()
        .conn
        .execute(
            "UPDATE conversations SET closed = 1 WHERE tag = ?1",
            [&archived.0[..]],
        )
        .unwrap();
    let mut stored_payload = vec![STORED];
    stored_payload.extend_from_slice(&archived.0);
    stored_payload.extend_from_slice(&alice.id().0);
    stored_payload.extend_from_slice(&[0x77; 8]);
    let stranger_mailbox = NodeId([0xEE; 16]);
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0x77; 8]),
            src: stranger_mailbox,
            group: None,
            payload: stored_payload,
            meta: None,
        });
    let dropped_before = alice.chat().dropped().unwrap().len();
    let stats = alice.sync();
    assert_eq!(stats.dropped, 0);
    assert_eq!(alice.chat().dropped().unwrap().len(), dropped_before);
}

#[test]
fn resend_migration_offers_recovers_missed_members_validates_mls_roster_and_respects_dismissal() {
    // 1. Live admin-lost re-home (reason = 1): Carol misses the original
    //    Plain::Migrated (e.g. older app version ignored type 5), Dave dismisses
    //    his notice, and Bob resends via unicast MigrateOffer.
    let (net, mut alice, mut bob, old_tag) = pair();
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);
    let outsider = Member::new(&net);
    for m in [&mut carol, &mut dave] {
        let offer = alice.chat().offer(old_tag, 600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        m.sync();
    }
    bob.sync();
    carol.sync();
    dave.sync();

    alice
        .chat()
        .send(old_tag, "before move", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();
    dave.sync();

    // Non-admin Bob initiates live ADMIN_LOST re-home.
    let new_tag = bob
        .chat()
        .rehome_conversation(old_tag, None, None, None, &mut bob.d)
        .unwrap();
    // Simulate Carol missing/ignoring Plain::Migrated (drop her inbox before sync).
    net.borrow_mut().inbox.remove(&carol.id());
    carol.sync();
    dave.sync();
    alice.sync();
    assert!(
        carol
            .chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .is_empty()
    );
    // Dave explicitly dismisses Bob's notice.
    assert!(dave.chat().dismiss_migration(old_tag, new_tag).unwrap());

    // Outsider tries to spoof an ADMIN_LOST MigrateOffer to Carol -> rejected.
    let spoof = Envelope {
        tag: old_tag,
        body: Body::MigrateOffer {
            new_tag: GroupTag([0xEE; 16]),
            secret: [0xEE; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0xE1; 8]),
            src: outsider.id(),
            group: None,
            payload: spoof,
            meta: None,
        });
    assert_eq!(carol.sync().dropped, 1);

    // Bob calls resend_migration_offers: sends unicast MigrateOffer (reason=1)
    // to pending roster members (Alice, Carol, Dave).
    let sent = bob
        .chat()
        .resend_migration_offers(new_tag, &mut bob.d)
        .unwrap();
    assert_eq!(sent, 3);

    // Live admin Alice ignores Bob's ADMIN_LOST MigrateOffer (no drop, no notice).
    let alice_stats = alice.sync();
    assert_eq!(alice_stats.dropped, 0);
    assert!(
        alice
            .chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .is_empty(),
        "live admin must ignore ADMIN_LOST MigrateOffer"
    );

    // Dave's dismissal must NOT be resurfaced by resending.
    dave.sync();
    assert!(
        dave.chat()
            .status()
            .unwrap()
            .into_iter()
            .find(|c| c.tag == old_tag)
            .unwrap()
            .pending_migrations
            .is_empty(),
        "resending must not resurrect an explicitly dismissed notice"
    );

    // Carol receives Bob's resent ADMIN_LOST MigrateOffer, accepts, and joins
    // with stitched history!
    assert_eq!(carol.sync().dropped, 0);
    let carol_migs = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == old_tag)
        .unwrap()
        .pending_migrations;
    assert_eq!(carol_migs.len(), 1);
    assert_eq!(carol_migs[0].new_tag, new_tag);
    assert_eq!(carol_migs[0].reason, MIGRATE_REASON_ADMIN_LOST);

    carol
        .chat()
        .accept_migration(old_tag, new_tag, &mut carol.d)
        .unwrap();
    bob.sync();
    carol.sync();
    let stitched = carol.chat().stitched_history(new_tag).unwrap();
    assert!(
        stitched.iter().any(
            |item| matches!(item, StitchedLine::Message { line, .. } if line.text == "before move")
        ),
        "Carol must get stitched history after accepting resent MigrateOffer"
    );
    // Only the admin can call resend_migration_offers.
    assert!(
        carol
            .chat()
            .resend_migration_offers(new_tag, &mut carol.d)
            .is_err()
    );

    // 2. Removed member's ADMIN_LOST MigrateOffer is rejected, and ADMIN_LOST
    //    MigrateOffer for a closed conversation is rejected.
    let (net2, mut a2, mut b2, t2) = pair();
    let mut c2 = Member::new(&net2);
    let off = a2.chat().offer(t2, 600).unwrap();
    c2.chat().accept(&off, &mut c2.d).unwrap();
    a2.sync();
    c2.sync();
    b2.sync();
    // Admin removes b2 from t2.
    a2.chat().remove(t2, b2.id(), &mut a2.d).unwrap();
    c2.sync();
    b2.sync();
    let removed_offer = Envelope {
        tag: t2,
        body: Body::MigrateOffer {
            new_tag: GroupTag([0xDD; 16]),
            secret: [0xDD; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        },
    }
    .encode()
    .unwrap();
    net2.borrow_mut()
        .inbox
        .entry(c2.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0xD1; 8]),
            src: b2.id(),
            group: None,
            payload: removed_offer.clone(),
            meta: None,
        });
    assert_eq!(
        c2.sync().dropped,
        1,
        "removed member's ADMIN_LOST MigrateOffer must be rejected"
    );
    // Closed conversation (b2 was removed so b2's t2 is closed) rejects reason=1.
    net2.borrow_mut()
        .inbox
        .entry(b2.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0xD2; 8]),
            src: c2.id(),
            group: None,
            payload: removed_offer,
            meta: None,
        });
    assert_eq!(
        b2.sync().dropped,
        1,
        "ADMIN_LOST MigrateOffer for closed conversation must be rejected"
    );

    // 3. Admin handoff resend (reason = 0) skips already-joined members and
    //    coalesces duplicate queued MigrateOffers while offline.
    struct NoUnicast<'a>(&'a mut Fake);
    impl Daemon for NoUnicast<'_> {
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, src: NodeId, id: MsgId) -> Result<()> {
            self.0.ack(src, id)
        }
        fn send_group(&mut self, t: GroupTag, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_group(t, p, i)
        }
        fn send_to(&mut self, _: NodeId, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("no route")
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
    }
    let (net3, mut a3, mut b3, t3) = pair();
    let new3 = a3
        .chat()
        .rehome_conversation(t3, None, None, None, &mut a3.d)
        .unwrap();
    net3.borrow_mut().inbox.remove(&b3.id());
    // Call resend twice while unicast is offline -> only 1 MigrateOffer queued.
    {
        let mut ch = a3.chat();
        let mut offline = NoUnicast(&mut a3.d);
        assert_eq!(ch.resend_migration_offers(new3, &mut offline).unwrap(), 1);
        assert_eq!(ch.resend_migration_offers(new3, &mut offline).unwrap(), 1);
        let queued: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            queued, 1,
            "repeated offline resends must coalesce per recipient"
        );
    }
    a3.chat().drain(&mut a3.d).unwrap();
    assert_eq!(b3.sync().dropped, 0);
    let b3_migs = b3
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == t3)
        .unwrap()
        .pending_migrations;
    assert_eq!(b3_migs.len(), 1);
    assert_eq!(b3_migs[0].reason, MIGRATE_REASON_ADMIN_HANDOFF);
    b3.chat().accept_migration(t3, new3, &mut b3.d).unwrap();
    a3.sync();
    b3.sync();
    // Once everyone moved over, resend returns 0.
    assert_eq!(
        a3.chat().resend_migration_offers(new3, &mut a3.d).unwrap(),
        0
    );

    // 4. Backup-restore resend preserves MIGRATE_REASON_BACKUP_RESTORE (2),
    //    extends near-expiry offer TTL, and delete_conversation purges queued
    //    offline MigrateOffers.
    let (net4, mut a4, mut b4, t4) = pair();
    a4.chat()
        .conn
        .execute(
            "UPDATE conversations SET closed = 1 WHERE tag = ?1",
            [&t4.0[..]],
        )
        .unwrap();
    let new4 = a4
        .chat()
        .rehome_conversation(t4, None, Some(&[b4.id()]), Some(120), &mut a4.d)
        .unwrap();
    net4.borrow_mut().inbox.remove(&b4.id());
    let exp_before: u32 = a4
        .chat()
        .conn
        .query_row(
            "SELECT expires FROM offers WHERE tag = ?1 LIMIT 1",
            [&new4.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        a4.chat().resend_migration_offers(new4, &mut a4.d).unwrap(),
        1
    );
    let exp_after: u32 = a4
        .chat()
        .conn
        .query_row(
            "SELECT expires FROM offers WHERE tag = ?1 LIMIT 1",
            [&new4.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        exp_after > exp_before,
        "resend_migration_offers must extend near-expiry offer TTL"
    );
    assert_eq!(b4.sync().dropped, 0);
    let b4_migs = b4
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|c| c.tag == t4)
        .unwrap()
        .pending_migrations;
    assert_eq!(b4_migs.len(), 1);
    assert_eq!(
        b4_migs[0].reason, MIGRATE_REASON_BACKUP_RESTORE,
        "resending a backup-restore re-home must preserve BACKUP_RESTORE reason"
    );

    // 5. on_migrate_offer (reason=1): already-superseded old_tag returns Ok(())
    //    with 0 drops; out_of_sync old_tag rejects reason=1 (stale MLS tree).
    let stale_offer = Envelope {
        tag: old_tag,
        body: Body::MigrateOffer {
            new_tag,
            secret: [0x55; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        },
    }
    .encode()
    .unwrap();
    // Carol already superseded old_tag -> late ADMIN_LOST MigrateOffer ignored cleanly.
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0xC1; 8]),
            src: bob.id(),
            group: None,
            payload: stale_offer.clone(),
            meta: None,
        });
    assert_eq!(
        carol.sync().dropped,
        0,
        "already-superseded old_tag must ignore late ADMIN_LOST MigrateOffer without dropping"
    );
    // Dave's old_tag is marked out_of_sync -> ADMIN_LOST MigrateOffer rejected.
    dave.chat()
        .conn
        .execute(
            "UPDATE conversations SET out_of_sync = 1 WHERE tag = ?1",
            [&old_tag.0[..]],
        )
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(dave.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId([0xC2; 8]),
            src: bob.id(),
            group: None,
            payload: stale_offer,
            meta: None,
        });
    assert_eq!(
        dave.sync().dropped,
        1,
        "out_of_sync conversation must reject ADMIN_LOST MigrateOffer"
    );

    // 6. Error/edge paths: non-rehomed group refused, expired offer returns 0,
    //    and delete_conversation purges queued offline MigrateOffers.
    let plain_tag = a4.chat().create("plain", Vec::new(), &mut a4.d).unwrap();
    assert!(
        a4.chat()
            .resend_migration_offers(plain_tag, &mut a4.d)
            .is_err()
    );
    // Queue an offline resend on new4, then delete new4 -> queued action purged.
    {
        let mut ch = a4.chat();
        let mut offline = NoUnicast(&mut a4.d);
        assert_eq!(ch.resend_migration_offers(new4, &mut offline).unwrap(), 1);
    }
    a4.chat().delete_conversation(new4, &mut a4.d).unwrap();
    let remaining_actions: i64 = a4
        .chat()
        .conn
        .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        remaining_actions, 0,
        "deleting a re-homed group must purge queued MigrateOffer actions"
    );
    let _ = outsider;
}

fn sync_oob(m: &mut Member, inline_limit: usize, max_chunk: usize) -> SyncStats {
    let mut c = m.chat();
    c.inline_welcome_limit = inline_limit;
    c.max_tree_chunk = max_chunk;
    c.sync(&mut m.d).unwrap()
}

#[test]
fn oob_ratchet_tree_joins_out_of_order_encrypted_and_cleans_staging() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("oob-room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();

    // Force OOB with small chunks so multiple TreeChunk envelopes are emitted.
    sync_oob(&mut alice, 0, 200);

    let bob_msgs: Vec<AppDelivery> = net
        .borrow()
        .inbox
        .get(&bob.id())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    assert!(
        bob_msgs.len() >= 3,
        "expected WelcomeOob + >=2 TreeChunks, got {}",
        bob_msgs.len()
    );
    assert_eq!(bob_msgs[0].payload[0], envelope::WELCOME_OOB);
    for d in &bob_msgs[1..] {
        assert_eq!(d.payload[0], envelope::TREE_CHUNK);
        // Confidentiality: plaintext member NodeIds must not appear in chunks.
        assert!(!d.payload.windows(16).any(|w| w == alice.id().0));
        assert!(!d.payload.windows(16).any(|w| w == bob.id().0));
    }

    // Reverse inbox so TreeChunks arrive in reverse order BEFORE WelcomeOob.
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&bob.id()).unwrap();
        let mut rev: Vec<_> = q.drain(..).collect();
        rev.reverse();
        q.extend(rev);
    }

    let st = bob.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.processed, bob_msgs.len());

    // Staging tables must be empty after join completes.
    let c = bob.chat();
    let staged_w: i64 = c
        .conn
        .query_row("SELECT count(*) FROM welcome_staging", [], |r| r.get(0))
        .unwrap();
    let staged_c: i64 = c
        .conn
        .query_row("SELECT count(*) FROM tree_chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!((staged_w, staged_c), (0, 0));
    drop(c);

    // Both members can converse end-to-end.
    alice.chat().send(tag, "hi bob", &mut alice.d).unwrap();
    bob.sync();
    bob.chat().send(tag, "hi alice", &mut bob.d).unwrap();
    alice.sync();
    assert_eq!(
        bob.texts(tag),
        vec![(alice.id(), "hi bob".into()), (bob.id(), "hi alice".into())]
    );
    assert_eq!(
        alice.texts(tag),
        vec![(alice.id(), "hi bob".into()), (bob.id(), "hi alice".into())]
    );
}

#[test]
fn oob_ratchet_tree_lost_chunk_recovers_on_reknock_and_supersedes_after_epoch_change() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);
    let tag = alice
        .chat()
        .create("oob-retry", Vec::new(), &mut alice.d)
        .unwrap();

    // 1. Bob knocks; admin responds with WelcomeOob + TreeChunks; drop chunk 0
    // (tests canonical chunk-boundary alignment on replay).
    let bob_offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&bob_offer, &mut bob.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&bob.id()).unwrap();
        let popped = q.remove(1).unwrap();
        assert_eq!(popped.payload[0], envelope::TREE_CHUNK);
    }
    let st = bob.sync();
    assert_eq!(st.dropped, 0);
    assert!(
        bob.chat().status().unwrap().is_empty(),
        "still waiting for missing chunk 0"
    );

    // Same-epoch re-knock: admin replays the exact same WelcomeOob + canonical
    // TreeChunks without advancing the epoch; deliver replay in reverse order.
    bob.chat().accept(&bob_offer, &mut bob.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&bob.id()).unwrap();
        let mut rev: Vec<_> = q.drain(..).collect();
        rev.reverse();
        q.extend(rev);
    }
    let st = bob.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);
    assert_eq!(
        alice.chat().status().unwrap()[0]
            .member_welcome_epoch
            .get(&bob.id()),
        Some(&1)
    );

    // 2. Carol knocks, her WelcomeOob + chunks are lost, Dave joins (epoch moves on),
    // then Carol knocks again: admin replaces her stale leaf, prunes Bob's stale
    // welcome_tree, and Carol joins cleanly.
    let carol_offer = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&carol_offer, &mut carol.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    let bob_tree: Option<Vec<u8>> = alice
        .chat()
        .conn
        .query_row(
            "SELECT welcome_tree FROM members WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &bob.id().0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        bob_tree.is_none(),
        "stale welcome_tree must be pruned on epoch advance"
    );
    net.borrow_mut().inbox.remove(&carol.id());

    let dave_offer = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&dave_offer, &mut dave.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    dave.sync();
    bob.sync();

    carol.chat().accept(&carol_offer, &mut carol.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    carol.sync();
    bob.sync();
    dave.sync();

    assert_eq!(carol.chat().status().unwrap()[0].roster.len(), 4);
    carol.chat().send(tag, "made it", &mut carol.d).unwrap();
    alice.sync();
    bob.sync();
    dave.sync();
    assert_eq!(alice.texts(tag), vec![(carol.id(), "made it".into())]);
    assert_eq!(bob.texts(tag), vec![(carol.id(), "made it".into())]);
    assert_eq!(dave.texts(tag), vec![(carol.id(), "made it".into())]);
}

#[test]
fn oob_ratchet_tree_corrupted_chunk_preserves_key_package_and_rejects_non_admin() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let eve = Member::new(&net);
    let tag = alice
        .chat()
        .create("oob-sec", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    sync_oob(&mut alice, 0, 200);

    // Grab the real deliveries and hold the last TreeChunk aside.
    let mut deliveries: Vec<AppDelivery> = net
        .borrow_mut()
        .inbox
        .remove(&bob.id())
        .unwrap()
        .into_iter()
        .collect();
    let clean_last = deliveries.pop().unwrap();
    assert_eq!(clean_last.payload[0], envelope::TREE_CHUNK);

    // 1. A spoofed TreeChunk from non-admin Eve is rejected and stages nothing.
    let mut spoofed = clean_last.clone();
    spoofed.src = eve.id();
    spoofed.msg_id = MsgId(random());
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(spoofed);
    let st = bob.sync();
    assert_eq!(st.dropped, 1);
    let staged_c: i64 = bob
        .chat()
        .conn
        .query_row("SELECT count(*) FROM tree_chunks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(staged_c, 0);

    // 2. Deliver WelcomeOob + a 1-bit corrupted chunk 0 + remaining earlier
    // chunks + clean last chunk: AEAD must fail without consuming KeyPackage.
    let clean_chunk0 = deliveries[1].clone();
    assert_eq!(clean_chunk0.payload[0], envelope::TREE_CHUNK);
    let mut bad_chunk0 = clean_chunk0.clone();
    bad_chunk0.msg_id = MsgId(random());
    *bad_chunk0.payload.last_mut().unwrap() ^= 0x01;
    let mut bad_deliveries = deliveries.clone();
    bad_deliveries[1] = bad_chunk0;
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        for d in bad_deliveries {
            q.push_back(d);
        }
        q.push_back(clean_last.clone());
    }
    let st = bob.sync();
    assert_eq!(
        st.dropped, 1,
        "corrupted chunk 0 must fail AEAD on final chunk"
    );
    assert!(bob.chat().status().unwrap().is_empty());

    // 3. Deliver clean chunk 0 (overwriting the bad staged chunk 0) and clean
    // final chunk (new msg_ids): KeyPackage was preserved, so Bob joins cleanly!
    let mut retry_chunk0 = clean_chunk0;
    retry_chunk0.msg_id = MsgId(random());
    let mut clean_retry = clean_last;
    clean_retry.msg_id = MsgId(random());
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        q.push_back(retry_chunk0);
        q.push_back(clean_retry);
    }
    let st = bob.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 2);

    alice.chat().send(tag, "verified", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "verified".into())]);
}

#[test]
fn oob_ratchet_tree_caps_staged_tree_hashes_per_join() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("oob-cap", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    // Clear Alice's inbox so Alice doesn't auto-welcome Bob yet.
    net.borrow_mut().inbox.remove(&alice.id());

    // Send 4 distinct tree_hash partial chunks from Alice.
    for h in 1u8..=4 {
        let payload = Envelope {
            tag,
            body: Body::TreeChunk {
                tree_hash: [h; 32],
                chunk_idx: 0,
                chunk_count: 2,
                data: vec![0xAA; 32],
            },
        }
        .encode()
        .unwrap();
        net.borrow_mut()
            .inbox
            .entry(bob.id())
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src: alice.id(),
                group: None,
                payload,
                meta: None,
            });
    }
    let st = bob.sync();
    assert_eq!(st.dropped, 0);
    let distinct: usize = bob
        .chat()
        .conn
        .query_row(
            "SELECT count(DISTINCT tree_hash) FROM tree_chunks WHERE tag = ?1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(distinct, MAX_STAGED_TREE_HASHES);
}

#[test]
fn oob_ratchet_tree_supports_over_100_members_within_protocol_limits() {
    const MEMBERS: usize = 105;
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let tag = alice
        .chat()
        .create("big-group", Vec::new(), &mut alice.d)
        .unwrap();

    // Keep track of member #0 (joined via inline Welcome) and the last member
    // (joined via WelcomeOob + TreeChunks), while syncing only Alice and the
    // joining member on each step (and draining member #0's commits at the end).
    let mut first: Option<Member> = None;
    let mut last: Option<Member> = None;
    let mut all_ids = Vec::with_capacity(MEMBERS);
    let mut inline_welcomes = 0usize;
    let mut oob_welcomes = 0usize;
    let mut tree_chunks = 0usize;

    for i in 0..MEMBERS {
        let mut m = Member::new(&net);
        let id = m.id();
        all_ids.push(id);
        let offer = alice.chat().offer(tag, 3600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        let effects_before = net.borrow().effects.len();
        alice.sync();
        for (_, kind, payload) in &net.borrow().effects[effects_before..] {
            if *kind == "unicast" {
                assert!(payload.len() <= crate::daemon::MAX_UNICAST);
                match payload.first().copied() {
                    Some(envelope::WELCOME) => inline_welcomes += 1,
                    Some(envelope::WELCOME_OOB) => oob_welcomes += 1,
                    Some(envelope::TREE_CHUNK) => tree_chunks += 1,
                    _ => {}
                }
            } else if *kind == "group" {
                assert!(payload.len() <= crate::daemon::MAX_GROUP_PAYLOAD);
            }
        }
        // Only actually complete the join for member #0, a couple of boundary
        // members, and the last member (all others are still full MLS leaves in
        // Alice's ratchet tree — which is what grows the Welcome/Commit size!).
        if i == 0 || i == MEMBERS - 1 || i == 90 {
            let st = m.sync();
            assert_eq!(st.dropped, 0, "member {i} join failed");
        } else {
            // Discard unread inbox copies for inactive members to keep the test fast.
            net.borrow_mut().inbox.remove(&id);
        }
        if i == 0 {
            first = Some(m);
        } else if i == MEMBERS - 1 {
            last = Some(m);
        }
    }

    assert!(
        inline_welcomes > 0,
        "small prefix should use inline Welcome"
    );
    assert!(
        oob_welcomes > 0 && tree_chunks > oob_welcomes,
        "large group should automatically spill to WelcomeOob + multi-chunk TreeChunks \
         (inline={inline_welcomes}, oob={oob_welcomes}, chunks={tree_chunks})"
    );

    let mut first = first.unwrap();
    let mut last = last.unwrap();

    // Catch member #0 up on all commits, then exchange messages across the 106-member group.
    let st = first.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(first.chat().status().unwrap()[0].roster.len(), MEMBERS + 1);
    assert_eq!(last.chat().status().unwrap()[0].roster.len(), MEMBERS + 1);

    alice
        .chat()
        .send(tag, "hello 106-member group", &mut alice.d)
        .unwrap();
    last.chat()
        .send(tag, "hello from member 105", &mut last.d)
        .unwrap();
    alice.sync();
    first.sync();
    last.sync();

    assert_eq!(
        last.texts(tag),
        vec![
            (last.id(), "hello from member 105".into()),
            (alice.id(), "hello 106-member group".into()),
        ]
    );
    assert_eq!(
        first.texts(tag),
        vec![
            (alice.id(), "hello 106-member group".into()),
            (last.id(), "hello from member 105".into()),
        ]
    );

    // Removing a member in the 106-member group must also fit MAX_GROUP_PAYLOAD.
    alice.chat().remove(tag, all_ids[50], &mut alice.d).unwrap();
    assert_eq!(first.sync().dropped, 0);
    assert_eq!(last.sync().dropped, 0);
    assert_eq!(last.chat().status().unwrap()[0].roster.len(), MEMBERS);

    // Rejoining via OOB in the 105-member group succeeds cleanly.
    last.chat().rejoin(tag, &mut last.d).unwrap();
    alice.sync();
    assert_eq!(last.sync().dropped, 0);
    assert_eq!(first.sync().dropped, 0);
    alice.chat().send(tag, "post-rejoin", &mut alice.d).unwrap();
    assert_eq!(last.sync().dropped, 0);
    assert_eq!(
        last.texts(tag).last().unwrap(),
        &(alice.id(), "post-rejoin".into())
    );
}

#[test]
fn welcome_rejects_cross_group_key_package_theft() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut mallory = Member::new(&net);
    let mut bob = Member::new(&net);

    let t1 = alice
        .chat()
        .create("alice-room", Vec::new(), &mut alice.d)
        .unwrap();
    let t2 = mallory
        .chat()
        .create("mallory-room", Vec::new(), &mut mallory.d)
        .unwrap();

    let o1 = alice.chat().offer(t1, 600).unwrap();
    let o2 = mallory.chat().offer(t2, 600).unwrap();
    bob.chat().accept(&o1, &mut bob.d).unwrap();
    bob.chat().accept(&o2, &mut bob.d).unwrap();

    // Mallory intercepts Bob's Knock for T1 (carrying KP1) and uses KP1 to
    // welcome Bob into T2 instead of KP2.
    let kp1_bytes = {
        let q = net.borrow().inbox[&alice.id()].clone();
        let knock = q.front().unwrap();
        let Some(Envelope {
            body: Body::Knock { key_package, .. },
            ..
        }) = Envelope::decode(&knock.payload).unwrap()
        else {
            panic!("expected Knock");
        };
        key_package
    };
    // Replace Mallory's inbound Knock's KeyPackage with Bob's stolen KP1.
    {
        let mut n = net.borrow_mut();
        let m_knock = n.inbox.get_mut(&mallory.id()).unwrap().front_mut().unwrap();
        let Some(Envelope {
            body: Body::Knock { proof, .. },
            ..
        }) = Envelope::decode(&m_knock.payload).unwrap()
        else {
            panic!("expected Knock");
        };
        m_knock.payload = Envelope {
            tag: t2,
            body: Body::Knock {
                proof,
                key_package: kp1_bytes,
            },
        }
        .encode()
        .unwrap();
    }

    // Mallory welcomes Bob into T2 with KP1 (OOB) and Alice welcomes Bob into T1 with KP1.
    sync_oob(&mut mallory, 0, 200);
    sync_oob(&mut alice, 0, 200);

    // Bob MUST reject Mallory's WelcomeOob for T2 (wrong KeyPackage for T2)
    // without consuming KP1, and then cleanly join Alice's T1!
    let st = bob.sync();
    assert!(
        st.dropped >= 1,
        "Mallory's stolen-KP WelcomeOob must be dropped"
    );
    let convs = bob.chat().status().unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].tag, t1);
    alice.chat().send(t1, "safe", &mut alice.d).unwrap();
    bob.sync();
    assert_eq!(bob.texts(t1), vec![(alice.id(), "safe".into())]);
}

#[test]
fn delayed_old_welcome_oob_and_mismatched_chunk_count_do_not_clobber_active_join() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let tag = alice
        .chat()
        .create("oob-order", Vec::new(), &mut alice.d)
        .unwrap();

    // 1. Bob knocks at epoch 0 -> Alice emits WelcomeOob(H1) + chunks. Hold them aside.
    let bob_offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&bob_offer, &mut bob.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    let old_deliveries: Vec<AppDelivery> = net
        .borrow_mut()
        .inbox
        .remove(&bob.id())
        .unwrap()
        .into_iter()
        .collect();
    let old_welcome = old_deliveries[0].clone();
    assert_eq!(old_welcome.payload[0], envelope::WELCOME_OOB);

    // 2. Carol joins (epoch advances), then Bob re-knocks -> Alice emits WelcomeOob(H3) + chunks.
    let carol_offer = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&carol_offer, &mut carol.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    carol.sync();

    bob.chat().accept(&bob_offer, &mut bob.d).unwrap();
    sync_oob(&mut alice, 0, 200);
    let mut new_deliveries: Vec<AppDelivery> = net
        .borrow_mut()
        .inbox
        .remove(&bob.id())
        .unwrap()
        .into_iter()
        .collect();
    let new_last_chunk = new_deliveries.pop().unwrap();
    let Some(Envelope {
        body:
            Body::TreeChunk {
                tree_hash: new_hash,
                chunk_count: new_count,
                ..
            },
        ..
    }) = Envelope::decode(&new_last_chunk.payload).unwrap()
    else {
        panic!("expected TreeChunk");
    };

    // 3. Deliver new WelcomeOob(H3) + all but last chunk, then a bogus mismatched-count
    // chunk for H3, then the delayed OLD WelcomeOob(H1), then the genuine final chunk for H3!
    let bogus_chunk = AppDelivery {
        msg_id: MsgId(random()),
        src: alice.id(),
        group: None,
        payload: Envelope {
            tag,
            body: Body::TreeChunk {
                tree_hash: new_hash,
                chunk_idx: 0,
                chunk_count: new_count + 1,
                data: vec![0xFF; 16],
            },
        }
        .encode()
        .unwrap(),
        meta: None,
    };
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        for d in new_deliveries {
            q.push_back(d);
        }
        q.push_back(bogus_chunk);
        q.push_back(old_welcome);
        q.push_back(new_last_chunk);
    }

    let st = bob.sync();
    // Bogus chunk count was rejected; delayed old WelcomeOob did NOT clobber H3;
    // genuine final chunk completed H3 cleanly!
    assert_eq!(st.dropped, 1);
    assert_eq!(bob.chat().status().unwrap()[0].roster.len(), 3);
}

#[test]
fn mailbox_list_stays_fixed_after_removing_the_only_welcomed_member() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb = NodeId([0x44; 16]);
    let tag = alice
        .chat()
        .create("fixed-mb", vec![mb], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Remove the only non-admin member (which clears members.welcome).
    alice.chat().remove(tag, bob.id(), &mut alice.d).unwrap();

    // A late Refused(full) from the mailbox MUST still be ignored because a
    // Welcome was already issued for this group.
    let mut refused = vec![0x11];
    refused.extend_from_slice(&tag.0);
    refused.push(3); // full
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb,
            group: None,
            payload: refused,
            meta: None,
        });
    alice.sync();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb]);
}

#[test]
fn group_mailboxes_add_reorder_remove_readd_and_version_monotonicity() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    // Solo admin starts off-grid (`[]`), adds mb1: no version bump or GroupMailboxes broadcast.
    let tag = alice.chat().create("ops", vec![], &mut alice.d).unwrap();
    let group_sends_before = effects(&net, "group");
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    assert_eq!(effects(&net, "group"), group_sends_before);
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 0);

    // Bob joins: Welcome carries [mb1].
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 0);

    // Non-admin cannot change mailboxes.
    assert!(
        bob.chat()
            .set_group_mailboxes(tag, vec![mb2], &mut bob.d)
            .is_err()
    );

    // Admin adds mb2 as primary ([mb2, mb1]): version bumps to 1, broadcasts GroupMailboxes.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2, mb1], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 1);

    // Setting the exact same list is a no-op (no version bump, no group msg, no SetMailboxes).
    let set_mb_before = effects(&net, "set_mailboxes");
    let group_before = effects(&net, "group");
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2, mb1], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 1);
    assert_eq!(effects(&net, "set_mailboxes"), set_mb_before);
    assert_eq!(effects(&net, "group"), group_before);

    // Bob receives v1 and updates local list + daemon SetMailboxes.
    let bob_set_before = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == bob.id() && e.1 == "set_mailboxes")
        .count();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 1);
    let bob_set_after = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == bob.id() && e.1 == "set_mailboxes")
        .count();
    assert_eq!(bob_set_after, bob_set_before + 1);

    // Admin removes mb1 ([mb2]): revokes mb1 at v1, clears cached Welcomes, bumps to v2.
    let revokes_before = effects(&net, "revoke");
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 2);
    assert_eq!(effects(&net, "revoke"), revokes_before + 1);
    // Cached welcome for Bob was cleared.
    let cached_w: Option<Vec<u8>> = alice
        .chat()
        .conn
        .query_row(
            "SELECT welcome FROM members WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &bob.id().0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert!(cached_w.is_none());
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb2]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 2);

    // Admin re-adds mb1 ([mb2, mb1]): must issue Join cap at version 2 (strictly above revoked v1).
    let joins_before = net.borrow().inbox.get(&mb1).map_or(0, |q| q.len());
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2, mb1], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 3);
    let join_del = net.borrow().inbox[&mb1][joins_before].clone();
    assert_eq!(join_del.payload[0], JOIN);
    let k = join_del.payload[17] as usize;
    let cap = Capability::decode(&join_del.payload[18 + 16 * k..]).unwrap();
    assert_eq!(
        (cap.node, cap.right, cap.version),
        (mb1, Right::Subscribe, 2)
    );
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 3);

    // Carol joins later: Welcome carries [mb2, mb1]; once subscribed, a
    // GroupMailboxes(v3) delivery (e.g. via mailbox pull or sync) brings
    // Carol's version to 3 without issuing a redundant SetMailboxes.
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    carol.sync();
    bob.sync();
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    alice
        .chat()
        .refresh_group_mailboxes(tag, &mut alice.d)
        .unwrap();
    carol.sync();
    bob.sync();
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes_version, 3);
    let carol_sets = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == carol.id() && e.1 == "set_mailboxes")
        .count();
    assert_eq!(
        carol_sets, 0,
        "matching post-add GroupMailboxes skips redundant SetMailboxes"
    );

    // Spoofed GroupMailboxes from non-admin Bob is refused by Carol and Alice.
    let spoof = {
        let ch = bob.chat();
        let provider = Provider::new(&ch.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let plain = Plain::GroupMailboxes {
            id: random(),
            mailboxes: Box::new(GroupMailboxes {
                version: 99,
                mailboxes: vec![NodeId([0xEE; 16])],
            }),
        };
        let msg = mls_bytes(
            &group
                .create_message(&provider, &MlsSigner(&bob.d.key), &plain.encode())
                .unwrap(),
        )
        .unwrap();
        Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()
        .unwrap()
    };
    bob.d.send_group(tag, spoof, random()).unwrap();
    assert_eq!(carol.sync().dropped, 1);
    assert_eq!(alice.sync().dropped, 1);
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes_version, 3);

    // Stale GroupMailboxes (v2 <= v3) from admin is ignored without changing state.
    let stale = {
        let ch = alice.chat();
        let provider = Provider::new(&ch.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let plain = Plain::GroupMailboxes {
            id: random(),
            mailboxes: Box::new(GroupMailboxes {
                version: 2,
                mailboxes: vec![mb1],
            }),
        };
        let msg = mls_bytes(
            &group
                .create_message(&provider, &MlsSigner(&alice.d.key), &plain.encode())
                .unwrap(),
        )
        .unwrap();
        Envelope {
            tag,
            body: Body::App { msg },
        }
        .encode()
        .unwrap()
    };
    alice.d.send_group(tag, stale, random()).unwrap();
    let s = carol.sync();
    assert_eq!((s.processed, s.dropped), (1, 0));
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes, vec![mb2, mb1]);
    assert_eq!(carol.chat().status().unwrap()[0].mailboxes_version, 3);

    // Deleting the conversation revokes mb2 at v1 and mb1 at v2 (not hardcoded v1)
    // and removes group_mailboxes rows.
    let revoke_start = net.borrow().effects.len();
    alice.chat().delete_conversation(tag, &mut alice.d).unwrap();
    let revoke_versions: Vec<u32> = net.borrow().effects[revoke_start..]
        .iter()
        .filter(|e| e.0 == alice.id() && e.1 == "revoke")
        .map(|e| u32::from_be_bytes(e.2.as_slice().try_into().unwrap()))
        .collect();
    // Bob (v1), Carol (v1), mb2 (v1), mb1 (v2).
    assert_eq!(revoke_versions.iter().filter(|&&v| v == 2).count(), 1);
    assert_eq!(revoke_versions.len(), 4);
    let mb_rows: i64 = alice
        .chat()
        .conn
        .query_row(
            "SELECT count(*) FROM group_mailboxes WHERE tag = ?1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(mb_rows, 0);
}

#[test]
fn join_refused_v15_drops_revokes_and_broadcasts_post_welcome_while_ignoring_stale_or_confirmed() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    let tag = alice
        .chat()
        .create("room", vec![mb1], &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Admin adds mb2 (cap v1) post-Welcome.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1, mb2]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 1);

    let join_refused_msg = |from: NodeId, ver: u32| AppDelivery {
        msg_id: MsgId(random()),
        src: from,
        group: None,
        payload: [&[JOIN_REFUSED][..], &tag.0, &ver.to_be_bytes(), &[FULL]].concat(),
        meta: None,
    };

    // mb2 refuses v1 as full: admin drops mb2, revokes v1, updates SetMailboxes,
    // and broadcasts GroupMailboxes(v2) to Bob.
    let revokes_before = effects(&net, "revoke");
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(join_refused_msg(mb2, 1));
    alice.sync();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 2);
    assert_eq!(effects(&net, "revoke"), revokes_before + 1);
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 2);

    // Admin re-adds mb2 (cap v2). A delayed v1 JoinRefused MUST be ignored!
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 3);
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(join_refused_msg(mb2, 1));
    alice.sync();
    assert_eq!(
        alice.chat().status().unwrap()[0].mailboxes,
        vec![mb1, mb2],
        "stale v1 JoinRefused must not drop v2 mailbox"
    );

    // A fabricated/stale Stored naming an unknown net_id must NOT confirm mb2!
    alice.chat().send(tag, "confirm me", &mut alice.d).unwrap();
    let bogus_stored = AppDelivery {
        msg_id: MsgId(random()),
        src: mb2,
        group: None,
        payload: [&[STORED][..], &tag.0, &alice.id().0, &[1u8; 8]].concat(),
        meta: None,
    };
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(bogus_stored);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((2, false, false)),
        "unmatched Stored must not confirm mailbox"
    );

    // mb2 sends a real Stored ack matching outgoing.net_id, confirming v2.
    // A delayed v2 JoinRefused MUST now be ignored!
    let net_id: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 AND state = 'pending' LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(net_id.len(), 8);
    let stored_del = AppDelivery {
        msg_id: MsgId(random()),
        src: mb2,
        group: None,
        payload: [&[STORED][..], &tag.0, &alice.id().0, &net_id[..]].concat(),
        meta: None,
    };
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(stored_del);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((2, false, true)),
        "matched Stored must confirm mailbox"
    );
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(join_refused_msg(mb2, 2));
    alice.sync();
    assert_eq!(
        alice.chat().status().unwrap()[0].mailboxes,
        vec![mb1, mb2],
        "confirmed mailbox must not be dropped by delayed JoinRefused"
    );

    // Non-admin receiving JoinRefused ignores it silently (0 dropped rows).
    let bob_drops_before: i64 = bob
        .chat()
        .conn
        .query_row("SELECT count(*) FROM dropped", [], |r| r.get(0))
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(join_refused_msg(mb2, 2));
    bob.sync();
    let bob_drops_after: i64 = bob
        .chat()
        .conn
        .query_row("SELECT count(*) FROM dropped", [], |r| r.get(0))
        .unwrap();
    assert_eq!(bob_drops_after, bob_drops_before);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1, mb2]);

    // Dual-sent 0x15 JoinRefused(v1) + legacy 0x14 Refused(full) on a new
    // pre-Welcome group drops the mailbox cleanly with 0 dropped rows.
    let solo_tag = alice
        .chat()
        .create("dual-refuse", vec![mb1], &mut alice.d)
        .unwrap();
    let alice_drops_before: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM dropped", [], |r| r.get(0))
        .unwrap();
    let mut v1_jr = vec![JOIN_REFUSED];
    v1_jr.extend_from_slice(&solo_tag.0);
    v1_jr.extend_from_slice(&1u32.to_be_bytes());
    v1_jr.push(FULL);
    let mut legacy_r = vec![REFUSED];
    legacy_r.extend_from_slice(&solo_tag.0);
    legacy_r.push(FULL);
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(alice.id()).or_default();
        q.push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: v1_jr,
            meta: None,
        });
        q.push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: legacy_r,
            meta: None,
        });
    }
    alice.sync();
    let solo = alice
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|s| s.tag == solo_tag)
        .unwrap();
    assert!(solo.mailboxes.is_empty());
    let alice_drops_after: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM dropped", [], |r| r.get(0))
        .unwrap();
    assert_eq!(alice_drops_after, alice_drops_before);
}

#[test]
fn mailbox_and_member_role_exclusion_and_cross_role_version_bump() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut mbox_node = Member::new(&net);

    let tag = alice
        .chat()
        .create("roles", vec![mbox_node.id()], &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Admin cannot list itself or an active member (bob) as a mailbox.
    assert!(
        alice
            .chat()
            .set_group_mailboxes(tag, vec![alice.id()], &mut alice.d)
            .is_err()
    );
    assert!(
        alice
            .chat()
            .set_group_mailboxes(tag, vec![bob.id()], &mut alice.d)
            .is_err()
    );

    // Currently listed mailbox knocking on the group is refused.
    let om = alice.chat().offer(tag, 600).unwrap();
    mbox_node.chat().accept(&om, &mut mbox_node.d).unwrap();
    let s = alice.sync();
    assert_eq!(s.dropped, 1);
    assert_eq!(alice.chat().status().unwrap()[0].roster.len(), 2);

    // Remove mbox_node from mailboxes (revoked at v1); now it can knock & join
    // as a member and receives member capability version 2 (not revoked v1).
    alice
        .chat()
        .set_group_mailboxes(tag, vec![], &mut alice.d)
        .unwrap();
    bob.sync();
    let om2 = alice.chat().offer(tag, 600).unwrap();
    mbox_node.chat().accept(&om2, &mut mbox_node.d).unwrap();
    let s = alice.sync();
    assert_eq!((s.processed, s.dropped), (1, 0));
    mbox_node.sync();
    assert_eq!(mbox_node.chat().status().unwrap()[0].roster.len(), 3);
    assert_eq!(
        store::member_version(&alice.chat().conn, tag, mbox_node.id()).unwrap(),
        Some(2),
        "former v1 mailbox must receive v2 member capabilities"
    );

    // Remove mbox_node as a member (revoked at v2), then add it back as a
    // mailbox: must receive capability version 3!
    alice
        .chat()
        .remove(tag, mbox_node.id(), &mut alice.d)
        .unwrap();
    let joins_before = net
        .borrow()
        .inbox
        .get(&mbox_node.id())
        .map_or(0, |q| q.len());
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mbox_node.id()], &mut alice.d)
        .unwrap();
    let join_del = net.borrow().inbox[&mbox_node.id()][joins_before].clone();
    assert_eq!(join_del.payload[0], JOIN);
    let k = join_del.payload[17] as usize;
    let cap = Capability::decode(&join_del.payload[18 + 16 * k..]).unwrap();
    assert_eq!(
        cap.version, 3,
        "former v2 member must receive v3 mailbox cap"
    );
}

#[test]
fn refresh_group_mailboxes_retries_join_and_rebroadcasts_without_bumping_version() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    let tag = alice
        .chat()
        .create("sync-test", vec![mb1], &mut alice.d)
        .unwrap();

    // At version 0, explicit sync still queues a Join retry for mb1 and sends no GroupMailboxes.
    let mb1_before = net.borrow().inbox.get(&mb1).map_or(0, |q| q.len());
    let group_before = effects(&net, "group");
    alice
        .chat()
        .refresh_group_mailboxes(tag, &mut alice.d)
        .unwrap();
    assert_eq!(net.borrow().inbox[&mb1].len(), mb1_before + 1);
    assert_eq!(effects(&net, "group"), group_before);

    // Bob joins, then misses a dead-mailbox cutover [mb1] -> [mb2].
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 1);
    // Drop the GroupMailboxes delivery intended for Bob (simulating offline past TTL).
    net.borrow_mut().inbox.get_mut(&bob.id()).unwrap().clear();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1]);

    // Admin runs explicit mailbox sync: retries Join to mb2 AND re-broadcasts v1
    // without bumping version; Bob catches up!
    let mb2_before = net.borrow().inbox.get(&mb2).map_or(0, |q| q.len());
    alice
        .chat()
        .refresh_group_mailboxes(tag, &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes_version, 1);
    assert_eq!(net.borrow().inbox[&mb2].len(), mb2_before + 1);
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb2]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 1);
}

#[test]
fn zero_to_one_and_one_to_zero_mailbox_ack_transitions() {
    let (net, mut alice, mut bob, tag) = pair();
    let mb1 = NodeId([0xB1; 16]);

    // 0 mailboxes (two-person): Bob sends Plain::Ack.
    alice.chat().send(tag, "off-grid 1", &mut alice.d).unwrap();
    bob.sync();
    alice.sync();
    assert_eq!(
        alice.chat().history(tag).unwrap()[0].delivery,
        Some(Delivery::Delivered)
    );

    // 0 -> 1 mailbox: Bob stops sending Plain::Ack; Stored from mb1 settles message.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    bob.sync();
    alice.chat().send(tag, "on-grid", &mut alice.d).unwrap();
    let msg_net_id = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .unwrap();
    let bob_groups_before = effects(&net, "group");
    bob.sync();
    assert_eq!(
        effects(&net, "group"),
        bob_groups_before,
        "recipient must not send Plain::Ack when group lists a mailbox"
    );
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[STORED][..], &tag.0, &alice.id().0, &msg_net_id].concat(),
            meta: None,
        });
    alice.sync();
    assert_eq!(
        alice.chat().history(tag).unwrap()[1].delivery,
        Some(Delivery::Stored)
    );

    // 1 -> 0 mailboxes: two-person Plain::Ack resumes cleanly.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![], &mut alice.d)
        .unwrap();
    bob.sync();
    alice.chat().send(tag, "off-grid 2", &mut alice.d).unwrap();
    bob.sync();
    alice.sync();
    assert_eq!(
        alice.chat().history(tag).unwrap()[2].delivery,
        Some(Delivery::Delivered)
    );
}

#[test]
fn set_group_mailboxes_orders_set_before_join_and_enforces_revocation_limit() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    let tag = alice.chat().create("order", vec![], &mut alice.d).unwrap();
    let eff_start = net.borrow().effects.len();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    let effs: Vec<&str> = net.borrow().effects[eff_start..]
        .iter()
        .filter(|e| e.0 == alice.id())
        .map(|e| e.1)
        .collect();
    let set_pos = effs
        .iter()
        .position(|&k| k == "set_mailboxes")
        .expect("set_mailboxes ran");
    let join_pos = effs
        .iter()
        .position(|&k| k == "unicast")
        .expect("Join unicast ran");
    assert!(
        set_pos < join_pos,
        "SetMailboxes must run before Join so fast JoinRefused/Stored replies are not dropped: {effs:?}"
    );

    // Fill 255 distinct revoked subjects in `members`.
    {
        let ch = alice.chat();
        for i in 0..255u16 {
            let mut id = [0u8; 16];
            id[0] = 0xD0;
            id[1..3].copy_from_slice(&i.to_be_bytes());
            ch.conn
                .execute(
                    "INSERT INTO members (tag, node, version, removed) VALUES (?1, ?2, 1, 1)",
                    params![&tag.0[..], &id[..]],
                )
                .unwrap();
        }
    }
    // Replacing mb1 with a brand-new mb2 would need 257 slots -> refused before committing.
    assert!(
        alice
            .chat()
            .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
            .is_err()
    );
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(alice.chat().outstanding().unwrap(), 0);

    // Removing mb1 alone fits in the 256th slot -> succeeds.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![], &mut alice.d)
        .unwrap();
    assert!(alice.chat().status().unwrap()[0].mailboxes.is_empty());

    // Now at 256 revoked subjects: adding a brand-new mb2 is refused, while
    // re-adding already-revoked mb1 reuses its slot and succeeds!
    assert!(
        alice
            .chat()
            .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
            .is_err()
    );
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb1]);

    // An old release can leave an impossible revoke in the durable queue.
    // Deletion must preserve transient failures and finish after permanent ones.
    let old_peer = NodeId([0xED; 16]);
    let unrevoked_peer = NodeId([0xEE; 16]);
    let ch = alice.chat();
    let nonce = store::conversation(&ch.conn, tag).unwrap().unwrap().nonce;
    Chat::<NodeKey>::push(
        &ch.conn,
        &Action::Revoke {
            tag,
            nonce,
            subject: old_peer,
            rights: vec![Right::Publish, Right::Subscribe],
            version: 1,
        },
    )
    .unwrap();
    drop(ch);
    alice
        .chat()
        .conn
        .execute(
            "INSERT INTO members (tag, node, version, removed) VALUES (?1, ?2, 1, 0)",
            params![&tag.0[..], &unrevoked_peer.0[..]],
        )
        .unwrap();
    let revokes_before = effects(&net, "revoke");
    let unsubs_before = effects(&net, "unsubscribe");
    net.borrow_mut()
        .revoke_errors
        .insert(old_peer, anyhow!("offline"));
    alice.chat().delete_conversation(tag, &mut alice.d).unwrap();
    assert_eq!(alice.chat().held().unwrap(), ["offline"]);
    assert_eq!(effects(&net, "unsubscribe"), unsubs_before);
    for node in [old_peer, unrevoked_peer] {
        net.borrow_mut()
            .revoke_errors
            .insert(node, mesh_core::node::RevocationLimit.into());
    }
    assert_eq!(alice.chat().drain(&mut alice.d).unwrap(), 0);
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
    assert!(alice.chat().status().unwrap().is_empty());
    assert_eq!(effects(&net, "revoke"), revokes_before + 1);
    let warnings = alice.chat().dropped().unwrap();
    assert_eq!(warnings.len(), 2);
    for node in [old_peer, unrevoked_peer] {
        assert!(
            warnings
                .iter()
                .any(|s| s.contains(&crate::config::hex(&node.0))
                    && s.contains(&crate::config::hex(&tag.0))
                    && s.contains("could not revoke"))
        );
    }
    assert_eq!(alice.chat().drain(&mut alice.d).unwrap(), 0);
    assert_eq!(alice.chat().dropped().unwrap(), warnings);
    assert_eq!(
        effects(&net, "unsubscribe"),
        unsubs_before + 1,
        "Action::Unsubscribe must still run when dissolving at revocation cap"
    );
}

#[test]
fn welcome_oob_group_mailboxes_validation_legacy_v2_rejoin_and_knock_overflow() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    // 1. Legacy 0x14 Refused(full) is ignored at cur_ver == 2 even before first Welcome.
    let tag = alice
        .chat()
        .create("checks", vec![mb1], &mut alice.d)
        .unwrap();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![], &mut alice.d)
        .unwrap();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    // mb1 is now at cur_ver = 2, still solo (no Welcome sent yet).
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[REFUSED][..], &tag.0, &[FULL]].concat(),
            meta: None,
        });
    alice.sync();
    assert_eq!(
        alice.chat().status().unwrap()[0].mailboxes,
        vec![mb1],
        "legacy 0x14 Refused(full) must be ignored at cur_ver > 1"
    );

    // 2. Join Bob, then test Plain::GroupMailboxes rejecting admin or active member.
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    for bad_mb in [alice.id(), bob.id()] {
        let bad_gm = {
            let ch = alice.chat();
            let provider = Provider::new(&ch.conn);
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
                .unwrap()
                .unwrap();
            let plain = Plain::GroupMailboxes {
                id: random(),
                mailboxes: Box::new(GroupMailboxes {
                    version: 50,
                    mailboxes: vec![bad_mb],
                }),
            };
            let msg = mls_bytes(
                &group
                    .create_message(&provider, &MlsSigner(&alice.d.key), &plain.encode())
                    .unwrap(),
            )
            .unwrap();
            Envelope {
                tag,
                body: Body::App { msg },
            }
            .encode()
            .unwrap()
        };
        alice.d.send_group(tag, bad_gm, random()).unwrap();
        assert_eq!(bob.sync().dropped, 1);
    }
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb1]);
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 0);

    // 3. Rejoin preserves stored mailboxes_version while taking fresh Welcome's list.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes_version, 1);
    // Advance group and change mailboxes to [mb2] while Bob misses it, then Bob rejoins.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    net.borrow_mut().inbox.get_mut(&bob.id()).unwrap().clear();
    bob.chat().rejoin(tag, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();
    assert_eq!(bob.chat().status().unwrap()[0].mailboxes, vec![mb2]);
    assert!(
        bob.chat().status().unwrap()[0].mailboxes_version >= 1,
        "rejoin must preserve or advance stored mailboxes_version"
    );

    // 4. Welcome and WelcomeOob listing admin or active member are refused (and
    //    WelcomeOob is not staged in welcome_staging).
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    // Intercept Alice's genuine Welcome to Carol and rewrite its mailbox list
    // to include Alice (admin), then also craft a WelcomeOob with Bob (member)/Carol (self).
    let orig_welcome_del = net
        .borrow_mut()
        .inbox
        .get_mut(&carol.id())
        .unwrap()
        .pop_front()
        .unwrap();
    let Some(Envelope {
        body:
            Body::Welcome {
                roots,
                subscribe,
                publish,
                welcome,
                ..
            },
        ..
    }) = Envelope::decode(&orig_welcome_del.payload).unwrap()
    else {
        panic!("expected inline Welcome");
    };
    for bad_list in [vec![alice.id()], vec![bob.id()], vec![carol.id()]] {
        let bad_env = Envelope {
            tag,
            body: Body::Welcome {
                roots: roots.clone(),
                mailboxes: bad_list,
                subscribe: subscribe.clone(),
                publish: publish.clone(),
                welcome: welcome.clone(),
            },
        }
        .encode()
        .unwrap();
        net.borrow_mut()
            .inbox
            .entry(carol.id())
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src: alice.id(),
                group: None,
                payload: bad_env,
                meta: None,
            });
        assert_eq!(carol.sync().dropped, 1);
    }
    for bad_oob_list in [vec![alice.id()], vec![carol.id()]] {
        let bad_oob = Envelope {
            tag,
            body: Body::WelcomeOob {
                roots: roots.clone(),
                mailboxes: bad_oob_list,
                subscribe: subscribe.clone(),
                publish: publish.clone(),
                tree_hash: [0xEE; 32],
                chunk_count: 1,
                tree_cipher_len: 32,
                welcome: welcome.clone(),
            },
        }
        .encode()
        .unwrap();
        net.borrow_mut()
            .inbox
            .entry(carol.id())
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src: alice.id(),
                group: None,
                payload: bad_oob,
                meta: None,
            });
        assert_eq!(carol.sync().dropped, 1);
        let staged: i64 = carol
            .chat()
            .conn
            .query_row("SELECT count(*) FROM welcome_staging", [], |r| r.get(0))
            .unwrap();
        assert_eq!(staged, 0, "invalid WelcomeOob must not be staged");
    }

    // 5. Capability version overflow on a Knock drops cleanly instead of aborting sync().
    let mut dave = Member::new(&net);
    let od = alice.chat().offer(tag, 600).unwrap();
    alice
        .chat()
        .conn
        .execute(
            "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed)
             VALUES (?1, ?2, ?3, 1, 0)",
            params![&tag.0[..], &dave.id().0[..], u32::MAX],
        )
        .unwrap();
    dave.chat().accept(&od, &mut dave.d).unwrap();
    let s = alice.sync();
    assert_eq!(
        s.dropped, 1,
        "overflowing Knock must be dropped, not abort sync"
    );
}

thread_local! {
    pub(super) static NOW_S: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

struct TestClock(u32);

impl TestClock {
    fn freeze() -> Self {
        let clock = Self(now_s());
        clock.set_offset(0);
        clock
    }

    fn set_offset(&self, seconds: i64) {
        NOW_S.set(Some(u32::try_from(i64::from(self.0) + seconds).unwrap()));
    }
}

impl Drop for TestClock {
    fn drop(&mut self) {
        NOW_S.set(None);
    }
}

fn leaf_enc_key(m: &Member, tag: GroupTag, node: NodeId) -> Vec<u8> {
    let chat = m.chat();
    let provider = Provider::new(&chat.conn);
    let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
        .unwrap()
        .expect("group exists");
    group
        .members()
        .find(|mem| leaf_node_id(&mem.credential, &mem.signature_key) == Some(node))
        .expect("member exists")
        .encryption_key
}

fn openmls_enc_key_count(m: &Member) -> i64 {
    m.chat()
        .conn
        .query_row("SELECT count(*) FROM openmls_encryption_keys", [], |r| {
            r.get(0)
        })
        .unwrap()
}

#[test]
fn member_pcs_rotates_leaf_heals_compromise_and_advances_group() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();

    let bob_ek_before = leaf_enc_key(&bob, tag, bob.id());
    let alice_ek_before = leaf_enc_key(&alice, tag, alice.id());
    let epoch_before = bob.chat().status().unwrap()[0].epoch;

    // Snapshot Bob's pre-rotation state (simulating a stolen device snapshot
    // taken BEFORE Bob rotates his leaf key).
    let stolen_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        bob.dir.path().join("chat.db"),
        stolen_dir.path().join("chat.db"),
    )
    .unwrap();
    let mut stolen_bob = Member {
        dir: stolen_dir,
        secret: bob.secret,
        d: Fake {
            net: net.clone(),
            me: bob.id(),
            key: NodeKey::from_secret(bob.secret),
        },
    };

    // Bob initiates key rotation -> unicast UpdateProposal to Alice.
    let effects_before = net.borrow().effects.len();
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert!(
        bob.chat().status().unwrap()[0].pcs_pending,
        "member should report pcs_pending while awaiting CommitBundle"
    );
    assert!(
        net.borrow().effects[effects_before..]
            .iter()
            .any(|(_, k, p)| *k == "unicast" && p.first() == Some(&envelope::UPDATE_PROPOSAL)),
        "member rotation must travel as unicast UpdateProposal"
    );

    // Alice commits atomically via CommitBundle.
    let effects_before = net.borrow().effects.len();
    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);
    let commit_bundle_payload = net.borrow().effects[effects_before..]
        .iter()
        .find_map(|(_, k, p)| {
            (*k == "group" && p.first() == Some(&envelope::COMMIT_BUNDLE)).then(|| p.clone())
        })
        .expect("admin must emit CommitBundle on group");

    // Both Bob (own proposal) and Carol (peer proposal) merge cleanly.
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);

    let bob_status = &bob.chat().status().unwrap()[0];
    assert_eq!(bob_status.epoch, epoch_before + 1);
    assert!(!bob_status.pcs_pending);
    assert!(bob_status.last_pcs_at > 0);
    assert_ne!(
        leaf_enc_key(&bob, tag, bob.id()),
        bob_ek_before,
        "Bob's leaf HPKE key must rotate"
    );
    assert_ne!(
        leaf_enc_key(&alice, tag, alice.id()),
        alice_ek_before,
        "Alice's admin leaf HPKE key must also rotate via UpdatePath"
    );
    assert_eq!(
        leaf_enc_key(&carol, tag, bob.id()),
        leaf_enc_key(&bob, tag, bob.id()),
        "Carol must see Bob's rotated leaf key"
    );

    // Post-rotation conversation works cleanly among Alice, Bob, and Carol.
    let msg_effects = net.borrow().effects.len();
    carol
        .chat()
        .send(tag, "secret after rotation", &mut carol.d)
        .unwrap();
    let post_rot_app = net.borrow().effects[msg_effects..]
        .iter()
        .find_map(|(_, k, p)| {
            (*k == "group" && p.first() == Some(&envelope::APP)).then(|| p.clone())
        })
        .expect("post-rotation App message");
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(alice.sync().dropped, 0);
    assert_eq!(
        bob.texts(tag),
        vec![(carol.id(), "secret after rotation".into())]
    );

    // Post-compromise security proof: the stolen pre-rotation Bob snapshot
    // cannot merge the CommitBundle (lacks Bob's new HPKE private key / pending
    // update) and cannot decrypt the post-rotation message.
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(stolen_bob.id()).or_default();
        q.clear();
        q.push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: Some(tag),
            payload: commit_bundle_payload,
            meta: None,
        });
        q.push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: carol.id(),
            group: Some(tag),
            payload: post_rot_app,
            meta: None,
        });
    }
    let stolen_st = stolen_bob.sync();
    assert_eq!(
        stolen_st.dropped, 1,
        "pre-rotation snapshot must reject CommitBundle referencing rotated leaf"
    );
    assert!(
        stolen_bob.texts(tag).is_empty(),
        "pre-rotation snapshot must not decrypt post-rotation message"
    );
}

#[test]
fn admin_pcs_rotates_via_standard_commit_and_refuses_solo_group() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();

    // Solo admin group cannot rotate keys.
    let solo = alice
        .chat()
        .create("solo", Vec::new(), &mut alice.d)
        .unwrap();
    assert!(alice.chat().rotate_key(solo, &mut alice.d).is_err());

    let alice_ek_before = leaf_enc_key(&alice, tag, alice.id());
    let epoch_before = alice.chat().status().unwrap()[0].epoch;

    // Seed a stale pending_updates row from an earlier epoch: admin manual
    // rotate_key must prune it and fall through to standard admin Commit.
    alice
        .chat()
        .conn
        .execute(
            "INSERT INTO pending_updates (tag, src, epoch, msg, received_at)
             VALUES (?1, ?2, 0, X'0102', 1)",
            params![&tag.0[..], &bob.id().0[..]],
        )
        .unwrap();

    let effects_before = net.borrow().effects.len();
    alice.chat().rotate_key(tag, &mut alice.d).unwrap();
    assert!(
        net.borrow().effects[effects_before..]
            .iter()
            .any(|(_, k, p)| *k == "group" && p.first() == Some(&envelope::COMMIT)),
        "admin-only rotation must emit standard Commit (type 3)"
    );
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(bob.chat().status().unwrap()[0].epoch, epoch_before + 1);
    assert_ne!(leaf_enc_key(&alice, tag, alice.id()), alice_ek_before);

    alice
        .chat()
        .send(tag, "after admin pcs", &mut alice.d)
        .unwrap();
    bob.sync();
    carol.sync();
    assert_eq!(bob.texts(tag), vec![(alice.id(), "after admin pcs".into())]);
    assert_eq!(
        carol.texts(tag),
        vec![(alice.id(), "after admin pcs".into())]
    );
}

#[test]
fn admin_batches_multiple_member_updates_into_one_commit_bundle() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();
    let mut dave = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer, &mut dave.d).unwrap();
    alice.sync();
    dave.sync();
    bob.sync();
    carol.sync();
    alice.sync();

    let bob_ek0 = leaf_enc_key(&bob, tag, bob.id());
    let carol_ek0 = leaf_enc_key(&carol, tag, carol.id());
    let epoch0 = alice.chat().status().unwrap()[0].epoch;

    // Both Bob and Carol rotate while Alice hasn't synced yet.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    carol.chat().rotate_key(tag, &mut carol.d).unwrap();

    let effects_before = net.borrow().effects.len();
    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);
    let bundles: Vec<Vec<u8>> = net.borrow().effects[effects_before..]
        .iter()
        .filter(|(_, k, p)| *k == "group" && p.first() == Some(&envelope::COMMIT_BUNDLE))
        .map(|(_, _, p)| p.clone())
        .collect();
    assert_eq!(
        bundles.len(),
        1,
        "must batch both updates into ONE CommitBundle"
    );
    match Envelope::decode_for(&bundles[0], Some(tag)).unwrap() {
        Some(Envelope {
            body: Body::CommitBundle { proposals, .. },
            ..
        }) => assert_eq!(proposals.len(), 2),
        other => panic!("expected CommitBundle, got {other:?}"),
    }

    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(dave.sync().dropped, 0);
    assert_eq!(dave.chat().status().unwrap()[0].epoch, epoch0 + 1);
    assert_ne!(leaf_enc_key(&bob, tag, bob.id()), bob_ek0);
    assert_ne!(leaf_enc_key(&carol, tag, carol.id()), carol_ek0);

    dave.chat().send(tag, "all synced", &mut dave.d).unwrap();
    alice.sync();
    bob.sync();
    carol.sync();
    assert_eq!(bob.texts(tag), vec![(dave.id(), "all synced".into())]);
    assert_eq!(carol.texts(tag), vec![(dave.id(), "all synced".into())]);
}

#[test]
fn leave_racing_in_flight_update_proposal_merges_and_completes_removal() {
    let (_net, mut alice, mut bob, mut carol, tag) = trio();

    // Bob rotates, Alice commits CommitBundle, then BEFORE Bob receives it,
    // Bob calls leave()! propose_leaving must preserve Bob's pending Update.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert_eq!(alice.sync().pcs_actions, 1);

    bob.chat().leave(tag, &mut bob.d).unwrap();
    assert!(bob.chat().status().unwrap()[0].leaving);

    // Bob receives Alice's CommitBundle (merges cleanly and re-proposes leave
    // in E+1). Carol ignores group Proposal envelopes without decrypting them
    // (0 drops); Alice drops Bob's stale epoch-E leave proposal and commits
    // Bob's fresh E+1 leave.
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(alice.sync().dropped, 1);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);

    assert!(bob.chat().status().unwrap()[0].closed);
    assert_eq!(alice.chat().status().unwrap()[0].roster.len(), 2);
    assert_eq!(carol.chat().status().unwrap()[0].roster.len(), 2);
}

#[test]
fn crossed_commit_and_delete_clean_up_orphaned_hpke_keys() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();

    let keys_before = openmls_enc_key_count(&bob);
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    // Pending self-update stored 1 new HPKE keypair in openmls_encryption_keys.
    assert_eq!(openmls_enc_key_count(&bob), keys_before + 1);

    // Drop Bob's UpdateProposal before Alice sees it; Alice adds Dave instead
    // (crossed commit E -> E+1).
    net.borrow_mut().inbox.remove(&alice.id());
    let mut dave = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer, &mut dave.d).unwrap();
    alice.sync();

    // Bob merges E -> E+1: orphaned uncommitted HPKE key must be deleted,
    // pcs_pending cleared, and crossed-commit backoff armed.
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(
        openmls_enc_key_count(&bob),
        keys_before,
        "uncommitted own-leaf HPKE private key must be deleted on crossed commit"
    );
    let st = store::pcs_state(&bob.chat().conn, tag).unwrap().unwrap();
    assert_eq!(st.pending_epoch, None);
    assert!(
        st.backoff_until > now_s(),
        "crossed commit must arm jittered backoff before auto-reproposing"
    );

    // Carol starts a pending update, then deletes the conversation -> uncommitted
    // HPKE key is cleaned up cleanly.
    let carol_keys_before = openmls_enc_key_count(&carol);
    carol.chat().rotate_key(tag, &mut carol.d).unwrap();
    assert_eq!(openmls_enc_key_count(&carol), carol_keys_before + 1);
    carol.chat().delete_conversation(tag, &mut carol.d).unwrap();
    assert_eq!(
        openmls_enc_key_count(&carol),
        carol_keys_before,
        "delete_conversation must delete uncommitted own HPKE keys"
    );
}

#[test]
fn pcs_idempotent_retry_rate_limit_and_backwards_clock() {
    let clock = TestClock::freeze();
    let (net, mut alice, mut bob, _carol, tag) = trio();

    // Calling rotate_key twice in the same epoch re-sends identical proposal
    // bytes without OpenMLS conflict; admin ignores the second pre-commit
    // proposal before savepoint (0 drops, 1 CommitBundle).
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let msg1 = store::pcs_state(&bob.chat().conn, tag)
        .unwrap()
        .unwrap()
        .pending_msg
        .unwrap();
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let msg2 = store::pcs_state(&bob.chat().conn, tag)
        .unwrap()
        .unwrap()
        .pending_msg
        .unwrap();
    assert_eq!(
        msg1, msg2,
        "same-epoch retry must reuse identical UpdateProposal"
    );

    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);
    assert_eq!(bob.sync().dropped, 0);

    // Immediate second rotation within PCS_ADMIN_MIN_INTERVAL_S is quietly
    // ignored by Alice (0 drops, 0 pcs_actions).
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let st2 = alice.sync();
    assert_eq!(st2.dropped, 0);
    assert_eq!(st2.pcs_actions, 0);
    assert!(alice.chat().dropped().unwrap().is_empty());

    // Step clock backwards (-7200 s): must not panic or underflow.
    clock.set_offset(-7200);
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let st_back = alice.sync();
    assert_eq!(st_back.dropped, 0);
    // Backwards clock allows rotation rather than panicking or permanently locking out.
    assert_eq!(st_back.pcs_actions, 1);
    assert_eq!(bob.sync().dropped, 0);

    // Advance clock past PCS_ADMIN_MIN_INTERVAL_S (+4000 s): next rotation succeeds.
    clock.set_offset(4000);
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let st3 = alice.sync();
    assert_eq!(st3.dropped, 0);
    assert_eq!(st3.pcs_actions, 1);
    assert_eq!(bob.sync().dropped, 0);
    let _ = net;
}

#[test]
fn pcs_rejects_forged_own_private_message_smuggling_and_poison_batches() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();

    // 1. Non-admin CommitBundle is rejected.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let prop_bytes = store::pcs_state(&bob.chat().conn, tag)
        .unwrap()
        .unwrap()
        .pending_msg
        .unwrap();
    let fake_bundle = Envelope {
        tag,
        body: Body::CommitBundle {
            proposals: vec![prop_bytes.clone()],
            commit: prop_bytes.clone(),
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: bob.id(),
            group: Some(tag),
            payload: fake_bundle,
            meta: None,
        });
    assert_eq!(carol.sync().dropped, 1);

    // 2. Forged OwnPrivateMessage: Carol rotates, Alice produces a valid
    //    CommitBundle for Carol, then we tamper by swapping a bogus OwnPrivateMessage
    //    (Bob's pending bytes!) alongside Carol's commit — Bob must reject because
    //    ProposalRef set equality fails.
    net.borrow_mut().inbox.remove(&alice.id());
    carol.chat().rotate_key(tag, &mut carol.d).unwrap();
    let effects_before = net.borrow().effects.len();
    assert_eq!(alice.sync().pcs_actions, 1);
    let real_bundle_wire = net.borrow().effects[effects_before..]
        .iter()
        .find_map(|(_, k, p)| {
            (*k == "group" && p.first() == Some(&envelope::COMMIT_BUNDLE)).then(|| p.clone())
        })
        .unwrap();
    let Some(Envelope {
        body: Body::CommitBundle {
            proposals: _,
            commit,
        },
        ..
    }) = Envelope::decode_for(&real_bundle_wire, Some(tag)).unwrap()
    else {
        panic!("expected CommitBundle");
    };
    // Swap Carol's proposal for Bob's own saved proposal (same epoch, triggers
    // OwnPrivateMessage on Bob, but commit actually references Carol's ProposalRef).
    let tampered = Envelope {
        tag,
        body: Body::CommitBundle {
            proposals: vec![prop_bytes],
            commit,
        },
    }
    .encode()
    .unwrap();
    // Deliver tampered first (must drop & roll back), then real bundle succeeds!
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        q.push_front(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: Some(tag),
            payload: tampered,
            meta: None,
        });
    }
    let bob_st = bob.sync();
    assert_eq!(bob_st.dropped, 1, "tampered CommitBundle must be rejected");
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(
        bob.chat().status().unwrap()[0].epoch,
        carol.chat().status().unwrap()[0].epoch,
        "after rejecting tampered bundle, real bundle must still merge cleanly"
    );

    // 3. Poisoned row in admin's pending_updates: seed a corrupted row for Carol
    //    alongside a real UpdateProposal from Bob -> admin isolates & evicts the
    //    corrupted row and still commits Bob's valid UpdateProposal without error!
    let epoch_now = alice.chat().status().unwrap()[0].epoch;
    alice
        .chat()
        .conn
        .execute(
            "INSERT INTO pending_updates (tag, src, epoch, msg, received_at)
             VALUES (?1, ?2, ?3, X'DEADBEEF', 1)",
            params![&tag.0[..], &carol.id().0[..], epoch_now as i64],
        )
        .unwrap();
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let alice_st = alice.sync();
    assert_eq!(alice_st.dropped, 0);
    assert_eq!(
        alice_st.pcs_actions, 1,
        "honest member update must still commit when another staged row is poisoned"
    );
    let remaining: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM pending_updates", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
}

#[test]
fn commit_bundle_future_epoch_buffering_and_past_epoch_ignore() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();

    // Alice adds Dave (E -> E+1), hold that Commit away from Carol.
    let mut dave = Member::new(&net);
    let offer = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer, &mut dave.d).unwrap();
    alice.sync();
    dave.sync();
    bob.sync();
    let held_commit = net.borrow_mut().inbox.remove(&carol.id()).unwrap();

    // Now Bob rotates in E+1 -> Alice emits CommitBundle (E+1 -> E+2).
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert_eq!(alice.sync().pcs_actions, 1);
    bob.sync();
    dave.sync();

    // Grab the CommitBundle delivery for Carol and deliver it BEFORE held_commit.
    let bundle_copy = net.borrow().inbox[&carol.id()].front().cloned().unwrap();
    assert_eq!(bundle_copy.payload[0], envelope::COMMIT_BUNDLE);

    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(
        carol.chat().status().unwrap()[0].pending,
        1,
        "future-epoch CommitBundle must buffer atomically in pending"
    );

    // Now deliver the earlier E -> E+1 Commit: retry_pending replays CommitBundle!
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .extend(held_commit);
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(carol.chat().status().unwrap()[0].pending, 0);
    assert_eq!(
        carol.chat().status().unwrap()[0].epoch,
        alice.chat().status().unwrap()[0].epoch
    );

    // Re-delivering the old CommitBundle (simulating a mailbox echo at
    // commit_epoch < ours) is silently ignored without dropping.
    let mut echo = bundle_copy;
    echo.msg_id = MsgId(random());
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .push_back(echo);
    assert_eq!(carol.sync().dropped, 0);
}

#[test]
fn auto_pcs_time_message_threshold_and_capped_retry() {
    let clock = TestClock::freeze();
    let (net, mut alice, mut bob, _carol, tag) = trio();

    // 1. Message threshold triggers automatic UpdateProposal on sync().
    for i in 0..3 {
        bob.chat()
            .send(tag, &format!("msg {i}"), &mut bob.d)
            .unwrap();
    }
    let st = {
        let mut c = bob.chat();
        c.pcs_msg_threshold = 3;
        c.pcs_retry_base_s = 10;
        c.sync(&mut bob.d).unwrap()
    };
    assert_eq!(st.pcs_actions, 1);
    assert!(bob.chat().status().unwrap()[0].pcs_pending);

    // 2. Simulate un-upgraded/offline admin dropping UpdateProposals: verify
    //    exponential backoff (10s, 20s, 40s) and hard cap at 3 auto-retries.
    net.borrow_mut().inbox.remove(&alice.id());
    let mut off = 0i64;
    for expected_delay in [10i64, 20, 40] {
        off += expected_delay - 1;
        clock.set_offset(off);
        let st_early = {
            let mut c = bob.chat();
            c.pcs_retry_base_s = 10;
            c.sync(&mut bob.d).unwrap()
        };
        assert_eq!(st_early.pcs_actions, 0, "must not retry before backoff");

        off += 1;
        clock.set_offset(off);
        let st_due = {
            let mut c = bob.chat();
            c.pcs_retry_base_s = 10;
            c.sync(&mut bob.d).unwrap()
        };
        assert_eq!(
            st_due.pcs_actions, 1,
            "retry should fire at {expected_delay}s"
        );
        net.borrow_mut().inbox.remove(&alice.id());
    }
    // Past the 3 fast-retry cap: +10_000s (well under the default 7-day PCS
    // interval) produces 0 more retries.
    let saved_msg_before = store::pcs_state(&bob.chat().conn, tag)
        .unwrap()
        .unwrap()
        .pending_msg
        .unwrap();
    clock.set_offset(off + 10_000);
    let st_capped = {
        let mut c = bob.chat();
        c.pcs_retry_base_s = 10;
        c.sync(&mut bob.d).unwrap()
    };
    assert_eq!(
        st_capped.pcs_actions, 0,
        "fast auto-retry must stop after cap until the slow PCS interval elapses"
    );

    // Slow periodic fallback: once the jittered PCS interval elapses after the
    // last send, the member re-sends the exact same saved bytes instead of
    // stalling permanently after an extended admin outage.
    let st_slow_retry = {
        let mut c = bob.chat();
        c.pcs_interval_s = 100;
        c.pcs_retry_base_s = 10;
        c.sync(&mut bob.d).unwrap()
    };
    assert_eq!(
        st_slow_retry.pcs_actions, 1,
        "after fast-retry cap, member must re-send on the jittered PCS interval"
    );
    assert_eq!(
        store::pcs_state(&bob.chat().conn, tag)
            .unwrap()
            .unwrap()
            .pending_msg
            .unwrap(),
        saved_msg_before,
        "slow fallback must re-send the exact same saved UpdateProposal bytes"
    );
    // Immediately afterward (+1s), it must wait another full jittered interval.
    clock.set_offset(off + 10_001);
    let st_slow_cooldown = {
        let mut c = bob.chat();
        c.pcs_interval_s = 100;
        c.pcs_retry_base_s = 10;
        c.sync(&mut bob.d).unwrap()
    };
    assert_eq!(
        st_slow_cooldown.pcs_actions, 0,
        "slow fallback must wait a full jittered interval before next re-send"
    );
    net.borrow_mut().inbox.remove(&alice.id());

    // 3. Time-based automatic admin self-update fires once >= 150% of interval elapses.
    let epoch_before = alice.chat().status().unwrap()[0].epoch;
    let st_admin = {
        let mut c = alice.chat();
        c.pcs_interval_s = 100;
        c.sync(&mut alice.d).unwrap()
    };
    assert_eq!(st_admin.pcs_actions, 1);
    assert_eq!(alice.chat().status().unwrap()[0].epoch, epoch_before + 1);
}

#[test]
fn pcs_commit_bundle_fits_180_members_and_shrinks_oversized_batch() {
    const NON_ADMIN: usize = GroupType::Classic.max_members() - 1; // 179 + 1 admin = 180 total
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let tag = alice
        .chat()
        .create("pcs-180", Vec::new(), &mut alice.d)
        .unwrap();

    // Keep 3 active members synced at the end (the last 3 joiners so they don't
    // have to replay 179 commits) while populating all 180 leaves in Alice's tree.
    let mut tracked: Vec<Member> = Vec::new();
    for i in 0..NON_ADMIN {
        let mut m = Member::new(&net);
        let id = m.id();
        let offer = alice.chat().offer(tag, 3600).unwrap();
        m.chat().accept(&offer, &mut m.d).unwrap();
        alice.sync();
        if i >= NON_ADMIN - 3 {
            assert_eq!(m.sync().dropped, 0);
            tracked.push(m);
        } else {
            net.borrow_mut().inbox.remove(&id);
        }
    }
    // Catch up tracked[0] and tracked[1] on the final 1-2 add commits.
    for m in &mut tracked {
        assert_eq!(m.sync().dropped, 0);
        assert_eq!(
            m.chat().status().unwrap()[0].roster.len(),
            GroupType::Classic.max_members()
        );
    }

    // All 3 tracked members propose key rotations simultaneously at 180 members!
    // At 180 members, 3 bundled updates exceed MAX_GROUP_PAYLOAD (16,338 B),
    // while 1-2 fit — verify admin shrinks the batch cleanly and commits within
    // MAX_GROUP_PAYLOAD.
    for m in &mut tracked {
        m.chat().rotate_key(tag, &mut m.d).unwrap();
    }
    let effects_before = net.borrow().effects.len();
    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);

    let bundle_wire = net.borrow().effects[effects_before..]
        .iter()
        .find_map(|(_, k, p)| {
            (*k == "group" && p.first() == Some(&envelope::COMMIT_BUNDLE)).then(|| p.clone())
        })
        .expect("180-member admin must emit CommitBundle");
    assert!(
        bundle_wire.len() <= crate::daemon::MAX_GROUP_PAYLOAD,
        "180-member CommitBundle ({} B) must fit MAX_GROUP_PAYLOAD ({} B)",
        bundle_wire.len(),
        crate::daemon::MAX_GROUP_PAYLOAD
    );
    let Some(Envelope {
        body: Body::CommitBundle { proposals, .. },
        ..
    }) = Envelope::decode_for(&bundle_wire, Some(tag)).unwrap()
    else {
        panic!("expected CommitBundle");
    };
    assert!(
        (1..=3).contains(&proposals.len()),
        "expected shrunk batch of 1..=3 updates at 180 members, got {}",
        proposals.len()
    );

    // Every tracked member (both committed and unselected!) merges cleanly.
    for m in &mut tracked {
        assert_eq!(m.sync().dropped, 0);
        assert_eq!(
            m.chat().status().unwrap()[0].epoch,
            alice.chat().status().unwrap()[0].epoch
        );
    }
}

#[test]
fn pcs_review_regressions_proposal_ratchet_desync_offline_dedup_and_leaf_validation() {
    // 1. Critical Finding #1: malicious member clones its local state in epoch E,
    //    sends a valid UpdateProposal (handshake gen 0) unicast to Alice AND
    //    broadcasts a valid self-Remove Proposal (also handshake gen 0) on the
    //    group before Alice's CommitBundle reaches Carol. Carol MUST ignore the
    //    group Proposal without touching Mallory's handshake ratchet so Carol
    //    still merges Alice's CommitBundle cleanly!
    let (net, mut alice, mut mallory, mut carol, tag) = trio();

    let clone_dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        mallory.dir.path().join("chat.db"),
        clone_dir.path().join("chat.db"),
    )
    .unwrap();
    let mut mallory_clone = Member {
        dir: clone_dir,
        secret: mallory.secret,
        d: Fake {
            net: net.clone(),
            me: mallory.id(),
            key: NodeKey::from_secret(mallory.secret),
        },
    };

    // Mallory sends P_update (gen 0) unicast to Alice.
    mallory.chat().rotate_key(tag, &mut mallory.d).unwrap();
    // Mallory's clone broadcasts P_remove (also gen 0!) to the group, reaching
    // Carol BEFORE Alice's CommitBundle! (Drop Alice's copy of P_remove so
    // Alice commits P_update via CommitBundle rather than removing Mallory.)
    mallory_clone
        .chat()
        .leave(tag, &mut mallory_clone.d)
        .unwrap();
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&alice.id()).unwrap();
        q.retain(|d| d.payload.first() != Some(&envelope::PROPOSAL));
    }

    // Carol processes the incoming group Proposal first -> must ignore cleanly
    // without consuming gen 0 of Mallory's handshake ratchet!
    assert_eq!(carol.sync().dropped, 0);

    // Alice commits Mallory's P_update (gen 0) into CommitBundle.
    assert_eq!(alice.sync().pcs_actions, 1);

    // Carol MUST merge Alice's CommitBundle with 0 drops and stay in sync!
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(mallory.sync().dropped, 0);
    assert_eq!(
        carol.chat().status().unwrap()[0].epoch,
        alice.chat().status().unwrap()[0].epoch
    );
    alice
        .chat()
        .send(tag, "still in sync", &mut alice.d)
        .unwrap();
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(carol.texts(tag), vec![(alice.id(), "still in sync".into())]);

    // 2. Important Finding #2: offline rotate_key coalesces queued UpdateProposal
    //    actions to 1, and an epoch advance purges held stale-epoch UpdateProposals.
    struct FailUnicast<'a>(&'a mut Fake);
    impl Daemon for FailUnicast<'_> {
        fn next(&mut self) -> Result<Option<AppDelivery>> {
            self.0.next()
        }
        fn ack(&mut self, src: NodeId, id: MsgId) -> Result<()> {
            self.0.ack(src, id)
        }
        fn send_group(&mut self, t: GroupTag, p: Vec<u8>, i: [u8; 16]) -> Result<Sent> {
            self.0.send_group(t, p, i)
        }
        fn send_to(&mut self, _: NodeId, _: Vec<u8>, _: [u8; 16]) -> Result<Sent> {
            bail!("offline")
        }
        fn issue_cap(&mut self, n: u32, node: NodeId, r: Right, v: u32) -> Result<Capability> {
            self.0.issue_cap(n, node, r, v)
        }
        fn subscribe(
            &mut self,
            t: GroupTag,
            r: Vec<NodeId>,
            c: Capability,
            m: Vec<NodeId>,
        ) -> Result<()> {
            self.0.subscribe(t, r, c, m)
        }
        fn set_mailboxes(&mut self, t: GroupTag, m: Vec<NodeId>) -> Result<()> {
            self.0.set_mailboxes(t, m)
        }
        fn grant_publish(&mut self, c: Capability) -> Result<()> {
            self.0.grant_publish(c)
        }
        fn unsubscribe(&mut self, t: GroupTag) -> Result<()> {
            self.0.unsubscribe(t)
        }
        fn revoke(&mut self, t: GroupTag, n: u32, s: NodeId, r: Vec<Right>, v: u32) -> Result<()> {
            self.0.revoke(t, n, s, r, v)
        }
    }
    {
        let mut ch = carol.chat();
        let mut offline = FailUnicast(&mut carol.d);
        ch.rotate_key(tag, &mut offline).unwrap();
        ch.rotate_key(tag, &mut offline).unwrap();
        ch.rotate_key(tag, &mut offline).unwrap();
        let queued: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            queued, 1,
            "repeated offline rotate_key calls must coalesce to 1 queued action"
        );
    }
    // Admin rotates via standard Commit (advances epoch): when Carol merges it,
    // her held stale-epoch UpdateProposal action is purged cleanly.
    alice.chat().rotate_key(tag, &mut alice.d).unwrap();
    assert_eq!(carol.sync().dropped, 0);
    let queued_after: i64 = carol
        .chat()
        .conn
        .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        queued_after, 0,
        "epoch advance must purge stale-epoch held UpdateProposal action"
    );

    // 3. Minor Finding #5: quietly ignored UpdateProposals (wrong epoch,
    //    non-member, rate-limited) must NOT leak rows into `processed`, and
    //    validate_update_leaf rejects reused encryption keys & oversized leaves.
    let processed_before: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM processed", [], |r| r.get(0))
        .unwrap();
    let outsider = Member::new(&net);
    let dummy_update = Envelope {
        tag,
        body: Body::UpdateProposal {
            msg: vec![0x00, 0x01, 0x00, 0x02, 16, 1, 2, 3],
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: outsider.id(),
            group: None,
            payload: dummy_update,
            meta: None,
        });
    assert_eq!(alice.sync().dropped, 0);
    let processed_after: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM processed", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        processed_after, processed_before,
        "quietly ignored UpdateProposal must not insert into processed"
    );

    // validate_update_leaf rejects an Update carrying a member's existing
    // encryption key.
    {
        let c = alice.chat();
        let provider = Provider::new(&c.conn);
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let carol_member = group
            .members()
            .find(|m| leaf_node_id(&m.credential, &m.signature_key) == Some(carol.id()))
            .unwrap();
        let carol_c = carol.chat();
        let carol_prov = Provider::new(&carol_c.conn);
        let carol_group = MlsGroup::load(carol_prov.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let cur_leaf = carol_group.own_leaf().unwrap();
        let err = validate_update_leaf(&group, carol_member.index, carol.id(), cur_leaf)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("reuses an active member's encryption key"),
            "unexpected error: {err}"
        );
    }
}

#[test]
fn member_can_send_messages_while_update_proposal_awaits_offline_admin() {
    let (_net, mut alice, mut bob, mut carol, tag) = trio();
    let bob_ek_before = leaf_enc_key(&bob, tag, bob.id());

    // Bob requests key rotation while Alice (admin) is offline / hasn't synced.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert!(bob.chat().status().unwrap()[0].pcs_pending);

    // Bob MUST still be able to send messages and receive/ack messages while
    // his UpdateProposal is pending (OpenMLS proposal_store stays empty!).
    bob.chat()
        .send(tag, "still messaging while admin is offline", &mut bob.d)
        .unwrap();
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(
        carol.texts(tag),
        vec![(bob.id(), "still messaging while admin is offline".into())]
    );
    carol
        .chat()
        .send(tag, "carol replies before commit", &mut carol.d)
        .unwrap();
    assert_eq!(bob.sync().dropped, 0);
    assert!(bob.chat().status().unwrap()[0].pcs_pending);

    // Now Alice comes back online: receives Bob's message + UpdateProposal,
    // commits CommitBundle, and Bob & Carol merge cleanly and keep chatting!
    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert!(!bob.chat().status().unwrap()[0].pcs_pending);
    assert_ne!(leaf_enc_key(&bob, tag, bob.id()), bob_ek_before);

    bob.chat()
        .send(tag, "after admin returned and committed", &mut bob.d)
        .unwrap();
    assert_eq!(alice.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(
        carol.texts(tag).last().unwrap(),
        &(bob.id(), "after admin returned and committed".into())
    );
}

#[test]
fn v20_to_v21_upgrade_migrates_inflight_update_and_cleans_stale_rows() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();
    let bob_ek_before = leaf_enc_key(&bob, tag, bob.id());

    // Create a second group whose v20 pending state will be epoch-mismatched /
    // stale on upgrade, plus an extra queued UPDATE_PROPOSAL action for it.
    let stale_tag = alice.chat().create("stale", vec![], &mut alice.d).unwrap();
    let stale_invite = alice.chat().offer(stale_tag, 3600).unwrap();
    bob.chat().accept(&stale_invite, &mut bob.d).unwrap();
    assert_eq!(alice.sync().dropped, 0);
    assert_eq!(bob.sync().dropped, 0);

    // Bob initiates PCS in both groups while Alice is offline.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    bob.chat().rotate_key(stale_tag, &mut bob.d).unwrap();

    // Rewind Bob's chat.db to exact schema 20 layout:
    // - `tag` has its valid pending QueuedProposal sitting inside
    //   `openmls_proposals` (the v20 state that blocked `create_message`).
    // - `stale_tag` has an uncommitted own-leaf HPKE keypair, a stale
    //   epoch-mismatched `pcs_pending_epoch`, and a queued `UPDATE_PROPOSAL`
    //   action in `actions`.
    let stale_enc_key_tls: Vec<u8>;
    {
        let ch = bob.chat();
        let st_valid = store::pcs_state(&ch.conn, tag).unwrap().unwrap();
        let qp_valid: QueuedProposal =
            serde_json::from_slice(st_valid.pending_queued.as_ref().unwrap()).unwrap();
        let st_stale = store::pcs_state(&ch.conn, stale_tag).unwrap().unwrap();
        let qp_stale: QueuedProposal =
            serde_json::from_slice(st_stale.pending_queued.as_ref().unwrap()).unwrap();
        stale_enc_key_tls = match qp_stale.proposal() {
            Proposal::Update(u) => u
                .leaf_node()
                .encryption_key()
                .tls_serialize_detached()
                .unwrap(),
            other => panic!("expected Update proposal, got {other:?}"),
        };
        let provider = Provider::new(&ch.conn);
        let mut g_valid = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        g_valid
            .store_pending_proposal(provider.storage(), qp_valid)
            .unwrap();
        let mut g_stale = MlsGroup::load(provider.storage(), &GroupId::from_slice(&stale_tag.0))
            .unwrap()
            .unwrap();
        let stale_epoch = g_stale.epoch().as_u64() + 99;
        g_stale
            .store_pending_proposal(provider.storage(), qp_stale)
            .unwrap();

        let fake_stale_action = Action::SendTo {
            dest: alice.id(),
            payload: Envelope {
                tag: stale_tag,
                body: Body::UpdateProposal { msg: vec![0xAA; 8] },
            }
            .encode()
            .unwrap(),
        };
        Chat::<NodeKey>::push(&ch.conn, &fake_stale_action).unwrap();
        ch.conn
            .execute(
                "UPDATE conversations SET pcs_pending_epoch = ?2 WHERE tag = ?1",
                params![&stale_tag.0[..], stale_epoch as i64],
            )
            .unwrap();
        ch.conn
            .execute_batch(
                "ALTER TABLE conversations DROP COLUMN pcs_pending_queued;
                 UPDATE meta SET v = '20' WHERE k = 'schema';",
            )
            .unwrap();
    }

    // Re-opening Bob runs the 20 → 21 migration.
    {
        let ch = bob.chat();
        let schema: String = ch
            .conn
            .query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(schema, store::SCHEMA.to_string());
        let prop_count: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM openmls_proposals", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            prop_count, 0,
            "openmls_proposals must be empty after 20 → 21 upgrade"
        );
        // Valid in-flight v20 proposal was migrated into pcs_pending_queued.
        let st_valid = store::pcs_state(&ch.conn, tag).unwrap().unwrap();
        assert!(st_valid.pending_epoch.is_some());
        assert!(st_valid.pending_msg.is_some());
        assert!(st_valid.pending_queued.is_some());
        let statuses = ch.status().unwrap();
        assert!(statuses.iter().find(|s| s.tag == tag).unwrap().pcs_pending);
        assert!(
            !statuses
                .iter()
                .find(|s| s.tag == stale_tag)
                .unwrap()
                .pcs_pending
        );

        // Stale row was cleared along with its uncommitted HPKE keypair and
        // stale queued UPDATE_PROPOSAL action.
        let st_stale = store::pcs_state(&ch.conn, stale_tag).unwrap().unwrap();
        assert_eq!(st_stale.pending_epoch, None);
        assert_eq!(st_stale.pending_msg, None);
        assert_eq!(st_stale.pending_queued, None);
        let provider = Provider::new(&ch.conn);
        let stale_leaves: Vec<LeafNode> = provider
            .storage()
            .own_leaf_nodes(&GroupId::from_slice(&stale_tag.0))
            .unwrap();
        assert!(
            stale_leaves.is_empty(),
            "stale own_leaf_nodes must be deleted"
        );
        let stale_ek_rows: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM openmls_encryption_keys", [], |r| {
                r.get(0)
            })
            .unwrap();
        // Verify the stale encryption key is no longer present in storage.
        let mut found_stale = false;
        {
            let mut stmt = ch
                .conn
                .prepare("SELECT public_key FROM openmls_encryption_keys")
                .unwrap();
            let keys: Vec<Vec<u8>> = stmt
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap();
            for raw in keys {
                if let Ok(ek) = serde_json::from_slice::<openmls::treesync::EncryptionKey>(&raw)
                    && ek.tls_serialize_detached().ok().as_deref()
                        == Some(stale_enc_key_tls.as_slice())
                {
                    found_stale = true;
                }
            }
        }
        assert!(stale_ek_rows > 0);
        assert!(
            !found_stale,
            "stale uncommitted HPKE keypair must be deleted from openmls_encryption_keys"
        );
        let action_count: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            action_count, 0,
            "stale queued UPDATE_PROPOSAL action must be purged on upgrade"
        );
    }

    // Bob is immediately unblocked to send messages in `tag` before Alice
    // commits, AND Alice's CommitBundle for Bob's pre-upgrade v20 proposal
    // still merges cleanly!
    bob.chat()
        .send(tag, "sent after v20->v21 upgrade", &mut bob.d)
        .unwrap();
    // Drop the stale group's UpdateProposal from Alice's inbox so we test the
    // valid group's CommitBundle cleanly.
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .retain(|d| {
            Envelope::decode(&d.payload)
                .ok()
                .flatten()
                .is_none_or(|e| e.tag != stale_tag)
        });
    assert_eq!(alice.sync().dropped, 0);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    let bob_status = bob.chat().status().unwrap();
    let bob_tag_st = bob_status.iter().find(|s| s.tag == tag).unwrap();
    assert!(!bob_tag_st.out_of_sync);
    assert!(!bob_tag_st.pcs_pending);
    assert_ne!(leaf_enc_key(&bob, tag, bob.id()), bob_ek_before);
    assert_eq!(
        carol.texts(tag),
        vec![(bob.id(), "sent after v20->v21 upgrade".into())]
    );
}

#[test]
fn rejected_commit_bundle_rolls_back_reinjected_own_proposal() {
    let (net, mut alice, mut bob, mut carol, tag) = trio();
    let bob_ek_before = leaf_enc_key(&bob, tag, bob.id());

    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert_eq!(alice.sync().dropped, 0);

    // Pull the genuine CommitBundle out of Bob's inbox so we can deliver a
    // tampered CommitBundle carrying Bob's real UpdateProposal + a corrupt
    // trailing Commit first.
    let real_bundle_delivery = {
        let mut n = net.borrow_mut();
        let q = n.inbox.entry(bob.id()).or_default();
        let pos = q
            .iter()
            .position(|d| {
                matches!(
                    Envelope::decode_for(&d.payload, d.group).ok().flatten(),
                    Some(Envelope {
                        body: Body::CommitBundle { .. },
                        ..
                    })
                )
            })
            .expect("genuine CommitBundle in Bob's inbox");
        q.remove(pos).unwrap()
    };
    let Envelope {
        body: Body::CommitBundle {
            proposals,
            mut commit,
        },
        ..
    } = Envelope::decode_for(&real_bundle_delivery.payload, real_bundle_delivery.group)
        .unwrap()
        .unwrap()
    else {
        unreachable!()
    };
    // Flip a byte in the Commit ciphertext so Bob's own UpdateProposal is
    // re-injected via `store_pending_proposal` first, then Commit processing
    // fails and MUST roll back `openmls_proposals`.
    let last = commit.len() - 1;
    commit[last] ^= 0xff;
    let tampered = Envelope {
        tag,
        body: Body::CommitBundle { proposals, commit },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: Some(tag),
            payload: tampered,
            meta: None,
        });

    assert_eq!(bob.sync().dropped, 1);
    {
        let ch = bob.chat();
        let prop_count: i64 = ch
            .conn
            .query_row("SELECT count(*) FROM openmls_proposals", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            prop_count, 0,
            "failed CommitBundle must roll back re-injected own proposal"
        );
        assert!(ch.status().unwrap()[0].pcs_pending);
    }
    // Bob can still send messages after the rejected CommitBundle.
    bob.chat()
        .send(tag, "still unblocked after bad bundle", &mut bob.d)
        .unwrap();

    // Re-deliver the real CommitBundle: Bob merges cleanly and rotates!
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(real_bundle_delivery);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert!(!bob.chat().status().unwrap()[0].pcs_pending);
    assert_ne!(leaf_enc_key(&bob, tag, bob.id()), bob_ek_before);
    assert_eq!(
        carol.texts(tag),
        vec![(bob.id(), "still unblocked after bad bundle".into())]
    );
}

#[test]
fn rehome_admin_lost_succeeds_while_pcs_pending() {
    let (_net, _alice, mut bob, mut carol, tag) = trio();

    // Admin (Alice) is dead/offline while Bob triggers PCS rotation.
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    assert!(bob.chat().status().unwrap()[0].pcs_pending);

    // Bob initiates an admin-lost re-home (which calls `create_message` to
    // broadcast `Plain::Migrated` inside `tag`). Must succeed despite pending PCS!
    let new_tag = bob
        .chat()
        .rehome_conversation(tag, None, None, None, &mut bob.d)
        .unwrap();
    assert_ne!(new_tag, tag);

    assert_eq!(carol.sync().dropped, 0);
    let carol_old = carol
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .find(|s| s.tag == tag)
        .unwrap();
    assert_eq!(carol_old.pending_migrations.len(), 1);
    assert_eq!(carol_old.pending_migrations[0].new_tag, new_tag);

    carol
        .chat()
        .accept_migration(tag, new_tag, &mut carol.d)
        .unwrap();
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);

    bob.chat()
        .send(new_tag, "welcome to the new home", &mut bob.d)
        .unwrap();
    assert_eq!(carol.sync().dropped, 0);
    assert_eq!(
        carol.texts(new_tag),
        vec![(bob.id(), "welcome to the new home".into())]
    );
}

#[test]
fn polluted_admin_proposal_store_cannot_poison_commit_bundle_or_self_update() {
    let (_net, mut alice, mut bob, mut carol, tag) = trio();
    let gid = GroupId::from_slice(&tag.0);

    // Helper: inject a stray self-Remove proposal from Carol directly into
    // Alice's OpenMLS proposal_store (simulating a polluted proposal_store).
    let pollute_admin_store = |alice: &Member, carol: &Member| {
        let stray_bytes = {
            let ch = carol.chat();
            let provider = Provider::new(&ch.conn);
            let mut g = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
            let msg = g.leave_group(&provider, &MlsSigner(&carol.d.key)).unwrap();
            let rrefs: Vec<_> = g
                .pending_proposals()
                .map(|p| p.proposal_reference_ref().clone())
                .collect();
            for r in &rrefs {
                g.remove_pending_proposal(provider.storage(), r).unwrap();
            }
            mls_bytes(&msg).unwrap()
        };
        let ch = alice.chat();
        let provider = Provider::new(&ch.conn);
        let mut g = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        let proto = MlsMessageIn::tls_deserialize_exact(&stray_bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let ProcessedMessageContent::ProposalMessage(p) =
            g.process_message(&provider, proto).unwrap().into_content()
        else {
            panic!("expected ProposalMessage");
        };
        g.store_pending_proposal(provider.storage(), *p).unwrap();
    };

    // 1. Pollute Alice's proposal_store before building a CommitBundle for Bob.
    pollute_admin_store(&alice, &carol);
    bob.chat().rotate_key(tag, &mut bob.d).unwrap();
    let st = alice.sync();
    assert_eq!(st.dropped, 0);
    assert_eq!(st.pcs_actions, 1);

    // Both Bob and Carol MUST merge cleanly (stray proposal was NOT folded into
    // the CommitBundle) and Carol MUST still be an active member.
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert!(
        alice.chat().status().unwrap()[0]
            .roster
            .contains(&carol.id()),
        "stray proposal in admin store must not remove Carol via CommitBundle"
    );

    // 2. Pollute Alice's proposal_store before an admin-only self-update Commit.
    pollute_admin_store(&alice, &carol);
    alice.chat().rotate_key(tag, &mut alice.d).unwrap();
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(carol.sync().dropped, 0);
    assert!(
        alice.chat().status().unwrap()[0]
            .roster
            .contains(&carol.id()),
        "stray proposal in admin store must not be committed by admin self-update"
    );

    // Group remains completely in sync and Carol can still send messages.
    carol
        .chat()
        .send(tag, "still in the group", &mut carol.d)
        .unwrap();
    assert_eq!(alice.sync().dropped, 0);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(
        bob.texts(tag),
        vec![(carol.id(), "still in the group".into())]
    );
}

#[test]
fn welcome_rejects_invalid_or_mismatched_capabilities_and_delete_purges_grant_publish() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut mallory = Member::new(&net);

    let tag = alice.chat().create("room", vec![], &mut alice.d).unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();

    // Intercept Alice's valid Welcome to Bob and tamper with its capabilities.
    let orig = net
        .borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .unwrap()
        .pop_front()
        .expect("welcome");
    let Envelope {
        body:
            Body::Welcome {
                welcome,
                roots,
                mailboxes,
                subscribe,
                publish,
            },
        ..
    } = Envelope::decode_for(&orig.payload, None).unwrap().unwrap()
    else {
        panic!("expected inline Welcome");
    };

    // 1. Swapped rights (`publish` carries Subscribe right) -> refused.
    let bad_right = Envelope {
        tag,
        body: Body::Welcome {
            welcome: welcome.clone(),
            roots: roots.clone(),
            mailboxes: mailboxes.clone(),
            subscribe: subscribe.clone(),
            publish: subscribe.clone(),
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: None,
            payload: bad_right,
            meta: None,
        });
    assert_eq!(bob.sync().dropped, 1);
    assert!(bob.chat().status().unwrap().is_empty());

    // 2. Wrong target node on `publish` -> refused.
    let wrong_target_pub = alice
        .d
        .issue_cap(subscribe.nonce, mallory.id(), Right::Publish, 1)
        .unwrap();
    let bad_target = Envelope {
        tag,
        body: Body::Welcome {
            welcome: welcome.clone(),
            roots: roots.clone(),
            mailboxes: mailboxes.clone(),
            subscribe: subscribe.clone(),
            publish: Box::new(wrong_target_pub),
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: None,
            payload: bad_target,
            meta: None,
        });
    assert_eq!(bob.sync().dropped, 1);
    assert!(bob.chat().status().unwrap().is_empty());

    // 3. Forged signature on `publish` -> refused.
    let mut forged_pub = *publish;
    forged_pub.sig[0] ^= 0xff;
    let bad_sig = Envelope {
        tag,
        body: Body::Welcome {
            welcome: welcome.clone(),
            roots: roots.clone(),
            mailboxes: mailboxes.clone(),
            subscribe: subscribe.clone(),
            publish: Box::new(forged_pub),
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: None,
            payload: bad_sig,
            meta: None,
        });
    assert_eq!(bob.sync().dropped, 1);
    assert!(bob.chat().status().unwrap().is_empty());

    // 3b. Mallory replaying Alice's valid-for-Bob capabilities under src=mallory
    //     is rejected because `node_id_of(&admin_pub) != from`.
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mallory.id(),
            group: None,
            payload: orig.payload.clone(),
            meta: None,
        });
    assert_eq!(bob.sync().dropped, 1);
    assert!(bob.chat().status().unwrap().is_empty());

    // 4. Genuine Welcome still succeeds cleanly after tampered deliveries.
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(orig);
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(bob.chat().status().unwrap().len(), 1);

    // 5. `purge_group_actions` removes queued `GrantPublish` for `tag` so a
    //    wedged GrantPublish cannot survive `delete_conversation`.
    let bogus_pub = mallory
        .d
        .issue_cap(subscribe.nonce, mallory.id(), Right::Publish, 1)
        .unwrap();
    let bogus_tag = bogus_pub.tag();
    let body = Action::GrantPublish { cap: bogus_pub }.encode().unwrap();
    bob.chat()
        .conn
        .execute(
            "INSERT INTO actions (op_id, body) VALUES (?1, ?2)",
            params![&random::<16>()[..], body],
        )
        .unwrap();
    let tag_before: i64 = bob
        .chat()
        .conn
        .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tag_before, 1);
    Chat::<NodeKey>::purge_group_actions(&bob.chat().conn, bogus_tag).unwrap();
    let tag_after: i64 = bob
        .chat()
        .conn
        .query_row("SELECT count(*) FROM actions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tag_after, 0, "purge_group_actions must drop GrantPublish");
}

#[test]
fn retry_pending_rejects_corrupt_future_epoch_without_infinite_loop() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);

    let tag = alice.chat().create("room", vec![], &mut alice.d).unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Advance Alice's group by 1 epoch (adding Carol) while Bob hasn't synced the
    // commit yet, and capture a genuine epoch+1 App envelope from Alice.
    let oc = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&oc, &mut carol.d).unwrap();
    alice.sync();
    // Hold Alice's Commit out of Bob's inbox so Bob stays at the older epoch.
    let mut held = Vec::new();
    while let Some(d) = net
        .borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .and_then(|q| q.pop_front())
    {
        held.push(d);
    }
    alice.chat().send(tag, "future msg", &mut alice.d).unwrap();
    let future_app = net
        .borrow_mut()
        .inbox
        .get_mut(&bob.id())
        .unwrap()
        .pop_front()
        .expect("future app delivery");
    let Envelope {
        body: Body::App { msg: future_bytes },
        ..
    } = Envelope::decode_for(&future_app.payload, Some(tag))
        .unwrap()
        .unwrap()
    else {
        panic!("expected App envelope");
    };

    // Plant a corrupt negative-epoch pending row (as unchecked `epoch as i64`
    // wraparound would produce) whose header epoch is strictly ahead of Bob's.
    let msg_id = MsgId(random());
    bob.chat()
        .conn
        .execute(
            "INSERT INTO pending (src, msg_id, tag, epoch, kind, bytes, meta, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)",
            params![
                &alice.id().0[..],
                &msg_id.0[..],
                &tag.0[..],
                i64::MIN,
                envelope::APP,
                &future_bytes,
                now_s(),
            ],
        )
        .unwrap();

    // Trigger retry_pending directly at Bob's older epoch: must drop the
    // corrupt row cleanly instead of looping infinitely.
    let mut announce = BTreeSet::new();
    let bob_chat = bob.chat();
    Chat::<NodeKey>::retry_pending(&bob_chat.conn, &bob_chat.id, tag, &mut announce).unwrap();
    let remaining: i64 = bob_chat
        .conn
        .query_row(
            "SELECT count(*) FROM pending WHERE tag = ?1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        remaining, 0,
        "corrupt future pending row must be dropped, not re-buffered"
    );

    // Also verify `buffer_future_pending` refuses epochs > i64::MAX cleanly.
    let conv = store::conversation(&bob_chat.conn, tag).unwrap().unwrap();
    let err = Chat::<NodeKey>::buffer_future_pending(
        &bob_chat.conn,
        &conv,
        &future_app,
        i64::MAX as u64,
        (i64::MAX as u64) + 1,
        envelope::APP,
        &future_bytes,
    )
    .unwrap_err();
    assert!(err.to_string().contains("overflows i64"), "got: {err:#}");
    drop(bob_chat);

    // Restore held commit so Bob stays healthy.
    let _ = held;
}

#[test]
fn remove_member_and_knock_respect_revocation_cap_without_wedging_stream() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);

    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);
    let tag = alice
        .chat()
        .create("room", vec![mb1, mb2], &mut alice.d)
        .unwrap();
    for p in [&mut bob, &mut carol] {
        let o = alice.chat().offer(tag, 600).unwrap();
        p.chat().accept(&o, &mut p.d).unwrap();
        alice.sync();
        p.sync();
    }
    bob.sync();

    // A legacy group promised more slots than it owns. It can still use the last slot.
    // mb2's first Join was refreshed on upgrade without consuming a revocation.
    alice.chat().conn.execute(
        "UPDATE group_mailboxes SET version = 2, added_after_seq = -1 WHERE tag = ?1 AND node = ?2",
        params![&tag.0[..], &mb2.0[..]],
    ).unwrap();
    for i in 0..mesh_core::node::MAX_REVOCATIONS_PER_GROUP - 1 {
        let mut raw = [0u8; 16];
        raw[0] = 0xD0;
        raw[1..3].copy_from_slice(&(i as u16).to_be_bytes());
        alice
            .chat()
            .conn
            .execute(
                "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed)
                 VALUES (?1, ?2, 1, 1, 0)",
                params![&tag.0[..], &raw[..]],
            )
            .unwrap();
    }
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb1).unwrap(),
        Some((1, true, false))
    );

    // 1. New member Dave's Knock is rejected before committing because no
    //    revocation headroom remains.
    let od = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&od, &mut dave.d).unwrap();
    assert_eq!(alice.sync().dropped, 1);
    assert!(
        !alice.chat().status().unwrap()[0]
            .roster
            .contains(&dave.id()),
        "new member must not be added once 256 revocation slots are full"
    );

    // Both the admin command and a member's leave proposal must preserve
    // the old epoch and membership when the matching network revoke cannot fit.
    let revokes_before = effects(&net, "revoke");
    let sends = group_sends(&net, alice.id());
    let before = alice.chat().status().unwrap().remove(0);
    let err = alice
        .chat()
        .remove(tag, bob.id(), &mut alice.d)
        .unwrap_err();
    assert!(err.to_string().contains("start a new group"));
    carol.sync();
    carol.chat().leave(tag, &mut carol.d).unwrap();
    assert_eq!(alice.sync().dropped, 1);
    assert!(
        alice
            .chat()
            .dropped()
            .unwrap()
            .last()
            .unwrap()
            .contains("start a new group")
    );
    // A full mailbox also needs its subscribe right revoked before removal.
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb2,
            group: None,
            meta: None,
            payload: [&[JOIN_REFUSED][..], &tag.0, &2u32.to_be_bytes(), &[FULL]].concat(),
        });
    assert_eq!(alice.sync().dropped, 1);
    let after = alice.chat().status().unwrap().remove(0);
    assert_eq!(
        (after.epoch, after.roster, after.mailboxes),
        (before.epoch, before.roster, vec![mb2])
    );
    assert_eq!(effects(&net, "revoke"), revokes_before);
    assert_eq!(group_sends(&net, alice.id()), sends);
    assert_eq!(alice.chat().outstanding().unwrap(), 0);
}

#[test]
fn mailbox_receipts_and_full_refusals_across_upgrade() -> Result<()> {
    // v22 and both v23 layouts shipped on the PR. Reopen each through Chat.
    for schema in ["22", "23-rowid", "23-seq"] {
        let net = Rc::new(RefCell::new(Net::default()));
        let mut alice = Member::new(&net);
        let first = NodeId([1; 16]);
        let readded = NodeId([2; 16]);
        let full = NodeId([3; 16]);
        let exhausted = NodeId([4; 16]);
        let mailboxes = vec![first, readded, full, exhausted];
        let tag = alice
            .chat()
            .create("room", mailboxes.clone(), &mut alice.d)?;
        alice.chat().send(tag, "before re-add", &mut alice.d)?;
        let old_id = outgoing(&alice).2.unwrap();
        alice
            .chat()
            .set_group_mailboxes(tag, vec![first], &mut alice.d)?;
        alice
            .chat()
            .set_group_mailboxes(tag, mailboxes.clone(), &mut alice.d)?;
        let latest_id = |member: &Member| {
            member.chat().conn.query_row(
                "SELECT net_id FROM outgoing ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            )
        };
        alice.chat().send(tag, "after re-add", &mut alice.d)?;
        let after_add = latest_id(&alice)?;
        {
            let ch = alice.chat();
            ch.conn.execute(
                "UPDATE group_mailboxes SET version = ?1 WHERE node = ?2",
                params![u32::MAX, &exhausted.0[..]],
            )?;
            if schema == "23-seq" {
                // A prior build already processed an ack but failed to confirm its mailbox.
                ch.conn.execute_batch(
                    "UPDATE outgoing SET net_seq = 0, state = 'stored';
                    UPDATE group_mailboxes SET added_after_seq = 0;",
                )?;
            } else {
                ch.conn.execute_batch(
                    "ALTER TABLE outgoing DROP COLUMN net_seq;
                    ALTER TABLE group_mailboxes DROP COLUMN added_after_seq;",
                )?;
                if schema == "23-rowid" {
                    ch.conn.execute_batch("ALTER TABLE group_mailboxes ADD COLUMN added_outgoing_rowid INTEGER NOT NULL DEFAULT 0;")?;
                }
            }
            ch.conn
                .execute("UPDATE meta SET v = ?1 WHERE k = 'schema'", [&schema[..2]])?;
        }

        // Opening twice must queue each needed recheck only once. The Join is
        // signed at the new version by the normal daemon path during sync.
        let first_ver = if schema == "23-seq" { 2u32 } else { 1 };
        let expected_joins = if schema == "23-seq" { 3 } else { 2 };
        assert_eq!(alice.chat().outstanding()?, expected_joins);
        assert_eq!(alice.chat().outstanding()?, expected_joins);
        let admin = alice.id();
        let deliver = |src, payload| {
            net.borrow_mut()
                .inbox
                .entry(admin)
                .or_default()
                .push_back(AppDelivery {
                    msg_id: MsgId(random()),
                    src,
                    group: None,
                    payload,
                    meta: None,
                })
        };
        let stored = |src, id: &[u8]| deliver(src, [&[STORED][..], &tag.0, &admin.0, id].concat());
        let refused = |src, ver: u32| {
            deliver(
                src,
                [&[JOIN_REFUSED][..], &tag.0, &ver.to_be_bytes(), &[FULL]].concat(),
            )
        };
        stored(first, &after_add);
        stored(readded, &old_id);
        stored(readded, &after_add);
        refused(first, first_ver);
        refused(readded, 2);
        refused(full, 2);
        refused(exhausted, u32::MAX);
        assert_eq!(alice.sync().dropped, 1);
        assert!(
            alice
                .chat()
                .dropped()?
                .last()
                .unwrap()
                .contains("capability version exhausted")
        );
        assert_eq!(
            delivery(&alice, tag),
            vec![Delivery::Stored, Delivery::Stored]
        );
        assert_eq!(alice.chat().status()?[0].mailboxes, mailboxes);
        assert_eq!(
            store::mailbox_state(&alice.chat().conn, tag, first)?,
            Some((first_ver, false, true))
        );
        assert_eq!(
            store::mailbox_state(&alice.chat().conn, tag, readded)?,
            Some((3, false, false))
        );
        let join = net.borrow().inbox[&readded].back().unwrap().payload.clone();
        assert_eq!(Capability::decode(&join[34..])?.version, 3);

        alice.chat().send(tag, "after upgrade", &mut alice.d)?;
        let fresh_id = latest_id(&alice)?;
        stored(readded, &fresh_id);
        stored(exhausted, &fresh_id);
        refused(readded, 3);
        refused(full, 3);
        assert_eq!(alice.sync().dropped, 0);
        assert_eq!(
            alice.chat().status()?[0].mailboxes,
            vec![first, readded, exhausted]
        );
        assert_eq!(
            store::mailbox_state(&alice.chat().conn, tag, readded)?,
            Some((3, false, true))
        );
        assert_eq!(
            store::mailbox_state(&alice.chat().conn, tag, exhausted)?,
            Some((u32::MAX, false, true))
        );
    }
    Ok(())
}

#[test]
fn multi_mailbox_and_fast_ack_confirm_secondary_mailbox_and_reject_stale_stored() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb1 = NodeId([0xE1; 16]);
    let mb2 = NodeId([0xE2; 16]);

    let tag = alice
        .chat()
        .create("room", vec![mb1, mb2], &mut alice.d)
        .unwrap();
    let ob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&ob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    let alice_id = alice.id();
    let send_stored = |from: NodeId, net_id: &[u8]| {
        let mut p = Vec::with_capacity(STORED_LEN);
        p.push(STORED);
        p.extend_from_slice(&tag.0);
        p.extend_from_slice(&alice_id.0);
        p.extend_from_slice(net_id);
        net.borrow_mut()
            .inbox
            .entry(alice_id)
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src: from,
                group: None,
                payload: p,
                meta: None,
            });
    };
    let send_join_refused = |from: NodeId, ver: u32| {
        net.borrow_mut()
            .inbox
            .entry(alice_id)
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src: from,
                group: None,
                payload: [&[JOIN_REFUSED][..], &tag.0, &ver.to_be_bytes(), &[FULL]].concat(),
                meta: None,
            });
    };

    // 1. Alice sends message 1. mb1's Stored arrives first (state -> 'stored'),
    //    then mb2's Stored arrives second: BOTH mailboxes must become confirmed.
    alice.chat().send(tag, "msg1", &mut alice.d).unwrap();
    let net_id_1: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    send_stored(mb1, &net_id_1);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb1).unwrap(),
        Some((1, false, true))
    );
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((1, false, false))
    );

    send_stored(mb2, &net_id_1);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((1, false, true)),
        "secondary mailbox Stored must confirm mb2 even after outgoing.state is already 'stored'"
    );

    // Delayed JoinRefused(v1, FULL) from confirmed mb2 must be ignored.
    send_join_refused(mb2, 1);
    alice.sync();
    assert_eq!(alice.chat().status().unwrap()[0].mailboxes, vec![mb1, mb2]);

    // 2. Remove mb2, then re-add mb2 (cap v2). A stale Stored for net_id_1
    //    (sent before re-addition) must NOT confirm mb2 v2.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((2, false, false))
    );

    send_stored(mb2, &net_id_1);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((2, false, false)),
        "stale Stored from before re-addition must not confirm mb2 v2"
    );

    // 3. Send msg2; mark outgoing.state = 'delivered' (simulating fast online
    //    MLS Ack); mb2's Stored for msg2 MUST still confirm mb2 v2.
    alice.chat().send(tag, "msg2", &mut alice.d).unwrap();
    let net_id_2: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    alice
        .chat()
        .conn
        .execute(
            "UPDATE outgoing SET state = 'delivered' WHERE tag = ?1 AND net_id = ?2",
            params![&tag.0[..], &net_id_2],
        )
        .unwrap();
    send_stored(mb2, &net_id_2);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((2, false, true)),
        "Stored for post-addition message must confirm mb2 even when state is already 'delivered'"
    );

    // 4. Repeated Stored acks after mb2 is already confirmed must NOT grow `processed`.
    let processed_before: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM processed", [], |r| r.get(0))
        .unwrap();
    for _ in 0..10 {
        send_stored(mb2, &net_id_2);
        alice.sync();
    }
    let processed_after: i64 = alice
        .chat()
        .conn
        .query_row("SELECT count(*) FROM processed", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        processed_after, processed_before,
        "repeated Stored acks for already-confirmed mailboxes must not bloat `processed`"
    );

    // 5. Monotonic `net_seq` survives `delete_message` (rowid reuse): deleting
    //    msg2 after re-adding mb2 (v3) and sending msg3 still confirms mb2 v3.
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    let msg2_id: MsgId = {
        let bytes: Vec<u8> = alice
            .chat()
            .conn
            .query_row(
                "SELECT msg_id FROM outgoing WHERE tag = ?1 AND net_id = ?2",
                params![&tag.0[..], &net_id_2],
                |r| r.get(0),
            )
            .unwrap();
        MsgId(bytes.as_slice().try_into().unwrap())
    };
    alice
        .chat()
        .delete_message(tag, alice_id, msg2_id.0)
        .unwrap();
    alice.chat().send(tag, "msg3", &mut alice.d).unwrap();
    let net_id_3: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY net_seq DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    send_stored(mb2, &net_id_3);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((3, false, true)),
        "post-delete_message send must still confirm mb2 via monotonic net_seq"
    );

    // 6. Retrying an earlier pre-addition message via `resend` assigns a fresh
    //    higher `net_seq` and confirms a newly added mailbox (v4).
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1], &mut alice.d)
        .unwrap();
    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb1, mb2], &mut alice.d)
        .unwrap();
    let msg1_id: MsgId = {
        let bytes: Vec<u8> = alice
            .chat()
            .conn
            .query_row(
                "SELECT msg_id FROM outgoing WHERE tag = ?1 AND net_id = ?2",
                params![&tag.0[..], &net_id_1],
                |r| r.get(0),
            )
            .unwrap();
        MsgId(bytes.as_slice().try_into().unwrap())
    };
    alice
        .chat()
        .conn
        .execute(
            "UPDATE outgoing SET state = 'not_delivered' WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg1_id.0[..]],
        )
        .unwrap();
    alice.chat().retry(tag, msg1_id.0, &mut alice.d).unwrap();
    let retried_net_id_1: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &msg1_id.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    send_stored(mb2, &retried_net_id_1);
    alice.sync();
    assert_eq!(
        store::mailbox_state(&alice.chat().conn, tag, mb2).unwrap(),
        Some((4, false, true)),
        "retried message after mailbox addition must confirm mb2 v4 via updated net_seq"
    );
}

#[test]
fn offer_ttl_checked_and_removed_sender_admin_lost_notice_refused() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);

    let old_tag = alice.chat().create("room", vec![], &mut alice.d).unwrap();
    // L5: ttl_s == 0 rejected; huge ttl_s saturates without panicking/wrapping.
    assert!(alice.chat().offer(old_tag, 0).is_err());
    let max_offer = alice.chat().offer(old_tag, u32::MAX).unwrap();
    assert_eq!(max_offer.expires, u32::MAX);

    for p in [&mut bob, &mut carol] {
        let o = alice.chat().offer(old_tag, 600).unwrap();
        p.chat().accept(&o, &mut p.d).unwrap();
        alice.sync();
        p.sync();
    }
    bob.sync();

    // N7: Bob sends an ADMIN_LOST notice while active, then Alice removes Bob.
    // Carol must refuse accepting the stale notice once Bob is no longer in the roster.
    let new_tag = GroupTag([0xA1; 16]);
    let payload = Envelope {
        tag: old_tag,
        body: Body::MigrateOffer {
            new_tag,
            secret: random(),
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        },
    }
    .encode()
    .unwrap();
    net.borrow_mut()
        .inbox
        .entry(carol.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: bob.id(),
            group: None,
            payload,
            meta: None,
        });
    carol.sync();
    assert_eq!(
        carol.chat().status().unwrap()[0].pending_migrations.len(),
        1
    );

    alice
        .chat()
        .remove(old_tag, bob.id(), &mut alice.d)
        .unwrap();
    carol.sync();
    assert!(
        carol
            .chat()
            .accept_migration(old_tag, new_tag, &mut carol.d)
            .is_err(),
        "stale ADMIN_LOST notice from a removed sender must be refused"
    );
}

#[test]
fn on_knock_counts_active_members_in_revocation_budget() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);

    let tag = alice.chat().create("room", vec![], &mut alice.d).unwrap();
    let o_bob = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&o_bob, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Seed 255 removed subjects; together with active member Bob, all 256
    // revocation slots are spoken for, so admitting Carol must be refused (N12).
    for i in 0u16..255 {
        let mut id = [0u8; 16];
        id[0..2].copy_from_slice(&i.to_be_bytes());
        id[15] = 0xEE;
        alice
            .chat()
            .conn
            .execute(
                "INSERT INTO members (tag, node, version, removed) VALUES (?1, ?2, 1, 1)",
                params![&tag.0[..], &id[..]],
            )
            .unwrap();
    }
    let o_carol = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&o_carol, &mut carol.d).unwrap();
    alice.sync();
    let dropped: i64 = alice
        .chat()
        .conn
        .query_row(
            "SELECT count(*) FROM dropped WHERE reason LIKE '%revocation limit reached%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(dropped, 1);
}

#[test]
fn welcome_rejects_multi_secret_and_knock_rejects_oversized_leaf() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mut carol = Member::new(&net);

    // N5: Bob has two pending joins (tag1 with Alice, tag2 with Carol).
    // A Welcome for tag1 carrying both of Bob's KeyPackages in `secrets`
    // must be refused before OpenMLS consumes tag2's KeyPackage.
    let tag1 = alice.chat().create("g1", vec![], &mut alice.d).unwrap();
    let tag2 = carol.chat().create("g2", vec![], &mut carol.d).unwrap();
    let o1 = alice.chat().offer(tag1, 600).unwrap();
    let o2 = carol.chat().offer(tag2, 600).unwrap();
    bob.chat().accept(&o1, &mut bob.d).unwrap();
    bob.chat().accept(&o2, &mut bob.d).unwrap();

    let knock1 = net.borrow_mut().inbox.remove(&alice.id()).unwrap()[0]
        .payload
        .clone();
    let knock2 = net.borrow().inbox.get(&carol.id()).unwrap()[0]
        .payload
        .clone();
    let decode_kp = |raw: &[u8]| {
        let Some(Envelope {
            body: Body::Knock { key_package, .. },
            ..
        }) = Envelope::decode(raw).unwrap()
        else {
            panic!("not a knock");
        };
        match MlsMessageIn::tls_deserialize_exact(&key_package)
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::KeyPackage(kp) => kp
                .validate(
                    &openmls_rust_crypto::RustCrypto::default(),
                    ProtocolVersion::Mls10,
                )
                .unwrap(),
            _ => panic!("not a key package"),
        }
    };
    let kp1 = decode_kp(&knock1);
    let kp2 = decode_kp(&knock2);
    let kp1_ref = kp1
        .hash_ref(&openmls_rust_crypto::RustCrypto::default())
        .unwrap();
    let dave = NodeKey::from_secret(random());
    let dave_kp = {
        let scratch = tempfile::tempdir().unwrap();
        let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(NodeId(dave.node_id()).0.to_vec()).into(),
            signature_key: dave.public().to_vec().into(),
        };
        KeyPackage::builder()
            .build(
                GroupType::Classic.suite(),
                &Provider::new(&sconn),
                &MlsSigner(&dave),
                cred,
            )
            .unwrap()
            .key_package()
            .clone()
    };
    let dave_ref = dave_kp
        .hash_ref(&openmls_rust_crypto::RustCrypto::default())
        .unwrap();
    let multi_welcome = {
        let c = alice.chat();
        let provider = Provider::new(&c.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag1.0))
            .unwrap()
            .unwrap();
        // Add tag2's KeyPackage first and Dave's second, then swap Dave's
        // KeyPackageRef for tag1's ref in the TLS Welcome (the exact N5 attack).
        let (_commit, welcome, _) = group
            .add_members_without_update(&provider, &MlsSigner(&c.id), &[kp2, dave_kp])
            .unwrap();
        let mut raw = mls_bytes(&welcome).unwrap();
        let pos = raw
            .windows(dave_ref.as_slice().len())
            .position(|w| w == dave_ref.as_slice())
            .expect("dave ref in welcome");
        raw[pos..pos + kp1_ref.as_slice().len()].copy_from_slice(kp1_ref.as_slice());
        raw
    };
    let nonce1 = store::conversation(&alice.chat().conn, tag1)
        .unwrap()
        .unwrap()
        .nonce;
    let sub1 = alice
        .d
        .issue_cap(nonce1, bob.id(), Right::Subscribe, 1)
        .unwrap();
    let pub1 = alice
        .d
        .issue_cap(nonce1, bob.id(), Right::Publish, 1)
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: alice.id(),
            group: None,
            payload: Envelope {
                tag: tag1,
                body: Body::Welcome {
                    roots: vec![alice.id()],
                    mailboxes: vec![],
                    subscribe: Box::new(sub1),
                    publish: Box::new(pub1),
                    welcome: multi_welcome,
                },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    let s = bob.sync();
    assert_eq!(s.dropped, 1);
    // Carol's real Welcome for tag2 must still succeed because tag2's KP was untouched.
    carol.sync();
    bob.sync();
    let joined: Vec<GroupTag> = bob
        .chat()
        .status()
        .unwrap()
        .into_iter()
        .map(|c| c.tag)
        .collect();
    assert_eq!(joined, vec![tag2]);

    // N13: Knock carrying a KeyPackage whose LeafNode exceeds its group type's limit is refused.
    let o_big = alice.chat().offer(tag1, 600).unwrap();
    let proof = o_big.proof(bob.id());
    let big_ext =
        openmls::extensions::Extension::ApplicationId(ApplicationIdExtension::new(&[0xAB; 512]));
    let big_kp = {
        let scratch = tempfile::tempdir().unwrap();
        let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
        let c = bob.chat();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(bob.id().0.to_vec()).into(),
            signature_key: c.id.public().to_vec().into(),
        };
        let bundle = KeyPackage::builder()
            .leaf_node_extensions(openmls::extensions::Extensions::from_vec(vec![big_ext]).unwrap())
            .build(
                GroupType::Classic.suite(),
                &Provider::new(&sconn),
                &MlsSigner(&c.id),
                cred,
            )
            .unwrap();
        mls_bytes(&MlsMessageOut::from(bundle.key_package().clone())).unwrap()
    };
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: bob.id(),
            group: None,
            payload: Envelope {
                tag: tag1,
                body: Body::Knock {
                    proof,
                    key_package: big_kp,
                },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    alice.sync();
    let leaf_dropped: i64 = alice
        .chat()
        .conn
        .query_row(
            "SELECT count(*) FROM dropped WHERE reason LIKE '%leaf node (% B) exceeds 256 bytes%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaf_dropped, 1);
}

#[test]
fn restored_member_pending_outgoing_does_not_wedge_sync_or_other_groups() {
    let (net, mut alice, mut bob, tag1) = pair();
    let tag2 = alice
        .chat()
        .create("room2", Vec::new(), &mut alice.d)
        .unwrap();
    let offer2 = alice.chat().offer(tag2, 600).unwrap();
    bob.chat().accept(&offer2, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    net.borrow_mut().expire_at_once = true;
    bob.chat().send(tag1, "pending-1", &mut bob.d).unwrap();
    bob.chat().send(tag2, "pending-2", &mut bob.d).unwrap();
    // Drop Alice's inbox so neither message gets an Ack and both stay pending/due.
    net.borrow_mut().inbox.remove(&alice.id());

    #[cfg(feature = "backup")]
    {
        let (schema, raw) = bob
            .chat()
            .export_sanitized_db_bytes(32 * 1024 * 1024)
            .unwrap();
        let pending = |c: &rusqlite::Connection| -> i64 {
            c.query_row(
                "SELECT count(*) FROM outgoing WHERE state = 'pending'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        // The export itself carries none, before any import check runs.
        let conn = deserialize_db_in_memory(&raw).unwrap();
        assert_eq!(
            pending(&conn),
            0,
            "export must mark a member's pending outgoing rows not_delivered (N11)"
        );
        // A backup made by an older build still carries them: import clears them.
        conn.execute("UPDATE outgoing SET state = 'pending'", [])
            .unwrap();
        assert_eq!(pending(&conn), 2);
        Chat::<NodeKey>::validate_imported_conn(&conn, schema).unwrap();
        assert_eq!(
            pending(&conn),
            0,
            "import must mark pending outgoing rows not_delivered (N11)"
        );
    }

    // Even if an unjoined/restored conversation still has a pending outgoing row
    // without an MLS group (e.g. legacy backup), sync must not fail or wedge tag2.
    {
        let c = bob.chat();
        Chat::<NodeKey>::delete_mls_group(&c.conn, tag1).unwrap();
    }
    bob.sync();
    let h1 = bob.chat().history(tag1).unwrap();
    assert_eq!(h1[0].delivery, Some(Delivery::NotDelivered));

    alice.sync();
    assert_eq!(alice.texts(tag2), vec![(bob.id(), "pending-2".into())]);
    assert!(
        bob.chat().due_in().unwrap() != Some(0)
            || bob
                .chat()
                .status()
                .unwrap()
                .iter()
                .all(|s| s.tag != tag1 || s.unacked == 0),
        "broken tag1 must not keep unacked pending rows spinning due_in()"
    );
}

/// The KeyPackage in the Knock waiting for `admin`.
fn waiting_knock(net: &Rc<RefCell<Net>>, admin: NodeId) -> ([u8; 32], KeyPackage) {
    let payload = net.borrow().inbox[&admin].back().unwrap().payload.clone();
    let Some(Envelope {
        body: Body::Knock { proof, key_package },
        ..
    }) = Envelope::decode(&payload).unwrap()
    else {
        panic!("expected a Knock");
    };
    let MlsMessageBodyIn::KeyPackage(kp) = MlsMessageIn::tls_deserialize_exact(&key_package)
        .unwrap()
        .extract()
    else {
        panic!("expected a KeyPackage");
    };
    let kp = kp
        .validate(
            &openmls_rust_crypto::RustCrypto::default(),
            ProtocolVersion::Mls10,
        )
        .unwrap();
    (proof, kp)
}

#[test]
fn a_knock_carries_the_lifetime_that_is_valid_on_every_clock() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create("room", Vec::new(), &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    let (_, kp) = waiting_knock(&net, alice.id());
    assert_eq!(*kp.life_time(), Lifetime::init(0, u64::MAX));
    // And the admin adds it.
    alice.sync();
    assert_eq!(bob.sync().dropped, 0);
    assert_eq!(bob.chat().status().unwrap().len(), 1);
}

/// A joiner picks its KeyPackage's lifetime, and every member checks it
/// against its own clock when it processes the Add. The admin adds only
/// the fixed one: not a short window, and not an older build's default.
#[test]
fn the_admin_refuses_a_knock_whose_lifetime_depends_on_a_clock() {
    for lifetime in [Lifetime::new(60), Lifetime::default()] {
        let net = Rc::new(RefCell::new(Net::default()));
        let mut alice = Member::new(&net);
        let mut bob = Member::new(&net);
        let mut carol = Member::new(&net);
        let tag = alice
            .chat()
            .create("room", Vec::new(), &mut alice.d)
            .unwrap();
        let offer = alice.chat().offer(tag, 600).unwrap();
        carol.chat().accept(&offer, &mut carol.d).unwrap();
        alice.sync();
        carol.sync();
        alice.sync();

        let offer = alice.chat().offer(tag, 600).unwrap();
        bob.chat().accept(&offer, &mut bob.d).unwrap();
        let (proof, _) = waiting_knock(&net, alice.id());
        let forged = {
            let scratch = tempfile::tempdir().unwrap();
            let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
            KeyPackage::builder()
                .leaf_node_capabilities(leaf_capabilities(GroupType::Classic.suite()))
                .key_package_lifetime(lifetime)
                .build(
                    GroupType::Classic.suite(),
                    &Provider::new(&sconn),
                    &MlsSigner(&bob.d.key),
                    credential(&bob.d.key),
                )
                .unwrap()
                .key_package()
                .clone()
        };
        net.borrow_mut()
            .inbox
            .get_mut(&alice.id())
            .unwrap()
            .back_mut()
            .unwrap()
            .payload = Envelope {
            tag,
            body: Body::Knock {
                proof,
                key_package: MlsMessageOut::from(forged)
                    .tls_serialize_detached()
                    .unwrap(),
            },
        }
        .encode()
        .unwrap();

        assert_eq!(alice.sync().dropped, 1, "{lifetime:?}");
        let reasons = alice.chat().dropped().unwrap();
        assert!(
            reasons.iter().any(|r| r.contains("fixed lifetime")),
            "{reasons:?}"
        );
        // No Add was committed: nothing for bob, nothing for carol to drop.
        assert!(
            net.borrow()
                .inbox
                .get(&bob.id())
                .is_none_or(|q| q.is_empty())
        );
        assert_eq!(carol.sync().dropped, 0);
        alice.chat().send(tag, "still here", &mut alice.d).unwrap();
        carol.sync();
        assert_eq!(carol.texts(tag), vec![(alice.id(), "still here".into())]);

        // A current member knocking again with a fresh KeyPackage is held to
        // the same rule: its leaf is not replaced.
        carol.chat().rejoin(tag, &mut carol.d).unwrap();
        let (proof, _) = waiting_knock(&net, alice.id());
        let forged = {
            let scratch = tempfile::tempdir().unwrap();
            let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
            KeyPackage::builder()
                .leaf_node_capabilities(leaf_capabilities(GroupType::Classic.suite()))
                .key_package_lifetime(lifetime)
                .build(
                    GroupType::Classic.suite(),
                    &Provider::new(&sconn),
                    &MlsSigner(&carol.d.key),
                    credential(&carol.d.key),
                )
                .unwrap()
                .key_package()
                .clone()
        };
        net.borrow_mut()
            .inbox
            .get_mut(&alice.id())
            .unwrap()
            .back_mut()
            .unwrap()
            .payload = Envelope {
            tag,
            body: Body::Knock {
                proof,
                key_package: MlsMessageOut::from(forged)
                    .tls_serialize_detached()
                    .unwrap(),
            },
        }
        .encode()
        .unwrap();
        assert_eq!(alice.sync().dropped, 1, "a member's {lifetime:?}");
        let reasons = alice.chat().dropped().unwrap();
        assert_eq!(
            reasons
                .iter()
                .filter(|r| r.contains("fixed lifetime"))
                .count(),
            2,
            "{reasons:?}"
        );
    }
}

#[test]
fn welcome_joins_group_containing_expired_member_leaf_lifetime() {
    use openmls::prelude::Lifetime;

    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let bob = Member::new(&net);
    let mut carol = Member::new(&net);
    let mut dave = Member::new(&net);

    let tag = alice
        .chat()
        .create("long-lived", Vec::new(), &mut alice.d)
        .unwrap();

    // Add Bob with a 2-second KeyPackage lifetime, valid at add time with headroom.
    let bob_kp = {
        let scratch = tempfile::tempdir().unwrap();
        let sconn = store::open(&scratch.path().join("chat.db")).unwrap();
        KeyPackage::builder()
            .key_package_lifetime(Lifetime::new(2))
            .build(
                GroupType::Classic.suite(),
                &Provider::new(&sconn),
                &MlsSigner(&bob.d.key),
                credential(&bob.d.key),
            )
            .unwrap()
            .key_package()
            .clone()
    };
    {
        let c = alice.chat();
        let provider = Provider::new(&c.conn);
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        let (_commit, _welcome, _) = group
            .add_members_without_update(&provider, &MlsSigner(&c.id), &[bob_kp])
            .unwrap();
        group.merge_pending_commit(&provider).unwrap();
    }

    // Wait until Bob's leaf lifetime in the ratchet tree has expired.
    std::thread::sleep(std::time::Duration::from_secs(3));

    // 1. Inline Welcome succeeds despite expired member leaf in the ratchet tree
    //    (and would have failed without skip_lifetime_validation).
    let offer_carol = alice.chat().offer(tag, 600).unwrap();
    carol.chat().accept(&offer_carol, &mut carol.d).unwrap();
    alice.sync();
    {
        let raw = net.borrow().inbox[&carol.id()][0].payload.clone();
        let Some(Envelope {
            body: Body::Welcome { welcome, .. },
            ..
        }) = Envelope::decode(&raw).unwrap()
        else {
            panic!("expected inline Welcome");
        };
        let MlsMessageBodyIn::Welcome(w) = MlsMessageIn::tls_deserialize_exact(&welcome)
            .unwrap()
            .extract()
        else {
            panic!("expected MLS Welcome");
        };
        let mut c = carol.chat();
        let tx = c.conn.transaction().unwrap();
        let strict = StagedWelcome::build_from_welcome(&Provider::new(&tx), &join_config(), w)
            .unwrap()
            .build();
        assert!(
            strict.is_err(),
            "default OpenMLS lifetime validation must reject the expired member leaf"
        );
        // Drop `tx` without committing so Carol's DB is untouched for `carol.sync()`.
    }
    assert_eq!(carol.sync().dropped, 0);
    carol.chat().send(tag, "hi inline", &mut carol.d).unwrap();
    alice.sync();
    assert_eq!(alice.texts(tag), vec![(carol.id(), "hi inline".into())]);

    // 2. OOB Welcome also succeeds despite the expired member leaf.
    let offer_dave = alice.chat().offer(tag, 600).unwrap();
    dave.chat().accept(&offer_dave, &mut dave.d).unwrap();
    {
        let mut c = alice.chat();
        c.inline_welcome_limit = 0;
        c.sync(&mut alice.d).unwrap();
    }
    assert_eq!(dave.sync().dropped, 0);
    dave.chat().send(tag, "hi oob", &mut dave.d).unwrap();
    alice.sync();
    assert_eq!(
        alice.texts(tag),
        vec![
            (carol.id(), "hi inline".into()),
            (dave.id(), "hi oob".into()),
        ]
    );
}

/// Creates a `group_type` group and has `n - 1` others join it. The admin is
/// first; everyone is up to date.
fn group_of(group_type: GroupType, n: usize) -> (Rc<RefCell<Net>>, Vec<Member>, GroupTag) {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut admin = Member::new(&net);
    let tag = admin
        .chat()
        .create_with_avatar("g", GroupAvatar::None, group_type, Vec::new(), &mut admin.d)
        .unwrap();
    let mut members = vec![admin];
    for _ in 1..n {
        let m = join_group(&net, &mut members, tag);
        members.push(m);
        sync_all(&mut members);
    }
    (net, members, tag)
}

/// A new node knocks and the admin answers; the node hasn't synced yet.
fn join_group(net: &Rc<RefCell<Net>>, members: &mut [Member], tag: GroupTag) -> Member {
    let mut m = Member::new(net);
    let offer = members[0].chat().offer(tag, 600).unwrap();
    m.chat().accept(&offer, &mut m.d).unwrap();
    members[0].sync();
    m
}

fn sync_all(members: &mut [Member]) {
    for m in members {
        assert_eq!(m.sync().dropped, 0, "{:?}", m.chat().dropped().unwrap());
    }
}

/// Everyone is in the same epoch with `n` members, and reads a text.
fn assert_together(members: &mut [Member], tag: GroupTag, n: usize, text: &str) {
    let (admin, rest) = members.split_first_mut().unwrap();
    admin.chat().send(tag, text, &mut admin.d).unwrap();
    let want = admin.chat().status().unwrap()[0].clone();
    assert_eq!(want.roster.len(), n);
    for m in rest {
        assert_eq!(m.sync().dropped, 0, "{:?}", m.chat().dropped().unwrap());
        let got = m.chat().status().unwrap()[0].clone();
        assert_eq!(
            (got.epoch, got.roster.len(), got.group_type),
            (want.epoch, n, want.group_type)
        );
        assert_eq!(m.texts(tag).last().unwrap().1, text);
    }
}

fn sent_sizes(net: &Rc<RefCell<Net>>, kind: u8) -> Vec<usize> {
    net.borrow()
        .effects
        .iter()
        .filter(|(_, how, p)| matches!(*how, "group" | "unicast") && p.first() == Some(&kind))
        .map(|(_, _, p)| p.len())
        .collect()
}

/// The library's numbers are part of every group's keys: if one changes,
/// existing groups stop working (spec/mls.md §1).
#[test]
fn group_type_numbers_are_pinned() {
    let numbers = |t: GroupType| (t as u8, u16::from(t.suite()));
    assert_eq!(numbers(GroupType::Classic), (0, 0x0001));
    assert_eq!(numbers(GroupType::PostQuantum), (1, 0x004F));
    for t in [GroupType::Classic, GroupType::PostQuantum] {
        assert_eq!(GroupType::from_byte(t as u8).unwrap(), t);
        assert_eq!(GroupType::of_suite(t.suite()).unwrap(), t);
    }
    assert!(GroupType::from_byte(2).is_err());
}

/// A full group's whole life: the fake daemon refuses anything over the real
/// size limits.
#[test]
fn a_post_quantum_group_of_eight() {
    let (net, mut members, tag) = group_of(GroupType::PostQuantum, 8);
    assert_eq!(
        members[0].chat().status().unwrap()[0].group_type,
        GroupType::PostQuantum
    );
    // Without inner nodes the tree still fits in the Welcome.
    assert_eq!(sent_sizes(&net, envelope::WELCOME).len(), 7);
    assert_together(&mut members, tag, 8, &"x".repeat(MAX_TEXT_BYTES));

    // A ninth isn't let in.
    join_group(&net, &mut members, tag);
    assert_eq!(members[0].chat().status().unwrap()[0].roster.len(), 8);

    // Nobody has changed keys yet, so the tree has no inner nodes: the
    // largest key changes there can be.
    let m = &mut members[7];
    m.chat().rejoin(tag, &mut m.d).unwrap();
    members[0].sync();
    sync_all(&mut members);
    assert_together(&mut members, tag, 8, "back with a new leaf");
    let a = &mut members[0];
    a.chat().rotate_key(tag, &mut a.d).unwrap();
    assert_together(&mut members, tag, 8, "new admin key");

    // Two members at once: one commit has no room for both, so the second
    // asks again and gets in next time.
    let keys = |members: &[Member], i: usize| -> Vec<u8> {
        let c = members[i].chat();
        let provider = Provider::new(&c.conn);
        let g = MlsGroup::load(provider.storage(), &GroupId::from_slice(&tag.0))
            .unwrap()
            .unwrap();
        g.own_leaf_node()
            .unwrap()
            .encryption_key()
            .tls_serialize_detached()
            .unwrap()
    };
    let before = [keys(&members, 3), keys(&members, 5)];
    for i in [3, 5] {
        let m = &mut members[i];
        m.chat().rotate_key(tag, &mut m.d).unwrap();
    }
    assert_eq!(members[0].sync().pcs_actions, 1);
    sync_all(&mut members);
    for i in [3, 5] {
        let m = &mut members[i];
        if keys(std::slice::from_ref(m), 0) == before[(i - 3) / 2] {
            m.chat().rotate_key(tag, &mut m.d).unwrap();
        }
    }
    members[0].sync();
    sync_all(&mut members);
    assert_ne!(keys(&members, 3), before[0]);
    assert_ne!(keys(&members, 5), before[1]);
    assert_together(&mut members, tag, 8, "new member keys");

    // Out by the admin, out by choice, and someone new in.
    let gone = members.remove(2).id();
    let a = &mut members[0];
    a.chat().remove(tag, gone, &mut a.d).unwrap();
    let mut left = members.remove(4);
    left.sync();
    left.chat().leave(tag, &mut left.d).unwrap();
    members[0].sync();
    assert_together(&mut members, tag, 6, "two fewer");
    let m = join_group(&net, &mut members, tag);
    members.push(m);
    sync_all(&mut members);
    assert_together(&mut members, tag, 7, "one more");
    let m = join_group(&net, &mut members, tag);
    members.push(m);
    sync_all(&mut members);
    assert_together(&mut members, tag, 8, "full again");
    assert!(
        !sent_sizes(&net, envelope::WELCOME_OOB).is_empty(),
        "with them it goes out of band"
    );

    // The admin removes everyone in one commit.
    let a = &mut members[0];
    a.chat().delete_conversation(tag, &mut a.d).unwrap();
    for m in &mut members[1..] {
        m.sync();
        assert!(m.chat().status().unwrap()[0].closed);
    }
}

/// Only key changes cost more in a post-quantum group (spec/mls.md §1).
#[test]
fn a_text_costs_the_same_in_both_group_types() {
    let size = |t| {
        let (net, mut m, tag) = group_of(t, 2);
        net.borrow_mut().effects.clear();
        let a = &mut m[0];
        a.chat().send(tag, "hello there", &mut a.d).unwrap();
        sent_sizes(&net, envelope::APP)
    };
    let classic = size(GroupType::Classic);
    assert_eq!(classic.len(), 1);
    assert_eq!(size(GroupType::PostQuantum), classic);
}

#[test]
fn a_knock_for_the_other_group_type_is_refused() {
    for (t, other) in [
        (GroupType::Classic, GroupType::PostQuantum),
        (GroupType::PostQuantum, GroupType::Classic),
    ] {
        let (net, mut members, tag) = group_of(t, 2);
        let mut eve = Member::new(&net);
        let offer = members[0].chat().offer(tag, 600).unwrap();
        assert_eq!(offer.group_type, t);
        let altered = Offer {
            group_type: other,
            ..offer.clone()
        };
        eve.chat().accept(&altered, &mut eve.d).unwrap();
        assert_eq!(members[0].sync().dropped, 1);
        let dropped = members[0].chat().dropped().unwrap();
        let want = format!("key package isn't for a {} group", t.as_str());
        assert!(dropped[0].contains(&want), "{dropped:?}");
        assert_eq!(members[0].chat().status().unwrap()[0].roster.len(), 2);

        // Neither a waiting join nor a joined conversation changes type.
        let err = eve.chat().accept(&offer, &mut eve.d).unwrap_err();
        assert!(err.to_string().contains("another group type"), "{err}");
        let fresh = Offer {
            group_type: other,
            ..members[0].chat().offer(tag, 600).unwrap()
        };
        let bob = &mut members[1];
        let err = bob.chat().accept(&fresh, &mut bob.d).unwrap_err();
        assert!(err.to_string().contains("another group type"), "{err}");
    }
}

/// The MLS library refuses a Welcome of another suite than the KeyPackage's.
#[test]
fn a_welcome_of_another_suite_is_refused() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let tag = alice
        .chat()
        .create_with_avatar(
            "g",
            GroupAvatar::None,
            GroupType::PostQuantum,
            Vec::new(),
            &mut alice.d,
        )
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    {
        let mut net = net.borrow_mut();
        let inbox = net.inbox.get_mut(&bob.id()).unwrap();
        let d = inbox
            .iter_mut()
            .find(|d| d.payload.first() == Some(&envelope::WELCOME))
            .unwrap();
        let mut env = Envelope::decode(&d.payload).unwrap().unwrap();
        let Body::Welcome { welcome, .. } = &mut env.body else {
            panic!("expected a Welcome");
        };
        // MLSMessage: version (2), wire format (2), then the Welcome's suite.
        assert_eq!(welcome[4..6], [0x00, 0x4F]);
        welcome[4..6].copy_from_slice(&[0x00, 0x01]);
        d.payload = env.encode().unwrap();
    }
    assert_eq!(bob.sync().dropped, 1);
    let dropped = bob.chat().dropped().unwrap();
    assert!(dropped[0].contains("iphersuite"), "{dropped:?}");
    assert!(bob.chat().status().unwrap().is_empty());
}

/// What `from` would answer `to`'s Knock with, delivered to `to`.
fn refuse_knock(net: &Rc<RefCell<Net>>, from: NodeId, to: NodeId, tag: GroupTag, reason: u8) {
    net.borrow_mut()
        .inbox
        .entry(to)
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: from,
            group: None,
            payload: Envelope {
                tag,
                body: Body::KnockRefused { reason },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
}

/// Whether `m`'s one waiting join was told that the group is full.
fn told_full(m: &Member) -> bool {
    let waiting = m.chat().waiting_joins().unwrap();
    let [join] = &waiting[..] else {
        panic!("one waiting join: {waiting:?}");
    };
    join.group_full
}

#[test]
fn a_full_group_says_so_and_the_offer_still_works_later() {
    let (net, mut members, tag) = group_of(GroupType::PostQuantum, 8);
    let admin = members[0].id();

    // Without a valid offer there is no answer.
    let offer = members[0].chat().offer(tag, 600).unwrap();
    let mut eve = Member::new(&net);
    let forged = Offer {
        secret: [9; 16],
        ..offer.clone()
    };
    eve.chat().accept(&forged, &mut eve.d).unwrap();
    assert_eq!(members[0].sync().dropped, 1);
    assert!(sent_sizes(&net, envelope::KNOCK_REFUSED).is_empty());

    // With one, the joiner is told, and the group hasn't changed.
    let mut ninth = Member::new(&net);
    ninth.chat().accept(&offer, &mut ninth.d).unwrap();
    assert!(!told_full(&ninth));
    assert_eq!(members[0].sync().dropped, 0);
    assert_eq!(sent_sizes(&net, envelope::KNOCK_REFUSED), [18]);
    assert_eq!(ninth.sync().dropped, 0);
    assert!(told_full(&ninth));
    assert_together(&mut members, tag, 8, "still eight");

    // A current member replaces its own leaf, so it isn't refused.
    let m = &mut members[7];
    m.chat().rejoin(tag, &mut m.d).unwrap();
    members[0].sync();
    sync_all(&mut members);
    assert_together(&mut members, tag, 8, "back");
    assert_eq!(sent_sizes(&net, envelope::KNOCK_REFUSED).len(), 1);

    // Asking again clears the answer, and the same offer works once there is
    // room, even if an earlier answer arrives late.
    let gone = members.pop().unwrap();
    let a = &mut members[0];
    a.chat().remove(tag, gone.id(), &mut a.d).unwrap();
    ninth.chat().accept(&offer, &mut ninth.d).unwrap();
    assert!(!told_full(&ninth));
    refuse_knock(&net, admin, ninth.id(), tag, envelope::KNOCK_REFUSED_FULL);
    ninth.sync();
    assert!(told_full(&ninth));
    members[0].sync();
    ninth.sync();
    assert!(ninth.chat().waiting_joins().unwrap().is_empty());
    members.push(ninth);
    sync_all(&mut members);
    assert_together(&mut members, tag, 8, "the ninth is in");

    // Someone removed who comes back with a new offer is told too.
    let mut gone = gone;
    gone.sync();
    let again = members[0].chat().offer(tag, 600).unwrap();
    gone.chat().accept(&again, &mut gone.d).unwrap();
    members[0].sync();
    gone.sync();
    assert!(gone.chat().status().unwrap()[0].rejoining);
    assert!(told_full(&gone));
}

#[test]
fn a_refused_knock_is_believed_only_from_the_admin_while_waiting() {
    let (net, mut members, tag) = group_of(GroupType::Classic, 2);
    let (admin, bob) = (members[0].id(), members[1].id());
    let offer = members[0].chat().offer(tag, 600).unwrap();
    let mut carol = Member::new(&net);
    carol.chat().accept(&offer, &mut carol.d).unwrap();
    refuse_knock(&net, bob, carol.id(), tag, envelope::KNOCK_REFUSED_FULL);
    refuse_knock(&net, admin, carol.id(), tag, 2);
    refuse_knock(
        &net,
        admin,
        carol.id(),
        GroupTag([7; 16]),
        envelope::KNOCK_REFUSED_FULL,
    );
    assert_eq!(carol.sync().dropped, 0);
    assert!(!told_full(&carol));

    members[0].sync();
    carol.sync();
    refuse_knock(&net, admin, carol.id(), tag, envelope::KNOCK_REFUSED_FULL);
    assert_eq!(carol.sync().dropped, 0);
    // Not recorded for a conversation it is in, so a later rejoin starts clean.
    let full: bool = carol
        .chat()
        .conn
        .query_row("SELECT group_full FROM joins", [], |r| r.get(0))
        .unwrap();
    assert!(!full);
}

#[test]
fn a_waiting_join_can_be_dropped() {
    let (net, mut members, tag) = group_of(GroupType::PostQuantum, 2);
    let mut carol = join_group(&net, &mut members, tag);
    assert_eq!(carol.chat().waiting_joins().unwrap().len(), 1);
    carol.chat().delete_conversation(tag, &mut carol.d).unwrap();
    assert!(carol.chat().waiting_joins().unwrap().is_empty());
    let keys: i64 = carol
        .chat()
        .conn
        .query_row("SELECT count(*) FROM openmls_key_packages", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(keys, 0);
    // The Welcome already on its way joins nothing.
    assert_eq!(carol.sync().dropped, 1);
    assert!(carol.chat().status().unwrap().is_empty());
    assert!(carol.chat().delete_conversation(tag, &mut carol.d).is_err());
}

/// Each type keeps its own limit, though the envelope allows the larger.
#[test]
fn a_classic_group_keeps_its_update_proposal_limit() {
    let (net, mut members, tag) = group_of(GroupType::Classic, 2);
    let (alice, bob) = (members[0].id(), members[1].id());
    net.borrow_mut()
        .inbox
        .entry(alice)
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: bob,
            group: None,
            payload: Envelope {
                tag,
                body: Body::UpdateProposal {
                    msg: vec![0xAA; 1025],
                },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    assert_eq!(members[0].sync().dropped, 1);
    let dropped = members[0].chat().dropped().unwrap();
    assert!(dropped[0].contains("exceeds 1024 bytes"), "{dropped:?}");
}

#[test]
fn a_classic_group_moves_to_post_quantum_but_not_back() {
    let (net, mut members, old) = group_of(GroupType::Classic, 3);
    let a = &mut members[0];
    let new = a
        .chat()
        .rehome_conversation_as(
            Some(GroupType::PostQuantum),
            old,
            None,
            None,
            None,
            &mut a.d,
        )
        .unwrap();
    for i in [1, 2] {
        let m = &mut members[i];
        m.sync();
        let st = m.chat().status().unwrap();
        assert_eq!(
            st[0].pending_migrations[0].group_type,
            GroupType::PostQuantum
        );
        m.chat().accept_migration(old, new, &mut m.d).unwrap();
        members[0].sync();
        members[i].sync();
    }
    sync_all(&mut members);
    for m in &members {
        let st = m.chat().status().unwrap();
        let st = st.iter().find(|c| c.tag == new).unwrap();
        assert_eq!(
            (st.group_type, st.roster.len()),
            (GroupType::PostQuantum, 3)
        );
    }

    // The admin can't move it back, and by default a move keeps the type.
    let a = &mut members[0];
    let err = a
        .chat()
        .rehome_conversation_as(Some(GroupType::Classic), new, None, None, None, &mut a.d)
        .unwrap_err();
    assert!(err.to_string().contains("can't be moved"), "{err}");
    let next = a
        .chat()
        .rehome_conversation(new, None, None, None, &mut a.d)
        .unwrap();
    let st = a.chat().status().unwrap();
    let st = st.iter().find(|c| c.tag == next).unwrap();
    assert_eq!(st.group_type, GroupType::PostQuantum);

    // A notice that says otherwise is refused, sent either way.
    let admin = members[0].id();
    let bob = &mut members[1];
    net.borrow_mut().inbox.clear();
    net.borrow_mut()
        .inbox
        .entry(bob.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: admin,
            group: None,
            payload: Envelope {
                tag: new,
                body: Body::MigrateOffer {
                    new_tag: GroupTag([7; 16]),
                    secret: [1; 16],
                    reason: MIGRATE_REASON_ADMIN_HANDOFF,
                    group_type: GroupType::Classic,
                },
            }
            .encode()
            .unwrap(),
            meta: None,
        });
    assert_eq!(bob.sync().dropped, 1);
    let carol = &mut members[2];
    carol.sync();
    send_plain(
        carol,
        new,
        &Plain::Migrated {
            id: random(),
            new_tag: GroupTag([8; 16]),
            new_admin: carol.id(),
            secret: [1; 16],
            reason: MIGRATE_REASON_ADMIN_LOST,
            group_type: GroupType::Classic,
        }
        .encode(),
    );
    let bob = &mut members[1];
    assert_eq!(bob.sync().dropped, 1);
    let dropped = bob.chat().dropped().unwrap();
    assert!(
        dropped.iter().all(|r| r.contains("can't be moved")),
        "{dropped:?}"
    );
    let st = bob.chat().status().unwrap();
    let st = st.iter().find(|c| c.tag == new).unwrap();
    assert!(st.pending_migrations.is_empty());
}

#[test]
fn a_group_too_big_for_post_quantum_is_not_moved() {
    let (_net, mut members, tag) = group_of(GroupType::Classic, 9);
    let a = &mut members[0];
    let err = a
        .chat()
        .rehome_conversation_as(
            Some(GroupType::PostQuantum),
            tag,
            None,
            None,
            None,
            &mut a.d,
        )
        .unwrap_err();
    assert!(err.to_string().contains("at most 8 members"), "{err}");
    // Nothing happened to it.
    assert_eq!(a.chat().status().unwrap().len(), 1);
    assert_together(&mut members, tag, 9, "still here");
}

/// As [`live_messages_ahead_of_a_catch_up_are_not_lost`], over the changes a
/// full post-quantum group makes in about a week.
#[test]
fn a_post_quantum_member_back_after_several_key_changes_catches_up() {
    let (net, mut members, tag) = group_of(GroupType::PostQuantum, 8);
    let away = members[7].id();
    net.borrow_mut().hold_for.insert(away);
    for i in 0..8 {
        let a = &mut members[0];
        a.chat().rotate_key(tag, &mut a.d).unwrap();
        a.chat().send(tag, &format!("text {i}"), &mut a.d).unwrap();
    }
    let missed = net.borrow_mut().held.remove(&away).unwrap();
    net.borrow_mut().hold_for.clear();
    let m = &mut members[7];
    for msgs in [&missed[14..], &missed[..]] {
        net.borrow_mut()
            .inbox
            .entry(away)
            .or_default()
            .extend(msgs.iter().cloned());
        m.sync();
    }
    assert_eq!(m.chat().dropped().unwrap(), Vec::<String>::new());
    assert_eq!(m.texts(tag).len(), 8);
    assert_together(&mut members, tag, 8, "caught up");
}

#[cfg(feature = "backup")]
#[test]
fn a_restored_post_quantum_member_rejoins() {
    let (_net, mut members, tag) = group_of(GroupType::PostQuantum, 3);
    let (schema, raw) = members[1]
        .chat()
        .export_sanitized_db_bytes(1 << 24)
        .unwrap();
    let restore = |raw: &[u8]| Chat::<NodeKey>::validate_imported_bytes(raw, schema);
    restore(&raw).unwrap();

    // A type this build doesn't know is refused.
    for table in ["conversations", "migrations"] {
        let conn = deserialize_db_in_memory(&raw).unwrap();
        conn.execute_batch(&format!(
            "INSERT OR IGNORE INTO migrations
               (old_tag, new_tag, new_admin, secret, reason, from_node, received_at)
             VALUES (zeroblob(16), zeroblob(16), zeroblob(16), zeroblob(16), 0, zeroblob(16), 0);
             UPDATE {table} SET group_type = 2;"
        ))
        .unwrap();
        let err = Chat::<NodeKey>::validate_imported_conn(&conn, schema).unwrap_err();
        assert!(format!("{err:#}").contains(table), "{err:#}");
    }

    let summary = members[1].chat().recover_after_import().unwrap();
    assert_eq!(summary.member_rejoins, 1);
    members[1].sync();
    members[0].sync();
    // The commit that replaces its leaf comes before its Welcome.
    members[1].sync();
    assert_together(&mut members, tag, 3, "restored");
}

/// RFC 9420 PrivateMessage padding (`MLS_PADDING_SIZE = 104`):
/// - Ack, short Name (1..=8 B), and short Text (0..=12 B) all pad to the exact
///   same wire size and fit in one 233-byte LoRa frame under `net` v5
///   `CompactRef` (including for 2-byte epoch varints, epoch >= 128).
/// - `MAX_TEXT_BYTES` (16,000 B) stays within `MAX_GROUP_PAYLOAD` (16,338 B).
/// - Classic and post-quantum `UpdateProposal`s stay within their limits.
#[test]
fn mls_padding_wire_sizes_fit_lora_frame_and_protocol_limits() {
    use mesh_core::msg::{Dest, Kind, NetMessage, SourceAuth};

    const LORA_FRAME_ROOM: usize = 233;
    const COMPACT_REF_HEADER: usize = 92;

    let compact_wire_len = |tag: GroupTag, payload: Vec<u8>| -> usize {
        let m = NetMessage {
            kind: Kind::Data,
            id: MsgId([1; 8]),
            src: NodeId([2; 16]),
            dest: Dest::Group(tag),
            hop_limit: 8,
            hops: 0,
            age_ms: 0,
            lifetime_s: 3600,
            priority: 1,
            cap: None,
            cap_ref: Some([3; 8]),
            router_join: false,
            auth: Some(SourceAuth {
                public: [4; 32],
                sig: [5; 64],
            }),
            payload,
        };
        let encoded = m.encode_without_pub().unwrap();
        assert_eq!(encoded.len(), COMPACT_REF_HEADER + m.payload.len());
        encoded.len()
    };

    // 1. Ack, short Name (1..=8 B), and short Text (0..=12 B) all produce
    //    identical `App` envelope lengths (140 B at epoch < 128 -> 232 B on wire)
    //    and fit in a single 233-byte LoRa frame even at epoch >= 128 (141 B -> 233 B).
    let (net, mut alice, mut bob, tag) = pair();
    net.borrow_mut().effects.clear();
    alice.chat().send(tag, "hi", &mut alice.d).unwrap();
    let short_text_len = sent_sizes(&net, envelope::APP)[0];
    net.borrow_mut().effects.clear();
    bob.sync(); // sends Ack back to Alice
    let ack_len = sent_sizes(&net, envelope::APP)[0];
    assert_eq!(
        ack_len, short_text_len,
        "Ack and short Text must have identical padded wire size"
    );
    assert_eq!(ack_len, 140, "epoch < 128 padded App envelope is 140 B");
    assert_eq!(compact_wire_len(tag, vec![0; ack_len]), 232);
    assert!(compact_wire_len(tag, vec![0; ack_len]) <= LORA_FRAME_ROOM);

    // Every Text length 0..=12 and every short Name length 1..=8 produces the
    // exact same padded App envelope length as Ack.
    for text_len in 0..=12usize {
        net.borrow_mut().effects.clear();
        alice
            .chat()
            .send(tag, &"a".repeat(text_len), &mut alice.d)
            .unwrap();
        let sz = sent_sizes(&net, envelope::APP)[0];
        assert_eq!(sz, ack_len, "Text of {text_len} B must match Ack size");
    }
    // 13-byte Text steps up to the next 104-byte bucket (+104 B).
    net.borrow_mut().effects.clear();
    alice
        .chat()
        .send(tag, &"a".repeat(13), &mut alice.d)
        .unwrap();
    assert_eq!(
        sent_sizes(&net, envelope::APP)[0],
        ack_len + MLS_PADDING_SIZE
    );

    for name_len in 1..=8usize {
        net.borrow_mut().effects.clear();
        alice
            .chat()
            .set_name(&"n".repeat(name_len), &mut alice.d)
            .unwrap();
        let sz = sent_sizes(&net, envelope::APP)[0];
        assert_eq!(sz, ack_len, "Name of {name_len} B must match Ack size");
    }

    // Verify 2-byte epoch varint (epoch >= 128) still fits in one 233-byte LoRa frame:
    // take a real padded App MLSMessage and rewrite its epoch to 128 before compressing.
    let sample_env = net
        .borrow()
        .effects
        .iter()
        .find_map(|(_, how, p)| {
            (*how == "group" && p.first() == Some(&envelope::APP)).then(|| p.clone())
        })
        .unwrap();
    let Body::App { mut msg } = Envelope::decode_for(&sample_env, Some(tag))
        .unwrap()
        .unwrap()
        .body
    else {
        unreachable!();
    };
    msg[21..29].copy_from_slice(&128u64.to_be_bytes());
    let epoch128_env = Envelope {
        tag,
        body: Body::App { msg },
    }
    .encode()
    .unwrap();
    assert_eq!(epoch128_env.len(), ack_len + 1);
    assert_eq!(
        compact_wire_len(tag, epoch128_env),
        LORA_FRAME_ROOM,
        "2-byte epoch varint padded short message must fit in exactly 233 B"
    );

    // 2. MAX_TEXT_BYTES (16,000 B) fits cleanly within MAX_GROUP_PAYLOAD (16,338 B)
    //    and classic / post-quantum UpdateProposals fit within their limits.
    for group_type in [GroupType::Classic, GroupType::PostQuantum] {
        let (net, mut members, tag) = group_of(group_type, 2);
        net.borrow_mut().effects.clear();
        let a = &mut members[0];
        a.chat()
            .send(tag, &"x".repeat(MAX_TEXT_BYTES), &mut a.d)
            .unwrap();
        let max_text_len = sent_sizes(&net, envelope::APP)[0];
        assert!(
            max_text_len <= crate::daemon::MAX_GROUP_PAYLOAD,
            "{group_type:?} max text ({max_text_len} B) exceeds MAX_GROUP_PAYLOAD"
        );
        members[1].sync();
        assert_eq!(
            members[1].texts(tag).last().unwrap().1.len(),
            MAX_TEXT_BYTES
        );

        net.borrow_mut().effects.clear();
        let m = &mut members[1];
        m.chat().rotate_key(tag, &mut m.d).unwrap();
        let upd_raw = net
            .borrow()
            .effects
            .iter()
            .find_map(|(_, how, p)| {
                (*how == "unicast" && p.first() == Some(&envelope::UPDATE_PROPOSAL))
                    .then(|| p.clone())
            })
            .expect("UpdateProposal emitted");
        let Body::UpdateProposal { msg } = Envelope::decode(&upd_raw).unwrap().unwrap().body else {
            unreachable!();
        };
        assert!(
            msg.len() <= group_type.max_update_proposal_bytes(),
            "{group_type:?} padded UpdateProposal ({} B) exceeds {} B limit",
            msg.len(),
            group_type.max_update_proposal_bytes()
        );
        // Admin commits the padded UpdateProposal cleanly.
        assert_eq!(members[0].sync().pcs_actions, 1);
        sync_all(&mut members);
        assert_together(&mut members, tag, 2, "after padded pcs");
    }
}

/// Padded (`padding_size = MLS_PADDING_SIZE`) and legacy unpadded (`padding_size = 0`)
/// MLS peers interoperate in both directions, and opening an existing `chat.db` with
/// `padding_size = 0` automatically upgrades its persisted group configuration.
#[test]
fn mls_padding_interoperates_with_unpadded_peers_and_upgrades_existing_groups() {
    let (net, mut alice, mut bob, tag) = pair();
    let gid = GroupId::from_slice(&tag.0);

    // Hold a single `Chat` handle for Bob and downgrade its persisted OpenMLS
    // group config to legacy `padding_size = 0` (emulating an older build).
    let mut bob_chat = bob.chat();
    {
        let provider = Provider::new(&bob_chat.conn);
        let mut g = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        assert_eq!(g.configuration().padding_size(), MLS_PADDING_SIZE);
        let legacy_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .max_past_epochs(MAX_PAST_EPOCHS)
            .padding_size(0)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(OUT_OF_ORDER, 1000))
            .build();
        g.set_configuration(provider.storage(), &legacy_cfg)
            .unwrap();
    }

    // Padded Alice -> unpadded Bob (Text) and unpadded Bob -> padded Alice (Ack + Text).
    net.borrow_mut().effects.clear();
    alice.chat().send(tag, "hi", &mut alice.d).unwrap();
    let padded_len = sent_sizes(&net, envelope::APP)[0];
    assert_eq!(padded_len, 140);

    net.borrow_mut().effects.clear();
    bob_chat.sync(&mut bob.d).unwrap();
    let bob_texts: Vec<_> = bob_chat
        .history(tag)
        .unwrap()
        .into_iter()
        .map(|l| (l.src, l.text))
        .collect();
    assert_eq!(bob_texts, vec![(alice.id(), "hi".into())]);
    let unpadded_ack_len = sent_sizes(&net, envelope::APP)[0];
    assert!(
        unpadded_ack_len < padded_len,
        "unpadded peer should emit shorter Ack ({unpadded_ack_len} < {padded_len})"
    );

    net.borrow_mut().effects.clear();
    bob_chat.send(tag, "yo", &mut bob.d).unwrap();
    let unpadded_text_len = sent_sizes(&net, envelope::APP)[0];
    assert!(unpadded_text_len < padded_len);

    // Padded Alice decrypts both unpadded Ack and unpadded Text cleanly.
    alice.sync();
    assert_eq!(delivery(&alice, tag), vec![Delivery::Delivered]);
    assert_eq!(
        alice.texts(tag),
        vec![(alice.id(), "hi".into()), (bob.id(), "yo".into())]
    );

    // Unpadded Bob proposes a PCS UpdateProposal and padded Alice commits it;
    // unpadded Bob processes Alice's padded CommitBundle cleanly.
    bob_chat.rotate_key(tag, &mut bob.d).unwrap();
    assert_eq!(alice.sync().pcs_actions, 1);
    bob_chat.sync(&mut bob.d).unwrap();

    // Confirm Bob is still unpadded before reopen, then drop and reopen via `Chat::open`:
    // reopening automatically upgrades `padding_size` from `0` to `MLS_PADDING_SIZE`.
    {
        let provider = Provider::new(&bob_chat.conn);
        let g = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        assert_eq!(g.configuration().padding_size(), 0);
    }
    drop(bob_chat);
    {
        let c = bob.chat();
        let provider = Provider::new(&c.conn);
        let g = MlsGroup::load(provider.storage(), &gid).unwrap().unwrap();
        assert_eq!(g.configuration().padding_size(), MLS_PADDING_SIZE);
    }
    net.borrow_mut().effects.clear();
    bob.chat().send(tag, "now padded", &mut bob.d).unwrap();
    assert_eq!(sent_sizes(&net, envelope::APP)[0], padded_len);
    alice.sync();
    assert_eq!(
        alice.texts(tag).last().unwrap(),
        &(bob.id(), "now padded".into())
    );
}

#[test]
fn retry_due_and_manual_retry_requeue_join_for_unconfirmed_mailboxes_before_resend() {
    let clock = TestClock::freeze();
    let net = Rc::new(RefCell::new(Net::default()));
    net.borrow_mut().expire_at_once = true;
    let mut alice = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    let mut chat = alice.chat();
    let tag = chat
        .create("stall-heal", vec![mb1, mb2], &mut alice.d)
        .unwrap();
    // Initial Joins were sent on create.
    assert_eq!(net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()), 1);
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 1);

    // Send two messages that both miss their deadline in the same retry_due pass.
    chat.send(tag, "msg-1", &mut alice.d).unwrap();
    chat.send(tag, "msg-2", &mut alice.d).unwrap();
    net.borrow_mut().effects.clear();
    net.borrow_mut().inbox.get_mut(&mb1).unwrap().clear();
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();

    // One sync pass: both messages retry, but each unconfirmed mailbox gets only
    // ONE deduplicated Join, and Joins are sent BEFORE the retried SendGroups.
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()), 1);
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 1);
    let kinds: Vec<&str> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == alice.id())
        .map(|e| e.1)
        .collect();
    assert_eq!(
        kinds,
        vec!["unicast", "unicast", "group", "group"],
        "Join refreshes must precede retried SendGroups and be deduplicated per mailbox"
    );

    // Confirm mb1 via Stored ack for msg-1; mb2 remains unconfirmed.
    let net_id_1: Vec<u8> = chat
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid ASC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[STORED][..], &tag.0, &alice.id().0, &net_id_1].concat(),
            meta: None,
        });
    net.borrow_mut().inbox.get_mut(&mb1).unwrap().clear();
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();

    // Next sync: msg-1 settles as Stored (confirming mb1), while msg-2 retries
    // (attempt 3 -> pending) and refreshes ONLY unconfirmed mb2.
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()), 0);
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 1);

    // Next sync: msg-2 hits MAX_ATTEMPTS -> NotDelivered, and STILL refreshes mb2.
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()), 0);
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 1);
    let hist = chat.history(tag).unwrap();
    assert_eq!(hist[0].delivery, Some(Delivery::Stored));
    assert_eq!(hist[1].delivery, Some(Delivery::NotDelivered));

    // Manual retry of msg-2: refreshes ONLY unconfirmed mb2 BEFORE re-sending group Text.
    let msg2_id = hist[1].id;
    net.borrow_mut().expire_at_once = false;
    net.borrow_mut().effects.clear();
    net.borrow_mut().inbox.get_mut(&mb1).unwrap().clear();
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();
    chat.retry(tag, msg2_id, &mut alice.d).unwrap();
    assert_eq!(net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()), 0);
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 1);
    let kinds: Vec<&str> = net
        .borrow()
        .effects
        .iter()
        .filter(|e| e.0 == alice.id())
        .map(|e| e.1)
        .collect();
    assert_eq!(kinds, vec!["unicast", "group"]);

    // Because manual retry reset the periodic timer, an immediate sync does not double-send.
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()), 0);
    drop(clock);
}

#[test]
fn sync_periodic_join_backoff_follows_schedule_stops_at_cap_and_prunes_on_confirm() {
    let clock = TestClock::freeze();
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);

    let mut chat = alice.chat();
    let tag = chat.create("backoff", vec![mb1], &mut alice.d).unwrap();
    let joins = || net.borrow().inbox.get(&mb1).map_or(0, |q| q.len());
    assert_eq!(joins(), 1, "initial Join on create");

    // Immediate sync and sync just before 60s must not fire a duplicate Join.
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 1);
    clock.set_offset(59);
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 1);

    // Schedule: +60s, +300s (t=360), +900s (t=1260), +3600s (t=4860).
    for (t, expected) in [
        (60, 2),
        (359, 2),
        (360, 3),
        (1259, 3),
        (1260, 4),
        (4859, 4),
        (4860, 5),
    ] {
        clock.set_offset(t);
        chat.sync(&mut alice.d).unwrap();
        assert_eq!(joins(), expected, "unexpected Join count at t={t}");
    }

    // Cap reached: no further periodic retries even hours later.
    for t in [10_000, 50_000] {
        clock.set_offset(t);
        chat.sync(&mut alice.d).unwrap();
        assert_eq!(joins(), 5, "must stay capped at t={t}");
    }

    // Explicit refresh_group_mailboxes sends immediately and resets the backoff cleanly.
    chat.refresh_group_mailboxes(tag, &mut alice.d).unwrap();
    assert_eq!(joins(), 6);
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 6, "no double-send right after explicit refresh");
    clock.set_offset(50_060);
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(
        joins(),
        7,
        "periodic retry resumes 60s after explicit refresh"
    );

    // Simulated app restart: first sync initializes +60s instead of firing immediately.
    drop(chat);
    let mut restarted = alice.chat();
    restarted.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 7, "no immediate startup storm on restart");
    clock.set_offset(50_120);
    restarted.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 8, "heals 60s after restart");

    // Confirm mb1 via Stored ack: stops periodic retries and prunes in-memory entry.
    restarted.send(tag, "confirm", &mut alice.d).unwrap();
    let net_id: Vec<u8> = restarted
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[STORED][..], &tag.0, &alice.id().0, &net_id].concat(),
            meta: None,
        });
    restarted.sync(&mut alice.d).unwrap();
    assert!(restarted.mailbox_join_retries.is_empty());
    clock.set_offset(60_000);
    restarted.sync(&mut alice.d).unwrap();
    assert_eq!(joins(), 8, "no more Join retries after confirmation");
}

#[test]
fn mailbox_status_and_full_refused_notices_track_confirm_dismiss_and_readd() {
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);

    let tag = alice
        .chat()
        .create("status-test", vec![mb1, mb2], &mut alice.d)
        .unwrap();
    let offer = alice.chat().offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    alice.sync();
    bob.sync();

    // Admin sees both listed mailboxes as unconfirmed; non-admin sees empty lists.
    let a_st = &alice.chat().status().unwrap()[0];
    assert_eq!(a_st.unconfirmed_mailboxes, vec![mb1, mb2]);
    assert!(a_st.full_refused_mailboxes.is_empty());
    let b_st = &bob.chat().status().unwrap()[0];
    assert!(b_st.unconfirmed_mailboxes.is_empty());
    assert!(b_st.full_refused_mailboxes.is_empty());

    // Non-admin cannot dismiss notices.
    assert!(bob.chat().dismiss_mailbox_full_notices(tag).is_err());

    // mb1 answers JoinRefused(full, v1): dropped from mailboxes/unconfirmed, added to full_refused.
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[JOIN_REFUSED][..], &tag.0, &1u32.to_be_bytes(), &[FULL]].concat(),
            meta: None,
        });
    alice.sync();
    let a_st = &alice.chat().status().unwrap()[0];
    assert_eq!(a_st.mailboxes, vec![mb2]);
    assert_eq!(a_st.unconfirmed_mailboxes, vec![mb2]);
    assert_eq!(a_st.full_refused_mailboxes, vec![mb1]);

    // Admin dismisses the notice.
    alice.chat().dismiss_mailbox_full_notices(tag).unwrap();
    let a_st = &alice.chat().status().unwrap()[0];
    assert!(a_st.full_refused_mailboxes.is_empty());

    // mb2 also refuses full; re-adding mb2 clears refused_full and puts it back in unconfirmed.
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb2,
            group: None,
            payload: [&[JOIN_REFUSED][..], &tag.0, &1u32.to_be_bytes(), &[FULL]].concat(),
            meta: None,
        });
    alice.sync();
    let a_st = &alice.chat().status().unwrap()[0];
    assert!(a_st.mailboxes.is_empty());
    assert!(a_st.unconfirmed_mailboxes.is_empty());
    assert_eq!(a_st.full_refused_mailboxes, vec![mb2]);

    alice
        .chat()
        .set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    let a_st = &alice.chat().status().unwrap()[0];
    assert_eq!(a_st.mailboxes, vec![mb2]);
    assert_eq!(a_st.unconfirmed_mailboxes, vec![mb2]);
    assert!(a_st.full_refused_mailboxes.is_empty());

    // Stored ack from mb2 clears unconfirmed_mailboxes.
    alice.chat().send(tag, "hello", &mut alice.d).unwrap();
    let net_id: Vec<u8> = alice
        .chat()
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 ORDER BY rowid DESC LIMIT 1",
            params![&tag.0[..]],
            |r| r.get(0),
        )
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb2,
            group: None,
            payload: [&[STORED][..], &tag.0, &alice.id().0, &net_id].concat(),
            meta: None,
        });
    alice.sync();
    let a_st = &alice.chat().status().unwrap()[0];
    assert!(a_st.unconfirmed_mailboxes.is_empty());
    assert!(a_st.full_refused_mailboxes.is_empty());
}

#[test]
fn join_ack_confirms_shortens_pending_deadlines_and_ignores_stale_or_duplicate() {
    let clock = TestClock::freeze();
    let net = Rc::new(RefCell::new(Net::default()));
    let mut alice = Member::new(&net);
    let mut bob = Member::new(&net);
    let mb1 = NodeId([0xB1; 16]);
    let mb2 = NodeId([0xB2; 16]);
    let stranger = NodeId([0xEE; 16]);

    let mut chat = alice.chat();
    let tag = chat
        .create("join-ack", vec![mb1, mb2], &mut alice.d)
        .unwrap();
    let offer = chat.offer(tag, 600).unwrap();
    bob.chat().accept(&offer, &mut bob.d).unwrap();
    chat.sync(&mut alice.d).unwrap();
    bob.sync();

    let push_join_ack = |to: NodeId, src: NodeId, t: GroupTag, ver: u32| {
        net.borrow_mut()
            .inbox
            .entry(to)
            .or_default()
            .push_back(AppDelivery {
                msg_id: MsgId(random()),
                src,
                group: None,
                payload: [&[JOIN_ACK][..], &t.0, &ver.to_be_bytes()].concat(),
                meta: None,
            });
    };
    let processed_count = |c: &Chat<NodeKey>| -> i64 {
        c.conn
            .query_row("SELECT count(*) FROM processed", [], |r| r.get(0))
            .unwrap()
    };

    // Seed periodic Join backoff state for mb1 & mb2.
    chat.sync(&mut alice.d).unwrap();
    assert!(chat.mailbox_join_retries.contains_key(&(tag, mb1)));
    assert!(chat.mailbox_join_retries.contains_key(&(tag, mb2)));

    // Create 5 outgoing rows with distinct states/deadlines:
    // 1. long_pending (attempts=1, deadline=now+600) -> MUST shorten to now+2
    // 2. soon_pending (attempts=1, deadline=now+1) -> MUST stay now+1 (not pushed out)
    // 3. last_attempt (attempts=MAX_ATTEMPTS, deadline=now+600) -> MUST stay now+600
    // 4. stored_row (state='stored', deadline=now+600) -> MUST stay untouched
    // 5. failed_row (state='not_delivered', deadline=NULL) -> MUST stay untouched
    chat.send(tag, "long", &mut alice.d).unwrap();
    chat.send(tag, "soon", &mut alice.d).unwrap();
    chat.send(tag, "last", &mut alice.d).unwrap();
    chat.send(tag, "stored", &mut alice.d).unwrap();
    chat.send(tag, "failed", &mut alice.d).unwrap();
    let hist = chat.history(tag).unwrap();
    let (id_long, id_soon, id_last, id_stored, id_failed) =
        (hist[0].id, hist[1].id, hist[2].id, hist[3].id, hist[4].id);
    let now = now_s();
    chat.conn
        .execute(
            "UPDATE outgoing SET deadline = ?2 WHERE tag = ?1 AND msg_id = ?3",
            params![&tag.0[..], now + 600, &id_long[..]],
        )
        .unwrap();
    chat.conn
        .execute(
            "UPDATE outgoing SET deadline = ?2 WHERE tag = ?1 AND msg_id = ?3",
            params![&tag.0[..], now + 1, &id_soon[..]],
        )
        .unwrap();
    chat.conn
        .execute(
            "UPDATE outgoing SET attempts = ?2, deadline = ?3 WHERE tag = ?1 AND msg_id = ?4",
            params![&tag.0[..], MAX_ATTEMPTS, now + 600, &id_last[..]],
        )
        .unwrap();
    chat.conn
        .execute(
            "UPDATE outgoing SET state = 'stored', deadline = ?2 WHERE tag = ?1 AND msg_id = ?3",
            params![&tag.0[..], now + 600, &id_stored[..]],
        )
        .unwrap();
    chat.conn
        .execute(
            "UPDATE outgoing SET state = 'not_delivered', deadline = NULL WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &id_failed[..]],
        )
        .unwrap();

    // Drain Alice's 5 messages on Bob first, then verify non-admin ignores JoinAck
    // cleanly without errors or `processed` growth.
    bob.sync();
    let bob_processed_before = processed_count(&bob.chat());
    push_join_ack(bob.id(), mb1, tag, 1);
    let bob_stats = bob.sync();
    assert_eq!(bob_stats.dropped, 0);
    assert_eq!(processed_count(&bob.chat()), bob_processed_before);

    // Wrong cap_version (2 != 1), unknown group, version 0, and truncated payload
    // are ignored cleanly without confirming or growing `processed`.
    let proc_before = processed_count(&chat);
    push_join_ack(alice.id(), mb1, tag, 2);
    push_join_ack(alice.id(), mb1, GroupTag([0x99; 16]), 1);
    push_join_ack(alice.id(), mb1, tag, 0);
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: vec![JOIN_ACK; 20],
            meta: None,
        });
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(processed_count(&chat), proc_before);
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((1, false, false))
    );

    // Unlisted stranger is rejected (dropped).
    push_join_ack(alice.id(), stranger, tag, 1);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 1);

    // Matching JoinAck(v1) from mb1 confirms mb1, prunes its retry entry,
    // and shortens only eligible pending deadlines.
    push_join_ack(alice.id(), mb1, tag, 1);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((1, false, true))
    );
    assert!(!chat.mailbox_join_retries.contains_key(&(tag, mb1)));
    assert!(chat.mailbox_join_retries.contains_key(&(tag, mb2)));
    assert_eq!(chat.status().unwrap()[0].unconfirmed_mailboxes, vec![mb2]);

    let deadline_of = |c: &Chat<NodeKey>, id: &[u8; 8]| -> Option<u32> {
        c.conn
            .query_row(
                "SELECT deadline FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
                params![&tag.0[..], &id[..]],
                |r| r.get(0),
            )
            .unwrap()
    };
    assert_eq!(
        deadline_of(&chat, &id_long),
        Some(now + JOIN_ACK_FAST_RETRY_S)
    );
    assert_eq!(
        deadline_of(&chat, &id_soon),
        Some(now + 1),
        "must not push out an already-sooner deadline"
    );
    assert_eq!(
        deadline_of(&chat, &id_last),
        Some(now + 600),
        "must not shorten final-attempt pending row into premature NotDelivered"
    );
    assert_eq!(deadline_of(&chat, &id_stored), Some(now + 600));
    assert_eq!(deadline_of(&chat, &id_failed), None);
    assert_eq!(chat.due_in().unwrap(), Some(1));

    // Duplicate JoinAck(v1) after confirmation must not write or bloat `processed`.
    let proc_after_confirm = processed_count(&chat);
    push_join_ack(alice.id(), mb1, tag, 1);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(processed_count(&chat), proc_after_confirm);

    // Delayed JoinRefused(v1, FULL) from confirmed mb1 is ignored.
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb1,
            group: None,
            payload: [&[JOIN_REFUSED][..], &tag.0, &1u32.to_be_bytes(), &[FULL]].concat(),
            meta: None,
        });
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(chat.status().unwrap()[0].mailboxes, vec![mb1, mb2]);

    // Advancing clock by 2s fires retry_due for `long` (and `soon`), without
    // sending any Join refresh for already-confirmed mb1.
    net.borrow_mut().inbox.get_mut(&mb1).unwrap().clear();
    net.borrow_mut().inbox.get_mut(&mb2).unwrap().clear();
    clock.set_offset(2);
    chat.sync(&mut alice.d).unwrap();
    let attempts_long: u32 = chat
        .conn
        .query_row(
            "SELECT attempts FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &id_long[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        attempts_long, 2,
        "shortened pending message retried after 2s"
    );
    assert_eq!(
        net.borrow().inbox.get(&mb1).map_or(0, |q| q.len()),
        0,
        "confirmed mb1 must not receive redundant Join refreshes"
    );
    assert_eq!(
        net.borrow().inbox.get(&mb2).map_or(0, |q| q.len()),
        1,
        "still-unconfirmed mb2 still gets Join refresh on retry"
    );

    // Older server fallback: mb2 sends Stored (no JoinAck) -> still confirms mb2!
    let net_id_long: Vec<u8> = chat
        .conn
        .query_row(
            "SELECT net_id FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
            params![&tag.0[..], &id_long[..]],
            |r| r.get(0),
        )
        .unwrap();
    net.borrow_mut()
        .inbox
        .entry(alice.id())
        .or_default()
        .push_back(AppDelivery {
            msg_id: MsgId(random()),
            src: mb2,
            group: None,
            payload: [&[STORED][..], &tag.0, &alice.id().0, &net_id_long].concat(),
            meta: None,
        });
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb2).unwrap(),
        Some((1, false, true))
    );
    assert!(chat.mailbox_join_retries.is_empty());

    // Remove mb1 -> late JoinAck(v1) from removed mb1 is ignored cleanly (no drop, no processed bloat).
    chat.set_group_mailboxes(tag, vec![mb2], &mut alice.d)
        .unwrap();
    let proc_removed = processed_count(&chat);
    push_join_ack(alice.id(), mb1, tag, 1);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(processed_count(&chat), proc_removed);

    // Re-add mb1 (now cap_version = 2): stale JoinAck(v1) does NOT confirm, matching JoinAck(v2) DOES.
    chat.set_group_mailboxes(tag, vec![mb2, mb1], &mut alice.d)
        .unwrap();
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((2, false, false))
    );
    let proc_readd = processed_count(&chat);
    push_join_ack(alice.id(), mb1, tag, 1);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(processed_count(&chat), proc_readd);
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((2, false, false))
    );
    push_join_ack(alice.id(), mb1, tag, 2);
    chat.sync(&mut alice.d).unwrap();
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((2, false, true))
    );

    // Closed admin conversation ignores JoinAck cleanly without drops or processed growth.
    chat.conn
        .execute(
            "UPDATE conversations SET closed = 1 WHERE tag = ?1",
            params![&tag.0[..]],
        )
        .unwrap();
    chat.conn
        .execute(
            "UPDATE group_mailboxes SET confirmed = 0 WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &mb1.0[..]],
        )
        .unwrap();
    let proc_closed = processed_count(&chat);
    push_join_ack(alice.id(), mb1, tag, 2);
    let st = chat.sync(&mut alice.d).unwrap();
    assert_eq!(st.dropped, 0);
    assert_eq!(processed_count(&chat), proc_closed);
    assert_eq!(
        store::mailbox_state(&chat.conn, tag, mb1).unwrap(),
        Some((2, false, false))
    );
    drop(clock);
}

#[test]
fn reactions_add_replace_remove_noop_padding_and_no_ack() {
    let (net, mut alice, mut bob, tag) = pair();

    // Alice sends a message; Bob receives and acks it.
    alice.chat().send(tag, "hello", &mut alice.d).unwrap();
    bob.sync();
    alice.sync();
    let msg_id = alice.chat().history(tag).unwrap()[0].id;

    // Bob reacts with 👍, then replaces with 25-byte ZWJ 👨‍👩‍👧‍👦, then removes ("").
    // All three must pad to the exact same 208-byte ciphertext bucket (244 B App envelope),
    // and Alice must NOT send a Plain::Ack in response even in a 2-person mailboxless chat.
    let mut wire_sizes = Vec::new();
    for (emoji, expect_changed) in [
        ("👍", true),
        ("👍", false), // no-op repeat sends nothing
        ("👨‍👩‍👧‍👦", true),
        ("", true),
        ("", false), // no-op double-remove sends nothing
        ("🔥", true),
    ] {
        net.borrow_mut().effects.clear();
        let changed = bob
            .chat()
            .react(tag, alice.id(), msg_id, emoji, &mut bob.d)
            .unwrap();
        assert_eq!(changed, expect_changed, "emoji={emoji:?}");
        let sent = sent_sizes(&net, envelope::APP);
        if expect_changed {
            assert_eq!(sent.len(), 1);
            wire_sizes.push(sent[0]);
        } else {
            assert!(sent.is_empty(), "no-op react must send no network traffic");
        }

        // Alice receives and processes without emitting a Plain::Ack.
        net.borrow_mut().effects.clear();
        alice.sync();
        assert!(
            sent_sizes(&net, envelope::APP).is_empty(),
            "reactions must never trigger Plain::Ack"
        );

        let want = if emoji.is_empty() {
            vec![]
        } else {
            vec![(bob.id(), emoji.to_owned())]
        };
        for who in [&alice, &bob] {
            let rs: Vec<_> = who.chat().history(tag).unwrap()[0]
                .reactions
                .iter()
                .map(|r| (r.from, r.emoji.clone()))
                .collect();
            assert_eq!(rs, want);
        }
    }
    // Every reaction (4 B emoji, 25 B ZWJ emoji, 0 B removal) pads to the exact same size.
    assert!(wire_sizes.iter().all(|&s| s == wire_sizes[0]));
    assert_eq!(wire_sizes[0], 244);

    // Alice can also react to her own message; both reactions coexist.
    assert!(
        alice
            .chat()
            .react(tag, alice.id(), msg_id, "❤️", &mut alice.d)
            .unwrap()
    );
    bob.sync();
    for who in [&alice, &bob] {
        let rs: Vec<_> = who.chat().history(tag).unwrap()[0]
            .reactions
            .iter()
            .map(|r| (r.from, r.emoji.clone()))
            .collect();
        assert_eq!(rs, vec![(bob.id(), "🔥".into()), (alice.id(), "❤️".into())]);
    }
}

#[test]
fn reactions_out_of_order_early_arrival_and_orphan_cap() {
    let (net, mut alice, mut bob, tag) = pair();

    // 1. Reaction arrives BEFORE target Text: Bob holds both deliveries in his
    // inbox and we reverse their order so the Reaction is processed first.
    alice.chat().send(tag, "first", &mut alice.d).unwrap();
    let msg_id = alice.chat().history(tag).unwrap()[0].id;
    alice
        .chat()
        .react(tag, alice.id(), msg_id, "🚀", &mut alice.d)
        .unwrap();
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&bob.id()).unwrap();
        assert_eq!(q.len(), 2);
        let text_del = q.pop_front().unwrap();
        let react_del = q.pop_front().unwrap();
        q.push_back(react_del);
        q.push_back(text_del);
    }
    bob.sync();
    let bob_lines = bob.chat().history(tag).unwrap();
    assert_eq!(bob_lines.len(), 1);
    assert_eq!(bob_lines[0].reactions.len(), 1);
    assert_eq!(bob_lines[0].reactions[0].emoji, "🚀");

    // 2. Out-of-order version convergence: v2 (remove) arrives BEFORE v1 (add);
    // the removed reaction must stay removed when stale v1 arrives late.
    alice.chat().send(tag, "second", &mut alice.d).unwrap();
    bob.sync();
    let msg2 = alice.chat().history(tag).unwrap()[1].id;
    alice
        .chat()
        .react(tag, alice.id(), msg2, "👍", &mut alice.d)
        .unwrap(); // v1
    alice
        .chat()
        .react(tag, alice.id(), msg2, "", &mut alice.d)
        .unwrap(); // v2 (remove)
    {
        let mut n = net.borrow_mut();
        let q = n.inbox.get_mut(&bob.id()).unwrap();
        assert_eq!(q.len(), 2);
        let v1 = q.pop_front().unwrap();
        let v2 = q.pop_front().unwrap();
        q.push_back(v2);
        q.push_back(v1);
    }
    bob.sync();
    assert!(bob.chat().history(tag).unwrap()[1].reactions.is_empty());

    // 3. Orphan cap: 70 reactions targeting nonexistent messages from one sender
    // are capped at MAX_ORPHAN_REACTIONS_PER_SENDER (64), without touching real reactions.
    let c = bob.chat();
    for i in 0..70u32 {
        let mut fake_id = [0u8; 8];
        fake_id[..4].copy_from_slice(&i.to_be_bytes());
        store::put_reaction(
            &c.conn,
            tag,
            alice.id(),
            fake_id,
            alice.id(),
            1,
            "😀",
            1_000 + i,
        )
        .unwrap();
    }
    let orphan_count: usize = c
        .conn
        .query_row(
            "SELECT COUNT(*) FROM reactions r
             WHERE r.tag = ?1 AND r.reactor = ?2
               AND NOT EXISTS (
                   SELECT 1 FROM history h
                   WHERE h.tag = r.tag AND h.src = r.target_src AND h.msg_id = r.target_msg_id
               )",
            params![&tag.0[..], &alice.id().0[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(orphan_count, store::MAX_ORPHAN_REACTIONS_PER_SENDER);
    // Real reaction on msg1 survived untouched.
    assert_eq!(c.history(tag).unwrap()[0].reactions[0].emoji, "🚀");
}

#[test]
fn reactions_delete_message_delete_conversation_stitched_and_backup() {
    let (net, mut alice, mut bob, tag) = pair();
    alice.chat().send(tag, "keep", &mut alice.d).unwrap();
    alice.chat().send(tag, "drop", &mut alice.d).unwrap();
    bob.sync();
    let lines = bob.chat().history(tag).unwrap();
    let keep_id = lines[0].id;
    let drop_id = lines[1].id;

    bob.chat()
        .react(tag, alice.id(), keep_id, "👍", &mut bob.d)
        .unwrap();
    bob.chat()
        .react(tag, alice.id(), drop_id, "😂", &mut bob.d)
        .unwrap();
    alice.sync();

    // Deleting a message deletes its local reactions and ignores subsequent reactions on it.
    assert!(
        alice
            .chat()
            .delete_message(tag, alice.id(), drop_id)
            .unwrap()
    );
    bob.chat()
        .react(tag, alice.id(), drop_id, "🔥", &mut bob.d)
        .unwrap();
    alice.sync();
    let drop_rows: usize = alice
        .chat()
        .conn
        .query_row(
            "SELECT COUNT(*) FROM reactions WHERE tag = ?1 AND target_msg_id = ?2",
            params![&tag.0[..], &drop_id[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(drop_rows, 0);

    // Sanitized backup export preserves reactions on surviving messages.
    #[cfg(feature = "backup")]
    {
        let (schema, bytes) = alice
            .chat()
            .export_sanitized_db_bytes(crate::backup::MAX_DECOMPRESSED_BYTES)
            .unwrap();
        assert_eq!(schema, store::SCHEMA);
        let conn = Chat::<NodeKey>::validate_imported_bytes(&bytes, schema).unwrap();
        let exported = store::reactions_for_tag(&conn, tag).unwrap();
        assert_eq!(exported[&(alice.id(), keep_id)][0].emoji, "👍");
    }

    // Re-home: stitched history preserves historical reactions from old_tag,
    // and reacting on the closed old_tag is refused.
    let new_tag = alice
        .chat()
        .rehome_conversation(tag, None, None, None, &mut alice.d)
        .unwrap();
    assert!(
        alice
            .chat()
            .react(tag, alice.id(), keep_id, "❤️", &mut alice.d)
            .is_err()
    );
    let stitched = alice.chat().stitched_history(new_tag).unwrap();
    let old_line = stitched.iter().find_map(|e| match e {
        StitchedLine::Message { origin_tag, line } if *origin_tag == tag => Some(line),
        _ => None,
    });
    assert_eq!(old_line.unwrap().reactions[0].emoji, "👍");

    // Deleting the new conversation wipes reactions for both new_tag and superseded old_tag.
    alice
        .chat()
        .delete_conversation(new_tag, &mut alice.d)
        .unwrap();
    let remaining: usize = alice
        .chat()
        .conn
        .query_row("SELECT COUNT(*) FROM reactions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(remaining, 0);
    drop(net);
}
