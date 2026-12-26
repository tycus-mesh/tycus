//! The mailbox, on a node that serves as one (spec/mailbox.md, switched on
//! by the `mailbox` config line): it subscribes to groups whose admins send
//! it `Join` (within its configured capacity), logs their messages with a
//! `Stored` ack to each source, serves `Pull` with a `Batch`, and keeps its
//! logs to their retention.
//!
//! - **Logging** happens in the step that takes the message
//!   ([`in_step`]): the log row is written with the step, and the `Stored`
//!   is queued in it, so the ack leaves only once the entry is durable.
//! - **`Join` and `Pull`** are answered after the step that took them. The
//!   checks are against memory (the capability, and revocations from the
//!   core); what needs the log (the node's total for a `Join`, a `Pull`'s
//!   entries) is read on the store thread ([`super::step::Engine::read`])
//!   and comes back to the loop as [`Answer`], which a step of its own
//!   carries out. The log is never held in memory.
//! - **Leaving:** a group revocation voiding the mailbox's own subscribe
//!   capability, or a network revocation evicting the group's admin, drops the
//!   group in the step that applies it: the subscription goes, and its log
//!   (and any blobs) go with it (`mailbox_groups` and `mailbox_log` go with
//!   `subs`).
//! - **Retention:** the per-group cap is applied as each entry is written
//!   (`Step::mailbox_store`), the age at every sweep (`Daemon::on_tick`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail};
use mesh_core::msg::{CAP_LEN, Capability, Crypto as _, Right};
use mesh_core::node::MAX_ROOTS;
use mesh_core::{Env as _, GroupTag, MsgId, NetNode, NodeId, SEC, SendRefused};

use super::ingress::MAX_UNICAST;
use super::step::{Delivered, Inbox, RealEnv, RolledBack};
use super::transport::Transport;
use super::{Daemon, Event};
use crate::crypto::Ed25519;
use crate::store::MailboxEntry;

/// The mailbox message types (spec/mailbox.md §2).
pub(crate) const JOIN: u8 = 0x10;
pub(super) const PULL: u8 = 0x11;
pub(super) const BATCH: u8 = 0x12;
pub(crate) const STORED: u8 = 0x13;
pub(crate) const REFUSED: u8 = 0x14;
pub(crate) const JOIN_REFUSED: u8 = 0x15;
pub(crate) const JOIN_ACK: u8 = 0x16;
/// `Stored`'s length: type, tag (16), source (16), message id (8).
pub(crate) const STORED_LEN: usize = 41;

/// `Refused`'s length: type, tag (16), reason (1).
pub(crate) const REFUSED_LEN: usize = 18;

/// `JoinRefused`'s length: type, tag (16), cap_version (4), reason (1).
pub(crate) const JOIN_REFUSED_LEN: usize = 22;

/// `JoinAck`'s length: type, tag (16), cap_version (4).
pub(crate) const JOIN_ACK_LEN: usize = 21;

/// `Refused` reasons.
const NOT_AUTHORIZED: u8 = 1;
const NOT_SERVED: u8 = 2;
pub(crate) const FULL: u8 = 3;

/// The MLS layer's envelope type of a commit (spec/mls.md §3).
const MLS_COMMIT: u8 = 3;

use crate::config::MAILBOX_GROUP_BYTES as GROUP_BYTES;
/// An entry is removed this long after it was stored (s, spec/mailbox.md
/// §4).
pub(super) const AGE_S: i64 = 30 * 24 * 3600;

/// How far before the *after* message a look-back pull starts (s, the
/// mailbox's own clock; spec/mailbox.md §6).
const LOOK_BACK_S: i64 = 3600;

/// A `Batch`'s bytes before its entries: type, tag, flags, entry count.
const BATCH_HEAD: usize = 1 + 16 + 1 + 2;
/// An entry's bytes besides its payload: source, message id, length.
const ENTRY_HEAD: usize = 16 + 8 + 2;

/// The mailbox as memory knows it.
pub(super) struct Mailbox {
    /// The payload bytes every log may hold in all (config `mailbox`).
    pub total: u64,
    /// The groups served (`mailbox_groups`), as committed steps left them.
    pub served: BTreeSet<GroupTag>,
}

/// A mailbox message the node handles itself: `Join` and `Pull` with the
/// mailbox on, `Batch` and `Refused` as a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Request {
    Join {
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Capability,
    },
    Pull {
        tag: GroupTag,
        after: Option<(NodeId, MsgId)>,
        look_back: bool,
        cap: Capability,
    },
    Batch {
        tag: GroupTag,
        more: bool,
        entries: Vec<MailboxEntry>,
    },
    Refused {
        tag: GroupTag,
        reason: u8,
    },
}

/// Maximum concurrent mailbox `Sink::read` jobs queued on the store thread.
const MAX_INFLIGHT_MAILBOX_READS: usize = 128;

/// Whether a `Batch` with *more* set moved the round on: it has entries,
/// and its last isn't the cursor its `Pull` had to move past
/// ([`Round::last_cursor`]). How many of its entries are new to the inbox
/// is not asked: a member's own messages and ones it already holds fill
/// whole batches of an honest log (after a look back, or after live
/// deliveries while the group waited for catch-up).
fn advanced(prev_cursor: Option<(NodeId, MsgId)>, last: Option<(NodeId, MsgId)>) -> bool {
    last.is_some() && last != prev_cursor
}

/// A member's pull round for one group (spec/mailbox.md §6), in memory:
/// a restart's first dialed link starts a new one.
pub(super) struct Round {
    /// The mailbox it waits on, by its place in the group's list.
    at: usize,
    /// No answer by then: the next mailbox (node clock).
    deadline: mesh_core::Time,
    /// Another pull trigger fired while this round was already under way, so
    /// finishing it must immediately start a fresh round rather than clearing
    /// `pull_pending` (spec/mailbox.md §6).
    retrigger: bool,
    /// The cursor the outstanding `Pull` was sent after, which its `Batch`
    /// must move past; `None` for a first pull and for a look back.
    last_cursor: Option<(NodeId, MsgId)>,
}

/// Bounded backoff intervals (seconds) for retrying a failed or refused
/// mailbox pull round while the group remains pending catch-up
/// (spec/mailbox.md §6).
const PULL_RETRY_BACKOFFS_S: &[u64] = &[5, 15, 60];

/// Per-group bounded retry state for a mailbox pull round that finished
/// without catching up (spec/mailbox.md §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PullRetry {
    /// When the next retry fires (node monotonic clock), or `None` while a
    /// retry round is currently in flight.
    at: Option<mesh_core::Time>,
    /// How many retries have been scheduled in the current failure streak
    /// (`1..=PULL_RETRY_BACKOFFS_S.len()`).
    attempts: u8,
}

/// Tracks bounded retries across groups whose mailbox pull rounds ended
/// without catching up (`pull_pending` still set).
#[derive(Default)]
pub(super) struct PullRetries {
    entries: BTreeMap<GroupTag, PullRetry>,
}

impl PullRetries {
    /// Schedule the next retry for `tag` after a failed round, returning
    /// `(attempt, delay_s)` or `None` once the backoff cap is reached
    /// (removing `tag`).
    pub(super) fn schedule(&mut self, tag: GroupTag, now: mesh_core::Time) -> Option<(u8, u64)> {
        let attempts = self.entries.get(&tag).map_or(0, |r| r.attempts);
        let Some(&delay_s) = PULL_RETRY_BACKOFFS_S.get(usize::from(attempts)) else {
            self.entries.remove(&tag);
            return None;
        };
        let next = attempts + 1;
        self.entries.insert(
            tag,
            PullRetry {
                at: Some(now.saturating_add(delay_s * SEC)),
                attempts: next,
            },
        );
        Some((next, delay_s))
    }

    /// Collect groups whose scheduled retry is due by `now`, clearing their
    /// `at` timestamp while preserving their attempt count so a repeat failure
    /// advances along the backoff schedule.
    pub(super) fn take_due(&mut self, now: mesh_core::Time) -> Vec<GroupTag> {
        let mut due = Vec::new();
        for (&tag, retry) in &mut self.entries {
            if retry.at.is_some_and(|at| at <= now) {
                retry.at = None;
                due.push(tag);
            }
        }
        due
    }

    pub(super) fn clear(&mut self, tag: GroupTag) {
        self.entries.remove(&tag);
    }

    pub(super) fn next_deadline(&self) -> Option<mesh_core::Time> {
        self.entries.values().filter_map(|r| r.at).min()
    }
}

/// A pull a `Batch` answered: the group, the mailbox, and the `Batch`'s
/// last entry, if any.
pub(super) type Pulled = (GroupTag, NodeId, Option<(NodeId, MsgId)>);

/// Keep the longest prefix the application can take, returning its cursor
/// and whether the round must stop. Own messages advance the cursor for
/// free, including one just before the first entry that would exceed a limit.
fn fit_batch(
    inbox: &Inbox,
    deliveries: &mut Vec<Delivered>,
    me: NodeId,
    max_bytes: u64,
    max_rows: u64,
) -> (Option<(NodeId, MsgId)>, bool) {
    let mut incoming = deliveries.iter().enumerate().filter(|(_, d)| d.src != me);
    let fits = inbox.fitting_prefix(incoming.clone().map(|(_, d)| d), max_bytes, max_rows);
    let blocked = incoming.nth(fits).map(|(i, _)| i);
    if let Some(i) = blocked {
        deliveries.truncate(i);
    }
    let cursor = deliveries.last().map(|d| (d.src, d.id));
    deliveries.retain(|d| d.src != me);
    (cursor, blocked.is_some())
}

/// Mailbox work a step found ([`Effects::mailbox`]).
#[derive(Default)]
pub(super) struct Found {
    /// Messages of served groups to log: (tag, source, id, payload).
    pub log: Vec<(GroupTag, NodeId, MsgId, Vec<u8>)>,
    /// `Join` and `Pull` requests, by source, answered after the step.
    pub requests: Vec<(NodeId, Request)>,
    /// The step applied a revocation: is the mailbox's own one of them?
    pub revoked: bool,
    /// Served groups added (`true`) or dropped, for memory once the step
    /// commits.
    pub served: Vec<(GroupTag, bool)>,
    /// Payload bytes the step logs: counted with its rows (pending bytes,
    /// storage reserve).
    pub bytes: u64,
    /// As a member: the group pulled, the mailbox that answered with the
    /// `Batch` this step delivers, and its last entry (the cursor, whether
    /// delivered or this node's own).
    pub pulled: Option<Pulled>,
}

/// What the store read for a request, back on the loop.
pub(super) enum Answer {
    /// A `Batch` for the node that pulled.
    Batch {
        to: NodeId,
        payload: std::result::Result<Vec<u8>, String>,
    },
}

fn tag_at(p: &[u8]) -> GroupTag {
    GroupTag(p[..16].try_into().expect("16 bytes"))
}

/// A `Join` or `Pull` payload (anything else, a wrong length or a
/// reserved bit set: `None`, ignored).
pub(super) fn parse(p: &[u8]) -> Option<Request> {
    let (&ty, b) = p.split_first()?;
    match ty {
        JOIN => {
            let k = usize::from(*b.get(16)?);
            if k == 0 || k > MAX_ROOTS || b.len() != 16 + 1 + 16 * k + CAP_LEN {
                return None;
            }
            let roots = b[17..17 + 16 * k]
                .chunks(16)
                .map(|c| NodeId(c.try_into().expect("16 bytes")))
                .collect();
            Some(Request::Join {
                tag: tag_at(b),
                roots,
                cap: Capability::decode(&b[17 + 16 * k..]).ok()?,
            })
        }
        PULL => {
            let flags = *b.get(16)?;
            if flags & !0b11 != 0 {
                return None;
            }
            let with_after = flags & 1 != 0;
            let rest = &b[17..];
            let (after, cap) = if with_after {
                if rest.len() != 24 + CAP_LEN {
                    return None;
                }
                let src = NodeId(rest[..16].try_into().expect("16 bytes"));
                let id = MsgId(rest[16..24].try_into().expect("8 bytes"));
                (Some((src, id)), &rest[24..])
            } else {
                if rest.len() != CAP_LEN {
                    return None;
                }
                (None, rest)
            };
            Some(Request::Pull {
                tag: tag_at(b),
                after,
                look_back: flags & 2 != 0,
                cap: Capability::decode(cap).ok()?,
            })
        }
        BATCH => {
            let flags = *b.get(16)?;
            if flags & !1 != 0 {
                return None;
            }
            let n = u16::from_be_bytes([*b.get(17)?, *b.get(18)?]);
            let mut rest = &b[19..];
            let mut entries = Vec::with_capacity(usize::from(n).min(1024));
            for _ in 0..n {
                if rest.len() < ENTRY_HEAD {
                    return None;
                }
                let len = usize::from(u16::from_be_bytes([rest[24], rest[25]]));
                let payload = rest.get(ENTRY_HEAD..ENTRY_HEAD + len)?.to_vec();
                entries.push(MailboxEntry {
                    src: NodeId(rest[..16].try_into().expect("16 bytes")),
                    msg_id: MsgId(rest[16..24].try_into().expect("8 bytes")),
                    payload,
                });
                rest = &rest[ENTRY_HEAD + len..];
            }
            if !rest.is_empty() {
                return None;
            }
            Some(Request::Batch {
                tag: tag_at(b),
                more: flags & 1 != 0,
                entries,
            })
        }
        REFUSED if p.len() == REFUSED_LEN => Some(Request::Refused {
            tag: tag_at(b),
            reason: b[16],
        }),
        _ => None,
    }
}

/// A `Pull` of `tag` after `after`, presenting `cap`.
fn pull(
    tag: GroupTag,
    after: Option<(NodeId, MsgId)>,
    look_back: bool,
    cap: &Capability,
) -> Vec<u8> {
    let flags = u8::from(after.is_some()) | u8::from(look_back) << 1;
    let mut p = [&[PULL][..], &tag.0, &[flags]].concat();
    if let Some((src, id)) = after {
        p.extend_from_slice(&src.0);
        p.extend_from_slice(&id.0);
    }
    p.extend_from_slice(&cap.encode());
    p
}

/// `Stored` for message `id` of `src` in `tag`'s log.
pub(super) fn stored(tag: GroupTag, src: NodeId, id: MsgId) -> Vec<u8> {
    [&[STORED][..], &tag.0, &src.0, &id.0].concat()
}

fn refused(tag: GroupTag, reason: u8) -> Vec<u8> {
    [&[REFUSED][..], &tag.0, &[reason]].concat()
}

fn join_refused(tag: GroupTag, cap_version: u32, reason: u8) -> Vec<u8> {
    [
        &[JOIN_REFUSED][..],
        &tag.0,
        &cap_version.to_be_bytes(),
        &[reason],
    ]
    .concat()
}

fn join_ack(tag: GroupTag, cap_version: u32) -> Vec<u8> {
    [&[JOIN_ACK][..], &tag.0, &cap_version.to_be_bytes()].concat()
}

fn batch(tag: GroupTag, entries: &[MailboxEntry], more: bool) -> Result<Vec<u8>> {
    let count = u16::try_from(entries.len())?;
    let mut p = [
        &[BATCH][..],
        &tag.0,
        &[u8::from(more)],
        &count.to_be_bytes(),
    ]
    .concat();
    for e in entries {
        p.extend_from_slice(&e.src.0);
        p.extend_from_slice(&e.msg_id.0);
        p.extend_from_slice(&u16::try_from(e.payload.len())?.to_be_bytes());
        p.extend_from_slice(&e.payload);
    }
    Ok(p)
}

/// Queue unicast `payload` to `dest` in the step `env` is in; `false`:
/// it can't go now (no route, the next hop full). Anything else fails.
fn send(n: &mut NetNode, env: &mut RealEnv<'_>, dest: NodeId, payload: Vec<u8>) -> Result<bool> {
    let before = env.fx.admitted;
    match n.send_unicast(env, dest, payload) {
        Ok(_) => Ok(env.fx.admitted > before),
        // Refused before the message was recorded; a no-route refusal may
        // have queued a seqno request, kept with the step.
        Err(e) if e.downcast_ref::<SendRefused>().is_some() => Ok(false),
        Err(e) => Err(e),
    }
}

/// Only the group's authenticated admin may tag a stored mailbox payload as a
/// protected MLS commit (N22); a non-admin member sending `0x03` gets normal
/// eviction priority.
fn is_admin_commit(cap: Option<&Capability>, src: NodeId, payload: &[u8]) -> bool {
    cap.is_some_and(|c| Ed25519.node_id_of(&c.admin_pub) == src)
        && payload.first() == Some(&MLS_COMMIT)
}

/// Admin node id of served group `tag`, derived from its stored subscribe
/// capability.
fn group_admin(n: &NetNode, tag: GroupTag) -> Option<NodeId> {
    n.subs
        .get(&tag)
        .and_then(|s| s.cap.as_ref())
        .map(|c| Ed25519.node_id_of(&c.admin_pub))
}

/// Drop every served group whose admin has been revoked from the network
/// (spec/mailbox.md §3). Runs in the same step that applies a network
/// revocation (received over the mesh or issued locally on the origination
/// node) and on startup to reconcile persisted state.
pub(super) fn drop_revoked_admins(n: &mut NetNode, env: &mut RealEnv<'_>) -> Result<()> {
    let Some(mb) = env.mailbox else {
        return Ok(());
    };
    if n.net_revoked.is_empty() {
        return Ok(());
    }
    for &tag in &mb.served {
        if env.fx.mailbox.served.contains(&(tag, false)) {
            continue;
        }
        if group_admin(n, tag).is_some_and(|admin| n.net_revoked.contains_key(&admin)) {
            log!("mailbox: admin of {tag:?} is revoked from the network, dropping it and its log");
            n.unsubscribe(env, tag)?;
            env.fx.mailbox.served.push((tag, false));
        }
    }
    Ok(())
}

/// The mailbox's share of a step that took a message from a neighbor,
/// after the core ran it: drop each served group whose subscription a
/// revocation voided or whose admin was revoked from the network, then log
/// what was delivered for served groups and queue a `Stored` to each source.
/// One whose `Stored` can't go now keeps its entry, and the ack is counted
/// as unsent: the sender retries.
/// (Known edge: a log at its cap holding nothing but commits evicts the
/// new entry in the same write, after its `Stored` was queued.)
pub(super) fn in_step(n: &mut NetNode, env: &mut RealEnv<'_>) -> Result<()> {
    let Some(mb) = env.mailbox else {
        return Ok(());
    };
    if std::mem::take(&mut env.fx.mailbox.revoked) {
        for &tag in &mb.served {
            let voided = n
                .subs
                .get(&tag)
                .and_then(|s| s.cap.as_ref())
                .is_some_and(|c| n.is_revoked(tag, c, Right::Subscribe));
            if voided {
                log!("mailbox: revoked from {tag:?}, dropping it and its log");
                n.unsubscribe(env, tag)?;
                env.fx.mailbox.served.push((tag, false));
            }
        }
    }
    if !env.fx.net_revoked.is_empty() {
        drop_revoked_admins(n, env)?;
    }
    let now_s = (env.now() / SEC) as i64;
    let cap = GROUP_BYTES;
    for (tag, src, id, payload) in std::mem::take(&mut env.fx.mailbox.log) {
        if env.fx.mailbox.served.contains(&(tag, false)) {
            continue;
        }
        let commit = is_admin_commit(n.subs.get(&tag).and_then(|s| s.cap.as_ref()), src, &payload);
        env.fx.mailbox.bytes += 64 + payload.len() as u64;
        #[cfg(feature = "push")]
        env.fx.push_group_logged.push((tag, src));
        env.fx.writes.push(Box::new(move |t| {
            t.mailbox_store(&tag, &src, &id, &payload, commit, now_s, cap)
        }));
        if !send(n, env, src, stored(tag, src, id))? {
            env.fx.dropped.push("mailbox_stored_unsent");
        }
    }
    Ok(())
}

/// Decision produced by [`plan_mailbox_list_change`] for a changed mailbox list
/// (spec/mailbox.md §6).
#[derive(Debug, PartialEq, Eq)]
enum ListChangeAction {
    Clear,
    KeepRound { retrigger: bool },
    StartFresh { discarded: bool },
    NoPull,
}

fn plan_mailbox_list_change(
    old_mailboxes: &[NodeId],
    new_mailboxes: &[NodeId],
    in_flight_at: Option<usize>,
    pull_pending: bool,
    pulled_from: Option<NodeId>,
    is_admin: bool,
    is_subscribe: bool,
) -> ListChangeAction {
    if new_mailboxes.is_empty() {
        return ListChangeAction::Clear;
    }
    let mut round_discarded = false;
    if let Some(at) = in_flight_at {
        if old_mailboxes.get(at).copied() == new_mailboxes.first().copied() {
            return ListChangeAction::KeepRound {
                retrigger: is_subscribe && !is_admin,
            };
        }
        round_discarded = true;
    }
    let needs_pull = round_discarded
        || pull_pending
        || (!is_admin
            && (is_subscribe
                || old_mailboxes.is_empty()
                || new_mailboxes.first() != old_mailboxes.first()
                || pulled_from.is_some_and(|p| !new_mailboxes.contains(&p))));
    if needs_pull {
        ListChangeAction::StartFresh {
            discarded: round_discarded,
        }
    } else {
        ListChangeAction::NoPull
    }
}

impl<T: Transport> Daemon<T> {
    /// Count a request dropped outside a step.
    fn mailbox_dropped(&mut self, why: &str) {
        log!("mailbox: dropped ({why})");
        *self.engine.dropped.entry(why.to_owned()).or_default() += 1;
    }

    /// Whether this node serves `tag` as a mailbox.
    pub(super) fn serves(&self, tag: GroupTag) -> bool {
        self.engine
            .mailbox
            .as_ref()
            .is_some_and(|m| m.served.contains(&tag))
    }

    /// Run `f` in a mailbox step of its own and commit it, with `fx`'s
    /// additions; `false`: the core refused the step (rolled back), which
    /// is counted as `why` and dropped: the request it answered is the
    /// requester's to repeat.
    fn mailbox_step(
        &mut self,
        why: &'static str,
        f: impl FnOnce(&mut NetNode, &mut RealEnv<'_>) -> Result<()>,
    ) -> Result<bool> {
        match self.run_core(f) {
            Ok(((), fx)) => self.commit_step(fx, None).map(|()| true),
            Err(e) if e.downcast_ref::<RolledBack>().is_some() => {
                log!("mailbox: {e:#}");
                self.mailbox_dropped(why);
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Send `payload` to `to` by unicast, in a step of its own; one that
    /// can't go now is counted as `why`.
    fn mailbox_send(&mut self, to: NodeId, payload: Vec<u8>, why: &'static str) -> Result<()> {
        self.mailbox_step(why, |n, env| {
            if !send(n, env, to, payload)? {
                env.fx.dropped.push(why);
            }
            Ok(())
        })
        .map(|_| ())
    }

    /// The `Join` and `Pull` requests a committed step took.
    pub(super) fn mailbox_requests(&mut self, reqs: Vec<(NodeId, Request)>) -> Result<()> {
        for (src, r) in reqs {
            match r {
                Request::Join { tag, roots, cap } => self.on_join(src, tag, roots, cap)?,
                Request::Pull {
                    tag,
                    after,
                    look_back,
                    cap,
                } => self.on_pull(src, tag, after, look_back, cap)?,
                Request::Batch { tag, more, entries } => self.on_batch(src, tag, more, entries)?,
                Request::Refused { tag, .. } => {
                    if self.waits_on(tag, src).is_some() {
                        self.next_mailbox(tag, "mailbox_pull_refused")?;
                    } else {
                        self.mailbox_dropped("mailbox_refused_unexpected");
                    }
                }
            }
        }
        Ok(())
    }

    /// Mark every subscribed group with mailboxes as pending catch-up so live
    /// deliveries do not advance its cursor before a pull round finishes
    /// cleanly (spec/mailbox.md §6).
    pub(super) fn mark_pull_pending_all(&mut self) {
        for (&tag, s) in &self.engine.subs {
            if !s.mailboxes.is_empty() {
                self.engine.pull_pending.insert(tag);
            }
        }
    }

    /// Mark every subscribed group listing `node` as a mailbox as pending
    /// catch-up (spec/mailbox.md §6).
    pub(super) fn mark_pull_pending_for(&mut self, node: NodeId) {
        for (&tag, s) in &self.engine.subs {
            if s.mailboxes.contains(&node) {
                self.engine.pull_pending.insert(tag);
            }
        }
    }

    /// Mark every subscribed group listing `origin` as a mailbox as pending
    /// catch-up once no listed mailbox for that group remains routed
    /// (spec/mailbox.md §6).
    pub(super) fn mark_pull_pending_on_route_loss(&mut self, origin: NodeId) {
        for (&tag, s) in &self.engine.subs {
            if s.mailboxes.contains(&origin)
                && !s
                    .mailboxes
                    .iter()
                    .any(|&mb| self.engine.state.node.route(mb).is_some())
            {
                self.engine.pull_pending.insert(tag);
            }
        }
    }

    /// A link this node dials came up: its uplink returned (spec/mailbox.md
    /// §6). A round starts for each group subscribed with mailboxes; any
    /// group with a round already under way is marked to retrigger once it
    /// finishes.
    pub(super) fn pull_all(&mut self) -> Result<()> {
        self.mark_pull_pending_all();
        let tags: Vec<GroupTag> = self
            .engine
            .subs
            .iter()
            .filter(|(_, s)| !s.mailboxes.is_empty())
            .map(|(t, _)| *t)
            .collect();
        for tag in tags {
            self.pull_retries.clear(tag);
            if let Some(r) = self.pulls.get_mut(&tag) {
                r.retrigger = true;
            } else {
                self.pull_at(tag, 0, false)?;
            }
        }
        Ok(())
    }

    /// This node gained a route to `node`, having had none (spec/mailbox.md
    /// §6): a round starts for each group subscribed with `node` among its
    /// mailboxes; any group with a round already under way is marked to
    /// retrigger once it finishes.
    pub(super) fn pull_from(&mut self, node: NodeId) -> Result<()> {
        self.mark_pull_pending_for(node);
        let tags: Vec<GroupTag> = self
            .engine
            .subs
            .iter()
            .filter(|(_, s)| s.mailboxes.contains(&node))
            .map(|(t, _)| *t)
            .collect();
        for tag in tags {
            self.pull_retries.clear(tag);
            if let Some(r) = self.pulls.get_mut(&tag) {
                r.retrigger = true;
            } else {
                self.pull_at(tag, 0, false)?;
            }
        }
        Ok(())
    }

    /// A non-admin application subscribed (or re-subscribed, e.g. on Welcome
    /// or rejoin) to `tag` with mailboxes (spec/mailbox.md §6): start a round
    /// immediately, or mark an active round to retrigger once it finishes.
    pub(super) fn pull_group(&mut self, tag: GroupTag) -> Result<()> {
        if self
            .engine
            .subs
            .get(&tag)
            .is_some_and(|s| !s.mailboxes.is_empty())
        {
            self.engine.pull_pending.insert(tag);
            self.pull_retries.clear(tag);
            if let Some(r) = self.pulls.get_mut(&tag) {
                r.retrigger = true;
            } else {
                self.pull_at(tag, 0, false)?;
            }
        }
        Ok(())
    }

    /// Apply the spec/mailbox.md §6 pull-round update rules after `SetMailboxes`
    /// or a repeat `Subscribe` changed `tag`'s mailbox list.
    pub(super) fn on_mailboxes_changed(
        &mut self,
        tag: GroupTag,
        old_mailboxes: &[NodeId],
        new_mailboxes: &[NodeId],
        pulled_from: Option<NodeId>,
        is_admin: bool,
        is_subscribe: bool,
    ) -> Result<()> {
        let in_flight_at = self.pulls.get(&tag).map(|r| r.at);
        let pull_pending = self.engine.pull_pending.contains(&tag);
        match plan_mailbox_list_change(
            old_mailboxes,
            new_mailboxes,
            in_flight_at,
            pull_pending,
            pulled_from,
            is_admin,
            is_subscribe,
        ) {
            ListChangeAction::Clear => {
                self.pulls.remove(&tag);
                self.pull_retries.clear(tag);
                self.engine.pull_pending.remove(&tag);
            }
            ListChangeAction::KeepRound { retrigger } => {
                self.pull_retries.clear(tag);
                if let Some(r) = self.pulls.get_mut(&tag) {
                    r.at = 0;
                    if retrigger {
                        self.engine.pull_pending.insert(tag);
                        r.retrigger = true;
                    }
                }
            }
            ListChangeAction::StartFresh { discarded } => {
                if discarded {
                    self.pulls.remove(&tag);
                }
                self.pull_group(tag)?;
            }
            ListChangeAction::NoPull => {}
        }
        Ok(())
    }

    /// The place in `tag`'s list of the mailbox its round waits on, if
    /// that is `src`.
    fn waits_on(&self, tag: GroupTag, src: NodeId) -> Option<usize> {
        let r = self.pulls.get(&tag)?;
        let s = self.engine.subs.get(&tag)?;
        (s.mailboxes.get(r.at) == Some(&src)).then_some(r.at)
    }

    /// `tag`'s round moves on from the mailbox it waited on (counted as
    /// `why`).
    fn next_mailbox(&mut self, tag: GroupTag, why: &str) -> Result<()> {
        let Some(r) = self.pulls.get(&tag) else {
            return Ok(());
        };
        let at = r.at + 1;
        let retrigger = r.retrigger;
        self.mailbox_dropped(why);
        self.pull_at(tag, at, retrigger)
    }

    /// When the first round under way runs out of time or the next failed-round
    /// retry is due ([`Daemon::pull_deadlines`]).
    pub(super) fn next_pull_deadline(&self) -> Option<mesh_core::Time> {
        self.pulls
            .values()
            .map(|r| r.deadline)
            .chain(self.pull_retries.next_deadline())
            .min()
    }

    /// Rounds whose mailbox didn't answer in time move on, and due bounded
    /// retries for failed pull rounds fire.
    pub(super) fn pull_deadlines(&mut self) -> Result<()> {
        let now = super::now_us();
        let late: Vec<GroupTag> = self
            .pulls
            .iter()
            .filter(|(_, r)| r.deadline <= now)
            .map(|(t, _)| *t)
            .collect();
        for tag in late {
            self.next_mailbox(tag, "mailbox_pull_unanswered")?;
        }
        for tag in self.pull_retries.take_due(now) {
            if !self.pulls.contains_key(&tag)
                && self.engine.pull_pending.contains(&tag)
                && self
                    .engine
                    .subs
                    .get(&tag)
                    .is_some_and(|s| !s.mailboxes.is_empty())
            {
                self.pull_at(tag, 0, false)?;
            } else if !self.pulls.contains_key(&tag) {
                self.pull_retries.clear(tag);
            }
        }
        Ok(())
    }

    /// Pull `tag` from the mailbox at `at` in its list, after the cursor,
    /// or, if that `Pull` can't go now, from the next; past the last, if
    /// `retrigger` is set, start one fresh pass from index 0, else end the
    /// round and schedule a bounded retry while `pull_pending` remains set.
    /// *Look back* is set for a mailbox other than the one that last answered.
    fn pull_at(&mut self, tag: GroupTag, mut at: usize, mut retrigger: bool) -> Result<()> {
        self.pulls.remove(&tag);
        let core = &self.cfg.core;
        let wait =
            (core.unicast_ttl_s.unwrap_or(core.msg_ttl_s) + core.expiry_slack_s) as u64 * SEC;
        loop {
            let Some(s) = self.engine.subs.get(&tag) else {
                self.pull_retries.clear(tag);
                return Ok(());
            };
            let Some(&mb) = s.mailboxes.get(at) else {
                if retrigger && !s.mailboxes.is_empty() {
                    at = 0;
                    retrigger = false;
                    continue;
                }
                if !s.mailboxes.is_empty() && self.engine.pull_pending.contains(&tag) {
                    if let Some((attempt, delay_s)) =
                        self.pull_retries.schedule(tag, super::now_us())
                    {
                        log!("mailbox: scheduling pull retry {attempt} for {tag:?} in {delay_s}s");
                    }
                } else {
                    self.pull_retries.clear(tag);
                }
                return Ok(());
            };
            // Only while the application's inbox is under its bound.
            if !self.engine.inbox.has_room(
                &s.app,
                self.cfg.max_inbox_bytes,
                self.cfg.max_inbox_rows,
            ) {
                self.mailbox_dropped("mailbox_pull_inbox_full");
                self.pull_retries.clear(tag);
                return Ok(());
            }
            let Some(cap) = self
                .engine
                .state
                .node
                .subs
                .get(&tag)
                .and_then(|s| s.cap.clone())
            else {
                self.pull_retries.clear(tag);
                return Ok(());
            };
            let cursor = s.cursor;
            let look_back = cursor.is_some() && s.pulled_from != Some(mb);
            let payload = pull(tag, cursor, look_back, &cap);
            let mut sent = false;
            let committed = self.mailbox_step("mailbox_pull_unsent", |n, env| {
                sent = send(n, env, mb, payload)?;
                if !sent {
                    env.fx.dropped.push("mailbox_pull_unsent");
                }
                Ok(())
            })?;
            if committed && sent {
                log!("mailbox: pulling {tag:?} from {mb:?} (look back {look_back})");
                self.pulls.insert(
                    tag,
                    Round {
                        at,
                        deadline: super::now_us() + wait,
                        retrigger,
                        // A look back is served the cursor's message again,
                        // so its `Batch` may end there and still be progress.
                        last_cursor: if look_back { None } else { cursor },
                    },
                );
                return Ok(());
            }
            at += 1;
        }
    }

    /// A `Batch` (spec/mailbox.md §6): taken only from the mailbox `tag`'s
    /// round waits on. Its entries go into the subscribing application's
    /// inbox in one step (one the inbox holds is ignored there), which
    /// also moves the cursor and records the mailbox as the one that last
    /// answered. On *more*, the round pulls again while the inbox is under
    /// its bound; on completion, if another trigger fired while the round
    /// was in flight, a fresh round starts from the first mailbox; else the
    /// group is caught up and the round ends.
    fn on_batch(
        &mut self,
        src: NodeId,
        tag: GroupTag,
        more: bool,
        entries: Vec<MailboxEntry>,
    ) -> Result<()> {
        let Some(at) = self.waits_on(tag, src) else {
            self.mailbox_dropped("mailbox_batch_unexpected");
            return Ok(());
        };
        let round = &self.pulls[&tag];
        let retrigger = round.retrigger;
        let prev_cursor = round.last_cursor;
        let app = self.engine.subs[&tag].app.clone();
        let me = self.engine.state.node.id;
        // Long expired where sent: keep an acknowledged entry until the next sweep.
        let expires = super::now_us();
        let mut deliveries = entries
            .into_iter()
            .map(|e| Delivered::pulled(app.clone(), tag, src, e, expires))
            .collect();
        let (last, full) = fit_batch(
            &self.engine.inbox,
            &mut deliveries,
            me,
            self.cfg.max_inbox_bytes,
            self.cfg.max_inbox_rows,
        );
        if full {
            self.mailbox_dropped("mailbox_pull_inbox_full");
            if last.is_none() {
                // No progress. Preserve both the cursor and its mailbox so
                // a retry after switching mailboxes still requests look-back.
                self.pulls.remove(&tag);
                self.pull_retries.clear(tag);
                return Ok(());
            }
        }
        let committed = self.mailbox_step("mailbox_batch_refused", move |_, env| {
            env.fx.deliveries = deliveries;
            env.fx.mailbox.pulled = Some((tag, src, last));
            Ok(())
        })?;
        if committed && !full && !more {
            if retrigger {
                return self.pull_at(tag, 0, false);
            }
            self.engine.pull_pending.remove(&tag);
            self.pulls.remove(&tag);
            self.pull_retries.clear(tag);
            return Ok(());
        }
        // A round whose step was refused or hit the inbox bound ends: the
        // next resumes from the cursor.
        if !(committed && !full && more) {
            self.pulls.remove(&tag);
            self.pull_retries.clear(tag);
            return Ok(());
        }
        if advanced(prev_cursor, last) {
            self.pull_at(tag, at, retrigger)
        } else {
            self.mailbox_dropped("mailbox_pull_loop");
            self.pulls.remove(&tag);
            // Fail over to the next mailbox; keep `pull_pending` set until
            // a mailbox completes catch-up cleanly (`more = false`), matching
            // `next_mailbox` on refusal or timeout.
            self.pull_at(tag, at + 1, retrigger)
        }
    }

    /// A `Join` (spec/mailbox.md §3): the capability must be for `tag`,
    /// held by this node, for the subscribe right, signed by the group's
    /// admin, which must be its source, not revoked from the network, and
    /// not revoked from the group as far as this node knows. A new group
    /// also needs room for its reservation.
    fn on_join(
        &mut self,
        src: NodeId,
        tag: GroupTag,
        roots: Vec<NodeId>,
        cap: Capability,
    ) -> Result<()> {
        let Some(mb) = &self.engine.mailbox else {
            bail!("a mailbox Join with the mailbox off");
        };
        let already_served = mb.served.contains(&tag);
        if self.engine.state.node.net_revoked.contains_key(&src) {
            self.mailbox_dropped("mailbox_join_revoked");
            return Ok(());
        }
        let me = self.engine.state.node.id;
        if !cap.valid_with(&Ed25519, tag, me, Right::Subscribe)
            || Ed25519.node_id_of(&cap.admin_pub) != src
            || self
                .engine
                .state
                .node
                .is_revoked(tag, &cap, Right::Subscribe)
        {
            self.mailbox_dropped("mailbox_join_unauthorized");
            return Ok(());
        }
        // A repeat replaces the capability and roots. A new group is
        // charged its full cap, whatever it holds: decided here, on the
        // groups committed steps left, so two Joins can't both take the
        // last room.
        if !already_served {
            let Some(mb) = &self.engine.mailbox else {
                bail!("a mailbox Join with the mailbox off");
            };
            if (mb.served.len() as u64 + 1) * GROUP_BYTES > mb.total {
                self.mailbox_send(
                    src,
                    join_refused(tag, cap.version, FULL),
                    "mailbox_refused_unsent",
                )?;
                // Older rc6 admins only recognize 0x14 Refused(full) and always
                // issue version 1 capabilities (spec/mailbox.md §3).
                if cap.version == 1 {
                    self.mailbox_send(src, refused(tag, FULL), "mailbox_refused_unsent")?;
                }
                return Ok(());
            }
        }
        let cap_version = cap.version;
        if self.serve(tag, roots, cap)? {
            self.mailbox_send(src, join_ack(tag, cap_version), "mailbox_join_ack_unsent")?;
        }
        Ok(())
    }

    /// Serve `tag`: subscribe toward `roots` with `cap`, and start
    /// storing. One group, one subscriber: a group an application on this
    /// node subscribed to is not served (counted). Returns `true` when the
    /// step committed.
    fn serve(&mut self, tag: GroupTag, roots: Vec<NodeId>, cap: Capability) -> Result<bool> {
        if self.engine.subs.contains_key(&tag) {
            self.mailbox_dropped("mailbox_join_app_subscribed");
            return Ok(false);
        }
        self.mailbox_step("mailbox_join_refused", |n, env| {
            n.subscribe(env, tag, roots, Some(cap))?;
            // After the subscription's row, which it refers to.
            env.fx.writes.push(Box::new(move |t| t.mailbox_serve(&tag)));
            env.fx.mailbox.served.push((tag, true));
            Ok(())
        })
    }

    /// A `Pull` (spec/mailbox.md §6): the capability must be for `tag`,
    /// held by the source, for the subscribe right and signed by the
    /// group's admin (else `Refused`, not authorized); the group must be
    /// served (else `Refused`, not served), and the capability not
    /// revoked, as far as this node, on the group's tree, knows (else not
    /// authorized). The `Batch` is read on the store.
    fn on_pull(
        &mut self,
        src: NodeId,
        tag: GroupTag,
        after: Option<(NodeId, MsgId)>,
        look_back: bool,
        cap: Capability,
    ) -> Result<()> {
        let node = &self.engine.state.node;
        let reason = if node.net_revoked.contains_key(&src)
            || !cap.valid_with(&Ed25519, tag, src, Right::Subscribe)
        {
            Some(NOT_AUTHORIZED)
        } else if !self.serves(tag) {
            Some(NOT_SERVED)
        } else if node.is_revoked(tag, &cap, Right::Subscribe)
            || node
                .net_revoked
                .contains_key(&Ed25519.node_id_of(&cap.admin_pub))
        {
            Some(NOT_AUTHORIZED)
        } else {
            None
        };
        if let Some(r) = reason {
            return self.mailbox_send(src, refused(tag, r), "mailbox_refused_unsent");
        }
        if self.inflight_mailbox_reads >= MAX_INFLIGHT_MAILBOX_READS {
            self.mailbox_dropped("mailbox_pull_busy");
            return Ok(());
        }
        self.inflight_mailbox_reads += 1;
        let tx = self.events.clone();
        if let Err(e) = self.engine.read(move |s: &mut crate::store::Store| {
            let payload = s
                .mailbox_batch(
                    tag,
                    after,
                    look_back.then_some(LOOK_BACK_S),
                    MAX_UNICAST - BATCH_HEAD,
                    ENTRY_HEAD,
                )
                .and_then(|(entries, more)| batch(tag, &entries, more))
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Mailbox(Answer::Batch { to: src, payload }));
        }) {
            self.inflight_mailbox_reads = self.inflight_mailbox_reads.saturating_sub(1);
            return Err(e);
        }
        Ok(())
    }

    /// What the store read for a request: carry it out. A failed read is
    /// fatal, as a failed commit is.
    pub(super) fn on_mailbox_answer(&mut self, a: Answer) -> Result<()> {
        match a {
            Answer::Batch { to, payload } => {
                self.inflight_mailbox_reads = self.inflight_mailbox_reads.saturating_sub(1);
                let payload = payload.map_err(|e| anyhow!("reading a mailbox log: {e}"))?;
                self.mailbox_send(to, payload, "mailbox_batch_unsent")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap() -> Capability {
        let k = identity::NodeKey::generate();
        Capability::issue_with(
            &crate::crypto::KeySigner(&k),
            1,
            NodeId([1; 16]),
            Right::Subscribe,
            1,
        )
    }

    /// The two requests a mailbox handles, at their exact lengths and with
    /// no reserved bit; anything else is ignored.
    #[test]
    fn join_and_pull_parse_exactly() {
        let c = cap();
        let tag = GroupTag([7; 16]);
        let join = [&[JOIN][..], &tag.0, &[2], &[3; 32], &c.encode()].concat();
        assert_eq!(
            parse(&join),
            Some(Request::Join {
                tag,
                roots: vec![NodeId([3; 16]); 2],
                cap: c.clone()
            })
        );
        assert_eq!(parse(&join[..join.len() - 1]), None);
        let no_roots = [&[JOIN][..], &tag.0, &[0], &c.encode()].concat();
        assert_eq!(parse(&no_roots), None);
        let k = MAX_ROOTS + 1;
        let too_many = [
            &[JOIN][..],
            &tag.0,
            &[k as u8],
            &vec![3; 16 * k],
            &c.encode(),
        ]
        .concat();
        assert_eq!(parse(&too_many), None, "more than MAX_ROOTS roots");
        let pull =
            |flags: u8, after: &[u8]| [&[PULL][..], &tag.0, &[flags], after, &c.encode()].concat();
        assert_eq!(
            parse(&pull(0, &[])),
            Some(Request::Pull {
                tag,
                after: None,
                look_back: false,
                cap: c.clone()
            })
        );
        let after = [&[4; 16][..], &[5; 8]].concat();
        assert_eq!(
            parse(&pull(3, &after)),
            Some(Request::Pull {
                tag,
                after: Some((NodeId([4; 16]), MsgId([5; 8]))),
                look_back: true,
                cap: c.clone()
            })
        );
        assert_eq!(parse(&pull(1, &[])), None, "after flagged, absent");
        assert_eq!(parse(&pull(0, &after)), None, "after present, not flagged");
        assert_eq!(parse(&pull(4, &[])), None, "a reserved bit");
        for t in [BATCH, STORED, REFUSED, JOIN_REFUSED, JOIN_ACK, 0x1f] {
            assert_eq!(parse(&[t; 200]), None);
        }
    }

    /// A member reads back the `Batch` and `Refused` a mailbox makes, at
    /// their exact lengths; its `Pull` is the one a mailbox reads.
    #[test]
    fn a_member_reads_batch_and_refused_and_makes_pull() {
        let tag = GroupTag([9; 16]);
        let e = |i: u8, len: usize| MailboxEntry {
            src: NodeId([i; 16]),
            msg_id: MsgId([i; 8]),
            payload: vec![i; len],
        };
        let entries = vec![e(1, 3), e(2, 0), e(3, 5)];
        let b = batch(tag, &entries, true).unwrap();
        assert_eq!(
            parse(&b),
            Some(Request::Batch {
                tag,
                more: true,
                entries: entries.clone()
            })
        );
        assert_eq!(parse(&b[..b.len() - 1]), None, "an entry cut short");
        assert_eq!(parse(&[&b[..], &[0]].concat()), None, "bytes left over");
        let mut flagged = b.clone();
        flagged[17] = 2;
        assert_eq!(parse(&flagged), None, "a reserved bit");
        let empty = batch(tag, &[], false).unwrap();
        assert_eq!(
            parse(&empty),
            Some(Request::Batch {
                tag,
                more: false,
                entries: vec![]
            })
        );
        let r = refused(tag, NOT_SERVED);
        assert_eq!(r.len(), REFUSED_LEN);
        assert_eq!(
            parse(&r),
            Some(Request::Refused {
                tag,
                reason: NOT_SERVED
            })
        );
        assert_eq!(parse(&r[..17]), None);
        let c = cap();
        let after = Some((NodeId([4; 16]), MsgId([5; 8])));
        for (after, look_back) in [(None, false), (after, true), (after, false)] {
            assert_eq!(
                parse(&pull(tag, after, look_back, &c)),
                Some(Request::Pull {
                    tag,
                    after,
                    look_back,
                    cap: c.clone()
                })
            );
        }
    }

    #[test]
    fn a_limited_batch_keeps_the_cursor_before_the_first_unaccepted_entry() {
        let me = NodeId([1; 16]);
        let sender = NodeId([2; 16]);
        let mailbox = NodeId([3; 16]);
        let tag = GroupTag([4; 16]);
        let delivery = |src, id| {
            let entry = MailboxEntry {
                src,
                msg_id: MsgId([id; 8]),
                payload: vec![42],
            };
            Delivered::pulled("chat".to_owned(), tag, mailbox, entry, 0)
        };
        let inbox = Inbox::default();
        let mut batch = vec![
            delivery(sender, 1),
            delivery(sender, 1),
            delivery(me, 2),
            delivery(sender, 3),
        ];
        assert_eq!(
            fit_batch(&inbox, &mut batch, me, 1024, 1),
            (Some((me, MsgId([2; 8]))), true)
        );
        // The store deduplicates the repeated message id.
        assert_eq!(batch.len(), 2);
        assert!(
            batch
                .iter()
                .all(|d| (d.src, d.id) == (sender, MsgId([1; 8])))
        );

        let mut retry = vec![delivery(sender, 3)];
        assert_eq!(fit_batch(&inbox, &mut retry, me, 1024, 0), (None, true));
        assert!(retry.is_empty());
        let mut retry = vec![delivery(sender, 3)];
        assert_eq!(
            fit_batch(&inbox, &mut retry, me, 1024, 1),
            (Some((sender, MsgId([3; 8]))), false)
        );
        assert_eq!(retry.len(), 1);
    }

    /// A `Batch` is its header and its entries, each source, id, length
    /// and payload.
    #[test]
    fn batch_layout() {
        let e = MailboxEntry {
            src: NodeId([1; 16]),
            msg_id: MsgId([2; 8]),
            payload: b"abc".to_vec(),
        };
        let b = batch(GroupTag([9; 16]), &[e], true).unwrap();
        assert_eq!(b.len(), BATCH_HEAD + ENTRY_HEAD + 3);
        assert_eq!(&b[..1], &[BATCH]);
        assert_eq!(&b[17..20], &[1, 0, 1]);
        assert_eq!(&b[20..36], &[1; 16]);
        assert_eq!(&b[44..46], &[0, 3]);
        assert_eq!(&b[46..], b"abc");
        // The largest group payload fits a Batch alone, within the
        // minimum unicast.
        assert_eq!(
            BATCH_HEAD + ENTRY_HEAD + super::super::MAX_GROUP_PAYLOAD,
            MAX_UNICAST
        );
        assert_eq!(
            stored(GroupTag([1; 16]), NodeId([2; 16]), MsgId([3; 8])).len(),
            STORED_LEN
        );
        let jr = join_refused(GroupTag([1; 16]), 7, FULL);
        assert_eq!(jr.len(), JOIN_REFUSED_LEN);
        assert_eq!(jr[0], JOIN_REFUSED);
        assert_eq!(&jr[1..17], &[1; 16]);
        assert_eq!(&jr[17..21], &7u32.to_be_bytes());
        assert_eq!(jr[21], FULL);
        let ja = join_ack(GroupTag([1; 16]), 7);
        assert_eq!(ja.len(), JOIN_ACK_LEN);
        assert_eq!(ja[0], JOIN_ACK);
        assert_eq!(&ja[1..17], &[1; 16]);
        assert_eq!(&ja[17..21], &7u32.to_be_bytes());
    }

    #[test]
    fn plan_mailbox_list_change_covers_all_pull_round_transitions() {
        let m1 = NodeId([1; 16]);
        let m2 = NodeId([2; 16]);
        let m3 = NodeId([3; 16]);

        // Clearing to empty always discards rounds and clears pull_pending.
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[], Some(0), true, Some(m1), false, false),
            ListChangeAction::Clear
        );

        // Adding or removing a secondary mailbox behind an unchanged primary sends
        // zero Pulls on a caught-up non-admin (preventing LoRa thundering herd).
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[m1, m2], None, false, Some(m1), false, false),
            ListChangeAction::NoPull
        );
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m1], None, false, Some(m1), false, false),
            ListChangeAction::NoPull
        );

        // Removing the mailbox in `pulled_from` (even if secondary) triggers catch-up.
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m1], None, false, Some(m2), false, false),
            ListChangeAction::StartFresh { discarded: false }
        );

        // Primary change or 0 -> 1 on non-admin triggers catch-up.
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[m2, m1], None, false, Some(m1), false, false),
            ListChangeAction::StartFresh { discarded: false }
        );
        assert_eq!(
            plan_mailbox_list_change(&[], &[m1], None, false, None, false, false),
            ListChangeAction::StartFresh { discarded: false }
        );

        // In-flight round waiting on `m` kept at index 0 when `m == new[0]`;
        // discarded and restarted when `m != new[0]`.
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m2, m1], Some(1), true, Some(m1), false, false),
            ListChangeAction::KeepRound { retrigger: false }
        );
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m1, m3], Some(0), true, Some(m1), false, false),
            ListChangeAction::KeepRound { retrigger: false }
        );
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m2, m1], Some(0), true, Some(m1), false, false),
            ListChangeAction::StartFresh { discarded: true }
        );

        // Repeat Subscribe on non-admin keeps an aligned round with retrigger=true
        // or starts fresh when no round is in flight.
        assert_eq!(
            plan_mailbox_list_change(&[m1, m2], &[m1, m3], Some(0), true, Some(m1), false, true),
            ListChangeAction::KeepRound { retrigger: true }
        );
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[m1, m2], None, false, Some(m1), false, true),
            ListChangeAction::StartFresh { discarded: false }
        );

        // Admin: caught-up change does not race Join (NoPull), while an admin
        // with pull_pending set (e.g. after route loss to dead mailbox) unwedges!
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[m2], None, false, Some(m1), true, false),
            ListChangeAction::NoPull
        );
        assert_eq!(
            plan_mailbox_list_change(&[m1], &[m2], None, true, Some(m1), true, false),
            ListChangeAction::StartFresh { discarded: false }
        );
    }

    #[test]
    fn a_batch_with_more_must_move_the_cursor() {
        let m1 = (NodeId([1; 16]), MsgId([1; 8]));
        let m2 = (NodeId([1; 16]), MsgId([2; 8]));

        // Empty `Batch { more: true, entries: [] }`: no progress.
        assert!(!advanced(None, None));
        assert!(!advanced(Some(m1), None));
        // It ends where the `Pull` started: no progress.
        assert!(!advanced(Some(m1), Some(m1)));
        // A first pull's batch, and one that ends past the cursor: progress,
        // whatever the inbox already holds of it.
        assert!(advanced(None, Some(m1)));
        assert!(advanced(Some(m1), Some(m2)));
    }

    #[test]
    fn only_authenticated_admin_commit_payloads_get_commit_priority() {
        let admin_key = identity::NodeKey::from_secret([7; 32]);
        let member_key = identity::NodeKey::from_secret([8; 32]);
        let admin_id = NodeId(admin_key.node_id());
        let member_id = NodeId(member_key.node_id());
        let cap = Capability::issue_with(
            &crate::crypto::KeySigner(&admin_key),
            1,
            member_id,
            Right::Subscribe,
            1,
        );

        assert!(is_admin_commit(Some(&cap), admin_id, &[MLS_COMMIT, 1, 2]));
        assert!(!is_admin_commit(Some(&cap), member_id, &[MLS_COMMIT, 1, 2]));
        assert!(!is_admin_commit(Some(&cap), admin_id, &[0x04, 1, 2]));
        assert!(!is_admin_commit(Some(&cap), admin_id, &[]));
        assert!(!is_admin_commit(None, admin_id, &[MLS_COMMIT, 1, 2]));
    }

    #[test]
    fn pull_retries_backs_off_to_cap_and_clears_cleanly() {
        let mut retries = PullRetries::default();
        let t1 = GroupTag([1; 16]);
        let t2 = GroupTag([2; 16]);
        let mut now = 100 * SEC;

        assert_eq!(retries.next_deadline(), None);
        assert!(retries.take_due(now).is_empty());

        // Failure streak advances through 5s -> 15s -> 60s -> stop.
        for (i, &want_s) in PULL_RETRY_BACKOFFS_S.iter().enumerate() {
            let attempt = (i + 1) as u8;
            assert_eq!(retries.schedule(t1, now), Some((attempt, want_s)));
            let expected_at = now + want_s * SEC;
            assert_eq!(retries.next_deadline(), Some(expected_at));
            assert!(retries.take_due(expected_at - 1).is_empty());

            // Firing clears `at` (no tight loop while retry is in flight)
            // while preserving `attempts` so the next failure advances.
            assert_eq!(retries.take_due(expected_at), vec![t1]);
            assert_eq!(retries.next_deadline(), None);
            assert!(retries.take_due(expected_at + 100 * SEC).is_empty());
            now = expected_at;
        }
        // Cap reached: stops scheduling and drops the entry.
        assert_eq!(retries.schedule(t1, now), None);
        assert_eq!(retries.next_deadline(), None);
        assert!(retries.entries.is_empty());

        // `clear` (on Batch completion, Unsubscribe, or fresh external trigger)
        // cancels any pending timer and resets attempts back to 0.
        assert_eq!(
            retries.schedule(t1, now),
            Some((1, PULL_RETRY_BACKOFFS_S[0]))
        );
        assert_eq!(
            retries.schedule(t2, now + SEC),
            Some((1, PULL_RETRY_BACKOFFS_S[0]))
        );
        assert_eq!(
            retries.next_deadline(),
            Some(now + PULL_RETRY_BACKOFFS_S[0] * SEC)
        );
        retries.clear(t1);
        assert_eq!(
            retries.next_deadline(),
            Some(now + SEC + PULL_RETRY_BACKOFFS_S[0] * SEC)
        );
        // After clear, t1 starts back at attempt 1 (5s), not attempt 2.
        assert_eq!(
            retries.schedule(t1, now + 2 * SEC),
            Some((1, PULL_RETRY_BACKOFFS_S[0]))
        );
    }
}
