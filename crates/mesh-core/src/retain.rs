//! What a node keeps and what it owes, kept apart:
//!
//! - **Retained copies** ([`Retained`], keyed by [`MsgKey`]): the replay
//!   cache's copy of a message this node forwarded.
//! - **Obligations** ([`Obligation`] → [`Owed`]): who is owed what: a
//!   catch-up cursor for a branch that missed messages.
//!
//! The replay cache is the one recovery window, in both directions. A
//! branch that missed messages is replayed what it missed (from its
//! catch-up cursor), a new branch the whole window, and so is a new
//! upstream after a reroute: what a node forwarded off the preferred
//! root's tree (a backup root's side, or a partition's fallback) reaches
//! that tree when the partition heals. The cache is always there; its
//! only bound is `replay_bytes`. A replay copy leaves when its message
//! expires or, oldest first, under `replay_bytes`, counted; nothing else
//! evicts it. With `replay_bytes` 0 nothing is cached, so nothing is
//! replayed.
//!
//! Invariant ([`Retention::check`]): the derived index agrees with the
//! rows, and no copy outlives every reason to keep it. A copy is only ever
//! removed with an outcome: a [`Release`] handed to the driver
//! ([`crate::Env::released`]) and a counted metric.
//!
//! What is in transmission is the driver's (its scheduler), not this
//! module's.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};

use crate::change::{Change, ChangeLog, RowKey};
use crate::config::Time;
use crate::ids::{GroupTag, MsgKey, NodeId};
use crate::msg::NetMessage;
use crate::node::Env;

/// A neighbor, by node id: what is owed to it is owed over whichever path
/// reaches it ([`crate::NetNode::path_to`]).
pub type Branch = NodeId;

/// The replay cache's copy of a group message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ReplayCopy {
    /// Cache order (oldest evicted first).
    pub seq: u64,
    pub tag: GroupTag,
    /// When it was cached.
    pub at: Time,
    /// The branch it came from (never replayed back there).
    pub from: Option<Branch>,
    /// Encoded length, counted against `replay_bytes`.
    pub len: usize,
}

/// Every copy this node keeps of one message.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Retained {
    /// When the message expires here (the node's clock, [`Env::now`]):
    /// fixed when the entry is created, from the age the message had then.
    /// Every copy is restamped from it when it is taken out
    /// ([`NetMessage::stamp`], [`restamp`]).
    pub expires: Time,
    /// The message in the form this node forwards it. Present while the
    /// replay copy needs it. Its age is not kept (always 0): it is
    /// restamped from `expires` when taken out.
    pub fwd: Option<NetMessage>,
    /// The replay cache's copy (uses `fwd`).
    pub replay: Option<ReplayCopy>,
}

impl Retained {
    fn is_empty(&self) -> bool {
        self.fwd.is_none() && self.replay.is_none()
    }
}

/// Why something is owed, and to whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Obligation {
    /// The branch missed group messages (a hop to it failed): when heard
    /// again it gets revocations and a replay from the cursor. Heard with
    /// no live branch left, the cursor just ends: a rejoin is a new branch.
    CatchUp(Branch),
}

/// The state of an obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Owed {
    /// Catch-up cursor: replay what was cached at or after this time.
    Since(Time),
}

/// Why a copy went (or, for `Quota` on admission, never entered).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// The message expired (protocol rule).
    Expired,
    /// Evicted (or not admitted) under `replay_bytes`.
    Quota,
}

/// The outcome of one retained copy: every removal yields exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release {
    pub key: MsgKey,
    pub cause: Cause,
}

/// Derived ordering and byte totals (rebuilt from the rows by
/// [`Retention::from_rows`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
struct Index {
    replay: BTreeMap<u64, MsgKey>,
    replay_used: usize,
    next_seq: u64,
}

/// Retained copies and obligations of one node.
#[derive(Clone, Debug, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Retention {
    msgs: BTreeMap<MsgKey, Retained>,
    owed: BTreeMap<Obligation, Owed>,
    index: Index,
}

fn release(env: &mut impl Env, key: MsgKey, cause: Cause) {
    env.released(Release { key, cause });
}

impl Retention {
    /// Retained copies, by message.
    pub fn msgs(&self) -> &BTreeMap<MsgKey, Retained> {
        &self.msgs
    }

    /// Obligations.
    pub fn owed(&self) -> &BTreeMap<Obligation, Owed> {
        &self.owed
    }

    /// Bytes in the replay cache (bounded by `replay_bytes`).
    pub fn replay_bytes(&self) -> usize {
        self.index.replay_used
    }

    /// Branches waiting to be heard again for a catch-up.
    pub fn catch_ups(&self) -> usize {
        self.owed
            .keys()
            .filter(|o| matches!(o, Obligation::CatchUp(_)))
            .count()
    }

    /// Rebuild from persisted rows (as the change log writes them).
    pub fn from_rows(
        msgs: BTreeMap<MsgKey, Retained>,
        owed: BTreeMap<Obligation, Owed>,
    ) -> Result<Self> {
        let mut index = Index::default();
        let mut max_seq = None::<u64>;
        for (k, r) in &msgs {
            if let Some(c) = &r.replay {
                ensure!(
                    index.replay.insert(c.seq, *k).is_none(),
                    "duplicate replay seq"
                );
                index.replay_used += c.len;
                max_seq = max_seq.max(Some(c.seq));
            }
        }
        index.next_seq = max_seq.map_or(0, |s| s + 1);
        let r = Self { msgs, owed, index };
        r.check()?;
        Ok(r)
    }

    /// Put back the given rows (the committed values of every row a
    /// rolled-back step changed), keeping the derived index in step: each
    /// touched row's contribution is taken out as it stands and the
    /// committed one put in. Costs what the rows do, not what the node
    /// holds. Rows the step did not touch are left alone, so they must be
    /// consistent with these (which the caller's committed state is).
    pub(crate) fn revert(
        &mut self,
        msgs: BTreeMap<MsgKey, Option<Retained>>,
        owed: BTreeMap<Obligation, Option<Owed>>,
    ) {
        let ix = &mut self.index;
        // Out: what the touched rows contribute now.
        for k in msgs.keys() {
            if let Some(c) = self.msgs.get(k).and_then(|r| r.replay.as_ref()) {
                ix.replay.remove(&c.seq);
                ix.replay_used -= c.len;
            }
        }
        // The rows themselves.
        for (k, r) in &msgs {
            match r {
                Some(r) => {
                    self.msgs.insert(*k, r.clone());
                }
                None => {
                    self.msgs.remove(k);
                }
            }
        }
        for (o, s) in &owed {
            match s {
                Some(s) => {
                    self.owed.insert(*o, *s);
                }
                None => {
                    self.owed.remove(o);
                }
            }
        }
        // In: what the committed rows contribute. The sequence counter
        // only moves forward (it orders, it is not state).
        let mut max_seq = None::<u64>;
        for (k, r) in &msgs {
            let Some(r) = r else { continue };
            if let Some(c) = &r.replay {
                ix.replay.insert(c.seq, *k);
                ix.replay_used += c.len;
                max_seq = max_seq.max(Some(c.seq));
            }
        }
        if let Some(s) = max_seq {
            ix.next_seq = ix.next_seq.max(s + 1);
        }
    }

    /// The retention invariant: the derived index agrees with the rows,
    /// and nothing is kept for nothing.
    pub fn check(&self) -> Result<()> {
        let rebuilt_used: usize = self
            .msgs
            .values()
            .filter_map(|r| r.replay.as_ref().map(|c| c.len))
            .sum();
        ensure!(rebuilt_used == self.index.replay_used, "replay bytes");
        let mut replay_n = 0;
        for (k, r) in &self.msgs {
            ensure!(!r.is_empty(), "empty entry {k:?}");
            if let Some(c) = &r.replay {
                ensure!(r.fwd.is_some(), "replay copy of {k:?} without its message");
                ensure!(self.index.replay.get(&c.seq) == Some(k), "replay index");
                replay_n += 1;
            }
            ensure!(
                r.fwd.is_none() || r.replay.is_some(),
                "forwarded copy of {k:?} kept for nothing"
            );
        }
        ensure!(replay_n == self.index.replay.len(), "replay index size");
        for s in self.index.replay.keys() {
            ensure!(*s < self.index.next_seq, "seq ahead of the counter");
        }
        Ok(())
    }

    fn seq(&mut self) -> u64 {
        let s = self.index.next_seq;
        self.index.next_seq += 1;
        s
    }

    fn set_owed(&mut self, log: &mut ChangeLog, o: Obligation, s: Option<Owed>) {
        log.before(RowKey::Owed(o), || {
            Change::Owed(o, self.owed.get(&o).copied())
        });
        match s {
            Some(s) => {
                self.owed.insert(o, s);
            }
            None => {
                self.owed.remove(&o);
            }
        }
        log.push(|| Change::Owed(o, s));
    }

    /// Take `key`'s retained row's pre-image before the step first
    /// changes it (see [`ChangeLog::before`]).
    fn pre_msg(&self, log: &mut ChangeLog, key: MsgKey) {
        log.before(RowKey::Retained(key), || {
            Change::Retained(key, self.msgs.get(&key).cloned().map(Box::new))
        });
    }

    /// Drop what no copy needs any more and log the entry's row.
    fn settle(&mut self, log: &mut ChangeLog, key: MsgKey) {
        self.pre_msg(log, key);
        let Some(r) = self.msgs.get_mut(&key) else {
            log.push(|| Change::Retained(key, None));
            return;
        };
        if r.replay.is_none() {
            r.fwd = None;
        }
        if r.is_empty() {
            self.msgs.remove(&key);
            log.push(|| Change::Retained(key, None));
        } else {
            log.push(|| Change::Retained(key, Some(Box::new(r.clone()))));
        }
    }

    /// The entry for `key`, created expiring at `expires` if there is
    /// none (an existing entry keeps its expiry).
    fn entry(&mut self, key: MsgKey, expires: Time) -> &mut Retained {
        self.msgs.entry(key).or_insert_with(|| Retained {
            expires,
            fwd: None,
            replay: None,
        })
    }

    /// Put `m` (its age current at `now`) as the forwarded form of `key`
    /// (shared by its copies).
    fn put_fwd(
        &mut self,
        log: &mut ChangeLog,
        key: MsgKey,
        m: &NetMessage,
        now: Time,
    ) -> Result<()> {
        self.pre_msg(log, key);
        let r = self.entry(key, m.expires_at(now));
        let m = NetMessage {
            age_ms: 0,
            ..m.clone()
        };
        match &r.fwd {
            Some(f) => ensure!(*f == m, "two forwarded forms of {key:?}"),
            None => r.fwd = Some(m),
        }
        Ok(())
    }

    /// The forwarded form of `key` with its age at `now`.
    pub fn fwd_at(&self, key: &MsgKey, now: Time) -> NetMessage {
        let r = &self.msgs[key];
        let mut m = r.fwd.clone().expect("forwarded form");
        m.stamp(r.expires, now);
        m
    }

    // ---- catch-up cursors ----------------------------------------------

    /// The branch missed something cached at `since`; the earliest miss
    /// wins (spec/net.md: "from the first copy it missed").
    pub fn catch_up_from(&mut self, log: &mut ChangeLog, branch: Branch, since: Time) {
        let o = Obligation::CatchUp(branch);
        match self.owed.get(&o) {
            Some(Owed::Since(t)) if *t <= since => {}
            _ => self.set_owed(log, o, Some(Owed::Since(since))),
        }
    }

    /// End the branch's catch-up, returning its cursor.
    pub fn take_catch_up(&mut self, log: &mut ChangeLog, branch: Branch) -> Option<Time> {
        let o = Obligation::CatchUp(branch);
        let Owed::Since(t) = self.owed.get(&o).copied()?;
        self.set_owed(log, o, None);
        Some(t)
    }

    // ---- replay cache --------------------------------------------------

    /// Drop replay copies whose message expired (an expired copy is never
    /// replayed, and must not outlive its dedup entry). Expiry and the
    /// byte quota are the only ways a replay copy leaves.
    pub fn sweep_replay(&mut self, env: &mut impl Env, log: &mut ChangeLog) {
        let now = env.now();
        let drop: Vec<(u64, MsgKey)> = self
            .index
            .replay
            .iter()
            .filter(|(_, k)| self.msgs[*k].expires <= now)
            .map(|(s, k)| (*s, *k))
            .collect();
        for (seq, key) in drop {
            self.drop_replay(env, log, seq, key, Cause::Expired);
        }
    }

    fn drop_replay(
        &mut self,
        env: &mut impl Env,
        log: &mut ChangeLog,
        seq: u64,
        key: MsgKey,
        cause: Cause,
    ) {
        self.pre_msg(log, key);
        self.index.replay.remove(&seq);
        let c = self
            .msgs
            .get_mut(&key)
            .and_then(|r| r.replay.take())
            .expect("indexed replay copy");
        self.index.replay_used -= c.len;
        let m = env.metrics();
        match cause {
            Cause::Expired => m.replay_expired += 1,
            Cause::Quota => m.replay_evicted_quota += 1,
        }
        release(env, key, cause);
        self.settle(log, key);
    }

    /// Cache `m` for replay, evicting the oldest copies over
    /// `replay_bytes`. Expired copies are dropped first when it is over,
    /// so none is evicted in a live one's place; otherwise they wait for
    /// the next sweep or replay, which drop them before anything is sent.
    #[allow(clippy::too_many_arguments)]
    pub fn cache_replay(
        &mut self,
        env: &mut impl Env,
        log: &mut ChangeLog,
        key: MsgKey,
        tag: GroupTag,
        from: Option<Branch>,
        m: &NetMessage,
        len: usize,
    ) -> Result<()> {
        let quota = env.config().replay_bytes;
        if self.index.replay_used + len > quota {
            self.sweep_replay(env, log);
        }
        if len > quota {
            env.metrics().replay_evicted_quota += 1;
            release(env, key, Cause::Quota);
            return Ok(());
        }
        while self.index.replay_used + len > quota {
            let (&seq, &old) = self
                .index
                .replay
                .first_key_value()
                .expect("over quota implies entries");
            self.drop_replay(env, log, seq, old, Cause::Quota);
        }
        ensure!(
            self.msgs.get(&key).is_none_or(|r| r.replay.is_none()),
            "{key:?} cached for replay twice"
        );
        self.put_fwd(log, key, m, env.now())?;
        let seq = self.seq();
        self.index.replay.insert(seq, key);
        self.index.replay_used += len;
        self.msgs.get_mut(&key).expect("just put").replay = Some(ReplayCopy {
            seq,
            tag,
            at: env.now(),
            from,
            len,
        });
        self.settle(log, key);
        Ok(())
    }

    /// When `key` was cached for replay, if it is.
    pub fn replay_at(&self, key: &MsgKey) -> Option<Time> {
        self.msgs.get(key)?.replay.as_ref().map(|c| c.at)
    }

    /// Cached `tag` messages (oldest first) cached at or after `since`, not
    /// from `branch`, and not in `skip` (their forwarded form:
    /// [`Self::fwd_at`]).
    pub fn replay_for(
        &self,
        tag: GroupTag,
        branch: Branch,
        since: Time,
        skip: &BTreeSet<MsgKey>,
    ) -> Vec<MsgKey> {
        self.index
            .replay
            .values()
            .filter(|k| {
                let c = self.msgs[*k].replay.as_ref().expect("indexed");
                c.tag == tag && c.from != Some(branch) && c.at >= since && !skip.contains(*k)
            })
            .copied()
            .collect()
    }
}

impl PartialEq for Retention {
    /// Rows and derived order; the sequence counter is not state (only
    /// the order it gives).
    fn eq(&self, other: &Self) -> bool {
        let strip = |i: &Index| Index {
            next_seq: 0,
            ..i.clone()
        };
        self.msgs == other.msgs
            && self.owed == other.owed
            && strip(&self.index) == strip(&other.index)
    }
}
