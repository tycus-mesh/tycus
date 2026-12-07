//! The change log: every mutation of a [`crate::NetNode`]'s persisted state
//! as a typed upsert or delete of one row, so a driver writes rows, not
//! snapshots.
//!
//! Off by default (no cost, nothing buffered). A driver that persists rows
//! turns it on with [`crate::NetNode::record_changes`] and drains it with
//! [`crate::NetNode::take_changes`] after each call. Applying the drained
//! changes in order to [`Rows`] reproduces [`crate::NetNode::rows`].
//!
//! A driver that rolls a step back instead (it is not committed) calls
//! [`crate::NetNode::roll_back`]: while recording, every row keeps the
//! value it had before the step first changed it (its *pre-image*, taken
//! from memory, never from the driver's database), and those are put back.
//! A driver whose earlier steps are not durable yet can roll one back this
//! way: its database holds the last durable value, not the last applied
//! one. [`crate::NetNode::revert`] puts back values the driver supplies
//! instead (its tests compare the two).

use std::collections::{BTreeMap, BTreeSet};

use crate::Sub;
use crate::ids::{GroupTag, MsgKey, NodeId};
use crate::msg::{Capability, NetRevocation, PUB_LEN, Revocation};
use crate::node::{Seen, Tree};
use crate::retain::{Branch, Obligation, Owed, Retained};

/// One row written (`Some`) or deleted (`None`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Change {
    Seen(MsgKey, Option<Seen>),
    /// Every copy retained of one message.
    Retained(MsgKey, Option<Box<Retained>>),
    Owed(Obligation, Option<Owed>),
    /// One group tree, with its branches and members.
    Tree(GroupTag, Option<Tree>),
    /// A local subscription, as it was asked for.
    Sub(GroupTag, Option<Sub>),
    /// A capability to publish.
    Publish(GroupTag, Option<Capability>),
    Revoked((GroupTag, NodeId, u8), Option<Revocation>),
    /// A network revocation record, by revoked node id. Never deleted
    /// (`None` only puts back a step's pre-image).
    NetRevoked(NodeId, Option<NetRevocation>),
    /// A capability verified by this router, by reference, alongside the
    /// holder's verified public key when learned from a non-router-join
    /// message (so steady-state `cap_ref` traffic can omit `auth.public`
    /// even across restarts).
    Verified([u8; 8], Option<(Capability, Option<[u8; PUB_LEN]>)>),
    /// A neighbor holds a capability (by reference): present or not.
    CapSent((Branch, [u8; 8]), bool),
}

/// Which row a [`Change`] writes: its table and key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RowKey {
    Seen(MsgKey),
    Retained(MsgKey),
    Owed(Obligation),
    Tree(GroupTag),
    Sub(GroupTag),
    Publish(GroupTag),
    Revoked((GroupTag, NodeId, u8)),
    NetRevoked(NodeId),
    Verified([u8; 8]),
    CapSent((Branch, [u8; 8])),
}

impl Change {
    /// The row this change writes.
    pub fn key(&self) -> RowKey {
        match self {
            Change::Seen(k, _) => RowKey::Seen(*k),
            Change::Retained(k, _) => RowKey::Retained(*k),
            Change::Owed(o, _) => RowKey::Owed(*o),
            Change::Tree(t, _) => RowKey::Tree(*t),
            Change::Sub(t, _) => RowKey::Sub(*t),
            Change::Publish(t, _) => RowKey::Publish(*t),
            Change::Revoked(k, _) => RowKey::Revoked(*k),
            Change::NetRevoked(k, _) => RowKey::NetRevoked(*k),
            Change::Verified(r, _) => RowKey::Verified(*r),
            Change::CapSent(k, _) => RowKey::CapSent(*k),
        }
    }
}

/// The change buffer (off unless a driver asked for it).
#[derive(Clone, Debug, Default)]
pub struct ChangeLog(Option<Recording>);

/// What a recording change log holds for the open step.
#[derive(Clone, Debug, Default)]
struct Recording {
    changes: Vec<Change>,
    /// Each changed row's value before the step first changed it.
    before: BTreeMap<RowKey, Change>,
    /// Rows changed with no pre-image taken first (a bug at the call
    /// site): the step can't be rolled back.
    missing: BTreeSet<RowKey>,
}

impl ChangeLog {
    /// Record a change (built only when recording). Its row's pre-image
    /// must have been taken first ([`ChangeLog::before`]).
    pub fn push(&mut self, f: impl FnOnce() -> Change) {
        if let Some(r) = &mut self.0 {
            let c = f();
            let k = c.key();
            if !r.before.contains_key(&k) {
                debug_assert!(false, "row {k:?} changed with no pre-image");
                r.missing.insert(k);
            }
            r.changes.push(c);
        }
    }

    /// Take row `k`'s pre-image, `old()`, unless the open step already has
    /// one: called before the row is first changed. A no-op unless
    /// recording.
    pub fn before(&mut self, k: RowKey, old: impl FnOnce() -> Change) {
        if let Some(r) = &mut self.0
            && !r.before.contains_key(&k)
        {
            let c = old();
            debug_assert_eq!(c.key(), k, "pre-image for another row");
            r.before.insert(k, c);
        }
    }

    pub(crate) fn start(&mut self) {
        self.0.get_or_insert_with(Recording::default);
    }

    pub(crate) fn recording(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn pending(&self) -> &[Change] {
        self.0.as_ref().map_or(&[], |r| r.changes.as_slice())
    }

    /// The pre-images of the rows the open step changed, one per row, or
    /// the rows changed without one.
    pub(crate) fn pre_images(&self) -> Result<Vec<Change>, BTreeSet<RowKey>> {
        let Some(r) = &self.0 else {
            return Ok(Vec::new());
        };
        if !r.missing.is_empty() {
            return Err(r.missing.clone());
        }
        let touched: BTreeSet<RowKey> = r.changes.iter().map(Change::key).collect();
        Ok(touched.iter().map(|k| r.before[k].clone()).collect())
    }

    pub(crate) fn take(&mut self) -> Vec<Change> {
        self.0
            .as_mut()
            .map(|r| {
                r.before.clear();
                r.missing.clear();
                std::mem::take(&mut r.changes)
            })
            .unwrap_or_default()
    }
}

/// A node's persisted state as rows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rows {
    pub seen: BTreeMap<MsgKey, Seen>,
    pub retained: BTreeMap<MsgKey, Retained>,
    pub owed: BTreeMap<Obligation, Owed>,
    pub trees: BTreeMap<GroupTag, Tree>,
    pub subs: BTreeMap<GroupTag, Sub>,
    pub publish: BTreeMap<GroupTag, Capability>,
    pub revoked: BTreeMap<(GroupTag, NodeId, u8), Revocation>,
    pub net_revoked: BTreeMap<NodeId, NetRevocation>,
    pub verified: BTreeMap<[u8; 8], Capability>,
    pub verified_pubs: BTreeMap<[u8; 8], [u8; PUB_LEN]>,
    pub cap_sent: BTreeSet<(Branch, [u8; 8])>,
}

fn put<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: Option<V>) {
    match v {
        Some(v) => {
            m.insert(k, v);
        }
        None => {
            m.remove(&k);
        }
    }
}

impl Rows {
    /// Row `k` as a change: its value (`Some`), or its absence (`None`).
    pub fn get(&self, k: &RowKey) -> Change {
        match *k {
            RowKey::Seen(k) => Change::Seen(k, self.seen.get(&k).copied()),
            RowKey::Retained(k) => {
                Change::Retained(k, self.retained.get(&k).cloned().map(Box::new))
            }
            RowKey::Owed(o) => Change::Owed(o, self.owed.get(&o).copied()),
            RowKey::Tree(t) => Change::Tree(t, self.trees.get(&t).cloned()),
            RowKey::Sub(t) => Change::Sub(t, self.subs.get(&t).cloned()),
            RowKey::Publish(t) => Change::Publish(t, self.publish.get(&t).cloned()),
            RowKey::Revoked(k) => Change::Revoked(k, self.revoked.get(&k).cloned()),
            RowKey::NetRevoked(k) => Change::NetRevoked(k, self.net_revoked.get(&k).cloned()),
            RowKey::Verified(r) => Change::Verified(
                r,
                self.verified
                    .get(&r)
                    .map(|c| (c.clone(), self.verified_pubs.get(&r).copied())),
            ),
            RowKey::CapSent(k) => Change::CapSent(k, self.cap_sent.contains(&k)),
        }
    }

    /// Apply one change.
    pub fn apply(&mut self, c: Change) {
        match c {
            Change::Seen(k, v) => put(&mut self.seen, k, v),
            Change::Retained(k, v) => put(&mut self.retained, k, v.map(|r| *r)),
            Change::Owed(k, v) => put(&mut self.owed, k, v),
            Change::Tree(k, v) => put(&mut self.trees, k, v),
            Change::Sub(k, v) => put(&mut self.subs, k, v),
            Change::Publish(k, v) => put(&mut self.publish, k, v),
            Change::Revoked(k, v) => put(&mut self.revoked, k, v),
            Change::NetRevoked(k, v) => put(&mut self.net_revoked, k, v),
            Change::Verified(k, Some((c, pub_key))) => {
                self.verified.insert(k, c);
                put(&mut self.verified_pubs, k, pub_key);
            }
            Change::Verified(k, None) => {
                self.verified.remove(&k);
                self.verified_pubs.remove(&k);
            }
            Change::CapSent(k, true) => {
                self.cap_sent.insert(k);
            }
            Change::CapSent(k, false) => {
                self.cap_sent.remove(&k);
            }
        }
    }
}
