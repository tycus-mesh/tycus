//! The node's persisted state as one row per entry (since schema 9: the
//! whole-state snapshot of schema 8 is gone).
//!
//! The core logs every change to its persisted state as a typed upsert or
//! delete of one entry ([`mesh_core::Change`]); [`apply`] writes each to
//! its row inside the step's transaction, so a step writes only the
//! entries it changed. [`load`] rebuilds the core ([`NetNode`]) and the
//! driver's own state ([`Driver`]) from the rows.
//!
//! # Tables
//!
//! Keys are columns. A message or a capability is stored as its wire or
//! spec bytes (spec/net.md), a replay copy as columns, ids concatenated,
//! a timer as minicbor (results/storage_encoding.md). Neighbors
//! are named by node id (`peer`), never by link: which links reach a
//! neighbor is volatile (the core's path table), and `rename_interface`
//! touches none of these rows.
//!
//! | table | key | value | one row per |
//! |---|---|---|---|
//! | `seen` | src, id | local expiry, digest | dedup entry |
//! | `retained` | src, id | local expiry, forwarded form (wire bytes), replay copy (columns `r_*`) | retained message |
//! | `catch_up` | peer | since | catch-up cursor |
//! | `trees` | tag | roots, local, joined_at, up peer | group tree |
//! | `tree_branches` | tag, peer | expiry, capability, member | tree branch |
//! | `subs` | tag | roots, capability | local subscription (membership) |
//! | `publish` | tag | capability | publish right (membership) |
//! | `revoked` | tag, subject, right | revocation | revocation (membership) |
//! | `net_revoked` | subject | network revocation record | network revocation (enrollment) |
//! | `verified` | reference | capability | verified capability |
//! | `cap_sent` | peer, reference | — | capability a neighbor holds |
//! | `timers` | at, timer | count | pending core timer |
//! | `node_meta` | (one row) | node id, counters, clock checkpoint | node |
//!
//! Every time and expiry in these rows is on the node clock
//! ([`crate::clock`]), which continues across restarts from the
//! checkpoint in `node_meta`: a "local expiry" is when a message expires
//! here, worked out from its age when it arrived (spec/net.md, "Age").
//!
//! A tree's branches are rows of their own: refreshing one branch of a
//! tree writes that row, not every branch. Upserts write only when the
//! value differs, so re-logging an unchanged entry writes nothing.
//!
//! Deletes and inserts that must be new (a capability noted as sent) must
//! match exactly one row; anything else means memory and rows disagree,
//! and the step fails. References between rows are foreign keys, checked
//! at commit (a branch's tree).
//!
//! # What is not a row
//!
//! Fields of [`NetNode`] the change log doesn't cover, and why:
//!
//! - `name`, `id`: configuration and the node key, given to [`load`]; the
//!   id is checked against the one the rows were written for.
//! - `routes`, the route table and the node's own announce: volatile,
//!   like the paths (spec/net.md, Routing, Table). After a restart the
//!   node announces itself again and the table refills from its
//!   neighbors' announces as links come up. The announce's sequence
//!   number starts from the message-id counter, which is a row.
//! - `paths`: which links reach each neighbor, at what cost, and which are
//!   up: the daemon's links and the transport's state (`derive_paths` at
//!   startup, `path_up`/`path_down` in between). The outbox rows name
//!   neighbors, not links, so nothing queued depends on them.
//! - `refresh_scheduled`: true exactly while a `SubRefresh` timer is
//!   pending; derived from the `timers` rows.
//! - `up`, `up_since`: simulator state (a node switched off); a running
//!   daemon is always up.
//! - `last_heard`: written, never read (by the core or the daemon):
//!   volatile.
//! - `sync_replied`: a 60 s rate limit on answering revocation syncs:
//!   volatile by design (after a restart a branch may get one answer
//!   sooner, which is harmless).
//! - The retention index (order, byte totals): derived by
//!   [`Retention::from_rows`].
//!
//! The driver's own state ([`Driver`]): the core's pending timers (one row
//! per distinct timer, with a count), the message-id counter, the next
//! sweep time, the metrics and the clock checkpoint (one row, written when
//! one of them changed; the checkpoint changes once a second at most).
//!
//! # Use by the daemon
//!
//! Each network event updates memory, these rows and the outbox in one
//! transaction or not at all. The daemon holds the core, its [`Driver`]
//! and the committed copy of both in a [`State`]:
//!
//! - **Startup** ([`State::open`]): [`load`] with the configured name and
//!   the key's id; on a first start a new node and [`init`] in a step of
//!   its own. The path table is then derived (`derive_paths`); routes
//!   come from announces as links come up.
//! - **Commit** ([`State::stage`]): the step becomes the committed state
//!   in memory, and the core's drained changes ([`apply_for`]) and the
//!   driver's rows that differ from the last step ([`save_driver`]) become
//!   one owned write, which the daemon writes with its own rows (outbox
//!   changes, inbox rows, idempotency key, inbox pruning) in the step's
//!   batch on the store thread. A batch that fails is fatal (crash-only):
//!   the state refuses any further use, the daemon stops, and a restart
//!   loads memory from the rows. [`State::commit`] stages and writes at
//!   once (startup, tests).
//! - **Rollback** ([`State::roll_back`]): a step not taken (a refused or
//!   deferred message, a failed request) puts back exactly the rows it
//!   touched, from the pre-images the core took in memory before first
//!   changing each ([`NetNode::roll_back`], with the retention index; no
//!   row is read). The driver goes back to its committed copy, except the
//!   metrics where the daemon keeps a refused message's counters (written
//!   with the next commit).
//! - **Steps without the core** (`commit_sched`) write no core rows, so
//!   the core must be at a commit point ([`State::ensure_clean`]); every
//!   core step starts with that check too. A core change outside a step
//!   (a field written directly, or a path that neither commits nor rolls
//!   back) is an error, never silently lost.
//! - **No direct field writes**: a persisted field changed without the
//!   core's API logs no change and is never written (`GrantPublish` goes
//!   through `NetNode::grant_publish`).
//! - **Timer order**: [`load`] returns timers sorted by time (then by
//!   encoding), not in the order they were scheduled; timers due on the
//!   same tick may fire in another order after a load.
//! - **Failpoints** (`test-failpoints`): `persist_mid_apply` aborts half
//!   way through the core's rows, `persist_mid_step` after them, before
//!   the daemon's own rows; both inside the transaction.
//!   `persist_fail_step` (`NODE_FAIL_AT`) fails the transaction at the
//!   same place, once, with an error instead: the commit fails and the
//!   daemon exits with that error, having sent nothing the step decided.
//!
//! # Row format
//!
//! No row is postcard of a core type, so a field added to or removed from
//! one changes no row. Messages and capabilities are versioned by their
//! own codecs (message version, format byte), which keep every layout a
//! stored row may hold. A timer is a minicbor map: an added field needs a
//! default, an index is never reused, and a variant this build doesn't
//! know fails the load. Removing a field or a variant, or changing a
//! table, is a state schema bump with a named step (results/migrations.md
//! §4). The node's counters (`Metrics`) are not stored.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use mesh_core::msg::{Capability, NetMessage, NetRevocation, Revocation};
use mesh_core::retain::ReplayCopy;
use mesh_core::{
    Branch, BranchCap, Change, GroupTag, Metrics, MsgId, MsgKey, NetNode, NodeId, Obligation, Owed,
    Retained, Retention, RowKey, Rows, SEC, Seen, Sub, Time, Timer, Tree,
};
use rusqlite::{Connection, OptionalExtension as _, ToSql, params};

use crate::clock::CHECKPOINT;
use crate::failpoint;
use crate::store::{Step, Store};

/// The tables (created by `Store::open`).
pub(crate) const TABLES: &str = "
    CREATE TABLE IF NOT EXISTS node_meta (
        one INTEGER PRIMARY KEY CHECK (one = 0),
        node_id BLOB NOT NULL,
        next_msg INTEGER NOT NULL,
        next_sweep INTEGER NOT NULL,
        clock_s INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS timers (
        at INTEGER NOT NULL,
        timer BLOB NOT NULL,
        n INTEGER NOT NULL CHECK (n > 0),
        PRIMARY KEY (at, timer)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS seen (
        src BLOB NOT NULL,
        id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        digest BLOB NOT NULL,
        PRIMARY KEY (src, id)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS retained (
        src BLOB NOT NULL,
        id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        fwd BLOB,
        r_seq INTEGER,
        r_tag BLOB,
        r_at INTEGER,
        r_from BLOB,
        r_len INTEGER,
        PRIMARY KEY (src, id)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS catch_up (
        peer BLOB NOT NULL PRIMARY KEY,
        since INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS trees (
        tag BLOB PRIMARY KEY,
        roots BLOB NOT NULL,
        local INTEGER NOT NULL CHECK (local IN (0, 1)),
        joined_at INTEGER,
        up BLOB
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS tree_branches (
        tag BLOB NOT NULL,
        peer BLOB NOT NULL,
        expires INTEGER NOT NULL,
        cap BLOB NOT NULL,
        member INTEGER NOT NULL CHECK (member IN (0, 1)),
        PRIMARY KEY (tag, peer),
        FOREIGN KEY (tag) REFERENCES trees (tag) DEFERRABLE INITIALLY DEFERRED
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS verified (
        ref BLOB PRIMARY KEY,
        cap BLOB NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cap_sent (
        peer BLOB NOT NULL,
        ref BLOB NOT NULL,
        PRIMARY KEY (peer, ref)
    ) WITHOUT ROWID;
";

/// Every table holding core state but membership, for the emptiness
/// check of a store without a node (a state reset keeps membership).
const CORE_TABLES: [&str; 8] = [
    "timers",
    "seen",
    "retained",
    "catch_up",
    "trees",
    "tree_branches",
    "verified",
    "cap_sent",
];

/// The driver's state next to the core's.
#[derive(Clone, Debug, Default)]
pub struct Driver {
    /// Timers the core asked for, not yet fired.
    pub timers: Vec<(Time, Timer)>,
    /// The message-id counter (`Env::next_msg`).
    pub next_msg: u64,
    pub metrics: Metrics,
    /// When the next housekeeping sweep is due.
    pub next_sweep: Time,
    /// The node clock at the last step: where the clock resumes after a
    /// restart ([`crate::clock`]). Rows keep it rounded down to a
    /// multiple of [`CHECKPOINT`], so the node row changes for it at
    /// most once per [`CHECKPOINT`], not with every step.
    pub clock: Time,
}

/// [`Driver`] as its rows: what [`save_driver`] compares to write only
/// what changed. The daemon keeps the rows of the last commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverRows {
    /// Distinct timers (time, encoding) and how many of each.
    timers: BTreeMap<(i64, Vec<u8>), u32>,
    next_msg: i64,
    next_sweep: i64,
    clock_s: i64,
}

impl DriverRows {
    pub fn of(d: &Driver) -> Result<Self> {
        let mut timers: BTreeMap<(i64, Vec<u8>), u32> = BTreeMap::new();
        for (at, t) in &d.timers {
            *timers.entry((int(*at)?, minicbor::to_vec(t)?)).or_default() += 1;
        }
        Ok(Self {
            timers,
            next_msg: int(d.next_msg)?,
            next_sweep: int(d.next_sweep)?,
            clock_s: int(d.clock / CHECKPOINT * CHECKPOINT / SEC)?,
        })
    }
}

// ---- encoding ----------------------------------------------------------

/// A timer as its row's key holds it (minicbor): a variant this build
/// doesn't know is an error.
fn timer_of(b: &[u8]) -> Result<Timer> {
    cbor_whole(b).with_context(|| format!("decoding the timer {b:02x?}"))
}

/// Exactly one minicbor value: trailing bytes are an error, like any
/// other undecodable row.
pub(crate) fn cbor_whole<T: for<'b> minicbor::Decode<'b, ()>>(b: &[u8]) -> Result<T> {
    let mut d = minicbor::Decoder::new(b);
    let v = d.decode()?;
    ensure!(
        d.position() == b.len(),
        "{} trailing bytes",
        b.len() - d.position()
    );
    Ok(v)
}

fn int(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| anyhow::anyhow!("{v} out of SQLite's integer range"))
}

fn uint(v: i64, what: &str) -> Result<u64> {
    u64::try_from(v).map_err(|_| anyhow::anyhow!("{what}: negative value {v}"))
}

fn u32_of(v: i64, what: &str) -> Result<u32> {
    u32::try_from(v).map_err(|_| anyhow::anyhow!("{what}: {v} out of range"))
}

fn branch(peer: Vec<u8>) -> Result<Branch> {
    Ok(NodeId(arr(peer, "neighbor")?))
}

fn arr<const N: usize>(v: Vec<u8>, what: &str) -> Result<[u8; N]> {
    let n = v.len();
    v.try_into()
        .map_err(|_| anyhow::anyhow!("{what}: {n} bytes, not {N}"))
}

fn key_of(src: Vec<u8>, id: Vec<u8>) -> Result<MsgKey> {
    Ok(MsgKey {
        src: NodeId(arr(src, "message source")?),
        id: MsgId(arr(id, "message id")?),
    })
}

fn bool_of(v: i64, what: &str) -> Result<bool> {
    match v {
        0 => Ok(false),
        1 => Ok(true),
        v => bail!("{what}: {v} is not a boolean"),
    }
}

/// A write that must have touched exactly one row.
fn one(n: usize, what: impl FnOnce() -> String) -> Result<()> {
    ensure!(n == 1, "{} matched {n} rows", what());
    Ok(())
}

// ---- writing -----------------------------------------------------------

/// First start: the node's row and the driver's initial state. Fails if
/// the store already holds a node.
pub fn init(t: &Step<'_>, id: NodeId, d: &DriverRows) -> Result<()> {
    t.exec(
        "INSERT INTO node_meta (one, node_id, next_msg, next_sweep, clock_s)
         VALUES (0, ?1, ?2, ?3, ?4)",
        params![&id.0[..], d.next_msg, d.next_sweep, d.clock_s],
    )?;
    for ((at, timer), n) in &d.timers {
        t.exec(
            "INSERT INTO timers (at, timer, n) VALUES (?1, ?2, ?3)",
            params![at, timer, n],
        )?;
    }
    Ok(())
}

/// Write the driver's state where it differs from `committed` (the rows
/// of the last commit): the timers that came or went, and the node row if
/// a counter or a metric changed.
pub fn save_driver(t: &Step<'_>, committed: &DriverRows, now: &DriverRows) -> Result<()> {
    for (k, n) in &now.timers {
        if committed.timers.get(k) != Some(n) {
            t.exec(
                "INSERT INTO timers (at, timer, n) VALUES (?1, ?2, ?3)
                 ON CONFLICT (at, timer) DO UPDATE SET n = excluded.n",
                params![k.0, k.1, n],
            )?;
        }
    }
    for k in committed.timers.keys() {
        if !now.timers.contains_key(k) {
            let n = t.exec(
                "DELETE FROM timers WHERE at = ?1 AND timer = ?2",
                params![k.0, k.1],
            )?;
            one(n, || format!("deleting the timer at {}", k.0))?;
        }
    }
    let row = |d: &DriverRows| (d.next_msg, d.next_sweep, d.clock_s);
    if row(committed) != row(now) {
        let n = t.exec(
            "UPDATE node_meta SET next_msg = ?1, next_sweep = ?2, clock_s = ?3 WHERE one = 0",
            params![now.next_msg, now.next_sweep, now.clock_s],
        )?;
        one(n, || "updating the node row".into())?;
    }
    Ok(())
}

/// Write the core's changes (in the order the core logged them) to their
/// rows.
pub fn apply(t: &Step<'_>, changes: &[Change]) -> Result<()> {
    apply_for(t, changes, "")
}

/// [`apply`] for a step about a message of `kind` (data, subscribe...):
/// the failpoint `persist_mid_apply` aborts half way through the rows
/// (after at least one is written), inside the transaction.
pub fn apply_for(t: &Step<'_>, changes: &[Change], kind: &str) -> Result<()> {
    for (i, c) in changes.iter().enumerate() {
        apply_one(t, c).with_context(|| format!("persisting {}", name(c)))?;
        if i == changes.len() / 2 {
            failpoint::hit_kind("persist_mid_apply", kind);
        }
    }
    Ok(())
}

fn name(c: &Change) -> String {
    match c {
        Change::Seen(k, _) => format!("seen {k:?}"),
        Change::Retained(k, _) => format!("retained {k:?}"),
        Change::Owed(o, _) => format!("obligation {o:?}"),
        Change::Tree(t, _) => format!("tree {t:?}"),
        Change::Sub(t, _) => format!("subscription {t:?}"),
        Change::Publish(t, _) => format!("publish right {t:?}"),
        Change::Revoked(k, _) => format!("revocation {k:?}"),
        Change::NetRevoked(k, _) => format!("network revocation {k:?}"),
        Change::Verified(r, _) => format!("verified capability {r:02x?}"),
        Change::CapSent(k, _) => format!("capability sent {k:?}"),
    }
}

fn apply_one(t: &Step<'_>, c: &Change) -> Result<()> {
    match c {
        Change::Seen(k, Some(s)) => {
            t.exec(
                "INSERT INTO seen (src, id, expires, digest) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (src, id) DO UPDATE
                   SET expires = excluded.expires, digest = excluded.digest
                   WHERE expires IS NOT excluded.expires OR digest IS NOT excluded.digest",
                params![&k.src.0[..], &k.id.0[..], int(s.expires)?, &s.digest[..]],
            )?;
        }
        Change::Seen(k, None) => {
            let n = t.exec(
                "DELETE FROM seen WHERE src = ?1 AND id = ?2",
                params![&k.src.0[..], &k.id.0[..]],
            )?;
            one(n, || "delete".into())?;
        }
        Change::Retained(k, Some(r)) => put_retained(t, k, r)?,
        Change::Retained(k, None) => {
            let key = params![&k.src.0[..], &k.id.0[..]];
            let n = t.exec("DELETE FROM retained WHERE src = ?1 AND id = ?2", key)?;
            one(n, || "delete".into())?;
        }
        Change::Owed(o, s) => put_owed(t, o, s.as_ref())?,
        Change::Tree(tag, Some(tr)) => put_tree(t, tag, tr)?,
        Change::Tree(tag, None) => {
            t.exec(
                "DELETE FROM tree_branches WHERE tag = ?1",
                params![&tag.0[..]],
            )?;
            let n = t.exec("DELETE FROM trees WHERE tag = ?1", params![&tag.0[..]])?;
            one(n, || "delete".into())?;
        }
        Change::Sub(tag, Some(sub)) => {
            let cap = sub.cap.as_ref().map(Capability::encode);
            t.exec(
                "INSERT INTO subs (tag, roots, cap) VALUES (?1, ?2, ?3)
                 ON CONFLICT (tag) DO UPDATE SET roots = excluded.roots, cap = excluded.cap
                   WHERE roots IS NOT excluded.roots OR cap IS NOT excluded.cap",
                params![&tag.0[..], crate::store::roots_bytes(&sub.roots), cap],
            )?;
        }
        Change::Sub(tag, None) => {
            let n = t.exec("DELETE FROM subs WHERE tag = ?1", params![&tag.0[..]])?;
            one(n, || "delete".into())?;
        }
        Change::Publish(tag, Some(cap)) => {
            t.exec(
                "INSERT INTO publish (tag, cap) VALUES (?1, ?2)
                 ON CONFLICT (tag) DO UPDATE SET cap = excluded.cap
                   WHERE cap IS NOT excluded.cap",
                params![&tag.0[..], cap.encode()],
            )?;
        }
        Change::Publish(tag, None) => {
            let n = t.exec("DELETE FROM publish WHERE tag = ?1", params![&tag.0[..]])?;
            one(n, || "delete".into())?;
        }
        Change::Revoked((tag, subject, right), Some(r)) => {
            t.exec(
                "INSERT INTO revoked (tag, subject, right, rev) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (tag, subject, right) DO UPDATE SET rev = excluded.rev
                   WHERE rev IS NOT excluded.rev",
                params![&tag.0[..], &subject.0[..], right, r.encode()],
            )?;
        }
        Change::Revoked((tag, subject, right), None) => {
            let n = t.exec(
                "DELETE FROM revoked WHERE tag = ?1 AND subject = ?2 AND right = ?3",
                params![&tag.0[..], &subject.0[..], right],
            )?;
            one(n, || "delete".into())?;
        }
        Change::NetRevoked(subject, Some(r)) => {
            // Permanent: a record for a subject is written once.
            t.exec(
                "INSERT INTO net_revoked (subject, rec) VALUES (?1, ?2)",
                params![&subject.0[..], r.encode()],
            )?;
        }
        Change::NetRevoked(subject, None) => {
            let n = t.exec(
                "DELETE FROM net_revoked WHERE subject = ?1",
                params![&subject.0[..]],
            )?;
            one(n, || "delete".into())?;
        }
        Change::Verified(r, Some((cap, pub_key))) => {
            let mut bytes = cap.encode();
            if let Some(p) = pub_key {
                bytes.extend_from_slice(p);
            }
            t.exec(
                "INSERT INTO verified (ref, cap) VALUES (?1, ?2)
                 ON CONFLICT (ref) DO UPDATE SET cap = excluded.cap
                   WHERE cap IS NOT excluded.cap",
                params![&r[..], bytes],
            )?;
        }
        Change::Verified(r, None) => {
            let n = t.exec("DELETE FROM verified WHERE ref = ?1", params![&r[..]])?;
            one(n, || "delete".into())?;
        }
        Change::CapSent((peer, r), true) => {
            // Logged only when new: a row already there is a disagreement
            // (the primary key refuses it).
            t.exec(
                "INSERT INTO cap_sent (peer, ref) VALUES (?1, ?2)",
                params![&peer.0[..], &r[..]],
            )?;
        }
        Change::CapSent((peer, r), false) => {
            let n = t.exec(
                "DELETE FROM cap_sent WHERE peer = ?1 AND ref = ?2",
                params![&peer.0[..], &r[..]],
            )?;
            one(n, || "delete".into())?;
        }
    }
    Ok(())
}

/// A retained message (forwarded form, replay copy), written only if it
/// changed.
fn put_retained(t: &Step<'_>, k: &MsgKey, r: &Retained) -> Result<()> {
    let (src, id) = (&k.src.0[..], &k.id.0[..]);
    let fwd = r.fwd.as_ref().map(NetMessage::encode).transpose()?;
    let c = r.replay.as_ref();
    t.exec(
        "INSERT INTO retained (src, id, expires, fwd, r_seq, r_tag, r_at, r_from, r_len)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (src, id) DO UPDATE
           SET expires = excluded.expires, fwd = excluded.fwd, r_seq = excluded.r_seq,
             r_tag = excluded.r_tag, r_at = excluded.r_at, r_from = excluded.r_from,
             r_len = excluded.r_len
           WHERE expires IS NOT excluded.expires OR fwd IS NOT excluded.fwd
             OR r_seq IS NOT excluded.r_seq OR r_tag IS NOT excluded.r_tag
             OR r_at IS NOT excluded.r_at OR r_from IS NOT excluded.r_from
             OR r_len IS NOT excluded.r_len",
        params![
            src,
            id,
            int(r.expires)?,
            fwd,
            c.map(|c| int(c.seq)).transpose()?,
            c.map(|c| c.tag.0.to_vec()),
            c.map(|c| int(c.at)).transpose()?,
            c.and_then(|c| c.from).map(|b| b.0.to_vec()),
            c.map(|c| int(c.len as u64)).transpose()?,
        ],
    )?;
    Ok(())
}

fn put_owed(t: &Step<'_>, o: &Obligation, s: Option<&Owed>) -> Result<()> {
    let Obligation::CatchUp(peer) = o;
    let peer = &peer.0[..];
    match s {
        Some(Owed::Since(since)) => {
            t.exec(
                "INSERT INTO catch_up (peer, since) VALUES (?1, ?2)
                 ON CONFLICT (peer) DO UPDATE SET since = excluded.since
                   WHERE since IS NOT excluded.since",
                params![peer, int(*since)?],
            )?;
            Ok(())
        }
        None => {
            let n = t.exec("DELETE FROM catch_up WHERE peer = ?1", params![peer])?;
            one(n, || "delete".into())
        }
    }
}

/// A tree: its head row and one row per branch, each written only if it
/// changed.
fn put_tree(t: &Step<'_>, tag: &GroupTag, tree: &Tree) -> Result<()> {
    let tg = &tag.0[..];
    ensure!(
        tree.caps.keys().eq(tree.down.keys()),
        "a branch without its capability, or a capability without its branch"
    );
    let up = tree.up.map(|p| p.0.to_vec());
    t.exec(
        "INSERT INTO trees (tag, roots, local, joined_at, up)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (tag) DO UPDATE SET roots = excluded.roots, local = excluded.local,
           joined_at = excluded.joined_at, up = excluded.up
           WHERE roots IS NOT excluded.roots OR local IS NOT excluded.local
             OR joined_at IS NOT excluded.joined_at OR up IS NOT excluded.up",
        params![
            tg,
            crate::store::roots_bytes(&tree.roots),
            tree.local,
            tree.joined_at.map(int).transpose()?,
            up
        ],
    )?;
    type BranchRow = (i64, Vec<u8>, bool);
    let mut st = t
        .tx()
        .prepare_cached("SELECT peer, expires, cap, member FROM tree_branches WHERE tag = ?1")?;
    let mut old: BTreeMap<Vec<u8>, BranchRow> = st
        .query_map(params![tg], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?)))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (b, exp) in &tree.down {
        let c = &tree.caps[b];
        let row = (int(*exp)?, c.cap.encode(), c.member);
        if old.remove(&b.0[..]).as_ref() != Some(&row) {
            t.exec(
                "INSERT INTO tree_branches (tag, peer, expires, cap, member)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (tag, peer) DO UPDATE
                   SET expires = excluded.expires, cap = excluded.cap,
                     member = excluded.member",
                params![tg, &b.0[..], row.0, row.1, row.2],
            )?;
        }
    }
    for peer in old.into_keys() {
        t.exec(
            "DELETE FROM tree_branches WHERE tag = ?1 AND peer = ?2",
            params![tg, peer],
        )?;
    }
    Ok(())
}

// ---- reading -----------------------------------------------------------

/// Everything persisted: the core's rows and the driver's state.
pub struct Loaded {
    /// The core, recording changes ([`NetNode::record_changes`]).
    pub node: NetNode,
    pub driver: Driver,
    /// The driver's rows as committed (for [`save_driver`]).
    pub driver_rows: DriverRows,
}

/// Where the node clock resumes ([`crate::clock::start`]): the checkpoint
/// the last run committed, rounded down to a multiple of [`CHECKPOINT`].
/// `None` on a first start (no node row yet).
pub fn clock_checkpoint(s: &Store) -> Result<Option<Time>> {
    let v: Option<i64> = s
        .conn()
        .query_row("SELECT clock_s FROM node_meta WHERE one = 0", [], |r| {
            r.get(0)
        })
        .optional()?;
    v.map(|c| {
        uint(c, "clock checkpoint")?
            .checked_mul(SEC)
            .ok_or_else(|| anyhow::anyhow!("clock checkpoint overflow"))
    })
    .transpose()
}

/// Rebuild the node from its rows: `None` for a store that never held one
/// (a first start). `name` and `id` are the node's (configuration and
/// key); a store written for another id is an error. Any row that can't
/// be decoded, names a row that isn't there, or breaks the core's
/// invariants is an error.
pub fn load(s: &Store, name: String, id: NodeId) -> Result<Option<Loaded>> {
    let c = s.conn();
    let meta: Option<MetaRow> = c
        .query_row(
            "SELECT node_id, next_msg, next_sweep, clock_s FROM node_meta WHERE one = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((stored_id, next_msg, next_sweep, clock_s)) = meta else {
        for t in CORE_TABLES {
            let n: i64 = c.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get(0))?;
            ensure!(n == 0, "{n} rows in {t} without a node row");
        }
        return Ok(None);
    };
    let stored_id = NodeId(arr(stored_id, "node id")?);
    ensure!(
        stored_id == id,
        "the store holds node {stored_id:?}'s state, not {id:?}'s"
    );
    let timer_rows = read_timers(c)?;
    let mut timers = Vec::new();
    for ((at, t), n) in &timer_rows {
        let timer = timer_of(t)?;
        for _ in 0..*n {
            timers.push((uint(*at, "timer time")?, timer.clone()));
        }
    }
    let driver = Driver {
        timers,
        next_msg: uint(next_msg, "next_msg")?,
        // Counters aren't stored: each run starts from zero.
        metrics: Metrics::default(),
        next_sweep: uint(next_sweep, "next_sweep")?,
        clock: uint(clock_s, "clock checkpoint")?
            .checked_mul(SEC)
            .ok_or_else(|| anyhow::anyhow!("clock checkpoint overflow"))?,
    };
    let driver_rows = DriverRows {
        timers: timer_rows,
        next_msg,
        next_sweep,
        clock_s,
    };
    let rows = read_rows(c)?;
    let mut node = NetNode::new(name, id);
    node.retention = Retention::from_rows(rows.retained, rows.owed)?;
    node.seen = rows.seen;
    node.trees = rows.trees;
    node.subs = rows.subs;
    node.publish = rows.publish;
    node.revoked = rows.revoked;
    node.net_revoked = rows.net_revoked;
    node.verified = rows.verified;
    node.verified_pubs = rows.verified_pubs;
    node.cap_sent = rows.cap_sent;
    node.refresh_scheduled = driver
        .timers
        .iter()
        .any(|(_, t)| matches!(t, Timer::SubRefresh));
    node.record_changes();
    Ok(Some(Loaded {
        node,
        driver,
        driver_rows,
    }))
}

// ---- the daemon's state ------------------------------------------------

/// The core and the driver's state, held to the rows: every step ends in
/// [`State::commit`] (its changes written in one transaction) or
/// [`State::roll_back`] (memory put back as committed). Nothing outside
/// these two changes what the rows hold.
pub struct State {
    /// The core, recording changes.
    pub node: NetNode,
    pub driver: Driver,
    /// The driver as last committed, and its rows.
    committed: Driver,
    committed_rows: DriverRows,
    pub stats: RowStats,
    /// Why memory and rows may disagree (a failed commit or rollback, a
    /// core change outside a step): every later commit, rollback or
    /// cleanliness check fails, so the daemon stops instead of writing
    /// deltas onto a state it can't trust. A restart loads from rows.
    poisoned: Option<String>,
}

/// A step's rows as one owned write ([`State::stage`]).
pub type RowWrite = Box<dyn for<'a> FnOnce(&Step<'a>) -> Result<()> + Send>;

/// A step committed in memory: its rows, to write, and about how many
/// bytes they are (for the daemon's bound on what may be pending).
pub struct Staged {
    pub write: RowWrite,
    pub bytes: u64,
}

/// About how many bytes `c`'s row is (an estimate, never read back).
fn change_bytes(c: &Change) -> u64 {
    let n = match c {
        Change::Retained(_, Some(r)) => r.fwd.as_ref().map_or(0, |m| m.payload.len()),
        Change::Tree(_, Some(t)) => 160 * t.down.len() + 16 * t.roots.len(),
        Change::Sub(_, Some(s)) => 16 * s.roots.len() + 256,
        Change::Publish(..)
        | Change::Revoked(..)
        | Change::NetRevoked(..)
        | Change::Verified(..) => 256,
        _ => 0,
    };
    n as u64 + 64
}

/// What the core's steps did in memory (what their rows wrote is the
/// store's: [`crate::store::BatchStats`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RowStats {
    /// Steps committed through [`State::stage`].
    pub steps: u64,
    /// Steps rolled back in memory ([`State::roll_back`]), and the rows
    /// they put back.
    pub rollbacks: u64,
    pub rolled_back_rows: u64,
}

impl State {
    /// The node's state from `s`: its rows, or on a first start a new
    /// node whose rows are created here (`now`: the node clock;
    /// `next_sweep`: when the first housekeeping sweep is due).
    pub fn open(
        s: &mut Store,
        name: String,
        id: NodeId,
        now: Time,
        next_sweep: Time,
    ) -> Result<Self> {
        let l = match load(s, name.clone(), id)? {
            Some(l) => l,
            None => {
                let mut node = NetNode::new(name, id);
                // After a state reset: the membership it kept (subscriptions
                // get their trees back from `restore_subscriptions`).
                let c = s.conn();
                node.subs = read_subs(c, "", &[])?.into_iter().collect();
                node.publish = read_publish(c, "", &[])?.into_iter().collect();
                node.revoked = read_revoked(c, "", &[])?.into_iter().collect();
                node.net_revoked = read_net_revoked(c, "", &[])?.into_iter().collect();
                ensure!(
                    node.publish.values().all(|cap| cap.node == id),
                    "kept publish capabilities belong to another node than {id:?}"
                );
                node.record_changes();
                // After a state reset: go on from the counter it kept.
                let next_msg = match s.get(crate::store::RESET_NEXT_MSG)? {
                    Some(b) => uint(
                        i64::from_be_bytes(
                            b.as_slice()
                                .try_into()
                                .map_err(|_| anyhow::anyhow!("bad kept message counter"))?,
                        ),
                        "kept message counter",
                    )?,
                    None => 0,
                };
                let driver = Driver {
                    next_sweep,
                    next_msg,
                    clock: now,
                    ..Driver::default()
                };
                let driver_rows = DriverRows::of(&driver)?;
                s.step(|t| {
                    init(t, id, &driver_rows)?;
                    t.exec(
                        "DELETE FROM kv WHERE k = ?1",
                        params![crate::store::RESET_NEXT_MSG],
                    )?;
                    Ok(())
                })?;
                Loaded {
                    node,
                    driver,
                    driver_rows,
                }
            }
        };
        Ok(Self {
            node: l.node,
            committed: l.driver.clone(),
            driver: l.driver,
            committed_rows: l.driver_rows,
            stats: RowStats::default(),
            poisoned: None,
        })
    }

    /// Commit the step in memory and hand back its rows as one owned
    /// write, for a store that may write it later (on its own thread, in a
    /// batch with other steps): the core's changes and the driver's rows
    /// that changed since the last step. From here the step is the
    /// committed state memory builds on; `kind` names the message it is
    /// about, for the `persist_mid_apply` failpoint. The write's rows are
    /// about `bytes` long.
    ///
    /// A write that then fails is fatal (crash-only): memory holds steps
    /// that were never written, so the daemon stops and a restart rebuilds
    /// memory from the rows.
    pub fn stage(&mut self, kind: &'static str) -> Result<Staged> {
        self.ensure_sound()?;
        // Before draining the core: an error here leaves the step to roll
        // back.
        let rows = DriverRows::of(&self.driver)?;
        let changes = self.node.take_changes();
        let before = std::mem::replace(&mut self.committed_rows, rows.clone());
        self.committed = self.driver.clone();
        self.stats.steps += 1;
        let bytes = changes.iter().map(change_bytes).sum::<u64>() + 64;
        let write: RowWrite = Box::new(move |t| {
            apply_for(t, &changes, kind)?;
            save_driver(t, &before, &rows)?;
            failpoint::hit_kind("persist_mid_step", kind);
            failpoint::fail_once("persist_fail_step", kind)?;
            Ok(())
        });
        Ok(Staged { write, bytes })
    }

    /// Commit the step now: [`State::stage`], written with `extra` (rows
    /// of the caller's) in one transaction on `s`. A commit that fails
    /// writes nothing and leaves the state unusable (every later commit,
    /// rollback or check fails).
    pub fn commit<T>(
        &mut self,
        s: &mut Store,
        kind: &'static str,
        extra: impl FnOnce(&Step<'_>) -> Result<T>,
    ) -> Result<T> {
        let staged = self.stage(kind)?;
        let r = s.step(|t| {
            (staged.write)(t)?;
            extra(t)
        });
        if let Err(e) = &r {
            self.poisoned = Some(format!("commit failed: {e:#}"));
        }
        r
    }

    /// The write of a step whose store failed it: the state is unusable
    /// from now on.
    pub fn failed(&mut self, why: &str) {
        self.poisoned = Some(format!("commit failed: {why}"));
    }

    /// Roll back the step: the rows it changed go back to the values they
    /// had before it, from the pre-images the core took in memory
    /// ([`NetNode::roll_back`]: the cost is the step's, not the state's,
    /// and nothing is read from the rows), and so does the driver, except
    /// its metrics if `keep_metrics` (a refused message's counters survive
    /// until the next commit writes them). Volatile core state:
    /// `sync_replied` goes back, `refresh_scheduled` is derived from the
    /// timers again, `last_heard` keeps what the step heard (never read).
    ///
    /// In debug builds, given `s` holding every earlier step's rows (the
    /// store is not on its own thread: startup, tests), the pre-images are
    /// checked against them.
    pub fn roll_back(&mut self, s: Option<&Store>, keep_metrics: bool) -> Result<()> {
        self.ensure_sound()?;
        let keys = self.node.touched();
        #[cfg(debug_assertions)]
        if let Some(s) = s {
            let pre = self.node.pre_images()?;
            let rows = committed(s, &keys)?;
            ensure!(
                pre == rows,
                "pre-images {pre:?} differ from the rows {rows:?}"
            );
        }
        #[cfg(not(debug_assertions))]
        let _ = s;
        if let Err(e) = self.node.roll_back() {
            self.poisoned = Some(format!("rollback failed: {e:#}"));
            return Err(e);
        }
        let metrics = std::mem::take(&mut self.driver.metrics);
        self.driver = self.committed.clone();
        if keep_metrics {
            self.driver.metrics = metrics;
        }
        self.node.refresh_scheduled = self.refresh_pending();
        let st = &mut self.stats;
        st.rollbacks += 1;
        st.rolled_back_rows += keys.len() as u64;
        Ok(())
    }

    /// Fail unless the core is at a commit point: a change it recorded
    /// outside a step would never be written.
    /// A violation poisons the state (see [`State::ensure_sound`]).
    pub fn ensure_clean(&mut self) -> Result<()> {
        self.ensure_sound()?;
        if self.node.has_changes() {
            let why = format!("the core changed outside a step: {:?}", self.node.touched());
            self.poisoned = Some(why.clone());
            bail!(why);
        }
        Ok(())
    }

    /// Fail if memory and rows may disagree (see `poisoned`).
    pub fn ensure_sound(&self) -> Result<()> {
        match &self.poisoned {
            Some(why) => bail!("node state unusable until restart: {why}"),
            None => Ok(()),
        }
    }

    fn refresh_pending(&self) -> bool {
        self.driver
            .timers
            .iter()
            .any(|(_, t)| matches!(t, Timer::SubRefresh))
    }
}

fn read_timers(c: &Connection) -> Result<BTreeMap<(i64, Vec<u8>), u32>> {
    let mut st = c.prepare("SELECT at, timer, n FROM timers")?;
    let rows = st.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get::<_, i64>(2)?))
    })?;
    let mut out = BTreeMap::new();
    for r in rows {
        let (at, t, n) = r?;
        out.insert((at, t), u32_of(n, "timer count")?);
    }
    Ok(out)
}

/// Run `sql` with `p` and collect its rows through `f` (row reading is
/// infallible here; conversion errors come from `f`).
fn each<T, R>(
    c: &Connection,
    sql: &str,
    p: &[&dyn ToSql],
    get: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<R>,
    mut f: impl FnMut(R) -> Result<T>,
) -> Result<Vec<T>> {
    let mut st = c.prepare_cached(sql)?;
    let rows = st.query_map(p, get)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(f(r?)?);
    }
    Ok(out)
}

/// The core's persisted state as stored, in [`NetNode::rows`]'s form.
pub fn rows(s: &Store) -> Result<Rows> {
    read_rows(s.conn())
}

/// `node_meta` columns: node_id, next_msg, next_sweep, clock_s.
type MetaRow = (Vec<u8>, i64, i64, i64);
/// `retained` columns: src, id, expires, fwd, then the replay copy's
/// seq, tag, at, from, len (all null without one).
type RetainedRow = (
    Vec<u8>,
    Vec<u8>,
    i64,
    Option<Vec<u8>>,
    Option<(i64, Vec<u8>, i64, Option<Vec<u8>>, i64)>,
);
/// `trees` columns: tag, roots, local, joined_at, up.
type TreeRow = (Vec<u8>, Vec<u8>, i64, Option<i64>, Option<Vec<u8>>);

// Each table's reader takes a `WHERE` clause (empty: every row) and its
// parameters, so a whole load and the lookup of one row share the
// decoding and its checks.

fn read_seen(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(MsgKey, Seen)>> {
    each(
        c,
        &format!("SELECT src, id, expires, digest FROM seen {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?, r.get(3)?)),
        |(src, id, e, d)| {
            let s = Seen {
                expires: uint(e, "seen expiry")?,
                digest: arr(d, "seen digest")?,
            };
            Ok((key_of(src, id)?, s))
        },
    )
}

/// Retained messages.
fn read_retained(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<BTreeMap<MsgKey, Retained>> {
    let mut out = BTreeMap::new();
    for (k, r) in each(
        c,
        &format!(
            "SELECT src, id, expires, fwd, r_seq, r_tag, r_at, r_from, r_len FROM retained {w}"
        ),
        p,
        |r| {
            let replay = match r.get::<_, Option<i64>>(4)? {
                Some(seq) => Some((seq, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
                None => None,
            };
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, replay))
        },
        |(src, id, expires, fwd, replay): RetainedRow| {
            let r = Retained {
                expires: uint(expires, "retained expiry")?,
                fwd: fwd
                    .map(|b| {
                        NetMessage::decode(&b, &crate::crypto::Ed25519).context("forwarded message")
                    })
                    .transpose()?,
                replay: replay
                    .map(|(seq, tag, at, from, len)| -> Result<ReplayCopy> {
                        Ok(ReplayCopy {
                            seq: uint(seq, "replay seq")?,
                            tag: GroupTag(arr(tag, "replay tag")?),
                            at: uint(at, "replay time")?,
                            from: from.map(branch).transpose()?,
                            len: usize::try_from(len).context("replay length")?,
                        })
                    })
                    .transpose()?,
            };
            Ok((key_of(src, id)?, r))
        },
    )? {
        out.insert(k, r);
    }
    Ok(out)
}

fn read_catch_up(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(Obligation, Owed)>> {
    each(
        c,
        &format!("SELECT peer, since FROM catch_up {w}"),
        p,
        |r| Ok((r.get(0)?, r.get::<_, i64>(1)?)),
        |(peer, since)| {
            let o = Obligation::CatchUp(branch(peer)?);
            Ok((o, Owed::Since(uint(since, "catch-up cursor")?)))
        },
    )
}

/// Trees with their branches.
fn read_trees(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<BTreeMap<GroupTag, Tree>> {
    let mut out = BTreeMap::new();
    for (tag, t) in each(
        c,
        &format!("SELECT tag, roots, local, joined_at, up FROM trees {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        |(tag, roots, local, joined_at, up): TreeRow| {
            let up = up.map(branch).transpose()?;
            let t = Tree {
                roots: crate::store::roots_of(&roots).context("tree roots")?,
                local: bool_of(local, "tree local")?,
                down: BTreeMap::new(),
                joined_at: joined_at.map(|j| uint(j, "joined_at")).transpose()?,
                up,
                caps: BTreeMap::new(),
            };
            Ok((GroupTag(arr(tag, "tree tag")?), t))
        },
    )? {
        out.insert(tag, t);
    }
    for (tag, b, exp, cap) in each(
        c,
        &format!("SELECT tag, peer, expires, cap, member FROM tree_branches {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        |(tag, peer, exp, cap, member): (Vec<u8>, Vec<u8>, i64, Vec<u8>, i64)| {
            Ok((
                GroupTag(arr(tag, "branch tag")?),
                branch(peer)?,
                uint(exp, "branch expiry")?,
                BranchCap {
                    cap: Capability::decode(&cap).context("branch capability")?,
                    member: bool_of(member, "branch member")?,
                },
            ))
        },
    )? {
        let Some(t) = out.get_mut(&tag) else {
            bail!("a branch of tree {tag:?} without its tree row");
        };
        t.down.insert(b, exp);
        t.caps.insert(b, cap);
    }
    Ok(out)
}

// Membership rows (`subs`, `publish`, `revoked`) hold spec/net.md
// encodings: they outlive a state reset (`store::MEMBERSHIP_SCHEMA`).

fn read_subs(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(GroupTag, Sub)>> {
    each(
        c,
        &format!("SELECT tag, roots, cap FROM subs {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        |(tag, roots, cap): (Vec<u8>, Vec<u8>, Option<Vec<u8>>)| {
            let cap = cap
                .map(|b| Capability::decode(&b).context("subscription capability"))
                .transpose()?;
            let roots = crate::store::roots_of(&roots)?;
            Ok((GroupTag(arr(tag, "subscription tag")?), Sub { roots, cap }))
        },
    )
}

fn read_publish(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(GroupTag, Capability)>> {
    each(
        c,
        &format!("SELECT tag, cap FROM publish {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?)),
        |(tag, cap): (Vec<u8>, Vec<u8>)| {
            let tag = GroupTag(arr(tag, "publish tag")?);
            let cap = Capability::decode(&cap).context("publish capability")?;
            ensure!(cap.tag() == tag, "publish capability under another group");
            Ok((tag, cap))
        },
    )
}

type RevKey = (GroupTag, NodeId, u8);

fn read_revoked(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(RevKey, Revocation)>> {
    each(
        c,
        &format!("SELECT tag, subject, right, rev FROM revoked {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)?, r.get(3)?)),
        |(tag, subject, right, rev): (Vec<u8>, Vec<u8>, i64, Vec<u8>)| {
            let tag = GroupTag(arr(tag, "revocation tag")?);
            let subject = NodeId(arr(subject, "revocation subject")?);
            let right = u8::try_from(right).context("revoked right")?;
            let rev = Revocation::decode(&rev).context("revocation")?;
            ensure!(
                rev.tag() == tag && rev.subject == subject && rev.rights & right != 0,
                "revocation row under another key"
            );
            Ok(((tag, subject, right), rev))
        },
    )
}

// Network revocation records (`net_revoked`) are enrollment rows, in their
// spec/net.md encoding: they outlive a state reset
// (`store::ENROLLMENT_SCHEMA`), as a revocation is permanent.

fn read_net_revoked(
    c: &Connection,
    w: &str,
    p: &[&dyn ToSql],
) -> Result<Vec<(NodeId, NetRevocation)>> {
    each(
        c,
        &format!("SELECT subject, rec FROM net_revoked {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?)),
        |(subject, rec): (Vec<u8>, Vec<u8>)| {
            let subject = NodeId(arr(subject, "network revocation subject")?);
            let rec = NetRevocation::decode(&rec).context("network revocation")?;
            ensure!(
                rec.subject == subject,
                "network revocation row under another subject"
            );
            Ok((subject, rec))
        },
    )
}

type VerifiedEntry = ([u8; 8], (Capability, Option<[u8; mesh_core::msg::PUB_LEN]>));

fn read_verified(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<VerifiedEntry>> {
    use mesh_core::msg::{CAP_LEN, Crypto as _, PUB_LEN};
    each(
        c,
        &format!("SELECT ref, cap FROM verified {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?)),
        |(r, raw): (Vec<u8>, Vec<u8>)| {
            let r: [u8; 8] = arr(r, "capability reference")?;
            let (cap_b, pub_key) = if raw.len() == CAP_LEN + PUB_LEN {
                let p: [u8; PUB_LEN] = raw[CAP_LEN..].try_into().expect("32 bytes");
                (&raw[..CAP_LEN], Some(p))
            } else {
                (&raw[..], None)
            };
            let cap = Capability::decode(cap_b).context("verified capability")?;
            ensure!(
                cap.reference() == r,
                "verified capability under another reference"
            );
            if let Some(p) = pub_key {
                ensure!(
                    crate::crypto::Ed25519.node_id_of(&p) == cap.node,
                    "verified public key does not match capability holder"
                );
            }
            Ok((r, (cap, pub_key)))
        },
    )
}

fn read_cap_sent(c: &Connection, w: &str, p: &[&dyn ToSql]) -> Result<Vec<(Branch, [u8; 8])>> {
    each(
        c,
        &format!("SELECT peer, ref FROM cap_sent {w}"),
        p,
        |r| Ok((r.get(0)?, r.get(1)?)),
        |(peer, r): (Vec<u8>, Vec<u8>)| Ok((branch(peer)?, arr(r, "capability reference")?)),
    )
}

fn read_rows(c: &Connection) -> Result<Rows> {
    let verified_rows = read_verified(c, "", &[])?;
    let mut verified = BTreeMap::new();
    let mut verified_pubs = BTreeMap::new();
    for (r, (cap, pub_key)) in verified_rows {
        verified.insert(r, cap);
        if let Some(p) = pub_key {
            verified_pubs.insert(r, p);
        }
    }
    let mut rows = Rows {
        seen: read_seen(c, "", &[])?.into_iter().collect(),
        retained: read_retained(c, "", &[])?,
        trees: read_trees(c, "", &[])?,
        subs: read_subs(c, "", &[])?.into_iter().collect(),
        publish: read_publish(c, "", &[])?.into_iter().collect(),
        revoked: read_revoked(c, "", &[])?.into_iter().collect(),
        net_revoked: read_net_revoked(c, "", &[])?.into_iter().collect(),
        verified,
        verified_pubs,
        cap_sent: read_cap_sent(c, "", &[])?.into_iter().collect(),
        ..Rows::default()
    };
    for (o, s) in read_catch_up(c, "", &[])? {
        rows.owed.insert(o, s);
    }
    Ok(rows)
}

/// At most one row: more means the key is not a key.
fn at_most_one<T>(v: Vec<T>, k: &RowKey) -> Result<Option<T>> {
    ensure!(v.len() <= 1, "{} rows for {k:?}", v.len());
    Ok(v.into_iter().next())
}

/// The committed value of each row in `keys` (a step's
/// [`NetNode::touched`]), as [`NetNode::revert`] takes them: one point
/// lookup per row, so a rollback reads what the step touched, never the
/// whole state.
pub fn committed(s: &Store, keys: &BTreeSet<RowKey>) -> Result<Vec<Change>> {
    let c = s.conn();
    keys.iter().map(|k| committed_row(c, k)).collect()
}

fn committed_row(c: &Connection, key: &RowKey) -> Result<Change> {
    const BY_MSG: &str = "WHERE src = ?1 AND id = ?2";
    const BY_TAG: &str = "WHERE tag = ?1";
    Ok(match *key {
        RowKey::Seen(k) => {
            let v = read_seen(c, BY_MSG, params![&k.src.0[..], &k.id.0[..]])?;
            Change::Seen(k, at_most_one(v, key)?.map(|(_, s)| s))
        }
        RowKey::Retained(k) => {
            let v = read_retained(c, BY_MSG, params![&k.src.0[..], &k.id.0[..]])?;
            let v = at_most_one(v.into_iter().collect(), key)?;
            Change::Retained(k, v.map(|(_, r)| Box::new(r)))
        }
        RowKey::Owed(o) => {
            let Obligation::CatchUp(b) = o;
            let v = read_catch_up(c, "WHERE peer = ?1", params![&b.0[..]])?;
            Change::Owed(o, at_most_one(v, key)?.map(|(_, s)| s))
        }
        RowKey::Tree(tag) => {
            let v = read_trees(c, BY_TAG, params![&tag.0[..]])?;
            let v = at_most_one(v.into_iter().collect(), key)?;
            Change::Tree(tag, v.map(|(_, t)| t))
        }
        RowKey::Sub(tag) => {
            let v = read_subs(c, BY_TAG, params![&tag.0[..]])?;
            Change::Sub(tag, at_most_one(v, key)?.map(|(_, sub)| sub))
        }
        RowKey::Publish(tag) => {
            let v = read_publish(c, BY_TAG, params![&tag.0[..]])?;
            Change::Publish(tag, at_most_one(v, key)?.map(|(_, cap)| cap))
        }
        RowKey::Revoked((tag, subject, right)) => {
            let v = read_revoked(
                c,
                "WHERE tag = ?1 AND subject = ?2 AND right = ?3",
                params![&tag.0[..], &subject.0[..], right],
            )?;
            Change::Revoked((tag, subject, right), at_most_one(v, key)?.map(|(_, r)| r))
        }
        RowKey::NetRevoked(subject) => {
            let v = read_net_revoked(c, "WHERE subject = ?1", params![&subject.0[..]])?;
            Change::NetRevoked(subject, at_most_one(v, key)?.map(|(_, r)| r))
        }
        RowKey::Verified(r) => {
            let v = read_verified(c, "WHERE ref = ?1", params![&r[..]])?;
            Change::Verified(r, at_most_one(v, key)?.map(|(_, cap)| cap))
        }
        RowKey::CapSent((b, r)) => {
            let v = read_cap_sent(c, "WHERE peer = ?1 AND ref = ?2", params![&b.0[..], &r[..]])?;
            Change::CapSent((b, r), at_most_one(v, key)?.is_some())
        }
    })
}

#[cfg(test)]
#[path = "persist_tests.rs"]
mod tests;

/// Timers are minicbor maps (results/migrations.md §4). Rows written
/// before stay readable: these are the minicbor encodings of state 27, and a
/// change that can't read them fails here. A variant this build doesn't
/// know is an error, never skipped.
#[cfg(test)]
mod timer_format {
    use super::*;

    #[test]
    fn timers_read_as_written_and_refuse_unknown_variants() {
        let samples = [
            (Timer::SubRefresh, "8200a0"),
            (
                Timer::Rejoin(GroupTag([7; 16])),
                "8201a1005007070707070707070707070707070707",
            ),
            (Timer::Announce, "8202a0"),
            (
                Timer::PassOn {
                    origin: NodeId([1; 16]),
                    link: 2,
                    seq: 3,
                },
                "8203a300500101010101010101010101010101010101020203",
            ),
        ];
        for (t, hex) in samples {
            let b = minicbor::to_vec(&t).unwrap();
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            assert_eq!(h, hex, "{t:?}");
            assert_eq!(format!("{:?}", timer_of(&b).unwrap()), format!("{t:?}"));
        }
        assert!(timer_of(&[0x82, 0x09, 0xa0]).is_err(), "an unknown variant");
        let mut b = minicbor::to_vec(Timer::SubRefresh).unwrap();
        b.push(0);
        assert!(timer_of(&b).is_err(), "a trailing byte");
    }
}
