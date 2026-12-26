//! Durable node state in SQLite: WAL with `synchronous=FULL`.
//!
//! The rule is a **transactional outbox**: every step of the node (one
//! input and the effects it produces) commits the rows of the core's state
//! it changed (`crate::persist`: the dedup set, retained messages,
//! obligations, trees...), the link scheduler's entry changes (`outbox`
//! rows: one per `link_sched::Entry`) and inbox rows (application
//! deliveries) in one transaction: the daemon's store thread commits the
//! steps queued behind its last commit as one transaction, a batch
//! (`daemon::sink`). Only after that commit are messages sent, `ACCEPTED`
//! replied, or the application notified. A crash at any point either
//! loses whole steps (they are redone from the peers' retries) or keeps
//! all of them (the outbox drives the remaining work after restart).

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use link_sched::{Change, EntryId, Kind, State, Stream};
use mesh_core::{GroupTag, MsgId, MsgKey, NodeId, SEC, Time};
use mesh_link::{InterfaceId, LinkId, PeerId};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension as _, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};

use crate::migrate::{self, Track, table_exists};

/// State schema version: everything but enrollment and membership
/// (custody, routing, the outbox and inbox, the core's other rows). A
/// database from the floor up is converted on open ([`crate::migrate`],
/// [`STATE`]); any other version is refused. `node reset-state`
/// ([`Store::reset_state`]) discards that state whatever its version,
/// and migrates enrollment and membership.
/// 9: the core's state lives only in its rows (`crate::persist`); the
/// whole-state `snapshot` key of 8 is gone.
///
/// Until 26 the core's rows were postcard (`crate::persist`), so a field
/// added to, removed from or reordered in a persisted type was a bump;
/// since 26 they hold wire bytes, columns and minicbor, and only a removal
/// or a table change is (results/migrations.md §4).
/// 11: network messages are version 2 (lifetime and age); every stored
/// time is on the node clock (`crate::clock`), checkpointed in
/// `node_meta`.
/// 13: an `outbox` row is owed to a neighbor and names no interface (the
/// link is chosen when it is sent); the core's metrics lost a counter.
/// 14: one catch-up cursor per neighbor (`catch_up` has no `on_rejoin`).
/// 15: network messages have a router-join flag.
/// 16: an `outbox` row may be `rejected` (the peer refused it for good),
/// which replaces the core's `refused` table; the core's metrics lost a
/// counter.
/// 17: the core's metrics lost the simulator's media and link counters;
/// `Timer` lost `Flood`.
/// 18: held copies are gone (the `held` table, the held obligation and
/// copy kind); the core's metrics lost `replay_evicted_age`.
/// 19: `outbox` has no `UNIQUE (peer, key_src, key_id)`: the link
/// scheduler deduplicates per (neighbor, key) in memory, and every write
/// addresses a row by its entry id. New databases use [`PAGE_SIZE`] pages.
/// 20: an `inbox` row names the application it is for (`app`).
/// 21: a tree branch keeps the capability it brought (`cap`, `member`).
/// 22: the core's metrics lost `branch_failed_gave_up`.
/// 23: routes come from announces, in memory: `routes_learned` is gone;
/// `Timer` gained `Announce`.
/// 24: an `inbox` row's `payload` is its last column, so reading the
/// others doesn't follow the payload's overflow pages.
/// 25: `Capability` lost `expiry_s` and `Revocation` lost `issued_s`.
/// 26: store-and-forward is gone (the `retained_wire` and `stored` tables,
/// the stored obligation and copy kind); the core's metrics lost `stored`,
/// `store_retries`, `store_peak_bytes`, `custody_deferred` and
/// `custody_refused`.
/// 27: signed objects start with a format byte and messages are version
/// 3 (spec/net.md); no postcard (results/storage_encoding.md): messages
/// and capabilities are their wire and spec bytes, the replay copy is
/// columns of `retained`, tree roots concatenated ids, timers minicbor;
/// the node row keeps no counters.
/// 28: network messages are version 4 (spec/net.md) and `verified` rows
/// may append the holder's 32-byte public key.
/// 29: network messages are version 5 (`CompactRef` omits `src`/`dest`/`pub`,
/// 2-bit priority packed into `flags`, redundant `payload_len` dropped).
/// 30: `inbox.meta` nullable BLOB storing [`crate::app::DeliveryMeta`]
/// (spec/app.md §5). **The floor:** no earlier version is upgradable;
/// the history above is for reference only.
pub const SCHEMA: u32 = 30;

/// The WAL size (bytes) a checkpoint reset cuts the file back to: twice
/// the [`crate::iostat::AUTOCHECKPOINT`] frames of `page`-byte pages.
fn wal_limit(page: i64) -> i64 {
    2 * i64::from(crate::iostat::AUTOCHECKPOINT) * (page + 24) + 32
}

/// Create the database file (mode 0600) if absent, and refuse one others
/// can read, as with the node key: it holds medium keys and invite
/// secrets, wherever `db` puts it. SQLite gives the WAL the main file's
/// mode (and an exclusive lock makes no `-shm`). The mode is checked after
/// creating too: a filesystem that ignores modes (FAT, exFAT) is refused
/// at once, not on the next start.
fn private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("creating {}", path.display())));
        }
    }
    // Not `metadata`: that follows a symlink, and one planted here would
    // have the daemon write its secrets through it.
    let meta = std::fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file(),
        "node database {} is not a regular file (a symlink is refused)",
        path.display()
    );
    let mode = meta.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "node database {} is open to others ({mode:o}); its filesystem must keep Unix modes",
        path.display()
    );
    Ok(())
}

/// Defensive settings and resource bounds for a connection that reads a
/// database image from a backup, before anything in it is trusted
/// (spec/vault.md §6).
#[cfg(any(feature = "backup", feature = "at-rest"))]
pub(crate) fn harden_untrusted_sqlite(conn: &Connection) -> Result<()> {
    use rusqlite::ffi;

    conn.set_db_config(rusqlite::config::DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    // SAFETY: `conn.handle()` is a live `sqlite3*` and each constant is a
    // valid SQLite limit identifier with a positive bound.
    unsafe {
        ffi::sqlite3_limit(conn.handle(), ffi::SQLITE_LIMIT_LENGTH, 34 * 1024 * 1024);
        ffi::sqlite3_limit(conn.handle(), ffi::SQLITE_LIMIT_SQL_LENGTH, 16_384);
        ffi::sqlite3_limit(conn.handle(), ffi::SQLITE_LIMIT_EXPR_DEPTH, 32);
    }
    Ok(())
}

/// Database page size (bytes) for a new database file. Every commit writes
/// each page it touched in whole, and a step touches about one leaf per
/// B-tree it changes, so bytes written per message fall almost in
/// proportion to the page size: 512 B writes about a quarter of what the
/// 4 KB default does (`results/r3_2/amplification.md`,
/// `results/r3_2/storage_tune.md`). An existing file keeps its own size.
pub const PAGE_SIZE: i64 = 512;

/// Enrollment schema version, kept on its own (in the `enrollment` table)
/// so that resetting the state never touches it: who this node is
/// enrolled with (`peers`), the invitations it issued with the serial of
/// the credential each one issues (`invites`), and its network: the
/// origination key and this node's own credential chain (`enrollment`
/// rows `origination` and `chain`, spec/enroll.md encodings), and the
/// network revocation records it holds (`net_revoked`, spec/net.md
/// encodings: a revocation is permanent), and the radio media it holds the
/// link keys of (`media`, spec/link.md). The node key is a file of its
/// own.
/// 1: the first.
/// 2: credentials replace roles and invite rights.
/// 3: `net_revoked`.
/// 4: `media`.
/// 5: `peers.is_default` is `inviter`: the inviter's link is no route
/// (spec/enroll.md §6).
/// 6: `media.radio`: a medium carries its radio parameters
/// (spec/enroll.md §4).
/// 7: network revocation records start with a format byte (spec/net.md,
/// Format versions).
/// 8: persist the requesting admin on delegated invitations. The floor:
/// no earlier version is upgradable.
pub const ENROLLMENT_SCHEMA: u32 = 8;

/// Membership schema version, kept on its own (in the `membership`
/// table) like enrollment, so a state reset keeps the node in its groups:
/// its own subscriptions as the application asked for them (`subs`: tag,
/// roots, capability; `sub_apps`: the application that made each, and
/// the group's mailboxes), its publish capabilities (`publish`), the
/// revocations it holds, its own and others' (`revoked`), and the
/// applications' idempotency keys (`app_requests`), so a request replayed
/// after a reset is not sent twice, and what the node holds as a mailbox
/// (spec/mailbox.md): the groups it serves (`mailbox_groups`, each with its
/// subscription) and their logs (`mailbox_log`), kept for days, not for a
/// message's lifetime. Trees, branches and everything a
/// node relays for others are state, rebuilt from these and the network.
///
/// Values are the spec/net.md encodings (capability, revocation, 16-byte node
/// ids), pinned by its test vectors, never an encoding of the core's types:
/// a binary of another state schema must still read them.
/// 1: the first.
/// 2: `sub_apps`; `app_requests` keys are per application and expire.
/// 3: the mailbox's groups and logs (`mailbox_groups`, `mailbox_log`).
/// 4: a subscription's pull cursor and the mailbox that last served it
/// (`sub_apps`).
/// 5: capabilities and revocations are 121 bytes: no expiry, no issue
/// time.
/// 6: capabilities and revocations start with a format byte (spec/net.md,
/// Format versions). The floor: no earlier version is upgradable.
/// 7: `mailbox_groups.bytes` includes 128 bytes of fixed per-row overhead per
/// logged entry (spec/mailbox.md §4, N23).
/// 8: `push_endpoints` and `push_tags` for home server wake-up push notifications.
pub const MEMBERSHIP_SCHEMA: u32 = 8;

/// Per-row metadata overhead charged alongside `length(payload)` against a
/// served group's mailbox quota (matches inbox accounting; spec/mailbox.md §4).
pub const MAILBOX_ROW_OVERHEAD: u64 = 128;

fn migrate_membership_6_to_7(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "DROP TRIGGER IF EXISTS mailbox_log_in;
         DROP TRIGGER IF EXISTS mailbox_log_out;
         UPDATE mailbox_groups SET bytes = COALESCE(
             (SELECT SUM(length(payload) + 128) FROM mailbox_log
              WHERE mailbox_log.tag = mailbox_groups.tag),
             0
         );",
    )?;
    Ok(())
}

fn migrate_membership_7_to_8(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS push_endpoints (
             node BLOB PRIMARY KEY,
             url TEXT NOT NULL,
             auth_token TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         ) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS push_tags (
             node BLOB NOT NULL REFERENCES push_endpoints (node) ON DELETE CASCADE,
             tag BLOB NOT NULL,
             PRIMARY KEY (node, tag)
         ) WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS push_tags_tag ON push_tags (tag);",
    )?;
    Ok(())
}

const MEMBERSHIP_STEPS: [migrate::Step; 2] = [
    migrate::Step {
        from: 6,
        to: 7,
        run: migrate_membership_6_to_7,
    },
    migrate::Step {
        from: 7,
        to: 8,
        run: migrate_membership_7_to_8,
    },
];

/// The state tables' version track ([`SCHEMA`], in `kv`).
pub const STATE: Track = Track {
    name: "state",
    latest: SCHEMA,
    floor: SCHEMA,
    steps: &[],
    read: state_version,
};

/// The enrollment tables' version track ([`ENROLLMENT_SCHEMA`]).
pub const ENROLLMENT_TRACK: Track = Track {
    name: "enrollment",
    latest: ENROLLMENT_SCHEMA,
    floor: ENROLLMENT_SCHEMA,
    steps: &[],
    read: |tx| kept_version(tx, "enrollment"),
};

/// The membership tables' version track ([`MEMBERSHIP_SCHEMA`]).
pub const MEMBERSHIP_TRACK: Track = Track {
    name: "membership",
    latest: MEMBERSHIP_SCHEMA,
    floor: 6,
    steps: &MEMBERSHIP_STEPS,
    read: |tx| kept_version(tx, "membership"),
};

/// Every track of `node.db`.
pub const TRACKS: [&Track; 3] = [&STATE, &ENROLLMENT_TRACK, &MEMBERSHIP_TRACK];

/// The membership tables: never dropped by a state reset.
const MEMBERSHIP_TABLES: [&str; 10] = [
    "membership",
    "subs",
    "sub_apps",
    "publish",
    "revoked",
    "app_requests",
    "mailbox_groups",
    "mailbox_log",
    "push_endpoints",
    "push_tags",
];

/// `kv` key: the message-id counter a state reset kept (big-endian i64),
/// taken by the node created next (`persist::State::open`).
pub const RESET_NEXT_MSG: &str = "reset_next_msg";

/// `kv` key: starting LoRa boot epoch seeded by an identity restore
/// (big-endian u16, spec/backup.md §5) so newly configured radio interfaces
/// start past neighbors' remembered `(boot, window)` replay state.
pub const BACKUP_BOOT_FLOOR: &str = "backup_boot_floor";

/// The enrollment tables: never dropped by a state reset.
const ENROLLMENT_TABLES: [&str; 5] = ["enrollment", "peers", "invites", "net_revoked", "media"];

/// An `outbox` row: one link scheduler entry, owed to a neighbor.
pub type OutboxEntry = link_sched::Entry<PeerId>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxRow {
    /// The application it is for.
    pub app: String,
    pub msg_id: [u8; 8],
    pub src: [u8; 16],
    /// The group it was published to; `None`: unicast to this node.
    pub group: Option<[u8; 16]>,
    pub payload: Vec<u8>,
    /// Unix microseconds when it was accepted (wall clock: for display).
    pub at: i64,
    /// When the message expires here (node clock, s).
    pub expires: i64,
    /// Optional delivery metadata (live hop info or mailbox).
    pub meta: Option<crate::app::DeliveryMeta>,
}

/// Fields needed to index an unacknowledged delivery in memory.
pub(crate) struct InboxMeta<'a> {
    pub src: [u8; 16],
    pub msg_id: [u8; 8],
    pub app: &'a str,
    pub payload_len: u64,
    pub group: Option<[u8; 16]>,
    pub expires: i64,
    /// Immediate authenticated ingress neighbor for a live delivery, if any.
    pub via: Option<[u8; 16]>,
}

impl<'a> InboxMeta<'a> {
    pub(crate) fn from_row(row: &'a InboxRow) -> Self {
        Self {
            src: row.src,
            msg_id: row.msg_id,
            app: &row.app,
            payload_len: row.payload.len() as u64,
            group: row.group,
            expires: row.expires,
            via: row
                .meta
                .as_ref()
                .and_then(crate::app::DeliveryMeta::live_via),
        }
    }
}

/// An acknowledged inbox row kept: source, message id, and when its
/// message expires (node clock, s).
pub type AckedKey = ([u8; 16], [u8; 8], i64);

const INBOX_COLS: &str = "app, msg_id, src, at, expires, grp, meta, payload";

fn inbox_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<InboxRow> {
    let meta = r
        .get::<_, Option<Vec<u8>>>(6)?
        .map(|b| {
            crate::app::DeliveryMeta::decode(&b)
                .map_err(|e| conversion(6, format!("inbox meta: {e:#}")))
        })
        .transpose()?
        .flatten();
    Ok(InboxRow {
        app: r.get(0)?,
        msg_id: blob8(r.get::<_, Vec<u8>>(1)?)?,
        src: blob16(r.get::<_, Vec<u8>>(2)?)?,
        at: r.get(3)?,
        expires: r.get(4)?,
        group: r.get::<_, Option<Vec<u8>>>(5)?.map(blob16).transpose()?,
        meta,
        payload: r.get(7)?,
    })
}

/// An application's idempotency key: (application, key).
pub type IdemKey = (String, [u8; 16]);

/// What an idempotency key names (`app_requests`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Idem {
    pub msg_id: MsgId,
    /// When the message expires here (node clock, s).
    pub expires: i64,
}

/// The application that made a local subscription, the group's
/// mailboxes, and where pulling from them stands (`sub_apps`;
/// spec/mailbox.md §6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubApp {
    pub app: String,
    pub mailboxes: Vec<NodeId>,
    /// The last message of the group this node received, live or pulled.
    pub cursor: Option<(NodeId, MsgId)>,
    /// The mailbox that last answered a pull with a `Batch`.
    pub pulled_from: Option<NodeId>,
}

/// One entry of a mailbox's log, as it is served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxEntry {
    pub src: NodeId,
    pub msg_id: MsgId,
    pub payload: Vec<u8>,
}

/// A device's registered wake-up push endpoint (`push_endpoints`).
#[cfg(feature = "push")]
#[derive(Clone, PartialEq, Eq)]
pub struct PushEndpoint {
    pub node: NodeId,
    pub url: String,
    pub auth_token: String,
    pub updated_at: i64,
}

#[cfg(feature = "push")]
impl std::fmt::Debug for PushEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushEndpoint")
            .field("node", &self.node)
            .field("url", &self.url)
            .field(
                "auth_token",
                &format!("[REDACTED; {} bytes]", self.auth_token.len()),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

pub struct Store {
    // Declared before `io`: the connection (and its WAL hook, which points
    // into `io`) is dropped first.
    conn: Connection,
    io: crate::iostat::Shared,
    commits: Commits,
    written: Tally,
    /// What the batches of steps committed through this store wrote
    /// (`daemon::sink`).
    pub batches: BatchStats,
}

/// The daemon's batches of steps (one transaction each, `daemon::sink`),
/// for the status report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchStats {
    /// Batches committed, and the steps in them.
    pub batches: u64,
    pub steps: u64,
    /// Bytes SQLite wrote (WAL and database file, checkpoints included)
    /// during the batches' transactions, in all, in the last one, and in
    /// the largest.
    pub bytes: u64,
    pub last: u64,
    pub max: u64,
    /// Rows written (inserted, updated or deleted) by the batches.
    pub rows: u64,
    /// Steps per batch: counts per upper bound ([`BATCH_BUCKETS`]), the
    /// last bucket everything larger.
    pub per_batch: Vec<u64>,
    /// From a step's commit in memory to its batch being durable: counts
    /// per upper bound in ms ([`COMMIT_BUCKETS_MS`]), the last bucket
    /// everything slower.
    pub durable_lag: Vec<u64>,
    pub durable_lag_max_micros: u64,
}

pub const BATCH_BUCKETS: [u64; 7] = [1, 2, 4, 8, 16, 32, 64];

/// The bucket of `v` among upper bounds `bounds` (the last: above all).
pub fn bucket(bounds: &[u64], v: u64) -> usize {
    bounds.iter().position(|b| v <= *b).unwrap_or(bounds.len())
}

/// Rows written (inserted, updated or deleted) per table.
pub type Tally = BTreeMap<String, u64>;

/// The table a write statement names (`INSERT ... INTO t`, `UPDATE t`,
/// `DELETE FROM t`).
fn table_of(sql: &str) -> &str {
    let mut words = sql.split_whitespace();
    while let Some(w) = words.next() {
        if matches!(w, "INTO" | "FROM" | "UPDATE") {
            return words
                .next()
                .map_or("?", |t| t.split('(').next().unwrap_or(t));
        }
    }
    "?"
}

/// Transaction timing (`Store::step`), for the status report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commits {
    pub count: u64,
    pub failed: u64,
    pub micros: u64,
    pub max_micros: u64,
    /// Counts per upper bound in ms ([`COMMIT_BUCKETS_MS`]); the last
    /// bucket is everything slower.
    pub histogram: Vec<u64>,
}

pub const COMMIT_BUCKETS_MS: [u64; 10] = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000];

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self::open_or_reset(path, false, None)?.0)
    }

    /// Open a SQLCipher-encrypted `node.db` using a raw 256-bit `K_node_db` key
    /// (spec/vault.md §4.2).
    #[cfg(feature = "at-rest")]
    pub fn open_with_key(path: &Path, key: &[u8; 32]) -> Result<Self> {
        Ok(Self::open_or_reset(path, false, Some(key))?.0)
    }

    /// Discard the state of a stopped node's database, whatever its state
    /// schema, keeping its enrollment, and recreate the state tables
    /// empty at [`SCHEMA`], in one transaction. Gone: messages this node
    /// held in custody, its outbox and unacknowledged inbox, trees and
    /// routes. Kept: enrollment ([`ENROLLMENT_SCHEMA`]), membership
    /// ([`MEMBERSHIP_SCHEMA`]: subscriptions, publish capabilities,
    /// revocations, application idempotency keys), the radio boot counters
    /// with the restore floor ([`BACKUP_BOOT_FLOOR`]) and the message-id
    /// counter ([`RESET_NEXT_MSG`]); the daemon rebuilds the trees from the
    /// subscriptions when it starts (`NetNode::restore_subscriptions`).
    /// Returns the rows discarded per table.
    pub fn reset_state(path: &Path) -> Result<Vec<(String, u64)>> {
        ensure!(path.exists(), "no node database at {}", path.display());
        Ok(Self::open_or_reset(path, true, None)?.1)
    }

    #[cfg(feature = "at-rest")]
    pub fn reset_state_with_key(path: &Path, key: &[u8; 32]) -> Result<Vec<(String, u64)>> {
        ensure!(path.exists(), "no node database at {}", path.display());
        Ok(Self::open_or_reset(path, true, Some(key))?.1)
    }

    fn open_or_reset(
        path: &Path,
        reset: bool,
        db_key: Option<&[u8; 32]>,
    ) -> Result<(Self, Vec<(String, u64)>)> {
        let existing_db = std::fs::metadata(path).is_ok_and(|m| m.len() > 0);
        private_file(path)?;
        crate::iostat::register()?;
        let mut conn =
            Connection::open_with_flags_and_vfs(path, OpenFlags::default(), crate::iostat::VFS)?;
        let page: i64 = match db_key {
            Some(key) => {
                #[cfg(feature = "at-rest")]
                {
                    // Key + cipher params, then `locking_mode = EXCLUSIVE` *before*
                    // the first read (`validate_sqlcipher_key`) so SQLite keeps the
                    // WAL index in heap memory and never creates `node.db-shm`
                    // (spec/vault.md §4.2).
                    crate::vault::apply_sqlcipher_key(&conn, key, false)?;
                    conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
                    if existing_db {
                        crate::vault::validate_sqlcipher_key(&conn)?;
                    }
                    conn.pragma_update(None, "journal_mode", "WAL")?;
                    conn.pragma_update(None, "synchronous", "FULL")?;
                    conn.pragma_update(None, "secure_delete", "ON")?;
                    crate::vault::ENCRYPTED_PAGE_SIZE
                }
                #[cfg(not(feature = "at-rest"))]
                {
                    let _ = (key, existing_db);
                    bail!("node built without `at-rest` feature cannot open encrypted node.db")
                }
            }
            None => {
                let _ = existing_db;
                // Exclusive locking before the first WAL access keeps the WAL index
                // in heap memory: no `-shm` file and no shared mmap, which jffs2
                // (OpenWrt's flash filesystem) doesn't support. Only the daemon
                // opens this database.
                conn.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
                // Before the first write: a database file keeps the page size it
                // was created with (an existing one ignores this).
                conn.pragma_update(None, "page_size", PAGE_SIZE)?;
                conn.pragma_update(None, "journal_mode", "WAL")?;
                conn.pragma_update(None, "synchronous", "FULL")?;
                conn.pragma_query_value(None, "page_size", |r| r.get(0))?
            }
        };
        // The WAL file never shrinks by itself: a large transaction would
        // leave it at its high-water mark for good. Cut it back, when a
        // checkpoint resets it, to twice what the auto-checkpoint lets it
        // reach (frames of a page and a 24-byte header), so that only an
        // outlier is cut, not the overshoot of every cycle's last commit.
        conn.pragma_update(None, "journal_size_limit", wal_limit(page))?;
        // Foreign keys are switched on only after the migrations: with them
        // on, a step that rebuilds a table would cascade its deletes.
        // Room for every statement a step prepares: each `Step::exec`
        // write and the cached reads of this module and `crate::persist`
        // (a full read and a one-row lookup per table), about 100 in all.
        conn.set_prepared_statement_cache_capacity(128);
        let io = crate::iostat::stats_for(Path::new(
            conn.path()
                .ok_or_else(|| anyhow::anyhow!("database has no path"))?,
        ));
        // SAFETY: `io` is stored in the `Store` next to `conn`, which is
        // dropped first.
        unsafe { crate::iostat::install_wal_hook(&conn, &io) };
        // Migrating, creating the schema and recording its versions is one
        // transaction: a crash leaves either the old versions or the new.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(KV)?;
        if state_version(&tx)?.is_none() {
            let old: i64 = tx.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name != 'kv'",
                [],
                |r| r.get(0),
            )?;
            if old > 0 {
                return Err(anyhow::anyhow!("database predates schema versions"))
                    .context(migrate::Refused("node.db"));
            }
        } else {
            for table in ["enrollment", "membership"] {
                if !table_exists(&tx, table)? {
                    return Err(anyhow::anyhow!("database has no {table} table"))
                        .context(migrate::Refused("node.db"));
                }
            }
        }
        // A reset drops the state tables unread, whatever their version.
        if reset {
            migrate::run(&tx, "node.db", &[&ENROLLMENT_TRACK, &MEMBERSHIP_TRACK])?;
        } else {
            migrate::run(&tx, "node.db", &TRACKS)?;
        }
        let dropped = if reset { drop_state(&tx)? } else { Vec::new() };
        tx.execute_batch(ENROLLMENT)?;
        tx.execute_batch(MEMBERSHIP)?;
        // Links are named by (interface, peer id), never by an index or a
        // link-local address.
        tx.execute_batch(
            "-- The link scheduler's entries (`link_sched::Entry`), one row
            -- each, keyed by the scheduler's entry id. Times are node-clock µs.
            -- A removed entry's row is deleted; an accepted or rejected one
            -- keeps its row (without bytes) for dedup until the scheduler
            -- forgets it.
            CREATE TABLE IF NOT EXISTS outbox (
                id INTEGER PRIMARY KEY,
                peer BLOB NOT NULL,
                key_src BLOB NOT NULL,
                key_id BLOB NOT NULL,
                bytes BLOB NOT NULL,
                kind INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 4),
                subject BLOB,
                rights INTEGER,
                version INTEGER,
                sync INTEGER,
                stream INTEGER NOT NULL CHECK (stream BETWEEN 0 AND 2),
                stream_id BLOB,
                expires INTEGER NOT NULL,
                attempts INTEGER NOT NULL,
                next_try INTEGER NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'accepted', 'rejected'))
            );
            -- The payload last: at 512-byte pages nearly every one spills
            -- to overflow pages, which a read of a later column follows.
            CREATE TABLE IF NOT EXISTS inbox (
                app TEXT NOT NULL,
                src BLOB NOT NULL,
                msg_id BLOB NOT NULL,
                grp BLOB,
                at INTEGER NOT NULL,
                expires INTEGER NOT NULL,
                acked INTEGER NOT NULL DEFAULT 0,
                meta BLOB,
                payload BLOB NOT NULL,
                PRIMARY KEY (src, msg_id)
            );",
        )?;
        // The core's persisted state and the driver's, one row per entry
        // (see `crate::persist`).
        tx.execute_batch(crate::persist::TABLES)?;
        for (table, v) in [
            ("kv", SCHEMA),
            ("enrollment", ENROLLMENT_SCHEMA),
            ("membership", MEMBERSHIP_SCHEMA),
        ] {
            tx.execute(
                &format!(
                    "INSERT INTO {table} (k, v) VALUES ('schema', ?1)
                     ON CONFLICT (k) DO UPDATE SET v = excluded.v"
                ),
                params![v.to_string().as_bytes()],
            )?;
        }
        tx.commit()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok((
            Self {
                conn,
                io,
                commits: Commits {
                    histogram: vec![0; COMMIT_BUCKETS_MS.len() + 1],
                    ..Commits::default()
                },
                written: Tally::new(),
                batches: BatchStats {
                    per_batch: vec![0; BATCH_BUCKETS.len() + 1],
                    durable_lag: vec![0; COMMIT_BUCKETS_MS.len() + 1],
                    ..BatchStats::default()
                },
            },
            dropped,
        ))
    }

    /// Run one node step atomically.
    pub fn step<T>(&mut self, f: impl FnOnce(&Step<'_>) -> Result<T>) -> Result<T> {
        let start = std::time::Instant::now();
        let tx = self.conn.transaction()?;
        let step = Step {
            tx: &tx,
            written: Default::default(),
        };
        let out = f(&step)?;
        let written = step.written.into_inner();
        let committed = tx.commit();
        let us = start.elapsed().as_micros() as u64;
        let c = &mut self.commits;
        c.count += 1;
        c.micros += us;
        c.max_micros = c.max_micros.max(us);
        let b = COMMIT_BUCKETS_MS
            .iter()
            .position(|ms| us <= ms * 1000)
            .unwrap_or(COMMIT_BUCKETS_MS.len());
        c.histogram[b] += 1;
        if committed.is_err() {
            c.failed += 1;
        }
        committed?;
        for (t, n) in written {
            *self.written.entry(t).or_default() += n;
        }
        Ok(out)
    }

    /// Rows written per table by committed steps since this store was
    /// opened.
    pub fn written(&self) -> &Tally {
        &self.written
    }

    /// Rows per table now (a scan of each: for status, not for a step).
    pub fn row_counts(&self) -> Result<BTreeMap<String, u64>> {
        let mut st = self.conn.prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )?;
        let tables: Vec<String> = st
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = BTreeMap::new();
        for t in tables {
            let esc = t.replace('"', "\"\"");
            let n: i64 =
                self.conn
                    .query_row(&format!("SELECT count(*) FROM \"{esc}\""), [], |r| r.get(0))?;
            out.insert(t, u64::try_from(n)?);
        }
        Ok(out)
    }

    /// The connection, for reads outside a step (`crate::persist`).
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// I/O counters for this database (cumulative for the process).
    pub fn io(&self) -> crate::iostat::IoStats {
        *self.io.lock().unwrap()
    }

    /// Commit timing since this store was opened.
    pub fn commits(&self) -> &Commits {
        &self.commits
    }

    /// The directory holding the database file (`None`: in memory).
    pub fn dir(&self) -> Option<std::path::PathBuf> {
        let p = self.conn.path().filter(|p| !p.is_empty())?;
        Path::new(p).parent().map(Path::to_path_buf)
    }

    /// Size of the database file and its WAL, in bytes.
    pub fn file_sizes(&self) -> (u64, u64) {
        let Some(p) = self.conn.path() else {
            return (0, 0);
        };
        let len = |p: String| std::fs::metadata(p).map_or(0, |m| m.len());
        (len(p.to_string()), len(format!("{p}-wal")))
    }

    pub fn get(&self, k: &str) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row("SELECT v FROM kv WHERE k = ?1", params![k], |r| r.get(0))
            .optional()?)
    }

    /// Every application request's idempotency key (application, key),
    /// the message it produced and when that message expires (node clock,
    /// s): membership rows, so they survive a state reset. The daemon
    /// holds them in memory, so a request is answered without a read.
    pub fn requests(&self) -> Result<Vec<(IdemKey, Idem)>> {
        let mut st = self
            .conn
            .prepare("SELECT app, idem, msg_id, expires FROM app_requests")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (app, k, v, expires) = r?;
            let k: [u8; 16] = k
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad idempotency key for an application request"))?;
            let v: [u8; 8] = v
                .try_into()
                .map_err(|_| anyhow::anyhow!("bad message id for an application request"))?;
            out.push((
                (app, k),
                Idem {
                    msg_id: MsgId(v),
                    expires,
                },
            ));
        }
        Ok(out)
    }

    /// Every local subscription's application and mailboxes (`sub_apps`,
    /// membership rows).
    pub fn sub_apps(&self) -> Result<Vec<(GroupTag, SubApp)>> {
        let mut st = self
            .conn
            .prepare("SELECT tag, app, mailboxes, cursor, pulled_from FROM sub_apps")?;
        let rows = st.query_map([], |r| {
            Ok((
                blob16(r.get::<_, Vec<u8>>(0)?)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?.map(blob16).transpose()?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (tag, app, mailboxes, cursor, pulled_from) = r?;
            let cursor = match cursor {
                None => None,
                Some(c) => {
                    ensure!(c.len() == 24, "a pull cursor of {} bytes", c.len());
                    Some((
                        NodeId(c[..16].try_into().expect("16 bytes")),
                        MsgId(c[16..].try_into().expect("8 bytes")),
                    ))
                }
            };
            out.push((
                GroupTag(tag),
                SubApp {
                    app,
                    mailboxes: roots_of(&mailboxes)?,
                    cursor,
                    pulled_from: pulled_from.map(NodeId),
                },
            ));
        }
        Ok(out)
    }

    /// The groups this node serves as a mailbox (`mailbox_groups`).
    pub fn mailbox_groups(&self) -> Result<Vec<GroupTag>> {
        let mut st = self.conn.prepare("SELECT tag FROM mailbox_groups")?;
        let rows = st.query_map([], |r| blob16(r.get(0)?))?;
        Ok(rows
            .map(|r| r.map(GroupTag))
            .collect::<rusqlite::Result<_>>()?)
    }

    /// All registered push notification endpoints and their subscribed tags.
    #[cfg(feature = "push")]
    pub fn push_endpoints_all(&self) -> Result<Vec<(PushEndpoint, Vec<GroupTag>)>> {
        let mut st = self.conn.prepare(
            "SELECT node, url, auth_token, updated_at FROM push_endpoints ORDER BY node",
        )?;
        let endpoints: Vec<PushEndpoint> = st
            .query_map([], |r| {
                Ok(PushEndpoint {
                    node: NodeId(blob16(r.get(0)?)?),
                    url: r.get(1)?,
                    auth_token: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        let mut tag_st = self
            .conn
            .prepare("SELECT tag FROM push_tags WHERE node = ?1 ORDER BY tag")?;
        let mut out = Vec::with_capacity(endpoints.len());
        for ep in endpoints {
            let tags: Vec<GroupTag> = tag_st
                .query_map(params![&ep.node.0[..]], |r| {
                    Ok(GroupTag(blob16(r.get(0)?)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            out.push((ep, tags));
        }
        Ok(out)
    }

    /// Look up one device's registered push endpoint and tags, if any.
    #[cfg(feature = "push")]
    pub fn push_endpoint(&self, node: &NodeId) -> Result<Option<(PushEndpoint, Vec<GroupTag>)>> {
        let ep: Option<PushEndpoint> = self
            .conn
            .prepare_cached(
                "SELECT node, url, auth_token, updated_at FROM push_endpoints WHERE node = ?1",
            )?
            .query_row(params![&node.0[..]], |r| {
                Ok(PushEndpoint {
                    node: NodeId(blob16(r.get(0)?)?),
                    url: r.get(1)?,
                    auth_token: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            })
            .optional()?;
        let Some(ep) = ep else {
            return Ok(None);
        };
        let mut tag_st = self
            .conn
            .prepare_cached("SELECT tag FROM push_tags WHERE node = ?1 ORDER BY tag")?;
        let tags: Vec<GroupTag> = tag_st
            .query_map(params![&node.0[..]], |r| Ok(GroupTag(blob16(r.get(0)?)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some((ep, tags)))
    }

    /// Payload bytes in every served group's log.
    #[cfg(test)]
    pub fn mailbox_total(&self) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT coalesce(sum(bytes), 0) FROM mailbox_groups",
            [],
            |r| r.get(0),
        )?)
    }

    /// What a pull of `tag`'s log is served (spec/mailbox.md §6): the
    /// entries after `after` in log order, or with `look_back` from the
    /// first one stored `look_back_s` before it was, or the whole log if
    /// it doesn't hold `after` (or there is none); as many as fit in
    /// `room` bytes at `entry_overhead` each besides its payload. Whether
    /// more remain.
    pub fn mailbox_batch(
        &self,
        tag: GroupTag,
        after: Option<(NodeId, MsgId)>,
        look_back_s: Option<i64>,
        room: usize,
        entry_overhead: usize,
    ) -> Result<(Vec<MailboxEntry>, bool)> {
        let found: Option<(i64, i64)> = match after {
            Some((src, id)) => self
                .conn
                .prepare_cached(
                    "SELECT seq, at FROM mailbox_log WHERE tag = ?1 AND src = ?2 AND msg_id = ?3",
                )?
                .query_row(params![&tag.0[..], &src.0[..], &id.0[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?,
            None => None,
        };
        // The first seq served.
        let from = match (found, look_back_s) {
            (None, _) => 0,
            (Some((seq, _)), None) => seq
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("mailbox log sequence overflow"))?,
            (Some((seq, at)), Some(back)) => self
                .conn
                .prepare_cached("SELECT min(seq) FROM mailbox_log WHERE tag = ?1 AND at >= ?2")?
                .query_row(params![&tag.0[..], at.saturating_sub(back)], |r| {
                    r.get::<_, Option<i64>>(0)
                })?
                .unwrap_or(seq),
        };
        let mut st = self.conn.prepare_cached(
            "SELECT src, msg_id, payload FROM mailbox_log
             WHERE tag = ?1 AND seq >= ?2 ORDER BY seq",
        )?;
        let mut rows = st.query(params![&tag.0[..], from])?;
        let (mut out, mut used) = (Vec::new(), 0);
        while let Some(r) = rows.next()? {
            let e = MailboxEntry {
                src: NodeId(blob16(r.get(0)?)?),
                msg_id: MsgId(blob8(r.get(1)?)?),
                payload: r.get(2)?,
            };
            let len = entry_overhead + e.payload.len();
            if used + len > room {
                return Ok((out, true));
            }
            used += len;
            out.push(e);
        }
        Ok((out, false))
    }

    /// This node's network: the origination key and its own credential
    /// chain (encoded, its own first; empty for the origination node).
    /// `None` until it originates or enrolls in one.
    pub fn network(&self) -> Result<Option<([u8; 32], Vec<u8>)>> {
        let get = |k: &str| -> Result<Option<Vec<u8>>> {
            Ok(self
                .conn
                .query_row("SELECT v FROM enrollment WHERE k = ?1", [k], |r| r.get(0))
                .optional()?)
        };
        let Some(o) = get("origination")? else {
            return Ok(None);
        };
        let o: [u8; 32] = o
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad origination key"))?;
        Ok(Some((o, get("chain")?.unwrap_or_default())))
    }

    /// Every outbox row (pending, accepted and rejected), by id: what
    /// `link_sched::Scheduler::restore` rebuilds the scheduler from.
    pub fn outbox(&self) -> Result<Vec<OutboxEntry>> {
        let mut st = self
            .conn
            .prepare_cached(&format!("SELECT {OUTBOX_COLS} FROM outbox ORDER BY id"))?;
        let rows = st.query_map([], row_to_entry)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Every unacknowledged inbox row, every application's, oldest first.
    pub fn inbox(&self) -> Result<Vec<InboxRow>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {INBOX_COLS} FROM inbox WHERE acked = 0 ORDER BY at, src, msg_id"
        ))?;
        let rows = st.query_map([], inbox_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Stream the unacknowledged index on startup, leaving payloads in SQLite.
    pub(crate) fn visit_inbox_meta(&self, mut visit: impl FnMut(InboxMeta<'_>)) -> Result<()> {
        let mut st = self.conn.prepare(
            "SELECT src, msg_id, app, length(payload), grp, expires, meta FROM inbox WHERE acked = 0",
        )?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let via = r
                .get_ref(6)?
                .as_blob_or_null()?
                .map(crate::app::DeliveryMeta::decode)
                .transpose()?
                .flatten()
                .and_then(|m| m.live_via());
            visit(InboxMeta {
                src: r.get(0)?,
                msg_id: r.get(1)?,
                app: r.get_ref(2)?.as_str()?,
                payload_len: r.get(3)?,
                group: r.get(4)?,
                expires: r.get(5)?,
                via,
            });
        }
        Ok(())
    }

    pub(crate) fn visit_inbox_acked_keys(&self, mut visit: impl FnMut(AckedKey)) -> Result<()> {
        let mut st = self
            .conn
            .prepare("SELECT src, msg_id, expires FROM inbox WHERE acked = 1")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            visit((r.get(0)?, r.get(1)?, r.get(2)?));
        }
        Ok(())
    }

    /// Every acknowledged inbox row still kept: (source, message id, when
    /// it expires, node clock s).
    pub fn inbox_acked_keys(&self) -> Result<Vec<AckedKey>> {
        let mut keys = Vec::new();
        self.visit_inbox_acked_keys(|key| keys.push(key))?;
        Ok(keys)
    }

    /// Application `app`'s oldest unacknowledged inbox row.
    pub fn inbox_next(&self, app: &str) -> Result<Option<InboxRow>> {
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {INBOX_COLS} FROM inbox WHERE app = ?1 AND acked = 0
             ORDER BY at, src, msg_id LIMIT 1"
        ))?;
        Ok(st.query_row(params![app], inbox_row).optional()?)
    }

    /// Payload bytes waiting for the application to acknowledge.
    pub fn inbox_bytes(&self) -> Result<u64> {
        Ok(self.conn.query_row(
            "SELECT coalesce(sum(length(payload)), 0) FROM inbox WHERE acked = 0",
            [],
            |r| r.get(0),
        )?)
    }

    /// Work still owed per neighbor: pending transmissions whose message
    /// has not expired at `now` (node clock, µs), and the latest expiry
    /// among them (node clock, s).
    pub fn outstanding(&self, now: Time) -> Result<BTreeMap<PeerId, (u64, i64)>> {
        let mut st = self.conn.prepare_cached(
            "SELECT peer, count(*), max(expires) FROM outbox
             WHERE state = 'pending' AND expires >= ?1 GROUP BY peer",
        )?;
        let rows = st.query_map(params![sql_time(now)?], |r| {
            Ok((
                PeerId(blob16(r.get(0)?)?),
                (r.get::<_, u64>(1)?, r.get::<_, i64>(2)? / SEC as i64),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Rename interface `old` to `new` in the stored state that names an
    /// interface (the enrolled peers), in one transaction. Returns how many
    /// peers moved. `new` must have no stored state (two interfaces are
    /// never merged), and `old` must have some (a typo is an error).
    /// Pending transmissions are owed to neighbors and name no interface.
    pub fn rename_interface(&mut self, old: &InterfaceId, new: &InterfaceId) -> Result<u64> {
        ensure!(old != new, "interface {old} renamed to itself");
        let tx = self.conn.transaction()?;
        let count = |iface: &InterfaceId| -> Result<u64> {
            Ok(tx.query_row(
                "SELECT count(*) FROM peers WHERE iface = ?1",
                params![iface.as_str()],
                |r| r.get(0),
            )?)
        };
        ensure!(
            count(new)? == 0,
            "interface {new} already has stored state; renaming {old} onto it would merge two interfaces' links"
        );
        let peers = count(old)?;
        ensure!(
            peers > 0,
            "no stored state names interface {old}: nothing to rename"
        );
        tx.execute(
            "UPDATE peers SET iface = ?2 WHERE iface = ?1",
            params![old.as_str(), new.as_str()],
        )?;
        tx.commit()?;
        Ok(peers)
    }
}

const KV: &str = "CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v BLOB NOT NULL
);";

/// The enrollment tables (see [`ENROLLMENT_SCHEMA`]).
const ENROLLMENT: &str = "
    CREATE TABLE IF NOT EXISTS enrollment (
        k TEXT PRIMARY KEY,
        v BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS peers (
        iface TEXT NOT NULL,
        node_id BLOB NOT NULL,
        name TEXT NOT NULL,
        addr TEXT,
        dial INTEGER NOT NULL,
        inviter INTEGER NOT NULL,
        PRIMARY KEY (iface, node_id)
    );
    CREATE TABLE IF NOT EXISTS invites (
        secret BLOB PRIMARY KEY,
        flags INTEGER NOT NULL,
        serial INTEGER NOT NULL UNIQUE,
        expires INTEGER NOT NULL,
        used_by BLOB,
        used_at INTEGER,
        sponsor BLOB
    );
    -- The network revocation records this node holds (spec/net.md), one
    -- per revoked node id, in their spec encoding. Permanent.
    CREATE TABLE IF NOT EXISTS net_revoked (
        subject BLOB PRIMARY KEY,
        rec BLOB NOT NULL
    ) WITHOUT ROWID;
    -- The radio media this node holds, by name: the 32-byte link key
    -- (spec/link.md) and the 12-byte radio parameters (spec/enroll.md §4
    -- encoding). Received on enrollment, or created here.
    CREATE TABLE IF NOT EXISTS media (
        name TEXT PRIMARY KEY,
        key BLOB NOT NULL,
        radio BLOB NOT NULL
    ) WITHOUT ROWID;";

fn version_text(v: Vec<u8>) -> String {
    String::from_utf8_lossy(&v).into_owned()
}

fn state_version(tx: &Transaction<'_>) -> Result<Option<String>> {
    if !table_exists(tx, "kv")? {
        return Ok(None);
    }
    Ok(tx
        .query_row("SELECT v FROM kv WHERE k = 'schema'", [], |r| r.get(0))
        .optional()?
        .map(version_text))
}

/// The version of a kept set of tables (enrollment or membership),
/// recorded under `k = 'schema'` in `table`; `None` before the table
/// exists.
fn kept_version(tx: &Transaction<'_>, table: &str) -> Result<Option<String>> {
    if !table_exists(tx, table)? {
        return Ok(None);
    }
    let v = tx
        .query_row(
            &format!("SELECT v FROM {table} WHERE k = 'schema'"),
            [],
            |r| r.get(0),
        )
        .optional()?
        .map(version_text);
    match v {
        Some(v) => Ok(Some(v)),
        None => bail!("database {table} table has no schema version"),
    }
}

/// The membership tables (see [`MEMBERSHIP_SCHEMA`]).
const MEMBERSHIP: &str = "
    CREATE TABLE IF NOT EXISTS membership (
        k TEXT PRIMARY KEY,
        v BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS subs (
        tag BLOB PRIMARY KEY,
        roots BLOB NOT NULL,
        cap BLOB
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS publish (
        tag BLOB PRIMARY KEY,
        cap BLOB NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS revoked (
        tag BLOB NOT NULL,
        subject BLOB NOT NULL,
        right INTEGER NOT NULL,
        rev BLOB NOT NULL,
        PRIMARY KEY (tag, subject, right)
    ) WITHOUT ROWID;
    -- The application that made each local subscription, and the group's
    -- mailboxes (16 bytes per node id). Goes with its subscription.
    -- `cursor`: the last message received (source, message id);
    -- `pulled_from`: the mailbox that last answered a pull
    -- (spec/mailbox.md §6).
    CREATE TABLE IF NOT EXISTS sub_apps (
        tag BLOB PRIMARY KEY REFERENCES subs (tag) ON DELETE CASCADE,
        app TEXT NOT NULL,
        mailboxes BLOB NOT NULL,
        cursor BLOB,
        pulled_from BLOB
    ) WITHOUT ROWID;
    -- An application's idempotency key, the message it produced, and when
    -- that message expires (node clock, s): swept some time after.
    CREATE TABLE IF NOT EXISTS app_requests (
        app TEXT NOT NULL,
        idem BLOB NOT NULL,
        msg_id BLOB NOT NULL,
        expires INTEGER NOT NULL,
        PRIMARY KEY (app, idem)
    ) WITHOUT ROWID;
    -- The groups this node serves as a mailbox, and the payload bytes each
    -- one's log holds (kept by the triggers below). Goes with its
    -- subscription, and takes its log with it.
    CREATE TABLE IF NOT EXISTS mailbox_groups (
        tag BLOB PRIMARY KEY REFERENCES subs (tag) ON DELETE CASCADE,
        bytes INTEGER NOT NULL DEFAULT 0
    ) WITHOUT ROWID;
    -- A served group's log, in the order received (`seq`), once per
    -- (source, message id). `at`: when it was stored (node clock, s);
    -- `is_commit`: an MLS commit, evicted last.
    CREATE TABLE IF NOT EXISTS mailbox_log (
        seq INTEGER PRIMARY KEY,
        tag BLOB NOT NULL REFERENCES mailbox_groups (tag) ON DELETE CASCADE,
        src BLOB NOT NULL,
        msg_id BLOB NOT NULL,
        is_commit INTEGER NOT NULL,
        at INTEGER NOT NULL,
        payload BLOB NOT NULL,
        UNIQUE (tag, src, msg_id)
    );
    CREATE INDEX IF NOT EXISTS mailbox_log_tag ON mailbox_log (tag);
    CREATE INDEX IF NOT EXISTS mailbox_log_evict ON mailbox_log (tag, is_commit);
    CREATE INDEX IF NOT EXISTS mailbox_log_at ON mailbox_log (at);
    CREATE TRIGGER IF NOT EXISTS mailbox_log_in AFTER INSERT ON mailbox_log BEGIN
        UPDATE mailbox_groups SET bytes = bytes + length(NEW.payload) + 128 WHERE tag = NEW.tag;
    END;
    CREATE TRIGGER IF NOT EXISTS mailbox_log_out AFTER DELETE ON mailbox_log BEGIN
        UPDATE mailbox_groups SET bytes = bytes - length(OLD.payload) - 128 WHERE tag = OLD.tag;
    END;
    -- Registered wake-up push notification endpoints per enrolled device,
    -- and the group tags each device wants offline alerts for.
    CREATE TABLE IF NOT EXISTS push_endpoints (
        node BLOB PRIMARY KEY,
        url TEXT NOT NULL,
        auth_token TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS push_tags (
        node BLOB NOT NULL REFERENCES push_endpoints (node) ON DELETE CASCADE,
        tag BLOB NOT NULL,
        PRIMARY KEY (node, tag)
    ) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS push_tags_tag ON push_tags (tag);";

/// Candidate roots as a `subs` row holds them: 16 bytes per node id.
pub(crate) fn roots_bytes(roots: &[NodeId]) -> Vec<u8> {
    roots.iter().flat_map(|r| r.0).collect()
}

pub(crate) fn roots_of(b: &[u8]) -> Result<Vec<NodeId>> {
    ensure!(
        b.len().is_multiple_of(16),
        "subscription roots of {} bytes",
        b.len()
    );
    Ok(b.chunks(16)
        .map(|c| NodeId(c.try_into().expect("16-byte chunk")))
        .collect())
}

/// Drop every table but the enrollment and membership ones, counting their rows; `kv`
/// comes back with only the counters that outlive a reset (the caller creates the
/// rest and records [`SCHEMA`]).
fn drop_state(tx: &Transaction<'_>) -> Result<Vec<(String, u64)>> {
    // Foreign keys are off until the open has committed
    // (`Store::open_or_reset`), so dropping a referenced table first is no
    // violation and cascades nothing.
    // The message-id counter outlives the reset: ids are hash(node,
    // counter), and neighbors still remember the ones already used (a
    // reused id with new contents is refused as a conflict).
    let next_msg: Option<i64> = if table_exists(tx, "node_meta")? {
        tx.query_row("SELECT next_msg FROM node_meta", [], |r| r.get(0))
            .optional()?
    } else {
        None
    };
    // So do the radio boot counters and the restore floor (a neighbor
    // refuses an epoch earlier than the last it heard, spec/link.md,
    // Earlier boot epochs), and the message counter an earlier reset
    // kept, which no start has taken yet.
    let kept: Vec<(String, Vec<u8>)> = tx
        .prepare("SELECT k, v FROM kv WHERE k LIKE 'boot:%' OR k IN (?1, ?2)")?
        .query_map(params![BACKUP_BOOT_FLOOR, RESET_NEXT_MSG], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let tables: Vec<String> = tx
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    for t in tables {
        if ENROLLMENT_TABLES.contains(&t.as_str()) || MEMBERSHIP_TABLES.contains(&t.as_str()) {
            continue;
        }
        let esc = t.replace('"', "\"\"");
        let n: i64 = tx.query_row(&format!("SELECT count(*) FROM \"{esc}\""), [], |r| r.get(0))?;
        tx.execute(&format!("DROP TABLE \"{esc}\""), [])?;
        if t != "kv" {
            out.push((t, u64::try_from(n)?));
        }
    }
    tx.execute_batch(KV)?;
    for (k, v) in kept {
        tx.execute("INSERT INTO kv (k, v) VALUES (?1, ?2)", params![k, v])?;
    }
    // The node row's counter is the newer one.
    if let Some(n) = next_msg {
        tx.execute(
            "INSERT OR REPLACE INTO kv (k, v) VALUES (?1, ?2)",
            params![RESET_NEXT_MSG, n.to_be_bytes()],
        )?;
    }
    Ok(out)
}

/// A link stored as `iface` (text) and `peer` (blob) at columns `i`, `i+1`.
fn link_at(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<LinkId> {
    let name: String = r.get(i)?;
    let iface = InterfaceId::new(&name).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, e.into())
    })?;
    Ok(LinkId::new(iface, PeerId(blob16(r.get(i + 1)?)?)))
}

fn blob8(v: Vec<u8>) -> rusqlite::Result<[u8; 8]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "msg_id".into(), rusqlite::types::Type::Blob)
    })
}

fn blob16(v: Vec<u8>) -> rusqlite::Result<[u8; 16]> {
    v.try_into().map_err(|_| {
        rusqlite::Error::InvalidColumnType(0, "node id".into(), rusqlite::types::Type::Blob)
    })
}

/// Outbox columns, in the order [`row_to_entry`] reads them. A macro so
/// that `concat!` can build constant statements from it.
macro_rules! outbox_cols {
    () => {
        "id, peer, key_src, key_id, bytes, kind, subject, rights, \
         version, sync, stream, stream_id, expires, attempts, next_try, state"
    };
}
const OUTBOX_COLS: &str = outbox_cols!();

/// A time (or entry id) as SQLite stores it.
fn sql_u64(v: u64) -> Result<i64> {
    i64::try_from(v).map_err(|_| anyhow::anyhow!("{v} out of SQLite's integer range"))
}

fn sql_time(t: Time) -> Result<i64> {
    sql_u64(t)
}

fn conversion(i: usize, e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Integer, e.into())
}

/// A `u64` stored as a SQLite integer at column `i`.
fn u64_at(r: &rusqlite::Row<'_>, i: usize) -> rusqlite::Result<u64> {
    let v: i64 = r.get(i)?;
    u64::try_from(v).map_err(|e| conversion(i, e))
}

/// Codes in the `kind` column.
const KIND_DATA: u8 = 0;
const KIND_JOIN: u8 = 1;
const KIND_PRUNE: u8 = 2;
const KIND_REVOCATION: u8 = 3;
const KIND_CONTROL: u8 = 4;

/// Codes in the `stream` column.
const STREAM_LOCAL: u8 = 0;
const STREAM_GROUP: u8 = 1;
const STREAM_NODE: u8 = 2;

fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<OutboxEntry> {
    let kind = match r.get::<_, u8>(5)? {
        KIND_DATA => Kind::Data,
        KIND_JOIN => Kind::Join,
        KIND_PRUNE => Kind::Prune,
        KIND_REVOCATION => Kind::Revocation(link_sched::Revocation {
            subject: NodeId(blob16(r.get(6)?)?),
            rights: r.get(7)?,
            version: r.get(8)?,
            sync: r.get(9)?,
        }),
        KIND_CONTROL => Kind::Control,
        k => return Err(conversion(5, format!("outbox kind {k}"))),
    };
    let stream_id = |r: &rusqlite::Row<'_>| blob16(r.get(11)?);
    let stream = match r.get::<_, u8>(10)? {
        STREAM_LOCAL => Stream::Local,
        STREAM_GROUP => Stream::Group(GroupTag(stream_id(r)?)),
        STREAM_NODE => Stream::Node(NodeId(stream_id(r)?)),
        s => return Err(conversion(10, format!("outbox stream {s}"))),
    };
    Ok(OutboxEntry {
        id: EntryId(u64_at(r, 0)?),
        peer: PeerId(blob16(r.get(1)?)?),
        key: MsgKey {
            src: NodeId(blob16(r.get(2)?)?),
            id: MsgId(blob8(r.get(3)?)?),
        },
        bytes: r.get(4)?,
        kind,
        stream,
        expires: u64_at(r, 12)?,
        attempts: r.get(13)?,
        next_try: u64_at(r, 14)?,
        state: match r.get::<_, String>(15)?.as_str() {
            "pending" => State::Pending,
            "accepted" => State::Accepted,
            "rejected" => State::Rejected,
            s => return Err(conversion(15, format!("outbox state {s}"))),
        },
    })
}

/// A peer enrolled at run time (config peers are not stored here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRow {
    /// The link: the interface it was enrolled over, and the peer.
    pub link: LinkId,
    pub name: String,
    /// An IP address or a DNS name, as text (spec/enroll.md §6).
    pub addr: Option<mesh_core::Host>,
    pub dial: bool,
    /// This node enrolled with it.
    pub inviter: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteRow {
    pub secret: [u8; 16],
    /// The flags its credential carries.
    pub flags: u8,
    /// The serial of the credential it issues (unique among this node's).
    pub serial: u32,
    pub expires: i64,
    pub used_by: Option<[u8; 32]>,
    pub used_at: Option<i64>,
    /// The authenticated administrator who requested remote minting.
    pub sponsor: Option<NodeId>,
}

/// How long a used invitation stays completable by the key that used it
/// (an issuer crash after recording the use, before replying).
pub const ENROLL_RETRY_S: i64 = 600;

/// Highest invitation serial issued in this database or recorded at restore.
fn invite_serial_floor(conn: &Connection) -> Result<u32> {
    let (issued, restored): (u32, Option<[u8; 4]>) = conn.query_row(
        "SELECT COALESCE(MAX(serial), 0),
                (SELECT v FROM enrollment WHERE k = 'invite_serial_floor')
         FROM invites",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(issued.max(restored.map_or(0, u32::from_be_bytes)))
}

impl Store {
    pub fn peers(&self) -> Result<Vec<PeerRow>> {
        let mut st = self.conn.prepare_cached(
            "SELECT iface, node_id, name, addr, dial, inviter FROM peers
             ORDER BY iface, node_id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                link_at(r, 0)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, bool>(4)?,
                r.get::<_, bool>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (link, name, addr, dial, inviter) = r?;
            out.push(PeerRow {
                link,
                name,
                addr: addr.map(|a| a.parse::<mesh_core::Host>()).transpose()?,
                dial,
                inviter,
            });
        }
        Ok(out)
    }

    /// The radio media this node holds, by name.
    pub fn media(&self) -> Result<Vec<crate::invite::Medium>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT name, key, radio FROM media ORDER BY name")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (name, key, radio) = r?;
            let radio: [u8; crate::invite::RADIO_LEN] = radio
                .try_into()
                .map_err(|_| anyhow::anyhow!("medium {name}: bad radio parameters"))?;
            out.push(crate::invite::Medium {
                key: key
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("medium {name}: bad link key"))?,
                radio: crate::invite::RadioParams::from_bytes(&radio)
                    .map_err(|e| anyhow::anyhow!("medium {name}: {e}"))?,
                name,
            });
        }
        Ok(out)
    }

    /// Highest issued invitation serial to carry into a backup.
    pub fn invite_serial_floor(&self) -> Result<u32> {
        invite_serial_floor(&self.conn)
    }

    /// Whether delegated enrollment (`msg-admin/1`) is paused on this
    /// origination node pending operator reconciliation after restore.
    pub fn delegated_enroll_paused(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM enrollment WHERE k = 'delegated_enroll_paused'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Persist the invitation serial floor and prune permanently unusable
    /// invitations in one transaction.
    pub fn prune_invites(&mut self, now_s: i64) -> Result<usize> {
        self.step(|t| t.prune_invites(now_s))
    }

    pub fn invites(&self) -> Result<Vec<InviteRow>> {
        let mut st = self.conn.prepare_cached(
            "SELECT secret, flags, serial, expires, used_by, used_at, sponsor FROM invites",
        )?;
        let rows = st.query_map([], |r| {
            Ok(InviteRow {
                secret: r.get(0)?,
                flags: r.get(1)?,
                serial: r.get(2)?,
                expires: r.get(3)?,
                used_by: r.get(4)?,
                used_at: r.get(5)?,
                sponsor: r.get::<_, Option<[u8; 16]>>(6)?.map(NodeId),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Current message-id counter (`node_meta.next_msg`, falling back to
    /// [`RESET_NEXT_MSG`] or `0`).
    pub fn next_msg(&self) -> Result<u64> {
        let row: Option<i64> = self
            .conn
            .query_row("SELECT next_msg FROM node_meta WHERE one = 0", [], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(n) = row {
            return u64::try_from(n).map_err(|_| anyhow::anyhow!("negative next_msg {n}"));
        }
        if let Some(b) = self.get(RESET_NEXT_MSG)? {
            let n = i64::from_be_bytes(
                b.as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("bad reset_next_msg"))?,
            );
            return u64::try_from(n).map_err(|_| anyhow::anyhow!("negative reset_next_msg {n}"));
        }
        Ok(0)
    }

    /// Latest persisted radio `boot:<iface>` counter (or [`BACKUP_BOOT_FLOOR`])
    /// held in `kv`, compared using 16-bit RFC 1982 serial arithmetic
    /// (`mesh_link::earlier`), if any (spec/backup.md §4).
    pub fn max_boot(&self) -> Result<Option<u16>> {
        let mut st = self
            .conn
            .prepare("SELECT k, v FROM kv WHERE k LIKE 'boot:%' OR k = ?1")?;
        let rows = st.query_map(params![BACKUP_BOOT_FLOOR], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut latest: Option<u16> = None;
        for r in rows {
            let (k, v) = r?;
            let b: [u8; 2] = v
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("boot counter {k:?} is not 2 bytes"))?;
            let val = u16::from_be_bytes(b);
            latest = Some(match latest {
                None => val,
                Some(cur) if mesh_link::earlier(cur, val) => val,
                Some(cur) => cur,
            });
        }
        Ok(latest)
    }

    /// Raw network revocation records held in `net_revoked`, ordered by subject.
    pub fn net_revoked_raw(&self) -> Result<Vec<Vec<u8>>> {
        let mut st = self
            .conn
            .prepare("SELECT rec FROM net_revoked ORDER BY subject")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Local application group membership rows (`subs` + `sub_apps`, `publish`,
    /// `revoked`), excluding mailbox-only subscriptions and logs (spec/backup.md §4).
    pub fn membership_snapshot(&self) -> Result<MembershipSnapshot> {
        let subs = {
            let mut st = self.conn.prepare(
                "SELECT s.tag, s.roots, s.cap, a.app, a.mailboxes, a.cursor, a.pulled_from
                 FROM subs s
                 INNER JOIN sub_apps a ON a.tag = s.tag
                 ORDER BY s.tag",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    blob16(r.get::<_, Vec<u8>>(0)?)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, Option<Vec<u8>>>(5)?,
                    r.get::<_, Option<Vec<u8>>>(6)?.map(blob16).transpose()?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (tag, roots, cap, app, mailboxes, cursor, pulled_from) = r?;
                out.push(SubSnapshot {
                    tag: GroupTag(tag),
                    roots,
                    cap,
                    app,
                    mailboxes,
                    cursor,
                    pulled_from,
                });
            }
            out
        };
        let publish = {
            let mut st = self
                .conn
                .prepare("SELECT tag, cap FROM publish ORDER BY tag")?;
            let rows = st.query_map([], |r| {
                Ok((blob16(r.get::<_, Vec<u8>>(0)?)?, r.get::<_, Vec<u8>>(1)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (tag, cap) = r?;
                out.push((GroupTag(tag), cap));
            }
            out
        };
        let revoked = {
            let mut st = self.conn.prepare(
                "SELECT tag, subject, right, rev FROM revoked ORDER BY tag, subject, right",
            )?;
            let rows = st.query_map([], |r| {
                Ok((
                    blob16(r.get::<_, Vec<u8>>(0)?)?,
                    blob16(r.get::<_, Vec<u8>>(1)?)?,
                    r.get::<_, u8>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (tag, subject, right, rev) = r?;
                out.push(RevokedSnapshot {
                    tag: GroupTag(tag),
                    subject: NodeId(subject),
                    right,
                    rev,
                });
            }
            out
        };
        Ok(MembershipSnapshot {
            subs,
            publish,
            revoked,
        })
    }
}

/// A local application subscription row for backup (spec/backup.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubSnapshot {
    pub tag: GroupTag,
    pub roots: Vec<u8>,
    pub cap: Option<Vec<u8>>,
    pub app: String,
    pub mailboxes: Vec<u8>,
    pub cursor: Option<Vec<u8>>,
    pub pulled_from: Option<[u8; 16]>,
}

/// A group revocation row for backup (spec/backup.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedSnapshot {
    pub tag: GroupTag,
    pub subject: NodeId,
    pub right: u8,
    pub rev: Vec<u8>,
}

/// Local membership tables exported in a backup (spec/backup.md §4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MembershipSnapshot {
    pub subs: Vec<SubSnapshot>,
    pub publish: Vec<(GroupTag, Vec<u8>)>,
    pub revoked: Vec<RevokedSnapshot>,
}

/// Writes allowed inside one step.
pub struct Step<'a> {
    tx: &'a Transaction<'a>,
    /// Rows this step wrote, per table (merged into the store's count when
    /// it commits).
    written: std::cell::RefCell<Tally>,
}

impl<'a> Step<'a> {
    /// The step's transaction, for reads (`crate::persist`).
    pub(crate) fn tx(&self) -> &'a Transaction<'a> {
        self.tx
    }

    /// Run one write statement, counting the rows it changed against its
    /// table. Every write of a step goes through here.
    pub(crate) fn exec(&self, sql: &str, p: impl rusqlite::Params) -> rusqlite::Result<usize> {
        let n = self.tx.prepare_cached(sql)?.execute(p)?;
        if n > 0 {
            let t = table_of(sql);
            let mut w = self.written.borrow_mut();
            match w.get_mut(t) {
                Some(c) => *c += n as u64,
                None => {
                    w.insert(t.to_owned(), n as u64);
                }
            }
        }
        Ok(n)
    }

    pub fn put(&self, k: &str, v: &[u8]) -> Result<()> {
        self.exec(
            "INSERT INTO kv (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![k, v],
        )?;
        Ok(())
    }

    /// Forget every interface's boot counter but the one under `keep`.
    /// [`Store::max_boot`] orders the stored counters as 16-bit serial
    /// numbers, which holds only while they lie within half the range of
    /// each other: one left behind under a name no longer in use would,
    /// 32,769 epochs on, pass for the latest.
    pub fn forget_other_boots(&self, keep: &str) -> Result<()> {
        self.exec(
            "DELETE FROM kv WHERE k LIKE 'boot:%' AND k != ?1",
            params![keep],
        )?;
        Ok(())
    }

    /// Record the message an application request produced
    /// ([`Store::request`]).
    pub fn put_request(&self, (app, key): &IdemKey, idem: &Idem) -> Result<()> {
        self.exec(
            "INSERT INTO app_requests (app, idem, msg_id, expires) VALUES (?1, ?2, ?3, ?4)",
            params![app, &key[..], &idem.msg_id.0[..], idem.expires],
        )?;
        Ok(())
    }

    /// Forget idempotency keys whose message expired before `before_s`
    /// (node clock, s).
    pub fn prune_requests(&self, before_s: i64) -> Result<usize> {
        Ok(self.exec(
            "DELETE FROM app_requests WHERE expires < ?1",
            params![before_s],
        )?)
    }

    /// Record the local subscription to `tag` as `s` has it. The
    /// subscription's row (`subs`) must be there; this one goes when it
    /// does.
    pub fn put_sub_app(&self, tag: &GroupTag, s: &SubApp) -> Result<()> {
        self.exec(
            "INSERT INTO sub_apps (tag, app, mailboxes, cursor, pulled_from)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (tag) DO UPDATE SET app = excluded.app,
               mailboxes = excluded.mailboxes, cursor = excluded.cursor,
               pulled_from = excluded.pulled_from",
            params![
                &tag.0[..],
                s.app,
                roots_bytes(&s.mailboxes),
                s.cursor.map(|(src, id)| [&src.0[..], &id.0[..]].concat()),
                s.pulled_from.map(|m| m.0.to_vec())
            ],
        )?;
        Ok(())
    }

    /// The last message `tag`'s subscription received (spec/mailbox.md
    /// §6). Nothing without a subscription row.
    pub fn set_cursor(&self, tag: &GroupTag, src: &NodeId, id: &MsgId) -> Result<()> {
        self.exec(
            "UPDATE sub_apps SET cursor = ?2 WHERE tag = ?1",
            params![&tag.0[..], [&src.0[..], &id.0[..]].concat()],
        )?;
        Ok(())
    }

    /// The mailbox that last answered a pull of `tag`.
    pub fn set_pulled_from(&self, tag: &GroupTag, mailbox: &NodeId) -> Result<()> {
        self.exec(
            "UPDATE sub_apps SET pulled_from = ?2 WHERE tag = ?1",
            params![&tag.0[..], &mailbox.0[..]],
        )?;
        Ok(())
    }

    /// Serve `tag` as a mailbox (its subscription's row, `subs`, must be
    /// written first). Serving it already changes nothing.
    pub fn mailbox_serve(&self, tag: &GroupTag) -> Result<()> {
        self.exec(
            "INSERT OR IGNORE INTO mailbox_groups (tag) VALUES (?1)",
            params![&tag.0[..]],
        )?;
        Ok(())
    }

    /// Put a message into served group `tag`'s log, stored at `at` (node
    /// clock, s); a message already there stays as it is. Then, while the
    /// log counts more than `cap` bytes ([`MAILBOX_ROW_OVERHEAD`] and the
    /// payload, for each entry), evict its oldest entry
    /// that isn't a commit, and commits only when nothing else is left
    /// (spec/mailbox.md §4).
    #[allow(clippy::too_many_arguments)]
    pub fn mailbox_store(
        &self,
        tag: &GroupTag,
        src: &NodeId,
        id: &MsgId,
        payload: &[u8],
        is_commit: bool,
        at: i64,
        cap: u64,
    ) -> Result<()> {
        self.exec(
            "INSERT OR IGNORE INTO mailbox_log (tag, src, msg_id, is_commit, at, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![&tag.0[..], &src.0[..], &id.0[..], is_commit, at, payload],
        )?;
        loop {
            let bytes: u64 = self
                .tx
                .prepare_cached("SELECT bytes FROM mailbox_groups WHERE tag = ?1")?
                .query_row(params![&tag.0[..]], |r| r.get(0))?;
            if bytes <= cap {
                return Ok(());
            }
            let n = self.exec(
                "DELETE FROM mailbox_log WHERE seq = (SELECT seq FROM mailbox_log
                 WHERE tag = ?1 ORDER BY is_commit, seq LIMIT 1)",
                params![&tag.0[..]],
            )?;
            ensure!(
                n == 1,
                "mailbox group {tag:?} counts {bytes} bytes and holds no entry"
            );
        }
    }

    /// Remove every mailbox entry stored before `before` (node clock, s).
    pub fn mailbox_sweep(&self, before: i64) -> Result<usize> {
        Ok(self.exec("DELETE FROM mailbox_log WHERE at < ?1", params![before])?)
    }

    /// Atomically replace `node`'s registered push endpoint and subscribed group tags.
    #[cfg(feature = "push")]
    pub fn put_push_endpoint(
        &self,
        node: &NodeId,
        url: &str,
        auth_token: &str,
        tags: &[GroupTag],
        updated_at: i64,
    ) -> Result<()> {
        self.exec(
            "INSERT INTO push_endpoints (node, url, auth_token, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node) DO UPDATE SET
                 url = excluded.url,
                 auth_token = excluded.auth_token,
                 updated_at = excluded.updated_at",
            params![&node.0[..], url, auth_token, updated_at],
        )?;
        self.exec(
            "DELETE FROM push_tags WHERE node = ?1",
            params![&node.0[..]],
        )?;
        for tag in tags {
            self.exec(
                "INSERT OR IGNORE INTO push_tags (node, tag) VALUES (?1, ?2)",
                params![&node.0[..], &tag.0[..]],
            )?;
        }
        Ok(())
    }

    /// Delete `node`'s registered push endpoint and subscribed tags.
    /// Returns whether an endpoint row was removed.
    #[cfg(feature = "push")]
    pub fn delete_push_endpoint(&self, node: &NodeId) -> Result<bool> {
        self.exec(
            "DELETE FROM push_tags WHERE node = ?1",
            params![&node.0[..]],
        )?;
        let n = self.exec(
            "DELETE FROM push_endpoints WHERE node = ?1",
            params![&node.0[..]],
        )?;
        Ok(n > 0)
    }

    /// Delete `node`'s registered push endpoint only if its stored `(url, auth_token)`
    /// still matches the dead subscription that returned `410 Gone`.
    #[cfg(feature = "push")]
    pub fn delete_push_endpoint_if_matches(
        &self,
        node: &NodeId,
        url: &str,
        auth_token: &str,
    ) -> Result<bool> {
        let n = self.exec(
            "DELETE FROM push_endpoints WHERE node = ?1 AND url = ?2 AND auth_token = ?3",
            params![&node.0[..], url, auth_token],
        )?;
        if n > 0 {
            self.exec(
                "DELETE FROM push_tags WHERE node = ?1",
                params![&node.0[..]],
            )?;
        }
        Ok(n > 0)
    }

    /// Delete push registrations for any node present in `net_revoked`
    /// (startup reconciliation).
    #[cfg(feature = "push")]
    pub fn prune_revoked_push_endpoints(&self) -> Result<usize> {
        self.exec(
            "DELETE FROM push_tags WHERE node IN (SELECT subject FROM net_revoked)",
            [],
        )?;
        Ok(self.exec(
            "DELETE FROM push_endpoints WHERE node IN (SELECT subject FROM net_revoked)",
            [],
        )?)
    }

    /// Set this node's network ([`Store::network`]).
    pub fn put_network(&self, origination: &[u8; 32], chain: &[u8]) -> Result<()> {
        for (k, v) in [("origination", &origination[..]), ("chain", chain)] {
            self.exec(
                "INSERT INTO enrollment (k, v) VALUES (?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![k, v],
            )?;
        }
        Ok(())
    }

    /// Apply one scheduler change to its `outbox` row. Each change names
    /// exactly one row: anything else means the table and the scheduler
    /// disagree, which is an error.
    pub fn outbox_change(&self, c: &Change<PeerId>) -> Result<()> {
        let n = match c {
            Change::Inserted(e) => return self.outbox_insert(e),
            Change::Retimed {
                id,
                attempts,
                next_try,
            } => self.exec(
                "UPDATE outbox SET attempts = ?2, next_try = ?3 WHERE id = ?1",
                params![sql_u64(id.0)?, attempts, sql_time(*next_try)?],
            )?,
            Change::Replaced {
                id,
                bytes,
                next_try,
            } => self.exec(
                "UPDATE outbox SET bytes = ?2, next_try = ?3 WHERE id = ?1 AND state = 'pending'",
                params![sql_u64(id.0)?, bytes, sql_time(*next_try)?],
            )?,
            Change::Accepted { id } => self.exec(
                "UPDATE outbox SET state = 'accepted', bytes = x'' \
                 WHERE id = ?1 AND state = 'pending'",
                params![sql_u64(id.0)?],
            )?,
            Change::Rejected { id } => self.exec(
                "UPDATE outbox SET state = 'rejected', bytes = x'' \
                 WHERE id = ?1 AND state = 'pending'",
                params![sql_u64(id.0)?],
            )?,
            Change::Removed { id, .. } => {
                self.exec("DELETE FROM outbox WHERE id = ?1", params![sql_u64(id.0)?])?
            }
        };
        ensure!(n == 1, "outbox change {c:?} matched {n} rows");
        Ok(())
    }

    /// A new scheduler entry's row.
    pub fn outbox_insert(&self, e: &OutboxEntry) -> Result<()> {
        let (kind, rev) = match e.kind {
            Kind::Data => (KIND_DATA, None),
            Kind::Join => (KIND_JOIN, None),
            Kind::Prune => (KIND_PRUNE, None),
            Kind::Revocation(r) => (KIND_REVOCATION, Some(r)),
            Kind::Control => (KIND_CONTROL, None),
        };
        let (stream, stream_id) = match e.stream {
            Stream::Local => (STREAM_LOCAL, None),
            Stream::Group(t) => (STREAM_GROUP, Some(t.0)),
            Stream::Node(n) => (STREAM_NODE, Some(n.0)),
        };
        let state = match e.state {
            State::Pending => "pending",
            State::Accepted => "accepted",
            State::Rejected => "rejected",
        };
        self.exec(
            concat!(
                "INSERT INTO outbox (",
                outbox_cols!(),
                ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"
            ),
            params![
                sql_u64(e.id.0)?,
                &e.peer.0[..],
                &e.key.src.0[..],
                &e.key.id.0[..],
                e.bytes,
                kind,
                rev.map(|r| r.subject.0.to_vec()),
                rev.map(|r| r.rights),
                rev.map(|r| r.version),
                rev.map(|r| r.sync),
                stream,
                stream_id.map(|i| i.to_vec()),
                sql_time(e.expires)?,
                e.attempts,
                sql_time(e.next_try)?,
                state,
            ],
        )?;
        Ok(())
    }

    pub fn add_peer(&self, p: &PeerRow) -> Result<()> {
        self.exec(
            "INSERT INTO peers (iface, node_id, name, addr, dial, inviter)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                p.link.iface.as_str(),
                &p.link.peer.0[..],
                p.name,
                p.addr.as_ref().map(|a| a.to_string()),
                p.dial,
                p.inviter
            ],
        )?;
        Ok(())
    }

    /// Forget the neighbors stored on interface `iface` (it is removed:
    /// spec/app.md §8, Adding and removing).
    pub fn remove_peers_on(&self, iface: &InterfaceId) -> Result<()> {
        self.exec(
            "DELETE FROM peers WHERE iface = ?1",
            params![iface.as_str()],
        )?;
        Ok(())
    }

    /// A QUIC link came up, admitted: store its row if it has none. A
    /// dialed one (a chosen gateway, spec/enroll.md §6) also sets `dial`
    /// and the address on a row it already has.
    pub fn put_link_peer(&self, p: &PeerRow) -> Result<()> {
        self.exec(
            "INSERT INTO peers (iface, node_id, name, addr, dial, inviter)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)
             ON CONFLICT (iface, node_id) DO UPDATE SET addr = excluded.addr, dial = 1
               WHERE excluded.dial = 1",
            params![
                p.link.iface.as_str(),
                &p.link.peer.0[..],
                p.name,
                p.addr.as_ref().map(|a| a.to_string()),
                p.dial
            ],
        )?;
        Ok(())
    }

    /// Whether this node dials enrolled peer `link`, and at `addr`: a
    /// gateway it chose or deselected (spec/enroll.md §6).
    pub fn set_peer_dial(
        &self,
        link: &LinkId,
        dial: bool,
        addr: Option<mesh_core::Host>,
    ) -> Result<()> {
        self.exec(
            "UPDATE peers SET dial = ?3, addr = ?4 WHERE iface = ?1 AND node_id = ?2",
            params![
                link.iface.as_str(),
                &link.peer.0[..],
                dial,
                addr.map(|a| a.to_string())
            ],
        )?;
        Ok(())
    }

    /// Upsert `p` as this node's inviter (`dial = 1, inviter = 1`), clearing
    /// `inviter` on any previously stored inviter row (re-enrollment).
    pub fn set_inviter(&self, p: &PeerRow) -> Result<()> {
        self.exec("UPDATE peers SET inviter = 0 WHERE inviter = 1", [])?;
        self.exec(
            "INSERT INTO peers (iface, node_id, name, addr, dial, inviter)
             VALUES (?1, ?2, ?3, ?4, 1, 1)
             ON CONFLICT (iface, node_id) DO UPDATE SET
               name = excluded.name,
               addr = excluded.addr,
               dial = 1,
               inviter = 1",
            params![
                p.link.iface.as_str(),
                &p.link.peer.0[..],
                p.name,
                p.addr.as_ref().map(|a| a.to_string()),
            ],
        )?;
        Ok(())
    }

    /// Hold a radio medium, replacing any held under its name.
    pub fn put_medium(&self, m: &crate::invite::Medium) -> Result<()> {
        self.exec(
            "INSERT INTO media (name, key, radio) VALUES (?1, ?2, ?3)
             ON CONFLICT (name) DO UPDATE SET key = excluded.key, radio = excluded.radio",
            params![m.name, &m.key[..], &m.radio.to_bytes()[..]],
        )?;
        Ok(())
    }

    /// Restore the issuer's serial floor even when its invitation rows are absent.
    pub fn set_invite_serial_floor(&self, floor: u32) -> Result<()> {
        self.exec(
            "INSERT INTO enrollment (k, v) VALUES ('invite_serial_floor', ?1)
             ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE excluded.v > enrollment.v",
            [floor.to_be_bytes()],
        )?;
        Ok(())
    }

    /// Persist or clear the post-restore delegated-enrollment hold on an
    /// origination node.
    pub fn set_delegated_enroll_paused(&self, paused: bool) -> Result<()> {
        if paused {
            self.exec(
                "INSERT INTO enrollment (k, v) VALUES ('delegated_enroll_paused', X'01')
                 ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                [],
            )?;
        } else {
            self.exec(
                "DELETE FROM enrollment WHERE k = 'delegated_enroll_paused'",
                [],
            )?;
        }
        Ok(())
    }

    /// Persist the current serial high-water mark into `enrollment` and delete
    /// permanently unusable invitations (expired past their same-key retry
    /// window, retired, or sponsored by a revoked administrator) in the same
    /// transaction.
    pub fn prune_invites(&self, now_s: i64) -> Result<usize> {
        let retry_cutoff = now_s.saturating_sub(ENROLL_RETRY_S);
        let prunable: bool = self.tx.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM invites
                 WHERE expires < 0
                    OR (used_at IS NULL AND expires < ?1)
                    OR (used_at IS NOT NULL AND (expires <= ?1 OR used_at <= ?2))
                    OR (sponsor IS NOT NULL AND EXISTS (
                        SELECT 1 FROM net_revoked WHERE subject = invites.sponsor
                    ))
             )",
            params![now_s, retry_cutoff],
            |r| r.get(0),
        )?;
        if !prunable {
            return Ok(0);
        }
        let floor = invite_serial_floor(self.tx)?;
        if floor > 0 {
            self.set_invite_serial_floor(floor)?;
        }
        Ok(self.exec(
            "DELETE FROM invites
             WHERE expires < 0
                OR (used_at IS NULL AND expires < ?1)
                OR (used_at IS NOT NULL AND (expires <= ?1 OR used_at <= ?2))
                OR (sponsor IS NOT NULL AND EXISTS (
                    SELECT 1 FROM net_revoked WHERE subject = invites.sponsor
                ))",
            params![now_s, retry_cutoff],
        )?)
    }

    /// Issue the next serial after the restored floor and all current rows.
    pub fn add_invite(
        &self,
        secret: &[u8; 16],
        flags: u8,
        expires: i64,
        sponsor: Option<NodeId>,
    ) -> Result<()> {
        let serial = invite_serial_floor(self.tx)?
            .checked_add(1)
            .context("invitation serials exhausted")?;
        self.exec(
            "INSERT INTO invites (secret, flags, serial, expires, sponsor) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&secret[..], flags, serial, expires, sponsor.map(|id| id.0)],
        )?;
        Ok(())
    }

    /// Record which key used the invite (first use only).
    pub fn use_invite(&self, secret: &[u8; 16], by: &[u8; 32], at: i64) -> Result<()> {
        self.exec(
            "UPDATE invites SET used_by = ?2, used_at = ?3 WHERE secret = ?1 AND used_by IS NULL",
            params![&secret[..], &by[..], at],
        )?;
        Ok(())
    }

    /// Restore a permanent network revocation record.
    pub fn put_net_revoked(&self, subject: &[u8; 16], rec: &[u8]) -> Result<()> {
        self.exec(
            "INSERT OR REPLACE INTO net_revoked (subject, rec) VALUES (?1, ?2)",
            params![&subject[..], rec],
        )?;
        Ok(())
    }

    /// Restore a local subscription row (`subs`).
    pub fn put_sub_row(&self, tag: &GroupTag, roots: &[u8], cap: Option<&[u8]>) -> Result<()> {
        self.exec(
            "INSERT OR REPLACE INTO subs (tag, roots, cap) VALUES (?1, ?2, ?3)",
            params![&tag.0[..], roots, cap],
        )?;
        Ok(())
    }

    /// Restore a publish capability row (`publish`).
    pub fn put_publish_row(&self, tag: &GroupTag, cap: &[u8]) -> Result<()> {
        self.exec(
            "INSERT OR REPLACE INTO publish (tag, cap) VALUES (?1, ?2)",
            params![&tag.0[..], cap],
        )?;
        Ok(())
    }

    /// Restore a group revocation row (`revoked`).
    pub fn put_revoked_row(
        &self,
        tag: &GroupTag,
        subject: &NodeId,
        right: u8,
        rev: &[u8],
    ) -> Result<()> {
        self.exec(
            "INSERT OR REPLACE INTO revoked (tag, subject, right, rev) VALUES (?1, ?2, ?3, ?4)",
            params![&tag.0[..], &subject.0[..], right, rev],
        )?;
        Ok(())
    }

    /// Queue an application delivery (ignored if already there).
    pub fn deliver(&self, row: &InboxRow) -> Result<()> {
        let meta = row.meta.as_ref().map(crate::app::DeliveryMeta::encode);
        self.exec(
            "INSERT OR IGNORE INTO inbox (app, msg_id, src, payload, at, expires, grp, meta)
             VALUES (?7, ?1, ?2, ?3, ?4, ?5, ?6, ?8)",
            params![
                &row.msg_id[..],
                &row.src[..],
                row.payload,
                row.at,
                row.expires,
                row.group.as_ref().map(|g| &g[..]),
                row.app,
                meta
            ],
        )?;
        Ok(())
    }

    pub fn ack(&self, src: &[u8; 16], msg_id: &[u8; 8]) -> Result<()> {
        self.exec(
            "UPDATE inbox SET acked = 1 WHERE src = ?1 AND msg_id = ?2",
            params![&src[..], &msg_id[..]],
        )?;
        Ok(())
    }

    /// Delete acknowledged inbox rows whose message expired before
    /// `before_s` (node clock, s). Dedup does not depend on them: the node's seen
    /// set outlives them. (Finished outbox rows are the scheduler's to
    /// forget.)
    pub fn prune_inbox(&self, before_s: i64) -> Result<usize> {
        Ok(self.exec(
            "DELETE FROM inbox WHERE acked = 1 AND expires < ?1",
            params![before_s],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use link_sched::{Admission, Config, Removal, Reply, Request, Scheduler};
    use mesh_core::{Defer, Refusal};

    static LINK: std::sync::LazyLock<LinkId> = std::sync::LazyLock::new(|| link("lan", 2));

    fn link(iface: &str, peer: u8) -> LinkId {
        LinkId::new(InterfaceId::new(iface).unwrap(), PeerId([peer; 16]))
    }

    fn key(n: u8) -> MsgKey {
        MsgKey {
            src: NodeId([3; 16]),
            id: MsgId([n; 8]),
        }
    }

    /// A pending data entry `n` for the peer of `link`, expiring at
    /// `expires_s`.
    fn entry(n: u8, link: &LinkId, expires_s: u64) -> OutboxEntry {
        OutboxEntry {
            id: EntryId(u64::from(n)),
            peer: link.peer,
            key: key(n),
            bytes: b"msg".to_vec().into(),
            kind: Kind::Data,
            stream: Stream::Group(GroupTag([1; 16])),
            expires: expires_s * SEC,
            attempts: 0,
            next_try: 5,
            state: State::Pending,
        }
    }

    fn sched() -> Scheduler<PeerId> {
        Scheduler::new(Config {
            concurrency: 1,
            max_data_bytes: 1 << 20,
            max_control_groups: 4,
            keep_accepted: 10 * SEC,
        })
        .unwrap()
    }

    fn req(n: u8, kind: Kind, stream: Stream) -> Request<PeerId> {
        Request {
            peer: LINK.peer,
            key: key(n),
            bytes: vec![n; 10],
            kind,
            stream,
            expires: 100 * SEC,
        }
    }

    /// Write the scheduler's pending changes to `s`.
    fn persist(s: &mut Store, sc: &mut Scheduler<PeerId>) {
        let events = sc.take_events();
        s.step(|t| {
            for e in &events {
                if let link_sched::Event::Change(c) = e {
                    t.outbox_change(c)?;
                }
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn rows_follow_every_scheduler_change_and_restore_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        let mut s = Store::open(&path).unwrap();
        let mut sc = sched();
        let g = Stream::Group(GroupTag([1; 16]));
        let rev = |version, sync| {
            Kind::Revocation(link_sched::Revocation {
                subject: NodeId([9; 16]),
                rights: 0b11,
                version,
                sync,
            })
        };
        for r in [
            req(1, Kind::Data, g),
            req(2, Kind::Join, g),
            req(3, Kind::Data, Stream::Node(NodeId([7; 16]))),
            req(4, rev(1, true), g),
            req(5, Kind::Control, Stream::Local),
            req(6, Kind::Prune, g),   // supersedes the join
            req(7, rev(2, false), g), // a sync request is kept
        ] {
            assert!(matches!(sc.admit(r, 0).unwrap(), Admission::Queued(_)));
        }
        persist(&mut s, &mut sc);
        let rows = |s: &Store| s.outbox().unwrap();
        let mine = |sc: &Scheduler<PeerId>| sc.entries().cloned().collect::<Vec<_>>();
        assert_eq!(rows(&s), mine(&sc));
        // Accepted (bytes dropped), deferred (retimed), re-encoded.
        let answer = |sc: &mut Scheduler<PeerId>, reply: Reply| {
            let t = sc.poll_transmit(1, |_, _| Some(0usize)).remove(0);
            sc.complete(t.attempt, &t.peer, reply, 1).unwrap();
        };
        answer(&mut sc, Reply::Accepted);
        answer(&mut sc, Reply::Busy(Defer::NextHopFull));
        let t = sc.poll_transmit(1, |_, _| Some(0usize)).remove(0);
        sc.retry_with(t.attempt, &t.peer, b"re-encoded".to_vec(), 1)
            .unwrap();
        answer(&mut sc, Reply::Rejected(Refusal::Unauthorized));
        persist(&mut s, &mut sc);
        assert_eq!(rows(&s), mine(&sc));
        assert!(
            rows(&s)
                .iter()
                .any(|e| e.state == State::Accepted && e.bytes.is_empty())
        );
        assert!(
            rows(&s)
                .iter()
                .any(|e| e.state == State::Rejected && e.bytes.is_empty())
        );
        // Expired and forgotten rows go.
        sc.expire(200 * SEC);
        persist(&mut s, &mut sc);
        assert_eq!(rows(&s), Vec::new());
        assert_eq!(mine(&sc), Vec::new());
        drop(s);
        // What a restart restores is what was committed.
        let mut sc = sched();
        sc.admit(req(8, Kind::Data, g), 0).unwrap();
        sc.admit(req(9, rev(3, false), g), 0).unwrap();
        let mut s = Store::open(&path).unwrap();
        persist(&mut s, &mut sc);
        drop(s);
        let s = Store::open(&path).unwrap();
        let back = Scheduler::restore(*sc.config(), rows(&s)).unwrap();
        assert_eq!(mine(&back), mine(&sc));
    }

    /// A new database gets small pages, and a bound on its WAL file.
    #[test]
    fn a_new_database_has_small_pages_and_a_bounded_wal() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("n.db")).unwrap();
        let get = |p: &str| -> i64 { s.conn().pragma_query_value(None, p, |r| r.get(0)).unwrap() };
        assert_eq!(get("page_size"), PAGE_SIZE);
        assert_eq!(get("journal_size_limit"), wal_limit(PAGE_SIZE));
    }

    #[test]
    fn a_change_for_a_missing_row_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        for c in [
            Change::Accepted { id: EntryId(1) },
            Change::Rejected { id: EntryId(1) },
            Change::Removed {
                id: EntryId(1),
                reason: Removal::Expired,
            },
            Change::Retimed {
                id: EntryId(1),
                attempts: 1,
                next_try: 1,
            },
        ] {
            let e = s.step(|t| t.outbox_change(&c)).unwrap_err();
            assert!(e.to_string().contains("matched 0 rows"), "{e}");
        }
    }

    fn inbox(src: u8, expires: i64) -> InboxRow {
        InboxRow {
            app: "a".into(),
            msg_id: [1; 8],
            src: [src; 16],
            group: src.is_multiple_of(2).then_some([7; 16]),
            payload: b"hi".to_vec(),
            at: 5,
            expires,
            meta: None,
        }
    }

    fn idem() -> Idem {
        Idem {
            msg_id: MsgId([7; 8]),
            expires: 100,
        }
    }

    /// `Next` reads one application's rows only; idempotency keys are per
    /// application and swept after their message expires; a subscription's
    /// application goes with its subscription.
    #[test]
    fn inboxes_keys_and_subscriptions_are_per_application() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        s.step(|t| {
            t.deliver(&InboxRow {
                app: "b".into(),
                ..inbox(4, 100)
            })?;
            t.deliver(&inbox(3, 100))
        })
        .unwrap();
        assert_eq!(s.inbox_next("a").unwrap().unwrap().src, [3; 16]);
        assert_eq!(s.inbox_next("b").unwrap().unwrap().src, [4; 16]);
        assert_eq!(s.inbox_next("c").unwrap(), None);

        let later = Idem {
            expires: 300,
            ..idem()
        };
        s.step(|t| {
            t.put_request(&("a".into(), [6; 16]), &idem())?;
            t.put_request(&("b".into(), [6; 16]), &later)
        })
        .unwrap();
        assert_eq!(s.requests().unwrap().len(), 2, "the same key, two apps");
        assert_eq!(s.step(|t| t.prune_requests(200)).unwrap(), 1);
        assert_eq!(s.requests().unwrap(), vec![(("b".into(), [6; 16]), later)]);

        let tag = GroupTag([9; 16]);
        let mut sub = SubApp {
            app: "a".into(),
            mailboxes: vec![NodeId([1; 16]), NodeId([2; 16])],
            ..SubApp::default()
        };
        // Only for a subscription that is there.
        assert!(s.step(|t| t.put_sub_app(&tag, &sub)).is_err());
        s.step(|t| {
            t.exec(
                "INSERT INTO subs (tag, roots) VALUES (?1, X'')",
                params![&tag.0[..]],
            )?;
            t.put_sub_app(&tag, &sub)
        })
        .unwrap();
        assert_eq!(s.sub_apps().unwrap(), vec![(tag, sub.clone())]);
        // Where pulling stands.
        s.step(|t| {
            t.set_cursor(&tag, &NodeId([3; 16]), &MsgId([4; 8]))?;
            t.set_pulled_from(&tag, &NodeId([2; 16]))
        })
        .unwrap();
        sub.cursor = Some((NodeId([3; 16]), MsgId([4; 8])));
        sub.pulled_from = Some(NodeId([2; 16]));
        assert_eq!(s.sub_apps().unwrap(), vec![(tag, sub)]);
        s.step(|t| Ok(t.exec("DELETE FROM subs", [])?)).unwrap();
        assert!(s.sub_apps().unwrap().is_empty(), "gone with it");
    }

    /// A served group's log: stored once per (source, id), its bytes
    /// counted, evicted oldest non-commit first over the cap, swept by
    /// age, and gone with the group's subscription.
    #[test]
    fn a_mailbox_log_keeps_its_caps_and_goes_with_its_subscription() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        let tag = GroupTag([9; 16]);
        let src = NodeId([1; 16]);
        let id = |i: u8| MsgId([i; 8]);
        // Only for a subscription that is there.
        assert!(s.step(|t| t.mailbox_serve(&tag)).is_err());
        s.step(|t| {
            t.exec(
                "INSERT INTO subs (tag, roots) VALUES (?1, X'')",
                params![&tag.0[..]],
            )?;
            t.mailbox_serve(&tag)?;
            t.mailbox_serve(&tag)
        })
        .unwrap();
        assert_eq!(s.mailbox_groups().unwrap(), vec![tag]);
        // 1 is a commit; each row charges MAILBOX_ROW_OVERHEAD (128) + payload
        // bytes, so cap = 3 * 138 = 414 holds three 10-byte entries.
        let cap = 3 * (MAILBOX_ROW_OVERHEAD + 10);
        let put = |s: &mut Store, i: u8, commit: bool, at: i64| {
            s.step(|t| t.mailbox_store(&tag, &src, &id(i), &[i; 10], commit, at, cap))
                .unwrap()
        };
        put(&mut s, 1, true, 100);
        put(&mut s, 2, false, 200);
        put(&mut s, 2, false, 999); // stored once
        put(&mut s, 3, false, 300);
        assert_eq!(s.mailbox_total().unwrap(), cap);
        put(&mut s, 4, false, 400);
        let ids = |s: &Store, after, back| {
            let (es, more) = s.mailbox_batch(tag, after, back, 1000, 26).unwrap();
            (es.iter().map(|e| e.msg_id.0[0]).collect::<Vec<_>>(), more)
        };
        assert_eq!(
            ids(&s, None, None),
            (vec![1, 3, 4], false),
            "2 evicted, not the commit"
        );
        assert_eq!(s.mailbox_total().unwrap(), cap);
        // After, look back, and an after the log doesn't hold.
        assert_eq!(ids(&s, Some((src, id(3))), None), (vec![4], false));
        assert_eq!(ids(&s, Some((src, id(4))), None), (vec![], false));
        assert_eq!(ids(&s, Some((src, id(4))), Some(150)), (vec![3, 4], false));
        assert_eq!(ids(&s, Some((src, id(2))), None), (vec![1, 3, 4], false));
        // Paging: two entries of 36 bytes fit 80.
        let (es, more) = s.mailbox_batch(tag, None, None, 80, 26).unwrap();
        assert_eq!((es.len(), more), (2, true));
        // Every entry that isn't a commit goes before any commit does, the
        // newest included; with only commits left, the oldest goes.
        let big = (cap - MAILBOX_ROW_OVERHEAD) as usize;
        s.step(|t| t.mailbox_store(&tag, &src, &id(5), &vec![5; big], false, 500, cap))
            .unwrap();
        assert_eq!(ids(&s, None, None), (vec![1], false));
        s.step(|t| t.mailbox_store(&tag, &src, &id(6), &vec![6; big - 5], true, 600, cap))
            .unwrap();
        assert_eq!(ids(&s, None, None), (vec![6], false));
        put(&mut s, 7, false, 700);
        assert_eq!(ids(&s, None, None), (vec![6], false), "7 over the cap");
        put(&mut s, 8, true, 800);
        assert_eq!(ids(&s, None, None), (vec![8], false));
        put(&mut s, 9, false, 900);
        assert_eq!(s.step(|t| t.mailbox_sweep(850)).unwrap(), 1);
        assert_eq!(ids(&s, None, None), (vec![9], false));
        assert_eq!(s.mailbox_total().unwrap(), MAILBOX_ROW_OVERHEAD + 10);
        // Empty (0-byte) payloads still charge MAILBOX_ROW_OVERHEAD and evict at cap (N23).
        let empty_cap = 2 * MAILBOX_ROW_OVERHEAD;
        s.step(|t| t.mailbox_store(&tag, &src, &id(10), &[], false, 910, empty_cap))
            .unwrap();
        s.step(|t| t.mailbox_store(&tag, &src, &id(11), &[], false, 920, empty_cap))
            .unwrap();
        assert_eq!(ids(&s, None, None), (vec![10, 11], false));
        assert_eq!(s.mailbox_total().unwrap(), empty_cap);
        s.step(|t| Ok(t.exec("DELETE FROM subs", [])?)).unwrap();
        assert!(s.mailbox_groups().unwrap().is_empty(), "gone with it");
        assert_eq!(s.row_counts().unwrap()["mailbox_log"], 0, "and its log");
    }

    #[test]
    fn step_is_atomic_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.db");
        {
            let mut s = Store::open(&path).unwrap();
            s.step(|t| {
                t.outbox_insert(&entry(1, &LINK, 100))?;
                t.deliver(&inbox(3, 100))?;
                t.put("tree", b"state")
            })
            .unwrap();
            // A failed step leaves nothing behind.
            let r: Result<()> = s.step(|t| {
                t.put("tree", b"other")?;
                t.outbox_insert(&entry(9, &LINK, 100))?;
                anyhow::bail!("crash mid-step")
            });
            assert!(r.is_err());
        }
        let s = Store::open(&path).unwrap();
        assert_eq!(s.get("tree").unwrap().unwrap(), b"state");
        assert_eq!(s.outbox().unwrap(), vec![entry(1, &LINK, 100)]);
        assert_eq!(s.inbox().unwrap().len(), 1);
    }

    #[test]
    fn inbox_keys_are_per_source_and_acked_rows_are_pruned_after_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        s.step(|t| {
            t.deliver(&inbox(3, 100))?;
            t.deliver(&inbox(3, 100))?; // a duplicate
            t.deliver(&inbox(4, 500))?;
            t.deliver(&inbox(5, 100))
        })
        .unwrap();
        assert_eq!(s.inbox().unwrap().len(), 3);
        let groups: Vec<_> = s
            .inbox()
            .unwrap()
            .iter()
            .map(|r| (r.src[0], r.group))
            .collect();
        assert_eq!(
            groups,
            vec![(3, None), (4, Some([7; 16])), (5, None)],
            "the group a message came by is kept"
        );
        s.step(|t| {
            t.ack(&[3; 16], &[1; 8])?; // acked, expired: pruned
            t.ack(&[4; 16], &[1; 8]) // acked, not expired: kept
        })
        .unwrap();
        assert_eq!(s.inbox().unwrap()[0].src, [5; 16], "ack is per source");
        assert_eq!(s.inbox_acked_keys().unwrap().len(), 2);
        assert_eq!(s.step(|t| t.prune_inbox(200)).unwrap(), 1);
        assert_eq!(s.inbox_acked_keys().unwrap().len(), 1);
        assert_eq!(s.inbox().unwrap().len(), 1, "unacked rows never pruned");
    }

    #[test]
    fn inbox_restore_visits_pending_metadata_and_acknowledged_keys() -> Result<()> {
        use crate::app::{DeliveryMeta, DeliveryTransport};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("n.db");
        let mut store = Store::open(&path)?;
        let neighbor = NodeId([0xaa; 16]);
        let live_meta = DeliveryMeta::Live {
            hops: 1,
            age_ms: 500,
            via: neighbor,
            transport: DeliveryTransport::Quic,
            rssi_dbm: None,
            snr_qdb: None,
        };
        let mb_meta = DeliveryMeta::Mailbox {
            mailbox: NodeId([0xbb; 16]),
        };
        store.step(|t| {
            t.deliver(&InboxRow {
                app: "chat".into(),
                payload: vec![7; 16_384],
                meta: Some(mb_meta),
                ..inbox(2, 500)
            })?;
            t.deliver(&InboxRow {
                app: "chat".into(),
                msg_id: [2; 8],
                src: [4; 16],
                group: None,
                payload: b"uni".to_vec(),
                at: 6,
                expires: 600,
                meta: Some(live_meta),
            })?;
            t.deliver(&inbox(3, 100))?;
            t.ack(&[3; 16], &[1; 8])
        })?;
        drop(store);

        let store = Store::open(&path)?;
        let mut seen = Vec::new();
        store.visit_inbox_meta(|r| {
            seen.push((
                r.src,
                r.msg_id,
                r.app.to_owned(),
                r.payload_len,
                r.group,
                r.expires,
                r.via,
            ));
        })?;
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (
                    [2; 16],
                    [1; 8],
                    "chat".into(),
                    16_384,
                    Some([7; 16]),
                    500,
                    None
                ),
                (
                    [4; 16],
                    [2; 8],
                    "chat".into(),
                    3,
                    None,
                    600,
                    Some(neighbor.0)
                ),
            ]
        );
        assert_eq!(store.inbox_acked_keys()?, vec![([3; 16], [1; 8], 100)]);
        Ok(())
    }

    #[test]
    fn outstanding_counts_unexpired_pending_rows_per_neighbor() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        let other = link("lan", 9);
        s.step(|t| {
            t.outbox_insert(&entry(1, &LINK, 100))?;
            t.outbox_insert(&entry(2, &LINK, 300))?;
            t.outbox_insert(&entry(3, &LINK, 50))?; // expired at 100
            t.outbox_insert(&entry(4, &other, 400))?;
            t.outbox_change(&Change::Accepted { id: EntryId(4) })
        })
        .unwrap();
        let w = s.outstanding(100 * SEC).unwrap();
        assert_eq!(w.get(&LINK.peer), Some(&(2, 300)));
        assert_eq!(w.get(&other.peer), None, "finished rows are not owed");
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn restored_invite_serial_survives_reset_and_stops_at_the_last_serial() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("n.db");
        let mut store = Store::open(&path)?;
        assert_eq!(store.invite_serial_floor()?, 0);
        store.step(|t| t.set_invite_serial_floor(u32::MAX - 1))?;
        drop(store);

        Store::reset_state(&path)?;
        let mut store = Store::open(&path)?;
        store.step(|t| t.set_invite_serial_floor(1))?;
        assert!(store.invites()?.is_empty());
        assert_eq!(store.invite_serial_floor()?, u32::MAX - 1);
        store.step(|t| t.add_invite(&[1; 16], 0, 100, None))?;
        assert_eq!(store.invite_serial_floor()?, u32::MAX);
        assert!(
            store
                .step(|t| t.add_invite(&[2; 16], 0, 100, None))
                .is_err()
        );
        let invites = store.invites()?;
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].serial, u32::MAX);
        Ok(())
    }

    #[test]
    fn prune_invites_deletes_unusable_rows_preserves_retry_window_and_serial_floor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("n.db");
        let mut store = Store::open(&path)?;
        let revoked_admin = NodeId([0xaa; 16]);
        let active_admin = NodeId([0xbb; 16]);
        let now = 10_000i64;

        store.step(|t| {
            t.put_net_revoked(&revoked_admin.0, b"revoked-record")?;
            // 1: unused, expired (expires < now) -> pruned
            t.add_invite(&[1; 16], 0, now - 1, None)?;
            // 2: unused, expires == now -> kept (deadline is expires + 1)
            t.add_invite(&[2; 16], 0, now, None)?;
            // 3: unused, unexpired -> kept
            t.add_invite(&[3; 16], 0, now + 3600, None)?;
            // 4: used, inside retry window (used_at + 600 > now && expires > now) -> kept
            t.add_invite(&[4; 16], 0, now + 3600, None)?;
            t.use_invite(&[4; 16], &[0x44; 32], now - ENROLL_RETRY_S + 1)?;
            // 5: used, retry window elapsed (used_at + 600 == now) -> pruned
            t.add_invite(&[5; 16], 0, now + 3600, None)?;
            t.use_invite(&[5; 16], &[0x55; 32], now - ENROLL_RETRY_S)?;
            // 6: used, expires <= now -> pruned
            t.add_invite(&[6; 16], 0, now, None)?;
            t.use_invite(&[6; 16], &[0x66; 32], now - 10)?;
            // 7: retired unused (expires < 0) -> pruned
            t.add_invite(&[7; 16], 0, -1, None)?;
            // 8: retired used (expires < 0) -> pruned
            t.add_invite(&[8; 16], 0, -1, None)?;
            t.use_invite(&[8; 16], &[0x88; 32], now - 10)?;
            // 9: unused, sponsored by revoked admin -> pruned
            t.add_invite(&[9; 16], 0, now + 3600, Some(revoked_admin))?;
            // 10: used in retry window, sponsored by revoked admin -> pruned
            t.add_invite(&[10; 16], 0, now + 3600, Some(revoked_admin))?;
            t.use_invite(&[10; 16], &[0x10; 32], now - 10)?;
            // 11: unused, sponsored by active admin -> kept
            t.add_invite(&[11; 16], 0, now + 3600, Some(active_admin))?;
            Ok(())
        })?;

        assert_eq!(store.prune_invites(now)?, 7);
        let kept: Vec<u32> = store.invites()?.into_iter().map(|r| r.serial).collect();
        assert_eq!(kept, vec![2, 3, 4, 11]);
        assert_eq!(store.invite_serial_floor()?, 11);

        // Pruning again with nothing prunable is a no-op with zero table writes.
        let written_before = store.written().clone();
        assert_eq!(store.prune_invites(now)?, 0);
        assert_eq!(store.written(), &written_before);

        // Once all remaining invitations expire, every row is deleted while
        // the serial floor survives reopen and state reset.
        assert_eq!(store.prune_invites(now + 10_000)?, 4);
        assert!(store.invites()?.is_empty());
        assert_eq!(store.invite_serial_floor()?, 11);
        drop(store);

        Store::reset_state(&path)?;
        let mut reopened = Store::open(&path)?;
        assert!(reopened.invites()?.is_empty());
        assert_eq!(reopened.invite_serial_floor()?, 11);
        reopened.step(|t| t.add_invite(&[12; 16], 0, now + 20_000, None))?;
        let invites = reopened.invites()?;
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].serial, 12);
        Ok(())
    }

    #[test]
    fn delegated_enroll_paused_persists_and_survives_reset_state() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("n.db");
        let mut store = Store::open(&path)?;
        assert!(!store.delegated_enroll_paused()?);
        store.step(|t| t.set_delegated_enroll_paused(true))?;
        assert!(store.delegated_enroll_paused()?);
        drop(store);

        Store::reset_state(&path)?;
        let mut store = Store::open(&path)?;
        assert!(store.delegated_enroll_paused()?);
        store.step(|t| t.set_delegated_enroll_paused(false))?;
        assert!(!store.delegated_enroll_paused()?);
        drop(store);

        let store = Store::open(&path)?;
        assert!(!store.delegated_enroll_paused()?);
        Ok(())
    }

    #[test]
    fn renaming_an_interface_moves_its_enrolled_peers() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        let (lan, wan) = (
            InterfaceId::new("lan").unwrap(),
            InterfaceId::new("wan").unwrap(),
        );
        let enrolled = link("lan", 5);
        s.step(|t| {
            t.outbox_insert(&entry(1, &LINK, 100))?;
            t.add_peer(&PeerRow {
                link: enrolled.clone(),
                name: "e".into(),
                addr: None,
                dial: false,
                inviter: false,
            })
        })
        .unwrap();
        let dmz = InterfaceId::new("dmz").unwrap();
        let e = s.rename_interface(&wan, &dmz).unwrap_err();
        assert!(e.to_string().contains("nothing to rename"), "{e}");
        assert!(s.rename_interface(&lan, &lan).is_err());
        assert_eq!(s.rename_interface(&lan, &wan).unwrap(), 1);
        let moved = |l: &LinkId| LinkId::new(wan.clone(), l.peer);
        assert_eq!(s.peers().unwrap()[0].link, moved(&enrolled));
        // What names a neighbor is untouched: it names no interface.
        assert_eq!(s.outbox().unwrap(), vec![entry(1, &LINK, 100)]);
        // Never onto an interface that has state.
        s.step(|t| {
            t.add_peer(&PeerRow {
                link: link("lan", 1),
                name: "f".into(),
                addr: None,
                dial: false,
                inviter: false,
            })
        })
        .unwrap();
        let e = s.rename_interface(&lan, &wan).unwrap_err();
        assert!(e.to_string().contains("already has stored state"), "{e}");
    }

    /// Run raw SQL on a closed store's database.
    fn sql(path: &Path, batch: &str) {
        Connection::open(path)
            .unwrap()
            .execute_batch(batch)
            .unwrap();
    }

    /// A store with enrollment (a peer, an invitation, its network) and state
    /// (an outbox entry, a kv row, a core row referencing a link number).
    fn enrolled_with_state(path: &Path) {
        let mut s = Store::open(path).unwrap();
        s.step(|t| {
            t.add_peer(&PeerRow {
                link: LINK.clone(),
                name: "inviter".into(),
                addr: None,
                dial: true,
                inviter: true,
            })?;
            t.add_invite(&[4; 16], 1, 100, None)?;
            t.put_network(&[5; 32], b"chain")?;
            // A medium received again replaces the key held under its name.
            for key in [[7; 32], [8; 32]] {
                t.put_medium(&crate::invite::Medium {
                    name: "eu".into(),
                    key,
                    radio: radio(),
                })?;
            }
            t.put_request(&("a".into(), [6; 16]), &idem())?;
            t.exec("INSERT INTO publish (tag, cap) VALUES (X'01', X'02')", [])?;
            t.outbox_insert(&entry(1, &LINK, 100))?;
            t.put("idem", b"x")?;
            t.exec("INSERT INTO catch_up (peer, since) VALUES (X'02', 0)", [])?;
            Ok(())
        })
        .unwrap();
    }

    fn radio() -> crate::invite::RadioParams {
        crate::invite::RadioParams {
            frequency_hz: 869_525_000,
            bandwidth_hz: 125_000,
            spreading_factor: 9,
            coding_rate: 5,
            duty: 100,
        }
    }

    fn assert_enrollment_kept(s: &Store) {
        assert_eq!(s.peers().unwrap()[0].name, "inviter");
        assert_eq!(s.invites().unwrap()[0].secret, [4; 16]);
        assert_eq!(s.invites().unwrap()[0].serial, 1);
        assert_eq!(s.network().unwrap().unwrap(), ([5; 32], b"chain".to_vec()));
        assert_eq!(
            s.media().unwrap(),
            vec![crate::invite::Medium {
                name: "eu".into(),
                key: [8; 32],
                radio: radio(),
            }]
        );
        assert_eq!(s.requests().unwrap(), vec![(("a".into(), [6; 16]), idem())]);
        let publish: i64 = s
            .conn
            .query_row("SELECT count(*) FROM publish", [], |r| r.get(0))
            .unwrap();
        assert_eq!(publish, 1, "membership kept");
    }

    #[test]
    fn other_membership_schema_is_refused_even_by_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        enrolled_with_state(&path);
        sql(&path, "UPDATE membership SET v = X'39' WHERE k = 'schema'");
        for e in [
            Store::open(&path).err().unwrap(),
            Store::reset_state(&path).err().unwrap(),
        ] {
            assert!(
                format!("{e:#}").contains("membership version 9 was written by a newer build"),
                "{e}"
            );
        }
    }

    /// The database and its WAL are the owner's alone, whatever the
    /// umask; one others can read is refused, not fixed.
    #[test]
    fn the_database_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        let s = Store::open(&path).unwrap();
        s.conn
            .execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1)")
            .unwrap();
        let wal = dir.path().join("n.db-wal");
        assert_eq!((mode(&path), mode(&wal)), (0o600, 0o600));
        assert!(!dir.path().join("n.db-shm").exists());
        drop(s);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        for e in [
            Store::open(&path).err().unwrap(),
            Store::reset_state(&path).err().unwrap(),
        ] {
            assert!(e.to_string().contains("open to others (644)"), "{e}");
        }
    }

    #[test]
    fn other_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        Store::open(&path).unwrap();
        for (hex, ver) in [("X'31'", 1), ("X'3239'", 29)] {
            sql(
                &path,
                &format!("UPDATE kv SET v = {hex} WHERE k = 'schema'"),
            );
            let e = format!("{:#}", Store::open(&path).err().unwrap());
            assert!(
                e.contains(&format!(
                    "state version {ver} was written by a build this one doesn't upgrade"
                )),
                "{e}"
            );
        }
    }

    #[test]
    fn a_state_reset_discards_state_and_keeps_enrollment() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        enrolled_with_state(&path);
        sql(&path, "UPDATE kv SET v = X'39' WHERE k = 'schema'");
        assert!(Store::open(&path).is_err());

        let dropped: BTreeMap<String, u64> =
            Store::reset_state(&path).unwrap().into_iter().collect();
        assert_eq!(dropped["outbox"], 1);
        assert_eq!(dropped["catch_up"], 1);
        for kept in ["peers", "kv", "subs", "publish", "revoked", "app_requests"] {
            assert!(!dropped.contains_key(kept), "{kept}");
        }

        let s = Store::open(&path).unwrap();
        assert_enrollment_kept(&s);
        assert!(s.outbox().unwrap().is_empty());
        assert_eq!(s.get("idem").unwrap(), None);
        assert_eq!(s.get(RESET_NEXT_MSG).unwrap(), None, "no node row before");
        assert_eq!(
            s.get("schema").unwrap().unwrap(),
            SCHEMA.to_string().as_bytes()
        );
        // At the current schema it is still a reset.
        drop(s);
        enrolled_with_state(&dir.path().join("m.db"));
        assert_eq!(
            Store::reset_state(&dir.path().join("m.db")).unwrap().len(),
            dropped.len()
        );
        assert!(Store::reset_state(&dir.path().join("none.db")).is_err());
    }

    /// Neighbors still remember the boot epochs this node used.
    #[test]
    fn a_state_reset_keeps_the_boot_counters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        enrolled_with_state(&path);
        let kept = [("boot:r0", 7u16), (BACKUP_BOOT_FLOOR, 4103)];
        Store::open(&path)
            .unwrap()
            .step(|t| {
                kept.iter()
                    .try_for_each(|(k, v)| t.put(k, &v.to_be_bytes()))
            })
            .unwrap();
        Store::reset_state(&path).unwrap();
        let s = Store::open(&path).unwrap();
        for (k, v) in kept {
            assert_eq!(s.get(k).unwrap(), Some(v.to_be_bytes().to_vec()), "{k}");
        }
        assert_eq!(s.get("idem").unwrap(), None, "the rest of kv is gone");
    }

    #[test]
    fn missing_kept_tables_are_refused_even_by_a_reset() {
        for (table, others) in [
            ("enrollment", "DROP TABLE peers; DROP TABLE invites;"),
            (
                "membership",
                "DROP TABLE subs; DROP TABLE publish; DROP TABLE revoked; DROP TABLE app_requests;",
            ),
        ] {
            for schema in [SCHEMA.to_string(), "10".to_owned()] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("n.db");
                enrolled_with_state(&path);
                sql(
                    &path,
                    &format!(
                        "DROP TABLE {table}; {others}
                         UPDATE kv SET v = CAST('{schema}' AS BLOB) WHERE k = 'schema';"
                    ),
                );
                for e in [
                    Store::open(&path).err().unwrap(),
                    Store::reset_state(&path).err().unwrap(),
                ] {
                    assert!(e.downcast_ref::<migrate::Refused>().is_some());
                    let e = format!("{e:#}");
                    assert!(e.contains(&format!("no {table} table")), "{e}");
                }
            }
        }
    }

    #[test]
    fn other_enrollment_schema_is_refused_even_by_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        enrolled_with_state(&path);
        for (hex, ver) in [("X'31'", 1), ("X'37'", 7)] {
            sql(
                &path,
                &format!("UPDATE enrollment SET v = {hex} WHERE k = 'schema'"),
            );
            for e in [
                Store::open(&path).err().unwrap(),
                Store::reset_state(&path).err().unwrap(),
            ] {
                assert!(
                    format!("{e:#}").contains(&format!(
                        "enrollment version {ver} was written by a build this one doesn't upgrade"
                    )),
                    "{e}"
                );
            }
        }
    }

    #[test]
    fn inbox_persists_delivery_meta() {
        use crate::app::{DeliveryMeta, DeliveryTransport};
        let dir = tempfile::tempdir().unwrap();
        let mut s = Store::open(&dir.path().join("n.db")).unwrap();
        let live = DeliveryMeta::Live {
            hops: 2,
            age_ms: 4200,
            via: NodeId([0xaa; 16]),
            transport: DeliveryTransport::Lora,
            rssi_dbm: Some(-92),
            snr_qdb: Some(28),
        };
        let mb = DeliveryMeta::Mailbox {
            mailbox: NodeId([0xbb; 16]),
        };
        s.step(|t| {
            t.deliver(&InboxRow {
                meta: Some(live.clone()),
                ..inbox(3, 100)
            })?;
            t.deliver(&InboxRow {
                msg_id: [2; 8],
                at: 6,
                meta: Some(mb.clone()),
                ..inbox(3, 100)
            })
        })
        .unwrap();
        let rows = s.inbox().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].meta, Some(live));
        assert_eq!(rows[1].meta, Some(mb));
    }

    #[test]
    fn membership_v6_to_v7_migration_recomputes_mailbox_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        let tag = GroupTag([0x42; 16]);
        let src = NodeId([0x11; 16]);
        {
            let mut s = Store::open(&path).unwrap();
            s.step(|t| {
                t.exec(
                    "INSERT INTO subs (tag, roots) VALUES (?1, X'')",
                    params![&tag.0[..]],
                )?;
                t.mailbox_serve(&tag)?;
                t.mailbox_store(&tag, &src, &MsgId([1; 8]), &[], false, 100, 10_000)?;
                t.mailbox_store(&tag, &src, &MsgId([2; 8]), &[9; 10], false, 200, 10_000)
            })
            .unwrap();
        }
        // Simulate a pre-v7 database whose triggers and counter omitted row overhead.
        sql(
            &path,
            "DROP TRIGGER mailbox_log_in;
             DROP TRIGGER mailbox_log_out;
             CREATE TRIGGER mailbox_log_in AFTER INSERT ON mailbox_log BEGIN
                 UPDATE mailbox_groups SET bytes = bytes + length(NEW.payload)
                 WHERE tag = NEW.tag;
             END;
             CREATE TRIGGER mailbox_log_out AFTER DELETE ON mailbox_log BEGIN
                 UPDATE mailbox_groups SET bytes = bytes - length(OLD.payload)
                 WHERE tag = OLD.tag;
             END;
             UPDATE mailbox_groups SET bytes = 10;
             UPDATE membership SET v = X'36' WHERE k = 'schema';",
        );

        let mut s = Store::open(&path).unwrap();
        assert_eq!(
            s.mailbox_total().unwrap(),
            2 * MAILBOX_ROW_OVERHEAD + 10,
            "v6->v7 migration must include MAILBOX_ROW_OVERHEAD per existing row"
        );
        s.step(|t| t.mailbox_store(&tag, &src, &MsgId([3; 8]), &[], false, 300, 10_000))
            .unwrap();
        assert_eq!(
            s.mailbox_total().unwrap(),
            3 * MAILBOX_ROW_OVERHEAD + 10,
            "rebuilt v7 trigger must charge MAILBOX_ROW_OVERHEAD for new 0-byte rows"
        );
        assert_eq!(s.step(|t| t.mailbox_sweep(150)).unwrap(), 1);
        assert_eq!(
            s.mailbox_total().unwrap(),
            2 * MAILBOX_ROW_OVERHEAD + 10,
            "rebuilt v7 delete trigger must subtract MAILBOX_ROW_OVERHEAD"
        );
    }

    #[cfg(feature = "push")]
    #[test]
    fn membership_v7_to_v8_migration_creates_push_tables_and_prunes_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("n.db");
        {
            let _s = Store::open(&path).unwrap();
        }
        // Simulate a v7 membership database without push_endpoints / push_tags.
        sql(
            &path,
            "DROP TABLE push_tags;
             DROP TABLE push_endpoints;
             UPDATE membership SET v = X'37' WHERE k = 'schema';",
        );

        let mut s = Store::open(&path).unwrap();
        let alice = NodeId([0xaa; 16]);
        let bob = NodeId([0xbb; 16]);
        let t1 = GroupTag([0x01; 16]);
        let t2 = GroupTag([0x02; 16]);

        s.step(|t| {
            t.put_push_endpoint(
                &alice,
                "https://push.example.com/a",
                "tok_aaaaaaaaaaaaaaaa",
                &[t1, t2],
                100,
            )?;
            t.put_push_endpoint(
                &bob,
                "https://push.example.com/b",
                "tok_bbbbbbbbbbbbbbbb",
                &[t1],
                100,
            )
        })
        .unwrap();

        let (ep, tags) = s.push_endpoint(&alice).unwrap().unwrap();
        assert_eq!(ep.url, "https://push.example.com/a");
        assert_eq!(tags, vec![t1, t2]);

        // Atomic replacement updates URL, token, and replaces tag set.
        s.step(|t| {
            t.put_push_endpoint(
                &alice,
                "https://push.example.com/a2",
                "tok_aaaaaaaaaaaaaaaa2",
                &[t2],
                200,
            )
        })
        .unwrap();
        let (ep, tags) = s.push_endpoint(&alice).unwrap().unwrap();
        assert_eq!(ep.url, "https://push.example.com/a2");
        assert_eq!(ep.updated_at, 200);
        assert_eq!(tags, vec![t2]);

        // Stale 410 Gone with old URL/token must NOT delete the newer registration.
        assert!(
            !s.step(|t| t.delete_push_endpoint_if_matches(
                &alice,
                "https://push.example.com/a",
                "tok_aaaaaaaaaaaaaaaa"
            ))
            .unwrap()
        );
        assert!(s.push_endpoint(&alice).unwrap().is_some());

        // Matching 410 Gone deletes both endpoint and tags.
        assert!(
            s.step(|t| t.delete_push_endpoint_if_matches(
                &alice,
                "https://push.example.com/a2",
                "tok_aaaaaaaaaaaaaaaa2"
            ))
            .unwrap()
        );
        assert!(s.push_endpoint(&alice).unwrap().is_none());

        // Revocation cleanup removes revoked nodes' push registrations.
        s.step(|t| t.put_net_revoked(&bob.0, b"revoked-rec"))
            .unwrap();
        assert_eq!(s.step(|t| t.prune_revoked_push_endpoints()).unwrap(), 1);
        assert!(s.push_endpoint(&bob).unwrap().is_none());
        assert!(s.push_endpoints_all().unwrap().is_empty());
    }
}
