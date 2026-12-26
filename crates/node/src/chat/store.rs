//! `chat.db` schema and lookups.

use std::path::Path;

use anyhow::Result;
use mesh_core::{GroupTag, NodeId};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use crate::chat::envelope::{GroupAvatar, GroupType};
use crate::migrate::{self, Step, Track};

/// 16: `v0.1.0-rc6` floor — bounded drop diagnostics and one outstanding
/// daemon acknowledgment (`pending_ack`).
/// 17: out-of-band ratchet tree staging (`members.welcome_tree`,
/// `welcome_staging`, `tree_chunks`, spec/mls.md §3, §5).
/// 18: group re-home (`conversations.{replaces_tag, superseded_by, rehomed_at,
/// unsub_after, migrate_net_id, migrate_op_id}`, `joins.replaces_tag`,
/// `offers.roster_scoped`, `migrations`, `offer_roster`; spec/mls.md §3–§5).
/// 19: `conversations.rehome_reason` so resending move notices preserves
/// `BACKUP_RESTORE` vs `ADMIN_HANDOFF` vs `ADMIN_LOST`.
/// 20: member post-compromise security (`conversations.{last_pcs_at,
/// msgs_since_pcs, pcs_pending_epoch, pcs_pending_msg, pcs_pending_sent_at,
/// pcs_retry_count, pcs_backoff_until}`, `members.last_update_at`,
/// `pending_updates`; spec/mls.md §3, §6).
/// 21: `conversations.pcs_pending_queued` so a member's pending `QueuedProposal`
/// stays outside OpenMLS's `proposal_store` until `CommitBundle` arrives
/// (allowing `create_message` while an admin is offline).
/// 22: mutable group mailbox lists (`conversations.mailboxes_version`,
/// `group_mailboxes`, spec/mls.md §4, spec/mailbox.md §3).
/// 23: `group_mailboxes.added_after_seq` and `outgoing.net_seq` order
/// mailbox additions and send attempts.
/// 24: recover confirmation of pre-v23 sends and refresh ambiguous Joins.
/// 25: the group type (`conversations.group_type`, `migrations.group_type`;
/// spec/mls.md §1).
/// 26: `joins.group_full`, the admin's last answer (spec/mls.md §5, A full
/// group).
/// 27: `group_mailboxes.refused_full`, recording a mailbox dropped after
/// `JoinRefused(full)` until dismissed or re-added.
/// 28: emoji reactions (`reactions`, spec/mls.md §4).
pub(super) const SCHEMA: u32 = 28;

pub(super) const MAX_DROPPED_ROWS: usize = 256;
const MAX_REASON_CHARS: usize = 256;
/// Maximum pending migration notices retained per `old_tag` (spec/mls.md §5).
pub(super) const MAX_MIGRATIONS_PER_GROUP: usize = 8;
/// Maximum `replaces_tag` chain depth walked when stitching history.
pub(super) const MAX_REHOME_CHAIN: usize = 16;
/// Maximum orphan reactions (whose target is not in `history`) retained per
/// `(tag, reactor)` to bound storage against nonexistent targets (spec/mls.md §4).
pub(super) const MAX_ORPHAN_REACTIONS_PER_SENDER: usize = 64;

/// `chat.db`'s version track (`meta.schema`), migrated on open
/// ([`crate::migrate`]).
pub const TRACK: Track = Track {
    name: "chat.db",
    latest: SCHEMA,
    floor: 16,
    steps: &[
        Step {
            from: 16,
            to: 17,
            run: oob_ratchet_tree,
        },
        Step {
            from: 17,
            to: 18,
            run: group_rehome_schema,
        },
        Step {
            from: 18,
            to: 19,
            run: rehome_reason_column,
        },
        Step {
            from: 19,
            to: 20,
            run: member_pcs_schema,
        },
        Step {
            from: 20,
            to: 21,
            run: pcs_pending_queued_column,
        },
        Step {
            from: 21,
            to: 22,
            run: mutable_group_mailboxes,
        },
        Step {
            from: 22,
            to: 23,
            run: mailbox_added_seq_columns,
        },
        Step {
            from: 23,
            to: 24,
            run: legacy_mailbox_receipts,
        },
        Step {
            from: 24,
            to: 25,
            run: group_type,
        },
        Step {
            from: 25,
            to: 26,
            run: |tx| {
                add_column_if_missing(tx, "joins", "group_full", "INTEGER NOT NULL DEFAULT 0")
            },
        },
        Step {
            from: 26,
            to: 27,
            run: |tx| {
                add_column_if_missing(
                    tx,
                    "group_mailboxes",
                    "refused_full",
                    "INTEGER NOT NULL DEFAULT 0",
                )
            },
        },
        Step {
            from: 27,
            to: 28,
            run: reactions_schema,
        },
    ],
    read: |tx| {
        if !migrate::table_exists(tx, "meta")? {
            return Ok(None);
        }
        Ok(tx
            .query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))
            .optional()?)
    },
};

/// 27 → 28: add `reactions` table for message emoji reactions (spec/mls.md §4).
fn reactions_schema(tx: &Transaction<'_>) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS reactions (
             tag BLOB NOT NULL, target_src BLOB NOT NULL, target_msg_id BLOB NOT NULL,
             reactor BLOB NOT NULL, version INTEGER NOT NULL, emoji TEXT NOT NULL,
             at INTEGER NOT NULL,
             PRIMARY KEY (tag, target_src, target_msg_id, reactor));",
    )?;
    Ok(())
}

/// Keep the newest insertions even if a wall clock has moved backwards.
fn trim_dropped(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM dropped WHERE rowid <=
         (SELECT rowid FROM dropped ORDER BY rowid DESC LIMIT 1 OFFSET ?1)",
        [MAX_DROPPED_ROWS],
    )?;
    Ok(())
}

/// 16 → 17: add `members.welcome_tree` (admin-side cached encrypted OOB tree
/// for same-epoch re-knocks) and joiner-side `welcome_staging` / `tree_chunks`
/// staging tables (spec/mls.md §3, §5).
fn oob_ratchet_tree(tx: &Transaction<'_>) -> Result<()> {
    if migrate::table_exists(tx, "members")? {
        let has_col: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('members') WHERE name = 'welcome_tree')",
            [],
            |r| r.get(0),
        )?;
        if !has_col {
            tx.execute_batch("ALTER TABLE members ADD COLUMN welcome_tree BLOB;")?;
        }
    }
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS welcome_staging (
             tag BLOB NOT NULL, tree_hash BLOB NOT NULL, chunk_count INTEGER NOT NULL,
             cipher_len INTEGER NOT NULL, envelope BLOB NOT NULL, at INTEGER NOT NULL,
             PRIMARY KEY (tag, tree_hash));
         CREATE TABLE IF NOT EXISTS tree_chunks (
             tag BLOB NOT NULL, tree_hash BLOB NOT NULL, idx INTEGER NOT NULL,
             chunk_count INTEGER NOT NULL, data BLOB NOT NULL, at INTEGER NOT NULL,
             PRIMARY KEY (tag, tree_hash, idx));",
    )?;
    Ok(())
}

fn add_column_if_missing(tx: &Transaction<'_>, table: &str, col: &str, ty: &str) -> Result<()> {
    if !migrate::table_exists(tx, table)? {
        return Ok(());
    }
    let has: bool = {
        let mut st = tx.prepare(&format!("PRAGMA table_info({table})"))?;
        let cols: Vec<String> = st
            .query_map([], |r| r.get(1))?
            .collect::<rusqlite::Result<_>>()?;
        cols.iter().any(|c| c == col)
    };
    if !has {
        tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} {ty};"))?;
    }
    Ok(())
}

/// 17 → 18: add group re-home metadata columns and tables (spec/mls.md §3–§5).
fn group_rehome_schema(tx: &Transaction<'_>) -> Result<()> {
    for (col, ty) in [
        ("replaces_tag", "BLOB"),
        ("superseded_by", "BLOB"),
        ("rehomed_at", "INTEGER"),
        ("unsub_after", "INTEGER"),
        ("migrate_net_id", "BLOB"),
        ("migrate_op_id", "BLOB"),
    ] {
        add_column_if_missing(tx, "conversations", col, ty)?;
    }
    add_column_if_missing(tx, "joins", "replaces_tag", "BLOB")?;
    add_column_if_missing(tx, "offers", "roster_scoped", "INTEGER NOT NULL DEFAULT 0")?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS migrations (
             old_tag BLOB NOT NULL, new_tag BLOB NOT NULL, new_admin BLOB NOT NULL,
             secret BLOB NOT NULL, reason INTEGER NOT NULL, from_node BLOB NOT NULL,
             received_at INTEGER NOT NULL, dismissed INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (old_tag, new_tag));
         CREATE TABLE IF NOT EXISTS offer_roster (
             secret BLOB NOT NULL, node BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (secret, node));",
    )?;
    Ok(())
}

/// 18 → 19: persist `conversations.rehome_reason` so resending move notices
/// preserves `BACKUP_RESTORE` vs `ADMIN_HANDOFF` vs `ADMIN_LOST`.
fn rehome_reason_column(tx: &Transaction<'_>) -> Result<()> {
    add_column_if_missing(tx, "conversations", "rehome_reason", "INTEGER")
}

/// 19 → 20: add member & admin post-compromise security (PCS) tracking columns
/// and the admin `pending_updates` staging table (spec/mls.md §3, §6).
fn member_pcs_schema(tx: &Transaction<'_>) -> Result<()> {
    for (col, ty) in [
        ("last_pcs_at", "INTEGER NOT NULL DEFAULT 0"),
        ("msgs_since_pcs", "INTEGER NOT NULL DEFAULT 0"),
        ("pcs_pending_epoch", "INTEGER"),
        ("pcs_pending_msg", "BLOB"),
        ("pcs_pending_sent_at", "INTEGER"),
        ("pcs_retry_count", "INTEGER NOT NULL DEFAULT 0"),
        ("pcs_backoff_until", "INTEGER NOT NULL DEFAULT 0"),
    ] {
        add_column_if_missing(tx, "conversations", col, ty)?;
    }
    if migrate::table_exists(tx, "conversations")? {
        // Initialize existing groups to now so mixed-version groups get a full
        // grace window before time-based auto-rotation fires.
        tx.execute(
            "UPDATE conversations SET last_pcs_at = ?1 WHERE last_pcs_at = 0",
            params![super::now_s()],
        )?;
    }
    add_column_if_missing(
        tx,
        "members",
        "last_update_at",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS pending_updates (
             tag BLOB NOT NULL, src BLOB NOT NULL, epoch INTEGER NOT NULL,
             msg BLOB NOT NULL, received_at INTEGER NOT NULL,
             PRIMARY KEY (tag, src));",
    )?;
    Ok(())
}

/// 20 → 21: store pending self-update `QueuedProposal` outside OpenMLS's
/// `proposal_store` (`conversations.pcs_pending_queued`) so `create_message`
/// keeps working while the admin is offline. Migrates any valid in-flight v20
/// self-`Update` proposal from `openmls_proposals` into `pcs_pending_queued`
/// (preserving its HPKE keypair so an admin's `CommitBundle` still merges
/// cleanly), cleans up stale/mismatched pending rows, orphaned uncommitted
/// HPKE keypairs, and dead-epoch queued `UpdateProposal` actions, and empties
/// `openmls_proposals` so `create_message` is unblocked immediately.
fn pcs_pending_queued_column(tx: &Transaction<'_>) -> Result<()> {
    use openmls::prelude::tls_codec::Serialize as _;
    use openmls::prelude::{GroupId, LeafNode, MlsGroup, Proposal, Sender};
    use openmls_traits::OpenMlsProvider as _;
    use openmls_traits::storage::{CURRENT_VERSION, Entity, StorageProvider as _, traits};

    #[derive(serde::Serialize, serde::Deserialize)]
    struct StoredKeyPair(serde_json::Value);
    impl Entity<CURRENT_VERSION> for StoredKeyPair {}
    impl traits::HpkeKeyPair<CURRENT_VERSION> for StoredKeyPair {}

    add_column_if_missing(tx, "conversations", "pcs_pending_queued", "BLOB")?;
    let has_openmls = migrate::table_exists(tx, "openmls_group_data")?
        && migrate::table_exists(tx, "openmls_proposals")?;
    let has_actions = migrate::table_exists(tx, "actions")?;

    if migrate::table_exists(tx, "conversations")? {
        type Row = (Vec<u8>, Option<i64>, Option<Vec<u8>>, Option<i64>, i64);
        let rows: Vec<Row> = {
            let mut st = tx.prepare(
                "SELECT tag, pcs_pending_epoch, pcs_pending_msg,
                        pcs_pending_sent_at, pcs_retry_count
                 FROM conversations",
            )?;
            st.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };

        let provider = super::provider::Provider::new(tx);
        for (tag_bytes, pending_epoch, pending_msg, pending_sent_at, retry_count) in rows {
            let Ok(tag_arr): std::result::Result<[u8; 16], _> = tag_bytes.as_slice().try_into()
            else {
                continue;
            };
            let tag = GroupTag(tag_arr);
            let gid = GroupId::from_slice(&tag.0);
            let has_pending_meta = pending_epoch.is_some()
                || pending_msg.is_some()
                || pending_sent_at.is_some()
                || retry_count != 0;

            let mut migrated = false;
            if has_openmls
                && let Some(pe) = pending_epoch.and_then(|e| u64::try_from(e).ok())
                && pending_msg.is_some()
                && let Some(group) = MlsGroup::load(provider.storage(), &gid)?
                && group.is_active()
                && group.epoch().as_u64() == pe
            {
                let own_sender = Sender::Member(group.own_leaf_index());
                let own_updates: Vec<_> = group
                    .pending_proposals()
                    .filter(|p| {
                        p.sender() == &own_sender && matches!(p.proposal(), Proposal::Update(_))
                    })
                    .collect();
                if own_updates.len() == 1
                    && let Proposal::Update(u) = own_updates[0].proposal()
                {
                    let enc_key = u.leaf_node().encryption_key();
                    let enc_key_tls = enc_key.tls_serialize_detached()?;
                    let own_leaves: Vec<LeafNode> = provider.storage().own_leaf_nodes(&gid)?;
                    let has_own_leaf = own_leaves.iter().any(|l| {
                        l.encryption_key().tls_serialize_detached().ok().as_deref()
                            == Some(enc_key_tls.as_slice())
                    });
                    let has_keypair = provider
                        .storage()
                        .encryption_key_pair::<StoredKeyPair, _>(enc_key)?
                        .is_some();
                    if has_own_leaf && has_keypair {
                        let queued_bytes = serde_json::to_vec(own_updates[0])?;
                        super::cleanup_uncommitted_own_leaves(&provider, &gid, Some(&enc_key_tls))?;
                        tx.execute(
                            "UPDATE conversations SET pcs_pending_queued = ?2 WHERE tag = ?1",
                            params![&tag.0[..], &queued_bytes],
                        )?;
                        migrated = true;
                    }
                }
            }

            if !migrated {
                if has_pending_meta {
                    tx.execute(
                        "UPDATE conversations
                         SET pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
                             pcs_pending_queued = NULL, pcs_pending_sent_at = NULL,
                             pcs_retry_count = 0
                         WHERE tag = ?1",
                        params![&tag.0[..]],
                    )?;
                    if has_actions {
                        super::purge_update_proposal_actions(tx, tag)?;
                    }
                }
                if has_openmls {
                    super::cleanup_uncommitted_own_leaves(&provider, &gid, None)?;
                    provider.storage().delete_own_leaf_nodes(&gid)?;
                }
            }
        }
    }

    if migrate::table_exists(tx, "openmls_proposals")? {
        tx.execute("DELETE FROM openmls_proposals", [])?;
    }
    Ok(())
}

/// 21 → 22: add `conversations.mailboxes_version` and admin-side
/// `group_mailboxes` capability-version/confirmation tracking, normalizing any
/// legacy mailbox lists and seeding existing open admin conversations' listed
/// mailboxes at version 1 (spec/mls.md §4, spec/mailbox.md §3).
fn mutable_group_mailboxes(tx: &Transaction<'_>) -> Result<()> {
    add_column_if_missing(
        tx,
        "conversations",
        "mailboxes_version",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS group_mailboxes (
             tag BLOB NOT NULL, node BLOB NOT NULL, version INTEGER NOT NULL,
             removed INTEGER NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (tag, node));",
    )?;
    if migrate::table_exists(tx, "conversations")? {
        let has_joins = migrate::table_exists(tx, "joins")?;
        let has_members = migrate::table_exists(tx, "members")?;
        let has_outgoing = migrate::table_exists(tx, "outgoing")?;
        // Normalize any legacy mailbox lists that predate the 8-mailbox cap or
        // distinct/non-admin validation, clearing cached Welcomes when changed.
        let all_rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = {
            let mut st = tx.prepare("SELECT tag, admin, mailboxes FROM conversations")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (tag, admin_bytes, raw_mbs) in all_rows {
            let admin = <[u8; 16]>::try_from(admin_bytes.as_slice())
                .ok()
                .map(NodeId);
            let parsed = crate::store::roots_of(&raw_mbs)?;
            let mut normalized =
                Vec::with_capacity(parsed.len().min(crate::app::MAX_GROUP_MAILBOXES));
            for mb in &parsed {
                if Some(*mb) == admin || normalized.contains(mb) {
                    continue;
                }
                normalized.push(*mb);
                if normalized.len() == crate::app::MAX_GROUP_MAILBOXES {
                    break;
                }
            }
            if normalized != parsed {
                let encoded = crate::store::roots_bytes(&normalized);
                tx.execute(
                    "UPDATE conversations SET mailboxes = ?2 WHERE tag = ?1",
                    params![&tag[..], encoded],
                )?;
                if has_members {
                    tx.execute(
                        "UPDATE members
                         SET welcome = NULL, welcome_epoch = NULL, welcome_tree = NULL
                         WHERE tag = ?1",
                        params![&tag[..]],
                    )?;
                }
            }
        }
        let sql = if has_joins {
            "SELECT tag, mailboxes FROM conversations
             WHERE closed = 0 AND tag NOT IN (SELECT tag FROM joins)"
        } else {
            "SELECT tag, mailboxes FROM conversations WHERE closed = 0"
        };
        let rows: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut st = tx.prepare(sql)?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (tag, raw_mbs) in rows {
            let mut confirmed = false;
            if has_members {
                confirmed |= tx
                    .query_row(
                        "SELECT 1 FROM members WHERE tag = ?1 LIMIT 1",
                        params![&tag[..]],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
            }
            if !confirmed && has_outgoing {
                confirmed |= tx
                    .query_row(
                        "SELECT 1 FROM outgoing WHERE tag = ?1 AND state = 'stored' LIMIT 1",
                        params![&tag[..]],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
            }
            for mb in crate::store::roots_of(&raw_mbs)? {
                tx.execute(
                    "INSERT OR IGNORE INTO group_mailboxes (tag, node, version, removed, confirmed)
                     VALUES (?1, ?2, 1, 0, ?3)",
                    params![&tag[..], &mb.0[..], confirmed],
                )?;
            }
        }
    }
    Ok(())
}

/// 22 → 23: add `group_mailboxes.added_after_seq` and `outgoing.net_seq`
/// (populated from the strictly monotonic `AUTOINCREMENT` `actions.seq`) so
/// `on_stored` confirms every active mailbox for messages sent or retried
/// after its current addition — even across `delete_message` and retries —
/// without touching already-confirmed rows.
fn mailbox_added_seq_columns(tx: &Transaction<'_>) -> Result<()> {
    add_column_if_missing(
        tx,
        "group_mailboxes",
        "added_after_seq",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column_if_missing(tx, "outgoing", "net_seq", "INTEGER NOT NULL DEFAULT 0")
}

fn legacy_mailbox_receipts(tx: &Transaction<'_>) -> Result<()> {
    // An early v23 build used outgoing rowids instead of action sequences.
    mailbox_added_seq_columns(tx)?;
    if !migrate::table_exists(tx, "outgoing")? {
        return Ok(());
    }
    let mut st = tx.prepare(
        "WITH legacy AS (
             SELECT tag, MAX(state IN ('stored', 'delivered')) AS settled FROM outgoing
             WHERE net_seq = 0 AND net_id IS NOT NULL GROUP BY tag
         )
         SELECT gm.tag, gm.node, gm.version, legacy.settled FROM legacy
         JOIN group_mailboxes gm USING (tag) JOIN conversations c USING (tag)
         WHERE c.closed = 0 AND gm.removed = 0 AND gm.confirmed = 0 AND gm.added_after_seq = 0",
    )?;
    let rows = st.query_map([], |r| {
        Ok((
            GroupTag(r.get(0)?),
            NodeId(r.get(1)?),
            r.get::<_, u32>(2)?,
            r.get::<_, bool>(3)?,
        ))
    })?;
    for (tag, node, version, settled) in rows.collect::<rusqlite::Result<Vec<_>>>()? {
        // On its first addition the mailbox could only have acknowledged this
        // group in the current membership. Let its unsequenced send (0) match.
        let cutoff = if version == 1 { -1 } else { 0 };
        // A re-add has no trustworthy send ordering. A previously settled
        // send may also have used up its receipt on an older build. Renew the
        // same listing so any in-flight FULL for the old version is stale.
        let renew = version > 1 || settled;
        let next = version.checked_add(1).filter(|_| renew);
        tx.execute(
            "UPDATE group_mailboxes SET added_after_seq = ?3, version = ?4 WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &node.0[..], cutoff, next.unwrap_or(version)],
        )?;
        if next.is_some() {
            super::Action::queue_mailbox_refresh(tx, tag, node)?;
        }
    }
    Ok(())
}

/// 24 → 25: every group made so far is classic.
fn group_type(tx: &Transaction<'_>) -> Result<()> {
    for table in ["conversations", "migrations"] {
        add_column_if_missing(tx, table, "group_type", "INTEGER NOT NULL DEFAULT 0")?;
    }
    Ok(())
}

/// Record a diagnostic in the transaction retiring the delivery or action.
pub(super) fn record_drop(
    conn: &Connection,
    src: &[u8],
    msg_id: &[u8],
    reason: &str,
    at: u32,
) -> Result<()> {
    let end = reason
        .char_indices()
        .nth(MAX_REASON_CHARS)
        .map_or(reason.len(), |(i, _)| i);
    conn.execute(
        "INSERT INTO dropped (src, msg_id, reason, at) VALUES (?1, ?2, ?3, ?4)",
        params![src, msg_id, &reason[..end], at],
    )?;
    trim_dropped(conn)
}

#[cfg(test)]
pub fn open(path: &Path) -> Result<Connection> {
    open_with_key(path, None)
}

pub fn open_with_key(path: &Path, db_key: Option<&[u8; 32]>) -> Result<Connection> {
    // The file is created private (mode 0600) if absent. An existing one
    // must be a regular file, not a symlink that would have chat history
    // written elsewhere. One that group or others can reach is tightened,
    // not refused: builds before v0.1.0-rc5 left its mode to SQLite.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
    }
    let existing_db = match std::fs::symlink_metadata(path) {
        Ok(m) => {
            anyhow::ensure!(
                m.is_file(),
                "chat database {} is not a regular file (a symlink is refused)",
                path.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if m.permissions().mode() & 0o077 != 0 {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
            }
            m.len() > 0
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("inspecting {}", path.display())));
        }
    };
    let mut conn = Connection::open(path)?;
    if let Some(key) = db_key {
        #[cfg(feature = "at-rest")]
        crate::vault::apply_sqlcipher_key(&conn, key, existing_db)?;
        #[cfg(not(feature = "at-rest"))]
        {
            let _ = (key, existing_db);
            anyhow::bail!("node built without `at-rest` feature cannot open encrypted chat.db");
        }
    } else {
        let _ = existing_db;
    }
    // The schema may have come from a restored backup: functions and
    // virtual tables it names are not trusted (spec/vault.md §6).
    conn.pragma_update(None, "trusted_schema", "OFF")?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Deleted MLS secrets are overwritten, not left in free pages.
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(10))?;
    super::provider::migrate(&mut conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    migrate::run(&tx, "chat.db", &[&TRACK])?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS conversations (
             tag BLOB PRIMARY KEY, name TEXT NOT NULL, nonce INTEGER NOT NULL,
             admin BLOB NOT NULL, roots BLOB NOT NULL, mailboxes BLOB NOT NULL,
             closed INTEGER NOT NULL, out_of_sync INTEGER NOT NULL,
             joined_epoch INTEGER NOT NULL, read_seq INTEGER NOT NULL DEFAULT 0,
             meta_version INTEGER NOT NULL DEFAULT 0, avatar BLOB,
             mailboxes_version INTEGER NOT NULL DEFAULT 0,
             replaces_tag BLOB, superseded_by BLOB, rehomed_at INTEGER,
             unsub_after INTEGER, migrate_net_id BLOB, migrate_op_id BLOB,
             rehome_reason INTEGER,
             last_pcs_at INTEGER NOT NULL DEFAULT 0,
             msgs_since_pcs INTEGER NOT NULL DEFAULT 0,
             pcs_pending_epoch INTEGER, pcs_pending_msg BLOB,
             pcs_pending_queued BLOB,
             pcs_pending_sent_at INTEGER,
             pcs_retry_count INTEGER NOT NULL DEFAULT 0,
             pcs_backoff_until INTEGER NOT NULL DEFAULT 0,
             group_type INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS group_mailboxes (
             tag BLOB NOT NULL, node BLOB NOT NULL, version INTEGER NOT NULL,
             removed INTEGER NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
             added_after_seq INTEGER NOT NULL DEFAULT 0,
             refused_full INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (tag, node));
         CREATE TABLE IF NOT EXISTS members (
             tag BLOB NOT NULL, node BLOB NOT NULL, version INTEGER NOT NULL,
             removed INTEGER NOT NULL, welcome BLOB, welcome_epoch INTEGER,
             welcome_tree BLOB, last_update_at INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (tag, node));
         CREATE TABLE IF NOT EXISTS history (
             seq INTEGER PRIMARY KEY AUTOINCREMENT, tag BLOB NOT NULL, src BLOB NOT NULL,
             msg_id BLOB NOT NULL, text BLOB NOT NULL, attachment BLOB, meta BLOB, at INTEGER NOT NULL);
         CREATE UNIQUE INDEX IF NOT EXISTS history_id ON history (tag, src, msg_id);
         CREATE TABLE IF NOT EXISTS processed (
             src BLOB NOT NULL, msg_id BLOB NOT NULL, PRIMARY KEY (src, msg_id));
         CREATE TABLE IF NOT EXISTS pending_ack (
             slot INTEGER PRIMARY KEY CHECK(slot = 1), src BLOB NOT NULL, msg_id BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS pending (
             src BLOB NOT NULL, msg_id BLOB NOT NULL, tag BLOB NOT NULL, epoch INTEGER NOT NULL,
             kind INTEGER NOT NULL, bytes BLOB NOT NULL, meta BLOB, at INTEGER NOT NULL,
             PRIMARY KEY (src, msg_id));
         CREATE TABLE IF NOT EXISTS dropped (
             src BLOB NOT NULL, msg_id BLOB NOT NULL, reason TEXT NOT NULL, at INTEGER NOT NULL);
         CREATE INDEX IF NOT EXISTS dropped_id ON dropped (src, msg_id);
         CREATE TABLE IF NOT EXISTS offers (
             secret BLOB PRIMARY KEY, tag BLOB NOT NULL, expires INTEGER NOT NULL, used_by BLOB,
             roster_scoped INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS offer_roster (
             secret BLOB NOT NULL, node BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (secret, node));
         CREATE TABLE IF NOT EXISTS joins (
             tag BLOB PRIMARY KEY, admin BLOB NOT NULL, state TEXT NOT NULL, knock BLOB NOT NULL,
             replaces_tag BLOB, group_full INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS migrations (
             old_tag BLOB NOT NULL, new_tag BLOB NOT NULL, new_admin BLOB NOT NULL,
             secret BLOB NOT NULL, reason INTEGER NOT NULL, from_node BLOB NOT NULL,
             received_at INTEGER NOT NULL, dismissed INTEGER NOT NULL DEFAULT 0,
             group_type INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (old_tag, new_tag));
         CREATE TABLE IF NOT EXISTS outgoing (
             tag BLOB NOT NULL, msg_id BLOB NOT NULL, attempts INTEGER NOT NULL,
             op_id BLOB NOT NULL UNIQUE, net_id BLOB, net_seq INTEGER NOT NULL DEFAULT 0,
             deadline INTEGER, state TEXT NOT NULL,
             PRIMARY KEY (tag, msg_id));
         CREATE TABLE IF NOT EXISTS actions (
             seq INTEGER PRIMARY KEY AUTOINCREMENT, op_id BLOB NOT NULL UNIQUE,
             body BLOB NOT NULL, error TEXT);
         CREATE TABLE IF NOT EXISTS names (
             node BLOB PRIMARY KEY, name TEXT NOT NULL, counter INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS deleted_messages (
             tag BLOB NOT NULL, src BLOB NOT NULL, msg_id BLOB NOT NULL,
             PRIMARY KEY (tag, src, msg_id));
         CREATE TABLE IF NOT EXISTS welcome_staging (
             tag BLOB NOT NULL, tree_hash BLOB NOT NULL, chunk_count INTEGER NOT NULL,
             cipher_len INTEGER NOT NULL, envelope BLOB NOT NULL, at INTEGER NOT NULL,
             PRIMARY KEY (tag, tree_hash));
         CREATE TABLE IF NOT EXISTS tree_chunks (
             tag BLOB NOT NULL, tree_hash BLOB NOT NULL, idx INTEGER NOT NULL,
             chunk_count INTEGER NOT NULL, data BLOB NOT NULL, at INTEGER NOT NULL,
             PRIMARY KEY (tag, tree_hash, idx));
         CREATE TABLE IF NOT EXISTS pending_updates (
             tag BLOB NOT NULL, src BLOB NOT NULL, epoch INTEGER NOT NULL,
             msg BLOB NOT NULL, received_at INTEGER NOT NULL,
             PRIMARY KEY (tag, src));
         CREATE TABLE IF NOT EXISTS reactions (
             tag BLOB NOT NULL, target_src BLOB NOT NULL, target_msg_id BLOB NOT NULL,
             reactor BLOB NOT NULL, version INTEGER NOT NULL, emoji TEXT NOT NULL,
             at INTEGER NOT NULL,
             PRIMARY KEY (tag, target_src, target_msg_id, reactor));",
    )?;
    tx.execute(
        "INSERT INTO meta (k, v) VALUES ('schema', ?1)
         ON CONFLICT (k) DO UPDATE SET v = excluded.v",
        params![SCHEMA.to_string()],
    )?;
    tx.commit()?;
    Ok(conn)
}

pub struct Conversation {
    pub tag: GroupTag,
    pub name: String,
    pub nonce: u32,
    pub admin: NodeId,
    pub roots: Vec<NodeId>,
    /// The group's current mailboxes in priority order (spec/mls.md §4, §5).
    pub mailboxes: Vec<NodeId>,
    pub closed: bool,
    /// An admin's message was refused as too far ahead, or aged out
    /// waiting for its epoch, with no commit since (spec/mls.md §7).
    pub out_of_sync: bool,
    /// The MLS epoch this node joined the group at: its Welcome's (the
    /// latest, after a rejoin), or the group's first for the admin. An
    /// App or Proposal from an earlier epoch is ignored (spec/mls.md §7).
    pub joined_epoch: u64,
    /// Monotonic shared group metadata version (0 = never set; spec/mls.md §4).
    pub meta_version: u32,
    /// Shared group avatar (spec/mls.md §4).
    pub avatar: GroupAvatar,
    /// Monotonic group mailbox list version (0 = initial Welcome/creation; spec/mls.md §4).
    pub mailboxes_version: u32,
    /// Earlier group tag this conversation replaced locally (spec/mls.md §5).
    pub replaces_tag: Option<GroupTag>,
    /// Newer group tag that superseded this conversation locally (spec/mls.md §5).
    pub superseded_by: Option<GroupTag>,
    /// Local Unix seconds when `replaces_tag` was linked.
    pub rehomed_at: Option<u32>,
    pub group_type: GroupType,
}

const COLUMNS: &str = "tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch, meta_version, avatar, mailboxes_version, replaces_tag, superseded_by, rehomed_at, group_type";

/// A row as stored, decoded after the query (rusqlite's row errors can't
/// carry ours).
type ConvRow = (
    Vec<u8>,
    String,
    u32,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    bool,
    bool,
    i64,
    u32,
    Option<Vec<u8>>,
    u32,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<u32>,
    u8,
);

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConvRow> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
        r.get(11)?,
        r.get(12)?,
        r.get(13)?,
        r.get(14)?,
        r.get(15)?,
    ))
}

fn encode_avatar_col(avatar: &GroupAvatar) -> Option<Vec<u8>> {
    if avatar.is_none() {
        None
    } else {
        Some(avatar.encode())
    }
}

fn conv(
    (
        tag,
        name,
        nonce,
        admin,
        roots,
        mailboxes,
        closed,
        out_of_sync,
        joined_epoch,
        meta_version,
        avatar,
        mailboxes_version,
        replaces_tag,
        superseded_by,
        rehomed_at,
        group_type,
    ): ConvRow,
) -> Result<Conversation> {
    let avatar = match avatar {
        Some(raw) => GroupAvatar::decode(&raw)?,
        None => GroupAvatar::None,
    };
    let replaces_tag = replaces_tag
        .map(|b| Ok::<_, anyhow::Error>(GroupTag(b.as_slice().try_into()?)))
        .transpose()?;
    let superseded_by = superseded_by
        .map(|b| Ok::<_, anyhow::Error>(GroupTag(b.as_slice().try_into()?)))
        .transpose()?;
    Ok(Conversation {
        tag: GroupTag(tag.as_slice().try_into()?),
        name,
        nonce,
        admin: NodeId(admin.as_slice().try_into()?),
        roots: crate::store::roots_of(&roots)?,
        mailboxes: crate::store::roots_of(&mailboxes)?,
        closed,
        out_of_sync,
        joined_epoch: joined_epoch.try_into()?,
        meta_version,
        avatar,
        mailboxes_version,
        replaces_tag,
        superseded_by,
        rehomed_at,
        group_type: GroupType::from_byte(group_type)?,
    })
}

pub fn conversation(c: &Connection, tag: GroupTag) -> Result<Option<Conversation>> {
    c.query_row(
        &format!("SELECT {COLUMNS} FROM conversations WHERE tag = ?1"),
        params![&tag.0[..]],
        row,
    )
    .optional()?
    .map(conv)
    .transpose()
}

pub fn conversations(c: &Connection) -> Result<Vec<Conversation>> {
    let mut st = c.prepare(&format!("SELECT {COLUMNS} FROM conversations"))?;
    let rows: Vec<_> = st.query_map([], row)?.collect::<rusqlite::Result<_>>()?;
    rows.into_iter().map(conv).collect()
}

/// Insert a conversation, or replace a rejoined one's group facts
/// (keeping its name, avatar, metadata version, mailbox list version, re-home
/// links, and history).
pub fn put_conversation(c: &Connection, v: &Conversation) -> Result<()> {
    let now = super::now_s();
    c.execute(
        "INSERT INTO conversations
           (tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch,
            meta_version, avatar, mailboxes_version, replaces_tag, superseded_by, rehomed_at,
            last_pcs_at, msgs_since_pcs, pcs_pending_epoch, pcs_pending_msg,
            pcs_pending_queued, pcs_pending_sent_at, pcs_retry_count, pcs_backoff_until,
            group_type)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 0, NULL, NULL, NULL, NULL, 0, 0, ?17)
         ON CONFLICT (tag) DO UPDATE SET nonce = excluded.nonce, admin = excluded.admin,
           roots = excluded.roots, mailboxes = excluded.mailboxes, closed = excluded.closed,
           out_of_sync = excluded.out_of_sync, joined_epoch = excluded.joined_epoch,
           replaces_tag = COALESCE(conversations.replaces_tag, excluded.replaces_tag),
           rehomed_at = COALESCE(conversations.rehomed_at, excluded.rehomed_at)",
        params![
            &v.tag.0[..],
            v.name,
            v.nonce,
            &v.admin.0[..],
            crate::store::roots_bytes(&v.roots),
            crate::store::roots_bytes(&v.mailboxes),
            v.closed,
            v.out_of_sync,
            i64::try_from(v.joined_epoch)?,
            v.meta_version,
            encode_avatar_col(&v.avatar),
            v.mailboxes_version,
            v.replaces_tag.map(|t| t.0.to_vec()),
            v.superseded_by.map(|t| t.0.to_vec()),
            v.rehomed_at,
            now,
            v.group_type as u8,
        ],
    )?;
    Ok(())
}

/// Record a group mailbox list update from the admin if `version` is newer than
/// stored (spec/mls.md §4). Returns whether the stored row changed.
pub fn put_group_mailboxes(
    c: &Connection,
    tag: GroupTag,
    mailboxes: &[NodeId],
    version: u32,
) -> Result<bool> {
    let n = c.execute(
        "UPDATE conversations SET mailboxes = ?2, mailboxes_version = ?3
         WHERE tag = ?1 AND mailboxes_version < ?3",
        params![&tag.0[..], crate::store::roots_bytes(mailboxes), version],
    )?;
    Ok(n > 0)
}

/// Persist the admin's updated group mailbox list and version unconditionally.
pub fn set_group_mailboxes(
    c: &Connection,
    tag: GroupTag,
    mailboxes: &[NodeId],
    version: u32,
) -> Result<()> {
    c.execute(
        "UPDATE conversations SET mailboxes = ?2, mailboxes_version = ?3
         WHERE tag = ?1",
        params![&tag.0[..], crate::store::roots_bytes(mailboxes), version],
    )?;
    Ok(())
}

/// Record shared group metadata from the admin if `version` is newer than what
/// is stored (spec/mls.md §4). Returns whether the stored row changed.
pub fn put_group_meta(
    c: &Connection,
    tag: GroupTag,
    name: &str,
    avatar: &GroupAvatar,
    version: u32,
) -> Result<bool> {
    let n = c.execute(
        "UPDATE conversations SET name = ?2, avatar = ?3, meta_version = ?4
         WHERE tag = ?1 AND meta_version < ?4",
        params![&tag.0[..], name, encode_avatar_col(avatar), version],
    )?;
    Ok(n > 0)
}

/// Persist the admin's updated shared group metadata unconditionally.
pub fn set_group_meta(
    c: &Connection,
    tag: GroupTag,
    name: &str,
    avatar: &GroupAvatar,
    version: u32,
) -> Result<()> {
    c.execute(
        "UPDATE conversations SET name = ?2, avatar = ?3, meta_version = ?4
         WHERE tag = ?1",
        params![&tag.0[..], name, encode_avatar_col(avatar), version],
    )?;
    Ok(())
}

/// Where this node is in joining `tag` through an offer: `pending`,
/// `joined`, `rejoining` or `leaving` (`None`: it didn't join by offer).
pub fn join_state(c: &Connection, tag: GroupTag) -> Result<Option<String>> {
    Ok(c.query_row(
        "SELECT state FROM joins WHERE tag = ?1",
        params![&tag.0[..]],
        |r| r.get(0),
    )
    .optional()?)
}

/// A conversation this node asked to join or rejoin, with no Welcome yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingJoin {
    pub tag: GroupTag,
    pub admin: NodeId,
    /// The admin answered that the group is full (spec/mls.md §5).
    pub group_full: bool,
}

pub fn waiting_joins(c: &Connection) -> Result<Vec<WaitingJoin>> {
    let mut st = c.prepare(
        "SELECT tag, admin, group_full FROM joins
         WHERE state IN ('pending', 'rejoining') ORDER BY rowid",
    )?;
    let rows = st.query_map([], |r| {
        Ok(WaitingJoin {
            tag: GroupTag(r.get(0)?),
            admin: NodeId(r.get(1)?),
            group_full: r.get(2)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn set_out_of_sync(c: &Connection, tag: GroupTag, on: bool) -> Result<()> {
    c.execute(
        "UPDATE conversations SET out_of_sync = ?2 WHERE tag = ?1",
        params![&tag.0[..], on],
    )?;
    Ok(())
}

/// Highest capability version ever issued to `node` in `tag` across both
/// member and mailbox roles (spec/mls.md §4, §5).
fn max_prior_version(c: &Connection, tag: GroupTag, node: NodeId) -> Result<Option<u32>> {
    let mv: Option<u32> = c
        .query_row(
            "SELECT version FROM members WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &node.0[..]],
            |r| r.get(0),
        )
        .optional()?;
    let bv: Option<u32> = c
        .query_row(
            "SELECT version FROM group_mailboxes WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &node.0[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match (mv, bv) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    })
}

/// The capability version to give `node` as a member in `tag`: its active
/// member version on re-knock, 1 if never issued a capability for `tag`, or
/// one past its highest prior capability version across both member and
/// mailbox roles (spec/mls.md §5).
pub fn next_version(c: &Connection, tag: GroupTag, node: NodeId) -> Result<u32> {
    if let Some(v) = member_version(c, tag, node)? {
        return Ok(v);
    }
    match max_prior_version(c, tag, node)? {
        None => Ok(1),
        Some(v) => v
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("capability version overflow")),
    }
}

/// The capability version to give `node` as a mailbox in `tag`: its active
/// mailbox version if already active, 1 if never issued a capability for `tag`,
/// or one past its highest prior capability version across both member and
/// mailbox roles (spec/mls.md §4, spec/mailbox.md §3).
pub fn next_mailbox_version(c: &Connection, tag: GroupTag, node: NodeId) -> Result<u32> {
    if let Some((v, false, _)) = mailbox_state(c, tag, node)? {
        return Ok(v);
    }
    match max_prior_version(c, tag, node)? {
        None => Ok(1),
        Some(v) => v
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("capability version overflow")),
    }
}

/// Stored admin-side tracking for mailbox `node` in `tag`:
/// `(version, removed, confirmed)`.
pub fn mailbox_state(
    c: &Connection,
    tag: GroupTag,
    node: NodeId,
) -> Result<Option<(u32, bool, bool)>> {
    Ok(c.query_row(
        "SELECT version, removed, confirmed FROM group_mailboxes
         WHERE tag = ?1 AND node = ?2",
        params![&tag.0[..], &node.0[..]],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .optional()?)
}

/// Last issued capability version for mailbox `node` in `tag` (fallback `1`
/// only when no tracking row exists). Ignores `removed` so a revoke never
/// silently downgrades to version 1 if a row was already marked removed.
pub fn active_mailbox_version(c: &Connection, tag: GroupTag, node: NodeId) -> Result<u32> {
    Ok(mailbox_state(c, tag, node)?.map_or(1, |(v, _, _)| v))
}

/// Record `node` as an active (unconfirmed) mailbox of `tag` at `version`.
pub fn upsert_active_mailbox(
    c: &Connection,
    tag: GroupTag,
    node: NodeId,
    version: u32,
) -> Result<()> {
    let added_after_seq: i64 = c.query_row(
        "SELECT MAX(
             COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'actions'), 0),
             COALESCE((SELECT MAX(net_seq) FROM outgoing WHERE tag = ?1), 0)
         )",
        params![&tag.0[..]],
        |r| r.get(0),
    )?;
    c.execute(
        "INSERT INTO group_mailboxes
           (tag, node, version, removed, confirmed, added_after_seq, refused_full)
         VALUES (?1, ?2, ?3, 0, 0, ?4, 0)
         ON CONFLICT (tag, node) DO UPDATE
           SET version = excluded.version,
               removed = 0,
               confirmed = 0,
               added_after_seq = excluded.added_after_seq,
               refused_full = 0",
        params![&tag.0[..], &node.0[..], version, added_after_seq],
    )?;
    Ok(())
}

/// Whether `net_id` matches an `outgoing` attempt in `tag` sent or retried
/// after unconfirmed active mailbox `node`'s current addition (regardless of
/// whether another mailbox or an online member's MLS `Ack` already
/// transitioned `state` to `'stored'` or `'delivered'`).
pub fn outgoing_after_mailbox_added(
    c: &Connection,
    tag: GroupTag,
    net_id: &[u8],
    node: NodeId,
) -> Result<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM outgoing o
             INNER JOIN group_mailboxes gm
               ON gm.tag = o.tag AND gm.node = ?3 AND gm.removed = 0 AND gm.confirmed = 0
             WHERE o.tag = ?1
               AND o.net_id = ?2
               AND o.net_seq > gm.added_after_seq
         )",
        params![&tag.0[..], net_id, &node.0[..]],
        |r| r.get(0),
    )?)
}

/// Mark mailbox `node` removed from `tag` (preserving its last issued version
/// so re-adding it allocates a strictly higher version). When `refused_full` is
/// true, records that the mailbox was dropped after refusing `Join` as full.
pub fn mark_mailbox_removed(
    c: &Connection,
    tag: GroupTag,
    node: NodeId,
    refused_full: bool,
) -> Result<()> {
    let n = c.execute(
        "UPDATE group_mailboxes SET removed = 1, confirmed = 0, refused_full = ?3
         WHERE tag = ?1 AND node = ?2",
        params![&tag.0[..], &node.0[..], refused_full],
    )?;
    if n == 0 {
        c.execute(
            "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed, refused_full)
             VALUES (?1, ?2, 1, 1, 0, ?3)",
            params![&tag.0[..], &node.0[..], refused_full],
        )?;
    }
    Ok(())
}

/// Active unconfirmed (`removed = 0 AND confirmed = 0`) mailboxes for `tag`
/// that are currently listed in `listed`, preserving `listed` priority order.
pub fn unconfirmed_mailboxes(
    c: &Connection,
    tag: GroupTag,
    listed: &[NodeId],
) -> Result<Vec<NodeId>> {
    if listed.is_empty() {
        return Ok(Vec::new());
    }
    let mut st = c.prepare(
        "SELECT node FROM group_mailboxes
         WHERE tag = ?1 AND removed = 0 AND confirmed = 0",
    )?;
    let rows: Vec<Vec<u8>> = st
        .query_map(params![&tag.0[..]], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let unconfirmed: std::collections::BTreeSet<NodeId> = rows
        .into_iter()
        .map(|b| Ok(NodeId(b.as_slice().try_into()?)))
        .collect::<Result<_>>()?;
    Ok(listed
        .iter()
        .copied()
        .filter(|mb| unconfirmed.contains(mb))
        .collect())
}

/// All `(tag, mailbox)` pairs on open conversations administered by `admin`
/// that are actively listed and still unconfirmed (`removed = 0 AND confirmed = 0`).
pub fn all_unconfirmed_admin_mailboxes(
    c: &Connection,
    admin: NodeId,
) -> Result<Vec<(GroupTag, NodeId)>> {
    let mut st = c.prepare(
        "SELECT c.tag, c.mailboxes, gm.node
         FROM group_mailboxes gm
         INNER JOIN conversations c ON c.tag = gm.tag
         WHERE c.admin = ?1 AND c.closed = 0
           AND gm.removed = 0 AND gm.confirmed = 0
         ORDER BY c.tag, gm.node",
    )?;
    let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = st
        .query_map(params![&admin.0[..]], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    for (tag_b, mbs_b, node_b) in rows {
        let tag = GroupTag(tag_b.as_slice().try_into()?);
        let node = NodeId(node_b.as_slice().try_into()?);
        if crate::store::roots_of(&mbs_b)?.contains(&node) {
            out.push((tag, node));
        }
    }
    Ok(out)
}

/// Mailboxes removed from `tag` after refusing `Join` as full whose notice has
/// not yet been dismissed or cleared by re-adding, ordered by node id.
pub fn full_refused_mailboxes(c: &Connection, tag: GroupTag) -> Result<Vec<NodeId>> {
    let mut st = c.prepare(
        "SELECT node FROM group_mailboxes
         WHERE tag = ?1 AND removed = 1 AND refused_full = 1
         ORDER BY node",
    )?;
    let rows: Vec<Vec<u8>> = st
        .query_map(params![&tag.0[..]], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|b| Ok(NodeId(b.as_slice().try_into()?)))
        .collect()
}

/// Clear all full-mailbox refusal notices for `tag`.
pub fn clear_mailbox_full_notices(c: &Connection, tag: GroupTag) -> Result<usize> {
    Ok(c.execute(
        "UPDATE group_mailboxes SET refused_full = 0
         WHERE tag = ?1 AND refused_full != 0",
        params![&tag.0[..]],
    )?)
}

/// Mark active mailbox `node` in `tag` confirmed after receiving a `JoinAck`
/// or `Stored` ack from it (spec/mailbox.md §3). No-op when already confirmed
/// so repeated acks never bump `total_changes()` or bloat `processed`.
pub fn confirm_mailbox(c: &Connection, tag: GroupTag, node: NodeId) -> Result<()> {
    c.execute(
        "UPDATE group_mailboxes SET confirmed = 1
         WHERE tag = ?1 AND node = ?2 AND removed = 0 AND confirmed = 0",
        params![&tag.0[..], &node.0[..]],
    )?;
    Ok(())
}

/// Clear all cached per-member Welcomes and encrypted OOB trees for `tag` so a
/// same-epoch re-knock never replays a stale mailbox list (spec/mls.md §4).
pub fn clear_cached_welcomes(c: &Connection, tag: GroupTag) -> Result<()> {
    c.execute(
        "UPDATE members SET welcome = NULL, welcome_epoch = NULL, welcome_tree = NULL
         WHERE tag = ?1",
        params![&tag.0[..]],
    )?;
    Ok(())
}

/// Check the network can revoke these subjects before committing a live
/// roster or mailbox change. A version renewed on a legacy first addition
/// (cutoff -1) has never used a slot. Re-revoking a subject reuses its slot.
pub fn require_revocation_room(
    c: &Connection,
    tag: GroupTag,
    subjects: impl IntoIterator<Item = NodeId>,
) -> Result<()> {
    let mut st = c.prepare(
        "SELECT node FROM members WHERE tag = ?1 AND (removed = 1 OR version > 1)
         UNION
         SELECT node FROM group_mailboxes WHERE tag = ?1
           AND (removed = 1 OR (version > 1 AND added_after_seq >= 0))",
    )?;
    let mut revoked: std::collections::BTreeSet<NodeId> = st
        .query_map(params![&tag.0[..]], |r| Ok(NodeId(r.get(0)?)))?
        .collect::<rusqlite::Result<_>>()?;
    revoked.extend(subjects);
    anyhow::ensure!(
        revoked.len() <= mesh_core::node::MAX_REVOCATIONS_PER_GROUP,
        "{} in group {}. To change its membership, start a new group with the intended members and mailboxes",
        mesh_core::node::RevocationLimit,
        crate::config::hex(&tag.0)
    );
    Ok(())
}

/// All distinct non-admin subjects that either already occupy a revocation slot
/// or would require one if later removed (every historical or active member and
/// mailbox for `tag`, N12).
pub fn revocation_budget_subjects(
    c: &Connection,
    tag: GroupTag,
) -> Result<std::collections::BTreeSet<NodeId>> {
    let mut st = c.prepare(
        "SELECT node FROM members WHERE tag = ?1
         UNION
         SELECT node FROM group_mailboxes WHERE tag = ?1",
    )?;
    let rows: Vec<Vec<u8>> = st
        .query_map(params![&tag.0[..]], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|b| Ok(NodeId(b.as_slice().try_into()?)))
        .collect()
}

/// The capability version `node` holds in `tag`, if it is a member.
pub fn member_version(c: &Connection, tag: GroupTag, node: NodeId) -> Result<Option<u32>> {
    Ok(c.query_row(
        "SELECT version FROM members WHERE tag = ?1 AND node = ?2 AND removed = 0",
        params![&tag.0[..], &node.0[..]],
        |r| r.get(0),
    )
    .optional()?)
}

/// This device's display name and version counter from `meta`, if set
/// (spec/mls.md §4).
pub fn own_name(c: &Connection) -> Result<Option<(String, u32)>> {
    let name: Option<String> = c
        .query_row("SELECT v FROM meta WHERE k = 'own_name'", [], |r| r.get(0))
        .optional()?;
    let Some(name) = name else {
        return Ok(None);
    };
    let counter: String =
        c.query_row("SELECT v FROM meta WHERE k = 'own_name_counter'", [], |r| {
            r.get(0)
        })?;
    Ok(Some((name, counter.parse()?)))
}

/// Persist this device's display name and version counter in `meta`.
pub fn set_own_name(c: &Connection, name: &str, counter: u32) -> Result<()> {
    c.execute(
        "INSERT INTO meta (k, v) VALUES ('own_name', ?1)
         ON CONFLICT (k) DO UPDATE SET v = excluded.v",
        params![name],
    )?;
    c.execute(
        "INSERT INTO meta (k, v) VALUES ('own_name_counter', ?1)
         ON CONFLICT (k) DO UPDATE SET v = excluded.v",
        params![counter.to_string()],
    )?;
    Ok(())
}

/// Record `node`'s self-asserted display name if `counter` is newer than what
/// is stored (spec/mls.md §4). Returns whether the stored entry changed.
pub fn put_name(c: &Connection, node: NodeId, name: &str, counter: u32) -> Result<bool> {
    let existing: Option<u32> = c
        .query_row(
            "SELECT counter FROM names WHERE node = ?1",
            params![&node.0[..]],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_some_and(|old| counter <= old) {
        return Ok(false);
    }
    c.execute(
        "INSERT INTO names (node, name, counter) VALUES (?1, ?2, ?3)
         ON CONFLICT (node) DO UPDATE SET name = excluded.name, counter = excluded.counter",
        params![&node.0[..], name, counter],
    )?;
    Ok(true)
}

/// Every received member display name, ordered by node id.
pub fn names(c: &Connection) -> Result<Vec<(NodeId, String)>> {
    let mut st = c.prepare("SELECT node, name FROM names ORDER BY node")?;
    let rows: Vec<(Vec<u8>, String)> = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|(n, name)| Ok((NodeId(n.as_slice().try_into()?), name)))
        .collect()
}

/// Whether `(tag, src, msg_id)` was locally deleted on this device.
pub fn is_deleted(c: &Connection, tag: GroupTag, src: NodeId, msg_id: [u8; 8]) -> Result<bool> {
    let found: Option<i64> = c
        .query_row(
            "SELECT 1 FROM deleted_messages WHERE tag = ?1 AND src = ?2 AND msg_id = ?3",
            params![&tag.0[..], &src.0[..], &msg_id[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Record a tombstone for a locally deleted message so retries cannot
/// resurrect it.
pub fn mark_deleted(c: &Connection, tag: GroupTag, src: NodeId, msg_id: [u8; 8]) -> Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO deleted_messages (tag, src, msg_id) VALUES (?1, ?2, ?3)",
        params![&tag.0[..], &src.0[..], &msg_id[..]],
    )?;
    Ok(())
}

/// Stored reaction state `(version, emoji)` for a single `(tag, target, reactor)`.
pub fn own_reaction(
    c: &Connection,
    tag: GroupTag,
    target_src: NodeId,
    target_msg_id: [u8; 8],
    reactor: NodeId,
) -> Result<Option<(u32, String)>> {
    Ok(c.query_row(
        "SELECT version, emoji FROM reactions
             WHERE tag = ?1 AND target_src = ?2 AND target_msg_id = ?3 AND reactor = ?4",
        params![
            &tag.0[..],
            &target_src.0[..],
            &target_msg_id[..],
            &reactor.0[..]
        ],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

/// Record `reactor`'s reaction on `(tag, target_src, target_msg_id)` if
/// `version` is strictly newer than what is stored (spec/mls.md §4).
/// Empty `emoji` is retained as a removal tombstone so older out-of-order adds
/// cannot resurrect it. Orphan reactions (targeting a message not yet in
/// `history`) are capped at [`MAX_ORPHAN_REACTIONS_PER_SENDER`] per
/// `(tag, reactor)`. Returns whether the stored row changed.
#[allow(clippy::too_many_arguments)]
pub fn put_reaction(
    c: &Connection,
    tag: GroupTag,
    target_src: NodeId,
    target_msg_id: [u8; 8],
    reactor: NodeId,
    version: u32,
    emoji: &str,
    at: u32,
) -> Result<bool> {
    let existing: Option<u32> = c
        .query_row(
            "SELECT version FROM reactions
             WHERE tag = ?1 AND target_src = ?2 AND target_msg_id = ?3 AND reactor = ?4",
            params![
                &tag.0[..],
                &target_src.0[..],
                &target_msg_id[..],
                &reactor.0[..]
            ],
            |r| r.get(0),
        )
        .optional()?;
    if existing.is_some_and(|old| version <= old) {
        return Ok(false);
    }
    c.execute(
        "INSERT INTO reactions (tag, target_src, target_msg_id, reactor, version, emoji, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (tag, target_src, target_msg_id, reactor)
         DO UPDATE SET version = excluded.version, emoji = excluded.emoji, at = excluded.at",
        params![
            &tag.0[..],
            &target_src.0[..],
            &target_msg_id[..],
            &reactor.0[..],
            version,
            emoji,
            at
        ],
    )?;
    let target_in_history: bool = c.query_row(
        "SELECT EXISTS (SELECT 1 FROM history WHERE tag = ?1 AND src = ?2 AND msg_id = ?3)",
        params![&tag.0[..], &target_src.0[..], &target_msg_id[..]],
        |r| r.get(0),
    )?;
    if !target_in_history {
        c.execute(
            "DELETE FROM reactions
             WHERE rowid IN (
                 SELECT r.rowid FROM reactions r
                 WHERE r.tag = ?1 AND r.reactor = ?2
                   AND NOT EXISTS (
                       SELECT 1 FROM history h
                       WHERE h.tag = r.tag AND h.src = r.target_src AND h.msg_id = r.target_msg_id
                   )
                 ORDER BY r.at DESC, r.rowid DESC
                 LIMIT -1 OFFSET ?3
             )",
            params![&tag.0[..], &reactor.0[..], MAX_ORPHAN_REACTIONS_PER_SENDER],
        )?;
    }
    Ok(true)
}

pub type ReactionKey = (NodeId, [u8; 8]);
pub type ReactionMap = std::collections::BTreeMap<ReactionKey, Vec<super::Reaction>>;
type ReactionRow = (Vec<u8>, Vec<u8>, Vec<u8>, String, u32);

/// Active (non-removed) reactions in `tag`, grouped by `(target_src, target_msg_id)`
/// in chronological order of receipt.
pub fn reactions_for_tag(c: &Connection, tag: GroupTag) -> Result<ReactionMap> {
    let mut st = c.prepare(
        "SELECT target_src, target_msg_id, reactor, emoji, at
         FROM reactions
         WHERE tag = ?1 AND emoji != ''
         ORDER BY at ASC, rowid ASC",
    )?;
    let rows: Vec<ReactionRow> = st
        .query_map(params![&tag.0[..]], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut map = ReactionMap::new();
    for (target_src, target_msg_id, reactor, emoji, at) in rows {
        let key = (
            NodeId(target_src.as_slice().try_into()?),
            target_msg_id.as_slice().try_into()?,
        );
        map.entry(key).or_default().push(super::Reaction {
            from: NodeId(reactor.as_slice().try_into()?),
            emoji,
            at,
        });
    }
    Ok(map)
}

/// A received advisory re-home notice for `old_tag` (spec/mls.md §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationNotice {
    pub old_tag: GroupTag,
    pub new_tag: GroupTag,
    pub new_admin: NodeId,
    pub secret: [u8; 16],
    pub reason: u8,
    pub from_node: NodeId,
    pub received_at: u32,
    /// The new group's type.
    pub group_type: GroupType,
}

type MigRow = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u8, Vec<u8>, u32, u8);

fn decode_migration(
    (old_tag, new_tag, new_admin, secret, reason, from_node, received_at, group_type): MigRow,
) -> Result<MigrationNotice> {
    Ok(MigrationNotice {
        old_tag: GroupTag(old_tag.as_slice().try_into()?),
        new_tag: GroupTag(new_tag.as_slice().try_into()?),
        new_admin: NodeId(new_admin.as_slice().try_into()?),
        secret: secret.as_slice().try_into()?,
        reason,
        from_node: NodeId(from_node.as_slice().try_into()?),
        received_at,
        group_type: GroupType::from_byte(group_type)?,
    })
}

/// Persist an incoming migration notice for `old_tag`, bounded to at most one
/// latest notice per sender and [`MAX_MIGRATIONS_PER_GROUP`] rows per
/// conversation overall (preferring non-dismissed and admin-originated notices;
/// spec/mls.md §5).
///
/// An existing `(old_tag, new_tag)` notice may only be updated by its original
/// sender or displaced by `old_admin` (which resets `dismissed = 0`), so a
/// malicious member cannot hijack or evict an admin's or peer's notice.
pub fn put_migration(c: &Connection, m: &MigrationNotice, old_admin: NodeId) -> Result<()> {
    let changed = c.execute(
        "INSERT INTO migrations
           (old_tag, new_tag, new_admin, secret, reason, from_node, received_at, dismissed,
            group_type)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?9)
         ON CONFLICT (old_tag, new_tag) DO UPDATE SET
           new_admin = excluded.new_admin,
           secret = excluded.secret,
           reason = excluded.reason,
           from_node = excluded.from_node,
           received_at = excluded.received_at,
           group_type = excluded.group_type,
           dismissed = CASE
             WHEN migrations.from_node != excluded.from_node THEN 0
             ELSE migrations.dismissed
           END
         WHERE migrations.from_node = excluded.from_node
            OR (excluded.from_node = ?8 AND migrations.from_node != ?8)",
        params![
            &m.old_tag.0[..],
            &m.new_tag.0[..],
            &m.new_admin.0[..],
            &m.secret[..],
            m.reason,
            &m.from_node.0[..],
            m.received_at,
            &old_admin.0[..],
            m.group_type as u8,
        ],
    )?;
    if changed > 0 {
        // Keep at most one notice per sender per old_tag so one member cannot
        // flood the per-group cap and evict other honest members' notices.
        c.execute(
            "DELETE FROM migrations
             WHERE old_tag = ?1 AND from_node = ?2 AND new_tag != ?3",
            params![&m.old_tag.0[..], &m.from_node.0[..], &m.new_tag.0[..]],
        )?;
    }
    // Trim excess rows across distinct senders for this old_tag: keep
    // undismissed first, admin-sent first, newest first (tie-broken by rowid
    // to prevent new_tag grinding).
    c.execute(
        "DELETE FROM migrations
         WHERE old_tag = ?1
           AND new_tag NOT IN (
               SELECT new_tag FROM migrations
               WHERE old_tag = ?1
               ORDER BY dismissed ASC, (from_node = ?2) DESC, received_at DESC, rowid DESC
               LIMIT ?3
           )",
        params![&m.old_tag.0[..], &old_admin.0[..], MAX_MIGRATIONS_PER_GROUP],
    )?;
    Ok(())
}

/// Look up one migration notice `(old_tag, new_tag)` (even if dismissed).
pub fn migration(
    c: &Connection,
    old_tag: GroupTag,
    new_tag: GroupTag,
) -> Result<Option<MigrationNotice>> {
    c.query_row(
        "SELECT old_tag, new_tag, new_admin, secret, reason, from_node, received_at, group_type
         FROM migrations WHERE old_tag = ?1 AND new_tag = ?2",
        params![&old_tag.0[..], &new_tag.0[..]],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )
    .optional()?
    .map(decode_migration)
    .transpose()
}

/// Non-dismissed migration notices for `old_tag`, admin-sent first then newest.
pub fn pending_migrations(
    c: &Connection,
    old_tag: GroupTag,
    old_admin: NodeId,
) -> Result<Vec<MigrationNotice>> {
    let mut st = c.prepare(
        "SELECT old_tag, new_tag, new_admin, secret, reason, from_node, received_at, group_type
         FROM migrations
         WHERE old_tag = ?1 AND dismissed = 0
         ORDER BY (from_node = ?2) DESC, received_at DESC, rowid DESC",
    )?;
    let rows: Vec<MigRow> = st
        .query_map(params![&old_tag.0[..], &old_admin.0[..]], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter().map(decode_migration).collect()
}

/// Mark a migration notice dismissed locally so it no longer banners.
pub fn dismiss_migration(c: &Connection, old_tag: GroupTag, new_tag: GroupTag) -> Result<bool> {
    let n = c.execute(
        "UPDATE migrations SET dismissed = 1 WHERE old_tag = ?1 AND new_tag = ?2",
        params![&old_tag.0[..], &new_tag.0[..]],
    )?;
    Ok(n > 0)
}

/// Walk `replaces_tag` backward from `tag` (cycle-safe, bounded to
/// [`MAX_REHOME_CHAIN`]), returning conversations ordered oldest-to-newest
/// ending with `tag`.
pub fn tag_chain(c: &Connection, tag: GroupTag) -> Result<Vec<Conversation>> {
    let mut chain = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut cur = Some(tag);
    while let Some(t) = cur {
        if chain.len() >= MAX_REHOME_CHAIN || !seen.insert(t) {
            break;
        }
        let Some(conv) = conversation(c, t)? else {
            break;
        };
        cur = conv.replaces_tag;
        chain.push(conv);
    }
    chain.reverse();
    Ok(chain)
}

/// Insert roster-scoped member restrictions for `secret`.
pub fn put_offer_roster(c: &Connection, secret: &[u8; 16], nodes: &[NodeId]) -> Result<()> {
    for n in nodes {
        c.execute(
            "INSERT OR IGNORE INTO offer_roster (secret, node, used) VALUES (?1, ?2, 0)",
            params![&secret[..], &n.0[..]],
        )?;
    }
    Ok(())
}

/// Whether `secret` has a roster restriction (fail-closed via `offers.roster_scoped`):
/// - `None` — ordinary open single-use offer (`roster_scoped = 0`);
/// - `Some(None)` — roster-restricted offer, and `joiner` is NOT on the roster;
/// - `Some(Some(used))` — `joiner` IS on the roster (`used` = already redeemed).
pub fn offer_roster_status(
    c: &Connection,
    secret: &[u8; 16],
    joiner: NodeId,
) -> Result<Option<Option<bool>>> {
    let scoped: Option<bool> = c
        .query_row(
            "SELECT roster_scoped != 0 FROM offers WHERE secret = ?1",
            params![&secret[..]],
            |r| r.get(0),
        )
        .optional()?;
    if scoped != Some(true) {
        return Ok(None);
    }
    let used: Option<bool> = c
        .query_row(
            "SELECT used FROM offer_roster WHERE secret = ?1 AND node = ?2",
            params![&secret[..], &joiner.0[..]],
            |r| r.get(0),
        )
        .optional()?;
    Ok(Some(used))
}

pub fn mark_offer_roster_used(c: &Connection, secret: &[u8; 16], joiner: NodeId) -> Result<()> {
    c.execute(
        "UPDATE offer_roster SET used = 1 WHERE secret = ?1 AND node = ?2",
        params![&secret[..], &joiner.0[..]],
    )?;
    Ok(())
}

/// Mark `node` as used across all roster-scoped offers for `tag`, so a member
/// who joined via an ordinary offer or was removed from `tag` cannot later
/// redeem an older re-home secret (and `pending_rehome_members` stays accurate).
pub fn mark_member_offer_roster_used(c: &Connection, tag: GroupTag, node: NodeId) -> Result<()> {
    c.execute(
        "UPDATE offer_roster SET used = 1
         WHERE node = ?2
           AND secret IN (SELECT secret FROM offers WHERE tag = ?1)",
        params![&tag.0[..], &node.0[..]],
    )?;
    Ok(())
}

/// Whether `tag` still has a deferred unsubscribe pending (`unsub_after` armed
/// or `Plain::Migrated` still queued under `migrate_op_id`).
pub fn has_pending_unsub(c: &Connection, tag: GroupTag) -> Result<bool> {
    Ok(c.query_row(
        "SELECT (unsub_after IS NOT NULL OR migrate_op_id IS NOT NULL)
         FROM conversations WHERE tag = ?1",
        params![&tag.0[..]],
        |r| r.get::<_, bool>(0),
    )
    .optional()?
    .unwrap_or(false))
}

/// Record the wire re-home reason (`0`/`1`/`2`) for a newly created re-homed
/// conversation so resends emit the original reason.
pub fn set_rehome_reason(c: &Connection, tag: GroupTag, reason: u8) -> Result<()> {
    c.execute(
        "UPDATE conversations SET rehome_reason = ?2 WHERE tag = ?1",
        params![&tag.0[..], reason],
    )?;
    Ok(())
}

/// Read the persisted wire re-home reason for `tag`, if recorded.
pub fn rehome_reason(c: &Connection, tag: GroupTag) -> Result<Option<u8>> {
    Ok(c.query_row(
        "SELECT rehome_reason FROM conversations WHERE tag = ?1",
        params![&tag.0[..]],
        |r| r.get::<_, Option<u8>>(0),
    )
    .optional()?
    .flatten())
}

/// Old-roster members invited to `tag` via an active (unexpired) re-home offer
/// who have not yet redeemed it.
pub fn pending_rehome_members(c: &Connection, tag: GroupTag, now_s: u32) -> Result<Vec<NodeId>> {
    let mut st = c.prepare(
        "SELECT DISTINCT r.node
         FROM offer_roster r
         JOIN offers o ON o.secret = r.secret
         WHERE o.tag = ?1 AND o.roster_scoped != 0 AND o.expires >= ?2 AND r.used = 0
         ORDER BY r.node",
    )?;
    let rows: Vec<Vec<u8>> = st
        .query_map(params![&tag.0[..], now_s], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|b| Ok(NodeId(b.as_slice().try_into()?)))
        .collect()
}

/// Unexpired, unredeemed `(node, secret)` re-home offer bindings for `tag`,
/// deduplicated to the latest-expiring secret per node.
pub fn pending_rehome_offers(
    c: &Connection,
    tag: GroupTag,
    now_s: u32,
) -> Result<Vec<(NodeId, [u8; 16])>> {
    let mut st = c.prepare(
        "SELECT r.node, o.secret
         FROM offer_roster r
         JOIN offers o ON o.secret = r.secret
         WHERE o.tag = ?1 AND o.roster_scoped != 0 AND o.expires >= ?2 AND r.used = 0
         ORDER BY r.node ASC, o.expires DESC, o.secret ASC",
    )?;
    let rows: Vec<(Vec<u8>, Vec<u8>)> = st
        .query_map(params![&tag.0[..], now_s], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (node_b, secret_b) in rows {
        let node = NodeId(node_b.as_slice().try_into()?);
        if seen.insert(node) {
            let secret: [u8; 16] = secret_b.as_slice().try_into()?;
            out.push((node, secret));
        }
    }
    Ok(out)
}

/// Remove any staged out-of-band Welcome and tree chunks for `tag`.
pub(super) fn clear_oob_staging(c: &Connection, tag: GroupTag) -> Result<()> {
    c.execute(
        "DELETE FROM welcome_staging WHERE tag = ?1",
        params![&tag.0[..]],
    )?;
    c.execute(
        "DELETE FROM tree_chunks WHERE tag = ?1",
        params![&tag.0[..]],
    )?;
    Ok(())
}

/// Per-conversation post-compromise security (PCS) tracking state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PcsState {
    pub last_pcs_at: u32,
    pub msgs_since_pcs: u32,
    pub pending_epoch: Option<u64>,
    pub pending_msg: Option<Vec<u8>>,
    pub pending_queued: Option<Vec<u8>>,
    pub pending_sent_at: Option<u32>,
    pub retry_count: u32,
    pub backoff_until: u32,
}

pub(super) fn pcs_state(c: &Connection, tag: GroupTag) -> Result<Option<PcsState>> {
    c.query_row(
        "SELECT last_pcs_at, msgs_since_pcs, pcs_pending_epoch, pcs_pending_msg,
                pcs_pending_queued, pcs_pending_sent_at, pcs_retry_count, pcs_backoff_until
         FROM conversations WHERE tag = ?1",
        params![&tag.0[..]],
        |r| {
            let pending_epoch: Option<i64> = r.get(2)?;
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, u32>(1)?,
                pending_epoch,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, Option<Vec<u8>>>(4)?,
                r.get::<_, Option<u32>>(5)?,
                r.get::<_, u32>(6)?,
                r.get::<_, u32>(7)?,
            ))
        },
    )
    .optional()?
    .map(
        |(
            last_pcs_at,
            msgs_since_pcs,
            pending_epoch,
            pending_msg,
            pending_queued,
            pending_sent_at,
            retry_count,
            backoff_until,
        )| {
            Ok(PcsState {
                last_pcs_at,
                msgs_since_pcs,
                pending_epoch: pending_epoch.map(u64::try_from).transpose()?,
                pending_msg,
                pending_queued,
                pending_sent_at,
                retry_count,
                backoff_until,
            })
        },
    )
    .transpose()
}

pub(super) fn set_pcs_pending(
    c: &Connection,
    tag: GroupTag,
    epoch: u64,
    msg: &[u8],
    queued: &[u8],
    sent_at: u32,
    retry_count: u32,
) -> Result<()> {
    c.execute(
        "UPDATE conversations
         SET pcs_pending_epoch = ?2, pcs_pending_msg = ?3,
             pcs_pending_queued = ?4, pcs_pending_sent_at = ?5,
             pcs_retry_count = ?6, pcs_backoff_until = 0
         WHERE tag = ?1",
        params![
            &tag.0[..],
            i64::try_from(epoch)?,
            msg,
            queued,
            sent_at,
            retry_count
        ],
    )?;
    Ok(())
}

pub(super) fn clear_pcs_pending(
    c: &Connection,
    tag: GroupTag,
    backoff_until: Option<u32>,
) -> Result<()> {
    c.execute(
        "UPDATE conversations
         SET pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
             pcs_pending_queued = NULL, pcs_pending_sent_at = NULL,
             pcs_retry_count = 0,
             pcs_backoff_until = COALESCE(?2, pcs_backoff_until)
         WHERE tag = ?1",
        params![&tag.0[..], backoff_until],
    )?;
    Ok(())
}

pub(super) fn record_pcs_completed(c: &Connection, tag: GroupTag, at: u32) -> Result<()> {
    c.execute(
        "UPDATE conversations
         SET last_pcs_at = ?2, msgs_since_pcs = 0,
             pcs_pending_epoch = NULL, pcs_pending_msg = NULL,
             pcs_pending_queued = NULL, pcs_pending_sent_at = NULL,
             pcs_retry_count = 0, pcs_backoff_until = 0
         WHERE tag = ?1",
        params![&tag.0[..], at],
    )?;
    Ok(())
}

pub(super) fn bump_msgs_since_pcs(c: &Connection, tag: GroupTag) -> Result<()> {
    c.execute(
        "UPDATE conversations SET msgs_since_pcs = msgs_since_pcs + 1 WHERE tag = ?1",
        params![&tag.0[..]],
    )?;
    Ok(())
}

pub(super) fn member_last_update_at(c: &Connection, tag: GroupTag, node: NodeId) -> Result<u32> {
    Ok(c.query_row(
        "SELECT last_update_at FROM members WHERE tag = ?1 AND node = ?2 AND removed = 0",
        params![&tag.0[..], &node.0[..]],
        |r| r.get(0),
    )
    .optional()?
    .unwrap_or(0))
}

pub(super) fn set_member_last_update_at(
    c: &Connection,
    tag: GroupTag,
    node: NodeId,
    at: u32,
) -> Result<()> {
    c.execute(
        "UPDATE members SET last_update_at = ?3 WHERE tag = ?1 AND node = ?2",
        params![&tag.0[..], &node.0[..], at],
    )?;
    Ok(())
}

pub(super) fn has_pending_update(
    c: &Connection,
    tag: GroupTag,
    src: NodeId,
    epoch: u64,
) -> Result<bool> {
    Ok(c.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM pending_updates WHERE tag = ?1 AND src = ?2 AND epoch = ?3
         )",
        params![&tag.0[..], &src.0[..], i64::try_from(epoch)?],
        |r| r.get(0),
    )?)
}

pub(super) fn put_pending_update(
    c: &Connection,
    tag: GroupTag,
    src: NodeId,
    epoch: u64,
    msg: &[u8],
    received_at: u32,
) -> Result<()> {
    c.execute(
        "INSERT INTO pending_updates (tag, src, epoch, msg, received_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (tag, src) DO UPDATE SET
           epoch = excluded.epoch,
           msg = excluded.msg,
           received_at = excluded.received_at",
        params![
            &tag.0[..],
            &src.0[..],
            i64::try_from(epoch)?,
            msg,
            received_at
        ],
    )?;
    Ok(())
}

pub(super) fn pending_update_tags(c: &Connection) -> Result<Vec<GroupTag>> {
    let mut st = c.prepare("SELECT DISTINCT tag FROM pending_updates ORDER BY tag")?;
    let rows: Vec<Vec<u8>> = st
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|b| Ok(GroupTag(b.as_slice().try_into()?)))
        .collect()
}

pub(super) fn pending_updates_for(
    c: &Connection,
    tag: GroupTag,
    epoch: u64,
    limit: usize,
) -> Result<Vec<(NodeId, Vec<u8>)>> {
    let mut st = c.prepare(
        "SELECT src, msg FROM pending_updates
         WHERE tag = ?1 AND epoch = ?2
         ORDER BY received_at ASC, rowid ASC
         LIMIT ?3",
    )?;
    let rows: Vec<(Vec<u8>, Vec<u8>)> = st
        .query_map(params![&tag.0[..], i64::try_from(epoch)?, limit], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    rows.into_iter()
        .map(|(src, msg)| Ok((NodeId(src.as_slice().try_into()?), msg)))
        .collect()
}

pub(super) fn delete_stale_pending_updates(
    c: &Connection,
    tag: GroupTag,
    current_epoch: u64,
) -> Result<()> {
    c.execute(
        "DELETE FROM pending_updates WHERE tag = ?1 AND epoch != ?2",
        params![&tag.0[..], i64::try_from(current_epoch)?],
    )?;
    Ok(())
}

pub(super) fn delete_pending_update(c: &Connection, tag: GroupTag, src: NodeId) -> Result<()> {
    c.execute(
        "DELETE FROM pending_updates WHERE tag = ?1 AND src = ?2",
        params![&tag.0[..], &src.0[..]],
    )?;
    Ok(())
}

pub(super) fn clear_pending_updates(c: &Connection, tag: GroupTag) -> Result<()> {
    c.execute(
        "DELETE FROM pending_updates WHERE tag = ?1",
        params![&tag.0[..]],
    )?;
    Ok(())
}

#[cfg(test)]
mod retention_tests {
    use super::*;

    #[test]
    fn v16_upgrades_to_v17_and_record_drop_and_pending_ack_are_bounded() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        {
            let conn = open(&path)?;
            conn.execute_batch(
                "DROP TABLE welcome_staging;
                 DROP TABLE tree_chunks;
                 DROP TABLE group_mailboxes;
                 ALTER TABLE members DROP COLUMN welcome_tree;
                 ALTER TABLE conversations DROP COLUMN mailboxes_version;
                 UPDATE meta SET v = '16' WHERE k = 'schema';",
            )?;
        }
        let mut conn = open(&path)?;
        let version: String =
            conn.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let has_col: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('members') WHERE name = 'welcome_tree')",
            [],
            |r| r.get(0),
        )?;
        assert!(has_col);

        let long = "🟢".repeat(MAX_REASON_CHARS + 1);
        let tx = conn.transaction()?;
        for i in 0..=(MAX_DROPPED_ROWS + 1) {
            record_drop(&tx, &[0; 16], &i.to_be_bytes(), &long, 0)?;
        }
        let bounds: (usize, usize, String) = tx.query_row(
            "SELECT count(*), min(rowid), (SELECT reason FROM dropped ORDER BY rowid DESC LIMIT 1) FROM dropped",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        assert_eq!(bounds, (MAX_DROPPED_ROWS, 3, "🟢".repeat(MAX_REASON_CHARS)));
        tx.execute(
            "INSERT INTO pending_ack VALUES (1, zeroblob(16), zeroblob(8))",
            [],
        )?;
        assert!(
            tx.execute(
                "INSERT INTO pending_ack VALUES (2, zeroblob(16), zeroblob(8))",
                []
            )
            .is_err()
        );
        tx.commit()?;
        drop(conn);

        // Pre-rc6 schema (< 16) is refused cleanly.
        let old = Connection::open(&path)?;
        old.execute("UPDATE meta SET v = '15' WHERE k = 'schema'", [])?;
        drop(old);
        assert!(open(&path).is_err());
        Ok(())
    }

    #[test]
    fn v21_upgrades_to_v22_and_seeds_group_mailboxes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        let solo_tag = GroupTag([0xAA; 16]);
        let welcomed_tag = GroupTag([0xAB; 16]);
        let stored_tag = GroupTag([0xAC; 16]);
        let member_tag = GroupTag([0xAD; 16]);
        let closed_tag = GroupTag([0xAE; 16]);
        let oversize_tag = GroupTag([0xAF; 16]);
        let admin = NodeId([0x01; 16]);
        let peer = NodeId([0x02; 16]);
        let mb1 = NodeId([0xB1; 16]);
        let mb2 = NodeId([0xB2; 16]);
        let oversize_mbs: Vec<NodeId> = vec![
            admin,
            NodeId([0xC1; 16]),
            NodeId([0xC1; 16]),
            NodeId([0xC2; 16]),
            NodeId([0xC3; 16]),
            NodeId([0xC4; 16]),
            NodeId([0xC5; 16]),
            NodeId([0xC6; 16]),
            NodeId([0xC7; 16]),
            NodeId([0xC8; 16]),
            NodeId([0xC9; 16]),
        ];
        {
            let conn = open(&path)?;
            for (tag, closed, mailboxes) in [
                (solo_tag, false, vec![mb1, mb2]),
                (welcomed_tag, false, vec![mb1, mb2]),
                (stored_tag, false, vec![mb1, mb2]),
                (member_tag, false, vec![mb1, mb2]),
                (closed_tag, true, vec![mb1, mb2]),
                (oversize_tag, false, oversize_mbs),
            ] {
                put_conversation(
                    &conn,
                    &Conversation {
                        tag,
                        name: "legacy".into(),
                        nonce: 1,
                        admin,
                        roots: vec![admin],
                        mailboxes,
                        closed,
                        out_of_sync: false,
                        joined_epoch: 0,
                        meta_version: 0,
                        avatar: GroupAvatar::None,
                        mailboxes_version: 0,
                        replaces_tag: None,
                        superseded_by: None,
                        rehomed_at: None,
                        group_type: GroupType::Classic,
                    },
                )?;
            }
            conn.execute(
                "INSERT INTO members (tag, node, version, removed) VALUES (?1, ?2, 1, 0)",
                params![&welcomed_tag.0[..], &peer.0[..]],
            )?;
            conn.execute(
                "INSERT INTO members (tag, node, version, removed, welcome, welcome_epoch, welcome_tree)
                 VALUES (?1, ?2, 1, 0, X'01', 1, X'02')",
                params![&oversize_tag.0[..], &peer.0[..]],
            )?;
            conn.execute(
                "INSERT INTO outgoing (tag, msg_id, attempts, op_id, state)
                 VALUES (?1, ?2, 1, ?3, 'stored')",
                params![&stored_tag.0[..], &[1u8; 8][..], &[2u8; 16][..]],
            )?;
            conn.execute(
                "INSERT INTO joins (tag, admin, state, knock) VALUES (?1, ?2, 'joined', X'01')",
                params![&member_tag.0[..], &peer.0[..]],
            )?;
            conn.execute_batch(
                "DROP TABLE group_mailboxes;
                 ALTER TABLE conversations DROP COLUMN mailboxes_version;
                 UPDATE meta SET v = '21' WHERE k = 'schema';",
            )?;
        }
        let conn = open(&path)?;
        let version: String =
            conn.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let conv = conversation(&conn, solo_tag)?.expect("conversation preserved");
        assert_eq!(conv.mailboxes, vec![mb1, mb2]);
        assert_eq!(conv.mailboxes_version, 0);
        // Solo unconfirmed admin group: confirmed = 0.
        assert_eq!(
            mailbox_state(&conn, solo_tag, mb1)?,
            Some((1, false, false))
        );
        assert_eq!(
            mailbox_state(&conn, solo_tag, mb2)?,
            Some((1, false, false))
        );
        // Post-Welcome or Stored-acked admin groups: confirmed = 1 (hardened against post-upgrade JoinRefused).
        assert_eq!(
            mailbox_state(&conn, welcomed_tag, mb1)?,
            Some((1, false, true))
        );
        assert_eq!(
            mailbox_state(&conn, stored_tag, mb1)?,
            Some((1, false, true))
        );
        // Non-admin (in `joins`) and closed conversations are not seeded.
        assert_eq!(mailbox_state(&conn, member_tag, mb1)?, None);
        assert_eq!(mailbox_state(&conn, closed_tag, mb1)?, None);
        // Oversize / duplicate / self-containing legacy list is normalized to
        // the first 8 distinct non-admin mailboxes and cached Welcomes cleared.
        let normalized = conversation(&conn, oversize_tag)?.expect("oversize conv preserved");
        assert_eq!(
            normalized.mailboxes,
            vec![
                NodeId([0xC1; 16]),
                NodeId([0xC2; 16]),
                NodeId([0xC3; 16]),
                NodeId([0xC4; 16]),
                NodeId([0xC5; 16]),
                NodeId([0xC6; 16]),
                NodeId([0xC7; 16]),
                NodeId([0xC8; 16]),
            ]
        );
        let cached: (Option<Vec<u8>>, Option<Vec<u8>>) = conn.query_row(
            "SELECT welcome, welcome_tree FROM members WHERE tag = ?1 AND node = ?2",
            params![&oversize_tag.0[..], &peer.0[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        assert_eq!(cached, (None, None));
        assert_eq!(mailbox_state(&conn, oversize_tag, admin)?, None);
        assert_eq!(
            mailbox_state(&conn, oversize_tag, NodeId([0xC9; 16]))?,
            None
        );
        assert_eq!(
            mailbox_state(&conn, oversize_tag, NodeId([0xC8; 16]))?,
            Some((1, false, true))
        );

        // Removing and re-adding allocates version 2 across both roles, and
        // active_mailbox_version never downgrades to 1 when removed = 1.
        mark_mailbox_removed(&conn, solo_tag, mb1, false)?;
        assert_eq!(next_mailbox_version(&conn, solo_tag, mb1)?, 2);
        assert_eq!(next_version(&conn, solo_tag, mb1)?, 2);
        upsert_active_mailbox(&conn, solo_tag, mb1, 3)?;
        mark_mailbox_removed(&conn, solo_tag, mb1, false)?;
        assert_eq!(active_mailbox_version(&conn, solo_tag, mb1)?, 3);
        Ok(())
    }

    #[test]
    fn v19_upgrades_to_v22_and_backfills_last_pcs_at() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        {
            let conn = open(&path)?;
            conn.execute(
                "INSERT INTO conversations
                   (tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch)
                 VALUES (zeroblob(16), 'old', 1, zeroblob(16), zeroblob(16), zeroblob(0), 0, 0, 0)",
                [],
            )?;
            conn.execute_batch(
                "DROP TABLE group_mailboxes;
                 ALTER TABLE conversations DROP COLUMN mailboxes_version;
                 DROP TABLE pending_updates;
                 ALTER TABLE members DROP COLUMN last_update_at;
                 ALTER TABLE conversations DROP COLUMN last_pcs_at;
                 ALTER TABLE conversations DROP COLUMN msgs_since_pcs;
                 ALTER TABLE conversations DROP COLUMN pcs_pending_epoch;
                 ALTER TABLE conversations DROP COLUMN pcs_pending_msg;
                 ALTER TABLE conversations DROP COLUMN pcs_pending_queued;
                 ALTER TABLE conversations DROP COLUMN pcs_pending_sent_at;
                 ALTER TABLE conversations DROP COLUMN pcs_retry_count;
                 ALTER TABLE conversations DROP COLUMN pcs_backoff_until;
                 UPDATE meta SET v = '19' WHERE k = 'schema';",
            )?;
        }
        let conn = open(&path)?;
        let version: String =
            conn.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let st = pcs_state(&conn, GroupTag([0; 16]))?.expect("conversation exists");
        assert!(
            st.last_pcs_at > 0,
            "existing v19 conversation should be backfilled with a non-zero grace timestamp"
        );
        assert_eq!(st.msgs_since_pcs, 0);
        assert_eq!(st.pending_epoch, None);
        assert!(pending_update_tags(&conn)?.is_empty());

        // Upserting an existing conversation (e.g. updating mailboxes on
        // Refused) must preserve its PCS bookkeeping rather than resetting it.
        let tag = GroupTag([0; 16]);
        bump_msgs_since_pcs(&conn, tag)?;
        set_pcs_pending(&conn, tag, 3, b"msg", b"queued", 555, 2)?;
        let before = pcs_state(&conn, tag)?.unwrap();
        let mut existing = conversation(&conn, tag)?.unwrap();
        existing.mailboxes = vec![NodeId([9; 16])];
        put_conversation(&conn, &existing)?;
        let after = pcs_state(&conn, tag)?.unwrap();
        assert_eq!(after.last_pcs_at, before.last_pcs_at);
        assert_eq!(after.msgs_since_pcs, before.msgs_since_pcs);
        assert_eq!(after.pending_epoch, Some(3));
        assert_eq!(after.pending_msg.as_deref(), Some(&b"msg"[..]));
        assert_eq!(after.pending_queued.as_deref(), Some(&b"queued"[..]));
        assert_eq!(after.retry_count, 2);
        Ok(())
    }

    #[cfg(feature = "backup")]
    #[test]
    fn backup_clears_ack_checkpoints_and_oob_staging() -> Result<()> {
        use crate::chat::Chat;
        use ::identity::NodeKey;

        let dir = tempfile::tempdir()?;
        let chat = Chat::open(dir.path(), NodeKey::from_secret([0x33; 32]))?;
        let checkpoint = "INSERT INTO pending_ack VALUES (1, zeroblob(16), zeroblob(8))";
        let staged_w =
            "INSERT INTO welcome_staging VALUES (zeroblob(16), zeroblob(32), 2, 32000, X'06', 1)";
        let staged_c =
            "INSERT INTO tree_chunks VALUES (zeroblob(16), zeroblob(32), 0, 2, X'AA', 1)";
        let mb_row = "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed) VALUES (zeroblob(16), zeroblob(16), 2, 0, 1)";
        let staged_u =
            "INSERT INTO pending_updates VALUES (zeroblob(16), zeroblob(16), 1, X'BB', 1)";
        let seed_conv_pcs = "INSERT INTO conversations
               (tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch,
                last_pcs_at, msgs_since_pcs, pcs_pending_epoch, pcs_pending_msg,
                pcs_pending_queued, pcs_pending_sent_at, pcs_retry_count, pcs_backoff_until)
             VALUES (zeroblob(16), 'pcs', 1, X'11111111111111111111111111111111',
                zeroblob(16), zeroblob(0), 0, 0, 0, 100, 7, 3, X'AABB', X'CCDD', 200, 2, 300)";
        chat.conn.execute(checkpoint, [])?;
        chat.conn.execute(staged_w, [])?;
        chat.conn.execute(staged_c, [])?;
        chat.conn.execute(mb_row, [])?;
        chat.conn.execute(staged_u, [])?;
        chat.conn.execute(seed_conv_pcs, [])?;
        let snapshot = dir.path().join("export.db");
        assert_eq!(chat.export_sanitized_db(&snapshot)?, SCHEMA);
        let count = "SELECT count(*) FROM pending_ack";
        let count_w = "SELECT count(*) FROM welcome_staging";
        let count_c = "SELECT count(*) FROM tree_chunks";
        let count_mb = "SELECT count(*) FROM group_mailboxes";
        let count_u = "SELECT count(*) FROM pending_updates";
        let exported = Connection::open(&snapshot)?;
        assert_eq!(exported.query_row(count, [], |r| r.get::<_, usize>(0))?, 0);
        assert_eq!(
            exported.query_row(count_w, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            exported.query_row(count_c, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            exported.query_row(count_mb, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            exported.query_row(count_u, [], |r| r.get::<_, usize>(0))?,
            0
        );
        let exp_pcs = pcs_state(&exported, GroupTag([0; 16]))?.expect("conv kept");
        assert_eq!(exp_pcs.msgs_since_pcs, 0);
        assert_eq!(exp_pcs.pending_epoch, None);
        assert_eq!(exp_pcs.pending_msg, None);
        assert_eq!(exp_pcs.pending_queued, None);
        assert_eq!(exp_pcs.pending_sent_at, None);
        assert_eq!(exp_pcs.retry_count, 0);
        assert_eq!(exp_pcs.backoff_until, 0);

        exported.execute(checkpoint, [])?;
        exported.execute(staged_w, [])?;
        exported.execute(staged_c, [])?;
        exported.execute(mb_row, [])?;
        exported.execute(staged_u, [])?;
        exported.execute(
            "UPDATE conversations
             SET msgs_since_pcs = 9, pcs_pending_epoch = 4, pcs_pending_msg = X'CC',
                 pcs_pending_queued = X'DD', pcs_pending_sent_at = 250,
                 pcs_retry_count = 3, pcs_backoff_until = 400
             WHERE tag = zeroblob(16)",
            [],
        )?;
        drop(exported);
        Chat::<NodeKey>::validate_imported_db(&snapshot, SCHEMA)?;
        let restore_dir = tempfile::tempdir()?;
        std::fs::copy(&snapshot, restore_dir.path().join("chat.db"))?;
        let mut restored = Chat::open(restore_dir.path(), NodeKey::from_secret([0x33; 32]))?;
        restored.recover_after_import()?;
        assert_eq!(
            restored
                .conn
                .query_row(count, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            restored
                .conn
                .query_row(count_w, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            restored
                .conn
                .query_row(count_c, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            restored
                .conn
                .query_row(count_mb, [], |r| r.get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            restored
                .conn
                .query_row(count_u, [], |r| r.get::<_, usize>(0))?,
            0
        );
        let imp_pcs = pcs_state(&restored.conn, GroupTag([0; 16]))?.expect("conv kept");
        assert_eq!(imp_pcs.msgs_since_pcs, 0);
        assert_eq!(imp_pcs.pending_epoch, None);
        assert_eq!(imp_pcs.pending_msg, None);
        assert_eq!(imp_pcs.pending_queued, None);
        assert_eq!(imp_pcs.pending_sent_at, None);
        assert_eq!(imp_pcs.retry_count, 0);
        assert_eq!(imp_pcs.backoff_until, 0);

        // Crafted v22 backups with invalid conversations.mailboxes (>8,
        // duplicates, or containing admin) are rejected by validate_imported_db.
        let admin_id = NodeId([0x11; 16]);
        let bad_lists = [
            (1..=9u8).map(|i| NodeId([i; 16])).collect::<Vec<_>>(),
            vec![NodeId([0x22; 16]), NodeId([0x22; 16])],
            vec![admin_id],
        ];
        for (idx, bad_mbs) in bad_lists.into_iter().enumerate() {
            let bad_path = dir.path().join(format!("bad_mb_{idx}.db"));
            std::fs::copy(&snapshot, &bad_path)?;
            let bad_conn = Connection::open(&bad_path)?;
            put_conversation(
                &bad_conn,
                &Conversation {
                    tag: GroupTag([0xA0 + idx as u8; 16]),
                    name: "crafted".into(),
                    nonce: 1,
                    admin: admin_id,
                    roots: vec![admin_id],
                    mailboxes: bad_mbs,
                    closed: false,
                    out_of_sync: false,
                    joined_epoch: 0,
                    meta_version: 0,
                    avatar: GroupAvatar::None,
                    mailboxes_version: 0,
                    replaces_tag: None,
                    superseded_by: None,
                    rehomed_at: None,
                    group_type: GroupType::Classic,
                },
            )?;
            drop(bad_conn);
            assert!(
                Chat::<NodeKey>::validate_imported_db(&bad_path, SCHEMA).is_err(),
                "case {idx} must be rejected by validate_imported_db"
            );
        }
        Ok(())
    }

    #[cfg(feature = "backup")]
    #[test]
    fn v20_backup_imports_cleanly_into_v22() -> Result<()> {
        use crate::chat::Chat;
        use ::identity::NodeKey;

        let dir = tempfile::tempdir()?;
        let chat = Chat::open(dir.path(), NodeKey::from_secret([0x44; 32]))?;
        chat.conn.execute(
            "INSERT INTO conversations
               (tag, name, nonce, admin, roots, mailboxes, closed, out_of_sync, joined_epoch,
                last_pcs_at)
             VALUES (zeroblob(16), 'v20-backup', 1, X'11111111111111111111111111111111',
                zeroblob(16), zeroblob(0), 0, 0, 0, 123)",
            [],
        )?;
        let snapshot = dir.path().join("v20.db");
        assert_eq!(chat.export_sanitized_db(&snapshot)?, SCHEMA);

        // Downgrade exported snapshot to schema 20 (no `pcs_pending_queued` or
        // `mailboxes_version`/`group_mailboxes`) and plant dirty ephemeral PCS
        // fields to exercise `validate_imported_conn`'s v20 branch + `open`
        // migrating 20 → 22.
        {
            let v20 = Connection::open(&snapshot)?;
            v20.execute_batch(
                "DROP TABLE group_mailboxes;
                 ALTER TABLE conversations DROP COLUMN mailboxes_version;
                 ALTER TABLE conversations DROP COLUMN pcs_pending_queued;
                 UPDATE conversations
                 SET msgs_since_pcs = 5, pcs_pending_epoch = 2,
                     pcs_pending_msg = X'AA', pcs_pending_sent_at = 100,
                     pcs_retry_count = 1, pcs_backoff_until = 500
                 WHERE tag = zeroblob(16);
                 UPDATE meta SET v = '20' WHERE k = 'schema';",
            )?;
        }

        Chat::<NodeKey>::validate_imported_db(&snapshot, 20)?;
        let migrated = open(&snapshot)?;
        let version: String =
            migrated.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let st = pcs_state(&migrated, GroupTag([0; 16]))?.expect("conv kept");
        assert_eq!(st.last_pcs_at, 123);
        assert_eq!(st.msgs_since_pcs, 0);
        assert_eq!(st.pending_epoch, None);
        assert_eq!(st.pending_msg, None);
        assert_eq!(st.pending_queued, None);
        assert_eq!(st.pending_sent_at, None);
        assert_eq!(st.retry_count, 0);
        assert_eq!(st.backoff_until, 0);
        Ok(())
    }

    /// A restored backup supplies the schema (spec/vault.md §6).
    #[test]
    fn the_live_connection_does_not_trust_its_schema() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let conn = open(&dir.path().join("chat.db"))?;
        let trusted: i64 = conn.query_row("PRAGMA trusted_schema", [], |r| r.get(0))?;
        assert_eq!(trusted, 0);
        Ok(())
    }

    #[test]
    fn v23_daemon_fixture_preserves_sequenced_sends_and_confirmed_mailboxes() -> Result<()> {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat-23");
        for (peer, sends, confirmed) in [("alice", 2, 1), ("bob", 1, 0), ("dave", 0, 0)] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("chat.db");
            {
                let old = Connection::open(&path)?;
                old.execute_batch(&std::fs::read_to_string(
                    fixture.join(peer).join("chat.sql"),
                )?)?;
                let version: String =
                    old.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
                assert_eq!(version, "23");
            }
            let upgraded = open(&path)?;
            let count = |sql| upgraded.query_row(sql, [], |r| r.get::<_, usize>(0));
            assert_eq!(
                count("SELECT count(*) FROM outgoing WHERE net_seq > 0")?,
                sends,
                "{peer}"
            );
            assert_eq!(
                count("SELECT count(*) FROM group_mailboxes WHERE confirmed = 1 AND version = 1")?,
                confirmed,
                "{peer}"
            );
            assert_eq!(count("SELECT count(*) FROM actions")?, 0, "{peer}");
        }
        Ok(())
    }

    /// Groups and move notices from before group types are classic, and a
    /// real daemon's group still opens.
    #[test]
    fn v24_daemon_fixture_upgrades_to_classic_groups() -> Result<()> {
        use crate::chat::Chat;
        use ::identity::NodeKey;

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat-24");
        for peer in ["alice", "bob"] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("chat.db");
            let old = Connection::open(&path)?;
            old.execute_batch(&std::fs::read_to_string(
                fixture.join(peer).join("chat.sql"),
            )?)?;
            old.execute_batch(
                "INSERT INTO migrations
                 SELECT tag, zeroblob(16), admin, zeroblob(16), 1, admin, 7, 0 FROM conversations;",
            )?;
            drop(old);
            let key: [u8; 32] = std::fs::read(fixture.join(peer).join("node.key"))?
                .try_into()
                .unwrap();
            let chat = Chat::open(dir.path(), NodeKey::from_secret(key))?;
            let [conv] = &chat.status()?[..] else {
                panic!("{peer}: one conversation");
            };
            assert_eq!(conv.group_type, GroupType::Classic, "{peer}");
            assert!(conv.roster.len() >= 2, "{peer}: {:?}", conv.roster);
            let [notice] = &conv.pending_migrations[..] else {
                panic!("{peer}: one notice");
            };
            assert_eq!(
                (notice.group_type, notice.received_at),
                (GroupType::Classic, 7)
            );
        }
        Ok(())
    }

    /// A real daemon's waiting request and post-quantum group survive.
    #[test]
    fn v25_daemon_fixture_keeps_its_waiting_join() -> Result<()> {
        use crate::chat::Chat;
        use ::identity::NodeKey;

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat-25/bob");
        let dir = tempfile::tempdir()?;
        let old = Connection::open(dir.path().join("chat.db"))?;
        old.execute_batch(&std::fs::read_to_string(fixture.join("chat.sql"))?)?;
        let version: String =
            old.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, "25");
        drop(old);
        let key: [u8; 32] = std::fs::read(fixture.join("node.key"))?.try_into().unwrap();
        let chat = Chat::open(dir.path(), NodeKey::from_secret(key))?;
        let [conv] = &chat.status()?[..] else {
            panic!("one conversation");
        };
        assert_eq!(
            (conv.group_type, conv.roster.len()),
            (GroupType::PostQuantum, 2)
        );
        let [join] = &chat.waiting_joins()?[..] else {
            panic!("one waiting join");
        };
        assert!(!join.group_full);
        assert_ne!(join.tag, conv.tag);
        assert_eq!(join.admin, conv.admin);
        Ok(())
    }

    #[test]
    fn v22_upgrades_to_v23_with_added_after_seq_and_net_seq_default_zero() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        {
            let conn = open(&path)?;
            conn.execute(
                "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed)
                 VALUES (?1, ?2, 1, 0, 0)",
                params![&[0x11u8; 16][..], &[0x22u8; 16][..]],
            )?;
            conn.execute(
                "INSERT INTO outgoing (tag, msg_id, attempts, op_id, state)
                 VALUES (?1, ?2, 1, ?3, 'pending')",
                params![&[0x11u8; 16][..], &[0x33u8; 8][..], &[0x44u8; 16][..]],
            )?;
            conn.execute_batch(
                "ALTER TABLE group_mailboxes DROP COLUMN added_after_seq;
                 ALTER TABLE outgoing DROP COLUMN net_seq;
                 UPDATE meta SET v = '22' WHERE k = 'schema';",
            )?;
        }
        let upgraded = open(&path)?;
        let version: String =
            upgraded.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let added_seq: i64 = upgraded.query_row(
            "SELECT added_after_seq FROM group_mailboxes WHERE tag = ?1 AND node = ?2",
            params![&[0x11u8; 16][..], &[0x22u8; 16][..]],
            |r| r.get(0),
        )?;
        assert_eq!(added_seq, 0);
        let net_seq: i64 = upgraded.query_row(
            "SELECT net_seq FROM outgoing WHERE tag = ?1 AND msg_id = ?2",
            params![&[0x11u8; 16][..], &[0x33u8; 8][..]],
            |r| r.get(0),
        )?;
        assert_eq!(net_seq, 0);
        Ok(())
    }

    #[test]
    fn v26_upgrades_to_v27_with_refused_full_default_zero() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        let tag = GroupTag([0x11u8; 16]);
        let mb = NodeId([0x22u8; 16]);
        {
            let conn = open(&path)?;
            conn.execute(
                "INSERT INTO group_mailboxes (tag, node, version, removed, confirmed)
                 VALUES (?1, ?2, 1, 1, 0)",
                params![&tag.0[..], &mb.0[..]],
            )?;
            conn.execute_batch(
                "ALTER TABLE group_mailboxes DROP COLUMN refused_full;
                 UPDATE meta SET v = '26' WHERE k = 'schema';",
            )?;
        }
        let upgraded = open(&path)?;
        let version: String =
            upgraded.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        let refused_full: i64 = upgraded.query_row(
            "SELECT refused_full FROM group_mailboxes WHERE tag = ?1 AND node = ?2",
            params![&tag.0[..], &mb.0[..]],
            |r| r.get(0),
        )?;
        assert_eq!(refused_full, 0);
        assert!(full_refused_mailboxes(&upgraded, tag)?.is_empty());

        // Marking removed with refused_full = true surfaces it until dismissed or re-added.
        mark_mailbox_removed(&upgraded, tag, mb, true)?;
        assert_eq!(full_refused_mailboxes(&upgraded, tag)?, vec![mb]);
        assert_eq!(clear_mailbox_full_notices(&upgraded, tag)?, 1);
        assert!(full_refused_mailboxes(&upgraded, tag)?.is_empty());

        mark_mailbox_removed(&upgraded, tag, mb, true)?;
        assert_eq!(full_refused_mailboxes(&upgraded, tag)?, vec![mb]);
        upsert_active_mailbox(&upgraded, tag, mb, 2)?;
        assert!(full_refused_mailboxes(&upgraded, tag)?.is_empty());
        Ok(())
    }

    #[test]
    fn v27_upgrades_to_v28_with_reactions_table() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("chat.db");
        let tag = GroupTag([0x33u8; 16]);
        let src = NodeId([0x44u8; 16]);
        let msg_id = [0x55u8; 8];
        {
            let conn = open(&path)?;
            conn.execute_batch(
                "DROP TABLE reactions;
                 UPDATE meta SET v = '27' WHERE k = 'schema';",
            )?;
        }
        let upgraded = open(&path)?;
        let version: String =
            upgraded.query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))?;
        assert_eq!(version, SCHEMA.to_string());
        assert!(put_reaction(
            &upgraded,
            tag,
            src,
            msg_id,
            src,
            1,
            "👍",
            1_700_000_000
        )?);
        let map = reactions_for_tag(&upgraded, tag)?;
        assert_eq!(map[&(src, msg_id)][0].emoji, "👍");
        Ok(())
    }
}
