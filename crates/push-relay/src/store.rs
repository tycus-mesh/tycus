//! SQLite registration store for `tycus-push`.
//!
//! Stores only opaque capability identifiers, `SHA-256(auth_token)`, the APNs
//! device token, sandbox flag, and timestamps (`created_at`, `last_used_at`).

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _, params};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

/// Registrations idle for longer than 30 days are swept automatically.
pub const IDLE_TTL_SECS: i64 = 30 * 24 * 60 * 60;

/// Stored device registration row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub push_id: String,
    pub token_hash: [u8; 32],
    pub apns_token: String,
    pub sandbox: bool,
    pub created_at: i64,
    pub last_used_at: i64,
}

impl Registration {
    /// Constant-time verification of a caller-supplied bearer `auth_token`.
    pub fn verify_token(&self, auth_token: &str) -> bool {
        let digest = hash_auth_token(auth_token);
        bool::from(digest.ct_eq(&self.token_hash))
    }
}

/// Compute `SHA-256(auth_token)` over the token's UTF-8 bytes.
pub fn hash_auth_token(auth_token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(auth_token.as_bytes());
    hasher.finalize().into()
}

/// Thread-safe SQLite store backing push registrations.
pub struct PushStore {
    conn: Mutex<Connection>,
}

impl PushStore {
    /// Open or create the SQLite database at `path` with `0600` permissions (Unix),
    /// WAL mode, `busy_timeout = 5000`, `secure_delete = ON`, and `synchronous = FULL`.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("create database parent directory {}", parent.display())
            })?;
        }

        ensure_private_file(path)?;

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open SQLite database {}", path.display()))?;

        configure_and_migrate(&conn)?;
        tighten_permissions(path)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Open an in-memory SQLite store (primarily for unit tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("open in-memory SQLite database")?;
        configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Insert a fresh registration and remove any prior row with the same
    /// `(apns_token, sandbox)` in a single transaction.
    pub fn register(
        &self,
        push_id: &str,
        token_hash: &[u8; 32],
        apns_token: &str,
        sandbox: bool,
        now_secs: i64,
    ) -> Result<()> {
        let mut conn = self.conn.lock().expect("push store mutex poisoned");
        let tx = conn.transaction().context("begin register transaction")?;
        tx.execute(
            "DELETE FROM registrations WHERE apns_token = ?1 AND sandbox = ?2",
            params![apns_token, i64::from(sandbox)],
        )
        .context("deduplicate prior apns_token registration")?;
        tx.execute(
            "INSERT INTO registrations \
             (push_id, token_hash, apns_token, sandbox, created_at, last_used_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                push_id,
                token_hash.as_slice(),
                apns_token,
                i64::from(sandbox),
                now_secs,
                now_secs,
            ],
        )
        .context("insert registration")?;
        tx.commit().context("commit register transaction")?;
        Ok(())
    }

    /// Look up a registration by `push_id`.
    pub fn get(&self, push_id: &str) -> Result<Option<Registration>> {
        let conn = self.conn.lock().expect("push store mutex poisoned");
        let row = conn
            .query_row(
                "SELECT push_id, token_hash, apns_token, sandbox, created_at, last_used_at \
                 FROM registrations WHERE push_id = ?1",
                params![push_id],
                |r| {
                    let hash_vec: Vec<u8> = r.get(1)?;
                    let sandbox_int: i64 = r.get(3)?;
                    Ok((
                        r.get::<_, String>(0)?,
                        hash_vec,
                        r.get::<_, String>(2)?,
                        sandbox_int != 0,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()
            .context("query registration by push_id")?;

        match row {
            Some((push_id, hash_vec, apns_token, sandbox, created_at, last_used_at)) => {
                ensure!(
                    hash_vec.len() == 32,
                    "corrupt token_hash length {} for push_id",
                    hash_vec.len()
                );
                let mut token_hash = [0u8; 32];
                token_hash.copy_from_slice(&hash_vec);
                Ok(Some(Registration {
                    push_id,
                    token_hash,
                    apns_token,
                    sandbox,
                    created_at,
                    last_used_at,
                }))
            }
            None => Ok(None),
        }
    }

    /// Update `last_used_at` for an existing `push_id`.
    pub fn touch_last_used(&self, push_id: &str, now_secs: i64) -> Result<bool> {
        let conn = self.conn.lock().expect("push store mutex poisoned");
        let rows = conn
            .execute(
                "UPDATE registrations SET last_used_at = ?2 WHERE push_id = ?1",
                params![push_id, now_secs],
            )
            .context("update last_used_at")?;
        Ok(rows > 0)
    }

    /// Delete a registration by `push_id`. Returns `true` if a row was deleted.
    pub fn delete(&self, push_id: &str) -> Result<bool> {
        let conn = self.conn.lock().expect("push store mutex poisoned");
        let rows = conn
            .execute(
                "DELETE FROM registrations WHERE push_id = ?1",
                params![push_id],
            )
            .context("delete registration")?;
        Ok(rows > 0)
    }

    /// Delete all registrations with `last_used_at < cutoff_secs`.
    /// Returns the number of deleted rows.
    pub fn sweep_idle(&self, cutoff_secs: i64) -> Result<usize> {
        let conn = self.conn.lock().expect("push store mutex poisoned");
        let rows = conn
            .execute(
                "DELETE FROM registrations WHERE last_used_at < ?1",
                params![cutoff_secs],
            )
            .context("sweep idle registrations")?;
        Ok(rows)
    }

    /// Count active registrations (primarily for tests and diagnostics).
    pub fn count(&self) -> Result<usize> {
        let conn = self.conn.lock().expect("push store mutex poisoned");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM registrations", [], |r| r.get(0))
            .context("count registrations")?;
        Ok(usize::try_from(count).unwrap_or(0))
    }
}

fn configure_and_migrate(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA secure_delete = ON;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS registrations (
             push_id      TEXT PRIMARY KEY,
             token_hash   BLOB NOT NULL,
             apns_token   TEXT NOT NULL,
             sandbox      INTEGER NOT NULL,
             created_at   INTEGER NOT NULL,
             last_used_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_registrations_last_used
             ON registrations(last_used_at);
         CREATE INDEX IF NOT EXISTS idx_registrations_apns_token
             ON registrations(apns_token, sandbox);",
    )
    .context("initialize SQLite pragmas and schema")?;
    Ok(())
}

/// Pre-create the database file with `0600` permissions on Unix if it does not yet exist.
#[cfg(unix)]
fn ensure_private_file(path: &Path) -> Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt as _;

    if !path.exists() {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("create database file {}", path.display()))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) -> Result<()> {
    Ok(())
}

/// Tighten permissions on the database file (and its WAL/SHM sidecars if present) to `0600`.
#[cfg(unix)]
fn tighten_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, mode.clone())
        .with_context(|| format!("set 0600 permissions on {}", path.display()))?;

    let base = path.as_os_str();
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = base.to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if sidecar_path.exists() {
            let _ = std::fs::set_permissions(sidecar_path, mode.clone());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_lookup_verify_dedup_and_delete() {
        let store = PushStore::open_in_memory().unwrap();
        let token = "aa".repeat(32);
        let h1 = hash_auth_token("secret-one");
        store
            .register("01".repeat(16).as_str(), &h1, &token, false, 1000)
            .unwrap();

        let reg = store.get(&"01".repeat(16)).unwrap().expect("row exists");
        assert!(reg.verify_token("secret-one"));
        assert!(!reg.verify_token("secret-two"));
        assert_eq!(reg.apns_token, token);
        assert!(!reg.sandbox);
        assert_eq!(reg.created_at, 1000);
        assert_eq!(reg.last_used_at, 1000);

        // Re-registering same (apns_token, sandbox) removes prior push_id.
        let h2 = hash_auth_token("secret-two");
        store
            .register("02".repeat(16).as_str(), &h2, &token, false, 1100)
            .unwrap();
        assert!(store.get(&"01".repeat(16)).unwrap().is_none());
        assert!(store.get(&"02".repeat(16)).unwrap().is_some());
        assert_eq!(store.count().unwrap(), 1);

        // Same apns_token with sandbox=true is a distinct environment and kept alongside.
        let h3 = hash_auth_token("secret-three");
        store
            .register("03".repeat(16).as_str(), &h3, &token, true, 1200)
            .unwrap();
        assert_eq!(store.count().unwrap(), 2);

        // Touch updates last_used_at.
        assert!(store.touch_last_used(&"02".repeat(16), 2000).unwrap());
        assert_eq!(
            store.get(&"02".repeat(16)).unwrap().unwrap().last_used_at,
            2000
        );

        // Delete removes row and is idempotent.
        assert!(store.delete(&"02".repeat(16)).unwrap());
        assert!(!store.delete(&"02".repeat(16)).unwrap());
        assert_eq!(store.count().unwrap(), 1);
    }

    #[test]
    fn sweep_removes_only_rows_idle_past_30_days() {
        let store = PushStore::open_in_memory().unwrap();
        let now = 10_000_000i64;
        let cutoff = now - IDLE_TTL_SECS;

        store
            .register(
                &"a1".repeat(16),
                &hash_auth_token("t1"),
                &"11".repeat(32),
                false,
                cutoff - 1,
            )
            .unwrap();
        store
            .register(
                &"a2".repeat(16),
                &hash_auth_token("t2"),
                &"22".repeat(32),
                false,
                cutoff,
            )
            .unwrap();
        store
            .register(
                &"a3".repeat(16),
                &hash_auth_token("t3"),
                &"33".repeat(32),
                false,
                cutoff + 500,
            )
            .unwrap();

        let swept = store.sweep_idle(cutoff).unwrap();
        assert_eq!(swept, 1);
        assert!(store.get(&"a1".repeat(16)).unwrap().is_none());
        assert!(store.get(&"a2".repeat(16)).unwrap().is_some());
        assert!(store.get(&"a3".repeat(16)).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn file_permissions_are_0600() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("sub").join("push.db");
        let _store = PushStore::open(&db_path).unwrap();
        let mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
