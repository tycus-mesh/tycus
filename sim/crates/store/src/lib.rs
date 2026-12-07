//! Untrusted ciphertext store.
//!
//! Holds serialized MLS messages plus routing metadata (group, epoch, kind,
//! sender, recipient, replica site). It has no keys and never sees plaintext.

use std::path::Path;

use bench_core::{MessageKind, Result};
use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug)]
pub struct Envelope {
    pub seq: i64,
    pub group: Vec<u8>,
    /// Epoch the message was created in (a commit moves epoch -> epoch + 1).
    pub epoch: u64,
    pub kind: MessageKind,
    pub sender: String,
    /// `Some` for messages addressed to one client (Welcome, out-of-band tree).
    pub recipient: Option<String>,
    /// Replica the message was first written to. Used to model partitions.
    pub site: u32,
    pub bytes: Vec<u8>,
}

/// Fields supplied when appending; `seq` is assigned by the store.
#[derive(Clone, Debug)]
pub struct NewEnvelope<'a> {
    pub group: &'a [u8],
    pub epoch: u64,
    pub kind: MessageKind,
    pub sender: &'a str,
    pub recipient: Option<&'a str>,
    pub site: u32,
    pub bytes: &'a [u8],
}

pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS envelopes (
                seq       INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id  BLOB    NOT NULL,
                epoch     INTEGER NOT NULL,
                kind      TEXT    NOT NULL,
                sender    TEXT    NOT NULL,
                recipient TEXT,
                site      INTEGER NOT NULL,
                bytes     BLOB    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS envelopes_group ON envelopes(group_id, seq);
            CREATE TABLE IF NOT EXISTS key_packages (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                owner    TEXT    NOT NULL,
                bytes    BLOB    NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn append(&self, e: &NewEnvelope<'_>) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO envelopes (group_id, epoch, kind, sender, recipient, site, bytes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                e.group,
                i64::try_from(e.epoch)?,
                e.kind.as_str(),
                e.sender,
                e.recipient,
                e.site,
                e.bytes
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// All envelopes for `group` written to any of `sites`, in sequence order.
    pub fn envelopes(&self, group: &[u8], sites: &[u32]) -> Result<Vec<Envelope>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT seq, group_id, epoch, kind, sender, recipient, site, bytes
             FROM envelopes WHERE group_id = ?1 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![group], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, u32>(6)?,
                r.get::<_, Vec<u8>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, group, epoch, kind, sender, recipient, site, bytes) = row?;
            if !sites.contains(&site) {
                continue;
            }
            out.push(Envelope {
                seq,
                group,
                epoch: u64::try_from(epoch)?,
                kind: MessageKind::parse(&kind)?,
                sender,
                recipient,
                site,
                bytes,
            });
        }
        Ok(out)
    }

    pub fn put_key_package(&self, owner: &str, bytes: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO key_packages (owner, bytes) VALUES (?1, ?2)",
            params![owner, bytes],
        )?;
        Ok(())
    }

    /// Hand out one unused KeyPackage for `owner` and mark it consumed.
    pub fn take_key_package(&self, owner: &str) -> Result<Option<Vec<u8>>> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT id, bytes FROM key_packages
                 WHERE owner = ?1 AND consumed = 0 ORDER BY id LIMIT 1",
                params![owner],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((id, bytes)) = row else {
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE key_packages SET consumed = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(site: u32, bytes: &'a [u8]) -> NewEnvelope<'a> {
        NewEnvelope {
            group: b"g0000000",
            epoch: 1,
            kind: MessageKind::Application,
            sender: "alice",
            recipient: None,
            site,
            bytes,
        }
    }

    #[test]
    fn append_and_filter_by_site() {
        let s = Store::in_memory().unwrap();
        let a = s.append(&env(0, b"one")).unwrap();
        let b = s.append(&env(1, b"two")).unwrap();
        assert!(b > a);
        let site0 = s.envelopes(b"g0000000", &[0]).unwrap();
        assert_eq!(site0.len(), 1);
        assert_eq!(site0[0].bytes, b"one");
        assert_eq!(s.envelopes(b"g0000000", &[0, 1]).unwrap().len(), 2);
        assert!(s.envelopes(b"other000", &[0, 1]).unwrap().is_empty());
    }

    #[test]
    fn key_packages_are_single_use() {
        let s = Store::in_memory().unwrap();
        s.put_key_package("bob", b"kp1").unwrap();
        assert_eq!(
            s.take_key_package("bob").unwrap().as_deref(),
            Some(&b"kp1"[..])
        );
        assert_eq!(s.take_key_package("bob").unwrap(), None);
    }

    #[test]
    fn file_backed_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.db");
        Store::open(&path).unwrap().append(&env(0, b"x")).unwrap();
        assert_eq!(
            Store::open(&path)
                .unwrap()
                .envelopes(b"g0000000", &[0])
                .unwrap()
                .len(),
            1
        );
    }
}
