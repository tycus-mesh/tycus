//! Real network node: QUIC links admitted by credentials, a durable hop
//! protocol, and a SQLite store with a transactional outbox.

pub mod admin;
pub mod app;
#[cfg(feature = "backup")]
pub mod backup;
#[cfg(feature = "blobs")]
pub mod blob;
#[cfg(feature = "chat")]
pub mod chat;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod daemon;
pub mod failpoint;
pub mod hop;
pub mod invite;
pub mod iostat;
pub mod migrate;
pub mod persist;
#[cfg(feature = "push")]
pub mod push;
pub mod quic;
pub mod store;
#[cfg(feature = "at-rest")]
pub mod vault;

#[cfg(all(test, feature = "at-rest"))]
mod sqlcipher_smoke_tests {
    use std::ffi::c_int;
    use std::path::Path;

    use rusqlite::{Connection, OpenFlags, ffi};
    use zeroize::Zeroizing;

    fn apply_raw_key(conn: &Connection, key: &[u8; 32]) {
        let mut hex = Zeroizing::new(String::with_capacity(67));
        hex.push_str("x'");
        hex.push_str(&data_encoding::HEXLOWER.encode(key));
        hex.push('\'');
        // SAFETY: `conn.handle()` is a live `sqlite3*`, `c"main"` is NUL-terminated,
        // and `hex` stays live for the duration of the FFI call.
        let rc = unsafe {
            ffi::sqlite3_key_v2(
                conn.handle(),
                c"main".as_ptr(),
                hex.as_ptr().cast(),
                hex.len() as c_int,
            )
        };
        assert_eq!(rc, ffi::SQLITE_OK, "sqlite3_key_v2 failed with rc={rc}");
    }

    fn configure_cipher(conn: &Connection, key: &[u8; 32]) {
        apply_raw_key(conn, key);
        conn.pragma_update(None, "cipher_compatibility", 4).unwrap();
        conn.pragma_update(None, "cipher_page_size", 4096).unwrap();
        conn.pragma_update(None, "cipher_plaintext_header_size", 0)
            .unwrap();
        conn.pragma_update(None, "cipher_memory_security", "ON")
            .unwrap();
        conn.pragma_update(None, "temp_store", "MEMORY").unwrap();
    }

    #[test]
    fn sqlcipher_raw_key_encrypts_wal_exports_and_backs_up() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("enc.db");
        let export_path = dir.path().join("plain.db");
        let backup_enc_path = dir.path().join("enc2.db");
        let secret = b"super-secret-tycus-plaintext";

        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let wrong_key = [0xffu8; 32];

        // 1. Open via custom `msgstat` VFS + EXCLUSIVE locking + WAL hook + sqlite3_key_v2.
        crate::iostat::register().unwrap();
        {
            let conn = Connection::open_with_flags_and_vfs(
                &db_path,
                OpenFlags::default(),
                crate::iostat::VFS,
            )
            .unwrap();
            let ver: String = conn
                .pragma_query_value(None, "cipher_version", |r| r.get(0))
                .expect("SQLCipher must report cipher_version");
            assert!(ver.starts_with("4."), "expected SQLCipher 4.x, got {ver:?}");
            configure_cipher(&conn, &key1);
            let plain_hdr: String = conn
                .pragma_query_value(None, "cipher_plaintext_header_size", |r| r.get(0))
                .unwrap();
            assert_eq!(plain_hdr, "0");
            conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
                .unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.pragma_update(None, "synchronous", "FULL").unwrap();
            conn.pragma_update(None, "secure_delete", "ON").unwrap();
            let io = crate::iostat::stats_for(Path::new(conn.path().unwrap()));
            // SAFETY: `io` outlives `conn` in this block.
            unsafe { crate::iostat::install_wal_hook(&conn, &io) };
            conn.execute_batch(
                "CREATE TABLE secrets (seq INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT UNIQUE, v TEXT NOT NULL);
                 INSERT INTO secrets (k, v) VALUES ('msg', 'super-secret-tycus-plaintext');",
            )
            .unwrap();

            // Live `-wal` file before close must not contain plaintext.
            let wal_path = dir.path().join("enc.db-wal");
            assert!(wal_path.exists(), "expected live WAL file");
            let wal_raw = std::fs::read(&wal_path).unwrap();
            assert!(
                !wal_raw.windows(secret.len()).any(|w| w == secret),
                "live WAL must not contain plaintext payload"
            );

            // Online backup from encrypted DB (key1) to encrypted DB (key2) must succeed.
            let mut dst = Connection::open(&backup_enc_path).unwrap();
            configure_cipher(&dst, &key2);
            {
                let b = rusqlite::backup::Backup::new(&conn, &mut dst).unwrap();
                b.run_to_completion(128, std::time::Duration::ZERO, None)
                    .unwrap();
            }
            drop(conn);
            drop(io);
        }

        // Main DB on disk must not start with SQLite's plaintext header or contain plaintext.
        let raw = std::fs::read(&db_path).unwrap();
        assert!(
            !raw.starts_with(b"SQLite format 3\0"),
            "encrypted db must not have plaintext SQLite header"
        );
        assert!(
            !raw.windows(secret.len()).any(|w| w == secret),
            "encrypted db must not contain plaintext payload"
        );

        // Backup DB opens under key2 and contains the row.
        {
            let conn = Connection::open(&backup_enc_path).unwrap();
            configure_cipher(&conn, &key2);
            let val: String = conn
                .query_row("SELECT v FROM secrets WHERE k = 'msg'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(val.as_bytes(), secret);
        }

        // Wrong key must fail fast.
        {
            let conn = Connection::open(&db_path).unwrap();
            configure_cipher(&conn, &wrong_key);
            assert!(
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .is_err(),
                "wrong key must fail validation"
            );
        }

        // Right key reads back and sqlcipher_export produces a readable plaintext DB.
        {
            let conn = Connection::open(&db_path).unwrap();
            configure_cipher(&conn, &key1);
            let val: String = conn
                .query_row("SELECT v FROM secrets WHERE k = 'msg'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(val.as_bytes(), secret);

            conn.execute(
                "ATTACH DATABASE ?1 AS plaintext KEY ''",
                rusqlite::params![export_path.to_str().unwrap()],
            )
            .unwrap();
            conn.query_row("SELECT sqlcipher_export('plaintext')", [], |_| Ok(()))
                .unwrap();
            conn.execute("DETACH DATABASE plaintext", []).unwrap();
        }

        let plain = Connection::open(&export_path).unwrap();
        let val: String = plain
            .query_row("SELECT v FROM secrets WHERE k = 'msg'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val.as_bytes(), secret);
    }

    #[test]
    fn sqlcipher_migrates_plaintext_512b_wal_to_encrypted_4096b() {
        let dir = tempfile::tempdir().unwrap();
        let plain_path = dir.path().join("legacy_node.db");
        let enc_path = dir.path().join("migrated_node.db");
        let key = [0x33u8; 32];
        let key_hex = data_encoding::HEXLOWER.encode(&key);

        // Create legacy unencrypted 512 B page WAL database (matching Store::PAGE_SIZE).
        {
            let conn = Connection::open(&plain_path).unwrap();
            conn.pragma_update(None, "page_size", 512).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute_batch(
                "CREATE TABLE history (seq INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);
                 INSERT INTO history (body) VALUES ('migrated-message-payload');",
            )
            .unwrap();
            // Checkpoint WAL before migration, then export to 4096 B SQLCipher DB.
            conn.pragma_update(None, "wal_checkpoint", "TRUNCATE")
                .unwrap();
            conn.execute(
                &format!("ATTACH DATABASE ?1 AS enc KEY \"x'{key_hex}'\""),
                rusqlite::params![enc_path.to_str().unwrap()],
            )
            .unwrap();
            conn.pragma_update(Some("enc"), "cipher_page_size", 4096)
                .unwrap();
            conn.query_row("SELECT sqlcipher_export('enc')", [], |_| Ok(()))
                .unwrap();
            conn.execute("DETACH DATABASE enc", []).unwrap();
        }

        // Verify migrated DB opens under key with 4096 B pages, passes integrity_check,
        // and deduplicating sqlite_sequence works cleanly.
        let conn = Connection::open(&enc_path).unwrap();
        configure_cipher(&conn, &key);
        conn.execute_batch(
            "CREATE TEMP TABLE seq_dedup AS SELECT name, MAX(seq) AS seq FROM sqlite_sequence GROUP BY name;
             DELETE FROM sqlite_sequence;
             INSERT INTO sqlite_sequence (name, seq) SELECT name, seq FROM seq_dedup;
             DROP TABLE seq_dedup;",
        )
        .unwrap();
        let integrity: String = conn
            .pragma_query_value(None, "integrity_check", |r| r.get(0))
            .unwrap();
        assert_eq!(integrity, "ok");
        let page_size: String = conn
            .pragma_query_value(None, "cipher_page_size", |r| r.get(0))
            .unwrap();
        assert_eq!(page_size, "4096");
        let seq_rows: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_sequence WHERE name = 'history'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(seq_rows, 1);
        let body: String = conn
            .query_row("SELECT body FROM history WHERE seq = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(body, "migrated-message-payload");
    }
}
