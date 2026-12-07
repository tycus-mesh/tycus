//! End-to-end tests for encrypted local vaults, SQLCipher `node.db` & `chat.db`,
//! Cold Lock stop/restart, zero-plaintext on-disk audit, and `.tycus` backup
//! cross-mode portability (spec/vault.md, spec/backup.md).

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use identity::NodeKey;
use node::backup::{self, ImportOptions, KdfParams};
use node::chat::Chat;
use node::config::{CONFIG_VERSION, NodeConfig};
use node::daemon::{self, Paths, VaultCreds};
use node::store::Store;
use node::vault::{
    LockPolicy, MasterKey, PasscodeKind, SLOT_DEVICE, VaultKdfParams, VaultKeys, VaultMeta,
    create_passcode_vault, device_alias, file_key_store, generate_vault_id, wrap_os_slot,
};

fn create_test_file_vault(root: &Path) -> (VaultMeta, MasterKey, VaultKeys) {
    let vid = generate_vault_id();
    let alias = device_alias(&vid);
    let kek = file_key_store::create(root, &alias).unwrap();
    let mk = MasterKey::generate();
    let slot = wrap_os_slot(&vid, &mk, SLOT_DEVICE, alias, Vec::new(), &kek).unwrap();
    let meta = VaultMeta::new(vid, &mk, LockPolicy::device_only(), vec![slot]).unwrap();
    let keys = mk.derive(vid);
    (meta, mk, keys)
}

/// `node::clock` is process-global, so tests that spawn embedded daemons in the
/// same test binary serialize around this lock.
static DAEMON_LOCK: Mutex<()> = Mutex::new(());

fn write_phone_conf(dir: &Path, name: &str) -> NodeConfig {
    daemon::create_data_dir(dir).unwrap();
    let text = format!(
        "version {CONFIG_VERSION}\nname {name}\ninterface quic0 quic [::]:0\nunicast_receiver chat\n"
    );
    fs::write(dir.join("node.conf"), &text).unwrap();
    NodeConfig::parse(&text).unwrap()
}

fn assert_no_plaintext_on_disk(dir: &Path, needles: &[&[u8]]) {
    for file in [
        "node.key",
        "node.db",
        "node.db-wal",
        "chat.db",
        "chat.db-wal",
    ] {
        let p = dir.join(file);
        if !p.exists() {
            continue;
        }
        let raw = fs::read(&p).unwrap();
        if file == "node.db" || file == "chat.db" {
            assert!(
                !raw.starts_with(b"SQLite format 3\0"),
                "{file} must not have plaintext SQLite header"
            );
        }
        for needle in needles {
            assert!(
                !raw.windows(needle.len()).any(|w| w == *needle),
                "{file} leaked plaintext bytes on disk"
            );
        }
    }
}

#[test]
fn encrypted_daemon_chat_cold_lock_restart_and_zero_plaintext_audit() {
    let _guard = DAEMON_LOCK.lock().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("node");
    daemon::create_data_dir(&data).unwrap();
    let passcode = "correct-vault-passphrase";
    let display_name = "Alice SecretName";
    let group_name = "TopSecretOpsGroup";
    let msg_text = "Meet at pier 42 at 23:00 sharp";

    let (meta, _mk, keys) = create_passcode_vault(
        passcode,
        PasscodeKind::Passphrase,
        VaultKdfParams::low_mem(),
    )
    .unwrap();
    meta.save(&data).unwrap();
    let cfg = write_phone_conf(&data, "alice-enc");
    let key =
        NodeKey::load_or_create_encrypted(&data.join("node.key"), &keys.identity, &keys.vault_id)
            .unwrap();
    let orig_seed = key.seed();
    let orig_id = key.node_id();

    let tag;
    {
        let embedded = daemon::spawn_with_vault(
            cfg.clone(),
            Paths { data: data.clone() },
            VaultCreds {
                key: NodeKey::from_secret(orig_seed),
                node_db_key: keys.node_db.clone(),
            },
        )
        .unwrap();
        let mut client = embedded.connect("chat").unwrap();
        let mut chat =
            Chat::open_encrypted(&data, NodeKey::from_secret(orig_seed), &keys.chat_db).unwrap();
        chat.seed_name(display_name).unwrap();
        tag = chat.create(group_name, Vec::new(), &mut client).unwrap();
        chat.send(tag, msg_text, &mut client).unwrap();
        chat.sync(&mut client).unwrap();

        let lines = chat.history(tag).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, msg_text);

        // Even while live, `-wal` and DB files must not leak plaintext.
        assert_no_plaintext_on_disk(
            &data,
            &[
                display_name.as_bytes(),
                group_name.as_bytes(),
                msg_text.as_bytes(),
                &orig_seed,
            ],
        );

        // Cold Lock: tear down chat + daemon cleanly.
        drop(chat);
        drop(client);
        embedded.shutdown().unwrap();
    }

    // After Cold Lock, raw files on disk must contain zero plaintext.
    assert_no_plaintext_on_disk(
        &data,
        &[
            display_name.as_bytes(),
            group_name.as_bytes(),
            msg_text.as_bytes(),
            &orig_seed,
        ],
    );

    // Wrong passcode and wrong raw DB keys must be rejected.
    let loaded_meta = VaultMeta::load(&data).unwrap();
    assert!(loaded_meta.unwrap_passcode("wrong-passphrase").is_err());
    let wrong_key = [0xeeu8; 32];
    assert!(Store::open_with_key(&data.join("node.db"), &wrong_key).is_err());
    assert!(
        Chat::open_encrypted(&data, NodeKey::from_secret(orig_seed), &wrong_key).is_err(),
        "wrong chat_db key must fail"
    );

    // Plaintext daemon::spawn and Chat::open must refuse a vaulted directory (M5).
    assert!(daemon::spawn(cfg.clone(), Paths { data: data.clone() }).is_err());
    assert!(Chat::open(&data, NodeKey::from_secret(orig_seed)).is_err());

    // Unlock with passcode and restart node + chat cleanly.
    let (_mk2, keys2) = loaded_meta.unwrap_passcode(passcode).unwrap();
    let unlocked_key =
        NodeKey::load_encrypted(&data.join("node.key"), &keys2.identity, &keys2.vault_id).unwrap();
    assert_eq!(unlocked_key.node_id(), orig_id);

    let embedded2 = daemon::spawn_with_vault(
        cfg,
        Paths { data: data.clone() },
        VaultCreds {
            key: NodeKey::from_secret(unlocked_key.seed()),
            node_db_key: keys2.node_db.clone(),
        },
    )
    .unwrap();
    // EXCLUSIVE locking before first WAL read must never create `node.db-shm` (H1).
    assert!(
        !data.join("node.db-shm").exists(),
        "encrypted node.db must not create -shm file on reopen"
    );
    let mut client2 = embedded2.connect("chat").unwrap();
    let mut chat2 = Chat::open_encrypted(
        &data,
        NodeKey::from_secret(unlocked_key.seed()),
        &keys2.chat_db,
    )
    .unwrap();
    chat2.sync(&mut client2).unwrap();
    assert_eq!(chat2.own_name().unwrap().as_deref(), Some(display_name));
    let convs = chat2.status().unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].name, group_name);
    let lines2 = chat2.history(tag).unwrap();
    assert_eq!(lines2.len(), 1);
    assert_eq!(lines2[0].text, msg_text);

    drop(chat2);
    drop(client2);
    embedded2.shutdown().unwrap();
}

#[test]
fn encrypted_backup_export_and_cross_mode_restore_roundtrip() {
    let _guard = DAEMON_LOCK.lock().unwrap();
    let work = tempfile::tempdir().unwrap();
    let src_dir = work.path().join("src_enc");
    daemon::create_data_dir(&src_dir).unwrap();
    let bak1 = work.path().join("from_enc.tycus");
    let bak2 = work.path().join("from_plain.tycus");
    let dst_enc1 = work.path().join("dst_enc1");
    let dst_plain = work.path().join("dst_plain");
    let dst_enc2 = work.path().join("dst_enc2");

    let secret_msg = "Backup portability secret message 777";
    let group_name = "PortableGroup";
    let display_name = "Bob Portable";

    // 1. Start an encrypted source node with a conversation + message and export live.
    let (src_meta, _mk, src_keys) = create_test_file_vault(work.path());
    src_meta.save(&src_dir).unwrap();
    let cfg = write_phone_conf(&src_dir, "bob-enc");
    let src_key = NodeKey::load_or_create_encrypted(
        &src_dir.join("node.key"),
        &src_keys.identity,
        &src_keys.vault_id,
    )
    .unwrap();
    let orig_seed = src_key.seed();
    let orig_id = src_key.node_id();
    let recovery_code = backup::generate_recovery_code();

    let tag;
    {
        let embedded = daemon::spawn_with_vault(
            cfg,
            Paths {
                data: src_dir.clone(),
            },
            VaultCreds {
                key: NodeKey::from_secret(orig_seed),
                node_db_key: src_keys.node_db.clone(),
            },
        )
        .unwrap();
        let mut client = embedded.connect("chat").unwrap();
        let mut chat =
            Chat::open_encrypted(&src_dir, NodeKey::from_secret(orig_seed), &src_keys.chat_db)
                .unwrap();
        chat.seed_name(display_name).unwrap();
        tag = chat.create(group_name, Vec::new(), &mut client).unwrap();
        chat.send(tag, secret_msg, &mut client).unwrap();
        chat.sync(&mut client).unwrap();

        let summary = backup::export_live(
            &src_dir,
            &src_key,
            &mut client,
            Some(&chat),
            &bak1,
            &recovery_code,
            KdfParams::low_mem(),
        )
        .unwrap();
        assert!(summary.bytes > 0);
        // Temporary sanitized staging files in `src_dir` must be cleaned up (L4).
        for entry in fs::read_dir(&src_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(
                !name.starts_with(".tmp-") && !name.ends_with(".enc.tmp"),
                "unexpected leftover staging file in src_dir: {name}"
            );
        }

        drop(chat);
        drop(client);
        embedded.shutdown().unwrap();
    }

    // 2. Encrypted -> .tycus -> Encrypted (brand-new vault & passcode).
    let (dst_meta1, _mk1, dst_keys1) = create_passcode_vault(
        "new-device-pass",
        PasscodeKind::Passphrase,
        VaultKdfParams::low_mem(),
    )
    .unwrap();
    // Mismatched (meta, keys) must be refused before touching disk (C2).
    let (_, _, wrong_keys) = create_passcode_vault(
        "other-pass-123",
        PasscodeKind::Passphrase,
        VaultKdfParams::low_mem(),
    )
    .unwrap();
    assert!(
        backup::import_dir_encrypted(
            &dst_enc1,
            &bak1,
            &recovery_code,
            ImportOptions::default(),
            &dst_meta1,
            &wrong_keys,
        )
        .is_err()
    );
    assert!(!dst_enc1.exists());

    let imp1 = backup::import_dir_encrypted(
        &dst_enc1,
        &bak1,
        &recovery_code,
        ImportOptions::default(),
        &dst_meta1,
        &dst_keys1,
    )
    .unwrap();
    assert_eq!(imp1.node_id.0, orig_id);
    assert_eq!(imp1.admin_archived, 1);

    assert_no_plaintext_on_disk(
        &dst_enc1,
        &[
            secret_msg.as_bytes(),
            group_name.as_bytes(),
            display_name.as_bytes(),
            &orig_seed,
        ],
    );

    // Restoring over an existing vault directory is always refused (spec/backup.md §5).
    assert!(
        backup::import_dir(&dst_enc1, &bak1, &recovery_code, ImportOptions::default()).is_err()
    );
    let (dst_meta1_b, _, dst_keys1_b) =
        create_passcode_vault("555666", PasscodeKind::Pin, VaultKdfParams::low_mem()).unwrap();
    assert!(
        backup::import_dir_encrypted(
            &dst_enc1,
            &bak1,
            &recovery_code,
            ImportOptions::default(),
            &dst_meta1_b,
            &dst_keys1_b,
        )
        .is_err()
    );

    // Plaintext `export_dir` must refuse a vaulted directory.
    assert!(
        backup::export_dir(
            &dst_enc1,
            None,
            &work.path().join("should_fail.tycus"),
            &recovery_code,
            KdfParams::low_mem(),
        )
        .is_err()
    );

    {
        let k = NodeKey::load_encrypted(
            &dst_enc1.join("node.key"),
            &dst_keys1.identity,
            &dst_keys1.vault_id,
        )
        .unwrap();
        assert_eq!(k.node_id(), orig_id);
        let chat = Chat::open_encrypted(&dst_enc1, k, &dst_keys1.chat_db).unwrap();
        assert_eq!(chat.own_name().unwrap().as_deref(), Some(display_name));
        let convs = chat.status().unwrap();
        assert_eq!(convs.len(), 1);
        assert!(
            convs[0].closed,
            "restored administrator conversation must be archived closed"
        );
        let lines = chat.history(tag).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, secret_msg);

        // Archived admin group must not retain daemon membership rows (#213).
        let store = Store::open_with_key(&dst_enc1.join("node.db"), &dst_keys1.node_db).unwrap();
        let snap = store.membership_snapshot().unwrap();
        assert!(snap.subs.is_empty());
        assert!(snap.publish.is_empty());
    }

    // 3. Encrypted -> .tycus -> Plaintext CLI directory.
    let imp_plain =
        backup::import_dir(&dst_plain, &bak1, &recovery_code, ImportOptions::default()).unwrap();
    assert_eq!(imp_plain.node_id.0, orig_id);
    {
        let k = NodeKey::load_or_create(&dst_plain.join("node.key")).unwrap();
        assert_eq!(k.node_id(), orig_id);
        let chat = Chat::open(&dst_plain, k).unwrap();
        let lines = chat.history(tag).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, secret_msg);
    }

    // 4. Plaintext -> .tycus -> Encrypted.
    let code2 = backup::generate_recovery_code();
    backup::export_dir(&dst_plain, None, &bak2, &code2, KdfParams::low_mem()).unwrap();
    let (dst_meta2, _mk2, dst_keys2) =
        create_passcode_vault("987654", PasscodeKind::Pin, VaultKdfParams::low_mem()).unwrap();
    let imp2 = backup::import_dir_encrypted(
        &dst_enc2,
        &bak2,
        &code2,
        ImportOptions::default(),
        &dst_meta2,
        &dst_keys2,
    )
    .unwrap();
    assert_eq!(imp2.node_id.0, orig_id);
    assert_no_plaintext_on_disk(&dst_enc2, &[secret_msg.as_bytes(), &orig_seed]);
    {
        let k = NodeKey::load_encrypted(
            &dst_enc2.join("node.key"),
            &dst_keys2.identity,
            &dst_keys2.vault_id,
        )
        .unwrap();
        let chat = Chat::open_encrypted(&dst_enc2, k, &dst_keys2.chat_db).unwrap();
        let lines = chat.history(tag).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].text, secret_msg);
    }
}

#[test]
fn validate_imported_db_rejects_virtual_tables_and_comment_obfuscation() {
    let dir = tempfile::tempdir().unwrap();
    // Case 1: standard rootpage = 0 virtual table row.
    let db1 = dir.path().join("evil_chat1.db");
    {
        let conn = rusqlite::Connection::open(&db1).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO meta (k, v) VALUES ('schema', '16');
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
                 VALUES ('table', 'evil_vtab', 'evil_vtab', 0, 'CREATE VIRTUAL TABLE evil_vtab USING evil(x)');
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    }
    let err1 = Chat::<NodeKey>::validate_imported_db(&db1, 16).unwrap_err();
    assert!(
        format!("{err1:#}").contains("forbidden SQLite objects"),
        "expected forbidden object error, got: {err1:#}"
    );
    let err1_mem =
        Chat::<NodeKey>::validate_imported_bytes(&fs::read(&db1).unwrap(), 16).unwrap_err();
    assert!(
        format!("{err1_mem:#}").contains("forbidden SQLite objects"),
        "expected forbidden object error in memory, got: {err1_mem:#}"
    );

    // Case 2: forged rootpage != 0 with SQL block/line comments & irregular whitespace (H5).
    // Rejected either by SQLite's schema parser (`malformed database schema`) or by our
    // comment-stripping `sql_is_virtual_table` check.
    let db2 = dir.path().join("evil_chat2.db");
    {
        let conn = rusqlite::Connection::open(&db2).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO meta (k, v) VALUES ('schema', '16');
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
                 VALUES ('table', 'evil_vtab2', 'evil_vtab2', 2, '/* bypass */ -- line\nCREATE  VIRTUAL\tTABLE evil_vtab2 USING evil(x)');
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    }
    assert!(
        Chat::<NodeKey>::validate_imported_db(&db2, 16).is_err(),
        "forged rootpage virtual table must be rejected"
    );
    assert!(
        Chat::<NodeKey>::validate_imported_bytes(&fs::read(&db2).unwrap(), 16).is_err(),
        "forged rootpage virtual table must be rejected in memory"
    );

    // Case 3: comment/whitespace obfuscated virtual table with rootpage = 0 hits our
    // Rust `sqlite_master` scan directly.
    let db3 = dir.path().join("evil_chat3.db");
    {
        let conn = rusqlite::Connection::open(&db3).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO meta (k, v) VALUES ('schema', '16');
             PRAGMA writable_schema = ON;
             INSERT INTO sqlite_master (type, name, tbl_name, rootpage, sql)
                 VALUES ('table', 'evil_vtab3', 'evil_vtab3', 0, 'CREATE /* bypass */ VIRTUAL\tTABLE evil_vtab3 USING evil(x)');
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    }
    let err3 = Chat::<NodeKey>::validate_imported_db(&db3, 16).unwrap_err();
    assert!(
        format!("{err3:#}").contains("forbidden SQLite objects"),
        "expected forbidden object error, got: {err3:#}"
    );
    let err3_mem =
        Chat::<NodeKey>::validate_imported_bytes(&fs::read(&db3).unwrap(), 16).unwrap_err();
    assert!(
        format!("{err3_mem:#}").contains("forbidden SQLite objects"),
        "expected forbidden object error in memory, got: {err3_mem:#}"
    );

    // Case 4 (M15): nothing in the schema may make SQLite evaluate an
    // expression the backup chose. `check_wide_char` is a column name that
    // continues with a multi-byte character where `IN` would be.
    let evil_ddls = [
        (
            "check_bomb",
            "CREATE TABLE history (x INT CHECK(length(zeroblob(100000000)) > 0));",
        ),
        (
            "check_wide_char",
            "CREATE TABLE pending_ack (slot中 INTEGER PRIMARY KEY CHECK(slot中 = 1));",
        ),
        (
            "generated_col",
            "CREATE TABLE history (x INT, y BLOB GENERATED ALWAYS AS (zeroblob(100000000)) VIRTUAL);",
        ),
        (
            "default_expr",
            "CREATE TABLE history (x BLOB DEFAULT (zeroblob(100000000)));",
        ),
        (
            "expr_index",
            "CREATE TABLE history (tag BLOB); CREATE UNIQUE INDEX history_id ON history(lower(tag));",
        ),
        (
            "expr_index_no_call",
            "CREATE TABLE history (tag BLOB, src BLOB); CREATE INDEX history_id ON history(tag LIKE src);",
        ),
        // Forged rows: an index hung on `sqlite_master`, which no table row
        // leads to, and a table named as the temp schema's own table.
        (
            "index_on_sqlite_master",
            "CREATE TABLE history (tag BLOB); CREATE INDEX evil ON history(tag);
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET tbl_name = 'sqlite_master',
               sql = 'CREATE INDEX evil ON sqlite_master(length(zeroblob(100000000)))'
               WHERE name = 'evil';
             PRAGMA writable_schema = OFF;",
        ),
        (
            "table_named_sqlite_temp_master",
            "CREATE TABLE zz (a, b DEFAULT (zeroblob(100000000)));
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET name = 'sqlite_temp_master', tbl_name = 'sqlite_temp_master',
               sql = replace(sql, 'TABLE zz', 'TABLE sqlite_temp_master') WHERE name = 'zz';
             PRAGMA writable_schema = OFF;",
        ),
        (
            "partial_index",
            "CREATE TABLE history (tag BLOB); CREATE INDEX history_id ON history(tag) WHERE length(zeroblob(100000000)) > 0;",
        ),
    ];
    for (label, ddl) in evil_ddls {
        let p = dir.path().join(format!("evil_{label}.db"));
        {
            let conn = rusqlite::Connection::open(&p).unwrap();
            conn.execute_batch(&format!(
                "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
                 INSERT INTO meta (k, v) VALUES ('schema', '16');
                 {ddl}"
            ))
            .unwrap();
        }
        let err = Chat::<NodeKey>::validate_imported_bytes(&fs::read(&p).unwrap(), 16).unwrap_err();
        assert!(
            format!("{err:#}").contains("forbidden SQLite objects"),
            "case {label} should be rejected as forbidden SQLite object, got: {err:#}"
        );
    }

    // Case 5 (M15): forged `sqlite_master` table row with `sql IS NULL` must fail closed.
    let db_null_sql = dir.path().join("evil_null_sql.db");
    {
        let conn = rusqlite::Connection::open(&db_null_sql).unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             INSERT INTO meta (k, v) VALUES ('schema', '16');
             CREATE TABLE history (x INT);
             PRAGMA writable_schema = ON;
             UPDATE sqlite_master SET sql = NULL WHERE type = 'table' AND name = 'history';
             PRAGMA writable_schema = OFF;",
        )
        .unwrap();
    }
    assert!(
        Chat::<NodeKey>::validate_imported_bytes(&fs::read(&db_null_sql).unwrap(), 16).is_err(),
        "forged sqlite_master table row with NULL sql must be rejected"
    );

    // Case 6 (M15): a real migrated `Chat` database (including all OpenMLS tables
    // and indexes) round-trips cleanly through `validate_imported_bytes`.
    let real_chat_dir = dir.path().join("real_chat");
    fs::create_dir_all(&real_chat_dir).unwrap();
    let real_key = NodeKey::generate();
    let real_chat = Chat::open(&real_chat_dir, real_key).unwrap();
    let (schema, raw_db) = real_chat
        .export_sanitized_db_bytes(32 * 1024 * 1024)
        .unwrap();
    let validated = Chat::<NodeKey>::validate_imported_bytes(&raw_db, schema).unwrap();
    let tbl_count: i64 = validated
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(tbl_count > 10, "expected real migrated chat tables");
}

fn assert_no_plaintext_anywhere_recursive(root: &Path, skip_ext: Option<&str>, needles: &[&[u8]]) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(ft) = entry.file_type() {
                if ft.is_dir() {
                    stack.push(p);
                } else if ft.is_file() {
                    if let Some(ext) = skip_ext
                        && p.extension().and_then(|s| s.to_str()) == Some(ext)
                    {
                        continue;
                    }
                    let raw = fs::read(&p).unwrap();
                    for needle in needles {
                        assert!(
                            !raw.windows(needle.len()).any(|w| w == *needle),
                            "plaintext bytes leaked in {}",
                            p.display()
                        );
                    }
                }
            }
        }
    }
}

/// Child helper for [`abrupt_termination_during_encrypted_export_and_restore_leaves_no_plaintext`].
/// Exits via `libc::_exit` (skipping all Rust destructors) or hits failpoints so
/// any on-disk plaintext intermediates would remain behind for the parent audit.
#[cfg(unix)]
#[test]
#[ignore]
fn abrupt_termination_helper() {
    let mode = std::env::var("TYCUS_ABRUPT_MODE").unwrap();
    let work = std::path::PathBuf::from(std::env::var("TYCUS_ABRUPT_WORK").unwrap());
    let secret_msg = "AbruptTerminationSecretMessage-8842";
    let display_name = "AbruptAlice-8842";
    let group_name = "AbruptOpsGroup-8842";
    let recovery_code = std::env::var("TYCUS_ABRUPT_CODE").unwrap();

    match mode.as_str() {
        "export" => {
            let src_dir = work.join("src_enc");
            daemon::create_data_dir(&src_dir).unwrap();
            let (meta, _mk, keys) = create_test_file_vault(&work);
            meta.save(&src_dir).unwrap();
            let cfg = write_phone_conf(&src_dir, "alice-abrupt");
            let key = NodeKey::load_or_create_encrypted(
                &src_dir.join("node.key"),
                &keys.identity,
                &keys.vault_id,
            )
            .unwrap();
            let seed = key.seed();
            let embedded = daemon::spawn_with_vault(
                cfg,
                Paths {
                    data: src_dir.clone(),
                },
                VaultCreds {
                    key: NodeKey::from_secret(seed),
                    node_db_key: keys.node_db.clone(),
                },
            )
            .unwrap();
            let mut client = embedded.connect("chat").unwrap();
            let mut chat =
                Chat::open_encrypted(&src_dir, NodeKey::from_secret(seed), &keys.chat_db).unwrap();
            chat.seed_name(display_name).unwrap();
            let tag = chat.create(group_name, Vec::new(), &mut client).unwrap();
            chat.send(tag, secret_msg, &mut client).unwrap();
            chat.sync(&mut client).unwrap();

            let bak = work.join("out.tycus");
            // When `NODE_CRASH_AT=export_after_chat_snapshot` is set (under `test-failpoints`),
            // `export_live` aborts inside `backup.rs`; otherwise complete the export and exit
            // abruptly via `_exit(0)` skipping every `Drop` guard.
            let _ = backup::export_live(
                &src_dir,
                &key,
                &mut client,
                Some(&chat),
                &bak,
                &recovery_code,
                KdfParams::low_mem(),
            )
            .unwrap();
            // SAFETY: intentional abrupt termination skipping destructors to verify zero
            // plaintext intermediates were created on disk.
            unsafe { libc::_exit(0) };
        }
        "restore" => {
            let bak = work.join("out.tycus");
            let dst_parent = work.join("restore_parent");
            fs::create_dir_all(&dst_parent).unwrap();
            let dst = dst_parent.join("restored");
            let (meta, _mk, keys) = create_passcode_vault(
                "abrupt-restore-pass",
                PasscodeKind::Passphrase,
                VaultKdfParams::low_mem(),
            )
            .unwrap();
            // Under `test-failpoints` with `NODE_CRASH_AT=restore_before_publish`, this aborts
            // leaving `.tycus-restore-*` in `dst_parent` with no Drop running.
            // Without `test-failpoints`, run a restore and immediately `_exit(0)` without Drop.
            let _ = backup::import_dir_encrypted(
                &dst,
                &bak,
                &recovery_code,
                ImportOptions::default(),
                &meta,
                &keys,
            )
            .unwrap();
            unsafe { libc::_exit(0) };
        }
        other => panic!("unexpected TYCUS_ABRUPT_MODE={other}"),
    }
}

#[cfg(unix)]
#[test]
fn abrupt_termination_during_encrypted_export_and_restore_leaves_no_plaintext() {
    let work = tempfile::tempdir().unwrap();
    let recovery_code = backup::generate_recovery_code();
    let secret_msg = b"AbruptTerminationSecretMessage-8842";
    let display_name = b"AbruptAlice-8842";
    let group_name = b"AbruptOpsGroup-8842";
    let exe = std::env::current_exe().unwrap();

    // 1. Abruptly terminated encrypted live export (skips all destructors).
    let status = std::process::Command::new(&exe)
        .args(["--exact", "abrupt_termination_helper", "--ignored"])
        .env("TYCUS_ABRUPT_MODE", "export")
        .env("TYCUS_ABRUPT_WORK", work.path())
        .env("TYCUS_ABRUPT_CODE", &recovery_code)
        .status()
        .unwrap();
    assert!(status.success(), "export helper failed: {status}");
    assert!(work.path().join("out.tycus").exists());
    assert_no_plaintext_anywhere_recursive(
        work.path(),
        Some("tycus"),
        &[secret_msg, display_name, group_name],
    );

    // 2. When `test-failpoints` is compiled, also abort mid-export via failpoint.
    if cfg!(feature = "test-failpoints") {
        let work_fp = tempfile::tempdir().unwrap();
        let st = std::process::Command::new(&exe)
            .args(["--exact", "abrupt_termination_helper", "--ignored"])
            .env("TYCUS_ABRUPT_MODE", "export")
            .env("TYCUS_ABRUPT_WORK", work_fp.path())
            .env("TYCUS_ABRUPT_CODE", &recovery_code)
            .env("NODE_CRASH_AT", "export_after_chat_snapshot")
            .status()
            .unwrap();
        assert!(
            !st.success(),
            "expected abort at export_after_chat_snapshot"
        );
        assert_no_plaintext_anywhere_recursive(
            work_fp.path(),
            None,
            &[secret_msg, display_name, group_name],
        );
    }

    // 3. Abruptly terminated encrypted restore: check both destination and its parent
    // (including any `.tycus-restore-*` staging directories left behind without Drop).
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(["--exact", "abrupt_termination_helper", "--ignored"])
        .env("TYCUS_ABRUPT_MODE", "restore")
        .env("TYCUS_ABRUPT_WORK", work.path())
        .env("TYCUS_ABRUPT_CODE", &recovery_code);
    if cfg!(feature = "test-failpoints") {
        cmd.env("NODE_CRASH_AT", "restore_before_publish");
    }
    let st = cmd.status().unwrap();
    if cfg!(feature = "test-failpoints") {
        assert!(!st.success(), "expected abort at restore_before_publish");
        // Confirm a staging dir was actually left in `restore_parent` by the crash.
        let restore_parent = work.path().join("restore_parent");
        assert!(!restore_parent.join("restored").exists());
        let has_stage = fs::read_dir(&restore_parent).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".tycus-restore-")
        });
        assert!(
            has_stage,
            "expected leftover .tycus-restore-* staging dir after crash"
        );
    } else {
        assert!(st.success(), "restore helper failed: {st}");
    }
    assert_no_plaintext_anywhere_recursive(
        work.path(),
        Some("tycus"),
        &[secret_msg, display_name, group_name],
    );
}

#[cfg(unix)]
#[test]
fn first_startup_chat_open_and_vault_init_serialize_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("node");
    daemon::create_data_dir(&data).unwrap();
    let conf = format!(
        "version {}\nname race-test\ninterface quic0 quic [::]:0\n",
        node::config::CONFIG_VERSION
    );

    // Open Chat on a brand-new profile (creates & locks `chat.lock`): vault init must fail fast.
    let seed = NodeKey::generate().seed();
    let chat = Chat::open(&data, NodeKey::from_secret(seed)).unwrap();
    let (meta, _, keys) = create_test_file_vault(dir.path());
    assert!(
        node::vault::init_encrypted_dir(&data, &conf, &meta, &keys).is_err(),
        "vault init must refuse while Chat holds chat.lock"
    );
    assert!(!data.join("vault.meta").exists());
    assert!(!data.join(".vault_migrating").exists());
    drop(chat);
    std::fs::remove_file(data.join("chat.db")).unwrap();

    // Once Chat drops, vault init succeeds and subsequent plaintext Chat::open is refused.
    node::vault::init_encrypted_dir(&data, &conf, &meta, &keys).unwrap();
    assert!(Chat::open(&data, NodeKey::from_secret(seed)).is_err());
    let chat_enc = Chat::open_encrypted(&data, NodeKey::from_secret(seed), &keys.chat_db).unwrap();
    assert!(chat_enc.status().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn store_and_chat_open_refuse_symlinks_and_fifos() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = tempfile::tempdir().unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    // What a link points at is private, so only the link is at fault.
    let target = dir.path().join("target.db");
    fs::write(&target, b"").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();

    // node.db: a symlink is refused, and so is one others can read.
    let link_db = dir.path().join("link_node.db");
    symlink(&target, &link_db).unwrap();
    assert!(node::store::Store::open(&link_db).is_err());
    let world_db = dir.path().join("world_node.db");
    drop(node::store::Store::open(&world_db).unwrap());
    fs::set_permissions(&world_db, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(node::store::Store::open(&world_db).is_err());

    let chat_dir = |name: &str| {
        let d = dir.path().join(name);
        fs::create_dir_all(&d).unwrap();
        d
    };
    // chat.db: a symlink is refused.
    let d = chat_dir("chat_link_db");
    symlink(&target, d.join("chat.db")).unwrap();
    assert!(Chat::open(&d, NodeKey::generate()).is_err());

    // chat.db others can read (as builds before v0.1.0-rc5 created it) is
    // opened and made private, not refused.
    let d = chat_dir("chat_world_db");
    let key = NodeKey::generate();
    let seed = key.seed_zeroizing();
    drop(Chat::open(&d, key).unwrap());
    fs::set_permissions(d.join("chat.db"), fs::Permissions::from_mode(0o644)).unwrap();
    drop(Chat::open(&d, NodeKey::from_secret_ref(&seed)).unwrap());
    assert_eq!(mode(&d.join("chat.db")), 0o600);

    // chat.lock: a symlink is refused, and a FIFO is refused without blocking.
    let d = chat_dir("chat_link_lock");
    symlink(&target, d.join("chat.lock")).unwrap();
    assert!(Chat::open(&d, NodeKey::generate()).is_err());
    let d = chat_dir("chat_fifo_lock");
    let c_fifo = CString::new(d.join("chat.lock").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert!(Chat::open(&d, NodeKey::generate()).is_err());
}
