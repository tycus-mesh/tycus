//! End-to-end test for `app_core::export_backup` (runs in its own process
//! because `app_core` holds one embedded node per process).

#[test]
fn export_backup_creates_valid_encrypted_tycus_file() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("node");
    let me = app_core::start(data.to_str().unwrap(), "My Phone").unwrap();
    assert_eq!(me.name, "My Phone");

    let out = dir.path().join("backup.tycus");
    let bak = app_core::export_backup(out.to_str().unwrap()).unwrap();
    assert_eq!(bak.recovery_code.len(), 35, "{}", bak.recovery_code);
    assert!(bak.bytes > 36);
    assert!(!bak.has_network);
    assert_eq!(bak.admin_groups, 0);
    assert!(out.exists());

    // Decrypting verifies the exported seed matches `me.id`.
    let payload = node::backup::read_backup_file(&out, &bak.recovery_code).unwrap();
    let key = identity::NodeKey::from_secret(payload.node_seed);
    assert_eq!(data_encoding::HEXLOWER.encode(&key.node_id()), me.id);

    // `import_backup` is refused while a node is already running.
    let other = dir.path().join("other");
    assert!(
        app_core::import_backup(
            other.to_str().unwrap(),
            out.to_str().unwrap(),
            &bak.recovery_code
        )
        .is_err()
    );
}
