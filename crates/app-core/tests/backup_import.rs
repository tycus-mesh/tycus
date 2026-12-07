//! End-to-end test for `app_core::import_backup` before `app_core::start`
//! (runs in its own process because `app_core` holds one embedded node per
//! process).

#[test]
fn import_backup_before_start_restores_identity_and_name() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    node::daemon::create_data_dir(&src).unwrap();
    let key = identity::NodeKey::load_or_create(&src.join("node.key")).unwrap();
    let expected_id = data_encoding::HEXLOWER.encode(&key.node_id());
    std::fs::write(
        src.join("node.conf"),
        format!(
            "version {}\nname old-phone\ninterface quic0 quic [::]:0\nunicast_receiver chat\n",
            node::config::CONFIG_VERSION
        ),
    )
    .unwrap();
    {
        let _store = node::store::Store::open(&src.join("node.db")).unwrap();
        let mut chat =
            node::chat::Chat::open(&src, identity::NodeKey::from_secret(key.seed())).unwrap();
        chat.seed_name("Jared's Phone").unwrap();
    }

    let backup_file = dir.path().join("phone.tycus");
    let code = node::backup::generate_recovery_code();
    node::backup::export_dir(
        &src,
        None,
        &backup_file,
        &code,
        node::backup::KdfParams::low_mem(),
    )
    .unwrap();

    // The app registers the profile before importing into its as-yet absent
    // directory. The first profile also has no profiles/ parent yet.
    let root = dir.path().to_str().unwrap();
    let profile = app_core::create_profile(root, "Restored").unwrap();
    let dst = std::path::Path::new(&profile.data_dir);
    assert!(!dst.parent().unwrap().exists());

    // Wrong recovery code fails without creating the target directory.
    assert!(
        app_core::import_backup(
            dst.to_str().unwrap(),
            backup_file.to_str().unwrap(),
            "00000-00000-00000-00000-00000-00000"
        )
        .is_err()
    );
    assert!(!dst.exists());

    // Correct recovery code restores identity, then `start` boots cleanly.
    let res = app_core::import_backup(dst.to_str().unwrap(), backup_file.to_str().unwrap(), &code)
        .unwrap();
    assert_eq!(res.id, expected_id);
    assert!(!res.has_network);
    // Even if cancellation follows publication, keep the data and registry
    // entry. Canceling a slot with no data only removes its registration.
    app_core::discard_unused_profile(root, &profile.id).unwrap();
    let unused = app_core::create_profile(root, "Canceled").unwrap();
    app_core::discard_unused_profile(root, &unused.id).unwrap();
    let saved = app_core::list_profiles(root).unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].node_id.as_deref(), Some(expected_id.as_str()));

    let me = app_core::start(dst.to_str().unwrap(), "").unwrap();
    assert_eq!(me.id, expected_id);
    assert_eq!(me.name, "Jared's Phone");
}
