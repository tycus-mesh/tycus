//! End-to-end `app_core` group re-home test: verifies hidden superseded
//! conversations, inherited `last` preview, stitched `history()` with
//! `origin_tag` + `system_divider`, stitched `delete_message(origin_tag, ...)`,
//! and restored-admin explicit-recipient re-home after `.tycus` backup import.

use tempfile::tempdir;

#[test]
fn rehome_stitches_history_hides_superseded_and_supports_backup_restore() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("node");
    node::daemon::create_data_dir(&dir).unwrap();
    let key = identity::NodeKey::load_or_create(&dir.join("node.key")).unwrap();
    std::fs::write(
        dir.join("node.conf"),
        format!(
            "version {}\nname phone\ninterface quic0 quic [::]:0\nunicast_receiver chat\n",
            node::config::CONFIG_VERSION
        ),
    )
    .unwrap();
    {
        let mut store = node::store::Store::open(&dir.join("node.db")).unwrap();
        let orig = identity::NodeKey::generate();
        let cred =
            mesh_core::cred::Credential::issue(&node::crypto::KeySigner(&orig), key.public(), 0, 1);
        let chain = mesh_core::cred::encode_chain(&[cred]);
        store
            .step(|t| t.put_network(&orig.public(), &chain))
            .unwrap();
    }

    let dir_s = dir.to_str().unwrap();
    let me = app_core::start(dir_s, "Alice").unwrap();

    // 1. Create a conversation, send a message, and re-home it.
    let old_tag = app_core::create("Field Team").unwrap();
    assert!(!app_core::conversations().unwrap()[0].post_quantum);
    app_core::send(&old_tag, "before rehome").unwrap();
    let new_tag = app_core::rehome_conversation(&old_tag, None, false).unwrap();
    assert_ne!(new_tag, old_tag);

    // 2. Superseded `old_tag` is hidden from `conversations()`, while `new_tag`
    //    exposes `replaces_tag` and inherits `old_tag`'s `last` preview before
    //    any message is sent in `new_tag`.
    let convs = app_core::conversations().unwrap();
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].id, new_tag);
    assert_eq!(convs[0].replaces_tag.as_deref(), Some(old_tag.as_str()));
    assert_eq!(convs[0].ancestor_tags, vec![old_tag.clone()]);
    assert_eq!(convs[0].name, "Field Team");
    assert_eq!(
        convs[0].last.as_ref().map(|l| l.text.as_str()),
        Some("before rehome"),
        "freshly re-homed conversation must inherit ancestor's Home preview"
    );

    // 3. Send a new message and verify stitched history + divider + origin_tag.
    app_core::send(&new_tag, "after rehome").unwrap();
    let hist = app_core::history(&new_tag).unwrap();
    assert_eq!(hist.len(), 3, "{hist:?}");
    assert_eq!(hist[0].origin_tag, old_tag);
    assert_eq!(hist[0].system_divider, None);
    assert_eq!(hist[0].text, "before rehome");
    assert_eq!(hist[1].origin_tag, new_tag);
    assert_eq!(hist[1].system_divider.as_deref(), Some("moved"));
    assert_eq!(hist[1].from, me.id);
    assert!(hist[1].mine);
    assert_eq!(hist[2].origin_tag, new_tag);
    assert_eq!(hist[2].system_divider, None);
    assert_eq!(hist[2].text, "after rehome");

    // 4. Deleting a stitched ancestor message targets `origin_tag`.
    app_core::delete_message(&hist[0].origin_tag, &hist[0].from, &hist[0].id).unwrap();
    let hist_after = app_core::history(&new_tag).unwrap();
    assert_eq!(hist_after.len(), 2);
    assert_eq!(hist_after[0].system_divider.as_deref(), Some("moved"));
    assert_eq!(hist_after[1].text, "after rehome");

    // 5. Export `.tycus` backup, restore into a fresh dir, and re-home the
    //    archived admin conversation with an explicit recipient.
    let backup_path = tmp.path().join("alice.tycus");
    let exported = app_core::export_backup(backup_path.to_str().unwrap()).unwrap();
    app_core::stop().unwrap();

    let restored_dir = tmp.path().join("restored");
    app_core::import_backup(
        restored_dir.to_str().unwrap(),
        backup_path.to_str().unwrap(),
        &exported.recovery_code,
    )
    .unwrap();
    let me2 = app_core::start(restored_dir.to_str().unwrap(), "").unwrap();
    assert_eq!(me2.id, me.id);

    let restored_convs = app_core::conversations().unwrap();
    assert_eq!(restored_convs.len(), 1);
    assert_eq!(restored_convs[0].id, new_tag);
    assert!(restored_convs[0].closed);
    assert!(restored_convs[0].is_admin);

    // Archived admin conversation requires explicit recipients.
    assert!(app_core::rehome_conversation(&new_tag, None, false).is_err());
    let bob_hex = "bb".repeat(16);
    let after_restore_tag =
        app_core::rehome_conversation(&new_tag, Some(vec![bob_hex.clone()]), false).unwrap();
    let final_convs = app_core::conversations().unwrap();
    assert_eq!(final_convs.len(), 1);
    assert_eq!(final_convs[0].id, after_restore_tag);
    assert_eq!(
        final_convs[0].replaces_tag.as_deref(),
        Some(new_tag.as_str())
    );
    assert_eq!(
        final_convs[0].ancestor_tags,
        vec![new_tag.clone(), old_tag.clone()]
    );
    assert_eq!(final_convs[0].pending_rehome_members, vec![bob_hex]);
    assert!(!final_convs[0].closed);
    assert_eq!(
        app_core::resend_migration_offers(&after_restore_tag).unwrap(),
        1
    );

    // 6. A post-quantum conversation says so, and its replacement is one too.
    let pq_tag = app_core::create_with_avatar("Small Team", None, true).unwrap();
    let new_pq_tag = app_core::rehome_conversation(&pq_tag, None, false).unwrap();
    let convs = app_core::conversations().unwrap();
    assert!(convs.iter().any(|c| c.id == new_pq_tag && c.post_quantum));
    assert!(
        convs
            .iter()
            .any(|c| c.id == after_restore_tag && !c.post_quantum)
    );

    // 7. A classic one can be moved to a post-quantum one, and keeps its history.
    let upgraded_tag = app_core::rehome_conversation(&after_restore_tag, None, true).unwrap();
    let convs = app_core::conversations().unwrap();
    let upgraded = convs.iter().find(|c| c.id == upgraded_tag).unwrap();
    assert!(upgraded.post_quantum);
    assert!(upgraded.ancestor_tags.contains(&old_tag));

    app_core::stop().unwrap();
}
