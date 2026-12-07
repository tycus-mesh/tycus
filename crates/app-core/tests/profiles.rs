//! End-to-end profile registry + in-process stop/switch/delete tests.

use tempfile::tempdir;

#[test]
fn legacy_upgrade_switch_and_delete_profiles_with_live_nodes() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().to_str().unwrap();

    // 1. Start a legacy single-node install at `<root>/node` before profiles.json exists.
    let legacy_dir = tmp.path().join("node");
    let me_legacy = app_core::start(legacy_dir.to_str().unwrap(), "Original").unwrap();
    assert!(app_core::is_started());

    // Zero-migration upgrade adopts `<root>/node` as profile "default".
    let list = app_core::list_profiles(root).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "default");
    assert!(list[0].active);
    assert_eq!(list[0].node_id.as_deref(), Some(me_legacy.id.as_str()));

    // Refuses deleting the currently running profile.
    assert!(app_core::delete_profile(root, "default").is_err());

    // 2. Create a second profile, stop the active node, switch, and start profile 2.
    let p2 = app_core::create_profile(root, "Work").unwrap();
    assert!(!p2.active);
    app_core::stop().unwrap();
    assert!(!app_core::is_started());

    let active_p2 = app_core::set_active_profile(root, &p2.id).unwrap();
    assert!(active_p2.active);
    let me_p2 = app_core::start(&p2.data_dir, "Work Phone").unwrap();
    assert_ne!(me_p2.id, me_legacy.id);
    app_core::update_profile_meta(root, &p2.id, Some("Work Phone"), Some("work-home")).unwrap();

    // 3. Delete the inactive legacy profile while profile 2 stays running.
    let still_active = app_core::delete_profile(root, "default").unwrap();
    assert_eq!(
        still_active.as_ref().map(|p| p.id.as_str()),
        Some(p2.id.as_str())
    );
    assert!(!legacy_dir.exists());
    assert!(app_core::is_started());
    assert_eq!(app_core::me().unwrap().id, me_p2.id);

    // 4. Stop profile 2 and delete it -> no profiles left.
    app_core::stop().unwrap();
    let none = app_core::delete_profile(root, &p2.id).unwrap();
    assert!(none.is_none());
    assert!(app_core::list_profiles(root).unwrap().is_empty());
}
