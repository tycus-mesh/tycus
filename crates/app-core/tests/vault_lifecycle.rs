//! End-to-end integration tests for `app-core`'s local vault lifecycle:
//! file-key-store creation, plaintext migration, Cold Lock, passcode enable/
//! change/disable, uncertain-commit failpoint recovery, sibling-profile alias
//! ownership filtering, brute-force throttling + opt-in wipe, encrypted backup
//! export/restore, and locked ephemeral sweep.

use std::fs;
use std::path::Path;
use std::sync::Mutex;

use app_core::{
    ErrorKind, PasscodeUnlockOutcome, VaultPasscodeKind, VaultState, VaultUnlocked, create_profile,
    error_kind, export_backup, import_backup_encrypted, is_started, list_profiles, start, stop,
    vault_active_info, vault_change_passcode, vault_commit_biometric_slot,
    vault_commit_disable_passcode, vault_disable_biometric, vault_enable_passcode,
    vault_file_key_create, vault_file_key_delete, vault_file_key_open,
    vault_init_or_migrate_device, vault_inspect, vault_profile_os_aliases, vault_sweep_locked,
    vault_unlock_with_os_key, vault_unlock_with_passcode, vault_update_policy,
    vault_verify_current_passcode, vault_wipe_dir,
};
use data_encoding::HEXLOWER;
use tempfile::tempdir;

static NODE_LOCK: Mutex<()> = Mutex::new(());

struct StopGuard;
impl Drop for StopGuard {
    fn drop(&mut self) {
        let _ = stop();
    }
}

/// Helper: create a fresh create-only file key + reopen-check, then init/migrate.
fn init_or_migrate_with_file_key(
    root_str: &str,
    data_dir: &str,
    name: &str,
) -> anyhow::Result<(VaultUnlocked, String)> {
    let vid = node::vault::generate_vault_id();
    let vid_hex = HEXLOWER.encode(&vid);
    let alias = node::vault::device_alias(&vid);
    let kek = vault_file_key_create(root_str, &alias)?;
    let reopened = vault_file_key_open(root_str, &alias)?;
    assert_eq!(kek, reopened);
    let unlocked =
        vault_init_or_migrate_device(data_dir, name, &vid_hex, &alias, Vec::new(), &reopened)?;
    Ok((unlocked, alias))
}

/// Helper: unlock an existing Device-slot vault via the desktop file key store.
fn unlock_device_with_file_key(
    root_str: &str,
    data_dir: &str,
    name: &str,
) -> anyhow::Result<VaultUnlocked> {
    let insp = vault_inspect(data_dir)?;
    let slot = insp
        .device_slot
        .ok_or_else(|| anyhow::anyhow!("missing device_slot"))?;
    let kek = vault_file_key_open(root_str, &slot.key_alias)?;
    vault_unlock_with_os_key(data_dir, name, false, &kek)
}

#[test]
fn vault_full_lifecycle_cold_lock_backup_biometric_and_opt_in_wipe() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    // 1. Create a profile and start it as a fresh encrypted vault.
    let p1 = create_profile(root_str, "Primary").unwrap();
    let dir1 = Path::new(&p1.data_dir);
    assert_eq!(
        vault_inspect(&p1.data_dir).unwrap().state,
        VaultState::Uninit
    );

    let (unlocked, alias1) =
        init_or_migrate_with_file_key(root_str, &p1.data_dir, "Alice").unwrap();
    let me = unlocked.me;
    assert!(is_started());
    assert_eq!(me.name, "Alice");
    assert!(unlocked.info.encrypted);
    assert!(!unlocked.info.has_passcode);
    assert!(!unlocked.info.has_biometric);
    assert!(dir1.join("vault.meta").is_file());
    assert!(root.path().join(".keys").join(&alias1).is_file());
    assert!(identity::NodeKey::is_encrypted_key_file(&dir1.join("node.key")).unwrap());
    let node_db_hdr = fs::read(dir1.join("node.db")).unwrap();
    assert!(!node_db_hdr.starts_with(b"SQLite format 3\0"));
    let chat_db_hdr = fs::read(dir1.join("chat.db")).unwrap();
    assert!(!chat_db_hdr.starts_with(b"SQLite format 3\0"));

    // Locked sweep must be refused while a node is running.
    assert!(vault_sweep_locked(&p1.data_dir).is_err());

    // Profile list should still show cached node_id even though node.key is encrypted.
    let listed = list_profiles(root_str).unwrap();
    assert_eq!(listed[0].node_id.as_deref(), Some(me.id.as_str()));

    let info = vault_active_info().unwrap();
    assert_eq!(info, unlocked.info);

    // 2. Plain `start()` must refuse vault-encrypted directories once stopped.
    stop().unwrap();
    assert!(!is_started());
    assert!(start(&p1.data_dir, "Alice").is_err());

    // Locked sweep cleans ephemeral share files in `media_cache/tmp` while keeping `dl-v2-*.enc`.
    let tmp_dir = dir1.join("media_cache/tmp");
    fs::create_dir_all(&tmp_dir).unwrap();
    fs::write(tmp_dir.join("dec-share.jpg"), b"plain-share").unwrap();
    fs::write(tmp_dir.join("dl-v2-partial.enc"), b"encrypted-dl").unwrap();
    vault_sweep_locked(&p1.data_dir).unwrap();
    assert!(!tmp_dir.join("dec-share.jpg").exists());
    assert!(tmp_dir.join("dl-v2-partial.enc").exists());

    // 3. Re-unlock via Device slot and verify identity matches.
    assert_eq!(
        vault_inspect(&p1.data_dir).unwrap().state,
        VaultState::NeedsDeviceUnlock
    );
    let u2 = unlock_device_with_file_key(root_str, &p1.data_dir, "").unwrap();
    assert_eq!(u2.me.id, me.id);
    // An OS-key unlock is refused while a node is running, like the other unlock paths.
    assert!(unlock_device_with_file_key(root_str, &p1.data_dir, "").is_err());
    assert!(is_started());

    // 4. Enable App Lock (PIN, min 60s timeout) with opt-in wipe after 3 failures.
    // Timeout < 60s must be rejected before committing.
    assert!(vault_enable_passcode("123456", VaultPasscodeKind::Pin, 0, true, None).is_err());
    let res = vault_enable_passcode("123456", VaultPasscodeKind::Pin, 60, true, Some(3)).unwrap();
    assert!(res.info.has_passcode);
    assert_eq!(res.info.policy.timeout_s, 60);
    assert!(res.info.policy.hide_in_switcher);
    assert_eq!(res.info.policy.wipe_after_failures, Some(3));
    assert_eq!(res.delete_os_key_alias.as_deref(), Some(alias1.as_str()));
    vault_file_key_delete(root_str, &alias1).unwrap();
    assert!(!root.path().join(".keys").join(&alias1).exists());

    // Re-auth check while unlocked.
    assert!(vault_verify_current_passcode("123456").unwrap());
    assert!(!vault_verify_current_passcode("000000").unwrap());

    // Add, unlock, and remove a Biometric slot with opaque `os_blob`.
    let p1_vid = node::vault::VaultMeta::load(dir1).unwrap().vault_id;
    let bio_alias = node::vault::biometric_alias(&p1_vid);
    let bio_kek = vault_file_key_create(root_str, &bio_alias).unwrap();
    let bio_blob = vec![0x42u8; 60];
    let bio_res = vault_commit_biometric_slot(&bio_alias, bio_blob.clone(), &bio_kek).unwrap();
    assert!(bio_res.info.has_biometric);
    assert_eq!(bio_res.delete_os_key_alias, None);

    // Change passcode to passphrase (preserves biometric slot).
    let updated = vault_change_passcode(
        "123456",
        "correct-horse-battery",
        VaultPasscodeKind::Passphrase,
    )
    .unwrap();
    assert_eq!(updated.policy.passcode_kind, VaultPasscodeKind::Passphrase);
    assert!(updated.has_biometric);

    // Update policy.
    let pol = vault_update_policy(300, true, Some(3)).unwrap();
    assert_eq!(pol.policy.timeout_s, 300);

    // 5. Export encrypted `.tycus` backup from the unlocked encrypted vault.
    let backup_file = root.path().join("alice.tycus");
    let exported = export_backup(backup_file.to_str().unwrap()).unwrap();
    assert!(backup_file.is_file());

    // 6. Cold Lock and verify Biometric unlock works and returns policy!
    stop().unwrap();
    assert!(!is_started());
    let locked_insp = vault_inspect(&p1.data_dir).unwrap();
    assert_eq!(locked_insp.state, VaultState::NeedsPasscodeUnlock);
    assert_eq!(
        locked_insp
            .biometric_slot
            .as_ref()
            .map(|s| s.os_blob.as_slice()),
        Some(bio_blob.as_slice())
    );
    let bio_u = vault_unlock_with_os_key(&p1.data_dir, "", true, &bio_kek).unwrap();
    assert_eq!(bio_u.me.id, me.id);
    assert!(bio_u.info.has_biometric);
    let dis_bio = vault_disable_biometric().unwrap();
    assert!(!dis_bio.info.has_biometric);
    assert_eq!(
        dis_bio.delete_os_key_alias.as_deref(),
        Some(bio_alias.as_str())
    );
    vault_file_key_delete(root_str, &bio_alias).unwrap();
    stop().unwrap();

    // 7. Restore `.tycus` backup into a second fresh encrypted profile while p1 is locked.
    let p2 = create_profile(root_str, "Restored").unwrap();
    let p2_vid = node::vault::generate_vault_id();
    let p2_vid_hex = HEXLOWER.encode(&p2_vid);
    let p2_alias = node::vault::device_alias(&p2_vid);
    let p2_kek = vault_file_key_create(root_str, &p2_alias).unwrap();
    let restored = import_backup_encrypted(
        &p2.data_dir,
        backup_file.to_str().unwrap(),
        &exported.recovery_code,
        &p2_vid_hex,
        &p2_alias,
        Vec::new(),
        &p2_kek,
    )
    .unwrap();
    assert_eq!(restored.id, me.id);
    assert!(Path::new(&p2.data_dir).join("vault.meta").is_file());
    let restored_chat_hdr = fs::read(Path::new(&p2.data_dir).join("chat.db")).unwrap();
    assert!(!restored_chat_hdr.starts_with(b"SQLite format 3\0"));

    // 8. Empty/oversized passcodes fail validation without burning wipe attempts.
    assert!(vault_unlock_with_passcode(root_str, &p1.data_dir, "", "").is_err());
    assert!(vault_unlock_with_passcode(root_str, &p1.data_dir, "", &"a".repeat(1025)).is_err());
    assert_eq!(vault_inspect(&p1.data_dir).unwrap().consecutive_failures, 0);

    // Wrong passcode attempts on p1 trigger opt-in wipe on attempt 3.
    let r1 = vault_unlock_with_passcode(root_str, &p1.data_dir, "", "wrong-1").unwrap();
    assert_eq!(r1.outcome, PasscodeUnlockOutcome::WrongPasscode);
    assert_eq!(r1.consecutive_failures, 1);
    assert_eq!(r1.attempts_until_wipe, Some(2));

    let r2 = vault_unlock_with_passcode(root_str, &p1.data_dir, "", "wrong-2").unwrap();
    assert_eq!(r2.outcome, PasscodeUnlockOutcome::WrongPasscode);
    assert_eq!(r2.consecutive_failures, 2);
    assert_eq!(r2.attempts_until_wipe, Some(1));

    let r3 = vault_unlock_with_passcode(root_str, &p1.data_dir, "", "wrong-3").unwrap();
    assert_eq!(r3.outcome, PasscodeUnlockOutcome::Wiped);
    assert!(!dir1.join("vault.meta").exists());
    assert!(!dir1.join("node.key").exists());

    // 9. Start restored p2, verify identity, disable App Lock flow on p2.
    let p2_u = unlock_device_with_file_key(root_str, &p2.data_dir, "").unwrap();
    assert_eq!(p2_u.me.id, me.id);
    let en2 = vault_enable_passcode("654321", VaultPasscodeKind::Pin, 300, true, None).unwrap();
    vault_file_key_delete(root_str, en2.delete_os_key_alias.as_deref().unwrap()).unwrap();
    let p2_vid_active = node::vault::VaultMeta::load(Path::new(&p2.data_dir))
        .unwrap()
        .vault_id;
    let new_dev_alias = node::vault::device_alias(&p2_vid_active);
    let new_dev_kek = vault_file_key_create(root_str, &new_dev_alias).unwrap();
    // Wrong passcode fails without modifying vault.meta (and leaves new_dev_alias untouched).
    assert!(
        vault_commit_disable_passcode("000000", &new_dev_alias, Vec::new(), &new_dev_kek).is_err()
    );
    // Correct passcode disables App Lock and preserves `hide_in_switcher = true`.
    let disabled =
        vault_commit_disable_passcode("654321", &new_dev_alias, Vec::new(), &new_dev_kek).unwrap();
    assert!(!disabled.info.has_passcode);
    assert!(disabled.info.policy.hide_in_switcher);
    stop().unwrap();

    // 10. Symlinked data_dir must be refused by wipe.
    #[cfg(unix)]
    {
        let sym = root.path().join("symlinked-profile");
        std::os::unix::fs::symlink(&p2.data_dir, &sym).unwrap();
        let sym_str = sym.to_str().unwrap();
        assert!(vault_wipe_dir(root_str, sym_str).is_err());
        assert!(Path::new(&p2.data_dir).join("vault.meta").is_file());
    }
}

#[test]
fn fresh_vault_init_refuses_pre_rc6_plaintext_and_preserves_node_key() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    // 1. Pre-rc6 unencrypted profile is refused cleanly without touching node.key.
    let p_legacy = create_profile(root_str, "Legacy").unwrap();
    let _me = start(&p_legacy.data_dir, "Bob").unwrap();
    stop().unwrap();
    assert_eq!(
        vault_inspect(&p_legacy.data_dir).unwrap().state,
        VaultState::LegacyPlaintext
    );
    let key_before = fs::read(Path::new(&p_legacy.data_dir).join("node.key")).unwrap();
    assert!(init_or_migrate_with_file_key(root_str, &p_legacy.data_dir, "Bob").is_err());
    assert_eq!(
        fs::read(Path::new(&p_legacy.data_dir).join("node.key")).unwrap(),
        key_before
    );
    assert!(!Path::new(&p_legacy.data_dir).join("vault.meta").exists());

    // 2. Fresh init refuses pre-existing node.key or plaintext DBs without creating vault.meta.
    let p_partial = create_profile(root_str, "Partial").unwrap();
    let dir = Path::new(&p_partial.data_dir);
    fs::create_dir_all(dir).unwrap();
    let original_key = [0x77u8; 32];
    let key_path = dir.join("node.key");
    fs::write(&key_path, original_key).unwrap();
    assert!(init_or_migrate_with_file_key(root_str, &p_partial.data_dir, "Alice").is_err());
    assert_eq!(fs::read(&key_path).unwrap(), original_key);
    assert!(!dir.join("vault.meta").exists());

    let p_db_only = create_profile(root_str, "DbOnly").unwrap();
    let db_dir = Path::new(&p_db_only.data_dir);
    fs::create_dir_all(db_dir).unwrap();
    fs::write(db_dir.join("node.db"), b"SQLite format 3\0").unwrap();
    assert!(init_or_migrate_with_file_key(root_str, &p_db_only.data_dir, "Alice").is_err());
    assert!(!db_dir.join("vault.meta").exists());
}

#[test]
fn commit_uncertain_failpoint_on_disable_and_enable_preserves_identity() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p = create_profile(root_str, "Failpoint").unwrap();
    let (u0, dev_alias0) = init_or_migrate_with_file_key(root_str, &p.data_dir, "Carol").unwrap();
    let orig_id = u0.me.id.clone();

    // Case 1: Enable App Lock with "rename landed, directory sync failed" -> CommitUncertain.
    // The node is stopped before the error returns; after a restart the passcode
    // is required and the old device key was NOT deleted.
    node::vault::arm_vault_meta_sync_fail_once();
    let err = vault_enable_passcode("123456", VaultPasscodeKind::Pin, 300, true, None).unwrap_err();
    assert_eq!(error_kind(&err), ErrorKind::CommitUncertain);
    assert!(!is_started(), "an uncertain commit ends the session");
    // Re-inspect disk.
    assert_eq!(
        vault_inspect(&p.data_dir).unwrap().state,
        VaultState::NeedsPasscodeUnlock
    );
    // Old device key still exists on disk because enable returned error and never deleted it.
    assert!(vault_file_key_open(root_str, &dev_alias0).is_ok());

    // Unlock with the committed passcode and confirm identity.
    let pass_u = vault_unlock_with_passcode(root_str, &p.data_dir, "", "123456").unwrap();
    assert_eq!(pass_u.outcome, PasscodeUnlockOutcome::Unlocked);
    assert_eq!(pass_u.me.as_ref().unwrap().id, orig_id);
    assert!(pass_u.info.as_ref().unwrap().has_passcode);

    // Case 2: Disable App Lock with "rename landed, directory sync failed" -> CommitUncertain
    // and the node is stopped. Restart: the Device slot landed and its key exists, so the
    // original identity unlocks. A retried disable is then refused without touching
    // `vault.meta`, and another restart still unlocks the original identity.
    let vid = node::vault::VaultMeta::load(Path::new(&p.data_dir))
        .unwrap()
        .vault_id;
    let dev_alias1 = node::vault::device_alias(&vid);
    let dev_kek1 = vault_file_key_create(root_str, &dev_alias1).unwrap();
    node::vault::arm_vault_meta_sync_fail_once();
    let dis_err =
        vault_commit_disable_passcode("123456", &dev_alias1, Vec::new(), &dev_kek1).unwrap_err();
    assert_eq!(error_kind(&dis_err), ErrorKind::CommitUncertain);
    assert!(!is_started(), "an uncertain commit ends the session");
    assert_eq!(
        vault_inspect(&p.data_dir).unwrap().state,
        VaultState::NeedsDeviceUnlock
    );
    let reopened = unlock_device_with_file_key(root_str, &p.data_dir, "").unwrap();
    assert_eq!(reopened.me.id, orig_id);
    assert!(!reopened.info.has_passcode);

    // Retry the disable against what landed: App Lock is already off, so it is
    // refused as an ordinary error, the session stays up and disk is unchanged.
    let meta_before = fs::read(Path::new(&p.data_dir).join("vault.meta")).unwrap();
    let dev_alias2 = node::vault::device_alias(&vid);
    let dev_kek2 = vault_file_key_create(root_str, &dev_alias2).unwrap();
    let retry_err =
        vault_commit_disable_passcode("123456", &dev_alias2, Vec::new(), &dev_kek2).unwrap_err();
    assert_ne!(error_kind(&retry_err), ErrorKind::CommitUncertain);
    assert!(is_started());
    assert_eq!(
        fs::read(Path::new(&p.data_dir).join("vault.meta")).unwrap(),
        meta_before
    );
    stop().unwrap();

    let again = unlock_device_with_file_key(root_str, &p.data_dir, "").unwrap();
    assert_eq!(again.me.id, orig_id);
    assert!(!again.info.has_passcode);
    stop().unwrap();
}

#[test]
fn sibling_ownership_scan_protects_shared_alias_on_enable_and_removal() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    // Create two profiles; copy p1's vault.meta into p2 so both name the same alias.
    let p1 = create_profile(root_str, "One").unwrap();
    let (u1, shared_alias) = init_or_migrate_with_file_key(root_str, &p1.data_dir, "One").unwrap();
    let p1_id = u1.me.id.clone();
    stop().unwrap();

    let p2 = create_profile(root_str, "Two").unwrap();
    node::daemon::create_data_dir(Path::new(&p2.data_dir)).unwrap();
    fs::copy(
        Path::new(&p1.data_dir).join("vault.meta"),
        Path::new(&p2.data_dir).join("vault.meta"),
    )
    .unwrap();
    fs::copy(
        Path::new(&p1.data_dir).join("node.key"),
        Path::new(&p2.data_dir).join("node.key"),
    )
    .unwrap();
    fs::copy(
        Path::new(&p1.data_dir).join("node.conf"),
        Path::new(&p2.data_dir).join("node.conf"),
    )
    .unwrap();

    // 1. Removing / querying aliases for p2 must NOT return `shared_alias` because p1 also names it.
    assert!(
        vault_profile_os_aliases(root_str, &p2.data_dir).is_empty(),
        "sibling ownership scan must skip alias shared with p1"
    );

    // 2. Enabling App Lock on p1 must return NO alias to delete because p2 still names `shared_alias`,
    //    and p2 must still unlock cleanly with `shared_alias`.
    let _ = unlock_device_with_file_key(root_str, &p1.data_dir, "").unwrap();
    let en = vault_enable_passcode("654321", VaultPasscodeKind::Pin, 300, true, None).unwrap();
    assert_eq!(
        en.delete_os_key_alias, None,
        "enabling App Lock on p1 must not return alias still named by sibling p2"
    );
    stop().unwrap();

    let p2_u = unlock_device_with_file_key(root_str, &p2.data_dir, "").unwrap();
    assert_eq!(p2_u.me.id, p1_id);
    assert!(vault_file_key_open(root_str, &shared_alias).is_ok());
    stop().unwrap();
}

#[test]
fn ownership_scan_returns_no_alias_when_ownership_is_uncertain() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p1 = create_profile(root_str, "One").unwrap();
    let (_, alias) = init_or_migrate_with_file_key(root_str, &p1.data_dir, "One").unwrap();
    stop().unwrap();
    let p2 = create_profile(root_str, "Two").unwrap();
    let p2_meta = Path::new(&p2.data_dir).join("vault.meta");
    fs::create_dir_all(&p2.data_dir).unwrap();

    // A sibling without a `vault.meta` names no key.
    let owned = vec![alias];
    assert_eq!(vault_profile_os_aliases(root_str, &p1.data_dir), owned);

    // A sibling whose `vault.meta` exists but does not decode may share the key.
    fs::write(&p2_meta, b"not a vault.meta").unwrap();
    assert!(vault_profile_os_aliases(root_str, &p1.data_dir).is_empty());
    fs::remove_file(&p2_meta).unwrap();
    assert_eq!(vault_profile_os_aliases(root_str, &p1.data_dir), owned);

    // A registry that exists but cannot be loaded hides the siblings.
    let registry = root.path().join("profiles.json");
    fs::write(&registry, b"{ not json").unwrap();
    assert!(vault_profile_os_aliases(root_str, &p1.data_dir).is_empty());

    // No registry at all: there are no sibling profiles.
    fs::remove_file(&registry).unwrap();
    assert_eq!(vault_profile_os_aliases(root_str, &p1.data_dir), owned);
}

#[test]
fn locked_sweep_removes_leftover_vault_meta_temp_files() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p = create_profile(root_str, "Temp").unwrap();
    init_or_migrate_with_file_key(root_str, &p.data_dir, "Temp").unwrap();
    stop().unwrap();
    let dir = Path::new(&p.data_dir);
    let meta_before = fs::read(dir.join("vault.meta")).unwrap();
    let leftover = dir.join(".vault.meta.tmp.4242.0a1b2c3d");
    fs::write(&leftover, &meta_before).unwrap();

    vault_sweep_locked(&p.data_dir).unwrap();
    assert!(!leftover.exists());
    assert_eq!(fs::read(dir.join("vault.meta")).unwrap(), meta_before);
}

#[cfg(unix)]
#[test]
fn locked_sweep_fails_when_a_vault_meta_temp_file_cannot_be_removed() {
    use std::os::unix::fs::PermissionsExt as _;

    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let data = tempdir().unwrap();
    let leftover = data.path().join(".vault.meta.tmp.4242.0a1b2c3d");
    fs::write(&leftover, b"leftover").unwrap();

    fs::set_permissions(data.path(), fs::Permissions::from_mode(0o500)).unwrap();
    // Root ignores the mode; the check below then proves nothing.
    let read_only = fs::write(data.path().join("probe"), b"").is_err();
    let swept = vault_sweep_locked(data.path().to_str().unwrap());
    fs::set_permissions(data.path(), fs::Permissions::from_mode(0o700)).unwrap();
    if read_only {
        assert!(swept.is_err());
        assert!(leftover.exists());
    }

    // A data directory that cannot be listed is an error too.
    let missing = data.path().join("missing");
    assert!(vault_sweep_locked(missing.to_str().unwrap()).is_err());
}

#[cfg(unix)]
#[test]
fn locked_sweep_refuses_a_symlinked_data_directory() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let other = tempdir().unwrap();
    let other_tmp = other.path().join("media_cache/tmp");
    fs::create_dir_all(&other_tmp).unwrap();
    let kept_media = other_tmp.join("dec-share.jpg");
    fs::write(&kept_media, b"another profile").unwrap();
    let kept_stage = other.path().join(".export-chat-42-deadbeef.enc.tmp");
    fs::write(&kept_stage, b"another profile").unwrap();
    let kept_meta_tmp = other.path().join(".vault.meta.tmp.4242.0a1b2c3d");
    fs::write(&kept_meta_tmp, b"another profile").unwrap();

    let root = tempdir().unwrap();
    let link = root.path().join("profile");
    std::os::unix::fs::symlink(other.path(), &link).unwrap();
    assert!(vault_sweep_locked(link.to_str().unwrap()).is_err());
    assert!(kept_media.exists());
    assert!(kept_stage.exists());
    assert!(kept_meta_tmp.exists());
}

#[cfg(unix)]
#[test]
fn locked_sweep_does_not_follow_symlinked_media_cache_components() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let outside = tempdir().unwrap();
    let kept = outside.path().join("dec-share.jpg");
    fs::write(&kept, b"not ours").unwrap();

    // `media_cache/tmp` is a symlink.
    let data = tempdir().unwrap();
    fs::create_dir_all(data.path().join("media_cache")).unwrap();
    std::os::unix::fs::symlink(outside.path(), data.path().join("media_cache/tmp")).unwrap();
    vault_sweep_locked(data.path().to_str().unwrap()).unwrap();
    assert!(kept.exists());

    // `media_cache` itself is a symlink to a directory holding `tmp/`.
    let outside_tmp = outside.path().join("tmp");
    fs::create_dir_all(&outside_tmp).unwrap();
    let kept_nested = outside_tmp.join("dec-share.jpg");
    fs::write(&kept_nested, b"not ours").unwrap();
    let data = tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), data.path().join("media_cache")).unwrap();
    vault_sweep_locked(data.path().to_str().unwrap()).unwrap();
    assert!(kept_nested.exists());
}

#[test]
fn only_a_rejected_passcode_counts_as_a_failed_attempt() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p = create_profile(root_str, "Count").unwrap();
    init_or_migrate_with_file_key(root_str, &p.data_dir, "Count").unwrap();
    vault_enable_passcode("123456", VaultPasscodeKind::Pin, 300, true, None).unwrap();
    stop().unwrap();
    let dir = Path::new(&p.data_dir);
    let good_meta = fs::read(dir.join("vault.meta")).unwrap();

    // The passcode unwraps the slot but `key_check` does not match: an error,
    // not a failed attempt.
    let mut altered = node::vault::VaultMeta::load(dir).unwrap();
    altered.key_check[0] ^= 1;
    altered.save(dir).unwrap();
    assert!(vault_unlock_with_passcode(root_str, &p.data_dir, "", "123456").is_err());
    assert!(!is_started());
    assert_eq!(vault_inspect(&p.data_dir).unwrap().consecutive_failures, 0);

    // A passcode the slot rejects still counts.
    fs::write(dir.join("vault.meta"), &good_meta).unwrap();
    let wrong = vault_unlock_with_passcode(root_str, &p.data_dir, "", "654321").unwrap();
    assert_eq!(wrong.outcome, PasscodeUnlockOutcome::WrongPasscode);
    assert_eq!(wrong.consecutive_failures, 1);
    assert_eq!(vault_inspect(&p.data_dir).unwrap().consecutive_failures, 1);
}

#[test]
fn commit_biometric_rejects_reusing_active_alias() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p = create_profile(root_str, "Bio").unwrap();
    init_or_migrate_with_file_key(root_str, &p.data_dir, "Bio").unwrap();
    let info = vault_enable_passcode("123456", VaultPasscodeKind::Pin, 300, true, None).unwrap();
    let vid_hex = info.info.vault_id_hex.unwrap();
    let vid: [u8; 16] = data_encoding::HEXLOWER
        .decode(vid_hex.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let alias = node::vault::biometric_alias(&vid);
    let kek = [0x42u8; 32];
    let first = vault_commit_biometric_slot(&alias, Vec::new(), &kek).unwrap();
    assert!(first.delete_os_key_alias.is_none());

    // Reusing the active biometric alias must fail rather than returning it for deletion.
    assert!(vault_commit_biometric_slot(&alias, Vec::new(), &kek).is_err());
}

#[cfg(unix)]
#[test]
fn symlinked_sibling_pointing_to_self_fails_closed_and_inspect_rejects_dangling_meta() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p1 = create_profile(root_str, "One").unwrap();
    let p2 = create_profile(root_str, "Two").unwrap();
    let _ = init_or_migrate_with_file_key(root_str, &p1.data_dir, "One").unwrap();
    // Replace p2's directory with a symlink pointing directly to p1's directory.
    let _ = fs::remove_dir_all(&p2.data_dir);
    std::os::unix::fs::symlink(&p1.data_dir, &p2.data_dir).unwrap();

    // Enabling passcode removes p1's Device slot; sibling scan must fail closed
    // (returning no alias to delete) instead of skipping p2 via canonicalize == excluded.
    let res = vault_enable_passcode("123456", VaultPasscodeKind::Pin, 300, true, None).unwrap();
    assert!(res.delete_os_key_alias.is_none());
    stop().unwrap();

    // vault_inspect must error on a dangling symlink vault.meta instead of reporting Uninit.
    let dangling_dir = tempdir().unwrap();
    std::os::unix::fs::symlink(
        dangling_dir.path().join("missing"),
        dangling_dir.path().join("vault.meta"),
    )
    .unwrap();
    assert!(vault_inspect(dangling_dir.path().to_str().unwrap()).is_err());
}

#[cfg(unix)]
#[test]
fn vault_wipe_returns_os_aliases_even_when_phase2_cleanup_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _stop = StopGuard;
    let root = tempdir().unwrap();
    let root_str = root.path().to_str().unwrap();

    let p = create_profile(root_str, "Phase2Err").unwrap();
    let _ = init_or_migrate_with_file_key(root_str, &p.data_dir, "Phase2Err").unwrap();
    let info = vault_inspect(&p.data_dir).unwrap();
    let expected_alias = info.device_slot.expect("device slot").key_alias;
    stop().unwrap();

    // Plant an unwritable subdirectory so Phase 2 removal fails after Phase 1
    // has already durably crypto-shredded `vault.meta`.
    let stuck = Path::new(&p.data_dir).join("media_stuck");
    fs::create_dir_all(&stuck).unwrap();
    fs::write(stuck.join("blob"), b"cipher").unwrap();
    fs::set_permissions(&stuck, fs::Permissions::from_mode(0o500)).unwrap();

    let res = vault_wipe_dir(root_str, &p.data_dir);
    let _ = fs::set_permissions(&stuck, fs::Permissions::from_mode(0o700));
    let aliases = res.expect("Phase 2 error must not suppress OS alias deletion");
    assert!(
        aliases.contains(&expected_alias),
        "expected {expected_alias:?} in returned aliases {aliases:?}"
    );
    assert!(!Path::new(&p.data_dir).join("vault.meta").exists());
}

#[test]
fn locked_sweep_cleans_abandoned_restore_staging_and_export_temp() {
    let _lock = NODE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = tempdir().unwrap();
    let profiles = root.path().join("profiles");
    let data = profiles.join("p1");
    fs::create_dir_all(&data).unwrap();
    let export_tmp = data.join(".export-chat-42-deadbeef.enc.tmp");
    fs::write(&export_tmp, b"tmp").unwrap();
    let restore_stage = profiles.join(".tycus-restore-abandoned");
    fs::create_dir_all(&restore_stage).unwrap();
    fs::write(restore_stage.join("vault.meta"), b"partial").unwrap();

    vault_sweep_locked(data.to_str().unwrap()).unwrap();
    assert!(!export_tmp.exists(), "export temp file must be swept");
    assert!(
        !restore_stage.exists(),
        "abandoned .tycus-restore-* dir under profiles/ must be swept"
    );
}
