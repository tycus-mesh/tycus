//! Application-layer local vault orchestration (spec/vault.md):
//! read-only inspection, unified OS-key Device/Passcode/Biometric slot
//! lifecycle, monotonic + persisted brute-force throttling, opt-in wipe,
//! sibling alias ownership filtering, and uncertain-commit reporting.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use data_encoding::HEXLOWER;
use identity::NodeKey;
use node::vault::{
    self, FailureOutcome, LockPolicy, MasterKey, PasscodeKind, SLOT_BIOMETRIC, SLOT_DEVICE, Slot,
    VAULT_META_FILE, VaultBackoff, VaultKdfParams, VaultKeys, VaultMeta,
};
use zeroize::Zeroizing;

use crate::profiles;

/// In-process monotonic lockout deadlines per data directory so wall-clock
/// changes cannot bypass an active cooldown while the process runs
/// (spec/vault.md §5).
static MONOTONIC_LOCKOUTS: LazyLock<Mutex<HashMap<PathBuf, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Unlocked vault material held in RAM while the embedded node is running.
/// All secret fields implement `ZeroizeOnDrop` and are cleared on Cold Lock
/// (`crate::stop`).
pub(crate) struct ActiveVault {
    pub meta: VaultMeta,
    pub master_key: MasterKey,
    pub keys: VaultKeys,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultPasscodeKind {
    None,
    Pin,
    Passphrase,
}

impl From<PasscodeKind> for VaultPasscodeKind {
    fn from(k: PasscodeKind) -> Self {
        match k {
            PasscodeKind::None => Self::None,
            PasscodeKind::Pin => Self::Pin,
            PasscodeKind::Passphrase => Self::Passphrase,
        }
    }
}

impl From<VaultPasscodeKind> for PasscodeKind {
    fn from(k: VaultPasscodeKind) -> Self {
        match k {
            VaultPasscodeKind::None => Self::None,
            VaultPasscodeKind::Pin => Self::Pin,
            VaultPasscodeKind::Passphrase => Self::Passphrase,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultLockPolicy {
    pub timeout_s: u32,
    pub hide_in_switcher: bool,
    pub passcode_kind: VaultPasscodeKind,
    pub wipe_after_failures: Option<u8>,
}

impl From<&LockPolicy> for VaultLockPolicy {
    fn from(p: &LockPolicy) -> Self {
        Self {
            timeout_s: p.timeout_s,
            hide_in_switcher: p.hide_in_switcher,
            passcode_kind: p.passcode_kind.into(),
            wipe_after_failures: p.wipe_after_failures,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    Uninit,
    LegacyPlaintext,
    NeedsDeviceUnlock,
    NeedsPasscodeUnlock,
}

/// Public locator for an OS/file-backed `Device` or `Biometric` slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultOsSlot {
    pub key_alias: String,
    pub os_blob: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultInspect {
    pub state: VaultState,
    pub vault_id_hex: Option<String>,
    pub policy: Option<VaultLockPolicy>,
    pub has_biometric: bool,
    pub device_slot: Option<VaultOsSlot>,
    pub biometric_slot: Option<VaultOsSlot>,
    pub consecutive_failures: u32,
    pub remaining_lockout_s: u64,
}

/// Active vault summary returned with unlock and slot/policy mutations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultActiveInfo {
    pub encrypted: bool,
    pub vault_id_hex: Option<String>,
    pub policy: VaultLockPolicy,
    pub has_passcode: bool,
    pub has_biometric: bool,
}

/// Identity plus active vault policy returned atomically when a vault unlocks
/// or initializes so UI never needs a second policy lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultUnlocked {
    pub me: crate::Me,
    pub info: VaultActiveInfo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasscodeUnlockOutcome {
    Unlocked,
    WrongPasscode,
    LockedOut,
    Wiped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPasscodeUnlockResult {
    pub outcome: PasscodeUnlockOutcome,
    pub me: Option<crate::Me>,
    pub info: Option<VaultActiveInfo>,
    pub consecutive_failures: u32,
    pub lockout_remaining_s: u64,
    pub attempts_until_wipe: Option<u32>,
    pub delete_os_key_aliases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultSlotChangeResult {
    pub info: VaultActiveInfo,
    pub delete_os_key_alias: Option<String>,
}

pub(crate) fn parse_vault_id_hex(hex_str: &str) -> Result<[u8; 16]> {
    ensure!(
        hex_str.len() == 32
            && hex_str
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "vault_id must be 32 lowercase hex characters"
    );
    let bytes = HEXLOWER
        .decode(hex_str.as_bytes())
        .context("decoding vault_id hex")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("vault_id must be 16 bytes"))
}

pub(crate) fn parse_key32(raw: &[u8], label: &str) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(raw.len() == 32, "{label} must be 32 bytes");
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(raw);
    Ok(out)
}

fn canonical_dir_key(data_dir: &Path) -> PathBuf {
    std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
}

pub(crate) fn effective_lockout_remaining_s(data_dir: &Path, backoff: &VaultBackoff) -> u64 {
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let persisted = backoff.remaining_lockout_s(now_s);
    let key = canonical_dir_key(data_dir);
    let mono = {
        let mut map = MONOTONIC_LOCKOUTS.lock().expect("monotonic lockouts");
        if let Some(&deadline) = map.get(&key) {
            let now = Instant::now();
            if deadline > now {
                deadline.duration_since(now).as_secs().max(1)
            } else {
                map.remove(&key);
                0
            }
        } else {
            0
        }
    };
    persisted.max(mono).min(vault::MAX_BACKOFF_SECS as u64)
}

pub(crate) fn record_monotonic_lockout(data_dir: &Path, delay_s: u64) {
    let key = canonical_dir_key(data_dir);
    let mut map = MONOTONIC_LOCKOUTS.lock().expect("monotonic lockouts");
    if delay_s == 0 {
        map.remove(&key);
    } else {
        let clamped = delay_s.min(vault::MAX_BACKOFF_SECS as u64);
        map.insert(key, Instant::now() + Duration::from_secs(clamped));
    }
}

pub(crate) fn clear_monotonic_lockout(data_dir: &Path) {
    let key = canonical_dir_key(data_dir);
    MONOTONIC_LOCKOUTS
        .lock()
        .expect("monotonic lockouts")
        .remove(&key);
}

fn slot_to_os_slot(slot: &Slot) -> Option<VaultOsSlot> {
    match slot {
        Slot::Device {
            key_alias, os_blob, ..
        }
        | Slot::Biometric {
            key_alias, os_blob, ..
        } => Some(VaultOsSlot {
            key_alias: key_alias.clone(),
            os_blob: os_blob.clone(),
        }),
        Slot::Passcode { .. } => None,
    }
}

/// Inspect `data_dir` without unlocking or mutating any files (spec/vault.md §6).
///
/// If a `.vault_migrating` marker is present from an interrupted crash:
/// - when `vault.meta` already exists (post-commit), reports `NeedsDeviceUnlock`
///   or `NeedsPasscodeUnlock` (recovery finalizes automatically on unlock);
/// - when `vault.meta` does not exist (pre-commit), reports `LegacyPlaintext`
///   or `Uninit` (recovery cleans temp files automatically on vault init).
pub fn inspect(data_dir: &str) -> Result<VaultInspect> {
    let dir = Path::new(data_dir);
    match std::fs::symlink_metadata(dir) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink(),
                "refusing symlinked data directory {}",
                dir.display()
            );
            ensure!(m.is_dir(), "data path {} is not a directory", dir.display());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VaultInspect {
                state: VaultState::Uninit,
                vault_id_hex: None,
                policy: None,
                has_biometric: false,
                device_slot: None,
                biometric_slot: None,
                consecutive_failures: 0,
                remaining_lockout_s: 0,
            });
        }
        Err(e) => {
            return Err(anyhow::Error::new(e)
                .context(format!("inspecting data directory {}", dir.display())));
        }
    }
    let meta_path = dir.join(VAULT_META_FILE);
    match std::fs::symlink_metadata(&meta_path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink() && m.is_file(),
                "vault.meta at {} is not a regular file",
                meta_path.display()
            );
            let meta = VaultMeta::load(dir)?;
            let backoff = VaultBackoff::load(dir);
            let remaining_lockout_s = effective_lockout_remaining_s(dir, &backoff);
            let device_slot = meta.device_slot().and_then(slot_to_os_slot);
            let biometric_slot = meta.biometric_slot().and_then(slot_to_os_slot);
            let state = if meta.has_passcode_slot() {
                VaultState::NeedsPasscodeUnlock
            } else {
                VaultState::NeedsDeviceUnlock
            };
            return Ok(VaultInspect {
                state,
                vault_id_hex: Some(HEXLOWER.encode(&meta.vault_id)),
                policy: Some(VaultLockPolicy::from(&meta.lock_policy)),
                has_biometric: meta.has_biometric_slot(),
                device_slot,
                biometric_slot,
                consecutive_failures: backoff.consecutive_failures,
                remaining_lockout_s,
            });
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(
                anyhow::Error::new(e).context(format!("inspecting {}", meta_path.display()))
            );
        }
    }
    let conf_path = dir.join("node.conf");
    let has_conf = match std::fs::symlink_metadata(&conf_path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink() && m.is_file(),
                "node.conf at {} is not a regular file",
                conf_path.display()
            );
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(anyhow::Error::new(e).context("inspecting node.conf"));
        }
    };
    let key_path = dir.join("node.key");
    let has_key = match std::fs::symlink_metadata(&key_path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink() && m.is_file(),
                "node.key at {} is not a regular file",
                key_path.display()
            );
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(anyhow::Error::new(e).context("inspecting node.key"));
        }
    };
    if has_key {
        ensure!(
            !NodeKey::is_encrypted_key_file(&key_path)?,
            "directory {} has an encrypted node.key but is missing vault.meta",
            dir.display()
        );
    }
    if has_conf && has_key {
        return Ok(VaultInspect {
            state: VaultState::LegacyPlaintext,
            vault_id_hex: None,
            policy: None,
            has_biometric: false,
            device_slot: None,
            biometric_slot: None,
            consecutive_failures: 0,
            remaining_lockout_s: 0,
        });
    }
    Ok(VaultInspect {
        state: VaultState::Uninit,
        vault_id_hex: None,
        policy: None,
        has_biometric: false,
        device_slot: None,
        biometric_slot: None,
        consecutive_failures: 0,
        remaining_lockout_s: 0,
    })
}

/// Build a fresh `Device`-slot `VaultMeta`, `MasterKey`, and `VaultKeys` for a
/// caller-chosen `vault_id_hex` and OS wrapping key `(key_alias, os_blob, kek)`
/// (spec/vault.md §3). Rust wraps `MasterKey` and self-unwraps before returning.
pub(crate) fn build_new_device_vault(
    vault_id_hex: &str,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8; 32],
) -> Result<(VaultMeta, MasterKey, VaultKeys)> {
    let vault_id = parse_vault_id_hex(vault_id_hex)?;
    let mk = MasterKey::generate();
    let slot = vault::wrap_os_slot(
        &vault_id,
        &mk,
        SLOT_DEVICE,
        key_alias.to_owned(),
        os_blob,
        kek,
    )?;
    let keys = mk.derive(vault_id);
    let meta = VaultMeta::new(vault_id, &mk, LockPolicy::device_only(), vec![slot])?;
    Ok((meta, mk, keys))
}

/// Collect OS/file key aliases named in `data_dir/vault.meta`, skipping any
/// alias also named in a sibling profile's `vault.meta` under `root_dir`.
pub(crate) fn profile_os_aliases(root_dir: &Path, data_dir: &Path) -> Vec<String> {
    if std::fs::symlink_metadata(data_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Vec::new();
    }
    let meta_path = data_dir.join(VAULT_META_FILE);
    let Ok(bytes) = profiles::read_bounded_meta(&meta_path) else {
        return Vec::new();
    };
    let Ok(meta) = VaultMeta::decode(&bytes) else {
        return Vec::new();
    };
    profiles::filter_unshared_aliases(Some(root_dir), data_dir, meta.os_slot_aliases())
}

fn filter_removed_alias(data_dir: &Path, alias: Option<String>) -> Option<String> {
    let alias = alias?;
    profiles::filter_unshared_aliases(None, data_dir, vec![alias])
        .into_iter()
        .next()
}

fn commit_meta_or_uncertain(data_dir: &Path, meta: &VaultMeta) -> Result<()> {
    meta.save(data_dir).map_err(|e| {
        crate::kinded(
            crate::ErrorKind::CommitUncertain,
            format!("commit uncertain while writing vault.meta: {e:#}"),
        )
    })
}

pub(crate) fn active_info(active: Option<&ActiveVault>) -> VaultActiveInfo {
    match active {
        Some(v) => VaultActiveInfo {
            encrypted: true,
            vault_id_hex: Some(HEXLOWER.encode(&v.meta.vault_id)),
            policy: VaultLockPolicy::from(&v.meta.lock_policy),
            has_passcode: v.meta.has_passcode_slot(),
            has_biometric: v.meta.has_biometric_slot(),
        },
        None => VaultActiveInfo {
            encrypted: false,
            vault_id_hex: None,
            policy: VaultLockPolicy::from(&LockPolicy::device_only()),
            has_passcode: false,
            has_biometric: false,
        },
    }
}

pub(crate) fn enable_passcode_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
    passcode: &str,
    kind: VaultPasscodeKind,
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultSlotChangeResult> {
    let pass_kind: PasscodeKind = kind.into();
    ensure!(
        pass_kind != PasscodeKind::None,
        "enabling App Lock requires Pin or Passphrase kind"
    );
    ensure!(
        active.meta.has_device_slot() && !active.meta.has_passcode_slot(),
        "App Lock is already enabled on this vault"
    );
    vault::validate_new_passcode(passcode, pass_kind)?;
    let old_device_alias = match active.meta.device_slot() {
        Some(Slot::Device { key_alias, .. }) => Some(key_alias.clone()),
        _ => None,
    };

    let policy = LockPolicy {
        timeout_s,
        hide_in_switcher,
        passcode_kind: pass_kind,
        wipe_after_failures,
    };
    policy.validate()?;
    let pass_slot = vault::wrap_passcode_slot(
        &active.meta.vault_id,
        &active.master_key,
        passcode,
        pass_kind,
        VaultKdfParams::default(),
    )?;
    let new_meta = VaultMeta::new(
        active.meta.vault_id,
        &active.master_key,
        policy,
        vec![pass_slot],
    )?;
    // Commit new `vault.meta` + fsync BEFORE returning the old Device alias to
    // delete (spec/vault.md §3, key lifecycle rules).
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    let _ = VaultBackoff::reset(data_dir);
    clear_monotonic_lockout(data_dir);
    active.meta = new_meta;

    Ok(VaultSlotChangeResult {
        info: active_info(Some(active)),
        delete_os_key_alias: filter_removed_alias(data_dir, old_device_alias),
    })
}

/// Proof token produced only after verifying the active vault's current
/// passcode through the throttled backoff gate.
pub(crate) struct VerifiedActivePasscode;

/// Verify the active vault's current passcode with persisted + monotonic
/// brute-force throttling (`VaultBackoff` + `MONOTONIC_LOCKOUTS`, spec/vault.md §5).
pub(crate) fn verify_active_passcode_throttled(
    data_dir: &Path,
    active: &ActiveVault,
    passcode: &str,
) -> Result<bool> {
    ensure!(
        active.meta.has_passcode_slot(),
        "App Lock is not enabled on this vault"
    );
    let backoff = VaultBackoff::load(data_dir);
    let remaining = effective_lockout_remaining_s(data_dir, &backoff);
    ensure!(
        remaining == 0,
        "too many failed passcode attempts; try again in {remaining}s"
    );
    if passcode.is_empty() || passcode.len() > vault::MAX_PASSCODE_LEN {
        return Ok(false);
    }
    match active.meta.unwrap_passcode(passcode) {
        Ok(_) => {
            let _ = VaultBackoff::reset(data_dir);
            clear_monotonic_lockout(data_dir);
            Ok(true)
        }
        Err(e) if !e.is::<vault::WrongPasscode>() => Err(e),
        Err(_) => {
            let outcome = VaultBackoff::record_failure(data_dir, None)?;
            if let FailureOutcome::Cooldown { delay_s, .. } = outcome {
                record_monotonic_lockout(data_dir, delay_s);
                if delay_s > 0 {
                    bail!("incorrect passcode; try again in {delay_s}s");
                }
            }
            Ok(false)
        }
    }
}

pub(crate) fn verify_active_passcode_required(
    data_dir: &Path,
    active: &ActiveVault,
    passcode: &str,
) -> Result<VerifiedActivePasscode> {
    ensure!(
        verify_active_passcode_throttled(data_dir, active, passcode)?,
        "current passcode is incorrect"
    );
    Ok(VerifiedActivePasscode)
}

pub(crate) fn change_passcode_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
    current_passcode: &str,
    new_passcode: &str,
    new_kind: VaultPasscodeKind,
) -> Result<VaultActiveInfo> {
    let _verified = verify_active_passcode_required(data_dir, active, current_passcode)?;
    let pass_kind: PasscodeKind = new_kind.into();
    ensure!(
        pass_kind != PasscodeKind::None,
        "new passcode kind must be Pin or Passphrase"
    );
    vault::validate_new_passcode(new_passcode, pass_kind)?;

    let new_pass_slot = vault::wrap_passcode_slot(
        &active.meta.vault_id,
        &active.master_key,
        new_passcode,
        pass_kind,
        VaultKdfParams::default(),
    )?;
    let mut slots = vec![new_pass_slot];
    if let Some(bio) = active.meta.biometric_slot() {
        slots.push(bio.clone());
    }
    let mut policy = active.meta.lock_policy.clone();
    policy.passcode_kind = pass_kind;
    let new_meta = VaultMeta::new(active.meta.vault_id, &active.master_key, policy, slots)?;
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    active.meta = new_meta;
    Ok(active_info(Some(active)))
}

pub(crate) fn commit_disable_passcode_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
    _verified: VerifiedActivePasscode,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8; 32],
) -> Result<VaultSlotChangeResult> {
    ensure!(
        active.meta.has_passcode_slot(),
        "App Lock is not enabled on this vault"
    );
    let old_bio_alias = match active.meta.biometric_slot() {
        Some(Slot::Biometric { key_alias, .. }) => Some(key_alias.clone()),
        _ => None,
    };
    let new_device_slot = vault::wrap_os_slot(
        &active.meta.vault_id,
        &active.master_key,
        SLOT_DEVICE,
        key_alias.to_owned(),
        os_blob,
        kek,
    )?;
    let mut policy = LockPolicy::device_only();
    policy.hide_in_switcher = active.meta.lock_policy.hide_in_switcher;
    let new_meta = VaultMeta::new(
        active.meta.vault_id,
        &active.master_key,
        policy,
        vec![new_device_slot],
    )?;
    // Commit `vault.meta` BEFORE the caller deletes any removed OS Biometric key
    // (spec/vault.md §3, key lifecycle rules).
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    let _ = VaultBackoff::reset(data_dir);
    clear_monotonic_lockout(data_dir);
    active.meta = new_meta;
    Ok(VaultSlotChangeResult {
        info: active_info(Some(active)),
        delete_os_key_alias: filter_removed_alias(data_dir, old_bio_alias),
    })
}

pub(crate) fn commit_biometric_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
    key_alias: &str,
    os_blob: Vec<u8>,
    kek: &[u8; 32],
) -> Result<VaultSlotChangeResult> {
    ensure!(
        active.meta.has_passcode_slot(),
        "enable a passcode before enabling biometric unlock"
    );
    let old_bio_alias = match active.meta.biometric_slot() {
        Some(Slot::Biometric { key_alias, .. }) => Some(key_alias.clone()),
        _ => None,
    };
    ensure!(
        old_bio_alias.as_deref() != Some(key_alias),
        "biometric key_alias must be fresh"
    );
    let pass_slot = active
        .meta
        .passcode_slot()
        .cloned()
        .ok_or_else(|| anyhow!("missing Passcode slot"))?;
    let bio_slot = vault::wrap_os_slot(
        &active.meta.vault_id,
        &active.master_key,
        SLOT_BIOMETRIC,
        key_alias.to_owned(),
        os_blob,
        kek,
    )?;
    let new_meta = VaultMeta::new(
        active.meta.vault_id,
        &active.master_key,
        active.meta.lock_policy.clone(),
        vec![pass_slot, bio_slot],
    )?;
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    active.meta = new_meta;
    Ok(VaultSlotChangeResult {
        info: active_info(Some(active)),
        delete_os_key_alias: filter_removed_alias(data_dir, old_bio_alias),
    })
}

pub(crate) fn disable_biometric_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
) -> Result<VaultSlotChangeResult> {
    let old_bio_alias = match active.meta.biometric_slot() {
        Some(Slot::Biometric { key_alias, .. }) => key_alias.clone(),
        _ => bail!("biometric unlock is not enabled"),
    };
    let pass_slot = active
        .meta
        .passcode_slot()
        .cloned()
        .ok_or_else(|| anyhow!("missing Passcode slot"))?;
    let new_meta = VaultMeta::new(
        active.meta.vault_id,
        &active.master_key,
        active.meta.lock_policy.clone(),
        vec![pass_slot],
    )?;
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    active.meta = new_meta;
    Ok(VaultSlotChangeResult {
        info: active_info(Some(active)),
        delete_os_key_alias: filter_removed_alias(data_dir, Some(old_bio_alias)),
    })
}

pub(crate) fn update_policy_on_active(
    data_dir: &Path,
    active: &mut ActiveVault,
    timeout_s: u32,
    hide_in_switcher: bool,
    wipe_after_failures: Option<u8>,
) -> Result<VaultActiveInfo> {
    let policy = LockPolicy {
        timeout_s,
        hide_in_switcher,
        passcode_kind: active.meta.lock_policy.passcode_kind,
        wipe_after_failures,
    };
    policy.validate()?;
    let new_meta = VaultMeta::new(
        active.meta.vault_id,
        &active.master_key,
        policy,
        active.meta.slots.clone(),
    )?;
    commit_meta_or_uncertain(data_dir, &new_meta)?;
    active.meta = new_meta;
    Ok(active_info(Some(active)))
}

/// Crypto-shred and wipe `data_dir` ([`node::vault::wipe_data_dir`]). Once
/// `vault.meta` is durably gone the wipe has done its job, and a file the
/// sweep after it could not remove is not an error: the caller must still
/// hand the OS key aliases back for deletion, or they are orphaned.
pub(crate) fn wipe_data_dir(data_dir: &Path) -> Result<()> {
    let mut shredded = false;
    let swept = node::vault::wipe_data_dir(data_dir, |_| shredded = true);
    if shredded { Ok(()) } else { swept }
}

/// Evaluate a failed passcode attempt against `VaultBackoff` and optional
/// opt-in wipe (spec/vault.md §5).
pub(crate) fn handle_passcode_failure(
    root_dir: &Path,
    data_dir: &Path,
    meta: &VaultMeta,
) -> Result<VaultPasscodeUnlockResult> {
    let outcome = VaultBackoff::record_failure(data_dir, meta.lock_policy.wipe_after_failures)?;
    match outcome {
        FailureOutcome::WipeRequired {
            consecutive_failures,
        } => {
            let aliases = profile_os_aliases(root_dir, data_dir);
            wipe_data_dir(data_dir)?;
            clear_monotonic_lockout(data_dir);
            Ok(VaultPasscodeUnlockResult {
                outcome: PasscodeUnlockOutcome::Wiped,
                me: None,
                info: None,
                consecutive_failures,
                lockout_remaining_s: 0,
                attempts_until_wipe: Some(0),
                delete_os_key_aliases: aliases,
            })
        }
        FailureOutcome::Cooldown {
            consecutive_failures,
            delay_s,
            ..
        } => {
            record_monotonic_lockout(data_dir, delay_s);
            let attempts_until_wipe = meta
                .lock_policy
                .wipe_after_failures
                .map(|limit| u32::from(limit).saturating_sub(consecutive_failures));
            Ok(VaultPasscodeUnlockResult {
                outcome: PasscodeUnlockOutcome::WrongPasscode,
                me: None,
                info: None,
                consecutive_failures,
                lockout_remaining_s: delay_s,
                attempts_until_wipe,
                delete_os_key_aliases: Vec::new(),
            })
        }
    }
}
