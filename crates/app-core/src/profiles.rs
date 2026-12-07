//! Saved network/identity profiles under one app storage root (`profiles.json`).
//!
//! Each profile owns an isolated data directory (`node/` for upgraded single-node
//! installs, or `profiles/<id>/` for profiles created via [`create_profile`]).
//! Only one profile's node runs at a time (`crate::start` / `crate::stop`).

use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context as _, Result, bail, ensure};
use data_encoding::HEXLOWER;
use identity::NodeKey;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

const REGISTRY_FILE: &str = "profiles.json";
const REGISTRY_VERSION: u32 = 1;
const LEGACY_ID: &str = "default";
const LEGACY_REL_DIR: &str = "node";
const MAX_LABEL_CHARS: usize = 64;

static PROFILES_LOCK: Mutex<()> = Mutex::new(());

/// One saved network/identity profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub label: String,
    pub data_dir: String,
    pub active: bool,
    pub node_id: Option<String>,
    pub device_name: Option<String>,
    pub network_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Registry {
    version: u32,
    active: Option<String>,
    profiles: Vec<StoredProfile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredProfile {
    id: String,
    #[serde(default)]
    label: String,
    rel_dir: String,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    network_name: Option<String>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            active: None,
            profiles: Vec::new(),
        }
    }
}

impl Registry {
    fn remove_entry(&mut self, index: usize) {
        let removed = self.profiles.remove(index);
        if self.active.as_deref() == Some(removed.id.as_str()) {
            self.active = self.profiles.first().map(|p| p.id.clone());
        }
    }
}

fn validate_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 32
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid profile id: {id:?}"
    );
    Ok(())
}

fn validate_rel_dir(rel_dir: &str, id: &str) -> Result<()> {
    let expected_sub = format!("profiles/{id}");
    ensure!(
        (id == LEGACY_ID && rel_dir == LEGACY_REL_DIR) || rel_dir == expected_sub,
        "invalid profile directory {rel_dir:?} for id {id:?}"
    );
    Ok(())
}

fn clean_label(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.chars().any(|c| c.is_control()),
        "profile label cannot contain control characters"
    );
    ensure!(
        trimmed.chars().count() <= MAX_LABEL_CHARS,
        "profile label is at most {MAX_LABEL_CHARS} characters"
    );
    Ok(trimmed.to_owned())
}

fn read_node_id(dir: &Path) -> Option<String> {
    let id = NodeKey::read_plaintext_node_id(&dir.join("node.key")).ok()??;
    Some(HEXLOWER.encode(&id))
}

/// Extract the `name` directive from `node.conf` matching `NodeConfig::parse`
/// (stripping `#` comments, splitting on ASCII whitespace, taking the last entry).
fn read_conf_name(dir: &Path) -> Option<String> {
    let text = fs::read_to_string(dir.join("node.conf")).ok()?;
    let mut found = None;
    for line in text.lines() {
        let code = line.split('#').next().unwrap_or("");
        let mut parts = code.split_whitespace();
        if let (Some("name"), Some(name), None) = (parts.next(), parts.next(), parts.next()) {
            found = Some(name.to_owned());
        }
    }
    found
}

fn enrich(root: &Path, entry: &StoredProfile, active_id: Option<&str>) -> Profile {
    let dir = root.join(&entry.rel_dir);
    let node_id = read_node_id(&dir).or_else(|| {
        entry
            .node_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    let device_name = entry
        .device_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| read_conf_name(&dir));
    let network_name = entry
        .network_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Profile {
        id: entry.id.clone(),
        label: entry.label.clone(),
        data_dir: dir.to_string_lossy().into_owned(),
        active: active_id == Some(entry.id.as_str()),
        node_id,
        device_name,
        network_name,
    }
}

/// Read-only registry loader for sibling scans (`filter_unshared_aliases`):
/// enforces the same symlink/regular-file and schema checks as `load_registry`,
/// returning `Ok(None)` on confirmed absence without creating or mutating
/// `profiles.json`.
fn load_registry_readonly(root: &Path) -> Result<Option<Registry>> {
    let path = root.join(REGISTRY_FILE);
    // Only a confirmed absence means "no registry": a lookup error, or an
    // entry that is not a regular file (a symlink included), is an error, so
    // an unreadable registry is never taken for an empty one.
    let present = match fs::symlink_metadata(&path) {
        Ok(m) => {
            ensure!(m.is_file(), "{} is not a regular file", path.display());
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("looking up {}", path.display())),
    };
    if !present {
        return Ok(None);
    }
    let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let reg: Registry =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    ensure!(
        reg.version == REGISTRY_VERSION,
        "unsupported profiles.json version {}",
        reg.version
    );
    let mut seen = HashSet::with_capacity(reg.profiles.len());
    for p in &reg.profiles {
        validate_id(&p.id)?;
        ensure!(
            seen.insert(p.id.as_str()),
            "duplicate profile id {:?}",
            p.id
        );
        validate_rel_dir(&p.rel_dir, &p.id)?;
    }
    Ok(Some(reg))
}

fn load_registry(root: &Path) -> Result<Registry> {
    if let Some(mut reg) = load_registry_readonly(root)? {
        if reg.profiles.is_empty() && root.join(LEGACY_REL_DIR).join("node.conf").exists() {
            let legacy_dir = root.join(LEGACY_REL_DIR);
            let device_name = read_conf_name(&legacy_dir);
            let node_id = read_node_id(&legacy_dir);
            reg.active = Some(LEGACY_ID.to_owned());
            reg.profiles.push(StoredProfile {
                id: LEGACY_ID.to_owned(),
                label: String::new(),
                rel_dir: LEGACY_REL_DIR.to_owned(),
                node_id,
                device_name,
                network_name: None,
            });
            save_registry(root, &reg)?;
            return Ok(reg);
        }
        if let Some(active) = &reg.active {
            if !reg.profiles.iter().any(|p| &p.id == active) {
                reg.active = reg.profiles.first().map(|p| p.id.clone());
            }
        } else if let Some(first) = reg.profiles.first() {
            reg.active = Some(first.id.clone());
        }
        return Ok(reg);
    }

    // Zero-migration upgrade: adopt an existing single-node `node/` directory
    // in place without moving or touching any of its files.
    let legacy_dir = root.join(LEGACY_REL_DIR);
    if legacy_dir.join("node.conf").exists() {
        let device_name = read_conf_name(&legacy_dir);
        let node_id = read_node_id(&legacy_dir);
        let reg = Registry {
            version: REGISTRY_VERSION,
            active: Some(LEGACY_ID.to_owned()),
            profiles: vec![StoredProfile {
                id: LEGACY_ID.to_owned(),
                label: String::new(),
                rel_dir: LEGACY_REL_DIR.to_owned(),
                node_id,
                device_name,
                network_name: None,
            }],
        };
        save_registry(root, &reg)?;
        return Ok(reg);
    }

    Ok(Registry::default())
}

fn save_registry(root: &Path, reg: &Registry) -> Result<()> {
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let json = serde_json::to_vec_pretty(reg).context("serializing profiles.json")?;
    let tmp = root.join(format!("{REGISTRY_FILE}.tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let write_res = (|| -> Result<()> {
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(&json)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, root.join(REGISTRY_FILE))
            .with_context(|| format!("updating {}", root.join(REGISTRY_FILE).display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn generate_id(existing: &[StoredProfile]) -> String {
    let mut rng = rand::rng();
    loop {
        let mut bytes = [0u8; 8];
        rng.fill_bytes(&mut bytes);
        let id = HEXLOWER.encode(&bytes);
        if !existing.iter().any(|p| p.id == id) {
            return id;
        }
    }
}

/// List all saved profiles under `root_dir`, automatically adopting a legacy
/// `<root_dir>/node/` directory on first call without moving files.
pub fn list_profiles(root_dir: &str) -> Result<Vec<Profile>> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    let root = Path::new(root_dir);
    let reg = load_registry(root)?;
    let active = reg.active.as_deref();
    Ok(reg
        .profiles
        .iter()
        .map(|p| enrich(root, p, active))
        .collect())
}

/// Register a new profile slot under `<root_dir>/profiles/<id>/` without
/// starting or initializing the directory yet (ready for `start` or
/// `import_backup`). Sets it active when no profile is active yet.
pub fn create_profile(root_dir: &str, label: &str) -> Result<Profile> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    let root = Path::new(root_dir);
    let clean = clean_label(label)?;
    let mut reg = load_registry(root)?;
    let id = generate_id(&reg.profiles);
    let rel_dir = format!("profiles/{id}");
    validate_id(&id)?;
    validate_rel_dir(&rel_dir, &id)?;
    let entry = StoredProfile {
        id: id.clone(),
        label: clean,
        rel_dir,
        node_id: None,
        device_name: None,
        network_name: None,
    };
    reg.profiles.push(entry.clone());
    if reg.active.is_none() {
        reg.active = Some(id);
    }
    save_registry(root, &reg)?;
    Ok(enrich(root, &entry, reg.active.as_deref()))
}

/// Mark profile `id` as the active profile in `profiles.json`.
pub fn set_active_profile(root_dir: &str, id: &str) -> Result<Profile> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    validate_id(id)?;
    let root = Path::new(root_dir);
    let mut reg = load_registry(root)?;
    let entry = reg
        .profiles
        .iter()
        .find(|p| p.id == id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("unknown profile {id}"))?;
    reg.active = Some(entry.id.clone());
    save_registry(root, &reg)?;
    Ok(enrich(root, &entry, reg.active.as_deref()))
}

/// Rename a profile's user-visible label in `profiles.json`.
pub fn rename_profile(root_dir: &str, id: &str, label: &str) -> Result<Profile> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    validate_id(id)?;
    let clean = clean_label(label)?;
    let root = Path::new(root_dir);
    let mut reg = load_registry(root)?;
    let active = reg.active.clone();
    let Some(entry) = reg.profiles.iter_mut().find(|p| p.id == id) else {
        bail!("unknown profile {id}");
    };
    entry.label = clean;
    let updated = entry.clone();
    save_registry(root, &reg)?;
    Ok(enrich(root, &updated, active.as_deref()))
}

/// Cache a profile's current display name and joined network/home name in
/// `profiles.json` so the switcher can display them while the profile is stopped.
pub fn update_profile_meta(
    root_dir: &str,
    id: &str,
    device_name: Option<&str>,
    network_name: Option<&str>,
) -> Result<()> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    validate_id(id)?;
    let root = Path::new(root_dir);
    let mut reg = load_registry(root)?;
    let Some(entry) = reg.profiles.iter_mut().find(|p| p.id == id) else {
        return Ok(());
    };
    let mut changed = false;
    if let Some(dn) = device_name {
        let next = (!dn.trim().is_empty()).then(|| dn.trim().to_owned());
        if entry.device_name != next {
            entry.device_name = next;
            changed = true;
        }
    }
    if let Some(nn) = network_name {
        let next = (!nn.trim().is_empty()).then(|| nn.trim().to_owned());
        if entry.network_name != next {
            entry.network_name = next;
            changed = true;
        }
    }
    if changed {
        save_registry(root, &reg)?;
    }
    Ok(())
}

/// Cache a profile's hex `node_id` in `profiles.json` so the profile switcher
/// can still show it when `node.key` is vault-encrypted (`TYCUSKEY`).
pub(crate) fn cache_profile_node_id(data_dir: &Path, node_id_hex: &str) {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    let Ok(Some(root)) = infer_root_dir(data_dir) else {
        return;
    };
    let Ok(mut reg) = load_registry(&root) else {
        return;
    };
    let target = fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    for entry in &mut reg.profiles {
        let dir = root.join(&entry.rel_dir);
        let cand = fs::canonicalize(&dir).unwrap_or(dir);
        if cand == target {
            if entry.node_id.as_deref() != Some(node_id_hex) {
                entry.node_id = Some(node_id_hex.to_owned());
                let _ = save_registry(&root, &reg);
            }
            break;
        }
    }
}

/// Whether `dir` has a registry entry of any kind. A dangling symlink counts:
/// [`load_registry`] then refuses it instead of the registry reading as absent.
fn registry_entry_exists(dir: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(dir.join(REGISTRY_FILE)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The directory holding the registry `data_dir` belongs to, `None` when
/// there is confirmed to be none, or an error when that cannot be told.
fn infer_root_dir(data_dir: &Path) -> std::io::Result<Option<PathBuf>> {
    for dir in data_dir.ancestors().skip(1).take(2) {
        if registry_entry_exists(dir)? {
            return Ok(Some(dir.to_path_buf()));
        }
    }
    Ok(None)
}

/// Filter `aliases` to drop any OS/file key alias that another profile's
/// `vault.meta` under `root_dir` also names (spec/vault.md §3). When ownership
/// is uncertain nothing is returned, so no key is deleted: that is when the
/// registry exists but cannot be loaded, a sibling's `vault.meta` exists but
/// is not a regular file or cannot be read or decoded, or a lookup fails with
/// anything other than not found. A directory with no registry has no
/// siblings, and a sibling without a `vault.meta` names no key.
pub(crate) fn filter_unshared_aliases(
    root_dir: Option<&Path>,
    exclude_dir: &Path,
    aliases: Vec<String>,
) -> Vec<String> {
    if aliases.is_empty() {
        return aliases;
    }
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    match fs::symlink_metadata(exclude_dir) {
        Ok(m) if m.file_type().is_symlink() => return Vec::new(),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Vec::new(),
    }
    let excluded = match fs::canonicalize(exclude_dir) {
        Ok(p) => p,
        Err(e) if e.kind() == ErrorKind::NotFound => exclude_dir.to_path_buf(),
        Err(_) => return Vec::new(),
    };
    let inferred;
    let Some(root) = (match root_dir {
        Some(r) => Some(r),
        None => {
            let Ok(found) = infer_root_dir(&excluded) else {
                return Vec::new();
            };
            let found = match found {
                Some(r) => Some(r),
                None => {
                    // If an intermediate directory (e.g. `<root>/profiles`) is a
                    // symlink, also check lexical ancestors of `exclude_dir`.
                    let Ok(lexical) = infer_root_dir(exclude_dir) else {
                        return Vec::new();
                    };
                    lexical
                }
            };
            inferred = found;
            inferred.as_deref()
        }
    }) else {
        return aliases;
    };
    let reg = match load_registry_readonly(root) {
        Ok(Some(r)) => r,
        Ok(None) => return aliases,
        Err(_) => return Vec::new(),
    };
    let mut shared = HashSet::new();
    for entry in &reg.profiles {
        let dir = root.join(&entry.rel_dir);
        // Check symlink_metadata BEFORE canonicalize so a symlinked sibling
        // pointing at `exclude_dir` still fails closed (spec/vault.md §3).
        match fs::symlink_metadata(&dir) {
            // A symlinked sibling is not inspected, so its keys are unknown.
            Ok(m) if m.file_type().is_symlink() => return Vec::new(),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Vec::new(),
        }
        let canon = match fs::canonicalize(&dir) {
            Ok(p) => p,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return Vec::new(),
        };
        if canon == excluded {
            continue;
        }
        let meta_path = dir.join(node::vault::VAULT_META_FILE);
        match fs::symlink_metadata(&meta_path) {
            Ok(m) if m.is_file() && m.len() <= node::vault::MAX_VAULT_META_BYTES as u64 => {}
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Ok(_) | Err(_) => return Vec::new(),
        }
        let Ok(bytes) = read_bounded_meta(&meta_path) else {
            return Vec::new();
        };
        let Ok(meta) = node::vault::VaultMeta::decode(&bytes) else {
            return Vec::new();
        };
        shared.extend(meta.os_slot_aliases());
    }
    aliases
        .into_iter()
        .filter(|a| !shared.contains(a))
        .collect()
}

pub(crate) fn read_bounded_meta(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    #[cfg(not(unix))]
    {
        let sm = fs::symlink_metadata(path)?;
        if sm.file_type().is_symlink() || !sm.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "vault.meta is not a regular file",
            ));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.len() > node::vault::MAX_VAULT_META_BYTES as u64 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "vault.meta is not a bounded regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(m.len() as usize);
    f.take(node::vault::MAX_VAULT_META_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > node::vault::MAX_VAULT_META_BYTES {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "vault.meta exceeds maximum size",
        ));
    }
    Ok(bytes)
}

/// Roll back registration of an unused slot. An existing directory or symlink
/// keeps its registration, including when import published before reporting an error.
pub(super) fn discard_unused_profile(root_dir: &str, id: &str) -> Result<()> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    let root = Path::new(root_dir);
    let mut reg = load_registry(root)?;
    let Some(index) = reg.profiles.iter().position(|p| p.id == id) else {
        return Ok(());
    };
    let dir = root.join(&reg.profiles[index].rel_dir);
    match fs::symlink_metadata(&dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            reg.remove_entry(index);
            save_registry(root, &reg)
        }
        Err(e) => Err(e).with_context(|| format!("inspecting {}", dir.display())),
    }
}

/// Remove profile `id` and delete its local data directory on disk.
///
/// Refuses if `running_data_dir` matches the profile's directory (the caller
/// must stop the active node first). Returns the newly active profile, or
/// `None` if no profiles remain.
pub fn delete_profile(
    root_dir: &str,
    id: &str,
    running_data_dir: Option<&PathBuf>,
) -> Result<Option<Profile>> {
    let _g = PROFILES_LOCK.lock().expect("profiles lock");
    validate_id(id)?;
    let root = Path::new(root_dir);
    let mut reg = load_registry(root)?;
    let Some(idx) = reg.profiles.iter().position(|p| p.id == id) else {
        bail!("unknown profile {id}");
    };
    let entry = &reg.profiles[idx];
    validate_rel_dir(&entry.rel_dir, &entry.id)?;
    let dir = root.join(&entry.rel_dir);
    if let Some(running) = running_data_dir {
        let same = match (fs::canonicalize(running), fs::canonicalize(&dir)) {
            (Ok(a), Ok(b)) => a == b,
            _ => running == &dir,
        };
        ensure!(
            !same,
            "cannot remove profile {id} while its node is running; stop it first"
        );
    }
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "refusing to remove symlinked profile directory {}",
                dir.display()
            );
            crate::vault::clear_monotonic_lockout(&dir);
            // Crypto-shred critical key files + sync dir before recursive removal.
            for critical in [node::vault::VAULT_META_FILE, "node.key"] {
                let _ = fs::remove_file(dir.join(critical));
            }
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(&dir) {
                let _ = d.sync_all();
            }
            fs::remove_dir_all(&dir)
                .with_context(|| format!("removing profile directory {}", dir.display()))?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            crate::vault::clear_monotonic_lockout(&dir);
        }
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
    }
    reg.remove_entry(idx);
    save_registry(root, &reg)?;
    let active = reg.active.as_deref();
    Ok(reg
        .profiles
        .iter()
        .find(|p| Some(p.id.as_str()) == active)
        .map(|p| enrich(root, p, active)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn empty_root_returns_no_profiles_without_writing_registry() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();
        assert!(list_profiles(root).unwrap().is_empty());
        assert!(!tmp.path().join(REGISTRY_FILE).exists());
    }

    #[test]
    fn legacy_node_dir_is_adopted_in_place() {
        let tmp = tempdir().unwrap();
        let node_dir = tmp.path().join("node");
        fs::create_dir_all(&node_dir).unwrap();
        fs::write(
            node_dir.join("node.conf"),
            "version 2\nname old # comment\nname\tphone # active\n",
        )
        .unwrap();
        let key = NodeKey::load_or_create(&node_dir.join("node.key")).unwrap();
        let expected_id = HEXLOWER.encode(&key.node_id());

        let root = tmp.path().to_str().unwrap();
        let list = list_profiles(root).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "default");
        assert!(list[0].active);
        assert_eq!(list[0].data_dir, node_dir.to_string_lossy());
        assert_eq!(list[0].node_id.as_deref(), Some(expected_id.as_str()));
        assert_eq!(list[0].device_name.as_deref(), Some("phone"));
        assert!(tmp.path().join(REGISTRY_FILE).exists());
    }

    #[test]
    fn create_switch_rename_meta_and_delete_profiles() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();

        let p1 = create_profile(root, "Home").unwrap();
        assert!(p1.active);
        assert_eq!(p1.label, "Home");

        let p2 = create_profile(root, "Work").unwrap();
        assert!(!p2.active);
        assert_eq!(p2.label, "Work");

        let switched = set_active_profile(root, &p2.id).unwrap();
        assert!(switched.active);

        let renamed = rename_profile(root, &p2.id, "Field Ops").unwrap();
        assert_eq!(renamed.label, "Field Ops");

        update_profile_meta(root, &p2.id, Some("Field Phone"), Some("ops-gw")).unwrap();
        let all = list_profiles(root).unwrap();
        assert_eq!(all.len(), 2);
        let f2 = all.iter().find(|p| p.id == p2.id).unwrap();
        assert!(f2.active);
        assert_eq!(f2.device_name.as_deref(), Some("Field Phone"));
        assert_eq!(f2.network_name.as_deref(), Some("ops-gw"));

        // Clearing network_name with Some("") resets it to None while preserving device_name.
        update_profile_meta(root, &p2.id, None, Some("")).unwrap();
        let f2_cleared = list_profiles(root)
            .unwrap()
            .into_iter()
            .find(|p| p.id == p2.id)
            .unwrap();
        assert_eq!(f2_cleared.device_name.as_deref(), Some("Field Phone"));
        assert_eq!(f2_cleared.network_name, None);

        // Refuses deleting while marked running (even via non-canonical path).
        let running_dir = PathBuf::from(&p2.data_dir);
        fs::create_dir_all(&running_dir).unwrap();
        let non_canon = running_dir.join("..").join(&p2.id);
        assert!(delete_profile(root, &p2.id, Some(&non_canon)).is_err());

        // Deleting active profile promotes remaining profile.
        let next = delete_profile(root, &p2.id, None).unwrap();
        assert_eq!(next.as_ref().map(|p| p.id.as_str()), Some(p1.id.as_str()));
        assert_eq!(list_profiles(root).unwrap().len(), 1);

        // Deleting last profile leaves empty list.
        let none = delete_profile(root, &p1.id, None).unwrap();
        assert!(none.is_none());
        assert!(list_profiles(root).unwrap().is_empty());

        // Re-adopts `<root>/node` even when `profiles.json` already exists with `profiles: []`.
        let legacy_dir = tmp.path().join("node");
        fs::create_dir_all(&legacy_dir).unwrap();
        fs::write(legacy_dir.join("node.conf"), "version 2\nname fresh\n").unwrap();
        let adopted = list_profiles(root).unwrap();
        assert_eq!(adopted.len(), 1);
        assert_eq!(adopted[0].id, "default");
        assert!(adopted[0].active);
    }

    #[test]
    fn rejects_invalid_labels_versions_duplicates_and_path_traversal() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();
        assert!(set_active_profile(root, "../evil").is_err());
        assert!(delete_profile(root, "..", None).is_err());
        assert!(rename_profile(root, "a/b", "x").is_err());
        assert!(create_profile(root, "bad\nlabel").is_err());
        assert!(create_profile(root, &"a".repeat(65)).is_err());

        // Unsupported version rejected.
        fs::write(
            tmp.path().join(REGISTRY_FILE),
            r#"{"version":99,"active":null,"profiles":[]}"#,
        )
        .unwrap();
        assert!(list_profiles(root).is_err());

        // Duplicate IDs rejected.
        fs::write(
            tmp.path().join(REGISTRY_FILE),
            r#"{"version":1,"active":"p1","profiles":[{"id":"p1","label":"A","rel_dir":"profiles/p1"},{"id":"p1","label":"B","rel_dir":"profiles/p1"}]}"#,
        )
        .unwrap();
        assert!(list_profiles(root).is_err());

        // Dangling active ID repaired to first profile.
        fs::write(
            tmp.path().join(REGISTRY_FILE),
            r#"{"version":1,"active":"gone","profiles":[{"id":"p1","label":"A","rel_dir":"profiles/p1"}]}"#,
        )
        .unwrap();
        let repaired = list_profiles(root).unwrap();
        assert_eq!(repaired.len(), 1);
        assert!(repaired[0].active);
    }

    #[cfg(unix)]
    #[test]
    fn delete_profile_refuses_symlinked_directory_and_canonical_running_dir() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();
        let p = create_profile(root, "Sym").unwrap();
        let real_dir = tmp.path().join("real_target");
        fs::create_dir_all(&real_dir).unwrap();
        let parent = Path::new(&p.data_dir).parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        symlink(&real_dir, &p.data_dir).unwrap();
        assert!(delete_profile(root, &p.id, None).is_err());
        assert!(real_dir.exists());

        // Symlinked root comparison for running_data_dir.
        let p2 = create_profile(root, "Canon").unwrap();
        fs::create_dir_all(&p2.data_dir).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&p2.data_dir, &alias).unwrap();
        assert!(delete_profile(root, &p2.id, Some(&alias)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ownership_scan_returns_no_alias_when_a_sibling_cannot_be_checked() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let root = tmp.path().to_str().unwrap();
        let p1 = create_profile(root, "One").unwrap();
        let p2 = create_profile(root, "Two").unwrap();
        let (d1, d2) = (Path::new(&p1.data_dir), Path::new(&p2.data_dir));
        fs::create_dir_all(d1).unwrap();
        let aliases = vec!["alias".to_owned()];
        let scan = |root_dir| filter_unshared_aliases(root_dir, d1, aliases.clone());

        // A sibling directory that does not exist names no key.
        let _ = fs::remove_dir_all(d2);
        assert_eq!(scan(Some(tmp.path())), aliases);
        assert_eq!(scan(None), aliases);

        // A sibling whose `vault.meta` is not a regular file cannot be checked.
        fs::create_dir_all(d2.join("vault.meta")).unwrap();
        assert!(scan(Some(tmp.path())).is_empty());
        fs::remove_dir(d2.join("vault.meta")).unwrap();
        assert_eq!(scan(Some(tmp.path())), aliases);

        // Mode 0o000 denies lookups inside a directory, except to root.
        let deny = |dir: &Path| {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
            fs::read_dir(dir).is_err()
        };
        let allow = |dir: &Path| {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        };

        // A sibling directory that cannot be searched.
        let denied = deny(d2);
        let scanned = scan(Some(tmp.path()));
        allow(d2);
        if denied {
            assert!(scanned.is_empty());
        }

        // A root directory that cannot be searched hides the registry, whether
        // the root was inferred or supplied by the caller.
        let denied = deny(tmp.path());
        let scanned = (scan(None), scan(Some(tmp.path())));
        allow(tmp.path());
        if denied {
            assert!(scanned.0.is_empty());
            assert!(scanned.1.is_empty());
        }

        // A sibling registered at a symlink is not inspected.
        let elsewhere = tempdir().unwrap();
        let _ = fs::remove_dir_all(d2);
        std::os::unix::fs::symlink(elsewhere.path(), d2).unwrap();
        assert!(scan(Some(tmp.path())).is_empty());
        assert!(scan(None).is_empty());

        // A registry entry that is not a regular file (here a dangling
        // symlink) is not an absent registry.
        fs::remove_file(d2).unwrap();
        let registry = tmp.path().join(REGISTRY_FILE);
        fs::remove_file(&registry).unwrap();
        assert_eq!(scan(Some(tmp.path())), aliases);
        std::os::unix::fs::symlink(tmp.path().join("gone.json"), &registry).unwrap();
        assert!(scan(Some(tmp.path())).is_empty());
        assert!(scan(None).is_empty());
        assert!(load_registry(tmp.path()).is_err());
    }
}
