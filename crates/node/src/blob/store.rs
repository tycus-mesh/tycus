//! Filesystem-backed mailbox blob storage with 30-day TTL and fair-share
//! eviction (spec/media.md §5).
//!
//! Layout:
//! - `<root>/<group_tag_hex>/<blob_id_hex>` — immutable ciphertext file (0600),
//!   with its `mtime` set to `stored_at_s` on the mailbox's node clock so TTL
//!   and eviction order survive restarts without touching SQLite.
//! - `<root>/.tmp/` — incomplete uploads staged here and swept on startup.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context as _, Result, ensure};
use mesh_core::GroupTag;
use tokio::sync::watch;

use super::BLOB_ID_LEN;
use crate::config::{MIN_BLOB_CHARGED_BYTES, hex};

/// Staging directory name inside the blob root (spec/media.md §5).
const TMP_DIR: &str = ".tmp";

/// Minimum charged bytes per stored blob (spec/media.md §5), matching
/// filesystem block and per-object metadata/index overhead.
pub const MIN_CHARGED_BYTES: u64 = MIN_BLOB_CHARGED_BYTES;

/// Default global cap on total stored blobs across all groups (spec/media.md §5),
/// bounding inode consumption, startup scan time, and in-memory index size even
/// when `mailbox_blobs` is very large.
pub const MAX_BLOBS: usize = 131_072;

/// Charged byte cost of a blob of ciphertext length `size` against
/// `mailbox_blobs` and staging free-space accounting.
pub fn charged_bytes(size: u32) -> u64 {
    u64::from(size).max(MIN_CHARGED_BYTES)
}

#[derive(Clone, Copy, Debug)]
struct BlobEntry {
    size: u32,
    stored_at_s: i64,
}

#[derive(Default, Debug)]
struct GroupIndex {
    charged_bytes: u64,
    blobs: HashMap<[u8; BLOB_ID_LEN], BlobEntry>,
    /// Oldest-first ordering within the group: `(stored_at_s, blob_id)`.
    by_age: BTreeSet<(i64, [u8; BLOB_ID_LEN])>,
}

#[derive(Default, Debug)]
struct Index {
    total_charged_bytes: u64,
    total_blobs: usize,
    groups: HashMap<GroupTag, GroupIndex>,
    /// Groups ordered by most charged bytes first, ties broken by smallest `GroupTag`.
    by_weight: BTreeSet<(Reverse<u64>, GroupTag)>,
    /// Groups ordered by most blobs first, ties broken by most charged bytes, then smallest `GroupTag`.
    by_count: BTreeSet<(Reverse<usize>, Reverse<u64>, GroupTag)>,
    /// Global oldest-first index for O(E log N) TTL sweeps.
    by_age_global: BTreeSet<(i64, GroupTag, [u8; BLOB_ID_LEN])>,
    /// Incremented on every `remove_group(tag)` under lock to invalidate in-flight commits.
    group_epochs: HashMap<GroupTag, u64>,
    /// Incremented on any capability or network revocation to serialize final commits with auth.
    revocation_epoch: u64,
}

impl Index {
    fn find(&self, tag: GroupTag, id: &[u8; BLOB_ID_LEN]) -> Option<BlobEntry> {
        self.groups.get(&tag)?.blobs.get(id).copied()
    }

    fn group_bytes(&self, tag: GroupTag) -> u64 {
        self.groups.get(&tag).map_or(0, |g| g.charged_bytes)
    }

    fn group_epoch(&self, tag: GroupTag) -> u64 {
        self.group_epochs.get(&tag).copied().unwrap_or(0)
    }

    fn insert(&mut self, tag: GroupTag, id: [u8; BLOB_ID_LEN], size: u32, stored_at_s: i64) {
        let charged = charged_bytes(size);
        if let Some(g) = self.groups.get(&tag) {
            self.by_weight.remove(&(Reverse(g.charged_bytes), tag));
            self.by_count
                .remove(&(Reverse(g.blobs.len()), Reverse(g.charged_bytes), tag));
        }
        let g = self.groups.entry(tag).or_default();
        let prev = g.blobs.insert(id, BlobEntry { size, stored_at_s });
        debug_assert!(prev.is_none(), "duplicate blob insert into index");
        g.by_age.insert((stored_at_s, id));
        g.charged_bytes += charged;
        self.total_charged_bytes += charged;
        self.total_blobs += 1;
        self.by_age_global.insert((stored_at_s, tag, id));
        self.by_weight.insert((Reverse(g.charged_bytes), tag));
        self.by_count
            .insert((Reverse(g.blobs.len()), Reverse(g.charged_bytes), tag));
    }

    /// Remove `(tag, id)` from the index, returning `true` if `tag` now holds no blobs.
    fn remove_blob(&mut self, tag: GroupTag, id: &[u8; BLOB_ID_LEN]) -> bool {
        let Some(g) = self.groups.get_mut(&tag) else {
            return true;
        };
        let old_charged = g.charged_bytes;
        let old_count = g.blobs.len();
        let Some(entry) = g.blobs.remove(id) else {
            return g.blobs.is_empty();
        };
        self.by_weight.remove(&(Reverse(old_charged), tag));
        self.by_count
            .remove(&(Reverse(old_count), Reverse(old_charged), tag));
        g.by_age.remove(&(entry.stored_at_s, *id));
        self.by_age_global.remove(&(entry.stored_at_s, tag, *id));
        let charged = charged_bytes(entry.size);
        g.charged_bytes -= charged;
        self.total_charged_bytes -= charged;
        self.total_blobs -= 1;
        if g.blobs.is_empty() {
            self.groups.remove(&tag);
            true
        } else {
            self.by_weight.insert((Reverse(g.charged_bytes), tag));
            self.by_count
                .insert((Reverse(g.blobs.len()), Reverse(g.charged_bytes), tag));
            false
        }
    }

    /// Remove every entry for `tag` from the index, returning how many were removed.
    fn remove_group(&mut self, tag: GroupTag) -> usize {
        let Some(g) = self.groups.remove(&tag) else {
            return 0;
        };
        let count = g.blobs.len();
        self.by_weight.remove(&(Reverse(g.charged_bytes), tag));
        self.by_count
            .remove(&(Reverse(count), Reverse(g.charged_bytes), tag));
        for &(stored_at_s, id) in &g.by_age {
            self.by_age_global.remove(&(stored_at_s, tag, id));
        }
        self.total_charged_bytes -= g.charged_bytes;
        self.total_blobs -= count;
        count
    }

    fn oldest_evictable(
        g: &GroupIndex,
        tag: GroupTag,
        just_committed: Option<(GroupTag, [u8; BLOB_ID_LEN])>,
    ) -> Option<[u8; BLOB_ID_LEN]> {
        g.by_age
            .iter()
            .map(|&(_, id)| id)
            .find(|&id| just_committed != Some((tag, id)))
    }

    /// Fair-share eviction by charged bytes (spec/media.md §5), never evicting
    /// `just_committed`:
    /// 1. Select the group holding the most charged blob bytes (ties broken by
    ///    lexicographically smallest `GroupTag`) with at least one evictable blob.
    /// 2. Select that group's oldest evictable blob by `(stored_at_s, id)`.
    fn pick_victim_by_bytes(
        &self,
        just_committed: Option<(GroupTag, [u8; BLOB_ID_LEN])>,
    ) -> Option<(GroupTag, [u8; BLOB_ID_LEN])> {
        for &(_, tag) in &self.by_weight {
            if let Some(g) = self.groups.get(&tag)
                && let Some(id) = Self::oldest_evictable(g, tag, just_committed)
            {
                return Some((tag, id));
            }
        }
        None
    }

    /// Fair-share eviction by blob count when total blobs exceed `max_blobs`,
    /// never evicting `just_committed`: selects the group with the most blobs
    /// (ties broken by most charged bytes, then smallest `GroupTag`), and its
    /// oldest evictable blob.
    fn pick_victim_by_count(
        &self,
        just_committed: Option<(GroupTag, [u8; BLOB_ID_LEN])>,
    ) -> Option<(GroupTag, [u8; BLOB_ID_LEN])> {
        for &(_, _, tag) in &self.by_count {
            if let Some(g) = self.groups.get(&tag)
                && let Some(id) = Self::oldest_evictable(g, tag, just_committed)
            {
                return Some((tag, id));
            }
        }
        None
    }
}

/// Outcome of committing a staged blob file into [`BlobStore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    /// Newly committed; `evicted` is the number of older blobs evicted to stay
    /// within the configured cap and object limit.
    Stored { evicted: usize },
    /// An identical `(tag, blob_id)` with the same size was already stored.
    AlreadyStored,
    /// `(tag, blob_id)` exists with a different size.
    SizeConflict,
    /// The blob's charged size exceeds the configured `mailbox_blobs` total cap.
    ExceedsCap,
    /// The group was removed before this upload could be committed.
    GroupRemoved,
}

/// Result of [`BlobStore::commit_guarded`], allowing the caller to re-verify
/// authorization without discarding the staged file if an unrelated revocation
/// occurred between auth check and lock acquisition.
pub(super) enum GuardedCommit {
    Outcome(CommitOutcome),
    RetryAuth(StagedBlob),
}

/// A temporary upload file under `<root>/.tmp/`. Automatically deleted on drop
/// unless committed via [`BlobStore::commit`].
pub struct StagedBlob {
    path: PathBuf,
    file: Option<File>,
    armed: bool,
    reservation: Option<StagingReservation>,
}

impl StagedBlob {
    pub fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("staged blob file open")
    }

    pub fn take_file(&mut self) -> File {
        self.file.take().expect("staged blob file open")
    }

    pub fn put_file(&mut self, f: File) {
        self.file = Some(f);
    }

    /// After a successful write the filesystem free-space sample accounts for
    /// these bytes. Only the unwritten portion of the reservation remains.
    pub(super) fn write_reserved(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.file_mut().write_all(bytes)?;
        let reservation = self.reservation.as_mut().expect("reserved staging file");
        let release = (bytes.len() as u64).min(reservation.remaining);
        reservation.remaining -= release;
        reservation.space.lock().expect("blob space").staging -= release;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagedBlob {
    fn drop(&mut self) {
        self.file.take();
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Default)]
struct SpaceClaims {
    staging: u64,
    pending_database: u64,
}

impl SpaceClaims {
    fn available(&self, free: u64) -> u64 {
        free.saturating_sub(self.staging)
            .saturating_sub(self.pending_database)
    }

    fn reserve(&mut self, free: u64, size: u64, floor: u64) -> bool {
        if self.available(free).saturating_sub(floor) < size {
            return false;
        }
        self.staging += size;
        true
    }
}

/// Travels with the file, including during a blocking write after stream cancellation.
struct StagingReservation {
    space: Arc<Mutex<SpaceClaims>>,
    remaining: u64,
}

impl Drop for StagingReservation {
    fn drop(&mut self) {
        self.space.lock().expect("blob space").staging -= self.remaining;
    }
}

/// Mailbox blob store backed by immutable files under `root`.
pub struct BlobStore {
    root: PathBuf,
    cap: u64,
    max_blobs: usize,
    index: Mutex<Index>,
    next_tmp: AtomicUsize,
    space: Arc<Mutex<SpaceClaims>>,
    change_tx: watch::Sender<u64>,
}

impl BlobStore {
    /// Whether `root` already holds any stored blob files (ignoring `.tmp/`
    /// and empty group directories). Used at startup when `mailbox_blobs` is
    /// omitted from configuration (spec/media.md §5).
    pub fn has_blobs(root: &Path) -> Result<bool> {
        if !root.exists() {
            return Ok(false);
        }
        let mut tag_buf = [0u8; 16];
        let mut id_buf = [0u8; BLOB_ID_LEN];
        for entry in fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if s == TMP_DIR || !parse_hex(s, &mut tag_buf) || !entry.file_type()?.is_dir() {
                continue;
            }
            for blob in fs::read_dir(entry.path())? {
                let blob = blob?;
                let bname = blob.file_name();
                if let Some(bs) = bname.to_str()
                    && parse_hex(bs, &mut id_buf)
                    && blob.file_type()?.is_file()
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Open (or create) the blob store at `root` with total charged-byte cap
    /// `cap` and default global object cap [`MAX_BLOBS`]: creates `root` and
    /// `root/.tmp` (mode 0700), refuses a directory open to others, sweeps
    /// stale staging files, scans existing blobs into memory, and reconciles
    /// them against `cap` and [`MAX_BLOBS`].
    pub fn open(root: PathBuf, cap: u64) -> Result<Self> {
        Self::open_with_max_blobs(root, cap, MAX_BLOBS)
    }

    /// Open (or create) the blob store with an explicit global object cap.
    pub fn open_with_max_blobs(root: PathBuf, cap: u64, max_blobs: usize) -> Result<Self> {
        ensure!(
            cap >= MIN_CHARGED_BYTES,
            "mailbox_blobs cap {cap} must be at least {MIN_CHARGED_BYTES} bytes"
        );
        ensure!(max_blobs >= 1, "blob max_blobs must be at least 1");
        ensure_private_dir(&root)?;
        let tmp = root.join(TMP_DIR);
        ensure_private_dir(&tmp)?;

        // Sweep incomplete uploads left from a prior crash (spec/media.md §5).
        for entry in fs::read_dir(&tmp).with_context(|| format!("sweeping {}", tmp.display()))? {
            let entry = entry?;
            let p = entry.path();
            if entry.file_type()?.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }

        // Scan existing blobs.
        let mut index = Index::default();
        let mut tag_bytes = [0u8; 16];
        let mut blob_id = [0u8; BLOB_ID_LEN];
        for entry in fs::read_dir(&root).with_context(|| format!("scanning {}", root.display()))? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(tag_str) = name.to_str() else {
                continue;
            };
            if tag_str == TMP_DIR
                || !parse_hex(tag_str, &mut tag_bytes)
                || !entry.file_type()?.is_dir()
            {
                continue;
            }
            let tag = GroupTag(tag_bytes);
            for blob_entry in fs::read_dir(entry.path())? {
                let blob_entry = blob_entry?;
                let bname = blob_entry.file_name();
                let Some(id_str) = bname.to_str() else {
                    continue;
                };
                if !parse_hex(id_str, &mut blob_id) {
                    continue;
                }
                let meta = blob_entry.metadata()?;
                if !meta.is_file() {
                    continue;
                }
                let Ok(size) = u32::try_from(meta.len()) else {
                    continue;
                };
                let stored_at_s = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                index.insert(tag, blob_id, size, stored_at_s);
            }
        }

        let (change_tx, _) = watch::channel(0u64);
        let store = Self {
            root,
            cap,
            max_blobs,
            index: Mutex::new(index),
            next_tmp: AtomicUsize::new(1),
            space: Arc::default(),
            change_tx,
        };
        // Reconcile existing blobs against `cap` and `max_blobs` using the
        // same charged-byte accounting and fair-share eviction as live commits.
        {
            let mut idx = store.index.lock().expect("blob index");
            store.evict_locked(&mut idx, None);
        }
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// Total charged bytes across all stored blobs (each blob charged at least
    /// [`MIN_CHARGED_BYTES`]).
    pub fn total_bytes(&self) -> u64 {
        self.index.lock().expect("blob index").total_charged_bytes
    }

    /// Total charged bytes held by `tag` (used for fair-share eviction).
    pub fn group_bytes(&self, tag: GroupTag) -> u64 {
        self.index.lock().expect("blob index").group_bytes(tag)
    }

    pub fn blob_count(&self) -> usize {
        self.index.lock().expect("blob index").total_blobs
    }

    /// Stored ciphertext size of `(tag, blob_id)`, if present.
    pub fn stat(&self, tag: GroupTag, blob_id: &[u8; BLOB_ID_LEN]) -> Option<u32> {
        self.index
            .lock()
            .expect("blob index")
            .find(tag, blob_id)
            .map(|e| e.size)
    }

    /// Snapshot `(group_epoch, revocation_epoch)` under the index lock.
    pub fn epochs(&self, tag: GroupTag) -> (u64, u64) {
        let idx = self.index.lock().expect("blob index");
        (idx.group_epoch(tag), idx.revocation_epoch)
    }

    /// Current removal epoch for `tag`.
    pub fn group_epoch(&self, tag: GroupTag) -> u64 {
        self.index.lock().expect("blob index").group_epoch(tag)
    }

    /// Record that a group or network revocation was applied, waking in-flight
    /// uploads and forcing any racing commit to re-check authorization.
    pub fn note_revocation(&self) {
        {
            let mut idx = self.index.lock().expect("blob index");
            idx.revocation_epoch = idx.revocation_epoch.wrapping_add(1);
        }
        self.notify_change();
    }

    /// Subscribe to group-removal and revocation notifications so in-flight
    /// uploads can abort promptly instead of waiting for EOF or idle timeout.
    pub(super) fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_tx.subscribe()
    }

    fn notify_change(&self) {
        self.change_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Open a stored blob for streaming reads, returning its open file handle
    /// and exact stored ciphertext size.
    pub fn open_for_read(
        &self,
        tag: GroupTag,
        blob_id: &[u8; BLOB_ID_LEN],
    ) -> Result<Option<(File, u32)>> {
        let Some(size) = self.stat(tag, blob_id) else {
            return Ok(None);
        };
        let path = self.blob_path(tag, blob_id);
        match File::open(&path) {
            Ok(f) => Ok(Some((f, size))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening blob {}", path.display())),
        }
    }

    pub(crate) fn set_pending_database(&self, bytes: u64) {
        self.space.lock().expect("blob space").pending_database = bytes;
    }

    pub(crate) fn available_bytes(&self) -> u64 {
        let space = self.space.lock().expect("blob space");
        space.available(self.free_bytes())
    }

    pub(super) fn reserve_staging(&self, size: u32, reserve: u64) -> Result<Option<StagedBlob>> {
        let charged = charged_bytes(size);
        let mut space = self.space.lock().expect("blob space");
        if !space.reserve(self.free_bytes(), charged, reserve) {
            return Ok(None);
        }
        drop(space);
        let reservation = StagingReservation {
            space: self.space.clone(),
            remaining: charged,
        };
        let mut staged = self.create_staging()?;
        staged.reservation = Some(reservation);
        Ok(Some(staged))
    }

    /// Create a fresh private staging file inside `<root>/.tmp/`.
    pub fn create_staging(&self) -> Result<StagedBlob> {
        let seq = self.next_tmp.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = self.root.join(TMP_DIR).join(format!("upload-{pid}-{seq}"));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("creating staging file {}", path.display()))?;
        Ok(StagedBlob {
            path,
            file: Some(file),
            armed: true,
            reservation: None,
        })
    }

    /// Commit a fully written and hash-verified staged file into place,
    /// running fair-share eviction if total charged bytes exceed `cap` or
    /// total objects exceed `max_blobs` (spec/media.md §5).
    pub fn commit(
        &self,
        mut staged: StagedBlob,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        size: u32,
        stored_at_s: i64,
    ) -> Result<CommitOutcome> {
        if charged_bytes(size) > self.cap {
            return Ok(CommitOutcome::ExceedsCap);
        }
        sync_staged(&mut staged, stored_at_s)?;
        let outcome = {
            let mut idx = self.index.lock().expect("blob index");
            self.commit_locked(&mut idx, &mut staged, tag, blob_id, size, stored_at_s)?
        };
        drop(staged);
        Ok(outcome)
    }

    /// Commit `staged` only if neither `tag`'s removal epoch nor the global
    /// revocation epoch changed since the caller last verified authorization.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn commit_guarded(
        &self,
        mut staged: StagedBlob,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        size: u32,
        stored_at_s: i64,
        expected_group_epoch: u64,
        expected_rev_epoch: u64,
    ) -> Result<GuardedCommit> {
        if charged_bytes(size) > self.cap {
            return Ok(GuardedCommit::Outcome(CommitOutcome::ExceedsCap));
        }
        sync_staged(&mut staged, stored_at_s)?;
        let result = {
            let mut idx = self.index.lock().expect("blob index");
            if idx.group_epoch(tag) != expected_group_epoch {
                Ok(None)
            } else if idx.revocation_epoch != expected_rev_epoch {
                return Ok(GuardedCommit::RetryAuth(staged));
            } else {
                self.commit_locked(&mut idx, &mut staged, tag, blob_id, size, stored_at_s)
                    .map(Some)
            }
        }?;
        drop(staged);
        Ok(match result {
            Some(outcome) => GuardedCommit::Outcome(outcome),
            None => GuardedCommit::Outcome(CommitOutcome::GroupRemoved),
        })
    }

    fn commit_locked(
        &self,
        idx: &mut Index,
        staged: &mut StagedBlob,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        size: u32,
        stored_at_s: i64,
    ) -> Result<CommitOutcome> {
        if let Some(existing) = idx.find(tag, &blob_id) {
            return if existing.size == size {
                Ok(CommitOutcome::AlreadyStored)
            } else {
                Ok(CommitOutcome::SizeConflict)
            };
        }

        let group_dir = self.group_dir(tag);
        ensure_private_dir(&group_dir)?;
        let dst = self.blob_path(tag, &blob_id);
        fs::rename(&staged.path, &dst)
            .with_context(|| format!("renaming {} -> {}", staged.path.display(), dst.display()))?;
        staged.disarm();

        idx.insert(tag, blob_id, size, stored_at_s);
        let evicted = self.evict_locked(idx, Some((tag, blob_id)));
        Ok(CommitOutcome::Stored { evicted })
    }

    fn evict_locked(
        &self,
        idx: &mut Index,
        just_committed: Option<(GroupTag, [u8; BLOB_ID_LEN])>,
    ) -> usize {
        let mut evicted = 0usize;
        while idx.total_charged_bytes > self.cap || idx.total_blobs > self.max_blobs {
            let victim = if idx.total_charged_bytes > self.cap {
                idx.pick_victim_by_bytes(just_committed)
            } else {
                idx.pick_victim_by_count(just_committed)
            };
            let Some((v_tag, v_id)) = victim else {
                break;
            };
            let group_empty = idx.remove_blob(v_tag, &v_id);
            let _ = fs::remove_file(self.blob_path(v_tag, &v_id));
            if group_empty {
                let _ = fs::remove_dir(self.group_dir(v_tag));
            }
            evicted += 1;
        }
        evicted
    }

    /// Remove every blob stored for `tag` and delete its group directory
    /// (called when the mailbox is revoked from `tag`, spec/media.md §5).
    ///
    /// Holds the index lock across directory removal and advances `tag`'s
    /// removal epoch so no concurrent commit can interleave or recreate the
    /// directory.
    pub fn remove_group(&self, tag: GroupTag) -> Result<usize> {
        let (removed, dir_res) = {
            let mut idx = self.index.lock().expect("blob index");
            let epoch = idx.group_epochs.entry(tag).or_default();
            *epoch = epoch.wrapping_add(1);
            let removed = idx.remove_group(tag);
            let dir = self.group_dir(tag);
            let dir_res = match fs::remove_dir_all(&dir) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("removing {}", dir.display())),
            };
            (removed, dir_res)
        };
        self.notify_change();
        dir_res?;
        Ok(removed)
    }

    /// Drop any group directories on disk that are not in `served` (reconciles
    /// after a crash between SQLite dropping a revoked group and filesystem
    /// cleanup).
    pub fn prune_unserved(&self, served: &BTreeSet<GroupTag>) -> Result<usize> {
        let stale: Vec<GroupTag> = {
            let idx = self.index.lock().expect("blob index");
            idx.groups
                .keys()
                .copied()
                .filter(|tag| !served.contains(tag))
                .collect()
        };
        let mut total = 0;
        for tag in stale {
            total += self.remove_group(tag)?;
        }
        Ok(total)
    }

    /// Delete every blob whose `stored_at_s < before_s` (30-day TTL sweep,
    /// spec/media.md §5).
    pub fn sweep(&self, before_s: i64) -> Result<usize> {
        let mut idx = self.index.lock().expect("blob index");
        let expired: Vec<(GroupTag, [u8; BLOB_ID_LEN])> = idx
            .by_age_global
            .range(..(before_s, GroupTag([0; 16]), [0; BLOB_ID_LEN]))
            .map(|&(_, tag, id)| (tag, id))
            .collect();
        let count = expired.len();
        for (tag, id) in expired {
            let group_empty = idx.remove_blob(tag, &id);
            let _ = fs::remove_file(self.blob_path(tag, &id));
            if group_empty {
                let _ = fs::remove_dir(self.group_dir(tag));
            }
        }
        Ok(count)
    }

    /// Available bytes on the filesystem holding `self.root` (zero if
    /// `statvfs` cannot be queried).
    pub fn free_bytes(&self) -> u64 {
        let Ok(path) = std::ffi::CString::new(self.root.as_os_str().as_encoded_bytes()) else {
            return 0;
        };
        // SAFETY: `path` is a valid C string; `st` is plain data written by `statvfs`.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
            return 0;
        }
        (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
    }

    fn group_dir(&self, tag: GroupTag) -> PathBuf {
        self.root.join(hex(&tag.0))
    }

    fn blob_path(&self, tag: GroupTag, blob_id: &[u8; BLOB_ID_LEN]) -> PathBuf {
        self.group_dir(tag).join(hex(blob_id))
    }
}

fn sync_staged(staged: &mut StagedBlob, stored_at_s: i64) -> Result<()> {
    if let Some(f) = staged.file.as_mut() {
        f.flush()
            .with_context(|| format!("flushing staged blob {}", staged.path.display()))?;
        let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(stored_at_s.max(0) as u64));
        f.sync_data()
            .with_context(|| format!("syncing staged blob {}", staged.path.display()))?;
    }
    staged.file.take();
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", path.display()))?;
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "blob directory {} is open to others ({mode:o})",
        path.display()
    );
    Ok(())
}

fn parse_hex(s: &str, out: &mut [u8]) -> bool {
    if s.len() != out.len() * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let Ok(v) = u8::from_str_radix(&s[2 * i..2 * i + 2], 16) else {
            return false;
        };
        *slot = v;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::blob::MIN_CIPHER_LEN;

    fn tag(b: u8) -> GroupTag {
        GroupTag([b; 16])
    }

    fn id(b: u8) -> [u8; BLOB_ID_LEN] {
        [b; BLOB_ID_LEN]
    }

    fn id_u32(n: u32) -> [u8; BLOB_ID_LEN] {
        let mut out = [0u8; BLOB_ID_LEN];
        out[..4].copy_from_slice(&n.to_be_bytes());
        out
    }

    fn put(store: &BlobStore, g: GroupTag, bid: [u8; 32], len: usize, at_s: i64) -> CommitOutcome {
        let mut st = store.create_staging().unwrap();
        st.file_mut().write_all(&vec![0x55; len]).unwrap();
        store.commit(st, g, bid, len as u32, at_s).unwrap()
    }

    #[test]
    fn reservations_preserve_the_floor_and_include_pending_database_writes() {
        let mut space = SpaceClaims {
            pending_database: 20,
            staging: 0,
        };
        assert!(space.reserve(100, 30, 20));
        assert!(!space.reserve(100, 31, 20));
        assert!(space.reserve(100, 30, 20));
        assert!(!space.reserve(100, 1, 20));
        assert!(!space.reserve(100, 17, u64::MAX));
    }

    #[test]
    fn partial_upload_releases_its_file_and_unwritten_reservation_together() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BlobStore::open(tmp.path().join("blobs"), 16 * 1024).unwrap();
        let mut first = store.reserve_staging(160, 0).unwrap().unwrap();
        let second = store.reserve_staging(60, 0).unwrap().unwrap();
        let path = first.path().to_owned();
        first.write_reserved(&[0; 64]).unwrap();
        assert_eq!(
            store.space.lock().unwrap().staging,
            2 * MIN_CHARGED_BYTES - 64
        );
        drop(first);
        assert!(!path.exists());
        assert_eq!(store.space.lock().unwrap().staging, MIN_CHARGED_BYTES);
        drop(second);
        assert_eq!(store.space.lock().unwrap().staging, 0);
    }

    #[test]
    fn commit_read_idempotent_and_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        assert!(!BlobStore::has_blobs(&root).unwrap());
        let store = BlobStore::open(root.clone(), 8 * 1024).unwrap();

        let g = tag(1);
        let b = id(0xaa);
        assert_eq!(
            put(&store, g, b, 100, 1_000),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(store.stat(g, &b), Some(100));
        assert_eq!(store.total_bytes(), MIN_CHARGED_BYTES);
        assert!(BlobStore::has_blobs(&root).unwrap());

        // Idempotent repeat with same size.
        assert_eq!(put(&store, g, b, 100, 1_010), CommitOutcome::AlreadyStored);
        assert_eq!(store.total_bytes(), MIN_CHARGED_BYTES);

        // Same id with different size -> SizeConflict.
        assert_eq!(put(&store, g, b, 101, 1_010), CommitOutcome::SizeConflict);

        // Exceeding total cap -> ExceedsCap.
        assert_eq!(
            put(&store, g, id(0xbb), 8 * 1024 + 1, 1_010),
            CommitOutcome::ExceedsCap
        );

        // Open for read returns exact ciphertext size (not charged size).
        let (f, sz) = store.open_for_read(g, &b).unwrap().unwrap();
        assert_eq!(sz, 100);
        assert_eq!(f.metadata().unwrap().len(), 100);
    }

    #[test]
    fn fair_share_eviction_picks_heaviest_group_and_oldest_blob_and_never_evicts_new() {
        let tmp = tempfile::tempdir().unwrap();
        let store = BlobStore::open(tmp.path().join("blobs"), 20_000).unwrap();

        let g1 = tag(1);
        let g2 = tag(2);

        // Group 1 stores 2 blobs (6_000 + 6_000 = 12_000), Group 2 stores 1 blob (6_000). Total = 18_000.
        assert_eq!(
            put(&store, g1, id(1), 6_000, 100),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(
            put(&store, g1, id(2), 6_000, 200),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(
            put(&store, g2, id(3), 6_000, 50),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(store.total_bytes(), 18_000);

        // Group 2 adds a 4_096 B blob -> total 22_096 > 20_000.
        // Group 1 holds 12_000 > Group 2's 10_096, so Group 1's oldest (id(1), t=100) is evicted
        // even though Group 2 has an older blob (id(3), t=50)!
        assert_eq!(
            put(&store, g2, id(4), 4_096, 300),
            CommitOutcome::Stored { evicted: 1 }
        );
        assert_eq!(
            store.stat(g1, &id(1)),
            None,
            "heaviest group's oldest evicted"
        );
        assert_eq!(store.stat(g1, &id(2)), Some(6_000));
        assert_eq!(store.stat(g2, &id(3)), Some(6_000), "smaller group spared");
        assert_eq!(store.stat(g2, &id(4)), Some(4_096));
        assert_eq!(store.total_bytes(), 16_096);

        // Tie-break on group size: g1 has 6_000, g2 has 10_096. Add 4_096 to g1 -> both at 10_096 (total 20_192 > 20_000).
        // Let's use 3_904 -> charged 4_096; instead use a fresh store with exact clean numbers above MIN_CHARGED_BYTES.
        let store2 = BlobStore::open(tmp.path().join("blobs2"), 20_000).unwrap();
        assert_eq!(
            put(&store2, g1, id(2), 6_000, 200),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(
            put(&store2, g1, id(5), 4_096, 400),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(
            put(&store2, g2, id(3), 6_000, 50),
            CommitOutcome::Stored { evicted: 0 }
        );
        assert_eq!(
            put(&store2, g2, id(4), 4_096, 300),
            CommitOutcome::Stored { evicted: 1 }
        );
        // Clean tie-break store: cap = 25_000, g1 = 10_000 (6_000 + 4_096? use 5_000 + 5_000 = 10_000).
        let store3 = BlobStore::open(tmp.path().join("blobs3"), 25_000).unwrap();
        put(&store3, g1, id(2), 6_000, 200);
        put(&store3, g1, id(5), 5_000, 400);
        put(&store3, g2, id(3), 6_000, 50);
        put(&store3, g2, id(4), 5_000, 300);
        assert_eq!(store3.group_bytes(g1), 11_000);
        assert_eq!(store3.group_bytes(g2), 11_000);
        // Commit a 19_000 B blob into fresh group g3 (total 41_000 > 25_000).
        // g3 is heaviest (19_000), but its only blob is just-committed so it must not be evicted!
        // Eviction order:
        // 1. g1 vs g2 tied at 11_000 -> lexicographically smaller g1 loses oldest id(2) (6_000); total=35_000.
        // 2. g2 (11_000) > g1 (5_000) -> g2 loses oldest id(3) (6_000); total=29_000.
        // 3. g1 vs g2 tied at 5_000 -> lexicographically smaller g1 loses id(5) (5_000); total=24_000 <= 25_000.
        let g3 = tag(3);
        let res = put(&store3, g3, id(9), 19_000, 500);
        assert_eq!(res, CommitOutcome::Stored { evicted: 3 });
        assert_eq!(store3.stat(g1, &id(2)), None);
        assert_eq!(store3.stat(g1, &id(5)), None);
        assert_eq!(store3.stat(g2, &id(3)), None);
        assert_eq!(store3.stat(g2, &id(4)), Some(5_000), "tie-break spared g2");
        assert_eq!(
            store3.stat(g3, &id(9)),
            Some(19_000),
            "just-committed blob preserved"
        );
        assert_eq!(store3.total_bytes(), 24_000);
    }

    #[test]
    fn ttl_sweep_group_removal_and_restart_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let g1 = tag(1);
        let g2 = tag(2);

        {
            let store = BlobStore::open(root.clone(), 32 * 1024).unwrap();
            put(&store, g1, id(1), 50, 1_000_000);
            put(&store, g1, id(2), 60, 2_000_000);
            put(&store, g2, id(3), 70, 2_000_000);

            // Leave a stale staging file behind to verify startup sweep.
            let mut stale = store.create_staging().unwrap();
            stale.file_mut().write_all(b"partial").unwrap();
            stale.disarm();
        }

        // Reopen: staging dir is swept, blobs & mtimes are restored with matching charged accounting.
        let store = BlobStore::open(root.clone(), 32 * 1024).unwrap();
        assert_eq!(fs::read_dir(root.join(TMP_DIR)).unwrap().count(), 0);
        assert_eq!(store.total_bytes(), 3 * MIN_CHARGED_BYTES);
        assert_eq!(store.stat(g1, &id(1)), Some(50));
        assert_eq!(store.stat(g1, &id(2)), Some(60));
        assert_eq!(store.stat(g2, &id(3)), Some(70));

        // Sweep removes only blobs strictly older than 1_500_000.
        assert_eq!(store.sweep(1_500_000).unwrap(), 1);
        assert_eq!(store.stat(g1, &id(1)), None);
        assert_eq!(store.stat(g1, &id(2)), Some(60));
        assert_eq!(store.total_bytes(), 2 * MIN_CHARGED_BYTES);

        // Removing g2 deletes its directory and updates totals.
        assert_eq!(store.remove_group(g2).unwrap(), 1);
        assert_eq!(store.stat(g2, &id(3)), None);
        assert_eq!(store.total_bytes(), MIN_CHARGED_BYTES);
        assert!(!root.join(hex(&g2.0)).exists());

        // Dropping unserved groups cleans up g1 too.
        assert_eq!(store.prune_unserved(&BTreeSet::new()).unwrap(), 1);
        assert_eq!(store.total_bytes(), 0);
        assert!(!BlobStore::has_blobs(&root).unwrap());
    }

    #[test]
    fn small_blobs_respect_charged_budget_and_startup_reconciliation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let g1 = tag(1);
        let g2 = tag(2);
        let cap = 4 * MIN_CHARGED_BYTES;

        let store = BlobStore::open(root.clone(), cap).unwrap();
        for i in 0..10u32 {
            let group = if i % 2 == 0 { g1 } else { g2 };
            let out = put(
                &store,
                group,
                id_u32(i),
                MIN_CIPHER_LEN as usize,
                1000 + i64::from(i),
            );
            assert!(matches!(out, CommitOutcome::Stored { .. }));
        }
        assert_eq!(store.blob_count(), 4);
        assert_eq!(store.total_bytes(), cap);
        assert_eq!(store.group_bytes(g1), 2 * MIN_CHARGED_BYTES);
        assert_eq!(store.group_bytes(g2), 2 * MIN_CHARGED_BYTES);
        assert_eq!(store.stat(g2, &id_u32(9)), Some(MIN_CIPHER_LEN));

        // Reopen with the same cap: startup accounting matches live accounting.
        drop(store);
        let reopened = BlobStore::open(root.clone(), cap).unwrap();
        assert_eq!(reopened.blob_count(), 4);
        assert_eq!(reopened.total_bytes(), cap);
        assert_eq!(reopened.group_bytes(g1), 2 * MIN_CHARGED_BYTES);
        assert_eq!(reopened.group_bytes(g2), 2 * MIN_CHARGED_BYTES);

        // Reopen with a tighter cap: startup reconciliation evicts fairly and unlinks files.
        drop(reopened);
        let tighter = BlobStore::open(root.clone(), 2 * MIN_CHARGED_BYTES).unwrap();
        assert_eq!(tighter.blob_count(), 2);
        assert_eq!(tighter.total_bytes(), 2 * MIN_CHARGED_BYTES);
        assert_eq!(tighter.group_bytes(g1), MIN_CHARGED_BYTES);
        assert_eq!(tighter.group_bytes(g2), MIN_CHARGED_BYTES);
        let files_on_disk = fs::read_dir(root.join(hex(&g1.0))).unwrap().count()
            + fs::read_dir(root.join(hex(&g2.0))).unwrap().count();
        assert_eq!(files_on_disk, 2);
    }

    #[test]
    fn object_count_cap_evicts_most_populous_group_and_reconciles_on_open() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let g_big = tag(1);
        let g_spam = tag(2);

        let store = BlobStore::open_with_max_blobs(root.clone(), 10 * 1024 * 1024, 4).unwrap();
        put(&store, g_big, id_u32(100), 100_000, 10);
        for i in 0..6u32 {
            put(
                &store,
                g_spam,
                id_u32(i),
                MIN_CIPHER_LEN as usize,
                100 + i64::from(i),
            );
        }
        assert_eq!(store.blob_count(), 4);
        assert_eq!(
            store.stat(g_big, &id_u32(100)),
            Some(100_000),
            "object-count eviction must spare single-blob group"
        );
        // Only the 3 newest spam blobs remain alongside g_big's 1 blob.
        assert_eq!(store.stat(g_spam, &id_u32(0)), None);
        assert_eq!(store.stat(g_spam, &id_u32(2)), None);
        assert_eq!(store.stat(g_spam, &id_u32(3)), Some(MIN_CIPHER_LEN));
        assert_eq!(store.stat(g_spam, &id_u32(5)), Some(MIN_CIPHER_LEN));

        // Startup reconciliation enforces max_blobs as well.
        drop(store);
        let reopened = BlobStore::open_with_max_blobs(root, 10 * 1024 * 1024, 2).unwrap();
        assert_eq!(reopened.blob_count(), 2);
        assert_eq!(reopened.stat(g_big, &id_u32(100)), Some(100_000));
        assert_eq!(reopened.stat(g_spam, &id_u32(5)), Some(MIN_CIPHER_LEN));
    }

    #[test]
    fn bulk_eviction_of_many_small_blobs_is_indexed_and_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let count = 512usize;
        let cap = (count as u64) * MIN_CHARGED_BYTES;
        let store = BlobStore::open(root.clone(), cap).unwrap();

        for i in 0..count {
            let g = tag((i % 4) as u8 + 1);
            assert_eq!(
                put(
                    &store,
                    g,
                    id_u32(i as u32),
                    MIN_CIPHER_LEN as usize,
                    i as i64
                ),
                CommitOutcome::Stored { evicted: 0 }
            );
        }
        assert_eq!(store.blob_count(), count);
        assert_eq!(store.total_bytes(), cap);

        // One cap-sized blob evicts all 512 small blobs in O(K log N).
        let g_new = tag(9);
        let out = put(&store, g_new, id_u32(99_999), cap as usize, 10_000);
        assert_eq!(out, CommitOutcome::Stored { evicted: count });
        assert_eq!(store.blob_count(), 1);
        assert_eq!(store.total_bytes(), cap);
        assert_eq!(store.stat(g_new, &id_u32(99_999)), Some(cap as u32));
        for g_idx in 1..=4u8 {
            assert!(
                !root.join(hex(&tag(g_idx).0)).exists(),
                "evicted group directory should be removed"
            );
        }
    }

    #[test]
    fn commit_guarded_rejects_after_remove_group_and_retries_on_revocation() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let g_keep = tag(1);
        let g_drop = tag(2);

        let store = BlobStore::open(root.clone(), 2 * MIN_CHARGED_BYTES).unwrap();
        assert_eq!(
            put(&store, g_keep, id(1), MIN_CHARGED_BYTES as usize, 100),
            CommitOutcome::Stored { evicted: 0 }
        );

        let (g_epoch, r_epoch) = store.epochs(g_drop);
        let mut staged = store.create_staging().unwrap();
        staged
            .file_mut()
            .write_all(&vec![0xab; 2 * MIN_CHARGED_BYTES as usize])
            .unwrap();
        let staged_path = staged.path().to_owned();

        // Removing g_drop invalidates the staged upload before commit.
        assert_eq!(store.remove_group(g_drop).unwrap(), 0);
        let res = store
            .commit_guarded(
                staged,
                g_drop,
                id(2),
                2 * MIN_CHARGED_BYTES as u32,
                200,
                g_epoch,
                r_epoch,
            )
            .unwrap();
        assert!(matches!(
            res,
            GuardedCommit::Outcome(CommitOutcome::GroupRemoved)
        ));
        assert!(!staged_path.exists(), "rejected staging file cleaned up");
        assert!(
            !root.join(hex(&g_drop.0)).exists(),
            "removed group directory must not be recreated"
        );
        assert_eq!(
            store.stat(g_keep, &id(1)),
            Some(MIN_CHARGED_BYTES as u32),
            "other group's blobs must remain intact"
        );

        // Revocation notification forces RetryAuth without discarding staged file.
        let (g_epoch2, r_epoch2) = store.epochs(g_keep);
        let mut staged2 = store.create_staging().unwrap();
        staged2.file_mut().write_all(&[0xcd; 32]).unwrap();
        let staged2_path = staged2.path().to_owned();
        store.note_revocation();
        match store
            .commit_guarded(staged2, g_keep, id(3), 32, 300, g_epoch2, r_epoch2)
            .unwrap()
        {
            GuardedCommit::RetryAuth(returned) => {
                assert!(staged2_path.exists());
                drop(returned);
                assert!(!staged2_path.exists());
            }
            GuardedCommit::Outcome(o) => panic!("expected RetryAuth, got {o:?}"),
        }
    }
}
