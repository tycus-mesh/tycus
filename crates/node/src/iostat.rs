//! Storage I/O accounting for the node database.
//!
//! A thin SQLite VFS (`msgstat`) wraps the platform default and counts what
//! SQLite asks the filesystem to do, per database and per file kind: bytes
//! and calls written, syncs, truncates and shared-memory maps. These are
//! logical writes, as SQLite issues them; what the filesystem (jffs2 on a
//! router) then does physically is not observable here.
//!
//! Checkpoints are counted by a WAL hook that does exactly what SQLite's own
//! auto-checkpoint hook does (a PASSIVE checkpoint once the WAL holds at
//! least [`AUTOCHECKPOINT`] frames, result ignored), so measuring it does not
//! change it. Counters are `u64` behind a mutex: 32-bit MIPS has no 64-bit
//! atomics, and a byte counter must not wrap during a long soak.

use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Result, bail};
use rusqlite::ffi;
use serde::{Deserialize, Serialize};

/// The VFS name `Store::open` uses.
pub const VFS: &str = "msgstat";
/// SQLite's default auto-checkpoint threshold (WAL frames).
pub const AUTOCHECKPOINT: c_int = 1000;

/// Writes to one kind of file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIo {
    pub writes: u64,
    pub bytes: u64,
    pub syncs: u64,
    pub truncates: u64,
}

/// Checkpoints run by the WAL hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoints {
    pub count: u64,
    /// Checkpoints that returned something other than `SQLITE_OK`.
    pub failed: u64,
    /// WAL frames copied into the database, summed.
    pub frames: u64,
    /// Bytes written to the main database during checkpoints.
    pub db_bytes: u64,
    pub micros: u64,
    pub max_micros: u64,
    /// WAL file size before and after the most recent checkpoint.
    pub last_wal_before: u64,
    pub last_wal_after: u64,
}

/// I/O for one database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoStats {
    pub main: FileIo,
    pub wal: FileIo,
    pub journal: FileIo,
    pub other: FileIo,
    /// `xShmMap` calls: zero in exclusive locking mode (no `-shm` file).
    pub shm_maps: u64,
    pub checkpoints: Checkpoints,
}

#[derive(Clone, Copy)]
enum Kind {
    Main,
    Wal,
    Journal,
    Other,
}

impl IoStats {
    fn file(&mut self, k: Kind) -> &mut FileIo {
        match k {
            Kind::Main => &mut self.main,
            Kind::Wal => &mut self.wal,
            Kind::Journal => &mut self.journal,
            Kind::Other => &mut self.other,
        }
    }
}

pub type Shared = Arc<Mutex<IoStats>>;

/// Stats per main-database path, as SQLite names it (absolute).
fn registry() -> &'static Mutex<HashMap<PathBuf, Shared>> {
    static R: OnceLock<Mutex<HashMap<PathBuf, Shared>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// The counters for the database at `path` (SQLite's full pathname).
pub fn stats_for(path: &Path) -> Shared {
    registry()
        .lock()
        .unwrap()
        .entry(path.to_path_buf())
        .or_default()
        .clone()
}

#[repr(C)]
struct File {
    base: ffi::sqlite3_file,
    kind: Kind,
    /// Null for files with no database name (temp files).
    stats: *const Mutex<IoStats>,
    // The wrapped VFS's file follows (`real`).
}

/// Offset of the wrapped file: `File` rounded up to 8, the alignment
/// SQLite gives the outer one (the wrapped file holds `i64` fields, which
/// 32-bit MIPS aligns to 8).
const REAL_OFFSET: usize = (std::mem::size_of::<File>() + 7) & !7;

unsafe fn real(f: *mut ffi::sqlite3_file) -> *mut ffi::sqlite3_file {
    unsafe { (f as *mut u8).add(REAL_OFFSET) as *mut ffi::sqlite3_file }
}

unsafe fn rm(f: *mut ffi::sqlite3_file) -> &'static ffi::sqlite3_io_methods {
    unsafe { &*(*real(f)).pMethods }
}

unsafe fn count(f: *mut ffi::sqlite3_file, op: impl FnOnce(&mut IoStats, Kind)) {
    let file = unsafe { &*(f as *const File) };
    if !file.stats.is_null() {
        op(&mut unsafe { &*file.stats }.lock().unwrap(), file.kind);
    }
}

fn base() -> *mut ffi::sqlite3_vfs {
    unsafe { ffi::sqlite3_vfs_find(ptr::null()) }
}

unsafe extern "C" fn x_close(f: *mut ffi::sqlite3_file) -> c_int {
    let rc = unsafe { (rm(f).xClose.unwrap())(real(f)) };
    let file = unsafe { &mut *(f as *mut File) };
    if !file.stats.is_null() {
        // Release the reference taken in `x_open`.
        drop(unsafe { Arc::from_raw(file.stats) });
        file.stats = ptr::null();
    }
    rc
}

unsafe extern "C" fn x_read(
    f: *mut ffi::sqlite3_file,
    buf: *mut c_void,
    n: c_int,
    off: ffi::sqlite3_int64,
) -> c_int {
    unsafe { (rm(f).xRead.unwrap())(real(f), buf, n, off) }
}

unsafe extern "C" fn x_write(
    f: *mut ffi::sqlite3_file,
    buf: *const c_void,
    n: c_int,
    off: ffi::sqlite3_int64,
) -> c_int {
    let rc = unsafe { (rm(f).xWrite.unwrap())(real(f), buf, n, off) };
    unsafe {
        count(f, |s, k| {
            let io = s.file(k);
            io.writes += 1;
            io.bytes += n.max(0) as u64;
        })
    };
    rc
}

unsafe extern "C" fn x_truncate(f: *mut ffi::sqlite3_file, size: ffi::sqlite3_int64) -> c_int {
    unsafe { count(f, |s, k| s.file(k).truncates += 1) };
    unsafe { (rm(f).xTruncate.unwrap())(real(f), size) }
}

unsafe extern "C" fn x_sync(f: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    unsafe { count(f, |s, k| s.file(k).syncs += 1) };
    unsafe { (rm(f).xSync.unwrap())(real(f), flags) }
}

unsafe extern "C" fn x_file_size(f: *mut ffi::sqlite3_file, out: *mut ffi::sqlite3_int64) -> c_int {
    unsafe { (rm(f).xFileSize.unwrap())(real(f), out) }
}

unsafe extern "C" fn x_lock(f: *mut ffi::sqlite3_file, l: c_int) -> c_int {
    unsafe { (rm(f).xLock.unwrap())(real(f), l) }
}

unsafe extern "C" fn x_unlock(f: *mut ffi::sqlite3_file, l: c_int) -> c_int {
    unsafe { (rm(f).xUnlock.unwrap())(real(f), l) }
}

unsafe extern "C" fn x_check_reserved(f: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    unsafe { (rm(f).xCheckReservedLock.unwrap())(real(f), out) }
}

unsafe extern "C" fn x_file_control(
    f: *mut ffi::sqlite3_file,
    op: c_int,
    arg: *mut c_void,
) -> c_int {
    unsafe { (rm(f).xFileControl.unwrap())(real(f), op, arg) }
}

unsafe extern "C" fn x_sector_size(f: *mut ffi::sqlite3_file) -> c_int {
    unsafe { (rm(f).xSectorSize.unwrap())(real(f)) }
}

unsafe extern "C" fn x_device_characteristics(f: *mut ffi::sqlite3_file) -> c_int {
    unsafe { (rm(f).xDeviceCharacteristics.unwrap())(real(f)) }
}

unsafe extern "C" fn x_shm_map(
    f: *mut ffi::sqlite3_file,
    region: c_int,
    size: c_int,
    extend: c_int,
    out: *mut *mut c_void,
) -> c_int {
    unsafe { count(f, |s, _| s.shm_maps += 1) };
    unsafe { (rm(f).xShmMap.unwrap())(real(f), region, size, extend, out) }
}

unsafe extern "C" fn x_shm_lock(
    f: *mut ffi::sqlite3_file,
    off: c_int,
    n: c_int,
    flags: c_int,
) -> c_int {
    unsafe { (rm(f).xShmLock.unwrap())(real(f), off, n, flags) }
}

unsafe extern "C" fn x_shm_barrier(f: *mut ffi::sqlite3_file) {
    unsafe { (rm(f).xShmBarrier.unwrap())(real(f)) }
}

unsafe extern "C" fn x_shm_unmap(f: *mut ffi::sqlite3_file, delete: c_int) -> c_int {
    unsafe { (rm(f).xShmUnmap.unwrap())(real(f), delete) }
}

unsafe extern "C" fn x_fetch(
    f: *mut ffi::sqlite3_file,
    off: ffi::sqlite3_int64,
    n: c_int,
    out: *mut *mut c_void,
) -> c_int {
    unsafe { (rm(f).xFetch.unwrap())(real(f), off, n, out) }
}

unsafe extern "C" fn x_unfetch(
    f: *mut ffi::sqlite3_file,
    off: ffi::sqlite3_int64,
    p: *mut c_void,
) -> c_int {
    unsafe { (rm(f).xUnfetch.unwrap())(real(f), off, p) }
}

/// Method tables per wrapped `iVersion` (1–3), so SQLite never calls a
/// method the wrapped file lacks.
fn methods(version: c_int) -> &'static ffi::sqlite3_io_methods {
    static M: OnceLock<[ffi::sqlite3_io_methods; 3]> = OnceLock::new();
    let all = M.get_or_init(|| {
        let v = |n: c_int| ffi::sqlite3_io_methods {
            iVersion: n,
            xClose: Some(x_close),
            xRead: Some(x_read),
            xWrite: Some(x_write),
            xTruncate: Some(x_truncate),
            xSync: Some(x_sync),
            xFileSize: Some(x_file_size),
            xLock: Some(x_lock),
            xUnlock: Some(x_unlock),
            xCheckReservedLock: Some(x_check_reserved),
            xFileControl: Some(x_file_control),
            xSectorSize: Some(x_sector_size),
            xDeviceCharacteristics: Some(x_device_characteristics),
            xShmMap: (n >= 2).then_some(x_shm_map as _),
            xShmLock: (n >= 2).then_some(x_shm_lock as _),
            xShmBarrier: (n >= 2).then_some(x_shm_barrier as _),
            xShmUnmap: (n >= 2).then_some(x_shm_unmap as _),
            xFetch: (n >= 3).then_some(x_fetch as _),
            xUnfetch: (n >= 3).then_some(x_unfetch as _),
        };
        [v(1), v(2), v(3)]
    });
    &all[(version.clamp(1, 3) - 1) as usize]
}

unsafe extern "C" fn v_open(
    _vfs: *mut ffi::sqlite3_vfs,
    name: ffi::sqlite3_filename,
    f: *mut ffi::sqlite3_file,
    flags: c_int,
    out_flags: *mut c_int,
) -> c_int {
    let b = base();
    let file = f as *mut File;
    unsafe {
        (*file).base.pMethods = ptr::null();
        (*file).stats = ptr::null();
    }
    let rc = unsafe { ((*b).xOpen.unwrap())(b, name, real(f), flags, out_flags) };
    let r = unsafe { real(f) };
    if rc != ffi::SQLITE_OK {
        // SQLite won't close a file whose open failed and whose methods we
        // leave null, so close the wrapped one if it got that far.
        if unsafe { !(*r).pMethods.is_null() } {
            unsafe { ((*(*r).pMethods).xClose.unwrap())(r) };
        }
        return rc;
    }
    let kind = if flags & ffi::SQLITE_OPEN_MAIN_DB != 0 {
        Kind::Main
    } else if flags & ffi::SQLITE_OPEN_WAL != 0 {
        Kind::Wal
    } else if flags & ffi::SQLITE_OPEN_MAIN_JOURNAL != 0 {
        Kind::Journal
    } else {
        Kind::Other
    };
    let db = match kind {
        _ if name.is_null() => None,
        Kind::Main => Some(name),
        Kind::Wal | Kind::Journal => Some(unsafe { ffi::sqlite3_filename_database(name) }),
        Kind::Other => None,
    };
    let stats = db
        .and_then(|p| unsafe { CStr::from_ptr(p) }.to_str().ok())
        .map(|p| Arc::into_raw(stats_for(Path::new(p))))
        .unwrap_or(ptr::null());
    unsafe {
        (*file).kind = kind;
        (*file).stats = stats;
        (*file).base.pMethods = methods((*(*r).pMethods).iVersion);
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn v_delete(
    _v: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    sync: c_int,
) -> c_int {
    let b = base();
    unsafe { ((*b).xDelete.unwrap())(b, name, sync) }
}

unsafe extern "C" fn v_access(
    _v: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    let b = base();
    unsafe { ((*b).xAccess.unwrap())(b, name, flags, out) }
}

unsafe extern "C" fn v_full_pathname(
    _v: *mut ffi::sqlite3_vfs,
    name: *const c_char,
    n: c_int,
    out: *mut c_char,
) -> c_int {
    let b = base();
    unsafe { ((*b).xFullPathname.unwrap())(b, name, n, out) }
}

unsafe extern "C" fn v_randomness(_v: *mut ffi::sqlite3_vfs, n: c_int, out: *mut c_char) -> c_int {
    let b = base();
    unsafe { ((*b).xRandomness.unwrap())(b, n, out) }
}

unsafe extern "C" fn v_sleep(_v: *mut ffi::sqlite3_vfs, us: c_int) -> c_int {
    let b = base();
    unsafe { ((*b).xSleep.unwrap())(b, us) }
}

unsafe extern "C" fn v_current_time(_v: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    let b = base();
    unsafe { ((*b).xCurrentTime.unwrap())(b, out) }
}

unsafe extern "C" fn v_last_error(_v: *mut ffi::sqlite3_vfs, n: c_int, out: *mut c_char) -> c_int {
    let b = base();
    unsafe { ((*b).xGetLastError.unwrap())(b, n, out) }
}

unsafe extern "C" fn v_current_time_i64(
    _v: *mut ffi::sqlite3_vfs,
    out: *mut ffi::sqlite3_int64,
) -> c_int {
    let b = base();
    unsafe { ((*b).xCurrentTimeInt64.unwrap())(b, out) }
}

/// Register the counting VFS (once; not as the default).
pub fn register() -> Result<()> {
    static DONE: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let r = DONE.get_or_init(|| {
        // `sqlite3_vfs_find` initializes SQLite if needed.
        let b = base();
        if b.is_null() {
            return Err("no default SQLite VFS".into());
        }
        let name = CString::new(VFS).unwrap().into_raw();
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: 2,
            szOsFile: REAL_OFFSET as c_int + unsafe { (*b).szOsFile },
            mxPathname: unsafe { (*b).mxPathname },
            pNext: ptr::null_mut(),
            zName: name,
            pAppData: ptr::null_mut(),
            xOpen: Some(v_open),
            xDelete: Some(v_delete),
            xAccess: Some(v_access),
            xFullPathname: Some(v_full_pathname),
            // Loadable extensions are not used.
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(v_randomness),
            xSleep: Some(v_sleep),
            xCurrentTime: Some(v_current_time),
            xGetLastError: Some(v_last_error),
            xCurrentTimeInt64: Some(v_current_time_i64),
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let rc = unsafe { ffi::sqlite3_vfs_register(Box::into_raw(vfs), 0) };
        if rc == ffi::SQLITE_OK {
            Ok(())
        } else {
            Err(format!("registering the {VFS} VFS: code {rc}"))
        }
    });
    match r {
        Ok(()) => Ok(()),
        Err(e) => bail!("{e}"),
    }
}

/// The WAL hook: SQLite's auto-checkpoint, measured. `arg` is the
/// `Mutex<IoStats>` the connection's `Store` keeps alive.
unsafe extern "C" fn wal_hook(
    arg: *mut c_void,
    db: *mut ffi::sqlite3,
    name: *const c_char,
    frames: c_int,
) -> c_int {
    if frames < AUTOCHECKPOINT {
        return ffi::SQLITE_OK;
    }
    let stats = unsafe { &*(arg as *const Mutex<IoStats>) };
    let wal_size = || {
        let p = unsafe { ffi::sqlite3_db_filename(db, name) };
        (!p.is_null())
            .then(|| unsafe { CStr::from_ptr(p) }.to_str().ok())
            .flatten()
            .and_then(|p| std::fs::metadata(format!("{p}-wal")).ok())
            .map_or(0, |m| m.len())
    };
    let before_wal = wal_size();
    let before_db = stats.lock().unwrap().main.bytes;
    let t = Instant::now();
    let (mut log, mut ckpt) = (0, 0);
    let rc = unsafe {
        ffi::sqlite3_wal_checkpoint_v2(
            db,
            name,
            ffi::SQLITE_CHECKPOINT_PASSIVE,
            &mut log,
            &mut ckpt,
        )
    };
    let us = t.elapsed().as_micros() as u64;
    let after_wal = wal_size();
    let mut s = stats.lock().unwrap();
    let c = &mut s.checkpoints;
    c.count += 1;
    if rc != ffi::SQLITE_OK {
        c.failed += 1;
    }
    c.frames += ckpt.max(0) as u64;
    c.micros += us;
    c.max_micros = c.max_micros.max(us);
    c.last_wal_before = before_wal;
    c.last_wal_after = after_wal;
    let db_bytes = s.main.bytes - before_db;
    s.checkpoints.db_bytes += db_bytes;
    // Like SQLite's own hook: a failed checkpoint is not the commit's error.
    ffi::SQLITE_OK
}

/// Replace `conn`'s auto-checkpoint with the measured equivalent.
///
/// # Safety
/// `stats` must outlive `conn` (the `Store` drops its connection first).
pub unsafe fn install_wal_hook(conn: &rusqlite::Connection, stats: &Shared) {
    unsafe {
        ffi::sqlite3_wal_hook(
            conn.handle(),
            Some(wal_hook),
            Arc::as_ptr(stats) as *mut c_void,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, OpenFlags};

    fn open(path: &Path, measured: bool) -> (Connection, Option<Shared>) {
        let c = if measured {
            register().unwrap();
            Connection::open_with_flags_and_vfs(path, OpenFlags::default(), VFS).unwrap()
        } else {
            Connection::open(path).unwrap()
        };
        c.pragma_update(None, "locking_mode", "EXCLUSIVE").unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.pragma_update(None, "synchronous", "FULL").unwrap();
        let s = measured.then(|| {
            let s = stats_for(Path::new(c.path().unwrap()));
            unsafe { install_wal_hook(&c, &s) };
            s
        });
        c.execute_batch("CREATE TABLE t (v BLOB)").unwrap();
        (c, s)
    }

    fn sizes(p: &Path) -> (u64, u64) {
        let len = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
        (len(p), len(&PathBuf::from(format!("{}-wal", p.display()))))
    }

    /// The measured hook checkpoints at exactly the commits SQLite's own
    /// auto-checkpoint does: database and WAL sizes match after every one.
    #[test]
    fn hook_checkpoints_like_stock_autocheckpoint() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("stock.db"), dir.path().join("measured.db"));
        let (stock, _) = open(&a, false);
        let (measured, stats) = open(&b, true);
        let stats = stats.unwrap();
        let blob = vec![7u8; 3000];
        for i in 0..1500 {
            for c in [&stock, &measured] {
                c.execute("INSERT INTO t (v) VALUES (?1)", [&blob]).unwrap();
            }
            assert_eq!(sizes(&a), sizes(&b), "diverged after commit {i}");
        }
        let s = *stats.lock().unwrap();
        assert!(s.checkpoints.count >= 2, "{s:?}");
        assert_eq!(s.checkpoints.failed, 0);
        assert!(s.checkpoints.db_bytes > 0);
    }

    /// A commit writes and syncs the WAL; the main file only changes at a
    /// checkpoint; exclusive locking maps no shared memory and leaves no
    /// `-shm` file.
    #[test]
    fn counts_wal_and_checkpoint_writes_without_shm() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("n.db");
        let (c, s) = open(&p, true);
        let s = s.unwrap();
        let before = *s.lock().unwrap();
        c.execute("INSERT INTO t (v) VALUES (?1)", [vec![1u8; 200]])
            .unwrap();
        let after = *s.lock().unwrap();
        assert!(after.wal.bytes > before.wal.bytes);
        assert!(after.wal.syncs > before.wal.syncs);
        assert_eq!(after.main.bytes, before.main.bytes);
        c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        let ck = *s.lock().unwrap();
        assert!(ck.main.bytes > after.main.bytes);
        assert!(ck.main.syncs > after.main.syncs);
        assert_eq!(ck.shm_maps, 0);
        assert!(!PathBuf::from(format!("{}-shm", p.display())).exists());
    }
}
