//! Volatile in-memory manager for application blob transfers (`BlobPut`,
//! `BlobGet`, `BlobStatus`, `BlobCancel`, spec/media.md §6).
//!
//! Each transfer runs asynchronously on the tokio runtime off the daemon event
//! loop, dialing listed mailboxes in Welcome order over `msg-blob/1` via
//! [`BlobDialer`] and updating a shared [`BlobState`]. State is volatile
//! (cleared on node restart); concurrent transfers are bounded per application.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, bail, ensure};
use mesh_core::msg::Capability;
use mesh_core::{GroupTag, Host, NodeId};
use tokio::task::AbortHandle;

use super::transport::quic::BlobDialer;
use crate::app::{BlobState, BlobTransferState};
use crate::blob::{
    BLOB_ID_LEN, BlobClientError, BlobErrorCode, CHUNK_CIPHER_LEN, MAX_CIPHER_LEN, MIN_CIPHER_LEN,
    get_file, put_file,
};

/// Maximum concurrent `Running` blob transfers per application (spec/media.md §6).
pub(super) const MAX_TRANSFERS_PER_APP: usize = 4;
/// Maximum finished transfer status records retained per application in memory.
const MAX_HISTORY_PER_APP: usize = 256;

type TransferKey = (String, GroupTag, [u8; BLOB_ID_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Put,
    Get,
}

struct TransferEntry {
    dir: Direction,
    path: PathBuf,
    status: Arc<Mutex<BlobState>>,
    abort: AbortHandle,
    seq: u64,
}

/// Per-daemon manager of non-blocking app blob transfers.
pub(super) struct BlobManager {
    dialer: BlobDialer,
    transfers: BTreeMap<TransferKey, TransferEntry>,
    next_seq: u64,
}

impl BlobManager {
    pub(super) fn new(dialer: BlobDialer) -> Self {
        Self {
            dialer,
            transfers: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn running_count(&self, app: &str) -> usize {
        self.transfers
            .iter()
            .filter(|((a, _, _), e)| {
                a == app
                    && e.status.lock().expect("blob status").state == BlobTransferState::Running
            })
            .count()
    }

    fn check_slot(&self, key: &TransferKey, dir: Direction, path: &PathBuf) -> Result<bool> {
        if let Some(existing) = self.transfers.get(key) {
            let st = existing.status.lock().expect("blob status").state;
            if st == BlobTransferState::Running {
                if existing.dir == dir && existing.path == *path {
                    return Ok(true); // Idempotent (spec/media.md §6).
                }
                bail!("another transfer is already running for this blob");
            }
        }
        ensure!(
            self.running_count(&key.0) < MAX_TRANSFERS_PER_APP,
            "too many concurrent blob transfers for application {:?} (max {MAX_TRANSFERS_PER_APP})",
            key.0
        );
        Ok(false)
    }

    fn prune_history(&mut self, app: &str) {
        let mut completed: Vec<(u64, TransferKey)> = self
            .transfers
            .iter()
            .filter(|((a, _, _), e)| {
                a == app
                    && e.status.lock().expect("blob status").state != BlobTransferState::Running
            })
            .map(|(k, e)| (e.seq, k.clone()))
            .collect();
        if completed.len() <= MAX_HISTORY_PER_APP {
            return;
        }
        completed.sort_by_key(|(seq, _)| *seq);
        let drop_n = completed.len() - MAX_HISTORY_PER_APP;
        for (_, k) in completed.into_iter().take(drop_n) {
            self.transfers.remove(&k);
        }
    }

    /// Start uploading the ciphertext file at `path` to the first reachable
    /// mailbox in `targets` (Welcome order). Returns immediately.
    pub(super) fn start_put(
        &mut self,
        app: &str,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        path: PathBuf,
        cap: Capability,
        targets: Vec<(NodeId, Vec<Host>)>,
    ) -> Result<()> {
        ensure!(!targets.is_empty(), "no dialable mailbox address for group");
        let key = (app.to_owned(), tag, blob_id);
        if self.check_slot(&key, Direction::Put, &path)? {
            return Ok(());
        }
        let meta = std::fs::metadata(&path)
            .with_context(|| format!("reading blob file {}", path.display()))?;
        ensure!(meta.is_file(), "{} is not a regular file", path.display());
        let len = meta.len();
        ensure!(
            len >= u64::from(MIN_CIPHER_LEN) && len <= u64::from(MAX_CIPHER_LEN),
            "blob file size {len} outside {MIN_CIPHER_LEN}..={MAX_CIPHER_LEN}"
        );
        let bytes_total = len as u32;

        let status = Arc::new(Mutex::new(BlobState {
            state: BlobTransferState::Running,
            bytes_done: 0,
            bytes_total,
            error: None,
        }));
        let st_task = status.clone();
        let dialer = self.dialer.clone();
        let path_task = path.clone();

        let handle = tokio::spawn(async move {
            let mut last_err: Option<String> = None;
            'outer: for (mb, hosts) in targets {
                for host in hosts {
                    let conn = match dialer.connect(mb, &host).await {
                        Ok(c) => c,
                        Err(e) => {
                            last_err = Some(format!("dialing mailbox {mb:?} at {host}: {e:#}"));
                            continue;
                        }
                    };
                    let res = put_file(&conn, tag, blob_id, &path_task, &cap, |done, total| {
                        let mut g = st_task.lock().expect("blob status");
                        if g.state == BlobTransferState::Running {
                            g.bytes_done = done;
                            g.bytes_total = total;
                        }
                    })
                    .await;
                    conn.close(0u32.into(), b"done");
                    match res {
                        Ok(()) => {
                            let mut g = st_task.lock().expect("blob status");
                            if g.state == BlobTransferState::Running {
                                g.state = BlobTransferState::Done;
                                g.bytes_done = bytes_total;
                                g.bytes_total = bytes_total;
                                g.error = None;
                            }
                            return;
                        }
                        Err(e) => {
                            last_err = Some(format!("uploading to mailbox {mb:?}: {e}"));
                            // A permanent rejection of this blob's content won't
                            // succeed elsewhere either, but try next mailbox on
                            // transient/mailbox-specific errors.
                            if matches!(
                                e,
                                BlobClientError::Remote(
                                    BlobErrorCode::TooLarge
                                        | BlobErrorCode::Malformed
                                        | BlobErrorCode::HashMismatch,
                                    _
                                )
                            ) {
                                break 'outer;
                            }
                        }
                    }
                }
            }
            let mut g = st_task.lock().expect("blob status");
            if g.state == BlobTransferState::Running {
                g.state = BlobTransferState::Failed;
                g.error = Some(last_err.unwrap_or_else(|| "no reachable mailbox".into()));
            }
        });

        self.next_seq += 1;
        let seq = self.next_seq;
        self.transfers.insert(
            key,
            TransferEntry {
                dir: Direction::Put,
                path,
                status,
                abort: handle.abort_handle(),
                seq,
            },
        );
        self.prune_history(app);
        Ok(())
    }

    /// Start downloading `(tag, blob_id)` into `path`, probing `targets` in
    /// Welcome order and resuming on `CHUNK_CIPHER_LEN` (65,552 B) boundaries.
    pub(super) fn start_get(
        &mut self,
        app: &str,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        path: PathBuf,
        cap: Capability,
        targets: Vec<(NodeId, Vec<Host>)>,
    ) -> Result<()> {
        ensure!(!targets.is_empty(), "no dialable mailbox address for group");
        let key = (app.to_owned(), tag, blob_id);
        if self.check_slot(&key, Direction::Get, &path)? {
            return Ok(());
        }

        // Resume offset per spec/media.md §6: floor(file_len / 65,552) * 65,552.
        let initial_offset: u32 = match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => {
                let len = m.len().min(u64::from(MAX_CIPHER_LEN));
                let chunk = CHUNK_CIPHER_LEN as u64;
                ((len / chunk) * chunk) as u32
            }
            _ => 0,
        };

        let status = Arc::new(Mutex::new(BlobState {
            state: BlobTransferState::Running,
            bytes_done: initial_offset,
            bytes_total: 0,
            error: None,
        }));
        let st_task = status.clone();
        let dialer = self.dialer.clone();
        let path_task = path.clone();

        let handle = tokio::spawn(async move {
            let mut last_err: Option<String> = None;
            let mut offset = initial_offset;
            for (mb, hosts) in targets {
                for host in hosts {
                    let conn = match dialer.connect(mb, &host).await {
                        Ok(c) => c,
                        Err(e) => {
                            last_err = Some(format!("dialing mailbox {mb:?} at {host}: {e:#}"));
                            continue;
                        }
                    };
                    let mut res = get_file(
                        &conn,
                        tag,
                        blob_id,
                        &path_task,
                        offset,
                        &cap,
                        |done, total| {
                            let mut g = st_task.lock().expect("blob status");
                            if g.state == BlobTransferState::Running {
                                g.bytes_done = done;
                                g.bytes_total = total;
                            }
                        },
                    )
                    .await;
                    // If the local partial file was larger than the blob on the
                    // mailbox, fall back to a clean download from offset 0.
                    if matches!(
                        res,
                        Err(BlobClientError::Remote(BlobErrorCode::BadOffset, _))
                    ) && offset > 0
                    {
                        offset = 0;
                        res = get_file(&conn, tag, blob_id, &path_task, 0, &cap, |done, total| {
                            let mut g = st_task.lock().expect("blob status");
                            if g.state == BlobTransferState::Running {
                                g.bytes_done = done;
                                g.bytes_total = total;
                            }
                        })
                        .await;
                    }
                    conn.close(0u32.into(), b"done");
                    match res {
                        Ok(total) => {
                            let mut g = st_task.lock().expect("blob status");
                            if g.state == BlobTransferState::Running {
                                g.state = BlobTransferState::Done;
                                g.bytes_done = total;
                                g.bytes_total = total;
                                g.error = None;
                            }
                            return;
                        }
                        Err(e) => {
                            last_err = Some(format!("downloading from mailbox {mb:?}: {e}"));
                        }
                    }
                }
            }
            let mut g = st_task.lock().expect("blob status");
            if g.state == BlobTransferState::Running {
                g.state = BlobTransferState::Failed;
                g.error = Some(last_err.unwrap_or_else(|| "no reachable mailbox".into()));
            }
        });

        self.next_seq += 1;
        let seq = self.next_seq;
        self.transfers.insert(
            key,
            TransferEntry {
                dir: Direction::Get,
                path,
                status,
                abort: handle.abort_handle(),
                seq,
            },
        );
        self.prune_history(app);
        Ok(())
    }

    pub(super) fn status(&self, app: &str, tag: GroupTag, blob_id: [u8; BLOB_ID_LEN]) -> BlobState {
        let key = (app.to_owned(), tag, blob_id);
        match self.transfers.get(&key) {
            Some(e) => e.status.lock().expect("blob status").clone(),
            None => BlobState {
                state: BlobTransferState::Unknown,
                bytes_done: 0,
                bytes_total: 0,
                error: None,
            },
        }
    }

    pub(super) fn cancel(&mut self, app: &str, tag: GroupTag, blob_id: [u8; BLOB_ID_LEN]) {
        let key = (app.to_owned(), tag, blob_id);
        if let Some(e) = self.transfers.get(&key) {
            let mut g = e.status.lock().expect("blob status");
            if g.state == BlobTransferState::Running {
                e.abort.abort();
                g.state = BlobTransferState::Cancelled;
                g.error = None;
            }
        }
    }

    /// Abort all in-flight transfers on daemon shutdown.
    pub(super) fn shutdown(&mut self) {
        for e in self.transfers.values() {
            e.abort.abort();
        }
    }
}
