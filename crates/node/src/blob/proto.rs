//! `msg-blob/1` QUIC blob transfer protocol: server and client (spec/media.md §4).
//!
//! Runs on the same QUIC listener port as `msg-node/1` under ALPN `msg-blob/1`,
//! isolated from mesh links and `msg-node/1` hop stream limits. Stream 0 runs
//! network credential admission ([`crate::quic::admit`]); each subsequent
//! bidirectional stream carries one `Put` (`0x01`) or `Get` (`0x02`) request.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, anyhow};
use mesh_core::msg::{CAP_LEN, Capability, Right};
use mesh_core::{GroupTag, NodeId};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use tokio::time::Instant;

use super::store::{BlobStore, CommitOutcome, GuardedCommit, charged_bytes};
use super::{BLOB_ID_LEN, CHUNK_PLAIN_LEN, MAX_CIPHER_LEN, MIN_CIPHER_LEN};
use crate::crypto::Ed25519;
use crate::quic;

/// Operation code for uploading a blob (spec/media.md §4).
pub const OP_PUT: u8 = 0x01;
/// Operation code for downloading a blob (spec/media.md §4).
pub const OP_GET: u8 = 0x02;
/// `msg-blob/1` request format version (spec/media.md §4).
pub const PROTO_VERSION: u8 = 0x01;
/// Exact fixed length of `Put` and `Get` request headers (bytes).
pub const HEADER_LEN: usize = 1 + 1 + 16 + BLOB_ID_LEN + 4 + CAP_LEN;

const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;
const MAX_ERR_DETAIL: usize = 64;
/// Default cap on concurrent streaming blob transfers on one server.
pub const MAX_CONCURRENT_TRANSFERS: usize = 64;
/// Default global cap on live `msg-blob/1` connections (spec/media.md §4).
pub const MAX_ACTIVE_CONNECTIONS: usize = 256;
/// Default per-identity cap on live `msg-blob/1` connections (spec/media.md §4).
pub const MAX_CONNECTIONS_PER_PEER: usize = 4;

const MAX_TRANSFERS_PER_PEER: usize = 8;
const MAX_TRANSFER_TIME: Duration = Duration::from_secs(15 * 60);

/// Counts both directions across every connection belonging to the same node.
struct TransferSlots {
    limit: usize,
    peers: Mutex<BTreeMap<NodeId, usize>>,
}

impl TransferSlots {
    fn acquire(&self, peer: NodeId) -> Option<TransferSlot<'_>> {
        let mut peers = self.peers.lock().expect("blob transfer slots");
        let per_peer = MAX_TRANSFERS_PER_PEER.min(self.limit.div_ceil(2));
        if peers.values().sum::<usize>() >= self.limit
            || peers.get(&peer).copied().unwrap_or(0) >= per_peer
        {
            return None;
        }
        *peers.entry(peer).or_default() += 1;
        Some(TransferSlot { slots: self, peer })
    }
}

struct TransferSlot<'a> {
    slots: &'a TransferSlots,
    peer: NodeId,
}

impl Drop for TransferSlot<'_> {
    fn drop(&mut self) {
        let mut peers = self.slots.peers.lock().expect("blob transfer slots");
        let count = peers.get_mut(&self.peer).expect("active transfer");
        *count -= 1;
        if *count == 0 {
            peers.remove(&self.peer);
        }
    }
}

/// Only progress on this request extends its idle deadline.
struct StreamDeadline {
    last_progress: Mutex<Instant>,
    idle: Duration,
    end: Instant,
}

impl StreamDeadline {
    fn new(idle: Duration, total: Duration) -> Self {
        let now = Instant::now();
        Self {
            last_progress: Mutex::new(now),
            idle,
            end: now + total,
        }
    }

    fn progressed(&self) {
        *self.last_progress.lock().expect("blob progress") = Instant::now();
    }

    /// The whole body has been handed to the transport. What it still
    /// buffers drains at the link's speed and shows no progress here, so
    /// from now on only the total deadline applies.
    fn draining(&self) {
        *self.last_progress.lock().expect("blob progress") = self.end;
    }

    async fn read_header(
        &self,
        recv: &mut quinn::RecvStream,
        mut buf: &mut [u8],
    ) -> Result<(), quinn::ReadExactError> {
        let mut filled = 0;
        while !buf.is_empty() {
            let Some(n) = recv.read(buf).await? else {
                return Err(quinn::ReadExactError::FinishedEarly(filled));
            };
            filled += n;
            buf = &mut buf[n..];
            if n > 0 {
                self.progressed();
            }
        }
        Ok(())
    }

    async fn expired(&self) {
        loop {
            let idle_end = *self.last_progress.lock().expect("blob progress") + self.idle;
            let next = idle_end.min(self.end);
            if Instant::now() >= next {
                return;
            }
            tokio::time::sleep_until(next).await;
        }
    }
}

/// Error codes carried by `msg-blob/1` `Err` replies (spec/media.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobErrorCode {
    NotAuthorized = 1,
    NotServed = 2,
    NotFound = 3,
    TooLarge = 4,
    Full = 5,
    HashMismatch = 6,
    BadOffset = 7,
    Malformed = 8,
    Unsupported = 9,
    Busy = 10,
}

impl BlobErrorCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::NotAuthorized),
            2 => Some(Self::NotServed),
            3 => Some(Self::NotFound),
            4 => Some(Self::TooLarge),
            5 => Some(Self::Full),
            6 => Some(Self::HashMismatch),
            7 => Some(Self::BadOffset),
            8 => Some(Self::Malformed),
            9 => Some(Self::Unsupported),
            10 => Some(Self::Busy),
            _ => None,
        }
    }
}

impl fmt::Display for BlobErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Error returned by `msg-blob/1` client operations.
#[derive(Debug)]
pub enum BlobClientError {
    /// The mailbox server explicitly refused the request with a protocol error.
    Remote(BlobErrorCode, String),
    /// Transport, I/O, or framing failure.
    Transport(anyhow::Error),
}

impl fmt::Display for BlobClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Remote(code, detail) if detail.is_empty() => write!(f, "mailbox error: {code}"),
            Self::Remote(code, detail) => write!(f, "mailbox error: {code} ({detail})"),
            Self::Transport(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for BlobClientError {}

impl From<anyhow::Error> for BlobClientError {
    fn from(e: anyhow::Error) -> Self {
        Self::Transport(e)
    }
}

/// Group-level authorization verdict queried from the daemon's committed state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobAuthResult {
    Allowed,
    NotServed,
    Revoked,
}

/// Async group authorization hook used by [`BlobServer`]: checks whether the
/// mailbox serves `tag` and whether `cap` is not revoked for `right` in `tag`.
pub trait BlobAuth: Send + Sync + 'static {
    fn check(
        &self,
        tag: GroupTag,
        cap: Capability,
        right: Right,
    ) -> Pin<Box<dyn Future<Output = BlobAuthResult> + Send + '_>>;
}

struct ActiveConn {
    conn: quinn::Connection,
    peer: NodeId,
    chain: Vec<NodeId>,
}

/// Bounded registry of live `msg-blob/1` connections with global and
/// per-identity caps (spec/media.md §4).
struct ActiveConnections {
    max_total: usize,
    max_per_peer: usize,
    by_id: HashMap<usize, ActiveConn>,
    per_peer: HashMap<NodeId, usize>,
}

impl ActiveConnections {
    fn new(max_total: usize, max_per_peer: usize) -> Self {
        Self {
            max_total,
            max_per_peer,
            by_id: HashMap::new(),
            per_peer: HashMap::new(),
        }
    }

    fn dec_peer(&mut self, peer: NodeId) {
        if let Some(count) = self.per_peer.get_mut(&peer) {
            *count -= 1;
            if *count == 0 {
                self.per_peer.remove(&peer);
            }
        }
    }

    fn reap_closed(&mut self) {
        let closed: Vec<usize> = self
            .by_id
            .iter()
            .filter_map(|(&id, entry)| entry.conn.close_reason().is_some().then_some(id))
            .collect();
        for id in closed {
            self.remove(id);
        }
    }

    fn try_insert(&mut self, conn: quinn::Connection, peer: NodeId, chain: Vec<NodeId>) -> bool {
        let peer_count = self.per_peer.get(&peer).copied().unwrap_or(0);
        if self.by_id.len() >= self.max_total || peer_count >= self.max_per_peer {
            self.reap_closed();
            let peer_count = self.per_peer.get(&peer).copied().unwrap_or(0);
            if self.by_id.len() >= self.max_total || peer_count >= self.max_per_peer {
                return false;
            }
        }
        let id = conn.stable_id();
        if self
            .by_id
            .insert(id, ActiveConn { conn, peer, chain })
            .is_none()
        {
            *self.per_peer.entry(peer).or_default() += 1;
        }
        true
    }

    fn remove(&mut self, stable_id: usize) {
        if let Some(entry) = self.by_id.remove(&stable_id) {
            self.dec_peer(entry.peer);
        }
    }

    fn close_revoked(&mut self, revoked: NodeId) {
        let mut to_remove = Vec::new();
        for (&id, entry) in &self.by_id {
            if entry.conn.close_reason().is_some() {
                to_remove.push(id);
            } else if entry.chain.contains(&revoked) {
                entry.conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                to_remove.push(id);
            }
        }
        for id in to_remove {
            self.remove(id);
        }
    }
}

/// RAII guard that releases a connection's global and per-identity slots when
/// its accept task exits.
struct ConnectionGuard {
    server: Arc<BlobServer>,
    stable_id: usize,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.server
            .active
            .lock()
            .expect("blob active connections")
            .remove(self.stable_id);
    }
}

/// Mailbox-side `msg-blob/1` server serving admitted QUIC connections.
pub struct BlobServer {
    store: Arc<BlobStore>,
    auth: Arc<dyn BlobAuth>,
    storage_reserve: u64,
    clock_s: Arc<dyn Fn() -> i64 + Send + Sync>,
    transfers: TransferSlots,
    /// Active `msg-blob/1` connections and their admitted network credential
    /// chains, bounded globally and per authenticated identity.
    active: Mutex<ActiveConnections>,
}

impl BlobServer {
    pub fn new(
        store: Arc<BlobStore>,
        auth: Arc<dyn BlobAuth>,
        storage_reserve: u64,
        clock_s: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self::with_limits(
            store,
            auth,
            storage_reserve,
            clock_s,
            MAX_CONCURRENT_TRANSFERS,
            MAX_ACTIVE_CONNECTIONS,
            MAX_CONNECTIONS_PER_PEER,
        )
    }

    pub fn with_max_transfers(
        store: Arc<BlobStore>,
        auth: Arc<dyn BlobAuth>,
        storage_reserve: u64,
        clock_s: Arc<dyn Fn() -> i64 + Send + Sync>,
        max_transfers: usize,
    ) -> Self {
        Self::with_limits(
            store,
            auth,
            storage_reserve,
            clock_s,
            max_transfers,
            MAX_ACTIVE_CONNECTIONS,
            MAX_CONNECTIONS_PER_PEER,
        )
    }

    pub fn with_limits(
        store: Arc<BlobStore>,
        auth: Arc<dyn BlobAuth>,
        storage_reserve: u64,
        clock_s: Arc<dyn Fn() -> i64 + Send + Sync>,
        max_transfers: usize,
        max_connections: usize,
        max_connections_per_peer: usize,
    ) -> Self {
        Self {
            store,
            auth,
            storage_reserve,
            clock_s,
            transfers: TransferSlots {
                limit: max_transfers,
                peers: Mutex::new(BTreeMap::new()),
            },
            active: Mutex::new(ActiveConnections::new(
                max_connections,
                max_connections_per_peer,
            )),
        }
    }

    pub fn store(&self) -> &Arc<BlobStore> {
        &self.store
    }

    /// Number of currently tracked live `msg-blob/1` connections.
    pub fn active_connections(&self) -> usize {
        self.active
            .lock()
            .expect("blob active connections")
            .by_id
            .len()
    }

    /// Number of currently tracked live `msg-blob/1` connections for `peer`.
    pub fn active_connections_for(&self, peer: NodeId) -> usize {
        self.active
            .lock()
            .expect("blob active connections")
            .per_peer
            .get(&peer)
            .copied()
            .unwrap_or(0)
    }

    /// Close any open `msg-blob/1` connection whose admitted credential chain
    /// includes `revoked`, freeing their slots and notifying in-flight uploads.
    pub fn close_revoked(&self, revoked: NodeId) {
        {
            let mut active = self.active.lock().expect("blob active connections");
            active.close_revoked(revoked);
        }
        self.store.note_revocation();
    }

    /// Register an admitted connection synchronously, enforcing global and
    /// per-identity live connection caps, then serve its streams in the
    /// background. The daemon calls this with a current credential check on
    /// the same event loop that calls [`Self::close_revoked`].
    pub fn serve_connection(
        self: Arc<Self>,
        conn: quinn::Connection,
        client: NodeId,
        admitted: quic::Admitted,
    ) {
        if conn.close_reason().is_some() {
            return;
        }
        let stable_id = conn.stable_id();
        let admitted_slot = {
            let mut active = self.active.lock().expect("blob active connections");
            active.try_insert(conn.clone(), client, admitted.chain)
        };
        if !admitted_slot {
            conn.close(quic::CLOSE_BUSY.into(), b"connection limit reached");
            return;
        }
        let guard = ConnectionGuard {
            server: self.clone(),
            stable_id,
        };
        tokio::spawn(async move {
            let _guard = guard;
            while let Ok((send, recv)) = conn.accept_bi().await {
                let server = self.clone();
                let conn = conn.clone();
                tokio::spawn(async move {
                    server.handle_stream(client, conn, send, recv).await;
                });
            }
        });
    }

    async fn handle_stream(
        &self,
        client: NodeId,
        conn: quinn::Connection,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let deadline = StreamDeadline::new(quic::BLOB_IDLE_TIMEOUT, MAX_TRANSFER_TIME);
        let request = async {
            let Some(_slot) = self.transfers.acquire(client) else {
                let _ = write_err(&mut send, BlobErrorCode::Busy, "transfer limit reached").await;
                return;
            };
            if let Err(Some((code, detail))) = self
                .dispatch_stream(client, &conn, &mut send, &mut recv, &deadline)
                .await
            {
                let _ = write_err(&mut send, code, detail).await;
            }
        };
        tokio::select! {
            biased;
            _ = deadline.expired() => {
                let _ = recv.stop(0u32.into());
                let _ = send.reset(0u32.into());
            }
            _ = request => {}
        }
    }

    async fn dispatch_stream(
        &self,
        client: NodeId,
        conn: &quinn::Connection,
        send: &mut quinn::SendStream,
        recv: &mut quinn::RecvStream,
        deadline: &StreamDeadline,
    ) -> std::result::Result<(), Option<(BlobErrorCode, &'static str)>> {
        // Read `[op 1][version 1]` first so unknown ops/versions get
        // `Err(Unsupported)` immediately without waiting for more bytes.
        let mut prefix = [0u8; 2];
        match deadline.read_header(recv, &mut prefix).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(()),
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(Some((BlobErrorCode::Malformed, "truncated request")));
            }
            Err(_) => return Ok(()),
        }
        let [op, version] = prefix;
        if version != PROTO_VERSION || (op != OP_PUT && op != OP_GET) {
            return Err(Some((
                BlobErrorCode::Unsupported,
                "unsupported op or version",
            )));
        }

        let mut rest = [0u8; HEADER_LEN - 2];
        match deadline.read_header(recv, &mut rest).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(Some((BlobErrorCode::Malformed, "truncated header")));
            }
            Err(_) => return Ok(()),
        }

        let tag = GroupTag(rest[0..16].try_into().expect("16 bytes"));
        let blob_id: [u8; BLOB_ID_LEN] = rest[16..48].try_into().expect("32 bytes");
        let num = u32::from_be_bytes(rest[48..52].try_into().expect("4 bytes"));
        let cap_bytes = &rest[52..52 + CAP_LEN];

        match op {
            OP_PUT => {
                self.handle_put(
                    client, conn, tag, blob_id, num, cap_bytes, send, recv, deadline,
                )
                .await
            }
            OP_GET => {
                self.handle_get(client, conn, tag, blob_id, num, cap_bytes, send, deadline)
                    .await
            }
            _ => unreachable!("checked above"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_put(
        &self,
        client: NodeId,
        conn: &quinn::Connection,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        size: u32,
        cap_bytes: &[u8],
        send: &mut quinn::SendStream,
        recv: &mut quinn::RecvStream,
        deadline: &StreamDeadline,
    ) -> std::result::Result<(), Option<(BlobErrorCode, &'static str)>> {
        // 1. Size bounds.
        if size > MAX_CIPHER_LEN {
            return Err(Some((BlobErrorCode::TooLarge, "exceeds 32 MiB limit")));
        }
        if size < MIN_CIPHER_LEN {
            return Err(Some((BlobErrorCode::Malformed, "blob smaller than 17 B")));
        }

        // 2. Capability signature, format, tag, holder, and Publish right.
        let Ok(cap) = Capability::decode(cap_bytes) else {
            return Err(Some((BlobErrorCode::NotAuthorized, "invalid capability")));
        };
        if !cap.valid_with(&Ed25519, tag, client, Right::Publish) {
            return Err(Some((BlobErrorCode::NotAuthorized, "unauthorized")));
        }

        // Subscribe to store invalidation events BEFORE snapshotting epochs
        // and checking auth so no concurrent removal/revocation is missed.
        let mut changes = self.store.subscribe_changes();
        let (start_group_epoch, mut checked_rev_epoch) = self.store.epochs(tag);

        // 3 & 4. Group served and capability not revoked.
        match self.auth.check(tag, cap.clone(), Right::Publish).await {
            BlobAuthResult::Allowed => {}
            BlobAuthResult::NotServed => {
                return Err(Some((BlobErrorCode::NotServed, "group not served")));
            }
            BlobAuthResult::Revoked => {
                return Err(Some((BlobErrorCode::NotAuthorized, "capability revoked")));
            }
        }
        if self.store.group_epoch(tag) != start_group_epoch {
            return Err(Some((BlobErrorCode::NotServed, "group not served")));
        }

        // 5. Idempotency check if already stored.
        if let Some(existing) = self.store.stat(tag, &blob_id) {
            return if existing == size {
                let _ = write_put_ok(send).await;
                Ok(())
            } else {
                Err(Some((BlobErrorCode::HashMismatch, "blob size mismatch")))
            };
        }

        // 6. Configured total cap check (against charged size).
        if charged_bytes(size) > self.store.cap() {
            return Err(Some((BlobErrorCode::Full, "exceeds mailbox_blobs cap")));
        }

        let mut staged = self
            .store
            .reserve_staging(size, self.storage_reserve)
            .map_err(|_| Some((BlobErrorCode::Busy, "staging failed")))?
            .ok_or(Some((BlobErrorCode::Busy, "storage reserve low")))?;
        let mut hasher = Sha256::new();
        let mut remaining = size as usize;
        let mut buf = vec![0u8; CHUNK_PLAIN_LEN];

        while remaining > 0 {
            let want = remaining.min(buf.len());
            tokio::select! {
                biased;
                changed = changes.changed() => {
                    if changed.is_ok() {
                        if conn.close_reason().is_some() {
                            return Ok(());
                        }
                        let (g_epoch, r_epoch) = self.store.epochs(tag);
                        if g_epoch != start_group_epoch {
                            return Err(Some((BlobErrorCode::NotServed, "group not served")));
                        }
                        if r_epoch != checked_rev_epoch {
                            match self.auth.check(tag, cap.clone(), Right::Publish).await {
                                BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                                BlobAuthResult::NotServed => {
                                    return Err(Some((BlobErrorCode::NotServed, "group not served")));
                                }
                                BlobAuthResult::Revoked => {
                                    return Err(Some((
                                        BlobErrorCode::NotAuthorized,
                                        "capability revoked",
                                    )));
                                }
                            }
                        }
                    }
                }
                res = recv.read(&mut buf[..want]) => match res {
                    Ok(Some(0)) => continue,
                    Ok(Some(n)) => {
                        deadline.progressed();
                        hasher.update(&buf[..n]);
                        let chunk = std::mem::take(&mut buf);
                        let Ok((returned_stage, returned, res)) = run_blocking(move || {
                            let result = staged.write_reserved(&chunk[..n]);
                            (staged, chunk, result)
                        })
                        .await
                        else {
                            return Ok(());
                        };
                        staged = returned_stage;
                        buf = returned;
                        if res.is_err() {
                            return Err(Some((BlobErrorCode::Busy, "disk write failed")));
                        }
                        remaining -= n;
                    }
                    Ok(None) => {
                        return Err(Some((BlobErrorCode::HashMismatch, "truncated upload")));
                    }
                    Err(_) => return Ok(()),
                }
            }
        }

        // Check for trailing bytes past `size`, still honoring mid-stream invalidation.
        let mut extra = [0u8; 1];
        loop {
            tokio::select! {
                biased;
                changed = changes.changed() => {
                    if changed.is_ok() {
                        if conn.close_reason().is_some() {
                            return Ok(());
                        }
                        let (g_epoch, r_epoch) = self.store.epochs(tag);
                        if g_epoch != start_group_epoch {
                            return Err(Some((BlobErrorCode::NotServed, "group not served")));
                        }
                        if r_epoch != checked_rev_epoch {
                            match self.auth.check(tag, cap.clone(), Right::Publish).await {
                                BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                                BlobAuthResult::NotServed => {
                                    return Err(Some((BlobErrorCode::NotServed, "group not served")));
                                }
                                BlobAuthResult::Revoked => {
                                    return Err(Some((
                                        BlobErrorCode::NotAuthorized,
                                        "capability revoked",
                                    )));
                                }
                            }
                        }
                    }
                }
                res = recv.read(&mut extra) => match res {
                    Ok(Some(1..)) => {
                        return Err(Some((BlobErrorCode::HashMismatch, "trailing bytes")));
                    }
                    Ok(None) | Ok(Some(0)) => break,
                    Err(_) => return Ok(()),
                }
            }
        }

        if hasher.finalize().as_slice() != blob_id {
            return Err(Some((BlobErrorCode::HashMismatch, "sha256 mismatch")));
        }

        // Re-verify group service, publisher capability, and network admission,
        // serialized with `remove_group` and `note_revocation` under the store
        // index lock inside `commit_guarded`.
        let stored_at_s = (self.clock_s)();
        loop {
            if conn.close_reason().is_some() {
                return Ok(());
            }
            let (cur_group_epoch, cur_rev_epoch) = self.store.epochs(tag);
            if cur_group_epoch != start_group_epoch {
                return Err(Some((BlobErrorCode::NotServed, "group not served")));
            }
            match self.auth.check(tag, cap.clone(), Right::Publish).await {
                BlobAuthResult::Allowed => {}
                BlobAuthResult::NotServed => {
                    return Err(Some((BlobErrorCode::NotServed, "group not served")));
                }
                BlobAuthResult::Revoked => {
                    return Err(Some((BlobErrorCode::NotAuthorized, "capability revoked")));
                }
            }
            if conn.close_reason().is_some() {
                return Ok(());
            }

            let store = self.store.clone();
            let commit_res = run_blocking(move || {
                store.commit_guarded(
                    staged,
                    tag,
                    blob_id,
                    size,
                    stored_at_s,
                    start_group_epoch,
                    cur_rev_epoch,
                )
            })
            .await;

            match commit_res {
                Ok(Ok(GuardedCommit::RetryAuth(returned))) => {
                    staged = returned;
                    continue;
                }
                Ok(Ok(GuardedCommit::Outcome(
                    CommitOutcome::Stored { .. } | CommitOutcome::AlreadyStored,
                ))) => {
                    let _ = write_put_ok(send).await;
                    return Ok(());
                }
                Ok(Ok(GuardedCommit::Outcome(CommitOutcome::SizeConflict))) => {
                    return Err(Some((BlobErrorCode::HashMismatch, "blob size mismatch")));
                }
                Ok(Ok(GuardedCommit::Outcome(CommitOutcome::ExceedsCap))) => {
                    return Err(Some((BlobErrorCode::Full, "exceeds mailbox_blobs cap")));
                }
                Ok(Ok(GuardedCommit::Outcome(CommitOutcome::GroupRemoved))) => {
                    return Err(Some((BlobErrorCode::NotServed, "group not served")));
                }
                Ok(Err(_)) | Err(_) => {
                    return Err(Some((BlobErrorCode::Busy, "commit failed")));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_get(
        &self,
        client: NodeId,
        conn: &quinn::Connection,
        tag: GroupTag,
        blob_id: [u8; BLOB_ID_LEN],
        offset: u32,
        cap_bytes: &[u8],
        send: &mut quinn::SendStream,
        deadline: &StreamDeadline,
    ) -> std::result::Result<(), Option<(BlobErrorCode, &'static str)>> {
        // 1. Capability signature, format, tag, holder, and Subscribe right.
        let Ok(cap) = Capability::decode(cap_bytes) else {
            return Err(Some((BlobErrorCode::NotAuthorized, "invalid capability")));
        };
        if !cap.valid_with(&Ed25519, tag, client, Right::Subscribe) {
            return Err(Some((BlobErrorCode::NotAuthorized, "unauthorized")));
        }

        // Snapshot epochs before checking auth so mid-stream group removal or
        // Subscribe revocation aborts the download immediately.
        let mut changes = self.store.subscribe_changes();
        let (start_group_epoch, mut checked_rev_epoch) = self.store.epochs(tag);

        // 2 & 3. Group served and capability not revoked.
        match self.auth.check(tag, cap.clone(), Right::Subscribe).await {
            BlobAuthResult::Allowed => {}
            BlobAuthResult::NotServed => {
                return Err(Some((BlobErrorCode::NotServed, "group not served")));
            }
            BlobAuthResult::Revoked => {
                return Err(Some((BlobErrorCode::NotAuthorized, "capability revoked")));
            }
        }

        // 4. Blob exists.
        let (mut std_file, stored_size) = match self.store.open_for_read(tag, &blob_id) {
            Ok(Some(v)) => v,
            Ok(None) => return Err(Some((BlobErrorCode::NotFound, "blob not found"))),
            Err(_) => return Err(Some((BlobErrorCode::Busy, "read failed"))),
        };

        // 5. Offset within stored size.
        if offset > stored_size {
            return Err(Some((BlobErrorCode::BadOffset, "offset exceeds blob size")));
        }

        if offset > 0 {
            let Ok((f, res)) = run_blocking(move || {
                let r = std_file.seek(SeekFrom::Start(u64::from(offset)));
                (std_file, r)
            })
            .await
            else {
                return Ok(());
            };
            if res.is_err() {
                return Err(Some((BlobErrorCode::Busy, "seek failed")));
            }
            std_file = f;
        }

        // Re-check for concurrent group removal or Subscribe revocation before
        // sending `STATUS_OK`.
        if conn.close_reason().is_some() {
            return Ok(());
        }
        if changes.has_changed().unwrap_or(false) {
            let _ = changes.borrow_and_update();
            let (g_epoch, r_epoch) = self.store.epochs(tag);
            if g_epoch != start_group_epoch {
                return Err(Some((BlobErrorCode::NotServed, "group not served")));
            }
            if r_epoch != checked_rev_epoch {
                match self.auth.check(tag, cap.clone(), Right::Subscribe).await {
                    BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                    BlobAuthResult::NotServed => {
                        return Err(Some((BlobErrorCode::NotServed, "group not served")));
                    }
                    BlobAuthResult::Revoked => {
                        return Err(Some((BlobErrorCode::NotAuthorized, "capability revoked")));
                    }
                }
            }
        }

        let mut header = [0u8; 5];
        header[0] = STATUS_OK;
        header[1..5].copy_from_slice(&stored_size.to_be_bytes());
        if send.write_all(&header).await.is_err() {
            return Ok(());
        }

        deadline.progressed();
        let mut file = Some(std_file);
        let mut remaining = (stored_size - offset) as usize;
        let mut buf = vec![0u8; CHUNK_PLAIN_LEN];
        while remaining > 0 {
            if conn.close_reason().is_some() {
                return Ok(());
            }
            if changes.has_changed().unwrap_or(false) {
                let _ = changes.borrow_and_update();
                let (g_epoch, r_epoch) = self.store.epochs(tag);
                if g_epoch != start_group_epoch {
                    let _ = send.reset(0u32.into());
                    return Ok(());
                }
                if r_epoch != checked_rev_epoch {
                    match self.auth.check(tag, cap.clone(), Right::Subscribe).await {
                        BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                        BlobAuthResult::NotServed | BlobAuthResult::Revoked => {
                            let _ = send.reset(0u32.into());
                            return Ok(());
                        }
                    }
                }
            }
            let want = remaining.min(buf.len());
            let mut f = file.take().expect("blob file open");
            let mut chunk = std::mem::take(&mut buf);
            let Ok((f, returned, res)) = run_blocking(move || {
                let r = f.read(&mut chunk[..want]);
                (f, chunk, r)
            })
            .await
            else {
                return Ok(());
            };
            file = Some(f);
            buf = returned;
            match res {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    let mut out = &buf[..n];
                    while !out.is_empty() {
                        tokio::select! {
                            biased;
                            changed = changes.changed() => {
                                if changed.is_ok() {
                                    if conn.close_reason().is_some() {
                                        return Ok(());
                                    }
                                    let (g_epoch, r_epoch) = self.store.epochs(tag);
                                    if g_epoch != start_group_epoch {
                                        let _ = send.reset(0u32.into());
                                        return Ok(());
                                    }
                                    if r_epoch != checked_rev_epoch {
                                        match self.auth.check(tag, cap.clone(), Right::Subscribe).await {
                                            BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                                            BlobAuthResult::NotServed | BlobAuthResult::Revoked => {
                                                let _ = send.reset(0u32.into());
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                            }
                            res = send.write(out) => match res {
                                Ok(written @ 1..) => {
                                    out = &out[written..];
                                    deadline.progressed();
                                }
                                _ => return Ok(()),
                            }
                        }
                    }
                    remaining -= n;
                }
                Err(_) => return Ok(()),
            }
        }
        let _ = send.finish();
        loop {
            tokio::select! {
                biased;
                changed = changes.changed() => {
                    if changed.is_ok() {
                        if conn.close_reason().is_some() {
                            return Ok(());
                        }
                        let (g_epoch, r_epoch) = self.store.epochs(tag);
                        if g_epoch != start_group_epoch {
                            let _ = send.reset(0u32.into());
                            return Ok(());
                        }
                        if r_epoch != checked_rev_epoch {
                            match self.auth.check(tag, cap.clone(), Right::Subscribe).await {
                                BlobAuthResult::Allowed => checked_rev_epoch = r_epoch,
                                BlobAuthResult::NotServed | BlobAuthResult::Revoked => {
                                    let _ = send.reset(0u32.into());
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
                _ = send.stopped() => break,
            }
        }
        Ok(())
    }
}

/// Run a blocking filesystem operation on tokio's blocking pool using a single
/// monomorphized `spawn_blocking` entry point to keep binary size small.
async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    let slot: Arc<Mutex<Option<T>>> = Arc::new(Mutex::new(None));
    let out = slot.clone();
    spawn_boxed(Box::new(move || {
        *out.lock().expect("blocking result") = Some(f());
    }))
    .await
    .map_err(|e| anyhow!("blocking task failed: {e}"))?;
    Ok(slot
        .lock()
        .expect("blocking result")
        .take()
        .expect("blocking task completed"))
}

fn spawn_boxed(f: Box<dyn FnOnce() + Send>) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(f)
}

fn encode_header(
    op: u8,
    tag: GroupTag,
    blob_id: &[u8; BLOB_ID_LEN],
    num: u32,
    cap: &Capability,
) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0] = op;
    h[1] = PROTO_VERSION;
    h[2..18].copy_from_slice(&tag.0);
    h[18..50].copy_from_slice(blob_id);
    h[50..54].copy_from_slice(&num.to_be_bytes());
    h[54..HEADER_LEN].copy_from_slice(&cap.encode());
    h
}

async fn write_put_ok(send: &mut quinn::SendStream) -> Result<()> {
    send.write_all(&[STATUS_OK]).await?;
    send.finish()?;
    let _ = send.stopped().await;
    Ok(())
}

async fn write_err(send: &mut quinn::SendStream, code: BlobErrorCode, detail: &str) -> Result<()> {
    // Truncate detail safely on a UTF-8 boundary to at most 64 bytes (spec/media.md §4).
    let mut end = detail.len().min(MAX_ERR_DETAIL);
    while end > 0 && !detail.is_char_boundary(end) {
        end -= 1;
    }
    let detail = &detail.as_bytes()[..end];
    let mut buf = Vec::with_capacity(4 + detail.len());
    buf.push(STATUS_ERR);
    buf.push(code as u8);
    buf.extend_from_slice(&(detail.len() as u16).to_be_bytes());
    buf.extend_from_slice(detail);
    send.write_all(&buf).await?;
    send.finish()?;
    let _ = send.stopped().await;
    Ok(())
}

async fn read_err_body(recv: &mut quinn::RecvStream) -> BlobClientError {
    let mut head = [0u8; 3];
    if let Err(e) = recv.read_exact(&mut head).await {
        return BlobClientError::Transport(anyhow!("reading error reply header: {e}"));
    }
    let code = match BlobErrorCode::from_u8(head[0]) {
        Some(c) => c,
        None => {
            return BlobClientError::Transport(anyhow!("unknown blob error code {}", head[0]));
        }
    };
    let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
    if len > MAX_ERR_DETAIL {
        return BlobClientError::Transport(anyhow!(
            "error detail length {len} exceeds {MAX_ERR_DETAIL}"
        ));
    }
    let mut detail = vec![0u8; len];
    if let Err(e) = recv.read_exact(&mut detail).await {
        return BlobClientError::Transport(anyhow!("reading error detail: {e}"));
    }
    let msg = String::from_utf8(detail).unwrap_or_else(|_| "<invalid utf-8>".to_owned());
    BlobClientError::Remote(code, msg)
}

async fn read_put_reply(recv: &mut quinn::RecvStream) -> std::result::Result<(), BlobClientError> {
    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("reading Put reply: {e}")))?;
    match status[0] {
        STATUS_OK => Ok(()),
        STATUS_ERR => Err(read_err_body(recv).await),
        other => Err(BlobClientError::Transport(anyhow!(
            "unexpected Put reply status {other:#x}"
        ))),
    }
}

/// Finish an upload whose body is written (or that the server stopped
/// early) and read its reply. A write returns once the transport has
/// buffered it, up to the server's stream window, so on a slow uplink the
/// tail can take longer to arrive than the idle limit: the wait for the
/// reply runs under the total deadline alone.
async fn finish_put(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    deadline: &StreamDeadline,
    early_stop: bool,
) -> std::result::Result<(), BlobClientError> {
    if !early_stop {
        let _ = send.finish();
        deadline.draining();
    }
    read_put_reply(recv).await
}

/// Upload an encrypted blob file at `path` over an admitted `msg-blob/1`
/// connection, invoking `on_progress(bytes_sent, total_bytes)` as chunks go
/// out.
pub async fn put_file(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    path: &Path,
    cap: &Capability,
    on_progress: impl FnMut(u32, u32),
) -> std::result::Result<(), BlobClientError> {
    let deadline = StreamDeadline::new(quic::BLOB_IDLE_TIMEOUT, MAX_TRANSFER_TIME);
    tokio::select! {
        biased;
        res = put_file_inner(conn, tag, blob_id, path, cap, &deadline, on_progress) => res,
        _ = deadline.expired() => Err(BlobClientError::Transport(anyhow!("blob upload timed out"))),
    }
}

async fn put_file_inner(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    path: &Path,
    cap: &Capability,
    deadline: &StreamDeadline,
    mut on_progress: impl FnMut(u32, u32),
) -> std::result::Result<(), BlobClientError> {
    let path_owned = path.to_path_buf();
    let (std_file, len_u64) = tokio::task::spawn_blocking(move || -> Result<(File, u64)> {
        let f =
            File::open(&path_owned).with_context(|| format!("opening {}", path_owned.display()))?;
        let len = f.metadata().context("reading blob file metadata")?.len();
        Ok((f, len))
    })
    .await
    .map_err(|e| BlobClientError::Transport(anyhow!("open task failed: {e}")))??;
    if len_u64 < u64::from(MIN_CIPHER_LEN) || len_u64 > u64::from(MAX_CIPHER_LEN) {
        return Err(BlobClientError::Transport(anyhow!(
            "blob file size {len_u64} outside {MIN_CIPHER_LEN}..={MAX_CIPHER_LEN}"
        )));
    }
    let size = len_u64 as u32;

    let (mut send, mut recv) = conn.open_bi().await.context("opening Put stream")?;
    deadline.progressed();
    let header = encode_header(OP_PUT, tag, &blob_id, size, cap);

    // Stream header + body; if the server stops reading early (e.g. idempotent
    // Ok or immediate header refusal), read its reply instead of surfacing a
    // generic QUIC Stopped error.
    let mut early_stop = false;
    match send.write_all(&header).await {
        Ok(()) => deadline.progressed(),
        Err(quinn::WriteError::Stopped(_)) => early_stop = true,
        Err(e) => {
            return Err(BlobClientError::Transport(anyhow!(
                "writing Put header: {e}"
            )));
        }
    }

    if !early_stop {
        let mut file = Some(std_file);
        let mut buf = vec![0u8; CHUNK_PLAIN_LEN];
        let mut sent: u32 = 0;
        while sent < size {
            let want = ((size - sent) as usize).min(buf.len());
            let mut f = file.take().expect("upload file open");
            let mut chunk = std::mem::take(&mut buf);
            let (f, returned, res) = tokio::task::spawn_blocking(move || {
                let r = f.read(&mut chunk[..want]);
                (f, chunk, r)
            })
            .await
            .map_err(|e| BlobClientError::Transport(anyhow!("read task failed: {e}")))?;
            file = Some(f);
            buf = returned;
            let n = res.context("reading blob file")?;
            if n == 0 {
                return Err(BlobClientError::Transport(anyhow!(
                    "blob file shrank during upload"
                )));
            }
            match send.write_all(&buf[..n]).await {
                Ok(()) => {
                    deadline.progressed();
                    sent += n as u32;
                    on_progress(sent, size);
                }
                Err(quinn::WriteError::Stopped(_)) => {
                    early_stop = true;
                    break;
                }
                Err(e) => {
                    return Err(BlobClientError::Transport(anyhow!("writing Put body: {e}")));
                }
            }
        }
    }
    finish_put(&mut send, &mut recv, deadline, early_stop).await
}

/// Upload an in-memory ciphertext slice over an admitted `msg-blob/1`
/// connection.
pub async fn put_bytes(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    bytes: &[u8],
    cap: &Capability,
) -> std::result::Result<(), BlobClientError> {
    let deadline = StreamDeadline::new(quic::BLOB_IDLE_TIMEOUT, MAX_TRANSFER_TIME);
    tokio::select! {
        biased;
        res = put_bytes_inner(conn, tag, blob_id, bytes, cap, &deadline) => res,
        _ = deadline.expired() => Err(BlobClientError::Transport(anyhow!("blob upload timed out"))),
    }
}

async fn put_bytes_inner(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    bytes: &[u8],
    cap: &Capability,
    deadline: &StreamDeadline,
) -> std::result::Result<(), BlobClientError> {
    let size = u32::try_from(bytes.len()).map_err(|_| anyhow!("blob too large"))?;
    let (mut send, mut recv) = conn.open_bi().await.context("opening Put stream")?;
    deadline.progressed();
    let header = encode_header(OP_PUT, tag, &blob_id, size, cap);

    let mut early_stop = false;
    match send.write_all(&header).await {
        Ok(()) => deadline.progressed(),
        Err(quinn::WriteError::Stopped(_)) => early_stop = true,
        Err(e) => {
            return Err(BlobClientError::Transport(anyhow!(
                "writing Put header: {e}"
            )));
        }
    }
    if !early_stop {
        for chunk in bytes.chunks(CHUNK_PLAIN_LEN) {
            match send.write_all(chunk).await {
                Ok(()) => deadline.progressed(),
                Err(quinn::WriteError::Stopped(_)) => {
                    early_stop = true;
                    break;
                }
                Err(e) => return Err(BlobClientError::Transport(anyhow!("writing Put body: {e}"))),
            }
        }
    }
    finish_put(&mut send, &mut recv, deadline, early_stop).await
}

/// Download `(tag, blob_id)` starting at byte `offset` into `path`, invoking
/// `on_progress(bytes_done, total_bytes)` as bytes are written. Returns the
/// blob's `total_size` reported by the server.
pub async fn get_file(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    path: &Path,
    offset: u32,
    cap: &Capability,
    on_progress: impl FnMut(u32, u32),
) -> std::result::Result<u32, BlobClientError> {
    let deadline = StreamDeadline::new(quic::BLOB_IDLE_TIMEOUT, MAX_TRANSFER_TIME);
    tokio::select! {
        biased;
        res = get_file_inner(conn, tag, blob_id, path, offset, cap, &deadline, on_progress) => res,
        _ = deadline.expired() => Err(BlobClientError::Transport(anyhow!("blob download timed out"))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn get_file_inner(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    path: &Path,
    offset: u32,
    cap: &Capability,
    deadline: &StreamDeadline,
    mut on_progress: impl FnMut(u32, u32),
) -> std::result::Result<u32, BlobClientError> {
    let (mut send, mut recv) = conn.open_bi().await.context("opening Get stream")?;
    deadline.progressed();
    let header = encode_header(OP_GET, tag, &blob_id, offset, cap);
    send.write_all(&header)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("writing Get header: {e}")))?;
    send.finish()
        .map_err(|e| BlobClientError::Transport(anyhow!("finishing Get request: {e}")))?;
    deadline.progressed();

    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("reading Get status: {e}")))?;
    deadline.progressed();
    match status[0] {
        STATUS_OK => {}
        STATUS_ERR => return Err(read_err_body(&mut recv).await),
        other => {
            return Err(BlobClientError::Transport(anyhow!(
                "unexpected Get reply status {other:#x}"
            )));
        }
    }

    let mut size_bytes = [0u8; 4];
    recv.read_exact(&mut size_bytes)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("reading Get total_size: {e}")))?;
    deadline.progressed();
    let total_size = u32::from_be_bytes(size_bytes);
    if !(MIN_CIPHER_LEN..=MAX_CIPHER_LEN).contains(&total_size) {
        return Err(BlobClientError::Transport(anyhow!(
            "server returned out-of-range total_size {total_size}"
        )));
    }
    if offset > total_size {
        return Err(BlobClientError::Transport(anyhow!(
            "requested offset {offset} exceeds server total_size {total_size}"
        )));
    }

    let path_owned = path.to_path_buf();
    let std_file = tokio::task::spawn_blocking(move || -> Result<File> {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&path_owned)
            .with_context(|| format!("opening {}", path_owned.display()))?;
        f.set_len(u64::from(offset))
            .context("truncating destination to resume offset")?;
        f.seek(SeekFrom::Start(u64::from(offset)))
            .context("seeking to resume offset")?;
        Ok(f)
    })
    .await
    .map_err(|e| BlobClientError::Transport(anyhow!("open task failed: {e}")))??;

    let mut file = Some(std_file);
    let mut done = offset;
    let mut remaining = (total_size - offset) as usize;
    let mut buf = vec![0u8; CHUNK_PLAIN_LEN];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        match recv.read(&mut buf[..want]).await {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                deadline.progressed();
                let mut f = file.take().expect("download file open");
                let chunk = std::mem::take(&mut buf);
                let (f, returned, res) = tokio::task::spawn_blocking(move || {
                    let r = f.write_all(&chunk[..n]);
                    (f, chunk, r)
                })
                .await
                .map_err(|e| BlobClientError::Transport(anyhow!("write task failed: {e}")))?;
                file = Some(f);
                buf = returned;
                res.context("writing downloaded blob")?;
                done += n as u32;
                remaining -= n;
                on_progress(done, total_size);
            }
            Ok(None) => {
                return Err(BlobClientError::Transport(anyhow!(
                    "truncated Get stream: expected {total_size} bytes, got {done}"
                )));
            }
            Err(e) => {
                return Err(BlobClientError::Transport(anyhow!("reading Get body: {e}")));
            }
        }
    }

    // Refuse unexpected extra bytes past `total_size`.
    let mut extra = [0u8; 1];
    if let Ok(Some(n)) = recv.read(&mut extra).await
        && n > 0
    {
        return Err(BlobClientError::Transport(anyhow!(
            "server sent trailing bytes past total_size {total_size}"
        )));
    }
    let mut f = file.take().expect("download file open");
    tokio::task::spawn_blocking(move || f.flush())
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("flush task failed: {e}")))?
        .context("flushing downloaded blob")?;
    Ok(total_size)
}

/// Download `(tag, blob_id)` starting at `offset` into memory. Returns
/// `(total_size, bytes_from_offset)`.
pub async fn get_bytes(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    offset: u32,
    cap: &Capability,
) -> std::result::Result<(u32, Vec<u8>), BlobClientError> {
    let deadline = StreamDeadline::new(quic::BLOB_IDLE_TIMEOUT, MAX_TRANSFER_TIME);
    tokio::select! {
        biased;
        res = get_bytes_inner(conn, tag, blob_id, offset, cap, &deadline) => res,
        _ = deadline.expired() => Err(BlobClientError::Transport(anyhow!("blob download timed out"))),
    }
}

async fn get_bytes_inner(
    conn: &quinn::Connection,
    tag: GroupTag,
    blob_id: [u8; BLOB_ID_LEN],
    offset: u32,
    cap: &Capability,
    deadline: &StreamDeadline,
) -> std::result::Result<(u32, Vec<u8>), BlobClientError> {
    let (mut send, mut recv) = conn.open_bi().await.context("opening Get stream")?;
    deadline.progressed();
    let header = encode_header(OP_GET, tag, &blob_id, offset, cap);
    send.write_all(&header)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("writing Get header: {e}")))?;
    send.finish()
        .map_err(|e| BlobClientError::Transport(anyhow!("finishing Get request: {e}")))?;
    deadline.progressed();

    let mut status = [0u8; 1];
    recv.read_exact(&mut status)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("reading Get status: {e}")))?;
    deadline.progressed();
    match status[0] {
        STATUS_OK => {}
        STATUS_ERR => return Err(read_err_body(&mut recv).await),
        other => {
            return Err(BlobClientError::Transport(anyhow!(
                "unexpected Get reply status {other:#x}"
            )));
        }
    }

    let mut size_bytes = [0u8; 4];
    recv.read_exact(&mut size_bytes)
        .await
        .map_err(|e| BlobClientError::Transport(anyhow!("reading Get total_size: {e}")))?;
    deadline.progressed();
    let total_size = u32::from_be_bytes(size_bytes);
    if !(MIN_CIPHER_LEN..=MAX_CIPHER_LEN).contains(&total_size) {
        return Err(BlobClientError::Transport(anyhow!(
            "server returned out-of-range total_size {total_size}"
        )));
    }
    if offset > total_size {
        return Err(BlobClientError::Transport(anyhow!(
            "requested offset {offset} exceeds server total_size {total_size}"
        )));
    }

    let want = (total_size - offset) as usize;
    let mut out = vec![0u8; want];
    let mut filled = 0;
    while filled < want {
        match recv.read(&mut out[filled..]).await {
            Ok(Some(0)) => continue,
            Ok(Some(n)) => {
                deadline.progressed();
                filled += n;
            }
            Ok(None) => {
                return Err(BlobClientError::Transport(anyhow!(
                    "truncated Get stream: expected {total_size} bytes, got {}",
                    offset as usize + filled
                )));
            }
            Err(e) => {
                return Err(BlobClientError::Transport(anyhow!("reading Get body: {e}")));
            }
        }
    }
    let mut extra = [0u8; 1];
    if let Ok(Some(n)) = recv.read(&mut extra).await
        && n > 0
    {
        return Err(BlobClientError::Transport(anyhow!(
            "server sent trailing bytes past total_size {total_size}"
        )));
    }
    Ok((total_size, out))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::SocketAddr;

    use identity::{NodeKey, tls};
    use mesh_core::cred::{Credential, Network};

    use super::*;
    use crate::blob::CHUNK_CIPHER_LEN;
    use crate::blob::crypto::{decrypt_bytes, encrypt_bytes, generate_key};
    use crate::crypto::KeySigner;

    #[test]
    fn active_requests_share_peer_slots_and_leave_room_for_other_nodes() {
        let slots = TransferSlots {
            limit: 3,
            peers: Mutex::default(),
        };
        let alice = NodeId([1; 16]);
        let bob = NodeId([2; 16]);
        let first = slots.acquire(alice).unwrap();
        let second = slots.acquire(alice).unwrap();
        assert!(slots.acquire(alice).is_none());
        let third = slots.acquire(bob).unwrap();
        assert!(slots.acquire(bob).is_none());
        drop(first);
        assert!(slots.acquire(bob).is_some());
        drop((second, third));
        assert!(slots.peers.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn progress_extends_only_the_idle_deadline() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let idle = StreamDeadline::new(3 * second, 10 * second);
        tokio::join!(idle.expired(), async {
            tokio::time::sleep(2 * second).await;
            idle.progressed();
        });
        assert_eq!(Instant::now() - start, 5 * second);

        let start = Instant::now();
        let active = StreamDeadline::new(3 * second, 7 * second);
        tokio::join!(active.expired(), async {
            for _ in 0..3 {
                tokio::time::sleep(2 * second).await;
                active.progressed();
            }
        });
        assert_eq!(Instant::now() - start, 7 * second);
    }

    #[tokio::test(start_paused = true)]
    async fn a_draining_upload_waits_under_the_total_deadline_only() {
        let second = Duration::from_secs(1);
        let start = Instant::now();
        let deadline = StreamDeadline::new(3 * second, 10 * second);
        tokio::join!(deadline.expired(), async {
            tokio::time::sleep(2 * second).await;
            deadline.draining();
        });
        assert_eq!(Instant::now() - start, 10 * second);
    }

    struct TestAuth {
        served: Mutex<BTreeSet<GroupTag>>,
        revoked: Mutex<BTreeSet<(GroupTag, NodeId, u8)>>,
    }

    impl BlobAuth for TestAuth {
        fn check(
            &self,
            tag: GroupTag,
            cap: Capability,
            right: Right,
        ) -> Pin<Box<dyn Future<Output = BlobAuthResult> + Send + '_>> {
            let res = if !self.served.lock().unwrap().contains(&tag) {
                BlobAuthResult::NotServed
            } else if self
                .revoked
                .lock()
                .unwrap()
                .contains(&(tag, cap.node, right as u8))
            {
                BlobAuthResult::Revoked
            } else {
                BlobAuthResult::Allowed
            };
            Box::pin(async move { res })
        }
    }

    struct Harness {
        _tmp: tempfile::TempDir,
        orig: NodeKey,
        srv_key: NodeKey,
        cli_key: NodeKey,
        admin_key: NodeKey,
        srv_ep: quinn::Endpoint,
        cli_ep: quinn::Endpoint,
        cli_tls: tls::Identity,
        cli_net: Network,
        addr: SocketAddr,
        auth: Arc<TestAuth>,
        server: Arc<BlobServer>,
    }

    fn make_network(orig: &NodeKey, member: &NodeKey, serial: u32) -> Network {
        let c = Credential::issue(&KeySigner(orig), member.public(), 0, serial);
        Network {
            origination: orig.public(),
            chain: vec![c],
        }
    }

    fn spawn_harness(cap_bytes: u64, storage_reserve: u64, max_transfers: usize) -> Harness {
        spawn_harness_with_conn_limits(
            cap_bytes,
            storage_reserve,
            max_transfers,
            MAX_ACTIVE_CONNECTIONS,
            MAX_CONNECTIONS_PER_PEER,
        )
    }

    fn spawn_harness_with_conn_limits(
        cap_bytes: u64,
        storage_reserve: u64,
        max_transfers: usize,
        max_connections: usize,
        max_connections_per_peer: usize,
    ) -> Harness {
        let tmp = tempfile::tempdir().unwrap();
        let orig = NodeKey::generate();
        let srv_key = NodeKey::generate();
        let cli_key = NodeKey::generate();
        let admin_key = NodeKey::generate();

        let srv_net = make_network(&orig, &srv_key, 1);
        let cli_net = make_network(&orig, &cli_key, 2);

        let srv_tls = tls::Identity::new(&srv_key).unwrap();
        let cli_tls = tls::Identity::new(&cli_key).unwrap();
        let srv_ep =
            quic::endpoint_with_blobs(&srv_tls, "127.0.0.1:0".parse().unwrap(), true).unwrap();
        let cli_ep = quic::endpoint(&cli_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv_ep.local_addr().unwrap();

        let store = Arc::new(BlobStore::open(tmp.path().join("blobs"), cap_bytes).unwrap());
        let auth = Arc::new(TestAuth {
            served: Mutex::new(BTreeSet::new()),
            revoked: Mutex::new(BTreeSet::new()),
        });
        let server = Arc::new(BlobServer::with_limits(
            store,
            auth.clone(),
            storage_reserve,
            Arc::new(|| 1_700_000_000),
            max_transfers,
            max_connections,
            max_connections_per_peer,
        ));

        let accept_ep = srv_ep.clone();
        let accept_srv = server.clone();
        tokio::spawn(async move {
            let revoked = BTreeSet::new();
            while let Some(inc) = accept_ep.accept().await {
                let srv_net = srv_net.clone();
                let accept_srv = accept_srv.clone();
                let revoked = revoked.clone();
                tokio::spawn(async move {
                    let Ok(conn) = inc.await else { return };
                    if quic::negotiated_alpn(&conn).as_deref() != Some(tls::BLOB_ALPN) {
                        return;
                    }
                    let Ok(peer) = quic::peer_id(&conn) else {
                        return;
                    };
                    let Ok(admitted) =
                        quic::admit(&conn, &srv_net, &revoked, quic::CRED_TIMEOUT).await
                    else {
                        return;
                    };
                    accept_srv.serve_connection(conn, NodeId(peer), admitted);
                });
            }
        });

        Harness {
            _tmp: tmp,
            orig,
            srv_key,
            cli_key,
            admin_key,
            srv_ep,
            cli_ep,
            cli_tls,
            cli_net,
            addr,
            auth,
            server,
        }
    }

    impl Harness {
        async fn connect(&self) -> quinn::Connection {
            quic::connect_blob(
                &self.cli_ep,
                &self.cli_tls,
                self.addr,
                self.srv_key.node_id(),
                &self.cli_net,
                &BTreeSet::new(),
            )
            .await
            .unwrap()
            .0
        }

        fn make_peer(&self, serial: u32) -> (NodeId, quinn::Endpoint, tls::Identity, Network) {
            let key = NodeKey::generate();
            let id = NodeId(key.node_id());
            let tls = tls::Identity::new(&key).unwrap();
            let ep = quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()).unwrap();
            let net = make_network(&self.orig, &key, serial);
            (id, ep, tls, net)
        }

        async fn try_connect_as(
            &self,
            ep: &quinn::Endpoint,
            tls: &tls::Identity,
            net: &Network,
        ) -> Result<quinn::Connection> {
            quic::connect_blob(
                ep,
                tls,
                self.addr,
                self.srv_key.node_id(),
                net,
                &BTreeSet::new(),
            )
            .await
            .map(|(conn, _)| conn)
        }

        async fn connect_as(
            &self,
            ep: &quinn::Endpoint,
            tls: &tls::Identity,
            net: &Network,
        ) -> quinn::Connection {
            self.try_connect_as(ep, tls, net).await.unwrap()
        }

        fn cap(&self, nonce: u32, holder: NodeId, right: Right) -> Capability {
            Capability::issue_with(&KeySigner(&self.admin_key), nonce, holder, right, 1)
        }
    }

    #[tokio::test]
    async fn alpn_rejected_when_blobs_disabled() {
        let orig = NodeKey::generate();
        let srv_key = NodeKey::generate();
        let cli_key = NodeKey::generate();
        let cli_net = make_network(&orig, &cli_key, 2);
        let srv_tls = tls::Identity::new(&srv_key).unwrap();
        let cli_tls = tls::Identity::new(&cli_key).unwrap();
        let srv_ep =
            quic::endpoint_with_blobs(&srv_tls, "127.0.0.1:0".parse().unwrap(), false).unwrap();
        let cli_ep = quic::endpoint(&cli_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = srv_ep.local_addr().unwrap();

        tokio::spawn(async move {
            if let Some(inc) = srv_ep.accept().await {
                let _ = inc.await;
            }
        });

        let err = quic::connect_blob(
            &cli_ep,
            &cli_tls,
            addr,
            srv_key.node_id(),
            &cli_net,
            &BTreeSet::new(),
        )
        .await
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("application protocol")
                || msg.contains("no application")
                || msg.contains("crypto"),
            "expected ALPN rejection, got: {msg}"
        );
    }

    #[tokio::test]
    async fn put_get_resume_idempotency_and_error_codes() {
        let h = spawn_harness(512 * 1024, 0, 8);
        let tag = GroupTag::derive(&h.admin_key.public(), 1);
        h.auth.served.lock().unwrap().insert(tag);

        let cli_id = NodeId(h.cli_key.node_id());
        let pub_cap = h.cap(1, cli_id, Right::Publish);
        let sub_cap = h.cap(1, cli_id, Right::Subscribe);
        let conn = h.connect().await;

        // Encrypt a multi-chunk blob (~140 KiB, 3 chunks).
        let plain: Vec<u8> = (0..140_000usize)
            .map(|i| (i.wrapping_mul(17) & 0xff) as u8)
            .collect();
        let key = generate_key();
        let (ct, meta) = encrypt_bytes(&plain, &key, tag).unwrap();
        let blob_id = meta.blob_id;
        let ciphertext_size = meta.ciphertext_size;

        // Put succeeds via file handoff with progress callbacks.
        let src_path = h._tmp.path().join("upload.bin");
        std::fs::write(&src_path, &ct).unwrap();
        let mut last_sent = 0;
        put_file(&conn, tag, blob_id, &src_path, &pub_cap, |done, total| {
            assert_eq!(total, ciphertext_size);
            assert!(done >= last_sent);
            last_sent = done;
        })
        .await
        .unwrap();
        assert_eq!(last_sent, ciphertext_size);

        // Idempotent Put succeeds immediately.
        put_bytes(&conn, tag, blob_id, &ct, &pub_cap).await.unwrap();

        // Same blob_id with mismatched size -> HashMismatch.
        let mut longer = ct.clone();
        longer.push(0);
        assert!(matches!(
            put_bytes(&conn, tag, blob_id, &longer, &pub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::HashMismatch, _))
        ));

        // Full Get via file handoff.
        let dst_path = h._tmp.path().join("download.bin");
        let total = get_file(&conn, tag, blob_id, &dst_path, 0, &sub_cap, |_, _| {})
            .await
            .unwrap();
        assert_eq!(total, ciphertext_size);
        let got = std::fs::read(&dst_path).unwrap();
        assert_eq!(got, ct);
        let dec = decrypt_bytes(
            &got,
            &key,
            tag,
            meta.format,
            &blob_id,
            meta.plaintext_size,
            ciphertext_size,
        )
        .unwrap();
        assert_eq!(dec, plain);

        // Resumable Get from chunk 1 boundary (65,552 bytes).
        let resume_path = h._tmp.path().join("resume.bin");
        std::fs::write(&resume_path, &ct[..CHUNK_CIPHER_LEN]).unwrap();
        let total = get_file(
            &conn,
            tag,
            blob_id,
            &resume_path,
            CHUNK_CIPHER_LEN as u32,
            &sub_cap,
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(total, ciphertext_size);
        assert_eq!(std::fs::read(&resume_path).unwrap(), ct);

        // BadOffset when offset > stored_size.
        assert!(matches!(
            get_bytes(&conn, tag, blob_id, ciphertext_size + 1, &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::BadOffset, _))
        ));

        // NotFound for absent blob.
        assert!(matches!(
            get_bytes(&conn, tag, [0xee; 32], 0, &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotFound, _))
        ));

        // Wrong right (Subscribe cap on Put, Publish cap on Get) -> NotAuthorized.
        assert!(matches!(
            put_bytes(&conn, tag, [0x11; 32], &[1u8; 32], &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotAuthorized, _))
        ));
        assert!(matches!(
            get_bytes(&conn, tag, blob_id, 0, &pub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotAuthorized, _))
        ));

        // Unserved group -> NotServed.
        let unserved = GroupTag::derive(&h.admin_key.public(), 99);
        let unserved_pub = h.cap(99, cli_id, Right::Publish);
        let unserved_sub = h.cap(99, cli_id, Right::Subscribe);
        assert!(matches!(
            put_bytes(&conn, unserved, [0x22; 32], &[2u8; 32], &unserved_pub).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotServed, _))
        ));
        assert!(matches!(
            get_bytes(&conn, unserved, [0x22; 32], 0, &unserved_sub).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotServed, _))
        ));

        // Malformed (< 17 B) and TooLarge (> 32 MiB).
        assert!(matches!(
            put_bytes(&conn, tag, [0x33; 32], &[0u8; 16], &pub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::Malformed, _))
        ));
        {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let header = encode_header(OP_PUT, tag, &[0x44; 32], MAX_CIPHER_LEN + 1, &pub_cap);
            s.write_all(&header).await.unwrap();
            let _ = s.finish();
            assert!(matches!(
                read_put_reply(&mut r).await,
                Err(BlobClientError::Remote(BlobErrorCode::TooLarge, _))
            ));
        }

        // Full (> mailbox_blobs cap of 512 KiB).
        {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let header = encode_header(OP_PUT, tag, &[0x55; 32], 600 * 1024, &pub_cap);
            s.write_all(&header).await.unwrap();
            let _ = s.finish();
            assert!(matches!(
                read_put_reply(&mut r).await,
                Err(BlobClientError::Remote(BlobErrorCode::Full, _))
            ));
        }

        // HashMismatch on wrong digest, truncated body, and trailing bytes.
        let body = vec![7u8; 40];
        let body_hash: [u8; 32] = Sha256::digest(&body).into();
        let mut wrong_hash = body_hash;
        wrong_hash[0] ^= 1;
        assert!(matches!(
            put_bytes(&conn, tag, wrong_hash, &body, &pub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::HashMismatch, _))
        ));
        {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let header = encode_header(OP_PUT, tag, &body_hash, 40, &pub_cap);
            s.write_all(&header).await.unwrap();
            s.write_all(&body[..20]).await.unwrap();
            s.finish().unwrap();
            assert!(matches!(
                read_put_reply(&mut r).await,
                Err(BlobClientError::Remote(BlobErrorCode::HashMismatch, _))
            ));
        }
        {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let header = encode_header(OP_PUT, tag, &body_hash, 40, &pub_cap);
            s.write_all(&header).await.unwrap();
            s.write_all(&body).await.unwrap();
            s.write_all(&[0xff]).await.unwrap();
            s.finish().unwrap();
            assert!(matches!(
                read_put_reply(&mut r).await,
                Err(BlobClientError::Remote(BlobErrorCode::HashMismatch, _))
            ));
        }

        // Unknown op and unknown version -> Unsupported.
        for bad_prefix in [[0x03u8, PROTO_VERSION], [OP_PUT, 0x02]] {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            s.write_all(&bad_prefix).await.unwrap();
            s.finish().unwrap();
            assert!(matches!(
                read_put_reply(&mut r).await,
                Err(BlobClientError::Remote(BlobErrorCode::Unsupported, _))
            ));
        }

        // Revoked capability -> NotAuthorized for both Put and Get.
        h.auth
            .revoked
            .lock()
            .unwrap()
            .insert((tag, cli_id, Right::Subscribe as u8));
        assert!(matches!(
            get_bytes(&conn, tag, blob_id, 0, &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotAuthorized, _))
        ));

        // Network revocation closes active connection.
        h.server.close_revoked(cli_id);
        conn.closed().await;
        assert!(conn.close_reason().is_some());
        h.srv_ep.close(0u32.into(), b"done");
        h.cli_ep.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn busy_when_storage_reserve_unmet_or_concurrency_full() {
        // Impossible storage reserve forces Busy on Put.
        let h = spawn_harness(1024 * 1024, u64::MAX - 10, 8);
        let tag = GroupTag::derive(&h.admin_key.public(), 1);
        h.auth.served.lock().unwrap().insert(tag);
        let cli_id = NodeId(h.cli_key.node_id());
        let pub_cap = h.cap(1, cli_id, Right::Publish);
        let conn = h.connect().await;
        let body = vec![9u8; 32];
        let hash: [u8; 32] = Sha256::digest(&body).into();
        assert!(matches!(
            put_bytes(&conn, tag, hash, &body, &pub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::Busy, _))
        ));
        h.srv_ep.close(0u32.into(), b"done");
        h.cli_ep.close(0u32.into(), b"done");

        // Zero transfer slots forces Busy on Put and Get.
        let h2 = spawn_harness(1024 * 1024, 0, 0);
        let tag2 = GroupTag::derive(&h2.admin_key.public(), 1);
        h2.auth.served.lock().unwrap().insert(tag2);
        let cli_id2 = NodeId(h2.cli_key.node_id());
        let pub_cap2 = h2.cap(1, cli_id2, Right::Publish);
        let conn2 = h2.connect().await;
        assert!(matches!(
            put_bytes(&conn2, tag2, hash, &body, &pub_cap2).await,
            Err(BlobClientError::Remote(BlobErrorCode::Busy, _))
        ));
        h2.srv_ep.close(0u32.into(), b"done");
        h2.cli_ep.close(0u32.into(), b"done");
    }

    async fn wait_until_async(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn assert_closed_busy(res: Result<quinn::Connection>) {
        match res {
            Ok(conn) => {
                let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                    .await
                    .expect("excess connection should close");
                assert!(
                    matches!(
                        &closed,
                        quinn::ConnectionError::ApplicationClosed(c)
                            if c.error_code == quic::CLOSE_BUSY.into()
                    ),
                    "expected CLOSE_BUSY, got {closed:?}"
                );
            }
            Err(err) => {
                let is_busy = err.chain().any(|cause| {
                    matches!(
                        cause.downcast_ref::<quinn::ConnectionError>(),
                        Some(quinn::ConnectionError::ApplicationClosed(c))
                            if c.error_code == quic::CLOSE_BUSY.into()
                    )
                });
                assert!(is_busy, "expected CLOSE_BUSY error, got {err:#}");
            }
        }
    }

    #[tokio::test]
    async fn live_connection_caps_enforce_per_identity_global_release_and_revocation() {
        let h = spawn_harness_with_conn_limits(512 * 1024, 0, 16, 5, 2);
        let peer_a = NodeId(h.cli_key.node_id());
        let (peer_b, ep_b, tls_b, net_b) = h.make_peer(3);
        let (peer_c, ep_c, tls_c, net_c) = h.make_peer(4);
        let (peer_d, ep_d, tls_d, net_d) = h.make_peer(5);

        // Peer A can hold up to per-identity cap (2).
        let a1 = h.connect().await;
        let a2 = h.connect().await;
        wait_until_async("peer A registered 2 connections", || {
            h.server.active_connections_for(peer_a) == 2 && h.server.active_connections() == 2
        })
        .await;

        // Peer A's 3rd connection exceeds per-identity cap -> closed with CLOSE_BUSY.
        assert_closed_busy(h.try_connect_as(&h.cli_ep, &h.cli_tls, &h.cli_net).await).await;
        assert_eq!(h.server.active_connections_for(peer_a), 2);

        // Peer B opens 2 connections (total 4), Peer C opens 1 (total 5 == global cap).
        let b1 = h.connect_as(&ep_b, &tls_b, &net_b).await;
        let b2 = h.connect_as(&ep_b, &tls_b, &net_b).await;
        let c1 = h.connect_as(&ep_c, &tls_c, &net_c).await;
        wait_until_async("global cap reached at 5", || {
            h.server.active_connections() == 5
                && h.server.active_connections_for(peer_b) == 2
                && h.server.active_connections_for(peer_c) == 1
        })
        .await;

        // Peer C's 2nd connection is below its per-peer cap (2) but exceeds global cap (5) -> CLOSE_BUSY.
        assert_closed_busy(h.try_connect_as(&ep_c, &tls_c, &net_c).await).await;
        assert_eq!(h.server.active_connections(), 5);

        // Closing one of Peer A's connections frees its slot for Peer C.
        a1.close(0u32.into(), b"client done");
        wait_until_async("peer A slot freed", || {
            h.server.active_connections_for(peer_a) == 1 && h.server.active_connections() == 4
        })
        .await;
        let c2_ok = h.connect_as(&ep_c, &tls_c, &net_c).await;
        wait_until_async("peer C took freed slot", || {
            h.server.active_connections_for(peer_c) == 2 && h.server.active_connections() == 5
        })
        .await;
        assert!(c2_ok.close_reason().is_none());

        // close_revoked closes both of Peer B's connections and frees both slots immediately.
        h.server.close_revoked(peer_b);
        assert_eq!(h.server.active_connections_for(peer_b), 0);
        assert_eq!(h.server.active_connections(), 3);
        for conn in [b1, b2] {
            let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .expect("revoked peer connection should close");
            assert!(
                matches!(
                    &reason,
                    quinn::ConnectionError::ApplicationClosed(c)
                        if c.error_code == quic::CLOSE_REVOKED.into()
                ),
                "expected CLOSE_REVOKED, got {reason:?}"
            );
        }

        // Peer D can now connect into the slots freed by close_revoked.
        let d1 = h.connect_as(&ep_d, &tls_d, &net_d).await;
        wait_until_async("peer D registered", || {
            h.server.active_connections_for(peer_d) == 1 && h.server.active_connections() == 4
        })
        .await;
        assert!(d1.close_reason().is_none());

        drop((a2, c1, c2_ok, d1));
        for ep in [&h.srv_ep, &h.cli_ep, &ep_b, &ep_c, &ep_d] {
            ep.close(0u32.into(), b"done");
        }
    }

    #[tokio::test]
    async fn in_progress_put_rejected_after_group_removal_preserving_other_groups() {
        use crate::blob::MIN_CHARGED_BYTES;
        use crate::config::hex;

        // Cap holds 2 minimum-charged blobs; an 8 KiB upload into tag_drop would
        // evict tag_keep if it were allowed to commit after group removal.
        let cap = 2 * MIN_CHARGED_BYTES;
        let h = spawn_harness(cap, 0, 8);
        let tag_keep = GroupTag::derive(&h.admin_key.public(), 1);
        let tag_drop = GroupTag::derive(&h.admin_key.public(), 2);
        {
            let mut served = h.auth.served.lock().unwrap();
            served.insert(tag_keep);
            served.insert(tag_drop);
        }

        let cli_id = NodeId(h.cli_key.node_id());
        let keep_pub = h.cap(1, cli_id, Right::Publish);
        let keep_sub = h.cap(1, cli_id, Right::Subscribe);
        let drop_pub = h.cap(2, cli_id, Right::Publish);
        let conn = h.connect().await;

        // Store a blob in tag_keep first.
        let keep_body = vec![0x11u8; MIN_CHARGED_BYTES as usize];
        let keep_id: [u8; 32] = Sha256::digest(&keep_body).into();
        put_bytes(&conn, tag_keep, keep_id, &keep_body, &keep_pub)
            .await
            .unwrap();
        assert_eq!(
            h.server.store().stat(tag_keep, &keep_id),
            Some(MIN_CHARGED_BYTES as u32)
        );

        // Start a PUT into tag_drop, send header + partial body, then pause mid-body.
        let drop_body = vec![0x22u8; cap as usize];
        let drop_id: [u8; 32] = Sha256::digest(&drop_body).into();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let header = encode_header(
            OP_PUT,
            tag_drop,
            &drop_id,
            drop_body.len() as u32,
            &drop_pub,
        );
        send.write_all(&header).await.unwrap();
        send.write_all(&drop_body[..1024]).await.unwrap();

        let tmp_dir = h.server.store().root().join(".tmp");
        wait_until_async("server staged partial upload", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() > 0)
                .unwrap_or(false)
        })
        .await;

        // Remove tag_drop while the PUT is paused mid-body.
        h.auth.served.lock().unwrap().remove(&tag_drop);
        h.server.store().remove_group(tag_drop).unwrap();

        // Resume PUT (remaining bytes may see early STOP_SENDING from the server).
        let _ = send.write_all(&drop_body[1024..]).await;
        let _ = send.finish();
        let reply = read_put_reply(&mut recv).await;
        assert!(
            matches!(
                reply,
                Err(BlobClientError::Remote(BlobErrorCode::NotServed, _))
            ),
            "expected NotServed after mid-upload group removal, got {reply:?}"
        );

        // Group directory remains absent, staging file is gone, and tag_keep is intact.
        let drop_dir = h.server.store().root().join(hex(&tag_drop.0));
        assert!(
            !drop_dir.exists(),
            "removed group directory must not be recreated"
        );
        assert_eq!(h.server.store().stat(tag_drop, &drop_id), None);
        assert_eq!(
            h.server.store().stat(tag_keep, &keep_id),
            Some(MIN_CHARGED_BYTES as u32)
        );
        let (_, downloaded) = get_bytes(&conn, tag_keep, keep_id, 0, &keep_sub)
            .await
            .unwrap();
        assert_eq!(downloaded, keep_body);
        wait_until_async("staging file cleaned up", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() == 0)
                .unwrap_or(false)
        })
        .await;

        h.srv_ep.close(0u32.into(), b"done");
        h.cli_ep.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn in_progress_put_rejected_after_publisher_or_network_revocation() {
        let h = spawn_harness(512 * 1024, 0, 8);
        let tag = GroupTag::derive(&h.admin_key.public(), 1);
        h.auth.served.lock().unwrap().insert(tag);
        let cli_id = NodeId(h.cli_key.node_id());
        let pub_cap = h.cap(1, cli_id, Right::Publish);
        let sub_cap = h.cap(1, cli_id, Right::Subscribe);
        let conn = h.connect().await;
        let tmp_dir = h.server.store().root().join(".tmp");

        // Case 1: Publisher capability revoked mid-body (with revocation notification).
        let body1 = vec![0x33u8; 8192];
        let id1: [u8; 32] = Sha256::digest(&body1).into();
        let (mut send1, mut recv1) = conn.open_bi().await.unwrap();
        let header1 = encode_header(OP_PUT, tag, &id1, body1.len() as u32, &pub_cap);
        send1.write_all(&header1).await.unwrap();
        send1.write_all(&body1[..2048]).await.unwrap();
        wait_until_async("upload 1 staged", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() > 0)
                .unwrap_or(false)
        })
        .await;

        h.auth
            .revoked
            .lock()
            .unwrap()
            .insert((tag, cli_id, Right::Publish as u8));
        h.server.store().note_revocation();

        let _ = send1.write_all(&body1[2048..]).await;
        let _ = send1.finish();
        let reply1 = read_put_reply(&mut recv1).await;
        assert!(
            matches!(
                reply1,
                Err(BlobClientError::Remote(BlobErrorCode::NotAuthorized, _))
            ),
            "expected NotAuthorized after publisher revocation, got {reply1:?}"
        );
        assert_eq!(h.server.store().stat(tag, &id1), None);
        assert!(matches!(
            get_bytes(&conn, tag, id1, 0, &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotFound, _))
        ));

        // Case 2: Publisher revoked mid-body WITHOUT watch wake (caught by final re-check).
        h.auth
            .revoked
            .lock()
            .unwrap()
            .remove(&(tag, cli_id, Right::Publish as u8));
        let body2 = vec![0x44u8; 8192];
        let id2: [u8; 32] = Sha256::digest(&body2).into();
        let (mut send2, mut recv2) = conn.open_bi().await.unwrap();
        let header2 = encode_header(OP_PUT, tag, &id2, body2.len() as u32, &pub_cap);
        send2.write_all(&header2).await.unwrap();
        send2.write_all(&body2[..2048]).await.unwrap();
        wait_until_async("upload 2 staged", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() > 0)
                .unwrap_or(false)
        })
        .await;

        h.auth
            .revoked
            .lock()
            .unwrap()
            .insert((tag, cli_id, Right::Publish as u8));
        send2.write_all(&body2[2048..]).await.unwrap();
        send2.finish().unwrap();
        let reply2 = read_put_reply(&mut recv2).await;
        assert!(
            matches!(
                reply2,
                Err(BlobClientError::Remote(BlobErrorCode::NotAuthorized, _))
            ),
            "expected NotAuthorized on final pre-commit re-check, got {reply2:?}"
        );
        assert_eq!(h.server.store().stat(tag, &id2), None);
        assert!(matches!(
            get_bytes(&conn, tag, id2, 0, &sub_cap).await,
            Err(BlobClientError::Remote(BlobErrorCode::NotFound, _))
        ));

        // Case 3: Network identity revoked mid-body via close_revoked.
        h.auth
            .revoked
            .lock()
            .unwrap()
            .remove(&(tag, cli_id, Right::Publish as u8));
        let body3 = vec![0x55u8; 8192];
        let id3: [u8; 32] = Sha256::digest(&body3).into();
        let (mut send3, mut recv3) = conn.open_bi().await.unwrap();
        let header3 = encode_header(OP_PUT, tag, &id3, body3.len() as u32, &pub_cap);
        send3.write_all(&header3).await.unwrap();
        send3.write_all(&body3[..2048]).await.unwrap();
        wait_until_async("upload 3 staged", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() > 0)
                .unwrap_or(false)
        })
        .await;

        h.server.close_revoked(cli_id);
        let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("connection should close on network revocation");
        assert!(matches!(
            closed,
            quinn::ConnectionError::ApplicationClosed(c)
                if c.error_code == quic::CLOSE_REVOKED.into()
        ));
        let _ = send3.write_all(&body3[2048..]).await;
        let _ = send3.finish();
        assert!(read_put_reply(&mut recv3).await.is_err());
        assert_eq!(h.server.store().stat(tag, &id3), None);
        wait_until_async("staging dir empty after network revocation", || {
            std::fs::read_dir(&tmp_dir)
                .map(|it| it.count() == 0)
                .unwrap_or(false)
        })
        .await;

        h.srv_ep.close(0u32.into(), b"done");
        h.cli_ep.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn in_progress_get_aborts_on_subscribe_revocation_and_get_file_sets_0600() {
        let h = spawn_harness(8 * 1024 * 1024, 0, 8);
        let tag = GroupTag::derive(&h.admin_key.public(), 1);
        h.auth.served.lock().unwrap().insert(tag);
        let cli_id = NodeId(h.cli_key.node_id());
        let pub_cap = h.cap(1, cli_id, Right::Publish);
        let sub_cap = h.cap(1, cli_id, Right::Subscribe);
        let conn = h.connect().await;

        // Upload a 4 MiB blob (larger than QUIC flow-control window so Get blocks mid-stream).
        let body = vec![0xABu8; 4 * 1024 * 1024];
        let blob_id: [u8; 32] = Sha256::digest(&body).into();
        put_bytes(&conn, tag, blob_id, &body, &pub_cap)
            .await
            .unwrap();

        // 1. `get_file` writes destination with private 0o600 permissions on Unix.
        let tmp = tempfile::tempdir().unwrap();
        let out_path = tmp.path().join("downloaded.blob");
        let total = get_file(&conn, tag, blob_id, &out_path, 0, &sub_cap, |_, _| {})
            .await
            .unwrap();
        assert_eq!(total as usize, body.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "downloaded blob file must have mode 0600");
        }

        // 2. Start a Get stream, read header + first chunk, then revoke Subscribe
        //    mid-stream and verify the server resets the stream before full delivery.
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let header = encode_header(OP_GET, tag, &blob_id, 0, &sub_cap);
        send.write_all(&header).await.unwrap();
        send.finish().unwrap();

        let mut head = [0u8; 5];
        recv.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], STATUS_OK);
        let mut first = [0u8; 4096];
        recv.read_exact(&mut first).await.unwrap();

        // Revoke Subscribe right and wake active Get stream.
        h.auth
            .revoked
            .lock()
            .unwrap()
            .insert((tag, cli_id, Right::Subscribe as u8));
        h.server.store().note_revocation();

        // Drain remainder: server must reset before delivering the full 4 MiB blob.
        let mut rest = Vec::new();
        let read_res = recv.read_to_end(body.len()).await;
        match read_res {
            Err(_) => {}
            Ok(bytes) => {
                rest = bytes;
                assert!(
                    first.len() + rest.len() < body.len(),
                    "revoked Get stream must abort before completing full download"
                );
            }
        }
        let _ = rest;

        h.srv_ep.close(0u32.into(), b"done");
        h.cli_ep.close(0u32.into(), b"done");
    }
}
