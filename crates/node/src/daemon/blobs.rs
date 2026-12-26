//! Volatile in-memory manager for application blob transfers (`BlobPut`,
//! `BlobGet`, `BlobStatus`, `BlobCancel`, spec/media.md §6).
//!
//! Each transfer runs asynchronously on the tokio runtime off the daemon event
//! loop, reusing one pooled `msg-blob/1` QUIC connection per mailbox via
//! [`BlobDialer`] (`BLOB_MAX_STREAMS = 16`, spec/media.md §4) and updating a
//! shared [`BlobState`]. State is volatile (cleared on node restart);
//! concurrent transfers are bounded per application.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::msg::Capability;
use mesh_core::{GroupTag, Host, NodeId};
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;

use super::transport::quic::BlobDialer;
use crate::app::{BlobState, BlobTransferState};
use crate::blob::{
    BLOB_ID_LEN, BlobClientError, BlobErrorCode, CHUNK_CIPHER_LEN, MAX_CIPHER_LEN, MIN_CIPHER_LEN,
    get_file, put_file,
};
use crate::quic;

/// Maximum concurrent `Running` blob transfers per application (spec/media.md §6).
pub(super) const MAX_TRANSFERS_PER_APP: usize = 8;
/// Maximum finished transfer status records retained per application in memory.
const MAX_HISTORY_PER_APP: usize = 256;

/// How long an idle pooled `msg-blob/1` connection stays open after its last
/// active transfer finishes before being closed locally. Without a local idle
/// reaper, the client's 5 s `BLOB_KEEP_ALIVE` would hold server connection
/// slots open indefinitely while idle.
const POOL_IDLE_TIMEOUT: Duration = quic::BLOB_IDLE_TIMEOUT;

/// Bounded backoff retries (~5.0 s nominal total, spanning >2 `ADMIT_PER_MIN`
/// token refills and matching `ADMIT_TIMEOUT`) when a mailbox briefly refuses
/// a `msg-blob/1` dial (`CONNECTION_REFUSED`, `CLOSE_BUSY`) or returns
/// `Err(Busy)` for a stream. Each step is jittered by ±20% to avoid
/// synchronized retry bursts across devices behind a shared NAT.
const REFUSED_DIAL_BACKOFFS: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_millis(750),
    Duration::from_millis(1_500),
    Duration::from_millis(2_500),
];

/// Apply uniform ±20% random jitter to `base` (in milliseconds), staying
/// within `[0.8 * base, 1.2 * base]`.
fn jitter_backoff(base: Duration) -> Duration {
    let ms = base.as_millis() as u64;
    let lo = (ms * 4) / 5;
    let hi = (ms * 6) / 5;
    Duration::from_millis(rand::random_range(lo..=hi))
}

/// Bound on waiting for the first peer packet/ACK when reusing an existing
/// pooled `msg-blob/1` connection. Detects a silently-crashed or restarted
/// mailbox in a few seconds instead of hanging for the 30 s `BLOB_IDLE_TIMEOUT`.
const STALE_REUSE_TIMEOUT: Duration = Duration::from_secs(4);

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

struct PooledConn {
    host: Host,
    conn: quinn::Connection,
    chain: Vec<NodeId>,
    active: usize,
    idle_reaper: Option<(u64, AbortHandle)>,
}

/// A connection detached from its mailbox slot (e.g. host change, network
/// change, link down, or sibling transport error) while transfers still hold
/// active leases on it. Tracked so revocation, re-enrollment, and shutdown
/// still close it immediately.
struct DetachedConn {
    mailbox: NodeId,
    conn: quinn::Connection,
    chain: Vec<NodeId>,
    active: usize,
}

struct InFlightDial {
    id: u64,
    hosts: Vec<Host>,
    done: watch::Receiver<Option<std::result::Result<(), String>>>,
}

#[derive(Default)]
struct MailboxSlot {
    conn: Option<PooledConn>,
    dialing: Option<InFlightDial>,
}

struct PoolInner {
    slots: BTreeMap<NodeId, MailboxSlot>,
    detached: BTreeMap<usize, DetachedConn>,
    next_dial_id: u64,
    next_reaper_id: u64,
    generation: u64,
    shutting_down: bool,
    dial_count: u64,
}

impl PoolInner {
    fn prune_slot(&mut self, mailbox: NodeId) {
        if let Some(slot) = self.slots.get(&mailbox)
            && slot.conn.is_none()
            && slot.dialing.is_none()
        {
            self.slots.remove(&mailbox);
        }
    }

    fn detach_or_close(&mut self, mailbox: NodeId, old: PooledConn, reason: &[u8]) {
        if let Some((_, h)) = old.idle_reaper {
            h.abort();
        }
        if old.active == 0 || old.conn.close_reason().is_some() {
            old.conn.close(0u32.into(), reason);
        } else {
            self.detached.insert(
                old.conn.stable_id(),
                DetachedConn {
                    mailbox,
                    conn: old.conn,
                    chain: old.chain,
                    active: old.active,
                },
            );
        }
    }

    fn release_detached(&mut self, stable_id: usize, reason: &[u8]) {
        if let Some(d) = self.detached.get_mut(&stable_id) {
            d.active = d.active.saturating_sub(1);
            if d.active == 0
                && let Some(old) = self.detached.remove(&stable_id)
            {
                old.conn.close(0u32.into(), reason);
            }
        }
    }
}

struct BlobPoolShared {
    dialer: BlobDialer,
    idle_timeout: Duration,
    retry_backoffs: [Duration; 4],
    wake: Notify,
    inner: Mutex<PoolInner>,
}

/// Shared per-mailbox `msg-blob/1` connection pool with singleflight dial
/// coalescing, idle reaping, and revocation/re-enroll cleanup.
#[derive(Clone)]
struct BlobPool(Arc<BlobPoolShared>);

/// Active lease on a pooled `msg-blob/1` connection. Dropping the lease
/// decrements the connection's active count and schedules idle reaping once no
/// transfers remain on it.
struct BlobConnLease {
    pool: BlobPool,
    mailbox: NodeId,
    conn: quinn::Connection,
    reused: bool,
    released: bool,
}

impl BlobConnLease {
    fn conn(&self) -> &quinn::Connection {
        &self.conn
    }

    fn reused(&self) -> bool {
        self.reused
    }

    /// Release this lease and evict the underlying connection from the pool if
    /// the pool still holds this exact `stable_id`.
    fn evict(mut self) {
        self.released = true;
        self.pool
            .release_and_evict(self.mailbox, self.conn.stable_id());
    }
}

impl Drop for BlobConnLease {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.pool.release(self.mailbox, self.conn.stable_id());
        }
    }
}

/// Cleans up an in-flight singleflight dial entry if the leader task is
/// cancelled (`BlobCancel` / shutdown) before publishing a result.
struct DialGuard {
    pool: BlobPool,
    mailbox: NodeId,
    dial_id: u64,
    tx: Option<watch::Sender<Option<std::result::Result<(), String>>>>,
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        let mut inner = self.pool.0.inner.lock().expect("blob pool");
        if let Some(slot) = inner.slots.get_mut(&self.mailbox)
            && slot.dialing.as_ref().is_some_and(|d| d.id == self.dial_id)
        {
            slot.dialing = None;
            inner.prune_slot(self.mailbox);
        }
        // `self.tx` drops after `inner` is unlocked, waking any waiting tasks
        // with `RecvError` so one of them takes over dialing.
    }
}

impl BlobPool {
    fn new(dialer: BlobDialer, idle_timeout: Duration, retry_backoffs: [Duration; 4]) -> Self {
        Self(Arc::new(BlobPoolShared {
            dialer,
            idle_timeout,
            retry_backoffs,
            wake: Notify::new(),
            inner: Mutex::new(PoolInner {
                slots: BTreeMap::new(),
                detached: BTreeMap::new(),
                next_dial_id: 0,
                next_reaper_id: 0,
                generation: 0,
                shutting_down: false,
                dial_count: 0,
            }),
        }))
    }

    fn retry_backoffs(&self) -> [Duration; 4] {
        self.0.retry_backoffs
    }

    fn should_abort_retry(&self, mailbox: NodeId, gen_before: Option<u64>) -> bool {
        let stale = {
            let inner = self.0.inner.lock().expect("blob pool");
            inner.shutting_down || gen_before.is_some_and(|g| inner.generation != g)
        };
        stale || self.0.dialer.is_chain_revoked(&[mailbox])
    }

    /// Sleep for jittered `base`, waking immediately on shutdown, re-enrollment
    /// (when `gen_before` is provided), or revocation of `mailbox`. Returns
    /// `false` if the caller should stop retrying.
    async fn sleep_backoff(
        &self,
        base: Duration,
        mailbox: NodeId,
        gen_before: Option<u64>,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + jitter_backoff(base);
        loop {
            let notified = self.0.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.should_abort_retry(mailbox, gen_before) {
                return false;
            }
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    return !self.should_abort_retry(mailbox, gen_before);
                }
                _ = &mut notified => {}
            }
        }
    }

    /// Acquire a live `msg-blob/1` connection to `mailbox` matching one of
    /// `hosts`. Concurrent callers coalesce into a single QUIC handshake and
    /// stream-0 credential exchange.
    async fn acquire(&self, mailbox: NodeId, hosts: &[Host]) -> Result<BlobConnLease> {
        loop {
            enum Action {
                Reuse(quinn::Connection),
                Wait {
                    rx: watch::Receiver<Option<std::result::Result<(), String>>>,
                    covers_hosts: bool,
                },
                Dial {
                    guard: DialGuard,
                    gen_before: u64,
                },
            }

            let action = {
                let mut inner = self.0.inner.lock().expect("blob pool");
                if inner.shutting_down {
                    bail!("blob manager shut down");
                }
                if let Some(slot) = inner.slots.get_mut(&mailbox)
                    && slot
                        .conn
                        .as_ref()
                        .is_some_and(|pc| pc.conn.close_reason().is_some())
                    && let Some(old) = slot.conn.take()
                    && let Some((_, h)) = old.idle_reaper
                {
                    h.abort();
                }
                if let Some(slot) = inner.slots.get_mut(&mailbox)
                    && let Some(pc) = slot.conn.as_mut()
                    && hosts.contains(&pc.host)
                {
                    if let Some((_, h)) = pc.idle_reaper.take() {
                        h.abort();
                    }
                    pc.active += 1;
                    Action::Reuse(pc.conn.clone())
                } else if let Some(in_flight) =
                    inner.slots.get(&mailbox).and_then(|s| s.dialing.as_ref())
                {
                    Action::Wait {
                        rx: in_flight.done.clone(),
                        covers_hosts: hosts.iter().all(|h| in_flight.hosts.contains(h)),
                    }
                } else {
                    inner.next_dial_id += 1;
                    let dial_id = inner.next_dial_id;
                    let gen_before = inner.generation;
                    let (tx, rx) = watch::channel(None);
                    let slot = inner.slots.entry(mailbox).or_default();
                    slot.dialing = Some(InFlightDial {
                        id: dial_id,
                        hosts: hosts.to_vec(),
                        done: rx,
                    });
                    Action::Dial {
                        guard: DialGuard {
                            pool: self.clone(),
                            mailbox,
                            dial_id,
                            tx: Some(tx),
                        },
                        gen_before,
                    }
                }
            };

            match action {
                Action::Reuse(conn) => {
                    return Ok(BlobConnLease {
                        pool: self.clone(),
                        mailbox,
                        conn,
                        reused: true,
                        released: false,
                    });
                }
                Action::Wait {
                    mut rx,
                    covers_hosts,
                } => {
                    match rx.wait_for(|v| v.is_some()).await {
                        Ok(val) => match val.as_ref().expect("wait_for matched Some") {
                            Ok(()) => continue,
                            Err(msg) if covers_hosts => return Err(anyhow!("{msg}")),
                            Err(_) => continue,
                        },
                        // Leader was cancelled or credentials changed mid-dial:
                        // re-check the pool / take over dialing.
                        Err(_) => continue,
                    }
                }
                Action::Dial {
                    mut guard,
                    gen_before,
                } => {
                    let dial_res = self.dial_hosts(mailbox, hosts, gen_before).await;
                    let mut inner = self.0.inner.lock().expect("blob pool");
                    if let Some(slot) = inner.slots.get_mut(&mailbox)
                        && slot.dialing.as_ref().is_some_and(|d| d.id == guard.dial_id)
                    {
                        slot.dialing = None;
                    }
                    match dial_res {
                        Ok((connected_host, conn, admitted)) => {
                            inner.dial_count += 1;
                            if inner.shutting_down {
                                conn.close(0u32.into(), b"shutdown");
                                inner.prune_slot(mailbox);
                                let msg = "blob manager shut down".to_owned();
                                if let Some(tx) = guard.tx.take() {
                                    let _ = tx.send(Some(Err(msg.clone())));
                                }
                                return Err(anyhow!("{msg}"));
                            }
                            if self.0.dialer.is_chain_revoked(&admitted.chain) {
                                conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                                inner.prune_slot(mailbox);
                                let msg = "mailbox credential chain was revoked".to_owned();
                                if let Some(tx) = guard.tx.take() {
                                    let _ = tx.send(Some(Err(msg.clone())));
                                }
                                return Err(anyhow!("{msg}"));
                            }
                            if inner.generation != gen_before {
                                // Re-enrollment rotated credentials mid-dial:
                                // drop `tx` without an error so waiters retry
                                // cleanly with the new credentials.
                                conn.close(0u32.into(), b"reenrolled");
                                inner.prune_slot(mailbox);
                                drop(inner);
                                drop(guard);
                                continue;
                            }
                            let old = inner.slots.entry(mailbox).or_default().conn.take();
                            if let Some(old) = old {
                                inner.detach_or_close(mailbox, old, b"replaced");
                            }
                            inner.slots.entry(mailbox).or_default().conn = Some(PooledConn {
                                host: connected_host,
                                conn: conn.clone(),
                                chain: admitted.chain,
                                active: 1,
                                idle_reaper: None,
                            });
                            if let Some(tx) = guard.tx.take() {
                                let _ = tx.send(Some(Ok(())));
                            }
                            return Ok(BlobConnLease {
                                pool: self.clone(),
                                mailbox,
                                conn,
                                reused: false,
                                released: false,
                            });
                        }
                        Err(e) => {
                            inner.prune_slot(mailbox);
                            if !inner.shutting_down && inner.generation != gen_before {
                                // Re-enrollment interrupted or outdated this dial:
                                // drop `tx` cleanly so this caller and any waiters
                                // retry with the new credentials.
                                drop(inner);
                                drop(guard);
                                continue;
                            }
                            let msg = format!("{e:#}");
                            if let Some(tx) = guard.tx.take() {
                                let _ = tx.send(Some(Err(msg)));
                            }
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    async fn dial_hosts(
        &self,
        mailbox: NodeId,
        hosts: &[Host],
        gen_before: u64,
    ) -> Result<(Host, quinn::Connection, quic::Admitted)> {
        let mut last_err: Option<anyhow::Error> = None;
        for host in hosts {
            match self
                .dial_host_with_refusal_retry(mailbox, host, gen_before)
                .await
            {
                Ok((conn, admitted)) => return Ok((host.clone(), conn, admitted)),
                Err(e) => {
                    let post_tls = quic::is_post_tls_refusal(&e) && !is_retryable_dial_refusal(&e);
                    last_err = Some(e.context(format!("at {host}")));
                    if post_tls || self.should_abort_retry(mailbox, Some(gen_before)) {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("no dialable host for mailbox {mailbox:?}")))
    }

    async fn dial_host_with_refusal_retry(
        &self,
        mailbox: NodeId,
        host: &Host,
        gen_before: u64,
    ) -> Result<(quinn::Connection, quic::Admitted)> {
        let mut res = self.0.dialer.connect(mailbox, host).await;
        for delay in self.0.retry_backoffs {
            let Err(ref err) = res else {
                break;
            };
            if !is_retryable_dial_refusal(err) || self.should_abort_retry(mailbox, Some(gen_before))
            {
                break;
            }
            if !self.sleep_backoff(delay, mailbox, Some(gen_before)).await {
                break;
            }
            res = self.0.dialer.connect(mailbox, host).await;
        }
        res
    }

    fn release(&self, mailbox: NodeId, stable_id: usize) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let shutting_down = inner.shutting_down;
        let matches_slot = inner.slots.get(&mailbox).is_some_and(|s| {
            s.conn
                .as_ref()
                .is_some_and(|pc| pc.conn.stable_id() == stable_id)
        });
        if !matches_slot {
            inner.release_detached(stable_id, b"done");
            return;
        }
        let slot = inner.slots.get_mut(&mailbox).expect("slot present");
        let pc = slot.conn.as_mut().expect("conn present");
        pc.active = pc.active.saturating_sub(1);
        if pc.active > 0 {
            return;
        }
        if shutting_down || pc.conn.close_reason().is_some() {
            if let Some(old) = slot.conn.take() {
                if let Some((_, h)) = old.idle_reaper {
                    h.abort();
                }
                old.conn.close(0u32.into(), b"idle");
            }
            inner.prune_slot(mailbox);
            return;
        }
        if let Some((_, prev)) = pc.idle_reaper.take() {
            prev.abort();
        }
        inner.next_reaper_id += 1;
        let reaper_id = inner.next_reaper_id;
        let pool = self.clone();
        let delay = self.0.idle_timeout;
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let handle = rt.spawn(async move {
                tokio::time::sleep(delay).await;
                pool.reap_if_idle(mailbox, stable_id, reaper_id);
            });
            inner
                .slots
                .get_mut(&mailbox)
                .and_then(|s| s.conn.as_mut())
                .expect("conn present")
                .idle_reaper = Some((reaper_id, handle.abort_handle()));
        }
    }

    fn release_and_evict(&self, mailbox: NodeId, stable_id: usize) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let old = inner.slots.get_mut(&mailbox).and_then(|slot| {
            slot.conn
                .as_ref()
                .is_some_and(|pc| pc.conn.stable_id() == stable_id)
                .then(|| slot.conn.take())
                .flatten()
        });
        if let Some(mut old) = old {
            old.active = old.active.saturating_sub(1);
            inner.detach_or_close(mailbox, old, b"evicted");
            inner.prune_slot(mailbox);
        } else {
            inner.release_detached(stable_id, b"evicted");
        }
    }

    fn reap_if_idle(&self, mailbox: NodeId, stable_id: usize, reaper_id: u64) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let should_reap = inner.slots.get(&mailbox).is_some_and(|slot| {
            slot.conn.as_ref().is_some_and(|pc| {
                pc.conn.stable_id() == stable_id
                    && pc.active == 0
                    && pc
                        .idle_reaper
                        .as_ref()
                        .is_some_and(|(id, _)| *id == reaper_id)
            })
        });
        if should_reap {
            if let Some(old) = inner.slots.get_mut(&mailbox).and_then(|s| s.conn.take()) {
                old.conn.close(0u32.into(), b"idle");
            }
            inner.prune_slot(mailbox);
        }
    }

    /// Close any pooled or detached active connection whose mailbox or admitted
    /// credential chain includes `revoked`.
    fn close_revoked(&self, revoked: NodeId) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let mut empty_slots = Vec::new();
        for (&mb, slot) in &mut inner.slots {
            let matches_revoked = slot
                .conn
                .as_ref()
                .is_some_and(|pc| mb == revoked || pc.chain.contains(&revoked));
            if matches_revoked && let Some(old) = slot.conn.take() {
                if let Some((_, h)) = old.idle_reaper {
                    h.abort();
                }
                old.conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
            }
            if slot.conn.is_none() && slot.dialing.is_none() {
                empty_slots.push(mb);
            }
        }
        for mb in empty_slots {
            inner.slots.remove(&mb);
        }
        inner.detached.retain(|_, d| {
            if d.mailbox == revoked || d.chain.contains(&revoked) {
                d.conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                false
            } else {
                true
            }
        });
        drop(inner);
        self.0.wake.notify_waiters();
    }

    /// Close all pooled and detached active connections and bump generation so
    /// in-flight dials using older credentials are not pooled (used on
    /// re-enrollment).
    fn reset(&self, reason: &[u8]) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        inner.generation += 1;
        let mut empty_slots = Vec::new();
        for (&mb, slot) in &mut inner.slots {
            if let Some(old) = slot.conn.take() {
                if let Some((_, h)) = old.idle_reaper {
                    h.abort();
                }
                old.conn.close(0u32.into(), reason);
            }
            if slot.dialing.is_none() {
                empty_slots.push(mb);
            }
        }
        for mb in empty_slots {
            inner.slots.remove(&mb);
        }
        for (_, d) in std::mem::take(&mut inner.detached) {
            d.conn.close(0u32.into(), reason);
        }
        drop(inner);
        self.0.wake.notify_waiters();
    }

    /// Evict pooled connections after a host network change / socket rebind so
    /// subsequent transfers dial fresh on the rebound socket without waiting
    /// for dead-NAT timeouts, while letting any in-flight transfers finish or
    /// fail-and-retry.
    fn on_network_changed(&self) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let mailboxes: Vec<NodeId> = inner.slots.keys().copied().collect();
        for mb in mailboxes {
            let old = inner.slots.get_mut(&mb).and_then(|s| s.conn.take());
            if let Some(old) = old {
                inner.detach_or_close(mb, old, b"network changed");
            }
            inner.prune_slot(mb);
        }
    }

    /// Evict a single peer's pooled connection (e.g., when its `msg-node/1`
    /// stream link went down), closing it immediately if idle or detaching it
    /// if transfers are still in flight.
    fn evict_peer(&self, mailbox: NodeId) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        let old = inner.slots.get_mut(&mailbox).and_then(|s| s.conn.take());
        if let Some(old) = old {
            inner.detach_or_close(mailbox, old, b"peer down");
        }
        inner.prune_slot(mailbox);
    }

    /// Prevent further pooling and close all currently pooled and detached
    /// active connections.
    fn shutdown(&self) {
        let mut inner = self.0.inner.lock().expect("blob pool");
        inner.shutting_down = true;
        inner.generation += 1;
        for slot in inner.slots.values_mut() {
            if let Some(old) = slot.conn.take() {
                if let Some((_, h)) = old.idle_reaper {
                    h.abort();
                }
                old.conn.close(0u32.into(), b"shutdown");
            }
        }
        inner.slots.retain(|_, s| s.dialing.is_some());
        for (_, d) in std::mem::take(&mut inner.detached) {
            d.conn.close(0u32.into(), b"shutdown");
        }
        drop(inner);
        self.0.wake.notify_waiters();
    }

    #[cfg(test)]
    fn dial_count(&self) -> u64 {
        self.0.inner.lock().expect("blob pool").dial_count
    }

    #[cfg(test)]
    fn pooled_conn(&self, mailbox: NodeId) -> Option<quinn::Connection> {
        self.0
            .inner
            .lock()
            .expect("blob pool")
            .slots
            .get(&mailbox)
            .and_then(|s| s.conn.as_ref())
            .map(|pc| pc.conn.clone())
    }
}

fn is_retryable_dial_refusal(err: &anyhow::Error) -> bool {
    err.chain().any(|c| {
        matches!(
            c.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::ConnectionClosed(close))
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
        ) || matches!(
            c.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::TransportError(t))
                if t.code == quinn::TransportErrorCode::CONNECTION_REFUSED
        ) || matches!(
            c.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::ApplicationClosed(a))
                if a.error_code == quic::CLOSE_BUSY.into()
        )
    })
}

fn is_busy_close(reason: Option<&quinn::ConnectionError>) -> bool {
    matches!(
        reason,
        Some(quinn::ConnectionError::ApplicationClosed(c))
            if c.error_code == quic::CLOSE_BUSY.into()
    )
}

fn is_auth_close(reason: Option<&quinn::ConnectionError>) -> bool {
    matches!(
        reason,
        Some(quinn::ConnectionError::ApplicationClosed(c))
            if c.error_code == quic::CLOSE_REVOKED.into()
                || c.error_code == quic::CLOSE_CREDENTIALS.into()
    )
}

fn is_local_io_error(err: &anyhow::Error) -> bool {
    err.chain().any(|c| c.is::<std::io::Error>())
}

/// Resolves only when a reused pooled connection receives zero packets from the
/// peer within `STALE_REUSE_TIMEOUT` after `rx_before` was sampled (indicating
/// a silently dead or restarted mailbox). Once any packet arrives, the
/// connection is proven live and normal `StreamDeadline` bounds apply.
async fn wait_stale_reuse(conn: &quinn::Connection, rx_before: u64) {
    tokio::time::sleep(STALE_REUSE_TIMEOUT).await;
    if conn.stats().udp_rx.datagrams > rx_before {
        std::future::pending::<()>().await;
    }
}

/// Resume offset per spec/media.md §6: `floor(file_len / 65,552) * 65,552`.
fn resume_offset(path: &Path) -> u32 {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {
            let len = m.len().min(u64::from(MAX_CIPHER_LEN));
            let chunk = CHUNK_CIPHER_LEN as u64;
            ((len / chunk) * chunk) as u32
        }
        _ => 0,
    }
}

/// Per-daemon manager of non-blocking app blob transfers.
pub(super) struct BlobManager {
    pool: BlobPool,
    transfers: BTreeMap<TransferKey, TransferEntry>,
    next_seq: u64,
}

impl BlobManager {
    pub(super) fn new(dialer: BlobDialer) -> Self {
        Self::with_config(dialer, POOL_IDLE_TIMEOUT, REFUSED_DIAL_BACKOFFS)
    }

    fn with_config(
        dialer: BlobDialer,
        idle_timeout: Duration,
        retry_backoffs: [Duration; 4],
    ) -> Self {
        Self {
            pool: BlobPool::new(dialer, idle_timeout, retry_backoffs),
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
        let pool = self.pool.clone();
        let path_task = path.clone();

        let handle = tokio::spawn(async move {
            let mut last_err: Option<String> = None;
            let backoffs = pool.retry_backoffs();
            'outer: for (mb, hosts) in targets {
                let mut retried_stale = false;
                let mut busy_retries = 0usize;
                loop {
                    let lease = match pool.acquire(mb, &hosts).await {
                        Ok(l) => l,
                        Err(e) => {
                            last_err = Some(format!("dialing mailbox {mb:?}: {e:#}"));
                            break;
                        }
                    };
                    let reused = lease.reused();
                    let rx_before = lease.conn().stats().udp_rx.datagrams;
                    let put_fut = put_file(
                        lease.conn(),
                        tag,
                        blob_id,
                        &path_task,
                        &cap,
                        |done, total| {
                            let mut g = st_task.lock().expect("blob status");
                            if g.state == BlobTransferState::Running {
                                g.bytes_done = done;
                                g.bytes_total = total;
                            }
                        },
                    );
                    let res = if reused {
                        tokio::select! {
                            biased;
                            r = put_fut => r,
                            _ = wait_stale_reuse(lease.conn(), rx_before) => {
                                Err(BlobClientError::Transport(anyhow!(
                                    "pooled connection received no response within {STALE_REUSE_TIMEOUT:?}"
                                )))
                            }
                        }
                    } else {
                        put_fut.await
                    };
                    match res {
                        Ok(()) => {
                            drop(lease);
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
                                drop(lease);
                                break 'outer;
                            }
                            if matches!(e, BlobClientError::Remote(BlobErrorCode::Busy, _))
                                && busy_retries < backoffs.len()
                            {
                                let delay = backoffs[busy_retries];
                                busy_retries += 1;
                                drop(lease);
                                if pool.sleep_backoff(delay, mb, None).await {
                                    continue;
                                }
                                break;
                            }
                            if let BlobClientError::Transport(ref err) = e {
                                let close_reason = lease.conn().close_reason();
                                let busy_close = is_busy_close(close_reason.as_ref());
                                let auth_close = is_auth_close(close_reason.as_ref());
                                let local_io = is_local_io_error(err);
                                if close_reason.is_some() || (reused && !local_io) {
                                    lease.evict();
                                    if !auth_close {
                                        if busy_close {
                                            if busy_retries < backoffs.len() {
                                                let delay = backoffs[busy_retries];
                                                busy_retries += 1;
                                                if pool.sleep_backoff(delay, mb, None).await {
                                                    continue;
                                                }
                                            }
                                        } else if !retried_stale && reused && !local_io {
                                            retried_stale = true;
                                            continue;
                                        }
                                    }
                                }
                            }
                            break;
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

        let initial_offset = resume_offset(&path);

        let status = Arc::new(Mutex::new(BlobState {
            state: BlobTransferState::Running,
            bytes_done: initial_offset,
            bytes_total: 0,
            error: None,
        }));
        let st_task = status.clone();
        let pool = self.pool.clone();
        let path_task = path.clone();

        let handle = tokio::spawn(async move {
            let mut last_err: Option<String> = None;
            let backoffs = pool.retry_backoffs();
            let mut offset = initial_offset;
            for (mb, hosts) in targets {
                let mut retried_stale = false;
                let mut busy_retries = 0usize;
                loop {
                    let lease = match pool.acquire(mb, &hosts).await {
                        Ok(l) => l,
                        Err(e) => {
                            last_err = Some(format!("dialing mailbox {mb:?}: {e:#}"));
                            break;
                        }
                    };
                    let reused = lease.reused();
                    let rx_before = lease.conn().stats().udp_rx.datagrams;
                    let get_fut = get_file(
                        lease.conn(),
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
                    );
                    let mut res = if reused {
                        tokio::select! {
                            biased;
                            r = get_fut => r,
                            _ = wait_stale_reuse(lease.conn(), rx_before) => {
                                Err(BlobClientError::Transport(anyhow!(
                                    "pooled connection received no response within {STALE_REUSE_TIMEOUT:?}"
                                )))
                            }
                        }
                    } else {
                        get_fut.await
                    };
                    // If the local partial file was larger than the blob on the
                    // mailbox, fall back to a clean download from offset 0.
                    let mut reset_offset = false;
                    if matches!(
                        res,
                        Err(BlobClientError::Remote(BlobErrorCode::BadOffset, _))
                    ) && offset > 0
                    {
                        offset = 0;
                        reset_offset = true;
                        res = get_file(
                            lease.conn(),
                            tag,
                            blob_id,
                            &path_task,
                            0,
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
                    }
                    match res {
                        Ok(total) => {
                            drop(lease);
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
                            if !reset_offset {
                                offset = resume_offset(&path_task);
                            }
                            if matches!(e, BlobClientError::Remote(BlobErrorCode::Busy, _))
                                && busy_retries < backoffs.len()
                            {
                                let delay = backoffs[busy_retries];
                                busy_retries += 1;
                                drop(lease);
                                if pool.sleep_backoff(delay, mb, None).await {
                                    continue;
                                }
                                break;
                            }
                            if let BlobClientError::Transport(ref err) = e {
                                let close_reason = lease.conn().close_reason();
                                let busy_close = is_busy_close(close_reason.as_ref());
                                let auth_close = is_auth_close(close_reason.as_ref());
                                let local_io = is_local_io_error(err);
                                if close_reason.is_some() || (reused && !local_io) {
                                    lease.evict();
                                    if !auth_close {
                                        if busy_close {
                                            if busy_retries < backoffs.len() {
                                                let delay = backoffs[busy_retries];
                                                busy_retries += 1;
                                                if pool.sleep_backoff(delay, mb, None).await {
                                                    continue;
                                                }
                                            }
                                        } else if !retried_stale && reused && !local_io {
                                            retried_stale = true;
                                            continue;
                                        }
                                    }
                                }
                            }
                            break;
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

    /// Close pooled connections to a mailbox whose identity or credential
    /// issuer was revoked from the network (`net_revoked`).
    pub(super) fn close_revoked(&self, revoked: NodeId) {
        self.pool.close_revoked(revoked);
    }

    /// Close all pooled connections (e.g., on re-enrollment with a new network
    /// credential chain).
    pub(super) fn reset_pool(&self, reason: &[u8]) {
        self.pool.reset(reason);
    }

    /// Drop pooled connections after a host network change / UDP socket rebind.
    pub(super) fn on_network_changed(&self) {
        self.pool.on_network_changed();
    }

    /// Evict a peer's pooled connection when its `msg-node/1` stream link drops.
    pub(super) fn evict_peer(&self, peer: NodeId) {
        self.pool.evict_peer(peer);
    }

    /// Abort all in-flight transfers and close pooled connections on daemon shutdown.
    pub(super) fn shutdown(&mut self) {
        for e in self.transfers.values() {
            e.abort.abort();
        }
        self.pool.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use identity::{NodeKey, tls};
    use mesh_core::cred::{Credential, MAY_ADD, Network};
    use mesh_core::msg::{Capability, Right};
    use tokio::sync::mpsc;

    use super::*;
    use crate::blob::{
        BlobAuth, BlobAuthResult, BlobServer, BlobStore, encrypt_bytes, generate_key,
    };
    use crate::config::{InterfaceId, QuicInterface};
    use crate::crypto::KeySigner;
    use crate::daemon::Event;
    use crate::daemon::transport::quic::Quic;
    use crate::daemon::transport::{Net, Transport as _};

    const TEST_APP: &str = "chat";

    type SubscribeHook = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

    struct ScriptedAuth {
        /// Optional hook invoked on `Subscribe` auth checks.
        on_subscribe: Option<SubscribeHook>,
    }

    impl ScriptedAuth {
        fn allow_all() -> Arc<Self> {
            Arc::new(Self { on_subscribe: None })
        }
    }

    impl BlobAuth for ScriptedAuth {
        fn check(
            &self,
            _tag: GroupTag,
            _cap: Capability,
            right: Right,
        ) -> Pin<Box<dyn Future<Output = BlobAuthResult> + Send + '_>> {
            let hook = if right == Right::Subscribe {
                self.on_subscribe.clone()
            } else {
                None
            };
            Box::pin(async move {
                if let Some(f) = hook {
                    f().await;
                }
                BlobAuthResult::Allowed
            })
        }
    }

    struct PoolHarness {
        _tmp: tempfile::TempDir,
        tag: GroupTag,
        mb_id: NodeId,
        mb_host: Host,
        admin_id: NodeId,
        pub_cap: Capability,
        sub_cap: Capability,
        blob_server: Arc<BlobServer>,
        manager: BlobManager,
        server_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        client_revoked: crate::daemon::enroll::SharedRevoked,
        client_net: Net,
    }

    impl PoolHarness {
        fn new(auth: Arc<dyn BlobAuth>, idle_timeout: Duration) -> Result<Self> {
            let _ = crate::clock::start(None);
            let tmp = tempfile::tempdir()?;
            let origin = Arc::new(NodeKey::generate());
            let admin = NodeKey::generate();
            let mb_key = Arc::new(NodeKey::generate());
            let client_key = Arc::new(NodeKey::generate());
            let group_admin = NodeKey::generate();

            let admin_cred = Credential::issue(&KeySigner(&origin), admin.public(), MAY_ADD, 1);
            let mb_net = Network {
                origination: origin.public(),
                chain: vec![
                    Credential::issue(&KeySigner(&admin), mb_key.public(), 0, 1),
                    admin_cred,
                ],
            };
            let client_net = Network {
                origination: origin.public(),
                chain: vec![
                    Credential::issue(&KeySigner(&admin), client_key.public(), 0, 1),
                    admin_cred,
                ],
            };

            let store = Arc::new(BlobStore::open(tmp.path().join("blobs"), 8 * 1024 * 1024)?);
            let blob_server = Arc::new(BlobServer::new(store, auth, 0, Arc::new(|| 0)));

            let (srv_tx, mut srv_rx) = mpsc::unbounded_channel();
            let srv_iface = QuicInterface {
                id: InterfaceId::new("lan")?,
                listen: "127.0.0.1:0".parse()?,
                cost: crate::config::QUIC_COST,
            };
            let server_quic = Quic::new(
                mb_key.clone(),
                &[srv_iface],
                &[],
                Arc::new(std::sync::RwLock::new(Some(mb_net))),
                Default::default(),
                Some(blob_server.clone()),
                false,
                srv_tx.clone(),
            )?;
            let mb_addr = server_quic.primary_listen_addr()?;
            let mut server_net = Net::new(server_quic, Vec::new(), mb_key.clone(), false, srv_tx);
            server_net.start(&[])?;

            let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut stop_rx => {
                            server_net.shutdown();
                            break;
                        }
                        ev = srv_rx.recv() => {
                            let Some(ev) = ev else { break };
                            if let Event::Transport(ne) = ev {
                                server_net.on_event(ne, &|_| None);
                            }
                        }
                    }
                }
            });

            let (cli_tx, _cli_rx) = mpsc::unbounded_channel();
            let cli_iface = QuicInterface {
                id: InterfaceId::new("lan")?,
                listen: "127.0.0.1:0".parse()?,
                cost: crate::config::QUIC_COST,
            };
            let client_revoked: crate::daemon::enroll::SharedRevoked = Default::default();
            let client_quic = Quic::new(
                client_key.clone(),
                &[cli_iface],
                &[],
                Arc::new(std::sync::RwLock::new(Some(client_net))),
                client_revoked.clone(),
                None,
                false,
                cli_tx.clone(),
            )?;
            let manager = BlobManager::with_config(
                client_quic.blob_dialer(),
                idle_timeout,
                REFUSED_DIAL_BACKOFFS,
            );
            let client_net = Net::new(client_quic, Vec::new(), client_key.clone(), false, cli_tx);

            let tag = GroupTag::derive(&group_admin.public(), 1);
            let client_id = NodeId(client_key.node_id());
            let pub_cap =
                Capability::issue_with(&KeySigner(&group_admin), 1, client_id, Right::Publish, 1);
            let sub_cap =
                Capability::issue_with(&KeySigner(&group_admin), 1, client_id, Right::Subscribe, 1);

            Ok(Self {
                _tmp: tmp,
                tag,
                mb_id: NodeId(mb_key.node_id()),
                mb_host: Host::Ip(mb_addr),
                admin_id: NodeId(admin.node_id()),
                pub_cap,
                sub_cap,
                blob_server,
                manager,
                server_shutdown: Some(stop_tx),
                client_revoked,
                client_net,
            })
        }

        fn targets(&self) -> Vec<(NodeId, Vec<Host>)> {
            vec![(self.mb_id, vec![self.mb_host.clone()])]
        }

        fn write_blob(
            &self,
            name: &str,
            seed: u8,
            plain_len: usize,
        ) -> ([u8; BLOB_ID_LEN], Vec<u8>, PathBuf) {
            let plain: Vec<u8> = (0..plain_len)
                .map(|i| ((i.wrapping_mul(31).wrapping_add(usize::from(seed))) & 0xff) as u8)
                .collect();
            let key = generate_key();
            let (ct, meta) = encrypt_bytes(&plain, &key, self.tag).unwrap();
            let path = self._tmp.path().join(name);
            std::fs::write(&path, &ct).unwrap();
            (meta.blob_id, ct, path)
        }

        async fn wait_done(&self, blob_id: [u8; BLOB_ID_LEN]) -> BlobState {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let st = self.manager.status(TEST_APP, self.tag, blob_id);
                match st.state {
                    BlobTransferState::Done => return st,
                    BlobTransferState::Failed => panic!("blob transfer failed: {:?}", st.error),
                    BlobTransferState::Cancelled => panic!("blob transfer unexpectedly cancelled"),
                    BlobTransferState::Running | BlobTransferState::Unknown => {
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "timed out waiting for blob transfer: {st:?}"
                        );
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                }
            }
        }
    }

    impl Drop for PoolHarness {
        fn drop(&mut self) {
            self.manager.shutdown();
            self.client_net.shutdown();
            if let Some(tx) = self.server_shutdown.take() {
                let _ = tx.send(());
            }
        }
    }

    #[tokio::test]
    async fn concurrent_puts_and_gets_share_single_pooled_connection() -> Result<()> {
        let mut h = PoolHarness::new(ScriptedAuth::allow_all(), Duration::from_secs(30))?;

        let blobs: Vec<_> = (0..4u8)
            .map(|i| h.write_blob(&format!("put_{i}.enc"), i + 1, 20_000))
            .collect();

        // Fire 4 concurrent BlobPut transfers to the same mailbox at the same instant.
        for (id, _, path) in &blobs {
            h.manager.start_put(
                TEST_APP,
                h.tag,
                *id,
                path.clone(),
                h.pub_cap.clone(),
                h.targets(),
            )?;
        }
        for (id, ct, _) in &blobs {
            let st = h.wait_done(*id).await;
            assert_eq!(st.bytes_done, ct.len() as u32);
        }
        assert_eq!(
            h.manager.pool.dial_count(),
            1,
            "4 concurrent BlobPut transfers must coalesce into 1 QUIC dial"
        );
        assert_eq!(
            h.blob_server.active_connections(),
            1,
            "mailbox must see exactly 1 active msg-blob/1 connection"
        );

        // Fire 4 concurrent BlobGet transfers on the same pooled connection.
        let mut get_paths = Vec::new();
        for (i, (id, _, _)) in blobs.iter().enumerate() {
            let dst = h._tmp.path().join(format!("get_{i}.enc"));
            h.manager.start_get(
                TEST_APP,
                h.tag,
                *id,
                dst.clone(),
                h.sub_cap.clone(),
                h.targets(),
            )?;
            get_paths.push((*id, dst));
        }
        for ((id, ct, _), (_, dst)) in blobs.iter().zip(&get_paths) {
            let st = h.wait_done(*id).await;
            assert_eq!(st.bytes_done, ct.len() as u32);
            assert_eq!(std::fs::read(dst)?, *ct);
        }
        assert_eq!(
            h.manager.pool.dial_count(),
            1,
            "all 4 concurrent BlobGet transfers must reuse the pooled connection"
        );
        assert_eq!(h.blob_server.active_connections(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn stale_connection_is_evicted_and_retried_and_idle_reaped() -> Result<()> {
        // Use a short idle timeout so we also verify local idle reaping.
        let drop_once = Arc::new(AtomicUsize::new(0));
        let conn_slot: Arc<Mutex<Option<quinn::Connection>>> = Arc::new(Mutex::new(None));

        let drop_once_cb = drop_once.clone();
        let conn_slot_cb = conn_slot.clone();
        let auth = Arc::new(ScriptedAuth {
            on_subscribe: Some(Arc::new(move || {
                let first = drop_once_cb.fetch_add(1, Ordering::SeqCst) == 0;
                let conn = conn_slot_cb.lock().unwrap().clone();
                Box::pin(async move {
                    if first && let Some(conn) = conn {
                        // Drop the reused connection mid-request with code 0
                        // (simulating an idle-timeout or mailbox-restart race
                        // right as the connection was reused).
                        conn.close(0u32.into(), b"idle");
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                })
            })),
        });

        let mut h = PoolHarness::new(auth, Duration::from_millis(500))?;

        let (id, ct, put_path) = h.write_blob("stale.enc", 7, 16_000);
        h.manager.start_put(
            TEST_APP,
            h.tag,
            id,
            put_path,
            h.pub_cap.clone(),
            h.targets(),
        )?;
        h.wait_done(id).await;
        assert_eq!(h.manager.pool.dial_count(), 1);
        let first_conn = h.manager.pool.pooled_conn(h.mb_id).unwrap();
        let first_id = first_conn.stable_id();
        *conn_slot.lock().unwrap() = Some(first_conn);

        // Next Get reuses the pooled connection; server closes it mid-request;
        // BlobManager must evict `first_id`, redial once, and succeed.
        let dst1 = h._tmp.path().join("stale_get1.enc");
        h.manager.start_get(
            TEST_APP,
            h.tag,
            id,
            dst1.clone(),
            h.sub_cap.clone(),
            h.targets(),
        )?;
        h.wait_done(id).await;
        assert_eq!(std::fs::read(&dst1)?, ct);
        assert_eq!(h.manager.pool.dial_count(), 2);
        let second_id = h.manager.pool.pooled_conn(h.mb_id).unwrap().stable_id();
        assert_ne!(first_id, second_id);

        // Wait past the 500 ms idle timeout: local reaper must close the idle
        // connection so idle clients don't pin server slots forever.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while h.manager.pool.pooled_conn(h.mb_id).is_some()
            || h.blob_server.active_connections() != 0
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "idle pooled connection was not reaped"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // Subsequent Get after idle reap dials cleanly and succeeds.
        let dst2 = h._tmp.path().join("stale_get2.enc");
        h.manager.start_get(
            TEST_APP,
            h.tag,
            id,
            dst2.clone(),
            h.sub_cap.clone(),
            h.targets(),
        )?;
        h.wait_done(id).await;
        assert_eq!(std::fs::read(&dst2)?, ct);
        assert_eq!(h.manager.pool.dial_count(), 3);
        Ok(())
    }

    #[tokio::test]
    async fn cancel_one_concurrent_transfer_preserves_siblings_on_shared_connection() -> Result<()>
    {
        let entered = Arc::new(Notify::new());
        let release_siblings = Arc::new(Notify::new());
        let seen = Arc::new(AtomicUsize::new(0));

        let entered_cb = entered.clone();
        let release_cb = release_siblings.clone();
        let seen_cb = seen.clone();
        let auth = Arc::new(ScriptedAuth {
            on_subscribe: Some(Arc::new(move || {
                let idx = seen_cb.fetch_add(1, Ordering::SeqCst);
                let entered = entered_cb.clone();
                let release = release_cb.clone();
                Box::pin(async move {
                    if idx == 0 {
                        // Hold the first stream open indefinitely until cancelled.
                        entered.notify_one();
                        std::future::pending::<()>().await;
                    } else {
                        release.notified().await;
                    }
                })
            })),
        });

        let mut h = PoolHarness::new(auth, Duration::from_secs(30))?;
        let blobs: Vec<_> = (0..4u8)
            .map(|i| h.write_blob(&format!("cancel_put_{i}.enc"), i + 10, 12_000))
            .collect();
        for (id, _, path) in &blobs {
            h.manager.start_put(
                TEST_APP,
                h.tag,
                *id,
                path.clone(),
                h.pub_cap.clone(),
                h.targets(),
            )?;
        }
        for (id, _, _) in &blobs {
            h.wait_done(*id).await;
        }
        assert_eq!(h.manager.pool.dial_count(), 1);

        // Start blob 0 first so it is guaranteed to hit `idx == 0` and block
        // mid-stream on the pooled connection.
        let dst0 = h._tmp.path().join("cancel_get_0.enc");
        h.manager.start_get(
            TEST_APP,
            h.tag,
            blobs[0].0,
            dst0,
            h.sub_cap.clone(),
            h.targets(),
        )?;
        entered.notified().await;

        // Start sibling gets 1..4 on the exact same pooled connection.
        let mut sibling_dsts = Vec::new();
        for (i, (id, _, _)) in blobs.iter().enumerate().skip(1) {
            let dst = h._tmp.path().join(format!("cancel_get_{i}.enc"));
            h.manager.start_get(
                TEST_APP,
                h.tag,
                *id,
                dst.clone(),
                h.sub_cap.clone(),
                h.targets(),
            )?;
            sibling_dsts.push((*id, dst));
        }

        // Wait until all 3 sibling streams have reached the server on the shared conn.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while seen.load(Ordering::SeqCst) < 4 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Cancel blob 0 while siblings are active, then let siblings finish.
        h.manager.cancel(TEST_APP, h.tag, blobs[0].0);
        assert_eq!(
            h.manager.status(TEST_APP, h.tag, blobs[0].0).state,
            BlobTransferState::Cancelled
        );
        release_siblings.notify_waiters();

        for ((id, ct, _), (_, dst)) in blobs.iter().skip(1).zip(&sibling_dsts) {
            let st = h.wait_done(*id).await;
            assert_eq!(st.bytes_done, ct.len() as u32);
            assert_eq!(std::fs::read(dst)?, *ct);
        }
        assert_eq!(
            h.manager.pool.dial_count(),
            1,
            "cancelling one stream must not drop or redial the shared pooled connection"
        );
        assert_eq!(h.blob_server.active_connections(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn revoked_mailbox_and_reenroll_close_pooled_connections() -> Result<()> {
        let mut h = PoolHarness::new(ScriptedAuth::allow_all(), Duration::from_secs(30))?;
        let (id, _, path) = h.write_blob("sec.enc", 99, 8_000);
        h.manager.start_put(
            TEST_APP,
            h.tag,
            id,
            path.clone(),
            h.pub_cap.clone(),
            h.targets(),
        )?;
        h.wait_done(id).await;
        assert_eq!(h.manager.pool.dial_count(), 1);
        assert_eq!(h.blob_server.active_connections(), 1);

        // Re-enrollment resets the pool and closes old connections.
        let conn1 = h.manager.pool.pooled_conn(h.mb_id).unwrap();
        h.manager.reset_pool(b"reenrolled");
        assert!(conn1.close_reason().is_some());
        assert!(h.manager.pool.pooled_conn(h.mb_id).is_none());

        // Next transfer dials fresh.
        let dst = h._tmp.path().join("sec_get.enc");
        h.manager
            .start_get(TEST_APP, h.tag, id, dst, h.sub_cap.clone(), h.targets())?;
        h.wait_done(id).await;
        assert_eq!(h.manager.pool.dial_count(), 2);

        // Revoking the mailbox's credential issuer closes the pooled connection
        // and removes it from the pool.
        let conn2 = h.manager.pool.pooled_conn(h.mb_id).unwrap();
        h.manager.close_revoked(h.admin_id);
        assert!(h.manager.pool.pooled_conn(h.mb_id).is_none());
        let closed = tokio::time::timeout(Duration::from_secs(2), conn2.closed()).await?;
        assert!(
            matches!(closed, quinn::ConnectionError::LocallyClosed),
            "expected local close on revoked pooled connection, got {closed:?}"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while h.blob_server.active_connections() != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "server must drop revoked connection"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        Ok(())
    }

    #[test]
    fn jitter_backoff_stays_within_twenty_percent_bounds() {
        let total: Duration = REFUSED_DIAL_BACKOFFS.into_iter().sum();
        assert_eq!(total, Duration::from_secs(5));
        assert_eq!(jitter_backoff(Duration::ZERO), Duration::ZERO);

        for base in REFUSED_DIAL_BACKOFFS {
            let ms = base.as_millis() as u64;
            let lo = Duration::from_millis((ms * 4) / 5);
            let hi = Duration::from_millis((ms * 6) / 5);
            let mut distinct = BTreeSet::new();
            for _ in 0..200 {
                let d = jitter_backoff(base);
                assert!(
                    d >= lo && d <= hi,
                    "jittered {d:?} outside [{lo:?}, {hi:?}] for base {base:?}"
                );
                distinct.insert(d);
            }
            assert!(
                distinct.len() > 1,
                "jittered delays for {base:?} should vary randomly"
            );
        }
    }

    #[tokio::test]
    async fn refused_dial_retries_and_succeeds() -> Result<()> {
        const FAST_BACKOFFS: [Duration; 4] = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(30),
            Duration::from_millis(40),
        ];
        let _ = crate::clock::start(None);
        let tmp = tempfile::tempdir()?;
        let origin = Arc::new(NodeKey::generate());
        let mb_key = Arc::new(NodeKey::generate());
        let client_key = Arc::new(NodeKey::generate());
        let group_admin = NodeKey::generate();

        let mb_net = Network {
            origination: origin.public(),
            chain: vec![Credential::issue(
                &KeySigner(&origin),
                mb_key.public(),
                0,
                1,
            )],
        };
        let client_net = Network {
            origination: origin.public(),
            chain: vec![Credential::issue(
                &KeySigner(&origin),
                client_key.public(),
                0,
                1,
            )],
        };

        let store = Arc::new(BlobStore::open(tmp.path().join("blobs"), 1024 * 1024)?);
        let blob_server = Arc::new(BlobServer::new(
            store,
            ScriptedAuth::allow_all(),
            0,
            Arc::new(|| 0),
        ));

        let srv_tls = tls::Identity::new(&mb_key)?;
        let srv_ep = quic::endpoint_with_blobs(&srv_tls, "127.0.0.1:0".parse()?, true)?;
        let srv_addr = srv_ep.local_addr()?;

        // Refuse the first 3 connection attempts (`CONNECTION_REFUSED`, just
        // like `Limiter::admit`), then admit and serve attempt #4.
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = attempts.clone();
        let srv_blobs = blob_server.clone();
        let srv_task = tokio::spawn(async move {
            while let Some(inc) = srv_ep.accept().await {
                let n = attempts_srv.fetch_add(1, Ordering::SeqCst);
                if n < 3 {
                    inc.refuse();
                    continue;
                }
                let conn = inc.await.expect("accept retry");
                let peer = NodeId(quic::peer_id(&conn).expect("peer id"));
                let admitted = quic::admit(&conn, &mb_net, &BTreeSet::new(), quic::CRED_TIMEOUT)
                    .await
                    .expect("admit retry");
                srv_blobs.clone().serve_connection(conn, peer, admitted);
                break;
            }
        });

        let (cli_tx, _cli_rx) = mpsc::unbounded_channel();
        let cli_iface = QuicInterface {
            id: InterfaceId::new("lan")?,
            listen: "127.0.0.1:0".parse()?,
            cost: crate::config::QUIC_COST,
        };
        let client_quic = Quic::new(
            client_key.clone(),
            &[cli_iface],
            &[],
            Arc::new(std::sync::RwLock::new(Some(client_net))),
            Default::default(),
            None,
            false,
            cli_tx.clone(),
        )?;
        let mut manager =
            BlobManager::with_config(client_quic.blob_dialer(), POOL_IDLE_TIMEOUT, FAST_BACKOFFS);
        let mut client_net = Net::new(client_quic, Vec::new(), client_key.clone(), false, cli_tx);

        let tag = GroupTag::derive(&group_admin.public(), 1);
        let client_id = NodeId(client_key.node_id());
        let pub_cap =
            Capability::issue_with(&KeySigner(&group_admin), 1, client_id, Right::Publish, 1);
        let plain = vec![0xAB; 4_096];
        let (ct, meta) = encrypt_bytes(&plain, &generate_key(), tag)?;
        let put_path = tmp.path().join("retry.enc");
        std::fs::write(&put_path, &ct)?;

        manager.start_put(
            TEST_APP,
            tag,
            meta.blob_id,
            put_path,
            pub_cap,
            vec![(NodeId(mb_key.node_id()), vec![Host::Ip(srv_addr)])],
        )?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let st = manager.status(TEST_APP, tag, meta.blob_id);
            match st.state {
                BlobTransferState::Done => break,
                BlobTransferState::Failed => panic!("retry upload failed: {:?}", st.error),
                _ => {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        }
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            4,
            "must recover across 3 consecutive CONNECTION_REFUSED replies"
        );
        manager.shutdown();
        client_net.shutdown();
        srv_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn busy_stream_retries_across_backoff_schedule_and_reuses_connection() -> Result<()> {
        const FAST_BACKOFFS: [Duration; 4] = [
            Duration::from_millis(10),
            Duration::from_millis(20),
            Duration::from_millis(30),
            Duration::from_millis(40),
        ];
        let _ = crate::clock::start(None);
        let tmp = tempfile::tempdir()?;
        let origin = Arc::new(NodeKey::generate());
        let mb_key = Arc::new(NodeKey::generate());
        let client_key = Arc::new(NodeKey::generate());
        let group_admin = NodeKey::generate();

        let mb_net = Network {
            origination: origin.public(),
            chain: vec![Credential::issue(
                &KeySigner(&origin),
                mb_key.public(),
                0,
                1,
            )],
        };
        let client_net = Network {
            origination: origin.public(),
            chain: vec![Credential::issue(
                &KeySigner(&origin),
                client_key.public(),
                0,
                1,
            )],
        };

        let tag = GroupTag::derive(&group_admin.public(), 1);
        let plain = vec![0xCD; 8_192];
        let (ct, meta) = encrypt_bytes(&plain, &generate_key(), tag)?;

        let srv_tls = tls::Identity::new(&mb_key)?;
        let srv_ep = quic::endpoint_with_blobs(&srv_tls, "127.0.0.1:0".parse()?, true)?;
        let srv_addr = srv_ep.local_addr()?;

        // Accept one connection, return `Err(Busy)` on the first 3 Get streams,
        // and serve the ciphertext cleanly on stream #4.
        let conns_accepted = Arc::new(AtomicUsize::new(0));
        let stream_attempts = Arc::new(AtomicUsize::new(0));
        let conns_srv = conns_accepted.clone();
        let streams_srv = stream_attempts.clone();
        let ct_srv = ct.clone();
        let srv_task = tokio::spawn(async move {
            while let Some(inc) = srv_ep.accept().await {
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let conn = inc.await.expect("accept");
                let _admitted = quic::admit(&conn, &mb_net, &BTreeSet::new(), quic::CRED_TIMEOUT)
                    .await
                    .expect("admit");
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut hdr = [0u8; crate::blob::HEADER_LEN];
                    if recv.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let n = streams_srv.fetch_add(1, Ordering::SeqCst);
                    if n < 3 {
                        // STATUS_ERR (0x01), BlobErrorCode::Busy (10), detail_len = 0.
                        let _ = send
                            .write_all(&[0x01, BlobErrorCode::Busy as u8, 0x00, 0x00])
                            .await;
                    } else {
                        let mut reply = Vec::with_capacity(5 + ct_srv.len());
                        reply.push(0x00); // STATUS_OK
                        reply.extend_from_slice(&(ct_srv.len() as u32).to_be_bytes());
                        reply.extend_from_slice(&ct_srv);
                        let _ = send.write_all(&reply).await;
                    }
                    let _ = send.finish();
                    let _ = send.stopped().await;
                }
            }
        });

        let (cli_tx, _cli_rx) = mpsc::unbounded_channel();
        let cli_iface = QuicInterface {
            id: InterfaceId::new("lan")?,
            listen: "127.0.0.1:0".parse()?,
            cost: crate::config::QUIC_COST,
        };
        let client_quic = Quic::new(
            client_key.clone(),
            &[cli_iface],
            &[],
            Arc::new(std::sync::RwLock::new(Some(client_net))),
            Default::default(),
            None,
            false,
            cli_tx.clone(),
        )?;
        let mut manager =
            BlobManager::with_config(client_quic.blob_dialer(), POOL_IDLE_TIMEOUT, FAST_BACKOFFS);
        let mut client_net = Net::new(client_quic, Vec::new(), client_key.clone(), false, cli_tx);

        let client_id = NodeId(client_key.node_id());
        let sub_cap =
            Capability::issue_with(&KeySigner(&group_admin), 1, client_id, Right::Subscribe, 1);
        let dst = tmp.path().join("busy_retry.enc");
        manager.start_get(
            TEST_APP,
            tag,
            meta.blob_id,
            dst.clone(),
            sub_cap,
            vec![(NodeId(mb_key.node_id()), vec![Host::Ip(srv_addr)])],
        )?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let st = manager.status(TEST_APP, tag, meta.blob_id);
            match st.state {
                BlobTransferState::Done => break,
                BlobTransferState::Failed => panic!("busy-retry download failed: {:?}", st.error),
                _ => {
                    assert!(tokio::time::Instant::now() < deadline);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        }
        assert_eq!(std::fs::read(&dst)?, ct);
        assert_eq!(
            stream_attempts.load(Ordering::SeqCst),
            4,
            "must recover across 3 consecutive Err(Busy) stream replies"
        );
        assert_eq!(
            conns_accepted.load(Ordering::SeqCst),
            1,
            "Busy retries must reuse the existing pooled connection"
        );
        assert_eq!(manager.pool.dial_count(), 1);
        manager.shutdown();
        client_net.shutdown();
        srv_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn detached_inflight_connection_is_closed_on_revocation() -> Result<()> {
        let entered = Arc::new(Notify::new());
        let entered_cb = entered.clone();
        let auth = Arc::new(ScriptedAuth {
            on_subscribe: Some(Arc::new(move || {
                let entered = entered_cb.clone();
                Box::pin(async move {
                    entered.notify_one();
                    std::future::pending::<()>().await;
                })
            })),
        });

        let mut h = PoolHarness::new(auth, Duration::from_secs(30))?;
        let (id, _, put_path) = h.write_blob("detached.enc", 55, 8_000);
        h.manager.start_put(
            TEST_APP,
            h.tag,
            id,
            put_path,
            h.pub_cap.clone(),
            h.targets(),
        )?;
        h.wait_done(id).await;
        let conn = h.manager.pool.pooled_conn(h.mb_id).unwrap();

        // Start a Get that stays in flight on `conn`, then detach `conn` from
        // the mailbox slot via `evict_peer` (as happens on `LinkChange::Down`).
        let dst = h._tmp.path().join("detached_get.enc");
        h.manager
            .start_get(TEST_APP, h.tag, id, dst, h.sub_cap.clone(), h.targets())?;
        entered.notified().await;
        h.manager.evict_peer(h.mb_id);
        assert!(h.manager.pool.pooled_conn(h.mb_id).is_none());
        assert!(
            conn.close_reason().is_none(),
            "evict_peer must detach without force-closing active transfers"
        );

        // Revoking the mailbox's issuer (recording it in `revoked` then calling
        // `close_revoked`, matching `daemon/mod.rs`) must immediately close the
        // detached active connection and prevent any redial from being admitted.
        h.client_revoked.write().unwrap().insert(h.admin_id);
        h.manager.close_revoked(h.admin_id);
        let closed = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await?;
        assert!(
            matches!(closed, quinn::ConnectionError::LocallyClosed),
            "detached active connection must close on issuer revocation, got {closed:?}"
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while h.blob_server.active_connections() != 0
            || h.manager.status(TEST_APP, h.tag, id).state != BlobTransferState::Failed
        {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        Ok(())
    }
}
