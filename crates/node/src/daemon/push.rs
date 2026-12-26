//! Home server push registry and non-blocking wake-up worker.
//!
//! Keeps registered push endpoints mirrored in memory alongside SQLite so the
//! daemon event loop never blocks on SQLite or outbound HTTPS. Each device has
//! at most one POST in flight at a time plus a 1-bit `dirty` flag that
//! immediately dispatches one follow-up alert if more messages arrive while a
//! POST is in flight; a bounded queue ([`PUSH_CHANNEL_CAPACITY`]) ensures slow
//! or unreachable push relays can never stall the daemon.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mesh_core::{GroupTag, NodeId, SEC, Time};
use tokio::sync::{Semaphore, mpsc};

use super::Event;
use crate::store::PushEndpoint;

/// Bounded queue depth between the daemon event loop and the push worker.
pub const PUSH_CHANNEL_CAPACITY: usize = 256;
/// Maximum concurrent outbound HTTPS wake-up POSTs in flight.
const MAX_CONCURRENT_PUSHES: usize = 16;

/// Per-peer `msg-push/1` registration rate limit: burst 32, refill 1 per 5 s.
const REG_BURST: f64 = 32.0;
const REG_REFILL_PER_SEC: f64 = 0.2;

/// Backoff bounds for repeated transient relay failures (`429`, 5xx, network error).
const BACKOFF_BASE_SECS: u64 = 10;
const BACKOFF_MAX_SECS: u64 = 300;

/// Result of dispatching one wake-up alert to a push relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushOutcome {
    /// Relay accepted the push (`2xx`).
    Delivered,
    /// Relay returned `410 Gone`: subscription is permanently expired.
    Gone,
    /// Relay returned `429`/5xx or a transient network/TLS/timeout error.
    Retryable,
}

/// Pluggable outbound wake-up dispatcher (production HTTPS POST, or an
/// in-process mock in tests).
pub trait PushDispatcher: Send + Sync + 'static {
    fn dispatch(
        &self,
        url: String,
        auth_token: String,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send>>;
}

/// Production dispatcher sending empty HTTPS `POST` requests via
/// [`crate::push::send_https_push`].
pub struct HttpsPushDispatcher;

impl PushDispatcher for HttpsPushDispatcher {
    fn dispatch(
        &self,
        url: String,
        auth_token: String,
    ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send>> {
        Box::pin(async move {
            match crate::push::send_https_push(&url, &auth_token).await {
                Ok(200..=299) => PushOutcome::Delivered,
                Ok(410) => {
                    log!("push relay returned 410 Gone; scheduling endpoint cleanup");
                    PushOutcome::Gone
                }
                Ok(status) => {
                    log!("push relay returned HTTP {status}");
                    PushOutcome::Retryable
                }
                Err(e) => {
                    log!("push relay dispatch failed: {e:#}");
                    PushOutcome::Retryable
                }
            }
        })
    }
}

struct PushJob {
    node: NodeId,
    url: String,
    auth_token: String,
}

struct RegisteredEndpoint {
    url: String,
    auth_token: String,
    tags: Vec<GroupTag>,
}

#[derive(Clone, Copy)]
struct RegBucket {
    tokens: f64,
    last: Time,
}

impl RegBucket {
    fn new(now: Time) -> Self {
        Self {
            tokens: REG_BURST,
            last: now,
        }
    }

    fn take(&mut self, now: Time) -> bool {
        let elapsed_s = now.saturating_sub(self.last) as f64 / SEC as f64;
        self.tokens = (self.tokens + elapsed_s * REG_REFILL_PER_SEC).min(REG_BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// In-memory mirror of `push_endpoints` / `push_tags`, per-peer registration
/// rate limiting, and the background dispatch worker.
pub(super) struct PushManager {
    endpoints: BTreeMap<NodeId, RegisteredEndpoint>,
    by_tag: BTreeMap<GroupTag, BTreeSet<NodeId>>,
    /// Devices with an active in-flight dispatch and the `(url, auth_token)` it
    /// targeted, ensuring at most one concurrent POST per device while ignoring
    /// stale results from an earlier registration.
    in_flight: BTreeMap<NodeId, (String, String)>,
    /// Devices that received additional messages while a POST was already in
    /// flight and need one immediate follow-up dispatch on completion.
    dirty: BTreeSet<NodeId>,
    backoff: BTreeMap<NodeId, (u32, Instant)>,
    reg_budgets: BTreeMap<NodeId, RegBucket>,
    worker_tx: mpsc::Sender<PushJob>,
    worker_handle: Option<tokio::task::JoinHandle<()>>,
}

impl PushManager {
    pub(super) fn new<X: Send + 'static>(
        initial: Vec<(PushEndpoint, Vec<GroupTag>)>,
        dispatcher: Arc<dyn PushDispatcher>,
        events: mpsc::UnboundedSender<Event<X>>,
    ) -> Self {
        let (worker_tx, mut worker_rx) = mpsc::channel::<PushJob>(PUSH_CHANNEL_CAPACITY);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PUSHES));
        let worker_handle = tokio::spawn(async move {
            while let Some(job) = worker_rx.recv().await {
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    break;
                };
                let dispatcher = dispatcher.clone();
                let events = events.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let outcome = dispatcher
                        .dispatch(job.url.clone(), job.auth_token.clone())
                        .await;
                    let _ = events.send(Event::PushResult {
                        node: job.node,
                        url: job.url,
                        auth_token: job.auth_token,
                        outcome,
                    });
                });
            }
        });
        let mut mgr = Self {
            endpoints: BTreeMap::new(),
            by_tag: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            dirty: BTreeSet::new(),
            backoff: BTreeMap::new(),
            reg_budgets: BTreeMap::new(),
            worker_tx,
            worker_handle: Some(worker_handle),
        };
        for (ep, tags) in initial {
            mgr.insert_index(ep.node, ep.url, ep.auth_token, tags);
        }
        mgr
    }

    fn insert_index(&mut self, node: NodeId, url: String, auth_token: String, tags: Vec<GroupTag>) {
        self.remove_tags_index(node);
        for &tag in &tags {
            self.by_tag.entry(tag).or_default().insert(node);
        }
        self.endpoints.insert(
            node,
            RegisteredEndpoint {
                url,
                auth_token,
                tags,
            },
        );
    }

    fn remove_tags_index(&mut self, node: NodeId) {
        if let Some(old) = self.endpoints.remove(&node) {
            for tag in old.tags {
                if let Some(set) = self.by_tag.get_mut(&tag) {
                    set.remove(&node);
                    if set.is_empty() {
                        self.by_tag.remove(&tag);
                    }
                }
            }
        }
    }

    /// Charge one registration-update rate-limit token for `peer`.
    pub(super) fn take_reg_token(&mut self, peer: NodeId, now: Time) -> bool {
        self.reg_budgets
            .entry(peer)
            .or_insert_with(|| RegBucket::new(now))
            .take(now)
    }

    /// Replace `node`'s endpoint and tags in memory and clear any pending
    /// failure backoff.
    pub(super) fn register(
        &mut self,
        node: NodeId,
        url: String,
        auth_token: String,
        tags: Vec<GroupTag>,
    ) {
        let target_changed = self
            .endpoints
            .get(&node)
            .is_some_and(|ep| ep.url != url || ep.auth_token != auth_token);
        self.insert_index(node, url, auth_token, tags);
        self.backoff.remove(&node);
        if target_changed {
            self.in_flight.remove(&node);
            self.dirty.remove(&node);
        }
    }

    /// Remove `node`'s endpoint and tags from memory.
    pub(super) fn unregister(&mut self, node: NodeId) {
        self.remove_tags_index(node);
        self.in_flight.remove(&node);
        self.dirty.remove(&node);
        self.backoff.remove(&node);
    }

    /// Remove all push state for a network-revoked `node`.
    pub(super) fn remove_revoked(&mut self, node: NodeId) {
        self.unregister(node);
        self.reg_budgets.remove(&node);
    }

    /// Notify every registered node subscribed to `tag` except `src`.
    pub(super) fn notify_group(&mut self, tag: GroupTag, src: NodeId) {
        let Some(nodes) = self.by_tag.get(&tag) else {
            return;
        };
        let targets: Vec<NodeId> = nodes.iter().copied().filter(|&n| n != src).collect();
        let now = Instant::now();
        for node in targets {
            self.enqueue_node(node, now);
        }
    }

    /// Notify `dest` if it has a registered push endpoint.
    pub(super) fn notify_unicast(&mut self, dest: NodeId) {
        if !self.endpoints.contains_key(&dest) {
            return;
        }
        self.enqueue_node(dest, Instant::now());
    }

    fn enqueue_node(&mut self, node: NodeId, now: Instant) {
        let Some(ep) = self.endpoints.get(&node) else {
            return;
        };
        if self
            .backoff
            .get(&node)
            .is_some_and(|&(_, until)| now < until)
        {
            return;
        }
        if self.in_flight.contains_key(&node) {
            self.dirty.insert(node);
            return;
        }
        let job = PushJob {
            node,
            url: ep.url.clone(),
            auth_token: ep.auth_token.clone(),
        };
        match self.worker_tx.try_send(job) {
            Ok(()) => {
                self.in_flight
                    .insert(node, (ep.url.clone(), ep.auth_token.clone()));
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                log!("push queue full; dropping wake-up for {node:?}");
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
    }

    /// Apply a completed dispatch outcome. Returns `true` if `outcome` is
    /// [`PushOutcome::Gone`] and the registration still matched `(url, auth_token)`
    /// (so the caller should delete it from SQLite as well).
    pub(super) fn on_result(
        &mut self,
        node: NodeId,
        url: &str,
        auth_token: &str,
        outcome: PushOutcome,
    ) -> bool {
        if self
            .in_flight
            .get(&node)
            .is_some_and(|(u, t)| u == url && t == auth_token)
        {
            self.in_flight.remove(&node);
        }
        let matches = self
            .endpoints
            .get(&node)
            .is_some_and(|ep| ep.url == url && ep.auth_token == auth_token);
        if !matches {
            return false;
        }
        match outcome {
            PushOutcome::Delivered => {
                self.backoff.remove(&node);
                if self.dirty.remove(&node) {
                    self.enqueue_node(node, Instant::now());
                }
                false
            }
            PushOutcome::Retryable => {
                self.dirty.remove(&node);
                let now = Instant::now();
                // Do not double-escalate if an active backoff window is already
                // running for this failure wave.
                if !self
                    .backoff
                    .get(&node)
                    .is_some_and(|&(_, until)| now < until)
                {
                    let failures = self
                        .backoff
                        .get(&node)
                        .map_or(1, |(n, _)| n.saturating_add(1));
                    let delay_s = BACKOFF_BASE_SECS
                        .saturating_mul(1u64 << failures.saturating_sub(1).min(5))
                        .min(BACKOFF_MAX_SECS);
                    self.backoff
                        .insert(node, (failures, now + Duration::from_secs(delay_s)));
                }
                false
            }
            PushOutcome::Gone => {
                self.unregister(node);
                true
            }
        }
    }

    pub(super) fn shutdown(&mut self) {
        if let Some(h) = self.worker_handle.take() {
            h.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::sync::oneshot;

    use super::*;

    struct GatedDispatcher {
        calls: Mutex<Vec<(String, String)>>,
        gates: Mutex<Vec<oneshot::Receiver<PushOutcome>>>,
        started_tx: mpsc::UnboundedSender<()>,
    }

    impl GatedDispatcher {
        fn new(gates: Vec<oneshot::Receiver<PushOutcome>>) -> (Self, mpsc::UnboundedReceiver<()>) {
            let (started_tx, started_rx) = mpsc::unbounded_channel();
            (
                Self {
                    calls: Mutex::new(Vec::new()),
                    gates: Mutex::new(gates),
                    started_tx,
                },
                started_rx,
            )
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl PushDispatcher for GatedDispatcher {
        fn dispatch(
            &self,
            url: String,
            auth_token: String,
        ) -> Pin<Box<dyn Future<Output = PushOutcome> + Send>> {
            self.calls.lock().unwrap().push((url, auth_token));
            let _ = self.started_tx.send(());
            let gate = self.gates.lock().unwrap().remove(0);
            Box::pin(async move { gate.await.unwrap_or(PushOutcome::Delivered) })
        }
    }

    #[tokio::test]
    async fn single_in_flight_dirty_flag_and_backoff_dedup() {
        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();
        let (tx3, rx3) = oneshot::channel();
        let (disp, mut started_rx) = GatedDispatcher::new(vec![rx1, rx2, rx3]);
        let disp = Arc::new(disp);
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<Event<()>>();

        let mut mgr = PushManager::new(Vec::new(), disp.clone(), ev_tx);
        let node = NodeId([0x11; 16]);
        let sender = NodeId([0x22; 16]);
        let tag = GroupTag([0x33; 16]);
        let url = "https://push.example.com/v1/notify/dev".to_string();
        let tok = "tok_0123456789".to_string();
        mgr.register(node, url.clone(), tok.clone(), vec![tag]);

        // Burst of 5 messages while push #1 is still in flight spawns only 1
        // worker job and sets the 1-bit dirty flag.
        for _ in 0..5 {
            mgr.notify_group(tag, sender);
        }
        started_rx.recv().await.unwrap();
        assert_eq!(disp.calls().len(), 1);
        assert!(mgr.in_flight.contains_key(&node));
        assert!(mgr.dirty.contains(&node));

        // Completing push #1 immediately dispatches exactly one follow-up push.
        tx1.send(PushOutcome::Delivered).unwrap();
        let Event::PushResult {
            node: n1,
            url: u1,
            auth_token: t1,
            outcome: o1,
        } = ev_rx.recv().await.unwrap()
        else {
            panic!("expected PushResult");
        };
        assert!(!mgr.on_result(n1, &u1, &t1, o1));
        started_rx.recv().await.unwrap();
        assert_eq!(disp.calls().len(), 2);
        assert!(!mgr.dirty.contains(&node));

        // Completing push #2 with Retryable starts failure #1 backoff (10 s);
        // a second Retryable during the same active backoff window must NOT
        // double-escalate failures.
        tx2.send(PushOutcome::Retryable).unwrap();
        let Event::PushResult {
            node: n2,
            url: u2,
            auth_token: t2,
            outcome: o2,
        } = ev_rx.recv().await.unwrap()
        else {
            panic!("expected PushResult");
        };
        assert!(!mgr.on_result(n2, &u2, &t2, o2));
        assert_eq!(mgr.backoff.get(&node).map(|(f, _)| *f), Some(1));

        // Simulated concurrent Retryable from the same failure wave does not
        // escalate failures past 1.
        assert!(!mgr.on_result(node, &url, &tok, PushOutcome::Retryable));
        assert_eq!(mgr.backoff.get(&node).map(|(f, _)| *f), Some(1));

        // Re-registering to a new endpoint while an old push is in flight must
        // not let the stale result clear the new endpoint's in_flight entry.
        let url2 = "https://push.example.com/v1/notify/dev2".to_string();
        let tok2 = "tok_new_987654".to_string();
        mgr.register(node, url2.clone(), tok2.clone(), vec![tag]);
        mgr.notify_group(tag, sender);
        started_rx.recv().await.unwrap();
        assert_eq!(disp.calls().len(), 3);
        assert!(!mgr.on_result(node, &url, &tok, PushOutcome::Gone));
        assert_eq!(mgr.in_flight.get(&node), Some(&(url2, tok2)));

        let _ = tx3.send(PushOutcome::Delivered);
        mgr.shutdown();
    }
}
