//! Where steps' rows go to become durable, off the event loop.
//!
//! The event loop applies each step to memory at once and hands the
//! step's rows to the sink as one owned write ([`Sink::append`]), with a
//! sequence number. A store thread owns the database: it takes every step
//! queued when it finishes a commit and writes them in one transaction (a
//! *batch*: group commit, with no timer, so an idle node commits a lone
//! step at once), then reports the last one durable
//! ([`Notice::Durable`]). The loop releases what those steps decided only
//! then (`step::Engine::hold`). A batch that fails to commit is fatal
//! ([`Notice::Failed`], crash-only): nothing those steps decided has left
//! the process, and a restart rebuilds memory from the rows.
//!
//! Reads that must see committed rows (the application's inbox, status)
//! are jobs queued behind the writes ([`Sink::read`]): they run once every
//! step appended before them is durable. Enrollment and invitations, rare
//! and administrative, wait for the store ([`Sink::sync`]): the loop
//! blocks until everything queued before them is written.
//!
//! Before the loop starts, and in tests, the sink writes each step as it
//! is appended (inline: durable as `append` returns). Tests can also hold
//! writes until they flush them (manual).
//!
//! Failpoints (`test-failpoints`): `batch_before_commit` aborts inside a
//! batch's transaction, after its steps' rows (nothing of the batch is
//! durable), `batch_after_commit` right after it committed (durable,
//! nothing released). `NODE_SLOW_COMMIT_MS=<ms>` makes the store thread
//! wait that long before each batch, so that steps queue up behind it and
//! batches hold several steps even on a fast disk.

use std::collections::VecDeque;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use anyhow::{Context as _, Result, anyhow, bail};

use super::step::Write;
use crate::failpoint;
use crate::store::{BATCH_BUCKETS, COMMIT_BUCKETS_MS, Store, bucket};

/// One step's rows, owned, for the store to write.
pub(super) struct StepWrite {
    seq: u64,
    /// The kind of message the step is about (failpoints).
    kind: &'static str,
    write: Write,
    /// When the step was applied in memory.
    at: Instant,
}

/// What the store thread reports to the loop.
#[derive(Debug)]
pub enum Notice {
    /// Every step up to this sequence number is durable.
    Durable(u64),
    /// A batch failed to commit: fatal.
    Failed(String),
}

/// A job for the store thread.
enum Job {
    Step(StepWrite),
    Read(Box<dyn FnOnce(&mut Store) + Send>),
}

enum Mode {
    /// Each step written as it is appended.
    Inline(Store),
    /// Steps queued until [`Sink::flush`] (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    Manual { store: Store, queue: Vec<StepWrite> },
    /// The store thread.
    Thread {
        jobs: mpsc::Sender<Job>,
        thread: Option<JoinHandle<()>>,
    },
    /// Between modes, or after a failure.
    Gone,
}

/// The sink, as the event loop holds it.
pub(super) struct Sink {
    mode: Mode,
    /// Steps appended, and how many of them are durable.
    applied: u64,
    durable: u64,
    /// Steps appended and not yet durable, with their estimated bytes.
    pending: VecDeque<(u64, u64)>,
    pending_bytes: u64,
    /// The most steps and bytes ever pending at once.
    pub pending_max: (u64, u64),
    /// Free bytes where the database lives, as the store last saw them.
    /// A mutex, not an `AtomicU64`: 32-bit MIPS routers have no 64-bit
    /// atomics.
    free: Arc<Mutex<u64>>,
    #[cfg(feature = "blobs")]
    shared_blob_store: Option<Arc<crate::blob::BlobStore>>,
}

/// Free bytes on the filesystem holding `store`'s database (`u64::MAX`
/// if unknown, an in-memory database say).
fn free_bytes(store: &Store) -> u64 {
    let Some(dir) = store.dir() else {
        return u64::MAX;
    };
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
        return u64::MAX;
    };
    // SAFETY: `path` is a valid C string; `st` is plain data written by
    // `statvfs` only.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut st) } != 0 {
        return u64::MAX;
    }
    (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
}

/// Write `steps` in one transaction, and count it.
fn commit_batch(store: &mut Store, steps: Vec<StepWrite>) -> Result<u64> {
    let n = steps.len() as u64;
    let last = steps.last().map_or(0, |s| s.seq);
    let kinds: Vec<&'static str> = steps.iter().map(|s| s.kind).collect();
    let ats: Vec<Instant> = steps.iter().map(|s| s.at).collect();
    let io0 = store.io();
    let rows0: u64 = store.written().values().sum();
    store.step(|t| {
        for s in steps {
            (s.write)(t)?;
        }
        for k in &kinds {
            failpoint::hit_kind("batch_before_commit", k);
        }
        Ok(())
    })?;
    for k in &kinds {
        failpoint::hit_kind("batch_after_commit", k);
    }
    let io1 = store.io();
    let bytes = (io1.wal.bytes + io1.main.bytes) - (io0.wal.bytes + io0.main.bytes);
    let rows1: u64 = store.written().values().sum();
    let now = Instant::now();
    let b = &mut store.batches;
    b.batches += 1;
    b.steps += n;
    b.bytes += bytes;
    b.last = bytes;
    b.max = b.max.max(bytes);
    b.rows += rows1 - rows0;
    b.per_batch[bucket(&BATCH_BUCKETS, n)] += 1;
    for at in ats {
        let us = now.duration_since(at).as_micros() as u64;
        b.durable_lag[bucket(&COMMIT_BUCKETS_MS, us.div_ceil(1000))] += 1;
        b.durable_lag_max_micros = b.durable_lag_max_micros.max(us);
    }
    Ok(last)
}

/// Reports a store thread that ends by panicking as a failure, so the loop
/// stops (crash-only) instead of waiting for a durability that never comes.
struct PanicGuard<'a>(&'a Notify);

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            (self.0)(Notice::Failed("the store thread panicked".into()));
        }
    }
}

/// The store thread: batches of steps, reads between them.
fn run(mut store: Store, jobs: mpsc::Receiver<Job>, free: Arc<Mutex<u64>>, notify: Notify) {
    let _guard = PanicGuard(&notify);
    let slow = std::env::var("NODE_SLOW_COMMIT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|_| cfg!(feature = "test-failpoints"));
    while let Ok(first) = jobs.recv() {
        if let Some(ms) = slow {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        let mut queue = vec![first];
        queue.extend(jobs.try_iter());
        let mut batch = Vec::new();
        for job in queue.into_iter().chain([Job::Read(Box::new(|_| {}))]) {
            match job {
                Job::Step(s) => batch.push(s),
                Job::Read(f) => {
                    if !batch.is_empty() {
                        match commit_batch(&mut store, std::mem::take(&mut batch)) {
                            Ok(seq) => {
                                *free.lock().expect("free-space gauge") = free_bytes(&store);
                                notify(Notice::Durable(seq));
                            }
                            Err(e) => {
                                notify(Notice::Failed(format!("{e:#}")));
                                return;
                            }
                        }
                    }
                    f(&mut store);
                }
            }
        }
    }
}

/// How the store thread reaches the loop.
pub(super) type Notify = Box<dyn Fn(Notice) + Send>;

impl Sink {
    /// A sink that writes each step as it is appended.
    pub(super) fn inline(store: Store) -> Self {
        let free = Arc::new(Mutex::new(free_bytes(&store)));
        Self {
            mode: Mode::Inline(store),
            applied: 0,
            durable: 0,
            pending: VecDeque::new(),
            pending_bytes: 0,
            pending_max: (0, 0),
            free,
            #[cfg(feature = "blobs")]
            shared_blob_store: None,
        }
    }

    /// A configured blob directory may live on a separate filesystem.
    #[cfg(feature = "blobs")]
    pub(super) fn share_blob_space(&mut self, blobs: Arc<crate::blob::BlobStore>) -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;
        if let Some(dir) = self.store().and_then(Store::dir)
            && dir.metadata()?.dev() == blobs.root().metadata()?.dev()
        {
            blobs.set_pending_database(self.pending_bytes);
            self.shared_blob_store = Some(blobs);
        }
        Ok(())
    }

    /// Hold appended steps until [`Sink::flush`] (tests).
    #[cfg(test)]
    pub(super) fn manual(self) -> Self {
        let Mode::Inline(store) = self.mode else {
            panic!("only an inline sink turns manual");
        };
        Self {
            mode: Mode::Manual {
                store,
                queue: Vec::new(),
            },
            ..self
        }
    }

    /// Move the store to its own thread; `notify` reports durability and
    /// failures to the loop from there.
    pub(super) fn start_thread(&mut self, notify: Notify) -> Result<()> {
        let Mode::Inline(store) = std::mem::replace(&mut self.mode, Mode::Gone) else {
            bail!("the store thread starts from an inline sink");
        };
        let (tx, rx) = mpsc::channel();
        let free = self.free.clone();
        let thread = std::thread::Builder::new()
            .name("store".into())
            .spawn(move || run(store, rx, free, notify))
            .context("starting the store thread")?;
        self.mode = Mode::Thread {
            jobs: tx,
            thread: Some(thread),
        };
        Ok(())
    }

    /// Append step `write` (its rows, about `bytes` of them, for a message
    /// of `kind`): its sequence number. An inline sink writes it now, and
    /// a failure is the error (fatal).
    pub(super) fn append(&mut self, kind: &'static str, bytes: u64, write: Write) -> Result<u64> {
        let seq = self.applied + 1;
        let s = StepWrite {
            seq,
            kind,
            write,
            at: Instant::now(),
        };
        match &mut self.mode {
            Mode::Inline(store) => {
                commit_batch(store, vec![s])?;
                *self.free.lock().expect("free-space gauge") = free_bytes(store);
                self.applied = seq;
                self.durable = seq;
                return Ok(seq);
            }
            Mode::Manual { queue, .. } => queue.push(s),
            Mode::Thread { jobs, .. } => jobs
                .send(Job::Step(s))
                .map_err(|_| anyhow!("the store thread has stopped"))?,
            Mode::Gone => bail!("the store is gone"),
        }
        self.applied = seq;
        self.pending.push_back((seq, bytes));
        self.pending_bytes += bytes;
        #[cfg(feature = "blobs")]
        if let Some(blobs) = &self.shared_blob_store {
            blobs.set_pending_database(self.pending_bytes);
        }
        let p = (self.pending.len() as u64, self.pending_bytes);
        self.pending_max = (self.pending_max.0.max(p.0), self.pending_max.1.max(p.1));
        Ok(seq)
    }

    /// Steps up to `seq` are durable (a [`Notice::Durable`]).
    pub(super) fn durable_to(&mut self, seq: u64) {
        self.durable = self.durable.max(seq);
        while let Some(&(s, b)) = self.pending.front() {
            if s > self.durable {
                break;
            }
            self.pending.pop_front();
            self.pending_bytes -= b;
        }
        #[cfg(feature = "blobs")]
        if let Some(blobs) = &self.shared_blob_store {
            blobs.set_pending_database(self.pending_bytes);
        }
    }

    /// Steps appended so far.
    pub(super) fn applied(&self) -> u64 {
        self.applied
    }

    /// Steps durable so far.
    pub(super) fn durable(&self) -> u64 {
        self.durable
    }

    /// Steps and estimated bytes not yet durable.
    pub(super) fn pending(&self) -> (u64, u64) {
        (self.pending.len() as u64, self.pending_bytes)
    }

    /// Free bytes where the database lives, less what pending steps may
    /// still write.
    pub(super) fn room(&self) -> u64 {
        #[cfg(feature = "blobs")]
        if let Some(blobs) = &self.shared_blob_store {
            return blobs.available_bytes();
        }
        self.free
            .lock()
            .expect("free-space gauge")
            .saturating_sub(self.pending_bytes)
    }

    /// Run `f` on the store once every step appended before is durable:
    /// at once inline, else on the store thread (`f` answers whoever
    /// asked).
    pub(super) fn read(&mut self, f: Box<dyn FnOnce(&mut Store) + Send>) -> Result<()> {
        match &mut self.mode {
            Mode::Inline(store) | Mode::Manual { store, .. } => {
                f(store);
                Ok(())
            }
            Mode::Thread { jobs, .. } => jobs
                .send(Job::Read(f))
                .map_err(|_| anyhow!("the store thread has stopped")),
            Mode::Gone => bail!("the store is gone"),
        }
    }

    /// Run `f` on the store once everything appended before is written,
    /// and wait for its result (the loop blocks: for rare, administrative
    /// work only).
    pub(super) fn sync<R: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Store) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        match &mut self.mode {
            Mode::Inline(store) => f(store),
            Mode::Manual { store, queue } => {
                ensure_empty(queue)?;
                f(store)
            }
            Mode::Thread { jobs, .. } => {
                let (tx, rx) = mpsc::channel();
                jobs.send(Job::Read(Box::new(move |s| {
                    let _ = tx.send(f(s));
                })))
                .map_err(|_| anyhow!("the store thread has stopped"))?;
                rx.recv()
                    .map_err(|_| anyhow!("the store thread stopped before answering"))?
            }
            Mode::Gone => bail!("the store is gone"),
        }
    }

    /// Write every queued step as one batch (manual sink): the last
    /// durable, or the commit's error.
    #[cfg(test)]
    pub(super) fn flush(&mut self) -> Result<Option<u64>> {
        let Mode::Manual { store, queue } = &mut self.mode else {
            return Ok(None);
        };
        if queue.is_empty() {
            return Ok(None);
        }
        let seq = commit_batch(store, std::mem::take(queue))?;
        self.durable_to(seq);
        Ok(Some(seq))
    }

    /// A sink with no store (a placeholder while replacing one: tests).
    #[cfg(test)]
    pub(super) fn gone() -> Self {
        Self {
            mode: Mode::Gone,
            applied: 0,
            durable: 0,
            pending: VecDeque::new(),
            pending_bytes: 0,
            pending_max: (0, 0),
            free: Arc::new(Mutex::new(u64::MAX)),
            #[cfg(feature = "blobs")]
            shared_blob_store: None,
        }
    }

    /// The store, if it is not on its own thread and holds every step
    /// appended (what a rollback's pre-images can be checked against).
    pub(super) fn store_if_current(&self) -> Option<&Store> {
        self.pending.is_empty().then(|| self.store()).flatten()
    }

    /// The store, if it is not on its own thread (startup, tests).
    pub(super) fn store(&self) -> Option<&Store> {
        match &self.mode {
            Mode::Inline(s) | Mode::Manual { store: s, .. } => Some(s),
            _ => None,
        }
    }

    /// The store back (tests: a restart from it).
    #[cfg(test)]
    pub(super) fn into_store(self) -> Store {
        match self.mode {
            Mode::Inline(s) | Mode::Manual { store: s, .. } => s,
            _ => panic!("the store is on its thread"),
        }
    }

    /// Stop the store thread after it wrote everything queued.
    pub(super) fn shutdown(&mut self) {
        if let Mode::Thread { jobs, thread } = std::mem::replace(&mut self.mode, Mode::Gone) {
            // No more jobs: the thread finishes the queue and ends.
            drop(jobs);
            if let Some(t) = thread {
                let _ = t.join();
            }
        }
    }
}

#[cfg(test)]
fn ensure_empty(queue: &[StepWrite]) -> Result<()> {
    anyhow::ensure!(queue.is_empty(), "a sync with steps not flushed");
    Ok(())
}

#[cfg(not(test))]
fn ensure_empty(_: &[StepWrite]) -> Result<()> {
    Ok(())
}

#[cfg(all(test, feature = "blobs"))]
mod tests {
    use super::*;
    use crate::blob::BlobStore;

    #[test]
    fn sink_and_blob_store_see_the_same_pending_writes() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(&tmp.path().join("node.db")).unwrap();
        let blobs = Arc::new(BlobStore::open(tmp.path().join("blobs"), 64 * 1024).unwrap());
        let mut sink = Sink::inline(store).manual();
        sink.share_blob_space(blobs.clone()).unwrap();
        sink.append("test", u64::MAX, Box::new(|_| Ok(()))).unwrap();
        assert_eq!(sink.room(), 0);
        assert_eq!(blobs.available_bytes(), 0);
        sink.flush().unwrap();
        assert!(blobs.available_bytes() > 0);
        assert!(sink.room() > 0);
    }
}
