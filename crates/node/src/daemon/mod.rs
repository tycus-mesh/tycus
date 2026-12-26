//! The node daemon: drives the sans-IO core (`mesh-core`) from its links,
//! timers and the local application, with a transactional outbox.
//!
//! The event loop (here) takes one event at a time from the transport, the
//! app socket and the clock. Every input runs as one *step* of the step
//! engine (`step`): the core reacts through [`RealEnv`],
//! which records effects and asks the link scheduler (`link-sched`) for
//! queue admission. The step commits in memory at once, and its rows (the
//! core's state it changed, `crate::persist`; the driver's timers and
//! counters; the scheduler's entry changes, outbox rows; inbox rows) go to
//! the store thread as one write (`sink`), which commits every step queued
//! behind its last commit in one SQLite transaction (group commit). The
//! loop goes on deciding meanwhile; what a step decided leaves the
//! process only once its batch is durable: messages are sent, `ACCEPTED`
//! replied and the app woken in the order held (`step::Engine::hold`,
//! `Scheduler::commit_pending`). A crash before that loses the step and
//! every step behind it (their triggers are retried by whoever sent them:
//! nobody was answered); a crash after keeps them (the outbox finishes
//! them). A batch that fails to commit is fatal in the same way
//! (crash-only). Over `max_pending_steps` or `max_pending_bytes` not yet
//! durable, the loop sets new inputs aside until the store catches up.
//! See `results/r3_2/commit_task.md`.
//!
//! Links are carried by a [`Transport`] (`transport`: QUIC interfaces and
//! LoRa interfaces, `transport::radio`). The rest is in `links` (link records and their numbers), `ingress`
//! (hop requests from neighbors), `requests` (the app socket),
//! `enroll` and `mailbox` (serving as one, spec/mailbox.md).
//!
//! # Scheduling and custody
//!
//! The core owns delivery obligations and asks for transmissions
//! ([`mesh_core::Env::transmit`]); the scheduler admits or refuses them into its
//! queue and owns retries and attempts in flight; the transport carries one
//! attempt per neighbor at a time. Hop replies go back through the scheduler
//! ([`Scheduler::complete`]), whose outcomes the core resolves its
//! obligations with (`hop_accepted`, `hop_rejected`, `hop_failed`). Only
//! the peer's durable `ACCEPTED` completes custody.
//!
//! A refused admission is reported to the core per receiver
//! ([`mesh_core::TxRefusal`]). For group data the core decides, before anything is
//! committed, whether any branch has room: if one has, it takes the
//! message and every branch whose queue refused it fails explicitly
//! ([`mesh_core::BranchFailure`]: counted in the status metrics, logged)
//! and catches up from the replay window later; if none has, it answers
//! `BUSY` (next hop full) and the sender keeps the message. When the
//! scheduler reports room again ([`ls::Event::Room`]) the daemon makes the
//! core reconsider that neighbor: [`NetNode::room`] for data room (catch-up),
//! a rejoin of the groups whose join was
//! refused for control room. See [`Daemon::reconsider`].
//!
//! Neighbors, not links, own state (`results/r3_2/peer_state.md`). Each
//! link is a path to its neighbor at its interface's cost; the core keeps
//! the path table (`derive_paths`, then `path_up`/`path_down` as the
//! transport reports links). The scheduler's queue is the neighbor's too:
//! an entry (an `outbox` row) names the neighbor and no link, and each
//! attempt goes out over the neighbor's cheapest link that is up when it
//! starts and takes its size (`dispatch`, from
//! [`NetNode::paths_in_order`]), encoded for that link then. So a
//! link going down or a cheaper one coming up moves nothing: what is
//! queued keeps its entry, its place and its attempt count, and an
//! attempt that was in flight and is lost is retried over the path the
//! neighbor has then. A neighbor's branches go only when no link reaches
//! it any more: no stream link to it is up and it is bound on no radio
//! interface, up or down. An interface that stops ends none
//! (`Daemon::on_link_down`).
//!
//! A message is taken from a neighbor only if this node has room for what
//! taking it creates; otherwise the answer is `BUSY` and the sender keeps
//! it. The core checks its branches' queues (`NextHopFull`); the daemon
//! checks the inbox (see
//! [`Daemon::admission`]). QUIC never gives up on a peer: an attempt is
//! retried until its message expires (a link going down is not an
//! authoritative tree event).
//!
//! # Rollback
//!
//! A step mutates the core and the scheduler in memory, then commits in
//! memory (`persist::State::stage`, `Scheduler::commit_pending`) and hands
//! its rows to the store. A step that fails or is not taken leaves no
//! in-memory change, at a cost proportional to the step:
//!
//! - the core puts back the value each row the step changed had before it
//!   (`NetNode::roll_back`, from pre-images it took in memory), and the
//!   driver's timers and counters go back to their committed copy;
//! - the scheduler undoes its journal (`Scheduler::roll_back`: the entries
//!   the step touched, as they were when it began, attempts in flight
//!   included), which keeps what lives only in memory and a rebuild from
//!   the rows could not.
//!
//! The pre-images are memory's, not the database's: a step rolled back
//! while earlier ones are not yet durable goes back to what they applied.
//! A batch that fails to commit is fatal (crash-only): the daemon stops,
//! having sent nothing its steps decided, and a restart rebuilds memory
//! from the rows, as after any crash. Volatile state is not rows: a
//! rolled-back step keeps its metrics only where said (a refused message's
//! counters), the random generator's draws and `last_heard`;
//! `sync_replied` goes back.
//! Every path that changes the core ends in a commit or a rollback: a
//! step starting with uncommitted core changes is an error.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use identity::NodeKey;
use link_sched::{self as ls, Quota, Scheduler};
use mesh_core::msg::NetMessage;
use mesh_core::{GroupTag, NetNode, NodeId, Path, PathState, Refusal, SEC, Time, Timer};
use rand::SeedableRng as _;
use rand::rngs::StdRng;
use tokio::sync::{mpsc, oneshot};

use crate::app::{HopStats, Readiness, Request, Response};
use crate::clock;
use crate::config::{InterfaceId, LinkId, NodeConfig, PeerId};
use crate::crypto::node_id;
use crate::failpoint;
use crate::hop::{HopReply, HopRequest};
use crate::invite::{EnrollRequest, EnrollResponse, Token};
use crate::persist;
use crate::store::Store;

/// A problem the operator must fix (a configuration error), always on
/// stderr.
macro_rules! warn {
    ($($t:tt)*) => {
        $crate::daemon::note(format!($($t)*))
    };
}

/// Debug log to stderr when `NODE_LOG` is set.
macro_rules! log {
    ($($t:tt)*) => {
        if std::env::var_os("NODE_LOG").is_some() {
            $crate::daemon::note(format!($($t)*));
        }
    };
}

/// One line on stderr with the node's name in front, which is how a machine
/// running several of them tells whose line it is. Not `eprintln!`: that
/// panics when the write fails, so a node logging to a pipe nobody is reading
/// (started from a shell that hung up) or to a file on a full disk would die
/// part-way through whatever task was writing, and if that task is an accept
/// loop the node stops answering anyone. A line nobody read is the smaller
/// loss.
pub(crate) fn note(line: String) {
    let name = std::env::var("NODE_NAME").unwrap_or_default();
    let mut err = std::io::stderr();
    let _ = std::io::Write::write_all(&mut err, format!("[{name}] {line}\n").as_bytes());
}

#[cfg(feature = "blobs")]
mod blobs;
mod enroll;
mod gateways;
mod ingress;
mod links;
pub(crate) mod mailbox;
#[cfg(feature = "push")]
mod push;
mod requests;
mod sink;
mod step;
mod transport;

pub use enroll::create_medium;
pub use ingress::{MAX_GROUP_PAYLOAD, MAX_UNICAST, UNICAST_TTL_S};
pub use links::Link;
#[cfg(feature = "push")]
pub use push::{PushDispatcher, PushOutcome};

use ingress::Budgets;
use links::{CoreNumbers, LoraCores, load_links};
use requests::spawn_app;
use step::{
    Committed, Crash, Effects, Engine, Held, Links, RealEnv, Sched, link_now, resolve, sched_config,
};
use transport::quic::{Enroller, Quic, listen_enroll};
use transport::radio::Radio;
use transport::{Attempt, HopDone, LinkChange, Net, NoReply, Transport};

/// The node clock ([`crate::clock`]): what the core, the scheduler, timers
/// and every stored deadline are measured on.
fn now_us() -> Time {
    clock::now_us()
}

/// The link an attempt to `peer` with a queued message of `len` bytes
/// goes out on now ([`link_now`] over the links `net` has up), whichever
/// interface it is on: [`Daemon::dispatch`] polls each kind of link with
/// this and [`Daemon::next_deadline`] wakes for the same choice.
fn path_now<T: Transport>(
    node: &NetNode,
    links: Links<'_>,
    net: &T,
    peer: &PeerId,
    len: usize,
) -> Option<usize> {
    link_now(node, links, peer, len, |l| net.is_up(l))
}

/// Name of a scheduler entry's kind, for status.
fn kind_name(k: &ls::Kind) -> &'static str {
    match k {
        ls::Kind::Data => "data",
        ls::Kind::Join => "subscribe",
        ls::Kind::Prune => "prune",
        ls::Kind::Revocation(_) => "revoke",
        ls::Kind::Control => "control",
    }
}

fn class_name(c: ls::Class) -> &'static str {
    match c {
        ls::Class::Revocation => "revocation",
        ls::Class::Control => "control",
        ls::Class::Data => "data",
    }
}

/// What the event loop handles, one at a time. `X` is the transport's own
/// events ([`Transport::Event`]).
enum Event<X> {
    /// A hop request from the neighbor on `link`.
    Ingress {
        link: usize,
        req: HopRequest,
        reply: oneshot::Sender<HopReply>,
    },
    /// The transport's own business ([`Transport::on_event`]).
    Transport(X),
    /// An enrollment request (the client key comes from its TLS handshake).
    Enroll {
        client_pub: [u8; 32],
        req: EnrollRequest,
        reply: oneshot::Sender<EnrollResponse>,
    },
    /// Our own enrollment with an inviter finished.
    Enrolled {
        token: Token,
        result: std::result::Result<EnrollResponse, String>,
        reply: oneshot::Sender<Response>,
    },
    /// A network admin (`MAY_ADD`) asked this node to mint a delegated
    /// standard-node invitation over `msg-admin/1` (spec/enroll.md §7).
    AdminInvite {
        requester: NodeId,
        admitted: crate::quic::Admitted,
        req: crate::admin::CreateInviteReq,
        reply: oneshot::Sender<crate::admin::AdminReply>,
    },
    /// An enrolled node registered or unregistered its wake-up push endpoint
    /// over `msg-push/1`.
    #[cfg(feature = "push")]
    PushReq {
        requester: NodeId,
        admitted: crate::quic::Admitted,
        req: crate::push::PushReq,
        reply: oneshot::Sender<crate::push::PushReply>,
    },
    /// Result of an asynchronous outbound push dispatch from `PushManager`.
    #[cfg(feature = "push")]
    PushResult {
        node: NodeId,
        url: String,
        auth_token: String,
        outcome: push::PushOutcome,
    },
    /// An attempt ([`Transport::send`]) came back.
    HopDone(HopDone),
    /// An announce for stream neighbor `peer` from `origin`
    /// ([`Transport::send_announce`]) was answered, or its hop failed.
    AnnounceDone { peer: NodeId, origin: NodeId },
    /// A request from the application named `0`.
    App(String, Request, oneshot::Sender<Response>),
    /// The store thread's report (`sink`).
    Store(sink::Notice),
    /// What the store read for a mailbox request (`mailbox`).
    Mailbox(mailbox::Answer),
    /// Check whether the mailbox serves `tag` and `cap` is not revoked for
    /// `right`, for an incoming `msg-blob/1` request (spec/media.md §4).
    #[cfg(feature = "blobs")]
    BlobAuth {
        tag: GroupTag,
        cap: mesh_core::msg::Capability,
        right: mesh_core::msg::Right,
        reply: oneshot::Sender<crate::blob::BlobAuthResult>,
    },
    /// The application running the node in its process sets one of its
    /// LoRa interfaces to this line ([`Embedded::set_radio`]).
    SetRadio(crate::config::LoraInterface, Reply<()>),
    /// It adds a `lora app` interface ([`Embedded::add_radio`]).
    AddRadio(crate::config::LoraInterface, Reply<()>),
    /// It removes one ([`Embedded::remove_radio`]).
    RemoveRadio(InterfaceId, Reply<()>),
    /// It attaches a stream as one's RNode ([`Embedded::attach_radio`]).
    AttachRadio(InterfaceId, Reply<(rnode::PipeWriter, rnode::PipeReader)>),
    /// The host network changed or the mobile app resumed from background
    /// ([`Embedded::network_changed`]).
    NetworkChanged(Reply<()>),
    /// Pause or resume QUIC links and dialers without affecting LoRa radios
    /// ([`Embedded::set_quic_suspended`]).
    SetQuicSuspended(bool, Reply<()>),
}

/// The answer to the application's request about its radios: an error
/// is the application's (the node can't take the request), and changed
/// nothing.
type Reply<T> = oneshot::Sender<std::result::Result<T, String>>;

pub struct Paths {
    pub data: PathBuf,
}

impl Paths {
    pub fn key(&self) -> PathBuf {
        self.data.join("node.key")
    }
    pub fn db(&self) -> PathBuf {
        self.data.join("node.db")
    }
    pub fn socket(&self) -> PathBuf {
        self.data.join("app.sock")
    }
    #[cfg(feature = "blobs")]
    pub fn blobs(&self) -> PathBuf {
        self.data.join("blobs")
    }
}

/// Bridges `BlobServer` group-authorization checks onto the daemon event loop.
#[cfg(feature = "blobs")]
struct DaemonBlobAuth<X>(mpsc::UnboundedSender<Event<X>>);

#[cfg(feature = "blobs")]
impl<X: Send + 'static> crate::blob::BlobAuth for DaemonBlobAuth<X> {
    fn check(
        &self,
        tag: GroupTag,
        cap: mesh_core::msg::Capability,
        right: mesh_core::msg::Right,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::blob::BlobAuthResult> + Send + '_>>
    {
        let tx = self.0.clone();
        Box::pin(async move {
            let (rtx, rrx) = oneshot::channel();
            if tx
                .send(Event::BlobAuth {
                    tag,
                    cap,
                    right,
                    reply: rtx,
                })
                .is_err()
            {
                return crate::blob::BlobAuthResult::NotServed;
            }
            rrx.await.unwrap_or(crate::blob::BlobAuthResult::NotServed)
        })
    }
}

/// Create the data directory (mode 0700) if absent, and refuse one others
/// can reach: it holds the node key and the app socket, and whoever reaches
/// the socket has the node's full authority (spec/app.md §2).
pub fn create_data_dir(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("creating {}", path.display()))?;
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "data directory {} is open to others ({mode:o})",
        path.display()
    );
    Ok(())
}

/// The key a LoRa interface's boot counter is kept under (`kv`).
fn boot_key(iface: &InterfaceId) -> String {
    format!("boot:{iface}")
}

/// The boot epoch `iface` starts afresh at, persisted before the interface
/// starts (one write per fresh start of the interface, spec/link.md,
/// Conventions): one past the latest the node has stored for any interface
/// or as a restore's floor ([`Store::max_boot`]), or 0 when it has stored
/// none. Not one past the interface's own: a neighbor remembers the node by
/// its address, and the same radio under another name, or under this name
/// again after another, has the same address.
fn next_boot(store: &mut Store, iface: &InterfaceId) -> Result<u16> {
    let k = boot_key(iface);
    let floor = match store.get(crate::store::BACKUP_BOOT_FLOOR)? {
        Some(v) => {
            let v: [u8; 2] = v
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("backup boot floor is not 2 bytes"))?;
            Some(u16::from_be_bytes(v))
        }
        None => None,
    };
    let boot = store.max_boot()?.map_or(0, |b| b.wrapping_add(1));
    store.step(|t| {
        t.put(&k, &boot.to_be_bytes())?;
        // The new epoch is past all of them, so it stands for all.
        t.forget_other_boots(&k)?;
        // Keep `backup_boot_floor` advancing alongside `boot:<iface>` so RFC 1982
        // 16-bit wraparound can never leave an older floor behind.
        if let Some(f) = floor
            && mesh_link::earlier(f, boot)
        {
            t.put(crate::store::BACKUP_BOOT_FLOOR, &boot.to_be_bytes())?;
        }
        Ok(())
    })?;
    Ok(boot)
}

/// One (stream neighbor, origin) slot for announces, which aren't custody
/// (spec/net.md, Routing, Carriage): the unsent one, newest only, and
/// whether one is in flight, whose reply the next waits for.
#[derive(Default)]
struct AnnounceSlot {
    next: Option<(Vec<u8>, Time)>,
    busy: bool,
}

/// The daemon over transport `T`.
struct Daemon<T: Transport> {
    cfg: NodeConfig,
    /// Each LoRa interface, by core link ([`NodeConfig::resolve_lora`]).
    lora: LoraCores,
    /// Where core link numbers come from.
    numbers: CoreNumbers,
    key: Arc<NodeKey>,
    /// The core, the scheduler and the store: every step runs here.
    engine: Engine,
    links: Vec<Link>,
    /// Link → its number (index in `links`).
    link_idx: std::collections::HashMap<LinkId, usize>,
    net: T,
    /// Our own enrollments (over QUIC).
    enroller: Enroller<T::Event>,
    /// Delegated admin requests to our issuer over `msg-admin/1`.
    admin_dialer: transport::quic::AdminDialer,
    /// Outbound `msg-push/1` registration dialer.
    #[cfg(feature = "push")]
    push_dialer: transport::quic::PushDialer,
    /// Home server wake-up push registry and worker (present when `cfg.mailbox.is_some()`).
    #[cfg(feature = "push")]
    push: Option<push::PushManager>,
    /// Whether the enrollment listener takes connections (an invite is
    /// open, or a used one is inside its retry window).
    enroll_open: Arc<std::sync::atomic::AtomicBool>,
    /// This node's network, once it originates or enrolls in one (shared
    /// with the transport).
    network: enroll::SharedNetwork,
    /// The nodes it holds network revocations for, as committed (shared
    /// with the transport).
    revoked: enroll::SharedRevoked,
    /// The invitations this node issued, as committed (enrollment reads
    /// them here, not from the database).
    invites: Vec<crate::store::InviteRow>,
    /// Whether remote delegated enrollment (`msg-admin/1`) is paused on a
    /// restored origination node until the operator reconciles administrators.
    delegated_enroll_paused: bool,
    /// Announces for stream neighbors outside custody, by (neighbor,
    /// origin): the unsent one, and whether one is in flight
    /// (spec/net.md, Routing, Carriage).
    announce_slots: BTreeMap<(NodeId, NodeId), AnnounceSlot>,
    /// Applications' `Next` requests waiting for a delivery: until when,
    /// and which application.
    waiters: Vec<(Time, String, oneshot::Sender<Response>)>,
    /// A committed step added inbox rows; wake waiters in `after`.
    wake: bool,
    /// Ingress control budgets per neighbor (over all its links).
    budgets: BTreeMap<NodeId, Budgets>,
    /// Hop counters since start (in memory).
    stats: HopStats,
    started: Time,
    readiness: Readiness,
    /// Inputs set aside while too many steps are pending
    /// ([`Engine::pressured`]), taken up again as the store catches up.
    deferred: std::collections::VecDeque<Event<T::Event>>,
    /// The loop's side of the commit pipeline, for status.
    pipeline: crate::app::Pipeline,
    /// The timer-lateness probe's histogram and maximum (µs), if it runs.
    probe: Option<Probe>,
    /// The loop's own channel, for answers read off the loop (`mailbox`).
    events: mpsc::UnboundedSender<Event<T::Event>>,
    /// The member's pull rounds under way, by group (`mailbox`).
    pulls: BTreeMap<GroupTag, mailbox::Round>,
    /// Bounded retries scheduled for groups whose pull round failed (`mailbox`).
    pull_retries: mailbox::PullRetries,
    /// In-flight mailbox `Sink::read` jobs queued on the store thread.
    inflight_mailbox_reads: usize,
    /// Gateways whose dial failed, not chosen again until then
    /// (`gateways`; spec/enroll.md §6).
    gateway_skip: BTreeMap<NodeId, gateways::GatewaySkip>,
    /// Unadmitted candidate gateways currently being dialed (`<= cfg.gateways`;
    /// promoted to `links` only once admitted).
    dialing_gateways: BTreeMap<NodeId, gateways::DialingGateway>,
    /// Monotonic attempt counter distinguishing successive candidate dials.
    next_gateway_attempt: u64,
    /// Filesystem-backed mailbox blob store when `mailbox_blobs` is enabled
    /// (spec/media.md §5).
    #[cfg(feature = "blobs")]
    blob_store: Option<Arc<crate::blob::BlobStore>>,
    /// Volatile in-memory manager for application blob transfers
    /// (spec/media.md §6).
    #[cfg(feature = "blobs")]
    blobs: blobs::BlobManager,
    /// Monotonic counter incremented whenever Connections-visible state
    /// changes (links up/down, routes, enrollment, revocations, radio state),
    /// so an embedded caller can refresh without waiting for a heartbeat.
    status_seq: Arc<AtomicUsize>,
    /// Cached issuer node ID and its last-seen next hop, to detect issuer
    /// next-hop switches without scanning the route table on every step.
    issuer_id: Option<NodeId>,
    last_issuer_hop: Option<NodeId>,
    /// Whether QUIC links and dialers are suspended (mobile background).
    quic_suspended: bool,
}

/// Pre-unlocked vault credentials supplied to [`run_with_vault`] / [`spawn_with_vault`]
/// (spec/vault.md).
#[cfg(feature = "at-rest")]
pub struct VaultCreds {
    pub key: NodeKey,
    pub node_db_key: zeroize::Zeroizing<[u8; 32]>,
}

/// Run a node until SIGTERM/SIGINT, serving applications on `app.sock`.
pub fn run(cfg: NodeConfig, paths: Paths) -> Result<()> {
    run_inner(cfg, paths, None)
}

/// Run a node backed by an unlocked local vault (spec/vault.md).
#[cfg(feature = "at-rest")]
pub fn run_with_vault(cfg: NodeConfig, paths: Paths, vault: VaultCreds) -> Result<()> {
    run_inner(cfg, paths, Some(vault))
}

fn run_inner(
    cfg: NodeConfig,
    paths: Paths,
    #[cfg(feature = "at-rest")] vault: Option<VaultCreds>,
    #[cfg(not(feature = "at-rest"))] vault: Option<()>,
) -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let clock_started = Arc::new(AtomicBool::new(false));
    let status_seq = Arc::new(AtomicUsize::new(0));
    let r = rt.block_on(run_async(
        cfg,
        paths,
        Mode::Process,
        clock_started.clone(),
        status_seq,
        vault,
        #[cfg(feature = "push")]
        None,
    ));
    rt.shutdown_timeout(Duration::from_secs(1));
    if clock_started.load(Ordering::Acquire) {
        clock::reset();
    }
    r
}

/// How a node is run.
enum Mode {
    /// Its own process (`run`): `app.sock`, stopped by SIGTERM/SIGINT.
    Process,
    /// Inside an application's process (`spawn`): no socket and no signal
    /// handlers; the loop's channel goes back once the node serves
    /// applications, and `stop` ends the loop cleanly ([`Embedded::shutdown`]).
    Embedded {
        ready: std::sync::mpsc::SyncSender<Result<Loop>>,
        stop: oneshot::Receiver<()>,
    },
}

/// The loop's channel.
type Loop = mpsc::UnboundedSender<Event<transport::NetEvent>>;

/// Shutdown handle shared across clones of [`Embedded`].
struct EmbeddedLifecycle {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// A node running inside this process ([`spawn`]).
#[derive(Clone)]
pub struct Embedded {
    events: Loop,
    status_seq: Arc<AtomicUsize>,
    lifecycle: Arc<std::sync::Mutex<EmbeddedLifecycle>>,
}

impl Embedded {
    /// Monotonic counter incremented whenever link, route, enrollment, or
    /// radio status changes. Callers can observe this lock-free counter to
    /// refresh UI status promptly instead of waiting for a periodic poll.
    pub fn status_seq(&self) -> Arc<AtomicUsize> {
        self.status_seq.clone()
    }

    /// A connection as application `app`, over an in-process socket pair
    /// (spec/app.md §7, in-process connections). No kernel read timeout is
    /// set: both ends live in this process, daemon RPCs enforce their own
    /// timeouts, and a `SO_RCVTIMEO` can expire while a mobile process is
    /// suspended in the background.
    pub fn connect(&self, app: &str) -> Result<crate::app::Client> {
        ensure!(!self.events.is_closed(), "node stopped");
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        requests::serve_client(theirs, self.events.clone());
        crate::app::Client::from_stream(ours, app)
    }

    /// Ask the loop, and wait for its answer. Not from inside an async
    /// runtime: it blocks.
    fn ask<T>(&self, ev: impl FnOnce(Reply<T>) -> Event<transport::NetEvent>) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.events
            .send(ev(tx))
            .map_err(|_| anyhow!("node stopped"))?;
        rx.blocking_recv()
            .map_err(|_| anyhow!("node stopped"))?
            .map_err(|e| anyhow!(e))
    }

    /// Set the node's LoRa interface named in `l` to that line: its
    /// medium (one the node holds), transmit power, address, overrides of
    /// the medium's radio parameters, and on or off (spec/app.md §8,
    /// Changing its settings). It applies at once: the interface stops if
    /// started, and starts again with the new settings at a new boot
    /// epoch, unless the line turns it off. The line is the caller's to
    /// keep in the node's configuration, so that it holds at the next
    /// start. A line the node can't take (an interface it doesn't have,
    /// another device, a medium it doesn't hold, settings out of range,
    /// an address another interface has) is an error, which changes
    /// nothing.
    pub fn set_radio(&self, l: crate::config::LoraInterface) -> Result<()> {
        self.ask(|r| Event::SetRadio(l, r))
    }

    /// Add `lora app` interface `l` (spec/app.md §8, Adding and
    /// removing): checked as its line would be in the configuration, on a
    /// medium the node holds. It starts stopped, and opens its device once
    /// a stream is attached ([`Embedded::attach_radio`]), unless it is
    /// off. The line is the caller's to keep in the node's configuration.
    pub fn add_radio(&self, l: crate::config::LoraInterface) -> Result<()> {
        self.ask(|r| Event::AddRadio(l, r))
    }

    /// Remove `lora app` interface `iface` (spec/app.md §8, Adding and
    /// removing): it stops, its attached stream ends, and the neighbors
    /// bound on it are forgotten. Refused while messages are owed to a
    /// neighbor only it reaches. The caller removes its line from the
    /// node's configuration.
    pub fn remove_radio(&self, iface: &InterfaceId) -> Result<()> {
        let iface = iface.clone();
        self.ask(|r| Event::RemoveRadio(iface, r))
    }

    /// Attach a byte stream as the RNode of `lora app` interface `iface`
    /// (spec/app.md §8, Attaching): the writer takes the bytes the RNode
    /// sends, KISS framing included, and the reader gives those it is to
    /// be sent. The interface's next try to open its device takes the
    /// stream (each try takes the one attached last; one no try took is
    /// dropped); it starts once the RNode on it is configured.
    ///
    /// Dropping both detaches: the node reads end of stream, a lost
    /// device, and the interface stops. The node ending the stream (a
    /// failed try, the interface stopping, or its removal) shows as end
    /// of stream on the reader and an error writing; attach again to try
    /// again. An interface the node doesn't have, or whose device isn't
    /// the application's, is an error.
    pub fn attach_radio(
        &self,
        iface: &InterfaceId,
    ) -> Result<(rnode::PipeWriter, rnode::PipeReader)> {
        let iface = iface.clone();
        self.ask(|r| Event::AttachRadio(iface, r))
    }

    /// Signal that the host network changed or a mobile app resumed from
    /// background: rebinds ephemeral QUIC UDP sockets (`port == 0`), wakes
    /// sleeping dialers, and clears `Unreachable` gateway backoff.
    pub fn network_changed(&self) -> Result<()> {
        self.ask(Event::NetworkChanged)
    }

    /// Pause or resume QUIC links and dialers (mobile background lifecycle)
    /// without affecting LoRa radios. Suspending sends immediate
    /// `CONNECTION_CLOSE` frames so the home server observes the device as
    /// offline without waiting for `IDLE_TIMEOUT`.
    pub fn set_quic_suspended(&self, suspended: bool) -> Result<()> {
        self.ask(|r| Event::SetQuicSuspended(suspended, r))
    }

    /// Gracefully stop the embedded node and wait for its daemon thread,
    /// storage sink, network tasks, and node clock to finish tearing down so
    /// another node can be spawned in the same process. Idempotent.
    pub fn shutdown(&self) -> Result<()> {
        let (stop, thread) = {
            let mut g = self.lifecycle.lock().expect("embedded lifecycle");
            (g.stop.take(), g.thread.take())
        };
        if let Some(tx) = stop {
            let _ = tx.send(());
        }
        if let Some(h) = thread {
            h.join().map_err(|_| anyhow!("node thread panicked"))?;
        }
        Ok(())
    }
}

/// Start a node on a thread of its own inside this process, and return
/// once it serves applications. Call [`Embedded::shutdown`] to stop it cleanly
/// (and reset the node clock) before spawning another node in the same process.
/// If it stops on an error, its connections fail with "node stopped".
pub fn spawn(cfg: NodeConfig, paths: Paths) -> Result<Embedded> {
    spawn_inner(
        cfg,
        paths,
        None,
        #[cfg(feature = "push")]
        None,
    )
}

/// Start an embedded node with a custom push notification dispatcher for tests.
#[cfg(all(feature = "push", feature = "test-support"))]
pub fn spawn_with_push_dispatcher(
    cfg: NodeConfig,
    paths: Paths,
    dispatcher: Arc<dyn PushDispatcher>,
) -> Result<Embedded> {
    spawn_inner(cfg, paths, None, Some(dispatcher))
}

/// Start an embedded node backed by an unlocked local vault (spec/vault.md).
#[cfg(feature = "at-rest")]
pub fn spawn_with_vault(cfg: NodeConfig, paths: Paths, vault: VaultCreds) -> Result<Embedded> {
    spawn_inner(
        cfg,
        paths,
        Some(vault),
        #[cfg(feature = "push")]
        None,
    )
}

fn spawn_inner(
    cfg: NodeConfig,
    paths: Paths,
    #[cfg(feature = "at-rest")] vault: Option<VaultCreds>,
    #[cfg(not(feature = "at-rest"))] vault: Option<()>,
    #[cfg(feature = "push")] push_dispatcher: Option<Arc<dyn PushDispatcher>>,
) -> Result<Embedded> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let (stop_tx, stop_rx) = oneshot::channel();
    let status_seq = Arc::new(AtomicUsize::new(0));
    let status_seq_bg = status_seq.clone();
    let started = ready_tx.clone();
    let thread = std::thread::Builder::new()
        .name("node".into())
        .spawn(move || {
            let clock_started = Arc::new(AtomicBool::new(false));
            let r = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(anyhow::Error::from)
                .and_then(|rt| {
                    let r = rt.block_on(run_async(
                        cfg,
                        paths,
                        Mode::Embedded {
                            ready: ready_tx,
                            stop: stop_rx,
                        },
                        clock_started.clone(),
                        status_seq_bg,
                        vault,
                        #[cfg(feature = "push")]
                        push_dispatcher,
                    ));
                    rt.shutdown_timeout(Duration::from_secs(1));
                    r
                });
            if clock_started.load(Ordering::Acquire) {
                clock::reset();
            }
            if let Err(e) = r {
                warn!("stopping: {e:#}");
                // Before it was ready: `spawn` reports it (after, nobody
                // is listening and this is a no-op).
                let _ = started.try_send(Err(e));
            }
        })?;
    let events = match ready_rx.recv() {
        Ok(Ok(events)) => events,
        Ok(Err(e)) => {
            let _ = thread.join();
            return Err(e);
        }
        Err(_) => {
            let _ = thread.join();
            return Err(anyhow!("the node thread ended before it was ready"));
        }
    };
    Ok(Embedded {
        events,
        status_seq,
        lifecycle: Arc::new(std::sync::Mutex::new(EmbeddedLifecycle {
            stop: Some(stop_tx),
            thread: Some(thread),
        })),
    })
}

/// Run the node.
#[allow(clippy::too_many_arguments)]
async fn run_async(
    cfg: NodeConfig,
    paths: Paths,
    mode: Mode,
    clock_started: Arc<AtomicBool>,
    status_seq: Arc<AtomicUsize>,
    #[cfg(feature = "at-rest")] vault: Option<VaultCreds>,
    #[cfg(not(feature = "at-rest"))] vault: Option<()>,
    #[cfg(feature = "push")] push_dispatcher: Option<Arc<dyn PushDispatcher>>,
) -> Result<()> {
    let embedded = matches!(mode, Mode::Embedded { .. });
    create_data_dir(&paths.data)?;
    #[cfg(feature = "at-rest")]
    let (key, mut store) = match vault {
        Some(v) => (
            Arc::new(v.key),
            open_store_with_key(&cfg, &paths, Some(&v.node_db_key))?,
        ),
        None => {
            ensure!(
                !paths.data.join("vault.meta").exists()
                    && !paths.data.join(".vault_migrating").exists(),
                "data directory {} has an encrypted local vault; unlock it first",
                paths.data.display()
            );
            (
                Arc::new(NodeKey::load_or_create(&paths.key())?),
                open_store(&cfg, &paths)?,
            )
        }
    };
    #[cfg(not(feature = "at-rest"))]
    let (key, mut store) = {
        let _ = vault;
        ensure!(
            !paths.data.join("vault.meta").exists()
                && !paths.data.join(".vault_migrating").exists(),
            "data directory {} has an encrypted local vault; this build has `at-rest` disabled",
            paths.data.display()
        );
        (
            Arc::new(NodeKey::load_or_create(&paths.key())?),
            open_store(&cfg, &paths)?,
        )
    };
    // Every stored time is on the node clock: it resumes where the last
    // run's checkpoint left it, before anything reads it.
    clock::start(persist::clock_checkpoint(&store)?)?;
    clock_started.store(true, Ordering::Release);
    // Each LoRa interface on the medium it names, with its address, at
    // the next core link number.
    let mut numbers = CoreNumbers::default();
    let lora: LoraCores = cfg
        .lora_interfaces()
        .zip(cfg.resolve_lora(&store.media()?)?)
        .map(|(l, settings)| {
            let id = l.id.clone();
            (numbers.take(), links::Lora { id, settings })
        })
        .collect();
    let links = load_links(&mut store, &cfg, &lora, &mut numbers, &paths.data, now_us())?;
    // The core's rows name links by number (see `load_links`).
    let now = now_us();
    let state = persist::State::open(
        &mut store,
        cfg.name.clone(),
        node_id(&key),
        now,
        now + cfg.sweep_s * SEC,
    )
    .context("loading the node's state")?;
    let link_idx: std::collections::HashMap<LinkId, usize> = links
        .iter()
        .enumerate()
        .map(|(i, l)| (l.id().clone(), i))
        .collect();
    let network = store
        .network()?
        .map(|(origination, chain)| {
            Ok::<_, anyhow::Error>(mesh_core::cred::Network {
                origination,
                chain: mesh_core::cred::decode_chain(&chain)?,
            })
        })
        .transpose()
        .context("loading this node's credentials")?;
    let origination = network.as_ref().map(|n| n.origination);
    let issuer_id = network.as_ref().and_then(|n| {
        n.chain
            .first()
            .map(|c| NodeId(identity::node_id_of(&c.issuer)))
    });
    let network: enroll::SharedNetwork = Arc::new(std::sync::RwLock::new(network));
    let revoked: enroll::SharedRevoked = Arc::new(std::sync::RwLock::new(
        state.node.net_revoked.keys().copied().collect(),
    ));
    let (tx, mut rx) = mpsc::unbounded_channel();
    // A node that serves groups as a mailbox is never switched off by
    // its configuration (spec/mailbox.md §1): that would discard the logs.
    let served_groups: BTreeSet<GroupTag> = store.mailbox_groups()?.into_iter().collect();
    if cfg.mailbox.is_none() {
        let served = served_groups.len();
        ensure!(
            served == 0,
            "this node serves {served} groups as a mailbox; restore the `mailbox` line"
        );
    }
    // Likewise for mailbox blobs (spec/media.md §5): omitting `mailbox_blobs`
    // while stored blobs exist must not silently discard media.
    #[cfg(not(feature = "blobs"))]
    ensure!(
        cfg.mailbox_blobs.is_none(),
        "this build was compiled without the `blobs` feature; cannot enable `mailbox_blobs`"
    );
    #[cfg(feature = "blobs")]
    let (blob_store, blob_server) = match cfg.mailbox_blobs {
        Some(cap) => {
            let dir = match &cfg.mailbox_blobs_dir {
                Some(d) => {
                    if let Some(parent) = d.parent() {
                        ensure!(
                            parent.is_dir(),
                            "blob directory parent {} does not exist",
                            parent.display()
                        );
                    }
                    d.clone()
                }
                None => paths.blobs(),
            };
            let bs = Arc::new(crate::blob::BlobStore::open(dir, cap)?);
            bs.prune_unserved(&served_groups)?;
            let srv = Arc::new(crate::blob::BlobServer::new(
                bs.clone(),
                Arc::new(DaemonBlobAuth(tx.clone())),
                cfg.storage_reserve,
                Arc::new(|| (now_us() / SEC) as i64),
            ));
            (Some(bs), Some(srv))
        }
        None => {
            ensure!(
                !crate::blob::BlobStore::has_blobs(&paths.blobs())?,
                "this node holds stored mailbox blobs; restore the `mailbox_blobs` line"
            );
            (None, None)
        }
    };
    let quic = Quic::new(
        key.clone(),
        &cfg.quic_interfaces().cloned().collect::<Vec<_>>(),
        &links,
        network.clone(),
        revoked.clone(),
        #[cfg(feature = "blobs")]
        blob_server,
        cfg.enroll.is_some() && origination == Some(key.public()),
        tx.clone(),
    )?;
    // Each LoRa interface, stopped until its device opens.
    let radios = cfg
        .lora_interfaces()
        .zip(&lora)
        .map(|(l, (core, s))| Radio::new(l, &s.settings, *core, &key, &cfg, embedded, tx.clone()))
        .collect::<Result<Vec<_>>>()?;
    let net = Net::new(quic, radios, key.clone(), embedded, tx.clone());
    let wall_s = (clock::wall_us() / SEC) as i64;
    store.prune_invites(wall_s)?;
    #[cfg(feature = "push")]
    let push = {
        store.step(|t| t.prune_revoked_push_endpoints())?;
        if cfg.mailbox.is_some() {
            let initial = store.push_endpoints_all()?;
            let dispatcher = push_dispatcher.unwrap_or_else(|| Arc::new(push::HttpsPushDispatcher));
            Some(push::PushManager::new(initial, dispatcher, tx.clone()))
        } else {
            None
        }
    };
    let invites = store.invites()?;
    let delegated_enroll_paused =
        origination == Some(key.public()) && store.delegated_enroll_paused()?;
    if delegated_enroll_paused {
        warn!(
            "delegated enrollment (msg-admin/1) is paused after origin restore; \
             reconcile administrators/revocations and run `node enroll resume` to re-enable"
        );
    }
    // The scheduler's entries, from their rows (nothing in flight): each
    // is owed to a neighbor, and goes out over whichever link to it is up.
    let sched = Sched::new(
        Scheduler::restore(sched_config(&cfg)?, store.outbox()?).context("restoring the outbox")?,
    );
    #[cfg(feature = "blobs")]
    let blobs = blobs::BlobManager::new(net.quic.blob_dialer());
    let mut d = Daemon {
        engine: Engine::new(
            store,
            state,
            sched,
            key.clone(),
            StdRng::from_os_rng(),
            cfg.unicast_receiver.clone(),
            cfg.mailbox,
        )?,
        links,
        link_idx,
        enroller: net.quic.enroller(),
        admin_dialer: net.quic.admin_dialer(),
        #[cfg(feature = "push")]
        push_dialer: net.quic.push_dialer(),
        #[cfg(feature = "push")]
        push,
        net,
        enroll_open: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        network,
        revoked,
        invites,
        delegated_enroll_paused,
        announce_slots: BTreeMap::new(),
        cfg,
        lora,
        numbers,
        key: key.clone(),
        waiters: Vec::new(),
        wake: false,
        budgets: BTreeMap::new(),
        stats: HopStats::default(),
        started: now_us(),
        readiness: Readiness {
            started_ms: clock::wall_us() / 1000,
            ..Readiness::default()
        },
        deferred: Default::default(),
        pipeline: crate::app::Pipeline {
            loop_lag: vec![0; crate::store::COMMIT_BUCKETS_MS.len() + 1],
            ..Default::default()
        },
        probe: None,
        events: tx.clone(),
        pulls: BTreeMap::new(),
        pull_retries: mailbox::PullRetries::default(),
        inflight_mailbox_reads: 0,
        gateway_skip: BTreeMap::new(),
        dialing_gateways: BTreeMap::new(),
        next_gateway_attempt: 0,
        #[cfg(feature = "blobs")]
        blob_store,
        #[cfg(feature = "blobs")]
        blobs,
        status_seq,
        issuer_id,
        last_issuer_hop: None,
        quic_suspended: false,
    };
    #[cfg(feature = "blobs")]
    if let Some(blobs) = &d.blob_store {
        d.engine.sink.share_blob_space(blobs.clone())?;
    }
    d.engine.max_pending = (d.cfg.max_pending_steps, d.cfg.max_pending_bytes);
    d.engine.origination = origination;
    // No link is up yet: reconcile the persisted trees with that, so each
    // link that comes up is seen as a route change (rejoin, and replay to
    // the new upstream).
    // Retired links are down for good: branches over them are dropped, and
    // which capabilities their peers were sent. Subscriptions a state
    // reset kept get their trees back.
    // Every active link is a path to its neighbor, down until it comes up.
    // A neighbor no active link reaches is gone: its branches are dropped,
    // and which capabilities it was sent.
    d.derive_paths();
    let gone: BTreeSet<NodeId> = {
        let n = &d.engine.state.node;
        n.trees
            .values()
            .flat_map(|t| t.down.keys().chain(t.up.iter()))
            .chain(n.cap_sent.iter().map(|(p, _)| p))
            .copied()
            .filter(|p| !d.is_neighbor(p.0))
            .collect()
    };
    d.step(None, |n, env| {
        for peer in gone {
            n.drop_branches(env, peer)?;
            n.forget_caps(peer);
        }
        Ok(())
    })?;
    // This node's announce, at start (spec/net.md, Routing, Timing):
    // stored, it goes to each link as it comes up.
    let (addr, services, gw_cred) = d.announce_offer();
    d.step(None, |n, env| {
        mailbox::drop_revoked_admins(n, env)?;
        n.restore_subscriptions(env)?;
        n.routes_changed(env)?;
        n.set_announce(env, addr, services, gw_cred.as_ref())?;
        n.announce(env)
    })?;

    // From here the store is on its own thread: steps are written in
    // batches behind the loop, and their effects released once durable.
    let notify = tx.clone();
    d.engine.sink.start_thread(Box::new(move |n| {
        let _ = notify.send(Event::Store(n));
    }))?;
    if d.cfg.timer_probe_ms > 0 {
        d.probe = Some(spawn_probe(d.cfg.timer_probe_ms));
    }
    d.net.start(&d.links)?;
    if let Some(addr) = d.cfg.enroll {
        listen_enroll(&key, addr, d.enroll_open.clone(), tx.clone())?;
    }
    d.refresh_enroll_open()?;
    let stop: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = match mode {
        Mode::Process => {
            spawn_app(&paths.socket(), tx.clone())?;
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            Box::pin(async move {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            })
        }
        Mode::Embedded { ready, stop } => {
            let _ = ready.send(Ok(tx.clone()));
            Box::pin(async move {
                let _ = stop.await;
            })
        }
    };
    tokio::pin!(stop);
    // No polling: the loop sleeps until the next thing due
    // (`Daemon::next_deadline`), and everything else arrives as an event.
    let r = loop {
        let deadline = d.next_deadline();
        let sleep = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(instant_at(at)).await,
                None => std::future::pending().await,
            }
        };
        let r = tokio::select! {
            ev = rx.recv() => {
                let Some(ev) = ev else { break Ok(()) };
                d.on_event(ev).and_then(|()| d.after()).map(|()| d.note_readiness())
            }
            () = sleep => {
                let at = deadline.expect("woken by a deadline");
                d.note_lag(Duration::from_micros(now_us().saturating_sub(at)));
                let r = d.on_tick().and_then(|()| d.after());
                // What was due by `at` was done: a deadline at or before
                // it again would wake the loop at once, and again, with
                // nothing acting on it.
                debug_assert!(
                    r.is_err() || d.next_deadline().is_none_or(|next| next > at),
                    "the loop woke at {at} and left it due ({:?})",
                    d.next_deadline()
                );
                r
            }
            () = &mut stop => break Ok(()),
        };
        if r.is_err() {
            break r;
        }
    };
    if let Err(e) = &r {
        // Said before shutting the links down, which may take a while.
        warn!("stopping: {e:#}");
    }
    #[cfg(feature = "blobs")]
    d.blobs.shutdown();
    #[cfg(feature = "push")]
    if let Some(p) = &mut d.push {
        p.shutdown();
    }
    d.net.shutdown();
    if r.is_ok() {
        // Write what is queued before exiting (a failed run exits at once:
        // a restart rebuilds from the rows).
        d.engine.sink.shutdown();
    }
    r
}

/// The instant the node clock ([`now_us`]) reads `at`: never earlier, so
/// a sleep until it wakes with `at` due.
fn instant_at(at: Time) -> tokio::time::Instant {
    let now = now_us();
    tokio::time::Instant::now() + Duration::from_micros(at.saturating_sub(now))
}

/// The timer-lateness probe's histogram (per `COMMIT_BUCKETS_MS`) and
/// maximum (µs).
type Probe = Arc<std::sync::Mutex<(Vec<u64>, u64)>>;

/// A thread that sleeps `ms` at a time and records how late it wakes: the
/// timing a clocked radio task would see on this host (`timer_probe`).
fn spawn_probe(ms: u64) -> Probe {
    let h = Arc::new(std::sync::Mutex::new((
        vec![0; crate::store::COMMIT_BUCKETS_MS.len() + 1],
        0,
    )));
    let out = h.clone();
    let _ = std::thread::Builder::new()
        .name("timer-probe".into())
        .spawn(move || {
            let period = Duration::from_millis(ms);
            loop {
                let due = std::time::Instant::now() + period;
                std::thread::sleep(period);
                let late = std::time::Instant::now().saturating_duration_since(due);
                let us = late.as_micros() as u64;
                let mut g = out.lock().expect("probe");
                g.0[crate::store::bucket(&crate::store::COMMIT_BUCKETS_MS, us.div_ceil(1000))] += 1;
                g.1 = g.1.max(us);
            }
        });
    h
}

fn open_store(cfg: &NodeConfig, paths: &Paths) -> Result<Store> {
    open_store_with_key(cfg, paths, None)
}

fn open_store_with_key(
    cfg: &NodeConfig,
    paths: &Paths,
    db_key: Option<&[u8; 32]>,
) -> Result<Store> {
    let db = cfg.db.clone().unwrap_or_else(|| paths.db());
    // A configured location must already exist (a mount, say): never
    // create a database somewhere the operator didn't prepare.
    if let Some(parent) = db.parent() {
        ensure!(
            parent.is_dir(),
            "database directory {} does not exist",
            parent.display()
        );
    }
    match db_key {
        #[cfg(feature = "at-rest")]
        Some(k) => Store::open_with_key(&db, k),
        #[cfg(not(feature = "at-rest"))]
        Some(_) => bail!("node built without `at-rest` feature cannot open encrypted node.db"),
        None => Store::open(&db),
    }
}

/// Rename interface `old` to `new` in a stopped node's stored state, in
/// one transaction (`node rename-interface`): the peers enrolled over it
/// follow it. Returns how many. Pending work names its neighbor only and
/// needs no rename. The configuration is the operator's to change.
pub fn rename_interface(cfg: &NodeConfig, paths: &Paths, old: &str, new: &str) -> Result<u64> {
    let (old, new) = (InterfaceId::new(old)?, InterfaceId::new(new)?);
    let db = cfg.db.clone().unwrap_or_else(|| paths.db());
    ensure!(db.exists(), "no node database at {}", db.display());
    // The daemon holds the database exclusively: opening it fails while
    // the node runs.
    open_store(cfg, paths)
        .context("opening the node database (is the node stopped?)")?
        .rename_interface(&old, &new)
}

/// Make a stopped node the origination node of a new network (`node init
/// --origination`): its own key becomes the network's anchor, and it holds
/// no credentials (spec/enroll.md section 1). Refused if it already has a
/// network.
pub fn originate(cfg: &NodeConfig, paths: &Paths) -> Result<()> {
    let key = NodeKey::load_or_create(&paths.key())?;
    let mut store =
        open_store(cfg, paths).context("opening the node database (is the node stopped?)")?;
    ensure!(
        store.network()?.is_none(),
        "this node already belongs to a network"
    );
    store.step(|t| t.put_network(&key.public(), &[]))
}

impl<T: Transport> Daemon<T> {
    pub(super) fn bump_status(&self) {
        self.status_seq.fetch_add(1, Ordering::Release);
    }

    fn since_start_ms(&self) -> u64 {
        now_us().saturating_sub(self.started) / 1000
    }

    /// Record the first time routing became usable (see `Readiness`).
    fn note_readiness(&mut self) {
        if self.readiness.routing_ms.is_some() {
            return;
        }
        let up = self.links_up();
        let node = &self.engine.state.node;
        let usable = up.iter().any(|u| *u)
            && node
                .trees
                .keys()
                .all(|t| node.upstream(*t).is_none_or(|p| node.reachable(p)));
        if usable {
            self.readiness.routing_ms = Some(self.since_start_ms());
        }
    }

    fn links_up(&self) -> Vec<bool> {
        (0..self.links.len()).map(|l| self.net.is_up(l)).collect()
    }

    /// The core's path table from the links as they are: every active link
    /// a path to its neighbor ([`Link::path`]) at the link's cost, up if
    /// the transport has it up. Volatile (never a row): derived at
    /// startup, and kept by `path_up`/`path_down` in between.
    fn derive_paths(&mut self) {
        let mut paths: BTreeMap<NodeId, BTreeMap<Path, PathState>> = BTreeMap::new();
        for (i, l) in self.links.iter().enumerate().filter(|(_, l)| l.bound) {
            paths.entry(NodeId(l.peer())).or_default().insert(
                l.path,
                PathState {
                    cost: l.cost,
                    up: self.net.is_up(i),
                },
            );
        }
        self.engine.state.node.paths = paths;
    }

    /// An admitted node reached us on a link we don't have: a node no
    /// configuration or enrollment named (one enrolled elsewhere in the
    /// network, say). It is recorded as a peer that dials us, as an
    /// enrollee is, so the link and what is owed over it survive a
    /// restart; then its connection, which the transport holds, brings the
    /// link up.
    fn on_inbound(&mut self, id: LinkId) -> Result<()> {
        let name = crate::config::hex(&id.peer.0);
        let row = crate::store::PeerRow {
            link: id.clone(),
            name: name.clone(),
            addr: None,
            dial: false,
            inviter: false,
        };
        self.engine.sync(move |s| s.step(|t| t.add_peer(&row)))?;
        let idx = self.links.len();
        let mut l = Link::quic(id.clone(), name);
        l.cost = links::iface_cost(&self.cfg, &self.lora, &id.iface);
        self.add_link(idx, l)?;
        if self.net.is_up(idx) {
            self.on_link_up(idx)
        } else {
            Ok(())
        }
    }

    /// Add a neighbor whose record has just committed, as link number
    /// `idx` (the next one), and have the transport serve it.
    fn add_link(&mut self, idx: usize, mut link: Link) -> Result<()> {
        ensure!(idx == self.links.len(), "link number {idx} out of sequence");
        link.own_core_link(&self.lora, &mut self.numbers);
        self.links.push(link.clone());
        self.link_idx.insert(link.id().clone(), idx);
        self.net.add_link(idx, &link);
        // A path to its neighbor, down until the link comes up.
        self.derive_paths();
        self.bump_status();
        Ok(())
    }

    /// The link to `peer` over this node's primary interface.
    fn quic_link(&self, peer: [u8; 16]) -> Option<usize> {
        self.link_idx
            .get(&LinkId::new(self.cfg.primary().id.clone(), PeerId(peer)))
            .copied()
    }

    /// Whether `peer` is a neighbor over any link that is live.
    fn is_neighbor(&self, peer: [u8; 16]) -> bool {
        self.links.iter().any(|l| l.peer() == peer && self.live(l))
    }

    /// Enqueue a wake-up push alert for `dest` if push is enabled.
    #[cfg(feature = "push")]
    pub(super) fn notify_push_unicast(&mut self, dest: NodeId) {
        if let Some(push) = self.push.as_mut() {
            push.notify_unicast(dest);
        }
    }

    /// Whether link `l` is live: a stream link, or a datagram link on an
    /// interface the node has. Link numbers are this run's, and are never
    /// given again: the links of an interface removed while the node runs
    /// stay where they are, dead, with no path and never up
    /// ([`Daemon::remove_radio`]).
    fn live(&self, l: &Link) -> bool {
        l.is_stream() || links::datagram_core(&self.lora, &l.id().iface) == Some(l.path.0)
    }

    /// Run `f` against the core in a step of the engine ([`Engine::run`]),
    /// with the links as they are now.
    fn run_core<R>(
        &mut self,
        f: impl FnOnce(&mut NetNode, &mut RealEnv<'_>) -> Result<R>,
    ) -> Result<(R, Effects)> {
        let links = Links {
            links: &self.links,
            lora: &self.lora,
        };
        self.engine.run(&self.cfg.core, links, f)
    }

    /// Drain the scheduler's outcomes for the core ([`Engine::take_outcomes`]).
    fn take_outcomes(&mut self) -> Vec<ls::Outcome<PeerId>> {
        self.engine.take_outcomes()
    }

    /// Commit the step ([`Engine::commit`]). Nodes it revoked from the
    /// network then reach the transport: it checks new links against them,
    /// and closes the links whose chain names one.
    fn commit_step(&mut self, mut fx: Effects, crash: Option<Crash>) -> Result<()> {
        let revoked = std::mem::take(&mut fx.net_revoked);
        #[cfg(feature = "push")]
        let push_group_logged = std::mem::take(&mut fx.push_group_logged);
        #[cfg(feature = "push")]
        let push_unicast = std::mem::take(&mut fx.push_unicast);
        #[cfg(feature = "push")]
        if !revoked.is_empty() {
            let revoked_db = revoked.clone();
            fx.writes.push(Box::new(move |t| {
                for id in &revoked_db {
                    t.delete_push_endpoint(id)?;
                }
                Ok(())
            }));
        }
        #[cfg(feature = "blobs")]
        let group_revoked = fx.group_revoked;
        let bound = std::mem::take(&mut fx.bound);
        let broadcasts = std::mem::take(&mut fx.broadcasts);
        let announces = std::mem::take(&mut fx.announces);
        let gained = std::mem::take(&mut fx.gained);
        let lost = std::mem::take(&mut fx.lost);
        #[cfg(feature = "blobs")]
        let dropped_served: Vec<GroupTag> = fx
            .mailbox
            .served
            .iter()
            .filter_map(|&(tag, on)| (!on).then_some(tag))
            .collect();
        let r = self.engine.commit(fx, crash);
        self.committed(r)?;
        #[cfg(feature = "blobs")]
        if let Some(bs) = &self.blob_store {
            if group_revoked || !revoked.is_empty() {
                bs.note_revocation();
            }
            for tag in dropped_served {
                if let Err(e) = bs.remove_group(tag) {
                    warn!("blob store: removing dropped group {tag:?}: {e:#}");
                }
            }
        }
        // LinkHellos taken bind once the step is durable.
        for (core, b) in bound {
            self.engine.hold(Held::Bind(core, b));
        }
        // Announces leave once the step is durable: an origination took a
        // message id, which no restart may reuse.
        for (core, bytes, expires) in broadcasts {
            self.engine.hold(Held::Broadcast(core, bytes, expires));
        }
        for (peer, origin, bytes, expires) in announces {
            self.engine
                .hold(Held::Announce(peer, origin, bytes, expires));
        }
        let revoked_any = !revoked.is_empty();
        if revoked_any {
            self.refresh_enroll_open()?;
            self.revoked
                .write()
                .expect("revoked lock")
                .extend(revoked.iter().copied());
            for id in revoked {
                log!("{id:?} is revoked from the network");
                self.net.close_revoked(id);
                #[cfg(feature = "blobs")]
                self.blobs.close_revoked(id);
                #[cfg(feature = "push")]
                if let Some(push) = self.push.as_mut() {
                    push.remove_revoked(id);
                }
            }
        }
        #[cfg(feature = "push")]
        if let Some(push) = self.push.as_mut() {
            for (tag, src) in push_group_logged {
                push.notify_group(tag, src);
            }
            for dest in push_unicast {
                push.notify_unicast(dest);
            }
        }
        // A route to a group's mailbox appeared or vanished (spec/mailbox.md §6).
        let changed = !gained.is_empty() || !lost.is_empty();
        for &origin in &lost {
            self.mark_pull_pending_on_route_loss(origin);
        }
        for origin in gained {
            self.pull_from(origin)?;
        }
        // Gateways follow the routes (spec/enroll.md §6).
        if changed {
            self.gateways_lost(&lost)?;
        }
        let mut status_changed = revoked_any || changed;
        let issuer_hop = self
            .issuer_id
            .and_then(|id| self.engine.state.node.routes.get(&id).copied());
        if issuer_hop != self.last_issuer_hop {
            self.last_issuer_hop = issuer_hop;
            status_changed = true;
        }
        if status_changed {
            self.bump_status();
        }
        Ok(())
    }

    /// Commit a step only the scheduler took part in ([`Engine::commit_sched`]).
    fn commit_sched(&mut self) -> Result<()> {
        let r = self.engine.commit_sched();
        self.committed(r)
    }

    /// Commit a step of the daemon's own rows, `w` (the core did not take
    /// part: [`Engine::commit_rows`]).
    fn write_rows(&mut self, w: step::Write) -> Result<()> {
        let mut fx = Effects::default();
        fx.writes.push(w);
        let r = self.engine.commit_rows(fx);
        self.committed(r)
    }

    /// Count a commit. One that failed is fatal (crash-only): the daemon
    /// stops, and a restart rebuilds memory from the rows.
    fn committed(&mut self, r: Result<Committed>) -> Result<()> {
        let c = r?;
        self.stats.superseded += c.superseded;
        self.stats.branch_closed_rows += c.branch_closed_rows;
        self.stats.control_refused += c.control_refused;
        // Post-commit work (waking the app, sending) runs in `after`, so a
        // failure there is never reported as a failure of this step.
        Ok(())
    }

    /// Drop the step's uncommitted changes ([`Engine::roll_back`]).
    fn roll_back(&mut self, keep_metrics: bool) -> Result<()> {
        self.engine.roll_back(keep_metrics)
    }

    /// Run `f` in a step and commit it.
    fn step(
        &mut self,
        crash: Option<Crash>,
        f: impl FnOnce(&mut NetNode, &mut RealEnv<'_>) -> Result<()>,
    ) -> Result<()> {
        let ((), fx) = self.run_core(f)?;
        self.commit_step(fx, crash)
    }

    /// Effects of committed steps: wake waiting app reads, let the core
    /// reconsider neighbors with room again, fail what expired before it is
    /// sent, send what is due. Expiry and dispatch use one clock reading
    /// taken after reconsidering (which may queue a message that expires
    /// within the second the core judged it by).
    fn after(&mut self) -> Result<()> {
        self.release()?;
        if std::mem::take(&mut self.wake) {
            self.wake_waiters()?;
        }
        self.reconsider()?;
        let now = now_us();
        self.expire_due(now)?;
        self.dispatch(now)?;
        self.send_announces(now);
        Ok(())
    }

    /// The earliest time the loop has something to do without an event:
    /// a core timer, the sweep, a mailbox pull round or an application's
    /// wait running out, a try [`Daemon::dispatch`] would start, or an
    /// entry to fail as expired ([`Daemon::expire_due`]). Accepted and
    /// rejected entries are forgotten at the sweep, not when due, so they
    /// don't count. A try counts only over a path `dispatch` would poll
    /// now: a stream link that is up, or a datagram link whose interface
    /// is free. A busy interface is woken by the event its transfer
    /// settling posts ([`Transport::free`]), as is everything else that
    /// waits on an event (a reply, a link coming up, a step becoming
    /// durable).
    fn next_deadline(&self) -> Option<Time> {
        let driver = &self.engine.state.driver;
        let sched = self.engine.sched.get();
        let (node, net) = (&self.engine.state.node, &self.net);
        let links = Links {
            links: &self.links,
            lora: &self.lora,
        };
        let stream_tries = sched.next_try(|peer, len| {
            path_now(node, links, net, peer, len).filter(|l| links.links[*l].is_stream())
        });
        let datagram_tries = sched.next_try_capped(1, |peer, len| {
            path_now(node, links, net, peer, len).filter(|l| {
                let link = &links.links[*l];
                !link.is_stream() && net.free(&link.id().iface)
            })
        });
        [
            driver.timers.iter().map(|(at, _)| *at).min(),
            Some(driver.next_sweep),
            self.next_pull_deadline(),
            self.next_enroll_deadline(),
            self.waiters.iter().map(|(at, ..)| *at).min(),
            stream_tries,
            datagram_tries,
            sched.next_expiry(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Monotonic deadline by which `enroll_open` can close after all usable
    /// invitations expire (avoiding up to `sweep_s` lag).
    fn next_enroll_deadline(&self) -> Option<Time> {
        if !self.enroll_open.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let wall_s = (crate::clock::wall_us() / SEC) as i64;
        let until_s = self
            .usable_invites(wall_s)
            .map(enroll::invite_deadline)
            .max()?;
        let wait_s = (until_s - wall_s).max(1) as u64;
        Some(now_us() + wait_s * SEC)
    }

    /// Announce `bytes` from `origin`, expiring at `expires`, for stream
    /// neighbor `peer`: it replaces the unsent one in their slot
    /// (spec/net.md, Routing, Carriage), and goes in `send_announces`.
    fn announce_to(&mut self, peer: NodeId, origin: NodeId, bytes: Vec<u8>, expires: Time) {
        self.announce_slots.entry((peer, origin)).or_default().next = Some((bytes, expires));
    }

    /// Send each slot's unsent announce whose previous one was answered,
    /// over the neighbor's cheapest stream link up, with its age current.
    /// One whose neighbor has no stream link up, or that expired, is
    /// dropped: announces aren't custody.
    fn send_announces(&mut self, now: Time) {
        let mut out = Vec::new();
        {
            let node = &self.engine.state.node;
            let links = Links {
                links: &self.links,
                lora: &self.lora,
            };
            let net = &self.net;
            for ((peer, origin), slot) in &mut self.announce_slots {
                if slot.busy {
                    continue;
                }
                let Some((bytes, expires)) = slot.next.take() else {
                    continue;
                };
                if expires <= now {
                    continue;
                }
                let link = node
                    .paths_in_order(*peer)
                    .into_iter()
                    .filter_map(|p| links.at(p))
                    .find(|l| {
                        let l = *l;
                        links.links[l].is_stream()
                            && net.is_up(l)
                            && links.links[l].takes(bytes.len())
                    });
                let Some(link) = link else {
                    continue;
                };
                let Ok(aged) = ls::driver::aged(&bytes, expires, now) else {
                    continue;
                };
                slot.busy = true;
                out.push((link, *peer, *origin, aged));
            }
        }
        self.announce_slots
            .retain(|_, s| s.busy || s.next.is_some());
        for (link, peer, origin, bytes) in out {
            *self
                .stats
                .attempts
                .entry(format!("link:{}/announce", self.links[link].name))
                .or_default() += 1;
            self.net.send_announce(link, peer, origin, bytes);
        }
    }

    /// Carry out the held effects whose steps are durable ([`Engine::released`]).
    fn release(&mut self) -> Result<()> {
        let mut first = true;
        for h in self.engine.released() {
            if !first {
                failpoint::hit("release_mid");
            }
            first = false;
            match h {
                Held::Hop(reply, rep) => {
                    let _ = reply.send(rep);
                }
                Held::Datagram(core, reply_to, outcome, verify) => {
                    self.net.reply(core, reply_to, outcome, verify)
                }
                Held::DatagramVerified(core, transfer, peer, live) => {
                    self.net.verified_broadcast(core, transfer, peer, live)
                }
                Held::Bind(core, b) => {
                    let allow_hasten = !self.engine.state.node.is_relay_upstream(b.node);
                    let prev_radio = self.net.radio_state_seq();
                    self.net.bind(core, b, allow_hasten);
                    if self.net.radio_state_seq() != prev_radio {
                        self.bump_status();
                    }
                }
                Held::Hello(core, generation, bytes, expires) => {
                    self.net.hello(core, generation, bytes, expires)
                }
                Held::Broadcast(core, bytes, expires) => self.net.broadcast(core, bytes, expires),
                Held::Announce(peer, origin, bytes, expires) => {
                    self.announce_to(peer, origin, bytes, expires)
                }
                Held::App(reply, resp) => {
                    let _ = reply.send(resp);
                }
                Held::Enroll(reply, resp) => {
                    let _ = reply.send(resp);
                }
                Held::Wake => self.wake = true,
                Held::Failpoint(point, kind) => failpoint::hit_kind(point, kind),
            }
        }
        Ok(())
    }

    /// Fail entries whose message expired (the core learns their branch
    /// missed them), in a step of their own, so that starting attempts
    /// (which fails expired entries first) never yields an outcome
    /// outside a step.
    fn expire_due(&mut self, now: Time) -> Result<()> {
        if !self.engine.sched.get().has_expired(now) {
            return Ok(());
        }
        self.engine.sched.edit().expire(now);
        let failed = self.take_outcomes();
        self.step(None, |n, env| {
            for o in &failed {
                resolve(n, env, o)?;
            }
            Ok(())
        })
    }

    /// The scheduler has room again for neighbors it refused admissions
    /// to: the core tries again, each neighbor in its own step. Data
    /// refused there left the branch behind (an explicit branch failure,
    /// a refused replay): [`NetNode::room`] resends it. Groups
    /// whose join was refused over the control cap rejoin (only those:
    /// rejoining every group would let the first one take the freed slot
    /// again each time). A neighbor no link reaches is skipped: a link
    /// coming up does both.
    fn reconsider(&mut self) -> Result<()> {
        for (p, quota) in self.engine.take_rooms() {
            let joins = match quota {
                Quota::ControlGroups => self.engine.take_refused_joins(p),
                Quota::DataBytes => BTreeSet::new(),
            };
            let peer = NodeId(p.0);
            if !self.engine.state.node.reachable(peer) {
                continue;
            }
            log!("neighbor {p}: room for {quota:?} again");
            self.step(None, |n, env| match quota {
                Quota::DataBytes => n.room(env, peer),
                Quota::ControlGroups => {
                    for tag in joins {
                        n.rejoin(env, tag)?;
                    }
                    Ok(())
                }
            })?;
        }
        Ok(())
    }

    /// Start the attempts the scheduler has due at `now` (see `link_sched`
    /// for the order), each over the neighbor's cheapest link that is up
    /// now and takes it ([`link_now`]), per interface:
    ///
    /// - stream links: every neighbor's due attempts, as many in flight
    ///   per neighbor as the scheduler allows;
    /// - each datagram interface: one transfer at a time, while the
    ///   transport has it free ([`Transport::free`]): the first due
    ///   attempt among the neighbors it is the link for, with the same
    ///   message to the others it is due for (`poll_one_with_peers`).
    ///
    /// A neighbor with no such link up keeps its entries queued. What
    /// expired by `now` was failed before ([`Daemon::expire_due`]).
    fn dispatch(&mut self, now: Time) -> Result<()> {
        let started = {
            let (node, net) = (&self.engine.state.node, &self.net);
            let links = Links {
                links: &self.links,
                lora: &self.lora,
            };
            let sched = self.engine.sched.outside_step()?;
            let started = sched.poll_transmit(now, |peer, len| {
                path_now(node, links, net, peer, len).filter(|l| links.links[*l].is_stream())
            });
            Self::started_cleanly(sched)?;
            started
        };
        for t in started {
            let a = self.attempt(t, now)?;
            self.net.send(vec![a]);
        }
        for iface in self.datagram_interfaces() {
            while self.net.free(&iface) {
                let polled = {
                    let (node, net) = (&self.engine.state.node, &self.net);
                    let links = Links {
                        links: &self.links,
                        lora: &self.lora,
                    };
                    let sched = self.engine.sched.outside_step()?;
                    let polled = sched.poll_one_with_peers_capped(now, 1, |peer, len| {
                        path_now(node, links, net, peer, len)
                            .filter(|l| links.links[*l].id().iface == iface)
                    });
                    Self::started_cleanly(sched)?;
                    polled
                };
                let Some((first, others)) = polled else {
                    break;
                };
                let transfer = std::iter::once(first)
                    .chain(others)
                    .map(|t| self.attempt(t, now))
                    .collect::<Result<Vec<_>>>()?;
                self.net.send(transfer);
            }
            // Peers with pending custody work and no live path up: down
            // radio bindings for them are probed with exponential backoff.
            let owed: BTreeSet<PeerId> = {
                let (node, net) = (&self.engine.state.node, &self.net);
                let links = Links {
                    links: &self.links,
                    lora: &self.lora,
                };
                self.engine
                    .sched
                    .get()
                    .entries()
                    .filter(|e| {
                        e.state == ls::State::Pending
                            && path_now(node, links, net, &e.peer, e.bytes.len()).is_none()
                    })
                    .map(|e| e.peer)
                    .collect()
            };
            self.net.set_owed(&iface, owed);
        }
        Ok(())
    }

    /// Starting attempts (outside a step) changed no entry: what expired
    /// was failed before, in a step ([`Daemon::expire_due`]).
    fn started_cleanly(sched: &mut Scheduler<PeerId>) -> Result<()> {
        ensure!(
            sched.take_events().is_empty(),
            "starting attempts changed entries outside a step"
        );
        Ok(())
    }

    /// The interfaces with datagram links, each once.
    fn datagram_interfaces(&self) -> Vec<InterfaceId> {
        let set: BTreeSet<&InterfaceId> = self
            .links
            .iter()
            .filter(|l| !l.is_stream())
            .map(|l| &l.id().iface)
            .collect();
        set.into_iter().cloned().collect()
    }

    /// The scheduler's started attempt `t`, as it leaves at `now` over
    /// the link it names, with its age current, and counted.
    fn attempt(&mut self, t: ls::Transmit<usize, PeerId>, now: Time) -> Result<Attempt> {
        let m = NetMessage::decode(&t.bytes, &crate::crypto::Ed25519)
            .map_err(|e| anyhow!("queued message: {e}"))?;
        let e = self
            .engine
            .sched
            .get()
            .entry(t.entry)
            .ok_or_else(|| anyhow!("attempt {:?} for no entry", t.attempt))?;
        let kind = e.kind;
        // It leaves now: its age counts the time it waited here.
        let bytes = ls::driver::aged(&t.bytes, t.expires, now)?;
        let mut t = t;
        t.bytes = bytes.into();
        *self
            .stats
            .attempts
            .entry(failpoint::kind_name(m.kind).into())
            .or_default() += 1;
        *self
            .stats
            .attempts
            .entry(format!("class:{}", class_name(kind.class())))
            .or_default() += 1;
        *self
            .stats
            .attempts
            .entry(format!(
                "link:{}/{}",
                self.links[t.link].name,
                failpoint::kind_name(m.kind)
            ))
            .or_default() += 1;
        Ok(Attempt {
            transmit: t,
            msg_id: m.id.0,
        })
    }

    /// One event from the loop's channel. While too many steps are
    /// pending, new inputs (hop requests, application requests,
    /// enrollments) are set aside until the store catches up; the store's
    /// reports, attempts coming back and the transport's own events go on.
    fn on_event(&mut self, ev: Event<T::Event>) -> Result<()> {
        if let Event::Store(n) = ev {
            match n {
                sink::Notice::Durable(seq) => self.engine.durable_to(seq),
                sink::Notice::Failed(why) => {
                    self.engine.state.failed(&why);
                    bail!("commit failed (crash-only: restart to recover): {why}");
                }
            }
            while !self.engine.pressured()
                && let Some(ev) = self.deferred.pop_front()
            {
                self.handle(ev)?;
            }
            return Ok(());
        }
        let input = matches!(
            ev,
            Event::Ingress { .. }
                | Event::App(..)
                | Event::Enroll { .. }
                | Event::AdminInvite { .. }
        );
        #[cfg(feature = "push")]
        let input = input || matches!(ev, Event::PushReq { .. });
        if input && (self.engine.pressured() || !self.deferred.is_empty()) {
            self.pipeline.deferred += 1;
            self.deferred.push_back(ev);
            return Ok(());
        }
        self.handle(ev)
    }

    /// The loop woke for its next deadline `late` past it
    /// ([`Daemon::next_deadline`]).
    fn note_lag(&mut self, late: Duration) {
        let us = late.as_micros() as u64;
        let p = &mut self.pipeline;
        p.loop_lag[crate::store::bucket(&crate::store::COMMIT_BUCKETS_MS, us.div_ceil(1000))] += 1;
        p.loop_lag_max_micros = p.loop_lag_max_micros.max(us);
    }

    fn handle(&mut self, ev: Event<T::Event>) -> Result<()> {
        match ev {
            Event::Store(_) => unreachable!("handled in on_event"),
            Event::Ingress { link, req, reply } => self.on_ingress(link, req, reply),
            Event::Transport(ev) => {
                let prev_radio = self.net.radio_state_seq();
                let link_idx = &self.link_idx;
                let changes = self.net.on_event(ev, &|id| link_idx.get(id).copied());
                for c in changes {
                    self.on_change(c)?;
                }
                if self.net.radio_state_seq() != prev_radio {
                    self.bump_status();
                }
                Ok(())
            }
            Event::HopDone(h) => self.on_hop_done(h),
            Event::AnnounceDone { peer, origin } => {
                if let Some(slot) = self.announce_slots.get_mut(&(peer, origin)) {
                    slot.busy = false;
                }
                Ok(())
            }
            Event::Enroll {
                client_pub,
                req,
                reply,
            } => {
                // An enrollment problem is the client's answer, never a
                // reason for the daemon to stop.
                let resp = self.on_enroll(client_pub, req).unwrap_or_else(|e| {
                    log!("enrollment failed: {e:#}");
                    EnrollResponse::Refused("enrollment failed".into())
                });
                self.engine.hold(Held::Enroll(reply, resp));
                Ok(())
            }
            Event::Enrolled {
                token,
                result,
                reply,
            } => {
                let resp = match self.on_enrolled(token, result) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Err(format!("{e:#}")),
                };
                self.engine.hold(Held::App(reply, resp));
                Ok(())
            }
            Event::AdminInvite {
                requester,
                admitted,
                req,
                reply,
            } => {
                if reply.is_closed() {
                    return Ok(());
                }
                let resp = self.on_admin_invite(requester, &admitted, req);
                let _ = reply.send(resp);
                Ok(())
            }
            #[cfg(feature = "push")]
            Event::PushReq {
                requester,
                admitted,
                req,
                reply,
            } => {
                if reply.is_closed() {
                    return Ok(());
                }
                let resp = self.on_push_req(requester, &admitted, req);
                let _ = reply.send(resp);
                Ok(())
            }
            #[cfg(feature = "push")]
            Event::PushResult {
                node,
                url,
                auth_token,
                outcome,
            } => {
                let remove_db = self
                    .push
                    .as_mut()
                    .is_some_and(|p| p.on_result(node, &url, &auth_token, outcome));
                if remove_db {
                    self.write_rows(Box::new(move |t| {
                        t.delete_push_endpoint_if_matches(&node, &url, &auth_token)?;
                        Ok(())
                    }))?;
                }
                Ok(())
            }
            Event::App(app, req, reply) => self.on_app(app, req, reply),
            Event::Mailbox(a) => self.on_mailbox_answer(a),
            #[cfg(feature = "blobs")]
            Event::BlobAuth {
                tag,
                cap,
                right,
                reply,
            } => {
                let node = &self.engine.state.node;
                let admin = NodeId(identity::node_id_of(&cap.admin_pub));
                let verdict = if !self.serves(tag) {
                    crate::blob::BlobAuthResult::NotServed
                } else if node.is_revoked(tag, &cap, right)
                    || node.net_revoked.contains_key(&cap.node)
                    || node.net_revoked.contains_key(&admin)
                {
                    crate::blob::BlobAuthResult::Revoked
                } else {
                    crate::blob::BlobAuthResult::Allowed
                };
                let _ = reply.send(verdict);
                Ok(())
            }
            // The store failing is fatal, as everywhere; only a request the
            // node can't take is the application's answer.
            Event::SetRadio(l, reply) => {
                let media = self.engine.sync(|s| s.media())?;
                let r = self.set_radio(&l, &media);
                self.answer_app(r, reply)
            }
            Event::AddRadio(l, reply) => {
                let media = self.engine.sync(|s| s.media())?;
                let r = self.add_radio(l, &media);
                let _ = reply.send(r.map_err(|e| format!("{e:#}")));
                Ok(())
            }
            Event::RemoveRadio(iface, reply) => {
                let now = now_us();
                let owed = self.engine.sync(move |s| s.outstanding(now))?;
                match self.removal(&iface, &owed) {
                    Ok(core) => {
                        let _ = reply.send(Ok(()));
                        self.remove_radio(core)
                    }
                    Err(e) => {
                        let _ = reply.send(Err(format!("{e:#}")));
                        Ok(())
                    }
                }
            }
            Event::AttachRadio(iface, reply) => {
                let r = links::datagram_core(&self.lora, &iface)
                    .ok_or_else(|| anyhow!("this node has no LoRa interface {iface}"))
                    .and_then(|core| self.net.attach_radio(core));
                let _ = reply.send(r.map_err(|e| format!("{e:#}")));
                Ok(())
            }
            Event::NetworkChanged(reply) => {
                let r = self.on_network_changed();
                let _ = reply.send(r.map_err(|e| format!("{e:#}")));
                Ok(())
            }
            Event::SetQuicSuspended(suspended, reply) => {
                let r = self.on_set_quic_suspended(suspended);
                let _ = reply.send(r.map_err(|e| format!("{e:#}")));
                Ok(())
            }
        }
    }

    /// Answer the application's request on `reply` with `r`: an error is
    /// its answer, and changed nothing; the changes made are applied once
    /// it is answered.
    fn answer_app(&mut self, r: Result<Vec<LinkChange>>, reply: Reply<()>) -> Result<()> {
        match r {
            Ok(changes) => {
                let _ = reply.send(Ok(()));
                for c in changes {
                    self.on_change(c)?;
                }
                Ok(())
            }
            Err(e) => {
                let _ = reply.send(Err(format!("{e:#}")));
                Ok(())
            }
        }
    }

    /// Addresses currently held by other local LoRa interfaces on `medium`
    /// (excluding `exclude_core`, if any).
    fn used_addrs_on_medium(
        &self,
        medium: &str,
        exclude_core: Option<usize>,
    ) -> Vec<mesh_link::Addr> {
        self.lora
            .iter()
            .filter(|(c, _)| Some(**c) != exclude_core)
            .filter_map(|(_, lora)| match self.cfg.interface(&lora.id) {
                Some(crate::config::Interface::Lora(l)) if l.medium == medium => {
                    Some(lora.settings.addr)
                }
                _ => None,
            })
            .collect()
    }

    /// The configuration with LoRa interface line `l` in place of the one
    /// of its name (`replace`), or added, checked as the configuration
    /// file is ([`NodeConfig::parse`]), and its settings resolved with
    /// `media` held (the address check across interfaces among them).
    fn with_radio(
        &self,
        l: &crate::config::LoraInterface,
        media: &[crate::invite::Medium],
        replace_core: Option<usize>,
    ) -> Result<(NodeConfig, crate::config::LoraSettings)> {
        let mut cfg = self.cfg.clone();
        let line = crate::config::Interface::Lora(l.clone());
        if replace_core.is_some() {
            for i in &mut cfg.interfaces {
                if *i.id() == l.id {
                    *i = line.clone();
                }
            }
        } else {
            cfg.interfaces.push(line);
        }
        NodeConfig::parse(&cfg.render())?;
        let k = cfg
            .lora_interfaces()
            .position(|m| m.id == l.id)
            .expect("the line is in it");
        let mut s = cfg.resolve_lora(media)?.swap_remove(k);
        let used = self.used_addrs_on_medium(&l.medium, replace_core);
        match l.addr {
            Some(a) => {
                ensure!(
                    !used.contains(&a),
                    "interface {} shares address {a} on medium {} with another interface",
                    l.id,
                    l.medium
                );
            }
            None => {
                // Keep the active ephemeral address across same-medium settings
                // changes so `same_link` can resume when only txp/off/cost
                // changed; a fresh start will draw a new random address.
                let keep_prev = replace_core.and_then(|core| {
                    let Some(crate::config::Interface::Lora(was)) = self.cfg.interface(&l.id)
                    else {
                        return None;
                    };
                    (was.addr.is_none() && was.medium == l.medium)
                        .then(|| self.lora[&core].settings.addr)
                        .filter(|a| !used.contains(a))
                });
                s.addr = match keep_prev {
                    Some(prev) => prev,
                    None => crate::config::random_free_addr(&used)?,
                };
            }
        }
        Ok((cfg, s))
    }

    /// Add `lora app` interface `l` with `media` held (spec/app.md §8,
    /// Adding and removing): checked as its line would be in the
    /// configuration, given the next core link number, and opening its
    /// device (it waits for a stream) unless it is off. An error changes
    /// nothing.
    fn add_radio(
        &mut self,
        l: crate::config::LoraInterface,
        media: &[crate::invite::Medium],
    ) -> Result<()> {
        ensure!(
            matches!(l.device, crate::config::LoraDevice::App(_)),
            "interface {}: only `lora app` interfaces are added while the node runs",
            l.id
        );
        ensure!(
            self.cfg.interface(&l.id).is_none(),
            "this node already has an interface {}",
            l.id
        );
        let (cfg, settings) = self.with_radio(&l, media, None)?;
        let core = self.numbers.take();
        self.net.add_radio(&l, &settings, core, &cfg)?;
        log!("interface {}: added at core link {core}", l.id);
        self.cfg = cfg;
        self.lora.insert(
            core,
            links::Lora {
                id: l.id.clone(),
                settings,
            },
        );
        self.bump_status();
        Ok(())
    }

    /// Whether `lora app` interface `iface` may be removed, given `owed`,
    /// the work still owed per neighbor (`Store::outstanding`): not while
    /// it alone reaches a neighbor something is owed to, which would
    /// orphan that work (spec/app.md §8, Adding and removing; the next
    /// start would refuse it, `links::load_links`). Its core link.
    fn removal(&self, iface: &InterfaceId, owed: &BTreeMap<PeerId, (u64, i64)>) -> Result<usize> {
        let core = links::datagram_core(&self.lora, iface)
            .ok_or_else(|| anyhow!("this node has no LoRa interface {iface}"))?;
        ensure!(
            matches!(
                self.cfg.interface(iface),
                Some(crate::config::Interface::Lora(l))
                    if matches!(l.device, crate::config::LoraDevice::App(_))
            ),
            "interface {iface}: only `lora app` interfaces are removed while the node runs"
        );
        let stranded: Vec<String> = owed
            .iter()
            .filter(|(p, _)| {
                let over = |on: bool| {
                    self.links
                        .iter()
                        .any(|l| l.peer() == p.0 && self.live(l) && (l.id().iface == *iface) == on)
                };
                over(true) && !over(false)
            })
            .map(|(p, (n, _))| format!("{p} ({n} pending transmissions)"))
            .collect();
        ensure!(
            stranded.is_empty(),
            "messages are owed to {}, reachable only over interface {iface}: turn it off \
             instead, or wait until they are delivered or expire",
            stranded.join(", ")
        );
        Ok(core)
    }

    /// Remove LoRa interface `core`, allowed ([`Daemon::removal`]): it
    /// stops as for a lost device and is dropped, which ends its stream.
    /// Its neighbors are forgotten: their stored records go, so that the
    /// next start doesn't refuse them as an interface it lacks, and a
    /// neighbor no other link reaches is gone, its branches dropped and
    /// which capabilities it was sent forgotten, as at a start. Its links
    /// stay, dead ([`Daemon::live`]). The node's latest boot epoch stays
    /// stored, so the same name added again starts past it.
    fn remove_radio(&mut self, core: usize) -> Result<()> {
        let iface = self.lora[&core].id.clone();
        let link_idx = &self.link_idx;
        let changes = self.net.remove_radio(core, &|id| link_idx.get(id).copied());
        for c in changes {
            self.on_change(c)?;
        }
        self.lora.remove(&core);
        self.cfg.interfaces.retain(|i| *i.id() != iface);
        let gone: BTreeSet<NodeId> = self
            .links
            .iter()
            .filter(|l| l.id().iface == iface)
            .map(|l| NodeId(l.peer()))
            .collect();
        self.link_idx.retain(|id, _| id.iface != iface);
        let forget = iface.clone();
        self.engine
            .sync(move |s| s.step(|t| t.remove_peers_on(&forget)))?;
        let gone: Vec<NodeId> = gone
            .into_iter()
            .filter(|p| !self.is_neighbor(p.0))
            .collect();
        self.step(None, |n, env| {
            for peer in gone {
                n.drop_branches(env, peer)?;
                n.forget_caps(peer);
            }
            Ok(())
        })?;
        log!("interface {iface}: removed, with its neighbors");
        self.bump_status();
        Ok(())
    }

    /// Set the LoRa interface `l` names to that line (spec/app.md §8,
    /// Changing its settings): checked as its line would be in the
    /// configuration, resolved against the media held, as at start, and
    /// checked by its link, then applied to the interface. Its links take
    /// the new cost, which counts from when each comes up again. What
    /// stopping the interface changed comes back; an error changes
    /// nothing.
    fn set_radio(
        &mut self,
        l: &crate::config::LoraInterface,
        media: &[crate::invite::Medium],
    ) -> Result<Vec<LinkChange>> {
        let core = links::datagram_core(&self.lora, &l.id)
            .ok_or_else(|| anyhow!("this node has no LoRa interface {}", l.id))?;
        let Some(crate::config::Interface::Lora(was)) = self.cfg.interface(&l.id) else {
            unreachable!("a LoRa interface the node runs is in its configuration");
        };
        ensure!(
            was.device == l.device,
            "interface {}: its device is {}, not {}",
            l.id,
            was.device,
            l.device
        );
        // Every interface resolved, for the address check across them;
        // only this one's settings change.
        let (cfg, s) = self.with_radio(l, media, Some(core))?;
        let link_idx = &self.link_idx;
        let changes = self
            .net
            .set_radio(core, l, &s, &|id| link_idx.get(id).copied())?;
        self.cfg = cfg;
        self.lora.get_mut(&core).expect("a radio").settings = s.clone();
        for link in self.links.iter_mut().filter(|k| k.id().iface == l.id) {
            link.cost = s.cost;
        }
        self.bump_status();
        Ok(changes)
    }

    /// What the transport reported.
    fn on_change(&mut self, c: LinkChange) -> Result<()> {
        match c {
            LinkChange::Up(link) => {
                self.on_link_up(link)?;
                self.choose_gateways()
            }
            LinkChange::Down(link) => {
                #[cfg(feature = "blobs")]
                if let Some(l) = self.links.get(link)
                    && l.is_stream()
                {
                    self.blobs.evict_peer(NodeId(l.peer()));
                }
                self.on_link_down(link, false, false)?;
                self.choose_gateways()
            }
            LinkChange::DialFailed(link, failure) => self.gateway_failed(link, failure),
            LinkChange::GatewayAdmitted {
                attempt,
                origin,
                addr,
            } => self.on_gateway_admitted(attempt, origin, addr),
            LinkChange::GatewayFailed {
                attempt,
                origin,
                failure,
            } => self.candidate_gateway_failed(attempt, origin, failure),
            LinkChange::Inbound(id) => self.on_inbound(id),
            LinkChange::Delivered {
                core,
                transfer,
                from,
                reply_to,
                msg,
                signal,
            } => self.on_datagram(
                core,
                transfer,
                from.map(|p| NodeId(p.0)),
                reply_to,
                msg,
                signal,
            ),
            LinkChange::Bound {
                core,
                addr,
                peer,
                restarted,
            } => self.on_bound(core, addr, peer, restarted),
            LinkChange::HelloHeard { peer, digest } => {
                let peer = NodeId(peer.0);
                self.step(None, |n, env| {
                    if digest != n.net_revocation_digest() {
                        n.send_net_revocations(env, peer)?;
                    }
                    n.neighbor_heard(env, peer)
                })
            }
            LinkChange::Restarted { peer } => {
                let peer = NodeId(peer.0);
                self.step(None, |n, env| n.neighbor_restarted(env, peer))
            }
            LinkChange::BindingUp { core, peer } => match self.radio_link(core, peer) {
                Some(link) if self.links[link].bound => self.on_link_up(link),
                _ => Ok(()),
            },
            LinkChange::BindingDown { core, peer } => match self.radio_link(core, peer) {
                Some(link) if self.links[link].bound => self.on_link_down(link, false, false),
                _ => Ok(()),
            },
            LinkChange::Unbound {
                core,
                peer,
                stopped,
            } => match self.radio_link(core, peer) {
                Some(link) if self.links[link].bound => self.on_link_down(link, true, stopped),
                _ => Ok(()),
            },
            LinkChange::HelloWanted {
                core,
                generation,
                boot,
            } => self.on_hello_wanted(core, generation, boot),
            LinkChange::Opened { core, fresh: false } => {
                let link_idx = &self.link_idx;
                let changes = self
                    .net
                    .start_radio(core, None, &|id| link_idx.get(id).copied())?;
                for c in changes {
                    self.on_change(c)?;
                }
                self.bump_status();
                Ok(())
            }
            LinkChange::Opened { core, fresh: true } => {
                // Its next boot epoch, durable before it starts, and after
                // any epoch its last task took (`LinkChange::Epoch`).
                let iface = self.lora[&core].id.clone();
                let boot = self.engine.sync(move |s| next_boot(s, &iface))?;
                // Draw a fresh uniformly random ephemeral address when none is
                // explicitly configured, avoiding other local interfaces on the
                // same medium (spec/link.md, Conventions).
                let ephemeral_addr = match self.cfg.interface(&self.lora[&core].id) {
                    Some(crate::config::Interface::Lora(l)) if l.addr.is_none() => {
                        let used = self.used_addrs_on_medium(&l.medium, Some(core));
                        let addr = crate::config::random_free_addr(&used)?;
                        self.lora.get_mut(&core).expect("a radio").settings.addr = addr;
                        Some(addr)
                    }
                    _ => None,
                };
                let link_idx = &self.link_idx;
                let changes = self
                    .net
                    .start_radio(core, Some((boot, ephemeral_addr)), &|id| {
                        link_idx.get(id).copied()
                    })?;
                for c in changes {
                    self.on_change(c)?;
                }
                self.bump_status();
                Ok(())
            }
            LinkChange::Epoch { core, boot } => {
                let k = boot_key(&self.lora[&core].id);
                self.write_rows(Box::new(move |t| t.put(&k, &boot.to_be_bytes())))?;
                self.bump_status();
                Ok(())
            }
            LinkChange::Hop(h) => self.on_hop_done(h),
            LinkChange::Failed(why) => bail!("{why}"),
        }
    }

    /// The link to `peer` on the LoRa interface whose core link is `core`.
    fn radio_link(&self, core: usize, peer: PeerId) -> Option<usize> {
        let iface = &self.lora.get(&core)?.id;
        self.link_idx
            .get(&LinkId::new(iface.clone(), peer))
            .copied()
    }

    /// Neighbor `peer` is bound at `addr` on the LoRa interface of core
    /// link `core` (its LinkHello, spec/net.md): its link there is a path
    /// at that address, and comes up as a QUIC link does, its digest
    /// compared. Reported only when the binding changed (spec/net.md,
    /// LinkHello, "Link-up"), so this runs once per binding, not per
    /// hello. A neighbor first bound here is stored, as one that dials
    /// us is ([`Daemon::on_inbound`]), so that what is owed to it and its
    /// branches survive a restart.
    fn on_bound(
        &mut self,
        core: usize,
        addr: mesh_core::Addr,
        peer: PeerId,
        restarted: bool,
    ) -> Result<()> {
        let link = match self.radio_link(core, peer) {
            Some(link) => link,
            None => {
                let iface = self.lora[&core].id.clone();
                let id = LinkId::new(iface.clone(), peer);
                // Unlike a QUIC neighbor's (its id), named for the
                // interface too: one neighbor may be on both.
                let name = format!("{iface}-{}", crate::config::hex(&peer.0));
                let row = crate::store::PeerRow {
                    link: id.clone(),
                    name: name.clone(),
                    addr: None,
                    dial: false,
                    inviter: false,
                };
                self.engine.sync(move |s| s.step(|t| t.add_peer(&row)))?;
                let idx = self.links.len();
                let cost = links::iface_cost(&self.cfg, &self.lora, &iface);
                self.add_link(idx, Link::radio(id, name, cost))?;
                idx
            }
        };
        let l = &self.links[link];
        if l.bound && l.path.1 != addr {
            // Its path moves to the address it is bound at now.
            let (peer, path) = (NodeId(peer.0), l.path);
            self.step(None, |n, env| n.path_forget(env, peer, path))?;
        }
        let l = &mut self.links[link];
        l.path.1 = addr;
        l.bound = true;
        // At a new boot epoch it restarted: its offers go first, before
        // its link up makes them count (spec/net.md, Routing, A restarted
        // neighbor). A first binding, or one after silence, keeps them: a
        // neighbor also reached over QUIC already sent its table there.
        let node = NodeId(peer.0);
        if restarted {
            self.step(None, |n, env| n.neighbor_restarted(env, node))?;
        }
        // It gets this node's own announce behind this node's next hello
        // (spec/net.md, Routing, Link-up; `Daemon::on_hello_wanted`).
        self.on_link_up(link)
    }

    /// This node's LinkHello is due on the LoRa interface of core link
    /// `core`, at boot epoch `boot`: built in a step (it takes a message
    /// id), and handed over once that step is durable, so that no restart
    /// reuses its id; its own announce follows it.
    fn on_hello_wanted(&mut self, core: usize, generation: u64, boot: u16) -> Result<()> {
        // An interface removed since asked for none.
        let Some(l) = self.lora.get(&core) else {
            return Ok(());
        };
        let addr = l.settings.addr;
        let Some(chain) = self
            .network
            .read()
            .expect("network lock")
            .as_ref()
            .map(|n| n.chain.clone())
        else {
            // A LoRa interface needs the medium's key, which comes with a
            // network (`NodeConfig::resolve_lora`).
            bail!(
                "interface {}: a LinkHello is due, but this node is in no network",
                l.id
            );
        };
        let (bytes, fx) = self.run_core(|n, env| n.link_hello(env, addr, boot, &chain))?;
        self.commit_step(fx, None)?;
        *self.stats.attempts.entry("linkhello".into()).or_default() += 1;
        let expires = now_us() + u64::from(mesh_core::node::HOP_LOCAL_LIFETIME_S) * SEC;
        self.engine
            .hold(Held::Hello(core, generation, bytes, expires));
        // This node's own announce right behind it (spec/net.md, Routing,
        // Link-up): held after the hello, so the link sends it next, and a
        // neighbor that binds this node on the hello takes it.
        self.step(None, |n, env| n.after_hello(env, core))
    }

    /// `link` came up.
    fn on_link_up(&mut self, link: usize) -> Result<()> {
        self.store_link_row(link)?;
        let ms = self.since_start_ms();
        self.readiness.first_link_ms.get_or_insert(ms);
        let p = self
            .readiness
            .peers
            .entry(self.links[link].name.clone())
            .or_default();
        p.connects += 1;
        p.last_up_ms = Some(ms);
        // Backoff accumulated while the neighbor was away (or on a worse
        // link) is moot now: what was queued for it (a revocation, say)
        // goes first. Committed with the step below.
        let peer = NodeId(self.links[link].peer());
        self.engine
            .sched
            .edit()
            .retry_peer_now(&PeerId(peer.0), now_us());
        let (path, cost) = (self.links[link].path, self.links[link].cost);
        let stream = self.links[link].is_stream();
        if stream {
            self.gateway_skip.remove(&peer);
        }
        let was = self.engine.state.node.reachable(peer);
        // The path first (what is queued for the neighbor goes out over
        // this link from now on if it is the cheapest), then the routes it
        // gives (a stream link gets this node's table, at every
        // connection: spec/net.md, Routing, Link-up), then what a neighbor
        // coming back is owed.
        self.step(None, |n, env| {
            n.path_up(env, peer, path, cost)?;
            n.neighbor_changed(env, peer)?;
            if stream {
                n.stream_link_up(env, peer)?;
            }
            Ok(())
        })?;
        // Network revocations first, when the neighbor's digest differs
        // from ours (spec/net.md, Connection): it sends us its records too.
        let digest = self.net.peer_digest(link);
        self.step(None, |n, env| {
            if digest.is_some_and(|d| d != n.net_revocation_digest()) {
                n.send_net_revocations(env, peer)?;
            }
            if !was {
                n.rejoin_over(env, peer)?;
            }
            n.neighbor_heard(env, peer)?;
            Ok(())
        })?;
        // A link this node dials: its uplink returned, so it pulls from
        // its groups' mailboxes (spec/mailbox.md §6).
        if self.links[link].dial {
            self.pull_all()?;
        }
        self.bump_status();
        Ok(())
    }

    /// `link` went down. `unbound`: a datagram link whose neighbor lost
    /// its last binding there (a revocation, silence, or its interface
    /// stopped), whose path goes with it; otherwise its path stays, down (a
    /// QUIC link, or a radio neighbor given up on as silent, spec/net.md,
    /// LinkHello, "Liveness"). `stopped`: unbound because its interface
    /// stopped, which ends none of the neighbor's branches (spec/net.md,
    /// Neighbors and links).
    fn on_link_down(&mut self, link: usize, unbound: bool, stopped: bool) -> Result<()> {
        let peer = NodeId(self.links[link].peer());
        let path = self.links[link].path;
        let stream = self.links[link].is_stream();
        if self.links[link].dial
            && !self
                .links
                .iter()
                .enumerate()
                .any(|(i, l)| i != link && l.dial && self.net.is_up(i))
        {
            self.mark_pull_pending_all();
        }
        if !stream && !unbound {
            // A radio binding gone down only stops sending (spec/net.md,
            // Neighbors and links): the neighbor is still bound, so its
            // branches stay (routes through it go while no link to it is
            // up, below), and what is owed to it waits for the binding to
            // come up again, or goes over
            // another path up at once (a give-up's backoff is moot there:
            // no retries at a dead radio neighbor). The retry is committed
            // with the step.
            let other_up = self
                .engine
                .state
                .node
                .paths
                .get(&peer)
                .is_some_and(|ps| ps.iter().any(|(p, s)| *p != path && s.up));
            if other_up {
                self.engine
                    .sched
                    .edit()
                    .retry_peer_now(&PeerId(peer.0), now_us());
            }
            // No route goes through it while no link to it is up
            // (spec/net.md, Routing, Metric).
            self.step(None, |n, env| {
                n.path_down(env, peer, path)?;
                n.neighbor_changed(env, peer)
            })?;
            self.bump_status();
            return Ok(());
        }
        // What is queued for the neighbor goes out over another path to
        // it, if it has one up; else it waits. A stream link that closes
        // with no other link to the neighbor up may mean it restarted: its
        // offers go (spec/net.md, Routing, A restarted neighbor).
        self.step(None, |n, env| {
            if unbound {
                n.path_forget(env, peer, path)?;
            } else {
                n.path_down(env, peer, path)?;
            }
            n.neighbor_changed(env, peer)?;
            if stream && !n.reachable(peer) {
                n.neighbor_restarted(env, peer)?;
            }
            Ok(())
        })?;
        if unbound {
            self.links[link].bound = false;
        }
        if !stream && self.engine.state.node.reachable(peer) {
            // Unbound on the radio: what is queued for the neighbor goes
            // over another path up at once. Committed with the step below.
            self.engine
                .sched
                .edit()
                .retry_peer_now(&PeerId(peer.0), now_us());
        }
        // Branches go only when no link reaches the neighbor any more
        // (spec/net.md, Neighbors and links).
        let drop = !stopped && !self.reaches(peer);
        self.step(None, |n, env| {
            if drop {
                n.drop_branches(env, peer)?;
            }
            Ok(())
        })?;
        self.bump_status();
        Ok(())
    }

    /// Whether a link reaches `peer` (spec/net.md, Neighbors and links): a
    /// stream link that is up, or a datagram link at which it is bound, its
    /// binding up or down (a binding that is down only stops sending).
    fn reaches(&self, peer: NodeId) -> bool {
        self.links
            .iter()
            .enumerate()
            .any(|(i, l)| l.peer() == peer.0 && l.bound && (!l.is_stream() || self.net.is_up(i)))
    }

    /// A hop attempt came back: the scheduler settles the attempt (retry,
    /// accept, refuse, expire), and the core resolves its obligation from
    /// the outcome, in one step.
    fn on_hop_done(&mut self, h: HopDone) -> Result<()> {
        let HopDone {
            attempt,
            entry,
            link,
            peer,
            session,
            result,
        } = h;
        log!("hop {entry:?} on link {link} -> {result:?}");
        let heard = match &result {
            Ok(HopReply::Accepted { .. }) => "accepted".to_string(),
            Ok(rep @ HopReply::Rejected { code, .. }) => rep
                .refusal()
                .map_or_else(|| format!("unknown_reject_{code}"), |x| x.name().into()),
            Ok(rep @ HopReply::Busy { code, .. }) => rep
                .defer()
                .map_or_else(|| format!("unknown_busy_{code}"), |x| x.name().into()),
            Err(NoReply::Lost(_)) => "no_reply".to_string(),
        };
        *self.stats.received.entry(heard).or_default() += 1;
        let bytes = self
            .engine
            .sched
            .get()
            .entry(entry)
            .ok_or_else(|| anyhow!("hop reply for entry {entry:?}, which is gone"))?
            .bytes
            .clone();
        let now = now_us();
        let reply = match result {
            Ok(HopReply::Accepted { .. }) => {
                failpoint::hit_kind("sender_before_record", failpoint::kind_of(&bytes));
                ls::Reply::Accepted
            }
            Ok(rep @ HopReply::Rejected { code, .. }) => match rep.refusal() {
                Some(Refusal::UnknownCapRef) => {
                    self.engine.state.ensure_clean()?;
                    match self.engine.state.node.ref_rejected(
                        &crate::crypto::Ed25519,
                        NodeId(peer.0),
                        &bytes,
                    ) {
                        // The peer lacks the capability behind a reference:
                        // resend the same message with the full capability.
                        Some(full) => {
                            log!("hop {entry:?}: reference unknown, resending full capability");
                            let links = Links {
                                links: &self.links,
                                lora: &self.lora,
                            };
                            let fx = self.engine.retry_full(
                                &self.cfg.core,
                                links,
                                attempt,
                                &peer,
                                full,
                                now,
                            )?;
                            return self.commit_step(fx, None);
                        }
                        // Refused for good; the capabilities it forgot are
                        // committed in a step of their own first.
                        None => {
                            self.commit_step(Effects::default(), None)?;
                            ls::Reply::Rejected(Refusal::UnknownCapRef)
                        }
                    }
                }
                Some(x) => ls::Reply::Rejected(x),
                None => {
                    // A refusal this build doesn't know: a compatibility
                    // problem, not a delivery. Kept until it expires.
                    log!("hop {entry:?}: unknown refusal code; keeping it");
                    self.stats.incompatible_replies += 1;
                    ls::Reply::RejectedUnknown(code)
                }
            },
            Ok(rep @ HopReply::Busy { code, .. }) => match rep.defer() {
                Some(d) => ls::Reply::Busy(d),
                None => {
                    log!("hop {entry:?}: unknown busy code; keeping it");
                    self.stats.incompatible_replies += 1;
                    ls::Reply::BusyUnknown(code)
                }
            },
            Err(NoReply::Lost(e)) => {
                // Failed because its connection was replaced by a live
                // one: retried there now, without backoff.
                let replaced = self.net.superseded(link, session);
                log!("hop {entry:?} failed (connection replaced: {replaced}): {e}");
                ls::Reply::Lost {
                    connection_replaced: replaced,
                }
            }
        };
        if let Err(e) = self.engine.sched.complete(attempt, &peer, reply, now) {
            self.roll_back(false)?;
            return Err(e.into());
        }
        // From here the step has ended the attempt: it can only commit. Any
        // failure below, a failed commit included, is fatal (`Sched::
        // roll_back` refuses to undo it), and a restart offers the entry
        // again from its committed row.
        let mut outcomes = self.take_outcomes();
        // A deferral only retimes the entry: nothing for the core.
        outcomes.retain(|o| !matches!(o.verdict, ls::Verdict::Busy { .. }));
        if outcomes.is_empty() {
            return self.commit_sched();
        }
        let crash = (
            "hop_done_before_commit",
            "hop_done_after_commit",
            failpoint::kind_of(&bytes),
        );
        self.step(Some(crash), |n, env| {
            for o in &outcomes {
                resolve(n, env, o)?;
            }
            Ok(())
        })
    }

    fn on_tick(&mut self) -> Result<()> {
        let now = now_us();
        let due: Vec<(Time, Timer)> = {
            let (due, keep): (Vec<_>, Vec<_>) =
                std::mem::take(&mut self.engine.state.driver.timers)
                    .into_iter()
                    .partition(|(at, _)| *at <= now);
            self.engine.state.driver.timers = keep;
            due
        };
        let sweep = now >= self.engine.state.driver.next_sweep;
        let wall_s = (clock::wall_us() / SEC) as i64;
        let prune_invites = self.has_prunable_invites(wall_s);
        if !due.is_empty() || sweep {
            // Entries whose message expired before an attempt took fail
            // (the core learns the branch missed them); accepted ones past
            // their dedup window are forgotten.
            let failed = if sweep {
                self.engine.state.driver.next_sweep = now + self.cfg.sweep_s * SEC;
                self.engine.sched.edit().expire(now);
                self.take_outcomes()
            } else {
                Vec::new()
            };
            let ((), mut fx) = self.run_core(|n, env| {
                for (_, t) in due {
                    match t {
                        Timer::SubRefresh => n.sub_refresh(env)?,
                        Timer::Rejoin(tag) => n.rejoin(env, tag)?,
                        Timer::Announce => n.announce_due(env)?,
                        Timer::PassOn { origin, link, seq } => {
                            n.pass_on_due(env, origin, link, seq)?
                        }
                    }
                }
                if sweep {
                    n.sweep(env);
                    n.sweep_routes(env)?;
                    for o in &failed {
                        resolve(n, env, o)?;
                    }
                }
                Ok(())
            })?;
            if sweep {
                let keep = self.cfg.core.expiry_slack_s as i64 + self.cfg.keep_done_s as i64;
                fx.prune_before = Some((now / SEC) as i64 - keep);
                // The mailbox's entries past their age (spec/mailbox.md §4).
                if self.engine.mailbox.is_some() {
                    let before = (now / SEC) as i64 - mailbox::AGE_S;
                    fx.writes
                        .push(Box::new(move |t| t.mailbox_sweep(before).map(|_| ())));
                }
            }
            if prune_invites {
                fx.writes
                    .push(Box::new(move |t| t.prune_invites(wall_s).map(|_| ())));
            }
            self.commit_step(fx, None)?;
            if prune_invites {
                self.retain_usable_invites(wall_s);
            }
        } else if prune_invites {
            self.write_rows(Box::new(move |t| t.prune_invites(wall_s).map(|_| ())))?;
            self.retain_usable_invites(wall_s);
        }
        if sweep {
            #[cfg(feature = "blobs")]
            if let Some(bs) = &self.blob_store {
                let before = (now / SEC) as i64 - mailbox::AGE_S;
                if let Err(e) = bs.sweep(before) {
                    warn!("blob store sweep: {e:#}");
                }
            }
            self.choose_gateways()?;
        }
        self.refresh_enroll_open()?;
        self.pull_deadlines()?;
        self.expire_waiters()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn data_dir_and_socket_are_private() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("a/node");
        create_data_dir(&dir).unwrap();
        assert_eq!(mode(&dir), 0o700);
        create_data_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(create_data_dir(&dir).is_err(), "open directory refused");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let paths = Paths { data: dir };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (tx, _rx) = mpsc::unbounded_channel::<Event<()>>();
        rt.block_on(async { spawn_app(&paths.socket(), tx) })
            .unwrap();
        assert_eq!(mode(&paths.socket()), 0o600);
    }

    /// A neighbor refuses an epoch earlier than the last it heard from
    /// this node, under whatever name the interface then had.
    #[test]
    fn an_interface_starts_past_every_boot_epoch_the_node_has_stored() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = Store::open(&tmp.path().join("n.db")).unwrap();
        let [ble, usb, new] = ["ble0", "usb0", "new0"].map(|n| InterfaceId::new(n).unwrap());
        assert_eq!(next_boot(&mut s, &ble).unwrap(), 0, "nothing stored");
        assert_eq!(next_boot(&mut s, &ble).unwrap(), 1, "the same name");
        assert_eq!(next_boot(&mut s, &usb).unwrap(), 2, "past the other's");
        assert_eq!(next_boot(&mut s, &usb).unwrap(), 3);
        // Back under the first name: past what the other took meanwhile,
        // not one past this name's own 1.
        assert_eq!(next_boot(&mut s, &ble).unwrap(), 4, "swapped back");
        // Only the latest is stored: a counter left under a name no longer
        // used would pass for the latest 32,769 epochs on.
        assert_eq!(s.get(&boot_key(&usb)).unwrap(), None);
        assert_eq!(s.max_boot().unwrap(), Some(4));
        // A restore's floor counts as stored.
        s.step(|t| t.put(crate::store::BACKUP_BOOT_FLOOR, &4103u16.to_be_bytes()))
            .unwrap();
        assert_eq!(next_boot(&mut s, &new).unwrap(), 4104, "past the floor");
    }
}
