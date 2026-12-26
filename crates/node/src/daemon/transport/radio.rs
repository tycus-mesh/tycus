//! LoRa interfaces: one `radio_link` task per interface, on its own
//! thread over its RNode (`crate::config::LoraInterface`), driven as
//! `radio_link`'s "The caller's API" says.
//!
//! The task reports on the loop's channel ([`NetEvent::Radio`]); what a
//! report means for the daemon comes back from [`Radio::on_report`] as
//! [`LinkChange`]s. The daemon hands the task what its steps decided once
//! they are durable: the start of a transfer (from durable entries only),
//! hop replies, bindings and this node's LinkHello.
//!
//! The interface is one core link (`links::datagram_core`) with one path
//! per bound neighbor, at the address the neighbor is bound at. A neighbor
//! bound at several addresses on the medium (several interfaces of its
//! own) is up while one of its bindings is up (spec/net.md, LinkHello,
//! "Liveness"); its path is at the lowest address whose binding is up, or
//! the lowest if none is.
//!
//! # Stopping and starting
//!
//! An interface stops when its device is lost, and starts again once the
//! device opens (spec/link.md, Stopping and starting an interface). It is
//! stopped at first: the node starts with every interface stopped, and the
//! same path opens each device at start and after a loss.
//!
//! - **Opening** runs on a thread of its own ([`Radio::try_open`]), which
//!   posts [`NetEvent::Opened`]: opening and configuring an RNode takes
//!   seconds. A try that fails is retried after the node's retry delay.
//! - **Starting:** an open device is reported as [`LinkChange::Opened`],
//!   and the daemon starts the interface ([`Radio::start`]) on a new task,
//!   whose LinkHello is asked for at once. With a link kept from a stop
//!   the start resumes it: the same boot epoch, sequence counter and
//!   bindings, each binding reported [`LinkChange::Bound`]. Otherwise it
//!   is fresh: the daemon takes the interface's next boot epoch, durably,
//!   for a new link.
//! - **Stopping:** the task reports [`Report::RadioLost`] as its last
//!   report. Its attempts in flight end as lost hops
//!   ([`radio_link::Link::give_up_all`]), and every neighbor it had bound
//!   is reported [`LinkChange::Unbound`] (`stopped`: its branches are
//!   held). The link is kept ([`Radio::kept`]) for the next start to
//!   resume. The task's end closes the device, which ends the receive
//!   thread; the next try to open joins that thread, so the port is let
//!   go, before it opens.
//!
//! Each task and each try has its own generation ([`Radio::generation`]); a report
//! or a try from another than the current one is ignored.
//!
//! # Off, and changing the settings
//!
//! An interface whose line says `off` is off (spec/app.md §8, Off): it
//! opens no device and takes no boot epoch. A settings change
//! ([`Radio::set`]) stops a started interface as a lost device does, closes
//! a device opened for it, and discards a try under way (a new generation),
//! then tries at once with the new settings (spec/link.md, Stopping and
//! starting an interface, "A settings change"); or, if the new settings
//! turn it off, makes no try until it is turned on (spec/link.md, Off).
//! A change that makes it a different link ([`same_link`]) discards the
//! kept link, so its next start is fresh.
//! Removing the interface ([`Radio::remove`]) stops it the same way.
//!
//! # The application's radio
//!
//! An interface whose device is `app` (spec/app.md §8) opens the same way,
//! from its [`AppDevice`] instead of a serial port: a try takes the stream
//! the application attached last ([`Radio::attach`]), once its retry delay
//! has passed, waiting for one if none is attached. A try that fails drops
//! the stream, which the application sees end; a lost stream is a lost
//! device. A try that is discarded stops waiting.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use identity::NodeKey;
use link_sched as ls;
use mesh_core::{Addr, Bound, IngressOutcome, NodeId, Time};
use mesh_link::LORA_CAPS;
use mesh_link::auth::{LinkKey, TagLen};
use mesh_link::pairkey::{self, Secret};
use radio_link::task::{self, FrameSender, Input, Report, Signal, Task};
use radio_link::{MS, RadioTiming, TransferId};

/// Maximum unread bound `Report::Delivered` air messages queued for the daemon
/// event loop per running radio interface before dropping excess deliveries (M4).
const MAX_PENDING_DELIVERIES: usize = 256;

/// Maximum unread unbound (`from: None`, e.g. LinkHello) `Report::Delivered`
/// messages queued per running radio interface so unbound floods cannot starve
/// bound neighbor deliveries (`I2`).
const MAX_PENDING_UNBOUND: usize = 32;

use super::{Attempt, HopDone, LinkChange, NetEvent, NoReply};
use crate::config::{InterfaceId, LinkId, LoraDevice, LoraInterface, LoraSettings, PeerId};
use crate::daemon::Event;
use crate::hop::HopReply;

/// The loop's channel.
pub(in crate::daemon) type Events = tokio::sync::mpsc::UnboundedSender<Event<NetEvent>>;

/// How long an RNode has to answer its detection, and to echo its
/// settings (as `radio-xfer`).
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(3);

/// The retry delay of a stopped interface after its first stop, and the
/// longest (spec/link.md, Stopping and starting an interface, "Retrying").
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// The silence horizon: a binding unheard for three announce periods
/// (`announce_s` each) is dropped (spec/net.md, LinkHello, "Liveness"); or
/// with `test-support` the seconds in `NODE_SILENCE_S`, so a suite can
/// watch a neighbor go silent without waiting out the shortest period.
fn silence(announce_s: f64) -> Time {
    std::env::var("NODE_SILENCE_S")
        .ok()
        .filter(|_| cfg!(feature = "test-support"))
        .and_then(|v| v.parse::<Time>().ok())
        .map_or((3.0 * announce_s * 1000.0) as Time * MS, |s| s * 1000 * MS)
}

/// The airtime model of radio settings `s`.
fn profile(s: &LoraSettings) -> lora::Profile {
    let r = &s.radio;
    lora::Profile::rnode(
        "lora",
        r.spreading_factor,
        r.bandwidth_hz,
        r.coding_rate,
        s.duty,
    )
}

/// The airtime of one unacknowledged broadcast of a `len`-byte message
/// with radio settings `s`: a data frame with no receiver list, its link
/// tag and the RNode's header included (`mesh_core::Env::airtime`).
pub(in crate::daemon) fn broadcast_airtime(s: &LoraSettings, len: usize) -> Time {
    let frame = mesh_link::DATA_HEADER + len + TagLen::RADIO.bytes() + LORA_CAPS.overhead;
    (profile(s).airtime_ms(frame) * 1000.0).round() as Time
}

/// The link timing for radio settings `s`, derived as `radio-xfer` does
/// (from results/r4a_rnode.md and r4a_xfer.md: a RAK4631, firmware 1.86):
/// the lead and the channel access allowance grow with the symbol time;
/// the reply wait covers the receiver's commit, its feedback and a frame
/// in its radio (spec/net.md, Custody, "No reply"); `DutyBudget` pauses
/// outgoing frames without shortening ARQ or reply timers (SPEC-STATUS.md,
/// "Duty cycle on radio data").
pub(in crate::daemon) fn timing(s: &LoraSettings) -> (RadioTiming, Time) {
    let profile = profile(s);
    let sym_ms = profile.symbol_ms();
    let lead_ms = if sym_ms < 2.0 {
        75.0
    } else if sym_ms < 8.0 {
        130.0
    } else {
        270.0
    };
    let access_ms = (250.0 * sym_ms).max(600.0);
    let radio = RadioTiming {
        profile,
        lead: (lead_ms * 1000.0) as Time,
        access: (access_ms * 1000.0) as Time,
    };
    let reply_wait = 10_000 * MS + 4 * radio.access;
    (radio, reply_wait)
}

/// What line `l` with settings `s` sets an interface of node `node` to,
/// checked by its link: shared by [`Radio::new`] and [`Radio::set`].
fn tune(
    l: &LoraInterface,
    s: &LoraSettings,
    node: PeerId,
    secret: &Secret,
    announce_s: f64,
    sched: &ls::Config,
) -> Result<Tuned> {
    let (radio, reply_wait) = timing(s);
    let (hello_imin, hello_imax) =
        radio.hello_intervals(&LORA_CAPS, l.hello_s.map(|s| Time::from(s) * 1000 * MS));
    let link = radio_link::Config {
        iface: l.id.clone(),
        me: s.addr,
        boot: 0,
        node,
        secret: secret.clone(),
        key: LinkKey(s.key),
        tag: TagLen::RADIO,
        caps: LORA_CAPS,
        radio,
        floor: 50 * MS,
        absent_rounds: 3,
        round_cap: 6,
        reassembly_cap: mesh_link::REASSEMBLY_CAP,
        remember: 600_000 * MS,
        reply_wait,
        hello_imin,
        hello_imax,
        silence: silence(announce_s),
    };
    radio_link::Link::new(link.clone(), sched).with_context(|| format!("interface {}", l.id))?;
    Ok(Tuned {
        link,
        radio: s.radio,
    })
}

/// An interface's RNode, open and configured with the medium's
/// parameters. A start splits it ([`Device::split`]): its task sends
/// through it and its receive thread reads it; the port is let go when the
/// task drops its half.
///
/// With `test-support`, a serial path that is a Unix socket is a fake
/// RNode's byte stream (`node-testkit`'s medium hub), run through the same
/// RNode protocol as a serial port.
pub(in crate::daemon) struct Device(rnode::Rnode);

impl Device {
    /// Open the RNode `source` names and apply `radio`, for the try of
    /// generation `generation`. That can take seconds (`OPEN_TIMEOUT`,
    /// `CONFIG_TIMEOUT`), and an application's device waits for a stream:
    /// never on the event loop.
    fn open(source: &Source, radio: &rnode::RadioConfig, generation: u64) -> Result<Self> {
        let dev = match source {
            Source::Serial(serial) => {
                let path = serial
                    .to_str()
                    .ok_or_else(|| anyhow!("serial path {} is not UTF-8", serial.display()))?;
                Self::detect(serial, path)?
            }
            Source::App(app) => {
                let (reader, writer) = app
                    .take(generation)
                    .ok_or_else(|| anyhow!("the try was discarded"))?;
                rnode::Rnode::open_stream(Box::new(reader), Box::new(writer), "app", OPEN_TIMEOUT)?
            }
        };
        Self::configured(dev, radio)
    }

    /// The RNode `dev`, detected, with `radio` applied.
    fn configured(mut dev: rnode::Rnode, radio: &rnode::RadioConfig) -> Result<Self> {
        dev.configure(radio, CONFIG_TIMEOUT)
            .with_context(|| format!("configuring the RNode at {}", dev.path()))?;
        Ok(Self(dev))
    }

    #[cfg(not(feature = "test-support"))]
    fn detect(_: &std::path::Path, path: &str) -> Result<rnode::Rnode> {
        Self::serial(path)
    }

    /// The RNode on serial port `path`, detected.
    #[cfg(feature = "serial")]
    fn serial(path: &str) -> Result<rnode::Rnode> {
        rnode::Rnode::open(path, OPEN_TIMEOUT)
    }

    /// Not reached: without this feature a serial path is refused when the
    /// configuration is read.
    #[cfg(not(feature = "serial"))]
    fn serial(path: &str) -> Result<rnode::Rnode> {
        bail!("{path}: this node is built without serial ports")
    }

    #[cfg(feature = "test-support")]
    fn detect(serial: &std::path::Path, path: &str) -> Result<rnode::Rnode> {
        use std::os::unix::fs::FileTypeExt as _;
        let socket = std::fs::metadata(serial).is_ok_and(|m| m.file_type().is_socket());
        if !socket {
            return Self::serial(path);
        }
        let s = std::os::unix::net::UnixStream::connect(serial)
            .with_context(|| format!("connecting to the RNode at {path}"))?;
        // The stream contract: an idle read returns within READ_POLL.
        s.set_read_timeout(Some(rnode::device::READ_POLL))?;
        let reader = s.try_clone()?;
        rnode::Rnode::open_stream(Box::new(reader), Box::new(s), path, OPEN_TIMEOUT)
    }

    /// Split the device: what its task sends through, and what its
    /// receive thread ([`listen`]) reads.
    fn split(self) -> (Transmitter, rnode::Receiver) {
        let (tx, rx) = self.0.split();
        (Transmitter(tx), rx)
    }
}

/// Post every frame the device receives to `input`, on a thread of its
/// own, until the device is closed (its [`Transmitter`], which the task
/// holds, is dropped) or the task is gone. A lost device goes to `input`
/// too ([`Input::Lost`]), and ends the thread: its stream ended or failed,
/// or it reported an error that isn't about one frame. A frame it couldn't
/// send or queue is only that frame lost.
fn listen(mut rx: rnode::Receiver, name: &str, frames: FrameSender) -> Result<JoinHandle<()>> {
    let name = name.to_owned();
    let thread = std::thread::Builder::new()
        .name(format!("radio-rx-{name}"))
        .spawn(move || {
            let lost = |why: String| {
                frames.send_lost(why);
            };
            loop {
                match rx.wait() {
                    Ok(rnode::Incoming::Packet(_)) if crate::failpoint::radio_muted() => {}
                    Ok(rnode::Incoming::Packet(p)) => {
                        let sig = Signal {
                            rssi: p.rssi,
                            snr_qdb: p.snr_qdb,
                        };
                        if !frames.send_frame(p.data, sig) {
                            return;
                        }
                    }
                    Ok(rnode::Incoming::Event(rnode::protocol::Event::Error(e))) => {
                        if !e.transient() {
                            return lost(format!("device error {e:?}"));
                        }
                        // The frame is lost; the ARQ above sends it again.
                        log!("{name}: the RNode reports {e:?}; that frame is lost");
                    }
                    Ok(rnode::Incoming::Malformed(e)) => {
                        log!("{name}: a malformed frame from the RNode: {e}");
                    }
                    Ok(rnode::Incoming::Event(_)) => {}
                    // Closed by the task, which is then gone, or lost.
                    Err(e) => return lost(format!("{e:#}")),
                }
            }
        })
        .context("starting a radio receive thread")?;
    Ok(thread)
}

/// What a started interface's task sends through: its device's
/// transmitter, which closes the device when the task drops it.
struct Transmitter(rnode::Transmitter);

impl task::Radio for Transmitter {
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        if crate::failpoint::radio_muted() {
            return Ok(());
        }
        self.0.send(frame)
    }
}

/// The radio device the application running the node supplies for one
/// interface (spec/app.md §8), as the streams it attached: one at a time,
/// the last attached waiting for the interface's next try to take it.
#[derive(Default)]
struct AppDevice {
    slot: Mutex<AppSlot>,
    changed: Condvar,
}

#[derive(Default)]
struct AppSlot {
    /// The stream attached last, which no try has taken yet.
    next: Option<(rnode::PipeReader, rnode::PipeWriter)>,
    /// The generation of the try that may take it: a try of another is
    /// discarded, and stops waiting.
    wanted: u64,
}

impl AppDevice {
    /// Attach a new byte stream: the application's ends, a writer for the
    /// bytes the RNode sends and a reader for those it is sent. A stream
    /// attached before, which no try has taken yet, is dropped: its
    /// application ends see it end.
    fn attach(&self) -> (rnode::PipeWriter, rnode::PipeReader) {
        let (app_tx, node_rx) = rnode::input_pipe();
        let (node_tx, app_rx) = rnode::pipe();
        self.slot.lock().expect("app device").next = Some((node_rx, node_tx));
        self.changed.notify_all();
        (app_tx, app_rx)
    }

    /// Only the try of generation `generation` may take a stream now.
    fn want(&self, generation: u64) {
        self.slot.lock().expect("app device").wanted = generation;
        self.changed.notify_all();
    }

    /// The stream attached last, once one is, for the try of generation
    /// `generation`; `None` once that try is discarded.
    fn take(&self, generation: u64) -> Option<(rnode::PipeReader, rnode::PipeWriter)> {
        let mut slot = self.slot.lock().expect("app device");
        loop {
            if slot.wanted != generation {
                return None;
            }
            if let Some(s) = slot.next.take() {
                return Some(s);
            }
            slot = self.changed.wait(slot).expect("app device");
        }
    }
}

/// Where an interface's device is opened from.
#[derive(Clone)]
enum Source {
    Serial(PathBuf),
    App(Arc<AppDevice>),
}

/// What an interface that is on is set to: its link's configuration, but
/// for the boot epoch, which each fresh start takes; and the radio
/// parameters its device is opened with.
struct Tuned {
    link: radio_link::Config,
    radio: rnode::RadioConfig,
}

/// Whether an interface set from `a` to `b` is still the same link
/// (spec/link.md, Stopping and starting an interface, "A settings
/// change"): the same address, medium key and radio parameters but for
/// the transmit power, and the same link timing (the duty cycle and the
/// hello interval are the rest of what [`tune`] makes the link's
/// configuration from). A link kept from a stop resumes only then.
fn same_link(a: &Tuned, b: &Tuned) -> bool {
    let radio = |t: &Tuned| rnode::RadioConfig {
        tx_power_dbm: 0,
        ..t.radio
    };
    let (a_link, b_link) = (&a.link, &b.link);
    a_link.me == b_link.me
        && a_link.key.0 == b_link.key.0
        && radio(a) == radio(b)
        && a_link.radio.profile == b_link.radio.profile
        && a_link.hello_imin == b_link.hello_imin
}

/// A started interface.
struct Running {
    task: Task,
    /// Its receive thread, which ends once the task has stopped (which
    /// closes the device).
    rx: JoinHandle<()>,
    /// Unread bound `Report::Delivered` messages currently queued in the
    /// daemon's event channel for this generation (bounded at `MAX_PENDING_DELIVERIES`).
    pending_deliveries: Arc<AtomicUsize>,
    /// Unread unbound (`from: None`) `Report::Delivered` messages currently
    /// queued for this generation (bounded separately at `MAX_PENDING_UNBOUND`).
    pending_unbound: Arc<AtomicUsize>,
    /// Coalesced latest `Stats` snapshot from the radio task (`I2`).
    latest_stats: Arc<Mutex<Option<radio_link::Stats>>>,
    /// Whether a coalesced `Report::Stats` notification is already queued (`I2`).
    stats_pending: Arc<AtomicBool>,
    since: Instant,
    boot: u16,
}

enum State {
    /// Stopped: a try to open the device is under way, and posts
    /// [`NetEvent::Opened`] at the current generation; none while the
    /// interface is off.
    Stopped,
    /// The device is open and configured; the daemon starts the interface
    /// ([`Radio::start`]): at its next boot epoch, or resuming.
    Opened(Device),
    Running(Running),
}

/// One LoRa interface.
pub(in crate::daemon) struct Radio {
    iface: InterfaceId,
    /// Its core link: what the daemon names it by.
    core: usize,
    /// Off: it opens no device (spec/app.md §8, Off).
    off: bool,
    /// This node, its link secret, and its announce period (s), for the
    /// silence horizon: what each link configuration takes from the node.
    node: PeerId,
    secret: Secret,
    announce_s: f64,
    /// The node's scheduler's configuration.
    sched: ls::Config,
    /// Where its device is opened from.
    source: Source,
    /// What it is set to.
    tuned: Tuned,
    state: State,
    /// The generation of the running task, or of the try under way: a
    /// report or a try from another is stale.
    generation: u64,
    /// The delay before the next try after a stop or a failed one.
    retry: Duration,
    /// The interface can start a transfer ([`Report::Free`] until the
    /// next start). Never while stopped.
    free: bool,
    /// The link's bindings, as its events report them: each address's
    /// neighbor, and whether that binding is up.
    bound: BTreeMap<Addr, (PeerId, bool)>,
    /// Where each neighbor's path is, and whether it is up, as last
    /// reported to the daemon ([`Radio::report`]).
    reported: BTreeMap<PeerId, (Addr, bool)>,
    /// Each neighbor's network revocation digest, from its last LinkHello
    /// taken.
    digests: BTreeMap<PeerId, [u8; 4]>,
    /// The link's counters, as its task last reported them (since the
    /// interface last started afresh).
    stats: radio_link::Stats,
    /// Last set of owed peers sent to the running task (avoids redundant
    /// `Input::Owed` updates).
    owed: BTreeSet<PeerId>,
    /// The link of the interface's last task, kept while it is stopped
    /// for the next start to resume (spec/link.md, Stopping and starting
    /// an interface): its bindings, boot epoch and sequence counter.
    /// `None` before its first start, and once a settings change made it
    /// a different link: the next start is fresh.
    kept: Option<radio_link::Link>,
    /// LinkHellos taken for this interface's own address, signed by
    /// another node: an address collision (spec/link.md, Address
    /// collisions), by the other node.
    collisions: BTreeMap<PeerId, u64>,
    /// Why its last try to open the device failed, since it last started.
    last_error: Option<String>,
    /// Monotonic counter bumped when UI-visible radio state changes
    /// (`last_error`, `state`, `collisions`).
    state_seq: u64,
    events: Events,
}

impl Radio {
    /// Interface `l` (core link `core`) with its resolved settings `s`
    /// (its radio parameters and its medium's link key, its address), for
    /// node configuration `cfg` (its scheduler, and its announce period
    /// for the silence horizon). Stopped: [`Radio::begin`] opens its
    /// device, unless it is off. A configuration its link refuses is an
    /// error here, and so is an `app` device on a node not `embedded` in
    /// an application's process, which has none.
    pub(in crate::daemon) fn new(
        l: &LoraInterface,
        s: &LoraSettings,
        core: usize,
        key: &NodeKey,
        cfg: &crate::config::NodeConfig,
        embedded: bool,
        events: Events,
    ) -> Result<Self> {
        let source = match &l.device {
            LoraDevice::Serial(p) => Source::Serial(p.clone()),
            LoraDevice::App(_) if embedded => Source::App(Arc::default()),
            LoraDevice::App(_) => bail!(
                "interface {}: `lora app` is a radio an application supplies when it runs \
                 the node in its own process (spec/app.md §8); a node run on its own has none",
                l.id
            ),
        };
        let node = PeerId(key.node_id());
        let seed = key.seed_zeroizing();
        let secret = pairkey::secret(&seed);
        let announce_s = cfg.core.announce_s;
        // Datagram (radio) links are polled via `poll_one_with_peers_capped(..., 1, ...)`
        // and `next_try_capped(1, ...)`, enforcing at most 1 attempt in flight per
        // radio neighbor even when the shared scheduler pipelines stream links.
        let sched = ls::Config {
            concurrency: 1,
            ..crate::daemon::step::sched_config(cfg)?
        };
        let tuned = tune(l, s, node, &secret, announce_s, &sched)?;
        Ok(Self {
            iface: l.id.clone(),
            core,
            off: l.off,
            node,
            secret,
            announce_s,
            sched,
            source,
            tuned,
            state: State::Stopped,
            generation: 0,
            retry: RETRY_FIRST,
            free: false,
            bound: BTreeMap::new(),
            reported: BTreeMap::new(),
            digests: BTreeMap::new(),
            stats: radio_link::Stats::default(),
            owed: BTreeSet::new(),
            kept: None,
            collisions: BTreeMap::new(),
            last_error: None,
            state_seq: 0,
            events,
        })
    }

    /// Attach a byte stream as its RNode (spec/app.md §8, Attaching): the
    /// application's ends ([`AppDevice::attach`]). Only an `app` device
    /// takes one.
    pub(super) fn attach(&self) -> Result<(rnode::PipeWriter, rnode::PipeReader)> {
        match &self.source {
            Source::App(app) => Ok(app.attach()),
            Source::Serial(p) => bail!(
                "interface {}: its RNode is on serial port {}, not the application's",
                self.iface,
                p.display()
            ),
        }
    }

    pub(super) fn iface(&self) -> &InterfaceId {
        &self.iface
    }

    pub(super) fn core(&self) -> usize {
        self.core
    }

    pub(super) fn state_seq(&self) -> u64 {
        self.state_seq
    }

    /// For status: its counters, its boot epoch if started, the
    /// neighbors it has a binding up for, the address collisions it saw,
    /// and why its last try failed.
    pub(super) fn status(&self) -> crate::app::RadioStats {
        let mut s = crate::app::RadioStats::from(self.stats);
        s.last_error = self.last_error.clone();
        s.boot = match &self.state {
            State::Running(r) => Some(r.boot),
            _ => None,
        };
        s.addr = Some(self.tuned.link.me);
        s.neighbors = self
            .reported
            .iter()
            .filter(|(_, (_, up))| *up)
            .map(|(p, _)| NodeId(p.0))
            .collect();
        s.collisions = self
            .collisions
            .iter()
            .map(|(p, n)| (NodeId(p.0), *n))
            .collect();
        s
    }

    /// Open the device for the first time, at once (the node starts, or
    /// the interface was added); nothing while off.
    pub(super) fn begin(&mut self) -> Result<()> {
        if self.off {
            return Ok(());
        }
        self.try_open(Duration::ZERO, None)
    }

    /// Set the interface to line `l`, whose settings are `s` (spec/link.md,
    /// Stopping and starting an interface, "A settings change" and "Off").
    /// Started, it stops as for a lost device; a device opened for it is
    /// closed; a try under way is discarded. Then the device is tried
    /// again at once with the new settings, the retry delay back at its
    /// first, unless the line turns it off. A new address clears the
    /// collisions seen at the old one. Settings that make it a different
    /// link ([`same_link`]) discard the link kept from the stop, so the
    /// next start is fresh. Settings the link refuses are an error, and
    /// change nothing.
    pub(super) fn set(
        &mut self,
        l: &LoraInterface,
        s: &LoraSettings,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>> {
        let tuned = tune(l, s, self.node, &self.secret, self.announce_s, &self.sched)?;
        log!(
            "interface {}: its settings changed; {}",
            self.iface,
            if l.off {
                "it is off"
            } else {
                "it starts again"
            }
        );
        let (mut out, old) = self.halt(active);
        if self.tuned.link.me != s.addr {
            self.collisions.clear();
        }
        if !same_link(&self.tuned, &tuned) {
            self.kept = None;
        }
        self.tuned = tuned;
        self.off = l.off;
        self.retry = RETRY_FIRST;
        if !self.off {
            out.extend(self.retried(Duration::ZERO, old));
        }
        Ok(out)
    }

    /// The interface is removed (spec/app.md §8, Adding and removing):
    /// it stops as for a lost device, and tries nothing more. What
    /// stopping it changed comes back; dropping it then ends any stream
    /// attached to it.
    pub(super) fn remove(&mut self, active: &dyn Fn(&LinkId) -> Option<usize>) -> Vec<LinkChange> {
        log!("interface {}: removed", self.iface);
        self.halt(active).0
    }

    /// Stop the interface if it is started ([`Radio::stop`]), close a
    /// device opened for it, and discard a try under way (a new
    /// generation, which a try waiting for the application's stream sees
    /// at once). Its old receive thread comes back, if it had one, for
    /// the next try to join.
    fn halt(
        &mut self,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> (Vec<LinkChange>, Option<JoinHandle<()>>) {
        let (out, old) = match std::mem::replace(&mut self.state, State::Stopped) {
            State::Running(r) => {
                let (out, rx) = self.stop(r, active);
                (out, Some(rx))
            }
            // An open device is dropped, which closes it.
            State::Opened(_) | State::Stopped => (Vec::new(), None),
        };
        self.generation += 1;
        if let Source::App(app) = &self.source {
            app.want(self.generation);
        }
        (out, old)
    }

    /// Try to open the device after `delay`, on a thread of its own, once
    /// the receive thread `old` of a task that stopped has let go of it;
    /// the try posts [`NetEvent::Opened`] at a new generation, the only
    /// one that may take the application's stream.
    fn try_open(&mut self, delay: Duration, old: Option<JoinHandle<()>>) -> Result<()> {
        self.generation += 1;
        if let Source::App(app) = &self.source {
            app.want(self.generation);
        }
        let (core, generation, tx) = (self.core, self.generation, self.events.clone());
        let (source, radio) = (self.source.clone(), self.tuned.radio);
        std::thread::Builder::new()
            .name(format!("radio-open-{}", self.iface))
            .spawn(move || {
                if let Some(h) = old {
                    let _ = h.join();
                }
                std::thread::sleep(delay);
                let r = Device::open(&source, &radio, generation).map_err(|e| format!("{e:#}"));
                let _ = tx.send(Event::Transport(NetEvent::Opened(core, generation, r)));
            })
            .context("starting a thread to open a radio")?;
        Ok(())
    }

    /// A try to open the device, of generation `generation`, came back with `r`.
    /// An open device is reported for the daemon to start
    /// ([`LinkChange::Opened`]); a try that failed is a failed try, tried
    /// again after the retry delay, which doubles.
    pub(super) fn on_opened(
        &mut self,
        generation: u64,
        r: Result<Device, String>,
    ) -> Vec<LinkChange> {
        if generation != self.generation || !matches!(self.state, State::Stopped) {
            return Vec::new();
        }
        match r {
            Ok(dev) => {
                self.state = State::Opened(dev);
                vec![LinkChange::Opened {
                    core: self.core,
                    fresh: self.kept.is_none(),
                }]
            }
            Err(why) => {
                let delay = self.next_retry();
                warn!(
                    "interface {}: the radio isn't ready ({why}); trying again in {delay:?}",
                    self.iface
                );
                self.last_error = Some(why);
                self.state_seq = self.state_seq.wrapping_add(1);
                self.retried(delay, None)
            }
        }
    }

    /// The delay before the next try, which then doubles, up to its cap.
    fn next_retry(&mut self) -> Duration {
        let d = self.retry;
        self.retry = (d * 2).min(RETRY_MAX);
        d
    }

    /// [`Radio::try_open`], a failure to start the thread being fatal.
    fn retried(&mut self, delay: Duration, old: Option<JoinHandle<()>>) -> Vec<LinkChange> {
        match self.try_open(delay, old) {
            Ok(()) => Vec::new(),
            Err(e) => vec![LinkChange::Failed(format!(
                "interface {}: {e:#}",
                self.iface
            ))],
        }
    }

    /// Start the interface, its device open (spec/link.md, Stopping and
    /// starting an interface). `fresh`: `Some((boot, addr))` starts afresh at
    /// that persisted boot epoch on a new link with no bindings (updating the
    /// interface's active address to `addr` when `Some`, e.g. a newly drawn
    /// ephemeral address); `None` resumes the link kept from its stop, at the
    /// address, epoch, and sequence number that link had, its bindings up and
    /// returned as [`LinkChange::Bound`] so the daemon brings their paths and
    /// routes up before the interface is observed started. Either way a new
    /// task, which asks for its LinkHello at once.
    pub(super) fn start(
        &mut self,
        fresh: Option<(u16, Option<Addr>)>,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>> {
        let State::Opened(dev) = std::mem::replace(&mut self.state, State::Stopped) else {
            bail!("interface {}: started with no device open", self.iface);
        };
        let resumed = fresh.is_none();
        let (link, resume_events) = match (fresh, self.kept.take()) {
            (None, Some(mut link)) => {
                link.resume(crate::clock::now_us());
                let events = link.take_events();
                (link, events)
            }
            (Some((boot, addr)), _) => {
                if let Some(addr) = addr {
                    if self.tuned.link.me != addr {
                        self.collisions.clear();
                    }
                    self.tuned.link.me = addr;
                }
                self.digests.clear();
                (
                    radio_link::Link::new(
                        radio_link::Config {
                            boot,
                            ..self.tuned.link.clone()
                        },
                        &self.sched,
                    )?,
                    Vec::new(),
                )
            }
            (None, None) => bail!("interface {}: no link to resume", self.iface),
        };
        let boot = link.boot();
        self.stats = link.stats();
        self.generation += 1;
        let (core, generation, tx) = (self.core, self.generation, self.events.clone());
        let pending_deliveries = Arc::new(AtomicUsize::new(0));
        let pending_unbound = Arc::new(AtomicUsize::new(0));
        let latest_stats = Arc::new(Mutex::new(None));
        let stats_pending = Arc::new(AtomicBool::new(false));
        let report_pending = Arc::clone(&pending_deliveries);
        let report_unbound = Arc::clone(&pending_unbound);
        let report_stats = Arc::clone(&latest_stats);
        let report_stats_pending = Arc::clone(&stats_pending);
        let report = move |r: Report| {
            if let Report::Stats(s) = r {
                *report_stats.lock().expect("radio stats") = Some(s);
                if !report_stats_pending.swap(true, Ordering::AcqRel) {
                    let _ = tx.send(Event::Transport(NetEvent::Radio(
                        core,
                        generation,
                        Report::Stats(s),
                    )));
                }
                return;
            }
            if let Report::Delivered { ref from, .. } = r {
                let (counter, cap) = if from.is_some() {
                    (&report_pending, MAX_PENDING_DELIVERIES)
                } else {
                    (&report_unbound, MAX_PENDING_UNBOUND)
                };
                if counter
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        (n < cap).then_some(n + 1)
                    })
                    .is_err()
                {
                    return;
                }
            }
            let _ = tx.send(Event::Transport(NetEvent::Radio(core, generation, r)));
        };
        let (tx, rx) = dev.split();
        let task = Task::spawn(
            link,
            tx,
            crate::clock::now_us,
            |floor| rand::random::<u64>() % (floor + 1),
            report,
        )?;
        let rx = listen(rx, &self.iface.to_string(), task.frames())?;
        log!(
            "interface {}: {} at boot epoch {boot}",
            self.iface,
            if resumed { "resumed" } else { "started" }
        );
        self.last_error = None;
        self.state = State::Running(Running {
            task,
            rx,
            pending_deliveries,
            pending_unbound,
            latest_stats,
            stats_pending,
            since: Instant::now(),
            boot,
        });
        let changes = resume_events
            .into_iter()
            .flat_map(|e| self.on_event(e, active))
            .collect();
        self.state_seq = self.state_seq.wrapping_add(1);
        if !self.owed.is_empty() {
            self.input(Input::Owed(self.owed.clone()));
        }
        Ok(changes)
    }

    /// Hand the task `i`; nothing while stopped. A task that has stopped
    /// on its own is fatal: it reported why (`Report::Failed`), or its
    /// device was lost (`Report::RadioLost`, which makes this report stale,
    /// as it comes after), or it panicked and reported nothing, which is
    /// said here.
    fn input(&self, i: Input) {
        if let State::Running(r) = &self.state
            && r.task.send(i).is_err()
        {
            self.task_gone();
        }
    }

    fn task_gone(&self) {
        let _ = self.events.send(Event::Transport(NetEvent::Radio(
            self.core,
            self.generation,
            Report::Failed("the radio task stopped".into()),
        )));
    }

    /// This node's credential chain changed: its LinkHello timer resets
    /// (spec/net.md, LinkHello, "When it is sent", reset 1).
    pub(super) fn chain_changed(&self) {
        self.input(Input::Announce);
    }

    /// An announce to broadcast once, unacknowledged.
    pub(super) fn broadcast(&self, bytes: Vec<u8>, expires: Time) {
        self.input(Input::Broadcast { bytes, expires });
    }

    /// Update the peers owed custody work with no live link up, so down
    /// bindings on this radio are probed with exponential backoff.
    pub(super) fn set_owed(&mut self, peers: BTreeSet<PeerId>) {
        if self.owed == peers {
            return;
        }
        self.owed = peers.clone();
        self.input(Input::Owed(peers));
    }

    /// Whether `peer` has a binding here that is up: its link is up
    /// (spec/net.md, Neighbors and links).
    pub(super) fn is_up(&self, peer: &PeerId) -> bool {
        self.bound.values().any(|(p, up)| p == peer && *up)
    }

    pub(super) fn free(&self) -> bool {
        self.free
    }

    pub(super) fn digest(&self, peer: &PeerId) -> Option<[u8; 4]> {
        self.digests.get(peer).copied()
    }

    /// Start one transfer: the same message to one or more neighbors here,
    /// from a poll that will not be undone. On an interface that stopped,
    /// or whose task is gone, each attempt comes back lost at once.
    pub(super) fn send(&mut self, transfer: Vec<Attempt>) {
        let ids: Vec<_> = transfer
            .iter()
            .map(|a| {
                let t = &a.transmit;
                (t.attempt, t.entry, t.link, t.peer)
            })
            .collect();
        let mut it = transfer.into_iter().map(|a| {
            let t = a.transmit;
            ls::Transmit {
                attempt: t.attempt,
                entry: t.entry,
                link: LinkId::new(self.iface.clone(), t.peer),
                peer: t.peer,
                key: t.key,
                bytes: t.bytes,
                expires: t.expires,
            }
        });
        let Some(first) = it.next() else { return };
        let others = it.collect();
        self.free = false;
        if let State::Running(r) = &self.state {
            if r.task.send(Input::Start { first, others }).is_ok() {
                return;
            }
            self.task_gone();
        }
        for (attempt, entry, link, peer) in ids {
            let _ = self.events.send(Event::HopDone(HopDone {
                attempt,
                entry,
                link,
                peer,
                session: 0,
                result: Err(NoReply::Lost("the interface is stopped".into())),
            }));
        }
    }

    pub(super) fn reply(
        &self,
        reply_to: radio_link::ReplyTo,
        outcome: IngressOutcome,
        verify: bool,
    ) {
        self.input(Input::Reply {
            reply_to,
            outcome,
            verify,
        });
    }

    pub(super) fn verified_broadcast(&self, transfer: TransferId, peer: PeerId, live: bool) {
        self.input(Input::VerifiedBroadcast {
            transfer,
            peer,
            live,
        });
    }

    /// A LinkHello the core took. One for this interface's own address
    /// binds nothing: one signed by another node is an address collision,
    /// counted (spec/link.md, Address collisions). Whether it binds.
    pub(super) fn bind(&mut self, b: Bound, allow_hasten: bool) -> bool {
        let me = self.tuned.link.me;
        if b.addr == me {
            if b.node.0 != self.node.0 {
                *self.collisions.entry(PeerId(b.node.0)).or_default() += 1;
                self.state_seq = self.state_seq.wrapping_add(1);
                warn!(
                    "interface {}: node {} uses this interface's address {me}",
                    self.iface,
                    crate::config::hex(&b.node.0),
                );
            }
            return false;
        }
        if matches!(self.state, State::Running(_)) {
            self.input(Input::Bind {
                bound: b,
                allow_hasten,
            });
        }
        true
    }

    /// This node's LinkHello for the task of generation `generation`: nothing if
    /// another task runs now (or none), whose boot epoch the hello would
    /// not carry.
    pub(super) fn hello(&self, generation: u64, bytes: Vec<u8>, expires: Time) {
        if generation == self.generation {
            self.input(Input::Hello { bytes, expires });
        }
    }

    /// A network revocation: the bindings it names go, those of a link
    /// kept while stopped too, which would otherwise be up again when it
    /// resumes.
    pub(super) fn revoked(&mut self, id: NodeId) {
        self.input(Input::Revoked(id));
        if let Some(link) = &mut self.kept {
            link.net_revoked(id);
            // Its neighbors were reported unbound when it stopped.
            link.take_events();
        }
    }

    /// Where `peer`'s path is now: the lowest address its binding is up
    /// at, else the lowest it is bound at; and whether it is up.
    fn path_of(&self, peer: PeerId) -> Option<(Addr, bool)> {
        let mut at = self.bound.iter().filter(|(_, (p, _))| *p == peer);
        let first = at.clone().next().map(|(a, _)| (*a, false));
        at.find(|(_, (_, up))| *up)
            .map(|(a, _)| (*a, true))
            .or(first)
    }

    /// What changed for `peer` since it was last reported, as changes for
    /// the daemon. `rebound`: a hello changed one of its bindings (new, or
    /// a new boot epoch), which the daemon takes as its link coming up
    /// even where its path stays. `restarted`: `restarted` of
    /// [`LinkChange::Bound`].
    fn report(&mut self, peer: PeerId, rebound: bool, restarted: bool) -> Vec<LinkChange> {
        let core = self.core;
        let was = self.reported.get(&peer).copied();
        let now = self.path_of(peer);
        let mut out = Vec::new();
        match now {
            None => {
                if was.is_some() {
                    out.push(LinkChange::Unbound {
                        core,
                        peer,
                        stopped: false,
                    });
                }
                self.reported.remove(&peer);
            }
            Some((addr, up)) => {
                if rebound || was.is_none_or(|(a, _)| a != addr) {
                    // The daemon puts its path at `addr`, up.
                    out.push(LinkChange::Bound {
                        core,
                        addr,
                        peer,
                        restarted,
                    });
                    if !up {
                        out.push(LinkChange::BindingDown { core, peer });
                    }
                } else if was.is_some_and(|(_, u)| u != up) {
                    out.push(if up {
                        LinkChange::BindingUp { core, peer }
                    } else {
                        LinkChange::BindingDown { core, peer }
                    });
                }
                self.reported.insert(peer, (addr, up));
            }
        }
        out
    }

    /// Set the binding at `addr`, if it is `peer`'s, up or down.
    fn set_up(&mut self, addr: Addr, peer: PeerId, up: bool) {
        if let Some(b) = self.bound.get_mut(&addr)
            && b.0 == peer
        {
            b.1 = up;
        }
    }

    /// What the report `r` of the task of generation `generation` means for the
    /// daemon; nothing if that task is gone. `active` names the link with
    /// a given identity.
    pub(super) fn on_report(
        &mut self,
        generation: u64,
        r: Report,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange> {
        if generation != self.generation {
            return Vec::new();
        }
        match r {
            Report::Free => {
                self.free = matches!(self.state, State::Running(_));
                Vec::new()
            }
            Report::Failed(why) => vec![LinkChange::Failed(format!(
                "interface {}: {why}",
                self.iface
            ))],
            Report::RadioLost(why) => self.lost(&why, active),
            Report::Stats(s) => {
                if let State::Running(r) = &self.state {
                    r.stats_pending.store(false, Ordering::Release);
                    self.stats = r
                        .latest_stats
                        .lock()
                        .expect("radio stats")
                        .take()
                        .unwrap_or(s);
                } else {
                    self.stats = s;
                }
                Vec::new()
            }
            Report::Delivered {
                transfer,
                from,
                reply_to,
                msg,
                signal,
            } => {
                if let State::Running(r) = &self.state {
                    let counter = if from.is_some() {
                        &r.pending_deliveries
                    } else {
                        &r.pending_unbound
                    };
                    let _ = counter
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
                }
                vec![LinkChange::Delivered {
                    core: self.core,
                    transfer,
                    from,
                    reply_to,
                    msg,
                    signal,
                }]
            }
            Report::HelloAccepted {
                peer,
                digest,
                events,
            } => {
                self.digests.insert(peer, digest);
                let mut changes: Vec<_> = events
                    .into_iter()
                    .flat_map(|e| self.on_event(e, active))
                    .collect();
                // A link coming up compares the digest and records the peer
                // as heard once its path exists. A repeat hello does so here.
                if !changes.iter().any(|c| {
                    matches!(c,
                    LinkChange::Bound { peer: p, .. } | LinkChange::BindingUp { peer: p, .. }
                    if *p == peer)
                }) {
                    changes.push(LinkChange::HelloHeard { peer, digest });
                }
                changes
            }
            Report::Event(e) => self.on_event(e, active),
        }
    }

    /// The device is lost: the interface stops ([`Radio::stop`]). Then the
    /// device is tried again after the retry delay, which starts again at
    /// its first once the interface has stayed started for the shortest
    /// hello interval.
    fn lost(&mut self, why: &str, active: &dyn Fn(&LinkId) -> Option<usize>) -> Vec<LinkChange> {
        let State::Running(r) = std::mem::replace(&mut self.state, State::Stopped) else {
            return Vec::new();
        };
        self.state_seq = self.state_seq.wrapping_add(1);
        warn!(
            "interface {}: its radio is lost ({why}); it stops until the radio is back",
            self.iface
        );
        let since = r.since;
        let (mut out, rx) = self.stop(r, active);
        if since.elapsed().as_micros() as Time >= self.tuned.link.hello_imin {
            self.retry = RETRY_FIRST;
        }
        let delay = self.next_retry();
        out.extend(self.retried(delay, Some(rx)));
        out
    }

    /// Stop the started interface `r` (spec/link.md, Stopping and starting
    /// an interface): its task is gone, or told to stop; its attempts in
    /// flight end as lost hops, and each neighbor it had bound is reported
    /// unbound, its branches held. Its link is kept, bindings and all, for
    /// the next start to resume. The task's end closes the device, which
    /// ends its receive thread: the next try to open joins it.
    fn stop(
        &mut self,
        r: Running,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> (Vec<LinkChange>, JoinHandle<()>) {
        let mut out = Vec::new();
        match r.task.stop() {
            Ok((mut link, unread)) => {
                link.give_up_all();
                for e in link.take_events() {
                    out.extend(self.on_event(e, active));
                }
                // Starts the task ended before reading: lost too.
                for t in unread {
                    let lost = NoReply::Lost("the interface stopped".into());
                    out.extend(self.hop(t.peer, t.attempt, t.entry, Err(lost), active));
                }
                // The kept link goes on at an epoch it took at a sequence
                // wrap: persisted here too, since the task's own report
                // of it is stale if a settings change stopped it.
                if link.boot() != r.boot {
                    out.push(LinkChange::Epoch {
                        core: self.core,
                        boot: link.boot(),
                    });
                }
                self.kept = Some(link);
            }
            Err(e) => {
                out.push(LinkChange::Failed(format!(
                    "interface {}: {e:#}",
                    self.iface
                )));
            }
        }
        self.free = false;
        self.bound.clear();
        let core = self.core;
        for (peer, _) in std::mem::take(&mut self.reported) {
            out.push(LinkChange::Unbound {
                core,
                peer,
                stopped: true,
            });
        }
        (out, r.rx)
    }

    /// What the link's event `e` means for the daemon.
    fn on_event(
        &mut self,
        e: radio_link::Event,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange> {
        use radio_link::Event as E;
        let core = self.core;
        match e {
            E::Delivered {
                transfer,
                from,
                reply_to,
                msg,
            } => vec![LinkChange::Delivered {
                core,
                transfer,
                from,
                reply_to,
                msg,
                signal: Signal::default(),
            }],
            E::Outcome {
                to,
                attempt,
                entry,
                key,
                reply,
                ..
            } => {
                let result = match reply {
                    ls::Reply::Accepted => Ok(HopReply::Accepted { msg_id: key.id.0 }),
                    ls::Reply::Rejected(r) => Ok(HopReply::rejected(key.id.0, r, "")),
                    ls::Reply::RejectedUnknown(code) => Ok(HopReply::Rejected {
                        msg_id: key.id.0,
                        code,
                        detail: String::new(),
                    }),
                    ls::Reply::Busy(d) => Ok(HopReply::busy(key.id.0, d)),
                    ls::Reply::BusyUnknown(code) => Ok(HopReply::Busy {
                        msg_id: key.id.0,
                        code,
                    }),
                    ls::Reply::Lost { .. } => Err(NoReply::Lost("no reply in time".into())),
                };
                self.hop(to, attempt, entry, result, active)
            }
            E::GaveUp {
                to, attempt, entry, ..
            } => {
                let lost = NoReply::Lost("the link gave up on the neighbor".into());
                self.hop(to, attempt, entry, Err(lost), active)
            }
            E::Bound {
                addr,
                peer,
                replaced,
                restarted,
            } => {
                self.bound.insert(addr, (peer, true));
                let mut out = Vec::new();
                if let Some(q) = replaced {
                    // Another node at its address: it may have restarted
                    // elsewhere, and its offers go (spec/net.md, Routing,
                    // A restarted neighbor).
                    out.push(LinkChange::Restarted { peer: q });
                    out.extend(self.report(q, false, false));
                }
                out.extend(self.report(peer, true, restarted));
                out
            }
            E::Up { addr, peer } => {
                self.set_up(addr, peer, true);
                self.report(peer, false, false)
            }
            E::Down { addr, peer } => {
                self.set_up(addr, peer, false);
                self.report(peer, false, false)
            }
            E::Unbound { addr, peer } => {
                if self.bound.get(&addr).is_some_and(|(p, _)| *p == peer) {
                    self.bound.remove(&addr);
                }
                self.report(peer, false, false)
            }
            E::HelloWanted { boot } => vec![LinkChange::HelloWanted {
                core,
                generation: self.generation,
                boot,
            }],
            E::Epoch(boot) => vec![LinkChange::Epoch { core, boot }],
        }
    }

    /// An attempt to `to` came back with `result`.
    fn hop(
        &self,
        to: PeerId,
        attempt: ls::AttemptId,
        entry: ls::EntryId,
        result: std::result::Result<HopReply, NoReply>,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange> {
        // Attempts start only over links the daemon has.
        let Some(link) = active(&LinkId::new(self.iface.clone(), to)) else {
            return vec![LinkChange::Failed(format!(
                "interface {}: an outcome for {to}, which has no link",
                self.iface
            ))];
        };
        vec![LinkChange::Hop(HopDone {
            attempt,
            entry,
            link,
            peer: to,
            session: 0,
            result,
        })]
    }

    /// Stop the task (the node stops).
    pub(super) fn shutdown(&mut self) {
        if let State::Running(r) = std::mem::replace(&mut self.state, State::Stopped) {
            let _ = r.task.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    //! One interface over a scripted RNode on two in-memory pipes
    //! (`rnode::pipe`), its events read off the loop's channel by the test.

    use std::io::{ErrorKind, Read as _, Write as _};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    const RADIO: rnode::RadioConfig = rnode::RadioConfig {
        frequency_hz: 869_525_000,
        bandwidth_hz: 500_000,
        tx_power_dbm: 14,
        spreading_factor: 7,
        coding_rate: 5,
    };

    /// An RNode on the far side of two pipes: it answers detection and
    /// echoes settings, and drops the frames it is given. Once `cut` it
    /// lets go of both pipes, as a device that is unplugged.
    fn fake_rnode(cut: Arc<AtomicBool>) -> rnode::Rnode {
        let (to_host, from_dev) = rnode::pipe();
        let (to_dev, from_host) = rnode::pipe();
        fake_device(to_host, from_host, cut);
        rnode::Rnode::open_stream(Box::new(from_dev), Box::new(to_dev), "fake", OPEN_TIMEOUT)
            .unwrap()
    }

    /// The fake RNode of [`fake_rnode`] on the device's ends of a stream.
    fn fake_device(
        mut to_host: rnode::PipeWriter,
        mut from_host: rnode::PipeReader,
        cut: Arc<AtomicBool>,
    ) {
        use rnode::protocol::cmd;
        std::thread::spawn(move || {
            let mut decoder = rnode::kiss::Decoder::default();
            let mut buf = [0; 1024];
            let mut frames = Vec::new();
            while !cut.load(Ordering::Relaxed) {
                let n = match from_host.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                    Err(_) => return,
                };
                decoder.push(&buf[..n], &mut frames);
                for f in frames.drain(..).flatten() {
                    let reply = match f.cmd {
                        cmd::DETECT => vec![cmd::DETECT_RESP],
                        cmd::FW_VERSION => vec![1, 86],
                        cmd::PLATFORM | cmd::MCU => vec![0x80],
                        cmd::DATA | cmd::LEAVE => continue,
                        _ => f.payload.clone(),
                    };
                    let _ = to_host.write_all(&rnode::kiss::encode(f.cmd, &reply));
                }
            }
        });
    }

    type Loop = tokio::sync::mpsc::UnboundedReceiver<Event<NetEvent>>;

    /// An interface whose serial path names nothing, and the loop's end of
    /// its channel.
    fn radio() -> (Radio, Loop) {
        radio_on(serial(), false).unwrap()
    }

    fn serial() -> LoraDevice {
        LoraDevice::Serial("/nonexistent/rnode".into())
    }

    fn app() -> LoraDevice {
        LoraDevice::App("ble:1".into())
    }

    /// Interface `lora0` on `device`, at address `addr`, off or not.
    fn line(device: LoraDevice, addr: Addr, off: bool) -> (LoraInterface, LoraSettings) {
        let l = LoraInterface {
            id: InterfaceId::new("lora0").unwrap(),
            device,
            txp: 14,
            addr: Some(addr),
            medium: "air".into(),
            overrides: Default::default(),
            off,
            cost: None,
            hello_s: Some(4),
        };
        let s = LoraSettings {
            radio: RADIO,
            duty: 1.0,
            addr,
            cost: 10,
            key: [7; 32],
        };
        (l, s)
    }

    /// An interface on `device` at address 1, on a node `embedded` in an
    /// application's process or not.
    fn radio_on(device: LoraDevice, embedded: bool) -> Result<(Radio, Loop)> {
        radio_at(device, false, embedded)
    }

    /// An interface on `device` at address 1, off or not.
    fn radio_at(device: LoraDevice, off: bool, embedded: bool) -> Result<(Radio, Loop)> {
        let cfg =
            crate::config::NodeConfig::parse("name a\ninterface lan quic 127.0.0.1:1\n").unwrap();
        let (l, s) = line(device, 1, off);
        // Tasks read the node clock; another test may have started it.
        let _ = crate::clock::start(None);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let r = Radio::new(&l, &s, 0, &NodeKey::generate(), &cfg, embedded, tx)?;
        Ok((r, rx))
    }

    /// Set `r` to the line of [`line`] on its serial path, at `addr`.
    fn set(r: &mut Radio, addr: Addr) -> Vec<LinkChange> {
        let (l, s) = line(serial(), addr, false);
        r.set(&l, &s, &no_link).unwrap()
    }

    /// The next event on the loop's channel.
    fn next(rx: &mut Loop) -> Event<NetEvent> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match rx.try_recv() {
                Ok(e) => return e,
                Err(_) => {
                    assert!(Instant::now() < deadline, "no event in time");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    fn no_link(_: &LinkId) -> Option<usize> {
        None
    }

    /// Hand `r` its transport events until `done` says to stop (given the
    /// generation and report of each task report).
    fn pump(r: &mut Radio, rx: &mut Loop, mut done: impl FnMut(&mut Radio, u64, &Report) -> bool) {
        loop {
            match next(rx) {
                Event::Transport(NetEvent::Radio(_, g, rep)) => {
                    let stop = done(r, g, &rep);
                    r.on_report(g, rep, &no_link);
                    if stop {
                        return;
                    }
                }
                // The retry thread's own result, after the test opened
                // the device by hand: stale.
                Event::Transport(NetEvent::Opened(_, g, res)) => {
                    assert!(r.on_opened(g, res).is_empty())
                }
                _ => panic!("not a radio event"),
            }
        }
    }

    /// The interface starts stopped and its device is missing: a try fails
    /// without stopping anything, and a stale try changes nothing. Once
    /// open, it starts at the epoch it is given. When the device goes, it
    /// stops, and what its old task reports is ignored, a failure too; a
    /// start on it comes back lost.
    #[test]
    fn a_lost_device_stops_the_interface_and_stale_reports_are_ignored() {
        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let Event::Transport(NetEvent::Opened(_, first, Err(why))) = next(&mut rx) else {
            panic!("the missing device opened");
        };
        assert!(r.on_opened(first, Err(why)).is_empty());
        let retry = r.generation;
        assert_ne!(retry, first, "a failed try is tried again");
        assert!(r.on_opened(first, Err("again".into())).is_empty());
        assert_eq!(r.generation, retry, "a stale try changes nothing");

        // The retry finds the device (here, by hand).
        let cut = Arc::new(AtomicBool::new(false));
        let dev = Device::configured(fake_rnode(cut.clone()), &RADIO).unwrap();
        let opened = r.on_opened(retry, Ok(dev));
        assert!(matches!(opened[..], [LinkChange::Opened { core: 0, .. }]));
        r.start(Some((5, None)), &no_link).unwrap();
        assert_eq!(r.status().boot, Some(5));
        let task = r.generation;

        // Its task is free.
        pump(&mut r, &mut rx, |_, g, rep| {
            assert_eq!(g, task);
            matches!(rep, Report::Free)
        });
        assert!(r.free());

        // The device goes: the task's last report says so.
        cut.store(true, Ordering::Relaxed);
        pump(&mut r, &mut rx, |_, g, rep| {
            assert_eq!(g, task);
            matches!(rep, Report::RadioLost(_))
        });
        assert_eq!(r.status().boot, None, "stopped");
        assert!(!r.free());
        assert_ne!(r.generation, task, "a try is under way");

        // The old task's reports are stale, a failure among them too.
        assert!(r.on_report(task, Report::Free, &no_link).is_empty());
        assert!(!r.free(), "a stale Free");
        let failed = r.on_report(task, Report::Failed("old".into()), &no_link);
        assert!(failed.is_empty(), "a stale failure stops nothing");
        r.hello(task, vec![0x59], 0);

        // A start while stopped comes back lost, at once.
        let peer = PeerId([2; 16]);
        r.send(vec![Attempt {
            transmit: ls::Transmit {
                attempt: ls::AttemptId(1),
                entry: ls::EntryId(1),
                link: 3,
                peer,
                key: mesh_core::MsgKey {
                    src: NodeId([1; 16]),
                    id: mesh_core::MsgId([1; 8]),
                },
                bytes: vec![0; 40].into(),
                expires: 0,
            },
            msg_id: [1; 8],
        }]);
        loop {
            if let Event::HopDone(h) = next(&mut rx) {
                assert_eq!((h.attempt, h.link, h.peer), (ls::AttemptId(1), 3, peer));
                assert!(matches!(h.result, Err(NoReply::Lost(_))));
                break;
            }
        }
    }

    /// A stopped interface keeps its link: when its device is back it
    /// resumes at the epoch it had, its neighbors bound again, but for one
    /// a network revocation named while it was stopped. Settings that make
    /// it a different link discard the kept link: the next start is fresh.
    #[test]
    fn a_stopped_interface_resumes_its_link_unless_it_is_a_different_link() {
        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(r.on_opened(g, res).is_empty());
        let cut = Arc::new(AtomicBool::new(false));
        let dev = Device::configured(fake_rnode(cut.clone()), &RADIO).unwrap();
        let opened = r.on_opened(r.generation, Ok(dev));
        assert!(matches!(
            opened[..],
            [LinkChange::Opened { fresh: true, .. }]
        ));
        r.start(Some((5, None)), &no_link).unwrap();

        // Two neighbors bound.
        let keys = [NodeKey::generate(), NodeKey::generate()];
        let ids = keys.each_ref().map(|k| NodeId(k.node_id()));
        for (k, addr) in keys.iter().zip([2, 3]) {
            assert!(r.bind(
                Bound {
                    addr,
                    boot: 0,
                    seq: 0,
                    hello_id: mesh_core::MsgId([0; 8]),
                    node: NodeId(k.node_id()),
                    public: k.public(),
                    chain: vec![NodeId(k.node_id())],
                    digest: [0; 4],
                },
                true,
            ));
        }
        let neighbors = |r: &Radio| {
            let mut n = r.status().neighbors;
            n.sort();
            n
        };
        let mut both = ids.to_vec();
        both.sort();
        while r.reported.len() < 2 {
            pump(&mut r, &mut rx, |_, _, _| true);
        }
        assert_eq!(neighbors(&r), both);

        // Only fresh hellos update the digest or signal another comparison.
        let peer = PeerId(ids[0].0);
        for seq in [0, 1] {
            r.bind(
                Bound {
                    addr: 2,
                    boot: 0,
                    seq,
                    hello_id: mesh_core::MsgId([seq as u8; 8]),
                    node: ids[0],
                    public: keys[0].public(),
                    chain: vec![ids[0]],
                    digest: [seq as u8 + 1; 4],
                },
                true,
            );
        }
        assert_eq!(r.digest(&peer), Some([0; 4]));
        pump(&mut r, &mut rx, |_, _, rep| match rep {
            Report::HelloAccepted { digest, events, .. } => {
                assert_eq!(*digest, [2; 4]);
                assert!(events.is_empty());
                true
            }
            _ => false,
        });
        assert_eq!(r.digest(&peer), Some([2; 4]));

        // The device goes: stopped, its neighbors reported unbound.
        cut.store(true, Ordering::Relaxed);
        pump(&mut r, &mut rx, |_, _, rep| {
            matches!(rep, Report::RadioLost(_))
        });
        assert_eq!((r.status().boot, neighbors(&r)), (None, vec![]));
        r.revoked(ids[1]);

        // Back: a resume at its epoch, the neighbor not revoked bound.
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        let opened = r.on_opened(r.generation, Ok(dev));
        assert!(matches!(
            opened[..],
            [LinkChange::Opened { fresh: false, .. }]
        ));
        let changes = r.start(None, &no_link).unwrap();
        assert_eq!(r.status().boot, Some(5));
        assert!(
            matches!(
                changes[..],
                [LinkChange::Bound {
                    core: 0,
                    addr: 2,
                    peer: p,
                    restarted: false,
                }] if p == peer
            ),
            "kept bindings reported immediately on resume: {changes:?}"
        );
        assert_eq!(
            neighbors(&r),
            vec![ids[0]],
            "kept neighbors visible before task reports"
        );
        let task = r.generation;
        pump(&mut r, &mut rx, |_, g, rep| {
            g == task && matches!(rep, Report::Free)
        });
        assert_eq!(neighbors(&r), vec![ids[0]]);
        assert_eq!(r.digest(&peer), Some([2; 4]));

        // The transmit power alone: the same link, kept. A new address: a
        // different link, whose next start is fresh.
        let (l, mut s) = line(serial(), 1, false);
        s.radio.tx_power_dbm = 2;
        r.set(&l, &s, &no_link).unwrap();
        assert!(r.kept.is_some(), "the same link");
        set(&mut r, 4);
        assert!(r.kept.is_none(), "a different link");
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        let opened = r.on_opened(r.generation, Ok(dev));
        assert!(matches!(
            opened[..],
            [LinkChange::Opened { fresh: true, .. }]
        ));
        assert!(r.start(None, &no_link).is_err(), "nothing to resume");
        r.shutdown();
    }

    /// The receive thread of a started interface with nothing to receive
    /// sleeps until something comes: it doesn't poll. Counted from the
    /// kernel's context switches of every such thread in this process.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_idle_receive_thread_does_not_poll() {
        /// Each receive thread's voluntary context switches, by thread id.
        fn switches() -> BTreeMap<String, u64> {
            let mut out = BTreeMap::new();
            for t in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
                let comm = std::fs::read_to_string(t.path().join("comm")).unwrap_or_default();
                if comm.trim() != "radio-rx-lora0" {
                    continue;
                }
                let status = std::fs::read_to_string(t.path().join("status")).unwrap_or_default();
                if let Some(n) = status
                    .lines()
                    .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                {
                    let id = t.file_name().to_string_lossy().into_owned();
                    out.insert(id, n.trim().parse().unwrap());
                }
            }
            out
        }

        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(r.on_opened(g, res).is_empty());
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        assert!(!r.on_opened(r.generation, Ok(dev)).is_empty());
        r.start(Some((0, None)), &no_link).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let before = switches();
        assert!(!before.is_empty(), "no receive thread");
        std::thread::sleep(Duration::from_secs(1));
        let after = switches();
        for (id, n) in &before {
            if let Some(m) = after.get(id) {
                assert!(m - n < 10, "thread {id} woke {} times in 1 s", m - n);
            }
        }
        r.shutdown();
    }

    /// The application's device (spec/app.md §8): a try waits for a
    /// stream, and one that fails on it closes it, which the application
    /// sees end; the next try takes the next stream attached, here one
    /// with an RNode on it. A node with no application refuses it.
    #[test]
    fn a_try_takes_the_stream_attached_last_and_closes_one_it_fails_on() {
        let e = radio_on(app(), false).err().unwrap();
        assert!(format!("{e:#}").contains("lora app"), "{e:#}");

        let (mut r, mut rx) = radio_on(app(), true).unwrap();
        assert!(
            radio().0.attach().is_err(),
            "a serial RNode takes no stream"
        );
        r.begin().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(rx.try_recv().is_err(), "the try waits for a stream");

        // A stream with nothing on it: the application lets go at once.
        // Detection reads its end and fails, and the try lets go too.
        let (dead_tx, mut dead_rx) = r.attach().unwrap();
        drop(dead_tx);
        let Event::Transport(NetEvent::Opened(_, g, Err(why))) = next(&mut rx) else {
            panic!("a dead stream opened");
        };
        assert!(why.contains("app"), "{why}");
        let mut buf = [0; 64];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match dead_rx.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::TimedOut => {}
                Err(e) => panic!("{e}"),
            }
            assert!(Instant::now() < deadline, "the stream wasn't closed");
        }
        assert!(r.on_opened(g, Err(why)).is_empty());

        // Attached before the retry delay ends: taken when it does.
        let (to_host, from_host) = r.attach().unwrap();
        fake_device(to_host, from_host, Arc::new(AtomicBool::new(false)));
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(res.is_ok(), "the RNode on the stream opens");
        assert!(matches!(
            r.on_opened(g, res)[..],
            [LinkChange::Opened { core: 0, .. }]
        ));
        r.start(Some((0, None)), &no_link).unwrap();
        assert_eq!(r.status().boot, Some(0));
        r.shutdown();
    }

    /// A LinkHello for the interface's own address binds nothing; one
    /// signed by another node is counted as a collision.
    #[test]
    fn a_hello_at_our_own_address_is_a_collision() {
        let (mut r, _rx) = radio();
        let me = NodeId(r.node.0);
        let other = NodeId([9; 16]);
        let hello = |node, addr| Bound {
            addr,
            boot: 0,
            seq: 0,
            hello_id: mesh_core::MsgId([0; 8]),
            node,
            public: [0; 32],
            chain: Vec::new(),
            digest: [0; 4],
        };
        assert!(!r.bind(hello(me, 1), true));
        assert!(r.status().collisions.is_empty(), "our own hello");
        assert!(!r.bind(hello(other, 1), true));
        assert!(!r.bind(hello(other, 1), true));
        assert_eq!(r.status().collisions, vec![(other, 2)]);
        assert!(r.bind(hello(other, 2), true), "another address binds");
    }

    /// Status lists a neighbor while its binding is up, as `is_up` (the
    /// link's state in `Peers` and `links_up`) does: a down binding,
    /// still bound until silence drops it, isn't listed (spec/net.md,
    /// LinkHello, "Liveness").
    #[test]
    fn status_lists_the_neighbors_whose_binding_is_up() {
        use radio_link::Event as E;
        let (mut r, _rx) = radio();
        let peer = PeerId([9; 16]);
        let listed = |r: &Radio| (r.status().neighbors, r.is_up(&peer));
        r.on_event(
            E::Bound {
                addr: 2,
                peer,
                replaced: None,
                restarted: false,
            },
            &no_link,
        );
        assert_eq!(listed(&r), (vec![NodeId(peer.0)], true));
        r.on_event(E::Down { addr: 2, peer }, &no_link);
        assert_eq!(listed(&r), (vec![], false), "down, still bound");
        r.on_event(E::Up { addr: 2, peer }, &no_link);
        assert_eq!(listed(&r), (vec![NodeId(peer.0)], true));
        r.on_event(E::Unbound { addr: 2, peer }, &no_link);
        assert_eq!(listed(&r), (vec![], false));
    }

    /// An interface that is off opens nothing; turned on, it tries its
    /// device at once; turned off while started, it stops and tries
    /// nothing more, a try waiting for a stream discarded (spec/link.md,
    /// Off).
    #[test]
    fn an_interface_that_is_off_opens_nothing_until_turned_on() {
        let (mut r, mut rx) = radio_at(app(), true, true).unwrap();
        r.begin().unwrap();
        // A stream attached now isn't taken: no try waits for one.
        let (to_host, from_host) = r.attach().unwrap();
        fake_device(to_host, from_host, Arc::new(AtomicBool::new(false)));
        std::thread::sleep(Duration::from_millis(300));
        assert!(rx.try_recv().is_err(), "no try while off");
        assert_eq!(r.generation, 0);

        let (l, s) = line(app(), 3, false);
        assert!(r.set(&l, &s, &no_link).unwrap().is_empty());
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(res.is_ok(), "the stream attached while off is taken");
        assert!(matches!(
            r.on_opened(g, res)[..],
            [LinkChange::Opened { core: 0, .. }]
        ));
        r.start(Some((0, None)), &no_link).unwrap();
        assert_eq!((r.status().boot, r.tuned.link.me), (Some(0), 3));

        // Off while started: stopped, and no try follows.
        let (l, s) = line(app(), 3, true);
        assert!(r.set(&l, &s, &no_link).unwrap().is_empty());
        assert_eq!(r.status().boot, None);
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !std::iter::from_fn(|| rx.try_recv().ok())
                .any(|e| matches!(e, Event::Transport(NetEvent::Opened(..)))),
            "no try while off"
        );

        // On again, its try waits for a stream; off again discards it, and
        // the waiting try ends without taking the next stream.
        let (l, s) = line(app(), 3, false);
        r.set(&l, &s, &no_link).unwrap();
        let waiting = r.generation;
        let (l, s) = line(app(), 3, true);
        r.set(&l, &s, &no_link).unwrap();
        let Event::Transport(NetEvent::Opened(_, g, Err(why))) = next(&mut rx) else {
            panic!("the discarded try opened");
        };
        assert_eq!(g, waiting);
        assert!(why.contains("discarded"), "{why}");
        assert!(r.on_opened(g, Err(why)).is_empty());
        assert!(
            r.status().last_error.is_none(),
            "a discarded try is no error"
        );
        r.shutdown();
    }

    /// A settings change while a try is under way: the try is stale when
    /// it reports, and a new one, at once, is the current one.
    #[test]
    fn a_settings_change_discards_the_try_under_way() {
        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let first = r.generation;
        assert!(set(&mut r, 2).is_empty());
        assert_ne!(r.generation, first);
        let mut seen = Vec::new();
        while seen.len() < 2 {
            if let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) {
                seen.push(g);
                let current = g == r.generation;
                let changes = r.on_opened(g, res);
                assert!(changes.is_empty(), "the missing device never opens");
                if !current {
                    assert_eq!(g, first, "only the old try is stale");
                }
            }
        }
        seen.sort();
        assert_eq!(seen[0], first, "{seen:?}");
    }

    /// A settings change on a started interface: it stops, as for a lost
    /// device (its old task's reports are stale), and tries again at
    /// once; a new address clears the collisions seen at the old one, and
    /// the same address keeps them.
    #[test]
    fn a_settings_change_stops_a_started_interface_and_tries_again() {
        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(r.on_opened(g, res).is_empty());
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        assert!(!r.on_opened(r.generation, Ok(dev)).is_empty());
        r.start(Some((5, None)), &no_link).unwrap();
        let task = r.generation;
        pump(&mut r, &mut rx, |_, g, rep| {
            assert_eq!(g, task);
            matches!(rep, Report::Free)
        });
        let other = NodeId([9; 16]);
        let hello = Bound {
            addr: 1,
            boot: 0,
            seq: 0,
            hello_id: mesh_core::MsgId([0; 8]),
            node: other,
            public: [0; 32],
            chain: Vec::new(),
            digest: [0; 4],
        };
        assert!(!r.bind(hello, true));
        assert_eq!(r.status().collisions, vec![(other, 1)]);

        // The same address: collisions stay.
        assert!(set(&mut r, 1).is_empty(), "no neighbor was bound");
        assert_eq!(r.status().boot, None, "stopped");
        assert!(!r.free());
        assert_ne!(r.generation, task);
        assert_eq!(r.retry, RETRY_FIRST);
        assert_eq!(r.status().collisions, vec![(other, 1)]);
        assert!(r.on_report(task, Report::Free, &no_link).is_empty());
        assert!(!r.free(), "the old task is stale");
        // A new address: they go.
        assert!(set(&mut r, 2).is_empty());
        assert!(r.status().collisions.is_empty());
        assert_eq!(r.tuned.link.me, 2);
        // The try comes at once (and fails: the path names nothing).
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            assert!(Instant::now() < deadline, "no try at once");
            if let Ok(Event::Transport(NetEvent::Opened(_, g, _))) = rx.try_recv()
                && g == r.generation
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// `Report::Stats` updates coalesce to at most one queued event while
    /// preserving the latest snapshot, and an unbound (`from: None`) delivery
    /// flood saturating `MAX_PENDING_UNBOUND` does not starve bound deliveries
    /// (`I2`).
    #[test]
    fn stats_coalesce_and_unbound_flood_does_not_starve_bound_deliveries() {
        let (mut r, mut rx) = radio();
        r.begin().unwrap();
        let Event::Transport(NetEvent::Opened(_, g, res)) = next(&mut rx) else {
            panic!("not a try");
        };
        assert!(r.on_opened(g, res).is_empty());
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        assert!(!r.on_opened(r.generation, Ok(dev)).is_empty());
        r.start(Some((5, None)), &no_link).unwrap();
        let task = r.generation;
        pump(&mut r, &mut rx, |_, g, rep| {
            assert_eq!(g, task);
            matches!(rep, Report::Free)
        });

        let (pending_deliveries, pending_unbound, latest_stats, stats_pending) = match &r.state {
            State::Running(run) => (
                Arc::clone(&run.pending_deliveries),
                Arc::clone(&run.pending_unbound),
                Arc::clone(&run.latest_stats),
                Arc::clone(&run.stats_pending),
            ),
            _ => panic!("expected running radio"),
        };

        // Simulate 100 rapid stats updates before the daemon drains the single
        // coalesced `Report::Stats` notification.
        let mut s_last = radio_link::Stats::default();
        for i in 1..=100u64 {
            s_last.rx_frames = i;
            *latest_stats.lock().unwrap() = Some(s_last);
            let _ = stats_pending.swap(true, Ordering::AcqRel);
        }
        r.on_report(task, Report::Stats(radio_link::Stats::default()), &no_link);
        assert_eq!(r.stats.rx_frames, 100);
        assert!(!stats_pending.load(Ordering::Acquire));

        // Saturate the unbound delivery counter and confirm bound counter
        // remains unaffected and decrements cleanly on delivery.
        pending_unbound.store(MAX_PENDING_UNBOUND, Ordering::Release);
        assert_eq!(pending_deliveries.load(Ordering::Acquire), 0);
        pending_deliveries.store(1, Ordering::Release);
        let bound_delivery = Report::Delivered {
            transfer: TransferId {
                src: 2,
                boot: 1,
                seq: 1,
            },
            from: Some(PeerId([2; 16])),
            reply_to: None,
            msg: vec![0x51],
            signal: Signal::default(),
        };
        let changes = r.on_report(task, bound_delivery, &no_link);
        assert_eq!(changes.len(), 1);
        assert_eq!(pending_deliveries.load(Ordering::Acquire), 0);
        assert_eq!(pending_unbound.load(Ordering::Acquire), MAX_PENDING_UNBOUND);
    }

    #[test]
    fn fresh_start_updates_ephemeral_address_while_resume_keeps_it() {
        let (mut r, mut rx) = radio();

        // First fresh start applies a newly drawn ephemeral address.
        let cut = Arc::new(AtomicBool::new(false));
        let dev = Device::configured(fake_rnode(cut.clone()), &RADIO).unwrap();
        assert!(matches!(
            r.on_opened(r.generation, Ok(dev))[..],
            [LinkChange::Opened { fresh: true, .. }]
        ));
        r.start(Some((0, Some(0x4242))), &no_link).unwrap();
        assert_eq!((r.status().boot, r.status().addr), (Some(0), Some(0x4242)));

        // Stop and resume keeps both boot epoch and ephemeral address.
        cut.store(true, Ordering::Relaxed);
        pump(&mut r, &mut rx, |_, _, rep| {
            matches!(rep, Report::RadioLost(_))
        });
        let dev = Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &RADIO).unwrap();
        assert!(matches!(
            r.on_opened(r.generation, Ok(dev))[..],
            [LinkChange::Opened { fresh: false, .. }]
        ));
        r.start(None, &no_link).unwrap();
        assert_eq!((r.status().boot, r.status().addr), (Some(0), Some(0x4242)));

        // A link-changing settings update discards kept state; the next fresh
        // start takes a new boot epoch and a new ephemeral address.
        let (l, mut s2) = line(
            LoraDevice::Serial("/nonexistent/rnode".into()),
            0x4242,
            false,
        );
        s2.radio.spreading_factor = 9;
        r.set(&l, &s2, &no_link).unwrap();
        let dev =
            Device::configured(fake_rnode(Arc::new(AtomicBool::new(false))), &s2.radio).unwrap();
        assert!(matches!(
            r.on_opened(r.generation, Ok(dev))[..],
            [LinkChange::Opened { fresh: true, .. }]
        ));
        r.start(Some((1, Some(0x9999))), &no_link).unwrap();
        assert_eq!((r.status().boot, r.status().addr), (Some(1), Some(0x9999)));
        r.shutdown();
    }
}
