//! Node configuration (a small line-based file).
//!
//! ```text
//! version 1                   # the file's format (first line; none: version 0)
//! name ra
//! interface lan quic 127.0.0.1:7002   # a QUIC interface: its name, where it listens
//! interface wan quic 10.0.0.2:7002 cost 50   # another, dearer (cost: default 10)
//! interface radio lora /dev/serial/by-id/<rnode> txp 14 addr 1 medium eu
//!                             # a LoRa interface (an RNode on a serial port, or `app
//!                             # <binding>`: one the embedding application supplies,
//!                             # spec/app.md §8, the binding saying which device; no two
//!                             # share one): its transmit power (dBm), its address on the
//!                             # medium (default: random ephemeral address per fresh start,
//!                             # spec/link.md), and the medium it is on, whose radio parameters it uses
//!                             # (`node medium`, or from enrollment) but for those it
//!                             # overrides (`freq bw sf cr duty`, in that order,
//!                             # spec/enroll.md §4); `off`: kept, not running
//!                             # (cost: default the airtime of one full frame, in ms)
//! peer alice <32 hex chars node id> lan 127.0.0.1:7001
//! peer rb    <node id>              lan 127.0.0.1:7003
//! announce 9000              # the network's announce period P (s; at least 120, the same at
//!                             # every node: spec/net.md, Routing, Timing)
//! service gateway            # a service this node offers and announces (spec/app.md §4;
//!                             # one line each: 1-16 of a-z, 0-9, -)
//! public 203.0.113.5:7002     # where the first QUIC interface is reached from outside: this
//!                             # node is a gateway and announces it (spec/enroll.md §6); an IP
//!                             # address or a DNS name (auth.example.com:7002), as is a peer's
//! gateways 2                  # without `public`: keep this many gateways dialed (default 2; 0: off)
//! caps cachedref              # the only policy a real node runs (default)
//! replay_bytes 1048576        # replay cache size: copies leave at expiry or past this (default 1 MiB; 0 caches nothing)
//! ttl 21600                   # message lifetime (s)
//! slack 300                   # dedup kept this long past a message's local expiry (s;
//!                             # at most a tenth of ttl, spec/delivery.md §3)
//! keep_done 0                 # keep finished rows this long past expiry (s)
//! max_inbox 16777216          # inbox bytes per application, including per-row overhead
//! max_inbox_rows 4096         # unacknowledged rows per application
//! unicast_receiver chat       # the application unicast goes to (none: dropped, spec/app.md §3)
//! max_outbox 16777216         # pending bytes per peer (then failed hops and replay)
//! max_trees 2048              # group trees this node will hold
//! max_branches 512            # trees one neighbor may hold a branch in
//! sweep 60                    # housekeeping interval (s)
//! max_control_rows 4096       # pending join/prune groups per peer (soft state)
//! control_per_min 300         # joins, prunes and seqno requests taken per neighbor per minute
//! revoke_per_min 60           # revocations taken per neighbor per minute (reserved)
//! db /tmp/msg-node/node.db     # node database elsewhere (default <dir>/node.db)
//! storage_reserve 1048576     # free bytes kept where the database lives (then BUSY)
//! max_pending_steps 64        # steps applied but not yet durable (then inputs wait)
//! max_pending_bytes 262144    # their estimated rows, likewise
//! timer_probe 0               # ms: measure timer lateness on this host (0 = off)
//! mailbox 268435456           # serve groups as a mailbox (spec/mailbox.md), holding at most this many payload bytes in all, 1 MiB charged per group
//! mailbox_blobs 5368709120    # serve encrypted media blobs over msg-blob/1 (spec/media.md), holding at most this many ciphertext bytes in all (requires `mailbox`)
//! mailbox_blobs_dir /var/lib/tycus/blobs  # blob store directory (default <dir>/blobs; requires `mailbox_blobs`)
//! ```
//! The interface name is the stable identity of the links over it:
//! enrolled peers are stored by (interface, peer id), so peers may be
//! reordered freely, but renaming an interface that peers enrolled over is
//! a migration (`node rename-interface`). Pending transmissions name their
//! neighbor only: a configured peer's interface can be renamed, or the
//! peer moved to another interface, with nothing to migrate. A node has one or more QUIC interfaces, each
//! listening on its own address (enrollment runs over QUIC), and any number
//! of LoRa interfaces; each peer line names the QUIC interface it is
//! reached over. A LoRa interface has no peer lines: its neighbors are the
//! nodes whose LinkHello binds their address (spec/net.md, Neighbors and
//! links). A peer line means this node dials that peer, so a link is
//! configured on one side only: the other node accepts it, and refuses it
//! if it has a peer line back (spec/net.md, Connection). The first QUIC interface is the one invitations name and
//! enrolled peers are bound to.
//!
//! One neighbor may be configured on several interfaces (one peer line
//! each, with distinct names): its traffic takes the cheapest interface it
//! is up on (the interface's `cost`, estimated ms to carry one full 255 B
//! frame), and moves to another when that one goes down.
//!
//! No route is configured: routes come from the network's announces
//! (spec/net.md, Routing), each neighbor at its cheapest live
//! interface's cost. Lines starting with `#` and blank lines are ignored.
//!
//! # Versions
//!
//! The first line, `version N`, states the file's format
//! ([`CONFIG_VERSION`] is this build's); a file without one is version
//! 0, the format of #124, which version 1 reads as it is. A version above
//! this build's is refused, and so is a file that doesn't parse at its
//! stated version. Loading never writes the file: a person owns it on a
//! node, and the app writes its own at this build's version. Steps that
//! rewrite lines in memory, and a startup warning naming the lines they
//! changed, come with the first format change that needs one
//! (results/migrations.md §5).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::{CapPolicy, Config, Forwarding, Host};
pub use mesh_link::{InterfaceId, LinkId, PeerId};

/// The `node.conf` format this build writes and reads.
pub const CONFIG_VERSION: u32 = 1;

/// The version `text` states: its first line that isn't blank or a
/// comment, `version N`; none, version 0. A `version` line anywhere else,
/// or one that isn't `version <number>`, is an error naming it, and so is
/// a version above this build's.
pub fn stated_version(text: &str) -> Result<u32> {
    let mut first = true;
    let mut v = 0;
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f[0] == "version" {
            ensure!(
                first,
                "line {}: `version` is allowed only as the first line",
                n + 1
            );
            v = match f.as_slice() {
                [_, n] => n.parse().ok(),
                _ => None,
            }
            .ok_or_else(|| anyhow!("line {}: {line:?}: `version <number>`", n + 1))?;
        }
        first = false;
    }
    ensure!(
        v <= CONFIG_VERSION,
        "node.conf version {v} was written by a newer build (v{v} > {CONFIG_VERSION}): run \
         that build or newer"
    );
    Ok(v)
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub name: String,
    pub id: [u8; 16],
    /// The interface it is reached over.
    pub iface: InterfaceId,
    /// An IP address or a DNS name, looked up at each dial.
    pub addr: Host,
}

impl Peer {
    pub fn link(&self) -> LinkId {
        LinkId::new(self.iface.clone(), PeerId(self.id))
    }
}

/// The default cost of a QUIC interface (estimated ms to carry one full
/// 255 B frame).
pub const QUIC_COST: u32 = 10;

/// One of the node's QUIC interfaces.
#[derive(Clone, Debug)]
pub struct QuicInterface {
    pub id: InterfaceId,
    pub listen: SocketAddr,
    /// Its cost as a path to a neighbor ([`QUIC_COST`] by default).
    pub cost: u32,
}

/// One of the node's LoRa interfaces: an RNode, on one
/// radio medium (spec/link.md), as its line says. Its radio parameters are
/// the medium's (spec/enroll.md §4), held in the store, but for those its
/// line overrides: they, its address when ephemeral, and its default cost
/// are resolved at start ([`NodeConfig::resolve_lora`]).
#[derive(Clone, Debug, PartialEq)]
pub struct LoraInterface {
    pub id: InterfaceId,
    /// Where its RNode is.
    pub device: LoraDevice,
    /// Its transmit power, dBm: a legal choice for the device and its
    /// antenna (checked with [`rnode::RadioConfig::validate`]).
    pub txp: u8,
    /// Its address on its medium, set by hand; by default a uniformly random
    /// ephemeral address chosen on each fresh start ([`random_free_addr`]).
    pub addr: Option<mesh_link::Addr>,
    /// The medium it is on (`node medium`, or from enrollment).
    pub medium: String,
    /// The medium's radio parameters it overrides (spec/enroll.md §4,
    /// Overrides).
    pub overrides: RadioOverrides,
    /// Off: kept, but it opens no device and takes no boot epoch
    /// (spec/app.md §8, Off).
    pub off: bool,
    /// Its cost as a path to a neighbor, set by hand; by default
    /// [`airtime_cost`] at its radio parameters.
    pub cost: Option<u32>,
    /// The shortest interval of its LinkHello timer, s (spec/net.md,
    /// LinkHello, "When it is sent"). By default the one its airtime and
    /// duty cycle give (`radio_link::RadioTiming::hello_intervals`).
    pub hello_s: Option<u32>,
}

/// The radio parameters an interface sets in place of its medium's
/// (spec/enroll.md §4, Overrides); `None`: the medium's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RadioOverrides {
    pub frequency_hz: Option<u32>,
    pub bandwidth_hz: Option<u32>,
    pub spreading_factor: Option<u8>,
    pub coding_rate: Option<u8>,
    /// In units of 1/10,000 ([`crate::invite::DUTY_UNIT`]).
    pub duty: Option<u16>,
}

impl RadioOverrides {
    /// Whether it overrides nothing.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Medium parameters `m` with these in place.
    pub fn apply(&self, m: &crate::invite::RadioParams) -> crate::invite::RadioParams {
        crate::invite::RadioParams {
            frequency_hz: self.frequency_hz.unwrap_or(m.frequency_hz),
            bandwidth_hz: self.bandwidth_hz.unwrap_or(m.bandwidth_hz),
            spreading_factor: self.spreading_factor.unwrap_or(m.spreading_factor),
            coding_rate: self.coding_rate.unwrap_or(m.coding_rate),
            duty: self.duty.unwrap_or(m.duty),
        }
    }
}

/// Where a LoRa interface's RNode is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoraDevice {
    /// A serial device (absolute, e.g. a `/dev/serial/by-id/` path); with
    /// `test-support`, it may be a fake RNode's Unix socket. Only a build
    /// with the `serial` feature takes one.
    Serial(PathBuf),
    /// The application running the node in its process supplies it as a
    /// byte stream (spec/app.md §8, App-supplied radio device): `app
    /// <binding>` on the line. The binding names the device the
    /// application reaches for it (`ble:<id>`, `usb:<vid>:<pid>[:<serial>]`):
    /// one word, which the node keeps and never interprets.
    App(String),
}

impl std::fmt::Display for LoraDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoraDevice::Serial(p) => write!(f, "{}", p.display()),
            LoraDevice::App(b) => write!(f, "app {b}"),
        }
    }
}

/// A LoRa interface's settings, resolved at start from its line and the
/// medium it names ([`NodeConfig::resolve_lora`]). Zeroizes `key` on drop.
#[derive(Clone, Debug, PartialEq)]
pub struct LoraSettings {
    /// Its radio parameters (the medium's, but for the line's overrides)
    /// at the line's transmit power.
    pub radio: rnode::RadioConfig,
    /// Its duty cycle: the fraction of time the transmitter may be on,
    /// above 0 and at most 1 (`lora::Profile::duty_cycle`).
    pub duty: f64,
    /// Its address on the medium: set by hand or ephemeral random.
    pub addr: mesh_link::Addr,
    /// Its cost as a path to a neighbor.
    pub cost: u32,
    /// The medium's link key.
    pub key: [u8; 32],
}

impl Drop for LoraSettings {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.key.zeroize();
    }
}

/// Choose a uniformly random 2-byte address not in `used`
/// (spec/link.md, Conventions).
pub fn random_free_addr(used: &[mesh_link::Addr]) -> Result<mesh_link::Addr> {
    if used.len() < 32_768 {
        loop {
            let a = rand::random::<mesh_link::Addr>();
            if !used.contains(&a) {
                return Ok(a);
            }
        }
    }
    let mut seen = vec![false; 65_536];
    for &a in used {
        seen[usize::from(a)] = true;
    }
    let free: Vec<mesh_link::Addr> = seen
        .iter()
        .enumerate()
        .filter_map(|(a, &is_used)| (!is_used).then_some(a as mesh_link::Addr))
        .collect();
    ensure!(
        !free.is_empty(),
        "all 65536 addresses on this medium are in use"
    );
    Ok(free[rand::random_range(0..free.len())])
}

/// The ms on air of one full 255 B frame at these settings, rounded up:
/// what a LoRa interface's cost estimates.
pub fn airtime_cost(radio: &rnode::RadioConfig) -> u32 {
    lora::Profile::rnode(
        "lora",
        radio.spreading_factor,
        radio.bandwidth_hz,
        radio.coding_rate,
        1.0,
    )
    .airtime_ms(255)
    .ceil() as u32
}

/// The highest transmit power a lora line takes, dBm (as
/// [`rnode::RadioConfig::validate`]).
const MAX_TXP: u8 = 37;

impl LoraInterface {
    /// Its settings on medium `m` (the one it names) at `addr`: the medium's
    /// parameters with its overrides in place, within the enrollment ranges
    /// (spec/enroll.md §4).
    fn resolve(&self, m: &crate::invite::Medium, addr: mesh_link::Addr) -> Result<LoraSettings> {
        let params = self.overrides.apply(&m.radio);
        let at = || format!("interface {} on medium {}", self.id, m.name);
        params.validate().with_context(at)?;
        let radio = params.rnode(self.txp);
        radio.validate().with_context(at)?;
        Ok(LoraSettings {
            radio,
            duty: params.duty_fraction(),
            addr,
            cost: self.cost.unwrap_or_else(|| airtime_cost(&radio)),
            key: m.key,
        })
    }
}

/// A medium's radio parameters as `node medium` takes them: `freq <hz> bw
/// <hz> sf <n> cr <n> duty <fraction>`, checked (spec/enroll.md §4).
pub fn parse_radio_params(words: &[&str]) -> Result<crate::invite::RadioParams> {
    let ["freq", freq, "bw", bw, "sf", sf, "cr", cr, "duty", duty] = words else {
        bail!("radio parameters are {RADIO_PARAMS}");
    };
    let num = |what: &str, v: &str| anyhow!("{what} {v:?} is not a number; {RADIO_PARAMS}");
    let p = crate::invite::RadioParams {
        frequency_hz: freq.parse().map_err(|_| num("freq", freq))?,
        bandwidth_hz: bw.parse().map_err(|_| num("bw", bw))?,
        spreading_factor: sf.parse().map_err(|_| num("sf", sf))?,
        coding_rate: cr.parse().map_err(|_| num("cr", cr))?,
        duty: parse_duty(duty)?,
    };
    p.validate()?;
    Ok(p)
}

/// A duty cycle written as a fraction (`0.01` for 1%), in units of
/// 1/10,000 ([`crate::invite::DUTY_UNIT`]): above 0 and at most 1, with at
/// most four decimals. More are refused, not rounded.
pub fn parse_duty(s: &str) -> Result<u16> {
    let bad = || {
        anyhow!(
            "duty {s:?} must be a fraction above 0 and at most 1 with at most four decimals \
             (0.01 is 1%)"
        )
    };
    let (int, frac) = match s.split_once('.') {
        Some((i, f)) if !f.is_empty() => (i, f),
        Some(_) => return Err(bad()),
        None => (s, ""),
    };
    let digits = |d: &str| d.bytes().all(|c| c.is_ascii_digit());
    if int.is_empty() || int.len() > 5 || !digits(int) || frac.len() > 4 || !digits(frac) {
        return Err(bad());
    }
    let unit = u32::from(crate::invite::DUTY_UNIT);
    let frac_units: u32 = format!("{frac:0<4}").parse().map_err(|_| bad())?;
    let v = int.parse::<u32>().map_err(|_| bad())? * unit + frac_units;
    if !(1..=unit).contains(&v) {
        return Err(bad());
    }
    Ok(v as u16)
}

/// A duty cycle in units of 1/10,000 as [`parse_duty`] reads it: a
/// fraction (`0.01` for 1%).
pub fn render_duty(units: u16) -> String {
    let unit = crate::invite::DUTY_UNIT;
    let frac = format!("{:04}", units % unit);
    let frac = frac.trim_end_matches('0');
    if frac.is_empty() {
        format!("{}", units / unit)
    } else {
        format!("{}.{frac}", units / unit)
    }
}

const RADIO_PARAMS: &str = "`freq <hz> bw <hz> sf <n> cr <n> duty <fraction>`";

/// One of the node's interfaces, by kind.
#[derive(Clone, Debug)]
pub enum Interface {
    Quic(QuicInterface),
    Lora(LoraInterface),
}

impl Interface {
    pub fn id(&self) -> &InterfaceId {
        match self {
            Interface::Quic(q) => &q.id,
            Interface::Lora(l) => &l.id,
        }
    }
}

/// The longest radio medium name (a 1-byte length in the enrollment
/// reply, spec/enroll.md).
pub const MAX_MEDIUM_NAME: usize = 255;

/// A mailbox group's log holds at most this many payload bytes, and each
/// group served is charged this much of the mailbox's total
/// (spec/mailbox.md §3–4).
pub const MAILBOX_GROUP_BYTES: u64 = 1 << 20;

/// Minimum bytes charged per stored mailbox blob against `mailbox_blobs`
/// and staging free-space accounting (spec/media.md §5), matching filesystem
/// block and per-object metadata overhead.
pub const MIN_BLOB_CHARGED_BYTES: u64 = 4096;

/// Check a radio medium's name: 1 to [`MAX_MEDIUM_NAME`] bytes, with no
/// whitespace or `#` (it is one word of a config line).
pub fn check_medium_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= MAX_MEDIUM_NAME
            && !name.contains(|c: char| c.is_whitespace() || c == '#'),
        "medium name {name:?} must be 1 to {MAX_MEDIUM_NAME} bytes with no whitespace or '#'"
    );
    Ok(())
}

const LORA_LINE: &str = "`interface <name> lora <serial path | app <binding>> txp <dbm> \
     [addr <n>] medium <name> [freq <hz>] [bw <hz>] [sf <n>] [cr <n>] [duty <fraction>] [off] \
     [hello <s>] [cost <n>]`";
const QUIC_LINE: &str = "`interface <name> quic <addr> [cost <n>]`";

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub name: String,
    /// The interfaces, in configuration order (at least one QUIC
    /// interface: the first is [`NodeConfig::primary`]).
    pub interfaces: Vec<Interface>,
    pub peers: Vec<Peer>,
    pub core: Config,
    /// Keep finished outbox / acknowledged inbox rows this long past their
    /// message's local expiry plus the slack (s).
    pub keep_done_s: u64,
    /// Budgeted unacknowledged inbox bytes, including per-row overhead.
    pub max_inbox_bytes: u64,
    /// Unacknowledged inbox rows per application.
    pub max_inbox_rows: u64,
    /// The application unicast deliveries go to (spec/app.md §3); with
    /// none, they are dropped.
    pub unicast_receiver: Option<String>,
    pub max_outbox_bytes: u64,
    /// Housekeeping interval (s): expiry of dedup state, rows, store.
    pub sweep_s: u64,
    /// Enrollment listener (a separate port), if this node invites.
    pub enroll: Option<SocketAddr>,
    /// Groups per peer with a pending join or prune (each coalesced to the
    /// latest): beyond it, new soft state is dropped (counted) and rebuilt
    /// by the next refresh.
    pub max_control_rows: usize,
    /// Ingress budget per neighbor (per minute; burst is half): joins,
    /// prunes and hellos, and separately (reserved) revocations.
    pub control_per_min: f64,
    pub revoke_per_min: f64,
    /// The node database, when not `<dir>/node.db` (e.g. on tmpfs or a
    /// USB disk, with the identity and config kept on internal flash).
    /// Created mode 0600; one others can read is refused, so its
    /// filesystem must keep Unix modes (not FAT or exFAT).
    pub db: Option<PathBuf>,
    /// Free bytes kept where the database lives: below them (less what
    /// pending steps may still write) data and local sends are refused
    /// (`BUSY StorageLow`), so a commit never meets a full disk.
    /// Revocations and control traffic are exempt (bounded, and needed to
    /// keep the network safe).
    pub storage_reserve: u64,
    /// Steps applied in memory and not yet durable, and their estimated
    /// bytes, beyond which the daemon takes no new input until the store
    /// catches up (`daemon::sink`).
    pub max_pending_steps: u64,
    pub max_pending_bytes: u64,
    /// Run a thread measuring timer lateness every this many ms, reported
    /// in status (0: off): the timing a clocked radio task would get.
    pub timer_probe_ms: u64,
    /// The mailbox, if this node serves as one (spec/mailbox.md): the
    /// payload bytes its logs may hold in all, set by the operator. Each
    /// group served is charged [`MAILBOX_GROUP_BYTES`] of it.
    pub mailbox: Option<u64>,
    /// Encrypted media blob storage on this mailbox (spec/media.md §5):
    /// total ciphertext bytes across all served groups. Requires `mailbox`.
    pub mailbox_blobs: Option<u64>,
    /// Directory for stored mailbox blobs, when not `<dir>/blobs`. Requires
    /// `mailbox_blobs`.
    pub mailbox_blobs_dir: Option<PathBuf>,
    /// The services this node offers and announces (spec/app.md §4).
    pub services: Vec<String>,
    /// The address the primary QUIC interface is reached at from outside
    /// (a port forward may change the port): with one, this node is a
    /// gateway, announces it, and writes its host in invitations
    /// (spec/enroll.md §6). An IP address or a DNS name.
    pub public: Option<Host>,
    /// Without a public address: how many gateways to keep dialed
    /// (spec/enroll.md §6; 0: none).
    pub gateways: usize,
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex16(s: &str) -> Result<[u8; 16]> {
    ensure!(
        s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected 32 hex characters"
    );
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

impl NodeConfig {
    /// The first QUIC interface: the one invitations name, and the one an
    /// enrolled peer is bound to. Enrollment runs over QUIC only, so every
    /// node has one.
    pub fn primary(&self) -> &QuicInterface {
        self.quic_interfaces()
            .next()
            .expect("parse requires a QUIC interface")
    }

    /// The QUIC interfaces, in configuration order.
    pub fn quic_interfaces(&self) -> impl Iterator<Item = &QuicInterface> {
        self.interfaces.iter().filter_map(|i| match i {
            Interface::Quic(q) => Some(q),
            Interface::Lora(_) => None,
        })
    }

    /// The LoRa interfaces, in configuration order.
    pub fn lora_interfaces(&self) -> impl Iterator<Item = &LoraInterface> {
        self.interfaces.iter().filter_map(|i| match i {
            Interface::Lora(l) => Some(l),
            Interface::Quic(_) => None,
        })
    }

    /// Each LoRa interface's settings, in configuration order, off or
    /// not, holding media `held`: the medium it names must be held (created
    /// with `node medium`, or received on enrollment), and no two interfaces
    /// on one medium may share an address (spec/link.md, Conventions),
    /// whatever their overrides. Interfaces without an explicit `addr` draw a
    /// uniformly random address avoiding all other local interfaces on the
    /// same medium.
    pub fn resolve_lora(&self, held: &[crate::invite::Medium]) -> Result<Vec<LoraSettings>> {
        let lora: Vec<&LoraInterface> = self.lora_interfaces().collect();
        // Pre-populate all explicit addresses per medium so ephemeral draws
        // can never collide with an explicit address listed later in the file.
        let mut used_by_medium: std::collections::BTreeMap<&str, Vec<mesh_link::Addr>> =
            std::collections::BTreeMap::new();
        for (k, l) in lora.iter().enumerate() {
            if let Some(a) = l.addr {
                if let Some(j) =
                    (0..k).find(|&j| lora[j].medium == l.medium && lora[j].addr == Some(a))
                {
                    bail!(
                        "interfaces {} and {} share address {a} on medium {}",
                        lora[j].id,
                        l.id,
                        l.medium
                    );
                }
                used_by_medium.entry(&l.medium).or_default().push(a);
            }
        }
        let mut out: Vec<LoraSettings> = Vec::with_capacity(lora.len());
        for l in &lora {
            let Some(m) = held.iter().find(|m| m.name == l.medium) else {
                bail!(
                    "interface {} is on radio medium {:?}, which this node doesn't hold \
                     (create it with `node medium`, or enroll with a node that holds it)",
                    l.id,
                    l.medium
                );
            };
            let addr = match l.addr {
                Some(a) => a,
                None => {
                    let used = used_by_medium.entry(&l.medium).or_default();
                    let a = random_free_addr(used)?;
                    used.push(a);
                    a
                }
            };
            out.push(l.resolve(m, addr)?);
        }
        Ok(out)
    }

    /// The interface named `id`.
    pub fn interface(&self, id: &InterfaceId) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.id() == id)
    }

    /// Read the file at `path` ([`NodeConfig::parse`]); it is never
    /// written back.
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text)
    }

    /// Parse `text` at its stated version ([`stated_version`]).
    pub fn parse(text: &str) -> Result<Self> {
        stated_version(text)?;
        let mut name = None;
        let mut interfaces: Vec<Interface> = Vec::new();
        let mut peers: Vec<Peer> = Vec::new();
        let mut keep_done_s = 0;
        let mut storage_reserve = 1 << 20;
        let mut max_pending_steps = 64;
        let mut max_pending_bytes = 256 << 10;
        let mut timer_probe_ms = 0;
        let mut max_inbox_bytes = 16 << 20;
        let mut max_inbox_rows = 4096;
        let mut unicast_receiver = None;
        let mut max_outbox_bytes = 16 << 20;
        let mut sweep_s = 60;
        let mut enroll = None;
        let mut max_control_rows = None;
        let mut control_per_min: f64 = 300.0;
        let mut revoke_per_min: f64 = 60.0;
        let mut db = None;
        let mut mailbox = None;
        let mut mailbox_blobs = None;
        let mut mailbox_blobs_dir = None;
        let mut services: Vec<String> = Vec::new();
        let mut public = None;
        let mut gateways = 2;
        // Real links are reliable streams with durable acceptance: the
        // outbox retries until expiry.
        let mut core = Config {
            forwarding: Forwarding::Multicast,
            caps: CapPolicy::CachedRef,
            // Replay recovers a branch that lost a message (link down, or
            // its outbox over quota), and a new upstream after a reroute
            // (a partition healing), from up to this many bytes.
            replay_bytes: 1 << 20,
            // Unicast needs no capability: short-lived.
            unicast_ttl_s: Some(crate::daemon::UNICAST_TTL_S as f64),
            ..Config::default()
        };
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split_whitespace().collect();
            let err = || anyhow!("line {}: {line:?}", n + 1);
            match f.as_slice() {
                // Checked by `stated_version`.
                ["version", _] => {}
                ["name", v] => name = Some((*v).to_owned()),
                ["listen", ..] => bail!(
                    "line {}: `listen` is replaced by `interface <name> quic <addr>`: \
                     name the interface (stored state names links by it)",
                    n + 1
                ),
                ["interface", iname, kind, rest @ ..] => {
                    let id = InterfaceId::new(iname).with_context(err)?;
                    ensure!(
                        !interfaces.iter().any(|i| *i.id() == id),
                        "line {}: interface {id} is configured twice",
                        n + 1
                    );
                    let cost = |c: &[&str], form: &str| -> Result<Option<u32>> {
                        match c {
                            [] => Ok(None),
                            ["cost", c] => Ok(Some(c.parse().with_context(err)?)),
                            _ => bail!("line {}: interface lines are {form}", n + 1),
                        }
                    };
                    let i = match (*kind, rest) {
                        ("quic", [addr, c @ ..]) => Interface::Quic(QuicInterface {
                            id,
                            listen: addr.parse().with_context(err)?,
                            cost: cost(c, QUIC_LINE)?.unwrap_or(QUIC_COST),
                        }),
                        ("lora", [device, c @ ..]) => {
                            let bad =
                                || anyhow!("line {}: lora interface lines are {LORA_LINE}", n + 1);
                            let (device, c) = match (*device, c) {
                                ("app", [binding, c @ ..]) => {
                                    (LoraDevice::App((*binding).to_owned()), c)
                                }
                                ("app", []) => return Err(bad()),
                                (path, c) => {
                                    let serial = PathBuf::from(path);
                                    ensure!(
                                        serial.is_absolute(),
                                        "line {}: the serial path must be absolute",
                                        n + 1
                                    );
                                    ensure!(
                                        cfg!(feature = "serial"),
                                        "line {}: this node is built without serial ports (the \
                                         `serial` feature), so a lora interface's device can only \
                                         be `app <binding>`",
                                        n + 1
                                    );
                                    (LoraDevice::Serial(serial), c)
                                }
                            };
                            let ["txp", txp, c @ ..] = c else {
                                return Err(bad());
                            };
                            let txp: u8 = txp.parse().with_context(err)?;
                            ensure!(
                                txp <= MAX_TXP,
                                "line {}: txp {txp} dBm is above {MAX_TXP}",
                                n + 1
                            );
                            let (addr, c) = match c {
                                ["addr", a, c @ ..] => (Some(a.parse().with_context(err)?), c),
                                c => (None, c),
                            };
                            let ["medium", medium, rest @ ..] = c else {
                                return Err(bad());
                            };
                            check_medium_name(medium).with_context(err)?;
                            // The medium's parameters it overrides, in this order.
                            let mut c = rest;
                            let mut o = RadioOverrides::default();
                            if let ["freq", v, r @ ..] = c {
                                o.frequency_hz = Some(v.parse().with_context(err)?);
                                c = r;
                            }
                            if let ["bw", v, r @ ..] = c {
                                o.bandwidth_hz = Some(v.parse().with_context(err)?);
                                c = r;
                            }
                            if let ["sf", v, r @ ..] = c {
                                o.spreading_factor = Some(v.parse().with_context(err)?);
                                c = r;
                            }
                            if let ["cr", v, r @ ..] = c {
                                o.coding_rate = Some(v.parse().with_context(err)?);
                                c = r;
                            }
                            if let ["duty", v, r @ ..] = c {
                                o.duty = Some(parse_duty(v).with_context(err)?);
                                c = r;
                            }
                            let (off, c) = match c {
                                ["off", c @ ..] => (true, c),
                                c => (false, c),
                            };
                            let (hello_s, c) = match c {
                                ["hello", h, c @ ..] => {
                                    let h: u32 = h.parse().with_context(err)?;
                                    ensure!(h > 0, "line {}: hello must be at least 1 s", n + 1);
                                    (Some(h), c)
                                }
                                c => (None, c),
                            };
                            Interface::Lora(LoraInterface {
                                id,
                                device,
                                txp,
                                addr,
                                medium: (*medium).to_owned(),
                                overrides: o,
                                off,
                                cost: cost(c, LORA_LINE)?,
                                hello_s,
                            })
                        }
                        ("lora", _) => {
                            bail!("line {}: lora interface lines are {LORA_LINE}", n + 1)
                        }
                        _ => bail!(
                            "line {}: interface lines are {QUIC_LINE} or {LORA_LINE}",
                            n + 1
                        ),
                    };
                    interfaces.push(i);
                }
                ["interface", ..] => bail!(
                    "line {}: interface lines are {QUIC_LINE} or {LORA_LINE}",
                    n + 1
                ),
                ["peer", pname, id, iface, addr] => {
                    let iface = InterfaceId::new(iface).with_context(|| {
                        format!(
                            "line {}: peer lines are `peer <name> <id> <interface> <addr>`",
                            n + 1
                        )
                    })?;
                    peers.push(Peer {
                        name: (*pname).to_owned(),
                        id: unhex16(id).with_context(err)?,
                        iface,
                        addr: addr.parse().with_context(err)?,
                    })
                }
                ["peer", ..] => bail!(
                    "line {}: peer lines are `peer <name> <id> <interface> <addr>`",
                    n + 1
                ),
                ["announce", v] => core.announce_s = v.parse().with_context(err)?,
                // The other policies exist only for the simulator's
                // comparisons; a real node always runs cachedref.
                ["caps", "cachedref"] => core.caps = CapPolicy::CachedRef,
                ["caps", v] => bail!(
                    "line {}: caps {v} is not supported: real nodes only run caps cachedref",
                    n + 1
                ),
                ["replay_bytes", v] => core.replay_bytes = v.parse().with_context(err)?,
                ["ttl", v] => core.msg_ttl_s = v.parse().with_context(err)?,
                ["slack", v] => core.expiry_slack_s = v.parse().with_context(err)?,
                ["keep_done", v] => keep_done_s = v.parse().with_context(err)?,
                ["max_inbox", v] => max_inbox_bytes = v.parse().with_context(err)?,
                ["max_inbox_rows", v] => max_inbox_rows = v.parse().with_context(err)?,
                ["unicast_receiver", v] => {
                    crate::app::check_app_name(v).with_context(err)?;
                    unicast_receiver = Some((*v).to_owned());
                }
                ["storage_reserve", v] => storage_reserve = v.parse().with_context(err)?,
                ["max_pending_steps", v] => max_pending_steps = v.parse().with_context(err)?,
                ["max_pending_bytes", v] => max_pending_bytes = v.parse().with_context(err)?,
                ["timer_probe", v] => timer_probe_ms = v.parse().with_context(err)?,
                ["max_outbox", v] => max_outbox_bytes = v.parse().with_context(err)?,
                ["sweep", v] => {
                    sweep_s = v.parse().with_context(err)?;
                    // The loop sleeps until the next sweep: 0 would wake
                    // it without pause.
                    ensure!(sweep_s > 0, "line {}: sweep must be at least 1 s", n + 1);
                }
                ["enroll", v] => enroll = Some(v.parse().with_context(err)?),
                ["max_control_rows", v] => max_control_rows = Some(v.parse().with_context(err)?),
                ["control_per_min", v] => control_per_min = v.parse().with_context(err)?,
                ["revoke_per_min", v] => revoke_per_min = v.parse().with_context(err)?,
                ["db", v] => {
                    let p = PathBuf::from(v);
                    ensure!(
                        p.is_absolute(),
                        "line {}: db must be an absolute path",
                        n + 1
                    );
                    db = Some(p);
                }
                ["mailbox", v] => {
                    let total: u64 = v.parse().with_context(err)?;
                    ensure!(
                        total >= MAILBOX_GROUP_BYTES,
                        "line {}: a mailbox holds at least one group's {MAILBOX_GROUP_BYTES} bytes \
                         (spec/mailbox.md §4)",
                        n + 1
                    );
                    mailbox = Some(total);
                }
                ["mailbox_allow", tag] => {
                    // Legacy option retained as a no-op so existing node.conf
                    // files continue to start cleanly on upgrade.
                    let _ = unhex16(tag).with_context(err)?;
                }
                ["mailbox_blobs", v] => {
                    let total: u64 = v.parse().with_context(err)?;
                    ensure!(
                        total >= MIN_BLOB_CHARGED_BYTES,
                        "line {}: mailbox_blobs must be at least {MIN_BLOB_CHARGED_BYTES} bytes (spec/media.md §5)",
                        n + 1
                    );
                    mailbox_blobs = Some(total);
                }
                ["mailbox_blobs_dir", v] => {
                    let p = PathBuf::from(v);
                    ensure!(
                        p.is_absolute(),
                        "line {}: mailbox_blobs_dir must be an absolute path",
                        n + 1
                    );
                    mailbox_blobs_dir = Some(p);
                }
                ["service", v] => {
                    ensure!(
                        mesh_core::msg::valid_service(v.as_bytes()),
                        "line {}: a service is 1 to {} of a-z, 0-9 and - (spec/app.md §4)",
                        n + 1,
                        mesh_core::msg::MAX_SERVICE_LEN
                    );
                    ensure!(
                        !services.iter().any(|s| s == v),
                        "line {}: service {v} is configured twice",
                        n + 1
                    );
                    services.push((*v).to_owned());
                }
                ["public", v] => {
                    let p: Host = v.parse().with_context(err)?;
                    ensure!(
                        !p.ip().is_some_and(|ip| ip.is_unspecified()) && p.port() != 0,
                        "line {}: public must be a reachable address with a port, not {p}",
                        n + 1
                    );
                    public = Some(p);
                }
                ["gateways", v] => gateways = v.parse().with_context(err)?,
                ["max_trees", v] => core.max_trees = v.parse().with_context(err)?,
                ["max_branches", v] => {
                    core.max_branches_per_neighbor = v.parse().with_context(err)?
                }
                ["refresh", v] => {
                    core.sub_refresh_s = v.parse().with_context(err)?;
                    // A refresh due at once would wake the loop without
                    // pause.
                    ensure!(
                        core.sub_refresh_s.is_finite()
                            && core.sub_refresh_s > 0.0
                            && (3.0 * core.sub_refresh_s).is_finite(),
                        "line {}: refresh must be a finite number above 0 s",
                        n + 1
                    );
                    core.sub_expiry_s = 3.0 * core.sub_refresh_s;
                }
                _ => bail!("line {}: unrecognised {line:?}", n + 1),
            }
        }
        ensure!(
            core.msg_ttl_s.is_finite() && core.msg_ttl_s > 0.0,
            "ttl {} must be a finite number above 0 s",
            core.msg_ttl_s
        );
        ensure!(
            core.msg_ttl_s <= core.max_lifetime_s,
            "ttl {} exceeds the protocol's maximum lifetime ({} s): neighbors would refuse every message",
            core.msg_ttl_s,
            core.max_lifetime_s
        );
        ensure!(
            core.expiry_slack_s.is_finite() && core.expiry_slack_s >= 0.0,
            "slack {} must be a finite non-negative number",
            core.expiry_slack_s
        );
        // Dedup state lives for the lifetime plus the slack, which must be
        // small next to it (spec/delivery.md §3).
        ensure!(
            core.expiry_slack_s <= core.msg_ttl_s / 10.0,
            "slack {} s is more than a tenth of ttl {} s (spec/delivery.md §3): \
             set `slack` to at most {} or raise `ttl`",
            core.expiry_slack_s,
            core.msg_ttl_s,
            core.msg_ttl_s / 10.0
        );
        ensure!(
            control_per_min.is_finite() && control_per_min >= 0.0,
            "control_per_min {} must be a finite non-negative number",
            control_per_min
        );
        ensure!(
            revoke_per_min.is_finite() && revoke_per_min >= 0.0,
            "revoke_per_min {} must be a finite non-negative number",
            revoke_per_min
        );
        // Enrollment runs over QUIC only (spec/enroll.md §4).
        ensure!(
            interfaces.iter().any(|i| matches!(i, Interface::Quic(_))),
            "missing {QUIC_LINE}: enrollment runs over QUIC, so a node needs one"
        );
        for (k, l) in interfaces.iter().enumerate() {
            let Interface::Lora(l) = l else { continue };
            for m in &interfaces[..k] {
                let Interface::Lora(m) = m else { continue };
                match &l.device {
                    LoraDevice::App(b) => ensure!(
                        m.device != l.device,
                        "interfaces {} and {} have one binding, {b}",
                        m.id,
                        l.id
                    ),
                    LoraDevice::Serial(p) => ensure!(
                        m.device != l.device,
                        "interfaces {} and {} use one serial port, {}",
                        m.id,
                        l.id,
                        p.display()
                    ),
                }
                if m.medium != l.medium {
                    continue;
                }
                // Two on one medium would hear the same channel, and each
                // take the other's frames (spec/app.md §8).
                ensure!(
                    m.off || l.off,
                    "interfaces {} and {} are both on, on medium {}: at most one radio \
                     interface is on per medium, so turn one of them off",
                    m.id,
                    l.id,
                    l.medium
                );
                // Explicit addresses are checked here; unconfigured interfaces
                // draw collision-free random ephemeral addresses on fresh start
                // (spec/link.md, Conventions).
                if let (Some(a), Some(b)) = (m.addr, l.addr) {
                    ensure!(
                        a != b,
                        "interfaces {} and {} share address {a} on medium {}",
                        m.id,
                        l.id,
                        l.medium
                    );
                }
            }
        }
        for (i, p) in peers.iter().enumerate() {
            match interfaces.iter().find(|q| *q.id() == p.iface) {
                Some(Interface::Quic(_)) => {}
                Some(Interface::Lora(_)) => bail!(
                    "peer {} is on lora interface {}: peer lines are for QUIC interfaces; \
                     a radio neighbor is found by its LinkHello (spec/net.md, Neighbors and links)",
                    p.name,
                    p.iface
                ),
                None => bail!(
                    "peer {} is on interface {}, which is not configured",
                    p.name,
                    p.iface
                ),
            }
            ensure!(
                !peers[..i].iter().any(|q| q.name == p.name),
                "peer name {} is used twice",
                p.name
            );
            ensure!(
                !peers[..i].iter().any(|q| q.link() == p.link()),
                "peer {} ({}) is configured twice on interface {}",
                p.name,
                hex(&p.id),
                p.iface
            );
        }
        ensure!(
            max_pending_steps > 0 && max_pending_bytes > 0,
            "max_pending_steps and max_pending_bytes must be above 0"
        );
        // 3P is the announce lifetime, which is at most a day.
        let longest = f64::from(mesh_core::config::MAX_ANNOUNCE_LIFETIME_S) / 3.0;
        ensure!(
            (mesh_core::config::MIN_ANNOUNCE_S..=longest).contains(&core.announce_s),
            "announce {} is outside {}..={longest} s: at least the shortest announce period, \
             and three periods within the 1-day announce lifetime (spec/net.md, Routing, Timing)",
            core.announce_s,
            mesh_core::config::MIN_ANNOUNCE_S
        );
        // What this node announces must fit one announce (spec/net.md,
        // Announce, "Size"). Non-origination gateways also carry a 70-byte
        // compact MAY_GATEWAY credential, enforced once enrollment is known.
        let len = mesh_core::msg::Announce {
            seq: 0,
            addr: public.clone(),
            services: services.clone(),
            gateway_cred: None,
            metric: 0,
        }
        .message_len()?;
        ensure!(
            len <= mesh_core::msg::MAX_ANNOUNCE_LEN,
            "the services and public address make a {len}-byte announce, above {} \
             (spec/net.md, Announce): offer fewer or shorter services",
            mesh_core::msg::MAX_ANNOUNCE_LEN
        );
        ensure!(
            mailbox_blobs.is_none() || mailbox.is_some(),
            "mailbox_blobs requires mailbox to be configured (spec/media.md §5)"
        );
        ensure!(
            mailbox_blobs_dir.is_none() || mailbox_blobs.is_some(),
            "mailbox_blobs_dir requires mailbox_blobs to be configured"
        );
        let max_control_rows = match max_control_rows {
            Some(v) => v,
            None => core
                .max_trees
                .checked_mul(2)
                .ok_or_else(|| anyhow!("max_trees {} is too large", core.max_trees))?,
        };
        Ok(Self {
            name: name.ok_or_else(|| anyhow!("missing name"))?,
            interfaces,
            peers,
            core,
            keep_done_s,
            max_inbox_bytes,
            max_inbox_rows,
            unicast_receiver,
            max_outbox_bytes,
            sweep_s,
            enroll,
            max_control_rows,
            control_per_min,
            revoke_per_min,
            db,
            storage_reserve,
            max_pending_steps,
            max_pending_bytes,
            timer_probe_ms,
            mailbox,
            mailbox_blobs,
            mailbox_blobs_dir,
            services,
            public,
            gateways,
        })
    }

    pub fn render(&self) -> String {
        let mut s = format!("version {CONFIG_VERSION}\nname {}\n", self.name);
        for i in &self.interfaces {
            match i {
                Interface::Quic(q) => {
                    s += &format!("interface {} quic {}", q.id, q.listen);
                    if q.cost != QUIC_COST {
                        s += &format!(" cost {}", q.cost);
                    }
                }
                Interface::Lora(l) => {
                    s += &format!("interface {} lora {} txp {}", l.id, l.device, l.txp);
                    if let Some(a) = l.addr {
                        s += &format!(" addr {a}");
                    }
                    s += &format!(" medium {}", l.medium);
                    let o = &l.overrides;
                    if let Some(v) = o.frequency_hz {
                        s += &format!(" freq {v}");
                    }
                    if let Some(v) = o.bandwidth_hz {
                        s += &format!(" bw {v}");
                    }
                    if let Some(v) = o.spreading_factor {
                        s += &format!(" sf {v}");
                    }
                    if let Some(v) = o.coding_rate {
                        s += &format!(" cr {v}");
                    }
                    if let Some(v) = o.duty {
                        s += &format!(" duty {}", render_duty(v));
                    }
                    if l.off {
                        s += " off";
                    }
                    if let Some(h) = l.hello_s {
                        s += &format!(" hello {h}");
                    }
                    if let Some(c) = l.cost {
                        s += &format!(" cost {c}");
                    }
                }
            }
            s += "\n";
        }
        if let Some(e) = self.enroll {
            s += &format!("enroll {e}\n");
        }
        for p in &self.peers {
            s += &format!("peer {} {} {} {}\n", p.name, hex(&p.id), p.iface, p.addr);
        }
        s += &format!("announce {}\n", self.core.announce_s);
        s += &format!(
            "caps {}\nttl {}\nrefresh {}\nslack {}\nkeep_done {}\nmax_inbox {}\nmax_inbox_rows {}\nmax_outbox {}\nmax_trees {}\nmax_branches {}\nsweep {}\nreplay_bytes {}\n",
            match self.core.caps {
                CapPolicy::CachedRef => "cachedref",
                other => panic!("caps {other:?} cannot be configured on a real node"),
            },
            self.core.msg_ttl_s,
            self.core.sub_refresh_s,
            self.core.expiry_slack_s,
            self.keep_done_s,
            self.max_inbox_bytes,
            self.max_inbox_rows,
            self.max_outbox_bytes,
            self.core.max_trees,
            self.core.max_branches_per_neighbor,
            self.sweep_s,
            self.core.replay_bytes
        );
        s += &format!(
            "max_control_rows {}\ncontrol_per_min {}\nrevoke_per_min {}\n",
            self.max_control_rows, self.control_per_min, self.revoke_per_min
        );
        if let Some(db) = &self.db {
            s += &format!("db {}\n", db.display());
        }
        if let Some(r) = &self.unicast_receiver {
            s += &format!("unicast_receiver {r}\n");
        }
        s += &format!(
            "storage_reserve {}\nmax_pending_steps {}\nmax_pending_bytes {}\ntimer_probe {}\n",
            self.storage_reserve,
            self.max_pending_steps,
            self.max_pending_bytes,
            self.timer_probe_ms
        );
        if let Some(m) = self.mailbox {
            s += &format!("mailbox {m}\n");
        }
        if let Some(b) = self.mailbox_blobs {
            s += &format!("mailbox_blobs {b}\n");
        }
        if let Some(dir) = &self.mailbox_blobs_dir {
            s += &format!("mailbox_blobs_dir {}\n", dir.display());
        }
        for v in &self.services {
            s += &format!("service {v}\n");
        }
        if let Some(p) = &self.public {
            s += &format!("public {p}\n");
        }
        s += &format!("gateways {}\n", self.gateways);
        s
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    /// A floor file: no version line, the #124 shape of a phone's
    /// configuration with its saved radio interfaces (one on, one `off`).
    const FLOOR: &str = "name p
interface quic0 quic [::]:0
unicast_receiver chat
# a phone's radios
interface phone lora app ble:6F1C txp 14 medium eu
interface stick lora app usb:239a:8029:E2A1 txp 10 addr 9 medium eu off
";

    #[test]
    fn a_floor_file_loads_as_it_is_and_is_never_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.conf");
        std::fs::write(&path, FLOOR).unwrap();
        let cfg = NodeConfig::load(&path).unwrap();
        assert_eq!(stated_version(FLOOR).unwrap(), 0);
        let stated = NodeConfig::parse(&format!("version 1\n{FLOOR}")).unwrap();
        assert_eq!(
            cfg.render(),
            stated.render(),
            "version 1 reads the floor as it is"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), FLOOR, "untouched");
    }

    #[test]
    fn a_newer_or_misplaced_version_is_refused_and_nothing_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.conf");
        for (text, why) in [
            (format!("version 2\n{FLOOR}"), "written by a newer build"),
            (format!("{FLOOR}version 1\n"), "only as the first line"),
            (format!("version one\n{FLOOR}"), "`version <number>`"),
            (
                "version 1\nname a\nlisten 127.0.0.1:1\n".to_owned(),
                "`listen` is replaced",
            ),
        ] {
            std::fs::write(&path, &text).unwrap();
            let e = format!("{:#}", NodeConfig::load(&path).unwrap_err());
            assert!(e.contains(why), "{e}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        // A floor file that doesn't parse isn't rewritten either.
        std::fs::write(&path, "name a\nlisten 127.0.0.1:1\n").unwrap();
        assert!(NodeConfig::load(&path).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "name a\nlisten 127.0.0.1:1\n"
        );
    }

    #[test]
    fn errors_name_the_lines_of_the_file_as_it_is() {
        for text in ["name a\nbogus\n", "version 1\nname a\nbogus\n"] {
            let e = format!("{:#}", NodeConfig::parse(text).unwrap_err());
            let line = text.lines().position(|l| l == "bogus").unwrap() + 1;
            assert!(e.contains(&format!("line {line}:")), "{text:?}: {e}");
        }
    }

    #[test]
    fn what_this_build_writes_states_its_version() {
        let cfg = NodeConfig::parse(FLOOR).unwrap();
        assert!(cfg.render().starts_with("version 1\n"));
        assert_eq!(stated_version(&cfg.render()).unwrap(), CONFIG_VERSION);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_render_roundtrip() {
        let t = format!(
            "name ra\ninterface lan quic 127.0.0.1:7002\npeer rb {} lan 127.0.0.1:7003\nannounce 600\ncaps cachedref\nttl 600\nslack 60\nrefresh 30\nmax_inbox 100\nmax_inbox_rows 5\nunicast_receiver chat\n",
            hex(&[1; 16]),
        );
        let c = NodeConfig::parse(&t).unwrap();
        assert_eq!(c.core.announce_s, 600.0);
        for bad in ["119", "28801", "inf", "NaN"] {
            assert!(
                NodeConfig::parse(&format!(
                    "name a\ninterface lan quic 127.0.0.1:1\nannounce {bad}\n"
                ))
                .is_err(),
                "announce {bad}"
            );
        }
        assert!(
            NodeConfig::parse("name a\ninterface lan quic 127.0.0.1:1\nannounce 28800\n").is_ok()
        );
        assert!(
            NodeConfig::parse(&format!(
                "name a\ninterface lan quic 127.0.0.1:1\nroute {} {} 1\n",
                hex(&[2; 16]),
                hex(&[1; 16])
            ))
            .is_err(),
            "no route is configured"
        );
        assert_eq!(c.primary().id.as_str(), "lan");
        assert_eq!(c.peers[0].iface, c.primary().id);
        assert_eq!(c.core.caps, CapPolicy::CachedRef);
        assert_eq!(c.max_inbox_bytes, 100);
        assert_eq!(c.max_inbox_rows, 5);
        assert_eq!(c.unicast_receiver.as_deref(), Some("chat"));
        assert!(NodeConfig::parse("name a\ninterface lan quic 127.0.0.1:1\nttl 864000\n").is_err());
        let c2 = NodeConfig::parse(&c.render()).unwrap();
        assert_eq!(c2.render(), c.render());
    }

    #[test]
    fn services_public_and_gateways() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        let c = NodeConfig::parse(base).unwrap();
        assert!(c.services.is_empty() && c.public.is_none() && c.gateways == 2);
        let c = NodeConfig::parse(&format!(
            "{base}service gateway\nservice m-1\npublic 203.0.113.5:7002\ngateways 0\n"
        ))
        .unwrap();
        assert_eq!(c.services, ["gateway", "m-1"]);
        assert_eq!(c.public, Some("203.0.113.5:7002".parse().unwrap()));
        assert_eq!(c.gateways, 0);
        let r = NodeConfig::parse(&c.render()).unwrap();
        assert_eq!(
            (r.services, r.public, r.gateways),
            (c.services, c.public, 0)
        );
        // A DNS name, and a peer at one; both render back as written.
        let c = NodeConfig::parse(&format!(
            "{base}public example.com:47321
peer b {} lan b.example:7001
",
            hex(&[2; 16])
        ))
        .unwrap();
        assert_eq!(c.public, Some(Host::name("example.com", 47321).unwrap()));
        assert_eq!(c.peers[0].addr.to_string(), "b.example:7001");
        let r = NodeConfig::parse(&c.render()).unwrap();
        assert_eq!(
            (&r.public, r.peers[0].addr.clone()),
            (&c.public, c.peers[0].addr.clone())
        );
        for bad in [
            "service",
            "service Gateway",
            "service a_b",
            "service 12345678901234567",
            "service a\nservice a",
            "public x",
            "public auth.example.com",
            "public Auth.example.com:7002",
            "public auth.example.com:0",
            "public 0.0.0.0:7002",
            "public 203.0.113.5:0",
            "gateways -1",
        ] {
            assert!(
                NodeConfig::parse(&format!("{base}{bad}\n")).is_err(),
                "{bad}"
            );
        }
        // Too many services for one announce.
        let many: String = (0..7).map(|i| format!("service {i:016}\n")).collect();
        let e = format!(
            "{:#}",
            NodeConfig::parse(&format!("{base}{many}")).unwrap_err()
        );
        assert!(e.contains("above 233"), "{e}");
    }

    #[test]
    fn the_mailbox_line_switches_it_on() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        assert_eq!(NodeConfig::parse(base).unwrap().mailbox, None);
        let c = NodeConfig::parse(&format!("{base}mailbox {MAILBOX_GROUP_BYTES}\n")).unwrap();
        assert_eq!(c.mailbox, Some(MAILBOX_GROUP_BYTES));
        assert_eq!(NodeConfig::parse(&c.render()).unwrap().mailbox, c.mailbox);
        let below_min = format!("mailbox {}", MAILBOX_GROUP_BYTES - 1);
        for bad in [
            "mailbox",
            "mailbox x",
            "mailbox 9 group 100",
            below_min.as_str(),
        ] {
            assert!(
                NodeConfig::parse(&format!("{base}{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn legacy_mailbox_allow_lines_are_ignored_on_parse_and_omitted_on_render() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        let mailbox = format!("mailbox {MAILBOX_GROUP_BYTES}\n");
        let first = "abcdefabcdefabcdefabcdefabcdefab";
        let second = "00000000000000000000000000000002";
        let c = NodeConfig::parse(&format!(
            "{base}mailbox_allow {first}\n{mailbox}mailbox_allow {second}\nmailbox_allow {}\n",
            first.to_uppercase()
        ))
        .unwrap();
        assert_eq!(c.mailbox, Some(MAILBOX_GROUP_BYTES));
        let rendered = c.render();
        assert!(!rendered.contains("mailbox_allow"));
        assert_eq!(NodeConfig::parse(&rendered).unwrap().mailbox, c.mailbox);
        // Legacy line without `mailbox` is also tolerated so upgrades never fail.
        assert_eq!(
            NodeConfig::parse(&format!("{base}mailbox_allow {first}\n"))
                .unwrap()
                .mailbox,
            None
        );
        for bad in [
            "*",
            "1234",
            "+0000000000000000000000000000000",
            "0é00000000000000000000000000000",
        ] {
            assert!(NodeConfig::parse(&format!("{base}{mailbox}mailbox_allow {bad}\n")).is_err());
        }
    }

    #[test]
    fn mailbox_blobs_requires_mailbox_and_roundtrips() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        assert_eq!(NodeConfig::parse(base).unwrap().mailbox_blobs, None);
        assert_eq!(NodeConfig::parse(base).unwrap().mailbox_blobs_dir, None);

        // mailbox_blobs without mailbox is refused.
        assert!(NodeConfig::parse(&format!("{base}mailbox_blobs 1048576\n")).is_err());

        // Order of mailbox and mailbox_blobs does not matter.
        let c = NodeConfig::parse(&format!(
            "{base}mailbox_blobs 1048576\nmailbox_blobs_dir /tmp/blobs\nmailbox 8388608\n"
        ))
        .unwrap();
        assert_eq!(c.mailbox_blobs, Some(1_048_576));
        assert_eq!(
            c.mailbox_blobs_dir.as_deref(),
            Some(Path::new("/tmp/blobs"))
        );
        let rt = NodeConfig::parse(&c.render()).unwrap();
        assert_eq!(rt.mailbox_blobs, c.mailbox_blobs);
        assert_eq!(rt.mailbox_blobs_dir, c.mailbox_blobs_dir);

        for bad in [
            "mailbox 8388608\nmailbox_blobs",
            "mailbox 8388608\nmailbox_blobs 0",
            "mailbox 8388608\nmailbox_blobs 16",
            "mailbox 8388608\nmailbox_blobs 4095",
            "mailbox 8388608\nmailbox_blobs x",
            "mailbox 8388608\nmailbox_blobs_dir /tmp/blobs",
            "mailbox 8388608\nmailbox_blobs 4096\nmailbox_blobs_dir relative/path",
        ] {
            assert!(
                NodeConfig::parse(&format!("{base}{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn only_cachedref_caps() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        for v in ["none", "firsthop", "everyhop", "bogus"] {
            let e = NodeConfig::parse(&format!("{base}caps {v}\n")).unwrap_err();
            assert!(
                e.to_string().contains("only run caps cachedref"),
                "caps {v}: {e}"
            );
        }
        let c = NodeConfig::parse(base).unwrap();
        assert_eq!(c.core.caps, CapPolicy::CachedRef);
    }

    fn err(text: &str) -> String {
        format!("{:#}", NodeConfig::parse(text).unwrap_err())
    }

    #[test]
    fn interfaces_and_peers_are_named_explicitly() {
        let id = hex(&[1; 16]);
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        // The old forms are refused with the new syntax, never guessed.
        let e = err("name a\nlisten 127.0.0.1:1\n");
        assert!(e.contains("interface <name> quic <addr>"), "{e}");
        for old in [
            format!("peer b {id} 127.0.0.1:2 router"),
            format!("peer b {id} 127.0.0.1:2"),
        ] {
            let e = err(&format!("{base}{old}\n"));
            assert!(e.contains("peer <name> <id> <interface> <addr>"), "{e}");
        }
        assert!(err("name a\n").contains("missing `interface"));
        assert!(err("name a\ninterface 0x quic 127.0.0.1:1\n").contains("interface name"));
        let e = err(&format!("{base}interface lan quic 127.0.0.1:2\n"));
        assert!(e.contains("configured twice"), "{e}");
        let e = err(&format!("{base}interface b quic 127.0.0.1:2 price 3\n"));
        assert!(e.contains("[cost <n>]"), "{e}");
        // A peer on an interface that isn't configured.
        let e = err(&format!("{base}peer b {id} wan 127.0.0.1:2\n"));
        assert!(e.contains("interface wan, which is not configured"), "{e}");
        // The same peer twice on one interface, or one name twice.
        let e = err(&format!(
            "{base}peer b {id} lan 127.0.0.1:2\npeer c {id} lan 127.0.0.1:3\n"
        ));
        assert!(e.contains("configured twice"), "{e}");
        let e = err(&format!(
            "{base}peer b {id} lan 127.0.0.1:2\npeer b {} lan 127.0.0.1:3\n",
            hex(&[2; 16])
        ));
        assert!(e.contains("used twice"), "{e}");
    }

    #[test]
    fn one_neighbor_on_two_interfaces() {
        let id = hex(&[1; 16]);
        let base =
            "name a\ninterface lan quic 127.0.0.1:1\ninterface wan quic 127.0.0.1:2 cost 50\n";
        let c = NodeConfig::parse(&format!(
            "{base}peer b {id} lan 127.0.0.1:3\npeer b-wan {id} wan 127.0.0.1:4\n"
        ))
        .unwrap();
        assert_eq!(c.interfaces.len(), 2);
        assert_eq!(c.primary().cost, QUIC_COST);
        let Some(Interface::Quic(wan)) = c.interface(&c.peers[1].iface) else {
            panic!("wan is QUIC")
        };
        assert_eq!(wan.cost, 50);
        assert_eq!(NodeConfig::parse(&c.render()).unwrap().render(), c.render());
        // There is no router role: a role word is not part of a peer line.
        let e = err(&format!("{base}peer b {id} lan 127.0.0.1:3 endpoint\n"));
        assert!(e.contains("peer lines are"), "{e}");
    }

    const LORA: &str = "interface radio lora /dev/ttyACM0 txp 14 addr 7 medium eu";

    /// Medium `name`: 869.525 MHz, 125 kHz, SF9, 4/5, 10%.
    fn medium(name: &str) -> crate::invite::Medium {
        crate::invite::Medium {
            name: name.into(),
            key: [3; 32],
            radio: parse_radio_params(&[
                "freq",
                "869525000",
                "bw",
                "125000",
                "sf",
                "9",
                "cr",
                "5",
                "duty",
                "0.1",
            ])
            .unwrap(),
        }
    }

    #[test]
    #[cfg_attr(
        not(feature = "serial"),
        ignore = "serial paths need the serial feature"
    )]
    fn a_lora_interface_round_trips() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        let c = NodeConfig::parse(&format!("{base}{LORA}\n")).unwrap();
        let l = c.lora_interfaces().next().unwrap();
        assert_eq!(l.device, LoraDevice::Serial("/dev/ttyACM0".into()));
        assert_eq!(
            (l.txp, l.addr, l.medium.as_str(), l.cost, l.hello_s, l.off),
            (14, Some(7), "eu", None, None, false)
        );
        assert!(l.overrides.is_empty());
        assert_eq!(c.primary().id.as_str(), "lan");
        assert!(
            c.render().contains(&format!("\n{LORA}\n")),
            "{}",
            c.render()
        );
        assert_eq!(NodeConfig::parse(&c.render()).unwrap().render(), c.render());
        // Resolved at start: the medium's parameters at the line's power;
        // the default cost is a full frame's airtime, SF9 at 125 kHz about
        // 1.3 s.
        let s = c.resolve_lora(&[medium("us"), medium("eu")]).unwrap()[0].clone();
        assert_eq!(
            s.radio,
            rnode::RadioConfig {
                frequency_hz: 869_525_000,
                bandwidth_hz: 125_000,
                spreading_factor: 9,
                coding_rate: 5,
                tx_power_dbm: 14,
            }
        );
        assert_eq!((s.addr, s.duty, s.key), (7, 0.1, [3; 32]));
        assert_eq!(s.cost, airtime_cost(&s.radio));
        assert!((1200..1400).contains(&s.cost), "{}", s.cost);
        // A medium this node doesn't hold.
        let e = format!("{:#}", c.resolve_lora(&[medium("us")]).unwrap_err());
        assert!(
            e.contains("radio medium \"eu\", which this node doesn't hold"),
            "{e}"
        );
        // Without addr: draws a random ephemeral address instead of deriving
        // from the node id.
        let c = NodeConfig::parse(&format!("{base}{}\n", LORA.replace(" addr 7", ""))).unwrap();
        assert_eq!(c.lora_interfaces().next().unwrap().addr, None);
        let r = c.render();
        assert!(r.contains("lora /dev/ttyACM0 txp 14 medium eu\n"), "{r}");
        assert_eq!(NodeConfig::parse(&r).unwrap().render(), r);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..8 {
            seen.insert(c.resolve_lora(&[medium("eu")]).unwrap()[0].addr);
        }
        assert!(seen.len() > 1, "unconfigured addr should draw randomly");
        // An explicit cost is kept.
        let c = NodeConfig::parse(&format!("{base}{LORA} cost 900\n")).unwrap();
        assert_eq!(c.lora_interfaces().next().unwrap().cost, Some(900));
        let s = c.resolve_lora(&[medium("eu")]).unwrap()[0].clone();
        assert_eq!(s.cost, 900);
        let r = c.render();
        assert!(r.contains("medium eu cost 900\n"), "{r}");
        assert_eq!(NodeConfig::parse(&r).unwrap().render(), r);
        // So is an explicit shortest hello interval, before the cost.
        let c = NodeConfig::parse(&format!("{base}{LORA} hello 30 cost 900\n")).unwrap();
        assert_eq!(c.lora_interfaces().next().unwrap().hello_s, Some(30));
        let r = c.render();
        assert!(
            r.contains("txp 14 addr 7 medium eu hello 30 cost 900\n"),
            "{r}"
        );
        assert_eq!(NodeConfig::parse(&r).unwrap().render(), r);
        assert!(NodeConfig::parse(&format!("{base}{LORA} hello 0\n")).is_err());
        // A radio interface may come first: the primary is the first QUIC one.
        let c = NodeConfig::parse(&format!("name a\n{LORA}\ninterface lan quic 127.0.0.1:1\n"))
            .unwrap();
        assert_eq!(c.primary().id.as_str(), "lan");
    }

    /// The medium's parameters an interface overrides follow the medium's
    /// name, in order (spec/enroll.md §4, Overrides): resolved in place of
    /// the medium's, within the enrollment ranges, and the default cost
    /// follows them.
    #[test]
    fn a_lora_line_overrides_its_mediums_parameters() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        let app = "interface phone lora app ble:1 txp 14 addr 7 medium eu";
        let all = format!("{app} freq 915000000 bw 250000 sf 7 cr 8 duty 0.0125");
        let c = NodeConfig::parse(&format!("{base}{all} off hello 4\n")).unwrap();
        let l = c.lora_interfaces().next().unwrap();
        assert_eq!(
            l.overrides,
            RadioOverrides {
                frequency_hz: Some(915_000_000),
                bandwidth_hz: Some(250_000),
                spreading_factor: Some(7),
                coding_rate: Some(8),
                duty: Some(125),
            }
        );
        assert!(l.off);
        let r = c.render();
        assert!(r.contains(&format!("{all} off hello 4\n")), "{r}");
        assert_eq!(NodeConfig::parse(&r).unwrap().render(), r);
        let s = c.resolve_lora(&[medium("eu")]).unwrap()[0].clone();
        assert_eq!(
            (s.radio.frequency_hz, s.radio.bandwidth_hz),
            (915_000_000, 250_000)
        );
        assert_eq!((s.radio.spreading_factor, s.radio.coding_rate), (7, 8));
        assert_eq!((s.radio.tx_power_dbm, s.duty, s.key), (14, 0.0125, [3; 32]));
        assert_eq!(s.cost, airtime_cost(&s.radio));
        // One override; the rest are the medium's.
        let c = NodeConfig::parse(&format!("{base}{app} sf 12\n")).unwrap();
        let s = c.resolve_lora(&[medium("eu")]).unwrap()[0].clone();
        assert_eq!(
            (s.radio.frequency_hz, s.radio.spreading_factor, s.duty),
            (869_525_000, 12, 0.1)
        );
        // Out of order, or out of range (checked against the medium's
        // ranges when resolved).
        let e = err(&format!("{base}{app} sf 7 freq 915000000\n"));
        assert!(e.contains("interface lines are"), "{e}");
        let e = err(&format!("{base}{app} off sf 7\n"));
        assert!(e.contains("interface lines are"), "{e}");
        let e = err(&format!("{base}{app} duty 0.00001\n"));
        assert!(e.contains("at most four decimals"), "{e}");
        let c = NodeConfig::parse(&format!("{base}{app} sf 13\n")).unwrap();
        let e = format!("{:#}", c.resolve_lora(&[medium("eu")]).unwrap_err());
        assert!(
            e.contains("interface phone on medium eu") && e.contains("spreading factor"),
            "{e}"
        );
        // A medium may still be named like a parameter.
        let c = NodeConfig::parse(&format!(
            "{base}interface phone lora app ble:1 txp 14 medium sf sf 8\n"
        ))
        .unwrap();
        let l = c.lora_interfaces().next().unwrap();
        assert_eq!(
            (l.medium.as_str(), l.overrides.spreading_factor),
            ("sf", Some(8))
        );
        for (units, text) in [
            (10_000, "1"),
            (100, "0.01"),
            (125, "0.0125"),
            (5_000, "0.5"),
        ] {
            assert_eq!(render_duty(units), text);
            assert_eq!(parse_duty(text).unwrap(), units);
        }
    }

    #[test]
    #[cfg_attr(
        not(feature = "serial"),
        ignore = "serial paths need the serial feature"
    )]
    fn a_lora_line_names_its_power_and_medium() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        // The old line, with the medium's parameters before txp: refused.
        let old = "interface radio lora /dev/ttyACM0 freq 869525000 bw 125000 sf 9 cr 5 txp 14 \
                   duty 0.1 addr 7 medium eu";
        let e = err(&format!("{base}{old}\n"));
        assert!(e.contains("interface lines are"), "{e}");
        // txp and medium come together, in order: there is no line without
        // them (an interface is turned off with `off`).
        for drop in ["txp", "medium"] {
            let w: Vec<&str> = LORA.split(' ').collect();
            let k = w.iter().position(|x| *x == drop).unwrap();
            let line = [&w[..k], &w[k + 2..]].concat().join(" ");
            let e = err(&format!("{base}{line}\n"));
            assert!(e.contains("interface lines are"), "{drop}: {e}");
        }
        let e = err(&format!(
            "{base}interface radio lora /dev/ttyACM0 hello 4\n"
        ));
        assert!(e.contains("interface lines are"), "{e}");
        let e = err(&format!(
            "{base}{}\n",
            LORA.replace("txp 14 addr 7", "addr 7 txp 14")
        ));
        assert!(e.contains("interface lines are"), "{e}");
        let e = err(&format!("{base}{LORA} price 3\n"));
        assert!(e.contains("[cost <n>]"), "{e}");
        for (from, to, want) in [
            ("txp 14", "txp 38", "above 37"),
            ("txp 14", "txp -1", "line 3"),
            ("addr 7", "addr 65536", "too large"),
        ] {
            let e = err(&format!("{base}{}\n", LORA.replace(from, to)));
            assert!(e.contains(want), "{to}: {e}");
        }
        let e = err(&format!(
            "{base}{}\n",
            LORA.replace("/dev/ttyACM0", "ttyACM0")
        ));
        assert!(e.contains("absolute"), "{e}");
    }

    /// `app <binding>` as the device: the application's radio
    /// (spec/app.md §8), any number of them, no two with one binding,
    /// beside a serial one.
    #[test]
    fn lora_app_interfaces_have_distinct_bindings() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        let app = "interface phone lora app ble:6F1C txp 14 medium eu";
        let c = NodeConfig::parse(&format!("{base}{app}\n")).unwrap();
        let l = c.lora_interfaces().next().unwrap();
        assert_eq!(
            (&l.device, l.addr, l.off),
            (&LoraDevice::App("ble:6F1C".into()), None, false)
        );
        assert!(c.render().contains(&format!("{app}\n")), "{}", c.render());
        // Another binding, with an address of its own on the medium.
        let usb = "interface stick lora app usb:239a:8029:E2A1 txp 10 addr 9 medium eu off";
        let c = NodeConfig::parse(&format!("{base}{app}\n{usb}\n")).unwrap();
        assert_eq!(c.lora_interfaces().count(), 2);
        assert!(c.render().contains(&format!("{usb}\n")), "{}", c.render());
        // The same binding twice.
        let two = usb.replace("usb:239a:8029:E2A1", "ble:6F1C");
        let e = err(&format!("{base}{app}\n{two}\n"));
        assert!(
            e.contains("phone and stick have one binding, ble:6F1C"),
            "{e}"
        );
        // Off or not, two explicit interfaces on one medium may not share an
        // address; two ephemeral ones draw distinct addresses when resolved.
        let e = err(&format!(
            "{base}{}\n{usb}\n",
            app.replace("medium eu", "addr 9 medium eu")
        ));
        assert!(e.contains("share address 9 on medium eu"), "{e}");
        let c =
            NodeConfig::parse(&format!("{base}{app}\n{}\n", usb.replace(" addr 9", ""))).unwrap();
        let s = c.resolve_lora(&[medium("eu")]).unwrap();
        assert_ne!(s[0].addr, s[1].addr);
        // A binding is required.
        let e = err(&format!("{base}interface phone lora app\n"));
        assert!(e.contains("interface lines are"), "{e}");
        let e = err(&format!(
            "{base}interface phone lora app txp 14 medium eu\n"
        ));
        assert!(e.contains("interface lines are"), "{e}");
        #[cfg(feature = "serial")]
        NodeConfig::parse(&format!("{base}{app}\n{LORA} off\n")).unwrap();
    }

    /// Without the `serial` feature, a serial path is refused: the build
    /// can't open it (`cargo test -p node --no-default-features --lib`).
    #[cfg(not(feature = "serial"))]
    #[test]
    fn a_serial_path_needs_the_serial_feature() {
        let e = err(&format!("name a\ninterface lan quic 127.0.0.1:1\n{LORA}\n"));
        assert!(e.contains("built without serial ports"), "{e}");
    }

    #[test]
    #[cfg_attr(
        not(feature = "serial"),
        ignore = "serial paths need the serial feature"
    )]
    fn lora_interfaces_are_checked_together() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        // QUIC is required: enrollment runs over it.
        let e = err(&format!("name a\n{LORA}\n"));
        assert!(e.contains("enrollment runs over QUIC"), "{e}");
        let other = LORA.replace("radio", "radio2");
        // One serial port, one interface.
        let e = err(&format!(
            "{base}{LORA}\n{}\n",
            other.replace("addr 7", "addr 8")
        ));
        assert!(e.contains("one serial port"), "{e}");
        // At most one on per medium (spec/app.md §8), overrides or not;
        // others there are off.
        let two = other
            .replace("ttyACM0", "ttyACM1")
            .replace("addr 7", "addr 8");
        for line in [two.clone(), format!("{two} freq 915000000")] {
            let e = err(&format!("{base}{LORA}\n{line}\n"));
            assert!(
                e.contains("radio and radio2 are both on, on medium eu")
                    && e.contains("turn one of them off"),
                "{e}"
            );
        }
        NodeConfig::parse(&format!("{base}{LORA}\n{two} off\n")).unwrap();
        // Both on, on two media.
        NodeConfig::parse(&format!("{base}{LORA}\n{}\n", two.replace("eu", "us"))).unwrap();
        // One address per medium, off or not.
        let two = format!("{} off", two.replace("addr 8", "addr 7"));
        let e = err(&format!("{base}{LORA}\n{two}\n"));
        assert!(e.contains("share address 7 on medium eu"), "{e}");
        // The same address on another medium is fine.
        NodeConfig::parse(&format!("{base}{LORA}\n{}\n", two.replace("eu", "us"))).unwrap();
        // Overrides leave an interface on its medium for this rule.
        let e = err(&format!(
            "{base}{LORA}\n{}\n",
            two.replace(" off", " freq 915000000 off")
        ));
        assert!(e.contains("share address 7 on medium eu"), "{e}");
        // Two interfaces on one medium without addr draw distinct ephemeral
        // addresses avoiding collisions.
        let bare = |l: &str| l.replace(" addr 7", "");
        let c = NodeConfig::parse(&format!("{base}{}\n{}\n", bare(LORA), bare(&two))).unwrap();
        for _ in 0..32 {
            let s = c.resolve_lora(&[medium("eu")]).unwrap();
            assert_ne!(s[0].addr, s[1].addr);
        }
        // One explicit and one ephemeral on the same medium: never collide,
        // regardless of config order.
        let c = NodeConfig::parse(&format!("{base}{LORA}\n{}\n", bare(&two))).unwrap();
        for _ in 0..32 {
            let s = c.resolve_lora(&[medium("eu")]).unwrap();
            assert_eq!(s[0].addr, 7);
            assert_ne!(s[1].addr, 7);
        }
        let c = NodeConfig::parse(&format!(
            "{base}{}\n{}\n",
            bare(LORA),
            two.replace("addr 7", "addr 4660")
        ))
        .unwrap();
        for _ in 0..32 {
            let s = c.resolve_lora(&[medium("eu")]).unwrap();
            assert_eq!(s[1].addr, 4660);
            assert_ne!(s[0].addr, 4660);
        }
        // Radio neighbors come from LinkHello, not peer lines.
        let e = err(&format!(
            "{base}{LORA}\npeer b {} radio 127.0.0.1:2\n",
            hex(&[1; 16])
        ));
        assert!(e.contains("peer lines are for QUIC interfaces"), "{e}");
    }

    #[test]
    fn medium_parameters_parse() {
        let w = |s: &str| -> Vec<String> { s.split(' ').map(str::to_owned).collect() };
        let parse = |s: &str| {
            let v = w(s);
            parse_radio_params(&v.iter().map(String::as_str).collect::<Vec<_>>())
        };
        let p = parse("freq 915000000 bw 125000 sf 9 cr 5 duty 0.01").unwrap();
        assert_eq!(
            p,
            crate::invite::RadioParams {
                frequency_hz: 915_000_000,
                bandwidth_hz: 125_000,
                spreading_factor: 9,
                coding_rate: 5,
                duty: 100,
            }
        );
        // In order, every one.
        let e = parse("bw 125000 freq 915000000 sf 9 cr 5 duty 1").unwrap_err();
        assert!(e.to_string().contains("radio parameters are"), "{e}");
        let e = parse("freq 915000000 bw 125000 sf 9 cr 5").unwrap_err();
        assert!(e.to_string().contains("radio parameters are"), "{e}");
        let e = parse("freq 915e6 bw 125000 sf 9 cr 5 duty 1").unwrap_err();
        assert!(
            e.to_string().contains("freq \"915e6\" is not a number"),
            "{e}"
        );
        // The spec's ranges.
        for (bad, want) in [
            ("freq 100000000 bw 125000 sf 9 cr 5 duty 1", "frequency"),
            ("freq 915000000 bw 7000 sf 9 cr 5 duty 1", "bandwidth"),
            (
                "freq 915000000 bw 125000 sf 13 cr 5 duty 1",
                "spreading factor",
            ),
            ("freq 915000000 bw 125000 sf 9 cr 4 duty 1", "coding rate"),
        ] {
            let e = parse(bad).unwrap_err().to_string();
            assert!(e.contains(want), "{bad}: {e}");
        }
        // A duty cycle is a fraction, in 1/10,000: at most four decimals,
        // refused past that rather than rounded.
        for (d, units) in [
            ("1", 10_000),
            ("1.0", 10_000),
            ("1.0000", 10_000),
            ("0.5", 5_000),
            ("0.1", 1_000),
            ("0.01", 100),
            ("0.0001", 1),
            ("0.1234", 1_234),
            ("00.01", 100),
        ] {
            assert_eq!(parse_duty(d).unwrap(), units, "{d}");
        }
        for d in [
            "0", "0.0", "0.00001", "0.00005", "0.01000", "1.0001", "1.5", "2", "", ".5", "1.",
            "-0.1", "+0.1", "1e-2", "NaN", "0,01", "0.1.1", "99999999",
        ] {
            let e = parse_duty(d).unwrap_err().to_string();
            assert!(e.contains("at most four decimals"), "{d}: {e}");
        }
    }

    #[test]
    fn slack_is_at_most_a_tenth_of_the_lifetime() {
        let base = "name a\ninterface lan quic 127.0.0.1:1\n";
        // The defaults (6 h, 300 s) pass.
        NodeConfig::parse(base).unwrap();
        NodeConfig::parse(&format!("{base}ttl 3000\n")).unwrap();
        let e = err(&format!("{base}ttl 2999\n"));
        assert!(e.contains("more than a tenth of ttl 2999"), "{e}");
        NodeConfig::parse(&format!("{base}ttl 3\nslack 0.3\n")).unwrap();
        let e = err(&format!("{base}ttl 3\nslack 1\n"));
        assert!(e.contains("set `slack` to at most 0.3"), "{e}");

        // L8: NaN / Infinity / non-positive floats and max_trees overflow are rejected.
        for bad in [
            "ttl NaN\n",
            "ttl inf\n",
            "ttl 0\n",
            "ttl -5\n",
            "slack NaN\n",
            "slack -1\n",
            "refresh NaN\n",
            "refresh inf\n",
            "refresh 1e308\n",
            "control_per_min NaN\n",
            "control_per_min -1\n",
            "control_per_min inf\n",
            "revoke_per_min NaN\n",
            "revoke_per_min -1\n",
            "max_trees 18446744073709551615\n",
        ] {
            assert!(
                NodeConfig::parse(&format!("{base}{bad}")).is_err(),
                "invalid config line must be rejected: {bad:?}"
            );
        }
    }
}
