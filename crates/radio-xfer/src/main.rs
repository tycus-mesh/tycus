//! Real network messages between two RNodes, through the shared link layer.
//!
//! ```text
//! radio-xfer <port-a> <port-b> --freq <hz> --bw <hz> --txp <dbm> --sf <n> --cr <n>
//!            [--count <n>] [--drop-a <n,...>] [--drop-b <n,...>]
//!            [--lead-ms <ms>] [--access-ms <ms>]
//! ```
//!
//! Each message is a real signed network message (Ed25519 source
//! signature, capability from a group admin key). Its payload is random
//! bytes of an MLS message's size: the network treats payloads as opaque.
//! Every message goes A→B and B→A `--count` times through
//! [`radio_link::Link`], and the receiver checks the bytes, the source
//! signature and the capability. Each side owns its link scheduler, as a
//! node does, and drives the link as `radio-link`'s docs say.
//!
//! The two radios are two nodes of one network: each has its own key and a
//! credential from an origination key the tool makes up. They bind each
//! other's address by LinkHello, as nodes do: each broadcasts its hello at
//! start, and checks the other's as the network layer does (source
//! signature, the address and epoch of the transfer it came in, the chain)
//! before binding it. The receiver answers each message with a real hop
//! Reply, authenticated for the delivered message: Accepted once its bytes
//! checked out, Rejected otherwise. A message whose Reply never comes is
//! lost after the reply wait, and dropped.
//!
//! `--drop-a 2,5` discards the 2nd and 5th units radio A receives, before
//! the link sees them: deterministic loss on real hardware.
//!
//! Frequency, bandwidth and power have no defaults: they are a legal choice
//! for where the radios are.

use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use identity::NodeKey;
use mesh_core::cred::{self, Credential};
use mesh_core::ids::MsgId;
use mesh_core::msg::{
    Capability, Dest, Kind, LinkHello, NetMessage, Right, Signer as _, SourceAuth,
};
use mesh_core::{Bound, GroupTag, IngressOutcome, MsgKey, NodeId, Refusal, SEC};
use mesh_link::auth::{LinkKey, TagLen};
use mesh_link::pairkey;
use mesh_link::{InterfaceId, LORA_CAPS, PeerId, Time};
use node::crypto::{Ed25519, KeySigner, node_id};
use radio_link::{
    Admission, Config, Event, Link, MS, Message, RadioTiming, Reply, Scheduler, State, Stats,
    Stream, TransferId,
};
use rnode::protocol::Event as RadioEvent;
use rnode::{Incoming, RadioConfig, Rnode};

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(3);

/// A key for this tool's two radios only.
const TEST_KEY: LinkKey = LinkKey(*b"radio-xfer test key, not secret.");

fn opt<'a>(args: &'a [&'a str], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1])
}

fn need<T: std::str::FromStr>(args: &[&str], flag: &str) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    opt(args, flag)
        .with_context(|| format!("{flag} is required"))?
        .parse()
        .with_context(|| flag.to_string())
}

fn list(args: &[&str], flag: &str) -> Result<BTreeSet<usize>> {
    opt(args, flag)
        .map(|s| s.split(',').map(str::parse).collect::<Result<_, _>>())
        .transpose()
        .with_context(|| flag.to_string())
        .map(Option::unwrap_or_default)
}

/// A signed data message to a group, as a publisher's node sends it.
struct Sample {
    name: &'static str,
    bytes: Vec<u8>,
    group: GroupTag,
}

fn samples() -> Result<Vec<Sample>> {
    let (admin, publisher) = (NodeKey::generate(), NodeKey::generate());
    let cap = Capability::issue_with(
        &KeySigner(&admin),
        1,
        node_id(&publisher),
        Right::Publish,
        1,
    );
    let make = |name, n: u8, payload_len: usize, full_cap: bool| -> Result<Sample> {
        let mut m = NetMessage {
            id: MsgId([n; 8]),
            kind: Kind::Data,
            src: node_id(&publisher),
            dest: Dest::Group(cap.tag()),
            hop_limit: 8,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 21_600,
            priority: 0,
            cap: full_cap.then(|| cap.clone()),
            cap_ref: (!full_cap).then(|| cap.reference()),
            payload: random(payload_len),
            auth: None,
        };
        let s = KeySigner(&publisher);
        m.auth = Some(SourceAuth {
            public: s.public(),
            sig: s.sign(b"msg", &m.source_fields()),
        });
        Ok(Sample {
            name,
            bytes: m.encode()?,
            group: cap.tag(),
        })
    };
    Ok(vec![
        make("text, capability by reference (169 B MLS)", 1, 169, false)?,
        make("text, full capability (169 B MLS)", 2, 169, true)?,
        make("600 B message (445 B payload)", 3, 445, false)?,
        make("removal commit (797 B MLS)", 4, 797, false)?,
    ])
}

/// One side's node: its key (and seed), its credential chain, and its
/// message counter.
struct Identity {
    seed: [u8; 32],
    key: NodeKey,
    chain: Vec<Credential>,
    next_id: u64,
}

impl Identity {
    fn new(origination: &NodeKey, serial: u32) -> Self {
        let seed: [u8; 32] = random(32).try_into().expect("32 bytes");
        let key = NodeKey::from_secret(seed);
        let chain = vec![Credential::issue(
            &KeySigner(origination),
            key.public(),
            0,
            serial,
        )];
        Self {
            seed,
            key,
            chain,
            next_id: 0,
        }
    }

    /// This node's LinkHello for address `addr` at epoch `boot`, as
    /// `NetNode::link_hello` builds it (a fresh message id each time).
    fn hello(&mut self, addr: u16, boot: u16) -> Result<Vec<u8>> {
        self.next_id += 1;
        let mut m = NetMessage {
            id: MsgId(self.next_id.to_be_bytes()),
            kind: Kind::LinkHello,
            src: node_id(&self.key),
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: LinkHello {
                addr,
                boot,
                chain: self.chain.clone(),
                digest: [0; 4],
            }
            .encode(),
            auth: None,
        };
        m.sign(&KeySigner(&self.key));
        m.encode()
    }
}

/// The network layer's checks of a LinkHello that came in `transfer`
/// (spec/net.md, Receiving: steps 1, 2, 5, 7 and 9; this tool keeps no
/// dedup and holds no revocations): the binding it makes.
fn check_hello(msg: &[u8], transfer: TransferId, origination: &[u8; 32]) -> Result<Bound> {
    let m = NetMessage::decode(msg, &Ed25519).context("hello doesn't decode")?;
    ensure!(m.verify_source(&Ed25519), "hello signature doesn't verify");
    ensure!(
        (m.kind, m.dest) == (Kind::LinkHello, Dest::Neighbors),
        "not a LinkHello"
    );
    let public = m.auth.as_ref().expect("verified").public;
    let h = LinkHello::decode(&m.payload, &public, origination)?;
    ensure!(
        (h.addr, h.boot) == (transfer.src, transfer.boot),
        "hello for {}/{} came from {}/{}",
        h.addr,
        h.boot,
        transfer.src,
        transfer.boot
    );
    cred::check_chain(&Ed25519, &public, &h.chain, origination, &|_| false)?;
    Ok(Bound {
        addr: h.addr,
        boot: h.boot,
        seq: transfer.seq,
        hello_id: m.id,
        node: m.src,
        public,
        chain: cred::chain_ids(&Ed25519, &public, &h.chain),
        digest: h.digest,
    })
}

/// What the receiving node's network layer would check first.
fn check(received: &[u8], sent: &[u8]) -> Result<()> {
    let m = NetMessage::decode(received, &Ed25519).context("delivered message doesn't decode")?;
    // The link restamps the age when the transfer starts; all else is as sent.
    let mut aged = NetMessage::decode(sent, &Ed25519)?;
    aged.age_ms = m.age_ms;
    ensure!(
        received == aged.encode()?,
        "delivered message differs from the one sent, age aside"
    );
    ensure!(m.verify_source(&Ed25519), "source signature doesn't verify");
    if let (Some(c), Dest::Group(tag)) = (&m.cap, m.dest) {
        ensure!(
            c.valid_with(&Ed25519, tag, m.src, Right::Publish),
            "capability doesn't verify"
        );
    }
    Ok(())
}

fn random(n: usize) -> Vec<u8> {
    use std::io::Read as _;
    let mut v = vec![0; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut v))
        .expect("/dev/urandom");
    v
}

struct Side {
    name: &'static str,
    me: u16,
    id: Identity,
    radio: Rnode,
    link: Link,
    sched: Scheduler<PeerId>,
    /// Ordinals (from 1) of received units to discard.
    drop: BTreeSet<usize>,
    received: usize,
    dropped: usize,
    /// Units handed to the radio and not yet heard by the other side:
    /// (bytes, time handed, whether nothing else was outstanding then).
    in_air: VecDeque<(Vec<u8>, Time, bool)>,
    events: Vec<Event>,
}

impl Side {
    /// Take in the link's events (an outcome or a give-up, as lost, ends
    /// its attempt; a hello asked for is handed over), and start the next
    /// transfer if the interface is free. The scheduler's own events are
    /// dropped: this tool persists nothing.
    fn schedule(&mut self, now: Time) -> Result<()> {
        for e in self.link.take_events() {
            match &e {
                Event::GaveUp { to, attempt, .. } => {
                    let lost = Reply::Lost {
                        connection_replaced: false,
                    };
                    self.sched.complete(*attempt, to, lost, now)?
                }
                Event::Outcome {
                    to, attempt, reply, ..
                } => self.sched.complete(*attempt, to, *reply, now)?,
                Event::HelloWanted { boot } => {
                    let me = self.me;
                    let hello = self.id.hello(me, *boot)?;
                    self.link.hello(now, hello, now + 60 * SEC)?;
                }
                _ => {}
            }
            self.events.push(e);
        }
        if self.link.free() {
            self.sched.expire(now);
            let link = &self.link;
            if let Some((first, others)) = self
                .sched
                .poll_one_with_peers(now, |p, len| link.link_for(p, len))
            {
                self.link.start(now, first, others)?;
            }
        }
        self.sched.take_events();
        Ok(())
    }

    /// Nothing to send and no scheduler entry pending.
    fn idle(&self) -> bool {
        self.link.quiet() && self.sched.entries().all(|e| e.state != State::Pending)
    }
}

/// Delay beyond modelled airtime between handing a unit to one radio and
/// receiving it from the other.
#[derive(Default)]
struct Excess {
    min: Option<Time>,
    max: Time,
    n: u64,
}

impl Excess {
    fn add(&mut self, e: Time) {
        self.min = Some(self.min.map_or(e, |m| m.min(e)));
        self.max = self.max.max(e);
        self.n += 1;
    }

    fn range(&self) -> String {
        format!(
            "{} to {} ms over {} units",
            self.min.unwrap_or(0) / MS,
            self.max / MS,
            self.n
        )
    }
}

struct Bench {
    start: Instant,
    radio: RadioTiming,
    /// Units handed over with nothing outstanding: lead plus access.
    idle: Excess,
    /// Units handed over behind an earlier one: also their wait in the
    /// radio.
    queued: Excess,
}

impl Bench {
    fn now(&self) -> Time {
        self.start.elapsed().as_micros() as Time
    }

    /// Hand out what the links have to send, and take in what the radios
    /// heard.
    fn pump(&mut self, sides: &mut [Side; 2]) -> Result<()> {
        for side in sides.iter_mut() {
            let now = self.now();
            side.link.advance(now);
            side.schedule(now)?;
            while let Some(unit) = side.link.poll(now) {
                side.radio.send(&unit)?;
                let idle = side.in_air.is_empty();
                side.in_air.push_back((unit, self.now(), idle));
            }
        }
        for s in 0..2 {
            while let Some(item) = sides[s].radio.recv(Duration::from_millis(1))? {
                let now = self.now();
                match item {
                    Incoming::Packet(p) => {
                        let (me, other) = if s == 0 {
                            let (a, b) = sides.split_at_mut(1);
                            (&mut a[0], &mut b[0])
                        } else {
                            let (a, b) = sides.split_at_mut(1);
                            (&mut b[0], &mut a[0])
                        };
                        // The newest identical unit: a resend is byte-identical.
                        if let Some(i) = other.in_air.iter().rposition(|(u, _, _)| *u == p.data) {
                            let (unit, handed, idle) = other.in_air.remove(i).expect("just found");
                            other.in_air.drain(..i);
                            let air = self.radio.on_air(&LORA_CAPS, unit.len());
                            let e = (now - handed).saturating_sub(air);
                            if idle {
                                self.idle.add(e);
                            } else {
                                self.queued.add(e);
                            }
                        }
                        me.received += 1;
                        if me.drop.contains(&me.received) {
                            me.dropped += 1;
                            continue;
                        }
                        let jitter = |floor: Time| now % (floor + 1);
                        me.link.on_frame(now, &p.data, jitter);
                        me.schedule(now)?;
                    }
                    Incoming::Event(RadioEvent::Error(e)) => {
                        bail!("{}: device error {e:?}", sides[s].radio.path())
                    }
                    Incoming::Malformed(e) => bail!("{}: {e}", sides[s].radio.path()),
                    Incoming::Event(_) => {}
                }
            }
        }
        Ok(())
    }
}

fn diff(after: Stats, before: Stats) -> Stats {
    Stats {
        tx_frames: after.tx_frames - before.tx_frames,
        tx_bytes: after.tx_bytes - before.tx_bytes,
        tx_air: after.tx_air - before.tx_air,
        tx_data: after.tx_data - before.tx_data,
        tx_repair: after.tx_repair - before.tx_repair,
        tx_acks: after.tx_acks - before.tx_acks,
        tx_nacks: after.tx_nacks - before.tx_nacks,
        nacks_suppressed: after.nacks_suppressed - before.nacks_suppressed,
        rx_frames: after.rx_frames - before.rx_frames,
        rx_bad_tag: after.rx_bad_tag - before.rx_bad_tag,
        rx_malformed: after.rx_malformed - before.rx_malformed,
        rx_unbound: after.rx_unbound - before.rx_unbound,
        tx_replies: after.tx_replies - before.tx_replies,
        replies_lost: after.replies_lost - before.replies_lost,
        tx_hellos: after.tx_hellos - before.tx_hellos,
        tx_announces: after.tx_announces - before.tx_announces,
        tx_probes: after.tx_probes - before.tx_probes,
        tx_pongs: after.tx_pongs - before.tx_pongs,
        announces_superseded: after.announces_superseded - before.announces_superseded,
        reassembly_full: after.reassembly_full - before.reassembly_full,
        repair_rounds: after.repair_rounds - before.repair_rounds,
        gave_up: after.gave_up - before.gave_up,
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let [pa, pb, rest @ ..] = a.as_slice() else {
        bail!("usage: see the `radio-xfer` source header");
    };
    let cfg = RadioConfig {
        frequency_hz: need(rest, "--freq")?,
        bandwidth_hz: need(rest, "--bw")?,
        tx_power_dbm: need(rest, "--txp")?,
        spreading_factor: need(rest, "--sf")?,
        coding_rate: need(rest, "--cr")?,
    };
    cfg.validate()?;
    let count: usize = opt(rest, "--count")
        .map(str::parse)
        .transpose()?
        .unwrap_or(1);
    let profile = lora::Profile::rnode(
        "radio-xfer",
        cfg.spreading_factor,
        cfg.bandwidth_hz,
        cfg.coding_rate,
        1.0,
    );
    // Defaults from results/r4a_rnode.md (RAK4631, firmware 1.86): the
    // fastest delivery ran 50-260 ms over airtime, growing with the symbol
    // time, and channel access added up to about 1 s at SF9 and 0.5 s at
    // SF7 (results/r4a_xfer.md).
    let sym_ms = profile.symbol_ms();
    let lead_ms: f64 = opt(rest, "--lead-ms")
        .map(str::parse)
        .transpose()?
        .unwrap_or(if sym_ms < 2.0 {
            75.0
        } else if sym_ms < 8.0 {
            130.0
        } else {
            270.0
        });
    let access_ms: f64 = opt(rest, "--access-ms")
        .map(str::parse)
        .transpose()?
        .unwrap_or((250.0 * sym_ms).max(600.0));
    let radio = RadioTiming {
        profile,
        lead: (lead_ms * 1000.0) as Time,
        access: (access_ms * 1000.0) as Time,
    };

    let mut sides = Vec::new();
    // A boot epoch from the clock: good enough for a bench tool that isn't
    // restarted within its peer's memory. A node persists a counter.
    let boot = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as u16;
    // The network both radios' nodes belong to.
    let origination = NodeKey::generate();
    for (name, port, me, drop) in [("A", pa, 1, "--drop-a"), ("B", pb, 2, "--drop-b")] {
        let id = Identity::new(&origination, u32::from(me));
        let mut dev = Rnode::open(port, OPEN_TIMEOUT)?;
        dev.configure(&cfg, CONFIG_TIMEOUT)?;
        // The configuration every driver uses.
        let sched_cfg = link_sched::Config::for_node(&mesh_core::Config::default(), 1 << 16, 0);
        let link = Link::new(
            Config {
                iface: InterfaceId::new("lora0")?,
                me,
                boot,
                node: PeerId(id.key.node_id()),
                secret: pairkey::secret(&id.seed),
                key: TEST_KEY,
                tag: TagLen::RADIO,
                caps: LORA_CAPS,
                radio,
                floor: 50 * MS,
                absent_rounds: 3,
                round_cap: 6,
                reassembly_cap: mesh_link::REASSEMBLY_CAP,
                remember: 600_000 * MS,
                // Long enough for the receiver's Reply behind its own
                // feedback and a frame in its radio.
                reply_wait: 10_000 * MS + 4 * radio.access,
                // A short shortest interval, so the radios bind within the
                // deadline below even if a first hello is lost.
                hello_imin: radio.hello_intervals(&LORA_CAPS, Some(10_000 * MS)).0,
                hello_imax: radio.hello_intervals(&LORA_CAPS, Some(10_000 * MS)).1,
                // Longer than any run: a radio this tool talks to is never
                // dropped for silence.
                silence: 86_400 * SEC,
            },
            &sched_cfg,
        )?;
        let sched = Scheduler::new(sched_cfg)?;
        sides.push(Side {
            name,
            me,
            id,
            radio: dev,
            link,
            sched,
            drop: list(rest, drop)?,
            received: 0,
            dropped: 0,
            in_air: VecDeque::new(),
            events: Vec::new(),
        });
    }
    let mut sides: [Side; 2] = sides.try_into().map_err(|_| ()).expect("two sides");
    let t = sides[0].link.timing();
    let room = sides[0].link.frame_room(1).expect("one receiver fits");
    println!(
        "{cfg:?}\nlead {lead_ms:.0} ms, access allowance {access_ms:.0} ms; feedback slot {} ms, \
         sender wait (1 receiver) {} ms; {} B of message per frame",
        t.slot / MS,
        t.sender_wait(1) / MS,
        room
    );
    let mut bench = Bench {
        start: Instant::now(),
        radio,
        idle: Excess::default(),
        queued: Excess::default(),
    };
    // Let both radios settle, and drain what they report after configuring.
    let settle = bench.now() + 500 * MS;
    while bench.now() < settle {
        bench.pump(&mut sides)?;
    }
    // The interfaces start: each broadcasts its LinkHello on its timer,
    // and binds the other's once it checks.
    for side in sides.iter_mut() {
        side.link.announce(bench.now());
    }
    let deadline = bench.now() + 120_000 * MS;
    let peers = [
        PeerId(sides[0].id.key.node_id()),
        PeerId(sides[1].id.key.node_id()),
    ];
    while sides[0].link.neighbors().addr_of(peers[1]).is_none()
        || sides[1].link.neighbors().addr_of(peers[0]).is_none()
    {
        ensure!(bench.now() < deadline, "the radios never bound each other");
        bench.pump(&mut sides)?;
        for side in sides.iter_mut() {
            for e in std::mem::take(&mut side.events) {
                if let Event::Delivered { transfer, msg, .. } = e {
                    let b = check_hello(&msg, transfer, &origination.public())?;
                    side.link.bind(bench.now(), &b, true);
                }
            }
        }
    }
    println!(
        "bound by LinkHello: A sent {} hello frames, B {}",
        sides[0].link.stats().tx_hellos,
        sides[1].link.stats().tx_hellos
    );

    let mut failures = 0;
    // Each send is a distinct message for the scheduler.
    let mut sends: u64 = 0;
    for sample in samples()? {
        let frames = sample.bytes.len().div_ceil(room);
        println!(
            "\n{}: {} B, {frames} frames",
            sample.name,
            sample.bytes.len()
        );
        for round in 0..count {
            for (tx, rx) in [(0, 1), (1, 0)] {
                let before = [sides[0].link.stats(), sides[1].link.stats()];
                let dropped0 = sides[0].dropped + sides[1].dropped;
                sides[0].events.clear();
                sides[1].events.clear();
                let t0 = bench.now();
                let to = peers[rx];
                sends += 1;
                let req = sides[tx].link.request(Message {
                    peer: to,
                    key: MsgKey {
                        src: NodeId([0; 16]),
                        id: MsgId(sends.to_be_bytes()),
                    },
                    bytes: sample.bytes.clone(),
                    kind: radio_link::Kind::Data,
                    stream: Stream::Group(sample.group),
                    expires: NetMessage::decode(&sample.bytes, &Ed25519)?.expires_at(t0),
                })?;
                let admitted = sides[tx].sched.admit(req, t0)?;
                ensure!(
                    matches!(admitted, Admission::Queued(_)),
                    "not queued: {admitted:?}"
                );
                let (mut delivered, mut outcome) = (None, None);
                let deadline = t0 + 600_000 * MS;
                while outcome.is_none() || !(sides[0].link.quiet() && sides[1].link.quiet()) {
                    ensure!(bench.now() < deadline, "no outcome after 10 minutes");
                    bench.pump(&mut sides)?;
                    // Each side's LinkHellos go on (one per Trickle
                    // interval): bound again, not measured.
                    for side in sides.iter_mut() {
                        let (hellos, rest): (Vec<Event>, Vec<Event>) =
                            std::mem::take(&mut side.events).into_iter().partition(|e| {
                                matches!(e, Event::Delivered { msg, .. } if msg.first() == Some(&(mesh_core::msg::VERSION << 4 | Kind::LinkHello as u8)))
                            });
                        side.events = rest;
                        for e in hellos {
                            if let Event::Delivered { transfer, msg, .. } = e {
                                let b = check_hello(&msg, transfer, &origination.public())?;
                                side.link.bind(bench.now(), &b, true);
                            }
                        }
                    }
                    for e in std::mem::take(&mut sides[rx].events) {
                        if let Event::Delivered {
                            transfer,
                            reply_to,
                            msg,
                            ..
                        } = e
                        {
                            ensure!(delivered.is_none(), "delivered twice");
                            let reply_to = reply_to.context("a broadcast, not the transfer")?;
                            ensure!(
                                transfer.src == tx as u16 + 1,
                                "delivered from {}, not the sender",
                                transfer.src
                            );
                            // The receiving node's decision, its Reply.
                            let decided = match check(&msg, &sample.bytes) {
                                Ok(()) => IngressOutcome::Accepted,
                                Err(e) => {
                                    println!("  refused: {e:#}");
                                    IngressOutcome::Rejected(Refusal::Malformed)
                                }
                            };
                            sides[rx].link.reply(bench.now(), reply_to, decided);
                            delivered = Some(bench.now() - t0);
                        }
                    }
                    for e in std::mem::take(&mut sides[tx].events) {
                        match e {
                            // `None`: the link gave up on the receiver.
                            Event::Outcome { reply, .. } => {
                                outcome = Some((Some(reply), bench.now() - t0));
                            }
                            Event::GaveUp { .. } => outcome = Some((None, bench.now() - t0)),
                            Event::Delivered { .. } => bail!("the sender received a message"),
                            _ => {}
                        }
                    }
                }
                let (reply, done) = outcome.expect("loop ends with an outcome");
                let ok = reply == Some(Reply::Accepted);
                if !ok {
                    // Lost or refused: dropped, not retried.
                    sides[tx].sched.close_branch(&to, sample.group);
                    sides[tx].sched.take_events();
                }
                ensure!(sides[tx].idle(), "the sender still holds the message");
                let s = diff(sides[tx].link.stats(), before[tx]);
                let r = diff(sides[rx].link.stats(), before[rx]);
                // Every ACK or the Reply lost: delivered, yet the sender
                // never learned it.
                let unconfirmed = !ok && delivered.is_some();
                // The sender believes it arrived and it didn't.
                let phantom = ok && delivered.is_none();
                if !ok || phantom {
                    failures += 1;
                }
                println!(
                    "  #{round} {}>{}: {} | delivered {} | sender done {} ms | data {} repair {} \
                     ack {} nack {} reply {} | air: sender {} ms, receiver {} ms | dropped {}{}",
                    sides[tx].name,
                    sides[rx].name,
                    if ok {
                        "accepted".to_owned()
                    } else {
                        format!(
                            "FAILED ({})",
                            reply.map_or("gave up".into(), |r| format!("{r:?}"))
                        )
                    },
                    delivered.map_or("never".to_owned(), |d| format!("{} ms", d / MS)),
                    done / MS,
                    s.tx_data,
                    s.tx_repair,
                    r.tx_acks,
                    r.tx_nacks,
                    r.tx_replies,
                    s.tx_air / MS,
                    r.tx_air / MS,
                    sides[0].dropped + sides[1].dropped - dropped0,
                    if phantom {
                        " | COMPLETED BUT NEVER DELIVERED"
                    } else if unconfirmed {
                        " | delivered, but the sender never learned it"
                    } else {
                        ""
                    }
                );
            }
        }
    }
    println!(
        "\nhandover to reception, beyond modelled airtime:\n  \
         handed to an idle radio: {} (allowed for: lead {lead_ms:.0} ms to lead + access {:.0} ms)\n  \
         handed behind an earlier unit: {} (includes waiting in the radio)",
        bench.idle.range(),
        lead_ms + access_ms,
        bench.queued.range()
    );
    for s in &sides {
        let st = s.link.stats();
        println!(
            "{}: sent {} units ({} B), received {} ({} dropped by the shim), bad tag {}, malformed {}",
            s.name,
            st.tx_frames,
            st.tx_bytes,
            s.received,
            s.dropped,
            st.rx_bad_tag,
            st.rx_malformed
        );
    }
    let [a, b] = sides;
    a.radio.close()?;
    b.radio.close()?;
    if failures > 0 {
        bail!("{failures} transfers failed or ended inconsistently");
    }
    Ok(())
}
