//! `Link` against a scripted medium. Nothing is random.
//!
//! - Every node hears every other.
//! - Each node's radio sends what it is handed in order, one unit at a
//!   time, and defers while it hears another transmission (carrier sense),
//!   so nothing collides.
//! - A unit goes on air `lead` after it is handed over, or when the radio
//!   and the channel are free if that is later, plus an access delay a
//!   test can script per transmission.
//! - A drop rule decides, per (transmission, listener), what is lost.
//! - Every node has every other as a neighbor, peer id `[addr; 16]`,
//!   bound as if by its LinkHello. A reply rule stands in for the
//!   receiver's network layer: by default each delivery is accepted at
//!   once. Its Reply reaches the sender at once, off the air and out of
//!   the log, so the ARQ's traces and timings stand alone; with
//!   [`Net::replies_on_air`] it goes on the air like any frame.
//! - Each node drives its link with a scheduler of its own ([`Node`]), the
//!   way the module docs say a caller does.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};

use ed25519_dalek::SigningKey;
use mesh_core::{Defer, GroupTag, MsgId, NodeId, SEC};
use mesh_link::LORA_CAPS;
use mesh_link::auth::{open, open_with};

use super::*;

const KEY: LinkKey = LinkKey([9; 32]);
/// How a caller applies a give-up (spec/net.md, Custody).
const LOST: Reply = Reply::Lost {
    connection_replaced: false,
};

/// Messages expire then (and accepted ones are forgotten a minute later).
const EXPIRES: Time = 3_600 * SEC;

/// [`Net::run`] stops before then.
const HORIZON: Time = EXPIRES / 2;

fn radio() -> RadioTiming {
    RadioTiming {
        profile: lora::RNODE_SF9,
        lead: 100 * MS,
        access: 700 * MS,
    }
}

fn sched() -> link_sched::Config {
    link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    }
}

/// How long a sender waits for a Reply after the ACK.
pub(crate) const REPLY_WAIT: Time = 30 * SEC;

/// Node `a`'s Ed25519 seed and public key.
pub(crate) fn seed(a: Addr) -> [u8; 32] {
    [a as u8 | 0x80; 32]
}

pub(crate) fn public(a: Addr) -> [u8; 32] {
    SigningKey::from_bytes(&seed(a)).verifying_key().to_bytes()
}

/// What node `a`'s LinkHello binds at a receiver: address `a`, epoch
/// `boot`.
pub(crate) fn bound(a: Addr, boot: u16) -> Bound {
    Bound {
        addr: a,
        boot,
        seq: 0,
        hello_id: MsgId([0; 8]),
        node: NodeId(peer(a).0),
        public: public(a),
        chain: vec![NodeId(peer(a).0)],
        digest: [0; 4],
    }
}

/// Bind every address of `others` at `link` as a LinkHello would, without
/// the hello exchange.
pub(crate) fn bind_quietly(link: &mut Link, others: &[Addr]) {
    bind_at(link, others, 1);
}

fn bind_at(link: &mut Link, others: &[Addr], boot: u16) {
    for a in others {
        let pair = pair_key(
            &link.cfg.secret,
            link.cfg.node,
            peer(*a),
            &public(*a),
            &link.cfg.key,
        )
        .unwrap();
        link.neighbors.bind(
            *a,
            Neighbor {
                peer: peer(*a),
                public: public(*a),
                boot,
                chain: vec![peer(*a)],
                pair: pair.0,
            },
            0,
        );
    }
}

fn config(me: Addr, boot: u16) -> Config {
    Config {
        iface: InterfaceId::new("lora0").unwrap(),
        me,
        boot,
        node: peer(me),
        secret: pairkey::secret(&seed(me)),
        key: KEY,
        tag: TagLen::RADIO,
        caps: LORA_CAPS,
        radio: radio(),
        floor: 50 * MS,
        absent_rounds: 3,
        round_cap: 6,
        reassembly_cap: mesh_link::REASSEMBLY_CAP,
        remember: 600_000 * MS,
        reply_wait: REPLY_WAIT,
        hello_imin: 60 * SEC,
        hello_imax: 1920 * SEC,
        silence: 27_000 * SEC,
    }
}

pub(crate) fn peer(a: Addr) -> PeerId {
    PeerId([a as u8; 16])
}

fn addr(p: PeerId) -> Addr {
    Addr::from(p.0[0])
}

type SchedEvent = link_sched::Event<PeerId>;

/// A link and the scheduler its node owns, driven as the module docs say.
/// Derefs to the link.
struct Node {
    link: Link,
    sched: Scheduler<PeerId>,
    /// The link's events, not yet taken.
    events: Vec<Event>,
    /// The scheduler's, not yet taken.
    sched_events: Vec<SchedEvent>,
}

impl Deref for Node {
    type Target = Link;
    fn deref(&self) -> &Link {
        &self.link
    }
}

impl DerefMut for Node {
    fn deref_mut(&mut self) -> &mut Link {
        &mut self.link
    }
}

impl Node {
    /// Node `cfg.me` with neighbors `others`, events taken.
    fn new(cfg: Config, sched: link_sched::Config, others: &[Addr]) -> Self {
        let mut n = Self {
            link: Link::new(cfg, &sched).unwrap(),
            sched: Scheduler::new(sched).unwrap(),
            events: Vec::new(),
            sched_events: Vec::new(),
        };
        bind_quietly(&mut n.link, others);
        n
    }

    /// Take in the link's events; an outcome or a give-up (as lost) ends
    /// its attempt.
    fn drain(&mut self, now: Time) {
        for e in self.link.take_events() {
            match &e {
                Event::GaveUp { to, attempt, .. } => self
                    .sched
                    .complete(*attempt, to, LOST, now)
                    .expect("the attempt is in flight"),
                Event::Outcome {
                    to, attempt, reply, ..
                } => self
                    .sched
                    .complete(*attempt, to, *reply, now)
                    .expect("the attempt is in flight"),
                _ => {}
            }
            self.events.push(e);
            self.sched_events.extend(self.sched.take_events());
        }
    }

    /// Take in the link's events, and start the next transfer if the
    /// interface is free.
    fn schedule(&mut self, now: Time) {
        self.drain(now);
        if self.link.free() {
            self.sched.expire(now);
            let link = &self.link;
            if let Some((first, others)) = self
                .sched
                .poll_one_with_peers(now, |p, len| link.link_for(p, len))
            {
                self.link.start(now, first, others).unwrap();
            }
            self.sched_events.extend(self.sched.take_events());
        }
    }

    fn poll(&mut self, now: Time) -> Option<Vec<u8>> {
        self.link.advance(now);
        self.schedule(now);
        self.link.poll(now)
    }

    fn on_frame(&mut self, now: Time, unit: &[u8], jitter: impl FnOnce(Time) -> Time) {
        self.link.on_frame(now, unit, jitter);
        self.schedule(now);
    }

    fn next_wake(&self) -> Option<Time> {
        let sched = self
            .link
            .free()
            .then(|| self.sched.next_wakeup(|p, len| self.link.link_for(p, len)))
            .flatten();
        [self.link.next_wake(), sched].into_iter().flatten().min()
    }

    fn admit(&mut self, now: Time, m: Message) -> Result<Admission> {
        let a = self.sched.admit(self.link.request(m)?, now)?;
        self.sched_events.extend(self.sched.take_events());
        Ok(a)
    }

    /// Nothing to send and no scheduler entry pending (queued, in flight,
    /// or waiting for its hop outcome). Settled entries kept for dedup
    /// don't count.
    fn idle(&self) -> bool {
        self.link.quiet() && self.sched.entries().all(|e| e.state != State::Pending)
    }

    fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn take_sched_events(&mut self) -> Vec<SchedEvent> {
        std::mem::take(&mut self.sched_events)
    }
}

/// Node `cfg.me` with neighbors `others`.
fn link_with(cfg: Config, others: &[Addr]) -> Node {
    Node::new(cfg, sched(), others)
}

/// Node `me` of `n`, every other node its neighbor.
fn node(me: Addr, n: u16, boot: u16) -> Node {
    let others: Vec<Addr> = (1..=n).filter(|a| *a != me).collect();
    link_with(config(me, boot), &others)
}

fn key(n: u8) -> MsgKey {
    MsgKey {
        src: NodeId([1; 16]),
        id: MsgId([n; 8]),
    }
}

fn group(n: u8) -> GroupTag {
    GroupTag([n; 16])
}

/// Message `n`, `msg`, to `to`, as data for group 1.
fn data(to: Addr, n: u8, msg: Vec<u8>) -> Message {
    Message {
        peer: peer(to),
        key: key(n),
        bytes: msg,
        kind: Kind::Data,
        stream: Stream::Group(group(1)),
        expires: EXPIRES,
    }
}

fn revocation(to: Addr, n: u8, msg: Vec<u8>) -> Message {
    Message {
        kind: Kind::Revocation(link_sched::Revocation {
            subject: NodeId([7; 16]),
            rights: 1,
            version: 1,
            sync: false,
        }),
        ..data(to, n, msg)
    }
}

/// Queue message `n` for each of `to`.
fn send(link: &mut Node, now: Time, to: &[Addr], n: u8, msg: Vec<u8>) {
    for a in to {
        let r = link.admit(now, data(*a, n, msg.clone())).unwrap();
        assert!(matches!(r, Admission::Queued(_)), "{r:?}");
    }
}

/// One transmission as a listener would see it.
struct Tx {
    from: Addr,
    to: Addr,
    /// This sender's nth transmission, from 1.
    nth: usize,
}

type Drop = Box<dyn FnMut(&Tx) -> bool>;

/// Channel-access delay of (sender, its nth transmission).
type Access = Box<dyn FnMut(Addr, usize) -> Time>;

/// What the receiver's network layer decides about a delivery (sender,
/// receiver, message): `None`, nothing (no Reply is sent).
type Answer = Box<dyn FnMut(Addr, Addr, &[u8]) -> Option<IngressOutcome>>;

struct Net {
    now: Time,
    links: Vec<Node>,
    /// (arrival time, order) -> (listener index, unit).
    air: BTreeMap<(Time, u64), (usize, Vec<u8>)>,
    ctr: u64,
    drop: Drop,
    access: Access,
    answer: Answer,
    /// When each node's radio has sent everything handed to it.
    radio_free: Vec<Time>,
    /// When the transmission now on air ends.
    channel_free: Time,
    /// Feedback jitter every receiver draws: 0, or the whole floor.
    full_jitter: bool,
    /// Replies take the air like any frame, and are logged.
    replies_on_air: bool,
    /// A delivery's decision is durable at once, not after the slot.
    at_once: bool,
    /// Decisions not yet durable: (node index, transfer, outcome).
    deciding: Vec<(usize, ReplyTo, IngressOutcome)>,
    /// Whether each node had a transfer in flight when last looked at,
    /// and when one last ended.
    busy: Vec<bool>,
    settled: Vec<Time>,
    /// Every transmission: (sender, frame).
    log: Vec<(Addr, Frame)>,
    /// For each entry of `log`: (handed to the radio, arrived).
    times: Vec<(Time, Time)>,
    sent: Vec<usize>,
    events: Vec<Vec<Event>>,
    /// When each entry of `events` was taken.
    when: Vec<Vec<Time>>,
    /// Each node's scheduler events.
    sched_events: Vec<Vec<SchedEvent>>,
}

impl Net {
    /// Nodes with addresses 1..=n.
    fn new(n: u16, drop: Drop) -> Self {
        Self {
            now: 0,
            links: (1..=n)
                .map(|me| {
                    let mut node = link_with(config(me, 7), &[]);
                    let others: Vec<_> = (1..=n).filter(|a| *a != me).collect();
                    bind_at(&mut node.link, &others, 7);
                    node
                })
                .collect(),
            air: BTreeMap::new(),
            ctr: 0,
            drop,
            access: Box::new(|_, _| 0),
            answer: Box::new(|_, _, _| Some(IngressOutcome::Accepted)),
            radio_free: vec![0; usize::from(n)],
            channel_free: 0,
            full_jitter: false,
            replies_on_air: false,
            at_once: false,
            deciding: Vec::new(),
            busy: vec![false; usize::from(n)],
            settled: vec![0; usize::from(n)],
            log: Vec::new(),
            times: Vec::new(),
            sent: vec![0; usize::from(n)],
            events: vec![Vec::new(); usize::from(n)],
            when: vec![Vec::new(); usize::from(n)],
            sched_events: vec![Vec::new(); usize::from(n)],
        }
    }

    fn addr(i: usize) -> Addr {
        i as Addr + 1
    }

    /// Queue message `n` from `from` to each of `to`, now.
    fn send(&mut self, from: Addr, to: &[Addr], n: u8, msg: Vec<u8>) {
        let now = self.now;
        send(&mut self.links[usize::from(from) - 1], now, to, n, msg);
    }

    /// Take node `i`'s events, answering acknowledged deliveries by the
    /// reply rule.
    fn take(&mut self, i: usize) {
        let busy = self.links[i].link.transfer.is_some();
        if self.busy[i] && !busy {
            self.settled[i] = self.now;
        }
        self.busy[i] = busy;
        let new = self.links[i].take_events();
        for e in &new {
            if let Event::Delivered {
                transfer,
                reply_to: Some(reply_to),
                msg,
                ..
            } = e
                && let Some(o) = (self.answer)(transfer.src, Self::addr(i), msg)
            {
                self.deciding.push((i, *reply_to, o));
            }
        }
        self.when[i].extend(new.iter().map(|_| self.now));
        self.events[i].extend(new);
        // Durable at once, or once the node's ACK answered the slot.
        let (at_once, now, link) = (self.at_once, self.now, &mut self.links[i]);
        self.deciding.retain(|(n, reply_to, o)| {
            let durable = *n == i
                && (at_once
                    || link.answered.get(&(reply_to.transfer, reply_to.total)) == Some(&None));
            if durable {
                link.reply(now, *reply_to, *o);
            }
            !durable
        });
        let new = self.links[i].take_sched_events();
        self.sched_events[i].extend(new);
    }

    /// Run until nothing is left to do but forget accepted messages, or
    /// until [`HORIZON`] (well before messages expire).
    fn run(&mut self) {
        for _ in 0..100_000 {
            for i in 0..self.links.len() {
                // Only when it asks to be: a missed wakeup stalls the test.
                if self.links[i].next_wake().is_some_and(|t| t <= self.now) {
                    while let Some(unit) = self.links[i].poll(self.now) {
                        self.transmit(i, unit);
                    }
                }
                self.take(i);
            }
            // A Reply off the air reaches its sender at once, perhaps one
            // already taken this round.
            for i in 0..self.links.len() {
                self.take(i);
            }
            if self.air.is_empty() && self.links.iter().all(Node::idle) {
                return;
            }
            let wake = self.links.iter().filter_map(Node::next_wake).min();
            let arrival = self.air.keys().next().map(|k| k.0);
            let Some(next) = [wake, arrival].into_iter().flatten().min() else {
                return;
            };
            if next >= HORIZON {
                return;
            }
            // The scheduler reports an entry due since earlier as due then.
            self.now = next.max(self.now);
            while let Some(e) = self.air.first_entry()
                && e.key().0 <= self.now
            {
                let (to, unit) = e.remove();
                let full = self.full_jitter;
                self.links[to].on_frame(self.now, &unit, |floor| if full { floor } else { 0 });
            }
            // Events are taken at once: a receiver's network layer
            // decides at once.
            for i in 0..self.links.len() {
                self.take(i);
            }
        }
        panic!("the network never went quiet");
    }

    fn transmit(&mut self, i: usize, unit: Vec<u8>) {
        // Decrypt the outer medium layer; let the receiving link verify Reply,
        // Probe and Pong with its peer keys.
        let (plain, tag) = decrypt_unverified(&KEY, TagLen::RADIO, &unit).expect("sealed");
        if !matches!(
            plain.first().copied(),
            Some(REPLY_BYTE | PROBE_BYTE | PONG_BYTE)
        ) {
            assert!(verify_tag(&KEY, TagLen::RADIO, &plain, tag), "sealed");
        }
        let frame = Frame::decode(&plain).unwrap();
        if let Frame::Reply { to, .. } = frame
            && !self.replies_on_air
            && !self.at_once
        {
            // Off the air, but behind what this radio sent before it.
            let at = self.now.max(self.radio_free[i]);
            self.ctr += 1;
            self.air.insert((at, self.ctr), (usize::from(to) - 1, unit));
            return;
        }
        self.sent[i] += 1;
        let delay = (self.access)(Self::addr(i), self.sent[i]);
        assert!(
            delay <= radio().access,
            "a test scripted more than the allowance"
        );
        let start = (self.now + radio().lead)
            .max(self.radio_free[i])
            .max(self.channel_free)
            + delay;
        let arrives = start + radio().on_air(&LORA_CAPS, unit.len());
        self.radio_free[i] = arrives;
        self.channel_free = arrives;
        for j in (0..self.links.len()).filter(|j| *j != i) {
            let tx = Tx {
                from: Self::addr(i),
                to: Self::addr(j),
                nth: self.sent[i],
            };
            if !(self.drop)(&tx) {
                self.ctr += 1;
                self.air.insert((arrives, self.ctr), (j, unit.clone()));
            }
        }
        self.log.push((Self::addr(i), frame));
        self.times.push((self.now, arrives));
    }

    /// When `node`'s last transfer ended: its last round settled.
    fn done_at(&self, node: Addr) -> Time {
        let i = usize::from(node) - 1;
        assert!(self.settled[i] > 0, "a transfer ended");
        self.settled[i]
    }

    fn delivered(&self, node: Addr) -> Vec<Vec<u8>> {
        self.events[usize::from(node) - 1]
            .iter()
            .filter_map(|e| match e {
                Event::Delivered { msg, .. } => Some(msg.clone()),
                _ => None,
            })
            .collect()
    }

    /// How each transfer went for each receiver: (what, receiver, message
    /// number).
    fn outcomes(&self, node: Addr) -> Vec<(&'static str, Addr, u8)> {
        self.events[usize::from(node) - 1]
            .iter()
            .filter_map(|e| match e {
                Event::Outcome { to, key, .. } => Some(("outcome", addr(*to), key.id.0[0])),
                Event::GaveUp { to, key, .. } => Some(("gave up", addr(*to), key.id.0[0])),
                _ => None,
            })
            .collect()
    }

    /// The scheduler's outcomes for the core: (verdict, receiver, message
    /// number).
    fn verdicts(&self, node: Addr) -> Vec<(&'static str, Addr, u8)> {
        verdicts(&self.sched_events[usize::from(node) - 1])
    }

    /// (sender, kind, fragment index for data) of each transmission.
    fn trace(&self) -> Vec<(Addr, &'static str, u8)> {
        self.log
            .iter()
            .map(|(a, f)| match f {
                Frame::Data { idx, .. } => (*a, "data", *idx),
                Frame::Ack { .. } => (*a, "ack", 0),
                Frame::Nack { .. } => (*a, "nack", 0),
                Frame::Reply { .. } => (*a, "reply", 0),
                Frame::Probe { .. } => (*a, "probe", 0),
                Frame::Pong { .. } => (*a, "pong", 0),
            })
            .collect()
    }
}

fn verdicts(events: &[SchedEvent]) -> Vec<(&'static str, Addr, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            link_sched::Event::Outcome(o) => Some((
                match o.verdict {
                    Verdict::Accepted { .. } => "accepted",
                    Verdict::Rejected { .. } => "rejected",
                    Verdict::Busy { .. } => "busy",
                    Verdict::Failed { .. } => "failed",
                },
                addr(o.peer),
                o.key.id.0[0],
            )),
            _ => None,
        })
        .collect()
}

/// A message's bytes, shaped as a network message where the link
/// restamps the age (spec/net.md): version byte, age 0 and lifetime 0, so
/// restamping leaves them as they are.
fn message(len: usize) -> Vec<u8> {
    let mut m: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    if len >= 12 {
        m[0] = 0x51;
        m[4..12].fill(0);
    }
    m
}

/// `body` behind the fixed fields of [`message`].
fn text(body: &[u8]) -> Vec<u8> {
    let mut m = message(12);
    m.extend_from_slice(body);
    m
}

/// [`message`] with a lifetime of `lifetime_s` (still age 0).
fn living(len: usize, lifetime_s: u32) -> Vec<u8> {
    let mut m = message(len);
    m[8..12].copy_from_slice(&lifetime_s.to_be_bytes());
    m
}

fn age_ms(m: &[u8]) -> u32 {
    u32::from_be_bytes(m[4..8].try_into().unwrap())
}

fn no_loss() -> Drop {
    Box::new(|_| false)
}

fn data_idx(f: &Frame) -> Option<u8> {
    match f {
        Frame::Data { idx, .. } => Some(*idx),
        _ => None,
    }
}

#[test]
fn lossless_600_bytes_is_three_frames_and_one_ack() {
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "ack", 0)
        ]
    );
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1)]);
    let s = net.links[0].stats();
    assert_eq!((s.tx_data, s.tx_repair, s.repair_rounds), (3, 0, 0));
    assert!(net.links.iter().all(Node::idle));
}

#[test]
fn a_324_byte_message_is_two_frames() {
    let mut net = Net::new(2, no_loss());
    assert_eq!(net.links[0].frame_room(1), Some(233));
    net.send(1, &[2], 1, message(324));
    net.run();
    assert_eq!(net.links[0].stats().tx_data, 2);
    assert_eq!(net.delivered(2), [message(324)]);
}

#[test]
fn a_lost_fragment_is_nacked_and_only_it_is_resent() {
    // The receiver misses the sender's 2nd transmission (fragment 1).
    let mut net = Net::new(2, Box::new(|t| t.from == 1 && t.nth == 2));
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "nack", 0),
            (1, "data", 1),
            (2, "ack", 0)
        ]
    );
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
    assert_eq!(net.links[0].stats().tx_repair, 1);
}

#[test]
fn a_lost_last_fragment_is_still_answered() {
    // Without the last frame the receiver still answers: it waits out the
    // burst from the frames it did hear.
    let mut net = Net::new(2, Box::new(|t| t.from == 1 && t.nth == 3));
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(
        net.trace()[3..],
        [(2, "nack", 0), (1, "data", 2), (2, "ack", 0)]
    );
    assert_eq!(net.delivered(2), [message(600)]);
}

/// A 600-byte message from node 1 to node 2, whose ACK and Reply (its
/// first two transmissions) node 1 misses.
fn ack_and_reply_lost() -> Net {
    let mut net = Net::new(2, Box::new(|t| t.from == 2 && t.nth <= 2));
    net.replies_on_air = true;
    net.send(1, &[2], 1, message(600));
    net.run();
    net
}

#[test]
fn a_lost_ack_and_reply_cost_a_full_resend_and_a_new_transfer() {
    let net = ack_and_reply_lost();
    assert_eq!(
        net.trace()[..9],
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "ack", 0),
            (2, "reply", 0),
            // Silence, and nobody NACKed: everything again.
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "ack", 0)
        ]
    );
    // The Reply isn't repeated: the hop is lost after the reply wait, and
    // the message offered again in a new transfer.
    assert_eq!(net.delivered(2), [message(600), message(600)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1)]);
}

#[test]
fn a_lost_ack_with_its_reply_taken_costs_no_resend() {
    // The sender misses the receiver's ACK, but takes its Reply: proof the
    // receiver holds the whole message.
    let mut net = Net::new(2, Box::new(|t| t.from == 2 && t.nth == 1));
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "ack", 0)
        ]
    );
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1)]);
    let s = net.links[0].stats();
    assert_eq!((s.tx_data, s.tx_repair, s.repair_rounds), (3, 0, 0));
    // The Reply settles the round, as the ACK would have.
    assert!(net.done_at(1) < wait_after(&net, 2, 1));
}

#[test]
fn only_the_silent_receiver_gets_the_repair_round_when_the_other_replied() {
    // Node 1 misses node 2's ACK but takes its Reply; node 3 hears nothing
    // from node 1.
    let mut net = Net::new(
        3,
        Box::new(|t| (t.from == 2 && t.nth == 1) || (t.from == 1 && t.to == 3)),
    );
    net.send(1, &[2, 3], 9, message(300));
    net.run();
    assert_eq!(net.outcomes(1)[..2], [("outcome", 2, 9), ("gave up", 3, 9)]);
    assert_eq!(net.delivered(2), [message(300)]);
    let rounds: Vec<&Vec<Addr>> = net
        .log
        .iter()
        .filter_map(|(a, f)| match f {
            Frame::Data { rx, .. } if *a == 1 => Some(rx),
            _ => None,
        })
        .collect();
    // Round 0's two frames to both, then the repair rounds to node 3 alone.
    assert_eq!(rounds[..2], [&vec![2, 3], &vec![2, 3]]);
    assert!(rounds.len() > 2);
    assert!(rounds[2..].iter().all(|rx| **rx == [3]), "{rounds:?}");
}

#[test]
fn a_lost_nack_costs_a_full_resend() {
    let mut net = Net::new(
        2,
        // Fragment 0 is lost, and then the NACK that reports it.
        Box::new(|t| t.nth == 1),
    );
    net.send(1, &[2], 1, message(600));
    net.run();
    let resent: Vec<u8> = net.log[4..]
        .iter()
        .filter_map(|(_, f)| data_idx(f))
        .collect();
    assert_eq!(resent, [0, 1, 2]);
    assert_eq!(net.delivered(2), [message(600)]);
}

#[test]
fn a_duplicated_fragment_changes_nothing() {
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, message(600));
    // Run one transmission by hand and deliver it twice.
    let unit = net.links[0].poll(0).unwrap();
    net.transmit(0, unit.clone());
    net.ctr += 1;
    net.air.insert((1, net.ctr), (1, unit));
    net.run();
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.links[1].stats().tx_acks, 1);
}

#[test]
fn an_absent_receiver_is_given_up_on_and_the_message_stays_owed() {
    // Node 2 hears none of node 1's first 6 * DOWN_AFTER frames: DOWN_AFTER
    // transfers of absent_rounds = 3 rounds (the first and two resends), two
    // frames each.
    let drop_n = 6 * usize::from(mesh_link::ident::DOWN_AFTER);
    let mut net = Net::new(2, Box::new(move |t| t.from == 1 && t.nth <= drop_n));
    net.send(1, &[2], 5, message(300));
    net.run();
    let down_after = usize::from(mesh_link::ident::DOWN_AFTER);
    assert_eq!(net.outcomes(1), vec![("gave up", 2, 5); down_after]);
    assert_eq!(net.links[0].stats().gave_up, down_after as u64);
    // Silent through its absent rounds DOWN_AFTER times in a row: its
    // binding is down after the DOWN_AFTER-th give-up, not before, and it
    // is offered nothing more while it stays so.
    let ev = &net.events[0];
    let gave_up = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| matches!(e, Event::GaveUp { .. }))
        .map(|(i, _)| i)
        .nth(down_after - 1);
    let down = ev.iter().position(|e| {
        *e == Event::Down {
            addr: 2,
            peer: peer(2),
        }
    });
    assert!(gave_up.unwrap() < down.unwrap(), "{ev:?}");
    assert!(net.links[0].link_for(&peer(2), 300).is_none());
    assert!(!net.links[0].idle(), "still owed");
    // Its next LinkHello is proof it hears node 1: up again.
    let now = net.now;
    net.links[0].bind(now, &bound(2, 7), true);
    net.run();
    assert_eq!(
        net.outcomes(1),
        [vec![("gave up", 2, 5); down_after], vec![("outcome", 2, 5)]].concat()
    );
    // Applied as lost: the scheduler kept the entry, offered it again after
    // its backoff, and the second transfer was accepted.
    let retimed = net.sched_events[0]
        .iter()
        .filter(|e| matches!(e, link_sched::Event::Change(Change::Retimed { .. })))
        .count();
    assert_eq!(retimed, down_after);
    assert_eq!(net.verdicts(1), [("accepted", 2, 5)]);
    assert_eq!(net.delivered(2), [message(300)]);
    assert!(net.links[0].idle());
}

#[test]
fn frames_under_another_key_are_dropped_and_counted() {
    let mut net = Net::new(2, no_loss());
    let mut other = config(1, 7);
    other.key = LinkKey([1; 32]);
    let mut stranger = link_with(other, &[2]);
    send(&mut stranger, 0, &[2], 1, message(100));
    let unit = stranger.poll(0).unwrap();
    net.links[1].on_frame(0, &unit, |_| 0);
    // Right key, not a frame.
    let junk = seal(&KEY, TagLen::RADIO, vec![0xff, 1, 2, 3]);
    net.links[1].on_frame(0, &junk, |_| 0);
    net.run();
    let s = net.links[1].stats();
    assert_eq!((s.rx_bad_tag, s.rx_malformed, s.rx_frames), (1, 1, 0));
    assert!(net.delivered(2).is_empty());
    assert_eq!(s.tx_frames, 0, "nothing is answered");
}

#[test]
fn two_receivers_get_the_union_of_their_gaps() {
    // Node 2 misses fragment 0, node 3 misses fragment 2.
    let mut net = Net::new(
        3,
        Box::new(|t| t.from == 1 && ((t.to == 2 && t.nth == 1) || (t.to == 3 && t.nth == 3))),
    );
    net.send(1, &[2, 3], 1, message(600));
    net.run();
    let trace = net.trace();
    assert_eq!(trace[..3], [(1, "data", 0), (1, "data", 1), (1, "data", 2)]);
    // Each answers in its slot; neither NACK covers the other's gap.
    assert_eq!(trace[3..5], [(2, "nack", 0), (3, "nack", 0)]);
    // One repair round carries both gaps, and only those.
    assert_eq!(trace[5..7], [(1, "data", 0), (1, "data", 2)]);
    assert_eq!(trace[7..], [(2, "ack", 0), (3, "ack", 0)]);
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.delivered(3), [message(600)]);
    // In the order their Replies came.
    let mut outcomes = net.outcomes(1);
    outcomes.sort();
    assert_eq!(outcomes, [("outcome", 2, 1), ("outcome", 3, 1)]);
    let mut verdicts = net.verdicts(1);
    verdicts.sort();
    assert_eq!(verdicts, [("accepted", 2, 1), ("accepted", 3, 1)]);
}

#[test]
fn a_covered_nack_is_suppressed() {
    // Nodes 2 and 3 both miss fragment 1. Node 3 hears node 2's NACK
    // before its own slot and stays silent.
    let mut net = Net::new(3, Box::new(|t| t.from == 1 && t.nth == 2));
    net.send(1, &[2, 3], 1, message(600));
    net.run();
    let trace = net.trace();
    assert_eq!(trace[3..5], [(2, "nack", 0), (1, "data", 1)]);
    assert_eq!(net.links[2].stats().nacks_suppressed, 1);
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.delivered(3), [message(600)]);
}

#[test]
fn messages_to_one_peer_keep_their_order() {
    let mut net = Net::new(2, no_loss());
    for (k, len) in [300, 50, 600].into_iter().enumerate() {
        net.send(1, &[2], k as u8, message(len));
    }
    net.run();
    assert_eq!(net.delivered(2), [message(300), message(50), message(600)]);
    let order: Vec<u8> = net.outcomes(1).iter().map(|o| o.2).collect();
    assert_eq!(order, [0, 1, 2]);
}

#[test]
fn a_broadcast_is_delivered_and_never_answered() {
    let mut net = Net::new(3, no_loss());
    net.links[0].broadcast(0, message(300), EXPIRES).unwrap();
    net.run();
    assert_eq!(net.trace(), [(1, "data", 0), (1, "data", 1)]);
    assert_eq!(net.delivered(2), [message(300)]);
    assert_eq!(net.delivered(3), [message(300)]);
    assert!(net.outcomes(1).is_empty());
    assert!(net.events[0].is_empty());
}

#[test]
fn a_restarted_sender_needs_a_new_boot_epoch() {
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, text(b"before"));
    net.run();
    // Restart with the same epoch: its first transfer is acknowledged as a
    // duplicate and never delivered, so no Reply comes. It is lost after
    // the wait, and the next transfer delivers it.
    net.links[0] = node(1, 2, 7);
    net.send(1, &[2], 2, text(b"again"));
    net.run();
    assert_eq!(net.links[0].stats().replies_lost, 1);
    assert_eq!(net.verdicts(1).last(), Some(&("accepted", 2, 2)));
    assert_eq!(net.delivered(2), [text(b"before"), text(b"again")]);
    // Once the next signed epoch is bound, data under that epoch is delivered.
    net.links[0] = node(1, 2, 8);
    let now = net.now;
    net.links[0].broadcast(now, hello(), EXPIRES).unwrap();
    net.run();
    net.links[1].bind(now, &bound(1, 8), true);
    net.send(1, &[2], 3, text(b"after"));
    net.run();
    assert_eq!(
        net.delivered(2),
        [text(b"before"), text(b"again"), hello(), text(b"after")]
    );
    assert_eq!(net.links[0].stats().replies_lost, 0);
}

#[test]
fn oversized_messages_and_strangers_are_refused_up_front() {
    let mut link = node(1, 2, 7);
    let too_big = message(233 * 255 + 1);
    assert!(link.admit(0, data(2, 1, too_big.clone())).is_err());
    assert!(link.idle());
    assert!(link.admit(0, data(2, 2, message(233 * 255))).is_ok());
    // Also when it would only wait behind the transfer in flight.
    assert!(link.poll(0).is_some());
    assert!(link.admit(0, data(2, 3, too_big)).is_err());
    assert!(link.broadcast(0, message(237 * 255 + 1), EXPIRES).is_err());
    // A peer that is not a neighbor here.
    assert!(link.admit(0, data(9, 4, message(10))).is_err());
    // The receiver list leaves less room per frame.
    assert_eq!(link.frame_room(1), Some(233));
    assert_eq!(link.frame_room(117), Some(1));
    assert_eq!(link.frame_room(118), None);
}

#[test]
fn a_multicast_too_large_for_all_its_receivers_at_once_is_split() {
    // 252.8 frames to one receiver; 255.004 to two, one too many.
    let len = 231 * 255 + 1;
    let mut net = Net::new(3, no_loss());
    net.send(1, &[2, 3], 1, message(len));
    net.run();
    assert_eq!(net.links[0].stats().tx_data, 2 * 253);
    assert_eq!(net.delivered(2), [message(len)]);
    assert_eq!(net.delivered(3), [message(len)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1), ("outcome", 3, 1)]);
    assert!(net.links[0].idle());
}

/// The interface stops with a transfer in flight and part of a multicast
/// carried over: every attempt ends as a lost hop, the messages stay
/// owed, and no binding goes down (spec/link.md, Stopping and starting an
/// interface).
#[test]
fn stopping_ends_every_attempt_as_a_lost_hop() {
    let mut n = node(1, 3, 0);
    // Too large for both receivers at once: one goes now, one is carried.
    send(&mut n, 0, &[2, 3], 1, message(231 * 255 + 1));
    n.schedule(0);
    assert!(!n.link.free());
    n.take_events();
    n.link.give_up_all();
    // The scheduler takes each outcome (it panics on one not in flight).
    n.drain(0);
    let mut ended: Vec<_> = n
        .take_events()
        .into_iter()
        .map(|e| match e {
            Event::Outcome {
                to,
                reply: Reply::Lost { .. },
                ..
            } => ("outcome", addr(to)),
            Event::GaveUp { to, .. } => ("carried", addr(to)),
            other => panic!("{other:?}"),
        })
        .collect();
    ended.sort();
    assert_eq!(ended, [("carried", 3), ("outcome", 2)]);
    assert!(n.link.free());
    assert_eq!(n.stats().gave_up, 0, "no silent give-up");
    assert!(n.sched.entries().all(|e| e.state == State::Pending), "owed");
    assert!(
        n.sched.entries().all(|e| !n.sched.is_in_flight(e.id)),
        "none in flight"
    );
}

/// The interface stops and resumes (spec/link.md, Stopping and starting
/// an interface, "A resume"): its neighbor, which saw nothing, takes its
/// next transfer with no LinkHello between them, at the same boot epoch
/// and the next sequence number. The binding that was down is up again
/// and reported.
#[test]
fn a_resumed_link_goes_on_at_its_epoch_and_sequence_with_its_bindings() {
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, text(b"before"));
    net.run();
    let name = |net: &Net| {
        let sent = net.log.iter().rev().find_map(|(a, f)| match f {
            Frame::Data { boot, seq, .. } if *a == 1 => Some((*boot, *seq)),
            _ => None,
        });
        sent.expect("node 1 sent data")
    };
    assert_eq!(name(&net), (7, 0));
    let a = &mut net.links[0];
    assert!(put_down(&mut a.link.neighbors, 2));
    a.link.give_up_all();
    a.link.resume(net.now + 60 * SEC);
    assert_eq!(
        a.link.take_events(),
        [Event::Bound {
            addr: 2,
            peer: peer(2),
            replaced: None,
            restarted: false,
        }]
    );
    assert!(a.link.neighbors.is_up(2));
    assert_eq!(a.link.boot(), 7);
    net.now += 60 * SEC;
    net.send(1, &[2], 2, text(b"after"));
    net.run();
    assert_eq!(name(&net), (7, 1), "the epoch kept, the sequence going on");
    assert_eq!(net.delivered(2), [text(b"before"), text(b"after")]);
    assert_eq!(net.verdicts(1).last(), Some(&("accepted", 2, 2)));
    assert_eq!(net.links[0].stats().gave_up, 0);
}

/// Nothing in flight at the stop is carried over a resume: the round and
/// its timers, the feedback and the delivery this node still owed, its
/// send queue and the hello it had asked for. Late feedback and a late
/// Reply for the transfer that ended at the stop name nothing. The
/// bindings are heard as of the resume, so a stop longer than the silence
/// horizon drops none, and the hello timer starts as at any start.
#[test]
fn resuming_drops_what_was_in_flight_and_late_answers_name_nothing() {
    // A silence horizon the message outlives.
    let cfg = Config {
        silence: 600 * SEC,
        ..config(1, 7)
    };
    let mut a = link_with(cfg, &[2]);
    send(&mut a, 0, &[2], 1, message(324));
    // Its hello is asked for, and not handed over before the stop.
    a.link.announce(0);
    let window = a.link.cfg.radio.hello_window(&a.link.cfg.caps);
    a.link.advance(window);
    let t = hand_over_round(&mut a, window);
    assert_eq!(evaluate_timers(&a), 1);
    let waiting = *a.link.waiting.keys().next().unwrap();
    let late_reply = reply_unit(&a, waiting, HopReply::Accepted, None);
    // Data from node 2 listing this node: its feedback timer and feedback
    // hold are armed; a broadcast waits in the queue behind the round.
    a.link.on_frame(t, &from_2(data_from_2(vec![1])), |_| 0);
    a.link.broadcast(t, message(40), EXPIRES).unwrap();
    assert!(a.link.hello_asked && !a.link.queue.is_empty());
    assert!(a.link.timers.len() >= 2);
    assert!(a.link.feedback_hold() > t);

    // The stop, then the start, long after.
    a.link.give_up_all();
    a.drain(t);
    assert_eq!(
        a.take_events().len(),
        3,
        "the hello asked for, the immediate delivery, the lost hop"
    );
    let back = t + a.link.cfg.silence + SEC;
    a.link.resume(back);
    assert!(a.link.quiet() && a.link.free());
    assert!(a.link.awaiting.is_none() && !a.link.hello_asked);
    assert!(matches!(a.link.take_events()[..], [Event::Bound { .. }]));

    // The answers to the old transfer, late: no outcome, nothing sent.
    a.link.on_frame(back, &ack_from_2(), |_| 0);
    a.link.on_frame(back, &late_reply, |_| 0);
    assert_eq!(a.link.take_events(), []);
    assert!(a.link.quiet());

    // Its hello, soon, and no binding dropped for silence when it fires.
    a.link.announce(back);
    let hello_at = next_hello(&mut a.link, back, back + 3600 * SEC).unwrap();
    assert!(hello_at < back + window, "{}", hello_at - back);
    assert!(a.link.neighbors.is_up(2));
    while a.link.poll(hello_at).is_some() {}

    // The message is still owed, and goes again as a new transfer: the
    // same epoch, a sequence number never used.
    assert!(a.sched.entries().all(|e| e.state == State::Pending));
    let mut now = hello_at;
    let unit = loop {
        if let Some(u) = a.poll(now) {
            break u;
        }
        now = a.next_wake().expect("the owed message goes again");
    };
    let Ok(Frame::Data { boot, seq, rx, .. }) =
        Frame::decode(&open(&KEY, TagLen::RADIO, &unit).unwrap())
    else {
        panic!("not data")
    };
    // Sequence 0 was the transfer, 1 the broadcast, 2 the hello.
    assert_eq!((boot, seq, rx), (7, 3, vec![2]));
}

#[test]
fn each_transfer_carries_the_age_it_leaves_with() {
    // Queued at 0 with an hour to live (`EXPIRES`), started at 5 s, and
    // split: the second transfer starts when the first has finished.
    let len = 231 * 255 + 1;
    let m = living(len, 3_600);
    let mut net = Net::new(3, no_loss());
    net.send(1, &[2, 3], 1, m.clone());
    net.now = 5 * SEC;
    net.run();
    let (first, second) = (&net.delivered(2)[0], &net.delivered(3)[0]);
    for d in [first, second] {
        assert_eq!((&d[..4], &d[8..]), (&m[..4], &m[8..]), "only the age moved");
    }
    let (a, b) = (age_ms(first), age_ms(second));
    assert!((5_000..6_000).contains(&a), "the queue time counts: {a}");
    assert!(
        b > a + 10_000,
        "the split's rest waited for the first: {a} {b}"
    );
}

#[test]
fn copies_queued_at_different_times_share_a_transfer_at_the_oldest_age() {
    let mut net = Net::new(3, no_loss());
    let m = living(300, 3_600);
    // The copy for 3 came another way, 2 s younger: it expires 2 s later,
    // and was queued with another age stamped in its bytes.
    let mut younger = m.clone();
    younger[4..8].copy_from_slice(&7u32.to_be_bytes());
    net.links[0].admit(0, data(2, 1, m.clone())).unwrap();
    let mut late = data(3, 1, younger);
    late.expires = EXPIRES + 2 * SEC;
    net.links[0].admit(2 * SEC, late).unwrap();
    net.now = 3 * SEC;
    net.run();
    assert_eq!(net.links[0].stats().tx_data, 2, "one transfer for both");
    let (a, b) = (age_ms(&net.delivered(2)[0]), age_ms(&net.delivered(3)[0]));
    assert_eq!(a, b);
    assert!((3_000..4_000).contains(&a), "the older copy's age: {a}");
}

#[test]
fn admission_over_the_quota_is_refused_and_room_reported() {
    let mut net = Net::new(2, no_loss());
    let sched = link_sched::Config {
        max_data_bytes: 500,
        ..sched()
    };
    net.links[0] = Node::new(config(1, 7), sched, &[2]);
    let l = &mut net.links[0];
    assert!(matches!(
        l.admit(0, data(2, 1, message(300))).unwrap(),
        Admission::Queued(_)
    ));
    assert_eq!(
        l.admit(0, data(2, 2, message(300))).unwrap(),
        Admission::Refused(Quota::DataBytes)
    );
    // Revocations are never refused.
    assert!(matches!(
        l.admit(0, revocation(2, 3, message(300))).unwrap(),
        Admission::Queued(_)
    ));
    net.run();
    assert_eq!(net.delivered(2), [message(300), message(300)]);
    assert!(net.sched_events[0].iter().any(|e| matches!(
        e,
        link_sched::Event::Room {
            quota: Quota::DataBytes,
            ..
        }
    )));
}

#[test]
fn a_revocation_queued_behind_data_goes_first_at_the_next_transfer() {
    let mut net = Net::new(4, no_loss());
    net.send(1, &[4], 1, message(300));
    net.send(1, &[2], 2, message(301));
    net.send(1, &[3], 3, message(302));
    // Message 1 is on its way.
    let unit = net.links[0].poll(0).unwrap();
    net.transmit(0, unit);
    // A revocation for nodes 2 and 3, behind all of it.
    for to in [2, 3] {
        net.links[0]
            .admit(0, revocation(to, 9, message(40)))
            .unwrap();
    }
    net.run();
    // One transfer carries it to both, before any older data.
    assert_eq!(
        net.outcomes(1),
        [
            ("outcome", 4, 1),
            ("outcome", 2, 9),
            ("outcome", 3, 9),
            ("outcome", 2, 2),
            ("outcome", 3, 3),
        ]
    );
    assert_eq!(net.delivered(2), [message(40), message(301)]);
    assert_eq!(net.delivered(3), [message(40), message(302)]);
    assert_eq!(
        net.trace().iter().filter(|t| t.1 == "data").count(),
        2 + 1 + 2 + 2,
        "the revocation went once"
    );
}

#[test]
fn a_neighbor_waiting_for_its_hop_outcome_is_left_out_of_the_next_transfer() {
    // The next transfer starts on the last answer, before node 2's hop
    // outcome for message 1 can have come: the revocation goes to node 3
    // alone, then to node 2. Each still goes before its own older data.
    let mut net = Net::new(3, no_loss());
    net.send(1, &[2], 1, message(300));
    net.send(1, &[2], 2, message(301));
    net.send(1, &[3], 3, message(302));
    let unit = net.links[0].poll(0).unwrap();
    net.transmit(0, unit);
    for to in [2, 3] {
        net.links[0]
            .admit(0, revocation(to, 9, message(40)))
            .unwrap();
    }
    net.run();
    assert_eq!(
        net.outcomes(1),
        [
            ("outcome", 2, 1),
            ("outcome", 3, 9),
            ("outcome", 2, 9),
            ("outcome", 3, 3),
            ("outcome", 2, 2),
        ]
    );
    assert_eq!(net.delivered(2), [message(300), message(40), message(301)]);
    assert_eq!(net.delivered(3), [message(40), message(302)]);
}

#[test]
fn a_deferred_stream_does_not_hold_up_another_group() {
    let mut net = Net::new(2, no_loss());
    // The first answer to message 1 is busy.
    let mut first = true;
    net.answer = Box::new(move |_, _, m| {
        if m.len() == 100 && std::mem::take(&mut first) {
            Some(IngressOutcome::Deferred(Defer::NotOnTree))
        } else {
            Some(IngressOutcome::Accepted)
        }
    });
    net.send(1, &[2], 1, message(100));
    net.links[0]
        .admit(
            0,
            Message {
                stream: Stream::Group(group(2)),
                ..data(2, 2, message(101))
            },
        )
        .unwrap();
    net.send(1, &[2], 3, message(102));
    net.run();
    // Group 1 backs off; group 2 goes meanwhile; group 1 keeps its order.
    assert_eq!(
        net.outcomes(1).iter().map(|o| o.2).collect::<Vec<_>>(),
        [1, 2, 1, 3]
    );
    assert_eq!(
        net.verdicts(1),
        [
            ("busy", 2, 1),
            ("accepted", 2, 2),
            ("accepted", 2, 1),
            ("accepted", 2, 3)
        ]
    );
}

#[test]
fn frames_too_small_for_feedback_are_refused() {
    let mut cfg = config(1, 7);
    cfg.caps.mtu = 49;
    assert!(Link::new(cfg.clone(), &sched()).is_err());
    cfg.caps.mtu = 50;
    assert!(Link::new(cfg, &sched()).is_ok());
}

#[test]
fn smallest_supported_mtu_delivers_a_two_credential_v5_hello() {
    let hex = include_str!("../../mesh-core/tests/vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix("link-hello dave-through-carol "))
        .unwrap();
    let hello: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let make = |addr| {
        let mut cfg = config(addr, 7);
        cfg.caps.mtu = 50;
        Link::new(cfg, &sched()).unwrap()
    };
    let mut sender = make(2);
    let mut receiver = make(1);
    sender.broadcast(0, hello.clone(), 60 * SEC).unwrap();
    let mut now = 0;
    let mut fragments = 0;
    while let Some(frame) = sender.poll(now) {
        receiver.on_frame(now, &frame, |_| 0);
        fragments += 1;
        now = sender.busy_until;
    }
    assert_eq!(fragments, 10);
    assert!(matches!(&receiver.take_events()[..],
        [Event::Delivered { from: None, reply_to: None, msg, .. }] if *msg == hello));
}

#[test]
fn an_attempt_for_another_interface_is_refused() {
    let mut n = node(1, 2, 7);
    let mut other = Node::new(
        Config {
            iface: InterfaceId::new("lora1").unwrap(),
            ..config(1, 7)
        },
        sched(),
        &[2],
    );
    other.admit(0, data(2, 1, message(100))).unwrap();
    let (first, others) = other
        .sched
        .poll_one_with_peers(0, |p, len| other.link.link_for(p, len))
        .unwrap();
    assert!(n.link.start(0, first, others).is_err());
    assert!(n.free() && n.quiet());
}

/// The queue is the neighbor's, not this interface's. While a neighbor's
/// path is on another interface, nothing for it is started or due here;
/// when its path comes here, the entry that was queued goes out over this
/// link.
#[test]
fn an_interface_is_offered_only_the_neighbors_whose_path_is_on_it() {
    let mut n = node(1, 3, 7);
    send(&mut n, 0, &[2, 3], 1, message(100));
    let elsewhere = peer(2);
    let Node { link, sched, .. } = &mut n;
    // Not a neighbor here, or a message no frame of this link carries.
    assert_eq!(link.link_for(&peer(9), 100), None);
    assert_eq!(link.link_for(&elsewhere, 1 << 20), None);
    let here = |p: &PeerId, len: usize| link.link_for(p, len).filter(|_| *p != elsewhere);
    assert_eq!(sched.next_wakeup(here), Some(0));
    let (first, others) = sched.poll_one_with_peers(0, here).unwrap();
    assert_eq!(first.peer, peer(3));
    assert!(others.is_empty(), "the other copy is not this interface's");
    let queued = sched.entries().find(|e| e.peer == elsewhere).unwrap().id;
    assert!(!sched.is_in_flight(queued));
    assert_eq!(
        sched.next_wakeup(here),
        Some(EXPIRES + 1),
        "nothing due here but the expiry"
    );
    // Its path comes to this interface: the same entry, over this link.
    let (t, _) = sched
        .poll_one_with_peers(0, |p, len| link.link_for(p, len))
        .unwrap();
    assert_eq!((t.entry, t.link), (queued, link.link_to(elsewhere)));
}

#[test]
fn deliveries_and_outcomes_name_their_transfer() {
    // A broadcast, then an acknowledged transfer: one numbering.
    let mut net = Net::new(2, no_loss());
    net.links[0].broadcast(0, message(50), EXPIRES).unwrap();
    net.send(1, &[2], 1, message(60));
    net.run();
    let id = |seq| TransferId {
        src: 1,
        boot: 7,
        seq,
    };
    let delivered: Vec<(TransferId, usize)> = net.events[1]
        .iter()
        .filter_map(|e| match e {
            Event::Delivered { transfer, msg, .. } => Some((*transfer, msg.len())),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, [(id(0), 50), (id(1), 60)]);
    let outcomes: Vec<TransferId> = net.events[0]
        .iter()
        .filter_map(|e| match e {
            Event::Outcome { transfer, .. } => Some(*transfer),
            _ => None,
        })
        .collect();
    assert_eq!(outcomes, [id(1)], "the same name at both ends");
}

/// (data frames in first rounds, in repair rounds) the node sent.
fn sent_data(net: &Net, node: Addr) -> (u64, u64) {
    let s = net.links[usize::from(node) - 1].stats();
    (s.tx_data, s.tx_repair)
}

#[test]
fn full_access_delay_on_every_frame_causes_no_resend() {
    // Each of the sender's frames takes the whole access allowance, so
    // they pile up in its radio. The round is settled only after the last
    // one can have left and been answered.
    // (12 frames: with fewer, the margin in the feedback wait hides a
    // sender that only allows for its last frame.)
    let mut net = Net::new(2, no_loss());
    net.access = Box::new(|from, _| if from == 1 { radio().access } else { 0 });
    net.send(1, &[2], 1, message(233 * 12));
    net.run();
    assert_eq!(sent_data(&net, 1), (12, 0));
    assert_eq!(net.delivered(2), [message(233 * 12)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
}

#[test]
fn full_access_delay_on_everything_causes_no_resend() {
    let mut net = Net::new(3, no_loss());
    net.access = Box::new(|_, _| radio().access);
    net.full_jitter = true;
    net.send(1, &[2, 3], 1, message(1100));
    net.run();
    assert_eq!(sent_data(&net, 1).1, 0);
    assert_eq!(net.delivered(2), [message(1100)]);
    assert_eq!(net.delivered(3), [message(1100)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1), ("outcome", 3, 1)]);
}

#[test]
fn a_receiver_that_heard_only_the_first_frame_is_waited_for() {
    // It waits out the rest of the burst before it NACKs; the sender must
    // still be listening, and then resends only what is missing.
    let mut net = Net::new(2, Box::new(|t| t.from == 1 && (2..=12).contains(&t.nth)));
    net.send(1, &[2], 1, message(233 * 12));
    net.run();
    let trace = net.trace();
    assert_eq!(trace[12], (2, "nack", 0));
    let resent: Vec<u8> = trace[13..24].iter().map(|t| t.2).collect();
    assert_eq!(resent, (1..=11).collect::<Vec<u8>>());
    assert_eq!(trace[24..], [(2, "ack", 0)]);
    assert_eq!(sent_data(&net, 1), (12, 11));
    assert_eq!(net.delivered(2), [message(233 * 12)]);
}

#[test]
fn nothing_but_feedback_is_sent_while_answers_are_awaited() {
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, message(100));
    // The transfer's only frame is handed over, then a broadcast queued.
    let unit = net.links[0].poll(0).unwrap();
    net.transmit(0, unit);
    net.links[0].broadcast(0, message(500), EXPIRES).unwrap();
    net.run();
    // The broadcast waits for the transfer's ACK and its settling.
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (2, "ack", 0),
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2)
        ]
    );
    assert_eq!(net.delivered(2), [message(100), message(500)]);
    assert_eq!(sent_data(&net, 1).1, 0);
    // It goes when the round settles, on the ACK: nothing more is waited
    // for after an early settle.
    assert_eq!(net.times[2].0, net.times[1].1);
    assert!(net.times[2].0 < wait_after(&net, 0, 1));
}

#[test]
fn both_sides_sending_at_once_both_complete() {
    let mut net = Net::new(2, no_loss());
    net.access = Box::new(|_, _| radio().access / 2);
    net.send(1, &[2], 1, message(600));
    net.send(2, &[1], 2, message(600));
    net.run();
    assert_eq!(net.delivered(1), [message(600)]);
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
    assert_eq!(net.outcomes(2), [("outcome", 1, 2)]);
    // Known cost, not a correctness problem. The two bursts interleave, so
    // a frame can follow its predecessor by more than `burst_gap` (which
    // allows for one frame and its access delay, not for the other side's
    // frame in between), and an answer can sit behind more than one frame
    // in a busy receiver's radio. A receiver then NACKs a fragment that is
    // still on its way, and it is sent twice.
    let repairs = sent_data(&net, 1).1 + sent_data(&net, 2).1;
    assert!(repairs <= 1, "{repairs} fragments resent");
}

#[test]
fn one_receiver_completes_while_the_other_fails() {
    // Node 3 hears nothing from node 1.
    let mut net = Net::new(3, Box::new(|t| t.from == 1 && t.to == 3));
    net.send(1, &[2, 3], 9, message(300));
    net.run();
    assert_eq!(net.outcomes(1)[..2], [("outcome", 2, 9), ("gave up", 3, 9)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 9)]);
    assert_eq!(net.delivered(2), [message(300)]);
    assert!(net.delivered(3).is_empty());
    // Still owed to node 3, retried until DOWN_AFTER silent give-ups put
    // its binding down; then not offered again until node 3 is heard to
    // hear node 1.
    assert_eq!(
        net.links[0].stats().gave_up,
        u64::from(mesh_link::ident::DOWN_AFTER)
    );
    assert!(net.links[0].link_for(&peer(3), 300).is_none());
    assert!(!net.links[0].idle());
}

/// The earliest the feedback wait after the frame logged at `last` can
/// end, for `receivers` receivers: the timer bound early settling beats.
fn wait_after(net: &Net, last: usize, receivers: usize) -> Time {
    net.times[last].0 + net.links[0].timing().sender_wait(receivers)
}

#[test]
fn a_fully_answered_round_is_settled_on_the_last_answer() {
    // Measured before early settling (settled on the timer): 324 B 8.71 s,
    // 600 B 10.80 s, 952 B 14.99 s, 600 B to two receivers 11.97 s.
    for (len, rx, done_ms) in [
        (324, vec![2], 2523),
        (600, vec![2], 4099),
        (952, vec![2], 6370),
        (600, vec![2, 3], 5310),
    ] {
        let mut net = Net::new(3, no_loss());
        net.send(1, &rx, 1, message(len));
        net.run();
        let frames = len.div_ceil(233 - 2 * (rx.len() - 1));
        let kinds: Vec<&str> = net.trace().iter().map(|t| t.1).collect();
        let mut want = vec!["data"; frames];
        want.extend(rx.iter().map(|_| "ack"));
        assert_eq!(kinds, want, "{len} B to {rx:?}");
        let want: Vec<_> = rx.iter().map(|a| ("outcome", *a, 1)).collect();
        assert_eq!(net.outcomes(1), want);
        let last_answer = net.times.last().unwrap().1;
        assert_eq!(net.done_at(1), last_answer, "{len} B to {rx:?}");
        assert_eq!(net.done_at(1) / MS, done_ms, "{len} B to {rx:?}");
        let timer = wait_after(&net, frames - 1, rx.len());
        assert!(
            net.done_at(1) + 3_000 * MS < timer,
            "{len} B to {rx:?}: done at {} ms, the wait ends at {} ms at the earliest",
            net.done_at(1) / MS,
            timer / MS
        );
        assert!(net.links.iter().all(Node::idle));
    }
}

#[test]
fn a_nack_that_answers_the_round_settles_it_and_the_repair_goes_at_once() {
    // The round is settled on the NACK, and the repair round is handed
    // over then: the only listed receiver has used its slot.
    let mut net = Net::new(2, Box::new(|t| t.from == 1 && t.nth == 2));
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(net.trace()[3..5], [(2, "nack", 0), (1, "data", 1)]);
    assert_eq!(net.times[4].0, net.times[3].1, "resent on the NACK");
    assert!(
        net.times[4].0 < wait_after(&net, 2, 1),
        "before the round's timer would have fired"
    );
    assert_eq!(net.done_at(1), net.times[5].1, "settled on the ACK");
    assert_eq!(net.links[0].stats().tx_repair, 1);
    assert_eq!(net.delivered(2), [message(600)]);
}

#[test]
fn a_repair_waits_for_every_listed_receivers_answer() {
    // Node 2 misses a fragment and NACKs in the first slot; node 3 holds
    // everything and ACKs in the second. The round settles only on the
    // last answer, so the repair can't land in node 3's slot.
    let mut net = Net::new(3, Box::new(|t| t.from == 1 && t.to == 2 && t.nth == 2));
    net.send(1, &[2, 3], 1, message(600));
    net.run();
    assert_eq!(
        net.trace()[3..],
        [(2, "nack", 0), (3, "ack", 0), (1, "data", 1), (2, "ack", 0)]
    );
    assert_eq!(net.times[5].0, net.times[4].1, "resent on the last answer");
    assert!(net.times[5].0 < wait_after(&net, 2, 2));
    assert_eq!(net.links[0].stats().tx_repair, 1);
    assert_eq!(net.outcomes(1), [("outcome", 3, 1), ("outcome", 2, 1)]);
}

#[test]
fn a_silent_receiver_is_waited_for() {
    // A lost ACK (and Reply): the round is never fully answered.
    let net = ack_and_reply_lost();
    assert_eq!(net.trace()[5], (1, "data", 0));
    assert!(
        net.times[5].0 >= wait_after(&net, 2, 1),
        "resent on the timer"
    );
}

#[test]
fn a_round_with_a_suppressed_nack_is_settled_on_the_timer() {
    // As `a_covered_nack_is_suppressed`: node 3 never answers round 0.
    let mut net = Net::new(3, Box::new(|t| t.from == 1 && t.nth == 2));
    net.send(1, &[2, 3], 1, message(600));
    net.run();
    assert_eq!(
        net.trace()[3..],
        [(2, "nack", 0), (1, "data", 1), (2, "ack", 0), (3, "ack", 0)]
    );
    assert!(
        net.times[4].0 >= wait_after(&net, 2, 2),
        "resent on the timer"
    );
    assert_eq!(net.links[2].stats().nacks_suppressed, 1);
    assert_eq!(net.links[0].stats().tx_repair, 1);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1), ("outcome", 3, 1)]);
    assert_eq!(net.done_at(1), net.times[6].1, "repair round settled early");
}

#[test]
fn other_traffic_during_a_round_does_not_keep_its_ack_from_settling_it() {
    // Node 3's broadcast can hold node 1's frames up past what receivers
    // allow for, so a NACK can come before the round is heard out. An ACK
    // can't: it settles the round whatever else was heard.
    let mut net = Net::new(3, no_loss());
    net.send(1, &[2], 1, message(600));
    net.links[2].broadcast(0, message(100), EXPIRES).unwrap();
    net.run();
    assert_eq!(sent_data(&net, 1), (3, 0));
    assert_eq!(net.outcomes(1), [("outcome", 2, 1)]);
    let last = net.log.iter().rposition(|(a, _)| *a == 1).unwrap();
    assert!(matches!(net.log[last + 1], (2, Frame::Ack { .. })));
    assert_eq!(net.done_at(1), net.times[last + 1].1, "settled on the ACK");
    assert!(net.done_at(1) < wait_after(&net, last, 1));
}

/// A frame of somebody else's, heard by node 1 during its round.
fn foreign_unit() -> Vec<u8> {
    feedback_unit(Frame::Ack {
        src: 3,
        to: 4,
        boot: 1,
        seq: 5,
    })
}

#[test]
fn a_nack_in_a_round_other_traffic_was_heard_in_waits_for_the_timer() {
    let mut link = lone_link(324);
    let t = hand_over_round(&mut link, 0);
    link.on_frame(t + 1_000 * MS, &foreign_unit(), |_| 0);
    // The NACK may name a fragment the other traffic held up: not final.
    link.on_frame(t + 2_000 * MS, &nack_from_2(vec![1]), |_| 0);
    assert!(link.awaiting.is_some(), "waits for the timer");
    assert_eq!(evaluate_timers(&link), 1);
    assert_eq!(link.stats().repair_rounds, 0);
    // The ACK that follows, once the fragment is in, is final.
    link.on_frame(t + 2_500 * MS, &ack_from_2(), |_| 0);
    assert!(link.awaiting.is_none(), "settled on the ACK");
    assert_eq!((evaluate_timers(&link), acked(&link).len()), (0, 1));
    assert_eq!(link.stats().repair_rounds, 0);
    assert!(link.free());
}

#[test]
fn a_reply_before_or_instead_of_the_ack_settles_the_round() {
    for ack_too in [false, true] {
        let mut link = lone_link(324);
        let t = hand_over_round(&mut link, 0);
        // Other traffic too: a Reply is as final as an ACK.
        link.on_frame(t + 1_000 * MS, &foreign_unit(), |_| 0);
        let attempt = *link.waiting.keys().next().unwrap();
        let reply = reply_unit(&link, attempt, HopReply::Accepted, None);
        link.on_frame(t + 2_000 * MS, &reply, |_| 0);
        assert!(link.awaiting.is_none(), "settled on the Reply");
        assert_eq!(evaluate_timers(&link), 0);
        assert_eq!(verdicts(&link.take_sched_events()), [("accepted", 2, 1)]);
        assert!(matches!(link.take_events()[..], [Event::Outcome { .. }]));
        assert!(link.free());
        if ack_too {
            link.on_frame(t + 2_100 * MS, &ack_from_2(), |_| 0);
            assert!(link.take_events().is_empty());
        }
        assert!(link.idle());
    }
}

#[test]
fn a_sole_receivers_reply_answers_the_slot_in_place_of_its_ack() {
    let mut net = Net::new(2, no_loss());
    net.at_once = true;
    net.send(1, &[2], 1, message(600));
    net.send(1, &[2], 2, message(100));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "reply", 0),
            (1, "data", 0),
            (2, "reply", 0)
        ]
    );
    assert_eq!(net.delivered(2), [message(600), message(100)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1), ("accepted", 2, 2)]);
    assert_eq!(net.when[1][0], net.times[2].1);
    assert_eq!(net.when[0][0], net.times[3].1);
    assert_eq!(net.done_at(1), net.times[5].1);
    assert_eq!(net.times[4].0, net.times[3].1);
    assert_eq!(sent_data(&net, 1).1, 0);
    let s = net.links[1].stats();
    assert_eq!((s.tx_replies, s.tx_acks), (2, 0));
    assert!(net.links.iter().all(Node::idle));
}

#[test]
fn a_reply_lost_in_the_slot_is_repeated_as_the_next_rounds_feedback() {
    let mut net = Net::new(2, Box::new(|t| t.from == 2 && t.nth == 1));
    net.at_once = true;
    net.send(1, &[2], 1, message(600));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "reply", 0),
            (1, "data", 0),
            (1, "data", 1),
            (1, "data", 2),
            (2, "reply", 0)
        ]
    );
    assert!(
        net.times[4].0 >= wait_after(&net, 2, 1),
        "resent on the timer"
    );
    assert_eq!(net.delivered(2), [message(600)], "no new transfer");
    assert_eq!(net.verdicts(1), [("accepted", 2, 1)]);
    assert_eq!(net.links[0].stats().replies_lost, 0);
    assert!(net.links.iter().all(Node::idle));
}

#[test]
fn multicast_receivers_reply_in_their_slots_and_hold_outgoing_traffic() {
    // Both listed receivers hand up immediately and reply in their own
    // collision-free slots (no separate ACK + Reply collision), while any
    // non-feedback transmission they queue waits out every sibling's slot.
    let mut net = Net::new(3, no_loss());
    net.at_once = true;
    net.send(1, &[2, 3], 1, message(300));
    net.run();
    assert_eq!(
        net.trace(),
        [
            (1, "data", 0),
            (1, "data", 1),
            (2, "reply", 0),
            (3, "reply", 0)
        ]
    );
    assert_eq!(net.when[1][0], net.times[1].1, "node 2 handed up at once");
    assert_eq!(net.when[2][0], net.times[1].1, "node 3 handed up at once");
    assert_eq!(net.done_at(1), net.times[3].1, "settled on the last Reply");
    assert_eq!(net.verdicts(1), [("accepted", 2, 1), ("accepted", 3, 1)]);
    assert_eq!(net.links[1].stats().tx_acks, 0);
    assert_eq!(net.links[2].stats().tx_acks, 0);
    assert_eq!(net.links[1].stats().tx_replies, 1);
    assert_eq!(net.links[2].stats().tx_replies, 1);
    assert!(net.links.iter().all(Node::idle));
}

#[test]
fn a_repeated_epoch_with_different_bytes_does_not_repeat_the_earlier_reply() {
    // If a sender reuses (boot, seq, total) with different payload bytes
    // (after a wrap crash or address collision), the receiver's chunk-hash
    // check refuses to repeat the earlier transfer's Reply: it ACKs only,
    // so the sender's reply wait times out and resends under seq + 1.
    let mut net = Net::new(2, no_loss());
    net.at_once = true;
    net.send(1, &[2], 1, text(b"before"));
    net.run();
    net.links[0] = node(1, 2, 7);
    net.send(1, &[2], 2, text(b"again!"));
    net.run();
    assert_eq!(
        net.delivered(2),
        [text(b"before"), text(b"again!")],
        "not falsely accepted on the old Reply; resent on seq 1 and delivered"
    );
    assert_eq!(net.links[0].stats().replies_lost, 1);
    assert_eq!(net.verdicts(1).last(), Some(&("accepted", 2, 2)));
}

fn feedback_unit(f: Frame) -> Vec<u8> {
    seal(&KEY, TagLen::RADIO, f.encode())
}

fn ack_from_2() -> Vec<u8> {
    feedback_unit(Frame::Ack {
        src: 2,
        to: 1,
        boot: 7,
        seq: 0,
    })
}

fn nack_from_2(missing: Vec<u8>) -> Vec<u8> {
    feedback_unit(Frame::Nack {
        src: 2,
        to: 1,
        boot: 7,
        seq: 0,
        total: 2,
        missing,
    })
}

fn evaluate_timers(link: &Link) -> usize {
    link.timers
        .values()
        .filter(|t| matches!(t, Timer::Evaluate { .. }))
        .count()
}

/// Hand over every frame `link` will send now or later, while nothing
/// arrives, until it waits for answers; returns the time it was then.
fn hand_over_round(link: &mut Node, mut now: Time) -> Time {
    loop {
        while link.poll(now).is_some() {}
        if link.awaiting.is_some() {
            return now;
        }
        now = link.next_wake().expect("more to do");
    }
}

/// The attempts whose receiver ACKed, waiting for its Reply.
fn acked(link: &Link) -> Vec<(PeerId, AttemptId)> {
    link.waiting
        .iter()
        .filter(|(_, w)| w.timer.is_some())
        .map(|(a, w)| (w.t.peer, *a))
        .collect()
}

/// The Reply attempt `attempt`'s receiver would send node 1, sealed with
/// the expected reply key, or under `key` instead.
fn reply_unit(link: &Link, attempt: AttemptId, reply: HopReply, key: Option<&LinkKey>) -> Vec<u8> {
    let w = &link.waiting[&attempt];
    let f = Frame::Reply {
        src: w.addr,
        to: 1,
        boot: w.transfer.boot,
        seq: w.transfer.seq,
        reply,
    };
    seal_with(&KEY, key.unwrap_or(&w.reply_key), TagLen::RADIO, f.encode())
}

/// One link from node 1 to node 2, message `n` queued and its events
/// taken.
fn lone_link(len: usize) -> Node {
    let mut link = node(1, 2, 7);
    send(&mut link, 0, &[2], 1, message(len));
    link.take_events();
    link
}

#[test]
fn settling_early_cancels_the_timer_and_a_late_answer_counts_for_nothing() {
    let mut link = lone_link(324);
    let t = hand_over_round(&mut link, 0);
    assert_eq!(evaluate_timers(&link), 1);
    link.on_frame(t + 2_000 * MS, &nack_from_2(vec![1]), |_| 0);
    assert!(link.awaiting.is_none(), "settled on the NACK");
    assert_eq!(evaluate_timers(&link), 0, "its timer is gone");
    // The same NACK again, late, before the repair goes out: not an
    // answer to the repair round.
    link.on_frame(t + 2_100 * MS, &nack_from_2(vec![1]), |_| 0);
    let t = hand_over_round(&mut link, t + 2_100 * MS);
    assert_eq!(link.stats().tx_repair, 1);
    assert_eq!(evaluate_timers(&link), 1);
    link.on_frame(t + 2_000 * MS, &ack_from_2(), |_| 0);
    assert!(link.take_events().is_empty(), "waits for the timer");
    let wait = link.next_wake().unwrap();
    assert!(wait >= t + link.timing().sender_wait(1));
    link.poll(wait);
    let [(_, a)] = acked(&link)[..] else {
        panic!("one acked attempt")
    };
    let reply = reply_unit(&link, a, HopReply::Accepted, None);
    link.on_frame(wait, &reply, |_| 0);
    assert!(link.idle());
}

#[test]
fn our_own_feedback_between_the_rounds_frames_means_waiting_for_the_timer() {
    // Node 3's one-frame message arrives just after our round's first
    // frame leaves, so our ACK to it goes out between our round's two
    // frames. A NACK then waits for the timer (an ACK is still final).
    let mut other = node(3, 3, 7);
    send(&mut other, 0, &[1], 9, message(50));
    let data = other.poll(0).unwrap();
    let mut link = lone_link(324);
    bind_at(&mut link.link, &[3], other.boot());
    assert!(link.poll(0).is_some(), "round's first frame");
    link.on_frame(10 * MS, &data, |_| 0);
    let t = hand_over_round(&mut link, 10 * MS);
    assert_eq!(link.stats().tx_acks, 1);
    assert_eq!(link.stats().tx_data, 2);
    link.on_frame(t + 2_000 * MS, &nack_from_2(vec![1]), |_| 0);
    assert!(link.awaiting.is_some(), "waits for the timer");
    assert_eq!(link.stats().repair_rounds, 0);
    assert!(link.next_wake().unwrap() >= t + link.timing().sender_wait(1));
}

#[test]
fn an_answer_before_the_last_frame_is_handed_over_means_waiting_for_the_timer() {
    let mut link = lone_link(324);
    assert!(link.poll(0).is_some());
    // An ACK arrives early (say a receiver that already had the message).
    link.on_frame(10 * MS, &ack_from_2(), |_| 0);
    let t = link.next_wake().unwrap();
    assert!(link.poll(t).is_some(), "the last frame");
    // It answers again: still settled only when the wait is over.
    link.on_frame(t + 2_000 * MS, &ack_from_2(), |_| 0);
    assert!(link.take_events().is_empty());
    let wait = link.next_wake().unwrap();
    assert!(wait >= t + link.timing().sender_wait(1));
    assert!(link.poll(wait).is_none());
    assert_eq!(acked(&link).len(), 1);
    assert!(link.free());
}

#[test]
fn the_next_transfer_starts_when_an_early_settled_round_ends() {
    // Two messages back to back, to two neighbors: the first round settles
    // on its ACK, and the second transfer's first frame is handed to the
    // radio then, not when the first round's timer would have fired.
    let mut net = Net::new(3, no_loss());
    net.send(1, &[2], 1, message(100));
    net.send(1, &[3], 2, message(100));
    net.run();
    assert_eq!(
        net.trace(),
        [(1, "data", 0), (2, "ack", 0), (1, "data", 0), (3, "ack", 0)]
    );
    let settled = net.times[1].1;
    assert!(
        settled < wait_after(&net, 0, 1),
        "the first round settled early"
    );
    assert_eq!(net.times[2].0, settled, "the second transfer starts then");
    assert_eq!(net.delivered(2), [message(100)]);
    assert_eq!(net.delivered(3), [message(100)]);
    assert_eq!(net.outcomes(1), [("outcome", 2, 1), ("outcome", 3, 2)]);
    assert_eq!(sent_data(&net, 1).1, 0);
}

#[test]
fn the_next_transfer_to_the_same_neighbor_starts_at_its_hop_outcome() {
    // Both messages to node 2: a neighbor has one attempt at a time, so
    // the second waits for the first's Reply, which node 2 sends once it
    // has handed the message up, after the feedback slots. Nothing else
    // is waited for.
    let mut net = Net::new(2, no_loss());
    net.send(1, &[2], 1, message(100));
    net.send(1, &[2], 2, message(100));
    net.run();
    assert_eq!(
        net.trace(),
        [(1, "data", 0), (2, "ack", 0), (1, "data", 0), (2, "ack", 0)]
    );
    let settled = net.times[1].1;
    let outcome = net.when[0][0];
    assert!(matches!(net.events[0][0], Event::Outcome { .. }));
    assert!(settled <= outcome && outcome < wait_after(&net, 0, 1));
    assert_eq!(net.times[2].0, outcome, "the second transfer starts then");
    assert_eq!(net.delivered(2), [message(100), message(100)]);
    assert_eq!(sent_data(&net, 1).1, 0);
}

#[test]
fn the_next_transfer_waits_for_the_timer_when_an_answer_is_missing() {
    // As above, but node 1 misses the first ACK, and no Reply comes for
    // it (a Reply would answer the round): the round is never answered,
    // so nothing of node 1's leaves before its timer fires.
    let mut net = Net::new(2, Box::new(|t| t.from == 2 && t.nth == 1));
    let mut first = true;
    net.answer =
        Box::new(move |_, _, _| (!std::mem::take(&mut first)).then_some(IngressOutcome::Accepted));
    net.send(1, &[2], 1, message(100));
    net.send(1, &[2], 2, message(100));
    net.run();
    assert_eq!(net.trace()[..2], [(1, "data", 0), (2, "ack", 0)]);
    assert!(
        net.times[2].0 >= wait_after(&net, 0, 1),
        "node 1 next sent at {}",
        net.times[2].0
    );
    // Message 1 again after its reply wait, then message 2.
    assert_eq!(net.delivered(2), vec![message(100); 3]);
}

#[test]
fn a_late_answer_to_a_settled_transfer_is_ignored_by_the_next() {
    // One message for node 2, then one for node 3.
    let mut link = node(1, 3, 7);
    send(&mut link, 0, &[2], 1, message(100));
    send(&mut link, 0, &[3], 2, message(100));
    let t = hand_over_round(&mut link, 0);
    link.on_frame(t + 2_000 * MS, &ack_from_2(), |_| 0);
    // Settled on the ACK, and the second transfer (sequence 1) is handed
    // over at once.
    assert_eq!(acked(&link).len(), 1);
    let t = hand_over_round(&mut link, t + 2_000 * MS);
    assert_eq!(t, 2_000 * MS);
    assert_eq!(link.stats().tx_data, 2);
    // The first transfer's ACK again, as a duplicate would arrive: it
    // names sequence 0, and answers nothing of sequence 1.
    link.on_frame(t + 500 * MS, &ack_from_2(), |_| 0);
    assert!(link.awaiting.is_some(), "the second round is still awaited");
    assert_eq!(evaluate_timers(&link), 1);
    assert_eq!(acked(&link).len(), 1);
    // Its own ACK settles it, early: the duplicate cost nothing.
    let ack = feedback_unit(Frame::Ack {
        src: 3,
        to: 1,
        boot: 7,
        seq: 1,
    });
    link.on_frame(t + 2_000 * MS, &ack, |_| 0);
    assert!(link.awaiting.is_none());
    assert_eq!(evaluate_timers(&link), 0);
    assert_eq!(acked(&link).len(), 2);
    assert_eq!(link.stats().tx_repair, 0);
    assert!(link.free());
}

#[test]
fn a_scheduler_with_more_than_one_attempt_per_neighbor_is_refused() {
    let s = link_sched::Config {
        concurrency: 2,
        ..sched()
    };
    assert!(Link::new(config(1, 7), &s).is_err());
}

/// Node 1's messages 1 and 2 to node 2, with no Reply for the first try
/// of message 1.
fn first_reply_missing() -> Net {
    let mut net = Net::new(2, no_loss());
    let mut first = true;
    net.answer = Box::new(move |_, _, m| {
        (m.len() != 100 || !std::mem::take(&mut first)).then_some(IngressOutcome::Accepted)
    });
    net.send(1, &[2], 1, message(100));
    net.send(1, &[2], 2, message(101));
    net
}

#[test]
fn a_missing_reply_is_lost_after_the_wait_and_sent_again() {
    let mut net = first_reply_missing();
    net.run();
    let lost: Vec<Time> = net.events[0]
        .iter()
        .zip(&net.when[0])
        .filter(|(e, _)| {
            matches!(
                e,
                Event::Outcome {
                    reply: Reply::Lost { .. },
                    ..
                }
            )
        })
        .map(|(_, t)| *t)
        .collect();
    let [lost] = lost[..] else {
        panic!("{:?}", net.events[0])
    };
    // Lost a reply wait after the ACK.
    let ack = net.times[1].1;
    assert!(lost >= ack + REPLY_WAIT && lost < ack + REPLY_WAIT + 10 * SEC);
    assert_eq!(net.links[0].stats().replies_lost, 1);
    // Message 1 goes again (a new transfer), and its receiver, which has
    // it, answers again: delivered twice at the link, accepted once.
    assert_eq!(net.delivered(2), [message(100), message(100), message(101)]);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1), ("accepted", 2, 2)]);
    assert!(net.links[0].idle());
}

#[test]
fn a_forged_or_misdirected_reply_is_dropped() {
    let mut net = Net::new(2, no_loss());
    net.answer = Box::new(|_, _, _| None);
    net.send(1, &[2], 1, message(100));
    net.run();
    let l = &mut net.links[0];
    let [(_, a)] = acked(l)[..] else {
        panic!("one acked attempt")
    };
    let now = net.now;
    let w = &l.waiting[&a];
    let (seq, boot) = (w.transfer.seq, w.transfer.boot);
    let reply = |src, to, boot, seq| {
        Frame::Reply {
            src,
            to,
            boot,
            seq,
            reply: HopReply::Accepted,
        }
        .encode()
    };
    let key = l.waiting[&a].reply_key.clone();
    let pair = LinkKey(l.neighbors.get(2).unwrap().pair);
    let other_message = MessageDigest::of(b"other delivery").reply_key(&pair);
    let bad = [
        // Under the medium's key: any key holder can make that.
        reply_unit(l, a, HopReply::Accepted, Some(&KEY)),
        // Under another pair's key.
        reply_unit(l, a, HopReply::Accepted, Some(&LinkKey([1; 32]))),
        // Same peers and transfer, but each outcome authenticates different message bytes.
        reply_unit(l, a, HopReply::Accepted, Some(&other_message)),
        reply_unit(l, a, HopReply::Rejected(4), Some(&other_message)),
        reply_unit(l, a, HopReply::Busy(1), Some(&other_message)),
        // The pair key alone cannot authenticate a custody outcome.
        reply_unit(l, a, HopReply::Accepted, Some(&pair)),
        // Another transfer, another epoch, another sender, not to us.
        seal_with(&KEY, &key, TagLen::RADIO, reply(2, 1, boot, seq + 1)),
        seal_with(&KEY, &key, TagLen::RADIO, reply(2, 1, boot + 1, seq)),
        seal_with(&KEY, &key, TagLen::RADIO, reply(3, 1, boot, seq)),
        seal_with(&KEY, &key, TagLen::RADIO, reply(2, 3, boot, seq)),
    ];
    for unit in &bad {
        l.on_frame(now, unit, |_| 0);
    }
    assert_eq!(l.stats().rx_bad_tag, 6, "invalid receipt tags are counted");
    assert!(
        !l.take_events()
            .iter()
            .any(|e| matches!(e, Event::Outcome { .. }))
    );
    assert_eq!(acked(l).len(), 1, "still waiting");
    // The real one: the outcome, once.
    let good = reply_unit(l, a, HopReply::Rejected(4), None);
    l.on_frame(now, &good, |_| 0);
    l.on_frame(now, &good, |_| 0);
    assert_eq!(verdicts(&l.take_sched_events()), [("rejected", 2, 1)]);
    assert!(l.idle());
}

#[test]
fn a_reply_is_sent_once_the_step_is_durable_and_waits_for_the_medium() {
    let mut net = Net::new(2, no_loss());
    net.replies_on_air = true;
    net.send(1, &[2], 1, message(100));
    net.run();
    assert_eq!(
        net.trace(),
        [(1, "data", 0), (2, "ack", 0), (2, "reply", 0)]
    );
    assert_eq!(net.links[1].stats().tx_replies, 1);
    assert_eq!(net.verdicts(1), [("accepted", 2, 1)]);
    // A broadcast is owed no reply.
    let mut net = Net::new(2, no_loss());
    net.links[0].broadcast(0, message(50), EXPIRES).unwrap();
    net.run();
    assert!(matches!(
        net.events[1][..],
        [Event::Delivered { reply_to: None, .. }]
    ));
}

/// When `a` next asks for its LinkHello, running its timers from `now`
/// (`None`: not by `until`). The hello is handed over at once.
fn next_hello(a: &mut Link, mut now: Time, until: Time) -> Option<Time> {
    loop {
        a.advance(now);
        while a.poll(now).is_some() {}
        if a.take_events()
            .iter()
            .any(|e| matches!(e, Event::HelloWanted { .. }))
        {
            a.hello(now, hello(), EXPIRES).unwrap();
            return Some(now);
        }
        now = a.next_wake()?;
        if now > until {
            return None;
        }
    }
}

#[test]
fn hellos_are_broadcast_once_per_trickle_interval() {
    let mut a = link_with(config(1, 7), &[]).link;
    a.announce(0);
    // Intervals [0, 60) [60, 180) [180, 420) s: one hello each, as a
    // broadcast; the first brought forward into the hello window after
    // the start (reset 1), the others in their interval's second half.
    let window = a.cfg.radio.hello_window(&a.cfg.caps);
    assert!(window < 30 * SEC, "{window}");
    let t1 = next_hello(&mut a, 0, 3600 * SEC).unwrap();
    assert!(t1 < window, "{t1}");
    let u = a.poll(t1).unwrap();
    let Ok(Frame::Data { rx, chunk, .. }) = Frame::decode(&open(&KEY, TagLen::RADIO, &u).unwrap())
    else {
        panic!()
    };
    assert_eq!((rx.len(), chunk[0]), (0, 0x59), "a broadcast LinkHello");
    while a.poll(t1).is_some() {}
    let t2 = next_hello(&mut a, t1, 3600 * SEC).unwrap();
    assert!((120 * SEC..180 * SEC).contains(&t2), "{t2}");
    let t3 = next_hello(&mut a, t2, 3600 * SEC).unwrap();
    assert!((300 * SEC..420 * SEC).contains(&t3), "{t3}");
}

#[test]
fn a_new_binding_or_epoch_resets_the_hello_timer_and_a_rebinding_does_not() {
    let mut a = link_with(config(1, 7), &[]).link;
    a.announce(0);
    let mut t = 0;
    for _ in 0..3 {
        t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    }
    let interval = |a: &Link| a.hellos.as_ref().unwrap().interval();
    assert_eq!(interval(&a), 240 * SEC);
    // The same node at the same epoch again: nothing.
    a.bind(t, &bound(2, 1), true);
    assert_eq!(interval(&a), 60 * SEC, "a first binding resets");
    let t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    let t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    assert_eq!(interval(&a), 120 * SEC);
    a.bind(t, &bound(2, 1), true);
    assert_eq!(interval(&a), 120 * SEC, "a rebinding resets nothing");
    a.bind(t, &bound(2, 2), true);
    assert_eq!(interval(&a), 60 * SEC, "a new epoch resets");
    let t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    let t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    a.bind(
        t,
        &Bound {
            addr: 2,
            ..bound(3, 2)
        },
        true,
    );
    assert_eq!(interval(&a), 60 * SEC, "another node at the address resets");
    assert_eq!(
        a.take_events()[0],
        Event::Bound {
            addr: 2,
            peer: peer(3),
            replaced: Some(peer(2)),
            restarted: false,
        }
    );
    // Its own address is never bound.
    a.bind(t, &bound(1, 1), true);
    assert!(a.neighbors().get(1).is_none());
}

#[test]
fn reset_2_hastens_for_small_neighborhoods_and_skips_upstreams_and_dense_routers() {
    let cfg = config(1, 7);
    let base = cfg.radio.hello_window(&cfg.caps);
    let imin = cfg.hello_imin;
    // 1-frame v4/v5 LinkHello window (~10.3 s on SF9/125 kHz).
    assert!(base < 15 * SEC, "base={base}");
    assert_eq!(cfg.radio.reply_hello_window(&cfg.caps, 1, imin), Some(base));
    assert_eq!(
        cfg.radio.reply_hello_window(&cfg.caps, 2, imin),
        Some(base + imin / 4)
    );
    assert_eq!(
        cfg.radio.reply_hello_window(&cfg.caps, 3, imin),
        Some(base + 2 * (imin / 4))
    );
    assert_eq!(
        cfg.radio.reply_hello_window(&cfg.caps, 4, imin),
        Some(base + 3 * (imin / 4))
    );
    // Dense router (deg >= 5): window >= Imin -> None (keeps full Trickle spread).
    assert_eq!(cfg.radio.reply_hello_window(&cfg.caps, 5, imin), None);

    // 1. Pair (deg=1) with allow_hasten=true: hello is brought into [t, t + base).
    let mut a = link_with(config(1, 7), &[]).link;
    a.announce(0);
    let mut t = 0;
    for _ in 0..3 {
        t = next_hello(&mut a, t, 3600 * SEC).unwrap();
    }
    a.bind(t, &bound(2, 1), true);
    let due = a.hellos.as_ref().unwrap().next();
    assert!(
        due < t + base,
        "deg=1 should hasten: due={due}, t={t}, base={base}"
    );

    // 2. Upstream restart (allow_hasten=false): even at deg=1, stays in [Imin/2, Imin).
    let mut b = link_with(config(1, 7), &[]).link;
    b.announce(0);
    let mut t = 0;
    for _ in 0..3 {
        t = next_hello(&mut b, t, 3600 * SEC).unwrap();
    }
    b.bind(t, &bound(2, 1), false);
    let due = b.hellos.as_ref().unwrap().next();
    assert!(
        due >= t + imin / 2 && due < t + imin,
        "upstream rebind must not hasten: due={due}, t={t}, imin={imin}"
    );

    // 3. Dense router (deg=5) with allow_hasten=true: stays in [Imin/2, Imin).
    let mut c = link_with(config(1, 7), &[]).link;
    for addr in [2, 3, 4, 5] {
        c.bind(0, &bound(addr, 1), true);
    }
    c.announce(0);
    let mut t = 0;
    for _ in 0..3 {
        t = next_hello(&mut c, t, 3600 * SEC).unwrap();
    }
    c.bind(t, &bound(6, 1), true);
    let due = c.hellos.as_ref().unwrap().next();
    assert!(
        due >= t + imin / 2 && due < t + imin,
        "deg=5 must not hasten: due={due}, t={t}, imin={imin}"
    );
}

#[test]
fn giving_up_on_a_silent_bound_receiver_resets_the_hello_timer() {
    let mut a = node(1, 2, 7);
    a.link.announce(0);
    let mut t = 0;
    for _ in 0..3 {
        t = next_hello(&mut a.link, t, 3600 * SEC).unwrap();
    }
    assert_eq!(a.link.hellos.as_ref().unwrap().interval(), 240 * SEC);
    // Node 2 never answers: it may not have bound us. A silent give-up
    // resets the timer even while it leaves the binding up (DOWN_AFTER).
    send(&mut a, t, &[2], 1, message(100));
    while a.link.stats().gave_up == 0 {
        while a.poll(t).is_some() {}
        t = a.next_wake().unwrap();
    }
    assert!(a.link.neighbors.is_up(2));
    assert_eq!(a.link.hellos.as_ref().unwrap().interval(), 60 * SEC);
}

#[test]
fn frames_from_an_unbound_address_are_ignored_but_a_broadcast_hello() {
    let mut a = link_with(config(1, 7), &[]).link;
    let sealed = |f: Frame| seal(&KEY, TagLen::RADIO, f.encode());
    // Node 3 isn't bound here: its feedback is ignored, and asks nothing.
    a.on_frame(
        0,
        &sealed(Frame::Ack {
            src: 3,
            to: 5,
            boot: 1,
            seq: 0,
        }),
        |_| 0,
    );
    assert_eq!(a.stats().rx_unbound, 1);
    assert!(a.take_events().is_empty());
    // Its broadcasts are taken; only a LinkHello is handed up.
    let mut c = link_with(config(3, 7), &[]).link;
    let mut long = hello();
    long.extend(std::iter::repeat_n(7, 300));
    for msg in [message(40), long.clone()] {
        c.broadcast(0, msg, EXPIRES).unwrap();
        let mut now = 0;
        loop {
            while let Some(u) = c.poll(now) {
                a.on_frame(now, &u, |_| 0);
            }
            match c.next_wake() {
                Some(t) => now = t,
                None => break,
            }
        }
        a.advance(now);
    }
    assert_eq!(a.stats().rx_unbound, 2, "the data message is dropped");
    let delivered: Vec<_> = a
        .take_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Delivered {
                transfer,
                from,
                reply_to,
                msg,
            } => Some((transfer.src, from, reply_to.is_some(), msg)),
            _ => None,
        })
        .collect();
    let [(3, None, false, msg)] = &delivered[..] else {
        panic!("{delivered:?}")
    };
    assert_eq!(msg[12..], long[12..]);
    // It binds nothing by itself: that is the network layer's, once it
    // checks the hello.
    assert!(a.link_for(&peer(3), 50).is_none());
}

/// A stand-in for this node's LinkHello (kind 9, age 0, lifetime 60 s).
fn hello() -> Vec<u8> {
    let mut m = message(40);
    m[0] = 0x59;
    m[8..12].copy_from_slice(&60u32.to_be_bytes());
    m
}

#[test]
fn a_network_revocation_drops_the_bindings_through_it() {
    let mut a = link_with(config(1, 7), &[]).link;
    let mut through = bound(3, 1);
    through.chain.push(NodeId([9; 16]));
    a.bind(0, &bound(2, 1), true);
    a.bind(0, &through, true);
    a.take_events();
    a.net_revoked(NodeId([9; 16]));
    assert_eq!(
        a.take_events(),
        [Event::Unbound {
            addr: 3,
            peer: peer(3)
        }]
    );
    assert!(a.link_for(&peer(3), 50).is_none());
    assert!(a.link_for(&peer(2), 50).is_some());
}

#[test]
fn a_sequence_wrap_takes_the_next_epoch_and_reports_it() {
    let mut a = node(1, 2, 7);
    // Sequence numbers 0 to 65535 at epoch 7.
    for _ in 0..=u32::from(u16::MAX) {
        a.link.broadcast(0, message(12), EXPIRES).unwrap();
        a.link.queue.clear();
    }
    assert_eq!(a.link.take_events(), []);
    a.link.broadcast(0, message(12), EXPIRES).unwrap();
    assert_eq!(
        a.link.take_events(),
        [Event::Epoch(8), Event::HelloWanted { boot: 8 }]
    );
    assert_eq!(a.link.boot(), 8);
}

/// A caller learns of an unbinding only after the link made it: an
/// attempt it starts for a peer no longer bound is given up on, not
/// refused, and stays owed.
#[test]
fn a_start_for_a_peer_no_longer_bound_gives_it_up() {
    let mut a = node(1, 2, 7);
    send(&mut a, 0, &[2], 1, message(100));
    a.sched.expire(0);
    let link = a.link.link_to(peer(2));
    let (first, others) = a
        .sched
        .poll_one_with_peers(0, |p, _| (*p == peer(2)).then(|| link.clone()))
        .unwrap();
    a.link.neighbors.unbind(2);
    a.link.start(0, first, others).unwrap();
    assert!(a.link.free());
    a.drain(0);
    assert_eq!(verdicts(&a.take_sched_events()), []);
    let e = a.sched.entries().next().unwrap();
    assert!(e.state == State::Pending && !a.sched.is_in_flight(e.id));
}

/// Through the first transfer's six rounds, node 2 always misses
/// fragment 0 and node 3 fragment 2, so each round resends both and each
/// NACKs every round until the round cap gives them up. They were
/// answering: their bindings stay up, and the next transfer delivers.
#[test]
fn receivers_given_up_at_the_round_cap_while_nacking_stay_up() {
    // Round 0 is frames 1 to 3 (fragments 0, 1, 2), each later round two
    // (fragments 0 and 2): 13 frames in six rounds.
    let mut net = Net::new(
        3,
        Box::new(|t| {
            let (n, first) = (t.nth, t.nth <= 13);
            t.from == 1
                && first
                && match t.to {
                    2 => n == 1 || (n >= 4 && n % 2 == 0),
                    3 => n == 3 || (n >= 5 && n % 2 == 1),
                    _ => false,
                }
        }),
    );
    net.send(1, &[2, 3], 1, message(600));
    net.run();
    assert_eq!(net.links[0].stats().gave_up, 2);
    assert!(net.links[0].stats().tx_repair >= 10, "every round resent");
    let ev = &net.events[0];
    assert!(
        !ev.iter().any(|e| matches!(e, Event::Down { .. })),
        "{ev:?}"
    );
    assert_eq!(net.delivered(2), [message(600)]);
    assert_eq!(net.delivered(3), [message(600)]);
}

/// A sealed frame from node 2.
fn from_2(f: Frame) -> Vec<u8> {
    seal(&KEY, TagLen::RADIO, f.encode())
}

fn data_from_2(rx: Vec<Addr>) -> Frame {
    Frame::Data {
        src: 2,
        boot: 1,
        seq: 9,
        idx: 0,
        total: 1,
        left: 0,
        rx,
        chunk: message(40),
    }
}

fn ups(a: &mut Link) -> Vec<Event> {
    a.take_events()
        .into_iter()
        .filter(|e| matches!(e, Event::Up { .. }))
        .collect()
}

#[test]
fn only_fresh_feedback_for_a_pending_receiver_counts_as_heard() {
    for feedback in [ack_from_2(), nack_from_2(vec![0])] {
        let mut a = node(1, 2, 7);
        a.link.take_events();
        assert!(put_down(&mut a.link.neighbors, 2));
        a.link.on_frame(SEC, &feedback, |_| 0);
        assert!(ups(&mut a.link).is_empty());

        a.link.bind(2 * SEC, &bound(2, 1), true);
        send(&mut a, 2 * SEC, &[2], 1, message(300));
        a.schedule(2 * SEC);
        assert!(put_down(&mut a.link.neighbors, 2));
        ups(&mut a.link);
        a.link.on_frame(3 * SEC, &feedback, |_| 0);
        assert_eq!(
            ups(&mut a.link),
            [Event::Up {
                addr: 2,
                peer: peer(2)
            }]
        );

        assert!(put_down(&mut a.link.neighbors, 2));
        a.link.on_frame(4 * SEC, &feedback, |_| 0);
        assert!(ups(&mut a.link).is_empty());
        assert!(!a.link.neighbors.is_up(2));
    }
}

/// A Reply taken for one of this interface's transfers is proof too.
#[test]
fn a_reply_taken_brings_a_binding_up() {
    let mut a = node(1, 2, 7);
    send(&mut a, 0, &[2], 1, message(100));
    a.schedule(0);
    let w = a.link.waiting.values().next().expect("started");
    let (seq, reply_key) = (w.transfer.seq, w.reply_key.clone());
    put_down(&mut a.link.neighbors, 2);
    let reply = Frame::Reply {
        src: 2,
        to: 1,
        boot: 7,
        seq,
        reply: HopReply::Accepted,
    };
    a.link.on_frame(
        SEC,
        &seal_with(&KEY, &reply_key, TagLen::RADIO, reply.encode()),
        |_| 0,
    );
    let ev = a.link.take_events();
    assert!(
        ev.contains(&Event::Up {
            addr: 2,
            peer: peer(2)
        }),
        "{ev:?}"
    );
    assert!(ev.iter().any(|e| matches!(e, Event::Outcome { .. })));
}

/// A repeat LinkHello from a bound node at the same epoch reports
/// nothing: the caller's link-up runs once per binding.
#[test]
fn a_repeat_hello_reports_nothing() {
    let mut a = link_with(config(1, 7), &[]).link;
    a.bind(0, &bound(2, 1), true);
    let changes = |a: &mut Link| {
        a.take_events()
            .into_iter()
            .filter(|e| !matches!(e, Event::HelloWanted { .. }))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        changes(&mut a),
        [Event::Bound {
            addr: 2,
            peer: peer(2),
            replaced: None,
            restarted: false,
        }]
    );
    for t in 1..5 {
        a.bind(
            t * SEC,
            &Bound {
                seq: t as u16,
                hello_id: MsgId([t as u8; 8]),
                ..bound(2, 1)
            },
            true,
        );
        assert_eq!(changes(&mut a), []);
    }
    // A new epoch is a change.
    a.bind(10 * SEC, &bound(2, 2), true);
    assert_eq!(changes(&mut a).len(), 1);
}

/// Frames from a boot epoch earlier than the binding's are taken as if
/// the address were unbound (`spec/link.md`, Earlier boot epochs): the
/// bound node's replayed hello from before a restart binds nothing and is
/// no restart, and replayed data is neither delivered, answered, heard
/// nor proof. Only a broadcast LinkHello is handed up, unbound. A later
/// epoch is a restart.
#[test]
fn frames_from_an_earlier_epoch_are_ignored_and_a_later_hello_rebinds() {
    let mut a = link_with(config(1, 7), &[]).link;
    a.bind(0, &bound(2, 5), true);
    a.take_events();
    assert!(put_down(&mut a.neighbors, 2));
    let unbound = a.stats().rx_unbound;
    // The hello it sent before its restart.
    a.bind(SEC, &bound(2, 4), true);
    assert_eq!(a.take_events(), []);
    assert_eq!(a.stats().rx_unbound, unbound + 1);
    assert_eq!(a.neighbors.get(2).map(|n| n.boot), Some(5));
    assert!(!a.neighbors.is_up(2), "not revived");
    let data = |boot, seq, rx: Vec<Addr>| {
        from_2(Frame::Data {
            src: 2,
            boot,
            seq,
            idx: 0,
            total: 1,
            left: 0,
            rx,
            chunk: message(40),
        })
    };
    // Its data from before the restart, listing us or broadcast.
    a.on_frame(SEC, &data(4, 9, vec![1]), |_| 0);
    a.on_frame(SEC, &data(4, 10, vec![]), |_| 0);
    a.advance(60 * SEC);
    assert_eq!(a.take_events(), []);
    assert!(a.poll(60 * SEC).is_none(), "nothing answered");
    assert!(a.stats().rx_unbound >= unbound + 2);
    assert!(!a.neighbors.is_up(2), "not heard us");
    // A broadcast hello from an earlier epoch is handed up unbound, for
    // the network layer to check (it may be another node's), and isn't
    // heard either.
    let old_hello = from_2(Frame::Data {
        src: 2,
        boot: 4,
        seq: 11,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![],
        chunk: hello(),
    });
    a.on_frame(SEC, &old_hello, |_| 0);
    let ev = a.take_events();
    let [
        Event::Delivered {
            transfer: TransferId {
                src: 2, boot: 4, ..
            },
            from: None,
            reply_to: None,
            ..
        },
    ] = &ev[..]
    else {
        panic!("{ev:?}")
    };
    assert!(a.poll(SEC).is_none(), "nothing answered");
    assert!(!a.neighbors.is_up(2), "not heard us");
    assert_eq!(
        a.neighbors.clone().silent(2 * SEC, 2 * SEC).len(),
        1,
        "not heard since the hello at 0"
    );
    // At the bound epoch it is taken, and proof once verified/accepted by core.
    a.on_frame(61 * SEC, &data(5, 9, vec![1]), |_| 0);
    a.advance(120 * SEC);
    let ev = a.take_events();
    let rt = ev
        .iter()
        .find_map(|e| match e {
            Event::Delivered {
                reply_to: Some(rt), ..
            } => Some(*rt),
            _ => None,
        })
        .expect("delivered");
    // Unverified delivery does not revive a down binding until core accepts it.
    assert!(!a.neighbors.is_up(2));
    a.reply(61 * SEC, rt, IngressOutcome::Accepted);
    let ev2 = a.take_events();
    assert!(ev2.contains(&Event::Up {
        addr: 2,
        peer: peer(2)
    }));
    // New epoch data waits until the signed hello has established it.
    let next = data(6, 1, vec![1]);
    a.on_frame(121 * SEC, &next, |_| 0);
    assert!(a.take_events().is_empty());
    a.bind(121 * SEC, &bound(2, 6), true);
    assert!(a.take_events().contains(&Event::Bound {
        addr: 2,
        peer: peer(2),
        replaced: None,
        restarted: true,
    }));
    a.on_frame(122 * SEC, &next, |_| 0);
    assert!(
        a.take_events()
            .iter()
            .any(|e| matches!(e, Event::Delivered { .. }))
    );
}

/// An address that moves to another device binds at that device's first
/// hello, whatever its epoch (`spec/link.md`, Earlier boot epochs): epochs
/// are each node's own counter.
#[test]
fn another_nodes_hello_at_an_earlier_epoch_takes_over_the_address() {
    let mut a = link_with(config(1, 7), &[]).link;
    a.bind(0, &bound(2, 5), true);
    a.take_events();
    let unbound = a.stats().rx_unbound;
    // Node 3's hello for address 2, at epoch 1.
    a.bind(
        SEC,
        &Bound {
            addr: 2,
            ..bound(3, 1)
        },
        true,
    );
    assert!(a.take_events().contains(&Event::Bound {
        addr: 2,
        peer: peer(3),
        replaced: Some(peer(2)),
        restarted: false,
    }));
    assert_eq!(a.stats().rx_unbound, unbound);
    assert_eq!(
        a.neighbors.get(2).map(|n| (n.peer, n.boot)),
        Some((peer(3), 1))
    );
    // Node 2's own replayed hello at an earlier epoch (4 < remembered 5) is
    // refused even though node 3 currently holds the address; a fresh hello at
    // node 2's current epoch (5) still rebinds it.
    a.bind(2 * SEC, &bound(2, 4), true);
    assert_eq!(a.take_events(), []);
    assert_eq!(a.stats().rx_unbound, unbound + 1);
    assert_eq!(a.neighbors.get(2).map(|n| n.peer), Some(peer(3)));
    a.bind(
        3 * SEC,
        &Bound {
            seq: 1,
            hello_id: MsgId([1; 8]),
            ..bound(2, 5)
        },
        true,
    );
    assert!(a.take_events().contains(&Event::Bound {
        addr: 2,
        peer: peer(2),
        replaced: Some(peer(3)),
        restarted: false,
    }));
}

/// A binding unheard for the silence horizon is dropped when the hello
/// timer next fires, up or down; one heard meanwhile stays.
#[test]
fn silence_unbinds_when_the_hello_timer_fires() {
    let mut cfg = config(1, 7);
    cfg.silence = 300 * SEC;
    let mut a = link_with(cfg, &[]).link;
    a.bind(0, &bound(2, 1), true);
    a.bind(0, &bound(3, 1), true);
    a.bind(0, &bound(4, 1), true);
    put_down(&mut a.neighbors, 4);
    a.announce(0);
    a.take_events();
    // Each fresh broadcast is heard without proving two-way reachability.
    let mut seq = 0;
    let mut t = 0;
    let mut unbound = Vec::new();
    while t < 1000 * SEC {
        let heard = Frame::Data {
            src: 3,
            boot: 1,
            seq,
            idx: 0,
            total: 1,
            left: 0,
            rx: vec![],
            chunk: message(40),
        };
        seq += 1;
        a.on_frame(t, &seal(&KEY, TagLen::RADIO, heard.encode()), |_| 0);
        for e in a.take_events() {
            if let Event::Delivered {
                transfer,
                from: Some(p),
                reply_to: None,
                ..
            } = e
            {
                a.verified_delivery(t, transfer, p, false, true);
            }
        }
        a.advance(t);
        while a.poll(t).is_some() {}
        for e in a.take_events() {
            match e {
                Event::Unbound { addr, .. } => unbound.push((addr, t)),
                Event::HelloWanted { .. } => a.hello(t, hello(), EXPIRES).unwrap(),
                _ => {}
            }
        }
        t = a.next_wake().unwrap();
    }
    assert_eq!(unbound.iter().map(|u| u.0).collect::<Vec<_>>(), [2, 4]);
    for (_, at) in &unbound {
        assert!(*at >= 300 * SEC, "{unbound:?}");
    }
    assert!(a.neighbors().get(3).is_some());
    assert!(a.link_for(&peer(2), 50).is_none());
}

/// An Announce from `origin`, its body bytes `b`, with a lifetime of
/// 600 s.
fn announce(origin: u8, b: u8) -> Vec<u8> {
    let mut m = vec![b; 149];
    m[0] = 0x53;
    m[1..8].fill(0);
    m[8..12].copy_from_slice(&600u32.to_be_bytes());
    m[20..36].fill(origin);
    m
}

/// An Announce still queued unsent is replaced by a later one from the
/// same origin, which goes to the back of the queue (behind a LinkHello
/// handed over before it); one from another origin, or one already sent,
/// is not.
#[test]
fn an_announce_supersedes_a_queued_one_from_the_same_origin() {
    let mut a = link_with(config(1, 7), &[2]).link;
    a.broadcast(0, announce(5, 1), EXPIRES).unwrap();
    a.broadcast(0, announce(6, 1), EXPIRES).unwrap();
    a.broadcast(0, announce(5, 2), EXPIRES).unwrap();
    assert_eq!(a.stats().announces_superseded, 1);
    let sent = |a: &mut Link, mut now| {
        let mut out = Vec::new();
        while !a.queue.is_empty() {
            while let Some(u) = a.poll(now) {
                let Ok(Frame::Data { rx, chunk, .. }) =
                    Frame::decode(&open(&KEY, TagLen::RADIO, &u).unwrap())
                else {
                    panic!()
                };
                assert!(rx.is_empty(), "a broadcast");
                out.push((chunk[20], chunk[40]));
            }
            now = a.next_wake().unwrap_or(now);
        }
        out
    };
    assert_eq!(sent(&mut a, 0), [(6, 1), (5, 2)]);
    assert_eq!(a.stats().tx_announces, 2);
    // Once sent, the next one is queued anew.
    a.broadcast(10 * SEC, announce(5, 3), EXPIRES).unwrap();
    assert_eq!(a.stats().announces_superseded, 1);
    assert_eq!(sent(&mut a, 20 * SEC), [(5, 3)]);
}

/// Put the binding at `addr` down as the link layer does: [`DOWN_AFTER`]
/// silent give-ups in a row. Whether that put it down.
fn put_down(n: &mut mesh_link::ident::NeighborTable<Addr>, addr: Addr) -> bool {
    (0..mesh_link::ident::DOWN_AFTER).fold(false, |_, _| n.gave_up_silent(addr))
}

#[test]
fn down_binding_probe_revives_idle_neighbor_without_waiting_for_hello() {
    let sc = link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    };
    let mut a = Link::new(config(1, 1), &sc).unwrap();
    let mut b = Link::new(config(2, 1), &sc).unwrap();
    bind_quietly(&mut a, &[2]);
    bind_quietly(&mut b, &[1]);

    // Put node 2's binding down on node 1.
    assert!(put_down(&mut a.neighbors, 2));
    assert!(!a.neighbors.is_up(2));

    // Mark peer 2 as owed custody work on node 1 at t = 10 s.
    let t0 = 10 * SEC;
    a.set_owed(t0, [peer(2)].into_iter().collect());
    let wake = a.next_wake().expect("probe scheduled");
    // Initial probe is jittered inside [0.75 * 30s, 1.25 * 30s] = [22.5s, 37.5s].
    assert!(
        wake >= t0 + 22 * SEC && wake <= t0 + 38 * SEC,
        "unexpected first probe at {}s",
        (wake - t0) / SEC
    );

    // At wake, node 1 emits a 17-byte SIV-encrypted, pair-keyed Probe.
    let probe = a.poll(wake).expect("probe frame");
    let (probe_plain, _) = decrypt_unverified(&KEY, TagLen::RADIO, &probe).unwrap();
    assert_eq!(probe_plain[0], PROBE_BYTE);
    assert_eq!(probe.len(), PROBE_LEN + TagLen::RADIO.bytes());
    assert_eq!(a.stats().tx_probes, 1);

    // Node 2 receives the Probe and queues a 17-byte SIV-encrypted, pair-keyed Pong.
    b.on_frame(wake + 100 * MS, &probe, |_| 0);
    let pong = b.poll(wake + 100 * MS).expect("pong frame");
    let (pong_plain, _) = decrypt_unverified(&KEY, TagLen::RADIO, &pong).unwrap();
    assert_eq!(pong_plain[0], PONG_BYTE);
    assert_eq!(pong.len(), PROBE_LEN + TagLen::RADIO.bytes());
    assert_eq!(b.stats().tx_pongs, 1);

    // Node 1 receives the Pong: binding immediately comes Up!
    a.on_frame(wake + 200 * MS, &pong, |_| 0);
    assert!(a.neighbors.is_up(2));
    assert_eq!(
        a.take_events(),
        [Event::Up {
            addr: 2,
            peer: peer(2),
        }]
    );
    // Probing stops once the binding is up.
    assert_eq!(a.neighbors.next_probe(), None);
}

#[test]
fn one_way_link_probe_does_not_revive_the_receiver_or_flap() {
    let sc = link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    };
    let mut a = Link::new(config(1, 1), &sc).unwrap();
    let mut b = Link::new(config(2, 1), &sc).unwrap();
    bind_quietly(&mut a, &[2]);
    bind_quietly(&mut b, &[1]);

    // Both bindings are down. Link only works A -> B (B -> A is cut).
    assert!(put_down(&mut a.neighbors, 2));
    assert!(put_down(&mut b.neighbors, 1));
    a.set_owed(0, [peer(2)].into_iter().collect());
    let wake = a.next_wake().expect("probe scheduled");
    let probe = a.poll(wake).expect("probe");

    // B hears A's Probe: B updates `heard` and sends a Pong, but MUST NOT
    // bring B's down binding for A up (A might not hear B).
    b.on_frame(wake + 100 * MS, &probe, |_| 0);
    assert!(!b.neighbors.is_up(1), "Probe must not revive down binding");
    assert!(b.take_events().is_empty());
    let pong = b.poll(wake + 100 * MS).expect("pong");
    let (pong_plain, _) = decrypt_unverified(&KEY, TagLen::RADIO, &pong).unwrap();
    assert_eq!(pong_plain[0], PONG_BYTE);
    // Pong is lost (B -> A cut); A stays down and backs off.
    assert!(!a.neighbors.is_up(2));
    let next_wake = a.next_wake().expect("backed-off probe");
    assert!(
        next_wake > wake + 40 * SEC,
        "backoff did not double: {}s",
        (next_wake - wake) / SEC
    );

    // When the return path recovers, the backed-off retry has a new nonce.
    let retry = a.poll(next_wake).expect("next probe");
    b.on_frame(next_wake + MS, &retry, |_| 0);
    let response = b.poll(next_wake + MS).expect("next pong");
    a.on_frame(next_wake + 2 * MS, &response, |_| 0);
    assert!(a.neighbors.is_up(2));
    // A late response to the earlier Probe contributes no new hearing.
    a.on_frame(next_wake + 9 * MS, &pong, |_| 0);
    assert_eq!(a.neighbors.silent(next_wake + 12 * MS, 10 * MS).len(), 1);
}

#[test]
fn duty_budget_paces_transmissions_and_advances_next_wake() {
    let sc = link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    };
    // 1% duty cycle on 1 h window = 36 s budget.
    let mut cfg = config(1, 1);
    cfg.radio.profile = lora::RNODE_SF9.with_duty_cycle("sf9-1pct", 0.01);
    let mut link = Link::new(cfg, &sc).unwrap();
    bind_quietly(&mut link, &[2]);

    // Broadcast enough full-size frames to exhaust 36 s of airtime.
    let mut t = 0;
    let mut sent = 0u64;
    let payload = message(220);
    for _ in 0..40 {
        link.broadcast(t, payload.clone(), t + 4000 * SEC).unwrap();
        if let Some(frame) = link.poll(t) {
            sent += 1;
            t += link.cfg.radio.expected(&link.cfg.caps, frame.len()) + MS;
        } else {
            break;
        }
    }
    assert!(sent > 0 && sent < 40, "duty budget must hold at {sent}");
    let wake = link.next_wake().expect("must wake when duty window frees");
    assert!(
        wake > t + 3000 * SEC,
        "duty wake should be near 1 h window expiry, got {}s",
        (wake - t) / SEC
    );
    // Still held just before wake, released at wake.
    assert!(link.poll(wake - MS).is_none());
    assert!(link.poll(wake).is_some());
}

#[test]
fn adversarial_probe_and_pong_frames_are_ignored_and_respect_duty() {
    let sc = link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    };
    let mut a = Link::new(config(1, 1), &sc).unwrap();
    let mut b = Link::new(config(2, 1), &sc).unwrap();
    bind_quietly(&mut a, &[2]);
    // Note: b has NOT bound node 1 yet.

    assert!(put_down(&mut a.neighbors, 2));
    a.set_owed(0, [peer(2)].into_iter().collect());
    let wake = a.next_wake().expect("probe scheduled");
    let probe = a.poll(wake).expect("probe frame");

    // 1. Unbound receiver ignores Probe and queues no Pong.
    b.on_frame(wake + 50 * MS, &probe, |_| 0);
    assert!(b.poll(wake + 50 * MS).is_none(), "unbound probe ignored");
    assert_eq!(b.stats().tx_pongs, 0);

    // Bind node 1 on b, then verify forged/mismatched Pongs are rejected on a.
    bind_quietly(&mut b, &[1]);
    let pair = LinkKey(a.neighbors.get(2).unwrap().pair);
    let Frame::Probe { nonce: pending, .. } =
        Frame::decode(&open_with(&KEY, &pair, TagLen::RADIO, &probe).unwrap()).unwrap()
    else {
        panic!("expected Probe");
    };
    let pong = |src, to, boot, nonce| {
        Frame::Pong {
            src,
            to,
            boot,
            nonce,
        }
        .encode()
    };
    let bad = [
        // Signed with medium key instead of pair key.
        seal(&KEY, TagLen::RADIO, pong(2, 1, 1, pending)),
        // Signed with a wrong pair key.
        seal_with(
            &KEY,
            &LinkKey([9; 32]),
            TagLen::RADIO,
            pong(2, 1, 1, pending),
        ),
        // Wrong nonce (replay of an earlier probe).
        seal_with(
            &KEY,
            &pair,
            TagLen::RADIO,
            pong(2, 1, 1, pending.wrapping_add(1)),
        ),
        // Stale/wrong boot epoch.
        seal_with(&KEY, &pair, TagLen::RADIO, pong(2, 1, 2, pending)),
        // Wrong sender or recipient address.
        seal_with(&KEY, &pair, TagLen::RADIO, pong(3, 1, 1, pending)),
        seal_with(&KEY, &pair, TagLen::RADIO, pong(2, 3, 1, pending)),
    ];
    for u in &bad {
        a.on_frame(wake + 100 * MS, u, |_| 0);
    }
    assert!(
        !a.neighbors.is_up(2),
        "forged pongs must not revive binding"
    );
    assert!(a.take_events().is_empty());
    assert_eq!(a.stats().rx_bad_tag, 2, "two bad-key pongs counted");

    // 2. Probes respect DutyBudget: exhaust a 1% duty budget, then schedule a probe.
    let mut cfg = config(1, 1);
    cfg.radio.profile = lora::RNODE_SF9.with_duty_cycle("sf9-1pct", 0.01);
    let mut d = Link::new(cfg, &sc).unwrap();
    bind_quietly(&mut d, &[2]);
    let mut t = 0;
    let payload = message(220);
    for _ in 0..40 {
        d.broadcast(t, payload.clone(), t + 4000 * SEC).unwrap();
        if let Some(frame) = d.poll(t) {
            t += d.cfg.radio.expected(&d.cfg.caps, frame.len()) + MS;
        } else {
            break;
        }
    }
    assert!(put_down(&mut d.neighbors, 2));
    d.set_owed(t, [peer(2)].into_iter().collect());
    // Advance past the probe's scheduled time (max ~38 s), well before duty frees (~3500 s).
    let probe_due = t + 40 * SEC;
    assert!(
        d.poll(probe_due).is_none(),
        "probe must be held while duty budget is exhausted"
    );
    assert_eq!(d.stats().tx_probes, 0);
}

#[test]
fn replayed_same_epoch_data_after_prune_is_dropped_and_does_not_revive_down_binding() {
    let mut cfg = config(1, 7);
    cfg.remember = 10 * SEC;
    let mut a = link_with(cfg, &[2]).link;
    a.take_events();

    let recorded = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: u16::MAX,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });

    // First arrival completes, delivers once, and is accepted by core.
    a.on_frame(0, &recorded, |_| 0);
    let ev = a.take_events();
    let rt = ev
        .iter()
        .find_map(|e| match e {
            Event::Delivered {
                reply_to: Some(rt), ..
            } => Some(*rt),
            _ => None,
        })
        .expect("initial delivery");
    a.reply(0, rt, IngressOutcome::Accepted);
    a.take_events();

    assert!(put_down(&mut a.neighbors, 2));
    a.on_frame(9 * SEC, &recorded, |_| 0);
    assert!(!a.neighbors.is_up(2));
    assert!(a.take_events().is_empty());

    // Advance well past `remember` so Reassembly prunes the finished transfer.
    a.advance(12 * SEC);
    a.take_events();
    assert!(!a.arq.reassembly().has(2, 1, u16::MAX));

    assert!(!a.neighbors.is_up(2));
    let unbound_before = a.stats().rx_unbound;

    // Replay the exact recorded Data frame (listing us as receiver!):
    // must be dropped before `heard`/`heard_us`, neither reviving the binding
    // nor re-delivering the message.
    a.on_frame(31 * SEC, &recorded, |_| 0);
    a.advance(35 * SEC);
    assert!(
        !a.neighbors.is_up(2),
        "replayed Data must not revive down binding"
    );
    assert_eq!(
        a.take_events(),
        [],
        "replayed Data must not deliver or emit Up"
    );
    assert_eq!(a.stats().rx_unbound, unbound_before + 1);

    // An unseen transfer well below the recorded sequence from node 2 delivers and revives once verified.
    let fresh = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 43,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(36 * SEC, &fresh, |_| 0);
    let ev = a.take_events();
    let rt2 = ev
        .iter()
        .find_map(|e| match e {
            Event::Delivered {
                reply_to: Some(rt), ..
            } => Some(*rt),
            _ => None,
        })
        .expect("fresh delivery");
    assert!(!a.neighbors.is_up(2), "not revived until core verifies");
    a.reply(36 * SEC, rt2, IngressOutcome::Accepted);
    let ev2 = a.take_events();
    assert!(a.neighbors.is_up(2));
    assert!(ev2.contains(&Event::Up {
        addr: 2,
        peer: peer(2),
    }));
}

#[test]
fn replayed_same_epoch_hello_after_prune_or_silence_cannot_revive_or_bind_phantom() {
    let mut cfg = config(1, 7);
    cfg.remember = 10 * SEC;
    cfg.silence = 60 * SEC;
    let mut a = link_with(cfg, &[]).link;

    let recorded_hello = from_2(Frame::Data {
        src: 2,
        boot: 3,
        seq: 5,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![],
        chunk: hello(),
    });
    let hid5 = MsgId([5; 8]);
    let hid6 = MsgId([6; 8]);

    // Initial broadcast hello delivers and binds node 2 at (boot=3, hello_id=hid5).
    a.on_frame(0, &recorded_hello, |_| 0);
    assert!(
        a.take_events()
            .iter()
            .any(|e| matches!(e, Event::Delivered { reply_to: None, .. }))
    );
    assert!(a.bind(
        0,
        &Bound {
            seq: 5,
            hello_id: hid5,
            ..bound(2, 3)
        },
        true,
    ));
    a.take_events();
    assert!(a.neighbors.is_up(2));

    // Advance past `remember` so Reassembly forgets (2, 3, 5).
    a.advance(25 * SEC);
    assert!(!a.arq.reassembly().has(2, 3, 5));

    // 1. Put binding down; replaying the recorded hello (even re-framed at a
    //    brand-new link seq = 999!) is refused by `bind()` via signed `hello_id`
    //    history and does NOT revive the down binding.
    assert!(put_down(&mut a.neighbors, 2));
    let reframed_hello = from_2(Frame::Data {
        src: 2,
        boot: 3,
        seq: 999,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![],
        chunk: hello(),
    });
    let unbound_before = a.stats().rx_unbound;
    a.on_frame(26 * SEC, &reframed_hello, |_| 0);
    a.take_events();
    assert!(!a.bind(
        26 * SEC,
        &Bound {
            seq: 999,
            hello_id: hid5,
            ..bound(2, 3)
        },
        true,
    ));
    assert_eq!(a.take_events(), []);
    assert!(!a.neighbors.is_up(2));
    assert_eq!(a.stats().rx_unbound, unbound_before + 1);

    // 2. Unbind via silence; replaying the recorded hello (even re-framed at
    //    yet another link seq = 1000!) is refused using remembered signed
    //    `hello_id` history (no phantom).
    assert_eq!(a.neighbors.silent(100 * SEC, 60 * SEC).len(), 1);
    assert!(a.neighbors.get(2).is_none());
    let reframed_hello_2 = from_2(Frame::Data {
        src: 2,
        boot: 3,
        seq: 1000,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![],
        chunk: hello(),
    });
    let unbound_before = a.stats().rx_unbound;
    a.on_frame(101 * SEC, &reframed_hello_2, |_| 0);
    assert!(
        a.take_events()
            .iter()
            .any(|e| matches!(e, Event::Delivered { from: None, .. }))
    );
    assert!(!a.bind(
        101 * SEC,
        &Bound {
            seq: 1000,
            hello_id: hid5,
            ..bound(2, 3)
        },
        true,
    ));
    assert_eq!(
        a.take_events(),
        [],
        "replayed hello must not bind phantom neighbor"
    );
    assert!(a.neighbors.get(2).is_none());
    assert_eq!(a.stats().rx_unbound, unbound_before + 1);

    // 3. A fresh hello (hello_id = hid6) at the same boot epoch binds cleanly.
    let fresh_hello = from_2(Frame::Data {
        src: 2,
        boot: 3,
        seq: 6,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![],
        chunk: hello(),
    });
    a.on_frame(102 * SEC, &fresh_hello, |_| 0);
    a.take_events();
    assert!(a.bind(
        102 * SEC,
        &Bound {
            seq: 6,
            hello_id: hid6,
            ..bound(2, 3)
        },
        true,
    ));
    assert!(a.neighbors.is_up(2));
    assert!(a.take_events().contains(&Event::Bound {
        addr: 2,
        peer: peer(2),
        replaced: None,
        restarted: false,
    }));
}

#[test]
fn unverified_forged_high_seq_cannot_poison_seq_window_or_revive_down_binding() {
    let mut a = link_with(config(1, 7), &[2]).link;
    a.take_events();
    assert!(put_down(&mut a.neighbors, 2));

    // Attacker with link key spoofs a 1-fragment frame from addr 2 with seq=65535
    // carrying garbage (bad Ed25519 signature).
    let forged = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: u16::MAX,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(SEC, &forged, |_| 0);
    let ev = a.take_events();
    let rt = ev
        .iter()
        .find_map(|e| match e {
            Event::Delivered {
                reply_to: Some(rt), ..
            } => Some(*rt),
            _ => None,
        })
        .expect("handed to core for signature check");
    // Core rejects bad signature: SeqWindow and liveness remain untouched!
    a.reply(SEC, rt, IngressOutcome::Rejected(Refusal::Malformed));
    assert!(
        !a.neighbors.is_up(2),
        "rejected frame must not revive down binding"
    );
    assert!(
        !a.neighbors.is_replayed_seq(2, 1, 10),
        "rejected seq=65535 must not poison SeqWindow"
    );

    // Honest neighbor's seq=10 transfer still delivers normally.
    let honest = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 10,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(2 * SEC, &honest, |_| 0);
    assert!(
        a.take_events()
            .iter()
            .any(|e| matches!(e, Event::Delivered { .. }))
    );

    // Acked LinkHello must be dropped BEFORE setting feedback_holds or
    // scheduling Timer::Feedback / transmitting an ACK (`M1`).
    let hold_before = a.feedback_hold();
    let timers_before = a.timers.len();
    let acked_hello = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 11,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: hello(),
    });
    a.on_frame(3 * SEC, &acked_hello, |_| 0);
    assert!(
        !a.take_events()
            .iter()
            .any(|e| matches!(e, Event::Delivered { .. })),
        "acked LinkHello must be dropped"
    );
    assert_eq!(
        a.feedback_hold(),
        hold_before,
        "acked LinkHello must not set feedback_holds"
    );
    assert_eq!(
        a.timers.len(),
        timers_before,
        "acked LinkHello must not arm feedback timer"
    );

    // A Duplicate or verify=false reply records its own sequence, so the
    // frame cannot be replayed once reassembly forgets it, and never revives
    // a down binding (`B1`).
    let dup_high = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: u16::MAX - 1,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(4 * SEC, &dup_high, |_| 0);
    let rt_dup = a
        .take_events()
        .iter()
        .find_map(|e| match e {
            Event::Delivered {
                reply_to: Some(rt), ..
            } => Some(*rt),
            _ => None,
        })
        .expect("delivered");
    a.reply_with_verify(4 * SEC, rt_dup, IngressOutcome::Duplicate, false);
    assert!(
        !a.neighbors.is_up(2),
        "Duplicate reply must not revive down binding"
    );
    assert!(
        a.neighbors.is_replayed_seq(2, 1, u16::MAX - 1),
        "a verified duplicate's sequence is recorded"
    );
    assert!(
        !a.neighbors.is_replayed_seq(2, 1, 10),
        "and no other sequence with it"
    );
    a.reply_with_verify(4 * SEC, rt_dup, IngressOutcome::Accepted, false);
    assert!(
        !a.neighbors.is_up(2),
        "verify=false Accepted reply must not revive down binding"
    );
    assert!(
        !a.neighbors.is_replayed_seq(2, 1, 10),
        "a reply records no sequence but its own"
    );
}

#[test]
fn forged_left_254_and_duplicate_replays_bound_feedback_holds_and_timers() {
    let mut a = link_with(config(1, 7), &[2]).link;
    a.take_events();
    let t = a.timing();
    let max_hold_1 = t.burst_gap * 2 + t.floor * 2 + t.slot;
    let max_hold_capped = t.burst_gap * 2 + t.floor * 2 + 8 * t.slot;

    // 1. Forged frame claiming left=254 must NOT hold outgoing traffic for 254 * burst_gap.
    let spoof = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 1,
        idx: 0,
        total: 255,
        left: 254,
        rx: vec![1],
        chunk: vec![1; 20],
    });
    a.on_frame(10 * SEC, &spoof, |_| 0);
    assert!(
        a.feedback_hold() <= 10 * SEC + max_hold_1,
        "feedback hold {} exceeded capped bound {}",
        a.feedback_hold(),
        10 * SEC + max_hold_1
    );

    // 1b. Forged frame padded with 117 distinct rx addresses must cap hold at
    //     MAX_HOLD_SLOTS (8) rather than 117 * slot (`B2`).
    let padded_rx: Vec<Addr> = (1..=117).collect();
    let padded = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 9,
        idx: 0,
        total: 2,
        left: 1,
        rx: padded_rx,
        chunk: vec![1; 4],
    });
    a.on_frame(15 * SEC, &padded, |_| 0);
    assert!(
        a.feedback_hold() <= 15 * SEC + max_hold_capped,
        "padded rx hold {} exceeded MAX_HOLD_SLOTS bound {}",
        a.feedback_hold(),
        15 * SEC + max_hold_capped
    );

    // 2. Repeated duplicate fragments rate-limit feedback & supersede timers
    //    instead of growing `self.timers` or muting the node indefinitely.
    let complete = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 2,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(20 * SEC, &complete, |_| 0);
    a.take_events();
    let step = t.floor + t.slot + MS;
    for i in 1..=25u64 {
        a.on_frame(20 * SEC + i * step, &complete, |_| 0);
    }
    // Only 1 active feedback timer per (src, boot, seq) (superseding removes old ones).
    assert!(
        a.timers.len() <= 3,
        "timers accumulated: {}",
        a.timers.len()
    );
    // The receiver answers at most the configured number of rounds without new data.
    let dup_limit = u64::from(a.cfg.round_cap);
    let mut now = 25 * SEC;
    a.advance(now);
    while a.poll(now).is_some() {}
    for _ in 0..dup_limit {
        now += t.floor + MS;
        a.on_frame(now, &complete, |_| 0);
        now += t.floor * 3;
        a.advance(now);
        while a.poll(now).is_some() {}
    }
    let hold_after_cap = a.feedback_hold();
    now += t.floor * 4;
    a.on_frame(now, &complete, |_| 0);
    assert!(
        !a.feedback_timers.contains_key(&(2, 1, 2)),
        "replays past dup_limit must be muted"
    );
    assert_eq!(a.feedback_hold(), hold_after_cap);
}

#[test]
fn queued_broadcast_gets_a_turn_between_unrelated_receive_bursts() {
    let mut link = link_with(config(1, 7), &[2]).link;
    link.broadcast(0, message(30), EXPIRES).unwrap();
    let data = |seq| {
        from_2(Frame::Data {
            src: 2,
            boot: 1,
            seq,
            idx: 0,
            total: 3,
            left: 2,
            rx: vec![1],
            chunk: vec![1; 12],
        })
    };
    link.on_frame(SEC, &data(1), |_| 0);
    let deadline = link.feedback_hold();
    link.on_frame(deadline - 1, &data(2), |_| 0);
    assert_eq!(link.feedback_hold(), deadline);
    // The first slot can answer before the broadcast gets its turn.
    let mut at = deadline;
    for _ in 0..2 {
        link.poll(at).expect("queued transmission");
        if link.stats().tx_data > 0 {
            return;
        }
        at = link.busy_until;
        link.on_frame(at, &data(3), |_| 0);
    }
    panic!("local broadcast still waiting");
}

#[test]
fn repair_feedback_leaves_airtime_for_new_transmissions() {
    let mut cfg = config(1, 7);
    cfg.radio.profile = cfg.radio.profile.with_duty_cycle("constrained", 0.01);
    let mut link = link_with(cfg, &[2]).link;
    let air = link
        .cfg
        .radio
        .on_air(&link.cfg.caps, ACK_LEN + link.cfg.tag.bytes());
    let at = 20 * SEC;
    // A receiver has used the repair share of its one-hour allowance.
    link.retry_duty.record(0, 9 * SEC);
    link.duty.record(0, 9 * SEC);
    let packet = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 1,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    link.on_frame(at, &packet, |_| 0);
    link.poll(at + link.timing.floor)
        .expect("first acknowledgement");
    assert_eq!(link.stats().tx_acks, 1);
    let retry = at + 2 * SEC + air;
    link.on_frame(retry, &packet, |_| 0);
    assert!(link.poll(retry + link.timing.floor).is_none());
    link.broadcast(retry, message(30), EXPIRES).unwrap();
    link.poll(retry + 2 * SEC).expect("new traffic has airtime");
    assert_eq!(link.stats().tx_acks, 1);
}

#[test]
fn multi_fragment_repair_burst_keeps_hold_alive_and_prunes_zombie_timers() {
    let mut cfg = config(1, 7);
    cfg.remember = 120 * SEC;
    let mut a = link_with(cfg, &[2]).link;
    a.take_events();
    let t = a.timing();

    // Complete a 4-fragment transfer first (seq = 5).
    for idx in 0..4u8 {
        let f = from_2(Frame::Data {
            src: 2,
            boot: 1,
            seq: 5,
            idx,
            total: 4,
            left: 3 - idx,
            rx: vec![1, 3],
            chunk: vec![idx + 1; 20],
        });
        a.on_frame(SEC + Time::from(idx) * (t.burst_gap / 2), &f, |_| 0);
    }
    a.take_events();
    // Drain initial feedback slot.
    let mut now = SEC + 6 * t.burst_gap + 4 * t.slot;
    a.advance(now);
    while a.poll(now).is_some() {}

    // Replay a 4-fragment repair burst spaced by 1.1 * burst_gap: each fragment
    // refreshes `feedback_holds` without expiring mid-burst.
    now += t.floor + MS;
    let gap = t.burst_gap + t.burst_gap / 10;
    for idx in 0..4u8 {
        let at = now + Time::from(idx) * gap;
        let f = from_2(Frame::Data {
            src: 2,
            boot: 1,
            seq: 5,
            idx,
            total: 4,
            left: 3 - idx,
            rx: vec![1, 3],
            chunk: vec![idx + 1; 20],
        });
        a.on_frame(at, &f, |_| 0);
        assert!(
            a.feedback_hold() > at,
            "hold expired mid-burst on frag {idx}"
        );
        assert!(a.feedback_timers.contains_key(&(2, 1, 5)));
    }

    // Abandoned partial with huge `left = 254` arms a far-future Timer::Feedback,
    // which MUST be pruned from both `feedback_timers` and `timers` once
    // INCOMPLETE_TIMEOUT (60 s) prunes the partial (`I5`).
    let zombie_at = now + 10 * SEC;
    let zombie = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 77,
        idx: 0,
        total: 255,
        left: 254,
        rx: vec![1],
        chunk: vec![9; 10],
    });
    a.on_frame(zombie_at, &zombie, |_| 0);
    assert!(a.feedback_timers.contains_key(&(2, 1, 77)));
    // Advance past INCOMPLETE_TIMEOUT + next_prune interval (<= 30 s).
    a.advance(zombie_at + INCOMPLETE_TIMEOUT + 35 * SEC);
    assert!(
        !a.arq.reassembly().has(2, 1, 77),
        "incomplete partial should be pruned"
    );
    assert!(
        !a.feedback_timers.contains_key(&(2, 1, 77)),
        "zombie feedback_timers entry must be pruned"
    );
    assert!(
        !a.timers.values().any(|tm| matches!(
            tm,
            Timer::Feedback {
                from: 2,
                boot: 1,
                seq: 77,
                ..
            }
        )),
        "zombie Timer::Feedback must be removed from timers"
    );
}

/// A verified broadcast that is no fresh proof of the neighbor (a duplicate,
/// an announce it passed on) still has its sequence recorded.
#[test]
fn a_verified_broadcast_records_its_sequence_with_or_without_liveness() {
    let transfer = |seq| TransferId {
        src: 2,
        boot: 1,
        seq,
    };
    let mut a = link_with(config(1, 7), &[2]).link;
    a.verified_delivery(10 * SEC, transfer(500), peer(2), false, false);
    assert!(a.neighbors.is_replayed_seq(2, 1, 500));
    assert_eq!(
        a.neighbors.silent(10 * SEC, 5 * SEC).len(),
        1,
        "not heard: the silence timer ran on"
    );
    let mut a = link_with(config(1, 7), &[2]).link;
    a.verified_delivery(10 * SEC, transfer(501), peer(2), false, true);
    assert!(a.neighbors.is_replayed_seq(2, 1, 501));
    assert!(a.neighbors.silent(10 * SEC, 5 * SEC).is_empty());
}

/// With every feedback slot taken by slots far off (a receiver list padded
/// to put this node last), the slot given up for a new transfer is the
/// farthest one, never the answer about to go.
#[test]
fn a_full_slot_table_gives_up_the_farthest_feedback_slot() {
    let mut a = link_with(config(1, 7), &[2, 3]).link;
    let padded = |seq| {
        from_2(Frame::Data {
            src: 2,
            boot: 1,
            seq,
            idx: 0,
            total: 1,
            left: 0,
            rx: (2..=117).chain([1]).collect(),
            chunk: vec![1; 4],
        })
    };
    for seq in 0..MAX_FEEDBACK_HOLDS as u16 {
        a.on_frame(SEC, &padded(seq), |_| 0);
    }
    assert_eq!(a.feedback_timers.len(), MAX_FEEDBACK_HOLDS);
    let honest = from_2(Frame::Data {
        src: 3,
        boot: 1,
        seq: 0,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(SEC, &honest, |_| 0);
    assert!(a.feedback_timers.contains_key(&(3, 1, 0)));
    a.on_frame(SEC, &padded(200), |_| 0);
    assert!(
        a.feedback_timers.contains_key(&(3, 1, 0)),
        "the slot about to come up was given up"
    );
    assert_eq!(a.feedback_timers.len(), MAX_FEEDBACK_HOLDS);
    a.poll(SEC + a.timing.floor).expect("neighbor 3's ACK");
    assert_eq!(a.stats().tx_acks, 1);
}

/// An interface that stops and resumes before a feedback slot comes up
/// drops the slot. The sender's retry is then answered.
#[test]
fn a_retry_after_resume_is_answered() {
    let mut a = link_with(config(1, 7), &[2]).link;
    let packet = from_2(Frame::Data {
        src: 2,
        boot: 1,
        seq: 1,
        idx: 0,
        total: 1,
        left: 0,
        rx: vec![1],
        chunk: message(40),
    });
    a.on_frame(SEC, &packet, |_| 0);
    assert!(a.feedback_timers.contains_key(&(2, 1, 1)));
    a.resume(SEC + 1);
    assert!(a.feedback_timers.is_empty());
    let retry = 2 * SEC;
    a.on_frame(retry, &packet, |_| 0);
    assert!(
        a.feedback_timers.contains_key(&(2, 1, 1)),
        "the retry schedules no feedback"
    );
    while a.poll(retry + a.timing.floor).is_some() {}
    assert_eq!(a.stats().tx_acks, 1);
}

/// On a duty-limited radio, queued local traffic that has no airtime yet
/// stays behind the feedback instead of blocking it.
#[test]
fn local_traffic_without_airtime_does_not_hold_feedback_back() {
    let mut cfg = config(1, 7);
    cfg.radio.profile = cfg.radio.profile.with_duty_cycle("constrained", 0.01);
    let mut link = link_with(cfg, &[2]).link;
    let ack = link
        .cfg
        .radio
        .on_air(&link.cfg.caps, ACK_LEN + link.cfg.tag.bytes());
    // The hour's allowance (36 s) has room left for three ACKs, and none
    // for the broadcast.
    link.duty.record(0, 36 * SEC - 3 * ack);
    let start = 40 * SEC;
    link.broadcast(start, message(200), EXPIRES).unwrap();
    assert!(link.poll(start).is_none(), "the broadcast has no airtime");
    let data = |seq| {
        from_2(Frame::Data {
            src: 2,
            boot: 1,
            seq,
            idx: 0,
            total: 1,
            left: 0,
            rx: vec![1],
            chunk: message(40),
        })
    };
    link.on_frame(start + SEC, &data(1), |_| 0);
    let slot = link.feedback_hold() - (start + SEC);
    link.poll(start + SEC + slot).expect("the first ACK");
    assert_eq!(link.stats().tx_acks, 1);
    // The slot has had its turn: the broadcast is due ahead of the next
    // feedback, and still has no airtime.
    let next = link.busy_until + SEC;
    link.on_frame(next, &data(2), |_| 0);
    link.poll(next + slot).expect("the second ACK");
    assert_eq!(link.stats().tx_acks, 2);
    assert_eq!(link.stats().tx_data + link.stats().tx_announces, 0);
}

#[test]
fn encrypted_pongs_coalesce_in_place_and_wire_hides_plaintext() {
    let sc = link_sched::Config {
        concurrency: 1,
        max_data_bytes: 1 << 20,
        max_control_groups: 64,
        keep_accepted: 60 * SEC,
    };
    let mut b = Link::new(config(2, 1), &sc).unwrap();
    bind_quietly(&mut b, &[1]);
    let pair = LinkKey(b.neighbors.get(1).unwrap().pair);

    // Send two Probes from node 1 spaced beyond min_gap before b polls its queue:
    // the second encrypted Pong must replace the first in place.
    let probe = |nonce| {
        seal_with(
            &KEY,
            &pair,
            TagLen::RADIO,
            Frame::Probe {
                src: 1,
                to: 2,
                boot: 1,
                nonce,
            }
            .encode(),
        )
    };
    let p1 = probe(1);
    let p2 = probe(2);
    // Neither wire unit reveals the plaintext Probe frame prefix.
    assert_ne!(
        &p1[..PROBE_LEN],
        Frame::Probe {
            src: 1,
            to: 2,
            boot: 1,
            nonce: 1,
        }
        .encode()
        .as_slice()
    );
    b.on_frame(0, &p1, |_| 0);
    b.on_frame(60 * SEC, &p2, |_| 0);
    // Only one Pong should be queued, and it must carry nonce 2.
    let pong = b.poll(60 * SEC).expect("coalesced pong");
    assert!(b.poll(61 * SEC).is_none(), "second pong replaced the first");
    let decoded = Frame::decode(&open_with(&KEY, &pair, TagLen::RADIO, &pong).unwrap()).unwrap();
    assert_eq!(
        decoded,
        Frame::Pong {
            src: 2,
            to: 1,
            boot: 1,
            nonce: 2,
        }
    );
    // Wire bytes also fail verification under a wrong medium key.
    let mut wrong_cfg = config(1, 1);
    wrong_cfg.key = LinkKey([0xaa; 32]);
    let mut outsider = Link::new(wrong_cfg, &sc).unwrap();
    outsider.on_frame(60 * SEC, &pong, |_| 0);
    assert!(outsider.stats().rx_frames == 0);
}
