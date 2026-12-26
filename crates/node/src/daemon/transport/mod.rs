//! The seam between the daemon and how hop messages reach neighbors. The
//! event loop and the step engine use only [`Transport`], which [`Net`]
//! implements over the node's QUIC interfaces ([`quic`]) and its LoRa
//! interfaces ([`radio`]).
//!
//! A transport serves the daemon's links (by link number, see
//! `links::load_links`). It reports links coming up and going down, carries
//! out the attempts the scheduler starts, and posts what arrives on the
//! loop's channel: hop requests from neighbors ([`Event::Ingress`]) and the
//! outcome of each attempt ([`Event::HopDone`]). Nothing here assumes one
//! connection per neighbor: QUIC has one per link, a radio interface is one
//! medium carrying many neighbors' links, and may carry attempts to several
//! of them that share their bytes as one broadcast.
//!
//! [`Event::Ingress`]: super::Event::Ingress
//! [`Event::HopDone`]: super::Event::HopDone

pub(super) mod quic;
pub(super) mod radio;

use anyhow::{Context as _, Result};
use link_sched as ls;
use mesh_core::{Addr, Bound, IngressOutcome, Time};
use radio_link::{ReplyTo, TransferId};

use super::links::Link;
use crate::config::{InterfaceId, LinkId, PeerId};
use crate::hop::HopReply;

/// Which carrier of a link an attempt went out on (a QUIC connection's
/// `stable_id`), so that its failure can be told apart from a failure of
/// the link ([`Transport::superseded`]). A transport whose links have no
/// separate carriers uses 0.
pub(super) type Session = usize;

/// What a transport's event means for the daemon: a link coming up or
/// going down, and what a datagram interface reports (spec/net.md,
/// LinkHello and Custody). Datagram interfaces are named by their core
/// link (`links::datagram_core`).
#[derive(Debug)]
pub(super) enum LinkChange {
    Up(usize),
    Down(usize),
    /// This node's dial of QUIC link `.0` failed (it keeps trying while
    /// the link is dialed).
    DialFailed(usize, crate::quic::DialFailure),
    /// An admitted neighbor reached us on a link the daemon doesn't have
    /// (a node no configuration or enrollment told us about). The
    /// transport holds its connection until the daemon adds the link
    /// ([`Transport::add_link`]), which brings it up.
    Inbound(LinkId),
    /// One-shot admission attempt `attempt` for unadmitted candidate gateway
    /// `origin` at `addr` succeeded; the transport holds its connection (like
    /// [`LinkChange::Inbound`]) until the daemon adds the link via
    /// [`Transport::add_link`].
    GatewayAdmitted {
        attempt: u64,
        origin: mesh_core::NodeId,
        addr: mesh_core::Host,
    },
    /// One-shot admission attempt `attempt` for unadmitted candidate gateway
    /// `origin` failed (spec/enroll.md §6).
    GatewayFailed {
        attempt: u64,
        origin: mesh_core::NodeId,
        failure: crate::quic::DialFailure,
    },
    /// A whole message arrived on a datagram interface by `transfer`,
    /// from the neighbor bound at its address (`None`: unbound, and the
    /// message is a LinkHello). Pass `reply_to`, when present, to [`Transport::reply`]
    /// with the durable decision.
    Delivered {
        core: usize,
        transfer: TransferId,
        from: Option<PeerId>,
        reply_to: Option<ReplyTo>,
        msg: Vec<u8>,
        signal: radio_link::task::Signal,
    },
    /// Neighbor `peer`'s path is at `addr` now, and its link up: a
    /// binding the daemon handed over ([`Transport::bind`]) that changed
    /// (a new address, or a new boot epoch: a repeat hello reports
    /// nothing), or another of its addresses after one was taken from it.
    /// `restarted`: the same node held that address at another boot
    /// epoch, so it restarted and its route offers go (spec/net.md,
    /// Routing, A restarted neighbor); a first binding, or one after
    /// silence, keeps them.
    Bound {
        core: usize,
        addr: Addr,
        peer: PeerId,
        restarted: bool,
    },
    /// The radio accepted a fresh hello on an existing path.
    HelloHeard {
        peer: PeerId,
        digest: [u8; 4],
    },
    /// A LinkHello put another node at neighbor `peer`'s address: its
    /// route offers go (spec/net.md, Routing, A restarted neighbor).
    Restarted {
        peer: PeerId,
    },
    /// Neighbor `peer`'s bindings, which were all down, have one up again:
    /// it was heard to hear us (spec/net.md, LinkHello, "Liveness"). Its
    /// path, where it was, is up again.
    BindingUp {
        core: usize,
        peer: PeerId,
    },
    /// Neighbor `peer`'s bindings are all down: given up on as silent
    /// (spec/link.md, Sending, "Giving up"). Its path stays where it is,
    /// down: what is owed to it goes over another link that is up, or
    /// waits.
    BindingDown {
        core: usize,
        peer: PeerId,
    },
    /// Neighbor `peer` is bound at no address any more (a network
    /// revocation, silence, or its address bound to another node).
    /// `stopped`: the interface stopped, so its bindings reach no one
    /// until it starts again, which ends none of its neighbors' branches
    /// (spec/net.md, Neighbors and links).
    Unbound {
        core: usize,
        peer: PeerId,
        stopped: bool,
    },
    /// This node's LinkHello is due on the interface, for boot epoch
    /// `boot`, from its task of generation `generation` ([`Transport::hello`]).
    HelloWanted {
        core: usize,
        generation: u64,
        boot: u16,
    },
    /// The interface's device is open and configured: the daemon starts
    /// it ([`Transport::start_radio`]). `fresh`: at its next boot epoch,
    /// which the daemon takes; otherwise it resumes where it stopped
    /// (spec/link.md, Stopping and starting an interface).
    Opened {
        core: usize,
        fresh: bool,
    },
    /// The interface took boot epoch `boot` (its sequence wrapped): the
    /// counter is persisted past it.
    Epoch {
        core: usize,
        boot: u16,
    },
    /// An attempt's outcome, as [`super::Event::HopDone`].
    Hop(HopDone),
    /// A transport failed in a way that is a bug, not a lost device:
    /// fatal.
    Failed(String),
}

/// An attempt ([`Transport::send`]) came back.
#[derive(Debug)]
pub(super) struct HopDone {
    pub attempt: ls::AttemptId,
    pub entry: ls::EntryId,
    /// The link it went out on.
    pub link: usize,
    pub peer: PeerId,
    /// The carrier the attempt used.
    pub session: Session,
    pub result: std::result::Result<HopReply, NoReply>,
}

/// An attempt the scheduler started, for the transport to carry out.
pub(super) struct Attempt {
    /// `transmit.link` is the link to send it on; `transmit.bytes` are
    /// encoded for that link, their age current.
    pub transmit: ls::Transmit<usize, PeerId>,
    /// The id of the message it carries.
    pub msg_id: [u8; 8],
}

/// Why an attempt came back with no hop reply.
#[derive(Debug)]
pub(super) enum NoReply {
    /// No reply came: the carrier failed, the reply didn't come in time,
    /// or a datagram link's ARQ gave up on the neighbor (spec/link.md,
    /// Sending, "Giving up"). The attempt is lost and retried.
    Lost(String),
}

/// How the daemon reaches its neighbors.
pub(super) trait Transport {
    /// What the transport's own tasks post on the loop's channel
    /// (`Event::Transport`), for [`Transport::on_event`].
    type Event: Send + 'static;

    /// Start serving `links` (indexed by link number): accept neighbors,
    /// reach out to those this node contacts, open the radio interfaces'
    /// devices (each starts once its device is open, [`LinkChange::Opened`]).
    fn start(&mut self, links: &[Link]) -> Result<()>;

    /// Serve link number `link`, whose record has just committed: a new
    /// neighbor (the next number). If it was reported as
    /// [`LinkChange::Inbound`], it is up on return.
    fn add_link(&mut self, link: usize, record: &Link);

    /// Dial stream link `link`, or stop dialing it, as its record now
    /// says ([`Link::dial`]). A connection already made stays until it
    /// closes.
    fn set_dial(&mut self, link: usize, record: &Link);

    /// Start a single connection and credential-admission attempt `attempt` to
    /// unadmitted candidate gateway `id` at `addr` (spec/enroll.md §6).
    fn dial_gateway(&mut self, attempt: u64, id: LinkId, addr: mesh_core::Host);

    /// Cancel an in-flight candidate gateway attempt for `id`, if any.
    fn cancel_gateway(&mut self, id: &LinkId);

    /// Handle one of the transport's own events, on the loop. `active`
    /// names the link with a given identity (`None`: no such link).
    fn on_event(
        &mut self,
        ev: Self::Event,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange>;

    /// Whether `link` is up: attempts on it can be carried out.
    fn is_up(&self, link: usize) -> bool;

    /// Carry out `transfer` on the links its attempts name, which are up.
    /// Each attempt's outcome comes back as its own `Event::HopDone`.
    ///
    /// - On stream links (`Link::is_stream`) the daemon starts attempts
    ///   per neighbor, as many at a time as the scheduler allows, and
    ///   hands them over one per call.
    /// - On a datagram interface the daemon starts one transfer at a time,
    ///   while [`Transport::free`] says the interface is: the same message
    ///   to one or more neighbors on it. The attempts' bytes differ at most
    ///   in their age. The daemon checked only that one transfer to one
    ///   receiver carries the message (`Link::takes`): a transfer too large
    ///   for all of its receivers at once is the transport's to split, as
    ///   spec/link.md (Sending) says, and stays one call here.
    fn send(&mut self, transfer: Vec<Attempt>);

    /// Whether the datagram interface `iface` can start its next transfer
    /// (spec/link.md, Sending: one acknowledged transfer in flight per
    /// interface). Asked only about interfaces with datagram links. It is
    /// false from the [`Transport::send`] that starts a transfer until the
    /// transfer settles, and the transport then posts an event, after
    /// which the daemon dispatches again.
    fn free(&self, iface: &InterfaceId) -> bool;

    /// Update the set of peers currently owed custody work with no live link
    /// up, so down radio bindings on `iface` are probed with backoff.
    fn set_owed(&mut self, _iface: &InterfaceId, _peers: std::collections::BTreeSet<PeerId>) {}

    /// Whether the carrier `session` of `link` has been replaced by a live
    /// one (an attempt that failed with it is retried on the new one at
    /// once).
    fn superseded(&self, link: usize, session: Session) -> bool;

    /// The network revocation digest the neighbor on `link` sent when the
    /// link came up (`None`: it isn't up). On a datagram link, the digest
    /// in its last LinkHello taken.
    fn peer_digest(&self, link: usize) -> Option<[u8; 4]>;

    /// Close every link whose neighbor's checked chain names `revoked`,
    /// which this node has just taken a network revocation for
    /// (spec/net.md, Network revocation, "Effect"). On a datagram
    /// interface that drops the neighbor's bindings, reported as
    /// [`LinkChange::Unbound`].
    fn close_revoked(&mut self, revoked: mesh_core::NodeId);

    /// The decision on a message datagram interface `core` delivered by
    /// acknowledged `transfer`, once the step that made it is durable:
    /// the transfer's sender gets its reply (spec/net.md, Custody). `verify`
    /// is true only when the core confirmed a cryptographically fresh
    /// acceptance (`B1`).
    fn reply(&mut self, core: usize, reply_to: ReplyTo, outcome: IngressOutcome, verify: bool);

    /// A broadcast delivery on datagram interface `core` whose source signature
    /// the core verified (`Accepted` or `Duplicate`): the link layer records
    /// its sequence and, with `live`, refreshes the neighbor's liveness (`H3`).
    fn verified_broadcast(
        &mut self,
        _core: usize,
        _transfer: TransferId,
        _peer: PeerId,
        _live: bool,
    ) {
    }

    /// A LinkHello the core took on datagram interface `core`, once the
    /// step that took it is durable: the binding is made, and reported as
    /// [`LinkChange::Bound`] if it changed, or [`LinkChange::BindingUp`]
    /// if it was down. `allow_hasten` is false when the bound node is
    /// currently an upstream of a group tree this node carries. The radio
    /// task checks freshness before reporting a binding or repeat hello.
    fn bind(&mut self, core: usize, b: Bound, allow_hasten: bool);

    /// This node's LinkHello for datagram interface `core`, asked for by
    /// [`LinkChange::HelloWanted`] from generation `generation`, expiring at
    /// `expires`.
    fn hello(&mut self, core: usize, generation: u64, bytes: Vec<u8>, expires: Time);

    /// Start datagram interface `core`, reported [`LinkChange::Opened`]:
    /// `Some((boot, addr))` starts afresh at durable boot epoch `boot`
    /// (updating its active address to `addr` when `Some`), or `None` resumes
    /// where it stopped, returning any restored bindings ([`LinkChange::Bound`]).
    /// `active` as for [`Transport::on_event`].
    fn start_radio(
        &mut self,
        core: usize,
        fresh: Option<(u16, Option<mesh_link::Addr>)>,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>>;

    /// Serve LoRa interface `l`, just added (spec/app.md §8, Adding and
    /// removing), at core link `core`, with settings `s`, for node
    /// configuration `cfg`: it opens its device, unless it is off. An
    /// error changes nothing.
    fn add_radio(
        &mut self,
        l: &crate::config::LoraInterface,
        s: &crate::config::LoraSettings,
        core: usize,
        cfg: &crate::config::NodeConfig,
    ) -> Result<()>;

    /// Stop serving datagram interface `core`, and drop it: what stopping
    /// it changed. `active` as for [`Transport::on_event`].
    fn remove_radio(
        &mut self,
        core: usize,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange>;

    /// Attach a byte stream as the RNode of datagram interface `core`,
    /// whose device is the application's ([`radio::Radio::attach`]).
    fn attach_radio(&self, core: usize) -> Result<(rnode::PipeWriter, rnode::PipeReader)>;

    /// Set datagram interface `core` to line `l`, whose settings are `s`
    /// (spec/link.md, Stopping and starting an interface, "A settings
    /// change" and "Off"): what stopping it changed, or an error, which
    /// changed nothing. `active` as for [`Transport::on_event`].
    fn set_radio(
        &mut self,
        core: usize,
        l: &crate::config::LoraInterface,
        s: &crate::config::LoraSettings,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>>;

    /// Broadcast announce `bytes`, expiring at `expires`, once on datagram
    /// interface `core`, unacknowledged (spec/net.md, Routing, Carriage).
    fn broadcast(&mut self, core: usize, bytes: Vec<u8>, expires: Time);

    /// Send announce `bytes` from `origin` to `peer` over stream link
    /// `link`, which is up, as a hop request outside the scheduler: its
    /// answer, or its failure, comes back as `Event::AnnounceDone`.
    fn send_announce(
        &mut self,
        link: usize,
        peer: mesh_core::NodeId,
        origin: mesh_core::NodeId,
        bytes: Vec<u8>,
    );

    /// This node's credential chain changed: every datagram interface
    /// broadcasts its LinkHello again.
    fn chain_changed(&mut self);

    /// How many times this node has tried to reach the neighbor on `link`
    /// (QUIC dials), for status.
    fn connect_attempts(&self, link: usize) -> u64;

    /// Each LoRa interface's status, by interface name.
    fn radio_stats(&self) -> Vec<(String, crate::app::RadioStats)>;

    /// Sum of per-radio state counters (bumped when UI-visible radio state
    /// changes without a [`LinkChange`], e.g. open failure, device loss with
    /// no bound peers, or address collision).
    fn radio_state_seq(&self) -> u64 {
        0
    }

    /// Rebind ephemeral QUIC sockets (`port == 0`) to fresh OS sockets and
    /// wake sleeping dialers (mobile resume / network change).
    fn rebind_quic(&mut self);

    /// Suspend QUIC links and dialers cleanly while keeping LoRa radios active.
    fn suspend_quic(&mut self);

    /// Resume QUIC links and dialers after [`Transport::suspend_quic`].
    fn resume_quic(&mut self, links: &[Link]);

    /// Stop: close what is open.
    fn shutdown(&mut self);
}

/// What the transports' own tasks post on the loop's channel.
pub(in crate::daemon) enum NetEvent {
    Quic(quic::QuicEvent),
    /// The task of generation `.1` of the LoRa interface on core link
    /// `.0` reported.
    Radio(usize, u64, radio_link::task::Report),
    /// A try of generation `.1` to open the device of the LoRa interface
    /// on core link `.0` ended.
    Opened(usize, u64, std::result::Result<radio::Device, String>),
}

/// The node's transport: its QUIC interfaces and its LoRa interfaces,
/// each link served by its interface's kind.
pub(in crate::daemon) struct Net {
    pub quic: quic::Quic,
    radios: Vec<radio::Radio>,
    /// What a LoRa interface added later is made with ([`radio::Radio::new`]).
    key: std::sync::Arc<identity::NodeKey>,
    embedded: bool,
    events: radio::Events,
    /// Each link's identity, by number, and for a datagram link its core
    /// link: its interface's when the link was numbered. A datagram link
    /// whose interface was removed is served by no radio, and is never
    /// up, even if an interface of the same name is added again (that one
    /// takes a new core link).
    links: Vec<(LinkId, Option<usize>)>,
}

impl Net {
    /// Its QUIC interfaces and LoRa interfaces; LoRa interfaces added
    /// later are made with node key `key`, the device of an `app` one
    /// supplied if `embedded` in an application's process, and report on
    /// `events`.
    pub(in crate::daemon) fn new(
        quic: quic::Quic,
        radios: Vec<radio::Radio>,
        key: std::sync::Arc<identity::NodeKey>,
        embedded: bool,
        events: radio::Events,
    ) -> Self {
        Self {
            quic,
            radios,
            key,
            embedded,
            events,
            links: Vec::new(),
        }
    }

    fn radio_on(&self, iface: &InterfaceId) -> Option<&radio::Radio> {
        self.radios.iter().find(|r| r.iface() == iface)
    }

    fn radio_at(&mut self, core: usize) -> Option<&mut radio::Radio> {
        self.radios.iter_mut().find(|r| r.core() == core)
    }

    /// Whether link number `link` is a datagram link.
    fn datagram(&self, link: usize) -> bool {
        self.links.get(link).is_some_and(|(_, core)| core.is_some())
    }

    /// The LoRa interface datagram link number `link` is on, and its
    /// neighbor; `None` for a stream link, or one whose interface is gone.
    fn radio_link(&self, link: usize) -> Option<(&radio::Radio, PeerId)> {
        let (id, core) = self.links.get(link)?;
        let core = (*core)?;
        let r = self.radios.iter().find(|r| r.core() == core)?;
        Some((r, id.peer))
    }

    /// What it keeps of link `record`.
    fn entry(record: &Link) -> (LinkId, Option<usize>) {
        (
            record.id().clone(),
            (!record.is_stream()).then_some(record.path.0),
        )
    }
}

impl Transport for Net {
    type Event = NetEvent;

    fn start(&mut self, links: &[Link]) -> Result<()> {
        self.links = links.iter().map(Self::entry).collect();
        self.quic.start(links);
        for r in &mut self.radios {
            r.begin()
                .with_context(|| format!("opening interface {}", r.iface()))?;
        }
        Ok(())
    }

    fn add_link(&mut self, link: usize, record: &Link) {
        if link == self.links.len() {
            self.links.push(Self::entry(record));
        }
        if record.is_stream() {
            self.quic.add_link(link, record);
        }
    }

    fn set_dial(&mut self, link: usize, record: &Link) {
        if record.is_stream() {
            self.quic.set_dial(link, record);
        }
    }

    fn dial_gateway(&mut self, attempt: u64, id: LinkId, addr: mesh_core::Host) {
        self.quic.dial_gateway(attempt, id, addr);
    }

    fn cancel_gateway(&mut self, id: &LinkId) {
        self.quic.cancel_gateway(id);
    }

    fn on_event(
        &mut self,
        ev: NetEvent,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange> {
        match ev {
            NetEvent::Quic(ev) => self.quic.on_event(ev, active).into_iter().collect(),
            NetEvent::Radio(core, generation, r) => match self.radio_at(core) {
                Some(radio) => radio.on_report(generation, r, active),
                None => Vec::new(),
            },
            NetEvent::Opened(core, generation, r) => match self.radio_at(core) {
                Some(radio) => radio.on_opened(generation, r),
                None => Vec::new(),
            },
        }
    }

    fn is_up(&self, link: usize) -> bool {
        if self.datagram(link) {
            return self
                .radio_link(link)
                .is_some_and(|(r, peer)| r.is_up(&peer));
        }
        self.quic.is_up(link)
    }

    fn send(&mut self, transfer: Vec<Attempt>) {
        let Some(first) = transfer.first() else {
            return;
        };
        match self.links[first.transmit.link].1 {
            // The daemon starts transfers only on links that are up, so its
            // interface is there.
            Some(core) => match self.radio_at(core) {
                Some(r) => r.send(transfer),
                None => debug_assert!(false, "a transfer on removed core link {core}"),
            },
            None => self.quic.send(transfer),
        }
    }

    fn free(&self, iface: &InterfaceId) -> bool {
        self.radio_on(iface).is_some_and(radio::Radio::free)
    }

    fn set_owed(&mut self, iface: &InterfaceId, peers: std::collections::BTreeSet<PeerId>) {
        if let Some(r) = self.radios.iter_mut().find(|r| r.iface() == iface) {
            r.set_owed(peers);
        }
    }

    fn superseded(&self, link: usize, session: Session) -> bool {
        !self.datagram(link) && self.quic.superseded(link, session)
    }

    fn peer_digest(&self, link: usize) -> Option<[u8; 4]> {
        if self.datagram(link) {
            return self.radio_link(link).and_then(|(r, peer)| r.digest(&peer));
        }
        self.quic.peer_digest(link)
    }

    fn close_revoked(&mut self, revoked: mesh_core::NodeId) {
        self.quic.close_revoked(revoked);
        // Dropping a binding needs no durable step: a crash before the
        // revocation's step is durable forgets every binding anyway.
        for r in &mut self.radios {
            r.revoked(revoked);
        }
    }

    fn reply(&mut self, core: usize, reply_to: ReplyTo, outcome: IngressOutcome, verify: bool) {
        if let Some(r) = self.radio_at(core) {
            r.reply(reply_to, outcome, verify);
        }
    }

    fn verified_broadcast(&mut self, core: usize, transfer: TransferId, peer: PeerId, live: bool) {
        if let Some(r) = self.radio_at(core) {
            r.verified_broadcast(transfer, peer, live);
        }
    }

    fn bind(&mut self, core: usize, b: Bound, allow_hasten: bool) {
        if let Some(radio) = self.radio_at(core) {
            radio.bind(b, allow_hasten);
        }
    }

    fn hello(&mut self, core: usize, generation: u64, bytes: Vec<u8>, expires: Time) {
        if let Some(r) = self.radio_at(core) {
            r.hello(generation, bytes, expires);
        }
    }

    fn start_radio(
        &mut self,
        core: usize,
        fresh: Option<(u16, Option<mesh_link::Addr>)>,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>> {
        let r = self
            .radio_at(core)
            .with_context(|| format!("no radio interface at core link {core}"))?;
        let iface = r.iface().clone();
        r.start(fresh, active)
            .with_context(|| format!("starting interface {iface}"))
    }

    fn add_radio(
        &mut self,
        l: &crate::config::LoraInterface,
        s: &crate::config::LoraSettings,
        core: usize,
        cfg: &crate::config::NodeConfig,
    ) -> Result<()> {
        let mut r = radio::Radio::new(
            l,
            s,
            core,
            &self.key,
            cfg,
            self.embedded,
            self.events.clone(),
        )?;
        r.begin()
            .with_context(|| format!("opening interface {}", r.iface()))?;
        self.radios.push(r);
        Ok(())
    }

    fn remove_radio(
        &mut self,
        core: usize,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Vec<LinkChange> {
        let Some(k) = self.radios.iter().position(|r| r.core() == core) else {
            return Vec::new();
        };
        let mut r = self.radios.swap_remove(k);
        r.remove(active)
    }

    fn attach_radio(&self, core: usize) -> Result<(rnode::PipeWriter, rnode::PipeReader)> {
        self.radios
            .iter()
            .find(|r| r.core() == core)
            .with_context(|| format!("no radio interface at core link {core}"))?
            .attach()
    }

    fn set_radio(
        &mut self,
        core: usize,
        l: &crate::config::LoraInterface,
        s: &crate::config::LoraSettings,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Result<Vec<LinkChange>> {
        self.radio_at(core)
            .with_context(|| format!("no radio interface at core link {core}"))?
            .set(l, s, active)
    }

    fn broadcast(&mut self, core: usize, bytes: Vec<u8>, expires: Time) {
        if let Some(r) = self.radio_at(core) {
            r.broadcast(bytes, expires);
        }
    }

    fn send_announce(
        &mut self,
        link: usize,
        peer: mesh_core::NodeId,
        origin: mesh_core::NodeId,
        bytes: Vec<u8>,
    ) {
        self.quic.send_announce(link, peer, origin, bytes);
    }

    fn chain_changed(&mut self) {
        for r in &self.radios {
            r.chain_changed();
        }
    }

    fn connect_attempts(&self, link: usize) -> u64 {
        if self.datagram(link) {
            return 0;
        }
        self.quic.connect_attempts(link)
    }

    fn radio_stats(&self) -> Vec<(String, crate::app::RadioStats)> {
        self.radios
            .iter()
            .map(|r| (r.iface().to_string(), r.status()))
            .collect()
    }

    fn radio_state_seq(&self) -> u64 {
        self.radios
            .iter()
            .fold(0u64, |acc, r| acc.wrapping_add(r.state_seq()))
    }

    fn rebind_quic(&mut self) {
        self.quic.rebind_ephemeral();
    }

    fn suspend_quic(&mut self) {
        self.quic.suspend();
    }

    fn resume_quic(&mut self, links: &[Link]) {
        self.quic.resume(links);
    }

    fn shutdown(&mut self) {
        self.quic.shutdown();
        for r in &mut self.radios {
            r.shutdown();
        }
    }
}
