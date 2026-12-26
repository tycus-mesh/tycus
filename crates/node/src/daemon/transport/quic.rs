//! QUIC links: one connection per link, one bidirectional stream per hop
//! message, neighbors admitted by their credentials on the first stream
//! (`crate::quic`); configured and enrolled peers only say where to dial.
//! Each QUIC interface has its own endpoint
//! (its listen address); a link is served by its interface's endpoint, so
//! one neighbor configured on two interfaces has two connections, one per
//! interface. Also the QUIC side of enrollment (the listener, and our own
//! exchange with an inviter, from the first interface).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow};
use identity::{NodeKey, tls};
use mesh_core::{Host, NodeId, Refusal, SEC, Time};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use super::{Attempt, HopDone, LinkChange, NetEvent, NoReply, Session};
use crate::app::Response;
use crate::config::{InterfaceId, LinkId, PeerId, QuicInterface};
use crate::daemon::enroll::{SharedNetwork, SharedRevoked};
use crate::daemon::gateways::dialable_ip;
use crate::daemon::links::Link;
use crate::daemon::{Event, now_us};
use crate::hop::{HopReply, HopRequest, Incoming};
use crate::invite::{EnrollRequest, EnrollResponse, Token};
use crate::quic;

/// Each listener's bound on connections in their opening exchange, and on
/// new connections per source address per minute (spec/net.md, Connection:
/// admission is bounded).
const ADMIT_CONCURRENCY: usize = 32;
const ADMIT_PER_MIN: f64 = 120.0;
/// Maximum concurrent blocking DNS lookups for unadmitted candidate gateways.
const CANDIDATE_DNS_CONCURRENCY: usize = 4;

/// The links this node dials, shared with the accept tasks: an inbound
/// connection on one of them means it is configured on both sides
/// (spec/net.md, Connection), and is refused.
type Dialed = Arc<std::sync::RwLock<BTreeSet<LinkId>>>;

/// The loop's channel, carrying QUIC's own events.
type Events = mpsc::UnboundedSender<Event<NetEvent>>;

/// What QUIC's tasks post on the loop's channel.
pub(in crate::daemon) enum QuicEvent {
    /// Our dial of `link` connected, and what the neighbor proved.
    Up(usize, quinn::Connection, quic::Admitted),
    /// `link`'s connection (`stable_id`) closed.
    Down(usize, Session),
    /// An admitted node connected to the main port of interface number
    /// `.0`, and what it proved.
    Accepted(usize, quinn::Connection, quic::Admitted),
    /// A blob connection completed the credential exchange and awaits registration.
    #[cfg(feature = "blobs")]
    BlobAccepted(quinn::Connection, NodeId, quic::Admitted),
    /// Our dial of `link` failed: the connection, the neighbor's
    /// credentials, or the neighbor refused it as configured on both
    /// sides. The dialer tries again unless told to stop.
    DialFailed(usize, quic::DialFailure),
    /// One-shot candidate gateway attempt `attempt` for `id` at `addr`
    /// connected and passed credential admission.
    CandidateAdmitted {
        attempt: u64,
        id: LinkId,
        addr: Host,
        conn: quinn::Connection,
        admitted: quic::Admitted,
    },
    /// One-shot candidate gateway attempt `attempt` for `id` failed.
    CandidateFailed {
        attempt: u64,
        id: LinkId,
        failure: quic::DialFailure,
    },
}

/// Minimum interval between automatic ephemeral-socket rebinds triggered by
/// unreachable dial failures (avoids socket churn while genuinely offline,
/// while remaining shorter than `IDLE_TIMEOUT` so each timed-out dial can
/// rebind once no links are live).
const AUTO_REBIND_COOLDOWN: Duration = Duration::from_secs(5);

/// One QUIC interface's sockets: the configured `listen` endpoint (which
/// accepts inbound connections and dials destinations of its own family),
/// plus an optional outbound-only IPv4 client socket (`0.0.0.0:0`) when the
/// listener is on an unspecified IPv6 address (`[::]`).
///
/// Using a native IPv4 socket instead of dialing IPv4-mapped IPv6
/// (`::ffff:a.b.c.d`) from a dual-stack `[::]` socket avoids OS dual-stack
/// quirks (notably iOS/XNU, where `quinn-udp` sends to IPv4-mapped
/// addresses fail silently) while keeping IPv6 and NAT64/DNS64 working on
/// the `[::]` socket.
#[derive(Clone)]
struct Endpoints {
    listen: quinn::Endpoint,
    listen_addr: SocketAddr,
    v4_dial: Option<quinn::Endpoint>,
    /// Whether this interface currently has any admitted live link in
    /// [`Quic::conns`]. Checked instead of `quinn::Endpoint::open_connections()`
    /// because a connection that just timed out remains counted as open until
    /// `EndpointDriver` drains it asynchronously.
    has_live: Arc<AtomicBool>,
    /// Cooldown timestamp for automatic rebinds (mutex rather than a 64-bit
    /// atomic so 32-bit MIPS relay targets compile cleanly).
    last_auto_rebind: Arc<Mutex<Option<Instant>>>,
}

impl Endpoints {
    fn new(listen: quinn::Endpoint, listen_addr: SocketAddr) -> Self {
        let v4_dial = if listen_addr.is_ipv6() && listen_addr.ip().is_unspecified() {
            match quic::client_endpoint_v4() {
                Ok(ep) => Some(ep),
                Err(e) => {
                    warn!("could not bind native IPv4 dial endpoint: {e:#}");
                    None
                }
            }
        } else {
            None
        };
        Self {
            listen,
            listen_addr,
            v4_dial,
            has_live: Arc::new(AtomicBool::new(false)),
            last_auto_rebind: Arc::new(Mutex::new(None)),
        }
    }

    fn listener(&self) -> &quinn::Endpoint {
        &self.listen
    }

    /// The endpoint to dial `addr` from: the native IPv4 client socket for
    /// IPv4 destinations when available, otherwise the listener's own socket.
    fn dial(&self, addr: SocketAddr) -> &quinn::Endpoint {
        if addr.is_ipv4() {
            self.v4_dial.as_ref().unwrap_or(&self.listen)
        } else {
            &self.listen
        }
    }

    fn can_dial_v6(&self) -> Result<bool> {
        Ok(self.listen.local_addr()?.is_ipv6())
    }

    /// Replace ephemeral UDP sockets (`port == 0`) with fresh OS sockets via
    /// [`quinn::Endpoint::rebind`]. Needed on mobile OSes (notably iOS/XNU),
    /// where background suspension or Wi-Fi/cellular switches can leave
    /// existing BSD UDP sockets defunct (`SO_DEFUNCT`). Fixed-port server
    /// listeners are never rebound.
    ///
    /// When `only_if_idle` is true (automatic recovery on dial failure), only
    /// rebind when this interface has no live links, throttled by
    /// [`AUTO_REBIND_COOLDOWN`]. When false (explicit network-change /
    /// foreground-resume signal), ephemeral sockets are rebound immediately.
    fn rebind_ephemeral(&self, only_if_idle: bool) -> bool {
        if only_if_idle {
            if self.has_live.load(Ordering::Relaxed) {
                return false;
            }
            let now = Instant::now();
            let mut last = self.last_auto_rebind.lock().expect("rebind lock");
            if last.is_some_and(|t| now.saturating_duration_since(t) < AUTO_REBIND_COOLDOWN) {
                return false;
            }
            *last = Some(now);
        }
        let mut rebound = false;
        if self.listen_addr.port() == 0 {
            match UdpSocket::bind(self.listen_addr).and_then(|s| self.listen.rebind(s)) {
                Ok(()) => {
                    log!("quic: rebound {} socket", self.listen_addr);
                    rebound = true;
                }
                Err(e) => warn!("quic: failed to rebind {} socket: {e}", self.listen_addr),
            }
        }
        if let Some(ep) = &self.v4_dial {
            let v4_any = SocketAddr::from(([0, 0, 0, 0], 0));
            match UdpSocket::bind(v4_any).and_then(|s| ep.rebind(s)) {
                Ok(()) => {
                    log!("quic: rebound {v4_any} dial socket");
                    rebound = true;
                }
                Err(e) => warn!("quic: failed to rebind {v4_any} dial socket: {e}"),
            }
        }
        rebound
    }

    fn close(&self, error_code: quinn::VarInt, reason: &[u8]) {
        self.listen.close(error_code, reason);
        if let Some(ep) = &self.v4_dial {
            ep.close(error_code, reason);
        }
    }
}

/// The QUIC interfaces: an endpoint each, this node's network (shared),
/// and the live connection of each link.
pub(in crate::daemon) struct Quic {
    key: Arc<NodeKey>,
    /// What this node presents in every handshake, built once.
    tls: Arc<tls::Identity>,
    /// By interface number (configuration order; the first is primary).
    ifaces: Vec<(InterfaceId, Endpoints)>,
    /// The credentials we present, and the network we admit neighbors to.
    network: SharedNetwork,
    /// The node ids this node holds network revocations for: no key of an
    /// admitted neighbor's chain is one, and our digest is theirs.
    revoked: SharedRevoked,
    /// By link number: the live connection, and what its neighbor proved.
    conns: Vec<Option<(quinn::Connection, quic::Admitted)>>,
    /// By link number: the QUIC interface index (`self.ifaces`) serving it, if any.
    link_iface: Vec<Option<usize>>,
    dialed: Dialed,
    /// An admitted connection on a link the daemon is adding (reported as
    /// `LinkChange::Inbound`; taken up by `add_link`).
    inbound: Option<(LinkId, quinn::Connection, quic::Admitted)>,
    /// Dial attempts per link, counted by the dialer tasks.
    dials: Arc<std::sync::Mutex<BTreeMap<usize, u64>>>,
    /// The dialer of each link this node dials: its `LinkId` and stop flag
    /// (it ends after its current attempt, or once its connection closes).
    dialers: BTreeMap<usize, (LinkId, Arc<AtomicBool>)>,
    /// In-flight one-shot admission attempts for unadmitted candidate gateways,
    /// keyed by `LinkId`: `(attempt, cancel_tx)`. Dropping `cancel_tx` aborts
    /// the attempt immediately.
    candidates: BTreeMap<LinkId, (u64, oneshot::Sender<()>)>,
    /// Bounds concurrent blocking DNS lookups across candidate gateway attempts.
    candidate_dns: Arc<Semaphore>,
    /// Wakes sleeping dialers immediately after a network change / resume.
    wake: Arc<Notify>,
    /// Optional `msg-blob/1` server served on the same QUIC listener port when
    /// `mailbox_blobs` is enabled (spec/media.md §4).
    #[cfg(feature = "blobs")]
    blob_server: Option<Arc<crate::blob::BlobServer>>,
    /// Whether `msg-admin/1` delegated invites are advertised on this node's
    /// QUIC listeners (enabled whenever `cfg.enroll.is_some()`, spec/enroll.md §7).
    admin_enabled: bool,
    /// When true (mobile background suspension), QUIC dialing and inbound
    /// admission are paused and live QUIC links are closed cleanly so the home
    /// server marks this device offline immediately for APNs push dispatch.
    suspended: bool,
    events: Events,
}

impl Quic {
    /// Bind an endpoint for each interface on its listen address.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::daemon) fn new(
        key: Arc<NodeKey>,
        interfaces: &[QuicInterface],
        links: &[Link],
        network: SharedNetwork,
        revoked: SharedRevoked,
        #[cfg(feature = "blobs")] blob_server: Option<Arc<crate::blob::BlobServer>>,
        admin_enabled: bool,
        events: Events,
    ) -> Result<Self> {
        let tls = Arc::new(tls::Identity::new(&key)?);
        #[cfg(feature = "blobs")]
        let blobs_enabled = blob_server.is_some();
        #[cfg(not(feature = "blobs"))]
        let blobs_enabled = false;
        let ifaces = interfaces
            .iter()
            .map(|i| {
                let ep = quic::endpoint_with(
                    &tls,
                    i.listen,
                    blobs_enabled,
                    admin_enabled,
                    cfg!(feature = "push"),
                )?;
                Ok((i.id.clone(), Endpoints::new(ep, i.listen)))
            })
            .collect::<Result<Vec<_>>>()?;
        let link_iface = links
            .iter()
            .map(|l| ifaces.iter().position(|(id, _)| *id == l.id().iface))
            .collect();
        Ok(Self {
            key,
            tls,
            ifaces,
            network,
            revoked,
            conns: vec![None; links.len()],
            link_iface,
            dialed: Default::default(),
            inbound: None,
            dials: Default::default(),
            dialers: BTreeMap::new(),
            candidates: BTreeMap::new(),
            candidate_dns: Arc::new(Semaphore::new(CANDIDATE_DNS_CONCURRENCY)),
            wake: Arc::new(Notify::new()),
            #[cfg(feature = "blobs")]
            blob_server,
            admin_enabled,
            suspended: false,
            events,
        })
    }

    /// The endpoint of `l`'s interface.
    fn endpoint_of(&self, l: &Link) -> Option<&Endpoints> {
        self.ifaces
            .iter()
            .find(|(id, _)| *id == l.id().iface)
            .map(|(_, ep)| ep)
    }

    /// Our side of enrollments, dialing out from the primary interface.
    pub(in crate::daemon) fn enroller(&self) -> Enroller<NetEvent> {
        Enroller {
            endpoint: self.ifaces[0].1.clone(),
            key: self.key.clone(),
            tls: self.tls.clone(),
            events: self.events.clone(),
        }
    }

    /// Outbound `msg-blob/1` dialer on the primary QUIC interface (spec/media.md §4, §6).
    #[cfg(feature = "blobs")]
    pub(in crate::daemon) fn blob_dialer(&self) -> BlobDialer {
        BlobDialer {
            endpoint: self.ifaces[0].1.clone(),
            tls: self.tls.clone(),
            network: self.network.clone(),
            revoked: self.revoked.clone(),
        }
    }

    #[cfg(all(test, feature = "blobs"))]
    pub(in crate::daemon) fn primary_listen_addr(&self) -> Result<SocketAddr> {
        Ok(self.ifaces[0].1.listener().local_addr()?)
    }

    /// Outbound `msg-admin/1` dialer on the primary QUIC interface (spec/enroll.md §7).
    pub(in crate::daemon) fn admin_dialer(&self) -> AdminDialer {
        AdminDialer {
            endpoint: self.ifaces[0].1.clone(),
            tls: self.tls.clone(),
            network: self.network.clone(),
            revoked: self.revoked.clone(),
        }
    }

    /// Outbound `msg-push/1` dialer on the primary QUIC interface.
    #[cfg(feature = "push")]
    pub(in crate::daemon) fn push_dialer(&self) -> PushDialer {
        PushDialer {
            endpoint: self.ifaces[0].1.clone(),
            tls: self.tls.clone(),
            network: self.network.clone(),
            revoked: self.revoked.clone(),
        }
    }

    /// Recompute `self.dialed` on the event loop from active link dialers and
    /// active candidate gateway attempts so background task exits can never
    /// race with a newer dial of the same `LinkId`.
    fn sync_dialed(&self) {
        let mut set: BTreeSet<LinkId> = self.candidates.keys().cloned().collect();
        set.extend(self.dialers.values().map(|(id, _)| id.clone()));
        *self.dialed.write().expect("dialed lock") = set;
    }

    /// Start dialing `link` if this node dials it, knows where, and isn't
    /// dialing it already. If `self.conns[link]` already holds an admitted
    /// connection (e.g. from a candidate gateway dial or inbound promotion),
    /// the dialer waits for that connection to close before redialing.
    fn maybe_dial(&mut self, link: usize, l: &Link) {
        if self.suspended || self.dialers.contains_key(&link) {
            return;
        }
        if let (true, Some(addr), Some(ep)) = (l.dial, l.addr.clone(), self.endpoint_of(l).cloned())
        {
            let initial = self
                .conns
                .get(link)
                .and_then(|c| c.as_ref().map(|(conn, _)| conn.clone()));
            let stop = Arc::new(AtomicBool::new(false));
            self.dialers.insert(link, (l.id().clone(), stop.clone()));
            self.sync_dialed();
            spawn_dialer(
                ep,
                self.tls.clone(),
                self.network.clone(),
                self.revoked.clone(),
                link,
                addr,
                l.id().clone(),
                initial,
                self.events.clone(),
                self.dials.clone(),
                stop,
                self.wake.clone(),
            );
        }
    }

    /// Dial `link` or stop dialing it, as its record now says
    /// (`Link::dial`). A stopped dialer ends after its current attempt; a
    /// connection it made stays until it closes.
    pub(super) fn set_dial(&mut self, link: usize, l: &Link) {
        if !l.dial
            && let Some((_, stop)) = self.dialers.remove(&link)
        {
            stop.store(true, Ordering::Relaxed);
            self.sync_dialed();
        }
        self.maybe_dial(link, l);
    }

    /// Start a single connection + admission attempt `attempt` to unadmitted
    /// candidate gateway `id` at `addr`. Any previous in-flight attempt for
    /// `id` is cancelled immediately by dropping its `oneshot::Sender`.
    pub(super) fn dial_gateway(&mut self, attempt: u64, id: LinkId, addr: Host) {
        if self.suspended {
            return;
        }
        let Some(ep) = self
            .ifaces
            .iter()
            .find(|(iface, _)| *iface == id.iface)
            .map(|(_, ep)| ep.clone())
        else {
            return;
        };
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.candidates.insert(id.clone(), (attempt, cancel_tx));
        self.sync_dialed();
        spawn_candidate_dialer(
            ep,
            self.tls.clone(),
            self.network.clone(),
            self.revoked.clone(),
            self.candidate_dns.clone(),
            attempt,
            addr,
            id,
            self.events.clone(),
            cancel_rx,
        );
    }

    /// Cancel an in-flight candidate gateway attempt for `id`, if any.
    pub(super) fn cancel_gateway(&mut self, id: &LinkId) {
        if self.candidates.remove(id).is_some() {
            self.sync_dialed();
        }
    }

    fn link_up(
        &mut self,
        link: usize,
        conn: quinn::Connection,
        admitted: quic::Admitted,
    ) -> Option<LinkChange> {
        if self.suspended {
            conn.close(0u32.into(), b"background");
            return None;
        }
        // Checked again here, on the loop: a record may have been taken
        // while the connection was in its exchange.
        if self.voided(&admitted) {
            log!("link {link}: the neighbor's chain was revoked during its exchange");
            conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
            return None;
        }
        log!("link {link} up ({})", conn.stable_id());
        // A newer connection replaces the old one (the neighbor
        // reconnected): close it, so sends still waiting on it fail now and
        // retry on the new one rather than hold the link until they time
        // out.
        if let Some((old, _)) = self.conns[link].replace((conn, admitted)) {
            old.close(0u32.into(), b"replaced");
        }
        self.sync_live();
        Some(LinkChange::Up(link))
    }

    /// Update each interface's `has_live` flag from `self.conns`.
    fn sync_live(&self) {
        for (iface, (_, ep)) in self.ifaces.iter().enumerate() {
            let up = self
                .conns
                .iter()
                .enumerate()
                .any(|(l, c)| c.is_some() && self.link_iface.get(l) == Some(&Some(iface)));
            ep.has_live.store(up, Ordering::Relaxed);
        }
    }

    /// Whether a network revocation this node holds names a key of the
    /// neighbor's chain.
    fn voided(&self, admitted: &quic::Admitted) -> bool {
        let revoked = self.revoked.read().expect("revoked lock");
        admitted.chain.iter().any(|id| revoked.contains(id))
    }
}

/// What the aggregate transport (`super::Net`) asks of QUIC: its links.
impl Quic {
    pub(super) fn start(&mut self, links: &[Link]) {
        for (link, l) in links.iter().enumerate() {
            self.maybe_dial(link, l);
        }
        let limits = Limiter::new("quic");
        for (i, (iface, ep)) in self.ifaces.iter().enumerate() {
            spawn_accept(
                i,
                iface.clone(),
                ep.listener().clone(),
                self.network.clone(),
                self.revoked.clone(),
                self.dialed.clone(),
                self.admin_enabled,
                limits.clone(),
                self.events.clone(),
            );
        }
    }

    pub(super) fn add_link(&mut self, link: usize, record: &Link) {
        // Link numbers count every interface's links: datagram links added
        // since the last stream link have no slot yet.
        if self.conns.len() <= link {
            self.conns.resize(link + 1, None);
            self.link_iface.resize(link + 1, None);
        }
        self.link_iface[link] = self
            .ifaces
            .iter()
            .position(|(id, _)| *id == record.id().iface);
        if let Some((_, conn, admitted)) = self.inbound.take_if(|(id, ..)| id == record.id()) {
            if record.dial {
                *self.dials.lock().unwrap().entry(link).or_default() += 1;
            }
            watch_link(conn.clone(), link, self.events.clone());
            self.link_up(link, conn, admitted);
        }
        self.maybe_dial(link, record);
        self.sync_dialed();
    }

    pub(super) fn on_event(
        &mut self,
        ev: QuicEvent,
        active: &dyn Fn(&LinkId) -> Option<usize>,
    ) -> Option<LinkChange> {
        match ev {
            QuicEvent::Up(link, conn, admitted) => self.link_up(link, conn, admitted),
            QuicEvent::Down(link, stable) => {
                if self.conns[link]
                    .as_ref()
                    .is_some_and(|(c, _)| c.stable_id() == stable)
                {
                    log!("link {link} down ({stable})");
                    self.conns[link] = None;
                    self.sync_live();
                    return Some(LinkChange::Down(link));
                }
                None
            }
            QuicEvent::Accepted(iface, conn, admitted) => {
                if self.suspended {
                    conn.close(0u32.into(), b"background");
                    return None;
                }
                let Ok(peer) = quic::peer_id(&conn) else {
                    return None;
                };
                // Admitted by its credentials; the interface it came in on
                // names the link. A link the daemon lacks is added first.
                let id = LinkId::new(self.ifaces[iface].0.clone(), PeerId(peer));
                // Checked again here: this node may have begun dialing it
                // (an enrollment) while the connection was in its exchange.
                if self.dialed.read().expect("dialed lock").contains(&id) {
                    refuse_both_sides(&conn, &id);
                    return None;
                }
                let Some(link) = active(&id) else {
                    if self.voided(&admitted) {
                        conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                        return None;
                    }
                    if let Some((_, old, _)) = self.inbound.replace((id.clone(), conn, admitted)) {
                        old.close(0u32.into(), b"replaced");
                    }
                    return Some(LinkChange::Inbound(id));
                };
                watch_link(conn.clone(), link, self.events.clone());
                self.link_up(link, conn, admitted)
            }
            #[cfg(feature = "blobs")]
            QuicEvent::BlobAccepted(conn, peer, admitted) => {
                // Register on the same event loop that applies network revocations.
                // A later revocation will see this connection in the server's list.
                if self.suspended {
                    conn.close(0u32.into(), b"background");
                } else if self.voided(&admitted) {
                    conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                } else if let Some(server) = &self.blob_server {
                    server.clone().serve_connection(conn, peer, admitted);
                } else {
                    conn.close(0u32.into(), b"blobs disabled");
                }
                None
            }
            QuicEvent::DialFailed(link, failure) => {
                (!self.suspended).then_some(LinkChange::DialFailed(link, failure))
            }
            QuicEvent::CandidateAdmitted {
                attempt,
                id,
                addr,
                conn,
                admitted,
            } => {
                if self.suspended {
                    conn.close(0u32.into(), b"background");
                    return None;
                }
                let current = self.candidates.get(&id).map(|(a, _)| *a);
                if current == Some(attempt) {
                    // Defer `sync_dialed()` until `add_link` runs synchronously
                    // on this turn (or below if refused/superseded) so `id`
                    // stays continuously in `self.dialed` across the handoff.
                    self.candidates.remove(&id);
                } else if current.is_some() {
                    // Superseded by a newer candidate attempt for the same peer.
                    conn.close(0u32.into(), b"not dialed");
                    return None;
                }
                if active(&id).is_some() {
                    // `on_enroll`, `on_enrolled`, or `on_inbound` already added
                    // this peer's link while the candidate event was queued.
                    self.sync_dialed();
                    conn.close(0u32.into(), b"not dialed");
                    return None;
                }
                if self.voided(&admitted) {
                    log!("gateway candidate {id}: neighbor's chain was revoked during exchange");
                    self.sync_dialed();
                    conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
                    return (current == Some(attempt)).then_some(LinkChange::GatewayFailed {
                        attempt,
                        origin: NodeId(id.peer.0),
                        failure: quic::DialFailure::Refused,
                    });
                }
                if let Some((_, old, _)) = self.inbound.replace((id.clone(), conn, admitted)) {
                    old.close(0u32.into(), b"replaced");
                }
                Some(LinkChange::GatewayAdmitted {
                    attempt,
                    origin: NodeId(id.peer.0),
                    addr,
                })
            }
            QuicEvent::CandidateFailed {
                attempt,
                id,
                failure,
            } => {
                if self.suspended || self.candidates.get(&id).map(|(a, _)| *a) != Some(attempt) {
                    return None;
                }
                self.candidates.remove(&id);
                self.sync_dialed();
                Some(LinkChange::GatewayFailed {
                    attempt,
                    origin: NodeId(id.peer.0),
                    failure,
                })
            }
        }
    }

    pub(super) fn is_up(&self, link: usize) -> bool {
        self.conns.get(link).is_some_and(Option::is_some)
    }

    /// Each attempt on its own stream of its link's connection.
    pub(super) fn send(&mut self, transfer: Vec<Attempt>) {
        for Attempt {
            transmit: t,
            msg_id,
        } in transfer
        {
            let conn = self.conns[t.link]
                .as_ref()
                .map(|(c, _)| c.clone())
                .expect("attempts are sent only on links that are up");
            let tx = self.events.clone();
            tokio::spawn(async move {
                let req = HopRequest {
                    msg_id,
                    bytes: t.bytes.to_vec(),
                };
                let result = quic::send(&conn, &req)
                    .await
                    .map_err(|e| NoReply::Lost(format!("{e:#}")));
                let _ = tx.send(Event::HopDone(HopDone {
                    attempt: t.attempt,
                    entry: t.entry,
                    link: t.link,
                    peer: t.peer,
                    session: conn.stable_id(),
                    result,
                }));
            });
        }
    }

    /// Announce `bytes` from `origin` to `peer` on its own stream of
    /// `link`'s connection, outside the scheduler: whatever the answer, or
    /// a failure, the daemon hears `Event::AnnounceDone`.
    pub(super) fn send_announce(
        &mut self,
        link: usize,
        peer: NodeId,
        origin: NodeId,
        bytes: Vec<u8>,
    ) {
        let done = Event::AnnounceDone { peer, origin };
        let Some((conn, _)) = self.conns[link].as_ref() else {
            let _ = self.events.send(done);
            return;
        };
        let conn = conn.clone();
        let tx = self.events.clone();
        tokio::spawn(async move {
            if let Ok(m) = mesh_core::msg::NetMessage::decode(&bytes, &crate::crypto::Ed25519) {
                let req = HopRequest {
                    msg_id: m.id.0,
                    bytes,
                };
                let _ = quic::send(&conn, &req).await;
            }
            let _ = tx.send(done);
        });
    }

    pub(super) fn superseded(&self, link: usize, session: Session) -> bool {
        self.conns[link]
            .as_ref()
            .is_some_and(|(c, _)| c.stable_id() != session)
    }

    pub(super) fn peer_digest(&self, link: usize) -> Option<[u8; 4]> {
        self.conns.get(link)?.as_ref().map(|(_, a)| a.digest)
    }

    pub(super) fn close_revoked(&mut self, revoked: NodeId) {
        for (link, c) in self.conns.iter().enumerate() {
            if let Some((conn, a)) = c
                && a.chain.contains(&revoked)
            {
                log!("link {link}: closed, a network revocation voids the neighbor's chain");
                conn.close(quic::CLOSE_REVOKED.into(), b"revoked");
            }
        }
        #[cfg(feature = "blobs")]
        if let Some(srv) = &self.blob_server {
            srv.close_revoked(revoked);
        }
    }

    pub(super) fn connect_attempts(&self, link: usize) -> u64 {
        self.dials.lock().unwrap().get(&link).copied().unwrap_or(0)
    }

    /// Suspend QUIC transport (mobile background): stop all dialers and
    /// candidate gateway attempts, close all live QUIC connections cleanly so
    /// peers observe `CONNECTION_CLOSE` immediately instead of waiting for
    /// `IDLE_TIMEOUT`, and reject new connections until [`Self::resume`].
    pub(super) fn suspend(&mut self) {
        self.suspended = true;
        self.candidates.clear();
        for (_, stop) in self.dialers.values() {
            stop.store(true, Ordering::Relaxed);
        }
        self.dialers.clear();
        self.sync_dialed();
        if let Some((_, conn, _)) = self.inbound.take() {
            conn.close(0u32.into(), b"background");
        }
        for (conn, _) in self.conns.iter().flatten() {
            conn.close(0u32.into(), b"background");
        }
        self.wake.notify_waiters();
    }

    /// Resume QUIC transport after [`Self::suspend`]: re-enable dialing and
    /// inbound admission and restart dialers for all dialed stream links.
    pub(super) fn resume(&mut self, links: &[Link]) {
        if !self.suspended {
            return;
        }
        self.suspended = false;
        for (link, l) in links.iter().enumerate() {
            if l.is_stream() {
                self.maybe_dial(link, l);
            }
        }
        self.wake.notify_waiters();
    }

    /// Rebind every ephemeral-port QUIC socket (`port == 0`) to a fresh OS
    /// UDP socket and wake sleeping dialers immediately (e.g. after mobile
    /// background resume or a Wi-Fi/cellular switch).
    pub(super) fn rebind_ephemeral(&mut self) {
        for (_, ep) in &self.ifaces {
            ep.rebind_ephemeral(false);
        }
        self.wake.notify_waiters();
    }

    pub(super) fn shutdown(&mut self) {
        self.candidates.clear();
        for (_, stop) in self.dialers.values() {
            stop.store(true, Ordering::Relaxed);
        }
        self.dialers.clear();
        self.sync_dialed();
        for (_, ep) in &self.ifaces {
            ep.close(0u32.into(), b"shutdown");
        }
    }
}

/// Report `link`'s connection going down.
fn watch_link(conn: quinn::Connection, link: usize, tx: Events) {
    spawn_streams(conn.clone(), link, tx.clone());
    tokio::spawn(async move {
        conn.closed().await;
        let _ = tx.send(Event::Transport(NetEvent::Quic(QuicEvent::Down(
            link,
            conn.stable_id(),
        ))));
    });
}

/// Serve hop requests arriving on `conn` from neighbor `link`.
fn spawn_streams(conn: quinn::Connection, link: usize, tx: Events) {
    tokio::spawn(async move {
        while let Ok((send, mut recv)) = conn.accept_bi().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let req = match quic::read_request(&mut recv).await {
                    Ok(Incoming::Request(req)) => req,
                    Ok(Incoming::Unsupported { msg_id, .. }) => {
                        let rep = HopReply::rejected(msg_id, Refusal::Unsupported, "version");
                        let _ = quic::reply(send, &rep).await;
                        return;
                    }
                    Err(_) => return,
                };
                let (rtx, rrx) = oneshot::channel();
                if tx
                    .send(Event::Ingress {
                        link,
                        req,
                        reply: rtx,
                    })
                    .is_err()
                {
                    return;
                }
                if let Ok(rep) = rrx.await {
                    let _ = quic::reply(send, &rep).await;
                }
            });
        }
    });
}

/// Accept connections on interface number `iface` within `limits`, and
/// report those whose credentials admit them. Until then, no stream of the
/// connection is served. A node with no network admits no one, and a peer
/// this node dials on the interface is refused before its credentials: the
/// link is configured on both sides.
#[allow(clippy::too_many_arguments)]
fn spawn_accept(
    iface: usize,
    iface_id: InterfaceId,
    ep: quinn::Endpoint,
    network: SharedNetwork,
    revoked: SharedRevoked,
    dialed: Dialed,
    admin_enabled: bool,
    limits: Arc<Limiter>,
    tx: Events,
) {
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            let Some(admission) = limits.admit(inc) else {
                continue;
            };
            let (tx, network, revoked, dialed, iface_id, limits) = (
                tx.clone(),
                network.clone(),
                revoked.clone(),
                dialed.clone(),
                iface_id.clone(),
                limits.clone(),
            );
            tokio::spawn(async move {
                // The slot is held through the handshake and the credential
                // exchange only, on one budget (`ADMIT_TIMEOUT`) measured from
                // the instant the slot was reserved, not from when this task
                // first ran: a connection queued behind a busy runtime holds
                // the slot while it queues, so it does not get a fresh budget
                // for it. The handshake gets a deadline at that anchor and
                // `admit` gets what is left, so a connection that runs out is
                // refused at the exchange, by name, rather than dropped by a
                // deadline wrapped around both. The address comes from the
                // Incoming because after a stall there is no connection to ask.
                let Admission {
                    inc,
                    permit,
                    started,
                } = admission;
                let until = started + quic::ADMIT_TIMEOUT;
                let addr = inc.remote_address();
                let tx_handover = tx.clone();
                enum Handover {
                    Admin(quinn::Connection, NodeId, quic::Admitted),
                    #[cfg(feature = "push")]
                    Push(quinn::Connection, NodeId, quic::Admitted),
                }
                // The slot pays for the opening exchange only: the permit goes
                // out of scope here, before an accepted connection is served.
                let handover = {
                    let _permit = permit;
                    async move {
                        let conn = match tokio::time::timeout_at(until, inc).await {
                            Ok(Ok(conn)) => conn,
                            // A handshake that failed gave its slot straight
                            // back: only one that ran out the budget held it.
                            Ok(Err(e)) => {
                                log!("handshake with {addr} failed: {e}");
                                return None;
                            }
                            Err(_) => {
                                limits.warn("no handshake", addr.ip());
                                return None;
                            }
                        };
                        let Ok(peer) = quic::peer_id(&conn) else {
                            return None;
                        };
                        let alpn = quic::negotiated_alpn(&conn);
                        #[cfg(feature = "blobs")]
                        let is_blob = alpn.as_deref() == Some(tls::BLOB_ALPN);
                        #[cfg(not(feature = "blobs"))]
                        let is_blob = false;
                        #[cfg(feature = "push")]
                        let is_push = alpn.as_deref() == Some(tls::PUSH_ALPN);
                        #[cfg(not(feature = "push"))]
                        let is_push = false;
                        let is_admin = alpn.as_deref() == Some(tls::ADMIN_ALPN);
                        let is_node = alpn.as_deref() == Some(tls::ALPN);
                        if !is_blob && !is_admin && !is_push && !is_node {
                            conn.close(0u32.into(), b"unsupported alpn");
                            return None;
                        }
                        if is_node {
                            let link = LinkId::new(iface_id, PeerId(peer));
                            if dialed.read().expect("dialed lock").contains(&link) {
                                refuse_both_sides(&conn, &link);
                                return None;
                            }
                        }
                        let net = network.read().expect("network lock").clone();
                        let Some(net) = net else {
                            conn.close(0u32.into(), b"no network");
                            return None;
                        };
                        let revoked = revoked.read().expect("revoked lock").clone();
                        // What the handshake left of the one budget.
                        let left = until.saturating_duration_since(tokio::time::Instant::now());
                        let admitted = match quic::admit(&conn, &net, &revoked, left).await {
                            Ok(a) => a,
                            Err(e) => {
                                limits.warn(cred_failure(&e), addr.ip());
                                log!(
                                    "refused a link from {} after {} ms: {e:#}",
                                    addr,
                                    started.elapsed().as_millis()
                                );
                                return None;
                            }
                        };
                        log!("admitted {} in {} ms", addr, started.elapsed().as_millis());
                        #[cfg(feature = "blobs")]
                        if is_blob {
                            let _ = tx.send(Event::Transport(NetEvent::Quic(
                                QuicEvent::BlobAccepted(conn, NodeId(peer), admitted),
                            )));
                            return None;
                        }
                        if is_admin {
                            if admin_enabled {
                                return Some(Handover::Admin(conn, NodeId(peer), admitted));
                            }
                            conn.close(0u32.into(), b"admin disabled");
                            return None;
                        }
                        #[cfg(feature = "push")]
                        if is_push {
                            return Some(Handover::Push(conn, NodeId(peer), admitted));
                        }
                        let _ = tx.send(Event::Transport(NetEvent::Quic(QuicEvent::Accepted(
                            iface, conn, admitted,
                        ))));
                        None
                    }
                    .await
                };
                match handover {
                    Some(Handover::Admin(conn, peer, admitted)) => {
                        crate::admin::serve_connection(
                            conn,
                            peer,
                            admitted,
                            move |requester, admitted, req| {
                                let tx = tx_handover;
                                async move {
                                    let (rtx, rrx) = oneshot::channel();
                                    if tx
                                        .send(Event::AdminInvite {
                                            requester,
                                            admitted,
                                            req,
                                            reply: rtx,
                                        })
                                        .is_err()
                                    {
                                        return crate::admin::AdminReply::err(
                                            crate::admin::AdminErrorCode::NoEnrollListener,
                                            "node stopped",
                                        );
                                    }
                                    rrx.await.unwrap_or_else(|_| {
                                        crate::admin::AdminReply::err(
                                            crate::admin::AdminErrorCode::NoEnrollListener,
                                            "node stopped",
                                        )
                                    })
                                }
                            },
                        )
                        .await;
                    }
                    #[cfg(feature = "push")]
                    Some(Handover::Push(conn, peer, admitted)) => {
                        crate::push::serve_connection(
                            conn,
                            peer,
                            admitted,
                            move |requester, admitted, req| {
                                let tx = tx_handover;
                                async move {
                                    let (rtx, rrx) = oneshot::channel();
                                    if tx
                                        .send(Event::PushReq {
                                            requester,
                                            admitted,
                                            req,
                                            reply: rtx,
                                        })
                                        .is_err()
                                    {
                                        return crate::push::PushReply::err(
                                            crate::push::PushErrorCode::Disabled,
                                            "node stopped",
                                        );
                                    }
                                    rrx.await.unwrap_or_else(|_| {
                                        crate::push::PushReply::err(
                                            crate::push::PushErrorCode::Disabled,
                                            "node stopped",
                                        )
                                    })
                                }
                            },
                        )
                        .await;
                    }
                    None => {}
                }
            });
        }
    });
}

/// Refuse `conn` from a neighbor this node dials over `link`: the link is
/// configured on both sides.
fn refuse_both_sides(conn: &quinn::Connection, link: &LinkId) {
    warn!(
        "link {link}: refused the neighbor's connection, since this node dials it; the link \
         is configured on both sides and won't come up until it is configured on one side only"
    );
    conn.close(
        quic::CLOSE_BOTH_SIDES.into(),
        b"link configured on both sides",
    );
}

/// Where to dial `host` from `ep` now (spec/enroll.md §6, Names): an IP
/// address as it is; a name looked up, the addresses [`usable`] from the
/// endpoint, in the order the lookup gave them. Looked up at every
/// attempt, with no cache, so a changed address is dialed at the next
/// one. A failed lookup, or no usable address, fails the attempt.
async fn resolve(ep: &Endpoints, host: &Host) -> Result<Vec<SocketAddr>> {
    let (name, port) = match host {
        Host::Ip(a) => return Ok(vec![*a]),
        Host::Name { name, port } => (name, port),
    };
    let v6 = ep.can_dial_v6()?;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), *port))
        .await
        .with_context(|| format!("looking up {host}"))?
        .filter(|a| usable(v6, *a))
        .collect();
    anyhow::ensure!(
        !addrs.is_empty(),
        "{host} has no address this node can dial"
    );
    Ok(addrs)
}

/// One attempt to reach `host`: `connect` to each of its addresses in
/// turn ([`resolve`]) using the native-family endpoint for each address
/// until one connects, or one fails with an error `last` says ends the
/// attempt. Otherwise the last address's error.
async fn connect_any<'a, T, F, Fut>(
    ep: &'a Endpoints,
    host: &Host,
    mut connect: F,
    last: impl Fn(&anyhow::Error) -> bool,
) -> Result<T>
where
    F: FnMut(&'a quinn::Endpoint, SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut result = Err(anyhow!("{host} has no address this node can dial"));
    for at in resolve(ep, host).await? {
        result = connect(ep.dial(at), at).await;
        match &result {
            Ok(_) => break,
            Err(e) if last(e) => break,
            Err(_) => {}
        }
    }
    result
}

/// Whether an endpoint on an IPv6 socket (`v6`) or an IPv4 one can dial
/// looked-up `addr`: an IPv4 socket only IPv4, an IPv6 socket either
/// (using a companion native IPv4 dial socket when available, or
/// IPv4-mapped otherwise); and one host's port ([`dialable_ip`]).
fn usable(v6: bool, addr: SocketAddr) -> bool {
    (v6 || addr.is_ipv4()) && dialable_ip(addr)
}

/// Bounded DNS lookup for unadmitted candidate gateways: acquires one of
/// [`CANDIDATE_DNS_CONCURRENCY`] permits and holds it inside the spawned lookup
/// task until `getaddrinfo` completes, preventing `BlockingPool` exhaustion
/// under rapid `Announce` / `WITHDRAWN` flapping.
async fn resolve_candidate(
    ep: &Endpoints,
    host: &Host,
    dns_sem: &Arc<Semaphore>,
) -> Result<Vec<SocketAddr>> {
    let (name, port) = match host {
        Host::Ip(a) => return Ok(vec![*a]),
        Host::Name { name, port } => (name.clone(), *port),
    };
    let v6 = ep.can_dial_v6()?;
    let permit = dns_sem
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| anyhow!("candidate resolver closed"))?;
    let raw = tokio::spawn(async move {
        let _permit = permit;
        tokio::net::lookup_host((name.as_str(), port))
            .await
            .map(|it| it.collect::<Vec<_>>())
    })
    .await
    .context("joining DNS lookup")?
    .with_context(|| format!("looking up {host}"))?;
    let addrs: Vec<SocketAddr> = raw.into_iter().filter(|a| usable(v6, *a)).collect();
    anyhow::ensure!(
        !addrs.is_empty(),
        "{host} has no address this node can dial"
    );
    Ok(addrs)
}

#[allow(clippy::too_many_arguments)]
fn spawn_candidate_dialer(
    ep: Endpoints,
    tls: Arc<tls::Identity>,
    network: SharedNetwork,
    revoked: SharedRevoked,
    dns_sem: Arc<Semaphore>,
    attempt: u64,
    addr: Host,
    link_id: LinkId,
    tx: Events,
    mut cancel: oneshot::Receiver<()>,
) {
    let id = link_id.peer.0;
    tokio::spawn(async move {
        let dial = async {
            let net = network
                .read()
                .expect("network lock")
                .clone()
                .ok_or_else(|| anyhow!("this node belongs to no network"))?;
            let revoked = revoked.read().expect("revoked lock").clone();
            let addrs = resolve_candidate(&ep, &addr, &dns_sem).await?;
            let mut result = Err(anyhow!("{addr} has no address this node can dial"));
            for at in addrs {
                result = quic::connect(ep.dial(at), &tls, at, id, &net, &revoked).await;
                match &result {
                    Ok(_) => break,
                    Err(e) if quic::refused_as_both_sides(e) => break,
                    Err(_) => {}
                }
            }
            result
        };
        let result = tokio::select! {
            biased;
            _ = &mut cancel => return,
            r = dial => r,
        };
        match result {
            Ok((conn, admitted)) => {
                if tx
                    .send(Event::Transport(NetEvent::Quic(
                        QuicEvent::CandidateAdmitted {
                            attempt,
                            id: link_id,
                            addr,
                            conn: conn.clone(),
                            admitted,
                        },
                    )))
                    .is_err()
                {
                    conn.close(0u32.into(), b"shutdown");
                }
            }
            Err(e) => {
                let failure = quic::dial_failure(&e);
                if quic::refused_as_both_sides(&e) {
                    warn!(
                        "link {link_id}: refused by the neighbor, which dials this node too; the \
                         link is configured on both sides and won't come up until it is \
                         configured on one side only"
                    );
                } else {
                    log!("gateway candidate {link_id} ({addr}): dial failed ({failure:?}): {e:#}");
                }
                let _ = tx.send(Event::Transport(NetEvent::Quic(
                    QuicEvent::CandidateFailed {
                        attempt,
                        id: link_id,
                        failure,
                    },
                )));
            }
        }
    });
}

/// How long a dialer waits after the neighbor refused it because the link
/// is configured on both sides: until an operator fixes one side.
const BOTH_SIDES_RETRY: Duration = Duration::from_secs(60);

#[allow(clippy::too_many_arguments)]
fn spawn_dialer(
    ep: Endpoints,
    tls: Arc<tls::Identity>,
    network: SharedNetwork,
    revoked: SharedRevoked,
    link: usize,
    addr: Host,
    link_id: LinkId,
    initial: Option<quinn::Connection>,
    tx: Events,
    dials: Arc<std::sync::Mutex<BTreeMap<usize, u64>>>,
    stop: Arc<AtomicBool>,
    wake: Arc<Notify>,
) {
    let id = link_id.peer.0;
    tokio::spawn(async move {
        if let Some(conn) = initial {
            conn.closed().await;
            if stop.load(Ordering::Relaxed) {
                return;
            }
        }
        let mut backoff = Duration::from_millis(200);
        let mut last_err: Option<String> = None;
        let mut same_err: u32 = 0;
        while !stop.load(Ordering::Relaxed) {
            *dials.lock().unwrap().entry(link).or_default() += 1;
            // Without a network there are no credentials to present: wait
            // for this node to enroll.
            let net = network.read().expect("network lock").clone();
            let revoked = revoked.read().expect("revoked lock").clone();
            let result = match &net {
                // A refusal as configured on both sides is the neighbor's
                // answer: its other addresses would give the same.
                Some(net) => {
                    connect_any(
                        &ep,
                        &addr,
                        |dial_ep, at| quic::connect(dial_ep, &tls, at, id, net, &revoked),
                        quic::refused_as_both_sides,
                    )
                    .await
                }
                None => Err(anyhow!("this node belongs to no network")),
            };
            if stop.load(Ordering::Relaxed) {
                if let Ok((conn, _)) = result {
                    conn.close(0u32.into(), b"not dialed");
                }
                return;
            }
            if let Err(e) = &result
                && tx
                    .send(Event::Transport(NetEvent::Quic(QuicEvent::DialFailed(
                        link,
                        quic::dial_failure(e),
                    ))))
                    .is_err()
            {
                return;
            }
            match result {
                Ok((conn, admitted)) => {
                    backoff = Duration::from_millis(200);
                    last_err = None;
                    same_err = 0;
                    spawn_streams(conn.clone(), link, tx.clone());
                    if tx
                        .send(Event::Transport(NetEvent::Quic(QuicEvent::Up(
                            link,
                            conn.clone(),
                            admitted,
                        ))))
                        .is_err()
                    {
                        return;
                    }
                    conn.closed().await;
                    if tx
                        .send(Event::Transport(NetEvent::Quic(QuicEvent::Down(
                            link,
                            conn.stable_id(),
                        ))))
                        .is_err()
                    {
                        return;
                    }
                }
                // The neighbor dials us too: the link is configured on both
                // sides. Try again only after a while, in case one side has
                // been fixed.
                Err(e) if quic::refused_as_both_sides(&e) => {
                    warn!(
                        "link {link_id}: refused by the neighbor, which dials this node too; the \
                         link is configured on both sides and won't come up until it is \
                         configured on one side only (next try in {}s)",
                        BOTH_SIDES_RETRY.as_secs()
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(BOTH_SIDES_RETRY) => {}
                        _ = wake.notified() => {}
                    }
                }
                Err(e) => {
                    let failure = quic::dial_failure(&e);
                    let msg = format!("{e:#}");
                    if last_err.as_deref() != Some(msg.as_str()) {
                        log!("link {link_id} ({addr}): dial failed ({failure:?}): {msg}");
                        last_err = Some(msg);
                        same_err = 1;
                    } else {
                        same_err = same_err.saturating_add(1);
                        if same_err.is_multiple_of(15) {
                            log!(
                                "link {link_id} ({addr}): dial still failing ({failure:?}, x{same_err}): {msg}"
                            );
                        }
                    }
                    if failure == quic::DialFailure::Unreachable && ep.rebind_ephemeral(true) {
                        backoff = Duration::from_millis(200);
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(Duration::from_secs(2));
                        }
                        _ = wake.notified() => {
                            backoff = Duration::from_millis(200);
                        }
                    }
                }
            }
        }
    });
}

/// Our own enrollments with an inviter, dialed from the main endpoint;
/// `X` is the loop's transport events.
pub(in crate::daemon) struct Enroller<X> {
    endpoint: Endpoints,
    key: Arc<NodeKey>,
    tls: Arc<tls::Identity>,
    events: mpsc::UnboundedSender<Event<X>>,
}

impl<X: Send + 'static> Enroller<X> {
    /// Run the exchange with the inviter off the event loop; it finishes
    /// as `Event::Enrolled`. `name` and `listen` are what we tell it.
    pub(in crate::daemon) fn start(
        &self,
        token: Token,
        name: String,
        listen: SocketAddr,
        reply: oneshot::Sender<Response>,
    ) {
        let (ep, key, tx) = (self.endpoint.clone(), self.key.clone(), self.events.clone());
        let tls = self.tls.clone();
        tokio::spawn(async move {
            let result = async {
                // Each address gets the whole connection timeout of its own
                // (`quic::ENROLL_TIMEOUT`).
                let conn = connect_any(
                    &ep,
                    &token.enroll,
                    |dial_ep, at| quic::connect_enroll(dial_ep, &tls, at, token.issuer),
                    |_| false,
                )
                .await?;
                let req = EnrollRequest {
                    proof: crate::invite::proof(&token.secret, &key.public(), &token.issuer_id()),
                    name,
                    listen: Some(listen.into()),
                };
                let (mut send, mut recv) = conn.open_bi().await?;
                send.write_all(&req.encode()?).await?;
                send.finish()?;
                let body = tokio::time::timeout(
                    quic::ENROLL_TIMEOUT,
                    recv.read_to_end(crate::invite::MAX_REPLY),
                )
                .await
                .map_err(|_| anyhow!("enrollment reply timed out"))??;
                conn.close(0u32.into(), b"done");
                EnrollResponse::decode(&body)
            }
            .await
            .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Event::Enrolled {
                token,
                result,
                reply,
            });
        });
    }
}

/// Bound how long a single `msg-blob/1` dial + stream-0 admission waits
/// before failing over to the next address or listed mailbox, while keeping
/// the 30 s idle timeout once connected for bulk transfers.
#[cfg(feature = "blobs")]
const BLOB_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound `msg-blob/1` connection dialer sharing the primary QUIC endpoint
/// and this node's credentials/revocations (spec/media.md §4, §6).
#[cfg(feature = "blobs")]
#[derive(Clone)]
pub(in crate::daemon) struct BlobDialer {
    endpoint: Endpoints,
    tls: Arc<tls::Identity>,
    network: SharedNetwork,
    revoked: SharedRevoked,
}

#[cfg(feature = "blobs")]
impl BlobDialer {
    /// Dial `mailbox` at `host` over `msg-blob/1` and complete stream-0
    /// network credential admission.
    pub(in crate::daemon) async fn connect(
        &self,
        mailbox: NodeId,
        host: &Host,
    ) -> Result<(quinn::Connection, quic::Admitted)> {
        let net = self
            .network
            .read()
            .expect("network lock")
            .clone()
            .ok_or_else(|| anyhow!("this node belongs to no network"))?;
        let revoked = self.revoked.read().expect("revoked lock").clone();
        anyhow::ensure!(
            !revoked.contains(&mailbox),
            "mailbox {mailbox:?} is revoked from the network"
        );
        let (ep, tls, net_ref, rev_ref) = (&self.endpoint, &self.tls, &net, &revoked);
        connect_any(
            ep,
            host,
            |dial_ep, at| async move {
                tokio::time::timeout(
                    BLOB_CONNECT_TIMEOUT,
                    quic::connect_blob(dial_ep, tls, at, mailbox.0, net_ref, rev_ref),
                )
                .await
                .map_err(|_| {
                    anyhow!("connecting to {at} timed out after {BLOB_CONNECT_TIMEOUT:?}")
                })?
            },
            quic::is_post_tls_refusal,
        )
        .await
    }

    /// Whether any key in `chain` is currently in this node's network
    /// revocation set.
    pub(in crate::daemon) fn is_chain_revoked(&self, chain: &[NodeId]) -> bool {
        let revoked = self.revoked.read().expect("revoked lock");
        chain.iter().any(|id| revoked.contains(id))
    }
}

/// Bound on a single `msg-admin/1` dial + stream-0 admission attempt.
const ADMIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound `msg-admin/1` dialer on the primary QUIC interface (spec/enroll.md §7).
#[derive(Clone)]
pub(in crate::daemon) struct AdminDialer {
    endpoint: Endpoints,
    tls: Arc<tls::Identity>,
    network: SharedNetwork,
    revoked: SharedRevoked,
}

impl AdminDialer {
    /// Request a delegated single-use invitation from `issuer` at the first
    /// reachable host in `hosts`, answering `reply` off the event loop.
    pub(in crate::daemon) fn request_invite(
        &self,
        issuer: NodeId,
        hosts: Vec<Host>,
        ttl_s: u32,
        offer: Option<String>,
        reply: oneshot::Sender<Response>,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            let result: Result<String> = async {
                let net = this
                    .network
                    .read()
                    .expect("network lock")
                    .clone()
                    .ok_or_else(|| anyhow!("this node belongs to no network"))?;
                let revoked = this.revoked.read().expect("revoked lock").clone();
                let mut last_err = anyhow!("no reachable address for home node");
                for host in &hosts {
                    let conn_res = connect_any(
                        &this.endpoint,
                        host,
                        |dial_ep, at| {
                            let tls = &this.tls;
                            let net_ref = &net;
                            let rev_ref = &revoked;
                            async move {
                                tokio::time::timeout(
                                    ADMIN_CONNECT_TIMEOUT,
                                    quic::connect_admin(
                                        dial_ep, tls, at, issuer.0, net_ref, rev_ref,
                                    ),
                                )
                                .await
                                .map_err(|_| {
                                    anyhow!(
                                        "connecting to {at} timed out after {ADMIN_CONNECT_TIMEOUT:?}"
                                    )
                                })?
                            }
                        },
                        quic::is_post_tls_refusal,
                    )
                    .await;
                    match conn_res {
                        Ok((conn, _)) => {
                            return crate::admin::request_invite(&conn, issuer, ttl_s, offer).await;
                        }
                        Err(e) => {
                            let refused = quic::is_post_tls_refusal(&e);
                            last_err = e;
                            if refused {
                                break;
                            }
                        }
                    }
                }
                Err(last_err)
            }
            .await;
            let resp = match result {
                Ok(token) => Response::Token(token),
                Err(e) => Response::Err(format!("{e:#}")),
            };
            let _ = reply.send(resp);
        });
    }
}

/// End-to-end budget for a single `msg-push/1` RPC (DNS + all host attempts +
/// stream-0 admission + request/reply).
#[cfg(feature = "push")]
const PUSH_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Outbound `msg-push/1` dialer on the primary QUIC interface.
#[cfg(feature = "push")]
#[derive(Clone)]
pub(in crate::daemon) struct PushDialer {
    endpoint: Endpoints,
    tls: Arc<tls::Identity>,
    network: SharedNetwork,
    revoked: SharedRevoked,
}

#[cfg(feature = "push")]
impl PushDialer {
    /// Send a `msg-push/1` request (`Register` or `Unregister`) to `peer` at
    /// the first reachable host in `hosts`, answering `reply` off the event loop.
    pub(in crate::daemon) fn send(
        &self,
        peer: NodeId,
        hosts: Vec<Host>,
        req: crate::push::PushReq,
        reply: oneshot::Sender<Response>,
    ) {
        let this = self.clone();
        tokio::spawn(async move {
            let result: Result<()> = tokio::time::timeout(PUSH_RPC_TIMEOUT, async {
                let net = this
                    .network
                    .read()
                    .expect("network lock")
                    .clone()
                    .ok_or_else(|| anyhow!("this node belongs to no network"))?;
                let revoked = this.revoked.read().expect("revoked lock").clone();
                let mut last_err = anyhow!("no reachable address for push server");
                for host in &hosts {
                    let conn_res = connect_any(
                        &this.endpoint,
                        host,
                        |dial_ep, at| {
                            let tls = &this.tls;
                            let net_ref = &net;
                            let rev_ref = &revoked;
                            async move {
                                quic::connect_push(dial_ep, tls, at, peer.0, net_ref, rev_ref).await
                            }
                        },
                        quic::is_post_tls_refusal,
                    )
                    .await;
                    match conn_res {
                        Ok((conn, _)) => {
                            return crate::push::send_request(&conn, &req).await;
                        }
                        Err(e) => {
                            let refused = quic::is_post_tls_refusal(&e);
                            last_err = e;
                            if refused {
                                break;
                            }
                        }
                    }
                }
                Err(last_err)
            })
            .await
            .unwrap_or_else(|_| Err(anyhow!("push request timed out after {PUSH_RPC_TIMEOUT:?}")));
            let resp = match result {
                Ok(()) => Response::Ok,
                Err(e) => Response::Err(format!("{e:#}")),
            };
            let _ = reply.send(resp);
        });
    }
}

/// Start the enrollment listener on `listen`, taking connections while
/// `open` (see `spawn_enroll_listener`); each request goes to the loop as
/// `Event::Enroll`.
pub(in crate::daemon) fn listen_enroll<X: Send + 'static>(
    key: &NodeKey,
    listen: SocketAddr,
    open: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event<X>>,
) -> Result<()> {
    let ep = quic::enroll_endpoint(&tls::Identity::new(key)?, listen)?;
    spawn_enroll_listener(ep, open, tx);
    Ok(())
}

/// The enrollment listener: refuses connections unless an invitation is
/// usable, bounds concurrency and per-source attempts, and runs exactly
/// one exchange per connection (a 1 KiB request, a 5 s budget).
fn spawn_enroll_listener<X: Send + 'static>(
    ep: quinn::Endpoint,
    open: Arc<AtomicBool>,
    tx: mpsc::UnboundedSender<Event<X>>,
) {
    let limits = Limiter::new("enroll");
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            if !open.load(std::sync::atomic::Ordering::SeqCst) {
                inc.refuse();
                continue;
            }
            let Some(admission) = limits.admit(inc) else {
                continue;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                // One budget from the instant the slot was reserved, as on the
                // main port: the wait to be polled is not time to run in.
                let Admission {
                    inc,
                    permit,
                    started,
                } = admission;
                let _permit = permit;
                let until = started + quic::ENROLL_TIMEOUT;
                let _ = tokio::time::timeout_at(until, async move {
                    let conn = inc.await?;
                    let client_pub = quic::peer_public(&conn)?;
                    let (mut send, mut recv) = conn.accept_bi().await?;
                    let body = recv.read_to_end(crate::invite::MAX_REQUEST).await?;
                    let req = EnrollRequest::decode(&body)?;
                    let (rtx, rrx) = oneshot::channel();
                    tx.send(Event::Enroll {
                        client_pub,
                        req,
                        reply: rtx,
                    })
                    .map_err(|_| anyhow!("node stopped"))?;
                    let resp = rrx.await?;
                    send.write_all(&resp.encode()?).await?;
                    send.finish()?;
                    let _ = send.stopped().await;
                    conn.close(0u32.into(), b"done");
                    anyhow::Ok(())
                })
                .await;
            });
        }
    });
}

/// The source a connection's attempts count against: its IPv4 address, or
/// the /64 of its IPv6 address (one host usually holds a whole /64). An
/// IPv4-mapped IPv6 address counts as its IPv4 address, and a link-local
/// one as itself: every link-local peer shares fe80::/64, and it can only
/// come from the same link. Hosts behind one IPv4 NAT, or on one IPv6 LAN,
/// share a source.
fn source(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None if v6.is_unicast_link_local() => IpAddr::V6(v6),
            None => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !((1u128 << 64) - 1))),
        },
        v4 => v4,
    }
}

/// Hard upper bound on tracked source-rate entries in [`Limiter`].
const MAX_ATTEMPTS: usize = 4096;
/// Aggregate admission cap across all IPv6 link-local (`fe80::/10`) addresses
/// so distinct LAN peers keep per-address fairness while rotating link-local
/// addresses cannot bypass rate limiting or grow the map unboundedly.
const LINK_LOCAL_ADMIT_PER_MIN: f64 = 240.0;

struct LimiterState {
    attempts: std::collections::HashMap<IpAddr, (f64, Time)>,
    /// Least-recently-updated index for O(log N) eviction at [`MAX_ATTEMPTS`]
    /// so rotating IPv6 prefixes cannot lock out honest sources or trigger
    /// repeated O(N) scans.
    by_time: BTreeSet<(Time, IpAddr)>,
    link_local: (f64, Time),
    /// When [`Limiter::warn`] last wrote, and how many refusals since have
    /// been counted into the next line.
    warned: (Time, u32),
}

/// A listener's bounds on connections in their opening exchange
/// ([`ADMIT_CONCURRENCY`] at once, [`ADMIT_PER_MIN`] new ones per source
/// (see [`source`]) per minute, as a token bucket).
struct Limiter {
    /// Which listener this is, so a refusal line says what refused: the main
    /// port and the enrollment listener keep their own limits.
    label: &'static str,
    slots: Arc<Semaphore>,
    state: std::sync::Mutex<LimiterState>,
}

impl Limiter {
    fn new(label: &'static str) -> Arc<Self> {
        Arc::new(Self {
            label,
            slots: Arc::new(Semaphore::new(ADMIT_CONCURRENCY)),
            state: std::sync::Mutex::new(LimiterState {
                attempts: std::collections::HashMap::new(),
                by_time: BTreeSet::new(),
                link_local: (LINK_LOCAL_ADMIT_PER_MIN, 0),
                warned: (0, 0),
            }),
        })
    }

    /// Report one connection this limiter would not carry, at most one line a
    /// second. `warn!`'s level rather than `log!`'s because an operator needs it
    /// without restarting under `NODE_LOG`, and rate limited because an attacker
    /// can produce this condition sixty times a minute per source: the operator
    /// watching stderr to find the attack would otherwise read nothing but it.
    /// `what` says what happened to *this* peer, which matters because "no
    /// admission slot" and "past its rate" name peers that were turned away
    /// while the node was busy, not the peers that made it busy
    /// (docs/home-node-quickstart.md); the count is refusals of every kind, from
    /// every source, folded into the line it is printed with. Written after the
    /// lock is released, so whatever `warn!` does it does not hold up an
    /// admission or get written under a lock.
    fn warn(&self, what: &str, from: IpAddr) {
        let now = now_us();
        let line = {
            let mut st = self.state.lock().expect("attempts lock");
            st.warned.1 += 1;
            if st.warned.0 != 0 && now.saturating_sub(st.warned.0) < SEC {
                return;
            }
            let more = st.warned.1 - 1;
            st.warned = (now, 0);
            let more = if more == 0 {
                String::new()
            } else {
                format!(" ({more} refusals of all kinds since the last line)")
            };
            format!("{}: {what} {from}{more}", self.label)
        };
        warn!("{line}");
    }

    /// Evaluate and consume one admission token for `raw_ip` at `now`.
    fn allow_ip(&self, raw_ip: IpAddr, now: Time) -> bool {
        let ip = source(raw_ip);
        let is_link_local = matches!(raw_ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        let mut st = self.state.lock().expect("attempts lock");
        let LimiterState {
            attempts,
            by_time,
            link_local,
            warned: _,
        } = &mut *st;
        // Check aggregate link-local budget first without charging it yet so a
        // single noisy LAN peer cannot drain the shared bucket past its own
        // per-address limit, while rotating fe80:: addresses stop here before
        // polluting `attempts`.
        if is_link_local {
            let (tokens, last) = link_local;
            if *last == 0 {
                *last = now;
            }
            *tokens = (*tokens
                + (now.saturating_sub(*last)) as f64 / (60.0 * SEC as f64)
                    * LINK_LOCAL_ADMIT_PER_MIN)
                .min(LINK_LOCAL_ADMIT_PER_MIN);
            *last = now;
            if *tokens < 1.0 {
                return false;
            }
        }
        let allowed = if let Some((tokens, last)) = attempts.get_mut(&ip) {
            let old_last = *last;
            *tokens = (*tokens
                + (now.saturating_sub(old_last)) as f64 / (60.0 * SEC as f64) * ADMIT_PER_MIN)
                .min(ADMIT_PER_MIN);
            if old_last != now {
                by_time.remove(&(old_last, ip));
                *last = now;
                by_time.insert((now, ip));
            }
            if *tokens >= 1.0 {
                *tokens -= 1.0;
                true
            } else {
                false
            }
        } else {
            while attempts.len() >= MAX_ATTEMPTS {
                let Some((_, oldest)) = by_time.pop_first() else {
                    break;
                };
                attempts.remove(&oldest);
            }
            let remaining = (ADMIT_PER_MIN - 1.0).max(0.0);
            attempts.insert(ip, (remaining, now));
            by_time.insert((now, ip));
            true
        };
        if allowed && is_link_local {
            link_local.0 -= 1.0;
        }
        allowed
    }

    /// Let `inc` go on to its exchange, holding a slot until the permit is
    /// dropped; or refuse it (or ask it to prove its address) and return
    /// `None`. Spoofed sources can't pass address validation: only
    /// validated clients take a slot or spend an address's attempts.
    ///
    /// The slot is reserved at the instant this returns, and `started` marks
    /// that instant: every deadline in the exchange is measured from it, so
    /// time the connection spends waiting to be polled is time it does not get.
    fn admit(&self, inc: quinn::Incoming) -> Option<Admission> {
        if !inc.remote_address_validated() {
            let _ = inc.retry();
            return None;
        }
        let ip = inc.remote_address().ip();
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            self.warn("no admission slot", ip);
            inc.refuse();
            return None;
        };
        if !self.allow_ip(ip, now_us()) {
            self.warn("past its rate for new connections", ip);
            inc.refuse();
            return None;
        }
        Some(Admission {
            inc,
            permit,
            started: tokio::time::Instant::now(),
        })
    }
}

/// One reserved admission slot and the connection it was reserved for. See
/// [`Limiter::admit`].
struct Admission {
    inc: quinn::Incoming,
    permit: OwnedSemaphorePermit,
    started: tokio::time::Instant,
}

/// What to say about a credential exchange that failed. Nothing in time and
/// credentials that were received and refused are different facts for whoever
/// reads this, and one word for both sends them looking for a silent peer when
/// the chain was the problem.
fn cred_failure(e: &anyhow::Error) -> &'static str {
    if e.downcast_ref::<quic::CredTimeout>().is_some() {
        "sent no credentials"
    } else {
        "refused its credentials"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 socket dials only IPv4; an IPv6 one either family; both
    /// skip what isn't one host's port (spec/enroll.md §6, Names).
    #[test]
    fn a_refused_chain_is_not_reported_as_a_silent_peer() {
        let silent = anyhow::Error::new(quic::CredTimeout).context("no credentials within 5s");
        assert_eq!(cred_failure(&silent), "sent no credentials");
        let refused = anyhow!("a revoked key").context("the client's credentials");
        assert_eq!(cred_failure(&refused), "refused its credentials");
    }
    #[test]
    fn looked_up_addresses_usable_by_socket_family() {
        let first = |v6: bool, addrs: &[&str]| {
            addrs
                .iter()
                .map(|a| a.parse::<SocketAddr>().unwrap())
                .find(|a| super::usable(v6, *a))
        };
        let v4_only = ["203.0.113.5:7"];
        let v6_first = ["[2001:db8::1]:7", "203.0.113.5:7"];
        assert_eq!(
            first(true, &v4_only),
            Some("203.0.113.5:7".parse().unwrap())
        );
        assert_eq!(
            first(false, &v4_only),
            Some("203.0.113.5:7".parse().unwrap())
        );
        assert_eq!(
            first(true, &v6_first),
            Some("[2001:db8::1]:7".parse().unwrap())
        );
        assert_eq!(
            first(false, &v6_first),
            Some("203.0.113.5:7".parse().unwrap())
        );
        assert_eq!(first(false, &["[2001:db8::1]:7"]), None);
        assert_eq!(
            first(true, &["0.0.0.0:7", "[fe80::1]:7", "169.254.1.1:7"]),
            None
        );
    }

    #[test]
    fn ipv6_sources_count_by_their_64() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            source(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            ip("2001:db8:1:2::")
        );
        assert_eq!(source(ip("2001:db8:1:2::1")), source(ip("2001:db8:1:2::2")));
        assert_ne!(source(ip("2001:db8:1:2::1")), source(ip("2001:db8:1:3::1")));
        assert_eq!(source(ip("192.0.2.7")), ip("192.0.2.7"));
        assert_eq!(source(ip("::ffff:192.0.2.7")), ip("192.0.2.7"));
        assert_ne!(
            source(ip("fe80::1")),
            source(ip("fe80::2")),
            "link-local by address"
        );
    }

    #[cfg(feature = "blobs")]
    #[tokio::test]
    async fn blob_handover_observes_issuer_revocation_before_and_after_registration() -> Result<()>
    {
        use crate::blob::{BlobServer, BlobStore};
        use crate::crypto::KeySigner;
        use mesh_core::cred::{Credential, MAY_ADD, Network};

        // The listener rate limiter uses the daemon clock.
        let _ = crate::clock::start(None);
        let origin = Arc::new(NodeKey::generate());
        let admin = NodeKey::generate();
        let member = NodeKey::generate();
        let origin_net = Network {
            origination: origin.public(),
            chain: vec![],
        };
        let member_net = Network {
            origination: origin.public(),
            chain: vec![
                Credential::issue(&KeySigner(&admin), member.public(), 0, 1),
                Credential::issue(&KeySigner(&origin), admin.public(), MAY_ADD, 1),
            ],
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let dir = tempfile::tempdir()?;
        let blob_server = BlobServer::new(
            Arc::new(BlobStore::open(dir.path().join("blobs"), 64 * 1024)?),
            Arc::new(crate::daemon::DaemonBlobAuth(tx.clone())),
            0,
            Arc::new(|| 0),
        );
        let iface = QuicInterface {
            id: InterfaceId::new("lan")?,
            listen: "127.0.0.1:0".parse()?,
            cost: crate::config::QUIC_COST,
        };
        let tls = tls::Identity::new(&member)?;
        let client = quic::endpoint(&tls, iface.listen)?;
        let mut server = Quic::new(
            origin.clone(),
            &[iface],
            &[],
            Arc::new(std::sync::RwLock::new(Some(origin_net))),
            Default::default(),
            Some(Arc::new(blob_server)),
            false,
            tx,
        )?;
        let addr = server.ifaces[0].1.listener().local_addr()?;
        server.start(&[]);

        let mut connections = Vec::new();
        for revoke in [false, true] {
            let (conn, _) = quic::connect_blob(
                &client,
                &tls,
                addr,
                origin.node_id(),
                &member_net,
                &BTreeSet::new(),
            )
            .await?;
            // The credential exchange has finished. Keep the second event
            // queued until the event loop has processed the issuer's revocation.
            let event = tokio::time::timeout(quic::ADMIT_TIMEOUT, rx.recv()).await?;
            let Some(Event::Transport(NetEvent::Quic(QuicEvent::BlobAccepted(
                incoming,
                peer,
                admitted,
            )))) = event
            else {
                anyhow::bail!("expected an admitted blob connection");
            };
            if revoke {
                let issuer = NodeId(admin.node_id());
                server.revoked.write().unwrap().insert(issuer);
                server.close_revoked(issuer);
            }
            server.on_event(
                QuicEvent::BlobAccepted(incoming.clone(), peer, admitted),
                &|_| None,
            );
            assert_eq!(incoming.close_reason().is_some(), revoke);
            connections.push(conn);
        }
        for conn in connections {
            let closed = tokio::time::timeout(quic::ADMIT_TIMEOUT, conn.closed()).await?;
            assert!(
                matches!(closed, quinn::ConnectionError::ApplicationClosed(c)
                if c.error_code == quic::CLOSE_REVOKED.into())
            );
        }
        server.shutdown();
        Ok(())
    }

    /// A LoRa neighbor's link added at runtime takes a link number QUIC
    /// never sees; the QUIC neighbor added next, on the number after it,
    /// still comes up.
    #[tokio::test]
    async fn a_stream_link_added_after_a_radio_link_comes_up() {
        use super::super::{Net, Transport};
        let lan = InterfaceId::new("lan").unwrap();
        let lora = InterfaceId::new("lora").unwrap();
        let (tx, _rx) = mpsc::unbounded_channel();
        let key = Arc::new(NodeKey::generate());
        let ifaces = [QuicInterface {
            id: lan.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            cost: crate::config::QUIC_COST,
        }];
        let quic = Quic::new(
            key.clone(),
            &ifaces,
            &[],
            Default::default(),
            Default::default(),
            #[cfg(feature = "blobs")]
            None,
            false,
            tx.clone(),
        )
        .unwrap();
        let mut net = Net::new(quic, Vec::new(), key, false, tx);
        net.start(&[]).unwrap();
        net.add_link(
            0,
            &Link::radio(LinkId::new(lora, PeerId([1; 16])), "radio".into(), 1),
        );
        net.add_link(
            1,
            &Link::quic(LinkId::new(lan, PeerId([2; 16])), "phone".into()),
        );

        // A live connection for link 1 (its credentials are not this
        // test's concern).
        let (srv_key, cli_key) = (NodeKey::generate(), NodeKey::generate());
        let (srv_tls, cli_tls) = (
            tls::Identity::new(&srv_key).unwrap(),
            tls::Identity::new(&cli_key).unwrap(),
        );
        let srv = quic::enroll_endpoint(&srv_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let cli = quic::endpoint(&cli_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let accept = tokio::spawn({
            let srv = srv.clone();
            async move { srv.accept().await.unwrap().await.unwrap() }
        });
        let conn =
            quic::connect_enroll(&cli, &cli_tls, srv.local_addr().unwrap(), srv_key.public())
                .await
                .unwrap();
        let _server_side = accept.await.unwrap();
        let admitted = quic::Admitted {
            chain: Vec::new(),
            digest: [0; 4],
            may_add: false,
        };

        let changes = net.on_event(NetEvent::Quic(QuicEvent::Up(1, conn, admitted)), &|_| None);
        assert!(matches!(changes[..], [LinkChange::Up(1)]));
        assert!(net.is_up(1));
        net.shutdown();
    }

    /// A `[::]:0` interface pairs its IPv6 listener with a native IPv4 client
    /// socket so IPv4 dials arrive as native IPv4 (never IPv4-mapped IPv6)
    /// while IPv6 dials keep using the `[::]:0` socket. Specific IPv4 or
    /// non-unspecified IPv6 listeners create no companion socket.
    #[tokio::test]
    async fn unspecified_ipv6_listener_dials_each_family_natively() {
        let (srv_key, cli_key) = (NodeKey::generate(), NodeKey::generate());
        let (srv_tls, cli_tls) = (
            tls::Identity::new(&srv_key).unwrap(),
            tls::Identity::new(&cli_key).unwrap(),
        );

        let v4_listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let v4_eps = Endpoints::new(quic::endpoint(&cli_tls, v4_listen).unwrap(), v4_listen);
        assert!(v4_eps.v4_dial.is_none());
        assert!(!v4_eps.can_dial_v6().unwrap());
        v4_eps.close(0u32.into(), b"done");

        let v6_loopback: SocketAddr = "[::1]:0".parse().unwrap();
        let v6_only_eps =
            Endpoints::new(quic::endpoint(&cli_tls, v6_loopback).unwrap(), v6_loopback);
        assert!(v6_only_eps.v4_dial.is_none());
        assert!(v6_only_eps.can_dial_v6().unwrap());
        v6_only_eps.close(0u32.into(), b"done");

        let dual_listen: SocketAddr = "[::]:0".parse().unwrap();
        let eps = Endpoints::new(quic::endpoint(&cli_tls, dual_listen).unwrap(), dual_listen);
        assert!(eps.can_dial_v6().unwrap());
        let v4_port = eps
            .v4_dial
            .as_ref()
            .expect("companion IPv4 dial endpoint")
            .local_addr()
            .unwrap()
            .port();
        let v6_port = eps.listener().local_addr().unwrap().port();
        assert!(
            eps.dial("127.0.0.1:47321".parse().unwrap())
                .local_addr()
                .unwrap()
                .is_ipv4()
        );
        assert!(
            eps.dial("[::1]:47321".parse().unwrap())
                .local_addr()
                .unwrap()
                .is_ipv6()
        );

        // Dial an IPv4 listener: must arrive from the native IPv4 companion socket.
        let srv4 = quic::enroll_endpoint(&srv_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let accept4 = tokio::spawn({
            let srv = srv4.clone();
            async move { srv.accept().await.unwrap().await.unwrap() }
        });
        let cli4 = connect_any(
            &eps,
            &Host::Ip(srv4.local_addr().unwrap()),
            |ep, at| quic::connect_enroll(ep, &cli_tls, at, srv_key.public()),
            |_| false,
        )
        .await
        .unwrap();
        let peer4 = accept4.await.unwrap();
        assert!(peer4.remote_address().is_ipv4());
        assert_eq!(peer4.remote_address().port(), v4_port);
        cli4.close(0u32.into(), b"done");
        srv4.close(0u32.into(), b"done");

        // Dial an IPv6 listener: must arrive from the `[::]:0` socket.
        let srv6 = quic::enroll_endpoint(&srv_tls, "[::1]:0".parse().unwrap()).unwrap();
        let accept6 = tokio::spawn({
            let srv = srv6.clone();
            async move { srv.accept().await.unwrap().await.unwrap() }
        });
        let cli6 = connect_any(
            &eps,
            &Host::Ip(srv6.local_addr().unwrap()),
            |ep, at| quic::connect_enroll(ep, &cli_tls, at, srv_key.public()),
            |_| false,
        )
        .await
        .unwrap();
        let peer6 = accept6.await.unwrap();
        assert!(peer6.remote_address().is_ipv6());
        assert_eq!(peer6.remote_address().port(), v6_port);
        cli6.close(0u32.into(), b"done");
        srv6.close(0u32.into(), b"done");

        eps.close(0u32.into(), b"done");
    }

    /// Rebinding ephemeral endpoints (`[::]:0` + `0.0.0.0:0`) swaps in fresh OS
    /// UDP sockets that dial cleanly, throttles automatic idle rebinds, and
    /// never touches fixed-port listeners.
    #[tokio::test]
    async fn ephemeral_rebind_swaps_sockets_and_leaves_fixed_ports_alone() {
        let (srv_key, cli_key) = (NodeKey::generate(), NodeKey::generate());
        let (srv_tls, cli_tls) = (
            tls::Identity::new(&srv_key).unwrap(),
            tls::Identity::new(&cli_key).unwrap(),
        );

        let v6_any: SocketAddr = "[::]:0".parse().unwrap();
        let eps = Endpoints::new(quic::endpoint(&cli_tls, v6_any).unwrap(), v6_any);
        let old_v6 = eps.listen.local_addr().unwrap().port();
        let old_v4 = eps.v4_dial.as_ref().unwrap().local_addr().unwrap().port();

        // Automatic idle rebind skips when the interface has a live link.
        eps.has_live.store(true, Ordering::Relaxed);
        assert!(!eps.rebind_ephemeral(true), "skipped while a link is live");
        eps.has_live.store(false, Ordering::Relaxed);

        // First automatic idle rebind succeeds (for both sockets); immediate second is throttled.
        assert!(eps.rebind_ephemeral(true));
        let auto_v6 = eps.listen.local_addr().unwrap().port();
        let auto_v4 = eps.v4_dial.as_ref().unwrap().local_addr().unwrap().port();
        assert_ne!(old_v6, auto_v6);
        assert_ne!(old_v4, auto_v4);
        assert!(!eps.rebind_ephemeral(true), "throttled within cooldown");

        // Explicit network-change rebind bypasses cooldown.
        assert!(eps.rebind_ephemeral(false));
        let new_v6 = eps.listen.local_addr().unwrap().port();
        let new_v4 = eps.v4_dial.as_ref().unwrap().local_addr().unwrap().port();
        assert_ne!((old_v6, old_v4), (new_v6, new_v4));

        // Dials over the rebound IPv4 socket succeed and use the new port.
        let srv4 = quic::enroll_endpoint(&srv_tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let accept4 = tokio::spawn({
            let srv = srv4.clone();
            async move { srv.accept().await.unwrap().await.unwrap() }
        });
        let cli4 = connect_any(
            &eps,
            &Host::Ip(srv4.local_addr().unwrap()),
            |ep, at| quic::connect_enroll(ep, &cli_tls, at, srv_key.public()),
            |_| false,
        )
        .await
        .unwrap();
        let peer4 = accept4.await.unwrap();
        assert_eq!(peer4.remote_address().port(), new_v4);
        cli4.close(0u32.into(), b"done");
        srv4.close(0u32.into(), b"done");
        eps.close(0u32.into(), b"done");

        // A fixed-port listener is never rebound.
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fixed_addr = probe.local_addr().unwrap();
        drop(probe);
        let fixed = Endpoints::new(quic::endpoint(&cli_tls, fixed_addr).unwrap(), fixed_addr);
        assert!(!fixed.rebind_ephemeral(false));
        assert_eq!(fixed.listen.local_addr().unwrap(), fixed_addr);
        fixed.close(0u32.into(), b"done");
    }

    #[test]
    fn limiter_caps_attempts_map_and_bounds_link_local_rotation() {
        let lim = Limiter::new("test");
        let t0 = 1_000 * SEC;

        // 1. Rotating IPv6 /64 prefixes stays bounded at MAX_ATTEMPTS via LRU
        //    eviction without locking out new honest sources.
        for i in 0..(MAX_ATTEMPTS + 500) {
            let v6 = Ipv6Addr::new(0x2001, 0x0db8, (i >> 16) as u16, i as u16, 0, 0, 0, 1);
            assert!(
                lim.allow_ip(IpAddr::V6(v6), t0 + i as u64),
                "new source {i} must not be locked out by /64 rotation"
            );
        }
        {
            let st = lim.state.lock().unwrap();
            assert_eq!(st.attempts.len(), MAX_ATTEMPTS);
            assert_eq!(st.by_time.len(), MAX_ATTEMPTS);
        }

        // 2. One noisy LAN peer (`fe80::1`) hits its own per-address cap
        //    (`ADMIT_PER_MIN`) without draining the shared link-local bucket
        //    for an honest LAN peer (`fe80::2`).
        let lim_lan = Limiter::new("test");
        let noisy = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let honest = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2));
        for i in 0..(ADMIT_PER_MIN as usize) {
            assert!(
                lim_lan.allow_ip(noisy, t0),
                "noisy attempt {i} within per-addr cap"
            );
        }
        for _ in 0..200 {
            assert!(
                !lim_lan.allow_ip(noisy, t0),
                "noisy peer capped past ADMIT_PER_MIN"
            );
        }
        // Honest LAN peer must still get its full per-address burst.
        for i in 0..(ADMIT_PER_MIN as usize) {
            assert!(
                lim_lan.allow_ip(honest, t0),
                "honest LAN peer attempt {i} must not be starved by noisy LAN peer"
            );
        }

        // 3. Rotating distinct link-local `fe80::` addresses is bounded by
        //    LINK_LOCAL_ADMIT_PER_MIN and stops before inserting past the cap.
        let lim_ll = Limiter::new("test");
        let cap = LINK_LOCAL_ADMIT_PER_MIN as usize;
        for i in 1..=(cap + 5) {
            let ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i as u16));
            let allowed = lim_ll.allow_ip(ll, t0);
            if i <= cap {
                assert!(allowed, "link-local attempt {i} within shared cap");
            } else {
                assert!(
                    !allowed,
                    "link-local rotation past shared cap must be refused"
                );
            }
        }
        assert_eq!(lim_ll.state.lock().unwrap().attempts.len(), cap);

        // 4. Shared NAT IPv4 source allows a burst of ADMIT_PER_MIN (120)
        //    connections and refuses the 121st in the same instant.
        let lim_nat = Limiter::new("test");
        let nat_v4: IpAddr = "203.0.113.10".parse().unwrap();
        assert_eq!(ADMIT_PER_MIN, 120.0);
        for i in 0..120 {
            assert!(
                lim_nat.allow_ip(nat_v4, t0),
                "NAT attempt {i} within 120/min cap"
            );
        }
        assert!(
            !lim_nat.allow_ip(nat_v4, t0),
            "121st instant NAT attempt must be refused"
        );
    }
}
