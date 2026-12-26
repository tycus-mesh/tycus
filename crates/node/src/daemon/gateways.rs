//! Gateways (spec/enroll.md §6): a node that announces no address keeps up
//! to `gateways` of the nodes that do dialed, choosing the nearest by
//! route metric. Choosing an already-known peer sets `dial` on its stored
//! row; an unadmitted origin is dialed in memory first (`dialing_gateways`)
//! and gets a link and stored row only once its connection is admitted, so
//! origins that never admit leave nothing in memory or on disk.
//! Deselecting clears `dial`, keeping any row and what is owed to the
//! neighbor.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use anyhow::Result;
use mesh_core::{Host, NodeId, SEC, Time};

use super::links::Link;
use super::transport::Transport;
use super::{Daemon, now_us};
use crate::config::{LinkId, PeerId};
use crate::quic::DialFailure;
use crate::store::PeerRow;

/// Initial and maximum backoff (s) when a chosen gateway dial is
/// unreachable (spec/enroll.md §6, Deselecting).
pub(super) const GATEWAY_BACKOFF_MIN_S: u64 = 60;
pub(super) const GATEWAY_BACKOFF_MAX_S: u64 = 600;

/// Volatile state for an unadmitted gateway choice currently in flight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DialingGateway {
    pub(super) attempt: u64,
    pub(super) addr: Host,
}

/// Skip state for a gateway whose dial failed (spec/enroll.md §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct GatewaySkip {
    /// Do not choose this gateway again before this monotonic time.
    pub(super) until: Time,
    /// Consecutive `Unreachable` failures (0 for an explicit `Refused`
    /// full-period skip).
    pub(super) failures: u32,
    /// Announced address that failed; a new address clears an `Unreachable`
    /// skip immediately.
    pub(super) addr: Option<Host>,
}

/// How long to skip a gateway after a dial failure (`failures` is the
/// 1-based count of consecutive `Unreachable` failures; `period` is the
/// network's announce period *P* in us).
pub(super) fn gateway_skip_delay(failure: DialFailure, failures: u32, period: Time) -> Time {
    match failure {
        DialFailure::Refused => period,
        DialFailure::Unreachable => {
            let shift = failures.saturating_sub(1).min(10);
            let secs = GATEWAY_BACKOFF_MIN_S.saturating_mul(1u64 << shift);
            (secs.min(GATEWAY_BACKOFF_MAX_S) * SEC).min(period)
        }
    }
}

/// Whether this node would choose an announced gateway address
/// (spec/enroll.md §6, Choosing): a name, whose addresses are checked as
/// it is looked up ([`dialable_ip`]), or an IP address that passes.
pub(super) fn dialable(host: &Host) -> bool {
    match host {
        Host::Ip(a) => dialable_ip(*a),
        Host::Name { port, .. } => *port != 0,
    }
}

/// Whether this node would dial `addr`, announced or looked up for a
/// gateway: one host's port, so not unspecified, multicast, broadcast or
/// link-local (which names no host without an interface), and not port 0.
/// Private and loopback addresses are dialed: a gateway on the same LAN,
/// or the same host, is reached at one.
pub(super) fn dialable_ip(addr: SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    let bad = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    addr.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && !bad
}

impl<T: Transport> Daemon<T> {
    /// Whether this node dials gateways: it announces no address, and its
    /// configuration asks for some.
    fn dials_gateways(&self) -> bool {
        !self.engine.state.node.announces_addr() && self.cfg.gateways > 0
    }

    /// The gateways this node has a route to: (metric, origin, the address
    /// its announce carries), nearest first, ties to the lower node id.
    fn known_gateways(&self) -> Vec<(u32, NodeId, Host)> {
        let Some(t) = self.engine.state.node.route_table() else {
            return Vec::new();
        };
        let mut v: Vec<_> = t
            .view()
            .filter_map(|r| Some((r.metric, r.origin, r.announce?.addr.clone()?)))
            .collect();
        v.sort();
        v
    }

    /// The links to gateways this node chose.
    fn chosen(&self) -> Vec<usize> {
        (0..self.links.len())
            .filter(|&i| self.links[i].gateway)
            .collect()
    }

    fn primary_link_id(&self, peer: NodeId) -> LinkId {
        LinkId::new(self.cfg.primary().id.clone(), PeerId(peer.0))
    }

    /// Cancel an in-flight unadmitted gateway dial for `origin`, if any.
    pub(super) fn cancel_dialing_gateway(&mut self, origin: NodeId) {
        if self.dialing_gateways.remove(&origin).is_some() {
            log!("gateway {origin:?} deselected");
            let id = self.primary_link_id(origin);
            self.net.cancel_gateway(&id);
        }
    }

    /// Routes to `lost` went: a chosen gateway among them is deselected
    /// (not for a failure), and others are chosen in its place.
    pub(super) fn gateways_lost(&mut self, lost: &[NodeId]) -> Result<()> {
        for peer in lost {
            self.gateway_skip.remove(peer);
            self.cancel_dialing_gateway(*peer);
        }
        for i in self.chosen() {
            if lost.contains(&NodeId(self.links[i].peer())) {
                self.deselect(i)?;
            }
        }
        self.choose_gateways()
    }

    fn record_gateway_failure(&mut self, peer: NodeId, addr: Option<Host>, failure: DialFailure) {
        let p = (self.cfg.core.announce_s * SEC as f64) as Time;
        let now = now_us();
        let failures = match failure {
            DialFailure::Refused => 0,
            DialFailure::Unreachable => self
                .gateway_skip
                .get(&peer)
                .filter(|s| s.failures > 0 && s.addr == addr)
                .map_or(0, |s| s.failures)
                .saturating_add(1),
        };
        let delay = gateway_skip_delay(failure, failures, p);
        match failure {
            DialFailure::Refused => warn!(
                "gateway {peer:?}: its dial failed, so it is deselected and not chosen again for \
                 one announce period (refused; spec/enroll.md §6)"
            ),
            DialFailure::Unreachable => warn!(
                "gateway {peer:?}: its dial failed, so it is deselected and skipped for {}s \
                 (unreachable, attempt {failures}; spec/enroll.md §6)",
                delay / SEC
            ),
        }
        self.gateway_skip.insert(
            peer,
            GatewaySkip {
                until: now.saturating_add(delay),
                failures,
                addr,
            },
        );
    }

    /// This node's dial of `link` failed. A chosen gateway is deselected,
    /// and skipped for one announce period on an explicit refusal or with
    /// bounded exponential backoff when unreachable (spec/enroll.md §6).
    pub(super) fn gateway_failed(&mut self, link: usize, failure: DialFailure) -> Result<()> {
        if !self.links.get(link).is_some_and(|l| l.gateway) {
            return Ok(());
        }
        let peer = NodeId(self.links[link].peer());
        let addr = self.links[link].addr.clone();
        self.record_gateway_failure(peer, addr, failure);
        self.deselect(link)?;
        self.choose_gateways()
    }

    /// One-shot admission attempt `attempt` for unadmitted candidate gateway
    /// `origin` failed (spec/enroll.md §6).
    pub(super) fn candidate_gateway_failed(
        &mut self,
        attempt: u64,
        origin: NodeId,
        failure: DialFailure,
    ) -> Result<()> {
        let Some(dg) = self.dialing_gateways.get(&origin) else {
            return Ok(());
        };
        if dg.attempt != attempt {
            return Ok(());
        }
        let addr = Some(dg.addr.clone());
        self.dialing_gateways.remove(&origin);
        self.record_gateway_failure(origin, addr, failure);
        self.choose_gateways()
    }

    /// One-shot admission attempt `attempt` for unadmitted candidate gateway
    /// `origin` at `addr` succeeded: create its link now, dialed as a gateway
    /// if still chosen, or as an inbound-only peer if deselected while its
    /// dial was under way (spec/enroll.md §6, Stored).
    pub(super) fn on_gateway_admitted(
        &mut self,
        attempt: u64,
        origin: NodeId,
        addr: Host,
    ) -> Result<()> {
        let chosen = self
            .dialing_gateways
            .get(&origin)
            .is_some_and(|dg| dg.attempt == attempt);
        if chosen {
            self.dialing_gateways.remove(&origin);
            log!("gateway {origin:?} admitted at {addr}");
        } else {
            log!("gateway {origin:?} admitted after deselection; keeping inbound-only link");
        }
        let id = self.primary_link_id(origin);
        let name = format!("gateway-{}", crate::config::hex(&origin.0[..4]));
        let mut l = Link::quic(id, name);
        l.cost = self.cfg.primary().cost;
        if chosen {
            l.addr = Some(addr);
            l.dial = true;
            l.gateway = true;
        }
        let idx = self.links.len();
        self.add_link(idx, l)?;
        if self.net.is_up(idx) {
            self.on_link_up(idx)?;
        }
        self.choose_gateways()
    }

    /// Deselect chosen gateways whose announce no longer carries the
    /// address they are dialed at, or all of them if this node no longer
    /// dials gateways; then, while fewer than `gateways` count, choose the
    /// nearest of the others (spec/enroll.md §6, Choosing).
    pub(super) fn choose_gateways(&mut self) -> Result<()> {
        if self.quic_suspended {
            return Ok(());
        }
        let now = now_us();
        let p = (self.cfg.core.announce_s * SEC as f64) as Time;
        // Retain skip history for a period past expiry so consecutive
        // unreachable failures back off, then garbage-collect stale entries.
        self.gateway_skip
            .retain(|_, s| s.until.saturating_add(p) > now);
        let dials = self.dials_gateways();
        let dialing: Vec<(NodeId, Host)> = self
            .dialing_gateways
            .iter()
            .map(|(peer, dg)| (*peer, dg.addr.clone()))
            .collect();
        for (peer, dial_addr) in dialing {
            let current = self
                .engine
                .state
                .node
                .route_table()
                .and_then(|t| t.route(peer))
                .and_then(|r| r.announce)
                .and_then(|a| a.addr.as_ref());
            let moved = current != Some(&dial_addr);
            if moved && current.is_some() {
                self.gateway_skip.remove(&peer);
            }
            if !dials || moved {
                self.cancel_dialing_gateway(peer);
            }
        }
        for i in self.chosen() {
            let peer = NodeId(self.links[i].peer());
            let moved = self
                .engine
                .state
                .node
                .route_table()
                .and_then(|t| t.route(peer))
                // A direct neighbor is a route before its announce
                // arrives (after a restart, say): only an announce says
                // where it is.
                .and_then(|r| r.announce)
                .is_some_and(|a| a.addr != self.links[i].addr);
            if moved {
                self.gateway_skip.remove(&peer);
            }
            if !dials || moved {
                self.deselect(i)?;
            }
        }
        if !dials {
            return Ok(());
        }
        let known = self.known_gateways();
        let gateway: BTreeSet<NodeId> = known.iter().map(|(_, o, _)| *o).collect();
        // What counts: a chosen gateway, while it is dialed (candidate or
        // stored link), and any QUIC link that is up to a node announcing
        // an address.
        let mut counted: BTreeSet<NodeId> = self.dialing_gateways.keys().copied().collect();
        for (i, l) in self.links.iter().enumerate() {
            let peer = NodeId(l.peer());
            if l.gateway || (l.is_stream() && self.net.is_up(i) && gateway.contains(&peer)) {
                counted.insert(peer);
            }
        }
        for (_, origin, addr) in known {
            if counted.len() >= self.cfg.gateways {
                break;
            }
            // A gateway that moved to a new announced address clears an
            // unreachable skip immediately (spec/enroll.md §6).
            if self
                .gateway_skip
                .get(&origin)
                .is_some_and(|s| s.failures > 0 && s.addr.as_ref() != Some(&addr))
            {
                self.gateway_skip.remove(&origin);
            }
            let skipped = self
                .gateway_skip
                .get(&origin)
                .is_some_and(|s| s.until > now);
            if counted.contains(&origin) || skipped || !dialable(&addr) {
                continue;
            }
            // One this node already dials (a peer line, its inviter)
            // counts once it is up.
            let dialed = self
                .links
                .iter()
                .any(|l| l.is_stream() && l.dial && l.peer() == origin.0);
            if dialed {
                continue;
            }
            self.select(origin, addr)?;
            counted.insert(origin);
        }
        Ok(())
    }

    /// Choose `origin` as a gateway, dialed at `addr` over the primary
    /// interface: its stored row (an enrollee, or a node that dialed us)
    /// is updated, or a candidate attempt is started first and promotes to
    /// a link and stored row only once admitted ([`Daemon::on_gateway_admitted`]).
    fn select(&mut self, origin: NodeId, addr: Host) -> Result<()> {
        log!("gateway {origin:?} chosen, at {addr}");
        if let Some(i) = self.quic_link(origin.0) {
            let link = self.links[i].id().clone();
            let at = Some(addr.clone());
            self.engine
                .sync(move |s| s.step(|t| t.set_peer_dial(&link, true, at)))?;
            let l = &mut self.links[i];
            l.dial = true;
            l.gateway = true;
            l.addr = Some(addr);
            let l = l.clone();
            self.net.set_dial(i, &l);
            return Ok(());
        }
        self.next_gateway_attempt = self.next_gateway_attempt.wrapping_add(1);
        let attempt = self.next_gateway_attempt;
        let id = self.primary_link_id(origin);
        self.dialing_gateways.insert(
            origin,
            DialingGateway {
                attempt,
                addr: addr.clone(),
            },
        );
        self.net.dial_gateway(attempt, id, addr);
        Ok(())
    }

    /// QUIC link `i` came up, admitted: before anything can be owed to
    /// the neighbor, it has a row (unless a peer line configures it). A chosen gateway's is stored or set to
    /// dial, so it is dialed again after a restart; any other link without
    /// one (a gateway deselected while its dial was under way) gets an
    /// inbound one, not dialed, as `on_inbound` stores.
    pub(super) fn store_link_row(&mut self, i: usize) -> Result<()> {
        let l = &self.links[i];
        // A peer line's link needs no row: the line is its record, and
        // removing it while work is owed must still refuse to start.
        if !l.is_stream() || self.cfg.peers.iter().any(|p| p.link() == *l.id()) {
            return Ok(());
        }
        let row = PeerRow {
            link: l.id().clone(),
            name: l.name.clone(),
            addr: if l.gateway { l.addr.clone() } else { None },
            dial: l.gateway,
            inviter: false,
        };
        // Committed in order, ahead of any step that owes it work.
        self.write_rows(Box::new(move |t| t.put_link_peer(&row)))
    }

    /// The host network changed or a mobile app resumed from suspension:
    /// rebind ephemeral QUIC sockets (`port == 0`), clear `Unreachable`
    /// gateway backoffs (keeping explicit `Refused` full-period skips),
    /// re-evaluate gateways immediately, and pull from mailboxes when any
    /// dialed link is up so missed messages arrive even if the connection did
    /// not drop (spec/mailbox.md §6).
    pub(super) fn on_network_changed(&mut self) -> Result<()> {
        if self.quic_suspended {
            return Ok(());
        }
        log!("network changed: rebinding ephemeral QUIC sockets and retrying gateways");
        self.net.rebind_quic();
        #[cfg(feature = "blobs")]
        self.blobs.on_network_changed();
        let inflight: Vec<NodeId> = self.dialing_gateways.keys().copied().collect();
        for origin in inflight {
            self.cancel_dialing_gateway(origin);
        }
        self.gateway_skip.retain(|_, s| s.failures == 0);
        self.choose_gateways()?;
        if self
            .links
            .iter()
            .enumerate()
            .any(|(i, l)| l.dial && self.net.is_up(i))
        {
            self.pull_all()?;
        }
        Ok(())
    }

    /// Suspend or resume QUIC links and dialers cleanly without modifying
    /// persisted peer rows or affecting LoRa radios. Resuming rebinds
    /// ephemeral UDP sockets and clears `Unreachable` gateway backoffs before
    /// restarting dialers so callers do not need a follow-up `network_changed`.
    pub(super) fn on_set_quic_suspended(&mut self, suspended: bool) -> Result<()> {
        if self.quic_suspended == suspended {
            return Ok(());
        }
        self.quic_suspended = suspended;
        if suspended {
            log!("quic suspended: closing QUIC links and pausing dialers");
            let inflight: Vec<NodeId> = self.dialing_gateways.keys().copied().collect();
            for origin in inflight {
                self.cancel_dialing_gateway(origin);
            }
            self.net.suspend_quic();
            #[cfg(feature = "blobs")]
            self.blobs.on_network_changed();
            Ok(())
        } else {
            log!("quic resumed: rebinding ephemeral QUIC sockets and restarting dialers");
            self.net.rebind_quic();
            #[cfg(feature = "blobs")]
            self.blobs.on_network_changed();
            self.gateway_skip.retain(|_, s| s.failures == 0);
            self.net.resume_quic(&self.links);
            self.choose_gateways()
        }
    }

    /// Stop dialing the gateway on link `i`. Its row stays, not dialed,
    /// and what is owed to it stays owed.
    fn deselect(&mut self, i: usize) -> Result<()> {
        log!("gateway {:?} deselected", NodeId(self.links[i].peer()));
        let link = self.links[i].id().clone();
        let addr = self.links[i].addr.clone();
        self.engine
            .sync(move |s| s.step(|t| t.set_peer_dial(&link, false, addr)))?;
        let l = &mut self.links[i];
        l.dial = false;
        l.gateway = false;
        let l = l.clone();
        self.net.set_dial(i, &l);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use mesh_core::SEC;

    use super::{dialable, dialable_ip, gateway_skip_delay};
    use crate::quic::DialFailure;

    #[test]
    fn only_one_hosts_port_is_dialed() {
        let ok = |s: &str| dialable_ip(s.parse().unwrap()) && dialable(&s.parse().unwrap());
        for a in [
            "203.0.113.5:4433",
            "192.168.1.10:4433",
            "10.0.0.1:4433",
            "127.0.0.1:4433",
            "[2001:db8::1]:4433",
            "[fd00::1]:4433",
            "[::1]:4433",
        ] {
            assert!(ok(a), "{a} refused");
        }
        for a in [
            "203.0.113.5:0",
            "0.0.0.0:4433",
            "255.255.255.255:4433",
            "224.0.0.1:4433",
            "169.254.1.1:4433",
            "[::]:4433",
            "[ff02::1]:4433",
            "[fe80::1]:4433",
            "[::ffff:169.254.1.1]:4433",
            "[::ffff:0.0.0.0]:4433",
        ] {
            assert!(!ok(a), "{a} dialed");
        }
        // A name is chosen; its addresses are checked once looked up.
        assert!(dialable(&"gw.example.com:4433".parse().unwrap()));
    }

    #[test]
    fn gateway_skip_delay_backs_off_unreachable_and_keeps_period_for_refused() {
        let p = 9000 * SEC;
        assert_eq!(gateway_skip_delay(DialFailure::Refused, 0, p), p);
        assert_eq!(gateway_skip_delay(DialFailure::Refused, 1, p), p);

        assert_eq!(gateway_skip_delay(DialFailure::Unreachable, 1, p), 60 * SEC);
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 2, p),
            120 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 3, p),
            240 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 4, p),
            480 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 5, p),
            600 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 20, p),
            600 * SEC
        );

        // Short announce periods cap unreachable backoff at P.
        let short_p = 120 * SEC;
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 1, short_p),
            60 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 2, short_p),
            120 * SEC
        );
        assert_eq!(
            gateway_skip_delay(DialFailure::Unreachable, 3, short_p),
            120 * SEC
        );
    }
}
