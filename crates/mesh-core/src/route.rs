//! The route table (spec/net.md, Routing): routes made only of signed
//! announces, distance vector with Babel's feasibility condition (RFC 8966
//! §3.5), so next hops never form a loop while routes change.
//!
//! A pure data structure. The driver (the node) checks an announce first
//! (signature unless [`RouteTable::known`], lifetime, payload and size),
//! then hands it to [`RouteTable::take`]. Every call that can change a
//! selection returns what the node must do as [`RouteChange`]s: pass an
//! announce on, withdraw or re-advertise a route, or act on a next hop
//! that changed. The table sends nothing and reads no clock: `now` is the
//! node's monotonic clock, the one local expiries are on.
//!
//! The node's own announce is not in the table: the node keeps it, and an
//! announce from this node itself is ignored.

use std::collections::{BTreeMap, VecDeque};

use anyhow::Result;

use crate::config::{Config, MAX_ROUTES, SEC, SEQNO_LIFETIME_S, Time, us};
use crate::ids::{MsgId, NodeId};
use crate::msg::{Announce, NetMessage, WITHDRAWN};

/// Shortest gap (s) between two messages this node passes on for one
/// origin (spec/net.md, Routing, Taking an announce, step 3).
pub const PASS_GAP_S: u32 = 60;

/// Maximum first-contact seqno requests sent for a target with no route-table
/// entry within one announce period (spec/net.md, Routing, Seqno requests).
pub const FIRST_CONTACT_MAX: u8 = 3;

/// Retry gaps (s) before the 2nd and 3rd first-contact seqno requests for a
/// target with no route-table entry (spec/net.md, Routing, Seqno requests).
pub const FIRST_CONTACT_GAPS_S: [u64; 2] = [120, 240];

/// What the node must do after a change to the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteChange {
    /// The next hop toward `origin` changed; `None` when the route is lost.
    NextHop {
        origin: NodeId,
        next_hop: Option<NodeId>,
    },
    /// Send an announce (spec/net.md, Routing, Carriage).
    Send(Box<AnnounceOut>),
}

/// Why an announce is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A new message for the selected route's sequence number, passed on
    /// once (Taking an announce, step 3).
    PassOn,
    /// The route was lost: the stored announce with metric
    /// [`WITHDRAWN`] (Withdrawal).
    Withdraw,
    /// A route selected again after a withdrawal: the stored announce
    /// with this node's metric (Withdrawal).
    Regain,
    /// To a neighbor whose stream link just came up
    /// ([`RouteTable::link_up`]), and to that neighbor only.
    LinkUp,
}

/// An announce to send: broadcast once on each datagram interface that
/// has a bound neighbor, and a hop request to each stream neighbor except
/// `except` (split horizon), where it replaces any unsent announce from
/// the same origin. Exception: a [`Why::LinkUp`] announce goes only to the
/// neighbor [`RouteTable::link_up`] named, as a hop request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnounceOut {
    pub origin: NodeId,
    /// Ready to send: `hops` already incremented and this node's metric
    /// written. The node stamps its age from `expires` when it leaves.
    pub msg: NetMessage,
    /// The message's local expiry: past it, it isn't sent.
    pub expires: Time,
    /// The neighbor the route is selected through, which gets no copy over
    /// a stream link.
    pub except: Option<NodeId>,
    pub why: Why,
}

/// A selected route, as [`RouteTable::view`] shows it.
#[derive(Clone, Copy, Debug)]
pub struct Route<'a> {
    pub origin: NodeId,
    pub next_hop: NodeId,
    /// The metric through the next hop: its advertised metric plus its cost.
    pub metric: u32,
    pub seq: u64,
    /// The stored announce, if one arrived (a neighbor is a route to
    /// itself without one).
    pub announce: Option<&'a Announce>,
}

/// A seqno request to send ([`RouteTable::seqno_request`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqnoAsk {
    /// The wanted sequence number.
    pub seq: u64,
    /// Every neighbor holding an offer for the target.
    pub to: Vec<NodeId>,
}

#[derive(Clone, Debug)]
struct Stored {
    msg: NetMessage,
    announce: Announce,
    expires: Time,
}

/// The last announce for an origin from one neighbor.
#[derive(Clone, Copy, Debug)]
struct Offer {
    id: MsgId,
    seq: u64,
    /// [`WITHDRAWN`] for a withdrawal.
    metric: u32,
    expires: Time,
}

#[derive(Clone, Copy, Debug)]
struct Fd {
    seq: u64,
    metric: u32,
    /// When it lapses: the local expiry plus the slack of the last announce
    /// this node sent for the origin.
    lapses: Time,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Selected {
    via: NodeId,
    seq: u64,
    /// Through `via`: advertised plus cost.
    metric: u32,
}

impl Entry {
    /// The sequence number a seqno request for this origin wants
    /// (spec/net.md, Routing, Seqno requests, What).
    fn wanted_seq(&self) -> u64 {
        match self.fd {
            Some(fd) => fd.seq,
            None => self
                .offers
                .values()
                .map(|f| f.seq)
                .chain(self.stored.as_ref().map(|s| s.announce.seq))
                .max()
                .unwrap_or(0),
        }
        .saturating_add(1)
    }
}

#[derive(Clone, Debug, Default)]
struct Entry {
    stored: Option<Stored>,
    offers: BTreeMap<NodeId, Offer>,
    fd: Option<Fd>,
    selected: Option<Selected>,
    /// The last message this node passed on for this origin, and when.
    last_pass: Option<(MsgId, Time)>,
    /// This node has advertised the route since it last withdrew it.
    advertised: bool,
    /// This node withdrew the route and hasn't advertised it since.
    withdrawn: bool,
}

/// One node's route table (spec/net.md, Routing, Table). Volatile.
#[derive(Clone, Debug)]
pub struct RouteTable {
    me: NodeId,
    slack: Time,
    period: Time,
    seqno_per_period: usize,
    /// Neighbors with a link up, and the cost this node gives each.
    neighbors: BTreeMap<NodeId, u32>,
    entries: BTreeMap<NodeId, Entry>,
    /// Announces from new origins ignored because the table was full.
    overflow: u64,
    /// When this node last sent a seqno request, per target.
    asked: BTreeMap<NodeId, Time>,
    /// Per-target first-contact ask burst within the current period:
    /// `(target, first_ask_time, last_ask_time, count)`. Bounded by
    /// `seqno_per_period`, so a flat `Vec` avoids a new `BTreeMap`
    /// monomorphization in size-constrained router builds.
    first_asked: Vec<(NodeId, Time, Time, u8)>,
    /// When it sent its requests of the last period, oldest first.
    asks: VecDeque<Time>,
}

impl RouteTable {
    /// The table of node `me`, with `config`'s announce period, dedup
    /// slack and seqno request limit.
    pub fn new(me: NodeId, config: &Config) -> Self {
        Self {
            me,
            slack: us(config.expiry_slack_s * 1000.0),
            period: us(config.announce_s * 1000.0),
            seqno_per_period: config.seqno_per_period,
            neighbors: BTreeMap::new(),
            entries: BTreeMap::new(),
            overflow: 0,
            asked: BTreeMap::new(),
            first_asked: Vec::new(),
            asks: VecDeque::new(),
        }
    }

    /// An announce identical to the stored one for its origin in every
    /// signed field and in its signature: its signature needs no second
    /// check (spec/net.md, Routing, Table).
    pub fn known(&self, m: &NetMessage) -> bool {
        self.entries
            .get(&m.src)
            .and_then(|e| e.stored.as_ref())
            .is_some_and(|s| s.msg.auth == m.auth && s.msg.source_fields() == m.source_fields())
    }

    /// Take announce `m` from neighbor `from` (spec/net.md, Routing,
    /// Taking an announce). The node has checked it: signature (or
    /// [`RouteTable::known`]), lifetime, not expired, payload and size.
    /// Fails only on a payload that doesn't decode.
    pub fn take(&mut self, from: NodeId, m: &NetMessage, now: Time) -> Result<Vec<RouteChange>> {
        let announce = Announce::decode(&m.payload)?;
        let origin = m.src;
        let mut out = Vec::new();
        if origin == self.me {
            return Ok(out);
        }
        if !self.entries.contains_key(&origin) && !self.neighbors.contains_key(&origin) {
            let beyond = self
                .entries
                .keys()
                .filter(|o| !self.neighbors.contains_key(o))
                .count();
            if beyond >= MAX_ROUTES {
                self.overflow += 1;
                return Ok(out);
            }
        }
        let expires = m.expires_at(now);
        let slack = self.slack;
        let e = self.entries.entry(origin).or_default();
        // Step 1: the offer, feasible or not.
        e.offers.insert(
            from,
            Offer {
                id: m.id,
                seq: announce.seq,
                metric: announce.metric,
                expires,
            },
        );
        // Step 2: the stored announce, newest by sequence number, then by
        // later local expiry.
        let newer = e.stored.as_ref().is_none_or(|s| {
            announce.seq > s.announce.seq || (announce.seq == s.announce.seq && expires > s.expires)
        });
        if newer {
            e.stored = Some(Stored {
                msg: m.clone(),
                announce: announce.clone(),
                expires,
            });
        }
        // Step 3 (below) passes on only the stored announce, which only
        // moves forward, and not the last one passed on again: each message
        // at most once. And at most one a minute per origin.
        let stored_now = e.stored.as_ref().is_some_and(|s| s.msg.id == m.id);
        let gap = Time::from(PASS_GAP_S) * SEC;
        let eligible = stored_now
            && e.last_pass
                .is_none_or(|(id, t)| id != m.id && t.saturating_add(gap) <= now);
        let old = e.selected;
        self.select(origin, now);
        let e = self.entries.get_mut(&origin).expect("entry");
        let passed = match e.selected {
            Some(sel) if eligible && sel.seq == announce.seq => {
                let sent = out_msg(m, sel.metric);
                if let Some(msg) = sent {
                    e.last_pass = Some((m.id, now));
                    e.advertised = true;
                    e.withdrawn = false;
                    if let Some(fd) = &mut e.fd {
                        fd.lapses = fd.lapses.max(expires + slack);
                    }
                    out.push(RouteChange::Send(Box::new(AnnounceOut {
                        origin,
                        msg,
                        expires,
                        except: Some(sel.via),
                        why: Why::PassOn,
                    })));
                }
                true
            }
            _ => false,
        };
        self.settle(origin, old, now, !passed, &mut out);
        Ok(out)
    }

    /// Retract neighbor `from`'s existing route offer for `origin` up to
    /// sequence number `seq` (from a compact [`crate::msg::Kind::Withdraw`]
    /// batch). Never creates a new entry and never raises `Offer::seq`
    /// beyond the origin-signed sequence number `from` previously presented.
    pub fn take_withdrawal(
        &mut self,
        from: NodeId,
        origin: NodeId,
        seq: u64,
        now: Time,
    ) -> Vec<RouteChange> {
        let mut out = Vec::new();
        if origin == self.me {
            return out;
        }
        let Some(e) = self.entries.get_mut(&origin) else {
            return out;
        };
        let Some(f) = e.offers.get_mut(&from) else {
            return out;
        };
        if f.expires <= now || f.seq > seq || f.metric == WITHDRAWN {
            return out;
        }
        f.metric = WITHDRAWN;
        let old = e.selected;
        self.select(origin, now);
        self.settle(origin, old, now, true, &mut out);
        out
    }

    /// Whether neighbor `peer` on a link of cost `link_cost` still benefits
    /// from hearing our pass-on of `(origin, msg_id, seq, metric)`: false if
    /// `peer` is the origin itself or already sent an unexpired non-withdrawn
    /// offer for this exact announce message (`f.id == msg_id`) or a newer
    /// sequence number (`f.seq > seq`) at a metric no worse than going
    /// through us (`f.metric <= metric + link_cost`). Checking `msg_id` ensures
    /// periodic refreshes and seqno-request answers at the same `seq` are
    /// never suppressed by stale offers from an earlier announce.
    #[allow(clippy::too_many_arguments)]
    pub fn neighbor_needs_announce(
        &self,
        origin: NodeId,
        msg_id: MsgId,
        seq: u64,
        metric: u32,
        peer: NodeId,
        link_cost: u32,
        now: Time,
    ) -> bool {
        if peer == origin {
            return false;
        }
        let Some(f) = self.entries.get(&origin).and_then(|e| e.offers.get(&peer)) else {
            return true;
        };
        if f.expires <= now || f.metric == WITHDRAWN {
            return true;
        }
        let same_or_newer = f.seq > seq || (f.seq == seq && f.id == msg_id);
        if !same_or_newer {
            return true;
        }
        let through_us = metric.saturating_add(link_cost);
        through_us < f.metric
    }

    /// A pass-on of `origin`'s announce with sequence number `seq`, held on
    /// a datagram interface, is due (spec/net.md, Routing, Carriage): the
    /// stored announce with the metric of the route selected now, if a
    /// route is selected with that sequence number and the stored announce
    /// carries it and hasn't expired. So a cheaper copy taken during the
    /// hold is the one passed on, and a route lost during it sends nothing.
    /// The message already counted as passed on when the hold started
    /// ([`RouteTable::take`]).
    pub fn held(&mut self, origin: NodeId, seq: u64, now: Time) -> Option<AnnounceOut> {
        let slack = self.slack;
        let e = self.entries.get_mut(&origin)?;
        let (sel, s) = (e.selected?, e.stored.as_ref()?);
        if sel.seq != seq || s.announce.seq != seq || s.expires <= now {
            return None;
        }
        let msg = out_msg(&s.msg, sel.metric)?;
        let expires = s.expires;
        if let Some(fd) = &mut e.fd {
            fd.lapses = fd.lapses.max(expires + slack);
        }
        Some(AnnounceOut {
            origin,
            msg,
            expires,
            except: Some(sel.via),
            why: Why::PassOn,
        })
    }

    /// Neighbor `id`'s link came up with `cost` (at least 1), its cost
    /// changed, or (`None`) no link to it is up any more. Its offers stay:
    /// [`RouteTable::drop_neighbor_offers`] drops them.
    pub fn neighbor(&mut self, id: NodeId, cost: Option<u32>, now: Time) -> Vec<RouteChange> {
        if id == self.me {
            return Vec::new();
        }
        match cost {
            Some(c) => {
                self.neighbors.insert(id, c.max(1));
                self.entries.entry(id).or_default();
            }
            None => {
                self.neighbors.remove(&id);
            }
        }
        let affected: Vec<NodeId> = self
            .entries
            .iter()
            .filter(|(o, e)| **o == id || e.offers.contains_key(&id))
            .map(|(o, _)| *o)
            .collect();
        self.reselect(&affected, now)
    }

    /// Drop every offer from neighbor `id`: it restarted, so it has no
    /// table, and its old offers would let the two select each other
    /// (spec/net.md, Routing, A restarted neighbor).
    pub fn drop_neighbor_offers(&mut self, id: NodeId, now: Time) -> Vec<RouteChange> {
        let mut affected = Vec::new();
        for (o, e) in &mut self.entries {
            if e.offers.remove(&id).is_some() {
                affected.push(*o);
            }
        }
        self.reselect(&affected, now)
    }

    /// Node `id` was revoked from the network: drop its entry and every
    /// offer from it, and select again (spec/net.md, Routing, Revocation).
    pub fn drop_node(&mut self, id: NodeId, now: Time) -> Vec<RouteChange> {
        let mut out = Vec::new();
        self.neighbors.remove(&id);
        self.asked.remove(&id);
        self.first_asked.retain(|(t, _, _, _)| *t != id);
        if let Some(e) = self.entries.remove(&id)
            && e.selected.is_some()
        {
            out.push(RouteChange::NextHop {
                origin: id,
                next_hop: None,
            });
        }
        out.extend(self.drop_neighbor_offers(id, now));
        out
    }

    /// Expire what is due at `now` (spec/net.md, Routing, Expiry): offers
    /// at their announce's local expiry, a feasibility distance when it
    /// lapses, and an origin's entry once nothing of it remains.
    pub fn sweep(&mut self, now: Time) -> Vec<RouteChange> {
        let mut affected = Vec::new();
        for (o, e) in &mut self.entries {
            let n = e.offers.len();
            e.offers.retain(|_, f| f.expires > now);
            let lapsed = e.fd.is_some_and(|fd| fd.lapses <= now);
            if lapsed {
                e.fd = None;
            }
            if lapsed || e.offers.len() != n {
                affected.push(*o);
            }
        }
        let out = self.reselect(&affected, now);
        let neighbors = &self.neighbors;
        self.entries.retain(|o, e| {
            neighbors.contains_key(o)
                || e.selected.is_some()
                || !e.offers.is_empty()
                || e.fd.is_some()
                || e.stored.as_ref().is_some_and(|s| s.expires > now)
        });
        let horizon = now.saturating_sub(self.period);
        while self.asks.front().is_some_and(|t| *t <= horizon) {
            self.asks.pop_front();
        }
        let period = self.period;
        self.asked.retain(|_, t| t.saturating_add(period) > now);
        self.first_asked
            .retain(|(_, first, _, _)| first.saturating_add(period) > now);
        out
    }

    /// When [`RouteTable::sweep`] next has a route to change: the first
    /// offer to expire or feasibility distance to lapse. (Entries
    /// go at whichever sweep comes after theirs.)
    pub fn next_expiry(&self) -> Option<Time> {
        self.entries
            .values()
            .flat_map(|e| {
                e.offers
                    .values()
                    .map(|f| f.expires)
                    .chain(e.fd.map(|fd| fd.lapses))
            })
            .min()
    }

    /// What to send a neighbor whose stream link just came up, besides
    /// this node's own announce (spec/net.md, Routing, Link-up): the stored
    /// announce of every origin with a selected route that isn't through
    /// `neighbor`, with this node's metric, while its sequence number is
    /// the route's and it hasn't expired.
    pub fn link_up(&mut self, neighbor: NodeId, now: Time) -> Vec<AnnounceOut> {
        let slack = self.slack;
        let mut out = Vec::new();
        for (o, e) in &mut self.entries {
            let (Some(sel), Some(s)) = (e.selected, &e.stored) else {
                continue;
            };
            if sel.via == neighbor || s.announce.seq != sel.seq || s.expires <= now {
                continue;
            }
            let Some(msg) = out_msg(&s.msg, sel.metric) else {
                continue;
            };
            e.advertised = true;
            e.withdrawn = false;
            if let Some(fd) = &mut e.fd {
                fd.lapses = fd.lapses.max(s.expires + slack);
            }
            out.push(AnnounceOut {
                origin: *o,
                msg,
                expires: s.expires,
                except: None,
                why: Why::LinkUp,
            });
        }
        out
    }

    /// The next hop toward `origin`, if a route is selected.
    pub fn next_hop(&self, origin: NodeId) -> Option<NodeId> {
        self.entries.get(&origin)?.selected.map(|s| s.via)
    }

    /// The selected route to `origin`.
    pub fn route(&self, origin: NodeId) -> Option<Route<'_>> {
        let e = self.entries.get(&origin)?;
        let s = e.selected?;
        Some(Route {
            origin,
            next_hop: s.via,
            metric: s.metric,
            seq: s.seq,
            announce: e.stored.as_ref().map(|s| &s.announce),
        })
    }

    /// Every selected route, by origin.
    pub fn view(&self) -> impl Iterator<Item = Route<'_>> {
        self.entries.keys().filter_map(|o| self.route(*o))
    }

    /// The origin with a selected route whose stored announce offers
    /// `service`, at the lowest metric, ties to the lower node id
    /// (spec/app.md, `Resolve`). This node's own services are the node's
    /// to check first.
    pub fn resolve(&self, service: &str) -> Option<NodeId> {
        self.view()
            .filter(|r| {
                r.announce
                    .is_some_and(|a| a.services.iter().any(|s| s == service))
            })
            .min_by_key(|r| (r.metric, r.origin))
            .map(|r| r.origin)
    }

    /// Announces from new origins ignored because the table was full.
    pub fn overflow(&self) -> u64 {
        self.overflow
    }

    /// A seqno request for `target`, if this node may send one at `now`
    /// (spec/net.md, Routing, Seqno requests): it holds an entry for the
    /// target but no route, has a link up to some neighbor, sent none for
    /// the target within [`SEQNO_LIFETIME_S`], and fewer than the
    /// configured number within the last period. Whether the node needs
    /// the route is the node's to decide first. Taking the request records
    /// it. It goes to the neighbors with a link up that hold a usable offer for
    /// the target, or to every neighbor with a link up if none does.
    pub fn seqno_request(&mut self, target: NodeId, now: Time) -> Option<SeqnoAsk> {
        let e = self.entries.get(&target)?;
        if target == self.me || e.selected.is_some() {
            return None;
        }
        let to = self.ask_whom(e, None);
        if to.is_empty() {
            return None;
        }
        let gap = Time::from(SEQNO_LIFETIME_S) * SEC;
        if self.held_back(target, now, gap) || !self.room_to_ask(now) {
            return None;
        }
        let seq = e.wanted_seq();
        self.asked.insert(target, now);
        self.asks.push_back(now);
        Some(SeqnoAsk { seq, to })
    }

    /// A seqno request for `target`, which the table holds no entry for,
    /// after a send to it was refused for no route (spec/net.md, Routing,
    /// Seqno requests, When / Limits): to every neighbor with a link up,
    /// wanting number 1, up to [`FIRST_CONTACT_MAX`] times per target per
    /// period (initial, then spaced by [`FIRST_CONTACT_GAPS_S`], each capped
    /// at `period`) and within the per-period count. Taking it records it.
    pub fn first_contact_request(&mut self, target: NodeId, now: Time) -> Option<SeqnoAsk> {
        if target == self.me || self.entries.contains_key(&target) || self.neighbors.is_empty() {
            return None;
        }
        let min_gap = Time::from(SEQNO_LIFETIME_S) * SEC;
        if self.held_back(target, now, min_gap) {
            return None;
        }
        let idx = self
            .first_asked
            .iter()
            .position(|(t, _, _, _)| *t == target);
        let prev = idx.and_then(|i| {
            let (_, first, last, count) = self.first_asked[i];
            (first.saturating_add(self.period) > now).then_some((first, last, count))
        });
        let (first, count) = match prev {
            None => (now, 1),
            Some((first, last, count)) => {
                if count >= FIRST_CONTACT_MAX {
                    return None;
                }
                let gap = (FIRST_CONTACT_GAPS_S[usize::from(count - 1)] * SEC).min(self.period);
                if last.saturating_add(gap) > now {
                    return None;
                }
                (first, count + 1)
            }
        };
        if !self.room_to_ask(now) {
            return None;
        }
        match idx {
            Some(i) => self.first_asked[i] = (target, first, now, count),
            None => self.first_asked.push((target, first, now, count)),
        }
        self.asked.insert(target, now);
        self.asks.push_back(now);
        Some(SeqnoAsk {
            seq: 1,
            to: self.neighbors.keys().copied().collect(),
        })
    }

    /// Whether the last request for `target` was sent within `gap`.
    fn held_back(&self, target: NodeId, now: Time, gap: Time) -> bool {
        self.asked
            .get(&target)
            .is_some_and(|t| t.saturating_add(gap) > now)
    }

    /// A seqno request for candidate root `target`, which this node has
    /// no route to, to `neighbor`, whose link just came up (spec/net.md,
    /// Routing, Seqno requests, When): exempt from the per-target minute,
    /// within the per-period count. With no entry (the node knows the
    /// root from a group, not from an announce) the wanted number is 1,
    /// which the target's own always meets.
    pub fn root_request(
        &mut self,
        target: NodeId,
        neighbor: NodeId,
        now: Time,
    ) -> Option<SeqnoAsk> {
        let e = self.entries.get(&target);
        if target == self.me
            || e.is_some_and(|e| e.selected.is_some())
            || !self.neighbors.contains_key(&neighbor)
            || !self.room_to_ask(now)
        {
            return None;
        }
        // Counted toward the period only: exempt from the per-target
        // minute, it leaves a later lost-root ask free.
        self.asks.push_back(now);
        Some(SeqnoAsk {
            seq: e.map_or(1, Entry::wanted_seq),
            to: vec![neighbor],
        })
    }

    /// Local cached-announce answer to a seqno request for `target` wanting
    /// `wanted` from neighbor `from` (spec/net.md, Routing, Seqno requests,
    /// Forwarding / Answer): if this node holds a selected route to `target`
    /// not via `from` whose unexpired stored announce carries the selected
    /// route's sequence number and satisfies `seq >= wanted`, return that
    /// announce with this node's metric and extend FD expiry.
    pub fn seqno_answer(
        &mut self,
        target: NodeId,
        wanted: u64,
        from: NodeId,
        now: Time,
    ) -> Option<AnnounceOut> {
        if target == self.me {
            return None;
        }
        let slack = self.slack;
        let e = self.entries.get_mut(&target)?;
        let (sel, s) = (e.selected?, e.stored.as_ref()?);
        if sel.via == from
            || s.announce.seq != sel.seq
            || s.announce.seq < wanted
            || s.expires <= now
        {
            return None;
        }
        let msg = out_msg(&s.msg, sel.metric)?;
        let expires = s.expires;
        e.advertised = true;
        e.withdrawn = false;
        if let Some(fd) = &mut e.fd {
            fd.lapses = fd.lapses.max(expires + slack);
        }
        Some(AnnounceOut {
            origin: target,
            msg,
            expires,
            except: Some(sel.via),
            why: Why::PassOn,
        })
    }

    /// Fewer seqno requests than the configured number within the last
    /// period.
    fn room_to_ask(&self, now: Time) -> bool {
        let horizon = now.saturating_sub(self.period);
        self.asks.iter().filter(|t| **t > horizon).count() < self.seqno_per_period
    }

    /// Where a seqno request for `target` that came from `from` goes on
    /// (spec/net.md, Routing, Seqno requests, Forwarding): to the selected
    /// neighbor for the target, or else to the neighbors with a link up
    /// that hold a usable offer for it (not a withdrawal), or else to every neighbor with a link up;
    /// never back to `from`. Empty at the target itself, which answers
    /// instead, and where the request ends.
    pub fn seqno_forward(&self, target: NodeId, from: NodeId) -> Vec<NodeId> {
        if target == self.me {
            return Vec::new();
        }
        match self.entries.get(&target) {
            Some(e) => match e.selected {
                Some(s) if s.via == from => Vec::new(),
                Some(s) => vec![s.via],
                None => self.ask_whom(e, Some(from)),
            },
            None => self
                .neighbors
                .keys()
                .copied()
                .filter(|n| *n != from)
                .collect(),
        }
    }

    /// The neighbors with a link up that hold a usable offer in `e` (one
    /// that isn't a withdrawal, feasible or not), or every neighbor with a
    /// link up if none does; never `from`. A withdrawal comes from a
    /// neighbor that has no route either, so a request sent along
    /// withdrawals can circle among such neighbors and never reach a path.
    fn ask_whom(&self, e: &Entry, from: Option<NodeId>) -> Vec<NodeId> {
        let up = |n: &NodeId| self.neighbors.contains_key(n) && Some(*n) != from;
        let holders: Vec<NodeId> = e
            .offers
            .iter()
            .filter(|(n, f)| f.metric != WITHDRAWN && up(n))
            .map(|(n, _)| *n)
            .collect();
        if holders.is_empty() {
            self.neighbors.keys().copied().filter(up).collect()
        } else {
            holders
        }
    }

    /// Select again for each of `origins` and settle the consequences.
    fn reselect(&mut self, origins: &[NodeId], now: Time) -> Vec<RouteChange> {
        let mut out = Vec::new();
        for o in origins {
            let Some(e) = self.entries.get(o) else {
                continue;
            };
            let old = e.selected;
            self.select(*o, now);
            self.settle(*o, old, now, true, &mut out);
        }
        out
    }

    /// Selection (spec/net.md, Routing, Selection): among feasible offers
    /// of neighbors with a link up, and the direct route to a neighbor,
    /// the highest sequence number, then the lowest metric through the
    /// neighbor, then the lower neighbor id. Updates the feasibility
    /// distance.
    fn select(&mut self, origin: NodeId, now: Time) {
        let neighbors = &self.neighbors;
        let slack = self.slack;
        let e = self.entries.get_mut(&origin).expect("entry");
        let stored_seq = e.stored.as_ref().map_or(0, |s| s.announce.seq);
        let feasible = |seq: u64, metric: u32| {
            metric != WITHDRAWN
                && e.fd
                    .is_none_or(|fd| seq > fd.seq || (seq == fd.seq && metric < fd.metric))
        };
        let mut best: Option<Selected> = None;
        let mut consider = |c: Selected| {
            let better = best.is_none_or(|b| {
                (c.seq, std::cmp::Reverse(c.metric), std::cmp::Reverse(c.via))
                    > (b.seq, std::cmp::Reverse(b.metric), std::cmp::Reverse(b.via))
            });
            if better {
                best = Some(c);
            }
        };
        // A neighbor with a link up is a route to itself, always feasible,
        // at the newest sequence number known for it.
        if let Some(&cost) = neighbors.get(&origin) {
            consider(Selected {
                via: origin,
                seq: stored_seq,
                metric: cost,
            });
        }
        for (via, f) in &e.offers {
            let Some(&cost) = neighbors.get(via) else {
                continue;
            };
            if *via == origin || f.expires <= now || !feasible(f.seq, f.metric) {
                continue;
            }
            let metric = f.metric.saturating_add(cost);
            if metric == WITHDRAWN {
                continue;
            }
            consider(Selected {
                via: *via,
                seq: f.seq,
                metric,
            });
        }
        e.selected = best;
        // FD bounds what this node advertises. It can advertise only an
        // unexpired message for the selected route: the stored announce, or
        // one carrying the selected offer. With neither there is nothing to
        // bound (an FD that already exists stays until it lapses). FD lasts
        // at least until the later of their local expiries plus the slack,
        // and each send extends it to the sent message's.
        let floor = best
            .and_then(|sel| e.offers.get(&sel.via).map(|f| f.expires))
            .into_iter()
            .chain(e.stored.as_ref().map(|s| s.expires))
            .max()
            .filter(|t| *t > now)
            .map(|t| t + slack);
        if let (Some(sel), Some(floor)) = (best, floor) {
            match &mut e.fd {
                None => {
                    e.fd = Some(Fd {
                        seq: sel.seq,
                        metric: sel.metric,
                        lapses: floor,
                    })
                }
                Some(fd) if sel.seq > fd.seq => {
                    *fd = Fd {
                        seq: sel.seq,
                        metric: sel.metric,
                        lapses: fd.lapses.max(floor),
                    }
                }
                Some(fd) if sel.seq == fd.seq && sel.metric < fd.metric => {
                    fd.metric = sel.metric;
                    fd.lapses = fd.lapses.max(floor);
                }
                Some(_) => {}
            }
        }
    }

    /// After a selection: report a next hop that changed, withdraw a lost
    /// route this node had advertised, and (if `regain`) advertise again a
    /// route selected after a withdrawal (spec/net.md, Routing,
    /// Withdrawal).
    fn settle(
        &mut self,
        origin: NodeId,
        old: Option<Selected>,
        now: Time,
        regain: bool,
        out: &mut Vec<RouteChange>,
    ) {
        let slack = self.slack;
        let e = self.entries.get_mut(&origin).expect("entry");
        let new = e.selected;
        if old.map(|s| s.via) != new.map(|s| s.via) {
            out.push(RouteChange::NextHop {
                origin,
                next_hop: new.map(|s| s.via),
            });
        }
        match (old, new, &e.stored) {
            (Some(_), None, Some(s)) if e.advertised => {
                e.advertised = false;
                e.withdrawn = true;
                if s.expires > now
                    && let Some(msg) = out_msg(&s.msg, WITHDRAWN)
                {
                    out.push(RouteChange::Send(Box::new(AnnounceOut {
                        origin,
                        msg,
                        expires: s.expires,
                        except: None,
                        why: Why::Withdraw,
                    })));
                }
            }
            (None, Some(sel), Some(s))
                if regain && e.withdrawn && s.announce.seq == sel.seq && s.expires > now =>
            {
                if let Some(msg) = out_msg(&s.msg, sel.metric) {
                    e.advertised = true;
                    e.withdrawn = false;
                    if let Some(fd) = &mut e.fd {
                        fd.lapses = fd.lapses.max(s.expires + slack);
                    }
                    out.push(RouteChange::Send(Box::new(AnnounceOut {
                        origin,
                        msg,
                        expires: s.expires,
                        except: Some(sel.via),
                        why: Why::Regain,
                    })));
                }
            }
            _ => {}
        }
    }
}

/// `m` as this node passes it on with `metric`: `hops` incremented, if
/// that stays below its hop limit (spec/net.md, Routing, Carriage).
fn out_msg(m: &NetMessage, metric: u32) -> Option<NetMessage> {
    if u16::from(m.hops) + 1 >= u16::from(m.hop_limit) {
        return None;
    }
    let mut msg = m.clone();
    msg.hops += 1;
    msg.set_announce_metric(metric).ok()?;
    Some(msg)
}

#[cfg(test)]
mod withdraw_tests {
    use super::*;
    use crate::msg::{Dest, Kind};

    fn make_announce(origin: NodeId, id: u8, seq: u64, metric: u32) -> NetMessage {
        NetMessage {
            id: MsgId([id; 8]),
            kind: Kind::Announce,
            src: origin,
            dest: Dest::Neighbors,
            hop_limit: 16,
            hops: 1,
            router_join: false,
            age_ms: 0,
            lifetime_s: 600,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: Announce {
                seq,
                addr: None,
                services: Vec::new(),
                gateway_cred: None,
                metric,
            }
            .encode()
            .unwrap(),
            auth: None,
        }
    }

    #[test]
    fn withdrawal_cannot_poison_wanted_seq_or_grow_entries() {
        let me = NodeId::from_name("me");
        let n1 = NodeId::from_name("n1");
        let origin = NodeId::from_name("origin");
        let ghost = NodeId::from_name("ghost");
        let mut t = RouteTable::new(me, &Config::default());
        let now = 10 * SEC;
        t.neighbor(n1, Some(1), now);
        t.take(n1, &make_announce(origin, 1, 5, 1), now).unwrap();
        assert_eq!(t.next_hop(origin), Some(n1));
        let entries_before = t.entries.len();

        // Unknown origin cannot grow RouteTable::entries.
        assert!(t.take_withdrawal(n1, ghost, u64::MAX, now).is_empty());
        assert_eq!(t.entries.len(), entries_before);
        assert!(!t.entries.contains_key(&ghost));

        // Stale seq (< offered seq 5) is ignored.
        assert!(t.take_withdrawal(n1, origin, 4, now).is_empty());
        assert_eq!(t.next_hop(origin), Some(n1));

        // Withdraw with u64::MAX retracts n1's offer but MUST NOT raise
        // Offer::seq or poison wanted_seq().
        let changes = t.take_withdrawal(n1, origin, u64::MAX, now);
        assert!(changes.iter().any(
            |c| matches!(c, RouteChange::NextHop { origin: o, next_hop: None } if *o == origin)
        ));
        assert_eq!(t.next_hop(origin), None);
        assert_eq!(t.entries[&origin].offers[&n1].seq, 5);
        assert_eq!(t.entries[&origin].wanted_seq(), 6);
        let ask = t.seqno_request(origin, now).expect("seqno request");
        assert_eq!(ask.seq, 6, "wanted_seq must stay 6, not overflow from MAX");
    }

    #[test]
    fn first_contact_request_respects_short_period_and_drop_node() {
        let me = NodeId::from_name("me");
        let n1 = NodeId::from_name("n1");
        let gone = NodeId::from_name("gone");
        let cfg = Config {
            announce_s: 120.0,
            ..Config::default()
        };
        let mut t = RouteTable::new(me, &cfg);
        let t0 = 10 * SEC;
        t.neighbor(n1, Some(1), t0);

        assert!(t.first_contact_request(gone, t0).is_some());
        assert!(t.first_contact_request(gone, t0 + 119 * SEC).is_none());
        // At +120 s (a full short period), the burst resets.
        assert!(t.first_contact_request(gone, t0 + 120 * SEC).is_some());

        // drop_node clears first-contact burst state.
        t.drop_node(gone, t0 + 121 * SEC);
        assert!(t.first_contact_request(gone, t0 + 121 * SEC).is_some());
    }
}
