//! Hop requests from neighbors, over a stream link or a datagram
//! interface: the daemon's gates and budgets, then the core's decision,
//! committed before the reply.

use anyhow::Result;
use mesh_core::msg::{Crypto as _, Dest, Kind, NetMessage};
use mesh_core::{Datagram, Defer, IngressOutcome, NodeId, Refusal, SEC, Time};
use radio_link::{ReplyTo, TransferId};
use tokio::sync::oneshot;

use super::step::{Effects, Held, RolledBack};
use super::transport::Transport;
use super::{Daemon, now_us};
use crate::app::{DeliveryMeta, DeliveryTransport};
use crate::config::NodeConfig;
use crate::crypto::Ed25519;
use crate::failpoint;
use crate::hop::{HopReply, HopRequest};

/// A token bucket: `rate` per minute, holding at most half a minute's.
#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Time,
}

impl Bucket {
    fn new(rate: f64, now: Time) -> Self {
        Self {
            tokens: rate / 2.0,
            last: now,
        }
    }

    fn take(&mut self, now: Time, rate: f64) -> bool {
        let refill = now.saturating_sub(self.last) as f64 / (60.0 * SEC as f64) * rate;
        self.tokens = (self.tokens + refill).min(rate / 2.0);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// One neighbor's ingress budgets: joins, prunes, withdrawals and seqno
/// requests, and revocations (reserved, so a join flood can't starve them).
/// Announces count against neither (spec/net.md, Routing, Carriage).
pub(super) struct Budgets {
    control: Bucket,
    revoke: Bucket,
}

impl Budgets {
    fn new(cfg: &NodeConfig, now: Time) -> Self {
        Self {
            control: Bucket::new(cfg.control_per_min, now),
            revoke: Bucket::new(cfg.revoke_per_min, now),
        }
    }
}

/// Largest group data payload (spec/net.md, Data): a mailbox can serve it
/// as one entry of a `Batch` within the minimum unicast every node accepts.
pub const MAX_GROUP_PAYLOAD: usize = 16_338;

/// Largest unicast payload: room for a chat Welcome with the ratchet tree of
/// a small group.
pub const MAX_UNICAST: usize = 16 * 1024;

/// Furthest ahead a unicast message may expire (s).
pub const UNICAST_TTL_S: u32 = 600;

/// Decision of [`Daemon::gate`]: either allow the message into the core
/// (recording whether a rate-limit token was actually deducted so `refund`
/// can never mint tokens that were never charged) or answer immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Allow { charged: bool },
    Decide(IngressOutcome),
}

fn gate_message(
    origination: Option<[u8; 32]>,
    seen_map: &std::collections::BTreeMap<mesh_core::MsgKey, mesh_core::node::Seen>,
    budgets: &mut std::collections::BTreeMap<NodeId, Budgets>,
    cfg: &NodeConfig,
    now: Time,
    neighbor: NodeId,
    m: Option<&NetMessage>,
) -> Gate {
    let Some(m) = m else {
        return Gate::Allow { charged: false };
    };
    let origination = origination.map(|k| Ed25519.node_id_of(&k));
    let key = mesh_core::msg_key(&Ed25519, origination, m);
    let digest = mesh_core::seen_digest(m);
    let seen = seen_map.get(&key).is_some_and(|s| s.digest == digest);
    let mut charged = false;
    match m.kind {
        _ if matches!(m.dest, Dest::Node(_))
            && !matches!(m.kind, Kind::Data | Kind::SeqnoRequest) =>
        {
            return Gate::Decide(IngressOutcome::Rejected(Refusal::NotUnicast));
        }
        Kind::Data if matches!(m.dest, Dest::Group(_)) => {
            if m.payload.len() > MAX_GROUP_PAYLOAD {
                return Gate::Decide(IngressOutcome::Rejected(Refusal::TooLarge));
            }
        }
        Kind::Data if matches!(m.dest, Dest::Node(_)) => {
            // Unicast needs no capability, so it is kept small and
            // short-lived (spec/delivery.md, the minimum every node
            // accepts). The payload is the application's: never read
            // here.
            if m.payload.len() > MAX_UNICAST {
                return Gate::Decide(IngressOutcome::Rejected(Refusal::TooLarge));
            }
            if m.lifetime_s > UNICAST_TTL_S {
                return Gate::Decide(IngressOutcome::Rejected(Refusal::LifetimeTooLong));
            }
        }
        Kind::Subscribe | Kind::Prune | Kind::SeqnoRequest | Kind::Withdraw if !seen => {
            let rate = cfg.control_per_min;
            let b = &mut budgets
                .entry(neighbor)
                .or_insert_with(|| Budgets::new(cfg, now))
                .control;
            if !b.take(now, rate) {
                return Gate::Decide(IngressOutcome::Deferred(Defer::ControlBudget));
            }
            charged = true;
        }
        Kind::Revoke | Kind::NetRevoke if !seen => {
            // Its own reserved budget, network revocations included: a
            // flood of joins can't starve them.
            let rate = cfg.revoke_per_min;
            let b = &mut budgets
                .entry(neighbor)
                .or_insert_with(|| Budgets::new(cfg, now))
                .revoke;
            if !b.take(now, rate) {
                return Gate::Decide(IngressOutcome::Deferred(Defer::ControlBudget));
            }
            charged = true;
        }
        _ => {}
    }
    Gate::Allow { charged }
}

impl<T: Transport> Daemon<T> {
    /// Daemon-level gates, decided before the core sees the message:
    /// size, how far ahead unicast may expire, and
    /// per-neighbor budgets. A
    /// message this node has already seen (exact key + digest match) passes
    /// the budgets (it is answered from dedup and costs nothing).
    pub(super) fn gate(&mut self, neighbor: NodeId, m: Option<&NetMessage>) -> Gate {
        gate_message(
            self.engine.origination,
            &self.engine.state.node.seen,
            &mut self.budgets,
            &self.cfg,
            now_us(),
            neighbor,
            m,
        )
    }

    /// Give back the budget token `gate` charged for `m`.
    pub(super) fn refund(&mut self, neighbor: NodeId, m: Option<&NetMessage>) {
        let Some(b) = self.budgets.get_mut(&neighbor) else {
            return;
        };
        let (bucket, rate) = match m.map(|m| m.kind) {
            Some(Kind::Subscribe | Kind::Prune | Kind::SeqnoRequest | Kind::Withdraw) => {
                (&mut b.control, self.cfg.control_per_min)
            }
            Some(Kind::Revoke | Kind::NetRevoke) => (&mut b.revoke, self.cfg.revoke_per_min),
            _ => return,
        };
        bucket.tokens = (bucket.tokens + 1.0).min(rate / 2.0);
    }

    /// Answer a hop request with the decision (and count it): held until
    /// every step so far is durable. Over a datagram interface only an
    /// acknowledged transfer is answered, and never a LinkHello. `verify` is
    /// true only when the core confirmed a cryptographically fresh acceptance
    /// (`B1`).
    pub(super) fn answer(&mut self, to: Answer, o: IngressOutcome, verify: bool) {
        let name = match o {
            IngressOutcome::Accepted => "accepted",
            IngressOutcome::Duplicate => "duplicate",
            IngressOutcome::Rejected(r) => r.name(),
            IngressOutcome::Deferred(d) => d.name(),
        };
        *self.stats.answered.entry(name.into()).or_default() += 1;
        match to {
            Answer::Stream { reply, msg_id } => {
                let rep = match o {
                    IngressOutcome::Accepted | IngressOutcome::Duplicate => {
                        HopReply::Accepted { msg_id }
                    }
                    IngressOutcome::Rejected(r) => HopReply::rejected(msg_id, r, r.name()),
                    IngressOutcome::Deferred(d) => HopReply::busy(msg_id, d),
                };
                self.engine.hold(Held::Hop(reply, rep));
            }
            Answer::Datagram { core, reply_to } => {
                self.engine.hold(Held::Datagram(core, reply_to, o, verify));
            }
            Answer::None => {}
        }
    }

    /// A hop request over stream link `link`.
    pub(super) fn on_ingress(
        &mut self,
        link: usize,
        req: HopRequest,
        reply: oneshot::Sender<HopReply>,
    ) -> Result<()> {
        let peer = NodeId(self.links[link].peer());
        let answer = Answer::Stream {
            reply,
            msg_id: req.msg_id,
        };
        self.take(Via::Stream(peer), req.bytes, answer)
    }

    /// A message datagram interface `core` delivered by `transfer`, from
    /// the neighbor bound at its address (`None`: a LinkHello from an
    /// unbound one). Carry its receipt context through durable commit.
    pub(super) fn on_datagram(
        &mut self,
        core: usize,
        transfer: TransferId,
        from: Option<NodeId>,
        reply_to: Option<ReplyTo>,
        bytes: Vec<u8>,
        signal: radio_link::task::Signal,
    ) -> Result<()> {
        let answer = reply_to.map_or(Answer::None, |reply_to| Answer::Datagram { core, reply_to });
        let d = Datagram {
            link: core,
            addr: transfer.src,
            boot: transfer.boot,
            seq: transfer.seq,
            from,
        };
        self.take(Via::Datagram(d, signal), bytes, answer)
    }

    /// A hop request `via` a link: the gates, then the core's decision in
    /// a step, committed before it is answered.
    fn take(&mut self, via: Via, bytes: Vec<u8>, answer: Answer) -> Result<()> {
        let mut decoded = NetMessage::decode(&bytes, &Ed25519).ok();
        if let Some(m) = decoded.as_mut() {
            self.engine.state.node.hydrate_compact(&bytes, m);
        }
        let kind = decoded
            .as_ref()
            .map_or("", |m| failpoint::kind_name(m.kind));
        // The neighbor it came from: proved by the stream link's handshake,
        // or bound on the datagram interface. A LinkHello from an unbound
        // address speaks for its source, which the core checks.
        let proved = match via {
            Via::Stream(p) => Some(p),
            Via::Datagram(d, _) => d.from,
        };
        let peer = proved
            .or(decoded.as_ref().map(|m| m.src))
            .unwrap_or(NodeId([0; 16]));
        let charged = match self.gate(peer, decoded.as_ref()) {
            Gate::Allow { charged } => charged,
            Gate::Decide(o) => {
                self.answer(answer, o, false);
                return Ok(());
            }
        };
        log!("ingress {kind} via {via:?}");
        let mut fresh_for_link = false;
        let (mut outcome, mut fx) = match self.run_core(|n, env| {
            // Stream neighbors proved identity via QUIC handshake. Datagram
            // neighbors refresh liveness only after `deliver_datagram`
            // newly accepts a message (non-LinkHello, and for Announce one
            // the bound peer originated; `B1`).
            if let Via::Stream(p) = via {
                n.neighbor_heard(env, p)?;
            }
            let o = match via {
                Via::Stream(p) => n.deliver_net(env, p, &bytes)?,
                Via::Datagram(d, _) => n.deliver_datagram(env, d, &bytes)?,
            };
            if let Via::Datagram(d, _) = via
                && let Some(p) = d.from
                && o == IngressOutcome::Accepted
                && decoded.as_ref().is_some_and(|m| n.fresh_datagram(d, m))
            {
                n.neighbor_heard(env, p)?;
                fresh_for_link = true;
            }
            super::mailbox::in_step(n, env)?;
            Ok(o)
        }) {
            Ok(r) => r,
            Err(e) => {
                // Not decided (and rolled back): no reply, so the sender
                // retries. Anything else (a failed rollback, a dirty
                // core) is fatal.
                if e.downcast_ref::<RolledBack>().is_none() {
                    return Err(e);
                }
                log!("ingress failed: {e:#}");
                return Ok(());
            }
        };
        // The mailbox's requests, answered after the step commits.
        let requests = std::mem::take(&mut fx.mailbox.requests);
        // Attach live hop metadata before admission so inbox accounting knows
        // the authenticated ingress neighbor (`via`).
        if outcome.commits()
            && let Some(m) = &decoded
        {
            let (transport, rssi_dbm, snr_qdb) = match via {
                Via::Stream(_) => (DeliveryTransport::Quic, None, None),
                Via::Datagram(_, sig) => (DeliveryTransport::Lora, sig.rssi, sig.snr_qdb),
            };
            let meta = DeliveryMeta::Live {
                hops: m.hops,
                age_ms: m.age_ms,
                via: peer,
                transport,
                rssi_dbm,
                snr_qdb,
            };
            for d in &mut fx.deliveries {
                if d.id == m.id && d.src == m.src {
                    d.meta = Some(meta.clone());
                }
            }
        }
        // Custody: taken only with room for everything taking it creates.
        if outcome.commits() {
            match self.admission(&fx, &outcome, decoded.as_ref().map(|m| m.kind)) {
                Ok(Some(o)) => outcome = o,
                Ok(None) => {}
                Err(e) => {
                    self.roll_back(false)?;
                    return Err(e);
                }
            }
        }
        if charged && let IngressOutcome::Deferred(_) = outcome {
            // Not taken: the budget token `gate` actually charged is given back,
            // so a sender's retries of deferred control don't crowd out its
            // other control traffic (and uncharged duplicates can never mint tokens).
            self.refund(peer, decoded.as_ref());
        }
        log!("ingress {kind}: {outcome:?}");
        // Only what is taken commits. A refused or deferred message leaves
        // no trace (not even `seen`: a later copy is judged afresh); only
        // the counters survive, in memory until the next commit.
        if !outcome.commits() {
            self.roll_back(true)?;
            self.answer(answer, outcome, false);
            #[cfg(feature = "push")]
            if outcome == IngressOutcome::Deferred(Defer::NoRoute)
                && let Some(m) = &decoded
                && m.kind == Kind::Data
                && let Dest::Node(dest) = m.dest
                && dest != self.engine.state.node.id
                && m.src != dest
                && !matches!(m.payload.first(), Some(0x10..=0x1F))
            {
                self.notify_push_unicast(dest);
            }
            if outcome == IngressOutcome::Rejected(Refusal::Revoked) && proved.is_some() {
                // A join refused as revoked is answered with the record
                // that covers it (spec/net.md, Subscribe), in a step of
                // its own: the refusal committed nothing.
                self.step(None, |n, env| n.answer_revoked_join(env, peer, &bytes))?;
            }
            return Ok(());
        }
        #[cfg(feature = "push")]
        if outcome == IngressOutcome::Accepted
            && let Some(m) = &decoded
            && m.kind == Kind::Data
            && let Dest::Node(dest) = m.dest
            && dest != self.engine.state.node.id
            && m.src != dest
            && !matches!(m.payload.first(), Some(0x10..=0x1F))
        {
            fx.push_unicast.push(dest);
        }
        // A failed commit is fatal: no reply, so the sender retries with
        // the restarted node.
        self.commit_step(fx, Some(("recv_before_commit", "recv_after_commit", kind)))?;
        self.stats.taken += 1;
        self.stats.taken_bytes += bytes.len() as u64;
        self.engine.hold(Held::Failpoint("recv_before_reply", kind));
        // A verified message's transfer sequence is recorded whether or not
        // the message was new, so its frame cannot be replayed later.
        let verify_link = outcome == IngressOutcome::Accepted && fresh_for_link;
        if matches!(
            outcome,
            IngressOutcome::Accepted | IngressOutcome::Duplicate
        ) && matches!(answer, Answer::None)
            && let Via::Datagram(d, _) = via
            && let Some(p) = d.from
            && decoded.as_ref().is_some_and(|m| m.kind != Kind::LinkHello)
        {
            self.engine.hold(Held::DatagramVerified(
                d.link,
                TransferId {
                    src: d.addr,
                    boot: d.boot,
                    seq: d.seq,
                },
                mesh_link::PeerId(p.0),
                verify_link,
            ));
        }
        self.answer(answer, outcome, verify_link);
        self.mailbox_requests(requests)
    }

    /// Ingress admission (custody): whether this node has room for what
    /// taking the message creates, checked before the step commits. `None`
    /// takes it; otherwise the answer that replaces `ACCEPTED`, and the
    /// step is not committed, so the sender keeps the message. Only
    /// application deliveries over the inbox quota are the daemon's to
    /// check (`BUSY`, inbox full).
    ///
    /// The rest is the core's, decided before it records anything (so
    /// those outcomes never commit and never get here): whether any
    /// branch's queue has room for group data or the next hop's for
    /// unicast (`BUSY`, next hop full). A message taken with some branches full fails those
    /// branches explicitly; it is never refused for them.
    pub(super) fn admission(
        &mut self,
        fx: &Effects,
        outcome: &IngressOutcome,
        kind: Option<Kind>,
    ) -> Result<Option<IngressOutcome>> {
        // A duplicate is answered from dedup: it writes almost nothing.
        // Control and revocations stay exempt from `storage_low` (bounded by
        // `control_per_min` / `revoke_per_min` and `NetNode::seen` caps).
        if *outcome == IngressOutcome::Accepted && kind == Some(Kind::Data) && self.storage_low() {
            return Ok(Some(IngressOutcome::Deferred(Defer::StorageLow)));
        }
        // Each application's inbox is bounded on its own (spec/app.md §5).
        if self.engine.inbox.fitting_prefix(
            &fx.deliveries,
            self.cfg.max_inbox_bytes,
            self.cfg.max_inbox_rows,
        ) < fx.deliveries.len()
        {
            return Ok(Some(IngressOutcome::Deferred(Defer::InboxFull)));
        }
        Ok(None)
    }

    /// Whether storage is below the reserve (less what pending steps may
    /// still write): data and local sends are refused then, so that a
    /// commit never meets a full disk (control and revocations are exempt,
    /// bounded by their own budgets). Counted.
    pub(super) fn storage_low(&mut self) -> bool {
        let low = self.engine.sink.room() < self.cfg.storage_reserve;
        if low {
            self.pipeline.storage_low += 1;
        }
        low
    }
}

/// How a message reached the daemon: a stream link's neighbor, or a
/// datagram interface's transfer.
#[derive(Clone, Copy, Debug)]
enum Via {
    Stream(NodeId),
    Datagram(Datagram, radio_link::task::Signal),
}

/// Where the decision on a hop request goes.
pub(super) enum Answer {
    /// The stream link's reply to request `msg_id`.
    Stream {
        reply: oneshot::Sender<HopReply>,
        msg_id: [u8; 8],
    },
    /// A Reply frame for acknowledged `transfer` on datagram interface
    /// `core`.
    Datagram { core: usize, reply_to: ReplyTo },
    /// None: a broadcast or a LinkHello.
    None,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use mesh_core::MsgId;

    fn sample_withdraw(src: NodeId, id: [u8; 8], payload: &[u8]) -> NetMessage {
        NetMessage {
            id: MsgId(id),
            kind: Kind::Withdraw,
            src,
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 60,
            priority: 1,
            cap: None,
            cap_ref: None,
            payload: payload.to_vec(),
            auth: None,
        }
    }

    #[test]
    fn gate_checks_seen_digest_and_tracks_charged_flag_for_refund() {
        let cfg = NodeConfig::parse(&format!(
            "version {}\nname test\ninterface lan quic 127.0.0.1:0\n",
            crate::config::CONFIG_VERSION
        ))
        .expect("valid test config");
        let peer = NodeId([0x11; 16]);
        let mut seen = BTreeMap::new();
        let mut budgets = BTreeMap::new();
        let t0 = 1_000 * SEC;

        let orig = sample_withdraw(peer, [1; 8], b"hello");
        let key = mesh_core::msg_key(&Ed25519, None, &orig);
        seen.insert(
            key,
            mesh_core::node::Seen {
                expires: t0 + 60 * SEC,
                digest: mesh_core::seen_digest(&orig),
            },
        );

        // Exact duplicate (same key + digest) passes uncharged, so a deferred
        // outcome cannot refund/mint a token that was never taken.
        assert_eq!(
            gate_message(None, &seen, &mut budgets, &cfg, t0, peer, Some(&orig)),
            Gate::Allow { charged: false }
        );
        assert!(
            !budgets.contains_key(&peer),
            "exact duplicate must not create or charge a rate-limit bucket"
        );

        // Colliding (src, id) with a DIFFERENT payload digest MUST be charged
        // against the control rate limit instead of bypassing it.
        let collided = sample_withdraw(peer, [1; 8], b"different-payload");
        assert_eq!(
            gate_message(None, &seen, &mut budgets, &cfg, t0, peer, Some(&collided)),
            Gate::Allow { charged: true }
        );
        let before = budgets[&peer].control.tokens;
        assert!(before < cfg.control_per_min / 2.0);

        // Replaying the exact seen message leaves tokens untouched.
        assert_eq!(
            gate_message(None, &seen, &mut budgets, &cfg, t0, peer, Some(&orig)),
            Gate::Allow { charged: false }
        );
        assert_eq!(budgets[&peer].control.tokens, before);

        // Exhausting the remaining burst triggers Defer::ControlBudget.
        let fresh = sample_withdraw(peer, [2; 8], b"burst");
        let burst_left = before.floor() as usize;
        for _ in 0..burst_left {
            assert_eq!(
                gate_message(None, &seen, &mut budgets, &cfg, t0, peer, Some(&fresh)),
                Gate::Allow { charged: true }
            );
        }
        assert_eq!(
            gate_message(None, &seen, &mut budgets, &cfg, t0, peer, Some(&fresh)),
            Gate::Decide(IngressOutcome::Deferred(Defer::ControlBudget))
        );
    }
}
