//! Hop reliability on a datagram link: fragments, per-receiver completion,
//! slotted ACK/NACK feedback with suppression, and union repair.
//!
//! One [`Arq`] is one interface's state, sender and receiver side. It is
//! sans-IO: each call returns what the driver must do (frames to queue, a
//! timer to set, a message to hand up), and the driver calls back when a
//! timer fires:
//!
//! - **Sending.** [`Arq::start`] fragments a message. One acknowledged
//!   transfer is in flight at a time (so feedback timing stays sound); the
//!   rest wait in a backlog. When the last frame of a round has left, the
//!   driver waits [`Timing::sender_wait`] and calls [`Arq::evaluate`], then
//!   [`Arq::next_round`] for the repair round if the transfer isn't done.
//! - **Receiving.** [`Arq::on_frame`] reassembles and says when this
//!   receiver's feedback slot is; the driver calls [`Arq::feedback`] then.
//!
//! `C` is the driver's per-transfer tag (a cost class in the simulator),
//! carried through untouched.
//!
//! What a driver must get right:
//!
//! - **Feedback wait.** Use [`Timing::sender_wait`] with
//!   [`Arq::receivers`] read when the round's last frame leaves (1 if the
//!   transfer is gone), so the wait shrinks as receivers complete.
//! - **Early settling (optional).** A round may be evaluated before the
//!   end of the wait, which stays the upper bound: as soon as
//!   [`Arq::acked`] (an ACK or Reply is final), or as soon as
//!   [`Arq::unanswered`] is `Some(0)` if every NACK is known to be final.
//!   For those, count only answers to the round's frames: if some receiver
//!   had already answered when the round's last frame was handed over,
//!   that answer may be about earlier frames, so wait it out.
//! - **Backlog.** After an [`Arq::evaluate`] that finishes a transfer,
//!   loop while [`Arq::idle`]: [`Arq::pop_backlog`], then [`Arq::start`]. A
//!   popped transfer can come back [`Started::TooLarge`]; its receivers
//!   are then failed. Unacknowledged broadcasts skip the backlog and may
//!   interleave with a transfer in flight.
//! - **Abort.** [`Arq::abort`] clears only the sending side. The driver
//!   also drops its own queued frames; timers already set are harmless
//!   ([`Arq::evaluate`] and [`Arq::feedback`] return `None`).
//! - **Pruning.** [`Arq::prune`] is the only bound on receive state and on
//!   the record of completed messages: call it periodically.
//! - **Boot epoch.** Sequence numbers restart at 0 with every new
//!   [`Arq`], and receivers remember a completed transfer until pruned. A
//!   transfer is therefore named by (sender, boot epoch, sequence number),
//!   and a restarted sender must come back with a boot epoch it hasn't
//!   used within its receivers' pruning horizon. With a repeated epoch,
//!   its first messages are taken for duplicates: acknowledged, never
//!   delivered, and the sender believes they arrived. So the epoch comes
//!   from a persisted boot counter (one write per boot; `spec/link.md`,
//!   Conventions).
//! - **Sequence wrap.** Before a sequence number would repeat within one
//!   epoch, the interface takes the next epoch and restarts at 0
//!   ([`Arq::boot`] then changes and the driver persists it and sends a
//!   signed LinkHello). An in-flight transfer keeps its original epoch
//!   for repair frames, feedback and replies.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::frame::{DatagramCodec, Frame, LinkCaps, LinkCodec, Push, Reassembly, nack};
use crate::{Addr, Time};

/// What the reliability protocol needs to know about a link's timing. The
/// link adapter supplies it: airtime and channel access for a radio,
/// latency and jitter for an IP path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Shortest delay before a receiver answers; feedback jitter is drawn
    /// from `0..=floor`.
    pub floor: Time,
    /// Width of one receiver's feedback slot.
    pub slot: Time,
    /// Upper bound on the spacing of consecutive frames in one burst.
    pub burst_gap: Time,
    /// How long the sender waits for feedback after its last frame:
    /// `wait_base + wait_per_rx * receivers`.
    pub wait_base: Time,
    pub wait_per_rx: Time,
}

impl Timing {
    pub fn sender_wait(&self, receivers: usize) -> Time {
        self.wait_base + self.wait_per_rx * receivers as Time
    }
}

/// Incoming feedback slots protected on a half-duplex interface. Once local
/// traffic is waiting, only the rest of the current burst may extend its turn.
#[derive(Default)]
pub struct ReceiveWindow {
    until: Time,
    burst: Option<((Addr, u16, u16), u8)>,
    contended: bool,
    answered: bool,
}

impl ReceiveWindow {
    pub fn until(&self) -> Time {
        self.until
    }

    pub fn sent_local(&mut self) {
        self.contended = false;
        self.answered = false;
    }

    pub fn sent_feedback(&mut self, now: Time) {
        if self.contended && now >= self.until {
            self.answered = true;
        }
    }

    /// Once the current slot has had a turn, competing feedback cannot
    /// repeatedly jump ahead of queued local traffic.
    pub fn local_due(&self, now: Time) -> bool {
        self.contended && self.answered && now >= self.until
    }

    pub fn observe(
        &mut self,
        now: Time,
        id: (Addr, u16, u16),
        left: u8,
        hold: Time,
        waiting: bool,
    ) {
        if !waiting {
            self.sent_local();
        }
        let continuing = self
            .burst
            .is_some_and(|(prev, remaining)| prev == id && left < remaining);
        if self.contended && (now >= self.until || !continuing) {
            return;
        }
        // A receiver already owes an earlier burst its slots. If work arrived
        // in the meantime, let that burst finish before granting another turn.
        if waiting && now < self.until && !continuing && self.burst.is_some() {
            self.contended = true;
            return;
        }
        self.contended = waiting;
        let end = now.saturating_add(hold);
        if continuing || end >= self.until {
            self.until = end;
            self.burst = Some((id, left));
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Resp {
    None,
    Complete,
    Missing(BTreeSet<u8>),
}

struct TxTransfer<C> {
    boot: u16,
    chunks: Vec<Vec<u8>>,
    msg: Vec<u8>,
    pending: BTreeMap<Addr, Resp>,
    silent: BTreeMap<Addr, u32>,
    /// A receiver proves liveness at most once per transfer via ACK or NACK.
    heard: BTreeSet<Addr>,
    round: u32,
    tag: C,
    /// Fragments reported missing in the round just evaluated (the next
    /// round resends them; none reported means all).
    gaps: BTreeSet<u8>,
}

struct RxArq<C> {
    /// The driver's tag for our acknowledgement of this transfer.
    ack_tag: Option<C>,
    epoch: u64,
    /// Fragment count of the transfer being received.
    total: u8,
    /// Co-listed receivers for a multicast transfer; empty for unicast.
    multicast_rx: Vec<Addr>,
    /// Union bitmap of missing fragment indices overheard in NACKs from
    /// co-listed multicast receivers during this round (fixed 32 B).
    overheard: [u8; 32],
    last_data: Time,
    last_feedback: Time,
    pending_left: Option<u8>,
}

impl<C> Default for RxArq<C> {
    fn default() -> Self {
        Self {
            ack_tag: None,
            epoch: 0,
            total: 0,
            multicast_rx: Vec::new(),
            overheard: [0; 32],
            last_data: 0,
            last_feedback: 0,
            pending_left: None,
        }
    }
}

/// Result of [`Arq::start`].
#[derive(Debug, PartialEq, Eq)]
pub enum Started {
    /// Another acknowledged transfer is in flight: queued behind it.
    Backlogged,
    /// Frames to send, in order. If `reliable`, the transfer is now in
    /// flight: after the last frame leaves, wait and call
    /// [`Arq::evaluate`] with `seq` and round 0.
    Sent {
        seq: u16,
        frames: Vec<Vec<u8>>,
        reliable: bool,
    },
    /// The message doesn't fit the frame format on this link.
    TooLarge,
}

/// A feedback slot to keep: call [`Arq::feedback`] with these after
/// `after`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeedbackDue {
    pub from: Addr,
    pub boot: u16,
    pub seq: u16,
    /// The fragment count of the frame that called for it: the feedback
    /// is about that count's partial message.
    pub total: u8,
    pub epoch: u64,
    pub after: Time,
    /// At least one feedback round has already answered this fragment set.
    pub repeat: bool,
    /// Time reserved for the remaining burst and its feedback slots.
    pub hold: Time,
}

/// Result of [`Arq::on_frame`].
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// Nothing for the driver to do (feedback consumed, or a frame for
    /// other receivers).
    Nothing,
    /// First usable feedback from this receiver for the active transfer.
    Answered(Addr),
    /// A fragment of an unacknowledged broadcast; the message if complete.
    Broadcast(Option<Vec<u8>>),
    /// A fragment of a transfer this node must acknowledge.
    Data {
        /// What reassembly made of it. A completed message may be handed
        /// up immediately so the layer above can decide before this
        /// receiver's feedback slot, while holding outgoing non-feedback
        /// traffic until the reserved feedback slots pass.
        push: Push,
        feedback: FeedbackDue,
    },
}

/// Result of [`Arq::feedback`].
#[derive(Debug, PartialEq, Eq)]
pub enum Feedback<C> {
    /// Send this ACK; `tag` is what the driver gave with the data.
    Ack {
        frame: Vec<u8>,
        tag: Option<C>,
    },
    Nack {
        frame: Vec<u8>,
    },
    /// Another receiver's NACK, overheard, already covers our gaps.
    Suppressed,
}

/// Result of [`Arq::evaluate`]: what one round's feedback settled.
#[derive(Debug, PartialEq, Eq)]
pub struct Eval<C> {
    pub msg: Vec<u8>,
    pub tag: C,
    /// Receivers that acknowledged the whole message this round.
    pub completed: Vec<Addr>,
    /// Receivers given up on (absent, or the round cap was reached).
    pub failed: Vec<Addr>,
    /// The failed receivers that stayed silent for `absent_rounds` rounds.
    pub absent: Vec<Addr>,
    /// No receiver is left: the transfer is over. Otherwise call
    /// [`Arq::next_round`].
    pub finished: bool,
}

/// A repair round: frames to send, in order; after the last one leaves,
/// wait and call [`Arq::evaluate`] with this `round`.
#[derive(Debug, PartialEq, Eq)]
pub struct Round {
    pub round: u32,
    pub frames: Vec<Vec<u8>>,
}

/// Transfers cut short by [`Arq::abort`].
#[derive(Debug, PartialEq, Eq)]
pub struct Aborted<C> {
    /// (message, receivers still pending) for each transfer in flight.
    pub in_flight: Vec<(Vec<u8>, Vec<Addr>)>,
    /// (receivers, message, tag) still in the backlog.
    pub backlog: Vec<(Vec<Addr>, Vec<u8>, C)>,
}

pub struct Arq<C> {
    me: Addr,
    boot: u16,
    /// Up to 65536: past 65535, the next transfer takes the next epoch.
    next_seq: u32,
    reasm: Reassembly,
    feedback_round_limit: u32,
    tx: BTreeMap<u16, TxTransfer<C>>,
    backlog: VecDeque<(Vec<Addr>, Vec<u8>, C)>,
    rx: BTreeMap<(Addr, u16, u16), RxArq<C>>,
}

impl<C: Copy> Arq<C> {
    /// State for the interface with link address `me` in boot epoch
    /// `boot`, with at most `reassembly_cap` bytes of partial messages
    /// held.
    pub fn new(me: Addr, boot: u16, reassembly_cap: usize) -> Self {
        Self {
            me,
            boot,
            next_seq: 0,
            reasm: Reassembly::new(reassembly_cap),
            feedback_round_limit: u32::MAX,
            tx: BTreeMap::new(),
            backlog: VecDeque::new(),
            rx: BTreeMap::new(),
        }
    }

    /// The sender stops after this many rounds. Limit responses without new
    /// fragments to the same number, including the initial response.
    pub fn with_feedback_round_limit(mut self, rounds: u32) -> Self {
        self.feedback_round_limit = rounds.max(1);
        self
    }

    /// The current boot epoch: the one given at [`Arq::new`], advanced at
    /// each sequence wrap.
    pub fn boot(&self) -> u16 {
        self.boot
    }

    /// No acknowledged transfer is in flight.
    pub fn idle(&self) -> bool {
        self.tx.is_empty()
    }

    pub fn reassembly(&self) -> &Reassembly {
        &self.reasm
    }

    /// Epoch assigned to this transfer, including when a later broadcast rolled over.
    pub fn transfer_boot(&self, seq: u16) -> Option<u16> {
        self.tx.get(&seq).map(|t| t.boot)
    }

    /// Receivers transfer `seq` still waits for, if it is in flight.
    pub fn receivers(&self, seq: u16) -> Option<usize> {
        self.tx.get(&seq).map(|t| t.pending.len())
    }

    /// Receivers of transfer `seq` that haven't answered `round` yet: those
    /// still pending with neither an ACK nor a usable NACK this round.
    /// `None`: no such transfer, or it isn't at `round`.
    ///
    /// At `Some(0)` the round may be settled with [`Arq::evaluate`] before
    /// the feedback wait is over: nothing more is waited for. A receiver
    /// that suppressed its NACK never answers, so a round can be complete
    /// in effect while this stays above 0; the wait settles it then.
    pub fn unanswered(&self, seq: u16, round: u32) -> Option<usize> {
        let t = self.tx.get(&seq)?;
        (t.round == round).then(|| t.pending.values().filter(|r| **r == Resp::None).count())
    }

    /// Every receiver transfer `seq` still waits for has ACKed `round`, or
    /// replied ([`Arq::replied`]): each holds every fragment, whatever else
    /// it sent or heard, so the round may be settled with
    /// [`Arq::evaluate`] at once. `false` too if there is no such transfer
    /// or it isn't at `round`.
    pub fn acked(&self, seq: u16, round: u32) -> bool {
        self.tx
            .get(&seq)
            .is_some_and(|t| t.round == round && t.pending.values().all(|r| *r == Resp::Complete))
    }

    /// The tag of transfer `seq`, if it is in flight.
    pub fn tag(&self, seq: u16) -> Option<C> {
        self.tx.get(&seq).map(|t| t.tag)
    }

    /// Messages in flight or backlogged for `addr`.
    pub fn in_flight_to(&self, addr: Addr) -> impl Iterator<Item = &[u8]> {
        let active = self
            .tx
            .values()
            .filter(move |t| t.pending.contains_key(&addr))
            .map(|t| t.msg.as_slice());
        let waiting = self
            .backlog
            .iter()
            .filter(move |(rx, _, _)| rx.contains(&addr))
            .map(|(_, m, _)| m.as_slice());
        active.chain(waiting)
    }

    /// Send `msg` to `rx` in frames of at most `caps.mtu` bytes. Empty
    /// `rx`: an unacknowledged broadcast.
    pub fn start(&mut self, caps: LinkCaps, rx: Vec<Addr>, msg: Vec<u8>, tag: C) -> Started {
        if !rx.is_empty() && !self.tx.is_empty() {
            self.backlog.push_back((rx, msg, tag));
            return Started::Backlogged;
        }
        if self.next_seq > u32::from(u16::MAX) {
            self.boot = self.boot.wrapping_add(1);
            self.next_seq = 0;
        }
        let seq = self.next_seq as u16;
        self.next_seq += 1;
        let Ok(frames) = DatagramCodec(caps).encode(self.me, self.boot, seq, &rx, &msg) else {
            return Started::TooLarge;
        };
        let reliable = !rx.is_empty();
        if reliable {
            let chunks = frames
                .iter()
                .map(|f| match Frame::decode(f) {
                    Ok(Frame::Data { chunk, .. }) => chunk,
                    _ => unreachable!(),
                })
                .collect();
            self.tx.insert(
                seq,
                TxTransfer {
                    boot: self.boot,
                    chunks,
                    msg,
                    pending: rx.iter().map(|a| (*a, Resp::None)).collect(),
                    silent: BTreeMap::new(),
                    heard: BTreeSet::new(),
                    round: 0,
                    tag,
                    gaps: BTreeSet::new(),
                },
            );
        }
        Started::Sent {
            seq,
            frames,
            reliable,
        }
    }

    /// The next backlogged transfer, to pass to [`Arq::start`] once the
    /// interface is [`Arq::idle`].
    pub fn pop_backlog(&mut self) -> Option<(Vec<Addr>, Vec<u8>, C)> {
        self.backlog.pop_front()
    }

    /// Drop every transfer in flight and backlogged (the link went down).
    pub fn abort(&mut self) -> Aborted<C> {
        let txs = std::mem::take(&mut self.tx);
        let backlog = std::mem::take(&mut self.backlog);
        Aborted {
            in_flight: txs
                .into_values()
                .map(|t| (t.msg, t.pending.into_keys().collect()))
                .collect(),
            backlog: backlog.into(),
        }
    }

    /// A frame arrived at `now`. `ack_tag` is the driver's tag for
    /// acknowledging it (kept if given). `jitter` is called at most once,
    /// with [`Timing::floor`], and returns a random delay in `0..=floor`.
    pub fn on_frame(
        &mut self,
        now: Time,
        frame: Frame,
        timing: &Timing,
        ack_tag: Option<C>,
        jitter: impl FnOnce(Time) -> Time,
    ) -> Received {
        self.on_frame_checked(now, frame, timing, ack_tag, true, jitter)
    }

    /// Like [`Arq::on_frame`], with `is_bound` indicating whether `frame`'s
    /// sender address and boot epoch match an active neighbor binding.
    pub fn on_frame_checked(
        &mut self,
        now: Time,
        frame: Frame,
        timing: &Timing,
        ack_tag: Option<C>,
        is_bound: bool,
        jitter: impl FnOnce(Time) -> Time,
    ) -> Received {
        let me = self.me;
        match frame {
            Frame::Data {
                src,
                boot,
                seq,
                idx,
                total,
                left,
                rx,
                chunk,
            } => {
                if !rx.is_empty() && !rx.contains(&me) {
                    return Received::Nothing;
                }
                let push = self
                    .reasm
                    .push_checked(now, src, boot, seq, idx, total, &chunk, is_bound);
                if rx.is_empty() {
                    return Received::Broadcast(match push {
                        Push::Complete(m) => Some(m),
                        _ => None,
                    });
                }
                if push == Push::Full {
                    return Received::Data {
                        push,
                        feedback: FeedbackDue {
                            from: src,
                            boot,
                            seq,
                            total,
                            epoch: 0,
                            after: 0,
                            repeat: false,
                            hold: 0,
                        },
                    };
                }
                // Replacement under reassembly pressure also retires the old
                // receiver state. Amortize the sweep over new transfer records.
                if self.rx.len() > 2 * self.reasm.records() {
                    self.rx.retain(|&(s, b, q), _| self.reasm.has(s, b, q));
                }
                let st = self.rx.entry((src, boot, seq)).or_default();
                // Count slots for this fragment count, including across
                // interleaved transfers with the same outer sequence.
                let rounds = self
                    .reasm
                    .get(src, boot, seq, total)
                    .map_or(0, |p| p.feedback_rounds);
                let duplicate = push == Push::Duplicate;
                if duplicate
                    && (rounds >= self.feedback_round_limit
                        || (st.total == total
                            && st.pending_left.is_some_and(|remaining| left >= remaining)))
                {
                    return Received::Nothing;
                }
                st.pending_left = Some(left);
                // Wait out the rest of this burst, then answer in our
                // position's slot of the receiver list, so listed receivers
                // (hidden from each other or not) never collide.
                let rest = timing.burst_gap * Time::from(left);
                let pos = rx.iter().position(|a| *a == me).unwrap_or(0) as Time;
                let delay = rest + timing.floor + pos * timing.slot + jitter(timing.floor);
                let relay_after = rest + 2 * timing.floor + rx.len() as Time * timing.slot;
                let cap = 2 * timing.burst_gap
                    + 2 * timing.floor
                    + (rx.len() as Time).min(8) * timing.slot;
                let hold = if rx.len() == 1 && left == 0 {
                    delay
                } else {
                    relay_after
                }
                .min(cap);
                if st.last_feedback > st.last_data || st.total != total {
                    // A new round began: NACKs overheard so far belong to
                    // the previous round.
                    st.overheard = [0; 32];
                }
                st.total = total;
                if matches!(push, Push::Complete(_)) {
                    st.overheard = [0; 32];
                    st.multicast_rx.clear();
                } else if rx.len() > 1 {
                    st.multicast_rx = rx;
                } else {
                    st.multicast_rx.clear();
                }
                st.last_data = now;
                if ack_tag.is_some() {
                    st.ack_tag = ack_tag;
                }
                st.epoch += 1;
                Received::Data {
                    push,
                    feedback: FeedbackDue {
                        from: src,
                        boot,
                        seq,
                        total,
                        epoch: st.epoch,
                        after: delay,
                        hold,
                        repeat: duplicate,
                    },
                }
            }
            Frame::Ack { src, to, boot, seq } => {
                if to == me
                    && let Some(t) = self.tx.get_mut(&seq)
                    && t.boot == boot
                    && let Some(r) = t.pending.get_mut(&src)
                {
                    *r = Resp::Complete;
                    if t.heard.insert(src) {
                        return Received::Answered(src);
                    }
                }
                Received::Nothing
            }
            Frame::Nack {
                src,
                to,
                boot,
                seq,
                total,
                missing,
            } => {
                let total = usize::from(total);
                let missing: BTreeSet<u8> = missing.into_iter().collect();
                if to == me {
                    // A NACK for a different fragment count isn't about this
                    // message (a receiver's stale partial under a reused
                    // sequence number, or a damaged frame), and an index past
                    // the count names no fragment: neither is repaired. That
                    // receiver then counts as silent.
                    // A NACK queued before the burst finished can follow the
                    // receiver's ACK; once it has ACKed this round, keep it.
                    if let Some(t) = self.tx.get_mut(&seq)
                        && t.boot == boot
                        && total == t.chunks.len()
                        && !missing.is_empty()
                        && missing.iter().all(|i| usize::from(*i) < total)
                        && let Some(r) = t.pending.get_mut(&src)
                        && *r != Resp::Complete
                    {
                        *r = Resp::Missing(missing);
                        if t.heard.insert(src) {
                            return Received::Answered(src);
                        }
                    }
                } else if src != me
                    && let Some(st) = self.rx.get_mut(&(to, boot, seq))
                    && !st.multicast_rx.is_empty()
                    && st.multicast_rx.contains(&src)
                    && total == usize::from(st.total)
                    && self.reasm.has_partial(to, boot, seq, st.total)
                {
                    for i in missing {
                        if usize::from(i) < total {
                            st.overheard[usize::from(i) / 8] |= 1 << (i % 8);
                        }
                    }
                }
                Received::Nothing
            }
            // The network layer's, handled by the driver.
            Frame::Reply { .. } | Frame::Probe { .. } | Frame::Pong { .. } => Received::Nothing,
        }
    }

    /// The driver took a Reply from `from` for transfer `seq` (its tag and
    /// boot epoch already checked): the receiver decided the message, so
    /// it holds all of it, and counts as having ACKed this round. Nothing
    /// if the transfer isn't in flight to `from`.
    pub fn replied(&mut self, boot: u16, seq: u16, from: Addr) {
        if let Some(t) = self.tx.get_mut(&seq)
            && t.boot == boot
            && let Some(r) = t.pending.get_mut(&from)
        {
            *r = Resp::Complete;
        }
    }

    /// The driver evicted this transfer's pending feedback slot. Its next
    /// retry may schedule a replacement, even with the same remaining count.
    pub fn cancel_feedback(&mut self, from: Addr, boot: u16, seq: u16) {
        if let Some(st) = self.rx.get_mut(&(from, boot, seq)) {
            st.pending_left = None;
        }
    }

    /// A feedback slot came up. `None`: nothing to say (the transfer moved
    /// on since that slot was set, or its reassembly state is gone).
    pub fn feedback(
        &mut self,
        now: Time,
        from: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        epoch: u64,
    ) -> Option<Feedback<C>> {
        let st = self.rx.get_mut(&(from, boot, seq))?;
        if st.epoch != epoch {
            return None;
        }
        st.last_feedback = now;
        st.pending_left = None;
        let ack_tag = st.ack_tag;
        let overheard = std::mem::take(&mut st.overheard);
        let p = self.reasm.get(from, boot, seq, total)?;
        let missing = p.missing();
        if missing.is_empty() {
            self.reasm.note_feedback(from, boot, seq, total);
            return Some(Feedback::Ack {
                frame: Frame::Ack {
                    src: self.me,
                    to: from,
                    boot,
                    seq,
                }
                .encode(),
                tag: ack_tag,
            });
        }
        if missing
            .iter()
            .all(|&i| (overheard[usize::from(i) / 8] & (1 << (i % 8))) != 0)
        {
            return Some(Feedback::Suppressed);
        }
        self.reasm.note_feedback(from, boot, seq, total);
        Some(Feedback::Nack {
            frame: nack(self.me, from, boot, seq, total, &missing).encode(),
        })
    }

    /// The feedback wait after `round` of transfer `seq` is over: settle
    /// each receiver. A receiver silent for `absent_rounds` rounds is
    /// given up on, and everyone left is after `round_cap` rounds. `None`:
    /// no such transfer, or it is already past `round`.
    pub fn evaluate(
        &mut self,
        seq: u16,
        round: u32,
        absent_rounds: u32,
        round_cap: u32,
    ) -> Option<Eval<C>> {
        let t = self.tx.get_mut(&seq)?;
        if t.round != round {
            return None;
        }
        let mut union = BTreeSet::new();
        let mut failed = Vec::new();
        let mut absent = Vec::new();
        // A silent receiver may have suppressed its NACK because it heard
        // another one covering its gaps: silence only counts as absence in
        // rounds where nobody NACKed.
        let any_nack = t.pending.values().any(|r| matches!(r, Resp::Missing(_)));
        let mut completed = Vec::new();
        let silent = &mut t.silent;
        t.pending.retain(|a, r| match r {
            Resp::Complete => {
                completed.push(*a);
                false
            }
            Resp::Missing(s) => {
                union.extend(s.iter().copied());
                silent.insert(*a, 0);
                true
            }
            Resp::None => {
                let s = silent.entry(*a).or_insert(0);
                if !any_nack {
                    *s += 1;
                }
                if *s >= absent_rounds {
                    failed.push(*a);
                    absent.push(*a);
                    false
                } else {
                    true
                }
            }
        });
        if t.round + 1 >= round_cap {
            failed.extend(t.pending.keys().copied());
            t.pending.clear();
        }
        t.gaps = union;
        let eval = Eval {
            msg: t.msg.clone(),
            tag: t.tag,
            completed,
            failed,
            absent,
            finished: t.pending.is_empty(),
        };
        if eval.finished {
            self.tx.remove(&seq);
        }
        Some(eval)
    }

    /// Start the repair round of transfer `seq` after an [`Arq::evaluate`]
    /// that didn't finish it: the union of the gaps receivers reported, to
    /// the receivers still pending. Receivers that stayed silent either
    /// heard nothing (then a NACK-free round resends everything) or
    /// suppressed their NACK because an overheard one covered their gaps.
    /// `None`: the transfer is gone.
    pub fn next_round(&mut self, seq: u16) -> Option<Round> {
        let t = self.tx.get_mut(&seq)?;
        let (me, boot) = (self.me, t.boot);
        let total = t.chunks.len();
        let union = std::mem::take(&mut t.gaps);
        let set: Vec<u8> = if union.is_empty() {
            (0..total as u8).collect()
        } else {
            union.into_iter().collect()
        };
        t.round += 1;
        let rx: Vec<Addr> = t.pending.keys().copied().collect();
        for r in t.pending.values_mut() {
            *r = Resp::None;
        }
        let frames = set
            .iter()
            .enumerate()
            .map(|(k, &i)| {
                Frame::Data {
                    src: me,
                    boot,
                    seq,
                    idx: i,
                    total: total as u8,
                    left: (set.len() - 1 - k) as u8,
                    rx: rx.clone(),
                    chunk: t.chunks[i as usize].clone(),
                }
                .encode()
            })
            .collect();
        Some(Round {
            round: t.round,
            frames,
        })
    }

    /// Drop partial messages untouched since `before`, and the feedback
    /// state of transfers no longer being reassembled.
    pub fn prune(&mut self, before: Time) {
        self.prune_split(before, before);
    }

    /// Drop completed records untouched since `completed_before` and incomplete
    /// partials untouched since `incomplete_before`, plus stale feedback state.
    pub fn prune_split(&mut self, completed_before: Time, incomplete_before: Time) {
        self.reasm.prune_split(completed_before, incomplete_before);
        let reasm = &self.reasm;
        self.rx.retain(|k, _| reasm.has(k.0, k.1, k.2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::LORA_CAPS;

    /// The simulator's defaults.
    const ABSENT_ROUNDS: u32 = 5;
    const ROUND_CAP: u32 = 12;
    /// Boot epoch of the sender in these tests.
    const BOOT: u16 = 7;

    const TIMING: Timing = Timing {
        floor: 10,
        slot: 100,
        burst_gap: 1000,
        wait_base: 5000,
        wait_per_rx: 100,
    };

    fn data(f: &[u8]) -> (u8, Vec<Addr>) {
        match Frame::decode(f).unwrap() {
            Frame::Data { idx, rx, .. } => (idx, rx),
            f => panic!("{f:?}"),
        }
    }

    fn sent(s: Started) -> (u16, Vec<Vec<u8>>) {
        match s {
            Started::Sent {
                seq,
                frames,
                reliable: true,
            } => (seq, frames),
            s => panic!("{s:?}"),
        }
    }

    fn take(a: &mut Arq<()>, f: Frame) -> Received {
        a.on_frame(0, f, &TIMING, None, |_| 0)
    }

    #[test]
    fn a_sequence_wrap_takes_the_next_epoch() {
        let mut a: Arq<()> = Arq::new(2, BOOT, 1 << 14);
        a.next_seq = u32::from(u16::MAX);
        let seq_of = |s: Started| match s {
            Started::Sent { seq, .. } => seq,
            s => panic!("{s:?}"),
        };
        let first = a.start(LORA_CAPS, vec![1], b"x".to_vec(), ());
        assert_eq!((seq_of(first), a.boot()), (u16::MAX, BOOT));
        let next = a.start(LORA_CAPS, vec![], b"x".to_vec(), ());
        assert_eq!((seq_of(next), a.boot()), (0, BOOT + 1));
        let round = a.next_round(u16::MAX).unwrap();
        assert!(matches!(
            Frame::decode(&round.frames[0]),
            Ok(Frame::Data {
                boot: BOOT,
                seq: u16::MAX,
                ..
            })
        ));
        let ack = |boot| Frame::Ack {
            src: 1,
            to: 2,
            boot,
            seq: u16::MAX,
        };
        assert_eq!(take(&mut a, ack(BOOT + 1)), Received::Nothing);
        assert!(!a.acked(u16::MAX, 1));
        assert_eq!(take(&mut a, ack(BOOT)), Received::Answered(1));
        assert!(a.acked(u16::MAX, 1));
    }

    #[test]
    fn repair_resends_only_the_union_of_gaps() {
        // Node 2 sends 3 fragments to [1, 3], with 8 B kept for a link tag.
        let caps = LinkCaps {
            mtu: LORA_CAPS.mtu - 8,
            ..LORA_CAPS
        };
        let mut a: Arq<()> = Arq::new(2, BOOT, 1 << 14);
        let (seq, frames) = sent(a.start(caps, vec![1, 3], vec![7; 690], ()));
        assert_eq!(frames.len(), 3);
        let t = a.tx.get_mut(&seq).unwrap();
        t.pending.insert(1, Resp::Missing(BTreeSet::from([0])));
        t.pending.insert(3, Resp::Missing(BTreeSet::from([2])));
        let e = a.evaluate(seq, 0, ABSENT_ROUNDS, ROUND_CAP).unwrap();
        assert!(!e.finished && e.completed.is_empty() && e.failed.is_empty());
        let r = a.next_round(seq).unwrap();
        assert_eq!(r.round, 1);
        let resent: Vec<(u8, Vec<Addr>)> = r.frames.iter().map(|f| data(f)).collect();
        assert_eq!(
            resent,
            [(0, vec![1, 3]), (2, vec![1, 3])],
            "fragment 1 was held by both"
        );
        // A completed receiver drops out of the next round's list.
        let t = a.tx.get_mut(&seq).unwrap();
        t.pending.insert(1, Resp::Complete);
        t.pending.insert(3, Resp::Missing(BTreeSet::from([2])));
        let e = a.evaluate(seq, 1, ABSENT_ROUNDS, ROUND_CAP).unwrap();
        assert_eq!(e.completed, [1]);
        let r = a.next_round(seq).unwrap();
        let resent: Vec<(u8, Vec<Addr>)> = r.frames.iter().map(|f| data(f)).collect();
        assert_eq!(resent, [(2, vec![3])]);
    }

    #[test]
    fn nack_suppressed_only_when_covered() {
        let mut b: Arq<()> = Arq::new(2, 0, 1 << 14);
        // Holds fragment 0 of 3 from addr 1 (multicast [2, 3]); gaps are {1, 2}.
        let data = Frame::Data {
            src: 1,
            boot: BOOT,
            seq: 5,
            idx: 0,
            total: 3,
            left: 2,
            rx: vec![2, 3],
            chunk: vec![1; 10],
        };
        let Received::Data { feedback, .. } = take(&mut b, data) else {
            panic!("expected data");
        };
        // Overheard NACK from co-listed multicast receiver 3 covering only {1}:
        // does not suppress {1, 2}.
        take(&mut b, nack(3, 1, BOOT, 5, 3, &[1]));
        assert!(matches!(
            b.feedback(0, 1, BOOT, 5, 3, feedback.epoch),
            Some(Feedback::Nack { .. })
        ));
        // Another round where co-listed receiver 3 covers {0, 1, 2}: suppresses.
        let st = b.rx.get_mut(&(1, BOOT, 5)).unwrap();
        st.epoch += 1;
        let epoch2 = st.epoch;
        take(&mut b, nack(3, 1, BOOT, 5, 3, &[0, 1, 2]));
        assert_eq!(
            b.feedback(0, 1, BOOT, 5, 3, epoch2),
            Some(Feedback::Suppressed)
        );
    }

    #[test]
    fn overheard_nack_ignored_for_unicast_and_unlisted_sources() {
        let mut b: Arq<()> = Arq::new(2, 0, 1 << 14);
        // Unicast transfer [2] from addr 1, missing {1, 2}.
        let unicast = Frame::Data {
            src: 1,
            boot: BOOT,
            seq: 9,
            idx: 0,
            total: 3,
            left: 2,
            rx: vec![2],
            chunk: vec![1; 10],
        };
        let Received::Data { feedback, .. } = take(&mut b, unicast) else {
            panic!("expected data");
        };
        // Spoofed overheard NACK from peer 99 covering all fragments must NOT
        // suppress unicast NACK.
        take(&mut b, nack(99, 1, BOOT, 9, 3, &[0, 1, 2]));
        assert!(matches!(
            b.feedback(0, 1, BOOT, 9, 3, feedback.epoch),
            Some(Feedback::Nack { .. })
        ));

        // Multicast [2, 3]: NACK from unlisted addr 99 or mismatched total is ignored.
        let mcast = Frame::Data {
            src: 1,
            boot: BOOT,
            seq: 10,
            idx: 0,
            total: 3,
            left: 2,
            rx: vec![2, 3],
            chunk: vec![1; 10],
        };
        let Received::Data { feedback: fb2, .. } = take(&mut b, mcast) else {
            panic!("expected data");
        };
        take(&mut b, nack(99, 1, BOOT, 10, 3, &[1, 2]));
        take(&mut b, nack(3, 1, BOOT, 10, 4, &[1, 2]));
        take(&mut b, nack(2, 1, BOOT, 10, 3, &[1, 2]));
        assert!(matches!(
            b.feedback(0, 1, BOOT, 10, 3, fb2.epoch),
            Some(Feedback::Nack { .. })
        ));
    }

    #[test]
    fn nack_for_another_fragment_count_is_not_repaired() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, frames) = sent(a.start(LORA_CAPS, vec![2], vec![1; 300], ()));
        assert_eq!(frames.len(), 2);
        // A receiver's stale 5-fragment partial under the same seq.
        let stale = nack(2, 1, BOOT, seq, 5, &[3, 4]);
        assert_eq!(take(&mut a, stale), Received::Nothing);
        // Not built by the decoder: the right count, an index past it.
        let bad = Frame::Nack {
            src: 2,
            to: 1,
            boot: BOOT,
            seq,
            total: 2,
            missing: vec![7],
        };
        assert_eq!(take(&mut a, bad), Received::Nothing);
        assert_eq!(a.tx[&seq].pending[&2], Resp::None);
        // The receiver counts as silent: the next round resends everything.
        assert!(
            !a.evaluate(seq, 0, ABSENT_ROUNDS, ROUND_CAP)
                .unwrap()
                .finished
        );
        assert_eq!(a.next_round(seq).unwrap().frames.len(), 2);
        // A NACK for this message is taken.
        take(&mut a, nack(2, 1, BOOT, seq, 2, &[1]));
        assert_eq!(a.tx[&seq].pending[&2], Resp::Missing(BTreeSet::from([1])));
    }

    #[test]
    fn a_reply_completes_its_receiver_for_the_round() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, _) = sent(a.start(LORA_CAPS, vec![2], vec![1; 300], ()));
        // Not in flight, or not listed: nothing.
        a.replied(BOOT, seq.wrapping_add(1), 2);
        a.replied(BOOT, seq, 3);
        assert_eq!(a.tx[&seq].pending[&2], Resp::None);
        assert!(!a.tx[&seq].pending.contains_key(&3));
        // Its ACK lost, its Reply taken: done, nothing resent.
        assert!(!a.acked(seq, 0));
        a.replied(BOOT, seq, 2);
        assert!(a.acked(seq, 0), "a Reply settles as an ACK does");
        let e = a.evaluate(seq, 0, ABSENT_ROUNDS, ROUND_CAP).unwrap();
        assert_eq!(e.completed, [2]);
        assert!(e.failed.is_empty() && e.finished);
        assert_eq!(a.next_round(seq), None);
        // The transfer is over: a late Reply is nothing.
        a.replied(BOOT, seq, 2);
        assert!(a.idle());
    }

    #[test]
    fn feedback_for_an_earlier_boot_is_ignored() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, _) = sent(a.start(LORA_CAPS, vec![2], vec![1; 300], ()));
        // Feedback for the same seq, sent to this node before it restarted.
        let ack = Frame::Ack {
            src: 2,
            to: 1,
            boot: BOOT - 1,
            seq,
        };
        take(&mut a, ack);
        take(&mut a, nack(2, 1, BOOT - 1, seq, 2, &[1]));
        assert_eq!(a.tx[&seq].pending[&2], Resp::None);
        let ack = Frame::Ack {
            src: 2,
            to: 1,
            boot: BOOT,
            seq,
        };
        take(&mut a, ack);
        assert_eq!(a.tx[&seq].pending[&2], Resp::Complete);
    }

    #[test]
    fn a_restarted_sender_is_delivered_not_taken_for_a_duplicate() {
        let mut b: Arq<()> = Arq::new(2, 0, 1 << 14);
        let mut deliver = |boot: u16, msg: &[u8]| {
            let mut a: Arq<()> = Arq::new(1, boot, 1 << 14);
            let (seq, frames) = sent(a.start(LORA_CAPS, vec![2], msg.to_vec(), ()));
            assert_eq!(seq, 0, "a fresh sender starts at 0");
            match take(&mut b, Frame::decode(&frames[0]).unwrap()) {
                Received::Data { push, .. } => Some(push),
                Received::Nothing => None,
                r => panic!("{r:?}"),
            }
        };
        assert_eq!(
            deliver(BOOT, b"before"),
            Some(Push::Complete(b"before".to_vec()))
        );
        assert_eq!(deliver(BOOT, b"same epoch"), None);
        assert_eq!(
            deliver(BOOT + 1, b"after restart"),
            Some(Push::Complete(b"after restart".to_vec()))
        );
    }

    /// A frame with a wrong fragment count sent ahead of a transfer
    /// (`spec/link.md`, Receiving data) opens a record of its own: the
    /// real transfer completes, and its feedback is about its own count.
    #[test]
    fn a_wrong_count_sent_first_does_not_block_the_transfer() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let mut b: Arq<()> = Arq::new(2, 0, 1 << 14);
        let (seq, frames) = sent(a.start(LORA_CAPS, vec![2], vec![1; 300], ()));
        assert_eq!(frames.len(), 2);
        let forged = Frame::Data {
            src: 1,
            boot: BOOT,
            seq,
            idx: 0,
            total: 5,
            left: 0,
            rx: vec![2],
            chunk: vec![9],
        };
        assert!(matches!(
            take(&mut b, forged),
            Received::Data {
                push: Push::Partial,
                ..
            }
        ));
        let mut last = None;
        for f in &frames {
            last = Some(take(&mut b, Frame::decode(f).unwrap()));
        }
        let Some(Received::Data { push, feedback, .. }) = last else {
            panic!("{last:?}");
        };
        assert_eq!(push, Push::Complete(vec![1; 300]));
        assert_eq!(feedback.total, 2);
        let fb = b.feedback(0, 1, BOOT, seq, feedback.total, feedback.epoch);
        assert!(matches!(fb, Some(Feedback::Ack { .. })), "{fb:?}");
        // The sender takes it.
        let Some(Feedback::Ack { frame, .. }) = fb else {
            unreachable!()
        };
        take(&mut a, Frame::decode(&frame).unwrap());
        assert_eq!(a.tx[&seq].pending[&2], Resp::Complete);
    }

    #[test]
    fn too_many_receivers_is_too_large_not_a_panic() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let rx: Vec<Addr> = (2..200).collect();
        assert_eq!(a.start(LORA_CAPS, rx, vec![1; 10], ()), Started::TooLarge);
        assert!(a.idle());
    }

    fn ack(src: Addr, seq: u16) -> Frame {
        Frame::Ack {
            src,
            to: 1,
            boot: BOOT,
            seq,
        }
    }

    #[test]
    fn a_round_is_answered_once_every_pending_receiver_has_answered() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, frames) = sent(a.start(LORA_CAPS, vec![2, 3], vec![1; 300], ()));
        assert_eq!(frames.len(), 2);
        assert_eq!(a.unanswered(seq, 0), Some(2));
        assert_eq!(a.unanswered(seq, 1), None, "not at that round");
        assert_eq!(a.unanswered(seq + 1, 0), None, "no such transfer");
        // Ignored feedback doesn't count: another fragment count, another
        // boot, not addressed here, not a listed receiver.
        take(&mut a, nack(2, 1, BOOT, seq, 5, &[3]));
        take(&mut a, nack(2, 1, BOOT - 1, seq, 2, &[1]));
        take(&mut a, nack(2, 9, BOOT, seq, 2, &[1]));
        take(&mut a, ack(4, seq));
        assert_eq!(a.unanswered(seq, 0), Some(2));
        // A NACK is an answer; an ACK after it replaces it.
        take(&mut a, nack(2, 1, BOOT, seq, 2, &[1]));
        assert_eq!(a.unanswered(seq, 0), Some(1));
        take(&mut a, ack(2, seq));
        assert_eq!(a.unanswered(seq, 0), Some(1));
        // A NACK after the same receiver's ACK is still ignored.
        take(&mut a, nack(2, 1, BOOT, seq, 2, &[0]));
        assert_eq!(a.tx[&seq].pending[&2], Resp::Complete);
        take(&mut a, nack(3, 1, BOOT, seq, 2, &[0]));
        assert_eq!(a.unanswered(seq, 0), Some(0));
        assert!(!a.acked(seq, 0), "a NACK is an answer, not an ACK");
        // Settling then is the same as settling at the end of the wait.
        let e = a.evaluate(seq, 0, ABSENT_ROUNDS, ROUND_CAP).unwrap();
        assert_eq!((e.completed, e.finished), (vec![2], false));
        // The repair round starts unanswered, for those left.
        let r = a.next_round(seq).unwrap();
        assert_eq!(a.unanswered(seq, 0), None);
        assert_eq!(a.unanswered(seq, r.round), Some(1));
        assert!(!a.acked(seq, r.round));
        take(&mut a, ack(3, seq));
        assert_eq!(a.unanswered(seq, r.round), Some(0));
        assert!(a.acked(seq, r.round) && !a.acked(seq, 0) && !a.acked(seq + 1, 0));
        assert!(
            a.evaluate(seq, r.round, ABSENT_ROUNDS, ROUND_CAP)
                .unwrap()
                .finished
        );
        assert_eq!(a.unanswered(seq, r.round), None, "transfer gone");
    }

    #[test]
    fn a_suppressed_receiver_leaves_the_round_unanswered() {
        // Nodes 2 and 3 both miss fragment 1; 3 overhears 2's NACK.
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, frames) = sent(a.start(LORA_CAPS, vec![2, 3], vec![1; 300], ()));
        let mut c: Arq<()> = Arq::new(3, 0, 1 << 14);
        let Received::Data { feedback, .. } = take(&mut c, Frame::decode(&frames[0]).unwrap())
        else {
            panic!("not data");
        };
        let n = nack(2, 1, BOOT, seq, 2, &[1]);
        take(&mut c, n.clone());
        take(&mut a, n);
        let fb = c.feedback(
            1,
            feedback.from,
            feedback.boot,
            seq,
            feedback.total,
            feedback.epoch,
        );
        assert_eq!(fb, Some(Feedback::Suppressed));
        assert_eq!(a.unanswered(seq, 0), Some(1), "only the wait settles it");
        // At the end of the wait the silent receiver isn't counted absent.
        let e = a.evaluate(seq, 0, 1, ROUND_CAP).unwrap();
        assert!(e.failed.is_empty() && !e.finished);
        let r = a.next_round(seq).unwrap();
        assert_eq!(r.frames.len(), 1);
        assert_eq!(a.unanswered(seq, r.round), Some(2));
    }

    #[test]
    fn stale_evaluation_and_feedback_are_ignored() {
        let mut a: Arq<()> = Arq::new(1, BOOT, 1 << 14);
        let (seq, frames) = sent(a.start(LORA_CAPS, vec![2], vec![1; 10], ()));
        assert!(a.evaluate(seq, 1, ABSENT_ROUNDS, ROUND_CAP).is_none());
        assert!(a.evaluate(seq + 1, 0, ABSENT_ROUNDS, ROUND_CAP).is_none());
        let mut b: Arq<()> = Arq::new(2, 0, 1 << 14);
        let Received::Data { feedback, push, .. } =
            take(&mut b, Frame::decode(&frames[0]).unwrap())
        else {
            panic!("not data");
        };
        assert_eq!(push, Push::Complete(vec![1; 10]));
        let FeedbackDue {
            from,
            boot,
            seq,
            total,
            epoch,
            ..
        } = feedback;
        assert_eq!(boot, BOOT);
        assert!(b.feedback(1, from, boot, seq, total, epoch + 1).is_none());
        assert!(matches!(
            b.feedback(1, from, boot, seq, total, epoch),
            Some(Feedback::Ack { .. })
        ));
    }

    /// Unbound 1-byte `[0x59]` broadcast floods must not evict honest bound
    /// neighbors' completed ARQ records (`I1`), and unbound multi-fragment
    /// partial floods LRU-evict oldest unbound partials instead of permanently
    /// blocking new unbound LinkHellos (`I6`).
    #[test]
    fn unbound_broadcast_flood_isolates_bound_completions_and_lru_evicts_partials() {
        let mut rx: Arq<()> = Arq::new(1, 0, 1 << 16);
        let t = TIMING;

        // Bound neighbor 2 completes an acknowledged transfer.
        let bound_frame = Frame::Data {
            src: 2,
            boot: BOOT,
            seq: 1,
            idx: 0,
            total: 1,
            left: 0,
            rx: vec![1],
            chunk: b"honest-bound".to_vec(),
        };
        assert!(matches!(
            rx.on_frame_checked(1, bound_frame, &t, None, true, |_| 0),
            Received::Data {
                push: Push::Complete(_),
                ..
            }
        ));
        assert!(rx.reassembly().completed(2, BOOT, 1, 1));

        // Flood > MAX_COMPLETED_RECORDS single-fragment unbound `[0x59]` broadcasts.
        for i in 0..2500u16 {
            let f = Frame::Data {
                src: 100 + (i % 500),
                boot: 1,
                seq: i,
                idx: 0,
                total: 1,
                left: 0,
                rx: vec![],
                chunk: vec![0x59],
            };
            assert!(matches!(
                rx.on_frame_checked(10 + Time::from(i), f, &t, None, false, |_| 0),
                Received::Broadcast(Some(_))
            ));
        }
        // Bound neighbor's completed record MUST still be retained!
        assert!(
            rx.reassembly().completed(2, BOOT, 1, 1),
            "unbound broadcasts must never evict bound completed ARQ records"
        );

        // Fill MAX_UNBOUND_PARTIALS incomplete unbound partials, then send one
        // more fresh unbound 2-fragment LinkHello: it must evict the oldest
        // unbound partial and complete cleanly (`I6`).
        for i in 0..crate::MAX_UNBOUND_PARTIALS as u16 {
            let f = Frame::Data {
                src: 200 + i,
                boot: 1,
                seq: 0,
                idx: 0,
                total: 2,
                left: 1,
                rx: vec![],
                chunk: vec![0x59, i as u8],
            };
            assert!(matches!(
                rx.on_frame_checked(5000 + Time::from(i), f, &t, None, false, |_| 0),
                Received::Broadcast(None)
            ));
        }
        let fresh0 = Frame::Data {
            src: 999,
            boot: 1,
            seq: 0,
            idx: 0,
            total: 2,
            left: 1,
            rx: vec![],
            chunk: vec![0x59, 0xaa],
        };
        let fresh1 = Frame::Data {
            src: 999,
            boot: 1,
            seq: 0,
            idx: 1,
            total: 2,
            left: 0,
            rx: vec![],
            chunk: vec![0xbb],
        };
        assert!(matches!(
            rx.on_frame_checked(6000, fresh0, &t, None, false, |_| 0),
            Received::Broadcast(None)
        ));
        assert_eq!(
            rx.on_frame_checked(6001, fresh1, &t, None, false, |_| 0),
            Received::Broadcast(Some(vec![0x59, 0xaa, 0xbb]))
        );
        // Oldest unbound partial (src = 200) was evicted.
        assert!(!rx.reassembly().has_partial(200, 1, 0, 2));
    }
}
