//! Stateful fuzzer for `mesh_link::arq::Arq` (spec/link.md).
//!
//! Drives interleaved sending (`start`, `pop_backlog`, `evaluate`, `next_round`,
//! `replied`, `abort`) and receiving (`on_frame` with both raw wire frames and
//! targeted protocol frames, `feedback`, `prune`), checking:
//! - Never panics.
//! - Reassembly memory never exceeds `reassembly_cap` and drains to 0 on full
//!   `prune(u64::MAX)`.
//! - Every frame emitted by `start`, `next_round`, and `feedback` decodes back
//!   via `Frame::decode`, re-encodes identically, and obeys MTU where applicable.
//! - `Eval` results have disjoint `completed`/`failed`, `absent` is a subset of
//!   `failed`, and `finished` agrees with `idle()` / `receivers()`.
//! - `abort()` always leaves `Arq` idle with an empty backlog.
#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use mesh_link::arq::{Arq, Feedback, FeedbackDue, Received, Started, Timing};
use mesh_link::{Addr, Frame, LORA_CAPS, LinkCaps, REASSEMBLY_CAP, Time, UDP_CAPS};

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u16(&mut self) -> Option<u16> {
        let b0 = self.byte()?;
        let b1 = self.byte()?;
        Some(u16::from_be_bytes([b0, b1]))
    }

    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let take = n.min(self.0.len());
        let (head, tail) = self.0.split_at(take);
        self.0 = tail;
        head
    }
}

const TIMING: Timing = Timing {
    floor: 10,
    slot: 100,
    burst_gap: 1000,
    wait_base: 5000,
    wait_per_rx: 100,
};

fn check_wire_frame(bytes: &[u8]) -> Frame {
    let f = Frame::decode(bytes).expect("Arq emitted invalid frame");
    assert_eq!(f.encode(), bytes, "Arq frame did not roundtrip");
    f
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor(data);
    let Some(boot) = cur.u16() else { return };
    let Some(cap_b) = cur.byte() else { return };
    let reasm_cap = if cap_b & 1 == 0 {
        usize::from(cap_b) * 16
    } else {
        REASSEMBLY_CAP
    };

    let me: Addr = 1;
    let mut arq: Arq<u32> = Arq::new(me, boot, reasm_cap);
    let mut now: Time = 0;
    let mut active: Option<(u16, u32)> = None;
    let mut feedbacks: Vec<FeedbackDue> = Vec::new();
    let mut next_tag: u32 = 0;

    for _ in 0..128 {
        let Some(op) = cur.byte() else { break };
        now = now.saturating_add(u64::from(op >> 4)).min(u64::MAX - 1);

        match op & 0x07 {
            // Start a transfer (broadcast or reliable).
            0 => {
                let Some(cfg) = cur.byte() else { break };
                let Some(rx_n) = cur.byte() else { break };
                let Some(msg_len) = cur.byte() else { break };
                let caps = match cfg & 0x03 {
                    0 => LORA_CAPS,
                    1 => UDP_CAPS,
                    2 => LinkCaps {
                        mtu: 20,
                        ..LORA_CAPS
                    },
                    _ => LinkCaps {
                        mtu: 64,
                        ..LORA_CAPS
                    },
                };
                let rx_count = usize::from(rx_n & 0x07);
                let mut rx = Vec::with_capacity(rx_count);
                for _ in 0..rx_count {
                    let Some(a) = cur.byte() else { break };
                    rx.push(Addr::from(a & 0x07));
                }
                let msg_scale = if cfg & 0x04 != 0 { 8 } else { 1 };
                let msg = vec![cfg; usize::from(msg_len) * msg_scale];
                let tag = next_tag;
                next_tag = next_tag.wrapping_add(1);

                let was_idle = arq.idle();
                match arq.start(caps, rx.clone(), msg, tag) {
                    Started::Backlogged => {
                        assert!(!rx.is_empty() && !was_idle);
                    }
                    Started::Sent {
                        seq,
                        frames,
                        reliable,
                    } => {
                        assert!(!frames.is_empty());
                        for raw in &frames {
                            assert!(raw.len() <= caps.mtu);
                            let f = check_wire_frame(raw);
                            assert!(matches!(f, Frame::Data { .. }));
                        }
                        if reliable {
                            assert!(!arq.idle());
                            assert_eq!(arq.tag(seq), Some(tag));
                            assert!(arq.receivers(seq).is_some_and(|n| n > 0));
                            active = Some((seq, 0));
                        }
                    }
                    Started::TooLarge => {}
                }
            }
            // Feed a raw wire frame through `Frame::decode` into `on_frame`.
            1 => {
                let Some(len_b) = cur.byte() else { break };
                let raw = cur.bytes(usize::from(len_b));
                if let Ok(frame) = Frame::decode(raw) {
                    let jitter_b = cur.byte().unwrap_or(0);
                    let recv = arq.on_frame(now, frame, &TIMING, Some(next_tag), |floor| {
                        u64::from(jitter_b) % (floor + 1)
                    });
                    if let Received::Data { feedback, .. } = recv
                        && feedbacks.len() < 32
                    {
                        feedbacks.push(feedback);
                    }
                }
            }
            // Feed a structured Data frame targeting `me` (or broadcast).
            2 => {
                let Some(flags) = cur.byte() else { break };
                let Some(src_b) = cur.byte() else { break };
                let Some(seq_b) = cur.byte() else { break };
                let Some(total_b) = cur.byte() else { break };
                let Some(idx_b) = cur.byte() else { break };
                let Some(len_b) = cur.byte() else { break };
                let chunk = cur.bytes(usize::from(len_b & 0x3F)).to_vec();
                let total = (total_b % 5).max(1);
                let idx = if flags & 0x01 == 0 {
                    idx_b % total
                } else {
                    idx_b // intentionally allows idx >= total
                };
                let left = (flags >> 4) % total;
                let rx = match flags & 0x06 {
                    0 => vec![],
                    2 => vec![me],
                    4 => vec![2, me, 3],
                    _ => vec![2, 3],
                };
                let frame = Frame::Data {
                    src: Addr::from(src_b & 0x03),
                    boot: if flags & 0x08 == 0 {
                        boot
                    } else {
                        boot.wrapping_add(1)
                    },
                    seq: u16::from(seq_b & 0x07),
                    idx,
                    total,
                    left,
                    rx,
                    chunk,
                };
                let recv = arq.on_frame(now, frame, &TIMING, Some(next_tag), |_| 0);
                if let Received::Data { feedback, .. } = recv
                    && feedbacks.len() < 32
                {
                    feedbacks.push(feedback);
                }
            }
            // Feed targeted Ack or Nack (matching active transfer or arbitrary).
            3 => {
                let Some(flags) = cur.byte() else { break };
                let Some(src_b) = cur.byte() else { break };
                let Some(seq_b) = cur.byte() else { break };
                let seq = if flags & 0x01 == 0 {
                    active.map_or(u16::from(seq_b), |(s, _)| s)
                } else {
                    u16::from(seq_b)
                };
                let f_boot = if flags & 0x02 == 0 {
                    arq.boot()
                } else {
                    arq.boot().wrapping_add(1)
                };
                let to = if flags & 0x04 == 0 {
                    me
                } else {
                    Addr::from((src_b >> 4) & 0x03)
                };
                let src = Addr::from(src_b & 0x07);
                let frame = if flags & 0x08 == 0 {
                    Frame::Ack {
                        src,
                        to,
                        boot: f_boot,
                        seq,
                    }
                } else {
                    let Some(total_b) = cur.byte() else { break };
                    let Some(mask) = cur.byte() else { break };
                    let total = total_b % 8;
                    let missing: Vec<u8> = (0..8).filter(|i| mask & (1 << i) != 0).collect();
                    Frame::Nack {
                        src,
                        to,
                        boot: f_boot,
                        seq,
                        total,
                        missing,
                    }
                };
                assert!(matches!(
                    arq.on_frame(now, frame, &TIMING, None, |_| 0),
                    Received::Nothing | Received::Answered(_)
                ));
            }
            // Fire a feedback slot (recorded or arbitrary).
            4 => {
                let Some(sel) = cur.byte() else { break };
                let due = if !feedbacks.is_empty() && sel & 1 == 0 {
                    feedbacks.swap_remove(usize::from(sel >> 1) % feedbacks.len())
                } else {
                    FeedbackDue {
                        from: Addr::from(sel & 0x03),
                        boot,
                        seq: u16::from((sel >> 2) & 0x07),
                        total: (sel >> 5) % 6,
                        epoch: u64::from(sel & 0x07),
                        after: 0,
                    }
                };
                if let Some(fb) =
                    arq.feedback(now, due.from, due.boot, due.seq, due.total, due.epoch)
                {
                    match fb {
                        Feedback::Ack { frame, .. } => {
                            let f = check_wire_frame(&frame);
                            assert!(matches!(f, Frame::Ack { .. }));
                        }
                        Feedback::Nack { frame } => {
                            let f = check_wire_frame(&frame);
                            assert!(matches!(f, Frame::Nack { .. }));
                        }
                        Feedback::Suppressed => {}
                    }
                }
            }
            // Evaluate the active round (or an arbitrary seq/round).
            5 => {
                let Some(flags) = cur.byte() else { break };
                let Some(absent_b) = cur.byte() else { break };
                let Some(cap_r) = cur.byte() else { break };
                let (seq, round) = if flags & 1 == 0 {
                    active.unwrap_or((u16::from(flags), 0))
                } else {
                    (u16::from(flags >> 4), u32::from(flags & 0x07))
                };
                let absent_rounds = u32::from(absent_b % 6);
                let round_cap = u32::from(cap_r % 6);
                let _ = arq.unanswered(seq, round);
                let _ = arq.acked(seq, round);
                if let Some(eval) = arq.evaluate(seq, round, absent_rounds, round_cap) {
                    let comp: BTreeSet<Addr> = eval.completed.iter().copied().collect();
                    let fail: BTreeSet<Addr> = eval.failed.iter().copied().collect();
                    assert!(
                        comp.is_disjoint(&fail),
                        "receiver both completed and failed: {eval:?}"
                    );
                    assert!(
                        eval.absent.iter().all(|a| fail.contains(a)),
                        "absent receiver not in failed: {eval:?}"
                    );
                    if eval.finished {
                        assert!(arq.receivers(seq).is_none());
                        assert!(arq.idle());
                        if active.is_some_and(|(s, _)| s == seq) {
                            active = None;
                        }
                    } else {
                        assert!(arq.receivers(seq).is_some_and(|n| n > 0));
                    }
                }
            }
            // Start next repair round.
            6 => {
                let Some(sel) = cur.byte() else { break };
                let seq = active.map_or(u16::from(sel), |(s, _)| s);
                if let Some(round) = arq.next_round(seq) {
                    assert!(!round.frames.is_empty());
                    for raw in &round.frames {
                        let f = check_wire_frame(raw);
                        assert!(matches!(f, Frame::Data { .. }));
                    }
                    active = Some((seq, round.round));
                }
            }
            // Replied / pop_backlog / abort / prune / inspect.
            _ => {
                let Some(sub) = cur.byte() else { break };
                match sub & 0x03 {
                    0 => {
                        let seq = active.map_or(u16::from(sub >> 4), |(s, _)| s);
                        arq.replied(arq.boot(), seq, Addr::from((sub >> 2) & 0x07));
                    }
                    1 => {
                        if arq.idle()
                            && let Some((rx, msg, tag)) = arq.pop_backlog()
                            && let Started::Sent {
                                seq,
                                frames,
                                reliable,
                            } = arq.start(LORA_CAPS, rx, msg, tag)
                        {
                            for raw in &frames {
                                check_wire_frame(raw);
                            }
                            if reliable {
                                active = Some((seq, 0));
                            }
                        }
                    }
                    2 => {
                        let _ = arq.in_flight_to(Addr::from((sub >> 2) & 0x07)).count();
                        let _ = arq.abort();
                        assert!(arq.idle());
                        assert!(arq.pop_backlog().is_none());
                        active = None;
                    }
                    _ => {
                        let before = now.saturating_sub(u64::from(sub >> 2));
                        arq.prune(before);
                    }
                }
            }
        }

        assert!(
            arq.reassembly().used() <= reasm_cap,
            "reassembly used {} > cap {}",
            arq.reassembly().used(),
            reasm_cap
        );
    }

    let _ = arq.abort();
    assert!(arq.idle());
    assert!(arq.pop_backlog().is_none());
    arq.prune(u64::MAX);
    assert_eq!(arq.reassembly().used(), 0);
});
