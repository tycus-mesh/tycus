//! Stateful fuzzer for `mesh_link::Reassembly` (spec/link.md).
//!
//! Drives an arbitrary sequence of `push`, `prune`, and `chunk_matches` calls
//! against both small caps and full radio caps (`>= REASSEMBLY_CAP`) and
//! checks:
//! - Never panics.
//! - Global memory accounting (`used()`) never exceeds `cap_bytes` and matches
//!   the exact sum of all live `Partial::bytes`.
//! - Per-sender multi-fragment limits (`MAX_PARTIALS_PER_SENDER` and
//!   `per_sender_cap`) are never exceeded.
//! - Reassembled messages equal the exact concatenation of fragments `0..total`
//!   in order, completed records have `bytes == 0` and empty `missing()`, and
//!   `chunk_matches` accepts every completed fragment.
//! - Duplicate fragments and out-of-range indices never mutate `used()`.
//! - Pruning everything (`prune(u64::MAX)`) leaves `used() == 0` with no leaked
//!   records or hashes.
#![no_main]

use std::collections::{BTreeMap, BTreeSet};

use libfuzzer_sys::fuzz_target;
use mesh_link::{Addr, MAX_PARTIALS_PER_SENDER, Push, REASSEMBLY_CAP, Reassembly};

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let take = n.min(self.0.len());
        let (head, tail) = self.0.split_at(take);
        self.0 = tail;
        Some(head)
    }
}

type Key = (Addr, u16, u16, u8);

struct Shadow {
    chunks: BTreeMap<u8, Vec<u8>>,
    completed: bool,
}

fuzz_target!(|data: &[u8]| {
    let mut cur = Cursor(data);
    let Some(cap_mode) = cur.byte() else {
        return;
    };
    let Some(cap_scale) = cur.byte() else {
        return;
    };
    let cap_bytes = if cap_mode & 1 == 0 {
        // Small caps: 0, 32, 64, ..., 8160 to hit `Push::Full` frequently.
        usize::from(cap_scale) * 32
    } else {
        // At/above REASSEMBLY_CAP to exercise the `cap_bytes / 2` per-sender cap.
        REASSEMBLY_CAP + usize::from(cap_scale) * 64
    };
    let per_sender_cap = if cap_bytes >= REASSEMBLY_CAP {
        cap_bytes / 2
    } else {
        cap_bytes
    };

    let mut r = Reassembly::new(cap_bytes);
    let mut shadow: BTreeMap<Key, Shadow> = BTreeMap::new();
    let mut known_keys: BTreeSet<Key> = BTreeSet::new();
    let mut known_senders: BTreeSet<Addr> = BTreeSet::new();
    let mut now: u64 = 0;

    for _ in 0..256 {
        let Some(op) = cur.byte() else {
            break;
        };
        match op & 0x03 {
            0..=2 => {
                let Some(flags) = cur.byte() else { break };
                let Some(src_b) = cur.byte() else { break };
                let Some(boot_b) = cur.byte() else { break };
                let Some(seq_b) = cur.byte() else { break };
                let Some(total_b) = cur.byte() else { break };
                let Some(idx_b) = cur.byte() else { break };
                let Some(len_b) = cur.byte() else { break };
                let chunk = cur.bytes(usize::from(len_b)).unwrap_or(&[]);

                let dt = u64::from(flags & 0x0F);
                now = now.saturating_add(dt).min(u64::MAX - 1);

                let src: Addr = if flags & 0x10 == 0 {
                    Addr::from(src_b & 0x03)
                } else {
                    Addr::from(src_b)
                };
                let boot: u16 = u16::from(boot_b & 0x03);
                let seq: u16 = u16::from(seq_b & 0x07);
                let total: u8 = if flags & 0x20 == 0 {
                    total_b % 6 // 0..=5: hits 0, 1, and small multi-fragment counts
                } else {
                    total_b // full 0..=255 range
                };
                let idx: u8 = if flags & 0x40 == 0 && total > 0 {
                    idx_b % total
                } else {
                    idx_b // can be >= total
                };

                let key = (src, boot, seq, total);
                known_keys.insert(key);
                known_senders.insert(src);

                let used_before = r.used();
                let was_dup = idx >= total
                    || shadow
                        .get(&key)
                        .is_some_and(|s| s.completed || s.chunks.contains_key(&idx));

                let res = r.push(now, src, boot, seq, idx, total, chunk);
                assert!(
                    r.used() <= cap_bytes,
                    "used {} > cap {}",
                    r.used(),
                    cap_bytes
                );

                if was_dup {
                    assert_eq!(
                        res,
                        Push::Duplicate,
                        "duplicate or idx>=total must return Duplicate"
                    );
                    assert_eq!(r.used(), used_before, "duplicate push mutated used()");
                } else {
                    match res {
                        Push::Partial => {
                            let s = shadow.entry(key).or_insert_with(|| Shadow {
                                chunks: BTreeMap::new(),
                                completed: false,
                            });
                            s.chunks.insert(idx, chunk.to_vec());
                            let p = r.get(src, boot, seq, total).expect("partial present");
                            assert!(!p.missing().is_empty());
                            assert!(!p.missing().contains(&idx));
                            assert!(r.has(src, boot, seq));
                        }
                        Push::Complete(msg) => {
                            let s = shadow.entry(key).or_insert_with(|| Shadow {
                                chunks: BTreeMap::new(),
                                completed: false,
                            });
                            s.chunks.insert(idx, chunk.to_vec());
                            s.completed = true;

                            let expected: Vec<u8> = (0..total)
                                .flat_map(|i| {
                                    s.chunks
                                        .get(&i)
                                        .expect("all fragments present")
                                        .iter()
                                        .copied()
                                })
                                .collect();
                            assert_eq!(msg, expected, "reassembled payload mismatch");

                            let p = r.get(src, boot, seq, total).expect("completed record kept");
                            assert!(p.missing().is_empty());
                            assert_eq!(p.bytes, 0);
                            assert!(r.has(src, boot, seq));
                            for i in 0..total {
                                assert!(
                                    r.chunk_matches(src, boot, seq, total, i, &s.chunks[&i]),
                                    "completed chunk {i} must match its hash"
                                );
                            }
                            let used_after = r.used();
                            assert_eq!(
                                r.push(now, src, boot, seq, idx, total, chunk),
                                Push::Duplicate
                            );
                            assert_eq!(r.used(), used_after);
                        }
                        Push::Duplicate => {
                            panic!(
                                "unexpected Duplicate for unseen valid fragment {key:?} idx={idx}"
                            );
                        }
                        Push::Full => {
                            // Record may have been created empty if overhead fit but chunk didn't;
                            // budgets must still hold.
                        }
                    }
                }
                check_invariants(&r, cap_bytes, per_sender_cap, &known_keys, &known_senders);
            }
            _ => {
                let Some(sub) = cur.byte() else { break };
                if sub & 1 == 0 {
                    let delta = u64::from(sub >> 1);
                    let before = now.saturating_sub(delta);
                    r.prune(before);
                    shadow.retain(|&(s, b, q, t), _| r.get(s, b, q, t).is_some());
                    check_invariants(&r, cap_bytes, per_sender_cap, &known_keys, &known_senders);
                } else {
                    let Some(src_b) = cur.byte() else { break };
                    let Some(boot_b) = cur.byte() else { break };
                    let Some(seq_b) = cur.byte() else { break };
                    let Some(total_b) = cur.byte() else { break };
                    let Some(idx_b) = cur.byte() else { break };
                    let Some(len_b) = cur.byte() else { break };
                    let chunk = cur.bytes(usize::from(len_b)).unwrap_or(&[]);
                    let key = (
                        Addr::from(src_b & 0x03),
                        u16::from(boot_b & 0x03),
                        u16::from(seq_b & 0x07),
                        total_b % 6,
                    );
                    let matched = r.chunk_matches(key.0, key.1, key.2, key.3, idx_b, chunk);
                    if let Some(s) = shadow.get(&key)
                        && s.completed
                        && s.chunks.get(&idx_b).is_some_and(|c| c.as_slice() == chunk)
                    {
                        assert!(matched, "completed chunk must match");
                    }
                }
            }
        }
    }

    // All timestamps were < u64::MAX, so pruning at u64::MAX must free everything.
    r.prune(u64::MAX);
    assert_eq!(r.used(), 0, "prune(u64::MAX) leaked bytes");
    for &(s, b, q, t) in &known_keys {
        assert!(r.get(s, b, q, t).is_none());
        assert!(!r.has(s, b, q));
        assert!(!r.chunk_matches(s, b, q, t, 0, &[]));
    }
});

fn check_invariants(
    r: &Reassembly,
    cap_bytes: usize,
    per_sender_cap: usize,
    known_keys: &BTreeSet<Key>,
    known_senders: &BTreeSet<Addr>,
) {
    assert!(r.used() <= cap_bytes);
    let mut total_bytes = 0usize;
    for &(s, b, q, t) in known_keys {
        if let Some(p) = r.get(s, b, q, t) {
            total_bytes += p.bytes;
        }
    }
    assert_eq!(
        total_bytes,
        r.used(),
        "Reassembly::used() drifted from sum of Partial::bytes"
    );

    for &src in known_senders {
        let mut active_multi = 0usize;
        let mut bytes_multi = 0usize;
        for &(s, b, q, t) in known_keys {
            if s != src || t <= 1 {
                continue;
            }
            if let Some(p) = r.get(s, b, q, t)
                && !p.missing().is_empty()
            {
                active_multi += 1;
                bytes_multi += p.bytes;
            }
        }
        assert!(
            active_multi <= MAX_PARTIALS_PER_SENDER,
            "sender {src} has {active_multi} active multi-fragment partials"
        );
        assert!(
            bytes_multi <= per_sender_cap,
            "sender {src} uses {bytes_multi} > per_sender_cap {per_sender_cap}"
        );
    }
}
