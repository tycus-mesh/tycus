//! Link-local encoding of network messages. The network layer hands a
//! link a serialized network message and a set of next-hop link addresses;
//! it never sees frames.
//!
//! Datagram links (LoRa, UDP) share one frame format with selective repair:
//! data fragments plus ACK/NACK feedback, and the network layer's hop
//! reply. Stream links (TCP) carry
//! length-prefixed records and rely on the stream for hop reliability.
//!
//! The datagram wire format is specified in `spec/link.md` next to this crate,
//! with test vectors in `tests/vectors.txt`.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail, ensure};
use sha2::{Digest, Sha256};

pub use crate::Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Datagram,
    Stream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCaps {
    /// Largest frame (datagram) or record the link carries in one unit.
    pub mtu: usize,
    /// Bytes the link's own framing adds to every unit on the medium.
    pub overhead: usize,
    pub broadcast: bool,
    pub reliable: bool,
    pub ordered: bool,
    pub kind: LinkKind,
}

/// LoRa through an RNode: its firmware puts a 1-byte header in front of
/// every packet, leaving 254 of the radio's 255 bytes. (Its two-frame
/// mode for larger packets isn't used: see `results/r4a_rnode.md`.)
pub const LORA_CAPS: LinkCaps = LinkCaps {
    mtu: 254,
    overhead: 1,
    broadcast: true,
    reliable: false,
    ordered: false,
    kind: LinkKind::Datagram,
};

/// Conservative path MTU for UDP over the Internet (QUIC's minimum).
/// IP and UDP headers are counted separately ([`UDP_IP_OVERHEAD`]).
pub const UDP_CAPS: LinkCaps = LinkCaps {
    mtu: 1200,
    overhead: 0,
    broadcast: false,
    reliable: false,
    ordered: false,
    kind: LinkKind::Datagram,
};

pub const TCP_CAPS: LinkCaps = LinkCaps {
    mtu: 64 * 1024,
    overhead: 0,
    broadcast: false,
    reliable: true,
    ordered: true,
    kind: LinkKind::Stream,
};

/// Per-datagram IP+UDP header (IPv4), counted in IP byte totals.
pub const UDP_IP_OVERHEAD: usize = 28;
/// Per-segment IP+TCP header (IPv4, no options), and the segment size.
pub const TCP_IP_OVERHEAD: usize = 40;
pub const TCP_MSS: usize = 1460;

/// Wire format version, in the high nibble of every frame's first byte.
pub const VERSION: u8 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Data {
        src: Addr,
        /// The sender's boot epoch: with `seq`, names the transfer.
        boot: u16,
        seq: u16,
        idx: u8,
        total: u8,
        /// Frames still to come in this burst after this one (lets
        /// receivers time feedback for partial repair rounds).
        left: u8,
        /// Receivers expected to acknowledge. Empty: unacknowledged
        /// broadcast (subscriptions, hellos).
        rx: Vec<Addr>,
        chunk: Vec<u8>,
    },
    /// `src` holds every fragment of `to`'s transfer (`boot`, `seq`).
    Ack {
        src: Addr,
        to: Addr,
        boot: u16,
        seq: u16,
    },
    /// `src` lacks fragments `missing` (ascending) of the `total` in
    /// `to`'s transfer (`boot`, `seq`).
    Nack {
        src: Addr,
        to: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        missing: Vec<u8>,
    },
    /// `src`'s network-layer reply to `to`'s acknowledged transfer
    /// (`boot`, `seq`): what it decided about the message. Sealed with the
    /// message-specific reply key ([`crate::auth::MessageDigest::reply_key`]).
    Reply {
        src: Addr,
        to: Addr,
        boot: u16,
        seq: u16,
        reply: HopReply,
    },
    /// `src` probes a bound neighbor `to` whose binding is down while work
    /// is owed to it. Sealed with the pair key of the two nodes.
    Probe {
        src: Addr,
        to: Addr,
        boot: u16,
        nonce: u16,
    },
    /// `src` answers `to`'s [`Frame::Probe`], echoing its `boot` and
    /// `nonce`. Sealed with the pair key of the two nodes.
    Pong {
        src: Addr,
        to: Addr,
        boot: u16,
        nonce: u16,
    },
}

/// The reply a [`Frame::Reply`] carries: the stream link reply's types,
/// with their codes as the network layer defines them (`spec/net.md`) and
/// no detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HopReply {
    Accepted,
    /// A refusal code.
    Rejected(u8),
    /// A deferral code.
    Busy(u8),
}

const T_DATA: u8 = 1;
const T_ACK: u8 = 2;
const T_NACK: u8 = 3;
// Type 4 was the legacy receipt without a message binding.
const T_REPLY: u8 = 7;
const T_PROBE: u8 = 5;
const T_PONG: u8 = 6;

/// The first byte of a [`Frame::Reply`]: read before the tag is checked,
/// since it says which key the tag is under.
pub const REPLY_BYTE: u8 = VERSION << 4 | T_REPLY;
/// The first byte of a [`Frame::Probe`]: pair-key tagged.
pub const PROBE_BYTE: u8 = VERSION << 4 | T_PROBE;
/// The first byte of a [`Frame::Pong`]: pair-key tagged.
pub const PONG_BYTE: u8 = VERSION << 4 | T_PONG;

/// Reply bytes: Accepted, Rejected, Busy (the stream link's reply types).
const R_ACCEPTED: u8 = 2;
const R_REJECTED: u8 = 3;
const R_BUSY: u8 = 4;

/// type, src, boot, seq, idx, total, left, rx count (+ 2 per receiver).
pub const DATA_HEADER: usize = 1 + 2 + 2 + 2 + 1 + 1 + 1 + 1;
/// type, src, to, boot, seq.
pub const ACK_LEN: usize = 1 + 2 + 2 + 2 + 2;
/// type, src, to, boot, nonce.
pub const PROBE_LEN: usize = 1 + 2 + 2 + 2 + 2;

/// Maximum Pong frames waiting for transmission on one interface.
pub const MAX_PENDING_PONGS: usize = 16;

/// Replace the unsent Pong to this address in place, or allow a new queue slot
/// within the interface limit. All inputs are locally encoded plaintext frames.
pub fn coalesce_pong<'a>(
    queue: impl Iterator<Item = &'a mut Vec<u8>>,
    pong: Vec<u8>,
) -> Option<Vec<u8>> {
    // The first five bytes are the type and the two addresses. Replacing the
    // entire unit also updates the epoch and nonce.
    let mut pending = 0;
    for unit in queue.filter(|u| u.first() == Some(&PONG_BYTE)) {
        if unit.starts_with(&pong[..5]) {
            *unit = pong;
            return None;
        }
        pending += 1;
    }
    (pending < MAX_PENDING_PONGS).then_some(pong)
}

/// Replace the unsent Pong to `to` in place, or allow a new queue slot within
/// [`MAX_PENDING_PONGS`]. For encrypted wire units whose destination address
/// is tracked alongside the sealed bytes.
pub fn coalesce_pong_by_dest<'a>(
    queue: impl Iterator<Item = (Addr, &'a mut Vec<u8>)>,
    to: Addr,
    pong: Vec<u8>,
) -> Option<Vec<u8>> {
    let mut pending = 0;
    for (dest, unit) in queue {
        if dest == to {
            *unit = pong;
            return None;
        }
        pending += 1;
    }
    (pending < MAX_PENDING_PONGS).then_some(pong)
}

impl Frame {
    /// The link address that sent this frame.
    pub fn src(&self) -> Addr {
        match self {
            Frame::Data { src, .. }
            | Frame::Ack { src, .. }
            | Frame::Nack { src, .. }
            | Frame::Reply { src, .. }
            | Frame::Probe { src, .. }
            | Frame::Pong { src, .. } => *src,
        }
    }

    /// Encode a well-formed frame: one [`Frame::decode`] gives back
    /// unchanged. Anything else is a caller bug and panics, so nothing
    /// malformed is ever put on a link.
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match self {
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
                assert!(idx < total, "fragment {idx} of {total}");
                assert!(left < total, "{left} frames to follow of {total}");
                assert!(rx.len() <= 255, "{} receivers", rx.len());
                o.push(VERSION << 4 | T_DATA);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&seq.to_be_bytes());
                o.push(*idx);
                o.push(*total);
                o.push(*left);
                o.push(rx.len() as u8);
                for a in rx {
                    o.extend_from_slice(&a.to_be_bytes());
                }
                o.extend_from_slice(chunk);
            }
            Frame::Ack { src, to, boot, seq } => {
                o.push(VERSION << 4 | T_ACK);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&seq.to_be_bytes());
            }
            Frame::Nack {
                src,
                to,
                boot,
                seq,
                total,
                missing,
            } => {
                o.push(VERSION << 4 | T_NACK);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&seq.to_be_bytes());
                o.push(*total);
                assert!(
                    !missing.is_empty() && missing.is_sorted_by(|a, b| a < b),
                    "NACK indices must be ascending and not empty: {missing:?}"
                );
                let mut bits = vec![0u8; usize::from(*total).div_ceil(8)];
                for &i in missing {
                    assert!(i < *total, "NACK index {i} of {total}");
                    bits[usize::from(i) / 8] |= 1 << (i % 8);
                }
                o.extend_from_slice(&bits);
            }
            Frame::Reply {
                src,
                to,
                boot,
                seq,
                reply,
            } => {
                o.push(REPLY_BYTE);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&seq.to_be_bytes());
                match reply {
                    HopReply::Accepted => o.push(R_ACCEPTED),
                    HopReply::Rejected(c) => o.extend_from_slice(&[R_REJECTED, *c]),
                    HopReply::Busy(c) => o.extend_from_slice(&[R_BUSY, *c]),
                }
            }
            Frame::Probe {
                src,
                to,
                boot,
                nonce,
            } => {
                o.push(PROBE_BYTE);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&nonce.to_be_bytes());
            }
            Frame::Pong {
                src,
                to,
                boot,
                nonce,
            } => {
                o.push(PONG_BYTE);
                o.extend_from_slice(&src.to_be_bytes());
                o.extend_from_slice(&to.to_be_bytes());
                o.extend_from_slice(&boot.to_be_bytes());
                o.extend_from_slice(&nonce.to_be_bytes());
            }
        }
        o
    }

    /// Decode one frame. Strict: anything [`Frame::encode`] can't produce
    /// from a meaningful frame is an error, never repaired.
    pub fn decode(b: &[u8]) -> Result<Self> {
        ensure!(!b.is_empty(), "empty frame");
        ensure!(
            b[0] >> 4 == VERSION,
            "unsupported frame version {}",
            b[0] >> 4
        );
        let u16at = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        Ok(match b[0] & 0x0F {
            T_DATA => {
                ensure!(b.len() >= DATA_HEADER, "short data frame");
                let (idx, total, left, n) = (b[7], b[8], b[9], usize::from(b[10]));
                ensure!(total >= 1, "data frame of a 0-fragment message");
                ensure!(idx < total, "fragment {idx} of {total}");
                ensure!(
                    left < total,
                    "{left} frames to follow in a {total}-fragment message"
                );
                ensure!(b.len() >= DATA_HEADER + 2 * n, "short receiver list");
                let mut rx = Vec::with_capacity(n);
                for k in 0..n {
                    let a = u16at(DATA_HEADER + 2 * k);
                    ensure!(!rx.contains(&a), "duplicate receiver address {a}");
                    rx.push(a);
                }
                Frame::Data {
                    src: u16at(1),
                    boot: u16at(3),
                    seq: u16at(5),
                    idx,
                    total,
                    left,
                    rx,
                    chunk: b[DATA_HEADER + 2 * n..].to_vec(),
                }
            }
            T_ACK => {
                ensure!(b.len() == ACK_LEN, "bad ack length");
                Frame::Ack {
                    src: u16at(1),
                    to: u16at(3),
                    boot: u16at(5),
                    seq: u16at(7),
                }
            }
            T_NACK => {
                ensure!(b.len() > ACK_LEN, "short nack");
                let total = b[ACK_LEN];
                ensure!(total >= 1, "nack for a 0-fragment message");
                let bits = &b[ACK_LEN + 1..];
                ensure!(
                    bits.len() == usize::from(total).div_ceil(8),
                    "bad bitmap length"
                );
                let set = |i: usize| bits[i / 8] & (1 << (i % 8)) != 0;
                ensure!(
                    (usize::from(total)..bits.len() * 8).all(|i| !set(i)),
                    "bitmap bits past the fragment count"
                );
                let missing: Vec<u8> = (0..total).filter(|i| set(usize::from(*i))).collect();
                ensure!(!missing.is_empty(), "nack with nothing missing");
                Frame::Nack {
                    src: u16at(1),
                    to: u16at(3),
                    boot: u16at(5),
                    seq: u16at(7),
                    total,
                    missing,
                }
            }
            T_REPLY => {
                ensure!(b.len() > ACK_LEN, "short reply");
                let reply = match (b[ACK_LEN], &b[ACK_LEN + 1..]) {
                    (R_ACCEPTED, []) => HopReply::Accepted,
                    (R_REJECTED, [c]) => HopReply::Rejected(*c),
                    (R_BUSY, [c]) => HopReply::Busy(*c),
                    (r @ (R_ACCEPTED | R_REJECTED | R_BUSY), rest) => {
                        bail!("reply {r} with {} code bytes", rest.len())
                    }
                    (r, _) => bail!("unknown reply {r}"),
                };
                Frame::Reply {
                    src: u16at(1),
                    to: u16at(3),
                    boot: u16at(5),
                    seq: u16at(7),
                    reply,
                }
            }
            T_PROBE => {
                ensure!(b.len() == PROBE_LEN, "bad probe length");
                Frame::Probe {
                    src: u16at(1),
                    to: u16at(3),
                    boot: u16at(5),
                    nonce: u16at(7),
                }
            }
            T_PONG => {
                ensure!(b.len() == PROBE_LEN, "bad pong length");
                Frame::Pong {
                    src: u16at(1),
                    to: u16at(3),
                    boot: u16at(5),
                    nonce: u16at(7),
                }
            }
            t => bail!("unknown frame type {t}"),
        })
    }
}

/// NACK frame for `missing` fragment indices out of `total`.
pub fn nack(src: Addr, to: Addr, boot: u16, seq: u16, total: u8, missing: &[u8]) -> Frame {
    Frame::Nack {
        src,
        to,
        boot,
        seq,
        total,
        missing: missing.to_vec(),
    }
}

/// Link-local encoding: what a link adapter does to a network message.
pub trait LinkCodec {
    fn caps(&self) -> LinkCaps;
    /// Units to put on the medium for `msg`, transfer (`boot`, `seq`) from
    /// `src` to `rx`.
    fn encode(
        &self,
        src: Addr,
        boot: u16,
        seq: u16,
        rx: &[Addr],
        msg: &[u8],
    ) -> Result<Vec<Vec<u8>>>;
}

/// LoRa and UDP: fragments sized to the link MTU.
pub struct DatagramCodec(pub LinkCaps);

/// The most receivers or fragments one transfer can name.
pub const MAX_LIST: usize = 255;

impl DatagramCodec {
    /// Message bytes one data frame to `receivers` receivers carries.
    /// `None`: that many receivers leave no room.
    pub fn frame_room(&self, receivers: usize) -> Option<usize> {
        let header = receivers
            .checked_mul(2)
            .and_then(|v| DATA_HEADER.checked_add(v))?;
        self.0.mtu.checked_sub(header).filter(|r| *r > 0)
    }

    /// Whether a `len`-byte message fits one transfer to `receivers`
    /// receivers (exactly when [`LinkCodec::encode`] succeeds). A
    /// multicast that doesn't fit is split over several transfers by its
    /// sender.
    pub fn fits(&self, receivers: usize, len: usize) -> bool {
        receivers <= MAX_LIST
            && self
                .frame_room(receivers)
                .is_some_and(|room| len.max(1).div_ceil(room) <= MAX_LIST)
    }
}

impl LinkCodec for DatagramCodec {
    fn caps(&self) -> LinkCaps {
        self.0
    }

    fn encode(
        &self,
        src: Addr,
        boot: u16,
        seq: u16,
        rx: &[Addr],
        msg: &[u8],
    ) -> Result<Vec<Vec<u8>>> {
        ensure!(
            rx.len() <= MAX_LIST,
            "{} receivers (max {MAX_LIST})",
            rx.len()
        );
        let room = self
            .frame_room(rx.len())
            .ok_or_else(|| anyhow!("no room for data after {} receivers", rx.len()))?;
        let n = msg.len().max(1).div_ceil(room);
        ensure!(
            n <= MAX_LIST,
            "{} B needs {n} fragments (max {MAX_LIST})",
            msg.len()
        );
        Ok((0..n)
            .map(|i| {
                Frame::Data {
                    src,
                    boot,
                    seq,
                    idx: i as u8,
                    total: n as u8,
                    left: (n - 1 - i) as u8,
                    rx: rx.to_vec(),
                    chunk: msg[i * room..((i + 1) * room).min(msg.len())].to_vec(),
                }
                .encode()
            })
            .collect())
    }
}

/// TCP: one length-prefixed record per message.
pub struct StreamCodec;

impl LinkCodec for StreamCodec {
    fn caps(&self) -> LinkCaps {
        TCP_CAPS
    }

    fn encode(
        &self,
        _src: Addr,
        _boot: u16,
        _seq: u16,
        _rx: &[Addr],
        msg: &[u8],
    ) -> Result<Vec<Vec<u8>>> {
        ensure!(msg.len() <= TCP_CAPS.mtu, "record too large");
        let mut r = (msg.len() as u32).to_be_bytes().to_vec();
        r.extend_from_slice(msg);
        Ok(vec![r])
    }
}

/// Splits a TCP byte stream back into records.
#[derive(Default)]
pub struct StreamDecoder {
    buf: Vec<u8>,
}

impl StreamDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while self.buf.len() >= 4 {
            let len = u32::from_be_bytes(self.buf[..4].try_into()?) as usize;
            ensure!(len <= TCP_CAPS.mtu, "record too large");
            if self.buf.len() < 4 + len {
                break;
            }
            out.push(self.buf[4..4 + len].to_vec());
            self.buf.drain(..4 + len);
        }
        Ok(out)
    }
}

/// A radio interface's reassembly cap: room for two of the largest
/// messages one transfer carries (255 fragments), with their slots.
pub const REASSEMBLY_CAP: usize =
    2 * (MAX_LIST * (LORA_CAPS.mtu - DATA_HEADER) + Partial::overhead(MAX_LIST as u8));

/// Maximum concurrent incomplete multi-fragment reassembly records held for
/// any single sender address (prevents one sender's empty headers from
/// filling the global reassembly cap and starving honest neighbors).
pub const MAX_PARTIALS_PER_SENDER: usize = 4;

/// Maximum concurrent incomplete multi-fragment partials held across all
/// unbound broadcast sources combined (immune to `src` spoofing).
pub const MAX_UNBOUND_PARTIALS: usize = 8;

/// The largest v5 LinkHello (297 bytes with two credentials) at the smallest
/// supported radio frame size (31 message bytes per broadcast fragment).
pub const MAX_UNBOUND_TOTAL: u8 = 10;

/// Cap on completed transfer records kept for duplicate suppression.
pub const MAX_COMPLETED_RECORDS: usize = 2048;

/// First byte of a net v5 `LinkHello` message (`VERSION << 4 | Kind::LinkHello`).
const LINK_HELLO_BYTE: u8 = 0x59;

/// Bounded reassembly of fragmented messages, per (sender, boot, seq). The
/// cap counts an incomplete record's slots (one per fragment) as well as its
/// chunks, so frames that open records without filling them are bounded
/// too. Each sender is additionally bounded to [`MAX_PARTIALS_PER_SENDER`]
/// concurrent incomplete multi-fragment records and (at full radio cap) at
/// most half the global budget so one sender can never starve others. A
/// completed record drops its slots and is kept uncharged, to recognise
/// late duplicates, until pruned (bounded to [`MAX_COMPLETED_RECORDS`]).
pub struct Reassembly {
    cap_bytes: usize,
    per_sender_cap: usize,
    used: usize,
    /// By (src, boot, seq, total): fragments of one transfer with another
    /// count make a record of their own (`spec/link.md`, Receiving data),
    /// so a forged count sent first can't block the real one.
    parts: BTreeMap<(Addr, u16, u16, u8), Partial>,
    /// Per-fragment digests of completed transfers, kept outside `Partial`
    /// so `Partial::overhead` is unchanged. Pruned with `parts`.
    completed_hashes: BTreeMap<(Addr, u16, u16, u8), Vec<u64>>,
}

pub struct Partial {
    pub total: u8,
    /// One slot per fragment; empty once the message completed.
    pub chunks: Vec<Option<Vec<u8>>>,
    /// What the record is charged against the cap: its slots and chunks.
    pub bytes: usize,
    /// Time of the last fragment (for pruning abandoned partials).
    pub touched: u64,
    received: u8,
    /// Feedback slots answered since any new fragment arrived.
    pub(crate) feedback_rounds: u32,
    /// Whether this partial came from an unbound broadcast source.
    unbound: bool,
}

fn chunk_hash(chunk: &[u8]) -> u64 {
    let digest = Sha256::digest(chunk);
    u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"))
}

impl Partial {
    /// What a record of `total` slots costs before any chunk.
    const fn overhead(total: u8) -> usize {
        size_of::<((Addr, u16, u16, u8), Partial)>() + total as usize * size_of::<Option<Vec<u8>>>()
    }

    fn complete(&self) -> bool {
        self.chunks.is_empty()
    }

    pub fn missing(&self) -> Vec<u8> {
        if self.complete() {
            return Vec::new();
        }
        (0..self.total)
            .filter(|i| self.chunks[*i as usize].is_none())
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Push {
    /// Fragment stored; message still incomplete.
    Partial,
    /// Message complete (returned once).
    Complete(Vec<u8>),
    /// Already had this fragment, or the message was already completed.
    Duplicate,
    /// Dropped: the reassembly buffer is full.
    Full,
}

impl Reassembly {
    pub fn new(cap_bytes: usize) -> Self {
        let per_sender_cap = if cap_bytes >= REASSEMBLY_CAP {
            cap_bytes / 2
        } else {
            cap_bytes
        };
        Self {
            cap_bytes,
            per_sender_cap,
            used: 0,
            parts: BTreeMap::new(),
            completed_hashes: BTreeMap::new(),
        }
    }

    /// The unfinished records and bytes held for `src`. An unbound frame
    /// (a hello from an address at an epoch not bound yet) is charged only
    /// for unbound records, so what sits under the address at its bound
    /// epoch cannot keep a restarted neighbor's hello out.
    fn sender_usage(&self, src: Addr, is_bound: bool) -> (usize, usize) {
        self.parts
            .range((src, 0, 0, 0)..=(src, u16::MAX, u16::MAX, u8::MAX))
            .filter(|(_, p)| !p.complete() && (is_bound || p.unbound))
            .fold((0, 0), |(count, bytes), (_, p)| {
                (count + 1, bytes + p.bytes)
            })
    }

    fn discard_partial(&mut self, key: (Addr, u16, u16, u8)) {
        let partial = self.parts.remove(&key).expect("selected partial");
        self.used -= partial.bytes;
    }

    pub(crate) fn records(&self) -> usize {
        self.parts.len()
    }

    pub fn used(&self) -> usize {
        self.used
    }

    /// The record of transfer (src, boot, seq) with `total` fragments.
    pub fn get(&self, src: Addr, boot: u16, seq: u16, total: u8) -> Option<&Partial> {
        self.parts.get(&(src, boot, seq, total))
    }

    pub(crate) fn note_feedback(&mut self, src: Addr, boot: u16, seq: u16, total: u8) {
        if let Some(p) = self.parts.get_mut(&(src, boot, seq, total)) {
            p.feedback_rounds = p.feedback_rounds.saturating_add(1);
        }
    }

    /// Whether transfer (src, boot, seq) has a record of any count.
    pub fn has(&self, src: Addr, boot: u16, seq: u16) -> bool {
        self.parts
            .range((src, boot, seq, 0)..=(src, boot, seq, u8::MAX))
            .next()
            .is_some()
    }

    /// Whether transfer `(src, boot, seq, total)` has an incomplete partial in progress.
    pub fn has_partial(&self, src: Addr, boot: u16, seq: u16, total: u8) -> bool {
        self.parts
            .get(&(src, boot, seq, total))
            .is_some_and(|p| !p.complete())
    }

    /// A retained completion may answer retries for exactly this fragment count.
    pub fn completed(&self, src: Addr, boot: u16, seq: u16, total: u8) -> bool {
        self.completed_hashes.contains_key(&(src, boot, seq, total))
    }

    /// Whether `chunk` matches fragment `idx` of a completed transfer
    /// `(src, boot, seq, total)`.
    pub fn chunk_matches(
        &self,
        src: Addr,
        boot: u16,
        seq: u16,
        total: u8,
        idx: u8,
        chunk: &[u8],
    ) -> bool {
        self.completed_hashes
            .get(&(src, boot, seq, total))
            .is_some_and(|h| h.get(usize::from(idx)) == Some(&chunk_hash(chunk)))
    }

    /// Drop partials untouched since `before`, freeing their bytes.
    pub fn prune(&mut self, before: u64) {
        self.prune_split(before, before);
    }

    /// Drop completed records untouched since `completed_before` and incomplete
    /// partials untouched since `incomplete_before`, freeing their bytes.
    pub fn prune_split(&mut self, completed_before: u64, incomplete_before: u64) {
        let used = &mut self.used;
        self.parts.retain(|_, p| {
            let cutoff = if p.complete() {
                completed_before
            } else {
                incomplete_before
            };
            let keep = p.touched >= cutoff;
            if !keep {
                *used = used.saturating_sub(p.bytes);
            }
            keep
        });
        let parts = &self.parts;
        self.completed_hashes.retain(|k, _| parts.contains_key(k));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push(
        &mut self,
        now: u64,
        src: Addr,
        boot: u16,
        seq: u16,
        idx: u8,
        total: u8,
        chunk: &[u8],
    ) -> Push {
        self.push_checked(now, src, boot, seq, idx, total, chunk, true)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_checked(
        &mut self,
        now: u64,
        src: Addr,
        boot: u16,
        seq: u16,
        idx: u8,
        total: u8,
        chunk: &[u8],
        is_bound: bool,
    ) -> Push {
        if idx >= total || total == 0 {
            return Push::Duplicate;
        }
        if total > 1 && chunk.is_empty() {
            return Push::Full;
        }
        let key = (src, boot, seq, total);
        if !is_bound {
            if total > MAX_UNBOUND_TOTAL {
                return Push::Full;
            }
            if idx == 0 && chunk.first() != Some(&LINK_HELLO_BYTE) {
                return Push::Full;
            }
        }
        if let Some(p) = self.parts.get(&key)
            && (p.complete() || p.chunks[idx as usize].is_some())
        {
            return Push::Duplicate;
        }
        let is_new = !self.parts.contains_key(&key);
        let overhead = if is_new { Partial::overhead(total) } else { 0 };
        let add = overhead.saturating_add(chunk.len());
        let own_bytes = self.parts.get(&key).map_or(0, |p| p.bytes);
        let cap = if total == 1 {
            self.cap_bytes
        } else {
            self.per_sender_cap
        };
        if own_bytes.saturating_add(add) > cap {
            return Push::Full;
        }
        let mut retire = Vec::new();
        let mut used = self.used;
        if total > 1 {
            let (mut count, mut bytes) = self.sender_usage(src, is_bound);
            while (is_new && count >= MAX_PARTIALS_PER_SENDER)
                || bytes.saturating_add(add) > self.per_sender_cap
            {
                // A neighbor can abandon several transfers before starting its next
                // one. Replace its least-progressed sibling, oldest first on ties.
                let Some(victim) = self
                    .parts
                    .range((src, 0, 0, 0)..=(src, u16::MAX, u16::MAX, u8::MAX))
                    .filter(|(k, p)| {
                        **k != key
                            && !retire.contains(*k)
                            && !p.complete()
                            && (is_bound || p.unbound)
                    })
                    .min_by_key(|(_, p)| (p.received, p.touched))
                    .map(|(k, _)| *k)
                else {
                    return Push::Full;
                };
                bytes -= self.parts[&victim].bytes;
                count -= 1;
                used -= self.parts[&victim].bytes;
                retire.push(victim);
            }
            if !is_bound && is_new {
                let joining = self
                    .parts
                    .iter()
                    .filter(|(k, p)| !p.complete() && p.unbound && !retire.contains(*k));
                if joining.clone().count() >= MAX_UNBOUND_PARTIALS {
                    let oldest = *joining.min_by_key(|(_, p)| p.touched).expect("nonempty").0;
                    used -= self.parts[&oldest].bytes;
                    retire.push(oldest);
                }
            }
        }
        if used.saturating_add(add) > self.cap_bytes {
            // Reserve all the space before discarding anything. Prefer
            // unbound and least-progressed records, then the oldest.
            let mut candidates: Vec<_> = self
                .parts
                .iter()
                .filter(|(k, p)| {
                    **k != key
                        && !p.complete()
                        && p.touched < now
                        && (is_bound || p.unbound)
                        && !retire.contains(*k)
                })
                .collect();
            candidates.sort_unstable_by_key(|(k, p)| (!p.unbound, p.received, p.touched, **k));
            for (victim, partial) in candidates {
                used -= partial.bytes;
                retire.push(*victim);
                if used.saturating_add(add) <= self.cap_bytes {
                    break;
                }
            }
            if used.saturating_add(add) > self.cap_bytes {
                return Push::Full;
            }
        }
        for victim in retire {
            self.discard_partial(victim);
        }
        if is_new {
            self.used += overhead;
            self.parts.insert(
                key,
                Partial {
                    total,
                    chunks: vec![None; total as usize],
                    bytes: overhead,
                    touched: now,
                    received: 0,
                    feedback_rounds: 0,
                    unbound: !is_bound,
                },
            );
        }
        let p = self.parts.get_mut(&key).expect("inserted above");
        p.touched = now;
        p.received += 1;
        p.feedback_rounds = 0;
        p.chunks[idx as usize] = Some(chunk.to_vec());
        p.bytes += chunk.len();
        self.used += chunk.len();
        if p.received == total {
            let msg: Vec<u8> = p.chunks.iter().flatten().flatten().copied().collect();
            let was_unbound = p.unbound;
            if was_unbound {
                // Unbound broadcasts take no ARQ feedback (`mesh-core::seen` and
                // `NeighborTable::SeenHellos` already deduplicate LinkHellos):
                // remove immediately so 1-byte `[0x59]` unbound floods can never
                // evict honest bound neighbors' completed ARQ records (I1).
                let removed = self.parts.remove(&key).expect("checked");
                self.used = self.used.saturating_sub(removed.bytes);
                if msg.first() != Some(&LINK_HELLO_BYTE) {
                    return Push::Full;
                }
                return Push::Complete(msg);
            }
            let hashes: Vec<u64> = p
                .chunks
                .iter()
                .map(|c| chunk_hash(c.as_deref().expect("all present")))
                .collect();
            // Keep an empty record (with tiny per-chunk hashes) so late
            // duplicates are recognised without keeping the message bytes.
            self.used = self.used.saturating_sub(p.bytes);
            p.bytes = 0;
            p.chunks = Vec::new();
            if !self.completed_hashes.contains_key(&key)
                && self.completed_hashes.len() >= MAX_COMPLETED_RECORDS
                && let Some(oldest) = self
                    .parts
                    .iter()
                    .filter(|(k, part)| **k != key && part.complete())
                    .min_by_key(|(_, part)| part.touched)
                    .map(|(k, _)| *k)
            {
                self.parts.remove(&oldest);
                self.completed_hashes.remove(&oldest);
            }
            self.completed_hashes.insert(key, hashes);
            return Push::Complete(msg);
        }
        Push::Partial
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_pongs_are_bounded_and_replaced_in_place() {
        let pong = |to, nonce| {
            Frame::Pong {
                src: 0,
                to,
                boot: 1,
                nonce,
            }
            .encode()
        };
        let mut queue = Vec::new();
        for addr in 1..=MAX_PENDING_PONGS as Addr {
            let unit = coalesce_pong(queue.iter_mut(), pong(addr, 1)).unwrap();
            queue.push(unit);
        }
        assert!(coalesce_pong(queue.iter_mut(), pong(1, 2)).is_none());
        assert_eq!(queue[0], pong(1, 2));
        assert!(coalesce_pong(queue.iter_mut(), pong(200, 1)).is_none());
        assert_eq!(queue.len(), MAX_PENDING_PONGS);
    }

    #[test]
    fn datagram_roundtrip() {
        let msg: Vec<u8> = (0..700u32).map(|i| i as u8).collect();
        for caps in [LORA_CAPS, UDP_CAPS] {
            let frames = DatagramCodec(caps).encode(5, 7, 9, &[1, 2], &msg).unwrap();
            assert!(frames.iter().all(|f| f.len() <= caps.mtu));
            let mut r = Reassembly::new(10_000);
            let mut got = None;
            for f in frames.iter().rev() {
                let Frame::Data {
                    src,
                    boot,
                    seq,
                    idx,
                    total,
                    rx,
                    chunk,
                    ..
                } = Frame::decode(f).unwrap()
                else {
                    panic!()
                };
                assert_eq!((boot, rx), (7, vec![1, 2]));
                if let Push::Complete(m) = r.push(0, src, boot, seq, idx, total, &chunk) {
                    got = Some(m);
                }
            }
            assert_eq!(got.unwrap(), msg);
            assert_eq!(r.used(), 0);
        }
        assert_eq!(
            DatagramCodec(LORA_CAPS)
                .encode(1, 0, 1, &[2], &msg)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            DatagramCodec(UDP_CAPS)
                .encode(1, 0, 1, &[2], &msg)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn feedback_roundtrip() {
        for f in [
            Frame::Ack {
                src: 1,
                to: 2,
                boot: 9,
                seq: 3,
            },
            nack(1, 2, 9, 3, 11, &[0, 4, 10]),
            Frame::Reply {
                src: 1,
                to: 2,
                boot: 9,
                seq: 3,
                reply: HopReply::Accepted,
            },
            Frame::Reply {
                src: 1,
                to: 2,
                boot: 9,
                seq: 3,
                reply: HopReply::Busy(200),
            },
        ] {
            assert_eq!(Frame::decode(&f.encode()).unwrap(), f);
        }
    }

    #[test]
    fn a_restarted_sender_is_a_different_transfer() {
        let mut r = Reassembly::new(100);
        assert_eq!(
            r.push(0, 1, 7, 0, 0, 1, b"old"),
            Push::Complete(b"old".to_vec())
        );
        assert_eq!(r.push(0, 1, 7, 0, 0, 1, b"old"), Push::Duplicate);
        // Same sender and seq after a restart: not a duplicate.
        assert_eq!(
            r.push(0, 1, 8, 0, 0, 1, b"new"),
            Push::Complete(b"new".to_vec())
        );
    }

    #[test]
    fn stream_records_split_anywhere() {
        let a = StreamCodec
            .encode(0, 0, 0, &[], b"hello")
            .unwrap()
            .remove(0);
        let b = StreamCodec
            .encode(0, 0, 0, &[], &[7; 300])
            .unwrap()
            .remove(0);
        let wire: Vec<u8> = [a, b].concat();
        let mut d = StreamDecoder::default();
        let mut out = Vec::new();
        for chunk in wire.chunks(7) {
            out.extend(d.push(chunk).unwrap());
        }
        assert_eq!(out, vec![b"hello".to_vec(), vec![7; 300]]);
    }

    #[test]
    fn reassembly_cap_enforced() {
        let overhead = Partial::overhead(3);
        let mut r = Reassembly::new(overhead + 100);
        assert_eq!(r.push(0, 1, 0, 1, 0, 3, &[0; 60]), Push::Partial);
        assert_eq!(r.push(0, 2, 0, 1, 0, 3, &[0; 60]), Push::Full);
        assert_eq!(r.push(0, 1, 0, 1, 0, 3, &[0; 60]), Push::Duplicate);
        assert_eq!(r.used(), overhead + 60);
        r.prune(1);
        assert_eq!(r.used(), 0);
    }

    /// Two of the largest messages a transfer carries fit the radio cap at
    /// once, slots and all.
    #[test]
    fn the_radio_cap_takes_two_largest_messages() {
        let room = LORA_CAPS.mtu - DATA_HEADER;
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        // Interleaved, so both are held at once until their last fragments.
        for idx in 0..255u8 {
            for src in [1, 2] {
                let p = r.push(0, src, 0, 0, idx, 255, &vec![7; room]);
                assert_ne!(p, Push::Full, "src {src} fragment {idx}");
            }
        }
    }

    /// The fragmenter emits empty data only for a complete, empty message.
    #[test]
    fn empty_fragments_cannot_grow_records_past_the_cap() {
        let mut r = Reassembly::new(1 << 16);
        assert_eq!(r.push(0, 1, 0, 1, 0, 255, &[]), Push::Full);
        assert!(r.parts.is_empty());
        assert_eq!(r.used(), 0);
        assert_eq!(r.push(0, 1, 0, 2, 0, 1, &[]), Push::Complete(Vec::new()));
        assert_eq!(r.push(1, 9, 0, 0, 1, 2, b"lo"), Push::Partial);
        assert_eq!(
            r.push(1, 9, 0, 0, 0, 2, b"hel"),
            Push::Complete(b"hello".to_vec())
        );
        assert_eq!(r.used(), 0);
        assert_eq!(r.push(1, 9, 0, 0, 0, 2, b"hel"), Push::Duplicate);
        assert!(r.get(9, 0, 0, 2).unwrap().missing().is_empty());
    }

    #[test]
    fn hostile_sender_empty_fragments_cannot_starve_honest_neighbor() {
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        // Hostile sender 1 spams 100 empty 255-fragment headers.
        let mut accepted = 0;
        for seq in 0..100u16 {
            if r.push(0, 1, 0, seq, 0, 255, &[]) != Push::Full {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 0);
        // Without any prune, honest neighbor 2 still completes a full
        // maximum-size 255-fragment transfer!
        let room = LORA_CAPS.mtu - DATA_HEADER;
        let mut completed = false;
        for idx in 0..255u8 {
            match r.push(0, 2, 0, 0, idx, 255, &vec![5; room]) {
                Push::Partial => {}
                Push::Complete(m) => {
                    assert_eq!(m.len(), 255 * room);
                    completed = true;
                }
                other => panic!("honest neighbor starved at fragment {idx}: {other:?}"),
            }
        }
        assert!(completed);
    }

    #[test]
    fn abandoned_transfers_leave_room_for_a_neighbors_next_message() {
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        for seq in 0..MAX_PARTIALS_PER_SENDER as u16 {
            assert_eq!(r.push(0, 1, 1, seq, 0, 3, b"a"), Push::Partial);
        }
        assert_eq!(r.push(1, 1, 1, 0, 1, 3, b"b"), Push::Partial);
        assert_eq!(r.push(2, 1, 1, 9, 1, 2, b"y"), Push::Partial);
        assert_eq!(
            r.push(3, 1, 1, 9, 0, 2, b"x"),
            Push::Complete(b"xy".to_vec())
        );
        assert_eq!(
            r.push(4, 1, 1, 0, 2, 3, b"c"),
            Push::Complete(b"abc".to_vec())
        );
    }

    /// A neighbor that restarts sends its hello at a new epoch, from an
    /// address not bound at that epoch. What still sits under the address
    /// at the old epoch doesn't count against it.
    #[test]
    fn a_restarted_neighbors_hello_is_not_charged_for_its_old_transfers() {
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        for seq in 0..MAX_PARTIALS_PER_SENDER as u16 {
            assert_eq!(r.push(0, 1, 1, seq, 0, 3, b"a"), Push::Partial);
        }
        assert_eq!(
            r.push_checked(1, 1, 2, 0, 0, 2, &[LINK_HELLO_BYTE, 7], false),
            Push::Partial
        );
        assert_eq!(
            r.push_checked(2, 1, 2, 0, 1, 2, &[8], false),
            Push::Complete(vec![LINK_HELLO_BYTE, 7, 8])
        );
        // The transfers at the bound epoch are all still there.
        for seq in 0..MAX_PARTIALS_PER_SENDER as u16 {
            assert_eq!(r.push(3, 1, 1, seq, 1, 3, b"b"), Push::Partial);
        }
    }

    #[test]
    fn global_pressure_reclaims_abandoned_starts_for_bound_transfers() {
        let mut r = Reassembly::new(2 * (Partial::overhead(3) + 3));
        for src in [1, 2] {
            assert_eq!(r.push(0, src, 1, 0, 0, 3, b"a"), Push::Partial);
        }
        assert_eq!(
            r.push_checked(1, 3, 1, 0, 0, 3, &[LINK_HELLO_BYTE], false),
            Push::Full
        );
        assert_eq!(r.push(2, 3, 1, 0, 0, 3, b"x"), Push::Partial);
        assert_eq!(r.push(3, 3, 1, 0, 2, 3, b"z"), Push::Partial);
        assert_eq!(
            r.push(4, 3, 1, 0, 1, 3, b"y"),
            Push::Complete(b"xyz".to_vec())
        );
    }

    #[test]
    fn unbound_broadcasts_are_isolated_and_push_full_leaks_no_overhead() {
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        // 1. Unbound broadcast with total > MAX_UNBOUND_TOTAL is rejected immediately.
        assert_eq!(
            r.push_checked(0, 99, 0, 1, 0, 255, &[LINK_HELLO_BYTE, 1], false),
            Push::Full
        );
        assert_eq!(r.used(), 0);

        // 2. Unbound broadcast with non-LinkHello idx=0 is rejected without
        //    creating a partial or completed record.
        assert_eq!(
            r.push_checked(0, 99, 0, 2, 0, 1, &[0x51, 2, 3], false),
            Push::Full
        );
        assert!(!r.completed(99, 0, 2, 1));
        assert_eq!(r.used(), 0);

        // 3. Spoofing 100 distinct unbound addresses LRU-evicts oldest unbound
        //    partials so live unbound partials stay bounded at
        //    MAX_UNBOUND_PARTIALS while leaving honest bound neighbors unstarved (`I6`).
        for (i, src) in (100..200u16).enumerate() {
            assert_eq!(
                r.push_checked(i as u64, src, 0, 1, 0, 4, &[LINK_HELLO_BYTE; 20], false),
                Push::Partial
            );
        }
        assert_eq!(r.parts.len(), MAX_UNBOUND_PARTIALS);
        assert!(!r.has(100, 0, 1), "oldest unbound partial evicted");
        assert!(r.has(199, 0, 1), "newest unbound partial retained");
        let room = LORA_CAPS.mtu - DATA_HEADER;
        for idx in 0..255u8 {
            assert_ne!(
                r.push_checked(0, 2, 0, 0, idx, 255, &vec![3; room], true),
                Push::Full
            );
        }

        // 4. Push::Full on a new partial whose chunk pushes past cap_bytes
        //    must NOT leak overhead into `used` or `parts`.
        let overhead = Partial::overhead(2);
        let mut tight = Reassembly::new(overhead + 10);
        assert_eq!(tight.push(0, 1, 0, 1, 0, 2, &[7; 20]), Push::Full);
        assert_eq!(tight.used(), 0);
        assert!(!tight.has(1, 0, 1));

        // 5. prune_split drops incomplete partials faster than completed records.
        let mut p = Reassembly::new(REASSEMBLY_CAP);
        assert_eq!(
            p.push(10, 1, 0, 1, 0, 1, b"done"),
            Push::Complete(b"done".to_vec())
        );
        assert_eq!(p.push(10, 1, 0, 2, 0, 2, b"half"), Push::Partial);
        p.prune_split(0, 20);
        assert!(p.completed(1, 0, 1, 1));
        assert!(!p.has(1, 0, 2));
        assert_eq!(p.used(), 0);
    }

    #[test]
    fn completed_records_cap_and_duplicate_rx_rejection() {
        // Duplicate receiver addresses in Data frames are rejected at decode.
        let dup = Frame::Data {
            src: 1,
            boot: 1,
            seq: 1,
            idx: 0,
            total: 1,
            left: 0,
            rx: vec![2, 2],
            chunk: b"x".to_vec(),
        }
        .encode();
        assert!(Frame::decode(&dup).is_err());

        // Completed records stay bounded at MAX_COMPLETED_RECORDS.
        let mut r = Reassembly::new(REASSEMBLY_CAP);
        for i in 0..(MAX_COMPLETED_RECORDS + 50) {
            let seq = i as u16;
            let res = r.push(i as u64, 1, 1, seq, 0, 1, b"ok");
            assert_eq!(res, Push::Complete(b"ok".to_vec()));
        }
        assert!(r.completed_hashes.len() <= MAX_COMPLETED_RECORDS);
        assert!(r.parts.len() <= MAX_COMPLETED_RECORDS);
    }
}
