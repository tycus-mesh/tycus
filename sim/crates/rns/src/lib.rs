//! Reticulum (RNS 1.6.0) wire-cost model.
//!
//! Predicts the Reticulum packets, and their sizes, that carrying one opaque
//! payload (an MLS message) costs, for each way Reticulum can deliver it, and
//! how those packets map onto LoRa frames through an RNode. Every constant
//! comes from the RNS 1.6.0 Python sources or RNode_Firmware; the file is
//! named next to each one. `tools/rns-check` runs the same payloads through
//! the real stack and `measure` compares the two.
//!
//! Scope: base 500-byte MTU (what an RNode/LoRa interface uses; link MTU
//! discovery only raises it on fast interfaces), no IFAC, no packet loss.

use std::io::Write as _;

use anyhow::{Result, ensure};

/// `Reticulum.MTU`.
pub const MTU: usize = 500;
/// Flags 1 + hops 1 + destination hash 16 + context 1 (`HEADER_MINSIZE`).
pub const HEADER_1: usize = 19;
/// Header 1 plus a 16-byte transport id (`HEADER_MAXSIZE`). Used on every
/// hop but the last for packets routed by path (not for link packets).
pub const HEADER_2: usize = 35;
pub const TRANSPORT_ID: usize = HEADER_2 - HEADER_1;
/// `Token.TOKEN_OVERHEAD`: 16-byte IV + 32-byte HMAC-SHA256 (AES-256-CBC).
pub const TOKEN_OVERHEAD: usize = 48;
/// Ephemeral X25519 key prepended to every packet for a SINGLE destination.
pub const EPHEMERAL_KEY: usize = 32;
/// `Packet.ENCRYPTED_MDU`: largest payload for one SINGLE-destination packet.
pub const ENCRYPTED_MDU: usize = 383;
/// `Link.MDU` at the base MTU.
pub const LINK_MDU: usize = 431;
/// `Resource.SDU` = `Packet.MDU`: bytes of the encrypted stream per part.
pub const RESOURCE_SDU: usize = 464;
/// `ResourceAdvertisement.HASHMAP_MAX_LEN` = floor((Link.MDU - 134) / 4).
pub const HASHMAP_MAX_LEN: usize = 74;
/// `Resource.MAPHASH_LEN`.
pub const MAPHASH_LEN: usize = 4;
/// `Resource.RANDOM_HASH_SIZE`, prepended to the data before encryption.
pub const RANDOM_HASH: usize = 4;
/// Ed25519 signature.
pub const SIGNATURE: usize = 64;
/// Implicit proof for a SINGLE-destination packet: header + signature.
pub const PACKET_PROOF: usize = HEADER_1 + SIGNATURE;
/// Proof for a link packet: header + packet hash 32 + signature.
pub const LINK_PACKET_PROOF: usize = HEADER_1 + 32 + SIGNATURE;
/// LINKREQUEST: X25519 + Ed25519 public keys + 3 bytes MTU signalling.
pub const LINK_REQUEST: usize = HEADER_1 + 64 + 3;
/// Link PROOF: signature + X25519 public key + 3 bytes signalling.
pub const LINK_PROOF: usize = HEADER_1 + SIGNATURE + 32 + 3;
/// Link RTT packet: msgpack float64 (9 B), link-encrypted.
pub const LINK_RTT: usize = HEADER_1 + TOKEN_OVERHEAD + 16;
/// RESOURCE_PRF: resource hash 32 + proof 32, unencrypted.
pub const RESOURCE_PROOF: usize = HEADER_1 + 64;
/// LXMF overhead (LXMF/LXMessage.py): destination 16 + source 16 +
/// signature 64 + msgpack payload framing (timestamp, empty title, content,
/// empty fields). Opportunistic delivery omits the destination hash.
pub const LXMF_DEST: usize = 16;

/// AES-CBC token for `n` plaintext bytes (PKCS7 always adds 1..=16 bytes).
pub fn token_len(n: usize) -> usize {
    TOKEN_OVERHEAD + (n / 16 + 1) * 16
}

/// Direction relative to the node sending the payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Out,
    In,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pkt {
    pub dir: Dir,
    pub len: usize,
    pub what: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cost {
    pub packets: Vec<Pkt>,
    /// The Resource was bz2-compressed (only when that made it smaller).
    pub compressed: bool,
}

impl Cost {
    fn push(&mut self, dir: Dir, len: usize, what: &'static str) {
        debug_assert!(len <= MTU, "{what}: {len} > MTU");
        self.packets.push(Pkt { dir, len, what });
    }

    fn extend(&mut self, other: Cost) {
        self.packets.extend(other.packets);
        self.compressed |= other.compressed;
    }

    pub fn count(&self, dir: Dir) -> usize {
        self.packets.iter().filter(|p| p.dir == dir).count()
    }

    pub fn bytes(&self, dir: Dir) -> usize {
        self.packets
            .iter()
            .filter(|p| p.dir == dir)
            .map(|p| p.len)
            .sum()
    }

    pub fn total_bytes(&self) -> usize {
        self.packets.iter().map(|p| p.len).sum()
    }
}

/// One packet to a SINGLE destination plus its delivery proof. `None` if the
/// payload exceeds [`ENCRYPTED_MDU`].
pub fn opportunistic(n: usize) -> Option<Cost> {
    (n <= ENCRYPTED_MDU).then(|| {
        let mut c = Cost::default();
        c.push(Dir::Out, HEADER_1 + EPHEMERAL_KEY + token_len(n), "packet");
        c.push(Dir::In, PACKET_PROOF, "proof");
        c
    })
}

/// One packet to a GROUP destination (pre-shared symmetric key, no proof).
/// Reticulum drops GROUP and PLAIN packets that have travelled more than one
/// hop (Transport.py), so this only reaches the local segment.
pub fn group_broadcast(n: usize) -> Option<Cost> {
    let len = HEADER_1 + token_len(n);
    (len <= MTU).then(|| {
        let mut c = Cost::default();
        c.push(Dir::Out, len, "group");
        c
    })
}

/// One unencrypted packet to a PLAIN destination (single segment, no proof).
pub fn plain_broadcast(n: usize) -> Option<Cost> {
    let len = HEADER_1 + n;
    (len <= MTU).then(|| {
        let mut c = Cost::default();
        c.push(Dir::Out, len, "plain");
        c
    })
}

/// Establishing a link (three packets).
pub fn link_setup() -> Cost {
    let mut c = Cost::default();
    c.push(Dir::Out, LINK_REQUEST, "link_request");
    c.push(Dir::In, LINK_PROOF, "link_proof");
    c.push(Dir::Out, LINK_RTT, "link_rtt");
    c
}

/// One packet over an established link plus its proof. `None` if the payload
/// exceeds [`LINK_MDU`].
pub fn link_packet(n: usize) -> Option<Cost> {
    (n <= LINK_MDU).then(|| {
        let mut c = Cost::default();
        c.push(Dir::Out, HEADER_1 + token_len(n), "link_packet");
        c.push(Dir::In, LINK_PACKET_PROOF, "link_proof");
        c
    })
}

/// Rate class the receiver infers for a link; it caps the request window
/// (Resource.py `WINDOW_MAX_*`, `RATE_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rate {
    /// Below 2 kbit/s (`RATE_VERY_SLOW`).
    VerySlow,
    Slow,
    /// Above 50 kbit/s (`RATE_FAST`).
    Fast,
}

impl Rate {
    pub fn from_bytes_per_s(bps: f64) -> Self {
        if bps < 2_000.0 / 8.0 {
            Rate::VerySlow
        } else if bps > 50_000.0 / 8.0 {
            Rate::Fast
        } else {
            Rate::Slow
        }
    }
}

fn mp_uint(v: usize) -> usize {
    match v {
        0..=127 => 1,
        128..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

fn mp_bin(len: usize) -> usize {
    match len {
        0..=255 => 2 + len,
        256..=65_535 => 3 + len,
        _ => 5 + len,
    }
}

/// `umsgpack.packb` of the 11-field advertisement dict
/// (`ResourceAdvertisement.pack`): fixmap + 11 one-char keys + values.
fn advertisement_len(transfer: usize, data: usize, parts: usize, hashes: usize) -> usize {
    1 + 11 * 2
        + mp_uint(transfer)
        + mp_uint(data)
        + mp_uint(parts)
        + mp_bin(32) // h
        + mp_bin(RANDOM_HASH) // r
        + mp_bin(32) // o
        + 1 // i (segment 1)
        + 1 // l (1 segment)
        + 1 // q (nil)
        + 1 // f
        + mp_bin(hashes * MAPHASH_LEN)
}

/// `bz2.compress(data)` at Python's default level 9.
pub fn bz2_len(data: &[u8]) -> Result<usize> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    enc.write_all(data)?;
    Ok(enc.finish()?.len())
}

/// A Resource transfer of `data` over an established link: advertisement,
/// parts, hashmap updates, the receiver's part requests and the final proof.
/// The request loop mirrors `Resource.request_next`/`receive_part` with a
/// fresh window (the receiver reuses the previous window on the same link).
pub fn resource(data: &[u8], rate: Rate) -> Result<Cost> {
    ensure!(
        data.len() < 1024 * 1024, // Resource.MAX_EFFICIENT_SIZE + 1
        "multi-segment resources not modelled"
    );
    let compressed_len = bz2_len(data)?;
    let compressed = compressed_len < data.len();
    let stream = RANDOM_HASH
        + if compressed {
            compressed_len
        } else {
            data.len()
        };
    let transfer = token_len(stream);
    let parts = transfer.div_ceil(RESOURCE_SDU);
    let mut c = Cost {
        compressed,
        ..Cost::default()
    };
    let adv_hashes = parts.min(HASHMAP_MAX_LEN);
    c.push(
        Dir::Out,
        HEADER_1 + token_len(advertisement_len(transfer, data.len(), parts, adv_hashes)),
        "advertisement",
    );

    let part_len = |i: usize| (transfer - i * RESOURCE_SDU).min(RESOURCE_SDU);
    let (mut height, mut received, mut window) = (adv_hashes, 0usize, 4usize);
    let mut window_max = 10;
    let (mut fast_rounds, mut very_slow_rounds) = (0, 0);
    while received < parts {
        let mut k = 0;
        let mut exhausted = false;
        for pn in received..(received + window).min(parts) {
            if pn < height {
                k += 1;
            } else {
                exhausted = true;
            }
            if k >= window || exhausted {
                break;
            }
        }
        let flag = if exhausted { 1 + MAPHASH_LEN } else { 1 };
        c.push(
            Dir::In,
            HEADER_1 + token_len(flag + 32 + k * MAPHASH_LEN),
            "request",
        );
        if k > 0 && rate == Rate::Fast {
            fast_rounds += 1; // first-part RTT sample
        }
        for i in received..received + k {
            c.push(Dir::Out, HEADER_1 + part_len(i), "part");
        }
        received += k;
        if exhausted {
            let segment = height / HASHMAP_MAX_LEN;
            let n = (parts - height).min(HASHMAP_MAX_LEN);
            let hmu = 32 + 1 + mp_uint(segment) + mp_bin(n * MAPHASH_LEN);
            c.push(Dir::Out, HEADER_1 + token_len(hmu), "hashmap_update");
            height += n;
        }
        if k > 0 && received < parts {
            if window < window_max {
                window += 1;
            }
            match rate {
                Rate::Fast => {
                    fast_rounds += 1;
                    if fast_rounds >= 4 {
                        window_max = 75;
                    }
                }
                Rate::VerySlow => {
                    very_slow_rounds += 1;
                    if very_slow_rounds == 2 {
                        window_max = 4;
                    }
                }
                Rate::Slow => {}
            }
        }
    }
    c.push(Dir::In, RESOURCE_PROOF, "resource_proof");
    Ok(c)
}

/// How a payload is carried end to end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// One SINGLE-destination packet if it fits, else a link (setup charged)
    /// carrying a packet or Resource.
    Auto,
    /// Over an already established link: a packet if it fits, else a Resource.
    OnLink,
    /// Always a Resource on an already established link.
    Resource,
}

/// The cheapest Reticulum carriage for `data` under `mode`.
pub fn deliver(data: &[u8], mode: Delivery, rate: Rate) -> Result<Cost> {
    let n = data.len();
    match mode {
        Delivery::Auto => {
            if let Some(c) = opportunistic(n) {
                return Ok(c);
            }
            let mut c = link_setup();
            c.extend(deliver(data, Delivery::OnLink, rate)?);
            Ok(c)
        }
        Delivery::OnLink => match link_packet(n) {
            Some(c) => Ok(c),
            None => resource(data, rate),
        },
        Delivery::Resource => resource(data, rate),
    }
}

/// LXMF framing around `content` bytes: [`LXMF_DEST`] + source 16 +
/// signature 64 + msgpack `[timestamp f64, title b"", content, fields {}]`.
pub fn lxmf_len(content: usize, with_dest: bool) -> usize {
    let payload = 1 + 9 + mp_bin(0) + mp_bin(content) + 1;
    (if with_dest { LXMF_DEST } else { 0 }) + 16 + SIGNATURE + payload
}

/// An LXMF message carrying `content`: opportunistic if it fits one packet,
/// otherwise direct over a link (setup charged), as a link packet or
/// Resource. The framing (hashes, signature) is modelled as incompressible
/// bytes in front of `content`, so bz2 sees what it would see on the wire.
pub fn lxmf(content: &[u8], rate: Rate) -> Result<Cost> {
    if let Some(c) = opportunistic(lxmf_len(content.len(), false)) {
        return Ok(c);
    }
    let mut direct = incompressible(lxmf_len(content.len(), true) - content.len());
    direct.extend_from_slice(content);
    let mut c = link_setup();
    c.extend(deliver(&direct, Delivery::OnLink, rate)?);
    Ok(c)
}

/// Deterministic incompressible bytes (xorshift64), standing in for keys,
/// hashes, signatures and ciphertext.
pub fn incompressible(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

// ---- RNode / LoRa carriage --------------------------------------------------

/// LoRa frame sizes for one Reticulum packet through an RNode
/// (RNode_Firmware.ino `transmit`): a 1-byte header, split into a second
/// frame after 255 bytes when the packet exceeds `SINGLE_MTU - HEADER_L`.
pub fn rnode_frames(len: usize) -> Vec<usize> {
    if len < 255 {
        vec![len + 1]
    } else {
        vec![255, len - 254 + 1]
    }
}

/// Airtime of a [`Cost`] over one RNode hop.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HopTime {
    pub frames: usize,
    /// Sender's (Out) and receiver's (In) total time on air.
    pub out_ms: f64,
    pub in_ms: f64,
    /// Lower bound on elapsed time: the channel is half duplex, and each
    /// side's average transmit fraction may not exceed the duty cycle.
    pub wall_ms: f64,
}

pub fn hop_time(c: &Cost, p: &lora::Profile) -> HopTime {
    let mut t = HopTime::default();
    for pkt in &c.packets {
        for f in rnode_frames(pkt.len) {
            t.frames += 1;
            let air = p.airtime_ms(f);
            match pkt.dir {
                Dir::Out => t.out_ms += air,
                Dir::In => t.in_ms += air,
            }
        }
    }
    t.wall_ms = (t.out_ms + t.in_ms)
        .max(t.out_ms / p.duty_cycle)
        .max(t.in_ms / p.duty_cycle);
    t
}

/// The same transfer over `hops` store-and-forward RNode hops. Packets routed
/// by path (SINGLE-destination packets, link requests) carry the 16-byte
/// transport id on every hop but the last; link traffic does not. Hops are
/// sequential, each relay with its own duty-cycle budget.
pub fn path_time(c: &Cost, p: &lora::Profile, hops: usize) -> HopTime {
    let mut total = HopTime::default();
    for h in 0..hops {
        let last = h + 1 == hops;
        let mut hop = c.clone();
        if !last {
            for pkt in &mut hop.packets {
                if matches!(pkt.what, "packet" | "link_request") && pkt.dir == Dir::Out {
                    pkt.len += TRANSPORT_ID;
                }
            }
        }
        let t = hop_time(&hop, p);
        total.frames += t.frames;
        total.out_ms += t.out_ms;
        total.in_ms += t.in_ms;
        total.wall_ms += t.wall_ms;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    // Values observed through RNS 1.6.0 by tools/rns-check (TCP, base MTU).

    fn noise(n: usize) -> Vec<u8> {
        incompressible(n)
    }

    #[test]
    fn mdus_fill_the_mtu() {
        // Packet.py derives both from MDU = MTU - HEADER_MAXSIZE - IFAC_MIN.
        let mdu = MTU - HEADER_2 - 1;
        assert_eq!(mdu, RESOURCE_SDU);
        assert_eq!(
            (mdu - TOKEN_OVERHEAD - EPHEMERAL_KEY) / 16 * 16 - 1,
            ENCRYPTED_MDU
        );
        assert_eq!(HEADER_1 + EPHEMERAL_KEY + token_len(ENCRYPTED_MDU), 483);
        assert_eq!(HEADER_1 + token_len(LINK_MDU), 499);
        assert!(HEADER_1 + token_len(LINK_MDU + 1) > MTU);
    }

    #[test]
    fn single_packets_match_rns() {
        let c = opportunistic(137).unwrap();
        assert_eq!((c.bytes(Dir::Out), c.bytes(Dir::In)), (243, 83));
        let c = link_packet(169).unwrap();
        assert_eq!((c.bytes(Dir::Out), c.bytes(Dir::In)), (243, 115));
        let c = link_setup();
        assert_eq!((c.bytes(Dir::Out), c.bytes(Dir::In)), (169, 118));
        assert!(opportunistic(384).is_none());
    }

    #[test]
    fn resource_matches_rns() {
        // 1138 B of random bytes: incompressible, 3 parts, one request.
        let c = resource(&noise(1138), Rate::Slow).unwrap();
        assert!(!c.compressed);
        assert_eq!((c.count(Dir::Out), c.bytes(Dir::Out)), (4, 1452));
        assert_eq!((c.count(Dir::In), c.bytes(Dir::In)), (2, 198));
    }

    #[test]
    fn windows_grow_by_one_per_round() {
        // 20 parts: requests of 4, 5, 6, 5 -> 4 requests.
        let c = resource(&noise(9000), Rate::Slow).unwrap();
        let parts = c.packets.iter().filter(|p| p.what == "part").count();
        let reqs = c.packets.iter().filter(|p| p.what == "request").count();
        assert_eq!(parts, 20);
        assert_eq!(reqs, 4);
    }

    #[test]
    fn rnode_splits_after_254() {
        assert_eq!(rnode_frames(254), vec![255]);
        assert_eq!(rnode_frames(255), vec![255, 2]);
        assert_eq!(rnode_frames(500), vec![255, 247]);
    }
}
