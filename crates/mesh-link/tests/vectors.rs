//! Canonical wire-format test vectors (`tests/vectors.txt`).
//!
//! The file is generated from the frames below and checked in. This test
//! fails if the codec's output drifts from it, so a format change is always
//! a visible edit to the vectors. To regenerate after an intended change:
//!
//! ```text
//! VECTORS_BLESS=1 cargo test -p mesh-link --test vectors
//! ```
//!
//! Line format: `<kind> <name> <hex>`, with a `#` comment line before each
//! valid frame giving its fields. Kinds:
//!
//! - `frame`: a valid frame; decoding and re-encoding gives the same bytes;
//! - `sealed`: a frame sealed with v2 SIV encryption + 8-byte tag under `key`;
//! - `bad-frame`: must be refused by the decoder;
//! - `bad-seal`: must be refused by the v2 SIV decrypt/tag check under `key`
//!   (a Reply under its message-specific reply key);
//! - `pair-key`: alice's and bob's X25519 public keys and their pair key
//!   under `key`, from the seeds in mesh-core's vectors;
//! - `reply`: Reply frames from bob (0002) to alice (0001), SIV-encrypted
//!   under `key` and authenticated with the reply key for the ASCII message
//!   "hello" (Probe and Pong authenticate with the pair key).

use std::fmt::Write as _;

use ed25519_dalek::SigningKey;
use mesh_link::auth::{
    LinkKey, MessageDigest, TagLen, decrypt_unverified, open, open_with, seal, seal_with,
    verify_tag,
};
use mesh_link::pairkey::{node_id, pair_key, secret, x25519_public};
use mesh_link::{
    DatagramCodec, Frame, HopReply, LORA_CAPS, LinkCaps, LinkCodec, PONG_BYTE, PROBE_BYTE, Push,
    REPLY_BYTE, Reassembly, nack,
};

const TAG_LEN: TagLen = TagLen::RADIO;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.txt");

/// The network layer's vectors, whose seeds the pair-key vectors use.
const CORE_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../mesh-core/tests/vectors.txt"
);

/// The seed named `who` in mesh-core's vectors.
fn seed(who: &str) -> [u8; 32] {
    let text = std::fs::read_to_string(CORE_FILE).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with(&format!("seed {who} ")))
        .unwrap_or_else(|| panic!("no seed for {who}"));
    unhex(line.rsplit(' ').next().unwrap()).try_into().unwrap()
}

fn public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// alice's pair key with bob, computed from `who`'s side.
fn alice_bob(who: &str) -> LinkKey {
    let (a, b) = (public(&seed("alice")), public(&seed("bob")));
    let (me, peer, peer_public) = match who {
        "alice" => (node_id(&a), node_id(&b), b),
        _ => (node_id(&b), node_id(&a), a),
    };
    pair_key(&secret(&seed(who)), me, peer, &peer_public, &key()).unwrap()
}

fn replies() -> Vec<(&'static str, Frame)> {
    let reply = |seq, reply| Frame::Reply {
        src: 0x0002,
        to: 0x0001,
        boot: 0x0007,
        seq,
        reply,
    };
    vec![
        ("reply-accepted", reply(0x0000, HopReply::Accepted)),
        // Rejected, Unauthorized.
        ("reply-rejected", reply(0x0001, HopReply::Rejected(2))),
        // Busy, NotOnTree.
        ("reply-busy", reply(0x0002, HopReply::Busy(1))),
        (
            "probe",
            Frame::Probe {
                src: 0x0001,
                to: 0x0002,
                boot: 0x0007,
                nonce: 0x1234,
            },
        ),
        (
            "pong",
            Frame::Pong {
                src: 0x0002,
                to: 0x0001,
                boot: 0x0007,
                nonce: 0x1234,
            },
        ),
    ]
}

fn key() -> LinkKey {
    LinkKey(std::array::from_fn(|i| i as u8))
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn addrs(a: &[u16]) -> String {
    a.iter()
        .map(|x| format!("{x:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn describe(f: &Frame) -> String {
    match f {
        Frame::Data {
            src,
            boot,
            seq,
            idx,
            total,
            left,
            rx,
            chunk,
        } => format!(
            "data src={src:04x} boot={boot:04x} seq={seq:04x} idx={idx} total={total} left={left} \
             rx=[{}] chunk={} bytes",
            addrs(rx),
            chunk.len()
        ),
        Frame::Ack { src, to, boot, seq } => {
            format!("ack src={src:04x} to={to:04x} boot={boot:04x} seq={seq:04x}")
        }
        Frame::Reply {
            src,
            to,
            boot,
            seq,
            reply,
        } => {
            let reply = match reply {
                HopReply::Accepted => "accepted".to_owned(),
                HopReply::Rejected(c) => format!("rejected code={c}"),
                HopReply::Busy(c) => format!("busy code={c}"),
            };
            format!("reply src={src:04x} to={to:04x} boot={boot:04x} seq={seq:04x} {reply}")
        }
        Frame::Probe {
            src,
            to,
            boot,
            nonce,
        } => format!("probe src={src:04x} to={to:04x} boot={boot:04x} nonce={nonce:04x}"),
        Frame::Pong {
            src,
            to,
            boot,
            nonce,
        } => format!("pong src={src:04x} to={to:04x} boot={boot:04x} nonce={nonce:04x}"),
        Frame::Nack {
            src,
            to,
            boot,
            seq,
            total,
            missing,
        } => {
            let missing = if missing.len() == usize::from(*total) {
                "all".to_owned()
            } else {
                format!("{missing:?}")
            };
            format!(
                "nack src={src:04x} to={to:04x} boot={boot:04x} seq={seq:04x} total={total} \
                 missing={missing}"
            )
        }
    }
}

/// The message used for fragmentation vectors: byte `i` is `i mod 251`.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Room for a frame on LoRa once the tag is taken out.
fn lora_room() -> LinkCaps {
    LinkCaps {
        mtu: LORA_CAPS.mtu - TAG_LEN.bytes(),
        ..LORA_CAPS
    }
}

fn frames() -> Vec<(&'static str, Frame)> {
    vec![
        (
            "data-single",
            Frame::Data {
                src: 0x0001,
                boot: 0x0007,
                seq: 0x0000,
                idx: 0,
                total: 1,
                left: 0,
                rx: vec![0x0002],
                chunk: b"hello".to_vec(),
            },
        ),
        (
            "data-broadcast-empty",
            Frame::Data {
                src: 0xfffe,
                boot: 0xabcd,
                seq: 0xffff,
                idx: 0,
                total: 1,
                left: 0,
                rx: vec![],
                chunk: vec![],
            },
        ),
        (
            "data-repair-two-receivers",
            Frame::Data {
                src: 0x0102,
                boot: 0x0304,
                seq: 0x0506,
                idx: 4,
                total: 9,
                left: 2,
                rx: vec![0x0a0b, 0x0c0d],
                chunk: vec![0xc0, 0xdb, 0x00, 0xff],
            },
        ),
        (
            "ack",
            Frame::Ack {
                src: 0x0002,
                to: 0x0001,
                boot: 0x0007,
                seq: 0x0000,
            },
        ),
        ("nack-one-of-three", nack(2, 1, 7, 0, 3, &[1])),
        (
            "nack-bitmap-two-bytes",
            nack(2, 1, 7, 0x1234, 11, &[0, 4, 10]),
        ),
        (
            "nack-all-of-255",
            nack(2, 1, 7, 1, 255, &(0..255).collect::<Vec<u8>>()),
        ),
    ]
    .into_iter()
    .chain(replies())
    .collect()
}

fn bad_frames() -> Vec<(&'static str, Vec<u8>)> {
    let ver = mesh_link::VERSION << 4;
    let data = |idx: u8, total: u8, left: u8, nrx: u8, tail: &[u8]| {
        let mut v = vec![ver | 1, 0, 1, 0, 7, 0, 0, idx, total, left, nrx];
        v.extend_from_slice(tail);
        v
    };
    let reply_raw = |tail: &[u8]| {
        let mut v = vec![REPLY_BYTE, 0, 2, 0, 1, 0, 7, 0, 0];
        v.extend_from_slice(tail);
        v
    };
    let nack_raw = |total: u8, bits: &[u8]| {
        let mut v = vec![ver | 3, 0, 2, 0, 1, 0, 7, 0, 0, total];
        v.extend_from_slice(bits);
        v
    };
    vec![
        ("empty", vec![]),
        ("version-0", vec![0x02, 0, 2, 0, 1, 0, 7, 0, 0]),
        ("version-1", vec![0x12, 0, 2, 0, 1, 0, 7, 0, 0]),
        ("version-3", vec![0x32, 0, 2, 0, 1, 0, 7, 0, 0]),
        ("type-0", vec![ver, 0, 2, 0, 1, 0, 7, 0, 0]),
        ("legacy-reply", vec![ver | 4, 0, 2, 0, 1, 0, 7, 0, 0, 2]),
        ("probe-short", vec![PROBE_BYTE, 0, 1, 0, 2, 0, 7, 0]),
        ("pong-long", vec![PONG_BYTE, 0, 2, 0, 1, 0, 7, 0, 0, 0]),
        (
            "data-short-header",
            vec![ver | 1, 0, 1, 0, 7, 0, 0, 0, 1, 0],
        ),
        ("data-total-0", data(0, 0, 0, 0, b"x")),
        ("data-idx-past-total", data(3, 3, 0, 0, b"x")),
        ("data-left-past-total", data(0, 3, 3, 0, b"x")),
        ("data-receiver-list-cut", data(0, 1, 0, 2, &[0, 2, 0])),
        ("ack-short", vec![ver | 2, 0, 2, 0, 1, 0, 7, 0]),
        ("ack-long", vec![ver | 2, 0, 2, 0, 1, 0, 7, 0, 0, 0]),
        ("nack-no-total", vec![ver | 3, 0, 2, 0, 1, 0, 7, 0, 0]),
        ("nack-total-0", nack_raw(0, &[])),
        ("nack-bitmap-short", nack_raw(9, &[0x01])),
        ("nack-bitmap-long", nack_raw(3, &[0x01, 0x00])),
        ("nack-bit-past-total", nack_raw(3, &[0x09])),
        ("nack-nothing-missing", nack_raw(3, &[0x00])),
        ("reply-no-reply", reply_raw(&[])),
        ("reply-unknown", reply_raw(&[0x01])),
        ("reply-accepted-with-code", reply_raw(&[0x02, 0x01])),
        ("reply-rejected-no-code", reply_raw(&[0x03])),
        ("reply-busy-two-codes", reply_raw(&[0x04, 0x01, 0x01])),
    ]
}

fn generate() -> String {
    let key = key();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# mesh-link wire format, version {}. Generated by tests/vectors.rs; see spec/link.md.",
        mesh_link::VERSION
    );
    let _ = writeln!(out, "key {}", hex(&key.0));
    let _ = writeln!(out, "\n# Valid frames (no tag).");
    for (name, f) in frames() {
        let _ = writeln!(out, "# {}", describe(&f));
        let _ = writeln!(out, "frame {name} {}", hex(&f.encode()));
    }
    let _ = writeln!(
        out,
        "\n# Frames sealed with v2 SIV: ChaCha20(enc_key(key), nonce(tag)) || tag where tag = HMAC-SHA256(key, frame)[..8]."
    );
    for (name, f) in frames().into_iter().take(5) {
        let _ = writeln!(
            out,
            "sealed {name} {}",
            hex(&seal(&key, TAG_LEN, f.encode()))
        );
    }
    for (name, len) in [("msg324", 324), ("msg600", 600)] {
        let _ = writeln!(
            out,
            "\n# A {len}-byte message (byte i = i mod 251) from 0001, boot 0007, seq 0009, to \
             [0002], in {}-byte LoRa frames including the tag.",
            LORA_CAPS.mtu
        );
        let frames = DatagramCodec(lora_room())
            .encode(1, 7, 9, &[2], &message(len))
            .unwrap();
        for (i, f) in frames.into_iter().enumerate() {
            let _ = writeln!(out, "sealed {name}-{i} {}", hex(&seal(&key, TAG_LEN, f)));
        }
    }
    let _ = writeln!(
        out,
        "\n# alice and bob (seeds in crates/mesh-core/tests/vectors.txt): X25519 public keys, \
         and their pair key on the medium of `key`."
    );
    for who in ["alice", "bob"] {
        let x = x25519_public(&public(&seed(who))).unwrap();
        let _ = writeln!(out, "pair-key x25519-{who} {}", hex(&x));
    }
    let _ = writeln!(out, "pair-key alice-bob {}", hex(&alice_bob("alice").0));
    let _ = writeln!(
        out,
        "\n# Replies from bob (0002) to alice (0001), SIV-encrypted under `key`; Reply authenticates with the reply key for message 68656c6c6f, Probe and Pong with the pair key."
    );
    let pair = alice_bob("bob");
    let reply_key = MessageDigest::of(b"hello").reply_key(&pair);
    for (name, f) in replies() {
        let auth_key = if matches!(f, Frame::Reply { .. }) {
            &reply_key
        } else {
            &pair
        };
        let _ = writeln!(out, "# {}", describe(&f));
        let _ = writeln!(
            out,
            "reply {name} {}",
            hex(&seal_with(&key, auth_key, TAG_LEN, f.encode()))
        );
    }
    let _ = writeln!(out, "\n# Refused by the decoder.");
    for (name, b) in bad_frames() {
        let _ = writeln!(out, "bad-frame {name} {}", hex(&b));
    }
    let _ = writeln!(out, "\n# Refused by the v2 SIV decrypt / tag check.");
    let good = seal(&key, TAG_LEN, frames()[3].1.encode());
    let mut tag_bit = good.clone();
    *tag_bit.last_mut().unwrap() ^= 0x01;
    let mut frame_bit = good.clone();
    frame_bit[2] ^= 0x80;
    let other_key = seal(&LinkKey([0xff; 32]), TAG_LEN, frames()[3].1.encode());
    for (name, b) in [
        ("tag-bit-flipped", tag_bit),
        ("frame-bit-flipped", frame_bit),
        ("tag-cut-by-one", good[..good.len() - 1].to_vec()),
        ("shorter-than-a-tag", good[..TAG_LEN.bytes() - 1].to_vec()),
        ("sealed-with-another-key", other_key),
        (
            "reply-under-the-link-key",
            seal(&key, TAG_LEN, replies()[0].1.encode()),
        ),
        (
            "reply-wrong-medium-key",
            seal_with(
                &LinkKey([0xff; 32]),
                &reply_key,
                TAG_LEN,
                replies()[0].1.encode(),
            ),
        ),
    ] {
        let _ = writeln!(out, "bad-seal {name} {}", hex(&b));
    }
    out
}

#[test]
fn vectors_file_matches_the_codec() {
    let want = generate();
    if std::env::var_os("VECTORS_BLESS").is_some() {
        std::fs::write(FILE, &want).unwrap();
    }
    let have =
        std::fs::read_to_string(FILE).expect("tests/vectors.txt (VECTORS_BLESS=1 creates it)");
    assert!(
        have == want,
        "tests/vectors.txt differs from the codec's output; if the format change is intended, \
         regenerate with VECTORS_BLESS=1 and review the diff"
    );
}

/// Read the checked-in file the way another implementation would, and
/// check every line against this one.
#[test]
fn every_vector_behaves_as_its_kind_says() {
    let text = std::fs::read_to_string(FILE).unwrap();
    let mut key = None;
    let mut counts = [0usize; 6];
    let pair = alice_bob("alice");
    let reply_key = MessageDigest::of(b"hello").reply_key(&pair);
    assert_eq!(
        pair.0,
        alice_bob("bob").0,
        "either side's seed gives the key"
    );
    let mut reasm = Reassembly::new(1 << 16);
    let mut whole = Vec::new();
    let mut comment = "";
    for line in text.lines().filter(|l| !l.is_empty()) {
        if let Some(c) = line.strip_prefix("# ") {
            comment = c;
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts[0] == "key" {
            key = Some(LinkKey(unhex(parts[1]).try_into().unwrap()));
            continue;
        }
        let (kind, name) = (parts[0], parts[1]);
        let bytes = unhex(parts.get(2).copied().unwrap_or(""));
        let key = key.as_ref().expect("key line first");
        match kind {
            "frame" => {
                let f = Frame::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(f.encode(), bytes, "{name}");
                // The fields are the ones the comment above the line states.
                assert_eq!(describe(&f), comment, "{name}");
                counts[0] += 1;
            }
            "sealed" => {
                assert!(bytes.len() <= LORA_CAPS.mtu, "{name} fits a LoRa frame");
                let frame = open(key, TAG_LEN, &bytes).unwrap_or_else(|| panic!("{name}: tag"));
                let f = Frame::decode(&frame).unwrap_or_else(|e| panic!("{name}: {e}"));
                if name.starts_with("msg")
                    && let Frame::Data {
                        src,
                        boot,
                        seq,
                        idx,
                        total,
                        chunk,
                        ..
                    } = f
                    && let Push::Complete(m) = reasm.push(0, src, boot, seq, idx, total, &chunk)
                {
                    whole.push(m);
                    // The two messages share a transfer id in the file.
                    reasm = Reassembly::new(1 << 16);
                }
                counts[1] += 1;
            }
            "bad-frame" => {
                assert!(Frame::decode(&bytes).is_err(), "{name} decoded");
                counts[2] += 1;
            }
            "bad-seal" => {
                if let Some((plain, tag)) = decrypt_unverified(key, TAG_LEN, &bytes) {
                    let under = match plain.first().copied() {
                        Some(REPLY_BYTE) => &reply_key,
                        Some(PROBE_BYTE | PONG_BYTE) => &pair,
                        _ => key,
                    };
                    assert!(!verify_tag(under, TAG_LEN, &plain, tag), "{name} verified");
                }
                counts[3] += 1;
            }
            "pair-key" => {
                let want = match name {
                    "alice-bob" => pair.0,
                    _ => {
                        let who = name.strip_prefix("x25519-").unwrap();
                        x25519_public(&public(&seed(who))).unwrap()
                    }
                };
                assert_eq!(bytes, want, "{name}");
                counts[4] += 1;
            }
            "reply" => {
                assert!(open(key, TAG_LEN, &bytes).is_none(), "{name}: link key");
                let (plain, tag) =
                    decrypt_unverified(key, TAG_LEN, &bytes).unwrap_or_else(|| panic!("{name}"));
                assert!(
                    matches!(
                        plain.first().copied(),
                        Some(REPLY_BYTE | PROBE_BYTE | PONG_BYTE)
                    ),
                    "{name}"
                );
                let under = if plain[0] == REPLY_BYTE {
                    &reply_key
                } else {
                    &pair
                };
                assert!(verify_tag(under, TAG_LEN, &plain, tag), "{name}: verify");
                assert_eq!(
                    open_with(key, under, TAG_LEN, &bytes),
                    Some(plain.clone()),
                    "{name}: open_with"
                );
                let f = Frame::decode(&plain).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(
                    matches!(
                        f,
                        Frame::Reply { .. } | Frame::Probe { .. } | Frame::Pong { .. }
                    ),
                    "{name}"
                );
                assert_eq!(describe(&f), comment, "{name}");
                counts[5] += 1;
            }
            k => panic!("unknown kind {k}"),
        }
    }
    assert_eq!(counts, [7 + 5, 5 + 2 + 3, 21 + 5, 7, 3, 5]);
    assert_eq!(whole, [message(324), message(600)]);
}
