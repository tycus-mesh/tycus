//! Canonical network-message test vectors (`tests/vectors.txt`), the
//! companion of `spec/net.md`.
//!
//! The file is generated from the values below with real Ed25519 keys
//! (fixed seeds; Ed25519 signing is deterministic) and checked in. The
//! first test fails if the codec's output drifts from it, so a format
//! change is always a visible edit to the vectors. To regenerate after an
//! intended change:
//!
//! ```text
//! VECTORS_BLESS=1 cargo test -p mesh-core --test vectors
//! ```
//!
//! Line format: `<kind> <name> <hex>`, with a `#` comment line before
//! each one saying what it holds. Kinds are listed in `spec/net.md`, "Test
//! vectors".
//!
//! Real cryptography only: under the simulator's `modelled` feature a
//! capability without a real signature means something else.
#![cfg(not(feature = "modelled"))]

use std::fmt::Write as _;

use curve25519_dalek::Scalar;
use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use mesh_core::config::SEQNO_LIFETIME_S;
use mesh_core::cred::{self, COMPACT_CRED_LEN, Credential, MAY_ADD, MAY_GATEWAY};
use mesh_core::ids::{GroupTag, MsgId, NodeId, hash};
use mesh_core::msg::{
    Announce, CAP_LEN, Capability, Crypto, Dest, Kind, LinkHello, MAX_ANNOUNCE_LEN, NetMessage,
    NetRevocation, PUB_LEN, Revocation, Right, SIG_LEN, SeqnoRequest, Signer, SourceAuth,
    WithdrawBatch,
};
use mesh_core::node::{
    HOP_LOCAL_LIFETIME_S, SYNC, net_revocation_digest, net_revocation_id, revocation_digest,
};
use sha2::{Digest, Sha256, Sha512};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors.txt");

/// Lifetime of every message but hop-local control, announces and seqno
/// requests (s): 6 hours.
const LIFETIME: u32 = 21_600;
/// Lifetime of an announce (s): 3*P* at the default *P* of 9,000 s.
const ANNOUNCE_LIFETIME: u32 = 27_000;
/// Offset of the options (capability, reference, source key) in a signed
/// non-compact message with a destination: fixed fields (12), id (8),
/// destination (16) — `src` is omitted on signed messages and priority is
/// packed into `flags`.
const OPTS_AT: usize = 12 + 8 + 16;
/// The group's nonce (its tag is derived from the admin's key and this).
const NONCE: u32 = 7;

struct Key(SigningKey);

impl Key {
    fn seeded(b: u8) -> Self {
        Key(SigningKey::from_bytes(&[b; 32]))
    }
    fn seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
    fn id(&self) -> NodeId {
        node_id_of(&self.public())
    }
}

impl Signer for Key {
    fn public(&self) -> [u8; PUB_LEN] {
        self.0.verifying_key().to_bytes()
    }
    fn sign(&self, domain: &[u8], fields: &[u8]) -> [u8; SIG_LEN] {
        self.0.sign(&[domain, fields].concat()).to_bytes()
    }
}

/// spec/net.md, "Node id": the first 16 bytes of SHA-256("node-id" || key).
fn node_id_of(public: &[u8; PUB_LEN]) -> NodeId {
    let d = Sha256::new()
        .chain_update(b"node-id")
        .chain_update(public)
        .finalize();
    NodeId(d[..16].try_into().unwrap())
}

/// The group order L, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// The identity point, which has small order.
const IDENTITY: [u8; PUB_LEN] = {
    let mut p = [0; PUB_LEN];
    p[0] = 1;
    p
};

/// Whether ed25519-dalek's permissive `verify` takes the signature: the
/// small-order vectors must, so they test only what strictness adds.
fn permissive(public: &[u8; PUB_LEN], m: &NetMessage, sig: &[u8; SIG_LEN]) -> bool {
    VerifyingKey::from_bytes(public).is_ok_and(|k| {
        k.verify(
            &[b"msg".as_slice(), &m.source_fields()].concat(),
            &ed25519_dalek::Signature::from_bytes(sig),
        )
        .is_ok()
    })
}

/// Real Ed25519, as a production node verifies: strictly (spec/net.md,
/// Conventions).
struct Real;

impl Crypto for Real {
    fn verify(&self, public: &[u8; PUB_LEN], domain: &[u8], fields: &[u8], sig: &[u8; 64]) -> bool {
        VerifyingKey::from_bytes(public).is_ok_and(|k| {
            k.verify_strict(
                &[domain, fields].concat(),
                &ed25519_dalek::Signature::from_bytes(sig),
            )
            .is_ok()
        })
    }
    fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
        node_id_of(public)
    }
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

fn short(b: &[u8]) -> String {
    hex(&b[..4])
}

/// The fields of `m`, as the comment above its line states them.
fn describe(m: &NetMessage) -> String {
    let dest = match m.dest {
        Dest::Node(n) => format!("node:{}", short(&n.0)),
        Dest::Group(g) => format!("group:{}", short(&g.0)),
        Dest::Neighbors => "neighbors".into(),
    };
    format!(
        "{:?} id={} src={} dest={dest} hop_limit={} hops={}{} age_ms={} lifetime_s={} priority={} cap={} cap_ref={} auth={} payload={} bytes",
        m.kind,
        hex(&m.id.0),
        short(&m.src.0),
        m.hop_limit,
        m.hops,
        if m.router_join { " router_join" } else { "" },
        m.age_ms,
        m.lifetime_s,
        m.priority,
        m.cap.is_some(),
        m.cap_ref.map_or("-".into(), |r| hex(&r)),
        m.auth.is_some(),
        m.payload.len(),
    )
}

/// Alice administers the group, and is the origination node of the
/// network: bob is a standard node she added, carol a network admin, and
/// dave a standard node carol added.
struct Cast {
    alice: Key,
    bob: Key,
    carol: Key,
    dave: Key,
}

impl Cast {
    fn new() -> Self {
        Cast {
            alice: Key::seeded(0xa1),
            bob: Key::seeded(0xb0),
            carol: Key::seeded(0xc0),
            dave: Key::seeded(0xd0),
        }
    }
    fn key(&self, name: &str) -> &Key {
        match name {
            "alice" => &self.alice,
            "bob" => &self.bob,
            "carol" => &self.carol,
            "dave" => &self.dave,
            n => panic!("no {n}"),
        }
    }
    /// Bob's credential: a standard node, from the origination node.
    fn bob_cred(&self) -> Credential {
        Credential::issue(&self.alice, self.bob.public(), 0, 1)
    }
    /// Carol's credential: a network admin, from the origination node.
    fn carol_cred(&self) -> Credential {
        Credential::issue(&self.alice, self.carol.public(), MAY_ADD, 2)
    }
    /// Carol's gateway + admin credential, from the origination node.
    fn carol_gateway_cred(&self) -> Credential {
        Credential::issue(&self.alice, self.carol.public(), MAY_ADD | MAY_GATEWAY, 3)
    }
    /// Bob's gateway-only credential, from the origination node.
    fn bob_gateway_cred(&self) -> Credential {
        Credential::issue(&self.alice, self.bob.public(), MAY_GATEWAY, 4)
    }
    /// Dave's credential: a standard node, from carol.
    fn dave_cred(&self) -> Credential {
        Credential::issue(&self.carol, self.dave.public(), 0, 1)
    }
    /// The origination node revokes dave.
    fn dave_revoked(&self) -> NetRevocation {
        NetRevocation::issue(&self.alice, self.dave.id())
    }
    /// The origination node revokes carol.
    fn carol_revoked(&self) -> NetRevocation {
        NetRevocation::issue(&self.alice, self.carol.id())
    }
    fn tag(&self) -> GroupTag {
        GroupTag::derive(&self.alice.public(), NONCE)
    }
    fn publish_cap(&self) -> Capability {
        Capability::issue_with(&self.alice, NONCE, self.alice.id(), Right::Publish, 1)
    }
    fn subscribe_cap(&self) -> Capability {
        Capability::issue_with(&self.alice, NONCE, self.bob.id(), Right::Subscribe, 1)
    }
    /// Bob may no longer publish, up to policy version 1.
    fn revocation(&self) -> Revocation {
        Revocation::issue_with(&self.alice, NONCE, self.bob.id(), &[Right::Publish], 1)
    }
    /// Carol loses both rights, up to policy version 3.
    fn revocation_both(&self) -> Revocation {
        Revocation::issue_with(
            &self.alice,
            NONCE,
            self.carol.id(),
            &[Right::Subscribe, Right::Publish],
            3,
        )
    }
    /// Digest of a node holding both revocations above.
    fn digest(&self) -> [u8; 4] {
        let mut e = Vec::new();
        for r in [self.revocation(), self.revocation_both()] {
            for right in [Right::Subscribe, Right::Publish] {
                if r.covers(right) {
                    e.push((r.subject, right as u8, r.version));
                }
            }
        }
        e.sort();
        revocation_digest(e)
    }
}

fn sign(m: &mut NetMessage, k: &Key) {
    m.auth = Some(SourceAuth {
        public: k.public(),
        sig: k.sign(b"msg", &m.source_fields()),
    });
}

fn base(kind: Kind, src: NodeId, dest: Dest, n: u8) -> NetMessage {
    NetMessage {
        id: MsgId([n; 8]),
        kind,
        src,
        dest,
        hop_limit: 16,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: LIFETIME,
        priority: 0,
        cap: None,
        cap_ref: None,
        payload: Vec::new(),
        auth: None,
    }
}

/// Carol's gateway announce at origin: sequence number 5, public address
/// 192.0.2.1:4433, services `gateway` and `chat`, 70-byte compact `MAY_GATEWAY`
/// credential, metric 0, lifetime 3*P* at the default *P*.
fn announce(c: &Cast) -> NetMessage {
    let mut m = base(Kind::Announce, c.carol.id(), Dest::Neighbors, 11);
    m.lifetime_s = ANNOUNCE_LIFETIME;
    m.priority = 1;
    m.payload = Announce {
        seq: 5,
        addr: Some(std::net::SocketAddr::from(([192, 0, 2, 1], 4433)).into()),
        services: vec!["gateway".into(), "chat".into()],
        gateway_cred: Some(cred::encode_compact(&c.carol_gateway_cred())),
        metric: 0,
    }
    .encode()
    .unwrap();
    sign(&mut m, &c.carol);
    m
}

/// Valid messages, in file order.
fn messages(c: &Cast) -> Vec<(&'static str, NetMessage)> {
    let tag = c.tag();
    let mut v = Vec::new();

    let mut m = base(Kind::Data, c.alice.id(), Dest::Node(c.bob.id()), 1);
    m.payload = b"hello bob".to_vec();
    sign(&mut m, &c.alice);
    v.push(("data-unicast", m.clone()));
    // Three relays raised `hops` and added the time each held it to the
    // age; the signature still verifies.
    m.hops = 3;
    m.age_ms = 95_250;
    v.push(("data-unicast-relayed", m));

    let mut m = base(Kind::Data, c.alice.id(), Dest::Group(tag), 2);
    m.cap = Some(c.publish_cap());
    m.payload = b"mls ciphertext".to_vec();
    sign(&mut m, &c.alice);
    v.push(("data-group-capability", m.clone()));
    // The same message as a router passes it on to a neighbor that already
    // holds the capability: a reference instead, same signature.
    m.cap = None;
    m.cap_ref = Some(c.publish_cap().reference());
    m.hops = 1;
    m.age_ms = 1_500;
    v.push(("data-group-reference", m));

    let roots = |ids: &[NodeId], digest: [u8; 4]| {
        let mut p: Vec<u8> = ids.iter().flat_map(|n| n.0).collect();
        p.extend_from_slice(&digest);
        p
    };

    let mut m = base(Kind::Subscribe, c.bob.id(), Dest::Group(tag), 3);
    m.hop_limit = 2;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = 1;
    m.cap = Some(c.subscribe_cap());
    m.payload = roots(&[c.alice.id()], [0; 4]);
    sign(&mut m, &c.bob);
    v.push(("subscribe-member", m));

    // Carol relays for bob: her router join carries his subscribe
    // capability (its holder isn't the source), signed by her.
    let mut m = base(Kind::Subscribe, c.carol.id(), Dest::Group(tag), 4);
    m.hop_limit = 2;
    m.router_join = true;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = 1;
    m.cap = Some(c.subscribe_cap());
    m.payload = roots(&[c.alice.id(), c.carol.id()], c.digest());
    sign(&mut m, &c.carol);
    v.push(("subscribe-router", m.clone()));
    // Her refresh to a neighbor that acknowledged that capability: a
    // reference instead, signed again (a new message id).
    m.id = MsgId([10; 8]);
    m.cap = None;
    m.cap_ref = Some(c.subscribe_cap().reference());
    sign(&mut m, &c.carol);
    v.push(("subscribe-router-reference", m));

    // Every message is signed, control included.
    let mut m = base(Kind::Prune, c.carol.id(), Dest::Group(tag), 5);
    m.hop_limit = 2;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = 1;
    sign(&mut m, &c.carol);
    v.push(("prune", m));

    let r = c.revocation().encode();
    let mut m = base(Kind::Revoke, c.alice.id(), Dest::Group(tag), 6);
    m.priority = 2;
    m.payload = r.clone();
    sign(&mut m, &c.alice);
    v.push(("revoke-origin", m));

    // A router handing the record to a branch: the id comes from the record.
    let mut m = base(Kind::Revoke, c.carol.id(), Dest::Group(tag), 0);
    m.id = MsgId(hash(&[b"revmsg", &r]));
    m.hops = 1;
    m.priority = 2;
    m.payload = r.clone();
    sign(&mut m, &c.carol);
    v.push(("revoke-resend", m));

    let mut m = base(Kind::Revoke, c.carol.id(), Dest::Group(tag), 7);
    m.hops = 1;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = SYNC;
    m.payload = c.revocation_both().encode();
    sign(&mut m, &c.carol);
    v.push(("revoke-sync", m));

    // A node holding no records for the group only asks.
    let mut m = base(Kind::Revoke, c.carol.id(), Dest::Group(tag), 9);
    m.hops = 1;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = SYNC;
    sign(&mut m, &c.carol);
    v.push(("revoke-sync-empty", m));

    // Alice (the origination node) is a gateway: 0-byte gateway_cred.
    let mut m = base(Kind::Announce, c.alice.id(), Dest::Neighbors, 15);
    m.lifetime_s = ANNOUNCE_LIFETIME;
    m.priority = 1;
    m.payload = Announce {
        seq: 1,
        addr: Some(std::net::SocketAddr::from(([192, 0, 2, 1], 4433)).into()),
        services: vec!["gateway".into()],
        gateway_cred: None,
        metric: 0,
    }
    .encode()
    .unwrap();
    sign(&mut m, &c.alice);
    v.push(("announce-origination", m));

    // Carol is a non-origination gateway offering two services: her announce
    // carries her 70-byte compact MAY_GATEWAY credential.
    let mut m = announce(c);
    v.push(("announce", m.clone()));
    // Two relays passed it on: hops, age and metric changed, the same
    // signature (the metric is outside it; gateway_cred is inside it).
    m.hops = 2;
    m.age_ms = 4_250;
    m.set_announce_metric(7).unwrap();
    v.push(("announce-relayed", m));
    // Carol announces her public address as a DNS name (family 1) with her
    // 70-byte compact MAY_GATEWAY credential.
    let mut m = base(Kind::Announce, c.carol.id(), Dest::Neighbors, 13);
    m.lifetime_s = ANNOUNCE_LIFETIME;
    m.priority = 1;
    m.payload = Announce {
        seq: 5,
        addr: Some("gw.example.com:4433".parse().unwrap()),
        services: vec!["gateway".into()],
        gateway_cred: Some(cred::encode_compact(&c.carol_gateway_cred())),
        metric: 0,
    }
    .encode()
    .unwrap();
    sign(&mut m, &c.carol);
    v.push(("announce-named", m));

    // Bob lost his route to carol and asks for her sequence number 6.
    let mut m = base(Kind::SeqnoRequest, c.bob.id(), Dest::Node(c.carol.id()), 12);
    m.lifetime_s = SEQNO_LIFETIME_S;
    m.priority = 1;
    m.payload = SeqnoRequest { seq: 6 }.encode();
    sign(&mut m, &c.bob);
    v.push(("seqno-request", m));

    // Alice sends her record to a neighbor, and bob passes another one on:
    // the id comes from the record.
    for (name, src, r) in [
        ("netrev-passed-on", &c.bob, c.carol_revoked()),
        ("netrev-origination", &c.alice, c.dave_revoked()),
    ] {
        let r = r.encode();
        let mut m = base(Kind::NetRevoke, src.id(), Dest::Neighbors, 0);
        m.id = net_revocation_id(&r);
        m.hop_limit = 1;
        m.priority = 2;
        m.payload = r;
        sign(&mut m, src);
        v.push((name, m));
    }

    // Bob withdraws his route offers for carol and dave in one frame.
    let mut m = base(Kind::Withdraw, c.bob.id(), Dest::Neighbors, 14);
    m.hop_limit = 1;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = 1;
    m.payload = WithdrawBatch {
        entries: vec![(c.carol.id(), 5), (c.dave.id(), 2)],
    }
    .encode()
    .unwrap();
    sign(&mut m, &c.bob);
    v.push(("withdraw-batch", m));

    v
}

/// The address and boot epoch of the transfer every LinkHello vector is
/// checked as arriving in.
const HELLO_ADDR: u16 = 0x0002;
const HELLO_BOOT: u16 = 7;

/// `who`'s LinkHello at `addr`, `boot`, with `chain` and digest 0, its
/// message id `n`.
fn hello(who: &Key, addr: u16, boot: u16, chain: Vec<Credential>, n: u8) -> NetMessage {
    let mut m = base(Kind::LinkHello, who.id(), Dest::Neighbors, n);
    m.hop_limit = 1;
    m.lifetime_s = HOP_LOCAL_LIFETIME_S;
    m.priority = 1;
    m.payload = LinkHello {
        addr,
        boot,
        chain,
        digest: [0; 4],
    }
    .encode();
    sign(&mut m, who);
    m
}

/// Valid LinkHellos, named `<subject>-...`, each from address
/// [`HELLO_ADDR`] at epoch [`HELLO_BOOT`]: (name, what, message).
fn link_hellos(c: &Cast) -> Vec<(&'static str, &'static str, NetMessage)> {
    vec![
        (
            "alice-origination",
            "alice's LinkHello: no credentials",
            hello(&c.alice, HELLO_ADDR, HELLO_BOOT, vec![], 0x11),
        ),
        (
            "bob-standard",
            "bob's LinkHello: bob-standard",
            hello(&c.bob, HELLO_ADDR, HELLO_BOOT, vec![c.bob_cred()], 0x12),
        ),
        (
            "dave-through-carol",
            "dave's LinkHello: dave-standard, then carol-admin",
            hello(
                &c.dave,
                HELLO_ADDR,
                HELLO_BOOT,
                vec![c.dave_cred(), c.carol_cred()],
                0x13,
            ),
        ),
    ]
}

/// LinkHellos that decode, signed by their source, that a node holding no
/// network revocation refuses when they arrive in a transfer from
/// [`HELLO_ADDR`] at [`HELLO_BOOT`] in alice's network: (name, what, bytes).
fn bad_link_hellos(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let bob = vec![c.bob_cred()];
    let resign = |mut m: NetMessage, k: &Key, payload: Vec<u8>| {
        m.payload = payload;
        sign(&mut m, k);
        m.encode().unwrap()
    };
    let good = hello(&c.bob, HELLO_ADDR, HELLO_BOOT, bob.clone(), 0x12);
    let three = [c.bob_cred(), c.carol_cred(), c.dave_cred()];
    let mut count3 = vec![0, 2, 0, 7, 3];
    count3.extend_from_slice(&cred::encode_chain(&three));
    count3.extend_from_slice(&[0; 4]);
    let mut short = good.payload.clone();
    short.pop();
    let mut unsigned = good.clone();
    unsigned.auth = None;
    vec![
        (
            "bob-other-address",
            "bob's LinkHello naming address 0003: Unauthorized",
            hello(&c.bob, 0x0003, HELLO_BOOT, bob.clone(), 0x12)
                .encode()
                .unwrap(),
        ),
        (
            "bob-other-epoch",
            "bob's LinkHello naming epoch 8: Unauthorized",
            hello(&c.bob, HELLO_ADDR, HELLO_BOOT + 1, bob.clone(), 0x12)
                .encode()
                .unwrap(),
        ),
        (
            "bob-with-dave-chain",
            "bob's LinkHello with dave's chain: Unauthorized",
            hello(
                &c.bob,
                HELLO_ADDR,
                HELLO_BOOT,
                vec![c.dave_cred(), c.carol_cred()],
                0x12,
            )
            .encode()
            .unwrap(),
        ),
        (
            "dave-alone",
            "dave's LinkHello with dave-standard alone: Unauthorized",
            hello(&c.dave, HELLO_ADDR, HELLO_BOOT, vec![c.dave_cred()], 0x13)
                .encode()
                .unwrap(),
        ),
        (
            "bob-no-credentials",
            "bob's LinkHello with no credentials: Unauthorized",
            hello(&c.bob, HELLO_ADDR, HELLO_BOOT, vec![], 0x12)
                .encode()
                .unwrap(),
        ),
        (
            "bob-count-3",
            "bob's LinkHello with three credentials: Malformed",
            resign(good.clone(), &c.bob, count3),
        ),
        (
            "bob-short",
            "bob's LinkHello one byte short: Malformed",
            resign(good.clone(), &c.bob, short),
        ),
        (
            "bob-unsigned",
            "bob's LinkHello without auth: Malformed",
            unsigned.encode().unwrap(),
        ),
    ]
}

/// Gateway announces that decode as `NetMessage`s, signed by their source,
/// that a node in alice's network (holding no network revocation) refuses
/// (spec/net.md, Announce): (name, what, bytes).
fn bad_gateway_announces(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let addr: mesh_core::Host = std::net::SocketAddr::from(([192, 0, 2, 1], 4433)).into();
    let build = |who: &Key,
                 a: Option<mesh_core::Host>,
                 gateway_cred: Option<[u8; COMPACT_CRED_LEN]>,
                 id_byte: u8| {
        let mut m = base(Kind::Announce, who.id(), Dest::Neighbors, id_byte);
        m.lifetime_s = ANNOUNCE_LIFETIME;
        m.priority = 1;
        m.payload = Announce {
            seq: 5,
            addr: a,
            services: vec!["gateway".into()],
            gateway_cred,
            metric: 0,
        }
        .encode()
        .unwrap();
        sign(&mut m, who);
        m
    };
    let resign_raw = |who: &Key, payload: Vec<u8>, id_byte: u8| {
        let mut m = base(Kind::Announce, who.id(), Dest::Neighbors, id_byte);
        m.lifetime_s = ANNOUNCE_LIFETIME;
        m.priority = 1;
        m.payload = payload;
        sign(&mut m, who);
        m.encode().unwrap()
    };

    let alice_self = Credential::issue(&c.alice, c.alice.public(), MAY_GATEWAY, 9);
    let carol_gw = cred::encode_compact(&c.carol_gateway_cred());
    let mut bad_sig = carol_gw;
    bad_sig[COMPACT_CRED_LEN - 1] ^= 1;
    let dave_by_carol = Credential::issue(&c.carol, c.dave.public(), MAY_GATEWAY, 5);

    // Raw payload mutations that fail Announce::decode -> Malformed.
    let good_carol_payload = announce(c).payload;
    let cred_at = good_carol_payload.len() - 4 - COMPACT_CRED_LEN;
    let mut bad_fmt = good_carol_payload.clone();
    bad_fmt[cred_at] = 2;
    let mut bad_flags = good_carol_payload.clone();
    bad_flags[cred_at + 1] = 0x04;
    let mut bad_len = good_carol_payload.clone();
    bad_len.remove(cred_at + 10);

    let mut no_addr_with_cred = Announce {
        seq: 5,
        addr: None,
        services: vec!["gateway".into()],
        gateway_cred: None,
        metric: 0,
    }
    .encode()
    .unwrap();
    let metric = no_addr_with_cred.split_off(no_addr_with_cred.len() - 4);
    no_addr_with_cred.extend_from_slice(&carol_gw);
    no_addr_with_cred.extend_from_slice(&metric);

    vec![
        (
            "alice-origination-with-cred",
            "alice (origination node) gateway announce carrying a gateway credential: Malformed",
            build(
                &c.alice,
                Some(addr.clone()),
                Some(cred::encode_compact(&alice_self)),
                0x21,
            )
            .encode()
            .unwrap(),
        ),
        (
            "carol-missing-cred",
            "carol gateway announce without a gateway credential: Unauthorized",
            build(&c.carol, Some(addr.clone()), None, 0x22)
                .encode()
                .unwrap(),
        ),
        (
            "carol-without-may-gateway",
            "carol gateway announce carrying MAY_ADD-only credential: Unauthorized",
            build(
                &c.carol,
                Some(addr.clone()),
                Some(cred::encode_compact(&c.carol_cred())),
                0x23,
            )
            .encode()
            .unwrap(),
        ),
        (
            "bob-standard-cred",
            "bob gateway announce carrying flags=0 standard credential: Unauthorized",
            build(
                &c.bob,
                Some(addr.clone()),
                Some(cred::encode_compact(&c.bob_cred())),
                0x24,
            )
            .encode()
            .unwrap(),
        ),
        (
            "carol-bad-cred-signature",
            "carol gateway announce with one bit flipped in gateway credential signature: Unauthorized",
            build(&c.carol, Some(addr.clone()), Some(bad_sig), 0x25)
                .encode()
                .unwrap(),
        ),
        (
            "bob-wrong-subject",
            "bob gateway announce carrying carol's compact gateway credential: Unauthorized",
            build(&c.bob, Some(addr.clone()), Some(carol_gw), 0x26)
                .encode()
                .unwrap(),
        ),
        (
            "dave-admin-issued-gateway",
            "dave gateway announce with MAY_GATEWAY credential signed by carol (not origination): Unauthorized",
            build(
                &c.dave,
                Some(addr),
                Some(cred::encode_compact(&dave_by_carol)),
                0x27,
            )
            .encode()
            .unwrap(),
        ),
        (
            "carol-cred-without-addr",
            "carol addressless announce carrying a 70-byte gateway credential: Malformed",
            resign_raw(&c.carol, no_addr_with_cred, 0x28),
        ),
        (
            "carol-bad-cred-format",
            "carol gateway announce whose compact credential has format 0x02: Malformed",
            resign_raw(&c.carol, bad_fmt, 0x29),
        ),
        (
            "carol-bad-cred-flags",
            "carol gateway announce whose compact credential has unknown flag 0x04: Malformed",
            resign_raw(&c.carol, bad_flags, 0x2a),
        ),
        (
            "carol-bad-cred-length",
            "carol gateway announce with 69-byte truncated gateway credential: Malformed",
            resign_raw(&c.carol, bad_len, 0x2b),
        ),
    ]
}

/// Valid credentials, in file order: (name, what, credential).
fn credentials(c: &Cast) -> Vec<(&'static str, &'static str, Credential)> {
    vec![
        (
            "bob-standard",
            "bob's credential from the origination node alice: no flags, serial 1",
            c.bob_cred(),
        ),
        (
            "carol-admin",
            "carol's credential from the origination node alice: may add, serial 2",
            c.carol_cred(),
        ),
        (
            "carol-gateway",
            "carol's credential from the origination node alice: may add | may gateway, serial 3",
            c.carol_gateway_cred(),
        ),
        (
            "bob-gateway",
            "bob's credential from the origination node alice: may gateway, serial 4",
            c.bob_gateway_cred(),
        ),
        (
            "dave-standard",
            "dave's credential from the network admin carol: no flags, serial 1",
            c.dave_cred(),
        ),
    ]
}

/// Chains in alice's network, named `<subject>-...`: (name, what, chain).
fn chains(c: &Cast) -> Vec<(&'static str, &'static str, Vec<Credential>)> {
    vec![
        (
            "alice-origination",
            "alice, the origination node: no credentials",
            vec![],
        ),
        ("bob-standard", "bob: bob-standard", vec![c.bob_cred()]),
        (
            "bob-gateway",
            "bob: bob-gateway",
            vec![c.bob_gateway_cred()],
        ),
        (
            "carol-gateway",
            "carol: carol-gateway",
            vec![c.carol_gateway_cred()],
        ),
        (
            "dave-through-carol",
            "dave: dave-standard, then carol-admin",
            vec![c.dave_cred(), c.carol_cred()],
        ),
    ]
}

/// Chains every checker refuses for their subject in alice's network,
/// holding no network revocation (spec/enroll.md §2, rules 1–4).
fn bad_chains(c: &Cast) -> Vec<(&'static str, &'static str, Vec<Credential>)> {
    let mut serial = c.dave_cred();
    serial.serial = 2;
    vec![
        (
            "dave-alone",
            "dave: dave-standard without carol-admin (its issuer isn't the origination key)",
            vec![c.dave_cred()],
        ),
        (
            "dave-altered",
            "dave: dave-standard with serial 2 under the serial-1 signature, then carol-admin",
            vec![serial, c.carol_cred()],
        ),
        (
            "dave-through-bob",
            "dave: a credential from bob, then bob-standard (lacks may add)",
            vec![
                Credential::issue(&c.bob, c.dave.public(), 0, 1),
                c.bob_cred(),
            ],
        ),
        (
            "dave-with-flags",
            "dave: a credential from carol with may add, then carol-admin",
            vec![
                Credential::issue(&c.carol, c.dave.public(), MAY_ADD, 3),
                c.carol_cred(),
            ],
        ),
        (
            "dave-with-gateway-flag",
            "dave: a credential from carol with may gateway, then carol-admin",
            vec![
                Credential::issue(&c.carol, c.dave.public(), MAY_GATEWAY, 4),
                c.carol_cred(),
            ],
        ),
        (
            "bob-as-dave",
            "bob: dave-standard, then carol-admin (another key's chain)",
            vec![c.dave_cred(), c.carol_cred()],
        ),
        (
            "carol-no-credentials",
            "carol: no credentials, and not the origination node",
            vec![],
        ),
    ]
}

/// Network revocation records refused in alice's network (by the decoder,
/// or as invalid): (name, what, bytes).
fn bad_net_revocations(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let by_alice = c.dave_revoked().encode();
    let with = |b: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = b.to_vec();
        f(&mut b);
        b
    };
    vec![
        (
            "short",
            "dave-by-alice missing its last byte",
            by_alice[..by_alice.len() - 1].to_vec(),
        ),
        (
            "signature-changed",
            "dave-by-alice with one signature bit flipped",
            with(&by_alice, &|b| {
                let n = b.len();
                b[n - 1] ^= 1;
            }),
        ),
        (
            "trailing-byte",
            "dave-by-alice with one extra byte",
            with(&by_alice, &|b| b.push(0)),
        ),
        (
            "not-the-origination-key",
            "dave revoked by carol, a network admin, with her own key",
            NetRevocation::issue(&c.carol, c.dave.id()).encode(),
        ),
        (
            "names-the-origination-node",
            "alice revoking alice, the origination node",
            NetRevocation::issue(&c.alice, c.alice.id()).encode(),
        ),
        (
            "format-2",
            "dave-by-alice with format 0x02",
            with(&by_alice, &|b| b[0] = 2),
        ),
    ]
}

/// Byte strings every decoder must refuse.
fn bad_messages(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let all = messages(c);
    let get = |name: &str| {
        all.iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
            .encode()
            .unwrap()
    };
    let unicast = get("data-unicast");
    // The decoder's rules only: an unsigned prune, so its payload length
    // is its last two bytes (the decoder doesn't check signatures).
    let prune = {
        let mut m = NetMessage::decode(&get("prune"), &Real).unwrap();
        m.auth = None;
        m.encode().unwrap()
    };
    let group = get("data-group-capability");
    let mut v = Vec::new();
    let with = |b: &[u8], f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = b.to_vec();
        f(&mut b);
        b
    };
    v.push((
        "version-1",
        "data-unicast with version 1",
        with(&unicast, &|b| b[0] = 0x11),
    ));
    v.push((
        "kind-0",
        "prune with kind 0",
        with(&prune, &|b| b[0] = 0x50),
    ));
    v.push((
        "kind-11",
        "prune with kind 11",
        with(&prune, &|b| b[0] = 0x5b),
    ));
    v.push((
        "reserved-dest-mode",
        "prune with reserved dest_mode 3",
        with(&prune, &|b| b[1] |= 0x03),
    ));
    v.push((
        "router-join-not-a-join",
        "prune with the router-join flag set",
        with(&prune, &|b| b[1] |= 0x20),
    ));
    v.push((
        "subscribe-no-capability",
        "prune with kind 2: a join with neither capability nor reference",
        with(&prune, &|b| b[0] = 0x52),
    ));
    v.push((
        "compact-ref-router-join",
        "subscribe-router-reference with compact cap_ref mode set",
        with(&get("subscribe-router-reference"), &|b| b[1] |= 0x0c),
    ));
    v.push((
        "reference-unsigned",
        "data-group-reference without its auth flag, source key or signature",
        {
            let b = get("data-group-reference");
            let mut b = with(&b, &|b| b[1] &= !0x10);
            let key_at = OPTS_AT + 8;
            b.drain(key_at..key_at + PUB_LEN);
            b.truncate(b.len() - SIG_LEN);
            b
        },
    ));
    v.push((
        "compact-ref-unsigned",
        "data-group-reference with compact cap_ref mode and no auth flag",
        with(&get("data-group-reference"), &|b| {
            b[1] = (b[1] | 0x0c) & !0x10;
        }),
    ));
    v.push((
        "compact-ref-non-group",
        "data-unicast with compact cap_ref mode set",
        with(&unicast, &|b| {
            b[1] |= 0x0c;
        }),
    ));
    v.push((
        "bad-right",
        "data-group-capability whose capability names right 3",
        with(&group, &|b| b[OPTS_AT + 53] = 3),
    ));
    v.push((
        "capability-format-2",
        "data-group-capability whose capability has format 0x02",
        with(&group, &|b| b[OPTS_AT] = 2),
    ));
    v.push((
        "version-4",
        "data-unicast with version 4, which this format no longer reads",
        with(&unicast, &|b| b[0] = 0x41),
    ));
    v.push((
        "short-header",
        "the first 19 bytes of prune",
        prune[..19].to_vec(),
    ));
    v.push((
        "short-dest",
        "the first 40 bytes of unsigned prune (missing part of dest)",
        prune[..40].to_vec(),
    ));
    v.push((
        "capability-unsigned",
        "data-group-capability without its auth flag, source key or signature",
        {
            let mut b = with(&group, &|b| b[1] &= !0x10);
            let key_at = OPTS_AT + CAP_LEN;
            b.drain(key_at..key_at + PUB_LEN);
            b.truncate(b.len() - SIG_LEN);
            b
        },
    ));
    v.push((
        "revoke-empty-not-sync",
        "revoke-sync-empty with priority 2",
        {
            let mut m = all
                .iter()
                .find(|(n, _)| *n == "revoke-sync-empty")
                .unwrap()
                .1
                .clone();
            m.priority = 2;
            m.encode().unwrap()
        },
    ));
    v.push((
        "signature-short",
        "data-unicast truncated below header + signature length",
        unicast[..OPTS_AT + PUB_LEN + SIG_LEN - 1].to_vec(),
    ));
    v
}

/// Messages that decode but whose source signature must not verify.
fn bad_sources(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let mut m = base(Kind::Data, c.alice.id(), Dest::Node(c.bob.id()), 1);
    m.payload = b"hello bob".to_vec();
    sign(&mut m, &c.alice);
    let mut tampered = m.clone();
    tampered.payload[0] ^= 1;
    let mut limit = m.clone();
    limit.hop_limit = 17;
    let mut lifetime = m.clone();
    lifetime.lifetime_s = LIFETIME + 1;
    let mut impostor = m.clone();
    impostor.src = c.carol.id();
    sign(&mut impostor, &c.bob);
    let mut unsigned_announce = announce(c);
    unsigned_announce.auth = None;
    // The sequence number is signed (only the metric isn't).
    let mut announce_seq = announce(c);
    announce_seq.payload[7] ^= 1;
    let mut unsigned_data = m.clone();
    unsigned_data.auth = None;
    let mut unsigned_prune = base(Kind::Prune, c.carol.id(), Dest::Group(c.tag()), 5);
    unsigned_prune.hop_limit = 2;
    unsigned_prune.lifetime_s = HOP_LOCAL_LIFETIME_S;
    unsigned_prune.priority = 1;

    // S + L: the same signature to a verifier that reduces S.
    let mut s_high = m.clone();
    let auth = s_high.auth.as_mut().unwrap();
    let mut carry = 0u16;
    for (s, l) in auth.sig[32..].iter_mut().zip(ORDER) {
        let t = u16::from(*s) + u16::from(l) + carry;
        *s = t as u8;
        carry = t >> 8;
    }

    // Key = the identity point: [S]B = R holds for any message when R is
    // bob's public key and S his secret scalar.
    let mut small_key = m.clone();
    small_key.src = node_id_of(&IDENTITY);
    let mut sig = [0; SIG_LEN];
    sig[..32].copy_from_slice(&c.bob.public());
    sig[32..].copy_from_slice(&c.bob.0.to_scalar().to_bytes());
    assert!(permissive(&IDENTITY, &small_key, &sig));
    small_key.auth = Some(SourceAuth {
        public: IDENTITY,
        sig,
    });

    // R = the identity point: [S]B = [k]A holds for alice's key when
    // S = k·a.
    let mut small_r = m.clone();
    let k = Scalar::from_hash(
        Sha512::new()
            .chain_update(IDENTITY)
            .chain_update(c.alice.public())
            .chain_update(b"msg")
            .chain_update(small_r.source_fields()),
    );
    let mut sig = [0; SIG_LEN];
    sig[..32].copy_from_slice(&IDENTITY);
    sig[32..].copy_from_slice(&(k * c.alice.0.to_scalar()).to_bytes());
    assert!(permissive(&c.alice.public(), &small_r, &sig));
    small_r.auth.as_mut().unwrap().sig = sig;

    vec![
        (
            "payload-changed",
            "data-unicast with one payload bit flipped",
            tampered.encode().unwrap(),
        ),
        (
            "hop-limit-changed",
            "data-unicast with hop_limit raised to 17 (it is signed)",
            limit.encode().unwrap(),
        ),
        (
            "lifetime-changed",
            "data-unicast with lifetime_s raised by 1 (it is signed; the age is not)",
            lifetime.encode().unwrap(),
        ),
        (
            "key-not-source",
            "claims src carol, signed by bob with bob's key",
            impostor.encode().unwrap(),
        ),
        (
            "data-unsigned",
            "data-unicast without auth: data is always signed",
            unsigned_data.encode().unwrap(),
        ),
        (
            "announce-unsigned",
            "announce without auth: an announce is always signed",
            unsigned_announce.encode().unwrap(),
        ),
        (
            "announce-seq-changed",
            "announce with its sequence number changed (it is signed; the metric is not)",
            announce_seq.encode().unwrap(),
        ),
        (
            "prune-unsigned",
            "prune without auth: every message is signed",
            unsigned_prune.encode().unwrap(),
        ),
        (
            "s-not-below-order",
            "data-unicast with L added to S: verification is strict",
            s_high.encode().unwrap(),
        ),
        (
            "small-order-key",
            "data-unicast from the identity point's node id, signed so the equation holds under that key: a small-order key is refused",
            small_key.encode().unwrap(),
        ),
        (
            "small-order-r",
            "data-unicast signed by alice with R the identity point, so the equation holds: a small-order R is refused",
            small_r.encode().unwrap(),
        ),
    ]
}

fn bad_revocations(c: &Cast) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let r = c.revocation().encode();
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = r.clone();
        f(&mut b);
        b
    };
    vec![
        ("short", "revocation missing its last byte", {
            r[..r.len() - 1].to_vec()
        }),
        (
            "no-rights",
            "revocation naming no right",
            with(&|b| b[53] = 0),
        ),
        (
            "unknown-right",
            "revocation naming right bit 4",
            with(&|b| b[53] = 4),
        ),
        (
            "format-2",
            "revocation with format 0x02",
            with(&|b| b[0] = 2),
        ),
    ]
}

fn generate() -> String {
    let c = Cast::new();
    let mut s = String::new();
    let mut line = |comment: &str, kind: &str, name: &str, bytes: &[u8]| {
        writeln!(s, "# {comment}").unwrap();
        writeln!(s, "{kind} {name} {}", hex(bytes)).unwrap();
    };
    s_header(&mut line);
    for (name, k) in [
        ("alice", &c.alice),
        ("bob", &c.bob),
        ("carol", &c.carol),
        ("dave", &c.dave),
    ] {
        line(&format!("{name}: Ed25519 seed"), "seed", name, &k.seed());
        line(&format!("{name}: public key"), "public", name, &k.public());
        line(&format!("{name}: node id"), "node-id", name, &k.id().0);
    }
    line(
        &format!("group tag: admin alice, nonce {NONCE}"),
        "group-tag",
        "group",
        &c.tag().0,
    );
    let pc = c.publish_cap();
    line(
        "alice may publish to the group: version 1",
        "capability",
        "publish-alice",
        &cap_bytes(&pc),
    );
    line(
        "reference to publish-alice",
        "cap-ref",
        "publish-alice",
        &pc.reference(),
    );
    line(
        "bob may subscribe to the group: version 1",
        "capability",
        "subscribe-bob",
        &cap_bytes(&c.subscribe_cap()),
    );
    line(
        "revoke bob's publish right up to version 1",
        "revocation",
        "bob-publish",
        &c.revocation().encode(),
    );
    line(
        "revoke both of carol's rights up to version 3",
        "revocation",
        "carol-both",
        &c.revocation_both().encode(),
    );
    line(
        "digest of a node holding bob-publish and carol-both",
        "rev-digest",
        "both",
        &c.digest(),
    );
    for (name, what, cr) in credentials(&c) {
        line(what, "credential", name, &cr.encode());
    }
    for (name, what, ch) in chains(&c) {
        line(what, "chain", name, &cred::encode_chain(&ch));
    }
    line(
        "the origination node alice revokes dave",
        "net-revocation",
        "dave-by-alice",
        &c.dave_revoked().encode(),
    );
    line(
        "the origination node alice revokes carol",
        "net-revocation",
        "carol-by-alice",
        &c.carol_revoked().encode(),
    );
    line(
        "network revocation digest of a node holding dave-by-alice and carol-by-alice",
        "netrev-digest",
        "both",
        &net_revocation_digest([&c.dave.id(), &c.carol.id()]),
    );
    for (name, m) in messages(&c) {
        line(&describe(&m), "message", name, &m.encode().unwrap());
    }
    for (name, what, b) in bad_messages(&c) {
        line(what, "bad-message", name, &b);
    }
    for (name, what, b) in bad_sources(&c) {
        line(what, "bad-source", name, &b);
    }
    for (name, what, b) in bad_revocations(&c) {
        line(what, "bad-revocation", name, &b);
    }
    for (name, what, ch) in bad_chains(&c) {
        line(what, "bad-chain", name, &cred::encode_chain(&ch));
    }
    for (name, what, b) in bad_net_revocations(&c) {
        line(what, "bad-net-revocation", name, &b);
    }
    for (name, what, m) in link_hellos(&c) {
        line(
            &format!("{what}; {}", describe(&m)),
            "link-hello",
            name,
            &m.encode().unwrap(),
        );
    }
    for (name, what, b) in bad_link_hellos(&c) {
        line(what, "bad-link-hello", name, &b);
    }
    for (name, what, b) in bad_gateway_announces(&c) {
        line(what, "bad-gateway-announce", name, &b);
    }
    s
}

/// Check `bytes` as a gateway Announce in the network anchored at
/// `origination` against revocation predicate `revoked` (spec/net.md,
/// Receiving, steps 1, 2, 5, 6 and Announce): the refusal, if any.
fn check_gateway_announce(
    bytes: &[u8],
    origination: &[u8; PUB_LEN],
    revoked: &dyn Fn(NodeId) -> bool,
) -> Result<(NetMessage, Announce), &'static str> {
    let m = NetMessage::decode(bytes, &Real).map_err(|_| "Malformed")?;
    if !m.verify_source(&Real) {
        return Err("Malformed");
    }
    if revoked(m.src) {
        return Err("Revoked");
    }
    if (m.kind, m.dest) != (Kind::Announce, Dest::Neighbors) {
        return Err("Malformed");
    }
    let a = Announce::from_message(&m).map_err(|_| "Malformed")?;
    if a.addr.is_some() {
        let public = m.auth.as_ref().unwrap().public;
        if public == *origination {
            if a.gateway_cred.is_some() {
                return Err("Malformed");
            }
        } else {
            let compact = a.gateway_cred.as_ref().ok_or("Unauthorized")?;
            cred::check_gateway_compact(&Real, compact, &public, origination, revoked)
                .map_err(|_| "Unauthorized")?;
        }
    }
    Ok((m, a))
}

/// Check `bytes` as a LinkHello arriving in a transfer from
/// [`HELLO_ADDR`] at [`HELLO_BOOT`], in the network anchored at
/// `origination`, by a node holding no network revocation (spec/net.md,
/// Receiving, steps 1, 2, 5, 7 and 9): the refusal, if any.
fn check_hello(bytes: &[u8], origination: &[u8; PUB_LEN]) -> Result<NetMessage, &'static str> {
    let m = NetMessage::decode(bytes, &Real).map_err(|_| "Malformed")?;
    if !m.verify_source(&Real) {
        return Err("Malformed");
    }
    if (m.kind, m.dest) != (Kind::LinkHello, Dest::Neighbors) {
        return Err("Malformed");
    }
    let public = m.auth.as_ref().unwrap().public;
    let h = LinkHello::decode(&m.payload, &public, origination).map_err(|_| "Malformed")?;
    if (h.addr, h.boot) != (HELLO_ADDR, HELLO_BOOT) {
        return Err("Unauthorized");
    }
    cred::check_chain(&Real, &public, &h.chain, origination, &|_| false)
        .map_err(|_| "Unauthorized")?;
    Ok(m)
}

fn s_header(line: &mut impl FnMut(&str, &str, &str, &[u8])) {
    line(
        "mesh-core network message, version 5. Generated by tests/vectors.rs; see spec/net.md.",
        "version",
        "5",
        &[5],
    );
}

/// A capability's encoding: it travels only inside a message, so take it
/// from one.
fn cap_bytes(c: &Capability) -> Vec<u8> {
    let mut m = base(Kind::Data, c.node, Dest::Group(c.tag()), 0);
    m.cap = Some(c.clone());
    m.auth = Some(SourceAuth {
        public: [0; PUB_LEN],
        sig: [0; SIG_LEN],
    });
    let b = m.encode().unwrap();
    b[OPTS_AT..OPTS_AT + CAP_LEN].to_vec()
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
    let c = Cast::new();
    let origination = c.alice.public();
    let none = |_: NodeId| false;
    // A chain line's subject: its name up to the first `-`.
    let subject = |name: &str| c.key(name.split('-').next().unwrap()).public();
    let mut publics: Vec<(String, [u8; 32])> = Vec::new();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    let mut comment = "";
    for l in text.lines().filter(|l| !l.is_empty()) {
        if let Some(c) = l.strip_prefix("# ") {
            comment = c;
            continue;
        }
        let parts: Vec<&str> = l.split(' ').collect();
        let (kind, name, bytes) = (parts[0], parts[1], unhex(parts[2]));
        *counts.entry(kind.into()).or_default() += 1;
        match kind {
            "version" => assert_eq!(bytes, [5]),
            "seed" => {
                let k = Key(SigningKey::from_bytes(&bytes.clone().try_into().unwrap()));
                publics.push((name.into(), k.public()));
            }
            "public" => {
                let p = publics.iter().find(|(n, _)| n == name).unwrap().1;
                assert_eq!(bytes, p, "{name}: public key from seed");
            }
            "node-id" => {
                let p = publics.iter().find(|(n, _)| n == name).unwrap().1;
                assert_eq!(bytes, node_id_of(&p).0, "{name}: node id");
            }
            "group-tag" | "capability" | "cap-ref" | "rev-digest" | "netrev-digest" => {}
            "credential" => {
                let cr = Credential::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(cr.encode().as_slice(), bytes);
                assert!(cr.verifies(&Real), "{name}: issuer signature");
            }
            "chain" => {
                let ch = cred::decode_chain(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
                cred::check_chain(&Real, &subject(name), &ch, &origination, &none)
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                // Rule 5: refused once any of its keys is revoked.
                for id in cred::chain_ids(&Real, &subject(name), &ch) {
                    assert!(
                        cred::check_chain(&Real, &subject(name), &ch, &origination, &|n| n == id)
                            .is_err(),
                        "{name}: admitted with {id:?} revoked"
                    );
                }
            }
            "bad-chain" => {
                let admitted = cred::decode_chain(&bytes).is_ok_and(|ch| {
                    cred::check_chain(&Real, &subject(name), &ch, &origination, &none).is_ok()
                });
                assert!(!admitted, "{name} admitted");
            }
            "net-revocation" => {
                let r = NetRevocation::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(r.encode(), bytes);
                assert!(r.valid_with(&Real, &origination), "{name}: signature");
            }
            "bad-net-revocation" => {
                let taken =
                    NetRevocation::decode(&bytes).is_ok_and(|r| r.valid_with(&Real, &origination));
                assert!(!taken, "{name} taken");
            }
            "revocation" => {
                let r = Revocation::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(r.encode(), bytes);
                assert!(r.valid_with(&Real, r.tag()), "{name}: admin signature");
            }
            "message" => {
                let m = NetMessage::decode(&bytes, &Real).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(m.encode().unwrap(), bytes, "{name}");
                assert_eq!(describe(&m), comment, "{name}");
                assert!(m.verify_source(&Real), "{name}: source");
                if let (Some(cap), Dest::Group(tag)) = (&m.cap, m.dest) {
                    let right = if m.kind == Kind::Subscribe {
                        Right::Subscribe
                    } else {
                        Right::Publish
                    };
                    // A router join's capability is any member's below.
                    let holder = if m.router_join { cap.node } else { m.src };
                    assert!(
                        cap.valid_with(&Real, tag, holder, right),
                        "{name}: capability"
                    );
                }
                if m.kind == Kind::Revoke && !m.payload.is_empty() {
                    let r = Revocation::decode(&m.payload).unwrap();
                    assert!(r.valid_with(&Real, r.tag()), "{name}: revocation");
                }
                if m.kind == Kind::Announce {
                    let (_, a) = check_gateway_announce(&bytes, &origination, &none)
                        .unwrap_or_else(|e| panic!("{name}: refused, {e}"));
                    assert_eq!(a.encode().unwrap(), m.payload, "{name}: payload");
                    assert!(bytes.len() <= MAX_ANNOUNCE_LEN, "{name}: size");
                    assert_eq!(m.dest, Dest::Neighbors, "{name}: destination");
                    if a.addr.is_some() && m.auth.as_ref().unwrap().public != origination {
                        assert_eq!(
                            check_gateway_announce(&bytes, &origination, &|id| id == m.src).err(),
                            Some("Revoked"),
                            "{name}: revoked gateway must be refused"
                        );
                    }
                }
                if m.kind == Kind::SeqnoRequest {
                    SeqnoRequest::decode(&m.payload).unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert!(matches!(m.dest, Dest::Node(_)), "{name}: destination");
                }
                if m.kind == Kind::NetRevoke {
                    let r = NetRevocation::decode(&m.payload).unwrap();
                    assert!(r.valid_with(&Real, &origination), "{name}: record");
                    assert_eq!(m.id, net_revocation_id(&m.payload), "{name}: id");
                }
            }
            "bad-message" => {
                assert!(NetMessage::decode(&bytes, &Real).is_err(), "{name} decoded");
            }
            "bad-source" => {
                let m = NetMessage::decode(&bytes, &Real).unwrap_or_else(|e| panic!("{name}: {e}"));
                assert!(!m.verify_source(&Real), "{name} verified");
            }
            "bad-revocation" => {
                assert!(Revocation::decode(&bytes).is_err(), "{name} decoded");
            }
            "link-hello" => {
                let m = check_hello(&bytes, &origination)
                    .unwrap_or_else(|e| panic!("{name}: refused, {e}"));
                assert_eq!(m.encode().unwrap(), bytes, "{name}");
                assert!(comment.ends_with(&describe(&m)), "{name}");
                assert_eq!(m.auth.unwrap().public, subject(name), "{name}: subject");
            }
            "bad-link-hello" => {
                // The comment ends with the refusal.
                let want = comment.rsplit(": ").next().unwrap();
                assert_eq!(
                    check_hello(&bytes, &origination).err(),
                    Some(want),
                    "{name}"
                );
            }
            "bad-gateway-announce" => {
                // The comment ends with the refusal.
                let want = comment.rsplit(": ").next().unwrap();
                assert_eq!(
                    check_gateway_announce(&bytes, &origination, &none).err(),
                    Some(want),
                    "{name}"
                );
            }
            k => panic!("unknown kind {k}"),
        }
    }
    let n = |k: &str| counts.get(k).copied().unwrap_or(0);
    assert_eq!(
        (
            n("message"),
            n("bad-message"),
            n("bad-source"),
            n("bad-revocation")
        ),
        (20, 18, 11, 4)
    );
    assert_eq!(
        (
            n("link-hello"),
            n("bad-link-hello"),
            n("bad-gateway-announce")
        ),
        (3, 8, 11)
    );
    assert_eq!(
        (
            n("credential"),
            n("chain"),
            n("bad-chain"),
            n("net-revocation"),
            n("netrev-digest"),
            n("bad-net-revocation")
        ),
        (5, 5, 7, 2, 1, 6)
    );
}
