//! Network revocation (kind 8) and the radio hop handshake (LinkHello,
//! kind 9) in the core, with real Ed25519 (spec/net.md, Network
//! revocation, LinkHello; Receiving, steps 2, 5, 7 and 9).

use std::collections::{BTreeMap, BTreeSet};

use rand::RngCore;

use crate::change::RowKey;
use crate::config::{Class, Config, Metrics, SEC, Time};
use crate::cred::Credential;
use crate::cred::test_keys::{Key, Real};
use crate::ids::{MsgId, MsgKey, NodeId};
use crate::msg::{
    Crypto, Dest, Kind, MAX_NET_REVOCATIONS, NetMessage, NetRevocation, PUB_LEN, Signer,
};
use crate::node::{
    Bound, Datagram, Env, NetNode, PathState, Timer, TxRefusal, net_revocation_digest,
};
use crate::outcome::{IngressOutcome, Refusal};
use crate::{Addr, Change};

/// One node's world: its neighbors each on a link of their own (link `i`
/// for neighbor `i`), and what it sent.
struct World {
    cfg: Config,
    rng: rand::rngs::StdRng,
    metrics: Metrics,
    next: u64,
    key: Key,
    origination: Option<[u8; PUB_LEN]>,
    /// (link, bytes) per transmission.
    sent: Vec<(usize, Vec<u8>)>,
    /// What `Env::net_revoked` reported.
    revoked: Vec<NodeId>,
    /// What `Env::bound` reported, with the link.
    bound: Vec<(usize, Bound)>,
}

impl Env for World {
    fn now(&self) -> Time {
        1_000 * SEC
    }
    fn config(&self) -> &Config {
        &self.cfg
    }
    fn rng(&mut self) -> &mut dyn RngCore {
        &mut self.rng
    }
    fn metrics(&mut self) -> &mut Metrics {
        &mut self.metrics
    }
    fn next_msg(&mut self) -> u64 {
        self.next += 1;
        self.next
    }
    fn transmit(
        &mut self,
        link: usize,
        _: Vec<Addr>,
        b: Vec<u8>,
        _: Class,
    ) -> Vec<(Addr, TxRefusal)> {
        self.sent.push((link, b));
        Vec::new()
    }
    fn would_refuse(&self, _: usize, _: &[Addr], _: &[u8]) -> Vec<(Addr, TxRefusal)> {
        Vec::new()
    }
    fn is_stream(&self, _: usize) -> bool {
        true
    }
    fn in_flight_to(&self, _: NodeId) -> BTreeSet<MsgKey> {
        BTreeSet::new()
    }
    fn schedule(&mut self, _: Time, _: Timer) {}
    fn deliver(&mut self, _: MsgId, _: NodeId, _: Dest, _: Vec<u8>, _: Time) {}
    fn revocation_applied(&mut self, _: NodeId, _: u32) {}
    fn net_revoked(&mut self, subject: NodeId) {
        self.revoked.push(subject);
    }
    fn bound(&mut self, link: usize, b: Bound) {
        self.bound.push((link, b));
    }
    fn origination(&self) -> Option<[u8; PUB_LEN]> {
        self.origination
    }
    fn crypto(&self) -> &dyn Crypto {
        &Real
    }
    fn signer(&self) -> &dyn Signer {
        &self.key
    }
}

fn id(k: &Key) -> NodeId {
    Real.node_id_of(&k.public())
}

/// The cast: the origination node, and node `me` (seed `seed`) with
/// neighbors `n` on links 0..n.
struct Cast {
    origin: Key,
}

impl Cast {
    fn new() -> Self {
        Self {
            origin: Key::new(0x01),
        }
    }

    fn node(&self, seed: u8, neighbors: &[NodeId]) -> (NetNode, World) {
        let key = Key::new(seed);
        let mut n = NetNode::new(format!("{seed}"), id(&key));
        for (i, p) in neighbors.iter().enumerate() {
            n.paths
                .entry(*p)
                .or_default()
                .insert((i, 0), PathState { cost: 1, up: true });
        }
        n.record_changes();
        let w = World {
            cfg: Config::default(),
            rng: rand::SeedableRng::seed_from_u64(1),
            metrics: Metrics::default(),
            next: 0,
            key,
            origination: Some(self.origin.public()),
            sent: Vec::new(),
            revoked: Vec::new(),
            bound: Vec::new(),
        };
        (n, w)
    }

    fn by_origin(&self, subject: NodeId) -> NetRevocation {
        NetRevocation::issue(&self.origin, subject)
    }
}

/// `m` from neighbor A, signed by it (every message is signed).
fn signed_by_a(mut m: NetMessage) -> Vec<u8> {
    let ka = Key::new(0x0a);
    m.src = id(&ka);
    m.sign(&ka);
    m.encode().unwrap()
}

/// The kind 8 messages `w` sent, by link.
fn records_sent(w: &World) -> Vec<(usize, NetMessage)> {
    w.sent
        .iter()
        .map(|(l, b)| (*l, NetMessage::decode(b, &Real).unwrap()))
        .filter(|(_, m)| m.kind == Kind::NetRevoke)
        .collect()
}

const A: NodeId = NodeId([0xa; 16]);
const B: NodeId = NodeId([0xb; 16]);
const X: NodeId = NodeId([0x55; 16]);

#[test]
fn a_record_is_kept_and_sent_to_every_neighbor_as_spec_says() {
    let c = Cast::new();
    let (mut n, mut w) = c.node(0x10, &[A, B]);
    let r = c.by_origin(X);
    n.revoke_node(&mut w, r.clone()).unwrap();
    assert_eq!(n.net_revoked.get(&X), Some(&r));
    assert_eq!(w.revoked, [X]);
    assert!(
        n.take_changes()
            .contains(&Change::NetRevoked(X, Some(r.clone())))
    );
    let sent = records_sent(&w);
    assert_eq!(sent.iter().map(|(l, _)| *l).collect::<Vec<_>>(), [0, 1]);
    let m = &sent[0].1;
    assert_eq!(m.src, n.id);
    assert_eq!(m.dest, Dest::Neighbors);
    assert_eq!((m.hop_limit, m.hops, m.priority), (1, 0, 2));
    assert_eq!(m.lifetime_s, w.cfg.msg_ttl_s as u32);
    assert_eq!(m.id, MsgId(crate::ids::hash(&[b"netrevmsg", &r.encode()])));
    // Signed like every message (it may cross a datagram link), besides
    // the record's own signature.
    assert!(m.auth.is_some() && m.verify_source(&Real));
    assert_eq!(m.payload, r.encode());
    assert_eq!(n.net_revocation_digest(), net_revocation_digest([&X]));
    // Again: refused, nothing sent.
    assert!(n.revoke_node(&mut w, r).is_err());
    assert_eq!(records_sent(&w).len(), 2);
}

#[test]
fn a_neighbor_takes_it_passes_it_on_and_knows_it_from_anyone_after() {
    let c = Cast::new();
    let (mut o, mut ow) = c.node(0x10, &[A]);
    o.revoke_node(&mut ow, c.by_origin(X)).unwrap();
    let bytes = ow.sent[0].1.clone();
    // A node with neighbors `o` (link 0) and B (link 1).
    let (mut n, mut w) = c.node(0x11, &[o.id, B]);
    assert_eq!(
        n.deliver_net(&mut w, o.id, &bytes).unwrap(),
        IngressOutcome::Accepted
    );
    assert!(n.net_revoked.contains_key(&X));
    let sent = records_sent(&w);
    assert_eq!(sent.len(), 1, "on to B only, not back");
    assert_eq!(sent[0].0, 1);
    assert_eq!(sent[0].1.src, n.id, "a new message from this node");
    // The same record from B, its own message: a duplicate (keyed by the
    // record, not the sender).
    let kb = Key::new(0x0b);
    let mut from_b = NetMessage {
        src: id(&kb),
        ..sent[0].1.clone()
    };
    from_b.sign(&kb);
    assert_eq!(
        n.deliver_net(&mut w, id(&kb), &from_b.encode().unwrap())
            .unwrap(),
        IngressOutcome::Duplicate
    );
    assert_eq!(records_sent(&w).len(), 1);
}

#[test]
fn a_revoked_source_is_refused() {
    let c = Cast::new();
    let (mut n, mut w) = c.node(0x10, &[A]);
    let x = Key::new(0x55);
    n.revoke_node(&mut w, c.by_origin(id(&x))).unwrap();
    let mut m = NetMessage {
        id: MsgId([1; 8]),
        kind: Kind::Data,
        src: id(&x),
        dest: Dest::Node(n.id),
        hop_limit: 4,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 60,
        priority: 0,
        cap: None,
        cap_ref: None,
        payload: b"hi".to_vec(),
        auth: None,
    };
    m.sign(&x);
    assert_eq!(
        n.deliver_net(&mut w, A, &m.encode().unwrap()).unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
}

#[test]
fn only_the_origination_node_revokes_and_never_itself() {
    let c = Cast::new();
    let send = |n: &mut NetNode, w: &mut World, payload: Vec<u8>| {
        let m = NetMessage {
            id: MsgId(crate::ids::hash(&[b"netrevmsg", &payload])),
            kind: Kind::NetRevoke,
            src: A,
            dest: Dest::Neighbors,
            hop_limit: 1,
            hops: 0,
            router_join: false,
            age_ms: 0,
            lifetime_s: 600,
            priority: 2,
            cap: None,
            cap_ref: None,
            payload,
            auth: None,
        };
        n.deliver_net(w, A, &signed_by_a(m)).unwrap()
    };
    let (mut n, mut w) = c.node(0x10, &[A]);
    // Another key, a forged signature, the origination node itself.
    let mut forged = c.by_origin(B);
    forged.sig[0] ^= 1;
    let origin = id(&c.origin);
    for bad in [
        NetRevocation::issue(&Key::new(0x66), B),
        forged,
        c.by_origin(origin),
    ] {
        assert_eq!(
            send(&mut n, &mut w, bad.encode()),
            IngressOutcome::Rejected(Refusal::Unauthorized)
        );
    }
    assert!(n.revoke_node(&mut w, c.by_origin(origin)).is_err());
    assert!(n.net_revoked.is_empty());
    // A malformed record.
    let mut b = c.by_origin(X).encode();
    b.pop();
    assert_eq!(
        send(&mut n, &mut w, b),
        IngressOutcome::Rejected(Refusal::Malformed)
    );
    // A node in no network takes none.
    w.origination = None;
    assert_eq!(
        send(&mut n, &mut w, c.by_origin(X).encode()),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
}

#[test]
fn at_most_256_records() {
    let c = Cast::new();
    let (mut n, mut w) = c.node(0x10, &[]);
    for i in 0..MAX_NET_REVOCATIONS {
        let mut s = [0; 16];
        s[..8].copy_from_slice(&(i as u64).to_be_bytes());
        n.revoke_node(&mut w, c.by_origin(NodeId(s))).unwrap();
    }
    let e = n.revoke_node(&mut w, c.by_origin(X)).unwrap_err();
    assert!(e.to_string().contains("re-rooting"), "{e}");
    let r = c.by_origin(X);
    let m = NetMessage {
        id: MsgId(crate::ids::hash(&[b"netrevmsg", &r.encode()])),
        kind: Kind::NetRevoke,
        src: A,
        dest: Dest::Neighbors,
        hop_limit: 1,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 600,
        priority: 2,
        cap: None,
        cap_ref: None,
        payload: r.encode(),
        auth: None,
    };
    assert_eq!(
        n.deliver_net(&mut w, A, &signed_by_a(m)).unwrap(),
        IngressOutcome::Rejected(Refusal::RevocationLimit)
    );
}

#[test]
fn a_link_with_another_digest_gets_every_record() {
    let c = Cast::new();
    let (mut n, mut w) = c.node(0x10, &[]);
    for s in [X, B] {
        n.revoke_node(&mut w, c.by_origin(s)).unwrap();
    }
    n.paths
        .entry(A)
        .or_default()
        .insert((0, 0), PathState { cost: 1, up: true });
    n.send_net_revocations(&mut w, A).unwrap();
    let got: BTreeMap<NodeId, Vec<u8>> = records_sent(&w)
        .into_iter()
        .map(|(_, m)| {
            (
                NetRevocation::decode(&m.payload).unwrap().subject,
                m.payload,
            )
        })
        .collect();
    assert_eq!(got.keys().copied().collect::<Vec<_>>(), [B, X]);
}

#[test]
fn a_rolled_back_step_takes_the_record_back() {
    let c = Cast::new();
    let (mut n, mut w) = c.node(0x10, &[A]);
    n.take_changes();
    n.revoke_node(&mut w, c.by_origin(X)).unwrap();
    assert!(n.touched().contains(&RowKey::NetRevoked(X)));
    n.roll_back().unwrap();
    assert!(n.net_revoked.is_empty());
    assert_eq!(n.net_revocation_digest(), [0; 4]);
}

#[test]
fn two_nodes_that_learn_records_in_opposite_orders_hold_the_same() {
    // One signer: a node id has one record, so the same node ids mean the
    // same records and digest, whatever the order.
    let c = Cast::new();
    let records = [c.by_origin(X), c.by_origin(B)];
    let mut ends = Vec::new();
    for order in [[0, 1], [1, 0]] {
        let (mut n, mut w) = c.node(0x10, &[A]);
        for i in order {
            let m = NetMessage {
                id: MsgId(crate::ids::hash(&[b"netrevmsg", &records[i].encode()])),
                kind: Kind::NetRevoke,
                src: A,
                dest: Dest::Neighbors,
                hop_limit: 1,
                hops: 0,
                router_join: false,
                age_ms: 0,
                lifetime_s: 600,
                priority: 2,
                cap: None,
                cap_ref: None,
                payload: records[i].encode(),
                auth: None,
            };
            assert_eq!(
                n.deliver_net(&mut w, A, &signed_by_a(m)).unwrap(),
                IngressOutcome::Accepted
            );
        }
        ends.push((n.net_revocation_digest(), n.net_revoked));
    }
    assert_eq!(ends[0], ends[1]);
    assert_eq!(ends[0].0, net_revocation_digest([&B, &X]));
}

/// A node of the network (seed `seed`) with a credential from the
/// origination node, and its world.
fn member(c: &Cast, seed: u8) -> (NetNode, World, Vec<Credential>) {
    let (n, w) = c.node(seed, &[]);
    let chain = vec![Credential::issue(&c.origin, w.key.public(), 0, 1)];
    (n, w, chain)
}

/// A transfer on datagram link 3 from `addr` at epoch `boot`, unbound.
fn transfer(addr: Addr, boot: u16) -> Datagram {
    Datagram {
        link: 3,
        addr,
        boot,
        seq: 19,
        from: None,
    }
}

#[test]
fn a_valid_link_hello_binds_its_address() {
    let c = Cast::new();
    let (s, mut sw, chain) = member(&c, 0x20);
    let hello = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
    let (mut n, mut w) = c.node(0x10, &[]);
    assert_eq!(
        n.deliver_datagram(&mut w, transfer(9, 4), &hello).unwrap(),
        IngressOutcome::Accepted
    );
    let (link, b) = w.bound.pop().unwrap();
    assert_eq!(link, 3);
    assert_eq!((b.addr, b.boot, b.seq, b.node), (9, 4, 19, s.id));
    assert_eq!(b.public, sw.key.public());
    assert_eq!(b.digest, [0; 4]);
    let mut chain_ids = vec![s.id, id(&c.origin)];
    chain_ids.sort();
    assert_eq!(b.chain, chain_ids);
    // The same hello again is a duplicate: it binds nothing more.
    assert_eq!(
        n.deliver_datagram(&mut w, transfer(9, 4), &hello).unwrap(),
        IngressOutcome::Duplicate
    );
    assert!(w.bound.is_empty());
    // A fresh one (a new message id) from the bound address binds again.
    let again = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
    let from = Datagram {
        from: Some(s.id),
        ..transfer(9, 4)
    };
    assert_eq!(
        n.deliver_datagram(&mut w, from, &again).unwrap(),
        IngressOutcome::Accepted
    );
    assert_eq!(w.bound.len(), 1);
}

#[test]
fn a_replayed_or_misplaced_link_hello_binds_nothing() {
    let c = Cast::new();
    let (s, mut sw, chain) = member(&c, 0x20);
    let hello = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
    let (mut n, mut w) = c.node(0x10, &[]);
    // Replayed from another address, or at another epoch.
    for t in [transfer(8, 4), transfer(9, 5)] {
        assert_eq!(
            n.deliver_datagram(&mut w, t, &hello).unwrap(),
            IngressOutcome::Rejected(Refusal::Unauthorized)
        );
    }
    // Over a stream link: its handshake proves the neighbor instead.
    assert_eq!(
        n.deliver_net(&mut w, s.id, &hello).unwrap(),
        IngressOutcome::Rejected(Refusal::Malformed)
    );
    // A chain that isn't the sender's, and none at all.
    let (_, _, other) = member(&c, 0x21);
    for chain in [other, vec![]] {
        let bad = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
        assert_eq!(
            n.deliver_datagram(&mut w, transfer(9, 4), &bad).unwrap(),
            IngressOutcome::Rejected(Refusal::Unauthorized)
        );
    }
    // A node in no network binds no one.
    w.origination = None;
    let fresh = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
    assert_eq!(
        n.deliver_datagram(&mut w, transfer(9, 4), &fresh).unwrap(),
        IngressOutcome::Rejected(Refusal::Unauthorized)
    );
    assert!(w.bound.is_empty());
}

#[test]
fn a_link_hello_through_a_revoked_key_is_refused_as_revoked() {
    let c = Cast::new();
    let admin = Key::new(0x30);
    let admin_cred = Credential::issue(&c.origin, admin.public(), crate::cred::MAY_ADD, 2);
    let (s, mut sw) = c.node(0x20, &[]);
    let chain = vec![Credential::issue(&admin, sw.key.public(), 0, 1), admin_cred];
    let hello = s.link_hello(&mut sw, 9, 4, &chain).unwrap();
    let (mut n, mut w) = c.node(0x10, &[]);
    n.revoke_node(&mut w, c.by_origin(id(&admin))).unwrap();
    assert_eq!(
        n.deliver_datagram(&mut w, transfer(9, 4), &hello).unwrap(),
        IngressOutcome::Rejected(Refusal::Revoked)
    );
    assert!(w.bound.is_empty());
}

#[test]
fn only_a_link_hello_comes_from_an_unbound_address() {
    let c = Cast::new();
    // Any other signed message: a network revocation record passed on.
    let (mut o, mut ow) = c.node(0x01, &[A]);
    o.revoke_node(&mut ow, c.by_origin(X)).unwrap();
    let bytes = ow.sent[0].1.clone();
    let (mut n, mut w) = c.node(0x10, &[]);
    assert!(n.deliver_datagram(&mut w, transfer(9, 4), &bytes).is_err());
    // From a bound address it is taken as usual.
    let from = Datagram {
        from: Some(o.id),
        ..transfer(9, 4)
    };
    assert_eq!(
        n.deliver_datagram(&mut w, from, &bytes).unwrap(),
        IngressOutcome::Accepted
    );
}
