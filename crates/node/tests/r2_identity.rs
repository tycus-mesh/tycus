//! R2: identity end to end. The authenticated QUIC peer (the neighbor that
//! forwards) and the signed publisher (`src`) are distinct; routers check
//! the publisher's real signature, capability and revocations.

mod common;

use std::time::{Duration, Instant};

use common::Cluster;
use identity::NodeKey;
use mesh_core::ids::MsgId;
use mesh_core::msg::{Dest, Kind, NetMessage, Right, Signer, SourceAuth};
use mesh_core::{GroupTag, NodeId};
use node::crypto::KeySigner;
use node::hop::{HopReply, HopRequest};
use node::quic;

/// The TLS identity of `k`, as a node builds it once.
fn tls(k: &identity::NodeKey) -> identity::tls::Identity {
    identity::tls::Identity::new(k).unwrap()
}

fn signed(
    key: &NodeKey,
    src: NodeId,
    tag: GroupTag,
    cap: Option<mesh_core::msg::Capability>,
    id: u8,
) -> NetMessage {
    let mut m = NetMessage {
        id: MsgId([id; 8]),
        kind: Kind::Data,
        src,
        dest: Dest::Group(tag),
        hop_limit: 8,
        hops: 0,
        router_join: false,
        age_ms: 0,
        lifetime_s: 600,
        priority: 0,
        cap,
        cap_ref: None,
        payload: vec![id; 40],
        auth: None,
    };
    let s = KeySigner(key);
    m.auth = Some(SourceAuth {
        public: s.public(),
        sig: s.sign(b"msg", &m.source_fields()),
    });
    m
}

/// `m` (genuinely signed, with a capability) in the simulator's modelled
/// wire form: no auth flag and no public key, only the 64 signature bytes.
/// A production build's `NetMessage::encode` refuses to produce this, so it
/// is cut out of the real encoding.
fn downgraded_bytes(m: &NetMessage) -> Vec<u8> {
    const F_AUTH: u8 = 16;
    let public = m.auth.as_ref().expect("signed").public;
    let mut b = m.encode().unwrap();
    assert_ne!(b[1] & F_AUTH, 0, "real encoding carries the auth flag");
    b[1] &= !F_AUTH;
    // Layout tail in net v5: public key (32), payload, signature (64).
    let at = b.len() - 64 - m.payload.len() - public.len();
    assert_eq!(b[at..at + public.len()], public, "public key position");
    b.drain(at..at + public.len());
    assert!(
        NetMessage::decode(&b, &node::crypto::Ed25519).is_err(),
        "a production decoder refuses the downgrade"
    );
    b
}

fn deliveries(c: &Cluster, name: &str, wait: Duration) -> Vec<(MsgId, NodeId)> {
    let mut cl = c.client(name);
    let mut out = Vec::new();
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if let Some(d) = cl.next(Duration::from_millis(300)).unwrap() {
            cl.ack(d.src, d.msg_id).unwrap();
            out.push((d.msg_id, d.src));
        }
    }
    out
}

#[test]
fn routers_check_the_publisher_not_just_the_peer() {
    // mallory is a configured neighbor of ra (a network member), played by this test process.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol", "mallory"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "carol"),
            ("ra", "mallory"),
        ],
        "cachedref",
    );
    for n in ["alice", "ra", "rb", "bob", "carol"] {
        c.start(n);
    }
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob", "carol"] {
        c.client(m)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(m, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    c.client("bob")
        .grant_publish(c.cap("bob", Right::Publish, 1))
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));

    let alice_key = c.admin_key();
    let alice_id = c.nodes[c.idx("alice")].id;
    let mallory_key =
        NodeKey::load_or_create(&c.nodes[c.idx("mallory")].dir.join("node.key")).unwrap();
    let mallory_id = c.nodes[c.idx("mallory")].id;
    let mallory_net = c.network("mallory");
    let ra_id = c.nodes[c.idx("ra")].id;
    let ra_addr = common::listen_of(&c, "ra");
    let alice_cap = c.cap("alice", Right::Publish, 1);
    let bob_node = c.nodes[c.idx("bob")].id;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let replies = rt.block_on(async {
        let ep = quic::endpoint(&tls(&mallory_key), "127.0.0.1:0".parse().unwrap()).unwrap();
        let (conn, _) = quic::connect(
            &ep,
            &tls(&mallory_key),
            ra_addr,
            ra_id.0,
            &mallory_net,
            &Default::default(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        // 1. Claims to be alice but is signed with mallory's key.
        let forged = signed(&mallory_key, alice_id, tag, Some(alice_cap.clone()), 1);
        // 2. Genuinely alice's, then tampered in transit.
        let mut tampered = signed(&alice_key, alice_id, tag, Some(alice_cap.clone()), 2);
        tampered.payload[0] ^= 1;
        // 3. mallory's own message with no publish capability.
        let uncapped = signed(&mallory_key, mallory_id, tag, None, 3);
        // 4. Downgrade: alice's real capability with the simulator's
        //    modelled (unkeyed) signature instead of a real one.
        let downgraded = signed(&alice_key, alice_id, tag, Some(alice_cap.clone()), 5);
        let downgraded = (downgraded.id, downgraded_bytes(&downgraded));
        // 5. Unsigned unicast claiming to be from alice.
        let mut unicast = signed(&alice_key, alice_id, tag, None, 6);
        unicast.dest = Dest::Node(bob_node);
        unicast.auth = None;
        // 6. A genuine message with its (unsigned) hop count at the maximum:
        //    dropped, and the router must not crash (the next request, sent
        //    on the same connection, would then fail).
        let mut hops = signed(&alice_key, alice_id, tag, Some(alice_cap.clone()), 7);
        hops.hops = 255;
        // 7. A genuine alice message relayed by mallory: peer != src is fine.
        let relayed = signed(&alice_key, alice_id, tag, Some(alice_cap.clone()), 4);
        let wire = |m: NetMessage| (m.id, m.encode().unwrap());
        for (id, bytes) in [
            wire(forged),
            wire(tampered),
            wire(uncapped),
            downgraded,
            wire(unicast),
            wire(hops),
            wire(relayed),
        ] {
            let req = HopRequest {
                msg_id: id.0,
                bytes,
            };
            out.push(quic::send(&conn, &req).await.unwrap());
        }
        out
    });
    assert!(
        matches!(replies[0], HopReply::Rejected { .. }),
        "forged src: {:?}",
        replies[0]
    );
    assert!(
        matches!(replies[1], HopReply::Rejected { .. }),
        "tampered: {:?}",
        replies[1]
    );
    assert!(
        matches!(replies[2], HopReply::Rejected { .. }),
        "uncapped: {:?}",
        replies[2]
    );
    assert!(
        matches!(replies[3], HopReply::Rejected { .. }),
        "downgraded: {:?}",
        replies[3]
    );
    assert!(
        matches!(replies[4], HopReply::Rejected { .. }),
        "unsigned unicast: {:?}",
        replies[4]
    );
    assert!(
        matches!(replies[5], HopReply::Accepted { .. }),
        "hops=255 is dropped, not an error: {:?}",
        replies[5]
    );
    assert!(
        matches!(replies[6], HopReply::Accepted { .. }),
        "relayed: {:?}",
        replies[6]
    );

    // Only the relayed genuine message reaches bob, attributed to alice.
    let got = deliveries(&c, "bob", Duration::from_secs(4));
    assert_eq!(got, vec![(MsgId([4; 8]), alice_id)]);

    // Revocation end to end: bob publishes, is revoked, is stopped.
    let carol_before = deliveries(&c, "carol", Duration::from_secs(1)).len();
    let mut bob = c.client("bob");
    bob.send(tag, b"bob before".to_vec()).unwrap();
    let carol = deliveries(&c, "carol", Duration::from_secs(4));
    assert_eq!(
        carol.len(),
        1,
        "bob is authorized before revocation ({carol_before} earlier)"
    );
    let bob_id = c.nodes[c.idx("bob")].id;
    c.client("alice")
        .revoke(tag, bob_id, vec![Right::Publish], 1)
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    bob.send(tag, b"bob after".to_vec()).unwrap();
    assert!(
        deliveries(&c, "carol", Duration::from_secs(4)).is_empty(),
        "revoked publisher stopped"
    );
    let from_bob = deliveries(&c, "alice", Duration::from_secs(1))
        .iter()
        .filter(|(_, s)| *s == bob_id)
        .count();
    assert_eq!(
        from_bob, 1,
        "alice got bob's message before revocation only"
    );
}

/// Message ids are scoped to their source: nobody can claim (and so
/// suppress) another source's id, and reusing one's own id for different
/// contents is a conflict, not a duplicate.
#[test]
fn ids_are_scoped_to_their_source() {
    use common::{Mallory, join_payload, message, status};

    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol", "mallory"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "carol"),
            ("ra", "mallory"),
        ],
        "cachedref",
    );
    for n in ["alice", "ra", "rb", "bob", "carol"] {
        c.start(n);
    }
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob", "carol"] {
        c.client(m)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(m, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let mut mallory = Mallory::new(&c, "mallory");
    let alice_key = c.admin_key();
    let alice = c.nodes[c.idx("alice")].id;
    let bob_key = NodeKey::load_or_create(&c.nodes[c.idx("bob")].dir.join("node.key")).unwrap();
    let bob = c.nodes[c.idx("bob")].id;
    let exp = 600;
    let group = Dest::Group(tag);

    // 1. An authorized publisher (bob) uses alice's next ids for its own,
    //    validly signed messages: they are bob's messages, and alice's are
    //    unaffected.
    let bob_cap = c.cap("bob", Right::Publish, 1);
    let squat: Vec<_> = (1..=40u64)
        .map(|n| {
            message(
                &bob_key,
                true,
                Kind::Data,
                bob,
                group,
                mesh_core::msg_id(alice, n),
                Some(bob_cap.clone()),
                b"bob squats".to_vec(),
                0,
                exp,
            )
        })
        .collect();
    let replies = mallory.send(&c, "ra", &squat);
    assert!(
        replies
            .iter()
            .all(|r| matches!(r, HopReply::Accepted { .. })),
        "{replies:?}"
    );
    let got = common::drain(&c, "carol", Duration::from_secs(3));
    assert_eq!(got.len(), 40, "bob's messages are delivered as bob's");
    c.client("alice").send(tag, b"alice real".to_vec()).unwrap();
    common::expect(&c, "carol", &[b"alice real"], Duration::from_secs(20));

    // 2. Hop-local control speaks only for the neighbor that sent it: a
    //    prune and a join (with her capability) alice really signed, that
    //    mallory passes on.
    let ctl = |kind, n| {
        let join = kind == Kind::Subscribe;
        message(
            &alice_key,
            true,
            kind,
            alice,
            group,
            mesh_core::msg_id(alice, n),
            join.then(|| c.cap("alice", Right::Subscribe, 1)),
            join_payload(&roots),
            0,
            mesh_core::node::HOP_LOCAL_LIFETIME_S,
        )
    };
    let replies = mallory.send(
        &c,
        "ra",
        &[ctl(Kind::Prune, 100), ctl(Kind::Subscribe, 101)],
    );
    for r in &replies {
        assert!(
            r.refusal() == Some(mesh_core::Refusal::Unauthorized),
            "control message claiming alice: {r:?}"
        );
    }

    // 3. A junk revocation under the admin's name and a future id.
    let junk = message(
        &mallory.key,
        false,
        Kind::Revoke,
        alice,
        group,
        mesh_core::msg_id(alice, 102),
        None,
        vec![0xEE; 64],
        1,
        exp,
    );
    let r = &mallory.send(&c, "ra", &[junk])[0];
    assert!(
        matches!(r, HopReply::Rejected { .. }),
        "junk revocation: {r:?}"
    );

    // 4. Same (source, id), different contents: a conflict. The first copy
    //    stands and is delivered once.
    let alice_cap = c.cap("alice", Right::Publish, 1);
    let id = mesh_core::msg_id(alice, 1_000);
    let first = message(
        &alice_key,
        true,
        Kind::Data,
        alice,
        group,
        id,
        Some(alice_cap.clone()),
        b"first".to_vec(),
        0,
        exp,
    );
    let second = message(
        &alice_key,
        true,
        Kind::Data,
        alice,
        group,
        id,
        Some(alice_cap),
        b"second".to_vec(),
        0,
        exp,
    );
    let replies = mallory.send(&c, "ra", &[first.clone(), first, second]);
    assert!(
        matches!(replies[0], HopReply::Accepted { .. }),
        "{:?}",
        replies[0]
    );
    assert!(
        matches!(replies[1], HopReply::Accepted { .. }),
        "duplicate: {:?}",
        replies[1]
    );
    assert!(
        replies[2].refusal() == Some(mesh_core::Refusal::Conflict),
        "conflict: {:?}",
        replies[2]
    );
    common::expect(&c, "carol", &[b"first"], Duration::from_secs(20));
    assert!(common::drain(&c, "carol", Duration::from_secs(2)).is_empty());
    let ra = status(&c, "ra");
    assert!(ra.metrics.conflicts >= 1 && ra.metrics.duplicates >= 1);
}
