//! R2 (transport part): mutual TLS over real QUIC on loopback, and
//! admission by credentials on the first stream (spec/net.md, Connection).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use identity::NodeKey;
use mesh_core::cred::{Credential, MAY_ADD, Network};
use node::crypto::KeySigner;
use node::hop::{HopReply, HopRequest};
use node::quic;

/// The TLS identity of `k`, as a node builds it once.
fn tls(k: &identity::NodeKey) -> identity::tls::Identity {
    identity::tls::Identity::new(k).unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// A network: its origination key, and the credentials it issues.
struct Net {
    origin: NodeKey,
}

impl Net {
    fn new() -> Self {
        Self {
            origin: NodeKey::generate(),
        }
    }

    /// `key`'s network, with a credential from the origination node.
    fn member(&self, key: &NodeKey) -> Network {
        Network {
            origination: self.origin.public(),
            chain: vec![Credential::issue(
                &KeySigner(&self.origin),
                key.public(),
                0,
                1,
            )],
        }
    }

    /// `key`'s network, with a credential from a network admin: a chain of
    /// two.
    fn through_admin(&self, key: &NodeKey) -> Network {
        let admin = NodeKey::generate();
        let admin_cred = Credential::issue(&KeySigner(&self.origin), admin.public(), MAY_ADD, 2);
        Network {
            origination: self.origin.public(),
            chain: vec![
                Credential::issue(&KeySigner(&admin), key.public(), 0, 1),
                admin_cred,
            ],
        }
    }
}

fn listen(key: &NodeKey) -> (quinn::Endpoint, SocketAddr) {
    let ep = quic::endpoint(&tls(key), "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = ep.local_addr().unwrap();
    (ep, addr)
}

/// Accept one connection and run the server side of the credential
/// exchange on it.
async fn admit_one(
    ep: quinn::Endpoint,
    net: Network,
) -> (quinn::Connection, anyhow::Result<quic::Admitted>) {
    let conn = ep.accept().await.unwrap().await.unwrap();
    let r = quic::admit(&conn, &net, &Default::default(), quic::CRED_TIMEOUT).await;
    (conn, r)
}

/// A TLS connection to `addr` with no credential exchange: the raw
/// material for a client that misbehaves on the first stream.
async fn raw_connect(key: &NodeKey, addr: SocketAddr, server: [u8; 16]) -> quinn::Connection {
    let ep = quic::endpoint(&tls(key), "127.0.0.1:0".parse().unwrap()).unwrap();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(
        identity::tls::client_config(&tls(key), server).unwrap(),
    )
    .unwrap();
    ep.connect_with(quinn::ClientConfig::new(Arc::new(crypto)), addr, "node")
        .unwrap()
        .await
        .unwrap()
}

#[test]
fn members_connect_and_exchange_a_hop() {
    rt().block_on(async {
        let net = Net::new();
        let (a, b) = (NodeKey::generate(), NodeKey::generate());
        // b's chain is two long (through a network admin); a's is one.
        let (eb, addr) = listen(&b);
        let b_net = net.through_admin(&b);
        let server = tokio::spawn(async move {
            let (conn, r) = admit_one(eb, b_net).await;
            r.unwrap();
            let peer = quic::peer_id(&conn).unwrap();
            let (tx, mut rx) = conn.accept_bi().await.unwrap();
            let node::hop::Incoming::Request(req) = quic::read_request(&mut rx).await.unwrap()
            else {
                panic!("unsupported request");
            };
            quic::reply(tx, &HopReply::Accepted { msg_id: req.msg_id })
                .await
                .unwrap();
            (peer, req)
        });
        let ea = quic::endpoint(&tls(&a), "127.0.0.1:0".parse().unwrap()).unwrap();
        let (conn, admitted) = quic::connect(
            &ea,
            &tls(&a),
            addr,
            b.node_id(),
            &net.member(&a),
            &Default::default(),
        )
        .await
        .unwrap();
        assert_eq!(admitted.digest, [0; 4], "the empty set's digest");
        assert_eq!(quic::peer_id(&conn).unwrap(), b.node_id());
        let req = HopRequest {
            msg_id: [9; 8],
            bytes: vec![1, 2, 3],
        };
        let rep = quic::send(&conn, &req).await.unwrap();
        assert_eq!(rep, HopReply::Accepted { msg_id: [9; 8] });
        let (peer, got) = server.await.unwrap();
        assert_eq!(peer, a.node_id(), "server authenticated the client");
        assert_eq!(got, req);
    });
}

#[test]
fn the_origination_node_presents_no_credentials() {
    rt().block_on(async {
        let net = Net::new();
        let a = NodeKey::generate();
        let (eo, addr) = listen(&net.origin);
        let origin_net = Network {
            origination: net.origin.public(),
            chain: Vec::new(),
        };
        let server = tokio::spawn(admit_one(eo, origin_net));
        let ea = quic::endpoint(&tls(&a), "127.0.0.1:0".parse().unwrap()).unwrap();
        quic::connect(
            &ea,
            &tls(&a),
            addr,
            net.origin.node_id(),
            &net.member(&a),
            &Default::default(),
        )
        .await
        .unwrap();
        server.await.unwrap().1.unwrap();
    });
}

#[test]
fn a_node_of_another_network_is_refused() {
    rt().block_on(async {
        let (ours, theirs) = (Net::new(), Net::new());
        let (b, stranger) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        let server = tokio::spawn(admit_one(eb, ours.member(&b)));
        let es = quic::endpoint(&tls(&stranger), "127.0.0.1:0".parse().unwrap()).unwrap();
        let r = quic::connect(
            &es,
            &tls(&stranger),
            addr,
            b.node_id(),
            &theirs.member(&stranger),
            &Default::default(),
        )
        .await;
        assert!(r.is_err(), "a stranger got a link");
        let (conn, admitted) = server.await.unwrap();
        let e = admitted.unwrap_err();
        assert!(
            format!("{e:#}").contains("issuer is not the next link"),
            "{e:#}"
        );
        assert!(conn.close_reason().is_some(), "the server closed it");
    });
}

#[test]
fn a_copied_chain_is_refused() {
    rt().block_on(async {
        let net = Net::new();
        let (b, member, thief) = (
            NodeKey::generate(),
            NodeKey::generate(),
            NodeKey::generate(),
        );
        let (eb, addr) = listen(&b);
        let server = tokio::spawn(admit_one(eb, net.member(&b)));
        let et = quic::endpoint(&tls(&thief), "127.0.0.1:0".parse().unwrap()).unwrap();
        // The thief presents a member's chain under its own key.
        let r = quic::connect(
            &et,
            &tls(&thief),
            addr,
            b.node_id(),
            &net.member(&member),
            &Default::default(),
        )
        .await;
        assert!(r.is_err());
        let e = server.await.unwrap().1.unwrap_err();
        assert!(format!("{e:#}").contains("another key"), "{e:#}");
    });
}

#[test]
fn a_client_refuses_a_server_of_another_network() {
    rt().block_on(async {
        let (ours, theirs) = (Net::new(), Net::new());
        let (a, b) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        // The server admits clients of our network but presents a chain
        // from another one: only the client's check can refuse it.
        let b_net = Network {
            origination: ours.origin.public(),
            chain: theirs.member(&b).chain,
        };
        tokio::spawn(async move {
            // Hold the connection open until the client is done with it.
            let (conn, r) = admit_one(eb, b_net).await;
            r.unwrap();
            conn.closed().await;
        });
        let ea = quic::endpoint(&tls(&a), "127.0.0.1:0".parse().unwrap()).unwrap();
        let e = quic::connect(
            &ea,
            &tls(&a),
            addr,
            b.node_id(),
            &ours.member(&a),
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("server's credentials"), "{e:#}");
    });
}

#[test]
fn garbage_or_missing_credentials_are_refused() {
    rt().block_on(async {
        let net = Net::new();
        let (b, c) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        let eb2 = eb.clone();
        let b_net = net.member(&b);
        let server = tokio::spawn(async move {
            let mut out = Vec::new();
            for _ in 0..4 {
                out.push(admit_one(eb2.clone(), b_net.clone()).await);
            }
            out
        });
        // 1. A count above the longest chain.
        let conn = raw_connect(&c, addr, b.node_id()).await;
        let (mut tx, _rx) = conn.open_bi().await.unwrap();
        tx.write_all(&[3]).await.unwrap();
        // 2. A count, then bytes that aren't a credential.
        let conn2 = raw_connect(&c, addr, b.node_id()).await;
        let (mut tx2, _rx2) = conn2.open_bi().await.unwrap();
        let mut junk = vec![1u8];
        junk.extend_from_slice(&[0xee; 134 + 4]);
        tx2.write_all(&junk).await.unwrap();
        // 3. A hop request first, in place of the credentials.
        let conn3 = raw_connect(&c, addr, b.node_id()).await;
        let req = HopRequest {
            msg_id: [1; 8],
            bytes: vec![0; 16],
        };
        let hop = tokio::spawn(async move { quic::send(&conn3, &req).await });
        // 4. Nothing at all: refused at the timeout.
        let conn4 = raw_connect(&c, addr, b.node_id()).await;
        let results = tokio::time::timeout(quic::CRED_TIMEOUT + Duration::from_secs(5), server)
            .await
            .expect("the server decides within its timeout")
            .unwrap();
        for (i, (conn, r)) in results.into_iter().enumerate() {
            assert!(r.is_err(), "case {}: admitted", i + 1);
            assert!(conn.close_reason().is_some(), "case {}: not closed", i + 1);
        }
        assert!(hop.await.unwrap().is_err(), "a hop request got a reply");
        drop((tx, tx2, eb, conn, conn2, conn4));
    });
}

/// One budget covers an inbound connection's handshake and its credential
/// exchange (`ADMIT_TIMEOUT`), and the accept task hands [`admit`] what the
/// handshake left it instead of wrapping both phases in a deadline of its own.
/// So a handshake that ate the whole budget still ends at the credential
/// exchange, which closes it in the open: the peer is told `CLOSE_CREDENTIALS`
/// and the accept task logs the refusal. A deadline wrapped around both would
/// drop the connection instead, code 0 and no word about it. The code is read
/// from the peer, as quinn reports `LocallyClosed` to whichever side closed.
#[test]
fn a_spent_admission_budget_is_still_a_refusal_by_name() {
    rt().block_on(async {
        let net = Net::new();
        let (b, c) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        let b_net = net.member(&b);
        let server = tokio::spawn(async move {
            let conn = eb.accept().await.unwrap().await.unwrap();
            // What the handshake leaves a peer that used the whole budget.
            quic::admit(&conn, &b_net, &Default::default(), Duration::ZERO).await
        });
        let client = raw_connect(&c, addr, b.node_id()).await;
        let r = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("a spent budget refuses at once, not after CRED_TIMEOUT")
            .unwrap()
            .expect_err("an empty budget admitted a peer");
        assert!(
            r.downcast_ref::<quic::CredTimeout>().is_some(),
            "a budget that ran out does not say so: {r:#}"
        );
        let closed = tokio::time::timeout(quic::CRED_TIMEOUT, client.closed())
            .await
            .expect("the client is told within its own timeout");
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(c)
                if c.error_code == quic::CLOSE_CREDENTIALS.into()),
            "the peer saw {closed:?} rather than the credential exchange's own close: {r:#}"
        );
    });
}

/// The case an empty budget and a silent peer cannot reach: credentials
/// already in the buffer when the budget runs out. `tokio::time::timeout`
/// polls the future before its timer, so handing the exchange a spent budget
/// would admit a peer whose bytes had arrived; the budget is checked before
/// the exchange runs, and such a peer is refused like any other.
#[test]
fn a_spent_budget_refuses_credentials_that_arrived_anyway() {
    rt().block_on(async {
        let net = Net::new();
        let (b, c) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        let b_net = net.member(&b);
        let revoked: std::collections::BTreeSet<mesh_core::NodeId> = Default::default();
        let digest = mesh_core::net_revocation_digest(&revoked);
        let server = tokio::spawn(async move {
            let conn = eb.accept().await.unwrap().await.unwrap();
            // Let the credentials land before spending the budget: that is the
            // case being pinned. A peer that sent none at all is the test
            // above's job.
            tokio::time::sleep(Duration::from_millis(150)).await;
            quic::admit(&conn, &b_net, &revoked, Duration::ZERO).await
        });
        let client = raw_connect(&c, addr, b.node_id()).await;
        let (mut tx, _rx) = client.open_bi().await.unwrap();
        tx.write_all(&quic::encode_credentials(&net.member(&c).chain, digest))
            .await
            .unwrap();
        tx.finish().unwrap();
        let r = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("a spent budget answers at once, not after CRED_TIMEOUT")
            .unwrap()
            .expect_err("a spent budget admitted a peer that had sent credentials");
        assert!(
            r.downcast_ref::<quic::CredTimeout>().is_some(),
            "a budget that ran out does not say so: {r:#}"
        );
        let closed = tokio::time::timeout(quic::CRED_TIMEOUT, client.closed())
            .await
            .expect("the client is told within its own timeout");
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(cc)
                if cc.error_code == quic::CLOSE_CREDENTIALS.into()),
            "the peer saw {closed:?} rather than the credential exchange's own close: {r:#}"
        );
    });
}

#[test]
fn client_refuses_an_unexpected_server() {
    rt().block_on(async {
        let net = Net::new();
        let (a, b, imposter) = (
            NodeKey::generate(),
            NodeKey::generate(),
            NodeKey::generate(),
        );
        // The imposter, a member of the same network, listens where a
        // expects b.
        let (ei, addr) = listen(&imposter);
        tokio::spawn(admit_one(ei, net.member(&imposter)));
        let ea = quic::endpoint(&tls(&a), "127.0.0.1:0".parse().unwrap()).unwrap();
        let e = quic::connect(
            &ea,
            &tls(&a),
            addr,
            b.node_id(),
            &net.member(&a),
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(format!("{e:#}").contains("not the expected key"), "{e:#}");
    });
}

#[test]
fn a_revoked_key_in_a_chain_is_refused_and_digests_are_exchanged() {
    use std::collections::BTreeSet;

    use mesh_core::NodeId;
    rt().block_on(async {
        let net = Net::new();
        let (a, b) = (NodeKey::generate(), NodeKey::generate());
        let id = |k: &NodeKey| NodeId(k.node_id());
        let ea = quic::endpoint(&tls(&a), "127.0.0.1:0".parse().unwrap()).unwrap();
        // The server holds a revocation of the client: refused (rule 5).
        let (eb, addr) = listen(&b);
        let b_net = net.member(&b);
        let gone: BTreeSet<NodeId> = [id(&a)].into();
        let server = tokio::spawn(async move {
            let conn = eb.accept().await.unwrap().await.unwrap();
            let r = quic::admit(&conn, &b_net, &gone, quic::CRED_TIMEOUT).await;
            (conn, r)
        });
        let r = quic::connect(
            &ea,
            &tls(&a),
            addr,
            b.node_id(),
            &net.member(&a),
            &Default::default(),
        )
        .await;
        assert!(r.is_err(), "a revoked client got a link");
        let e = server.await.unwrap().1.unwrap_err();
        assert!(format!("{e:#}").contains("revoked"), "{e:#}");
        assert!(
            e.downcast_ref::<quic::CredTimeout>().is_none(),
            "a chain that was looked at and refused reads as a peer that said nothing: {e:#}"
        );
        // The client holds a revocation of the server's issuer, the
        // origination node: refused by the client.
        let (eb, addr) = listen(&b);
        let b_net = net.member(&b);
        tokio::spawn(async move {
            // Held open until the client is done with it, so the client's
            // own refusal is what it reports.
            let (conn, r) = admit_one(eb, b_net).await;
            r.unwrap();
            conn.closed().await;
        });
        let anchor: BTreeSet<NodeId> = [id(&net.origin)].into();
        let e = quic::connect(&ea, &tls(&a), addr, b.node_id(), &net.member(&a), &anchor)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("revoked"), "{e:#}");
        // Someone else's revocation: admitted, and each side learns the
        // other's digest.
        let other: BTreeSet<NodeId> = [NodeId([7; 16])].into();
        let (eb, addr) = listen(&b);
        let server = tokio::spawn(admit_one(eb, net.member(&b)));
        let (_conn, admitted) =
            quic::connect(&ea, &tls(&a), addr, b.node_id(), &net.member(&a), &other)
                .await
                .unwrap();
        assert_eq!(admitted.digest, [0; 4]);
        assert_eq!(admitted.chain.len(), 2, "b and the origination node");
        let at_server = server.await.unwrap().1.unwrap();
        assert_eq!(at_server.digest, mesh_core::net_revocation_digest(&other));
        assert_ne!(at_server.digest, [0; 4]);
    });
}

/// Before admission a client can make the server buffer only its small
/// receive windows: a stream takes one whole request, the connection four,
/// streams are bounded, and datagrams are off (security review H3).
#[test]
fn an_unadmitted_client_is_held_to_small_windows() {
    rt().block_on(async {
        let (b, c) = (NodeKey::generate(), NodeKey::generate());
        let (eb, addr) = listen(&b);
        // The server completes the handshake and then reads nothing, as it
        // does while waiting for the first stream's credentials.
        let server = tokio::spawn(async move { eb.accept().await.unwrap().await.unwrap() });
        let conn = raw_connect(&c, addr, b.node_id()).await;
        let _held = server.await.unwrap();
        assert_eq!(conn.max_datagram_size(), None, "datagrams are off");
        let mut writes = Vec::new();
        for _ in 0..8 {
            let (mut tx, _rx) = conn.open_bi().await.unwrap();
            writes.push(tokio::spawn(async move {
                tx.write_all(&vec![0; node::hop::MAX_REQUEST])
                    .await
                    .unwrap();
                tx
            }));
        }
        let (mut big, _rx) = conn.open_bi().await.unwrap();
        let big = tokio::spawn(async move { big.write_all(&vec![0; 1 << 20]).await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        let done = writes.iter().filter(|w| w.is_finished()).count();
        assert!(
            (1..=4).contains(&done),
            "{done} whole requests buffered, at most four fit the connection window"
        );
        assert!(!big.is_finished(), "a stream took more than one request");
        // Streams past the limit wait for a slot.
        let mut open = Vec::new();
        for _ in 9..quic::MAX_STREAMS {
            open.push(conn.open_bi().await.unwrap());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(500), conn.open_bi())
                .await
                .is_err(),
            "a stream past the limit opened"
        );
    });
}
