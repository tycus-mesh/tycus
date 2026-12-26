//! E1: network enrollment from empty data directories, through the CLI:
//! credentials, invitation authority by credential flags, and refusals.

#[path = "common/cli.rs"]
mod cli;

use std::time::Duration;

use cli::Net;
use mesh_core::NodeId;
use node::config::unhex16;
use node::invite::Token;

/// The TLS identity of `k`, as a node builds it once.
fn tls(k: &identity::NodeKey) -> identity::tls::Identity {
    identity::tls::Identity::new(k).unwrap()
}

/// The IP address of a token's enrollment host (these tokens carry one).
fn ip(h: &mesh_core::Host) -> std::net::SocketAddr {
    match h {
        mesh_core::Host::Ip(a) => *a,
        h => panic!("{h} is a name"),
    }
}

/// A bootstrap-shaped payload (a Knock envelope type) for raw unicast.
fn knock_payload() -> Vec<u8> {
    let mut p = vec![1u8];
    p.extend_from_slice(&[0; 16]);
    p.extend_from_slice(b"raw bootstrap bytes");
    p
}

/// `name`'s public key, from its key file.
fn public(n: &Net, name: &str) -> [u8; 32] {
    let b = std::fs::read(n.nodes[name].dir.join("node.key")).unwrap();
    identity::NodeKey::from_secret(b.try_into().unwrap()).public()
}

#[test]
fn fresh_nodes_enroll_with_one_invitation() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    n.start("alice");
    n.start("bob");
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    assert!(
        token.starts_with("msg1:") && token.len() < 120,
        "QR-sized: {token}"
    );
    // The token is read from stdin, never taken as an argument (which
    // other users see in the process list).
    assert!(!n.cli(&["join", &n.dir("bob"), &token]).ok);
    let issuer = n.join(&n.dir("bob"), &token).line();
    assert_eq!(issuer, n.id("alice"));
    n.wait_up("alice", "bob");
    n.wait_up("bob", "alice");
    let peers = n.cli(&["peers", &n.dir("alice")]).line();
    assert_eq!(peers, format!("bob {} up", n.id("bob")));
    // A (bootstrap) unicast crosses the new link.
    let bob = NodeId(unhex16(&n.id("bob")).unwrap());
    n.client("alice")
        .send_to(bob, knock_payload(), None)
        .unwrap();
    let d = n
        .client("bob")
        .next(Duration::from_secs(10))
        .unwrap()
        .expect("delivered");
    assert_eq!(d.payload, knock_payload());
    // Credentials and links survive restarts (rebuilt from committed
    // state).
    n.kill("alice");
    n.kill("bob");
    n.start("alice");
    n.start("bob");
    n.wait_up("bob", "alice");
    n.wait_up("alice", "bob");
}

/// An issuer bound to an unspecified address is dialed at the host its
/// token names (spec/enroll.md §4): its own view of its address would be
/// `0.0.0.0`.
#[test]
fn issuer_on_unspecified_address_is_dialed_at_token_host() {
    let mut n = Net::new();
    n.init_listen("alice", true, "0.0.0.0");
    n.init("bob", false);
    n.start("alice");
    n.start("bob");
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &token).line();
    n.wait_up("bob", "alice");
    n.wait_up("alice", "bob");
}

/// A client bound to `[::]:0` (as phones configure) enrolls with and links
/// to an IPv4 issuer via its native IPv4 companion socket.
#[test]
fn ephemeral_dual_stack_client_enrolls_and_links_over_ipv4() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    let conf = n.nodes["bob"].dir.join("node.conf");
    let cfg = node::config::NodeConfig::load(&conf).unwrap();
    let old = cfg.primary().listen.to_string();
    let text = std::fs::read_to_string(&conf)
        .unwrap()
        .replace(&old, "[::]:0");
    std::fs::write(&conf, text).unwrap();
    n.start("alice");
    n.start("bob");
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    assert_eq!(n.join(&n.dir("bob"), &token).line(), n.id("alice"));
    n.wait_up("bob", "alice");
    n.wait_up("alice", "bob");
}

/// An issuer whose public address is a DNS name writes the name in its
/// token; the new node looks it up to enroll, stores its inviter as the
/// name with the reply's link port, and links to it there (spec/enroll.md
/// §6).
#[test]
fn issuer_with_a_public_name_is_dialed_by_name() {
    let mut n = Net::new();
    n.init("alice", true);
    n.init("bob", false);
    let conf = n.nodes["alice"].dir.join("node.conf");
    let cfg = node::config::NodeConfig::load(&conf).unwrap();
    let (listen, enroll) = (cfg.primary().listen.port(), cfg.enroll.unwrap().port());
    let mut text = std::fs::read_to_string(&conf).unwrap();
    text += &format!("public localhost:{listen}\n");
    std::fs::write(&conf, text).unwrap();
    n.start("alice");
    n.start("bob");
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    assert_eq!(
        Token::decode(&token).unwrap().enroll.to_string(),
        format!("localhost:{enroll}")
    );
    assert_eq!(n.join(&n.dir("bob"), &token).line(), n.id("alice"));
    n.wait_up("bob", "alice");
    n.wait_up("alice", "bob");
    n.kill("bob");
    let store = node::store::Store::open(&n.nodes["bob"].dir.join("node.db")).unwrap();
    let inviter = store
        .peers()
        .unwrap()
        .into_iter()
        .find(|p| p.inviter)
        .expect("the inviter's row");
    assert_eq!(
        inviter.addr.map(|a| a.to_string()),
        Some(format!("localhost:{listen}"))
    );
}

/// A node enrolled through alice links to another of alice's nodes that
/// was never told about it: its credentials admit it (spec/net.md, Who may
/// be a neighbor).
#[test]
fn a_node_enrolled_elsewhere_is_admitted() {
    let mut n = Net::new();
    n.init("alice", true);
    for x in ["x", "y"] {
        n.init(x, false);
    }
    for x in ["alice", "x", "y"] {
        n.start(x);
    }
    for x in ["x", "y"] {
        let t = n.cli(&["invite", &n.dir("alice")]).line();
        n.join(&n.dir(x), &t).line();
    }
    // A configured peer is dialed whatever the ids: the higher of the two
    // roams to the lower, which isn't configured with it.
    let (r, b) = if n.id("x") > n.id("y") {
        ("x", "y")
    } else {
        ("y", "x")
    };
    let b_listen = node::config::NodeConfig::load(&n.nodes[b].dir.join("node.conf"))
        .unwrap()
        .primary()
        .listen;
    n.kill(r);
    let conf = n.nodes[r].dir.join("node.conf");
    let mut text = std::fs::read_to_string(&conf).unwrap();
    text += &format!("peer {b} {} quic0 {b_listen}\n", n.id(b));
    std::fs::write(&conf, text).unwrap();
    n.start(r);
    n.wait_up(r, b);
    n.wait_up(b, r);
    // b lists it by id, as a peer it learned only from the connection.
    let peers = n.cli(&["peers", &n.dir(b)]).line();
    assert!(
        peers.lines().any(|l| l == format!("{0} {0} up", n.id(r))),
        "{peers}"
    );
    // A unicast crosses the new link, from the side that was never told.
    let to = NodeId(unhex16(&n.id(r)).unwrap());
    n.client(b).send_to(to, knock_payload(), None).unwrap();
    let d = n
        .client(r)
        .next(Duration::from_secs(10))
        .unwrap()
        .expect("delivered");
    assert_eq!(d.payload, knock_payload());
    // b keeps the link across a restart, and the roaming node dials again.
    n.kill(b);
    n.start(b);
    n.wait_up(b, r);
    // The link moves to b's side: r drops its peer line and b gets one.
    // b's peer line replaces the row stored when r dialed it, and b dials.
    let r_listen = node::config::NodeConfig::load(&n.nodes[r].dir.join("node.conf"))
        .unwrap()
        .primary()
        .listen;
    n.kill(r);
    n.kill(b);
    let r_conf = n.nodes[r].dir.join("node.conf");
    let kept: String = std::fs::read_to_string(&r_conf)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with(&format!("peer {b} ")))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&r_conf, kept).unwrap();
    let conf = n.nodes[b].dir.join("node.conf");
    let mut text = std::fs::read_to_string(&conf).unwrap();
    text += &format!("peer {r} {} quic0 {r_listen}\n", n.id(r));
    std::fs::write(&conf, text).unwrap();
    n.start(r);
    n.start(b);
    n.wait_up(b, r);
    let peers = n.cli(&["peers", &n.dir(b)]).line();
    assert!(
        peers.lines().any(|l| l == format!("{r} {} up", n.id(r))),
        "{peers}"
    );
}

#[test]
fn revoked_enrollee_is_refused_on_retry_and_first_use() {
    let mut n = Net::new();
    for (name, origin) in [("alice", true), ("bob", false), ("carol", false)] {
        n.init(name, origin);
        n.start(name);
    }
    let issuer = n.dir("alice");
    let bob = n.dir("bob");
    let used = n.cli(&["invite", &issuer]).line();
    n.join(&bob, &used).line();
    n.cli(&["revoke-node", &issuer, &n.id("bob")]).line();
    let unused = n.cli(&["invite", &issuer]).line();

    for invitation in [&used, &unused] {
        let reply = n.join(&bob, invitation);
        assert!(
            !reply.ok
                && reply
                    .stderr
                    .contains("enrollment refused: requesting node has been revoked"),
            "{}",
            reply.stderr
        );
    }
    n.join(&n.dir("carol"), &unused).line();
}

#[test]
fn bad_invitations_are_refused() {
    let mut n = Net::new();
    for (name, origination) in [
        ("alice", true),
        ("bob", false),
        ("carol", false),
        ("dave", false),
    ] {
        n.init(name, origination);
        n.start(name);
    }
    let token = n.cli(&["invite", &n.dir("alice")]).line();
    // Tampered secret: the proof no longer matches any invitation.
    let mut t = Token::decode(&token).unwrap();
    t.secret[0] ^= 1;
    let o = n.join(&n.dir("carol"), &t.encode().unwrap());
    assert!(
        !o.ok && o.stderr.contains("no matching invitation"),
        "{}",
        o.stderr
    );
    // Wrong server key: the token names dave's key at alice's address, so
    // the enrollment client refuses alice's certificate before anything
    // is sent.
    let mut w = Token::decode(&token).unwrap();
    w.issuer = public(&n, "dave");
    let o = n.join(&n.dir("carol"), &w.encode().unwrap());
    assert!(
        !o.ok && o.stderr.contains("connecting to enrollment"),
        "wrong server key accepted: {}",
        o.stderr
    );
    // Not an invitation at all.
    let o = n.join(&n.dir("carol"), "msg1:AAAA");
    assert!(!o.ok, "garbage token accepted");
    // The genuine token works once…
    n.join(&n.dir("bob"), &token).line();
    // …is idempotent for the same key (the same credential again)…
    n.join(&n.dir("bob"), &token).line();
    // …and refused for any other key.
    let o = n.join(&n.dir("carol"), &token);
    assert!(!o.ok && o.stderr.contains("already used"), "{}", o.stderr);
    // An enrolled node presenting a second invitation doesn't crash the
    // issuer; it uses it up (a new credential), like anyone would.
    let second = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &second).line();
    let o = n.join(&n.dir("carol"), &second);
    assert!(!o.ok && o.stderr.contains("already used"), "{}", o.stderr);
    // Expired.
    let short = n.cli(&["invite", &n.dir("alice"), "--ttl", "1"]).line();
    std::thread::sleep(Duration::from_secs(3));
    let o = n.join(&n.dir("dave"), &short);
    assert!(!o.ok, "expired invitation accepted");
    // Nobody but bob became alice's peer.
    let peers = n.cli(&["peers", &n.dir("alice")]).line();
    assert_eq!(peers.lines().count(), 1, "{peers}");
}

#[test]
fn invitation_authority_follows_credential_flags() {
    let mut n = Net::new();
    n.init("alice", true);
    for x in ["bob", "r", "carol", "loner"] {
        n.init(x, false);
    }
    for x in ["alice", "bob", "r", "carol", "loner"] {
        n.start(x);
    }
    let refused = |n: &Net, who: &str, args: &[&str], why: &str| {
        let dir = n.dir(who);
        let mut a = vec!["invite", dir.as_str()];
        a.extend_from_slice(args);
        let o = n.cli(&a);
        assert!(
            !o.ok && o.stderr.contains(why),
            "{who} {args:?}: {}",
            o.stderr
        );
    };
    // A node in no network may not invite.
    refused(&n, "loner", &[], "belongs to no network");
    // bob: a standard node, issued by the origination node.
    let t = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &t).line();
    refused(
        &n,
        "bob",
        &[],
        "only the origination node or a network admin",
    );
    // r: a network admin. It adds standard nodes, and sets no flags.
    let t = n.cli(&["invite", &n.dir("alice"), "--may-add"]).line();
    assert_eq!(Token::decode(&t).unwrap().flags, 1);
    n.join(&n.dir("r"), &t).line();
    refused(&n, "r", &["--may-add"], "only the origination node may set");
    refused(&n, "r", &["--gateway"], "only the origination node may set");
    // carol, through the network admin (a chain of two), may not invite.
    let t = n.cli(&["invite", &n.dir("r")]).line();
    n.join(&n.dir("carol"), &t).line();
    n.wait_up("r", "carol");
    refused(
        &n,
        "carol",
        &[],
        "only the origination node or a network admin",
    );
    // A new credential replaces the old: bob, enrolled again as a network
    // admin, may invite, and still may after a restart (it is stored).
    let t = n.cli(&["invite", &n.dir("alice"), "--may-add"]).line();
    n.join(&n.dir("bob"), &t).line();
    n.kill("bob");
    n.start("bob");
    let open = n.cli(&["invite", &n.dir("bob")]).line();
    // Enrolled again as a standard node through a network admin, bob may
    // no longer issue the invitation it left open.
    let t = n.cli(&["invite", &n.dir("r")]).line();
    n.join(&n.dir("bob"), &t).line();
    let o = n.join(&n.dir("loner"), &open);
    assert!(
        !o.ok
            && o.stderr
                .contains("only the origination node or a network admin"),
        "{}",
        o.stderr
    );
    // The origination node takes no credential, even in its own network…
    let t = n.cli(&["invite", &n.dir("r")]).line();
    let o = n.join(&n.dir("alice"), &t);
    assert!(
        !o.ok && o.stderr.contains("holds no credentials"),
        "{}",
        o.stderr
    );
    // …and a node of one network doesn't join another.
    n.init("zed", true);
    n.start("zed");
    let t = n.cli(&["invite", &n.dir("zed")]).line();
    let o = n.join(&n.dir("bob"), &t);
    assert!(
        !o.ok && o.stderr.contains("another network"),
        "{}",
        o.stderr
    );
}

#[test]
fn unknown_clients_get_nothing_but_enrollment() {
    let mut n = Net::new();
    n.init("alice", true);
    n.start("alice");
    let token = Token::decode(&n.cli(&["invite", &n.dir("alice")]).line()).unwrap();
    let alice = token.issuer_id();
    let listen = node::config::NodeConfig::load(&n.nodes["alice"].dir.join("node.conf"))
        .unwrap()
        .primary()
        .listen;
    let stranger = identity::NodeKey::generate();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let ep = node::quic::endpoint(&tls(&stranger), "127.0.0.1:0".parse().unwrap()).unwrap();
        // The main port refuses a key with no credentials in alice's
        // network (here, the origination node of its own).
        let own = mesh_core::cred::Network {
            origination: stranger.public(),
            chain: Vec::new(),
        };
        let main = node::quic::connect(
            &ep,
            &tls(&stranger),
            listen,
            alice,
            &own,
            &Default::default(),
        )
        .await;
        assert!(main.is_err(), "main port admitted an unknown key");
        // The enrollment client accepts only the token's issuer key.
        let other = identity::NodeKey::generate().public();
        assert!(
            node::quic::connect_enroll(&ep, &tls(&stranger), ip(&token.enroll), other)
                .await
                .is_err(),
            "enrollment server with another key accepted"
        );
        // The enrollment port admits it (an invitation is open)…
        let conn =
            node::quic::connect_enroll(&ep, &tls(&stranger), ip(&token.enroll), token.issuer)
                .await
                .expect("enrollment port reachable");
        // …but a hop request there is not network service: no ACCEPTED.
        let req = node::hop::HopRequest {
            msg_id: [1; 8],
            bytes: vec![0; 64],
        };
        assert!(
            node::quic::send(&conn, &req).await.is_err(),
            "enrollment port served a hop request"
        );
    });
    // And it is still not a peer.
    let peers = n.cli(&["peers", &n.dir("alice")]).line();
    assert!(peers.is_empty(), "{peers}");
}

#[test]
fn enrollment_listener_is_closed_without_a_usable_invitation() {
    let mut n = Net::new();
    n.init("alice", true);
    n.start("alice");
    // Learn alice's enrollment address from a token, then let it expire.
    let token = Token::decode(&n.cli(&["invite", &n.dir("alice"), "--ttl", "1"]).line()).unwrap();
    std::thread::sleep(Duration::from_secs(3));
    // The housekeeping sweep (60 s) is what closes it; a new node start
    // re-evaluates at once.
    n.kill("alice");
    n.start("alice");
    let stranger = identity::NodeKey::generate();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(async {
        let ep = node::quic::endpoint(&tls(&stranger), "127.0.0.1:0".parse().unwrap()).unwrap();
        node::quic::connect_enroll(&ep, &tls(&stranger), ip(&token.enroll), token.issuer).await
    });
    assert!(
        r.is_err(),
        "enrollment listener accepted with no usable invitation"
    );
}

/// The media `name` holds, read from its stopped node's database.
fn media(n: &Net, name: &str) -> Vec<node::invite::Medium> {
    node::store::Store::open(&n.nodes[name].dir.join("node.db"))
        .unwrap()
        .media()
        .unwrap()
}

/// `node medium <dir> <name>` and these radio parameters.
fn medium_args<'a>(dir: &'a str, name: &'a str, duty: &'a str) -> Vec<&'a str> {
    let mut a = vec!["medium", dir, name];
    a.extend([
        "freq",
        "869525000",
        "bw",
        "125000",
        "sf",
        "9",
        "cr",
        "5",
        "duty",
        duty,
    ]);
    a
}

/// The origination node creates a radio medium: a link key and its radio
/// parameters; enrollment hands both on, through a network admin too
/// (spec/enroll.md §4).
#[test]
fn media_travel_with_enrollment() {
    let mut n = Net::new();
    n.init("alice", true);
    for x in ["r", "carol"] {
        n.init(x, false);
    }
    let alice = n.dir("alice");
    // Parameters are checked, a duty cycle to four decimals.
    for (duty, want) in [("0.00001", "at most four decimals"), ("0", "above 0")] {
        let bad = n.cli(&medium_args(&alice, "eu", duty));
        assert!(!bad.ok && bad.stderr.contains(want), "{}", bad.stderr);
    }
    let short = n.cli(&["medium", &alice, "eu", "freq", "869525000"]);
    assert!(
        !short.ok && short.stderr.contains("usage: node medium"),
        "{}",
        short.stderr
    );
    let made = n.cli(&medium_args(&alice, "eu", "0.0125"));
    assert!(made.ok, "{}", made.stderr);
    let again = n.cli(&medium_args(&alice, "eu", "0.0125"));
    assert!(
        !again.ok && again.stderr.contains("already exists"),
        "{}",
        again.stderr
    );
    let r = n.dir("r");
    let other = n.cli(&medium_args(&r, "us", "1"));
    assert!(
        !other.ok && other.stderr.contains("no node database"),
        "{}",
        other.stderr
    );
    for x in ["alice", "r", "carol"] {
        n.start(x);
    }
    let t = n.cli(&["invite", &n.dir("alice"), "--may-add"]).line();
    n.join(&n.dir("r"), &t).line();
    let t = n.cli(&["invite", &n.dir("r")]).line();
    n.join(&n.dir("carol"), &t).line();
    for x in ["alice", "r", "carol"] {
        n.kill(x);
    }
    let held = media(&n, "alice");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].name, "eu");
    assert_ne!(held[0].key, [0; 32]);
    assert_eq!(
        held[0].radio,
        node::invite::RadioParams {
            frequency_hz: 869_525_000,
            bandwidth_hz: 125_000,
            spreading_factor: 9,
            coding_rate: 5,
            duty: 125,
        }
    );
    assert_eq!(media(&n, "r"), held);
    assert_eq!(media(&n, "carol"), held);
    // A network admin passes media on, but doesn't create them.
    let other = n.cli(&medium_args(&r, "us", "1"));
    assert!(
        !other.ok && other.stderr.contains("only a network's origination node"),
        "{}",
        other.stderr
    );
}

/// Finding #31: expired invitations are pruned from SQLite and memory while
/// preserving the 10-minute same-key retry window and monotonic serial floor.
#[test]
fn expired_invitations_are_pruned_while_keeping_retry_window_and_serial_floor() {
    let mut n = Net::new();
    for (name, origin) in [("alice", true), ("bob", false)] {
        n.init(name, origin);
        n.start(name);
    }

    // Serial 1: used by bob, stays inside its 10-minute retry window.
    let used = n.cli(&["invite", &n.dir("alice"), "--ttl", "600"]).line();
    n.join(&n.dir("bob"), &used).line();

    // Serials 2 and 3: expire quickly and must be pruned from SQLite & memory.
    let _short1 = n.cli(&["invite", &n.dir("alice"), "--ttl", "1"]).line();
    let _short2 = n.cli(&["invite", &n.dir("alice"), "--ttl", "1"]).line();
    std::thread::sleep(Duration::from_secs(3));

    // Minting serial 4 (short TTL) prunes expired serials 2 and 3 immediately.
    let _short3 = n.cli(&["invite", &n.dir("alice"), "--ttl", "1"]).line();
    let rows = n
        .client("alice")
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap();
    assert_eq!(
        rows["invites"], 2,
        "expired serials 2 and 3 must be pruned; used serial 1 + fresh serial 4 remain"
    );

    // Used serial 1 is still inside its 10-minute retry window and works for bob.
    n.join(&n.dir("bob"), &used).line();

    // Let serial 4 expire, then verify startup prunes it while keeping serial 1.
    std::thread::sleep(Duration::from_secs(3));
    n.kill("alice");
    n.start("alice");
    let rows = n
        .client("alice")
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap();
    assert_eq!(rows["invites"], 1, "expired serial 4 pruned on startup");

    // Age serial 1 past its retry window directly in SQLite, restart alice,
    // and verify all rows are pruned while `invite_serial_floor` preserves 4.
    n.kill("alice");
    {
        let db = n.nodes["alice"].dir.join("node.db");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute("UPDATE invites SET used_at = 1", []).unwrap();
    }
    n.start("alice");
    let rows = n
        .client("alice")
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap();
    assert_eq!(rows["invites"], 0, "all unusable rows pruned on startup");

    // Next issued invitation must get serial 5, never reusing pruned serials.
    let _next = n.cli(&["invite", &n.dir("alice"), "--ttl", "600"]).line();
    n.kill("alice");
    let store = node::store::Store::open(&n.nodes["alice"].dir.join("node.db")).unwrap();
    let invites = store.invites().unwrap();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0].serial, 5);
    assert_eq!(store.invite_serial_floor().unwrap(), 5);
}

/// `node invite --gateway` (and `--may-add --gateway`) authorizes depth-1
/// gateway announces: a node configured with `public` before enrollment starts
/// cleanly without announcing it, then announces immediately upon joining with
/// a `--gateway` token so peers discover and dial it. A `MAY_GATEWAY`-only node
/// may not invite; a `MAY_ADD | MAY_GATEWAY` node may both invite standard
/// nodes and act as a gateway.
#[test]
fn gateway_invite_flag_authorizes_gateway_announces_end_to_end() {
    use mesh_core::cred::{MAY_ADD, MAY_GATEWAY};

    let mut n = Net::new();
    n.init("alice", true);
    for x in ["gw", "ag", "bob", "carol"] {
        n.init(x, false);
    }
    for (name, svc) in [("gw", "gwsvc"), ("ag", "agsvc")] {
        let conf = n.nodes[name].dir.join("node.conf");
        let listen = node::config::NodeConfig::load(&conf)
            .unwrap()
            .primary()
            .listen;
        let mut text = std::fs::read_to_string(&conf).unwrap();
        text += &format!("public {listen}\nservice {svc}\n");
        std::fs::write(&conf, text).unwrap();
    }
    for x in ["alice", "gw", "ag", "bob", "carol"] {
        n.start(x);
    }

    // bob joins as a standard leaf node.
    let t_bob = n.cli(&["invite", &n.dir("alice")]).line();
    n.join(&n.dir("bob"), &t_bob).line();
    n.wait_up("bob", "alice");

    // gw joins with --gateway: starts announcing its public address immediately,
    // so bob discovers and dials it directly as a gateway.
    let t_gw = n.cli(&["invite", &n.dir("alice"), "--gateway"]).line();
    assert_eq!(Token::decode(&t_gw).unwrap().flags, MAY_GATEWAY);
    n.join(&n.dir("gw"), &t_gw).line();
    n.wait_up("gw", "alice");
    n.wait_up("bob", "gw");

    // gw lacks MAY_ADD, so it cannot invite.
    let o = n.cli(&["invite", &n.dir("gw")]);
    assert!(
        !o.ok
            && o.stderr
                .contains("only the origination node or a network admin"),
        "{}",
        o.stderr
    );

    // ag joins with --may-add --gateway: acts as both a gateway and a network admin.
    let t_ag = n
        .cli(&["invite", &n.dir("alice"), "--may-add", "--gateway"])
        .line();
    assert_eq!(Token::decode(&t_ag).unwrap().flags, MAY_ADD | MAY_GATEWAY);
    n.join(&n.dir("ag"), &t_ag).line();
    n.wait_up("ag", "alice");
    n.wait_up("bob", "ag");

    // ag can invite standard node carol (flags = 0), but not with --gateway.
    let o = n.cli(&["invite", &n.dir("ag"), "--gateway"]);
    assert!(
        !o.ok && o.stderr.contains("only the origination node may set"),
        "{}",
        o.stderr
    );
    let t_carol = n.cli(&["invite", &n.dir("ag")]).line();
    assert_eq!(Token::decode(&t_carol).unwrap().flags, 0);
    n.join(&n.dir("carol"), &t_carol).line();
    n.wait_up("carol", "ag");

    // Re-enrolling `ag` as a MAY_ADD-only admin (dropping MAY_GATEWAY) stops
    // it from announcing `public` and lets it dial `gw` as a gateway even
    // though `public` stays in its config for invitation tokens.
    let t_ag_admin = n.cli(&["invite", &n.dir("alice"), "--may-add"]).line();
    n.join(&n.dir("ag"), &t_ag_admin).line();
    n.wait_up("ag", "gw");

    // A node with a DNS `public` name that fits without a gateway credential
    // (31 chars) is refused on `--gateway` enrollment before committing to SQLite.
    n.init("longdns", false);
    let conf = n.nodes["longdns"].dir.join("node.conf");
    let mut text = std::fs::read_to_string(&conf).unwrap();
    text += &format!("public {}.example:4433\n", "a".repeat(23));
    std::fs::write(&conf, text).unwrap();
    n.start("longdns");
    let t_long = n.cli(&["invite", &n.dir("alice"), "--gateway"]).line();
    let o = n.join(&n.dir("longdns"), &t_long);
    assert!(
        !o.ok && o.stderr.contains("above 233"),
        "expected size refusal, got: {}",
        o.stderr
    );
    n.kill("longdns");
    let store = node::store::Store::open(&n.nodes["longdns"].dir.join("node.db")).unwrap();
    assert!(
        store.network().unwrap().is_none(),
        "oversized gateway enrollment must not commit network to SQLite"
    );
}
