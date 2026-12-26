//! G1: services, `Resolve` and gateways between real daemons
//! (spec/app.md §4; spec/enroll.md §6). A gateway announces where its QUIC
//! interface is reached (`public`); a node that announces no address keeps
//! up to `gateways` of them dialed, nearest first as far as it knows.

mod common;

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use common::fake::Fake;
use common::{Cluster, data_dir, listen_of, message, status, wait_until};
use identity::NodeKey;
use mesh_core::cred::{self, Credential, MAY_GATEWAY};
use mesh_core::msg::{Announce, Dest, Kind, WITHDRAWN};
use mesh_core::{Host, NodeId, Refusal, msg_id};
use node::config::hex;
use node::crypto::KeySigner;
use node::hop::HopReply;
use node_testkit::reserve_port;

fn id(c: &Cluster, n: &str) -> NodeId {
    c.nodes[c.idx(n)].id
}

/// The name `on` gives its chosen gateway link to `gw`.
fn gateway_link(c: &Cluster, gw: &str) -> String {
    format!("gateway-{}", hex(&id(c, gw).0[..4]))
}

/// The QUIC links `on` has up.
fn links_up(c: &Cluster, on: &str) -> Vec<String> {
    status(c, on).links_up.into_iter().map(|l| l.name).collect()
}

/// How many times `on` has dialed its link named `link`.
fn dials(c: &Cluster, on: &str, link: &str) -> u64 {
    status(c, on)
        .readiness
        .peers
        .get(link)
        .map_or(0, |p| p.dial_attempts)
}

/// How many times `on` logged that its dial of a chosen gateway failed and
/// deselected it.
fn deselected_count(c: &Cluster, on: &str) -> usize {
    let log = std::fs::read_to_string(data_dir(c, on).join("node.log")).unwrap_or_default();
    log.matches("its dial failed, so it is deselected").count()
}

/// Assert `link` left no entry in `on`'s live peer list or status readiness map.
fn assert_no_link_state(c: &Cluster, on: &str, link: &str) {
    assert!(
        !c.client(on).peers().unwrap().iter().any(|p| p.name == link),
        "{on} retained unadmitted peer {link}"
    );
    assert!(
        !status(c, on).readiness.peers.contains_key(link),
        "{on} retained readiness entry for unadmitted {link}"
    );
}

/// Make `name` a gateway at its own listen address, offering `services`.
/// Grants `MAY_GATEWAY` when `name` is not the origination node.
fn gateway(c: &mut Cluster, name: &str, services: &[&str]) {
    c.set_cred_flags(name, MAY_GATEWAY);
    let mut lines = format!("public {}\n", listen_of(c, name));
    for s in services {
        lines += &format!("service {s}\n");
    }
    c.configure(name, &lines);
}

#[test]
fn a_node_dials_two_gateways_and_resolves_services() {
    // g1 and g2 dial o; g3 dials g2; n dials o, its only configured link.
    // From n: g1 and g2 at two hops, g3 at three.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g1", "g2", "g3", "n"],
        &[("o", "g1"), ("o", "g2"), ("g2", "g3"), ("o", "n")],
        "cachedref",
    );
    gateway(&mut c, "g1", &["gateway", "echo"]);
    gateway(&mut c, "g2", &["gateway"]);
    gateway(&mut c, "g3", &["gateway", "echo"]);
    c.configure("o", "service home\n");
    for name in ["o", "g1", "g2", "g3"] {
        c.start(name);
    }
    // n starts once o routes to all three, so o's table at link-up holds
    // them all.
    let gws = [id(&c, "g1"), id(&c, "g2"), id(&c, "g3")];
    let mut co = c.client("o");
    wait_until(
        "o routes to the three gateways",
        Duration::from_secs(30),
        || {
            let routes = co.status().unwrap().routes;
            gws.iter().all(|g| routes.iter().any(|(d, _)| d == g))
        },
    );
    c.start("n");

    // n learns the three gateways' announces through o and dials two,
    // each at the address its announce carries. Which two is best-effort:
    // the table arrives one stream per origin, and a chosen gateway isn't
    // replaced by a nearer one learned later (spec/enroll.md §6).
    let links = [
        gateway_link(&c, "g1"),
        gateway_link(&c, "g2"),
        gateway_link(&c, "g3"),
    ];
    let up_gateways = |c: &Cluster| -> Vec<String> {
        let up = links_up(c, "n");
        links.iter().filter(|l| up.contains(l)).cloned().collect()
    };
    wait_until("n dials two gateways", Duration::from_secs(30), || {
        up_gateways(&c).len() == 2
    });
    // Two count: it chooses no third, and each admitted gateway connected once
    // without a duplicate redial replacing the initial connection.
    std::thread::sleep(Duration::from_secs(2));
    let chosen = up_gateways(&c);
    assert_eq!(chosen.len(), 2, "{:?}", links_up(&c, "n"));
    let st_n = status(&c, "n");
    for gw in &chosen {
        let pr = &st_n.readiness.peers[gw];
        assert_eq!(pr.connects, 1, "{gw} reconnected unexpectedly: {pr:?}");
        assert_eq!(pr.dial_attempts, 1, "{gw} dialed more than once: {pr:?}");
    }
    let unchosen = links.iter().find(|l| !chosen.contains(l)).unwrap();
    assert_eq!(dials(&c, "n", unchosen), 0, "{unchosen}");
    assert_no_link_state(&c, "n", unchosen);

    // Gateways never dial gateways: none has chosen one, though each
    // knows the others' announces.
    for g in ["g1", "g2", "g3"] {
        let peers = status(&c, g).readiness.peers;
        assert!(
            !peers.keys().any(|l| l.starts_with("gateway-")),
            "{g}: {peers:?}"
        );
    }

    // Resolve: this node if it offers the service; else the nearest
    // announcer (g1 or g3, whichever n has a link to; both if both, by
    // lower id); else none.
    let mut cn = c.client("n");
    let echo = [id(&c, "g1"), id(&c, "g3")];
    wait_until("n resolves echo", Duration::from_secs(10), || {
        cn.resolve("echo")
            .unwrap()
            .is_some_and(|r| echo.contains(&r))
    });
    assert_eq!(cn.resolve("home").unwrap(), Some(id(&c, "o")));
    assert_eq!(cn.resolve("nothing").unwrap(), None);
    assert!(cn.resolve("Bad_Name").is_err());
    assert_eq!(co.resolve("home").unwrap(), Some(id(&c, "o")));
    // From o, g1 is one hop and g3 two.
    assert_eq!(co.resolve("echo").unwrap(), Some(id(&c, "g1")));

    // n restarts, with o down so that nothing tells it of the gateways
    // first: its chosen gateways are dialed again from their rows, and
    // stay chosen when their links come up, before their announces arrive
    // (the route table is volatile).
    c.kill("n");
    c.kill("o");
    c.start("n");
    wait_until(
        "n dials its gateways again",
        Duration::from_secs(30),
        || {
            let up = links_up(&c, "n");
            chosen.iter().all(|l| up.contains(l))
        },
    );
    std::thread::sleep(Duration::from_secs(2));
    c.kill("n");
    let store = node::store::Store::open(&data_dir(&c, "n").join("node.db")).unwrap();
    let mut dialed: Vec<String> = store
        .peers()
        .unwrap()
        .into_iter()
        .filter(|p| p.dial && p.name.starts_with("gateway-"))
        .map(|p| p.name)
        .collect();
    dialed.sort();
    let mut want = chosen.clone();
    want.sort();
    assert_eq!(dialed, want);
}

#[test]
fn a_gateway_that_refuses_the_link_as_configured_on_both_sides_is_deselected() {
    // g dials o, and has a peer line to n at an address nothing listens
    // on: it dials n, so it refuses n's dial as configured on both sides.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g", "n"],
        &[("o", "g"), ("o", "n")],
        "cachedref",
    );
    gateway(&mut c, "g", &[]);
    let lo = IpAddr::from([127, 0, 0, 1]);
    let nowhere = SocketAddr::new(lo, reserve_port(lo));
    c.configure(
        "g",
        &format!(
            "peer n {} {} {nowhere}\n",
            hex(&id(&c, "n").0),
            common::IFACE
        ),
    );
    c.start_all();
    let link = gateway_link(&c, "g");
    // Refused once, deselected, not chosen again for a period, and leaves no link.
    wait_until("n deselects g", Duration::from_secs(30), || {
        deselected_count(&c, "n") >= 1
    });
    let log = std::fs::read_to_string(data_dir(&c, "n").join("node.log")).unwrap();
    assert!(log.contains("which dials this node too"), "{log}");
    assert!(log.contains("one announce period (refused"), "{log}");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(deselected_count(&c, "n"), 1);
    assert!(!links_up(&c, "n").contains(&link));
    assert_no_link_state(&c, "n", &link);
}

#[test]
fn a_gateway_at_another_nodes_port_is_refused_for_a_period() {
    // g announces o's QUIC listen address: n's TLS check rejects o's cert
    // for g's expected NodeId, which is a protocol refusal (full period skip).
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g", "n"],
        &[("o", "g"), ("o", "n")],
        "cachedref",
    );
    c.set_cred_flags("g", MAY_GATEWAY);
    c.configure("g", &format!("public {}\n", listen_of(&c, "o")));
    c.start_all();
    let link = gateway_link(&c, "g");
    wait_until("n deselects g", Duration::from_secs(30), || {
        deselected_count(&c, "n") >= 1
    });
    let log = std::fs::read_to_string(data_dir(&c, "n").join("node.log")).unwrap();
    assert!(log.contains("one announce period (refused"), "{log}");
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(deselected_count(&c, "n"), 1);
    assert!(!links_up(&c, "n").contains(&link));
    assert_no_link_state(&c, "n", &link);
}

#[test]
fn an_unreachable_gateway_backs_off_and_fails_over_to_another() {
    // g1 announces an unreachable address; g2 is healthy; n allows 1 gateway.
    // g1 is tried (closest or lower id), fails as unreachable (60s backoff),
    // and n immediately fails over to g2.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g1", "g2", "n"],
        &[("o", "g1"), ("o", "g2"), ("o", "n")],
        "cachedref",
    );
    let lo = IpAddr::from([127, 0, 0, 1]);
    let nowhere = SocketAddr::new(lo, reserve_port(lo));
    c.set_cred_flags("g1", MAY_GATEWAY);
    c.configure("g1", &format!("public {nowhere}\n"));
    c.configure("n", "gateways 1\n");
    c.start("o");
    c.start("g1");
    let g1_id = id(&c, "g1");
    let mut co = c.client("o");
    wait_until("o routes to g1", Duration::from_secs(30), || {
        co.status().unwrap().routes.iter().any(|(d, _)| *d == g1_id)
    });
    c.start("n");
    let link1 = gateway_link(&c, "g1");
    wait_until(
        "n deselects unreachable g1",
        Duration::from_secs(20),
        || deselected_count(&c, "n") >= 1,
    );
    let log = std::fs::read_to_string(data_dir(&c, "n").join("node.log")).unwrap();
    assert!(
        log.contains("skipped for 60s (unreachable, attempt 1"),
        "{log}"
    );
    assert_eq!(deselected_count(&c, "n"), 1);
    assert_no_link_state(&c, "n", &link1);

    // Bring up a healthy gateway g2: n immediately selects and connects to it.
    gateway(&mut c, "g2", &["gateway"]);
    c.start("g2");
    let link2 = gateway_link(&c, "g2");
    wait_until("n connects to healthy g2", Duration::from_secs(30), || {
        links_up(&c, "n").contains(&link2)
    });
    assert_eq!(dials(&c, "n", &link2), 1);
}

#[test]
fn a_gateway_at_a_name_is_looked_up_and_dialed() {
    // g announces its address as a DNS name; n looks it up and dials it.
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g", "n"],
        &[("o", "g"), ("o", "n")],
        "cachedref",
    );
    let port = listen_of(&c, "g").port();
    c.set_cred_flags("g", MAY_GATEWAY);
    c.configure("g", &format!("public localhost:{port}\nservice gateway\n"));
    c.start_all();
    let link = gateway_link(&c, "g");
    wait_until("n dials g by name", Duration::from_secs(30), || {
        links_up(&c, "n").contains(&link)
    });
    let mut cn = c.client("n");
    wait_until("n resolves gateway", Duration::from_secs(10), || {
        cn.resolve("gateway").unwrap() == Some(id(&c, "g"))
    });
    // Stored as the name, so a restart looks it up again.
    c.kill("n");
    let store = node::store::Store::open(&data_dir(&c, "n").join("node.db")).unwrap();
    let g = id(&c, "g");
    let row = store
        .peers()
        .unwrap()
        .into_iter()
        .find(|p| p.link.peer.0 == g.0)
        .expect("the gateway's row");
    assert_eq!(
        row.addr.map(|a| a.to_string()),
        Some(format!("localhost:{port}"))
    );
}

#[test]
fn a_gateway_whose_dial_fails_backs_off() {
    // g announces an address nothing listens on.
    let lo = IpAddr::from([127, 0, 0, 1]);
    let nowhere = SocketAddr::new(lo, reserve_port(lo));
    skipped_on_unreachable(&nowhere.to_string());
}

#[test]
fn a_gateway_whose_name_does_not_look_up_backs_off() {
    // g announces a name that never resolves (RFC 6761).
    skipped_on_unreachable("nowhere.invalid:7");
}

/// A gateway announcing `public`, where n can't reach it, is dialed once,
/// deselected with unreachable backoff (60s initial), and stores no row.
fn skipped_on_unreachable(public: &str) {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g", "n"],
        &[("o", "g"), ("o", "n")],
        "cachedref",
    );
    c.set_cred_flags("g", MAY_GATEWAY);
    c.configure("g", &format!("public {public}\n"));
    c.start_all();
    let link = gateway_link(&c, "g");
    // The dial fails (the lookup fails, or a QUIC handshake times out
    // within its idle timeout); n deselects g, skips it with backoff, and
    // leaves no link in memory or in SQLite.
    wait_until("n deselects g", Duration::from_secs(30), || {
        deselected_count(&c, "n") >= 1
    });
    let log = std::fs::read_to_string(data_dir(&c, "n").join("node.log")).unwrap();
    assert!(
        log.contains("skipped for 60s (unreachable, attempt 1"),
        "{log}"
    );
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(deselected_count(&c, "n"), 1);
    assert!(!links_up(&c, "n").contains(&link));
    assert_no_link_state(&c, "n", &link);
    // Never admitted, so nothing of it was stored (spec/enroll.md §6).
    c.kill("n");
    let store = node::store::Store::open(&c.nodes[c.idx("n")].dir.join("node.db")).unwrap();
    let g = id(&c, "g");
    assert!(
        !store.peers().unwrap().iter().any(|p| p.link.peer.0 == g.0),
        "a peers row for the gateway that never admitted"
    );
}

#[test]
fn gateways_off_dials_none() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["o", "g", "n"],
        &[("o", "g"), ("o", "n")],
        "cachedref",
    );
    gateway(&mut c, "g", &["gateway"]);
    c.configure("n", "gateways 0\n");
    c.start_all();
    let mut cn = c.client("n");
    // n knows g's announce, and still doesn't dial it.
    wait_until("n resolves g", Duration::from_secs(30), || {
        cn.resolve("gateway").unwrap() == Some(id(&c, "g"))
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(dials(&c, "n", &gateway_link(&c, "g")), 0);
    assert_eq!(deselected_count(&c, "n"), 0);
    assert_no_link_state(&c, "n", &gateway_link(&c, "g"));
}

#[test]
fn made_up_and_unauthorized_gateway_announces_are_refused_at_ingress() {
    // Uncredentialed made-up origins and standard enrolled nodes (without
    // MAY_GATEWAY) announcing a public address (IP or DNS name) are refused
    // at Announce ingress (Unauthorized) and never enter route tables,
    // trigger DNS lookups, receive QUIC dials, or consume gateway slots.
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["o", "m", "std", "g", "n"],
        &[("o", "m"), ("o", "std"), ("o", "g"), ("o", "n")],
        "cachedref",
        "slack 0\nsweep 1\n",
    );
    // Origination node `o` is a gateway (0-byte cred); `std` configures
    // `public` without MAY_GATEWAY so its daemon warns and omits `addr`.
    gateway(&mut c, "o", &["gateway"]);
    c.configure(
        "std",
        &format!("public {}\nservice stdsvc\n", listen_of(&c, "std")),
    );
    c.start("o");
    c.start("std");
    c.start("n");
    let m = Fake::new(&c, "m");
    m.connect(&c, "o");

    let (o_id, std_id, n_id) = (id(&c, "o"), id(&c, "std"), id(&c, "n"));
    wait_until(
        "o and n settle baseline routes",
        Duration::from_secs(15),
        || {
            let o_routes = c.client("o").status().unwrap().routes;
            c.client("n").resolve("gateway").unwrap() == Some(o_id)
                && c.client("n").resolve("stdsvc").unwrap() == Some(std_id)
                && o_routes.iter().any(|(d, _)| *d == m.id)
                && o_routes.iter().any(|(d, _)| *d == std_id)
                && o_routes.iter().any(|(d, _)| *d == n_id)
        },
    );
    // `std` logged a warning and did not announce its public address; `n` never dialed it.
    let std_log = std::fs::read_to_string(data_dir(&c, "std").join("node.log")).unwrap();
    assert!(
        std_log.contains("lacks a MAY_GATEWAY credential"),
        "{std_log}"
    );
    assert_no_link_state(&c, "n", &gateway_link(&c, "std"));

    let baseline_peers = c.client("n").peers().unwrap();
    let baseline_readiness = status(&c, "n").readiness.peers.len();
    let baseline_o_routes = c.client("o").status().unwrap().routes.len();
    let baseline_n_routes = c.client("n").status().unwrap().routes.len();

    // 1. Made-up origins announcing an IP and a DNS name (without cred and with
    //    a forged self-signed cred) are all refused as Unauthorized by `o`.
    let bad_ip: Host = "[2001:db8::1]:4433".parse().unwrap();
    let bad_dns: Host = "spoof.invalid:4433".parse().unwrap();
    let mut bad_msgs = Vec::new();
    for (i, host) in [bad_ip.clone(), bad_dns.clone()].into_iter().enumerate() {
        let mut secret = [0u8; 32];
        secret[0] = (i + 1) as u8;
        let key = NodeKey::from_secret(secret);
        let origin = NodeId(key.node_id());
        let no_cred = Announce {
            seq: 1,
            addr: Some(host.clone()),
            services: Vec::new(),
            gateway_cred: None,
            metric: 1,
        }
        .encode()
        .unwrap();
        let forged = Credential::issue(&KeySigner(&key), key.public(), MAY_GATEWAY, 1);
        let with_forged = Announce {
            seq: 2,
            addr: Some(host),
            services: Vec::new(),
            gateway_cred: Some(cred::encode_compact(&forged)),
            metric: 1,
        }
        .encode()
        .unwrap();
        for (n, payload) in [(1, no_cred), (2, with_forged)] {
            bad_msgs.push(message(
                &key,
                true,
                Kind::Announce,
                origin,
                Dest::Neighbors,
                msg_id(origin, n),
                None,
                payload,
                0,
                60,
            ));
        }
    }

    // 2. Standard enrolled node `m` (flags = 0) announcing a public address
    //    with no cred or with its own flags=0 compact cred: refused as Unauthorized.
    let m_std_cred = c.network("m").chain[0];
    for (seq, gw_cred) in [(10, None), (11, Some(cred::encode_compact(&m_std_cred)))] {
        let payload = Announce {
            seq,
            addr: Some(bad_dns.clone()),
            services: Vec::new(),
            gateway_cred: gw_cred,
            metric: 0,
        }
        .encode()
        .unwrap();
        bad_msgs.push(message(
            &m.key,
            true,
            Kind::Announce,
            m.id,
            Dest::Neighbors,
            msg_id(m.id, seq),
            None,
            payload,
            0,
            60,
        ));
    }

    let replies = m.send(&c, "o", &bad_msgs);
    for (idx, r) in replies.iter().enumerate() {
        assert!(
            matches!(r, HopReply::Rejected { code, .. } if *code == Refusal::Unauthorized as u8),
            "bad announce {idx} should be Unauthorized, got {r:?}"
        );
    }

    // Neither `o` nor `n` added routes, dialed any made-up origin, or stored state.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        c.client("o").status().unwrap().routes.len(),
        baseline_o_routes
    );
    assert_eq!(
        c.client("n").status().unwrap().routes.len(),
        baseline_n_routes
    );
    assert_eq!(deselected_count(&c, "n"), 0);
    assert_eq!(c.client("n").peers().unwrap().len(), baseline_peers.len());
    assert_eq!(status(&c, "n").readiness.peers.len(), baseline_readiness);

    // 3. A genuine depth-1 MAY_GATEWAY gateway `g` (70-byte cred) connects cleanly.
    gateway(&mut c, "g", &["realgw"]);
    c.start("g");
    let link_g = gateway_link(&c, "g");
    wait_until(
        "n connects to real gateway g",
        Duration::from_secs(30),
        || links_up(&c, "n").contains(&link_g),
    );
    let pr = &status(&c, "n").readiness.peers[&link_g];
    assert_eq!(pr.connects, 1);
    assert_eq!(pr.dial_attempts, 1);

    c.kill("n");
    let store = node::store::Store::open(&data_dir(&c, "n").join("node.db")).unwrap();
    let stored = store.peers().unwrap();
    assert_eq!(
        stored.len(),
        1,
        "only real admitted gateway g stored: {stored:?}"
    );
    assert_eq!(stored[0].name, link_g);
}

#[test]
fn revoked_gateway_stops_being_accepted_and_dialed() {
    // A depth-1 MAY_GATEWAY node `g` is discovered and dialed by `n`; once the
    // origination node `o` revokes `g`, `n` drops its link and route to `g`,
    // and further gateway announces from `g` are refused as Revoked.
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["o", "m", "g", "n"],
        &[("o", "m"), ("o", "g"), ("o", "n")],
        "cachedref",
        "sweep 1\n",
    );
    gateway(&mut c, "g", &["realgw"]);
    c.start("o");
    c.start("g");
    c.start("n");

    let link_g = gateway_link(&c, "g");
    wait_until("n connects to gateway g", Duration::from_secs(30), || {
        links_up(&c, "n").contains(&link_g)
    });

    let g_id = id(&c, "g");
    let g_key = NodeKey::load_or_create(&c.nodes[c.idx("g")].dir.join("node.key")).unwrap();
    let g_cred = cred::encode_compact(&c.network("g").chain[0]);
    let g_addr = Host::Ip(listen_of(&c, "g"));

    // Origination node revokes `g`.
    c.client("o").revoke_node(g_id).unwrap();
    wait_until("n disconnects revoked g", Duration::from_secs(20), || {
        !links_up(&c, "n").contains(&link_g)
            && !c
                .client("n")
                .status()
                .unwrap()
                .routes
                .iter()
                .any(|(d, _)| *d == g_id)
    });

    // Injecting `g`'s signed gateway announce through `m` is now refused as Revoked.
    let m = Fake::new(&c, "m");
    m.connect(&c, "o");
    let payload = Announce {
        seq: 99,
        addr: Some(g_addr),
        services: vec!["realgw".into()],
        gateway_cred: Some(g_cred),
        metric: 1,
    }
    .encode()
    .unwrap();
    let ann = message(
        &g_key,
        true,
        Kind::Announce,
        g_id,
        Dest::Neighbors,
        msg_id(g_id, 99),
        None,
        payload,
        0,
        60,
    );
    let replies = m.send(&c, "o", &[ann]);
    assert!(
        matches!(replies[0], HopReply::Rejected { code, .. } if code == Refusal::Revoked as u8),
        "revoked gateway announce must be Revoked, got {:?}",
        replies[0]
    );
    std::thread::sleep(Duration::from_secs(2));
    assert!(!links_up(&c, "n").contains(&link_g));
}

#[test]
fn flapping_candidate_and_mid_flight_address_move_recover_cleanly() {
    // Regression test for candidate cancellation races:
    // 1) An authorized gateway `f` rapidly flaps `Announce` / `WITHDRAWN` 150 times
    //    with `.invalid` names without leaking tasks or links;
    // 2) Meanwhile real gateway `g` starts at a silent blackhole UDP socket
    //    (holding attempt 1 mid-handshake) and then re-announces its real port,
    //    cancelling attempt 1 and admitting cleanly on attempt 2.
    let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap();

    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["o", "m", "f", "g", "n"],
        &[("o", "m"), ("o", "g"), ("o", "n")],
        "cachedref",
        "sweep 1\n",
    );
    gateway(&mut c, "o", &["gateway"]);
    c.set_cred_flags("f", MAY_GATEWAY);
    gateway(&mut c, "g", &["realgw"]);
    // Give n 3 gateway slots: 1 for `o`, 1 held mid-handshake by `g` at blackhole,
    // and 1 hit by rapid `Announce`/`WITHDRAWN` flapping from `m` directly to `n`.
    c.configure("n", "gateways 3\n");
    c.start("o");
    c.start("n");

    let m = Fake::new(&c, "m");
    m.connect(&c, "n");

    let o_id = id(&c, "o");
    wait_until("n routes to o", Duration::from_secs(15), || {
        c.client("n").resolve("gateway").unwrap() == Some(o_id)
    });

    // Inject g's initial announce at the silent blackhole UDP socket directly
    // from m -> n (seq = 10) so n starts candidate attempt 1 (8s handshake timeout).
    let g_key = NodeKey::load_or_create(&c.nodes[c.idx("g")].dir.join("node.key")).unwrap();
    let g_id = id(&c, "g");
    let g_cred = cred::encode_compact(&c.network("g").chain[0]);
    let g_blackhole = Announce {
        seq: 10,
        addr: Some(Host::Ip(blackhole_addr)),
        services: vec!["realgw".into()],
        gateway_cred: Some(g_cred),
        metric: 5,
    }
    .encode()
    .unwrap();
    m.send(
        &c,
        "n",
        &[message(
            &g_key,
            true,
            Kind::Announce,
            g_id,
            Dest::Neighbors,
            msg_id(g_id, 10),
            None,
            g_blackhole,
            0,
            60,
        )],
    );
    wait_until(
        "n learns g's initial blackhole announce",
        Duration::from_secs(10),
        || c.client("n").resolve("realgw").unwrap() == Some(g_id),
    );

    // Flap authorized gateway `f` with `.invalid` 150 times directly into `n`
    // while g's attempt 1 is still mid-handshake on `blackhole`.
    let flap_key = NodeKey::load_or_create(&c.nodes[c.idx("f")].dir.join("node.key")).unwrap();
    let flap_origin = id(&c, "f");
    let flap_cred = cred::encode_compact(&c.network("f").chain[0]);
    let bad_name: Host = "flap.invalid:4433".parse().unwrap();
    let mut flaps = Vec::with_capacity(300);
    for k in 0..150u64 {
        let up_payload = Announce {
            seq: 2 * k + 1,
            addr: Some(bad_name.clone()),
            services: Vec::new(),
            gateway_cred: Some(flap_cred),
            metric: 5,
        }
        .encode()
        .unwrap();
        let down_payload = Announce {
            seq: 2 * k + 2,
            addr: Some(bad_name.clone()),
            services: Vec::new(),
            gateway_cred: Some(flap_cred),
            metric: WITHDRAWN,
        }
        .encode()
        .unwrap();
        flaps.push(message(
            &flap_key,
            true,
            Kind::Announce,
            flap_origin,
            Dest::Neighbors,
            msg_id(flap_origin, 2 * k + 1),
            None,
            up_payload,
            0,
            60,
        ));
        flaps.push(message(
            &flap_key,
            true,
            Kind::Announce,
            flap_origin,
            Dest::Neighbors,
            msg_id(flap_origin, 2 * k + 2),
            None,
            down_payload,
            0,
            60,
        ));
    }
    m.send(&c, "n", &flaps);

    // Start real `g` and announce its real listen address (seq = 11) before the
    // 8s blackhole handshake times out: n cancels attempt 1 at the 1s sweep and
    // admits cleanly on attempt 2 without falsely skipping g.
    c.start("g");
    let g_real = Announce {
        seq: 11,
        addr: Some(Host::Ip(listen_of(&c, "g"))),
        services: vec!["realgw".into()],
        gateway_cred: Some(g_cred),
        metric: 5,
    }
    .encode()
    .unwrap();
    m.send(
        &c,
        "n",
        &[message(
            &g_key,
            true,
            Kind::Announce,
            g_id,
            Dest::Neighbors,
            msg_id(g_id, 11),
            None,
            g_real,
            0,
            60,
        )],
    );

    let link_g = gateway_link(&c, "g");
    wait_until(
        "n connects to g after address move",
        Duration::from_secs(30),
        || links_up(&c, "n").contains(&link_g),
    );
    let pr = &status(&c, "n").readiness.peers[&link_g];
    assert_eq!(pr.connects, 1);
    assert_eq!(pr.dial_attempts, 1);
    assert_no_link_state(&c, "n", &format!("gateway-{}", hex(&flap_origin.0[..4])));
}
