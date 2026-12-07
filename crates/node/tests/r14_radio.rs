//! R4b B2: LoRa links between real daemons, over the testkit's radio
//! medium (`node_testkit::Air`: each LoRa interface's serial path is the
//! medium's socket). Neighbors are bound by their LinkHello, each hop is
//! answered by a Reply frame once the receiver's step is durable
//! (spec/net.md, Custody, datagram links), and a neighbor on LoRa and QUIC
//! is one neighbor whose traffic takes the cheaper live link.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{Cluster, drain, expect, relay, status};
use mesh_core::NodeId;
use mesh_core::msg::Right;
use node::config::NodeConfig;
use node_testkit::reserve_port;

/// Wait until `f` holds, or fail with `what`.
fn wait(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Data attempts `node` started over its link named `link`.
fn data_over(c: &Cluster, node: &str, link: &str) -> u64 {
    status(c, node)
        .hops
        .attempts
        .get(&format!("link:{link}/data"))
        .copied()
        .unwrap_or(0)
}

/// LinkHellos `node` made for its radio interfaces.
fn hellos(c: &Cluster, node: &str) -> u64 {
    status(c, node)
        .hops
        .attempts
        .get("linkhello")
        .copied()
        .unwrap_or(0)
}

/// Replies `node` received, by name ("accepted", "no_reply", ...).
fn received(c: &Cluster, node: &str, what: &str) -> u64 {
    status(c, node)
        .hops
        .received
        .get(what)
        .copied()
        .unwrap_or(0)
}

/// `names` on the radio only (each also has its QUIC interface, with no
/// peers), started, every pair bound.
fn radio_only(names: &[&str]) -> Cluster {
    let mut c = Cluster::new(common::NODE_BIN, names, &[], "cachedref");
    c.radio(names);
    c
}

fn bind_all(c: &Cluster, names: &[&str]) {
    for a in names {
        for b in names {
            if a != b {
                c.wait_radio(a, b, true, Duration::from_secs(90));
            }
        }
    }
}

/// The boot epoch `name`'s radio interface last took (its database, read
/// while the node is stopped).
#[cfg(feature = "test-failpoints")]
fn boot_of(c: &Cluster, name: &str) -> u16 {
    let s = node::store::Store::open(&c.nodes[c.idx(name)].dir.join("node.db")).unwrap();
    let v = s
        .get(&format!("boot:{}", node_testkit::RADIO))
        .unwrap()
        .expect("a boot counter");
    u16::from_be_bytes(v.try_into().unwrap())
}

/// The receiver dies after its step is durable and before its Reply: the
/// sender hears no reply, keeps the message, and sends it again; the
/// receiver, restarted at a new boot epoch and bound again, answers the
/// repeat as a duplicate. The application sees it once.
///
/// A receiver is handed the message at once (spec/link.md, Receiving data),
/// so bob can die before his feedback slot as well as after it. After it,
/// his ACK is out: alice's reply wait runs out, a lost hop, and she offers
/// the message again in a new transfer. Before it, alice hears nothing and
/// sends the round again, and bob, back and bound, may take one of those
/// rounds: then no hop was ever lost. Either way bob answers a repeat as a
/// duplicate, and alice's one entry is accepted once.
#[cfg(feature = "test-failpoints")]
#[test]
fn a_radio_hop_is_answered_only_once_durable() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start("alice");
    c.start_with("bob", Some("recv_before_reply:data"));
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    c.client("alice")
        .send_to(bob, b"over the air".to_vec(), None)
        .unwrap();
    assert!(
        c.wait_exit("bob", Duration::from_secs(30)),
        "bob never took it"
    );
    // Taken by bob, durably, but never answered: still owed.
    assert_eq!(status(&c, "alice").pending_outbox, 1);
    assert_eq!(received(&c, "alice", "accepted"), 0);
    // Restarted, bob broadcasts its hello within one shortest interval,
    // and its new epoch resets alice's timer: bound both ways again well
    // before alice's reply wait ends and she offers the message again.
    // (Sooner, her repeat would find bob not yet bound to her, be ignored
    // and given up on: lost, and offered again.)
    c.start("bob");
    expect(&c, "bob", &[b"over the air"], Duration::from_secs(90));
    wait("alice's entry accepted", Duration::from_secs(90), || {
        status(&c, "alice").pending_outbox == 0
    });
    let r = status(&c, "alice").hops.received;
    assert_eq!(received(&c, "alice", "accepted"), 1, "{r:?}");
    let a = status(&c, "bob").hops.answered;
    assert!(a.get("duplicate").copied().unwrap_or(0) >= 1, "{a:?}");
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

/// The receiver is killed while the sender has unicast queued for it, and
/// stays bound at the sender: the sender's link gives up on it, which is a
/// lost hop (spec/net.md, Custody, "Given up"). The messages stay owed and
/// are offered again, ignored while the restarted receiver hasn't bound
/// the sender yet, until it takes each of them, once.
#[test]
fn a_receiver_given_up_on_gets_what_was_queued_when_back() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    c.kill("bob");
    for m in [b"m1", b"m2", b"m3"] {
        c.client("alice").send_to(bob, m.to_vec(), None).unwrap();
    }
    wait("alice gave up on bob", Duration::from_secs(60), || {
        received(&c, "alice", "no_reply") >= 1
    });
    assert_eq!(status(&c, "alice").pending_outbox, 3, "still owed");
    c.start("bob");
    expect(&c, "bob", &[b"m1", b"m2", b"m3"], Duration::from_secs(120));
    wait("alice's entries accepted", Duration::from_secs(60), || {
        status(&c, "alice").pending_outbox == 0
    });
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
}

/// The sender dies after its neighbor accepted, before recording it: its
/// row survives, and so does its radio neighbor. Restarted at the next
/// boot epoch, it binds the neighbor again (its new epoch resets the
/// neighbor's hello timer), offers the message again and has it accepted as a
/// duplicate; traffic then flows both ways at the new epoch.
#[cfg(feature = "test-failpoints")]
#[test]
fn a_restart_takes_a_new_epoch_rebinds_and_keeps_custody() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_with("alice", Some("sender_before_record:data"));
    c.start("bob");
    bind_all(&c, &["alice", "bob"]);
    let (alice, bob) = (c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id);
    let _ = c.client("alice").send_to(bob, b"m1".to_vec(), None);
    assert!(
        c.wait_exit("alice", Duration::from_secs(30)),
        "alice never heard bob's reply"
    );
    assert_eq!(boot_of(&c, "alice"), 0);
    c.start("alice");
    bind_all(&c, &["alice", "bob"]);
    wait("alice's entry accepted", Duration::from_secs(60), || {
        status(&c, "alice").pending_outbox == 0
    });
    c.client("alice")
        .send_to(bob, b"m2".to_vec(), None)
        .unwrap();
    c.client("bob")
        .send_to(alice, b"m3".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"m1", b"m2"], Duration::from_secs(60));
    expect(&c, "alice", &[b"m3"], Duration::from_secs(60));
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
    c.kill("alice");
    assert_eq!(boot_of(&c, "alice"), 1, "one boot epoch per boot");
}

/// A node revoked from the network loses its radio bindings: the
/// origination node drops them at once, a neighbor that was away gets the
/// record when its LinkHello's digest differs, and the revoked node's
/// LinkHellos bind nothing afterwards.
#[test]
fn a_revoked_node_loses_its_radio_bindings() {
    let names = ["o", "a", "x"];
    let mut c = radio_only(&names);
    c.start_all();
    bind_all(&c, &names);
    let x: NodeId = c.nodes[c.idx("x")].id;
    let holds = |c: &Cluster, on: &str| status(c, on).net_revoked.contains(&x);
    c.kill("a");
    c.client("o").revoke_node(x).unwrap();
    c.wait_radio("o", "x", false, Duration::from_secs(10));
    // a comes back: its LinkHello's digest differs from o's, and o sends it
    // the record, which unbinds x there too.
    c.start("a");
    // a's new epoch resets o's hello timer: bound within a few intervals.
    c.wait_radio("a", "o", true, Duration::from_secs(90));
    wait("a holds the record", Duration::from_secs(60), || {
        holds(&c, "a")
    });
    c.wait_radio("a", "x", false, Duration::from_secs(10));
    // x restarts and says hello again: refused.
    c.kill("x");
    c.start("x");
    std::thread::sleep(Duration::from_secs(5));
    for on in ["o", "a"] {
        let up: Vec<String> = status(&c, on)
            .links_up
            .into_iter()
            .map(|l| l.name)
            .collect();
        assert!(!up.contains(&c.radio_link_name("x")), "{on}: {up:?}");
    }
}

/// alice and bob on LoRa and on QUIC (bob dials alice through a relay this
/// test can cut). QUIC is the cheaper link and carries their traffic; when
/// it drops, the traffic moves to LoRa with nothing lost; when it returns,
/// back to QUIC.
#[test]
fn a_neighbor_on_lora_and_quic_fails_over_both_ways() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "bob"],
        &[("alice", "bob")],
        "cachedref",
    );
    c.radio(&["alice", "bob"]);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let lo = IpAddr::from([127, 0, 0, 1]);
    let open = Arc::new(AtomicBool::new(true));
    let via = SocketAddr::new(lo, reserve_port(lo));
    let target = node_testkit::listen_of(&c, "alice");
    relay(&rt, via, target, open.clone());
    let path = c.nodes[c.idx("bob")].cfg_path.clone();
    let mut cfg = NodeConfig::load(&path).unwrap();
    cfg.peers[0].addr = via.into();
    std::fs::write(&path, cfg.render()).unwrap();
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    let quic = c.link_name("alice", "bob");
    let lora = c.radio_link_name("bob");

    // Both up: QUIC carries it.
    c.client("alice")
        .send_to(bob, b"q1".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"q1"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", &quic) >= 1);
    assert_eq!(data_over(&c, "alice", &lora), 0, "nothing over LoRa");

    // QUIC drops: what alice sends meanwhile waits on it until QUIC gives
    // the connection up, then goes over LoRa.
    open.store(false, Ordering::SeqCst);
    for m in [b"q2", b"q3"] {
        c.client("alice").send_to(bob, m.to_vec(), None).unwrap();
    }
    expect(&c, "bob", &[b"q2", b"q3"], Duration::from_secs(90));
    assert!(data_over(&c, "alice", &lora) >= 2, "moved to LoRa");
    let up: Vec<String> = status(&c, "alice")
        .links_up
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert!(!up.contains(&quic) && up.contains(&lora), "{up:?}");

    // QUIC returns: back to it by cost.
    open.store(true, Ordering::SeqCst);
    wait("QUIC back", Duration::from_secs(60), || {
        status(&c, "alice").is_up(&quic)
    });
    let (q0, l0) = (data_over(&c, "alice", &quic), data_over(&c, "alice", &lora));
    c.client("alice")
        .send_to(bob, b"q4".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"q4"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", &quic) > q0, "back on QUIC");
    assert_eq!(data_over(&c, "alice", &lora), l0, "not over LoRa");
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
}

/// Make the radio links of `names` cheaper than QUIC (cost 1), before
/// they start.
fn cheap_lora(c: &Cluster, names: &[&str]) {
    for n in names {
        let path = c.nodes[c.idx(n)].cfg_path.clone();
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text.replace(
            &format!(" hello {}", node_testkit::HELLO_S),
            &format!(" hello {} cost 1", node_testkit::HELLO_S),
        );
        std::fs::write(&path, text).unwrap();
    }
}

/// Times `on`'s link named `link` came up (its readiness).
fn connects(c: &Cluster, on: &str, link: &str) -> u64 {
    status(c, on)
        .readiness
        .peers
        .get(link)
        .map_or(0, |p| p.connects)
}

/// A LinkHello from a neighbor already bound at the same epoch changes
/// nothing (spec/net.md, LinkHello, "Link-up"): the link came up once,
/// however many hellos followed.
#[test]
fn repeat_hellos_dont_bring_a_radio_link_up_again() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    // Hello intervals start at 4 s and double: several more of each.
    std::thread::sleep(Duration::from_secs(30));
    for (on, peer) in [("alice", "bob"), ("bob", "alice")] {
        let n = connects(&c, on, &c.radio_link_name(peer));
        assert_eq!(n, 1, "{on}: its radio link to {peer} came up {n} times");
    }
}

/// alice and bob on QUIC and on LoRa, LoRa the cheaper. When the radio
/// is cut, alice's link gives up on bob once, as silent: his binding goes
/// down, and what she has for him goes over QUIC at once, not to a dead
/// radio neighbor again and again. Back in range, a message from bob
/// that lists her proves he hears her, and LoRa carries her traffic
/// again.
#[test]
fn a_lora_cut_moves_traffic_to_quic_at_once() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "bob"],
        &[("alice", "bob")],
        "cachedref",
    );
    c.radio(&["alice", "bob"]);
    cheap_lora(&c, &["alice", "bob"]);
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    bind_all(&c, &["alice", "bob"]);
    let (alice, bob) = (c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id);
    let quic = c.link_name("alice", "bob");
    let lora = c.radio_link_name("bob");

    // LoRa carries it.
    c.client("alice")
        .send_to(bob, b"l1".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"l1"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", &lora) >= 1);
    assert_eq!(data_over(&c, "alice", &quic), 0, "nothing over QUIC");

    // Cut: DOWN_AFTER LoRa attempts given up on (the binding goes down at
    // the third silent give-up in a row), then QUIC, promptly.
    c.cut_radio("alice", "bob", true);
    let l0 = data_over(&c, "alice", &lora);
    let t0 = Instant::now();
    c.client("alice")
        .send_to(bob, b"q1".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"q1"], Duration::from_secs(60));
    let took = t0.elapsed();
    assert!(took < Duration::from_secs(50), "took {took:?}");
    assert!(data_over(&c, "alice", &quic) >= 1, "moved to QUIC");
    let up: Vec<String> = status(&c, "alice")
        .links_up
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert!(up.contains(&quic) && !up.contains(&lora), "{up:?}");
    // Nothing more goes to the dead radio neighbor, though more is sent.
    for m in [b"q2", b"q3"] {
        c.client("alice").send_to(bob, m.to_vec(), None).unwrap();
    }
    expect(&c, "bob", &[b"q2", b"q3"], Duration::from_secs(20));
    std::thread::sleep(Duration::from_secs(5));
    let l1 = data_over(&c, "alice", &lora);
    let down_after = mesh_link::ident::DOWN_AFTER as u64;
    assert!(
        l1 - l0 <= down_after,
        "{} attempts over the cut radio",
        l1 - l0
    );

    // In range again: bob's LoRa link to alice never went down, and what he
    // sends her over it lists her, which proves he hears her.
    c.cut_radio("alice", "bob", false);
    c.client("bob")
        .send_to(alice, b"b1".to_vec(), None)
        .unwrap();
    expect(&c, "alice", &[b"b1"], Duration::from_secs(20));
    c.wait_radio("alice", "bob", true, Duration::from_secs(10));
    c.client("alice")
        .send_to(bob, b"l2".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"l2"], Duration::from_secs(20));
    assert!(data_over(&c, "alice", &lora) > l1, "back on LoRa");
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
}

/// A radio neighbor heard from not at all for the silence horizon (short
/// here) is unbound, with nothing sent to it: silence, not a give-up.
/// What it sends once back in range is ignored until it binds again,
/// which its give-up on us brings about; then it arrives.
#[test]
fn a_silent_radio_neighbor_is_unbound_after_the_horizon() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_with_env("alice", &[("NODE_SILENCE_S", "8")]);
    c.start("bob");
    bind_all(&c, &["alice", "bob"]);
    let alice = c.nodes[c.idx("alice")].id;
    c.cut_radio("alice", "bob", true);
    // Unbound when alice's hello timer next fires past the horizon.
    c.wait_radio("alice", "bob", false, Duration::from_secs(180));
    assert_eq!(received(&c, "alice", "no_reply"), 0, "nothing given up on");
    // bob's horizon is the default: alice is still bound there.
    assert!(status(&c, "bob").is_up(&c.radio_link_name("alice")));
    c.cut_radio("alice", "bob", false);
    c.client("bob")
        .send_to(alice, b"back".to_vec(), None)
        .unwrap();
    expect(&c, "alice", &[b"back"], Duration::from_secs(120));
    c.wait_radio("alice", "bob", true, Duration::from_secs(10));
    assert!(drain(&c, "alice", Duration::from_secs(3)).is_empty());
}

/// alice and bob on QUIC and on LoRa, LoRa the cheaper; carol on LoRa.
/// bob hears alice, but alice doesn't hear bob. bob gives up on alice as
/// silent, twice in a row (DOWN_AFTER), and her binding stays down while
/// he hears her talk to carol (frames that don't prove she hears him): his
/// traffic for her stays on QUIC instead of flapping back onto the radio
/// at each of her frames. Only a LinkHello of hers brings it up again, for
/// DOWN_AFTER more give-ups each: how many she sends meanwhile depends on
/// her hello timer and the run's pace, so they are counted.
#[test]
fn a_one_way_radio_link_does_not_flap() {
    let names = ["alice", "bob", "carol"];
    let mut c = Cluster::new(common::NODE_BIN, &names, &[("alice", "bob")], "cachedref");
    c.radio(&names);
    cheap_lora(&c, &["alice", "bob"]);
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    bind_all(&c, &names);
    let alice = c.nodes[c.idx("alice")].id;
    let (quic, lora) = (c.link_name("bob", "alice"), c.radio_link_name("alice"));
    let air = &c.air.as_ref().expect("a radio medium").medium;
    air.cut_one_way(c.radio_addr("bob"), c.radio_addr("alice"), true);
    let h_start = hellos(&c, "alice");
    c.client("bob")
        .send_to(alice, b"b0".to_vec(), None)
        .unwrap();
    // Each hello of hers between his give-ups resets the silent counter and
    // costs up to DOWN_AFTER more give-ups (11 to 16 s each plus retry
    // backoff).
    // A later hello can revive the link during any round, not just b0.
    // Give every delivery the same budget for those silent radio attempts
    // before QUIC takes over; the attempt bounds below still detect flaps.
    let delivery_timeout = Duration::from_secs(210);
    expect(&c, "alice", &[b"b0"], delivery_timeout);
    let down_after = mesh_link::ident::DOWN_AFTER as u64;
    let h_b0 = hellos(&c, "alice") - h_start + 1;
    // DOWN_AFTER give-ups put her binding down; each hello of hers meanwhile
    // brings it up for up to DOWN_AFTER more.
    let gave_up = received(&c, "bob", "no_reply");
    assert!(
        (down_after..=down_after * (h_b0 + 1)).contains(&gave_up),
        "given up on {gave_up} times ({h_b0} hellos)"
    );
    let (q0, l0) = (data_over(&c, "bob", &quic), data_over(&c, "bob", &lora));
    let h0 = hellos(&c, "alice");
    // carol and bob take turns: each of carol's messages has alice's ACK
    // and Reply to carol on the air, heard by bob, before bob sends again.
    let mut got = std::collections::BTreeSet::new();
    let mut receive = |want: &[u8]| {
        let deadline = Instant::now() + delivery_timeout;
        while !got.contains(want) {
            assert!(
                Instant::now() < deadline,
                "alice never got {want:?}; bob: {} QUIC attempts, {} radio attempts, \
                 {} no replies; alice: {} hellos",
                data_over(&c, "bob", &quic),
                data_over(&c, "bob", &lora),
                received(&c, "bob", "no_reply"),
                hellos(&c, "alice"),
            );
            got.extend(drain(&c, "alice", Duration::from_millis(300)));
        }
    };
    let rounds = 10u8;
    for i in 0..rounds {
        c.client("carol")
            .send_to(alice, vec![b'c', i], None)
            .unwrap();
        receive(&[b'c', i]);
        c.client("bob")
            .send_to(alice, vec![b'b', i + 1], None)
            .unwrap();
        receive(&[b'b', i + 1]);
    }
    let (q1, l1) = (data_over(&c, "bob", &quic), data_over(&c, "bob", &lora));
    // Made in the meantime, plus one made just before and broadcast after.
    let hellos = hellos(&c, "alice") - h0 + 1;
    assert!(q1 - q0 >= u64::from(rounds), "over QUIC");
    // Each LinkHello of alice's in the meantime costs DOWN_AFTER, and her
    // frames to carol nothing. A flap would cost one per round, so the
    // rounds bound holds however many hellos she sent.
    assert!(
        l1 - l0 <= down_after * hellos && l1 - l0 < u64::from(rounds),
        "{} attempts over the one-way radio in {rounds} rounds, {hellos} hellos",
        l1 - l0
    );
}

/// Join attempts `node` has started.
fn joins(c: &Cluster, node: &str) -> u64 {
    status(c, node)
        .hops
        .attempts
        .get("subscribe")
        .copied()
        .unwrap_or(0)
}

/// alice roots a group; bob, a member on the radio only, is her branch.
/// When the radio is cut, alice's link gives up on bob as silent, and at
/// the second give-up in a row (DOWN_AFTER) his binding goes down. The branch stays, because he is still bound
/// (spec/net.md, Neighbors and links). What alice publishes meanwhile is
/// owed to it, and reaches bob once he is heard again, with no rejoin.
#[test]
fn a_child_given_up_on_keeps_its_branch() {
    let mut c = radio_only(&["alice", "bob"]);
    // No soft-state refresh within the test: any join after the first
    // would be a rejoin, and a branch alice dropped would stay gone.
    for n in ["alice", "bob"] {
        let path = c.nodes[c.idx(n)].cfg_path.clone();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("\nrefresh 30\n", "\nrefresh 600\n")).unwrap();
    }
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let roots = vec![alice];
    for m in ["alice", "bob"] {
        let mut cl = c.client(m);
        cl.subscribe(
            tag,
            roots.clone(),
            Some(c.cap(m, Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
        cl.grant_publish(c.cap(m, Right::Publish, 1)).unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
    c.client("alice").send(tag, b"g1".to_vec()).unwrap();
    expect(&c, "bob", &[b"g1"], Duration::from_secs(20));
    let joined = joins(&c, "bob");

    // Cut: alice gives up on bob, retries g2 by custody and gives up
    // again, and at that second give-up in a row he goes down at her end.
    c.cut_radio("alice", "bob", true);
    c.client("alice").send(tag, b"g2".to_vec()).unwrap();
    c.wait_radio("alice", "bob", false, Duration::from_secs(60));
    assert!(received(&c, "alice", "no_reply") >= 2);
    // Sent while bob is down: owed to his branch, which is still there.
    c.client("alice").send(tag, b"g3".to_vec()).unwrap();
    std::thread::sleep(Duration::from_secs(2));

    // In range again: bob's data for alice lists her, which proves he
    // hears her. His branch takes what it is owed.
    c.cut_radio("alice", "bob", false);
    c.client("bob")
        .send_to(alice, b"b1".to_vec(), None)
        .unwrap();
    expect(&c, "alice", &[b"b1"], Duration::from_secs(20));
    c.wait_radio("alice", "bob", true, Duration::from_secs(10));
    expect(&c, "bob", &[b"g2", b"g3"], Duration::from_secs(30));
    c.client("alice").send(tag, b"g4".to_vec()).unwrap();
    expect(&c, "bob", &[b"g4"], Duration::from_secs(20));
    assert_eq!(joins(&c, "bob"), joined, "bob never rejoined");
}

/// alice and bob on the radio only. The radio is cut and alice has a
/// message for bob: she gives up on him twice in a row (DOWN_AFTER) and
/// his binding goes down. From then on she sends him nothing (spec/net.md,
/// LinkHello, "Liveness"): what she owes him waits. Back in range, bob has
/// nothing to send her, so only his next LinkHello proves he hears her;
/// her link to him comes up on it and the message goes out, with no
/// further give-up. (The
/// simulator models this: `nothing_is_sent_to_a_down_binding_until_its_
/// neighbor_proves_it_hears` in sim/crates/mesh.)
#[test]
fn what_is_owed_to_a_down_radio_neighbor_waits_for_its_hello() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    let lora = c.radio_link_name("bob");
    c.cut_radio("alice", "bob", true);
    c.client("alice")
        .send_to(bob, b"m1".to_vec(), None)
        .unwrap();
    c.wait_radio("alice", "bob", false, Duration::from_secs(90));
    let down_after = u64::from(mesh_link::ident::DOWN_AFTER);
    let sent = data_over(&c, "alice", &lora);
    assert_eq!(sent, down_after, "attempts until his binding went down");
    assert_eq!(received(&c, "alice", "no_reply"), down_after);
    // Down: no data transfers are sent to him while he is unreachable
    // (only lightweight pair-keyed probes with exponential backoff).
    std::thread::sleep(Duration::from_secs(40));
    assert_eq!(status(&c, "alice").pending_outbox, 1, "still owed");
    assert_eq!(data_over(&c, "alice", &lora), sent, "sent while down");
    // In range again. bob has nothing to send alice; alice's lightweight
    // Probe elicits bob's Pong (or his hello arrives first), reviving the
    // binding promptly without waiting out Imax.
    c.cut_radio("alice", "bob", false);
    c.wait_radio("alice", "bob", true, Duration::from_secs(180));
    expect(&c, "bob", &[b"m1"], Duration::from_secs(30));
    wait("alice's entries accepted", Duration::from_secs(30), || {
        status(&c, "alice").pending_outbox == 0
    });
    assert_eq!(received(&c, "alice", "no_reply"), down_after);
}

/// Group data over the radio carries the publisher's capability by
/// reference once the neighbor accepted it in full (spec/net.md,
/// Capabilities on the way). bob loses his cache with nothing alice can
/// see but a restart (a state reset): her reference is refused in his
/// Reply, she sends the message again in full, and what follows goes by
/// reference again. Every message arrives once.
#[test]
fn a_radio_neighbor_that_lost_its_cache_gets_the_capability_again() {
    let mut c = radio_only(&["alice", "bob"]);
    for n in ["alice", "bob"] {
        let path = c.nodes[c.idx(n)].cfg_path.clone();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("\nrefresh 30\n", "\nrefresh 600\n")).unwrap();
    }
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("alice")].id];
    for m in ["alice", "bob"] {
        let mut cl = c.client(m);
        cl.subscribe(
            tag,
            roots.clone(),
            Some(c.cap(m, Right::Subscribe, 1)),
            vec![],
        )
        .unwrap();
        cl.grant_publish(c.cap(m, Right::Publish, 1)).unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
    let unknown = |c: &Cluster| received(c, "alice", "unknown_cap_ref");
    let settled = |c: &Cluster| {
        wait("alice's entries accepted", Duration::from_secs(60), || {
            status(c, "alice").pending_outbox == 0
        });
    };
    // In full, then by reference: 162 bytes fewer for the same text
    // (114 B capability->ref + 32 B omitted source key + 16 B omitted dest in net v5).
    let taken = |c: &Cluster| {
        let h = status(c, "bob").hops;
        (h.taken, h.taken_bytes)
    };
    let mut sizes = Vec::new();
    for g in [b"g1", b"g2", b"g3"] {
        let before = taken(&c);
        c.client("alice").send(tag, g.to_vec()).unwrap();
        expect(&c, "bob", &[g], Duration::from_secs(30));
        settled(&c);
        let after = taken(&c);
        // Only when nothing else arrived meanwhile (an announce, a join).
        if after.0 - before.0 == 1 {
            sizes.push((g[1], after.1 - before.1));
        }
    }
    assert_eq!(unknown(&c), 0);
    let size = |g: u8| sizes.iter().find(|(x, _)| *x == g).map(|(_, n)| *n);
    if let (Some(full), Some(by_ref)) = (size(b'1'), size(b'2').or(size(b'3'))) {
        assert_eq!(full - by_ref, 162, "{sizes:?}");
    }

    // bob's state is reset while he is stopped: his cache is gone, his
    // membership stays.
    c.kill("bob");
    let n = &c.nodes[c.idx("bob")];
    let o = std::process::Command::new(common::NODE_BIN)
        .arg("reset-state")
        .arg(&n.dir)
        .arg(&n.cfg_path)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    c.start("bob");
    bind_all(&c, &["alice", "bob"]);
    let mut got: Vec<Vec<u8>> = Vec::new();
    c.client("alice").send(tag, b"g4".to_vec()).unwrap();
    wait("bob got g4", Duration::from_secs(90), || {
        got.extend(drain(&c, "bob", Duration::from_secs(1)));
        got.contains(&b"g4".to_vec())
    });
    settled(&c);
    let refused = unknown(&c);
    println!("bob took {sizes:?} (message, bytes); references refused: {refused}");
    assert!(refused >= 1, "alice's reference was refused");
    // Accepted in full again: references from here on.
    c.client("alice").send(tag, b"g5".to_vec()).unwrap();
    wait("bob got g5", Duration::from_secs(60), || {
        got.extend(drain(&c, "bob", Duration::from_secs(1)));
        got.contains(&b"g5".to_vec())
    });
    settled(&c);
    assert_eq!(unknown(&c), refused, "no further refusal");
    got.extend(drain(&c, "bob", Duration::from_secs(2)));
    for g in [b"g4", b"g5"] {
        let n = got.iter().filter(|m| m.as_slice() == g).count();
        assert_eq!(n, 1, "once each: {got:?}");
    }
}

/// A neighbor reached over QUIC first, which sent its table there, keeps
/// its route offers when its first LoRa binding comes: only a new boot
/// epoch, or another node at its address, drops them (spec/net.md,
/// Routing, A restarted neighbor).
#[test]
fn a_first_radio_binding_keeps_the_routes_learned_over_quic() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "bob", "carol"],
        &[("alice", "bob"), ("bob", "carol")],
        "cachedref",
    );
    c.radio(&["alice", "bob"]);
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    let (bob, carol) = (c.nodes[c.idx("bob")].id, c.nodes[c.idx("carol")].id);
    let via_bob = |c: &Cluster| status(c, "alice").routes.contains(&(carol, bob));
    assert!(via_bob(&c), "alice routes to carol through bob over QUIC");
    bind_all(&c, &["alice", "bob"]);
    std::thread::sleep(Duration::from_secs(2));
    assert!(via_bob(&c), "the binding kept bob's offers");
    let mut m = vec![0x40];
    m.extend_from_slice(b"to carol");
    c.client("alice").send_to(carol, m.clone(), None).unwrap();
    expect(&c, "carol", &[&m], Duration::from_secs(20));
}
