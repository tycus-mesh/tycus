//! Radio A2: a LoRa interface stops when its radio is lost and resumes
//! when the radio is back: it keeps its bindings, its boot epoch and its
//! sequence counter, so its neighbors see no restart (spec/link.md,
//! Stopping and starting an interface). The node keeps running. The radios are the testkit's fake RNodes
//! (`node_testkit::Air`), which the daemon runs the RNode protocol over,
//! and which a test can unplug.

mod common;

use std::time::{Duration, Instant};

use common::{Cluster, drain, expect, status, wait_until};
use node_testkit::RADIO;

/// `node`'s radio interface's boot epoch, while it is started.
fn boot(c: &Cluster, node: &str) -> Option<u16> {
    status(c, node).radio[RADIO].boot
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

/// How often `node`'s radio link to `peer` came up: once per binding
/// that is new or at a new boot epoch, and once per binding up again.
fn came_up(c: &Cluster, node: &str, peer: &str) -> u64 {
    let link = c.radio_link_name(peer);
    let peers = status(c, node).readiness.peers;
    peers.get(&link).map_or(0, |p| p.connects)
}

/// Unplug `node`'s RNode and wait until its interface has stopped.
fn unplug(c: &Cluster, node: &str) {
    c.plug_radio(node, false);
    wait_until("the interface stopped", Duration::from_secs(10), || {
        boot(c, node).is_none()
    });
}

/// Plug `node`'s RNode in and wait until its interface has started.
fn plug(c: &Cluster, node: &str) {
    c.plug_radio(node, true);
    wait_until("the interface started", Duration::from_secs(30), || {
        boot(c, node).is_some()
    });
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

/// alice and bob on QUIC and on LoRa, LoRa the cheaper. alice's RNode is
/// unplugged while her transfer to bob is in flight: she keeps running,
/// her interface stops, the attempt is lost and the message, still owed,
/// goes over QUIC. Plugged in again, the interface resumes at the boot
/// epoch it had, bob still bound, and LoRa carries her traffic again; to
/// bob her link never came up a second time.
#[test]
fn a_lost_radio_stops_its_interface_and_starts_it_when_back() {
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
    assert_eq!(boot(&c, "alice"), Some(0));
    let seen_by_bob = came_up(&c, "bob", "alice");
    let bob = c.nodes[c.idx("bob")].id;
    let quic = c.link_name("alice", "bob");
    let lora = c.radio_link_name("bob");

    // bob can't hear her, so her transfer stays in flight; once it has
    // started, her RNode goes.
    c.cut_radio("alice", "bob", true);
    c.client("alice")
        .send_to(bob, b"m1".to_vec(), None)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while data_over(&c, "alice", &lora) == 0 {
        assert!(Instant::now() < deadline, "never sent over LoRa");
        std::thread::sleep(Duration::from_millis(10));
    }
    c.plug_radio("alice", false);
    expect(&c, "bob", &[b"m1"], Duration::from_secs(30));
    // bob delivers m1 before he answers alice's hop, so she settles her
    // entry a moment after his app has it.
    wait_until("alice's entry accepted", Duration::from_secs(10), || {
        status(&c, "alice").pending_outbox == 0
    });
    let st = status(&c, "alice");
    assert_eq!(st.radio[RADIO].boot, None, "her interface stopped");
    assert!(st.is_up(&quic) && !st.is_up(&lora), "{:?}", st.links_up);
    assert!(data_over(&c, "alice", &quic) >= 1, "moved to QUIC");
    assert!(received(&c, "alice", "no_reply") >= 1, "{:?}", st.hops);

    // Back: the same boot epoch, bound both ways, and LoRa again.
    c.cut_radio("alice", "bob", false);
    c.plug_radio("alice", true);
    wait_until(
        "alice's interface started again",
        Duration::from_secs(30),
        || boot(&c, "alice").is_some(),
    );
    assert_eq!(boot(&c, "alice"), Some(0), "the epoch it had");
    bind_all(&c, &["alice", "bob"]);
    let l0 = data_over(&c, "alice", &lora);
    c.client("alice")
        .send_to(bob, b"m2".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"m2"], Duration::from_secs(30));
    assert!(data_over(&c, "alice", &lora) > l0, "back on LoRa");
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
    assert_eq!(came_up(&c, "bob", "alice"), seen_by_bob, "no restart seen");
}

/// On the radio alone: alice's transfer to bob is in flight (he can't
/// hear her) when her RNode is unplugged. The message stays owed while her
/// interface is stopped, and goes to bob once it resumes.
#[test]
fn what_is_owed_waits_for_the_interface_to_start_again() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    let lora = c.radio_link_name("bob");
    c.cut_radio("alice", "bob", true);
    c.client("alice")
        .send_to(bob, b"owed".to_vec(), None)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while data_over(&c, "alice", &lora) == 0 {
        assert!(Instant::now() < deadline, "never sent over LoRa");
        std::thread::sleep(Duration::from_millis(10));
    }
    c.plug_radio("alice", false);
    wait_until("alice's interface stopped", Duration::from_secs(10), || {
        boot(&c, "alice").is_none()
    });
    c.cut_radio("alice", "bob", false);
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(status(&c, "alice").pending_outbox, 1, "owed");
    assert!(drain(&c, "bob", Duration::from_millis(100)).is_empty());

    c.plug_radio("alice", true);
    expect(&c, "bob", &[b"owed"], Duration::from_secs(90));
    assert_eq!(boot(&c, "alice"), Some(0));
    wait_until("alice's entry accepted", Duration::from_secs(60), || {
        status(&c, "alice").pending_outbox == 0
    });
    assert!(drain(&c, "bob", Duration::from_secs(2)).is_empty());
}

/// bob's RNode is missing when he starts: he runs anyway, his interface
/// stopped and at no boot epoch, trying the device again. Plugged in, the
/// interface starts at its first epoch: the failed tries took none.
#[test]
fn a_radio_missing_at_start_starts_its_interface_when_plugged_in() {
    let mut c = radio_only(&["alice", "bob"]);
    c.plug_radio("bob", false);
    c.start_all();
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(boot(&c, "bob"), None);
    assert!(status(&c, "alice").links_up.is_empty());

    c.plug_radio("bob", true);
    wait_until("bob's interface started", Duration::from_secs(40), || {
        boot(&c, "bob").is_some()
    });
    assert_eq!(boot(&c, "bob"), Some(0), "the first epoch");
    bind_all(&c, &["alice", "bob"]);
    let bob = c.nodes[c.idx("bob")].id;
    c.client("alice")
        .send_to(bob, b"hi".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"hi"], Duration::from_secs(30));
}

/// A device error about one frame (a failed transmission) loses only that
/// frame: the interface stays started. Any other device error is a lost
/// device: the interface stops, and resumes at its boot epoch once the
/// device opens again.
#[test]
fn only_a_device_error_beyond_one_frame_stops_the_interface() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let at = c.radio_addr("alice");
    let air = c.air.as_ref().unwrap();
    air.device_error(at, 0x02);
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(boot(&c, "alice"), Some(0), "a failed transmission");

    air.device_error(at, 0x01);
    wait_until("alice's interface stopped", Duration::from_secs(10), || {
        boot(&c, "alice").is_none()
    });
    wait_until("alice's interface resumed", Duration::from_secs(30), || {
        boot(&c, "alice") == Some(0)
    });
    bind_all(&c, &["alice", "bob"]);
}

/// alice's RNode is lost and returns. To bob nothing happened: her link
/// never comes up a second time, at no new epoch. Messages go both ways
/// at once, on the bindings each kept, with no LinkHello needed: alice's
/// reaches bob while she can't hear him at all, so no hello of his bound
/// him for her again.
#[test]
fn a_resumed_interface_is_no_restart_to_its_neighbor() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let (a, b) = (c.radio_addr("alice"), c.radio_addr("bob"));
    let ids = [c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id];
    let seen_by_bob = came_up(&c, "bob", "alice");
    let seen_by_alice = came_up(&c, "alice", "bob");
    assert_eq!(boot(&c, "alice"), Some(0));

    unplug(&c, "alice");
    assert!(status(&c, "alice").links_up.is_empty(), "her link is down");
    std::thread::sleep(Duration::from_secs(2));
    // She comes back deaf to bob: whatever she holds of him, she kept.
    let air = c.air.as_ref().unwrap();
    air.medium.cut_one_way(b, a, true);
    plug(&c, "alice");
    assert_eq!(boot(&c, "alice"), Some(0), "the epoch she had");
    c.client("alice")
        .send_to(ids[1], b"from alice".to_vec(), None)
        .unwrap();
    expect(&c, "bob", &[b"from alice"], Duration::from_secs(10));
    air.medium.cut_one_way(b, a, false);
    c.client("bob")
        .send_to(ids[0], b"from bob".to_vec(), None)
        .unwrap();
    expect(&c, "alice", &[b"from bob"], Duration::from_secs(10));
    for n in ["alice", "bob"] {
        wait_until("the entry is accepted", Duration::from_secs(60), || {
            status(&c, n).pending_outbox == 0
        });
    }
    assert_eq!(came_up(&c, "bob", "alice"), seen_by_bob, "no restart seen");
    assert_eq!(came_up(&c, "alice", "bob"), seen_by_alice + 1, "her own");
    assert_eq!(boot(&c, "alice"), Some(0));
    assert_eq!(boot(&c, "bob"), Some(0));
}

/// bob sends to alice while her interface is stopped: he gives up on her
/// twice and puts her binding down, the message still owed. When her
/// interface resumes, her LinkHello, a repeat at the epoch he bound,
/// brings his binding up again, and the message is delivered once.
#[test]
fn what_a_neighbor_queued_during_the_stop_is_delivered_after_it() {
    let mut c = radio_only(&["alice", "bob"]);
    c.start_all();
    bind_all(&c, &["alice", "bob"]);
    let alice = c.nodes[c.idx("alice")].id;
    unplug(&c, "alice");
    c.client("bob")
        .send_to(alice, b"queued".to_vec(), None)
        .unwrap();
    c.wait_radio("bob", "alice", false, Duration::from_secs(90));
    assert_eq!(status(&c, "bob").pending_outbox, 1, "owed");
    assert!(drain(&c, "alice", Duration::from_millis(100)).is_empty());

    plug(&c, "alice");
    expect(&c, "alice", &[b"queued"], Duration::from_secs(60));
    assert_eq!(boot(&c, "alice"), Some(0), "no new epoch");
    c.wait_radio("bob", "alice", true, Duration::from_secs(10));
    wait_until("bob's entry accepted", Duration::from_secs(60), || {
        status(&c, "bob").pending_outbox == 0
    });
    assert!(drain(&c, "alice", Duration::from_secs(2)).is_empty());
}

/// bob is given alice's address by mistake: each hears the other's
/// LinkHello for its own address, binds nothing, and reports the
/// collision, naming the other.
#[test]
fn an_address_collision_is_reported() {
    let mut c = radio_only(&["alice", "bob"]);
    let path = c.nodes[c.idx("bob")].cfg_path.clone();
    let text = std::fs::read_to_string(&path).unwrap();
    let (a, b) = (c.radio_addr("alice"), c.radio_addr("bob"));
    std::fs::write(
        &path,
        text.replace(&format!(" addr {b} "), &format!(" addr {a} ")),
    )
    .unwrap();
    c.start_all();
    let ids = [c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id];
    for (on, other) in [("alice", ids[1]), ("bob", ids[0])] {
        wait_until(
            &format!("{on} reports the collision"),
            Duration::from_secs(60),
            || {
                status(&c, on).radio[RADIO]
                    .collisions
                    .iter()
                    .any(|(n, k)| *n == other && *k >= 1)
            },
        );
        assert!(status(&c, on).links_up.is_empty(), "{on} bound nobody");
    }
}
