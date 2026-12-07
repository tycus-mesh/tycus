//! Radio settings without a restart (spec/app.md §8, Off and Changing its
//! settings; spec/link.md, Stopping and starting an interface, "A settings
//! change" and "Off"). bob is a node embedded in this process with an
//! application's radio (`lora app`), off at start; alice is a `node`
//! process on the testkit's fake RNodes (`node_testkit::Air`). The test
//! plays bob's application: it carries his RNode's bytes to his fake
//! RNode, and attaches again whenever the node ends the stream.
//!
//! One test per binary: the node clock starts once per process.

mod common;

use std::time::Duration;

use common::app_radio::carry;
use common::{Cluster, status, wait_until};
use node::app::Client;
use node::config::{InterfaceId, LoraDevice, LoraInterface, NodeConfig};
use node::daemon::{self, Paths};
use node_testkit::{APP, HELLO_S, MEDIUM, RADIO};

/// bob's `lora app` line at address `addr` on `medium`.
fn line(medium: &str, addr: u16) -> LoraInterface {
    LoraInterface {
        id: InterfaceId::new(RADIO).unwrap(),
        device: LoraDevice::App("ble:r17".into()),
        txp: 14,
        addr: Some(addr),
        medium: medium.to_owned(),
        overrides: Default::default(),
        off: false,
        cost: None,
        hello_s: Some(HELLO_S),
    }
}

/// bob's radio interface's status.
fn radio(bob: &mut Client) -> node::app::RadioStats {
    bob.status()
        .unwrap()
        .radio
        .remove(RADIO)
        .expect("bob's radio")
}

fn boot(bob: &mut Client) -> Option<u16> {
    radio(bob).boot
}

/// Wait until alice and bob each have the other bound on the radio.
fn bound(c: &Cluster, bob: &mut Client) {
    c.wait_radio("alice", "bob", true, Duration::from_secs(60));
    let alice = c.radio_link_name("alice");
    wait_until("bob binds alice", Duration::from_secs(60), || {
        bob.status().unwrap().is_up(&alice)
    });
}

/// alice sends bob `msg`, which he receives.
fn deliver(c: &Cluster, bob: &mut Client, msg: &[u8]) {
    let id = c.nodes[c.idx("bob")].id;
    c.client("alice").send_to(id, msg.to_vec(), None).unwrap();
    let d = bob
        .next(Duration::from_secs(60))
        .unwrap()
        .expect("delivered");
    assert_eq!(d.payload, msg);
    bob.ack(d.src, d.msg_id).unwrap();
}

#[test]
fn radio_settings_apply_at_once_and_an_off_interface_waits_for_them() {
    let mut c = Cluster::new(common::NODE_BIN, &["alice", "bob"], &[], "cachedref");
    c.radio(&["alice", "bob"]);
    // bob's interface is the application's, and off.
    let cfg_path = c.nodes[c.idx("bob")].cfg_path.clone();
    let text: String = std::fs::read_to_string(&cfg_path)
        .unwrap()
        .lines()
        .map(|l| {
            if l.starts_with(&format!("interface {RADIO} lora")) {
                format!(
                    "interface {RADIO} lora app ble:r17 txp 14 addr 2 medium {MEDIUM} off \
                     hello {HELLO_S}\n"
                )
            } else {
                format!("{l}\n")
            }
        })
        .collect();
    std::fs::write(&cfg_path, &text).unwrap();
    c.start("alice");
    let dir = c.nodes[c.idx("bob")].dir.clone();
    let node = daemon::spawn(NodeConfig::parse(&text).unwrap(), Paths { data: dir }).unwrap();
    let mut bob = node.connect(APP).unwrap();
    let air = c.air.as_ref().unwrap();
    let _carrier = carry(node.clone(), RADIO, air.path(c.radio_addr("bob")));

    // Off: not started, nothing bound, though a stream is attached.
    std::thread::sleep(Duration::from_secs(2 * u64::from(HELLO_S)));
    assert_eq!(boot(&mut bob), None, "off");
    assert!(status(&c, "alice").links_up.is_empty());

    // A line the node can't take changes nothing: a medium it doesn't
    // hold, a parameter out of range, another binding.
    let e = node.set_radio(line("nope", 2)).unwrap_err();
    assert!(format!("{e:#}").contains("doesn't hold"), "{e:#}");
    let mut bad = line(MEDIUM, 2);
    bad.overrides.spreading_factor = Some(13);
    let e = node.set_radio(bad).unwrap_err();
    assert!(format!("{e:#}").contains("spreading factor"), "{e:#}");
    let mut bad = line(MEDIUM, 2);
    bad.device = LoraDevice::App("ble:other".into());
    let e = node.set_radio(bad).unwrap_err();
    assert!(format!("{e:#}").contains("its device is"), "{e:#}");
    assert_eq!(boot(&mut bob), None, "still off");

    // On: it starts at its first boot epoch (off took none), binds and
    // carries.
    node.set_radio(line(MEDIUM, 2)).unwrap();
    wait_until("bob's radio started", Duration::from_secs(30), || {
        boot(&mut bob).is_some()
    });
    assert_eq!(boot(&mut bob), Some(0));
    bound(&c, &mut bob);
    deliver(&c, &mut bob, b"m1");

    // A new address: a new boot epoch, rebinding there, and delivery.
    node.set_radio(line(MEDIUM, 7)).unwrap();
    wait_until("bob's radio restarted", Duration::from_secs(30), || {
        boot(&mut bob) == Some(1)
    });
    bound(&c, &mut bob);
    deliver(&c, &mut bob, b"m2");

    // alice's address by mistake: a collision, naming her. Moving off it
    // clears what was seen there.
    let alice = c.nodes[c.idx("alice")].id;
    node.set_radio(line(MEDIUM, c.radio_addr("alice"))).unwrap();
    wait_until("bob reports the collision", Duration::from_secs(60), || {
        radio(&mut bob)
            .collisions
            .iter()
            .any(|(n, k)| *n == alice && *k >= 1)
    });
    node.set_radio(line(MEDIUM, 9)).unwrap();
    let r = radio(&mut bob);
    assert!(r.collisions.is_empty(), "{:?}", r.collisions);
    wait_until("bob's radio restarted", Duration::from_secs(30), || {
        boot(&mut bob) == Some(3)
    });
    bound(&c, &mut bob);
    deliver(&c, &mut bob, b"m3");

    // The transmit power alone, then off and on: still the same link, so
    // each start resumes at the epoch it had, and to alice bob's link
    // never comes up again.
    let link = c.radio_link_name("bob");
    let came_up = |c: &Cluster| status(c, "alice").readiness.peers[&link].connects;
    let seen = came_up(&c);
    let mut quiet = line(MEDIUM, 9);
    quiet.txp = 10;
    node.set_radio(quiet.clone()).unwrap();
    assert_eq!(boot(&mut bob), None, "stopped for the change");
    wait_until("bob's radio resumed", Duration::from_secs(30), || {
        boot(&mut bob) == Some(3)
    });
    deliver(&c, &mut bob, b"m4");
    quiet.off = true;
    node.set_radio(quiet.clone()).unwrap();
    assert_eq!(boot(&mut bob), None, "off");
    quiet.off = false;
    node.set_radio(quiet).unwrap();
    wait_until("bob's radio resumed", Duration::from_secs(30), || {
        boot(&mut bob) == Some(3)
    });
    deliver(&c, &mut bob, b"m5");
    assert_eq!(came_up(&c), seen, "alice saw no restart");
}
