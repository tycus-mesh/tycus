//! Messages both ways between a node whose radio is the application's
//! (`lora app`, spec/app.md §8: a phone's RNode over Bluetooth or USB) and
//! a node on a serial RNode: unicast, then publishes in a group alice
//! roots and bob joins over the radio (as a conversation's). bob is the
//! phone: embedded in a process of
//! its own (one node per process; this test's process holds alice and
//! runs bob in a child process of this same test), his RNode's bytes
//! carried by the test as the app carries them. alice is a `node`
//! process.
//!
//! Then bob's interface is turned off and on again, as a phone's RNode
//! lost and back, for 5 s and for 60 s on the RNodes: it resumes
//! (spec/link.md, Stopping and starting an interface), so a message goes
//! each way at once, bob at the boot epoch he had, and to alice his link
//! never comes up a second time.
//!
//! `m8` runs on the test medium, with the suites. `h8` runs on two real
//! RNodes and transmits, so it is ignored and runs by hand, as h1:
//!
//! ```text
//! TYCUS_RNODE_A=/dev/serial/by-id/<alice's> TYCUS_RNODE_B=/dev/serial/by-id/<bob's> \
//! TYCUS_LORA="freq 915000000 bw 125000 sf 9 cr 5 txp 0 duty 1" \
//!   cargo test -p node --release --test h8_app_radio -- --ignored --nocapture --test-threads=1
//! ```

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use common::app_radio::{carry, carry_serial};
use common::{Cluster, status};
use identity::NodeKey;
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, NodeId};
use node::app::Client;
use node::config::NodeConfig;
use node::crypto::KeySigner;
use node::daemon::{self, Paths};
use node_testkit::{APP, RADIO};

/// bob's application radio's binding.
const BINDING: &str = "ble:6F1C";
/// Messages each way.
const EACH_WAY: u8 = 4;

/// What bob's process is told by the test process.
struct Bob {
    dir: PathBuf,
    cfg: PathBuf,
    /// A Unix socket (a fake RNode) or a serial port.
    rnode: String,
    serial: bool,
    alice: NodeId,
    bob: NodeId,
    alice_sock: PathBuf,
    /// The group admin's key file (alice's).
    admin_key: PathBuf,
    bind: Duration,
    deliver: Duration,
    /// How long bob's interface is off, each time (s).
    stops: Vec<u64>,
    tag: String,
}

impl Bob {
    fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).unwrap();
        let secs = |k: &str| Duration::from_secs(var(k).parse().unwrap());
        Self {
            dir: var("H8_DIR").into(),
            cfg: var("H8_CFG").into(),
            rnode: var("H8_RNODE"),
            serial: var("H8_SERIAL") == "1",
            alice: NodeId(node::config::unhex16(&var("H8_ALICE")).unwrap()),
            bob: NodeId(node::config::unhex16(&var("H8_BOB")).unwrap()),
            alice_sock: var("H8_ALICE_SOCK").into(),
            admin_key: var("H8_ADMIN_KEY").into(),
            bind: secs("H8_BIND_S"),
            deliver: secs("H8_DELIVER_S"),
            stops: var("H8_STOPS_S")
                .split(',')
                .map(|s| s.parse().unwrap())
                .collect(),
            tag: var("H8_TAG"),
        }
    }

    fn report(&self, what: &str, value: impl std::fmt::Display) {
        println!("H {} h8 {what} {value}", self.tag);
    }
}

fn wait(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) -> Duration {
    let t0 = Instant::now();
    while !f() {
        assert!(t0.elapsed() < timeout, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
    t0.elapsed()
}

/// Send `payload` on `from` to `dest` and wait for `to` to deliver it;
/// the time from send to delivery.
fn deliver(
    from: &mut Client,
    to: &mut Client,
    dest: NodeId,
    payload: &[u8],
    within: Duration,
) -> Duration {
    let t0 = Instant::now();
    from.send_to(dest, payload.to_vec(), None).unwrap();
    loop {
        assert!(
            t0.elapsed() < within,
            "never delivered {payload:?}: sender {:?}, receiver {:?}",
            from.status().unwrap().radio,
            to.status().unwrap().radio,
        );
        if let Some(d) = to.next(Duration::from_millis(50)).unwrap() {
            to.ack(d.src, d.msg_id).unwrap();
            assert_eq!(d.payload, payload, "something else delivered");
            return t0.elapsed();
        }
    }
}

/// Publish `payload` on `from` in group `tag` and wait for `to` to
/// deliver it; the time from send to delivery.
fn publish(
    from: &mut Client,
    to: &mut Client,
    tag: GroupTag,
    payload: &[u8],
    within: Duration,
) -> Duration {
    let t0 = Instant::now();
    from.send(tag, payload.to_vec()).unwrap();
    loop {
        assert!(
            t0.elapsed() < within,
            "never delivered {payload:?} in the group: sender {:?} {:?}, receiver {:?}",
            from.status().unwrap().pending_by_kind,
            from.status().unwrap().radio,
            to.status().unwrap().radio,
        );
        if let Some(d) = to.next(Duration::from_millis(50)).unwrap() {
            to.ack(d.src, d.msg_id).unwrap();
            assert_eq!(d.payload, payload, "something else delivered");
            return t0.elapsed();
        }
    }
}

/// bob's process: his node, his radio carried to his RNode, and messages
/// each way once he and alice have each other bound.
fn bob_run(b: &Bob) {
    let text = std::fs::read_to_string(&b.cfg).unwrap();
    let node = daemon::spawn(
        NodeConfig::parse(&text).unwrap(),
        Paths {
            data: b.dir.clone(),
        },
    )
    .unwrap();
    let mut bob = node.connect(APP).unwrap();
    let _carrier = if b.serial {
        carry_serial(node.clone(), RADIO, b.rnode.clone())
    } else {
        carry(node.clone(), RADIO, b.rnode.clone().into())
    };
    let mut alice = Client::wait(&b.alice_sock, APP, Duration::from_secs(10)).unwrap();
    let bob_id = b.bob;
    let (on_bob, on_alice) = (
        format!("{RADIO}-{}", node::config::hex(&b.alice.0)),
        format!("{RADIO}-{}", node::config::hex(&bob_id.0)),
    );
    let t = wait("bound both ways", b.bind, || {
        bob.status().unwrap().is_up(&on_bob) && alice.status().unwrap().is_up(&on_alice)
    });
    b.report("bind_s", format!("{:.1}", t.as_secs_f64()));
    for i in 0..EACH_WAY {
        // First byte 0x40: an application payload (spec/app.md §3).
        let payload = [0x40, b'b', i];
        let d = deliver(&mut bob, &mut alice, b.alice, &payload, b.deliver);
        b.report("bob->alice.deliver_s", format!("{:.1}", d.as_secs_f64()));
        let payload = [0x40, b'a', i];
        let d = deliver(&mut alice, &mut bob, bob_id, &payload, b.deliver);
        b.report("alice->bob.deliver_s", format!("{:.1}", d.as_secs_f64()));
    }
    wait("bob's outbox empty", b.deliver, || {
        bob.status().unwrap().pending_outbox == 0
    });

    // A group alice roots, as a conversation's: bob joins over the radio
    // and publishes, as the phone does.
    let admin = NodeKey::load_or_create(&b.admin_key).unwrap();
    let cap = |node: NodeId, right| Capability::issue_with(&KeySigner(&admin), 1, node, right, 1);
    let tag = GroupTag::derive(&admin.public(), 1);
    for (cl, id) in [(&mut alice, b.alice), (&mut bob, bob_id)] {
        cl.subscribe(tag, vec![b.alice], Some(cap(id, Right::Subscribe)), vec![])
            .unwrap();
        cl.grant_publish(cap(id, Right::Publish)).unwrap();
    }
    let t = wait("bob's join settled", b.deliver, || {
        bob.status().unwrap().pending_outbox == 0
    });
    b.report("join_s", format!("{:.1}", t.as_secs_f64()));
    for i in 0..EACH_WAY {
        let payload = [0x40, b'B', i];
        let d = publish(&mut bob, &mut alice, tag, &payload, b.deliver);
        b.report(
            "group.bob->alice.deliver_s",
            format!("{:.1}", d.as_secs_f64()),
        );
        let payload = [0x40, b'A', i];
        let d = publish(&mut alice, &mut bob, tag, &payload, b.deliver);
        b.report(
            "group.alice->bob.deliver_s",
            format!("{:.1}", d.as_secs_f64()),
        );
    }

    // bob's interface off and on again, as his RNode lost and back: it
    // resumes, so a message goes each way at once, and alice sees no
    // restart.
    let line = NodeConfig::parse(&text)
        .unwrap()
        .interfaces
        .into_iter()
        .find_map(|i| match i {
            node::config::Interface::Lora(l) => Some(l),
            _ => None,
        })
        .expect("bob's radio line");
    let boot = |bob: &mut Client| bob.status().unwrap().radio[RADIO].boot;
    let came_up = |alice: &mut Client| alice.status().unwrap().readiness.peers[&on_alice].connects;
    for stop in &b.stops {
        wait("nothing owed either way", b.deliver, || {
            bob.status().unwrap().pending_outbox == 0 && alice.status().unwrap().pending_outbox == 0
        });
        let (epoch, seen) = (boot(&mut bob), came_up(&mut alice));
        assert!(epoch.is_some(), "bob's interface is started");
        let mut off = line.clone();
        off.off = true;
        node.set_radio(off).unwrap();
        assert_eq!(boot(&mut bob), None, "off");
        std::thread::sleep(Duration::from_secs(*stop));
        node.set_radio(line.clone()).unwrap();
        let t0 = Instant::now();
        let t = wait("bob's interface started again", b.bind, || {
            boot(&mut bob).is_some()
        });
        b.report(
            &format!("off_{stop}s.started_s"),
            format!("{:.1}", t.as_secs_f64()),
        );
        deliver(&mut bob, &mut alice, b.alice, &[0x40, b'r', 0], b.deliver);
        let d = t0.elapsed().as_secs_f64();
        b.report(
            &format!("off_{stop}s.bob->alice.delivered_s"),
            format!("{d:.1}"),
        );
        let d = deliver(&mut alice, &mut bob, bob_id, &[0x40, b'r', 1], b.deliver);
        b.report(
            &format!("off_{stop}s.alice->bob.deliver_s"),
            format!("{:.1}", d.as_secs_f64()),
        );
        assert_eq!(boot(&mut bob), epoch, "bob resumed at his epoch");
        assert_eq!(came_up(&mut alice), seen, "alice saw no restart");
    }
    b.report("bob.radio", format!("{:?}", bob.status().unwrap().radio));
    b.report(
        "alice.radio",
        format!("{:?}", alice.status().unwrap().radio),
    );
}

/// alice on `rnodes.0` (or the test medium), bob's radio the
/// application's, carried to `rnodes.1` (or the test medium).
fn app_radio_both_ways(test: &str, rnodes: Option<(String, String)>, settings: &str) {
    if std::env::var("H8_RUN").is_ok() {
        return bob_run(&Bob::from_env());
    }
    let mut c = Cluster::new(common::NODE_BIN, &["alice", "bob"], &[], "cachedref");
    let (bob_rnode, serial, tag, bind, deliver, stops) = match &rnodes {
        Some((a, b)) => {
            c.radio_hw(&[("alice", a), ("bob", b)], settings);
            let sf: String = settings
                .split_whitespace()
                .skip_while(|w| *w != "sf")
                .nth(1)
                .unwrap()
                .to_owned();
            (b.clone(), true, format!("sf{sf}"), 240, 180, "5,60")
        }
        None => {
            c.radio(&["alice", "bob"]);
            let air = c.air.as_ref().unwrap();
            let path = air.path(c.radio_addr("bob"));
            (
                path.display().to_string(),
                false,
                "mem".to_owned(),
                90,
                40,
                "1,5",
            )
        }
    };
    // bob's radio line names the application's device, not his RNode.
    let bob = &c.nodes[c.idx("bob")];
    let text: String = std::fs::read_to_string(&bob.cfg_path)
        .unwrap()
        .lines()
        .map(
            |l| match l.strip_prefix(&format!("interface {RADIO} lora {bob_rnode} ")) {
                Some(rest) => format!("interface {RADIO} lora app {BINDING} {rest}\n"),
                None => format!("{l}\n"),
            },
        )
        .collect();
    assert!(text.contains(" lora app "), "{text}");
    NodeConfig::parse(&text).unwrap();
    std::fs::write(&bob.cfg_path, &text).unwrap();
    c.start("alice");
    let bob = &c.nodes[c.idx("bob")];
    let alice = &c.nodes[c.idx("alice")];
    let env = [
        ("H8_RUN", "1".to_owned()),
        ("H8_DIR", bob.dir.display().to_string()),
        ("H8_CFG", bob.cfg_path.display().to_string()),
        ("H8_RNODE", bob_rnode),
        ("H8_SERIAL", if serial { "1" } else { "0" }.to_owned()),
        ("H8_ALICE", node::config::hex(&alice.id.0)),
        ("H8_BOB", node::config::hex(&bob.id.0)),
        (
            "H8_ALICE_SOCK",
            alice.dir.join("app.sock").display().to_string(),
        ),
        (
            "H8_ADMIN_KEY",
            c.nodes[c.admin].dir.join("node.key").display().to_string(),
        ),
        ("H8_BIND_S", bind.to_string()),
        ("H8_DELIVER_S", deliver.to_string()),
        ("H8_STOPS_S", stops.to_owned()),
        ("H8_TAG", tag),
    ];
    let ok = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--include-ignored"])
        .envs(env.iter().map(|(k, v)| (k, v)))
        .status()
        .unwrap()
        .success();
    assert!(
        ok,
        "bob's run failed; alice: {:?}",
        status(&c, "alice").radio
    );
}

#[test]
fn m8_app_radio_both_ways() {
    app_radio_both_ways("m8_app_radio_both_ways", None, node_testkit::MEM_LORA);
}

#[test]
#[ignore = "transmits on real radios"]
fn h8_app_radio_both_ways() {
    let env = |k: &str| {
        std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set (see the module doc)"))
    };
    if std::env::var("H8_RUN").is_ok() {
        return app_radio_both_ways("h8_app_radio_both_ways", None, "");
    }
    app_radio_both_ways(
        "h8_app_radio_both_ways",
        Some((env("TYCUS_RNODE_A"), env("TYCUS_RNODE_B"))),
        &env("TYCUS_LORA"),
    );
}
