//! `lora app` interfaces added, removed and turned off while the node
//! runs, several at once, kept across a restart (spec/app.md §8, Adding
//! and removing, Off; spec/enroll.md §4, Overrides). bob is a node
//! embedded in a process of its own, with two application radios on two
//! fake RNodes (`node_testkit::Air`), one on each of two media, since at
//! most one interface is on per medium; alice is a `node` process with a
//! radio on each medium.
//!
//! An embedded node runs for the rest of its process, and the node clock
//! starts once per process: this test's process holds alice and the
//! medium, and runs bob in a child process of this same test, once, and
//! then again for the restart, as the application would (it keeps the
//! lines in bob's configuration).

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use common::app_radio::{Carrier, carry};
use common::{Cluster, wait_until};
use node::app::Client;
use node::config::{Interface, InterfaceId, LoraDevice, LoraInterface, NodeConfig};
use node::daemon::{self, Embedded, Paths};
use node_testkit::{APP, HELLO_S, MEDIUM, RADIO};

const TEST: &str = "lora_app_interfaces_are_added_removed_and_kept";

/// bob's two radios: name, binding, address on its medium (and its fake
/// RNode's), medium. Each is on a medium of its own.
const BLE: (&str, &str, u16, &str) = ("ble0", "ble:6F1C", 20, MEDIUM);
const USB: (&str, &str, u16, &str) = ("usb0", "usb:239a:8029:E2A1", 21, AIR2);

/// The second medium, and alice's radio on it.
const AIR2: &str = "air2";
const ALICE2: (&str, u16) = ("radio2", 3);

/// What a bob process is told by the test process.
struct Bob {
    dir: PathBuf,
    cfg: PathBuf,
    /// Each radio's fake RNode.
    ble: PathBuf,
    usb: PathBuf,
    /// alice's node id, hex, her process, and her application socket.
    alice: String,
    alice_pid: String,
    alice_sock: PathBuf,
}

impl Bob {
    fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).unwrap();
        Self {
            dir: var("R18_DIR").into(),
            cfg: var("R18_CFG").into(),
            ble: var("R18_BLE").into(),
            usb: var("R18_USB").into(),
            alice: var("R18_ALICE"),
            alice_pid: var("R18_ALICE_PID"),
            alice_sock: var("R18_ALICE_SOCK").into(),
        }
    }

    /// bob's node, from his configuration file, and a client of it.
    fn start(&self) -> (Embedded, Client) {
        let text = std::fs::read_to_string(&self.cfg).unwrap();
        let node = daemon::spawn(
            NodeConfig::parse(&text).unwrap(),
            Paths {
                data: self.dir.clone(),
            },
        )
        .unwrap();
        let client = node.connect(APP).unwrap();
        (node, client)
    }

    /// What bob calls his link to alice over `iface`.
    fn alice_on(&self, iface: &str) -> String {
        format!("{iface}-{}", self.alice)
    }

    /// Write bob's configuration with `node`'s interfaces, as the
    /// application keeps them.
    fn keep(&self, lines: &[&LoraInterface]) {
        let text = std::fs::read_to_string(&self.cfg).unwrap();
        let mut cfg = NodeConfig::parse(&text).unwrap();
        cfg.interfaces.retain(|i| !matches!(i, Interface::Lora(_)));
        cfg.interfaces
            .extend(lines.iter().map(|l| Interface::Lora((*l).clone())));
        std::fs::write(&self.cfg, cfg.render()).unwrap();
    }

    fn signal_alice(&self, sig: &str) {
        let ok = Command::new("kill")
            .args([&format!("-{sig}"), &self.alice_pid])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill -{sig} alice");
    }
}

/// A `lora app` line for radio `(name, binding, addr, medium)`.
fn line((name, binding, addr, medium): (&str, &str, u16, &str)) -> LoraInterface {
    LoraInterface {
        id: InterfaceId::new(name).unwrap(),
        device: LoraDevice::App(binding.into()),
        txp: 14,
        addr: Some(addr),
        medium: medium.into(),
        overrides: Default::default(),
        off: false,
        cost: None,
        hello_s: Some(HELLO_S),
    }
}

fn radio(bob: &mut Client, iface: &str) -> Option<node::app::RadioStats> {
    bob.status().unwrap().radio.remove(iface)
}

fn boot(bob: &mut Client, iface: &str) -> Option<u16> {
    radio(bob, iface).and_then(|r| r.boot)
}

fn wait_boot(bob: &mut Client, iface: &str, want: u16) {
    wait_until(
        &format!("{iface} started at boot {want}"),
        Duration::from_secs(30),
        || boot(bob, iface) == Some(want),
    );
}

fn wait_link(bob: &mut Client, link: &str, up: bool) {
    wait_until(
        &format!("{link} {}", if up { "up" } else { "down" }),
        Duration::from_secs(60),
        || bob.status().unwrap().is_up(link) == up,
    );
}

fn err(r: anyhow::Result<()>) -> String {
    format!("{:#}", r.unwrap_err())
}

/// bob's first run: both radios added and running at once, an override
/// applied, off and on, a removal refused over owed work and one allowed,
/// a name added again.
fn first_run(b: &Bob) {
    let (node, mut bob) = b.start();
    assert!(bob.status().unwrap().radio.is_empty(), "no radio yet");

    // Added: each starts once its stream is attached, at its first epoch.
    node.add_radio(line(BLE)).unwrap();
    let ble: Carrier = carry(node.clone(), BLE.0, b.ble.clone());
    wait_boot(&mut bob, BLE.0, 0);
    wait_link(&mut bob, &b.alice_on(BLE.0), true);
    // The second, with a parameter of its own: the RNode is set to it.
    let mut usb_line = line(USB);
    usb_line.overrides.spreading_factor = Some(8);
    node.add_radio(usb_line.clone()).unwrap();
    let usb = carry(node.clone(), USB.0, b.usb.clone());
    // With no counter of its own, one past the node's latest (ble0's).
    wait_boot(&mut bob, USB.0, 1);
    wait_link(&mut bob, &b.alice_on(USB.0), true);
    assert_eq!((ble.sf(), usb.sf()), (7, 8));
    assert!(
        bob.status().unwrap().is_up(&b.alice_on(BLE.0)),
        "both at once"
    );

    // What an add can't take changes nothing.
    let mut dup = line(("ble1", BLE.1, 30, MEDIUM));
    dup.off = true;
    let e = err(node.add_radio(dup.clone()));
    assert!(e.contains("have one binding"), "{e}");
    dup.device = LoraDevice::App("ble:other".into());
    dup.medium = "nope".into();
    let e = err(node.add_radio(dup.clone()));
    assert!(e.contains("doesn't hold"), "{e}");
    dup.medium = MEDIUM.into();
    dup.addr = Some(BLE.2);
    let e = err(node.add_radio(dup.clone()));
    assert!(e.contains("share address"), "{e}");
    let e = err(node.add_radio(line(BLE)));
    assert!(e.contains("already has an interface ble0"), "{e}");
    // A second interface on, on a medium where one is on: refused,
    // naming it (spec/app.md §8). Off, it is kept; turned on, refused.
    dup.addr = Some(30);
    dup.off = false;
    let e = err(node.add_radio(dup.clone()));
    assert!(
        e.contains("ble0 and ble1 are both on, on medium air") && e.contains("turn one"),
        "{e}"
    );
    assert!(radio(&mut bob, "ble1").is_none());
    dup.off = true;
    node.add_radio(dup.clone()).unwrap();
    dup.off = false;
    let e = err(node.set_radio(dup.clone()));
    assert!(e.contains("both on, on medium air"), "{e}");
    let mut moved = usb_line.clone();
    moved.medium = MEDIUM.into();
    let e = err(node.set_radio(moved));
    assert!(e.contains("both on, on medium air"), "{e}");
    assert_eq!(boot(&mut bob, "ble1"), None, "still off");
    node.remove_radio(&InterfaceId::new("ble1").unwrap())
        .unwrap();
    assert!(radio(&mut bob, "ble1").is_none());

    // Off: it stops and stays stopped, its stream still attached; on
    // again, it resumes at the epoch it had (spec/link.md, Off).
    usb_line.off = true;
    node.set_radio(usb_line.clone()).unwrap();
    wait_link(&mut bob, &b.alice_on(USB.0), false);
    assert_eq!(boot(&mut bob, USB.0), None);
    std::thread::sleep(Duration::from_secs(2 * u64::from(HELLO_S)));
    assert_eq!(boot(&mut bob, USB.0), None, "off takes no epoch");
    usb_line.off = false;
    node.set_radio(usb_line.clone()).unwrap();
    wait_boot(&mut bob, USB.0, 1);
    wait_link(&mut bob, &b.alice_on(USB.0), true);

    // Work owed to alice, who has stopped answering: removing one of the
    // two radios that reach her is allowed; removing the last is refused.
    b.signal_alice("STOP");
    let alice_id = node::config::unhex16(&b.alice).unwrap();
    bob.send_to(mesh_core::NodeId(alice_id), b"owed".to_vec(), None)
        .unwrap();
    wait_until("the message is owed", Duration::from_secs(10), || {
        let st = bob.status().unwrap();
        st.pending_by_kind
            .iter()
            .any(|(k, n)| k.ends_with("/data") && *n > 0)
    });
    ble.stop();
    node.remove_radio(&InterfaceId::new(BLE.0).unwrap())
        .unwrap();
    assert!(radio(&mut bob, BLE.0).is_none(), "removed");
    assert!(!bob.status().unwrap().is_up(&b.alice_on(BLE.0)));
    let e = err(node.remove_radio(&InterfaceId::new(USB.0).unwrap()));
    assert!(
        e.contains("messages are owed to") && e.contains("only over interface usb0"),
        "{e}"
    );
    assert!(radio(&mut bob, USB.0).is_some(), "kept");
    let e = err(node.remove_radio(&InterfaceId::new("nope").unwrap()));
    assert!(e.contains("no LoRa interface nope"), "{e}");

    // alice back: the work goes over the radio left.
    b.signal_alice("CONT");
    let mut alice = Client::wait(&b.alice_sock, APP, Duration::from_secs(10)).unwrap();
    let d = alice
        .next(Duration::from_secs(90))
        .unwrap()
        .expect("delivered");
    assert_eq!(d.payload, b"owed");
    alice.ack(d.src, d.msg_id).unwrap();

    // The removed name added again: it starts past every epoch the node
    // has taken (usb0's 1), not past its own 0, and alice is its neighbor
    // again.
    node.add_radio(line(BLE)).unwrap();
    let _ble = carry(node.clone(), BLE.0, b.ble.clone());
    wait_boot(&mut bob, BLE.0, 2);
    wait_link(&mut bob, &b.alice_on(BLE.0), true);

    // Kept for the next run: ble0 off, usb0 on with its override.
    let mut ble_line = line(BLE);
    ble_line.off = true;
    node.set_radio(ble_line.clone()).unwrap();
    wait_link(&mut bob, &b.alice_on(BLE.0), false);
    b.keep(&[&ble_line, &usb_line]);
}

/// bob's next run, from the lines kept: both interfaces back, the one off
/// still off, the other on its override at the node's next epoch (a node
/// restart resumes nothing).
fn second_run(b: &Bob) {
    let (node, mut bob) = b.start();
    let ble = carry(node.clone(), BLE.0, b.ble.clone());
    let usb = carry(node.clone(), USB.0, b.usb.clone());
    wait_boot(&mut bob, USB.0, 3);
    wait_link(&mut bob, &b.alice_on(USB.0), true);
    assert_eq!(usb.sf(), 8);
    assert_eq!(boot(&mut bob, BLE.0), None, "still off");
    // Turned on: the node's next epoch.
    node.set_radio(line(BLE)).unwrap();
    wait_boot(&mut bob, BLE.0, 4);
    wait_link(&mut bob, &b.alice_on(BLE.0), true);
    assert_eq!(ble.sf(), 7);
}

#[test]
fn lora_app_interfaces_are_added_removed_and_kept() {
    match std::env::var("R18_RUN").as_deref() {
        Ok("first") => return first_run(&Bob::from_env()),
        Ok("second") => return second_run(&Bob::from_env()),
        _ => {}
    }
    let mut c = Cluster::new(common::NODE_BIN, &["alice", "bob"], &[], "cachedref");
    c.radio(&["alice", "bob"]);
    // The second medium, held by both, and alice's radio on it.
    let air2 = node::invite::Medium {
        name: AIR2.into(),
        key: [0x6e; 32],
        radio: node::config::parse_radio_params(&[
            "freq",
            "869525000",
            "bw",
            "500000",
            "sf",
            "7",
            "cr",
            "5",
            "duty",
            "1",
        ])
        .unwrap(),
    };
    for n in ["alice", "bob"] {
        let dir = &c.nodes[c.idx(n)].dir;
        let mut store = node::store::Store::open(&dir.join("node.db")).unwrap();
        store.step(|t| t.put_medium(&air2)).unwrap();
    }
    let path2 = {
        let air = c.air.as_ref().unwrap();
        air.plug(ALICE2.1);
        air.path(ALICE2.1)
    };
    c.configure(
        "alice",
        &format!(
            "interface {} lora {} txp 14 addr {} medium {AIR2} hello {HELLO_S}\n",
            ALICE2.0,
            path2.display(),
            ALICE2.1
        ),
    );
    // bob's radios are added while he runs: his configuration starts
    // with none, his store holding the medium.
    let bob = &c.nodes[c.idx("bob")];
    let text: String = std::fs::read_to_string(&bob.cfg_path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with(&format!("interface {RADIO} ")))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&bob.cfg_path, &text).unwrap();
    c.start("alice");
    let air = c.air.as_ref().unwrap();
    air.plug(BLE.2);
    air.plug(USB.2);
    let bob = &c.nodes[c.idx("bob")];
    let alice = &c.nodes[c.idx("alice")];
    let env = [
        ("R18_DIR", bob.dir.display().to_string()),
        ("R18_CFG", bob.cfg_path.display().to_string()),
        ("R18_BLE", air.path(BLE.2).display().to_string()),
        ("R18_USB", air.path(USB.2).display().to_string()),
        ("R18_ALICE", node::config::hex(&alice.id.0)),
        (
            "R18_ALICE_SOCK",
            alice.dir.join("app.sock").display().to_string(),
        ),
        (
            "R18_ALICE_PID",
            alice.child.as_ref().unwrap().id().to_string(),
        ),
    ];
    for run in ["first", "second"] {
        let ok = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env("R18_RUN", run)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .status()
            .unwrap()
            .success();
        assert!(ok, "bob's {run} run failed");
    }
}
