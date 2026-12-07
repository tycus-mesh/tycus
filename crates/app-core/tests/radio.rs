//! Radio interfaces through the facade (spec/app.md §8): a phone node
//! created with none, two `lora app` interfaces added at once, each with
//! its RNode a scripted fake behind `radio_attach` and `radio_push`, as a
//! phone's Bluetooth or USB link would carry it. Adding applies at once;
//! attaching starts an interface; detaching stops it; a settings change,
//! an override among them, and turning it off and on are written and
//! applied at once; removing it takes its line away.
//!
//! One test per binary: one node per process. No node binary needed.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use app_core::{InterfaceKind, InterfaceSettings, InterfaceState, Transport};
use identity::NodeKey;
use node::config::NodeConfig;
use node::daemon::{self, Paths};
use node::invite::RadioParams;
use rnode::protocol::cmd;

/// Wait up to 30 s for `f`.
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Attach a fake RNode to interface `name`: it answers detection, echoes
/// settings and drops the frames it is given, until the stream ends
/// (`out` is dropped).
fn attach_fake(name: &'static str) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    app_core::radio_attach(name, move |b| {
        let _ = tx.send(b);
    })
    .unwrap();
    std::thread::spawn(move || {
        let mut decoder = rnode::kiss::Decoder::default();
        let mut frames = Vec::new();
        for bytes in rx {
            decoder.push(&bytes, &mut frames);
            for f in frames.drain(..).flatten() {
                let reply = match f.cmd {
                    cmd::DETECT => vec![cmd::DETECT_RESP],
                    cmd::FW_VERSION => vec![1, 86],
                    cmd::PLATFORM | cmd::MCU => vec![0x80],
                    cmd::DATA | cmd::LEAVE => continue,
                    _ => f.payload.clone(),
                };
                // The stream may have ended meanwhile.
                let _ = app_core::radio_push(name, &rnode::kiss::encode(f.cmd, &reply));
            }
        }
    });
}

/// Interface `name`'s state: (on, running, boot).
fn radio(name: &str) -> Option<(bool, bool, Option<u16>)> {
    app_core::status()
        .unwrap()
        .interfaces
        .into_iter()
        .find(|i| i.name == name)
        .map(|i| match i.state {
            InterfaceState::Radio {
                on, running, boot, ..
            } => (on, running, boot),
            InterfaceState::Quic { .. } => panic!("{name} is a radio"),
        })
}

fn running(name: &str) -> bool {
    radio(name).is_some_and(|(_, r, _)| r)
}

fn boot(name: &str) -> Option<u16> {
    radio(name).and_then(|(_, _, b)| b)
}

fn names() -> Vec<String> {
    app_core::interfaces()
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect()
}

#[test]
fn radio_interfaces_are_added_set_and_removed_at_once() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("phone");
    let paths = Paths { data: data.clone() };
    daemon::create_data_dir(&data).unwrap();
    let key = NodeKey::load_or_create(&paths.key()).unwrap();
    // As `start` creates a phone node, but for the listening address.
    let text = "name phone\ninterface quic0 quic 127.0.0.1:0\nunicast_receiver chat\n";
    std::fs::write(data.join("node.conf"), text).unwrap();
    // The medium, as an origination node creates it (a phone gets it on
    // enrollment).
    let cfg = NodeConfig::parse(text).unwrap();
    daemon::originate(&cfg, &paths).unwrap();
    let air = RadioParams {
        frequency_hz: 869_525_000,
        bandwidth_hz: 125_000,
        spreading_factor: 9,
        coding_rate: 5,
        duty: 100,
    };
    daemon::create_medium(&cfg, &paths, "air", air).unwrap();
    // A second, for the second radio: at most one is on per medium.
    daemon::create_medium(&cfg, &paths, "air2", air).unwrap();

    app_core::start(data.to_str().unwrap(), "phone").unwrap();
    let media = app_core::radio_media().unwrap();
    assert_eq!(
        (media.len(), media[0].name.as_str(), media[0].duty),
        (2, "air", 0.01)
    );
    assert_eq!(names(), ["quic0"]);
    let conf = || std::fs::read_to_string(data.join("node.conf")).unwrap();

    // Two radios, added at once, one on each medium: each the first on its
    // medium, so each at the derived address. Neither runs until a stream
    // is attached.
    let derived = node::config::derived_addr(&key.node_id());
    assert_eq!(app_core::suggest_addr("air").unwrap(), derived);
    let ble = app_core::interface_add("ble0", Transport::Ble, "6F1C", "air", 14, None).unwrap();
    let InterfaceKind::Rnode { addr, on, .. } = ble.kind else {
        panic!("a radio")
    };
    assert_eq!((addr, on), (derived, true));
    let usb = app_core::interface_add("usb0", Transport::Usb, "239a:8029:E2A1", "air2", 10, None)
        .unwrap();
    let InterfaceKind::Rnode {
        addr: usb_addr,
        params,
        ..
    } = usb.kind
    else {
        panic!("a radio")
    };
    assert_eq!(usb_addr, derived);
    // With one on the medium, the suggestion is a free address: not the
    // derived one, which is taken.
    assert_ne!(app_core::suggest_addr("air").unwrap(), derived);
    assert!(
        conf().contains(&format!(
            "interface ble0 lora app ble:6F1C txp 14 addr {derived} medium air\n"
        )),
        "{}",
        conf()
    );
    assert_eq!(names(), ["quic0", "ble0", "usb0"]);
    // A binding or a name used already, a medium not held, a second radio
    // on, on a medium where one is on: refused, and nothing written. The
    // node's reason passes through.
    let before = conf();
    for (name, dev, medium) in [
        ("ble1", "6F1C", "air2"),
        ("usb0", "1", "air2"),
        ("ble1", "1", "nope"),
    ] {
        assert!(app_core::interface_add(name, Transport::Ble, dev, medium, 14, None).is_err());
    }
    assert_eq!(conf(), before);
    assert_eq!(radio("ble0"), Some((true, false, None)));
    // A second radio on a medium where one is on: saved off, not refused
    // (at most one is on per medium); then removed again.
    let ble1 = app_core::interface_add("ble1", Transport::Ble, "1", "air", 14, None).unwrap();
    let InterfaceKind::Rnode { on, .. } = ble1.kind else {
        panic!("a radio")
    };
    assert!(!on, "saved off");
    assert!(conf().contains(" medium air off\n"), "{}", conf());
    assert_eq!(radio("ble1"), Some((false, false, None)));
    assert_eq!(
        radio("ble0"),
        Some((true, false, None)),
        "the other stays on"
    );
    app_core::interface_remove("ble1").unwrap();
    assert_eq!(conf(), before);

    // Attached: both start. Each fresh start takes one past the node's
    // latest epoch, whichever interface took it (spec/link.md,
    // Conventions).
    attach_fake("ble0");
    until("ble0 to start", || running("ble0"));
    attach_fake("usb0");
    until("usb0 to start", || running("usb0"));
    assert_eq!((boot("ble0"), boot("usb0")), (Some(0), Some(1)));

    // One loses its RNode: it stops, the other runs on.
    app_core::radio_detach("ble0").unwrap();
    until("ble0 to stop", || !running("ble0"));
    assert!(running("usb0"));
    assert!(
        app_core::radio_push("ble0", b"x").is_err(),
        "nothing attached"
    );
    // Back: it resumes, at the epoch it had (spec/link.md, Stopping and
    // starting an interface).
    attach_fake("ble0");
    until("ble0 to start again", || running("ble0"));
    assert_eq!(boot("ble0"), Some(0));

    // An override, written and applied at once: a new epoch once a stream
    // is attached again.
    let mut s = InterfaceSettings {
        txp: 10,
        addr: usb_addr,
        medium: "air2".into(),
        params: params.clone(),
        on: true,
    };
    s.params.spreading_factor = 7;
    let usb = app_core::interface_set("usb0", s.clone()).unwrap();
    let InterfaceKind::Rnode {
        params: now,
        overridden,
        ..
    } = usb.kind
    else {
        panic!("a radio")
    };
    assert!(overridden && now.spreading_factor == 7);
    assert!(
        conf().contains(&format!(
            "interface usb0 lora app usb:239a:8029:E2A1 txp 10 addr {usb_addr} medium air2 sf 7\n"
        )),
        "{}",
        conf()
    );
    until("usb0 to stop for the change", || !running("usb0"));
    attach_fake("usb0");
    until("usb0 to start with its override", || running("usb0"));
    assert_eq!(boot("usb0"), Some(2));

    // Off: it stops, and stays stopped though a stream is attached.
    s.on = false;
    app_core::interface_set("usb0", s.clone()).unwrap();
    assert!(conf().contains("sf 7 off\n"), "{}", conf());
    until("usb0 to stop", || !running("usb0"));

    // An attachment awaiting a start has no consumer yet. Overflow must
    // close its output callback too, so the phone knows to attach again.
    let (tx, rx) = mpsc::channel();
    app_core::radio_attach("usb0", move |b| {
        let _ = tx.send(b);
    })
    .unwrap();
    app_core::radio_push("usb0", &vec![0; 64 * 1024]).unwrap();
    assert!(app_core::radio_push("usb0", &[0]).is_err());
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );

    attach_fake("usb0");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(radio("usb0"), Some((false, false, None)));
    // On: the stream attached is taken, and the interface resumes at the
    // epoch it had: off then on changes nothing about the link.
    s.on = true;
    app_core::interface_set("usb0", s).unwrap();
    until("usb0 to start again", || running("usb0"));
    assert_eq!(boot("usb0"), Some(2));

    // Removed: its stream detached, its line gone; the other runs on.
    app_core::interface_remove("ble0").unwrap();
    assert_eq!(names(), ["quic0", "usb0"]);
    assert!(radio("ble0").is_none());
    assert!(!conf().contains("ble0"), "{}", conf());
    assert!(app_core::radio_push("ble0", b"x").is_err());
    assert!(app_core::interface_remove("ble0").is_err());
    assert!(running("usb0"));
}
