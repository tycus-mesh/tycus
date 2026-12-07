//! Radio links between real daemons over two real RNodes: R4b phase H
//! (h1–h4) and R4c phase 4 (h5–h7). Every `h` test is ignored: it
//! transmits, so it runs only by hand, one at a time, with the radios and
//! settings named in the environment:
//!
//! ```text
//! TYCUS_RNODE_A=/dev/serial/by-id/<rnode a> TYCUS_RNODE_B=/dev/serial/by-id/<rnode b> \
//! TYCUS_LORA="freq 915000000 bw 125000 sf 9 cr 5 txp 0 duty 1" \
//!   cargo test -p node --release --features test-failpoints --test h1_hardware \
//!   -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `TYCUS_LORA`'s `txp` goes on each node's interface line, the rest to the
//! medium both nodes hold (`Cluster::radio_hw`).
//!
//! Each test prints its measurements as `H <settings> <test> <what>
//! <value>` lines (results/r4b/, results/r4c/). LinkHello timing is the
//! default (Trickle, spec/net.md). Waits scale with the settings' symbol
//! time ([`Run::scale`]), so a slow spreading factor gets longer ones.
//!
//! The R4c scenarios and h9 also run on the test medium (`m5`–`m9`, not ignored),
//! with the suites: the same code, fast radio settings, short hellos.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{Cluster, drain, relay, status};
use mesh_core::NodeId;
use mesh_link::frame::{DATA_HEADER, LORA_CAPS};
use node::config::NodeConfig;
use node_testkit::reserve_port;

/// Binding waits out at least one shortest hello interval (60 s or more),
/// at SF9 and 125 kHz ([`Run::scale`] for others).
const BIND: Duration = Duration::from_secs(240);
/// One message's delivery, retries included, at SF9 and 125 kHz.
const DELIVER: Duration = Duration::from_secs(180);
/// An announce with no services and no address: the smallest, as these
/// nodes send (spec/net.md, Routing, "Size"); and the largest.
const ANNOUNCE_MIN: usize = 130;
const ANNOUNCE_MAX: usize = 233;
/// A frame's radio tag (`TagLen::RADIO`).
const TAG: usize = 8;

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set (see the module doc)"))
}

/// Where a test's radios are, and with what settings.
struct Run {
    /// The RNodes' serial paths, or none: the test medium.
    rnodes: Option<(String, String)>,
    /// `freq <hz> bw <hz> sf <n> cr <n> txp <dbm> duty <fraction>`.
    settings: String,
    /// The settings, short, for the measurement lines.
    tag: String,
}

impl Run {
    /// The two RNodes and the settings the environment names.
    fn hw() -> Self {
        let settings = env("TYCUS_LORA");
        let mut r = Run {
            rnodes: Some((env("TYCUS_RNODE_A"), env("TYCUS_RNODE_B"))),
            settings,
            tag: String::new(),
        };
        r.tag = format!(
            "bw{}k-sf{}",
            r.get("bw").trim_end_matches("000"),
            r.get("sf")
        );
        r
    }

    /// The test medium, with its fast settings and short hellos.
    fn mem() -> Self {
        Run {
            rnodes: None,
            settings: node_testkit::MEM_LORA.to_owned(),
            tag: "mem".to_owned(),
        }
    }

    fn get(&self, k: &str) -> &str {
        let w: Vec<&str> = self.settings.split_whitespace().collect();
        w.iter()
            .position(|x| *x == k)
            .map(|i| w[i + 1])
            .unwrap_or_else(|| panic!("no `{k}` in the radio settings"))
    }

    fn num<T: std::str::FromStr>(&self, k: &str) -> T {
        self.get(k)
            .parse()
            .unwrap_or_else(|_| panic!("bad `{k}` in the radio settings"))
    }

    /// The airtime model for these settings.
    fn profile(&self) -> lora::Profile {
        lora::Profile::rnode(
            "lora",
            self.num("sf"),
            self.num("bw"),
            self.num("cr"),
            self.num("duty"),
        )
    }

    /// How many times slower than SF9 at 125 kHz a symbol is (at least 1):
    /// the waits are scaled by it (SF11 at 125 kHz: 4).
    fn scale(&self) -> f64 {
        let sf9 = lora::Profile::rnode("sf9", 9, 125_000, 5, 1.0);
        (self.profile().symbol_ms() / sf9.symbol_ms()).max(1.0)
    }

    /// The waits: on the RNodes, scaled by [`Run::scale`]; on the test
    /// medium, r14's bounds (its hellos are short, its radio fast).
    fn bind_wait(&self) -> Duration {
        match self.rnodes {
            Some(_) => BIND.mul_f64(self.scale()),
            None => Duration::from_secs(90),
        }
    }

    fn deliver_wait(&self) -> Duration {
        match self.rnodes {
            Some(_) => DELIVER.mul_f64(self.scale()),
            None => Duration::from_secs(40),
        }
    }

    /// A delivery that waits out two give-ups first, then goes another way.
    #[cfg(feature = "test-failpoints")]
    fn failover_wait(&self) -> Duration {
        match self.rnodes {
            Some(_) => 2 * self.deliver_wait(),
            None => Duration::from_secs(60),
        }
    }

    fn report(&self, test: &str, what: &str, value: impl std::fmt::Display) {
        println!("H {} {test} {what} {value}", self.tag);
    }

    /// `alice` on radio A and `bob` on radio B (both also have a QUIC
    /// interface; `quic` gives bob a peer line to alice).
    fn pair(&self, quic: bool) -> Cluster {
        let links: &[(&str, &str)] = if quic { &[("alice", "bob")] } else { &[] };
        let mut c = Cluster::new(common::NODE_BIN, &["alice", "bob"], links, "cachedref");
        match &self.rnodes {
            Some((a, b)) => c.radio_hw(&[("alice", a), ("bob", b)], &self.settings),
            None => c.radio(&["alice", "bob"]),
        }
        c
    }

    /// Modelled airtime (ms) of one announce frame of `len` bytes: an
    /// unacknowledged data frame listing no receiver.
    fn announce_ms(&self, len: usize) -> f64 {
        self.profile()
            .airtime_ms(DATA_HEADER + len + TAG + LORA_CAPS.overhead)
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

/// Seconds, to 0.1.
fn s(d: Duration) -> String {
    format!("{:.1}", d.as_secs_f64())
}

/// Until both sides have the other bound; the time each took from `t0`.
fn bind(r: &Run, c: &Cluster, t0: Instant) -> (Duration, Duration) {
    let mut ab = None;
    let mut ba = None;
    let (la, lb) = (c.radio_link_name("bob"), c.radio_link_name("alice"));
    while ab.is_none() || ba.is_none() {
        assert!(t0.elapsed() < r.bind_wait(), "never bound both ways");
        if ab.is_none() && status(c, "alice").is_up(&la) {
            ab = Some(t0.elapsed());
        }
        if ba.is_none() && status(c, "bob").is_up(&lb) {
            ba = Some(t0.elapsed());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    (ab.unwrap(), ba.unwrap())
}

/// Send `payload` from `from` to `to` and wait for its one delivery; the
/// time from send to delivery.
fn deliver(r: &Run, c: &Cluster, from: &str, to: &str, payload: &[u8]) -> Duration {
    deliver_within(c, from, to, payload, r.deliver_wait())
}

/// [`deliver`], allowing `within`.
fn deliver_within(c: &Cluster, from: &str, to: &str, payload: &[u8], within: Duration) -> Duration {
    let dest: NodeId = c.nodes[c.idx(to)].id;
    let mut rx = c.client(to);
    let t0 = Instant::now();
    c.client(from)
        .send_to(dest, payload.to_vec(), None)
        .unwrap();
    loop {
        assert!(t0.elapsed() < within, "{to} never got {} B", payload.len());
        if let Some(d) = rx.next(Duration::from_millis(50)).unwrap() {
            rx.ack(d.src, d.msg_id).unwrap();
            assert_eq!(d.payload, payload, "{to}: something else delivered");
            return t0.elapsed();
        }
    }
}

/// Until `name`'s outbox is empty (its last hop answered); the time taken.
fn settled(r: &Run, c: &Cluster, name: &str) -> Duration {
    wait("outbox empty", r.deliver_wait(), || {
        status(c, name).pending_outbox == 0
    })
}

fn hops(r: &Run, c: &Cluster, name: &str, test: &str) {
    let h = status(c, name).hops;
    r.report(
        test,
        &format!("{name}.received"),
        format!("{:?}", h.received),
    );
    r.report(
        test,
        &format!("{name}.answered"),
        format!("{:?}", h.answered),
    );
    let radio: Vec<_> = h
        .attempts
        .iter()
        .filter(|(k, _)| k.starts_with("link:"))
        .collect();
    r.report(test, &format!("{name}.attempts"), format!("{radio:?}"));
}

/// Data attempts `node` made over its link named `link`.
fn data_over(c: &Cluster, node: &str, link: &str) -> u64 {
    status(c, node)
        .hops
        .attempts
        .get(&format!("link:{link}/data"))
        .copied()
        .unwrap_or(0)
}

/// `node`'s radio interface counters (it has one).
fn radio(c: &Cluster, node: &str) -> node::app::RadioStats {
    let st = status(c, node).radio;
    assert_eq!(st.len(), 1, "{node}: {st:?}");
    st.into_values().next().unwrap()
}

/// Times `on`'s link named `link` came up.
fn connects(c: &Cluster, on: &str, link: &str) -> u64 {
    status(c, on)
        .readiness
        .peers
        .get(link)
        .map_or(0, |p| p.connects)
}

/// Make the radio interface of each of `names` cheaper than QUIC (cost 1,
/// against QUIC's 10; a LoRa interface defaults to a full frame's airtime
/// in ms): LoRa is then the path while it is up (spec/net.md, paths).
#[cfg(feature = "test-failpoints")]
fn cheap_radio(c: &Cluster, names: &[&str]) {
    for n in names {
        let path = c.nodes[c.idx(n)].cfg_path.clone();
        let text: String = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|l| {
                if l.starts_with(&format!("interface {} lora ", node_testkit::RADIO)) {
                    format!("{l} cost 1\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        NodeConfig::parse(&text).unwrap();
        std::fs::write(&path, text).unwrap();
    }
}

/// Binding at start, then messages of growing size each way, one at a
/// time: delivery time (send to application) and settle time (send to the
/// sender's hop answered).
#[test]
#[ignore = "transmits on real radios"]
fn h1_bind_and_deliver() {
    let r = Run::hw();
    let mut c = r.pair(false);
    let t0 = Instant::now();
    c.start_all();
    let (ab, ba) = bind(&r, &c, t0);
    r.report("h1", "bind.alice_has_bob_s", s(ab));
    r.report("h1", "bind.bob_has_alice_s", s(ba));
    for size in [16usize, 150, 400, 900] {
        for (from, to) in [("alice", "bob"), ("bob", "alice")] {
            for i in 0..3u8 {
                // First byte 0x40: an application payload, not a mailbox
                // message (spec/app.md §3).
                let mut payload = vec![i; size];
                payload[0] = 0x40;
                let d = deliver(&r, &c, from, to, &payload);
                let done = d + settled(&r, &c, from);
                r.report("h1", &format!("{size}B.{from}->{to}.deliver_s"), s(d));
                r.report("h1", &format!("{size}B.{from}->{to}.settle_s"), s(done));
            }
        }
    }
    hops(&r, &c, "alice", "h1");
    hops(&r, &c, "bob", "h1");
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(3)).is_empty());
}

/// The receiver crashes and is away while the sender queues; restarted at
/// a new epoch, it is bound again and gets every message once.
#[test]
#[ignore = "transmits on real radios"]
fn h2_custody_across_receiver_restart() {
    let r = Run::hw();
    let mut c = r.pair(false);
    c.start_all();
    bind(&r, &c, Instant::now());
    c.kill("bob");
    let bob = c.nodes[c.idx("bob")].id;
    for m in [&b"away-1"[..], b"away-2"] {
        c.client("alice").send_to(bob, m.to_vec(), None).unwrap();
    }
    std::thread::sleep(Duration::from_secs(20));
    let t0 = Instant::now();
    c.start("bob");
    let (_, ba) = bind(&r, &c, t0);
    r.report("h2", "rebind.bob_has_alice_s", s(ba));
    let mut got = Vec::new();
    let mut rx = c.client("bob");
    while got.len() < 2 {
        assert!(
            t0.elapsed() < r.deliver_wait() + r.bind_wait(),
            "bob got {got:?}"
        );
        if let Some(d) = rx.next(Duration::from_millis(50)).unwrap() {
            rx.ack(d.src, d.msg_id).unwrap();
            r.report("h2", "delivered_after_restart_s", s(t0.elapsed()));
            got.push(d.payload);
        }
    }
    got.sort();
    assert_eq!(got, [b"away-1".to_vec(), b"away-2".to_vec()]);
    settled(&r, &c, "alice");
    hops(&r, &c, "alice", "h2");
    assert!(drain(&c, "bob", Duration::from_secs(5)).is_empty());
}

/// The receiver dies after its step is durable and before its Reply (as
/// r14's): the sender hears no reply, offers again, and the receiver,
/// restarted, answers the repeat as a duplicate.
#[cfg(feature = "test-failpoints")]
#[test]
#[ignore = "transmits on real radios"]
fn h3_no_reply_then_duplicate() {
    let r = Run::hw();
    let mut c = r.pair(false);
    c.start("alice");
    c.start_with("bob", Some("recv_before_reply:data"));
    bind(&r, &c, Instant::now());
    let bob = c.nodes[c.idx("bob")].id;
    let t0 = Instant::now();
    c.client("alice")
        .send_to(bob, b"once".to_vec(), None)
        .unwrap();
    assert!(c.wait_exit("bob", r.deliver_wait()), "bob never took it");
    r.report("h3", "taken_s", s(t0.elapsed()));
    c.start("bob");
    let mut rx = c.client("bob");
    let d = loop {
        assert!(
            t0.elapsed() < r.deliver_wait() + r.bind_wait(),
            "bob never delivered it"
        );
        if let Some(d) = rx.next(Duration::from_millis(50)).unwrap() {
            break d;
        }
    };
    rx.ack(d.src, d.msg_id).unwrap();
    r.report("h3", "delivered_s", s(t0.elapsed()));
    wait(
        "alice's entry accepted",
        r.deliver_wait() + r.bind_wait(),
        || status(&c, "alice").pending_outbox == 0,
    );
    r.report("h3", "settled_s", s(t0.elapsed()));
    hops(&r, &c, "alice", "h3");
    hops(&r, &c, "bob", "h3");
    // Settled by bob's answer to the repeat, not by anything else.
    let dup = status(&c, "bob").hops.answered.get("duplicate").copied();
    assert!(dup.unwrap_or(0) >= 1, "bob never answered the repeat");
    let acc = status(&c, "alice").hops.received.get("accepted").copied();
    assert_eq!(acc, Some(1), "alice's entry settled without bob's answer");
    assert!(drain(&c, "bob", Duration::from_secs(5)).is_empty());
}

/// One neighbor on LoRa and QUIC (as r14's): QUIC carries traffic while it
/// is up, LoRa when QUIC drops, QUIC again when it returns.
#[test]
#[ignore = "transmits on real radios"]
fn h4_lora_and_quic_fail_over_both_ways() {
    let r = Run::hw();
    let mut c = r.pair(true);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let lo = IpAddr::from([127, 0, 0, 1]);
    let open = Arc::new(AtomicBool::new(true));
    let via = SocketAddr::new(lo, reserve_port(lo));
    relay(&rt, via, node_testkit::listen_of(&c, "alice"), open.clone());
    let path = c.nodes[c.idx("bob")].cfg_path.clone();
    let mut cfg = NodeConfig::load(&path).unwrap();
    cfg.peers[0].addr = via.into();
    std::fs::write(&path, cfg.render()).unwrap();
    c.start_all();
    c.wait_links(Duration::from_secs(30));
    bind(&r, &c, Instant::now());
    let quic = c.link_name("alice", "bob");
    let lora = c.radio_link_name("bob");

    r.report(
        "h4",
        "quic.deliver_s",
        s(deliver(&r, &c, "alice", "bob", b"q1")),
    );
    assert_eq!(data_over(&c, "alice", &lora), 0, "nothing over LoRa");

    open.store(false, Ordering::SeqCst);
    let d = deliver(&r, &c, "alice", "bob", b"q2");
    r.report("h4", "quic_down.deliver_s", s(d));
    assert!(data_over(&c, "alice", &lora) >= 1, "moved to LoRa");
    let d = deliver(&r, &c, "alice", "bob", b"q3");
    r.report("h4", "lora.deliver_s", s(d));

    open.store(true, Ordering::SeqCst);
    let back = wait("QUIC back", Duration::from_secs(90), || {
        status(&c, "alice").is_up(&quic)
    });
    r.report("h4", "quic_back_s", s(back));
    let (q0, l0) = (data_over(&c, "alice", &quic), data_over(&c, "alice", &lora));
    r.report(
        "h4",
        "quic_again.deliver_s",
        s(deliver(&r, &c, "alice", "bob", b"q4")),
    );
    assert!(data_over(&c, "alice", &quic) > q0, "back on QUIC");
    assert_eq!(data_over(&c, "alice", &lora), l0, "not over LoRa");
    hops(&r, &c, "alice", "h4");
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
}

/// R4c: routes by announces alone, over LoRa only (no route lines, no
/// QUIC): each node has the other as a route once bound, unicast goes
/// both ways, and the announces on air are counted against the airtime
/// model (spec/net.md, Routing).
fn routing_by_announces(r: &Run, test: &str) {
    let mut c = r.pair(false);
    let t0 = Instant::now();
    c.start_all();
    let (ab, ba) = bind(r, &c, t0);
    r.report(test, "bind.alice_has_bob_s", s(ab));
    r.report(test, "bind.bob_has_alice_s", s(ba));
    let (alice, bob) = (c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id);
    wait("routes both ways", r.bind_wait(), || {
        status(&c, "alice").routes.contains(&(bob, bob))
            && status(&c, "bob").routes.contains(&(alice, alice))
    });
    r.report(test, "routes_s", s(t0.elapsed()));
    for (from, to) in [("alice", "bob"), ("bob", "alice")] {
        let d = deliver(r, &c, from, to, b"\x40routed");
        r.report(test, &format!("{from}->{to}.deliver_s"), s(d));
    }
    // What the radios sent, and what announces cost by the model.
    let (min_ms, max_ms) = (r.announce_ms(ANNOUNCE_MIN), r.announce_ms(ANNOUNCE_MAX));
    r.report(test, "model.announce_149B_ms", format!("{min_ms:.0}"));
    r.report(test, "model.announce_233B_ms", format!("{max_ms:.0}"));
    for n in ["alice", "bob"] {
        let st = radio(&c, n);
        r.report(test, &format!("{n}.radio"), format!("{st:?}"));
        r.report(
            test,
            &format!("{n}.announce_air_model_s"),
            format!("{:.1}", st.tx_announces as f64 * min_ms / 1000.0),
        );
        r.report(
            test,
            &format!("{n}.tx_air_model_s"),
            format!("{:.1}", st.tx_air_us as f64 / 1e6),
        );
        assert!(st.tx_announces >= 1, "{n} never broadcast its announce");
        assert!(st.tx_hellos >= 1, "{n} never sent a LinkHello");
    }
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(3)).is_empty());
}

#[test]
#[ignore = "transmits on real radios"]
fn h5_routing_by_announces() {
    routing_by_announces(&Run::hw(), "h5");
}

#[test]
fn m5_routing_by_announces() {
    routing_by_announces(&Run::mem(), "m5");
}

/// R4c: one neighbor on LoRa and QUIC, LoRa the cheaper path. Bob's radio
/// goes silent (`radio_mute`): alice gives up on it, its binding goes down
/// at the second silent give-up in a row (spec/link.md, Liveness), and
/// her traffic moves to QUIC. Bob's radio back, what he sends her over it
/// proves he hears her, and her traffic is on LoRa again. A LinkHello
/// repeated meanwhile brings no link up again (connects stays 1).
///
/// On the test medium (m6) this mainly proves the mute failpoint: r14
/// already covers the failover with the medium's cut.
#[cfg(feature = "test-failpoints")]
fn radio_silence_fails_over_to_quic(r: &Run, test: &str) {
    let mut c = r.pair(true);
    cheap_radio(&c, &["alice", "bob"]);
    let mute: std::path::PathBuf = c.nodes[c.idx("bob")].dir.join("radio.mute");
    c.start("alice");
    c.start_with_env("bob", &[("NODE_RADIO_MUTE", mute.to_str().unwrap())]);
    c.wait_links(Duration::from_secs(30));
    bind(r, &c, Instant::now());
    let quic = c.link_name("alice", "bob");
    let lora = c.radio_link_name("bob");

    // A repeated LinkHello each way, and the radio links came up once.
    wait("repeat hellos", r.bind_wait(), || {
        radio(&c, "alice").tx_hellos >= 2 && radio(&c, "bob").tx_hellos >= 2
    });
    let (ca, cb) = (
        connects(&c, "alice", &lora),
        connects(&c, "bob", &c.radio_link_name("alice")),
    );
    r.report(test, "connects.alice_bob_radio", ca);
    r.report(test, "connects.bob_alice_radio", cb);
    assert_eq!((ca, cb), (1, 1), "a repeat hello brought a link up again");

    // LoRa carries it.
    let d = deliver(r, &c, "alice", "bob", b"\x40l1");
    r.report(test, "lora.deliver_s", s(d));
    assert!(data_over(&c, "alice", &lora) >= 1, "not over LoRa");
    assert_eq!(data_over(&c, "alice", &quic), 0, "over QUIC");

    // Bob's radio goes silent: QUIC after DOWN_AFTER give-ups.
    std::fs::write(&mute, b"").unwrap();
    let (l0, g0) = (data_over(&c, "alice", &lora), radio(&c, "alice").gave_up);
    // Two give-ups (each its absent rounds and a backoff), then QUIC.
    let d = deliver_within(&c, "alice", "bob", b"\x40q1", r.failover_wait());
    r.report(test, "muted.failover_deliver_s", s(d));
    let (l1, g1) = (data_over(&c, "alice", &lora), radio(&c, "alice").gave_up);
    r.report(test, "muted.lora_attempts", l1 - l0);
    r.report(test, "muted.gave_up", g1 - g0);
    assert!(data_over(&c, "alice", &quic) >= 1, "never moved to QUIC");
    let up: Vec<String> = status(&c, "alice")
        .links_up
        .into_iter()
        .map(|l| l.name)
        .collect();
    assert!(up.contains(&quic) && !up.contains(&lora), "{up:?}");
    let down_after = mesh_link::ident::DOWN_AFTER as u64;
    assert!(
        l1 - l0 <= down_after,
        "{} attempts over the silent radio",
        l1 - l0
    );
    let d = deliver(r, &c, "alice", "bob", b"\x40q2");
    r.report(test, "muted.quic_deliver_s", s(d));
    assert_eq!(
        data_over(&c, "alice", &lora),
        l1,
        "more over the silent radio"
    );

    // Bob's radio back: his message to alice over it lists her, which
    // proves he hears her; her binding is up again, and LoRa carries.
    std::fs::remove_file(&mute).unwrap();
    let t0 = Instant::now();
    let d = deliver(r, &c, "bob", "alice", b"\x40b1");
    r.report(test, "unmuted.bob_alice_deliver_s", s(d));
    wait("alice's radio link up again", r.bind_wait(), || {
        status(&c, "alice").is_up(&lora)
    });
    r.report(test, "unmuted.binding_up_s", s(t0.elapsed()));
    let d = deliver(r, &c, "alice", "bob", b"\x40l2");
    r.report(test, "unmuted.lora_deliver_s", s(d));
    r.report(test, "unmuted.back_on_lora_s", s(t0.elapsed()));
    assert!(data_over(&c, "alice", &lora) > l1, "not back on LoRa");
    r.report(
        test,
        "connects.alice_bob_radio_after",
        connects(&c, "alice", &lora),
    );
    hops(r, &c, "alice", test);
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(3)).is_empty());
}

#[cfg(feature = "test-failpoints")]
#[test]
#[ignore = "transmits on real radios"]
fn h6_radio_silence_fails_over_to_quic() {
    radio_silence_fails_over_to_quic(&Run::hw(), "h6");
}

#[cfg(feature = "test-failpoints")]
#[test]
fn m6_radio_silence_fails_over_to_quic() {
    radio_silence_fails_over_to_quic(&Run::mem(), "m6");
}

/// R4c: bob restarts (a new boot epoch) on LoRa only. Bob binds alice
/// again and has her as a route; alice binds bob at his new epoch (her
/// radio link to him comes up a second time; she never lost her route to
/// him in a restart this short, so that alone shows nothing); unicast
/// goes both ways (spec/net.md, Routing, "A restarted neighbor").
fn restart_relearns_routes(r: &Run, test: &str) {
    let mut c = r.pair(false);
    c.start_all();
    bind(r, &c, Instant::now());
    let (alice, bob) = (c.nodes[c.idx("alice")].id, c.nodes[c.idx("bob")].id);
    deliver(r, &c, "alice", "bob", b"\x40before");
    // Wait for bob's ReplyInSlot to settle alice's outbox before killing bob,
    // otherwise alice retries `before` against an unbound restarted bob and can
    // put bob's binding down before her Trickle hello reaches him.
    settled(r, &c, "alice");
    c.kill("bob");
    std::thread::sleep(Duration::from_secs(5));
    let t0 = Instant::now();
    c.start("bob");
    let lb = c.radio_link_name("alice");
    let la = c.radio_link_name("bob");
    let rebind = wait("bob binds alice again", r.bind_wait(), || {
        status(&c, "bob").is_up(&lb)
    });
    r.report(test, "rebind.bob_has_alice_s", s(rebind));
    wait("bob routes to alice", r.bind_wait(), || {
        status(&c, "bob").routes.contains(&(alice, alice))
    });
    r.report(test, "routes_s", s(t0.elapsed()));
    wait("alice binds bob at his new epoch", r.bind_wait(), || {
        connects(&c, "alice", &la) >= 2
    });
    r.report(test, "rebind.alice_has_new_bob_s", s(t0.elapsed()));
    assert!(status(&c, "alice").routes.contains(&(bob, bob)));
    for (from, to) in [("alice", "bob"), ("bob", "alice")] {
        let d = deliver(r, &c, from, to, b"\x40after");
        r.report(test, &format!("{from}->{to}.deliver_s"), s(d));
    }
    r.report(test, "done_s", s(t0.elapsed()));
    assert!(drain(&c, "bob", Duration::from_secs(3)).is_empty());
    assert!(drain(&c, "alice", Duration::from_secs(3)).is_empty());
}

#[test]
#[ignore = "transmits on real radios"]
fn h7_restart_relearns_routes() {
    restart_relearns_routes(&Run::hw(), "h7");
}

#[test]
fn m7_restart_relearns_routes() {
    restart_relearns_routes(&Run::mem(), "m7");
}

/// Bob's radio interface gets another name, as by `rename-interface`, while
/// alice stays up. The radio keeps its address, so alice remembers the boot
/// epochs he used under the old name, and binds him only at a later one
/// (spec/link.md, Conventions).
fn renamed_interface_binds_a_neighbor_that_stayed_up(r: &Run, test: &str) {
    let mut c = r.pair(false);
    c.start_all();
    bind(r, &c, Instant::now());
    let la = c.radio_link_name("bob");
    // A restart, so that alice heard an epoch past the first.
    c.kill("bob");
    c.start("bob");
    wait("alice binds bob restarted", r.bind_wait(), || {
        connects(&c, "alice", &la) >= 2
    });
    wait("bob binds alice restarted", r.bind_wait(), || {
        status(&c, "bob").is_up(&c.radio_link_name("alice"))
    });
    c.kill("bob");
    let n = &c.nodes[c.idx("bob")];
    let text = std::fs::read_to_string(&n.cfg_path).unwrap();
    let old = format!("interface {} ", node_testkit::RADIO);
    assert!(text.contains(&old));
    std::fs::write(&n.cfg_path, text.replace(&old, "interface renamed ")).unwrap();
    let out = std::process::Command::new(common::NODE_BIN)
        .args(["rename-interface", n.dir.to_str().unwrap()])
        .args([node_testkit::RADIO, "renamed", n.cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let t0 = Instant::now();
    c.start("bob");
    wait("alice binds bob renamed", r.bind_wait(), || {
        connects(&c, "alice", &la) >= 3
    });
    r.report(test, "rebind.alice_has_renamed_bob_s", s(t0.elapsed()));
    for (from, to) in [("alice", "bob"), ("bob", "alice")] {
        let d = deliver(r, &c, from, to, b"\x40renamed");
        r.report(test, &format!("{from}->{to}.deliver_s"), s(d));
    }
}

#[test]
#[ignore = "transmits on real radios"]
fn h9_renamed_interface_binds_a_neighbor_that_stayed_up() {
    renamed_interface_binds_a_neighbor_that_stayed_up(&Run::hw(), "h9");
}

#[test]
fn m9_renamed_interface_binds_a_neighbor_that_stayed_up() {
    renamed_interface_binds_a_neighbor_that_stayed_up(&Run::mem(), "m9");
}
