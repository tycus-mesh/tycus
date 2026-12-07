//! `bench mesh`: the replacement-network comparison tables.

use std::fmt::Write as _;

use anyhow::Result;
use mesh::world::PipeKind;
use mesh::{CapPolicy, Config, Forwarding, GroupTag, SEC, SimConfig, World, topo};
use openmls_be::OpenMls;
use rns::{Delivery, Rate};

use crate::mesh_scenarios::{
    Outcome, Plan, group_delivery, mls_group, mls_group_with_id, route, routed_world, tag_for,
};
use bench_core::{GroupCfg, MlsMember};
use mesh::link::{DatagramCodec, LORA_CAPS, LinkCaps, LinkCodec, StreamCodec, UDP_CAPS};
use mesh::msg::{BASE_HEADER_NO_SRC, CAP_LEN, CAP_REF_LEN, Capability, PUB_LEN, Right, SIG_LEN};

const SEEDS: u64 = 5;
const MSGS: usize = 3;

fn cfg(forwarding: Forwarding, seed: u64) -> SimConfig {
    SimConfig {
        seed,
        core: Config {
            forwarding,
            ..Config::default()
        },
        ..SimConfig::default()
    }
}

/// Mean over runs (per message where noted).
#[derive(Default, Clone)]
struct Agg {
    runs: Vec<Outcome>,
}

impl Agg {
    fn push(&mut self, o: Outcome) {
        self.runs.push(o);
    }
    fn delivered(&self) -> (usize, usize) {
        self.runs
            .iter()
            .fold((0, 0), |a, o| (a.0 + o.delivered, a.1 + o.expected))
    }
    fn ratio(&self) -> f64 {
        let (d, e) = self.delivered();
        d as f64 / e.max(1) as f64
    }
    fn msgs(&self) -> f64 {
        (self.runs.len() * MSGS) as f64
    }
    /// Airtime per message after setup: [data, repair, control, total],
    /// where total includes recovery and security airtime.
    fn air_per_msg(&self) -> [f64; 4] {
        let mut a = [0.0; 4];
        for o in &self.runs {
            let x = o.air_s();
            for i in 0..3 {
                a[i] += x[i];
            }
            a[3] += x.iter().sum::<f64>();
        }
        a.map(|v| v / self.msgs())
    }

    /// Recovery and security-control airtime per message.
    fn recovery_security_per_msg(&self) -> (f64, f64) {
        let (mut r, mut sec) = (0.0, 0.0);
        for o in &self.runs {
            let x = o.air_s();
            r += x[3];
            sec += x[4];
        }
        (r / self.msgs(), sec / self.msgs())
    }
    fn setup_s(&self) -> f64 {
        self.runs.iter().map(Outcome::setup_air_s).sum::<f64>() / self.runs.len() as f64
    }
    fn ip_bytes_per_msg(&self) -> f64 {
        self.runs
            .iter()
            .map(|o| {
                (o.metrics.ip_bytes.iter().sum::<u64>() - o.setup.ip_bytes.iter().sum::<u64>())
                    as f64
            })
            .sum::<f64>()
            / self.msgs()
    }
    fn latency(&self, p: f64) -> f64 {
        let mut all: Vec<f64> = self
            .runs
            .iter()
            .flat_map(|o| o.latencies_ms.iter().copied())
            .collect();
        if all.is_empty() {
            return f64::NAN;
        }
        all.sort_by(f64::total_cmp);
        all[((all.len() - 1) as f64 * p).round() as usize] / 1000.0
    }
    fn collisions_per_msg(&self) -> f64 {
        self.runs
            .iter()
            .map(|o| (o.metrics.collisions - o.setup.collisions) as f64)
            .sum::<f64>()
            / self.msgs()
    }
}

fn run(
    net: &topo::Net,
    c: impl Fn(u64) -> SimConfig,
    plan: &Plan,
    csv: &mut String,
) -> Result<Agg> {
    let mut a = Agg::default();
    for seed in 1..=SEEDS {
        let cfg = c(seed);
        let o = group_delivery::<OpenMls>(net, cfg.clone(), plan)?;
        let air = o.air_s();
        let _ = writeln!(
            csv,
            "{},{:?},{:?},{},{},{},{},{},{:.3},{:.3},{:.3},{:.3},{},{},{:.0},{:.0},{:.0}",
            net.name,
            cfg.core.forwarding,
            cfg.core.caps,
            net.topo.hears.first().map_or(0.0, |h| h.2),
            seed,
            plan.messages,
            o.expected,
            o.delivered,
            air[0],
            air[1],
            air[2],
            o.setup_air_s(),
            o.metrics.ip_bytes.iter().sum::<u64>() - o.setup.ip_bytes.iter().sum::<u64>(),
            o.metrics.collisions - o.setup.collisions,
            o.percentile_ms(0.5),
            o.percentile_ms(0.95),
            o.percentile_ms(1.0),
        );
        a.push(o);
    }
    Ok(a)
}

fn fmt_s(v: f64) -> String {
    if v.is_nan() {
        "–".into()
    } else if v < 120.0 {
        format!("{v:.1} s")
    } else {
        format!("{:.1} min", v / 60.0)
    }
}

/// Airtime a Reticulum-style unicast fan-out would use for one 169 B MLS
/// message on `net` (RNS 1.6 model: opportunistic packet + proof per
/// recipient, over each hop of its path; no CSMA or collisions).
/// `ifac`: Reticulum interface access code bytes added to every packet on
/// every hop (0 = off, the default; 8 on RNode interfaces when enabled).
fn rns_reference(net: &topo::Net, text_ct: usize, ifac: usize) -> Result<f64> {
    let w = routed_world(net, &[net.source], SimConfig::default())?;
    let p = lora::RNODE_SF9;
    let mut c = rns::deliver(&vec![0u8; text_ct], Delivery::Auto, Rate::Slow)?;
    for pkt in &mut c.packets {
        pkt.len += ifac;
    }
    let mut total = 0.0;
    for &m in &net.members {
        if m == net.source {
            continue;
        }
        // Count hops along the unicast route.
        let (mut at, mut hops) = (net.source, 0);
        while at != m {
            let next = w
                .route_next(at, w.node_id(m))
                .ok_or_else(|| anyhow::anyhow!("no route"))?;
            at = next;
            hops += 1;
        }
        let t = rns::path_time(&c, &p, hops);
        total += (t.out_ms + t.in_ms) / 1000.0;
    }
    Ok(total)
}

/// Members reached by a message from bob (no publish capability) sent
/// through a malicious router rb that admits it.
fn malicious_reach(net: &topo::Net, caps: CapPolicy) -> Result<usize> {
    let mut w = routed_world(net, &[net.source], {
        let mut c = cfg(Forwarding::Multicast, 1);
        c.core.caps = caps;
        c
    })?;
    let t0 = w.now();
    let admin = w.node_id(net.source);
    let tag = tag_for(&w, net.source);
    for &m in &net.members {
        let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
        w.subscribe(m, tag, &[net.source], Some(cap))?;
    }
    w.set_malicious(net.topo.index("rb")?);
    w.run_until(t0 + 300 * SEC)?;
    w.send_group(net.topo.index("bob")?, tag, vec![0; 169])?;
    w.run_until(t0 + 900 * SEC)?;
    Ok(w.take_deliveries().len())
}

/// Framing of one message on each link type: (network message bytes,
/// LoRa fragments with 1 and with 2 listed receivers, UDP datagrams, TCP
/// records). Uses the simulator's own codecs and default link MACs.
fn framing(net_bytes: usize) -> Result<(usize, usize, usize, usize)> {
    let mac = SimConfig::default().link_mac;
    let lora_room = LinkCaps {
        mtu: LORA_CAPS.mtu - mac[0],
        ..LORA_CAPS
    };
    let udp_room = LinkCaps {
        mtu: UDP_CAPS.mtu - mac[1],
        ..UDP_CAPS
    };
    let msg = vec![0u8; net_bytes];
    Ok((
        DatagramCodec(lora_room).encode(1, 0, 0, &[2], &msg)?.len(),
        DatagramCodec(lora_room)
            .encode(1, 0, 0, &[2, 3], &msg)?
            .len(),
        DatagramCodec(udp_room).encode(1, 0, 0, &[2], &msg)?.len(),
        StreamCodec.encode(0, 0, 0, &[], &msg)?.len(),
    ))
}

/// Airtime per hour spent keeping the tree alive (joins), measured on an
/// idle group over 6 hours after setup.
fn tree_upkeep_per_hour(net: &topo::Net) -> Result<f64> {
    let mut w = routed_world(net, &[net.source], cfg(Forwarding::Multicast, 1))?;
    let t0 = w.now();
    let tag: GroupTag = tag_for(&w, net.source);
    for &m in &net.members {
        w.subscribe(m, tag, &[net.source], Some(w.subscribe_cap(net.source, m)))?;
    }
    w.run_until(t0 + 600 * SEC)?;
    let before = w.metrics().radio_total_us();
    w.run_until(t0 + 600 * SEC + 6 * 3600 * SEC)?;
    Ok((w.metrics().radio_total_us() - before) as f64 / 1e6 / 6.0)
}

/// LinkHello airtime on an idle group, one seed: (broadcasts in the first
/// 600 s, their airtime, airtime per hour over the next 6 h).
fn hello_upkeep(net: &topo::Net) -> Result<(u64, f64, f64)> {
    let mut w = routed_world(net, &[net.source], cfg(Forwarding::Multicast, 1))?;
    let t0 = w.now();
    let tag: GroupTag = tag_for(&w, net.source);
    for &m in &net.members {
        w.subscribe(m, tag, &[net.source], Some(w.subscribe_cap(net.source, m)))?;
    }
    w.run_until(t0 + 600 * SEC)?;
    let (n, air) = (w.metrics().link_hellos, w.metrics().radio_hello_us);
    w.run_until(t0 + 600 * SEC + 6 * 3600 * SEC)?;
    let steady = (w.metrics().radio_hello_us - air) as f64 / 1e6 / 6.0;
    Ok((n, air as f64 / 1e6, steady))
}

/// The LinkHello and hop reply table: what binding neighbors and
/// answering hops cost on the air.
fn hellos_and_replies(md: &mut String) -> Result<()> {
    let _ = writeln!(
        md,
        "### LinkHello and hop replies
"
    );
    let _ = writeln!(
        md,
        "A 1-credential LinkHello (195 B in net v5, one LoRa frame) is broadcast once per interval \
         of a Trickle timer from 60 s doubling to 32 min, reset by a new binding. *Settle* is the \
         first 600 s of an idle group (one seed); *steady* is the next 6 h, per hour. Replies are \
         per message on the N1 multicast runs (lossless); a lost hop costs its reply wait and \
         a resend.\n"
    );
    let _ = writeln!(
        md,
        "| topology | hellos at settle | hello air at settle | hello air / h, steady | reply air / msg | lost hops / msg |\n|---|---:|---:|---:|---:|---:|"
    );
    let nets = [
        topo::t1(lora::RNODE_SF9, 0.0),
        topo::t2(lora::RNODE_SF9, 0.0, 7),
        topo::t3(lora::RNODE_SF9, 0.0),
        topo::t4(lora::RNODE_SF9, PipeKind::Udp, false),
        topo::t5(lora::RNODE_SF9).0,
    ];
    for net in &nets {
        let (n, settle, steady) = hello_upkeep(net)?;
        let (mut reply, mut lost, mut msgs) = (0.0, 0.0, 0.0);
        for seed in 1..=SEEDS {
            let o =
                group_delivery::<OpenMls>(net, cfg(Forwarding::Multicast, seed), &Plan::default())?;
            reply += (o.metrics.radio_reply_us - o.setup.radio_reply_us) as f64 / 1e6;
            lost += (o.metrics.hop_lost - o.setup.hop_lost) as f64;
            msgs += MSGS as f64;
        }
        let _ = writeln!(
            md,
            "| {} | {n} | {} | {} | {} | {:.1} |",
            net.name,
            fmt_s(settle),
            fmt_s(steady),
            fmt_s(reply / msgs),
            lost / msgs
        );
    }
    let _ = writeln!(md);
    Ok(())
}

pub fn report() -> Result<(String, String)> {
    let mut csv = String::from(
        "topology,forwarding,caps,loss,seed,messages,expected,delivered,data_air_s,repair_air_s,control_air_s,setup_air_s,ip_bytes,collisions,p50_ms,p95_ms,max_ms\n",
    );
    let mut md = String::new();
    let _ = writeln!(md, "# Replacement network simulator (N1–N6)\n");
    let _ = writeln!(
        md,
        "Generated by `cargo run -p bench --release -- mesh`. Model in `crates/mesh`, \
         carrying real OpenMLS ciphertext (32 B text → 169 B MLS). One shared LoRa channel (RNode \
         SF9/125 kHz, CR 4/5, 255 B on air per frame) with CSMA, collisions, hidden terminals and half \
         duplex. Every run averages {SEEDS} seeds × {MSGS} messages. Nodes route by signed \
         announces and their route tables (spec/net.md, Routing): each run first waits until \
         every node has a route to the group's members and roots (on radio about one announce \
         period, 9,000 s, from a cold start; results/r4c/sim.md), then builds the tree. Airtime \
         is aggregate channel airtime per message after the group tree is built. *data* is \
         first transmissions, *repair* retransmissions, *control* ACK/NACK, hop replies, joins, \
         LinkHellos and announces. *Tree setup* is the airtime from the routes settling to the \
         first message. The tree is a bidirectional shared tree rooted at the group admin's \
         node, built with hop-by-hop joins along the same unicast routes the unicast baseline \
         uses.\n"
    );

    // ---- framing ----
    let _ = writeln!(md, "## Framing per link\n");
    let mac = SimConfig::default().link_mac;
    let _ = writeln!(
        md,
        "Effective frame sizes: LoRa {} B (plus the RNode's {} B header on air), UDP {} B, TCP \
         one record per message. Every \
         datagram frame carries a {} B header + 2 B per listed receiver + a link MAC ({} B on \
         LoRa, {} B on IP). In `net` v5 a signed group header omits the 16 B source id (deriving \
         it from the {PUB_LEN} B source key) for {} B + {SIG_LEN} B signature; a steady-state \
         `CompactRef` group message omits `src`, `dest`, and the {PUB_LEN} B key (all bound by \
         `cap_ref`) for {} B total header. \
         A small change in overhead can add a whole LoRa fragment; this table shows where. \
         The *text* rows are a bare MLS message in a group with an 8 B group id. The *chat \
         text* rows are what the chat app sends (spec/mls.md): the group id is the 16 B group \
         tag, the plaintext starts with a 9 B type and message id, and the MLS message travels \
         in a 1 B envelope with lossless MLS 1.0 header compression (−27 B at epoch < 128). \
         Group data carries the publisher's capability in full \
         until the neighbor accepted it, then by reference (spec/net.md, Capabilities on the \
         way).\n",
        LORA_CAPS.mtu,
        LORA_CAPS.overhead,
        UDP_CAPS.mtu,
        mesh::link::DATA_HEADER,
        mac[0],
        mac[1],
        BASE_HEADER_NO_SRC + 16 + PUB_LEN,
        BASE_HEADER_NO_SRC + CAP_REF_LEN + SIG_LEN,
    );
    let _ = writeln!(
        md,
        "| message | MLS B | network msg B | LoRa frags (1 rx) | LoRa frags (2 rx) | UDP datagrams | TCP records |\n|---|---:|---:|---:|---:|---:|---:|"
    );
    let names = vec!["a".to_owned(), "b".to_owned()];
    let mut g = mls_group::<OpenMls>(&names, &GroupCfg::default())?;
    let ct32 = g[0].encrypt(&[b'x'; 32])?.len();
    let ct900 = g[0].encrypt(&[b'x'; 900])?.len();
    // `net` v5 headers: signed omits 16 B src; CompactRef omits src (16), dest (16), and pub (32).
    let hdr_pub = BASE_HEADER_NO_SRC + 16 + PUB_LEN + SIG_LEN;
    let hdr_ref = BASE_HEADER_NO_SRC + CAP_REF_LEN + SIG_LEN;
    // A chat text: type and message id before the text, a group whose id
    // is its tag, 1 B envelope + compressed MLS 1.0 header (29 B -> 2 B = -27 B).
    let mut chat = mls_group_with_id::<OpenMls>(&names, &GroupCfg::default(), &[7; 16])?;
    let (chat2, chat32) = (
        chat[0].encrypt(&[b'x'; 9 + 2])?.len(),
        chat[0].encrypt(&[b'x'; 9 + 32])?.len(),
    );
    const ENVELOPE: usize = 1;
    const MLS_HDR_SAVED: usize = 27;
    for (label, mls, net_len) in [
        ("32 B text", ct32, hdr_pub + ct32),
        (
            "32 B text + full capability",
            ct32,
            hdr_pub + CAP_LEN + ct32,
        ),
        ("32 B text + capability reference", ct32, hdr_ref + ct32),
        (
            "2-character chat text + full capability",
            chat2 - MLS_HDR_SAVED,
            hdr_pub + CAP_LEN + ENVELOPE + (chat2 - MLS_HDR_SAVED),
        ),
        (
            "2-character chat text + capability reference",
            chat2 - MLS_HDR_SAVED,
            hdr_ref + ENVELOPE + (chat2 - MLS_HDR_SAVED),
        ),
        (
            "32-character chat text + full capability",
            chat32 - MLS_HDR_SAVED,
            hdr_pub + CAP_LEN + ENVELOPE + (chat32 - MLS_HDR_SAVED),
        ),
        (
            "32-character chat text + capability reference",
            chat32 - MLS_HDR_SAVED,
            hdr_ref + ENVELOPE + (chat32 - MLS_HDR_SAVED),
        ),
        ("900 B text", ct900, hdr_pub + ct900),
    ] {
        let (l1, l2, u, t) = framing(net_len)?;
        let _ = writeln!(
            md,
            "| {label} | {mls} | {net_len} | {l1} | {l2} | {u} | {t} |"
        );
    }
    let _ = writeln!(md);

    // ---- N1 ----
    let _ = writeln!(md, "## N1: multicast vs unicast, lossless\n");
    let _ = writeln!(
        md,
        "| topology | forwarding | delivered | data | repair | control | **total/msg** | tree setup (once) | p50 | p95 |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    let nets = [
        topo::t1(lora::RNODE_SF9, 0.0),
        topo::t2(lora::RNODE_SF9, 0.0, 7),
        topo::t3(lora::RNODE_SF9, 0.0),
    ];
    let mut n1 = Vec::new();
    for net in &nets {
        for f in [Forwarding::Unicast, Forwarding::Multicast] {
            let a = run(net, |s| cfg(f, s), &Plan::default(), &mut csv)?;
            let air = a.air_per_msg();
            let (d, e) = a.delivered();
            let _ = writeln!(
                md,
                "| {} | {f:?} | {d}/{e} | {} | {} | {} | **{}** | {} | {} | {} |",
                net.name,
                fmt_s(air[0]),
                fmt_s(air[1]),
                fmt_s(air[2]),
                fmt_s(air[3]),
                if f == Forwarding::Unicast {
                    "–".into()
                } else {
                    fmt_s(a.setup_s())
                },
                fmt_s(a.latency(0.5)),
                fmt_s(a.latency(0.95))
            );
            n1.push((net.name.clone(), f, air[3]));
        }
        for (ifac, label) in [(0, "IFAC off"), (8, "IFAC 8 B")] {
            let rns = rns_reference(net, 169, ifac)?;
            let _ = writeln!(
                md,
                "| {} | *RNS 1.6 fan-out, {label} (model, other stack)* | – | – | – | – | *{}* | – | – | – |",
                net.name,
                fmt_s(rns)
            );
        }
    }
    let _ = writeln!(md);
    let _ = writeln!(md, "### Tree upkeep vs savings (break-even message rate)\n");
    let _ = writeln!(
        md,
        "Joins are refreshed every 30 min (soft state, 90 min expiry). Upkeep is measured on an \
         idle group for 6 h. Break-even is the message rate below which keeping the tree costs \
         more airtime than multicast saves.\n"
    );
    let _ = writeln!(
        md,
        "| topology | upkeep airtime / h | saving per message | break-even |\n|---|---:|---:|---:|"
    );
    for net in &nets {
        let up = tree_upkeep_per_hour(net)?;
        let get = |f| {
            n1.iter()
                .find(|(n, ff, _)| *n == net.name && *ff == f)
                .map(|x| x.2)
                .unwrap_or(f64::NAN)
        };
        let saving = get(Forwarding::Unicast) - get(Forwarding::Multicast);
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} |",
            net.name,
            fmt_s(up),
            fmt_s(saving),
            if saving > 0.0 {
                format!("{:.2} msg/h", up / saving)
            } else {
                "never".into()
            }
        );
    }
    let _ = writeln!(md);
    hellos_and_replies(&mut md)?;

    // ---- N2 ----
    let _ = writeln!(md, "## N2: loss and repair\n");
    let _ = writeln!(
        md,
        "Independent per-receiver frame loss on every radio link, both directions (ACKs too). \
         Hop repair: up to 6 rounds; a neighbor silent for 3 rounds is given up on (the daemon's radio settings). Multicast \
         shares fate: one failed hop costs every member below it. The crossover is \
         where multicast stops beating unicast on total airtime or delivery.\n"
    );
    let _ = writeln!(
        md,
        "| topology | loss | unicast delivered | unicast air/msg | multicast delivered | multicast air/msg | multicast/unicast airtime |\n|---|---:|---:|---:|---:|---:|---:|"
    );
    for (name, mk) in [
        (
            "T1",
            Box::new(|l| topo::t1(lora::RNODE_SF9, l)) as Box<dyn Fn(f64) -> topo::Net>,
        ),
        ("T2", Box::new(|l| topo::t2(lora::RNODE_SF9, l, 7))),
    ] {
        for loss in [0.0, 0.1, 0.2, 0.3, 0.4] {
            let net = mk(loss);
            let u = run(
                &net,
                |s| cfg(Forwarding::Unicast, s),
                &Plan::default(),
                &mut csv,
            )?;
            let m = run(
                &net,
                |s| cfg(Forwarding::Multicast, s),
                &Plan::default(),
                &mut csv,
            )?;
            let (ua, ma) = (u.air_per_msg()[3], m.air_per_msg()[3]);
            let _ = writeln!(
                md,
                "| {name} | {:.0}% | {:.1}% | {} | {:.1}% | {} | {:.2} |",
                loss * 100.0,
                u.ratio() * 100.0,
                fmt_s(ua),
                m.ratio() * 100.0,
                fmt_s(ma),
                ma / ua,
            );
        }
    }
    let _ = writeln!(md);

    // ---- N3 ----
    let _ = writeln!(
        md,
        "## N3: delay tolerance (T1, router rc offline 15 min)\n"
    );
    let _ = writeln!(
        md,
        "rc (serving dave and eve) goes down as the first of 3 messages is sent and returns \
         after 900 s. What rc missed stays owed in ra's link scheduler, and is in ra's replay cache.\n"
    );
    let _ = writeln!(
        md,
        "| delivered | max latency | expired |\n|---:|---:|---:|"
    );
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let rc = net.topo.index("rc")?;
    let plan = Plan {
        outages: vec![(rc, 0.0, 900.0)],
        ..Plan::default()
    };
    let a = run(&net, |s| cfg(Forwarding::Multicast, s), &plan, &mut csv)?;
    let (d, e) = a.delivered();
    let exp: u64 = a.runs.iter().map(|o| o.metrics.core.expired).sum();
    let _ = writeln!(md, "| {d}/{e} | {} | {exp} |", fmt_s(a.latency(1.0)),);
    let _ = writeln!(md);

    // ---- N5 ----
    let _ = writeln!(md, "## N5: capability cost (T1, lossless)\n");
    let _ = writeln!(
        md,
        "Publish capability: {CAP_LEN} B (every data message is signed in any case: the publisher's \
         32 B key and 64 B signature). *FirstHop*: the first router \
         checks it and strips it; later hops trust their authenticated upstream link, so a \
         compromised ingress router can admit anything. *CachedRef*: every node checks; a \
         link, stream or datagram, carries the full capability until the neighbor has accepted \
         it once, then an 8 B reference to the cached copy; a transfer to several receivers \
         carries the reference only if all of them have. *EveryHop*: every hop carries and checks \
         the full capability. Every join carries a subscribe capability (a router join, that of \
         one member below it), and under every policy but *None* the node it reaches checks it. \
         *Malicious ingress*: bob, holding no publish \
         capability, publishes through a router that admits him anyway.\n"
    );
    let _ = writeln!(
        md,
        "| policy | delivered | total air/msg | malicious ingress admitted |\n|---|---:|---:|---|"
    );
    let caps_plan = Plan {
        caps: true,
        ..Plan::default()
    };
    for pol in [
        CapPolicy::None,
        CapPolicy::FirstHop,
        CapPolicy::CachedRef,
        CapPolicy::EveryHop,
    ] {
        let a = run(
            &net,
            |s| {
                let mut c = cfg(Forwarding::Multicast, s);
                c.core.caps = pol;
                c
            },
            &caps_plan,
            &mut csv,
        )?;
        let (d, e) = a.delivered();
        let leak = if pol == CapPolicy::None {
            "n/a (no authorization)".to_owned()
        } else {
            let n = malicious_reach(&net, pol)?;
            if n == 0 {
                "no: stopped at the next node".into()
            } else {
                format!("**yes: reached {n} member(s)**")
            }
        };
        let _ = writeln!(
            md,
            "| {pol:?} | {d}/{e} | {} | {leak} |",
            fmt_s(a.air_per_msg()[3])
        );
    }
    let _ = writeln!(md);

    // ---- N6 ----
    let _ = writeln!(md, "## N6: mixed IP + LoRa (T4)\n");
    let _ = writeln!(
        md,
        "Alice is on a desktop (IP only) and the gateways bridge to LoRa segments. IP links are \
         10 Mbit/s with 30 ms latency (UDP: 5 ms jitter). The same MLS ciphertext crosses every \
         link: gateways reassemble and re-encode per outgoing link.\n"
    );
    let _ = writeln!(
        md,
        "| IP transport | text | forwarding | delivered | LoRa air/msg | IP bytes/msg | p95 |\n|---|---:|---|---:|---:|---:|---:|"
    );
    for ip in [PipeKind::Udp, PipeKind::Tcp] {
        let net = topo::t4(lora::RNODE_SF9, ip, false);
        for text in [32usize, 900] {
            for f in [Forwarding::Unicast, Forwarding::Multicast] {
                let plan = Plan {
                    text,
                    ..Plan::default()
                };
                let a = run(&net, |s| cfg(f, s), &plan, &mut csv)?;
                let (d, e) = a.delivered();
                let _ = writeln!(
                    md,
                    "| {ip:?} | {text} B | {f:?} | {d}/{e} | {} | {:.0} | {} |",
                    fmt_s(a.air_per_msg()[3]),
                    a.ip_bytes_per_msg(),
                    fmt_s(a.latency(0.95))
                );
            }
        }
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "Collisions per message, for reference: T1 multicast {:.1}, T2 multicast {:.1}.\n",
        run(
            &topo::t1(lora::RNODE_SF9, 0.0),
            |s| cfg(Forwarding::Multicast, s),
            &Plan::default(),
            &mut String::new()
        )?
        .collisions_per_msg(),
        run(
            &topo::t2(lora::RNODE_SF9, 0.0, 7),
            |s| cfg(Forwarding::Multicast, s),
            &Plan::default(),
            &mut String::new()
        )?
        .collisions_per_msg()
    );
    n7(&mut md, &mut csv)?;
    hardening(&mut md, &mut csv)?;
    Ok((md, csv))
}

fn multicast(seed: u64) -> SimConfig {
    cfg(Forwarding::Multicast, seed)
}

/// Copies delivered to `who` per minute-phase of `mins` messages from
/// `from`, plus `ga`'s LoRa data airtime in the phase.
fn phase(
    w: &mut World,
    from: usize,
    tag: GroupTag,
    who: &[usize],
    mins: u64,
    seen: &mut std::collections::BTreeSet<(usize, mesh::MsgId)>,
    dups: &mut usize,
) -> Result<usize> {
    let mut n = 0;
    for k in 0..mins {
        w.send_group(from, tag, vec![9, k as u8])?;
        let t = w.now() + 60 * SEC;
        w.run_until(t)?;
        for d in w.take_deliveries() {
            if !seen.insert((d.node, d.id)) {
                *dups += 1;
            }
            if who.contains(&d.node) {
                n += 1;
            }
        }
    }
    Ok(n)
}

fn n7(md: &mut String, csv: &mut String) -> Result<()> {
    let _ = writeln!(md, "## N7: route recovery, root failover, mobility\n");
    let _ = writeln!(
        md,
        "Routes come from signed announces and each node's route table (spec/net.md, \
         Routing): the third give-up in a row on a radio neighbor silent for 3 rounds puts \
         its binding down. Nothing is sent to it then (save lightweight pair-keyed Probes \
         when custody work is owed), and proof that it hears us again (its LinkHello, a \
         valid Pong, or feedback, a Reply or data addressed to us) brings it up; a pipe going \
         down takes its path with it. A route through a \
         neighbor with no link up goes at once; a node that needs a lost route (owed data, \
         a refused send, a root ahead of the current one) asks for it with a seqno request. \
         On a new upstream a node joins through it and prunes the old one. Tree roots are a \
         signed, ordered candidate list independent of the MLS admin, which stays the commit \
         sequencer.\n"
    );

    // Admin as junction.
    let (net, roots) = topo::t5(lora::RNODE_SF9);
    let (bob, carol, admin) = (net.topo.index("bob")?, net.topo.index("carol")?, net.source);
    let _ = writeln!(
        md,
        "### Admin at the junction goes offline (T5)\n\n\
         admin ~ {{ra, rb}}, ra ~ bob, rb ~ carol, backup ra ~ rx ~ ry ~ rb. Bob sends one message \
         per minute for 20 min; the admin is offline from 5 s to over an hour.\n"
    );
    let _ = writeln!(
        md,
        "| tree roots | carol: messages after 10 min | first delivery to carol after outage | reroutes | prunes | bindings down |\n|---|---:|---:|---:|---:|---:|"
    );
    for (label, r) in [
        ("admin only (falls back to lowest id)", vec![admin]),
        ("[ra, rb] (independent)", roots.clone()),
    ] {
        let plan = Plan {
            messages: 20,
            gap_s: 60.0,
            sender: Some(bob),
            roots: r,
            outages: vec![(admin, 5.0, 4000.0)],
            ..Plan::default()
        };
        let a = run(&net, multicast, &plan, csv)?;
        let mut late = 0;
        let mut firsts = Vec::new();
        for o in &a.runs {
            late += o
                .log
                .iter()
                .filter(|(n, k, _)| *n == carol && *k >= 10)
                .count();
            if let Some(f) = o
                .log
                .iter()
                .filter(|(n, k, _)| *n == carol && *k >= 1)
                .map(|x| x.2)
                .reduce(f64::min)
            {
                firsts.push(f - 5.0);
            }
        }
        let first = if firsts.is_empty() {
            "never".to_owned()
        } else {
            fmt_s(firsts.iter().sum::<f64>() / firsts.len() as f64)
        };
        let m = |f: fn(&mesh::SimMetrics) -> u64| -> u64 {
            a.runs.iter().map(|o| f(&o.metrics)).sum::<u64>() / a.runs.len() as u64
        };
        let _ = writeln!(
            md,
            "| {label} | {late}/{} | {first} | {} | {} | {} |",
            10 * a.runs.len(),
            m(|x| x.core.reroutes),
            m(|x| x.core.prunes),
            m(|x| x.downs)
        );
    }
    let _ = writeln!(md);

    // T4b mobility.
    let (net, pipe) = topo::t4b(lora::RNODE_SF9);
    let i = |n: &str| net.topo.index(n);
    let (ga, bob, carol) = (i("ga")?, i("bob")?, i("carol")?);
    let mut w = World::new(&net.topo, multicast(1))?;
    w.set_pipe_up(pipe, false)?;
    let dests: Vec<usize> = net.members.iter().copied().chain([ga]).collect();
    route(&mut w, &dests)?;
    let t0 = w.now();
    let tag = tag_for(&w, net.source);
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(t0 + 10 * k as u64 * SEC)?;
        w.subscribe(m, tag, &[ga], Some(w.subscribe_cap(net.source, m)))?;
    }
    w.run_until(t0 + 300 * SEC)?;
    let mut seen = std::collections::BTreeSet::new();
    let mut dups = 0;
    let _ = writeln!(
        md,
        "### A LoRa router gains and loses TCP (T4b)\n\n\
         gb (serving bob and carol) reaches ga over LoRa; a TCP link gb–ga comes up, then goes \
         down. Tree root ga. 5 messages per phase, one per minute.\n"
    );
    let _ = writeln!(
        md,
        "| phase | bob+carol copies | ga LoRa data air/msg | control air in phase |\n|---|---:|---:|---:|"
    );
    for (label, change) in [
        ("LoRa only", None),
        ("TCP comes up", Some(true)),
        ("TCP lost", Some(false)),
    ] {
        if let Some(up) = change {
            w.set_pipe_up(pipe, up)?;
        }
        let (a0, c0) = (
            w.metrics().per_node_air_us[ga][0],
            w.metrics().radio_air_us[2],
        );
        let n = phase(
            &mut w,
            net.source,
            tag,
            &[bob, carol],
            5,
            &mut seen,
            &mut dups,
        )?;
        let _ = writeln!(
            md,
            "| {label} | {n}/10 | {} | {} |",
            fmt_s((w.metrics().per_node_air_us[ga][0] - a0) as f64 / 5e6),
            fmt_s((w.metrics().radio_air_us[2] - c0) as f64 / 1e6)
        );
    }
    let _ = writeln!(
        md,
        "\nDuplicate application deliveries across both switches: {dups}; network-level \
         duplicate receptions (dropped by dedup): {}.\n",
        w.metrics().core.duplicates
    );

    // Churn.
    let _ = writeln!(
        md,
        "### Churn: the TCP link flaps every 10 min for 3 h (T4b)\n\n\
         One message every 5 min. Control airtime per hour against the same 3 h with the link \
         stable (up).\n"
    );
    let _ = writeln!(
        md,
        "| link | replay_bytes | bob+carol delivered | steady control air / h | recovery air / h | announces sent | reroutes | duplicate app deliveries |\n|---|---|---:|---:|---:|---:|---:|---:|"
    );
    for (flap, replay) in [(false, false), (true, false), (true, true)] {
        let c = {
            let mut c = multicast(1);
            if !replay {
                c.core.replay_bytes = 0;
            }
            c
        };
        let mut w = World::new(&net.topo, c)?;
        let dests: Vec<usize> = net.members.iter().copied().chain([ga]).collect();
        route(&mut w, &dests)?;
        let t0 = w.now();
        let tag = tag_for(&w, net.source);
        for (k, &m) in net.members.iter().enumerate() {
            w.run_until(t0 + 10 * k as u64 * SEC)?;
            w.subscribe(m, tag, &[ga], Some(w.subscribe_cap(net.source, m)))?;
        }
        w.run_until(t0 + 300 * SEC)?;
        let c0 = w.metrics().radio_air_us[2];
        let r0 = w.metrics().radio_air_us[3];
        let (mut seen, mut dups, mut got) = (std::collections::BTreeSet::new(), 0, 0);
        for k in 0..36u64 {
            if flap && k % 2 == 0 {
                let up = (k / 2) % 2 == 1;
                w.set_pipe_up(pipe, up)?;
            }
            got += phase(
                &mut w,
                net.source,
                tag,
                &[bob, carol],
                5,
                &mut seen,
                &mut dups,
            )?;
            let _ = k;
        }
        let _ = writeln!(
            md,
            "| {} | {} | {got}/{} | {} | {} | {} | {} | {dups} |",
            if flap { "flapping" } else { "stable" },
            if replay { "16 KiB" } else { "0" },
            36 * 5 * 2,
            fmt_s((w.metrics().radio_air_us[2] - c0) as f64 / 1e6 / 3.0),
            fmt_s((w.metrics().radio_air_us[3] - r0) as f64 / 1e6 / 3.0),
            {
                let m = w.metrics();
                m.announce_own + m.announce_relayed + m.announce_records
            },
            w.metrics().core.reroutes
        );
    }
    let _ = writeln!(md);

    // Stretch.
    let _ = writeln!(
        md,
        "### Path stretch: the sender is not the root (T1, lossless)\n\n\
         N1–N6 root the tree at the sender, which is the best case. Here alice and bob each \
         send to the group with the root at alice, at router ra, or at bob.\n"
    );
    let _ = writeln!(md, "| sender | root | total air/msg |\n|---|---|---:|");
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let (alice, ra, bob) = (net.source, net.topo.index("ra")?, net.topo.index("bob")?);
    for (sname, sender) in [("alice", alice), ("bob", bob)] {
        for (rname, root) in [("alice", alice), ("ra", ra), ("bob", bob)] {
            let plan = Plan {
                sender: Some(sender),
                roots: vec![root],
                ..Plan::default()
            };
            let a = run(&net, |s| cfg(Forwarding::Multicast, s), &plan, csv)?;
            let _ = writeln!(md, "| {sname} | {rname} | {} |", fmt_s(a.air_per_msg()[3]));
        }
    }
    let _ = writeln!(md);
    Ok(())
}

/// Invariants, replay buffer and revocation (the hardening round).
fn hardening(md: &mut String, csv: &mut String) -> Result<()> {
    let _ = writeln!(md, "## Hardening: liveness, replay, revocation\n");
    let _ = writeln!(
        md,
        "Airtime is split three ways. *Steady state* is data + repair + control: ACKs, joins, \
         refreshes, LinkHellos and announces. *Recovery* is reroute joins and prunes, and \
         replays. *Security* is revocations and their ACKs. Simulator invariants \
         (`crates/bench/tests/invariants.rs`): every radio frame has one outcome per \
         listener; every IP unit is arrived, lost or stale; every reliable hop transfer ends \
         completed, failed or aborted, and every link-scheduler attempt has one hop outcome \
         (accepted, refused, deferred, lost (given up on included) or re-sent in full) once the world is idle.\n"
    );

    // False downs.
    let _ = writeln!(
        md,
        "### False downs (T2, 5 seeds x 2 h)\n\n\
         One message every 5 min; every link is physically alive, so every binding put down \
         is false. A binding goes down at the third give-up in a row on a receiver silent \
         through its absent rounds (3). Nothing is sent to it while it is down except \
         pair-keyed Probes when custody work is owed; it comes up at the neighbor's next \
         frame that proves it hears us (Pong, LinkHello, or a frame addressed to us). *Recovery* \
         is reroute joins and prunes, and replays.\n"
    );
    let _ = writeln!(
        md,
        "| loss | false downs / h | revivals / h | recovery air / h | total air / h |\n|---:|---:|---:|---:|---:|"
    );
    for loss in [0.1, 0.2, 0.3, 0.4] {
        let (mut downs, mut revivals, mut rec, mut tot) = (0u64, 0u64, 0u64, 0u64);
        for seed in 1..=5 {
            let net = topo::t2(lora::RNODE_SF9, loss, 7);
            let (mut w, tag) =
                crate::mesh_scenarios::group_world(&net, &[net.source], multicast(seed))?;
            let (d0, v0) = (w.metrics().downs, w.metrics().revivals);
            let (r0, t0) = (w.metrics().radio_air_us[3], w.metrics().radio_total_us());
            for k in 0..24u8 {
                w.send_group(net.source, tag, vec![k; 169])?;
                let t = w.now() + 300 * SEC;
                w.run_until(t)?;
            }
            downs += w.metrics().downs - d0;
            revivals += w.metrics().revivals - v0;
            rec += w.metrics().radio_air_us[3] - r0;
            tot += w.metrics().radio_total_us() - t0;
        }
        let _ = writeln!(
            md,
            "| {:.0}% | {:.2} | {:.2} | {} | {} |",
            loss * 100.0,
            downs as f64 / 10.0,
            revivals as f64 / 10.0,
            fmt_s(rec as f64 / 1e6 / 10.0),
            fmt_s(tot as f64 / 1e6 / 10.0)
        );
    }
    let _ = writeln!(md);

    // Replay.
    let _ = writeln!(
        md,
        "### Replay buffer (T1, router rc offline 15 min, 3 messages)\n\n\
         Each router keeps forwarded group messages until they expire, up to 16 KiB. When a branch joins, \
         or a branch that missed a message is heard again, the router replays to that branch \
         only, oldest first. Recovery is guaranteed only for messages still held by the \
         branch's (possibly new) upstream; beyond that, a later persistent store would be \
         needed. The `replay_bytes` 0 row caches nothing: \
         the comparison without replay.\n"
    );
    let _ = writeln!(
        md,
        "| replay_bytes | dave+eve delivered | replayed | recovery air / msg | unrecoverable (expired in cache) |\n|---|---:|---:|---:|---:|"
    );
    let net = topo::t1(lora::RNODE_SF9, 0.0);
    let rc = net.topo.index("rc")?;
    for replay in [false, true] {
        let plan = Plan {
            outages: vec![(rc, 0.0, 900.0)],
            ..Plan::default()
        };
        let a = run(
            &net,
            |s| {
                let mut c = multicast(s);
                if !replay {
                    c.core.replay_bytes = 0;
                }
                c
            },
            &plan,
            csv,
        )?;
        let far: usize = a
            .runs
            .iter()
            .map(|o| {
                o.log
                    .iter()
                    .filter(|(n, _, _)| {
                        *n == net.topo.index("dave").unwrap()
                            || *n == net.topo.index("eve").unwrap()
                    })
                    .count()
            })
            .sum();
        let replayed: u64 = a.runs.iter().map(|o| o.metrics.core.replayed).sum();
        let expired: u64 = a.runs.iter().map(|o| o.metrics.core.replay_expired).sum();
        let (rec, _) = a.recovery_security_per_msg();
        let _ = writeln!(
            md,
            "| {} | {far}/{} | {replayed} | {} | {expired} |",
            if replay { "16 KiB" } else { "0" },
            6 * a.runs.len(),
            fmt_s(rec)
        );
    }
    let _ = writeln!(md);

    // Revocation.
    let _ = writeln!(
        md,
        "### Revocation\n\n\
         The admin signs a versioned revocation: capabilities at or below its version are void, \
         and a newer capability version re-authorizes. It travels the group tree as security \
         traffic; every router keeps it and hands it to branches that join later. CachedRef \
         policy, so every node enforces. Separate from MLS removal: revocation stops \
         forwarding, while MLS removal stops decryption of future epochs.\n"
    );
    let _ = writeln!(
        md,
        "| topology | convergence (all tree nodes) | security air per revocation | revoked messages delivered after convergence |\n|---|---:|---:|---:|"
    );
    for (name, net) in [
        ("T1", topo::t1(lora::RNODE_SF9, 0.0)),
        ("T2", topo::t2(lora::RNODE_SF9, 0.0, 7)),
    ] {
        let publisher = *net.members.last().expect("members");
        let c = {
            let mut c = multicast(1);
            c.core.caps = CapPolicy::CachedRef;
            c
        };
        let mut w = routed_world(&net, &[net.source], c)?;
        let t0 = w.now();
        let admin = w.node_id(net.source);
        let tag = tag_for(&w, net.source);
        for (k, &m) in net.members.iter().enumerate() {
            w.run_until(t0 + 10 * k as u64 * SEC)?;
            let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
            w.subscribe(m, tag, &[net.source], Some(cap))?;
        }
        let pid = w.node_id(publisher);
        w.grant_publish(publisher, Capability::issue(admin, 1, pid, Right::Publish));
        w.run_until(t0 + 300 * SEC)?;
        let s0 = w.metrics().radio_air_us[4];
        let issued = w.now();
        w.revoke(net.source, tag, pid, &[Right::Publish], 1)?;
        w.run_until(issued + 600 * SEC)?;
        let conv = w
            .revocation_log()
            .iter()
            .map(|x| x.3)
            .max()
            .unwrap_or(issued)
            - issued;
        let sec = w.metrics().radio_air_us[4] - s0;
        w.take_deliveries();
        for k in 0..5u8 {
            w.send_group(publisher, tag, vec![k; 169])?;
            let t = w.now() + 120 * SEC;
            w.run_until(t)?;
        }
        let leaked = w.take_deliveries().len();
        let _ = writeln!(
            md,
            "| {name} | {} | {} | {leaked} |",
            fmt_s(conv as f64 / 1e6),
            fmt_s(sec as f64 / 1e6)
        );
    }
    let _ = writeln!(
        md,
        "\n**Partition exposure (T4 over TCP).** dave (the revoked publisher) is behind gc while \
         the ga–gc link is down. Members on dave's side can't enforce a revocation they \
         haven't received. The reachable side rejects his traffic immediately, including TCP \
         records queued during the partition that arrive after it heals. When the link \
         returns, gc gets the revocation with its rejoin and stops him at the first hop (see \
         `partition_delays_revocation_and_exposure_is_measured`).\n"
    );
    let net = topo::t4(lora::RNODE_SF9, mesh::world::PipeKind::Tcp, false);
    let i = |n: &str| net.topo.index(n);
    let (ga, dave, eve) = (i("ga")?, i("dave")?, i("eve")?);
    let c = {
        let mut c = multicast(1);
        c.core.caps = CapPolicy::CachedRef;
        c
    };
    let mut w = routed_world(&net, &[ga], c)?;
    let t0 = w.now();
    let admin = w.node_id(net.source);
    let tag = tag_for(&w, net.source);
    for (k, &m) in net.members.iter().enumerate() {
        w.run_until(t0 + 10 * k as u64 * SEC)?;
        let cap = Capability::issue(admin, 1, w.node_id(m), Right::Subscribe);
        w.subscribe(m, tag, &[ga], Some(cap))?;
    }
    let did = w.node_id(dave);
    w.grant_publish(dave, Capability::issue(admin, 1, did, Right::Publish));
    w.run_until(t0 + 300 * SEC)?;
    w.set_pipe_up(1, false)?;
    let t = w.now() + 30 * SEC;
    w.run_until(t)?;
    w.revoke(net.source, tag, did, &[Right::Publish], 1)?;
    let (mut near, mut far) = (0, 0);
    for k in 0..10u8 {
        w.send_group(dave, tag, vec![k; 169])?;
        let t = w.now() + 60 * SEC;
        w.run_until(t)?;
        for d in w.take_deliveries() {
            if d.node == eve {
                near += 1;
            } else {
                far += 1;
            }
        }
    }
    w.set_pipe_up(1, true)?;
    let t = w.now() + 300 * SEC;
    w.run_until(t)?;
    for d in w.take_deliveries() {
        if d.src == did {
            far += 1;
        }
    }
    let _ = writeln!(
        md,
        "| 10 revoked messages during a 10 min partition | delivered |\n|---|---:|\n| on the partitioned side (eve) | {near} |\n| on the reachable side, including after the heal | {far} |\n"
    );
    Ok(())
}
