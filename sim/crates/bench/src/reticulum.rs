//! MLS over Reticulum: model-vs-real check, carriage and airtime tables, and
//! a comparison with Reticulum's own group options.

use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};
use lora::Profile;
use rns::{Cost, Delivery, Dir, Rate};

use crate::measure::{SizeRow, deployable};

/// Duty cycles shown for every RNode profile: none (US915 / amateur / RNode
/// without `airtime_limit`), EU868 g3 sub-band (10%), EU868 g1 (1%).
pub const DUTIES: [(f64, &str); 3] = [(1.0, "100%"), (0.1, "10%"), (0.01, "1%")];

fn rate_for(p: &Profile) -> Rate {
    Rate::from_bytes_per_s(p.bitrate_bps() / 8.0 * p.duty_cycle)
}

fn fmt_dur(s: f64) -> String {
    if s == 0.0 {
        "0".into()
    } else if s < 1.0 {
        format!("{:.0} ms", s * 1000.0)
    } else if s < 120.0 {
        format!("{s:.1} s")
    } else if s < 7200.0 {
        format!("{:.1} min", s / 60.0)
    } else {
        format!("{:.1} h", s / 3600.0)
    }
}

// ---- model vs real RNS --------------------------------------------------------

#[derive(Clone, Debug)]
pub struct CompareRow {
    pub sample: String,
    pub mode: String,
    pub observed: [usize; 4],
    pub model: [usize; 4],
}

impl CompareRow {
    pub fn exact(&self) -> bool {
        self.observed == self.model
    }
}

fn counts(c: &Cost) -> [usize; 4] {
    [
        c.count(Dir::Out),
        c.bytes(Dir::Out),
        c.count(Dir::In),
        c.bytes(Dir::In),
    ]
}

/// Compare `tools/rns-check` output with the model. The check runs over
/// localhost TCP, so the receiver classifies the link as fast.
pub fn compare(samples: &Path, observed: &Path) -> Result<Vec<CompareRow>> {
    let text = std::fs::read_to_string(observed)
        .with_context(|| format!("reading {}", observed.display()))?;
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split(',').collect();
        ensure!(f.len() == 10, "bad row {line:?}");
        let obs: Vec<usize> = f[3..7]
            .iter()
            .map(|v| v.parse::<usize>())
            .collect::<std::result::Result<_, _>>()?;
        let obs = [obs[0], obs[1], obs[2], obs[3]];
        let model = match f[2] {
            "link_setup" => rns::link_setup(),
            mode => {
                let data = std::fs::read(samples.join(format!("{}.bin", f[0])))?;
                ensure!(
                    data.len() == f[1].parse::<usize>()?,
                    "{}: size changed",
                    f[0]
                );
                match mode {
                    "packet" => rns::opportunistic(data.len())
                        .with_context(|| format!("{} exceeds ENCRYPTED_MDU", f[0]))?,
                    "link" => rns::link_packet(data.len())
                        .with_context(|| format!("{} exceeds Link MDU", f[0]))?,
                    "resource" => rns::resource(&data, Rate::Fast)?,
                    other => bail!("unknown mode {other}"),
                }
            }
        };
        if f[2] == "resource" {
            // Also check the Resource's own view: transfer size, parts, bz2.
            let parts: Vec<usize> = model
                .packets
                .iter()
                .filter(|p| p.what == "part")
                .map(|p| p.len - rns::HEADER_1)
                .collect();
            let want = (
                parts.iter().sum::<usize>(),
                parts.len(),
                usize::from(model.compressed),
            );
            let got = (f[7].parse()?, f[8].parse()?, f[9].parse()?);
            ensure!(
                got == want,
                "{}: RNS resource (size, parts, compressed) {got:?}, model {want:?}",
                f[0]
            );
        }
        out.push(CompareRow {
            sample: f[0].to_owned(),
            mode: f[2].to_owned(),
            observed: obs,
            model: counts(&model),
        });
    }
    Ok(out)
}

// ---- carriage + time ----------------------------------------------------------

fn carriage(c: &Cost) -> String {
    let parts = c.packets.iter().filter(|p| p.what == "part").count();
    let link = c.packets.iter().any(|p| p.what == "link_request");
    match (link, parts) {
        (false, 0) if c.packets.iter().any(|p| p.what == "packet") => "1 packet".into(),
        (false, 0) => "link packet".into(),
        (true, 0) => "new link + packet".into(),
        (true, n) => format!("new link + resource ({n} parts)"),
        (false, n) => format!("resource ({n} parts)"),
    }
}

fn row<'a>(sizes: &'a [SizeRow], item: &str, n: usize) -> Option<&'a SizeRow> {
    deployable(sizes, "openmls").find(|r| r.item == item && r.group_size == n)
}

const ITEMS: [(&str, &[usize]); 10] = [
    ("application_32", &[8]),
    ("application_140", &[8]),
    ("key_package", &[8]),
    ("commit_add", &[8]),
    ("commit_update", &[3, 8, 32]),
    ("commit_remove", &[3, 8, 32]),
    ("external_commit", &[8]),
    ("welcome", &[3, 8, 32]),
    ("group_info", &[3, 8, 32]),
    ("application_1000", &[8]),
];

pub fn report(sizes: &[SizeRow], compared: Option<&[CompareRow]>) -> Result<String> {
    let mut s = String::new();
    let _ = writeln!(s, "## 3. MLS over Reticulum (RNS 1.6.0 model)\n");
    let _ = writeln!(
        s,
        "Model in `crates/rns`. Constants and algorithms come from the RNS 1.6.0 sources and \
         RNode_Firmware. Base 500 B MTU, no IFAC, no loss. A message too big for one packet \
         needs a link (3 packets, {} B), then a Resource: an advertisement, 464 B parts, \
         part requests and a proof. Wall time is a lower bound: half duplex, and neither side \
         may exceed the duty cycle on average. It ignores RNS timeouts: at 1% duty a multi-hour \
         transfer would outlast a link's keepalive/stale window (360 s / 720 s) and likely fail \
         rather than finish late.\n",
        rns::link_setup().total_bytes()
    );

    match compared {
        Some(rows) => {
            let exact = rows.iter().filter(|r| r.exact()).count();
            let _ = writeln!(
                s,
                "**Model vs real RNS** (`tools/rns-check`: two RNS 1.6.0 instances, real MLS \
                 messages, packets counted on the interface): **{exact}/{} rows exact** in packet \
                 counts and bytes, both directions.\n",
                rows.len()
            );
            for r in rows.iter().filter(|r| !r.exact()) {
                let _ = writeln!(
                    s,
                    "- mismatch `{}` {}: observed out {}/{} B in {}/{} B, model out {}/{} B in {}/{} B",
                    r.sample,
                    r.mode,
                    r.observed[0],
                    r.observed[1],
                    r.observed[2],
                    r.observed[3],
                    r.model[0],
                    r.model[1],
                    r.model[2],
                    r.model[3]
                );
            }
            let _ = writeln!(s);
        }
        None => {
            let _ = writeln!(
                s,
                "_Model not checked against real RNS this run: no `rns_check/observed.csv` \
                 (run `uv run --project tools/rns-check tools/rns-check/check.py`)._\n"
            );
        }
    }

    let _ = writeln!(
        s,
        "### Carriage per MLS message (one recipient, no link yet, SF9 rate class)\n"
    );
    let _ = writeln!(
        s,
        "| message | n | MLS bytes | carried as | RNS packets | bytes on air | overhead | RNode frames |\n|---|---:|---:|---|---:|---:|---:|---:|"
    );
    for (item, ns) in ITEMS {
        for &n in ns {
            let Some(r) = row(sizes, item, n) else {
                continue;
            };
            let c = rns::deliver(&r.payload, Delivery::Auto, rate_for(&lora::RNODE_SF9))?;
            let frames: usize = c
                .packets
                .iter()
                .map(|p| rns::rnode_frames(p.len).len())
                .sum();
            let _ = writeln!(
                s,
                "| {item} | {n} | {} | {} | {} | {} | {:.0}% | {frames} |",
                r.bytes,
                carriage(&c),
                c.packets.len(),
                c.total_bytes(),
                (c.total_bytes() as f64 / r.bytes as f64 - 1.0) * 100.0
            );
        }
    }
    let _ = writeln!(s);

    let _ = writeln!(s, "### Time per MLS message, one RNode hop\n");
    let mut hdr = String::from("| message | n |");
    let mut sep = String::from("|---|---:|");
    for p in lora::RNODE_PROFILES {
        for (_, d) in DUTIES {
            let _ = write!(hdr, " SF{} {d} |", p.sf);
            sep.push_str("---:|");
        }
    }
    let _ = writeln!(s, "{hdr}\n{sep}");
    for (item, ns) in ITEMS {
        for &n in ns {
            let Some(r) = row(sizes, item, n) else {
                continue;
            };
            let mut line = format!("| {item} | {n} |");
            for p in lora::RNODE_PROFILES {
                for (duty, d) in DUTIES {
                    let p = p.with_duty_cycle(d, duty);
                    let c = rns::deliver(&r.payload, Delivery::Auto, rate_for(&p))?;
                    let t = rns::hop_time(&c, &p);
                    let _ = write!(line, " {} |", fmt_dur(t.wall_ms / 1000.0));
                }
            }
            let _ = writeln!(s, "{line}");
        }
    }
    let _ = writeln!(s);

    let _ = writeln!(s, "### Multi-hop (store-and-forward relays, SF9)\n");
    let _ = writeln!(
        s,
        "| message (n=8) | 1 hop, 100% | 3 hops, 100% | 1 hop, 10% | 3 hops, 10% |\n|---|---:|---:|---:|---:|"
    );
    for item in ["application_32", "commit_update", "welcome"] {
        let Some(r) = row(sizes, item, 8) else {
            continue;
        };
        let mut line = format!("| {item} |");
        for (duty, d) in [(1.0, "100%"), (0.1, "10%")] {
            let p = lora::RNODE_SF9.with_duty_cycle(d, duty);
            let c = rns::deliver(&r.payload, Delivery::Auto, rate_for(&p))?;
            for hops in [1, 3] {
                let _ = write!(
                    line,
                    " {} |",
                    fmt_dur(rns::path_time(&c, &p, hops).wall_ms / 1000.0)
                );
            }
        }
        let _ = writeln!(s, "{line}");
    }
    let _ = writeln!(s);

    s.push_str(&baseline(sizes)?);
    Ok(s)
}

// ---- baseline -----------------------------------------------------------------

struct GroupOption {
    name: &'static str,
    text: Vec<Cost>,
    removal: Option<Vec<Cost>>,
    removal_note: String,
    reach: &'static str,
    fs: &'static str,
    pcs: &'static str,
    auth: &'static str,
}

fn sum_bytes(cs: &[Cost]) -> usize {
    cs.iter().map(Cost::total_bytes).sum()
}

fn sum_wall(cs: &[Cost], p: &Profile) -> f64 {
    cs.iter().map(|c| rns::hop_time(c, p).wall_ms).sum::<f64>() / 1000.0
}

/// Group of 8: a 32-character text to the 7 others, and removing one member
/// (the 6 who remain besides the remover must learn the new key/epoch).
fn baseline(sizes: &[SizeRow]) -> Result<String> {
    const TEXT: usize = 32;
    const RECIPIENTS: usize = 7;
    const AFTER_REMOVAL: usize = 6;
    let app = row(sizes, "application_32", 8).context("no application_32 n=8")?;
    let remove = row(sizes, "commit_remove", 8).context("no commit_remove n=8")?;
    let p = lora::RNODE_SF9;
    let rate = rate_for(&p);
    let rep = |c: Cost, k: usize| vec![c; k];
    let auto = |b: &[u8]| rns::deliver(b, Delivery::Auto, rate);

    let options = vec![
        GroupOption {
            name: "RNS GROUP destination (shared AES key)",
            text: vec![rns::group_broadcast(TEXT).context("group")?],
            removal: Some(rep(
                rns::lxmf(&rns::incompressible(32), rate)?,
                AFTER_REMOVAL,
            )),
            removal_note: "new key to each remaining member by LXMF".into(),
            reach: "one segment (GROUP packets are dropped after 1 hop)",
            fs: "no",
            pcs: "no",
            auth: "group only (any key holder can forge)",
        },
        GroupOption {
            name: "LXMF fan-out (one message per member)",
            text: rep(rns::lxmf(&[b'x'; TEXT], rate)?, RECIPIENTS),
            removal: Some(Vec::new()),
            removal_note: "stop sending to them".into(),
            reach: "multi-hop, store-and-forward",
            fs: "only with RNS ratchets",
            pcs: "no",
            auth: "per sender (signed)",
        },
        GroupOption {
            name: "MLS over PLAIN broadcast",
            text: vec![rns::plain_broadcast(app.bytes).context("plain")?],
            removal: None,
            removal_note: format!(
                "commit is {} B, over the {} B PLAIN payload limit: needs an app-level fragmenter",
                remove.bytes,
                rns::MTU - rns::HEADER_1
            ),
            reach: "one segment",
            fs: "yes",
            pcs: "yes",
            auth: "per sender (signed)",
        },
        GroupOption {
            name: "MLS fan-out (SINGLE packets / links)",
            text: rep(auto(&app.payload)?, RECIPIENTS),
            removal: Some(rep(auto(&remove.payload)?, AFTER_REMOVAL)),
            removal_note: "commit to each remaining member (link + resource each)".into(),
            reach: "multi-hop",
            fs: "yes",
            pcs: "yes",
            auth: "per sender (signed)",
        },
        GroupOption {
            name: "MLS inside LXMF fan-out",
            text: rep(rns::lxmf(&app.payload, rate)?, RECIPIENTS),
            removal: Some(rep(rns::lxmf(&remove.payload, rate)?, AFTER_REMOVAL)),
            removal_note: "commit to each remaining member by LXMF".into(),
            reach: "multi-hop, store-and-forward",
            fs: "yes",
            pcs: "yes",
            auth: "per sender (signed twice)",
        },
    ];

    let mut s = String::new();
    let _ = writeln!(
        s,
        "### Baseline: Reticulum's own group options vs MLS (group of 8)\n\n\
         A {TEXT}-character text to the {RECIPIENTS} other members, and removing one member \
         ({AFTER_REMOVAL} others must learn the new key/epoch). Bytes count both directions, \
         including proofs. Airtime is one SF9/125 hop, no duty limit, summed over the fan-out.\n"
    );
    let _ = writeln!(
        s,
        "| option | text: bytes | text: SF9 time | removal: bytes | removal: SF9 time | removal | reach | FS | PCS | authentication |\n|---|---:|---:|---:|---:|---|---|---|---|---|"
    );
    for o in &options {
        let (rb, rt) = match &o.removal {
            Some(cs) => (sum_bytes(cs).to_string(), fmt_dur(sum_wall(cs, &p))),
            None => ("–".into(), "–".into()),
        };
        let _ = writeln!(
            s,
            "| {} | {} | {} | {rb} | {rt} | {} | {} | {} | {} | {} |",
            o.name,
            sum_bytes(&o.text),
            fmt_dur(sum_wall(&o.text, &p)),
            o.removal_note,
            o.reach,
            o.fs,
            o.pcs,
            o.auth
        );
    }
    let _ = writeln!(s);
    Ok(s)
}
