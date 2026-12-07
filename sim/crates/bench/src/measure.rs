//! Wire-size measurement matrix and LoRa cost model.

use std::fmt::Write as _;

use bench_core::{GroupCfg, MlsBackend, MlsMember, Result, Suite, ensure, group_id};
use net::{Intent, Network, Ordering};
use rand::SeedableRng;
use store::Store;

pub const GROUP_SIZES: [usize; 3] = [3, 8, 32];
pub const APP_LENGTHS: [usize; 4] = [0, 32, 140, 1000];
pub const LOSSES: [f64; 3] = [0.0, 0.1, 0.3];

#[derive(Clone, Debug)]
pub struct SizeRow {
    pub backend: &'static str,
    pub group_size: usize,
    pub tree_in_welcome: bool,
    pub encrypt_handshake: bool,
    pub suite: Suite,
    /// e.g. `commit_add`, `application_140`.
    pub item: String,
    pub wire_format: &'static str,
    pub bytes: usize,
    /// Size after SCHC-style header compression.
    pub compressed: usize,
    /// The serialized message itself, exported as a sample for the real
    /// Reticulum cross-check.
    pub payload: Vec<u8>,
}

fn wire_format(b: &[u8]) -> &'static str {
    match b.get(2..4) {
        Some([0, 1]) => "public",
        Some([0, 2]) => "private",
        Some([0, 3]) => "welcome",
        Some([0, 4]) => "group_info",
        Some([0, 5]) => "key_package",
        _ => "raw",
    }
}

struct Recorder<'a> {
    rows: &'a mut Vec<SizeRow>,
    backend: &'static str,
    group_size: usize,
    cfg: &'a GroupCfg,
    gid: Vec<u8>,
}

impl Recorder<'_> {
    fn add(&mut self, item: impl Into<String>, bytes: &[u8], epoch: u64) -> Result<()> {
        let item = item.into();
        let ctx = lora::Context {
            id: 1,
            group_id: self.gid.clone(),
            epoch,
        };
        let (wf, compressed) = if item.starts_with("ratchet_tree") {
            // Not an MLSMessage; sent raw.
            ("raw", bytes.len())
        } else {
            let c = lora::compress(bytes, &ctx)?;
            ensure!(
                lora::decompress(&c, &ctx)? == bytes,
                "compression roundtrip failed for {item}"
            );
            (wire_format(bytes), c.len())
        };
        self.rows.push(SizeRow {
            backend: self.backend,
            group_size: self.group_size,
            tree_in_welcome: self.cfg.ratchet_tree_in_welcome,
            encrypt_handshake: self.cfg.encrypt_handshake,
            suite: self.cfg.suite,
            item,
            wire_format: wf,
            bytes: bytes.len(),
            compressed,
            payload: bytes.to_vec(),
        });
        Ok(())
    }
}

/// Build a group of `n` members and record the size of every message type.
pub fn measure_group<B: MlsBackend>(
    n: usize,
    cfg: &GroupCfg,
    rows: &mut Vec<SizeRow>,
) -> Result<()> {
    ensure!(n >= 3, "need at least 3 members");
    let gid = group_id(&format!("m{n}"));
    let mut net: Network<B::Member> = Network::new(
        gid.clone(),
        Store::in_memory()?,
        Ordering::None,
        cfg.clone(),
    );
    let names: Vec<String> = (0..n).map(|i| format!("m{i:02}")).collect();
    for name in &names {
        net.add_node(B::new_member(name, cfg)?)?;
    }
    net.create_group(&names[0])?;
    // Bring the group to n-1 members, then measure adding the n-th.
    for name in &names[1..n - 1] {
        net.publish_key_package(name)?;
        net.commit(&names[0], Intent::Add(name.clone()))?;
    }
    net.sync_all()?;

    let mut rec = Recorder {
        rows,
        backend: B::NAME,
        group_size: n,
        cfg,
        gid,
    };
    let joiner = &names[n - 1];
    let kp = net.node_mut(joiner)?.member.key_package()?;
    rec.add("key_package", &kp, 0)?;
    net.publish_key_package(joiner)?;

    // Fresh tree: built only from path-less adds, so every parent node is
    // blank and an UpdatePath must encrypt to each leaf individually.
    membership_changes(&mut net, &mut rec, &names, "_fresh", false)?;

    // Steady state: every member has committed once, populating parents.
    for name in &names[..n - 1] {
        net.commit(name, Intent::Update)?;
        net.sync_all()?;
    }
    net.publish_key_package(joiner)?;
    membership_changes(&mut net, &mut rec, &names, "", true)?;

    let sender = &names[1];
    let epoch = net.member(sender)?.epoch();
    for len in APP_LENGTHS {
        let ct = net.node_mut(sender)?.member.encrypt(&vec![b'x'; len])?;
        rec.add(format!("application_{len}"), &ct, epoch)?;
    }

    // Fork recovery / resync cost: a GroupInfo for the n-1 member group, and
    // the external commit the removed joiner uses to come back (n members).
    let epoch = net.member(&names[0])?.epoch();
    let gi = net.member(&names[0])?.group_info()?;
    rec.add("group_info", &gi, epoch)?;
    net.publish_group_info(&names[0])?;
    net.rejoin_external(joiner, &names[0])?;
    let commit = net
        .raw_envelopes()?
        .into_iter()
        .rev()
        .find(|e| e.sender == *joiner && e.kind == bench_core::MessageKind::Commit)
        .ok_or_else(|| anyhow::anyhow!("external commit not stored"))?;
    rec.add("external_commit", &commit.bytes, epoch)?;
    net.sync_all()?;
    ensure!(net.views().len() == 1, "external join did not converge");
    Ok(())
}

/// Measure add (with Welcome and tree), update and remove of the last member.
/// With `joiner_updates`, the joiner commits once after joining so its direct
/// path is populated before the update/remove are measured.
fn membership_changes<M: MlsMember>(
    net: &mut Network<M>,
    rec: &mut Recorder<'_>,
    names: &[String],
    suffix: &str,
    joiner_updates: bool,
) -> Result<()> {
    let joiner = &names[names.len() - 1];
    let epoch = net.member(&names[0])?.epoch();
    let p = net
        .prepare(&names[0], Intent::Add(joiner.clone()))?
        .ok_or_else(|| anyhow::anyhow!("add was a no-op"))?;
    rec.add(format!("commit_add{suffix}"), &p.out.commit, epoch)?;
    let welcome = p
        .out
        .welcome
        .clone()
        .ok_or_else(|| anyhow::anyhow!("no welcome"))?;
    net.submit(p)?;
    rec.add(format!("welcome{suffix}"), &welcome, epoch + 1)?;
    rec.add(
        format!("ratchet_tree{suffix}"),
        &net.member(&names[0])?.export_tree()?,
        epoch + 1,
    )?;
    net.sync_all()?;
    ensure!(net.views().len() == 1, "group did not converge after add");
    if joiner_updates {
        net.commit(joiner, Intent::Update)?;
        net.sync_all()?;
    }

    // A non-creator refreshes its leaf (full UpdatePath).
    let updater = &names[1];
    let epoch = net.member(updater)?.epoch();
    let p = net
        .prepare(updater, Intent::Update)?
        .ok_or_else(|| anyhow::anyhow!("noop"))?;
    rec.add(format!("commit_update{suffix}"), &p.out.commit, epoch)?;
    net.submit(p)?;
    net.sync_all()?;

    let epoch = net.member(&names[0])?.epoch();
    let p = net
        .prepare(&names[0], Intent::Remove(vec![joiner.clone()]))?
        .ok_or_else(|| anyhow::anyhow!("noop"))?;
    rec.add(format!("commit_remove{suffix}"), &p.out.commit, epoch)?;
    net.submit(p)?;
    net.sync_all()?;
    ensure!(!net.member(joiner)?.in_group(), "joiner was not removed");
    Ok(())
}

/// Rows for the configuration a deployment would use: classic suite, tree in
/// the Welcome, encrypted handshakes, steady state (no `_fresh` items).
pub fn deployable<'a>(rows: &'a [SizeRow], backend: &'a str) -> impl Iterator<Item = &'a SizeRow> {
    rows.iter().filter(move |r| {
        r.backend == backend
            && r.suite == Suite::Classic
            && r.tree_in_welcome
            && r.encrypt_handshake
            && !r.item.ends_with("_fresh")
    })
}

pub fn configs() -> Vec<GroupCfg> {
    let mut v = Vec::new();
    for encrypt_handshake in [true, false] {
        for ratchet_tree_in_welcome in [true, false] {
            v.push(GroupCfg {
                ratchet_tree_in_welcome,
                encrypt_handshake,
                ..GroupCfg::default()
            });
        }
    }
    v.push(GroupCfg {
        suite: Suite::HybridPq,
        ..GroupCfg::default()
    });
    v
}

pub fn measure_backend<B: MlsBackend>(rows: &mut Vec<SizeRow>) -> Result<()> {
    for cfg in configs().into_iter().filter(|c| B::supports(c.suite)) {
        for n in GROUP_SIZES {
            measure_group::<B>(n, &cfg, rows)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct LoraRow {
    pub size: SizeRow,
    pub profile: &'static str,
    pub loss: f64,
    pub compressed: bool,
    pub fragments: usize,
    /// False when the message needs more than 255 fragments, the limit of the
    /// 1-byte fragment counter. Timing fields are NaN in that case.
    pub fits: bool,
    pub mean_frames: f64,
    pub mean_airtime_s: f64,
    pub mean_wall_s: f64,
}

/// Run each measured message through each LoRa profile and loss rate,
/// averaging `trials` seeded runs.
pub fn lora_matrix(rows: &[SizeRow], trials: usize) -> Result<Vec<LoraRow>> {
    let mut out = Vec::new();
    for (ri, r) in rows.iter().enumerate() {
        // The LoRa table uses the deployable configuration only.
        if !r.encrypt_handshake {
            continue;
        }
        for p in lora::PROFILES {
            for loss in LOSSES {
                for compressed in [false, true] {
                    let len = if compressed { r.compressed } else { r.bytes };
                    let needed = len.max(1).div_ceil(p.max_payload - lora::FRAG_HEADER);
                    if needed > 255 {
                        out.push(LoraRow {
                            size: r.clone(),
                            profile: p.name,
                            loss,
                            compressed,
                            fragments: needed,
                            fits: false,
                            mean_frames: f64::NAN,
                            mean_airtime_s: f64::NAN,
                            mean_wall_s: f64::NAN,
                        });
                        continue;
                    }
                    let data = vec![0u8; len];
                    let n = if loss == 0.0 { 1 } else { trials };
                    let (mut frames, mut air, mut wall, mut frags) = (0.0, 0.0, 0.0, 0);
                    for t in 0..n {
                        let mut rng =
                            rand_chacha::ChaCha8Rng::seed_from_u64((ri * 1000 + t) as u64);
                        let (_, st) = lora::transfer(&p, 0, &data, loss, &mut rng, 500)?;
                        frames += st.frames_sent as f64;
                        air += st.airtime_ms + st.ack_airtime_ms;
                        wall += st.wall_ms;
                        frags = st.fragments;
                    }
                    let n = n as f64;
                    out.push(LoraRow {
                        size: r.clone(),
                        profile: p.name,
                        loss,
                        compressed,
                        fragments: frags,
                        fits: true,
                        mean_frames: frames / n,
                        mean_airtime_s: air / n / 1000.0,
                        mean_wall_s: wall / n / 1000.0,
                    });
                }
            }
        }
    }
    Ok(out)
}

pub fn sizes_csv(rows: &[SizeRow]) -> String {
    let mut s = String::from(
        "backend,suite,group_size,tree_in_welcome,encrypt_handshake,item,wire_format,bytes,compressed\n",
    );
    for r in rows {
        let _ = writeln!(
            s,
            "{},{},{},{},{},{},{},{},{}",
            r.backend,
            r.suite.as_str(),
            r.group_size,
            r.tree_in_welcome,
            r.encrypt_handshake,
            r.item,
            r.wire_format,
            r.bytes,
            r.compressed
        );
    }
    s
}

pub fn lora_csv(rows: &[LoraRow]) -> String {
    let mut s = String::from(
        "backend,suite,group_size,tree_in_welcome,item,bytes,profile,loss,compressed,fragments,mean_frames,mean_airtime_s,mean_wall_s\n",
    );
    for r in rows {
        let _ = writeln!(
            s,
            "{},{},{},{},{},{},\"{}\",{},{},{},{:.2},{:.3},{:.1}",
            r.size.backend,
            r.size.suite.as_str(),
            r.size.group_size,
            r.size.tree_in_welcome,
            r.size.item,
            if r.compressed {
                r.size.compressed
            } else {
                r.size.bytes
            },
            r.profile,
            r.loss,
            r.compressed,
            r.fragments,
            r.mean_frames,
            r.mean_airtime_s,
            r.mean_wall_s
        );
    }
    s
}

const ITEMS: [&str; 14] = [
    "application_0",
    "application_32",
    "application_140",
    "application_1000",
    "key_package",
    "commit_add",
    "commit_update",
    "commit_remove",
    "welcome",
    "ratchet_tree",
    "commit_update_fresh",
    "commit_remove_fresh",
    "welcome_fresh",
    "ratchet_tree_fresh",
];

fn find<'a>(
    rows: &'a [SizeRow],
    backend: &str,
    n: usize,
    tree: bool,
    hs: bool,
    item: &str,
) -> Option<&'a SizeRow> {
    find_suite(rows, Suite::Classic, backend, n, tree, hs, item)
}

fn find_suite<'a>(
    rows: &'a [SizeRow],
    suite: Suite,
    backend: &str,
    n: usize,
    tree: bool,
    hs: bool,
    item: &str,
) -> Option<&'a SizeRow> {
    rows.iter().find(|r| {
        r.suite == suite
            && r.backend == backend
            && r.group_size == n
            && r.tree_in_welcome == tree
            && r.encrypt_handshake == hs
            && r.item == item
    })
}

fn fmt_dur(s: f64) -> String {
    if s < 120.0 {
        format!("{s:.1} s")
    } else if s < 7200.0 {
        format!("{:.1} min", s / 60.0)
    } else {
        format!("{:.1} h", s / 3600.0)
    }
}

pub fn report_md(
    sizes: &[SizeRow],
    lora_rows: &[LoraRow],
    reticulum: &str,
    scenarios: &str,
    backends: &[&str],
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# MLS over constrained links: measurement report\n");
    let _ = writeln!(
        s,
        "Generated by `cargo run -p bench --release -- all`. Ciphersuite 0x0001 \
         (X25519 / AES-128-GCM / SHA-256 / Ed25519), basic credentials, no padding, 8-byte group ids. \
         Raw data: `sizes.csv`, `lora.csv`.\n"
    );

    let _ = writeln!(s, "## 1. Wire sizes (bytes)\n");
    let _ = writeln!(
        s,
        "Handshake as PrivateMessage. *tree-in* = ratchet tree embedded in the Welcome; \
         *tree-oob* = Welcome without the tree, which the joiner must also receive as `ratchet_tree` \
         (the `ratchet_tree` row is not sent separately in tree-in mode). Membership commits are \
         measured on a group of *n* members (add: n-1 → n).\n\n\
         Unsuffixed rows are **steady state**: every member has committed once, so parent nodes \
         are populated and an UpdatePath encrypts to ~log2(n) nodes. `_fresh` rows are a group \
         built only from path-less adds (all parents blank): the first UpdatePath then encrypts \
         to every other leaf individually (worst case for commits; best case for Welcome/tree).\n"
    );
    for b in backends {
        let _ = writeln!(s, "### {b}\n");
        let mut hdr = String::from("| item |");
        let mut sep = String::from("|---|");
        for n in GROUP_SIZES {
            let _ = write!(hdr, " n={n} tree-in |");
            let _ = write!(hdr, " n={n} tree-oob |");
            sep.push_str("---:|---:|");
        }
        let _ = writeln!(s, "{hdr}\n{sep}");
        for item in ITEMS {
            let mut line = format!("| {item} |");
            for n in GROUP_SIZES {
                for tree in [true, false] {
                    match find(sizes, b, n, tree, true, item) {
                        Some(r) => {
                            let _ = write!(line, " {} |", r.bytes);
                        }
                        None => line.push_str(" – |"),
                    }
                }
            }
            let _ = writeln!(s, "{line}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(
        s,
        "### PublicMessage vs PrivateMessage commits (n=8, tree in Welcome)\n"
    );
    let _ = writeln!(
        s,
        "| backend | item | private | public |\n|---|---|---:|---:|"
    );
    for b in backends {
        for item in ["commit_add", "commit_update", "commit_remove"] {
            let pv = find(sizes, b, 8, true, true, item).map(|r| r.bytes);
            let pb = find(sizes, b, 8, true, false, item).map(|r| r.bytes);
            if let (Some(pv), Some(pb)) = (pv, pb) {
                let _ = writeln!(s, "| {b} | {item} | {pv} | {pb} |");
            }
        }
    }
    let _ = writeln!(s);

    let _ = writeln!(s, "### Header compression (n=8)\n");
    let _ = writeln!(
        s,
        "| backend | item | bytes | compressed | saved |\n|---|---|---:|---:|---:|"
    );
    for b in backends {
        for item in ["application_32", "commit_update", "welcome", "key_package"] {
            if let Some(r) = find(sizes, b, 8, true, true, item) {
                let _ = writeln!(
                    s,
                    "| {b} | {item} | {} | {} | {} |",
                    r.bytes,
                    r.compressed,
                    r.bytes - r.compressed
                );
            }
        }
    }
    let _ = writeln!(s);

    let _ = writeln!(
        s,
        "### Post-quantum hybrid KEM (tree in Welcome, PrivateMessage)\n"
    );
    let _ = writeln!(
        s,
        "`{}` vs `{}`: same AEAD, hash and Ed25519 signatures, so the delta is the KEM \
         (ML-KEM-768 + X25519: 1216 B public keys, 1120 B ciphertexts vs 32 B / 32 B).\n",
        Suite::Classic.as_str(),
        Suite::HybridPq.as_str()
    );
    for b in backends {
        if !sizes
            .iter()
            .any(|r| r.backend == *b && r.suite == Suite::HybridPq)
        {
            let _ = writeln!(
                s,
                "- {b}: hybrid PQ suite **unsupported** by its RustCrypto provider\n"
            );
            continue;
        }
        let _ = writeln!(
            s,
            "| {b} item | n=3 classic | n=3 PQ | n=8 classic | n=8 PQ | n=32 classic | n=32 PQ |\n|---|---:|---:|---:|---:|---:|---:|"
        );
        for item in [
            "application_32",
            "key_package",
            "commit_add",
            "commit_update",
            "commit_remove",
            "welcome",
        ] {
            let mut line = format!("| {item} |");
            for n in GROUP_SIZES {
                for suite in [Suite::Classic, Suite::HybridPq] {
                    match find_suite(sizes, suite, b, n, true, true, item) {
                        Some(r) => {
                            let _ = write!(line, " {} |", r.bytes);
                        }
                        None => line.push_str(" – |"),
                    }
                }
            }
            let _ = writeln!(s, "{line}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## 2. LoRa cost per message\n");
    let _ = writeln!(
        s,
        "Compressed headers, tree in Welcome, mean over seeded trials. *Airtime* includes the receiver's \
         per-round bitmap ACKs. *Wall* includes duty-cycle off-time between the sender's frames \
         (1% in EU868: each second on air costs 99 s of silence).\n"
    );
    let b0 = backends.first().copied().unwrap_or("openmls");
    for n in [3usize, 8, 32] {
        let _ = writeln!(s, "### {b0}, n={n}\n");
        let _ = writeln!(
            s,
            "| item | bytes | profile | frames | airtime (0% loss) | wall (0%) | wall (10%) | wall (30%) |\n|---|---:|---|---:|---:|---:|---:|---:|"
        );
        for item in [
            "application_32",
            "application_140",
            "commit_update",
            "commit_add",
            "welcome",
            "key_package",
        ] {
            for p in [lora::EU868_SF12, lora::EU868_SF7] {
                let get = |loss: f64| {
                    lora_rows.iter().find(|r| {
                        r.size.backend == b0
                            && r.size.group_size == n
                            && r.size.tree_in_welcome
                            && r.size.suite == Suite::Classic
                            && r.size.item == item
                            && r.profile == p.name
                            && r.loss == loss
                            && r.compressed
                    })
                };
                if let Some(a) = get(0.0).filter(|a| !a.fits) {
                    let _ = writeln!(
                        s,
                        "| {item} | {} | {} | {} | **exceeds 255 fragments** | – | – | – |",
                        a.size.compressed, p.name, a.fragments
                    );
                } else if let (Some(a), Some(b), Some(c)) = (get(0.0), get(0.1), get(0.3)) {
                    let _ = writeln!(
                        s,
                        "| {item} | {} | {} | {} | {} | {} | {} | {} |",
                        a.size.compressed,
                        p.name,
                        a.fragments,
                        fmt_dur(a.mean_airtime_s),
                        fmt_dur(a.mean_wall_s),
                        fmt_dur(b.mean_wall_s),
                        fmt_dur(c.mean_wall_s)
                    );
                }
            }
        }
        let _ = writeln!(s);
    }

    s.push_str(reticulum);
    let _ = writeln!(s, "## 4. Scenarios\n\n{scenarios}");
    s
}
