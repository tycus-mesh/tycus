//! Scenarios S1–S9, generic over the MLS backend.
//!
//! Each returns a [`Report`] and fails (via `ensure!`) if the property it
//! checks does not hold. S4 is expected to *show* a fork; its assertion is
//! that the fork happens.

use std::fmt::Write as _;

use bench_core::{GroupCfg, MessageKind, MlsBackend, MlsMember, Result, anyhow, ensure, group_id};
use net::{CommitResult, Delivery, Intent, Network, Ordering};
use store::Store;

/// Embedded in every plaintext. The store must never contain it.
pub const SENTINEL: &str = "SENTINEL-PLAINTEXT-7f3a9c";

#[derive(Debug, Default)]
pub struct Report {
    pub id: &'static str,
    pub backend: &'static str,
    pub title: &'static str,
    pub lines: Vec<String>,
}

impl Report {
    fn new<B: MlsBackend>(id: &'static str, title: &'static str) -> Self {
        Self {
            id,
            backend: B::NAME,
            title,
            lines: Vec::new(),
        }
    }

    fn line(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    pub fn render(&self) -> String {
        let mut s = format!("### {} [{}] {}\n", self.id, self.backend, self.title);
        for l in &self.lines {
            let _ = writeln!(s, "- {l}");
        }
        s
    }
}

pub fn msg(from: &str, tag: &str) -> Vec<u8> {
    format!("{SENTINEL} {tag} from {from}").into_bytes()
}

/// Create a group owned by `names[0]` and add the rest one commit at a time.
pub fn setup<B: MlsBackend>(
    label: &str,
    names: &[&str],
    ordering: Ordering,
    cfg: &GroupCfg,
    store: Store,
) -> Result<Network<B::Member>> {
    let mut net = Network::new(group_id(label), store, ordering, cfg.clone());
    for n in names {
        net.add_node(B::new_member(n, cfg)?)?;
    }
    net.create_group(names[0])?;
    for n in &names[1..] {
        net.publish_key_package(n)?;
        let r = net.commit(names[0], Intent::Add((*n).to_owned()))?;
        ensure!(matches!(r, CommitResult::Accepted { .. }), "add {n}: {r:?}");
        net.sync_all()?;
    }
    Ok(net)
}

fn decrypted(log: &[Delivery]) -> Vec<String> {
    log.iter()
        .filter_map(Delivery::plaintext)
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

fn failures(log: &[Delivery]) -> Vec<&Delivery> {
    log.iter().filter(|d| d.result.is_err()).collect()
}

fn describe_views<M: MlsMember>(net: &Network<M>) -> String {
    net.views()
        .iter()
        .map(|((epoch, auth), names)| {
            format!("epoch {epoch} auth {} -> {}", hex8(auth), names.join(","))
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn hex8(b: &[u8]) -> String {
    b.iter().take(4).map(|x| format!("{x:02x}")).collect()
}

fn fresh_store() -> Result<Store> {
    Store::in_memory()
}

/// S1: create, add two members, everyone talks, everyone agrees.
pub fn s1_basic<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>("S1", "basic group: create, add, exchange");
    let names = ["alice", "bob", "carol"];
    let mut net = setup::<B>("s1", &names, Ordering::None, &GroupCfg::default(), store)?;
    for n in names {
        net.send(n, &msg(n, "hello"))?;
    }
    net.sync_all()?;
    for n in names {
        let got = decrypted(&net.node(n)?.log);
        let expected: Vec<String> = names
            .iter()
            .filter(|o| **o != n)
            .map(|o| String::from_utf8(msg(o, "hello")).unwrap())
            .collect();
        for e in &expected {
            ensure!(got.contains(e), "{n} missing {e:?}; got {got:?}");
        }
        ensure!(failures(&net.node(n)?.log).is_empty(), "{n} had failures");
    }
    ensure!(
        net.views().len() == 1,
        "views diverged: {}",
        describe_views(&net)
    );
    r.line(format!(
        "all 3 members decrypt each other; {}",
        describe_views(&net)
    ));
    Ok(r)
}

/// S2: an offline member catches up from the store, including messages that
/// were encrypted in an epoch older than the one they're delivered after.
pub fn s2_offline<B: MlsBackend>(store: Store, max_past_epochs: usize) -> Result<Report> {
    let mut r = Report::new::<B>("S2", "offline catch-up via store");
    if max_past_epochs < B::MIN_PAST_EPOCHS {
        r.line(format!(
            "max_past_epochs={max_past_epochs}: UNSUPPORTED by {} (minimum {})",
            B::NAME,
            B::MIN_PAST_EPOCHS
        ));
        return Ok(r);
    }
    let cfg = GroupCfg {
        max_past_epochs,
        ..GroupCfg::default()
    };
    let mut net = setup::<B>(
        "s2",
        &["alice", "bob", "carol"],
        Ordering::None,
        &cfg,
        store,
    )?;
    net.add_node(B::new_member("dave", &cfg)?)?;
    let start_epoch = net.member("alice")?.epoch();

    net.set_online("carol", false)?;
    for i in 0..5 {
        net.send("alice", &msg("alice", &format!("a{i}")))?;
    }
    net.publish_key_package("dave")?;
    net.commit("alice", Intent::Add("dave".into()))?;
    // Bob hasn't synced, so these are encrypted in the old epoch but land in
    // the log after the commit.
    for i in 0..3 {
        net.send("bob", &msg("bob", &format!("b{i}")))?;
    }
    net.set_online("carol", true)?;
    let got = net.sync("carol")?;
    net.sync_all()?;

    let apps: Vec<_> = got
        .iter()
        .filter(|d| d.kind == MessageKind::Application)
        .collect();
    let ok = apps.iter().filter(|d| d.result.is_ok()).count();
    let late: Vec<_> = apps
        .iter()
        .filter(|d| d.sender == "bob")
        .map(|d| d.result.is_ok())
        .collect();
    r.line(format!(
        "max_past_epochs={max_past_epochs}: carol decrypted {ok}/{} app msgs after reconnect \
         (5 same-epoch from alice, 3 from bob encrypted at epoch {start_epoch} but delivered after the epoch-{} commit)",
        apps.len(),
        start_epoch + 1
    ));
    r.line(format!(
        "bob's late messages decrypted by carol: {}/3",
        late.iter().filter(|x| **x).count()
    ));
    for d in failures(&got) {
        r.line(format!(
            "  failure seq {} from {}: {}",
            d.seq,
            d.sender,
            d.result.as_ref().unwrap_err()
        ));
    }
    ensure!(
        apps.len() == 8,
        "carol should see 8 app messages, saw {}",
        apps.len()
    );
    ensure!(
        net.member("carol")?.epoch() == start_epoch + 1,
        "carol did not reach the current epoch"
    );
    if max_past_epochs >= 1 {
        ensure!(
            ok == 8,
            "carol should decrypt all 8 with past-epoch tolerance"
        );
        ensure!(
            net.views().len() == 1,
            "views diverged: {}",
            describe_views(&net)
        );
    } else {
        ensure!(
            late.iter().all(|x| !x),
            "with max_past_epochs=0 old-epoch messages should be undecryptable"
        );
    }
    Ok(r)
}

/// S3: a removed member cannot read anything sent after its removal, even if
/// it ignores the removal commit.
pub fn s3_remove<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>("S3", "removal locks the member out");
    let mut net = setup::<B>(
        "s3",
        &["alice", "bob", "carol"],
        Ordering::None,
        &GroupCfg::default(),
        store,
    )?;
    net.set_online("carol", false)?;
    let removal = net.commit("alice", Intent::Remove(vec!["carol".into()]))?;
    let after = net.send("alice", &msg("alice", "after-removal"))?;
    net.sync("bob")?;
    ensure!(
        decrypted(&net.node("bob")?.log)
            .iter()
            .any(|m| m.contains("after-removal")),
        "bob should decrypt post-removal message"
    );
    ensure!(
        net.member("bob")?.roster() == vec!["alice".to_string(), "bob".to_string()],
        "bob's roster should exclude carol"
    );
    // Carol skips her removal commit and tries the post-removal ciphertext.
    let env = net
        .raw_envelopes()?
        .into_iter()
        .find(|e| e.seq == after)
        .ok_or_else(|| anyhow!("missing envelope"))?;
    let res = net.node_mut("carol")?.member.process(&env.bytes);
    ensure!(
        res.is_err(),
        "carol decrypted a post-removal message: {res:?}"
    );
    // Carol comes back online, learns she was removed, and is re-added.
    net.set_online("carol", true)?;
    net.sync("carol")?;
    ensure!(
        !net.member("carol")?.in_group(),
        "carol should know she was removed"
    );
    net.publish_key_package("carol")?;
    net.commit("alice", Intent::Add("carol".into()))?;
    net.sync_all()?;
    ensure!(net.member("carol")?.in_group(), "carol failed to rejoin");
    net.send("carol", &msg("carol", "rejoined"))?;
    net.sync_all()?;
    ensure!(
        decrypted(&net.node("bob")?.log)
            .iter()
            .any(|m| m.contains("rejoined")),
        "bob should decrypt carol's post-rejoin message"
    );
    ensure!(
        net.views().len() == 1,
        "views diverged: {}",
        describe_views(&net)
    );
    r.line(format!("removal commit: {removal:?}"));
    r.line("carol re-added after removal; group converged".to_string());
    r.line(format!(
        "carol (ignoring removal) on post-removal msg: {}",
        res.unwrap_err()
    ));
    Ok(r)
}

fn four_member_partition<B: MlsBackend>(
    label: &str,
    ordering: Ordering,
    store: Store,
) -> Result<Network<B::Member>> {
    setup::<B>(
        label,
        &["alice", "bob", "carol", "dave"],
        ordering,
        &GroupCfg::default(),
        store,
    )
}

/// S4: no ordering rule. Both sides of a partition commit in the same epoch.
/// Expected outcome: a permanent fork.
pub fn s4_fork<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>("S4", "partition without ordering -> fork");
    let mut net = four_member_partition::<B>("s4", Ordering::None, store)?;
    let e = net.member("alice")?.epoch();
    net.partition(&[&["alice", "bob"], &["carol", "dave"]])?;
    let ra = net.commit("alice", Intent::Remove(vec!["dave".into()]))?;
    let rc = net.commit("carol", Intent::Update)?;
    net.send("alice", &msg("alice", "side-a"))?;
    net.send("carol", &msg("carol", "side-c"))?;
    net.sync_all()?;
    r.line(format!(
        "epoch {e}: alice removes dave -> {ra:?}; carol self-updates -> {rc:?}"
    ));
    r.line(format!("during partition: {}", describe_views(&net)));
    let before: usize = net
        .names()
        .iter()
        .map(|n| net.node(n).map_or(0, |x| x.log.len()))
        .sum();
    net.heal();
    net.sync_all()?;
    let mut post_heal_failures = 0;
    for n in net.names() {
        let log = &net.node(&n)?.log;
        for d in failures(log) {
            post_heal_failures += 1;
            r.line(format!(
                "  {n}: {} seq {} from {} failed: {}",
                d.kind,
                d.seq,
                d.sender,
                d.result.as_ref().unwrap_err()
            ));
        }
    }
    let _ = before;
    r.line(format!("after heal: {}", describe_views(&net)));
    let views = net.views();
    let epochs: std::collections::BTreeSet<u64> = views.keys().map(|(e, _)| *e).collect();
    ensure!(
        views.len() >= 2,
        "expected a fork, but all members agree: {}",
        describe_views(&net)
    );
    ensure!(
        post_heal_failures > 0,
        "expected cross-partition processing failures"
    );
    r.line(format!(
        "FORK: {} distinct group states across {} epoch value(s); {post_heal_failures} cross-partition deliveries failed",
        views.len(),
        epochs.len()
    ));
    Ok(r)
}

/// S5a: per-group sequencer, reachable from one side only.
pub fn s5_sequencer_partition<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>("S5a", "partition with sequencer -> converge");
    let mut net = four_member_partition::<B>(
        "s5a",
        Ordering::Sequencer {
            host: "alice".into(),
        },
        store,
    )?;
    let e = net.member("alice")?.epoch();
    net.partition(&[&["alice", "bob"], &["carol", "dave"]])?;
    let ra = net.commit("alice", Intent::Remove(vec!["dave".into()]))?;
    let rc = net.commit("carol", Intent::Update)?;
    ensure!(matches!(ra, CommitResult::Accepted { .. }), "alice: {ra:?}");
    ensure!(rc == CommitResult::Queued, "carol should queue: {rc:?}");
    net.send("alice", &msg("alice", "side-a"))?;
    net.send("carol", &msg("carol", "side-c"))?;
    net.sync_all()?;
    r.line(format!(
        "epoch {e}: alice remove(dave) {ra:?}; carol update {rc:?} (sequencer unreachable)"
    ));
    r.line(format!("during partition: {}", describe_views(&net)));
    net.heal();
    net.sync_all()?;
    let flushed = net.flush_queued()?;
    net.sync_all()?;
    for (n, res, attempts) in &flushed {
        r.line(format!(
            "after heal, {n}'s queued intent -> {res:?} in {attempts} attempt(s)"
        ));
    }
    r.line(format!("final: {}", describe_views(&net)));

    let mut fails = 0;
    for n in net.names() {
        for d in failures(&net.node(&n)?.log) {
            fails += 1;
            r.line(format!(
                "  {n}: {} seq {} failed: {}",
                d.kind,
                d.seq,
                d.result.as_ref().unwrap_err()
            ));
        }
    }
    let views = net.views();
    ensure!(
        views.len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    let members = views.values().next().cloned().unwrap_or_default();
    ensure!(
        members == ["alice", "bob", "carol"],
        "unexpected members {members:?}"
    );
    ensure!(fails == 0, "{fails} deliveries failed");
    for (n, want) in [
        ("bob", "side-c"),
        ("alice", "side-c"),
        ("carol", "side-a"),
        ("bob", "side-a"),
    ] {
        ensure!(
            decrypted(&net.node(n)?.log)
                .iter()
                .any(|m| m.contains(want)),
            "{n} never decrypted {want}"
        );
    }
    r.line("converged; every partition-era message decrypted by every current member".to_string());
    Ok(r)
}

/// S5b: no partition, but two members commit concurrently in the same epoch.
pub fn s5_sequencer_race<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>(
        "S5b",
        "concurrent commits with sequencer -> reject + rebase",
    );
    let mut net = four_member_partition::<B>(
        "s5b",
        Ordering::Sequencer {
            host: "alice".into(),
        },
        store,
    )?;
    let pa = net
        .prepare("alice", Intent::Remove(vec!["dave".into()]))?
        .ok_or_else(|| anyhow!("noop"))?;
    let pc = net
        .prepare("carol", Intent::Update)?
        .ok_or_else(|| anyhow!("noop"))?;
    let e = pa.from_epoch;
    ensure!(pc.from_epoch == e, "both should build on epoch {e}");
    let ra = net.submit(pa)?;
    let rc = net.submit(pc)?;
    ensure!(matches!(ra, CommitResult::Accepted { .. }), "alice: {ra:?}");
    ensure!(matches!(rc, CommitResult::Conflict { .. }), "carol: {rc:?}");
    let (retry, attempts) = net.commit_with_retry("carol", Intent::Update, 5)?;
    ensure!(
        matches!(retry, CommitResult::Accepted { .. }),
        "carol retry: {retry:?}"
    );
    net.sync_all()?;
    r.line(format!(
        "both built commits on epoch {e}: alice {ra:?}, carol {rc:?}"
    ));
    r.line(format!(
        "carol pull+rebuild+resubmit -> {retry:?} after {attempts} attempt(s)"
    ));
    r.line(format!("final: {}", describe_views(&net)));
    ensure!(
        net.views().len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    Ok(r)
}

/// S5c: the losing intent is an Add. Its KeyPackage must go back to the
/// directory so the add can be rebuilt on the new epoch.
pub fn s5_sequencer_race_add<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>("S5c", "losing Add is rebuilt with its KeyPackage");
    let cfg = GroupCfg::default();
    let mut net = setup::<B>(
        "s5c",
        &["alice", "bob", "carol"],
        Ordering::Sequencer {
            host: "alice".into(),
        },
        &cfg,
        store,
    )?;
    net.add_node(B::new_member("erin", &cfg)?)?;
    net.publish_key_package("erin")?;
    let pb = net
        .prepare("bob", Intent::Update)?
        .ok_or_else(|| anyhow!("noop"))?;
    let pc = net
        .prepare("carol", Intent::Add("erin".into()))?
        .ok_or_else(|| anyhow!("noop"))?;
    let rb = net.submit(pb)?;
    let rc = net.submit(pc)?;
    ensure!(matches!(rb, CommitResult::Accepted { .. }), "bob: {rb:?}");
    ensure!(matches!(rc, CommitResult::Conflict { .. }), "carol: {rc:?}");
    let (retry, attempts) = net.commit_with_retry("carol", Intent::Add("erin".into()), 5)?;
    ensure!(
        matches!(retry, CommitResult::Accepted { .. }),
        "carol retry: {retry:?}"
    );
    net.sync_all()?;
    ensure!(
        net.views().len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    ensure!(net.member("erin")?.in_group(), "erin did not join");
    r.line(format!(
        "bob {rb:?}; carol add(erin) {rc:?}; retry {retry:?} after {attempts} attempt(s)"
    ));
    r.line(format!("final: {}", describe_views(&net)));
    Ok(r)
}

fn can_read<M: MlsMember>(net: &Network<M>, who: &str, needle: &str) -> Result<bool> {
    Ok(decrypted(&net.node(who)?.log)
        .iter()
        .any(|m| m.contains(needle)))
}

/// S7: the sequencer's host device goes offline. Membership freezes for
/// everyone, even though every other member is connected. Recovery either
/// waits for the host (a) or hands the role to another member (b).
pub fn s7_sequencer_offline<B: MlsBackend>(store: Store, handoff: bool) -> Result<Report> {
    let (id, title) = if handoff {
        ("S7b", "sequencer host offline -> handoff to another member")
    } else {
        ("S7a", "sequencer host offline -> wait for it to return")
    };
    let mut r = Report::new::<B>(id, title);
    let mut net = four_member_partition::<B>(
        &format!("s7{handoff}"),
        Ordering::Sequencer {
            host: "alice".into(),
        },
        store,
    )?;
    net.set_online("alice", false)?;
    let rb = net.commit("bob", Intent::Remove(vec!["dave".into()]))?;
    ensure!(
        rb == CommitResult::Queued,
        "bob's remove should queue: {rb:?}"
    );
    net.send("bob", &msg("bob", "while-frozen"))?;
    net.sync_all()?;
    let leaked = can_read(&net, "dave", "while-frozen")?;
    ensure!(
        leaked,
        "dave should still read traffic while removal is frozen"
    );
    r.line(format!(
        "alice (sequencer host) offline; bob remove(dave) -> {rb:?}; dave still decrypts new traffic: {leaked}"
    ));
    if handoff {
        net.set_sequencer("bob")?;
        r.line("sequencer handed to bob with alice's accepted-epoch record (fenced handoff)");
    } else {
        net.set_online("alice", true)?;
        net.sync("alice")?;
        r.line("alice returns");
    }
    let flushed = net.flush_queued()?;
    for (n, res, attempts) in &flushed {
        ensure!(
            matches!(res, CommitResult::Accepted { .. }),
            "{n}: queued intent {res:?}"
        );
        r.line(format!(
            "{n}'s queued remove -> {res:?} in {attempts} attempt(s)"
        ));
    }
    net.sync_all()?;
    if handoff {
        net.set_online("alice", true)?;
        net.sync_all()?;
    }
    net.send("bob", &msg("bob", "after-remove"))?;
    net.sync_all()?;
    ensure!(!net.member("dave")?.in_group(), "dave still in group");
    ensure!(
        !can_read(&net, "dave", "after-remove")?,
        "dave read post-removal traffic"
    );
    ensure!(
        can_read(&net, "alice", "after-remove")?,
        "alice did not catch up"
    );
    ensure!(
        net.views().len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    r.line(format!("final: {}", describe_views(&net)));
    Ok(r)
}

/// S8: while dave is cut off, the connected majority commits `k` times. After
/// healing, the majority can decrypt dave's partition-era messages only if it
/// kept enough past epochs. Returns (sent, decrypted by alice).
pub fn s8_retention<B: MlsBackend>(
    store: Store,
    commits: usize,
    max_past_epochs: usize,
) -> Result<(usize, usize)> {
    let cfg = GroupCfg {
        max_past_epochs,
        ..GroupCfg::default()
    };
    let mut net = setup::<B>(
        &format!("s8-{commits}-{max_past_epochs}"),
        &["alice", "bob", "carol", "dave"],
        Ordering::Sequencer {
            host: "alice".into(),
        },
        &cfg,
        store,
    )?;
    net.partition(&[&["alice", "bob", "carol"], &["dave"]])?;
    const SENT: usize = 3;
    for i in 0..SENT {
        net.send("dave", &msg("dave", &format!("cut-off-{i}")))?;
    }
    for _ in 0..commits {
        let res = net.commit("bob", Intent::Update)?;
        ensure!(matches!(res, CommitResult::Accepted { .. }), "bob: {res:?}");
        net.sync_all()?;
    }
    net.heal();
    net.sync_all()?;
    let got = decrypted(&net.node("alice")?.log)
        .iter()
        .filter(|m| m.contains("cut-off-"))
        .count();
    ensure!(
        net.views().len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    Ok((SENT, got))
}

/// S8 as a report: a table of k commits during the partition against the
/// past-epoch retention.
pub fn s8_retention_table<B: MlsBackend>() -> Result<Report> {
    let mut r = Report::new::<B>(
        "S8",
        "long partition: majority commits k times; can it read the minority?",
    );
    for mpe in [1usize, 2, 5] {
        if mpe < B::MIN_PAST_EPOCHS {
            continue;
        }
        let mut cells = Vec::new();
        for k in [1usize, 2, 3, 5] {
            let (sent, got) = s8_retention::<B>(fresh_store()?, k, mpe)?;
            cells.push(format!("k={k}: {got}/{sent}"));
        }
        r.line(format!("max_past_epochs={mpe}: {}", cells.join(", ")));
    }
    Ok(r)
}

/// S9: no ordering authority. S4's fork, then recovery: members of the
/// losing fork rejoin the winning fork by external commit, one at a time,
/// each from a GroupInfo a winner republished after the previous rejoin.
/// `winner` picks which side's state survives: side A removed dave, side B
/// only self-updated.
pub fn s9_fork_recovery<B: MlsBackend>(store: Store, winner_is_remover: bool) -> Result<Report> {
    let (id, title) = if winner_is_remover {
        (
            "S9a",
            "fork recovery by external commit (remover's fork wins)",
        )
    } else {
        (
            "S9b",
            "fork recovery by external commit (remover's fork loses)",
        )
    };
    let mut r = Report::new::<B>(id, title);
    let mut net =
        four_member_partition::<B>(&format!("s9{winner_is_remover}"), Ordering::None, store)?;
    net.partition(&[&["alice", "bob"], &["carol", "dave"]])?;
    net.commit("alice", Intent::Remove(vec!["dave".into()]))?;
    net.commit("carol", Intent::Update)?;
    net.send("alice", &msg("alice", "fork-a"))?;
    net.send("carol", &msg("carol", "fork-b"))?;
    net.sync_all()?;
    net.heal();
    net.sync_all()?;
    ensure!(net.views().len() >= 2, "expected a fork");
    r.line(format!("forked: {}", describe_views(&net)));

    let (publisher, losers): (&str, &[&str]) = if winner_is_remover {
        ("alice", &["carol"])
    } else {
        ("carol", &["alice", "bob"])
    };
    let winner_roster = net.member(publisher)?.roster();
    let (mut gi_bytes, mut commit_bytes) = (0, 0);
    for loser in losers {
        ensure!(
            winner_roster.iter().any(|m| m == loser),
            "{loser} is not in the winning roster"
        );
        net.sync(publisher)?;
        let (gi, tree) = net.publish_group_info(publisher)?;
        let c = net.rejoin_external(loser, publisher)?;
        net.sync_all()?;
        r.line(format!(
            "{loser} rejoins: GroupInfo {gi} B (+{tree} B tree), external commit {c} B"
        ));
        gi_bytes += gi + tree;
        commit_bytes += c;
    }
    r.line(format!(
        "recovery cost: {} rejoin(s), {gi_bytes} B GroupInfo + {commit_bytes} B commits",
        losers.len()
    ));

    // Messages from the losing fork are unreadable to the winners, and vice
    // versa: each fork's partition-era traffic must be re-sent.
    let (win_tag, lose_tag) = if winner_is_remover {
        ("fork-a", "fork-b")
    } else {
        ("fork-b", "fork-a")
    };
    let lost_to_winners = !can_read(&net, publisher, lose_tag)?;
    let lost_to_losers = losers
        .iter()
        .filter(|l| !can_read(&net, l, win_tag).unwrap_or(false))
        .count();
    r.line(format!(
        "losing fork's partition-era message unreadable to winners: {lost_to_winners}; \
         winning fork's message unreadable to {lost_to_losers}/{} rejoined member(s)",
        losers.len()
    ));

    let roster = net.member(publisher)?.roster();
    let dave_back = roster.iter().any(|m| m == "dave");
    if winner_is_remover {
        ensure!(!dave_back, "dave should stay removed");
        // The winners must have accepted carol's external commit: one shared
        // view, and carol reads post-recovery traffic. (Dave stays on his own
        // dead fork, so `views()` has two entries here.)
        net.send("alice", &msg("alice", "after-recovery"))?;
        net.sync_all()?;
        let view = |n: &str| -> Result<(u64, Vec<u8>)> {
            let m = net.member(n)?;
            Ok((m.epoch(), m.epoch_authenticator()))
        };
        ensure!(
            view("alice")? == view("bob")? && view("bob")? == view("carol")?,
            "winners and carol did not converge: {}",
            describe_views(&net)
        );
        ensure!(
            can_read(&net, "carol", "after-recovery")?,
            "carol can't read post-recovery traffic"
        );
        ensure!(
            net.member("alice")?.roster() == ["alice", "bob", "carol"],
            "unexpected roster after recovery"
        );
        // MLS itself does not stop a removed member from rejoining by external
        // commit: anyone holding a GroupInfo can. Show that the policy has to
        // live in the application.
        net.sync(publisher)?;
        net.publish_group_info(publisher)?;
        let res = net.rejoin_external("dave", publisher);
        net.sync_all()?;
        let readmitted = res.is_ok() && net.member(publisher)?.roster().iter().any(|m| m == "dave");
        r.line(format!(
            "removal held. A removed member holding a GroupInfo can still external-commit back in: {readmitted} \
             (must be blocked by application policy)"
        ));
    } else {
        ensure!(
            dave_back,
            "dave should be back: the removal was on the losing fork"
        );
        r.line("REMOVAL UNDONE: alice's remove(dave) was on the losing fork; dave is a member again and the removal must be re-issued");
        net.send("carol", &msg("carol", "after-recovery"))?;
        net.sync_all()?;
        ensure!(
            net.views().len() == 1,
            "did not converge: {}",
            describe_views(&net)
        );
        for n in ["alice", "bob", "dave"] {
            ensure!(
                can_read(&net, n, "after-recovery")?,
                "{n} can't read post-recovery traffic"
            );
        }
    }
    r.line(format!("final: {}", describe_views(&net)));
    Ok(r)
}

/// Run S1–S5 for one backend with in-memory stores.
pub fn run_all<B: MlsBackend>() -> Result<Vec<Report>> {
    Ok(vec![
        s1_basic::<B>(fresh_store()?)?,
        s2_offline::<B>(fresh_store()?, 2)?,
        s2_offline::<B>(fresh_store()?, 1)?,
        s2_offline::<B>(fresh_store()?, 0)?,
        s3_remove::<B>(fresh_store()?)?,
        s4_fork::<B>(fresh_store()?)?,
        s5_sequencer_partition::<B>(fresh_store()?)?,
        s5_sequencer_race::<B>(fresh_store()?)?,
        s5_sequencer_race_add::<B>(fresh_store()?)?,
        s7_sequencer_offline::<B>(fresh_store()?, false)?,
        s7_sequencer_offline::<B>(fresh_store()?, true)?,
        s8_retention_table::<B>()?,
        s9_fork_recovery::<B>(fresh_store()?, true)?,
        s9_fork_recovery::<B>(fresh_store()?, false)?,
        s6_constrained::<B>(fresh_store()?, fresh_store()?, lora::EU868_SF12, 0.1)?,
        s6_constrained::<B>(fresh_store()?, fresh_store()?, lora::EU868_SF7, 0.1)?,
    ])
}

/// Airtime accounting for one direction/kind across a LoRa hop.
#[derive(Clone, Debug, Default)]
pub struct HopStats {
    pub messages: usize,
    pub bytes: usize,
    pub compressed: usize,
    pub frames: usize,
    pub airtime_ms: f64,
    pub wall_ms: f64,
}

type HopLog =
    std::rc::Rc<std::cell::RefCell<std::collections::BTreeMap<(String, MessageKind), HopStats>>>;

/// A [`net::Relay`] that sends every message through a lossy LoRa link with
/// header compression and records airtime per (direction, kind).
pub fn lora_relay(
    profile: lora::Profile,
    group: Vec<u8>,
    loss: f64,
    seed: u64,
    log: HopLog,
) -> net::Relay {
    use rand::SeedableRng;
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let mut msg_id = 0u8;
    Box::new(move |dir, kind, epoch, bytes| {
        let ctx = lora::Context {
            id: 1,
            group_id: group.clone(),
            epoch,
        };
        // An out-of-band ratchet tree is not an MLSMessage; send it raw.
        let raw = kind == MessageKind::RatchetTree;
        let c = if raw {
            bytes.to_vec()
        } else {
            lora::compress(bytes, &ctx)?
        };
        msg_id = msg_id.wrapping_add(1);
        let (rx, st) = lora::transfer(&profile, msg_id, &c, loss, &mut rng, 200)?;
        let out = if raw {
            rx
        } else {
            lora::decompress(&rx, &ctx)?
        };
        ensure!(out == bytes, "LoRa hop corrupted a {kind} message");
        let mut log = log.borrow_mut();
        let e = log.entry((format!("{dir:?}"), kind)).or_default();
        e.messages += 1;
        e.bytes += bytes.len();
        e.compressed += c.len();
        e.frames += st.frames_sent;
        e.airtime_ms += st.airtime_ms;
        e.wall_ms += st.wall_ms;
        Ok(out)
    })
}

/// S6: a constrained member that never commits, reached over LoRa.
///
/// (a) joins with the Welcome delivered over IP (only steady-state traffic on
/// LoRa); (b) joins with the Welcome delivered over LoRa. In both cases it
/// sends and receives app messages and receives one commit from someone else.
pub fn s6_constrained<B: MlsBackend>(
    store_a: Store,
    store_b: Store,
    profile: lora::Profile,
    loss: f64,
) -> Result<Report> {
    let mut r = Report::new::<B>("S6", "constrained LoRa member (never commits)");
    r.line(format!(
        "link: {}, loss {:.0}%, header compression on",
        profile.name,
        loss * 100.0
    ));
    for (label, store, welcome_over_lora) in [
        ("a: Welcome over IP", store_a, false),
        ("b: Welcome over LoRa", store_b, true),
    ] {
        let cfg = GroupCfg::default();
        let mut net = setup::<B>("s6", &["alice", "bob"], Ordering::None, &cfg, store)?;
        net.add_node(B::new_member("node", &cfg)?)?;
        let log: HopLog = Default::default();
        let relay = lora_relay(profile, net.group_id().to_vec(), loss, 6, log.clone());
        if welcome_over_lora {
            // KeyPackage up and Welcome down both cross the LoRa link.
            net.set_relay("node", relay)?;
            net.publish_key_package("node")?;
            net.commit("alice", Intent::Add("node".into()))?;
            net.sync("node")?;
        } else {
            // Provisioned out of band (USB/BLE/cellular); LoRa only afterwards.
            net.publish_key_package("node")?;
            net.commit("alice", Intent::Add("node".into()))?;
            net.sync("node")?;
            net.set_relay("node", relay)?;
        }
        ensure!(net.member("node")?.in_group(), "node failed to join");
        net.sync_all()?;
        net.send("alice", &msg("alice", "to-node"))?;
        net.send("node", &msg("node", "from-node"))?;
        net.commit("bob", Intent::Update)?;
        net.send("bob", &msg("bob", "after-update"))?;
        net.sync_all()?;

        let node_rx = decrypted(&net.node("node")?.log);
        ensure!(
            node_rx.iter().any(|m| m.contains("to-node")),
            "node missed alice's message"
        );
        ensure!(
            node_rx.iter().any(|m| m.contains("after-update")),
            "node missed post-update message"
        );
        for n in ["alice", "bob"] {
            ensure!(
                decrypted(&net.node(n)?.log)
                    .iter()
                    .any(|m| m.contains("from-node")),
                "{n} missed node's message"
            );
        }
        ensure!(
            net.views().len() == 1,
            "did not converge: {}",
            describe_views(&net)
        );
        r.line(format!("{label}: converged, all messages delivered"));
        let mut total_air = 0.0;
        for ((dir, kind), s) in log.borrow().iter() {
            total_air += s.airtime_ms;
            r.line(format!(
                "  {dir} {kind}: {} msg, {} B -> {} B compressed, {} frames, airtime {:.1} s, wall (duty cycle) {:.1} s",
                s.messages,
                s.bytes,
                s.compressed,
                s.frames,
                s.airtime_ms / 1000.0,
                s.wall_ms / 1000.0
            ));
        }
        r.line(format!(
            "  total node-link airtime: {:.1} s",
            total_air / 1000.0
        ));
    }
    Ok(r)
}

/// S6 variant: Welcome without an embedded tree; the tree follows out of band,
/// both over LoRa.
pub fn s6_constrained_oob<B: MlsBackend>(store: Store) -> Result<Report> {
    let mut r = Report::new::<B>(
        "S6",
        "constrained member joins with out-of-band tree over LoRa",
    );
    let cfg = GroupCfg {
        ratchet_tree_in_welcome: false,
        ..GroupCfg::default()
    };
    let mut net = setup::<B>("s6oob", &["alice", "bob"], Ordering::None, &cfg, store)?;
    net.add_node(B::new_member("node", &cfg)?)?;
    let log: HopLog = Default::default();
    let relay = lora_relay(
        lora::EU868_SF7,
        net.group_id().to_vec(),
        0.1,
        8,
        log.clone(),
    );
    net.set_relay("node", relay)?;
    net.publish_key_package("node")?;
    net.commit("alice", Intent::Add("node".into()))?;
    net.sync_all()?;
    net.send("alice", &msg("alice", "oob"))?;
    net.sync_all()?;
    ensure!(net.member("node")?.in_group(), "node failed to join");
    ensure!(
        decrypted(&net.node("node")?.log)
            .iter()
            .any(|m| m.contains("oob")),
        "node missed message"
    );
    ensure!(
        net.views().len() == 1,
        "did not converge: {}",
        describe_views(&net)
    );
    for ((dir, kind), s) in log.borrow().iter() {
        r.line(format!("{dir} {kind}: {} B, {} frames", s.bytes, s.frames));
    }
    Ok(r)
}
